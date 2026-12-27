import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { attachAccessContext, requireHrAdmin, logAudit } from '../v2/rbac.js';
import {
  evaluateResidencyDecision,
  validateForActivation,
  maskIdentityNumber,
  maskBankAccount,
  hasManagerCycle,
  RESIDENCY_OPTIONS,
  WORK_PASS_TYPES,
  EMPLOYMENT_TYPES,
} from './statutoryRules.js';

export const frsRouter = Router();
frsRouter.use(requireAuth, requireMfa, attachAccessContext);

// Metadata for dynamic onboarding wizard dropdowns
frsRouter.get('/meta', (_req, res) => {
  res.json({
    success: true,
    residencyOptions: RESIDENCY_OPTIONS,
    workPassTypes: WORK_PASS_TYPES,
    employmentTypes: EMPLOYMENT_TYPES,
    note: 'No statutory rates are hardcoded; configure effective-dated rates in Statutory Rates.',
  });
});

// Evaluate FR-01 residency decision live as HR picks residency / PR date / pass / levy
frsRouter.post('/residency/evaluate', (req, res) => {
  res.json({ success: true, decision: evaluateResidencyDecision(req.body || {}) });
});

// Validate full draft before activation (returns field-level errors + warnings without mutating)
frsRouter.post('/onboarding/validate', (req, res) => {
  res.json({ success: true, ...validateForActivation(req.body || {}) });
});

// Check duplicate identity (NRIC/FIN/Passport) scoped strictly within tenant (FR-02)
frsRouter.post(
  '/onboarding/check-duplicate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { identityDocNumber, passportNumber, excludeEmployeeId } = req.body || {};
    const idClean = String(identityDocNumber || '').trim().toUpperCase();
    const passClean = String(passportNumber || '').trim().toUpperCase();
    if (!idClean && !passClean) return res.json({ success: true, duplicate: false });

    const dupRes = await query(
      `SELECT employee_id, display_name, first_name, last_name
         FROM public.employee_details
        WHERE company_id = $1
          AND ($2::text IS NULL OR employee_id <> $2)
          AND (
            ($3::text <> '' AND upper(identity_doc_number) = $3)
            OR ($4::text <> '' AND upper(passport_number) = $4)
          )
        LIMIT 1`,
      [req.access.companyId, excludeEmployeeId || null, idClean, passClean]
    );
    res.json({
      success: true,
      duplicate: dupRes.rows.length > 0,
      match: dupRes.rows[0]
        ? {
            employeeId: dupRes.rows[0].employee_id,
            name: dupRes.rows[0].display_name || `${dupRes.rows[0].first_name || ''} ${dupRes.rows[0].last_name || ''}`.trim(),
          }
        : null,
    });
  })
);

// Helper: upsert valid columns in employee_details
async function upsertEmployeeDetails(client, companyId, empId, data) {
  const colRes = await client.query(
    `SELECT column_name FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'employee_details'`
  );
  const validCols = new Set(colRes.rows.map((r) => r.column_name));
  validCols.delete('company_id');
  validCols.delete('employee_id');
  validCols.delete('updated_at');

  const cols = [];
  const vals = [companyId, empId];
  for (const [k, v] of Object.entries(data || {})) {
    if (validCols.has(k) && (typeof v !== 'object' || v === null)) {
      cols.push(k);
      vals.push(v === '' ? null : v);
    }
  }
  if (cols.length === 0) return;
  const insertCols = ['company_id', 'employee_id', ...cols].join(', ');
  const placeholders = vals.map((_, i) => `$${i + 1}`).join(', ');
  const updates = cols.map((c) => `${c} = EXCLUDED.${c}`).join(', ');
  await client.query(
    `INSERT INTO public.employee_details (${insertCols}, updated_at)
     VALUES (${placeholders}, NOW())
     ON CONFLICT (company_id, employee_id) DO UPDATE SET ${updates}, updated_at = NOW()`,
    vals
  );
}

// Helper: save draft or activate with idempotency key (AC-05, AC-08, FR-09)
async function saveOnboardingRecord(req, { activate = false }) {
  const companyId = req.access.companyId;
  const body = req.body || {};
  const idemKey = body.idempotencyKey ? String(body.idempotencyKey).trim() : null;
  const data = body.data || body;

  // Idempotent replay check
  if (idemKey) {
    const existing = await query(
      'SELECT id, onboarding_state, status FROM public.employee_roster WHERE company_id = $1 AND idempotency_key = $2 LIMIT 1',
      [companyId, idemKey]
    );
    if (existing.rows.length > 0 && activate) {
      return {
        success: true,
        duplicate: true,
        employeeId: existing.rows[0].id,
        onboardingState: existing.rows[0].onboarding_state,
        status: existing.rows[0].status,
      };
    }
  }

  // Validate if activating
  let validation = null;
  if (activate) {
    validation = validateForActivation(data);
    if (!validation.valid) {
      return {
        success: false,
        message: 'Required onboarding fields are missing or invalid. Draft was not activated.',
        errors: validation.errors,
        warnings: validation.warnings,
      };
    }

    // Duplicate identity check within tenant (FR-02)
    const idClean = String(data.identity_doc_number || '').trim().toUpperCase();
    const passClean = String(data.passport_number || '').trim().toUpperCase();
    if (idClean || passClean) {
      const dupRes = await query(
        `SELECT employee_id FROM public.employee_details
          WHERE company_id = $1
            AND ($2::text IS NULL OR employee_id <> $2)
            AND (($3::text <> '' AND upper(identity_doc_number) = $3) OR ($4::text <> '' AND upper(passport_number) = $4))
          LIMIT 1`,
        [companyId, body.employeeId || null, idClean, passClean]
      );
      if (dupRes.rows.length > 0) {
        return {
          success: false,
          message: `Duplicate identity number found on existing employee ${dupRes.rows[0].employee_id}.`,
          errors: [{ field: 'identity_doc_number', message: `Already assigned to ${dupRes.rows[0].employee_id}.` }],
        };
      }
    }

    // Reporting manager cycle check (FR-03)
    if (data.reporting_manager && body.employeeId) {
      const mgrRes = await query(
        'SELECT id, manager FROM public.employee_roster WHERE company_id = $1',
        [companyId]
      );
      const mgrMap = new Map(mgrRes.rows.map((r) => [r.id, r.manager || '']));
      if (hasManagerCycle(body.employeeId, data.reporting_manager, mgrMap)) {
        return {
          success: false,
          message: 'Reporting manager cannot create a self-reference or cycle.',
          errors: [{ field: 'reporting_manager', message: 'Circular reporting hierarchy detected.' }],
        };
      }
    }
  }

  const decision = evaluateResidencyDecision(data);
  const fullName = String(data.display_name || `${data.first_name || ''} ${data.last_name || ''}`.trim() || 'Draft Employee').trim();

  // Future-dated hires remain "scheduled" until their effective start date (FR-03)
  const today = new Date().toISOString().slice(0, 10);
  const isFutureJoin = activate && data.joined_date && String(data.joined_date).slice(0, 10) > today;
  const onboardingState = !activate ? 'draft' : isFutureJoin ? 'scheduled' : 'active';
  const rosterStatus = !activate ? 'Draft' : isFutureJoin ? 'Scheduled' : 'Active';

  const saved = await withTransaction(async (client) => {
    let empId = body.employeeId || null;
    if (!empId) {
      const ex = await client.query('SELECT id, position FROM public.employee_roster WHERE company_id = $1', [companyId]);
      let maxNum = 1;
      let maxPos = 0;
      for (const r of ex.rows) {
        const m = /^EMP-(\d+)$/i.exec(r.id);
        if (m) maxNum = Math.max(maxNum, Number(m[1]));
        maxPos = Math.max(maxPos, Number(r.position || 0));
      }
      empId = `EMP-${String(maxNum + 1).padStart(3, '0')}`;

      await client.query(
        `INSERT INTO public.employee_roster
          (company_id, id, position, name, first_name, last_name, email, department, role, app_role,
           manager, phone, site, joined_date, nationality, gender, date_of_birth, status,
           onboarding_state, scheduled_start_date, bank_verification_status, idempotency_key,
           approved_by, approved_at, activated_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'Employee',$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,'pending',$20,$21,$22,$23,NOW())`,
        [
          companyId,
          empId,
          maxPos + 1,
          fullName,
          data.first_name || '',
          data.last_name || '',
          data.work_email || data.personal_email || `${empId.toLowerCase()}@draft.local`,
          data.main_department || 'Unassigned',
          data.designation || data.job_title || 'Employee',
          data.reporting_manager || '',
          data.personal_mobile_number || data.work_phone || '',
          data.work_location || 'Headquarters',
          data.joined_date || today,
          data.nationality || '',
          data.gender || '',
          data.date_of_birth || '',
          rosterStatus,
          onboardingState,
          isFutureJoin ? String(data.joined_date).slice(0, 10) : null,
          idemKey,
          activate ? req.auth.userId : null,
          activate ? new Date() : null,
          onboardingState === 'active' ? new Date() : null,
        ]
      );
    } else {
      await client.query(
        `UPDATE public.employee_roster
            SET name = $1, first_name = $2, last_name = $3,
                email = COALESCE(NULLIF($4,''), email),
                department = COALESCE(NULLIF($5,''), department),
                role = COALESCE(NULLIF($6,''), role),
                manager = COALESCE($7, manager),
                phone = COALESCE($8, phone),
                site = COALESCE($9, site),
                joined_date = COALESCE($10, joined_date),
                nationality = COALESCE($11, nationality),
                status = $12, onboarding_state = $13,
                scheduled_start_date = $14,
                approved_by = CASE WHEN $15 THEN $16 ELSE approved_by END,
                approved_at = CASE WHEN $15 THEN NOW() ELSE approved_at END,
                activated_at = CASE WHEN $13 = 'active' THEN COALESCE(activated_at, NOW()) ELSE activated_at END,
                updated_at = NOW()
          WHERE company_id = $17 AND id = $18`,
        [
          fullName,
          data.first_name || '',
          data.last_name || '',
          data.work_email || data.personal_email || '',
          data.main_department || '',
          data.designation || data.job_title || '',
          data.reporting_manager || null,
          data.personal_mobile_number || data.work_phone || null,
          data.work_location || null,
          data.joined_date || null,
          data.nationality || null,
          rosterStatus,
          onboardingState,
          isFutureJoin ? String(data.joined_date).slice(0, 10) : null,
          activate,
          req.auth.userId,
          companyId,
          empId,
        ]
      );
    }

    await upsertEmployeeDetails(client, companyId, empId, {
      ...data,
      residency_status: decision.residencyStatus || data.residency_status,
      cpf_eligibility: decision.cpfEnabled ? 'Yes' : 'No',
      fwl_applicability: decision.levyApplicable ? 'Yes' : 'No',
      pr_contribution_year: decision.prContributionYear != null ? String(decision.prContributionYear) : null,
    });

    // Save effective-dated residency history (FR-01)
    if (decision.residencyStatus) {
      await client.query(
        `INSERT INTO public.employee_residency_history
          (id, company_id, employee_id, residency_status, nationality, work_pass_type,
           work_pass_number_masked, pr_effective_date, cpf_enabled, cpf_arrangement,
           levy_liable, levy_amount_sgd, effective_from, change_reason, recorded_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
        [
          crypto.randomUUID(),
          companyId,
          empId,
          decision.residencyStatus,
          data.nationality || null,
          data.work_pass_type || null,
          maskIdentityNumber(data.work_pass_number || data.identity_doc_number),
          data.pr_effective_date || null,
          decision.cpfEnabled,
          decision.cpfArrangement,
          decision.levyApplicable,
          decision.levyAmountSgd,
          data.joined_date || today,
          activate ? 'Onboarding activation' : 'Onboarding draft',
          req.auth.userId,
        ]
      );
    }

    // Record initial salary version in employee_salary_revisions on activation (AC-06)
    if (activate && data.basic_salary != null && data.basic_salary !== '') {
      await client.query(
        `INSERT INTO public.employee_salary_revisions
          (company_id, employee_id, position, record_id, effective_date, old_salary, new_salary, revision_type, approved_by)
         VALUES ($1,$2,0,$3,$4,'0',$5,'Initial Onboarding',$6)`,
        [
          companyId,
          empId,
          crypto.randomUUID(),
          data.salary_effective_date || data.joined_date || today,
          String(data.basic_salary),
          req.auth.userId,
        ]
      );
    }

    // Optional project allocation (AC-08: never required for activation)
    if (body.projectAllocation?.projectCode) {
      await client.query(
        `INSERT INTO public.employee_project_allocations
          (id, company_id, employee_id, client_name, project_code, allocation_pct, billing_rate, effective_from, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          crypto.randomUUID(),
          companyId,
          empId,
          body.projectAllocation.clientName || null,
          body.projectAllocation.projectCode,
          Number(body.projectAllocation.allocationPct || 100),
          body.projectAllocation.billingRate != null ? Number(body.projectAllocation.billingRate) : null,
          body.projectAllocation.effectiveFrom || data.joined_date || today,
          req.auth.userId,
        ]
      );
    }

    await client.query(
      `INSERT INTO public.employee_lifecycle_events
        (id, company_id, employee_id, event_type, effective_date, new_snapshot, reason, actor_user_id)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8)`,
      [
        crypto.randomUUID(),
        companyId,
        empId,
        !activate ? 'draft_saved' : isFutureJoin ? 'scheduled' : 'activated',
        data.joined_date || today,
        JSON.stringify({ residencyStatus: decision.residencyStatus, department: data.main_department, onboardingState }),
        activate ? 'HR approved onboarding' : 'Draft saved',
        req.auth.userId,
      ]
    );

    return { empId, onboardingState, rosterStatus, decision };
  });

  await logAudit({
    companyId,
    actorUserId: req.auth.userId,
    actorRole: req.access.role,
    entityType: 'employee_onboarding',
    entityId: saved.empId,
    action: activate ? 'EMPLOYEE_ACTIVATED' : 'EMPLOYEE_DRAFT_SAVED',
    newValue: { onboardingState: saved.onboardingState, residencyStatus: saved.decision.residencyStatus },
  });

  return {
    success: true,
    employeeId: saved.empId,
    onboardingState: saved.onboardingState,
    status: saved.rosterStatus,
    decision: saved.decision,
    warnings: validation?.warnings || [],
  };
}

frsRouter.post(
  '/onboarding/draft',
  requireHrAdmin,
  asyncHandler(async (req, res) => res.json(await saveOnboardingRecord(req, { activate: false })))
);

frsRouter.post(
  '/onboarding/activate',
  requireHrAdmin,
  asyncHandler(async (req, res) => res.json(await saveOnboardingRecord(req, { activate: true })))
);

// Verify bank details separately before payment release (FR-05)
frsRouter.post(
  '/employees/:employeeId/verify-bank',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    await query(
      `UPDATE public.employee_roster
          SET bank_verification_status = 'verified', bank_verified_by = $1, bank_verified_at = NOW(), updated_at = NOW()
        WHERE company_id = $2 AND id = $3`,
      [req.auth.userId, req.access.companyId, req.params.employeeId]
    );
    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'employee_bank',
      entityId: req.params.employeeId,
      action: 'BANK_DETAILS_VERIFIED',
    });
    res.json({ success: true, bankVerificationStatus: 'verified' });
  })
);

// Effective-dated salary revision (AC-06: old period unchanged, new period uses new rate)
frsRouter.post(
  '/employees/:employeeId/salary-revisions',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { effectiveDate, newSalary, revisionType = 'Increment', reason } = req.body || {};
    if (!effectiveDate || newSalary == null || Number(newSalary) < 0) {
      return res.json({ success: false, message: 'Effective date and non-negative salary are required.' });
    }
    const cur = await query(
      'SELECT basic_salary FROM public.employee_details WHERE company_id = $1 AND employee_id = $2 LIMIT 1',
      [req.access.companyId, req.params.employeeId]
    );
    const oldSalary = cur.rows[0]?.basic_salary || '0';
    const recId = crypto.randomUUID();
    await query(
      `INSERT INTO public.employee_salary_revisions
        (company_id, employee_id, position, record_id, effective_date, old_salary, new_salary, revision_type, approved_by)
       VALUES ($1,$2,(SELECT COALESCE(MAX(position),0)+1 FROM public.employee_salary_revisions WHERE company_id=$1 AND employee_id=$2),$3,$4,$5,$6,$7,$8)`,
      [req.access.companyId, req.params.employeeId, recId, effectiveDate, String(oldSalary), String(newSalary), revisionType, req.auth.userId]
    );
    await query(
      `INSERT INTO public.employee_lifecycle_events (id, company_id, employee_id, event_type, effective_date, old_snapshot, new_snapshot, reason, actor_user_id)
       VALUES ($1,$2,$3,'salary_revised',$4,$5::jsonb,$6::jsonb,$7,$8)`,
      [crypto.randomUUID(), req.access.companyId, req.params.employeeId, effectiveDate, JSON.stringify({ basicSalary: oldSalary }), JSON.stringify({ basicSalary: newSalary }), reason || revisionType, req.auth.userId]
    );
    res.json({ success: true, recordId: recId, effectiveDate, oldSalary, newSalary });
  })
);

// Effective-dated residency / pass / levy change (FR-01)
frsRouter.post(
  '/employees/:employeeId/residency-history',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const decision = evaluateResidencyDecision(b, b.effectiveFrom ? new Date(b.effectiveFrom) : new Date());
    if (!decision.residencyStatus) {
      return res.json({ success: false, message: 'Valid residency status is required.' });
    }
    const ins = await query(
      `INSERT INTO public.employee_residency_history
        (id, company_id, employee_id, residency_status, nationality, work_pass_type,
         work_pass_number_masked, pr_effective_date, cpf_enabled, cpf_arrangement,
         levy_liable, levy_amount_sgd, effective_from, change_reason, recorded_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.params.employeeId,
        decision.residencyStatus,
        b.nationality || null,
        b.work_pass_type || null,
        maskIdentityNumber(b.work_pass_number || b.identity_doc_number),
        b.pr_effective_date || null,
        decision.cpfEnabled,
        decision.cpfArrangement,
        decision.levyApplicable,
        decision.levyAmountSgd,
        b.effectiveFrom || new Date().toISOString().slice(0, 10),
        b.reason || null,
        req.auth.userId,
      ]
    );
    res.json({ success: true, record: ins.rows[0], decision });
  })
);

// Separation / Termination & Rehire (FR-10, AC-10)
frsRouter.post(
  '/employees/:employeeId/separate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { lastWorkingDate, reason, revokeAccess = true } = req.body || {};
    const empId = req.params.employeeId;
    if (empId === 'EMP-001') return res.json({ success: false, message: 'Cannot separate primary administrator.' });

    await withTransaction(async (client) => {
      await client.query(
        `UPDATE public.employee_roster
            SET status = 'Separated', onboarding_state = 'separated',
                last_working_date = $1, separation_reason = $2, updated_at = NOW()
          WHERE company_id = $3 AND id = $4`,
        [lastWorkingDate || new Date().toISOString().slice(0, 10), reason || null, req.access.companyId, empId]
      );
      if (revokeAccess) {
        const lRes = await client.query(
          'UPDATE public.employee_logins SET blocked = TRUE, deactivated_at = NOW() WHERE company_id = $1 AND employee_id = $2 RETURNING user_id',
          [req.access.companyId, empId]
        );
        const uid = lRes.rows[0]?.user_id;
        if (uid) {
          await client.query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1', [uid]);
          await client.query('UPDATE public.app_refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL', [uid]);
        }
      }
      await client.query(
        `INSERT INTO public.employee_lifecycle_events (id, company_id, employee_id, event_type, effective_date, reason, actor_user_id)
         VALUES ($1,$2,$3,'separated',$4,$5,$6)`,
        [crypto.randomUUID(), req.access.companyId, empId, lastWorkingDate || new Date().toISOString().slice(0, 10), reason || null, req.auth.userId]
      );
    });
    res.json({ success: true, status: 'Separated' });
  })
);

// Full master record + ALL existing child tables with sensitive masking (FR-02, FR-07)
frsRouter.get(
  '/employees/:employeeId/master',
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    if (req.access.isExternalSupervisor) {
      return res.status(403).json({ success: false, message: 'External supervisors cannot view employee master data.' });
    }
    if (!req.access.isAdmin && req.access.employeeId !== empId) {
      return res.status(403).json({ success: false, message: 'You can only view your own employee record.' });
    }

    const companyId = req.access.companyId;
    const [
      roster, details, allowances, deductions, revisions, certs, langs, employers, benefits,
      residencyHistory, compliance, projects, lifecycle,
    ] = await Promise.all([
      query('SELECT * FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1', [companyId, empId]),
      query('SELECT * FROM public.employee_details WHERE company_id = $1 AND employee_id = $2 LIMIT 1', [companyId, empId]),
      query('SELECT * FROM public.employee_allowances WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_deductions WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_salary_revisions WHERE company_id = $1 AND employee_id = $2 ORDER BY effective_date DESC', [companyId, empId]),
      query('SELECT * FROM public.employee_certifications WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_languages WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_previous_employers WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_other_benefits WHERE company_id = $1 AND employee_id = $2 ORDER BY position', [companyId, empId]),
      query('SELECT * FROM public.employee_residency_history WHERE company_id = $1 AND employee_id = $2 ORDER BY effective_from DESC', [companyId, empId]),
      query('SELECT * FROM public.employee_compliance_records WHERE company_id = $1 AND employee_id = $2 ORDER BY expiry_date ASC NULLS LAST', [companyId, empId]),
      query('SELECT * FROM public.employee_project_allocations WHERE company_id = $1 AND employee_id = $2 ORDER BY effective_from DESC', [companyId, empId]),
      query('SELECT * FROM public.employee_lifecycle_events WHERE company_id = $1 AND employee_id = $2 ORDER BY created_at DESC LIMIT 50', [companyId, empId]),
    ]);

    const det = details.rows[0] || {};
    const maskedDetails = {
      ...det,
      identity_doc_number_masked: maskIdentityNumber(det.identity_doc_number),
      passport_number_masked: maskIdentityNumber(det.passport_number),
      bank_account_number_masked: maskBankAccount(det.bank_account_number),
      // Non-admins always get masked values only
      ...(!req.access.isAdmin
        ? {
            identity_doc_number: maskIdentityNumber(det.identity_doc_number),
            passport_number: maskIdentityNumber(det.passport_number),
            bank_account_number: maskBankAccount(det.bank_account_number),
          }
        : {}),
    };

    res.json({
      success: true,
      roster: roster.rows[0] || null,
      details: maskedDetails,
      decision: evaluateResidencyDecision(det),
      allowances: allowances.rows,
      deductions: deductions.rows,
      salaryRevisions: revisions.rows,
      certifications: certs.rows,
      languages: langs.rows,
      previousEmployers: employers.rows,
      otherBenefits: benefits.rows,
      residencyHistory: residencyHistory.rows,
      complianceRecords: compliance.rows,
      projectAllocations: projects.rows,
      lifecycleEvents: lifecycle.rows,
    });
  })
);

// Repeatable child records: allowances, deductions, compliance, project allocations
frsRouter.post(
  '/employees/:employeeId/allowances',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { name, amount, frequency = 'Monthly', effectiveFrom } = req.body || {};
    const recId = crypto.randomUUID();
    await query(
      `INSERT INTO public.employee_allowances (company_id, employee_id, position, record_id, name, amount, frequency, effective_from, is_active)
       VALUES ($1,$2,(SELECT COALESCE(MAX(position),0)+1 FROM public.employee_allowances WHERE company_id=$1 AND employee_id=$2),$3,$4,$5,$6,$7,TRUE)`,
      [req.access.companyId, req.params.employeeId, recId, name, String(amount || 0), frequency, effectiveFrom || null]
    );
    res.json({ success: true, recordId: recId });
  })
);

frsRouter.post(
  '/employees/:employeeId/deductions',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { name, amount, frequency = 'Monthly', effectiveFrom } = req.body || {};
    const recId = crypto.randomUUID();
    await query(
      `INSERT INTO public.employee_deductions (company_id, employee_id, position, record_id, name, amount, frequency, effective_from, is_active)
       VALUES ($1,$2,(SELECT COALESCE(MAX(position),0)+1 FROM public.employee_deductions WHERE company_id=$1 AND employee_id=$2),$3,$4,$5,$6,$7,TRUE)`,
      [req.access.companyId, req.params.employeeId, recId, name, String(amount || 0), frequency, effectiveFrom || null]
    );
    res.json({ success: true, recordId: recId });
  })
);

frsRouter.post(
  '/employees/:employeeId/compliance',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.employee_compliance_records
        (id, company_id, employee_id, record_category, title, issuer_or_provider, reference_number,
         status, issue_date, expiry_date, reminder_days_before, private_file_id, notes, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.params.employeeId,
        b.recordCategory || 'certificate',
        b.title,
        b.issuerOrProvider || null,
        b.referenceNumber || null,
        b.status || 'valid',
        b.issueDate || null,
        b.expiryDate || null,
        Number(b.reminderDaysBefore || 60),
        b.privateFileId || null,
        b.notes || null,
        req.auth.userId,
      ]
    );
    res.json({ success: true, record: ins.rows[0] });
  })
);

frsRouter.post(
  '/employees/:employeeId/projects',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.employee_project_allocations
        (id, company_id, employee_id, client_name, project_code, allocation_pct, billing_rate, effective_from, effective_to, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.params.employeeId,
        b.clientName || null,
        b.projectCode,
        Number(b.allocationPct || 100),
        b.billingRate != null ? Number(b.billingRate) : null,
        b.effectiveFrom || new Date().toISOString().slice(0, 10),
        b.effectiveTo || null,
        req.auth.userId,
      ]
    );
    res.json({ success: true, allocation: ins.rows[0] });
  })
);

// Configurable effective-dated Statutory Rate Tables (CPF / SDL / SHG — zero hardcoded rates!)
const ALLOWED_RULE_TYPES = new Set(['CPF', 'SDL', 'SHG']);
const ALLOWED_RESIDENCY = new Set(['ALL', 'Citizen', 'PR_Y1', 'PR_Y2', 'PR_Y3_PLUS']);
const ALLOWED_PR_ARR = new Set(['FULL', 'GRADUATED', 'ALL']);

function validateRatePayload(b = {}) {
  const ruleType = String(b.ruleType || '').toUpperCase();
  if (!ALLOWED_RULE_TYPES.has(ruleType)) return { error: 'Rule type must be CPF, SDL, or SHG.' };
  const residencyClass = ALLOWED_RESIDENCY.has(b.residencyClass) ? b.residencyClass : 'ALL';
  const prArrangement = ALLOWED_PR_ARR.has(b.prArrangement) ? b.prArrangement : 'FULL';
  const minAge = Number(b.minAge ?? 0);
  const maxAge = Number(b.maxAge ?? 150);
  if (!Number.isFinite(minAge) || !Number.isFinite(maxAge) || minAge < 0 || maxAge < minAge) {
    return { error: 'Max age must be greater than or equal to Min age (both >= 0).' };
  }
  const employeeRate = Number(b.employeeRate ?? 0);
  const employerRate = Number(b.employerRate ?? 0);
  if (!Number.isFinite(employeeRate) || employeeRate < 0 || employeeRate > 1) {
    return { error: 'Employee rate must be a decimal between 0 and 1 (e.g. 0.20 for 20%).' };
  }
  if (!Number.isFinite(employerRate) || employerRate < 0 || employerRate > 1) {
    return { error: 'Employer rate must be a decimal between 0 and 1 (e.g. 0.17 for 17%).' };
  }
  const wageCeiling = b.wageCeiling != null && b.wageCeiling !== '' ? Number(b.wageCeiling) : null;
  if (wageCeiling != null && (!Number.isFinite(wageCeiling) || wageCeiling < 0)) {
    return { error: 'Wage ceiling must be a positive number.' };
  }
  const flatAmount = b.flatAmount != null && b.flatAmount !== '' ? Number(b.flatAmount) : null;
  if (flatAmount != null && (!Number.isFinite(flatAmount) || flatAmount < 0)) {
    return { error: 'Flat amount must be a positive number.' };
  }
  if (!b.effectiveFrom) return { error: 'Effective From date is required.' };
  if (b.effectiveTo && String(b.effectiveTo) < String(b.effectiveFrom)) {
    return { error: 'Effective To date cannot be before Effective From date.' };
  }
  return {
    ruleType,
    residencyClass,
    prArrangement,
    minAge,
    maxAge,
    wageCeiling,
    employeeRate,
    employerRate,
    flatAmount,
    effectiveFrom: String(b.effectiveFrom).slice(0, 10),
    effectiveTo: b.effectiveTo ? String(b.effectiveTo).slice(0, 10) : null,
    sourceNote: b.sourceNote ? String(b.sourceNote).trim() : null,
  };
}

const RATE_SELECT_COLS = `
  id, company_id, jurisdiction, rule_type, residency_class, pr_arrangement,
  min_age, max_age, wage_ceiling, employee_rate, employer_rate, flat_amount,
  effective_from::text AS effective_from, effective_to::text AS effective_to,
  source_note, is_active, created_by, created_at
`;

frsRouter.get(
  '/statutory-rates',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT ${RATE_SELECT_COLS}
         FROM public.statutory_rate_tables
        WHERE company_id = $1
        ORDER BY rule_type ASC, effective_from DESC, residency_class ASC`,
      [req.access.companyId]
    );
    const active = rows.rows.filter((r) => r.is_active);
    const coverage = {
      CPF: active.filter((r) => r.rule_type === 'CPF').length,
      SDL: active.filter((r) => r.rule_type === 'SDL').length,
      SHG: active.filter((r) => r.rule_type === 'SHG').length,
    };
    res.json({ success: true, rates: rows.rows, coverage });
  })
);

frsRouter.post(
  '/statutory-rates',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const v = validateRatePayload(req.body || {});
    if (v.error) return res.json({ success: false, message: v.error });

    const ins = await query(
      `INSERT INTO public.statutory_rate_tables
        (id, company_id, jurisdiction, rule_type, residency_class, pr_arrangement,
         min_age, max_age, wage_ceiling, employee_rate, employer_rate, flat_amount,
         effective_from, effective_to, source_note, is_active, created_by)
       VALUES ($1,$2,'SG',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::date,$13::date,$14,TRUE,$15)
       RETURNING ${RATE_SELECT_COLS}`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        v.ruleType,
        v.residencyClass,
        v.prArrangement,
        v.minAge,
        v.maxAge,
        v.wageCeiling,
        v.employeeRate,
        v.employerRate,
        v.flatAmount,
        v.effectiveFrom,
        v.effectiveTo,
        v.sourceNote,
        req.auth.userId,
      ]
    );
    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'statutory_rate_table',
      entityId: ins.rows[0].id,
      action: 'STATUTORY_RATE_CREATED',
      newValue: ins.rows[0],
    });
    res.json({ success: true, rate: ins.rows[0] });
  })
);

frsRouter.put(
  '/statutory-rates/:id',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    // Quick active/inactive toggle
    if (Object.keys(b).length === 1 && typeof b.isActive === 'boolean') {
      const tgl = await query(
        `UPDATE public.statutory_rate_tables
            SET is_active = $1
          WHERE id = $2 AND company_id = $3
          RETURNING ${RATE_SELECT_COLS}`,
        [b.isActive, req.params.id, req.access.companyId]
      );
      if (tgl.rows.length === 0) return res.json({ success: false, message: 'Rule not found.' });
      await logAudit({
        companyId: req.access.companyId,
        actorUserId: req.auth.userId,
        actorRole: req.access.role,
        entityType: 'statutory_rate_table',
        entityId: tgl.rows[0].id,
        action: b.isActive ? 'STATUTORY_RATE_ACTIVATED' : 'STATUTORY_RATE_DEACTIVATED',
      });
      return res.json({ success: true, rate: tgl.rows[0] });
    }

    const v = validateRatePayload(b);
    if (v.error) return res.json({ success: false, message: v.error });

    const upd = await query(
      `UPDATE public.statutory_rate_tables
          SET rule_type = $1,
              residency_class = $2,
              pr_arrangement = $3,
              min_age = $4,
              max_age = $5,
              wage_ceiling = $6,
              employee_rate = $7,
              employer_rate = $8,
              flat_amount = $9,
              effective_from = $10::date,
              effective_to = $11::date,
              source_note = $12,
              is_active = COALESCE($13, is_active)
        WHERE id = $14 AND company_id = $15
        RETURNING ${RATE_SELECT_COLS}`,
      [
        v.ruleType,
        v.residencyClass,
        v.prArrangement,
        v.minAge,
        v.maxAge,
        v.wageCeiling,
        v.employeeRate,
        v.employerRate,
        v.flatAmount,
        v.effectiveFrom,
        v.effectiveTo,
        v.sourceNote,
        b.isActive !== undefined ? Boolean(b.isActive) : null,
        req.params.id,
        req.access.companyId,
      ]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Rule not found.' });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'statutory_rate_table',
      entityId: upd.rows[0].id,
      action: 'STATUTORY_RATE_UPDATED',
      newValue: upd.rows[0],
    });
    res.json({ success: true, rate: upd.rows[0] });
  })
);

// Preview/simulate exact payroll statutory calculation against saved rate tables
frsRouter.post(
  '/statutory-rates/simulate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const periodDate = String(b.periodDate || new Date().toISOString().slice(0, 10)).slice(0, 10);
    const grossSalary = Number(b.grossSalary || 0);
    const age = b.age != null && b.age !== '' ? Number(b.age) : 30;
    const residencyStatus = String(b.residencyStatus || 'Citizen');
    const prYears = String(b.prArrangement || 'FULL');

    const ratesRes = await query(
      `SELECT ${RATE_SELECT_COLS} FROM public.statutory_rate_tables WHERE company_id = $1 AND is_active = TRUE`,
      [req.access.companyId]
    );

    const decision = {
      residencyStatus,
      residencyClass: residencyStatus,
      cpfEnabled: ['Citizen', 'PR_Y1', 'PR_Y2', 'PR_Y3_PLUS'].includes(residencyStatus),
      cpfArrangement: prYears,
      age,
      levyApplicable: false,
      levyAmountSgd: null,
    };

    const result = calculateFrsPayrollLine({
      basicSalary: grossSalary,
      decision,
      rateRows: ratesRes.rows,
      periodDate,
    });

    res.json({ success: true, periodDate, input: { grossSalary, age, residencyStatus, prArrangement: prYears }, result });
  })
);

frsRouter.delete(
  '/statutory-rates/:id',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const del = await query(
      'DELETE FROM public.statutory_rate_tables WHERE id = $1 AND company_id = $2 RETURNING id, rule_type, residency_class',
      [req.params.id, req.access.companyId]
    );
    if (del.rows.length > 0) {
      await logAudit({
        companyId: req.access.companyId,
        actorUserId: req.auth.userId,
        actorRole: req.access.role,
        entityType: 'statutory_rate_table',
        entityId: del.rows[0].id,
        action: 'STATUTORY_RATE_DELETED',
        oldValue: del.rows[0],
      });
    }
    res.json({ success: true });
  })
);

// Expiry & compliance alerts across documents & compliance records (AC-10)
frsRouter.get(
  '/compliance/alerts',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const withinDays = Number(req.query.days || 90);
    const rows = await query(
      `SELECT c.id, c.employee_id, r.name AS employee_name, c.record_category, c.title,
              c.expiry_date, c.reminder_days_before,
              (c.expiry_date - CURRENT_DATE) AS days_remaining
         FROM public.employee_compliance_records c
         LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
        WHERE c.company_id = $1
          AND c.expiry_date IS NOT NULL
          AND c.expiry_date <= CURRENT_DATE + ($2::int * INTERVAL '1 day')
        ORDER BY c.expiry_date ASC`,
      [req.access.companyId, withinDays]
    );
    res.json({ success: true, alerts: rows.rows });
  })
);
