import { Router } from 'express';
import crypto from 'node:crypto';
import multer from 'multer';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin, requireSuperAdmin, getUserCompanies, getActiveCompany } from '../../middleware/auth.js';
import { findUserByEmail } from '../auth/authService.js';
import { saveStorageFile, readStorageFile, sanitizeSegment, contentTypeFromName } from '../../utils/storage.js';
import {
  RESIDENCY_OPTIONS,
  WORK_PASS_TYPES,
  normalizeResidency,
  evaluateResidencyDecision,
} from '../frs/statutoryRules.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 20 * 1024 * 1024 } });

function extractLegacyWorkPass(rawResidency) {
  const s = String(rawResidency || '').trim().toLowerCase();
  if (s === 'employment pass' || s === 'ep') return 'EP';
  if (s === 's pass' || s === 'spass') return 'S Pass';
  if (s === 'work permit' || s === 'wp') return 'Work Permit';
  if (s === 'dp' || s.includes('dependant')) return 'DP';
  if (s === 'ltvp') return 'LTVP';
  return '';
}

function validateEmployeeNumber(raw) {
  const clean = String(raw || '').trim();
  if (!clean) return { valid: true, value: '' };
  if (clean.length < 2 || clean.length > 40 || !/^[A-Za-z0-9][A-Za-z0-9/_-]*$/.test(clean)) {
    return {
      valid: false,
      message: 'Employee ID must be 2–40 characters using only letters, numbers, hyphens, underscores, or slashes.',
    };
  }
  return { valid: true, value: clean };
}

async function computeNextEmployeeId(runner, companyId) {
  const [rosterRes, detRes] = await Promise.all([
    runner.query('SELECT id, position FROM public.employee_roster WHERE company_id = $1', [companyId]),
    runner
      .query('SELECT employee_number FROM public.employee_details WHERE company_id = $1 AND employee_number IS NOT NULL', [companyId])
      .catch(() => ({ rows: [] })),
  ]);
  let maxNum = 1; // EMP-001 reserved for owner/admin
  let maxPos = 0;
  for (const r of rosterRes.rows) {
    const m = /^EMP-(\d+)$/i.exec(String(r.id || '').trim());
    if (m) maxNum = Math.max(maxNum, Number(m[1]));
    maxPos = Math.max(maxPos, Number(r.position || 0));
  }
  for (const d of detRes.rows) {
    const m = /^EMP-(\d+)$/i.exec(String(d.employee_number || '').trim());
    if (m) maxNum = Math.max(maxNum, Number(m[1]));
  }
  const nextId = `EMP-${String(maxNum + 1).padStart(3, '0')}`;
  return { nextId, nextPosition: maxPos + 1 };
}

async function checkDuplicateEmployeeNumber(runner, companyId, employeeNumber, excludeEmployeeId = null) {
  const clean = String(employeeNumber || '').trim();
  if (!clean) return { duplicate: false };
  const lower = clean.toLowerCase();
  if (lower === 'emp-001' && excludeEmployeeId !== 'EMP-001') {
    return { duplicate: true, message: `Employee ID "${clean}" is reserved for the company administrator.` };
  }
  const [detDup, rosterDup] = await Promise.all([
    runner.query(
      `SELECT employee_id FROM public.employee_details
        WHERE company_id = $1 AND lower(btrim(employee_number)) = $2
          AND ($3::text IS NULL OR employee_id <> $3::text)
        LIMIT 1`,
      [companyId, lower, excludeEmployeeId]
    ),
    runner.query(
      `SELECT id FROM public.employee_roster
        WHERE company_id = $1 AND lower(btrim(id)) = $2
          AND ($3::text IS NULL OR id <> $3::text)
        LIMIT 1`,
      [companyId, lower, excludeEmployeeId]
    ),
  ]);
  if (detDup.rows.length > 0 || rosterDup.rows.length > 0) {
    return {
      duplicate: true,
      message: `Employee ID "${clean}" is already assigned to another employee. Please choose a unique Employee ID.`,
    };
  }
  return { duplicate: false };
}

function normalizeClassificationPayload(input = {}) {
  const hasResidency = Object.prototype.hasOwnProperty.call(input, 'residency_status');
  const hasWorkPass = Object.prototype.hasOwnProperty.call(input, 'work_pass_type');
  const hasFwl =
    Object.prototype.hasOwnProperty.call(input, 'fwl_applicability') ||
    Object.prototype.hasOwnProperty.call(input, 'fwl_rate_value');

  if (!hasResidency && !hasWorkPass && !hasFwl) return { ok: true, fields: {} };

  const fields = {};
  let canonical = '';
  if (hasResidency) {
    const raw = String(input.residency_status || '').trim();
    if (!raw) {
      fields.residency_status = null;
    } else {
      canonical = normalizeResidency(raw);
      if (!canonical || !RESIDENCY_OPTIONS.includes(canonical)) {
        return {
          ok: false,
          message: `Invalid residential status "${raw}". Choose Singapore Citizen, Singapore PR, or Foreign Employee.`,
        };
      }
      fields.residency_status = canonical;
      const legacyPass = extractLegacyWorkPass(raw);
      if (canonical === 'Foreign Employee' && legacyPass && !String(input.work_pass_type || '').trim()) {
        fields.work_pass_type = legacyPass;
      }
    }
  }

  if (canonical === 'Singapore Citizen') {
    fields.work_pass_type = null;
    fields.pr_effective_date = null;
    fields.cpf_eligibility = 'Eligible';
    fields.cpf_contribution_config = 'FULL';
    fields.fwl_applicability = 'No';
    fields.fwl_rate_value = null;
    return { ok: true, fields };
  }

  if (canonical === 'Singapore PR') {
    fields.work_pass_type = null;
    fields.cpf_eligibility = 'Eligible';
    if (!fields.cpf_contribution_config && Object.prototype.hasOwnProperty.call(input, 'cpf_contribution_config')) {
      const cfg = String(input.cpf_contribution_config || '').trim().toUpperCase();
      fields.cpf_contribution_config = ['FULL', 'GRADUATED'].includes(cfg) ? cfg : 'FULL';
    }
    fields.fwl_applicability = 'No';
    fields.fwl_rate_value = null;
    return { ok: true, fields };
  }

  if (canonical === 'Foreign Employee') {
    fields.pr_effective_date = null;
    fields.cpf_eligibility = 'Not Applicable';
    fields.cpf_contribution_config = null;
    const rawPass = String(fields.work_pass_type ?? input.work_pass_type ?? '').trim();
    if (rawPass && !WORK_PASS_TYPES.includes(rawPass)) {
      return { ok: false, message: `Invalid work pass type "${rawPass}".` };
    }
    fields.work_pass_type = rawPass || null;
  } else if (hasWorkPass) {
    const rawPass = String(input.work_pass_type || '').trim();
    if (rawPass && !WORK_PASS_TYPES.includes(rawPass)) {
      return { ok: false, message: `Invalid work pass type "${rawPass}".` };
    }
    fields.work_pass_type = rawPass || null;
  }

  if (hasFwl || canonical === 'Foreign Employee') {
    const fwlRaw = String(input.fwl_applicability ?? '').trim();
    const isLiable = fwlRaw === 'Yes' || fwlRaw.toLowerCase() === 'true';
    if (fwlRaw !== '') fields.fwl_applicability = isLiable ? 'Yes' : 'No';
    if (isLiable) {
      const rawAmt = String(input.fwl_rate_value ?? '').replace(/,/g, '').trim();
      if (rawAmt !== '') {
        const num = Number(rawAmt);
        if (!Number.isFinite(num) || num < 0) {
          return { ok: false, message: 'Foreign Worker Levy amount must be a valid non-negative number (SGD).' };
        }
        fields.fwl_rate_value = num.toFixed(2);
      } else {
        fields.fwl_rate_value = null;
      }
      fields.fwl_period = input.fwl_period || 'Monthly';
    } else if (fwlRaw !== '') {
      fields.fwl_rate_value = null;
    }
  }

  return { ok: true, fields };
}

export const employeesRouter = Router();
employeesRouter.use(requireAuth, requireMfa, requireCompany);

async function getAdminEmployeeRow(companyId, companyName) {
  const res = await query(
    `SELECT u.id AS user_id, u.email, p.full_name, p.first_name, p.last_name,
            p.designation, p.mobile, p.nationality, p.gender,
            p.date_of_birth::text AS date_of_birth, p.avatar_url,
            cm.created_at
       FROM public.company_memberships cm
       JOIN auth.users u ON u.id = cm.user_id
       LEFT JOIN public.profiles p ON p.id = u.id
      WHERE cm.company_id = $1 AND lower(cm.role) IN ('owner', 'admin', 'administrator')
      ORDER BY cm.created_at ASC
      LIMIT 1`,
    [companyId]
  );
  if (res.rows.length === 0) return null;
  const r = res.rows[0];
  return {
    id: 'EMP-001',
    userId: r.user_id,
    name: r.full_name || r.email?.split('@')[0] || 'Administrator',
    firstName: r.first_name || '',
    lastName: r.last_name || '',
    email: r.email || '',
    role: r.designation ? String(r.designation).trim() : 'Administrator',
    appRole: 'Administrator',
    department: 'Executive',
    manager: '',
    phone: r.mobile || '',
    site: 'Headquarters',
    address: '',
    joinedDate: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : '',
    nationality: r.nationality || '',
    gender: r.gender || '',
    dateOfBirth: r.date_of_birth ? String(r.date_of_birth).slice(0, 10) : '',
    status: 'Active',
    avatar: r.avatar_url || null,
    companyName: companyName || '',
    isAdminRow: true,
  };
}

function mapRosterRow(r) {
  const dob =
    r.date_of_birth instanceof Date
      ? `${r.date_of_birth.getFullYear()}-${String(r.date_of_birth.getMonth() + 1).padStart(2, '0')}-${String(r.date_of_birth.getDate()).padStart(2, '0')}`
      : r.date_of_birth
      ? String(r.date_of_birth).slice(0, 10)
      : '';
  return {
    id: r.id,
    name: r.name,
    firstName: r.first_name || '',
    lastName: r.last_name || '',
    email: r.email || '',
    department: r.department || 'Unassigned',
    role: r.role || '',
    appRole: r.app_role || 'Employee',
    manager: r.manager || '',
    phone: r.phone || '',
    site: r.site || '',
    address: r.address || '',
    joinedDate: r.joined_date ? String(r.joined_date).slice(0, 10) : '',
    nationality: r.nationality || '',
    gender: r.gender || '',
    dateOfBirth: dob,
    status: r.status || 'Active',
    avatar: r.avatar || null,
    isPublic: Boolean(r.is_public),
    companyName: r.company_name || '',
    updatedAt: r.updated_at,
    isAdminRow: false,
  };
}

employeesRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const [adminRow, rosterRes, loginsRes, sitesRes, membersRes, empNumbersRes] = await Promise.all([
      getAdminEmployeeRow(companyId, req.company.companyName),
      query('SELECT * FROM public.employee_roster WHERE company_id = $1 ORDER BY position ASC, created_at ASC', [
        companyId,
      ]).catch(() =>
        query('SELECT * FROM public.employee_roster WHERE company_id = $1 ORDER BY position ASC, id ASC', [
          companyId,
        ])
      ),
      query('SELECT employee_id, login_role, blocked FROM public.employee_logins WHERE company_id = $1', [
        companyId,
      ]).catch(() => ({ rows: [] })),
      query(
        `SELECT s.id, l.name, s.attendance_mode AS mode, s.radius_m AS "radiusM",
                l.latitude, l.longitude
           FROM public.attendance_sites s
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE s.company_id = $1
          ORDER BY l.is_hq DESC, l.name ASC`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT m.employee_id, s.id AS site_id, l.name AS site_name,
                s.attendance_mode AS mode, s.radius_m AS "radiusM"
           FROM public.attendance_site_members m
           JOIN public.attendance_sites s ON s.id = m.site_id
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE m.company_id = $1
          ORDER BY l.is_hq DESC, l.name ASC`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query(
        'SELECT employee_id, employee_number, preferred_name FROM public.employee_details WHERE company_id = $1',
        [companyId]
      ).catch(() => ({ rows: [] })),
    ]);

    const loginMap = new Map(loginsRes.rows.map((l) => [l.employee_id, l]));
    const detailMetaMap = new Map(empNumbersRes.rows.map((d) => [d.employee_id, d]));
    const siteMap = new Map();
    for (const row of membersRes.rows) {
      if (!siteMap.has(row.employee_id)) siteMap.set(row.employee_id, []);
      siteMap.get(row.employee_id).push({
        id: row.site_id,
        name: row.site_name,
        mode: row.mode || 'GPS',
        radiusM: Number(row.radiusM || 25),
      });
    }

    const attachSites = (emp) => {
      const assignedSites = siteMap.get(emp.id) || [];
      const meta = detailMetaMap.get(emp.id);
      return {
        ...emp,
        employeeNumber: meta?.employee_number || emp.id,
        preferredName: meta?.preferred_name || '',
        assignedSites,
        assignedSiteIds: assignedSites.map((s) => s.id),
      };
    };

    const list = [];
    if (adminRow) {
      list.push(attachSites({ ...adminRow, hasLogin: true, loginBlocked: false, loginRole: 'Super Admin' }));
    }
    for (const r of rosterRes.rows) {
      const login = loginMap.get(r.id);
      list.push(
        attachSites({
          ...mapRosterRow(r),
          hasLogin: Boolean(login),
          loginBlocked: Boolean(login?.blocked),
          loginRole: login?.login_role || null,
        })
      );
    }
    res.json({
      success: true,
      employees: list,
      sites: sitesRes.rows,
      isAdmin: req.company.isAdmin,
      isSuperAdmin: Boolean(req.company.isSuperAdmin),
    });
  })
);

employeesRouter.put(
  '/:employeeId/sites',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const empId = req.params.employeeId;
    const rawIds = Array.isArray(req.body?.siteIds) ? req.body.siteIds : [];
    const uniqueIds = [...new Set(rawIds.map((id) => String(id)).filter(Boolean))];

    // Verify all requested siteIds belong to this company
    let validSites = [];
    if (uniqueIds.length > 0) {
      const siteCheck = await query(
        `SELECT s.id, l.name
           FROM public.attendance_sites s
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE s.company_id = $1 AND s.id = ANY($2::uuid[])`,
        [companyId, uniqueIds]
      ).catch(() =>
        query(
          `SELECT s.id, l.name
             FROM public.attendance_sites s
             JOIN public.company_locations l ON l.id = s.location_id
            WHERE s.company_id = $1 AND s.id::text = ANY($2::text[])`,
          [companyId, uniqueIds]
        )
      );
      validSites = siteCheck.rows;
    }

    await withTransaction(async (client) => {
      await client.query(
        'DELETE FROM public.attendance_site_members WHERE company_id = $1 AND employee_id = $2',
        [companyId, empId]
      );
      for (const s of validSites) {
        await client.query(
          `INSERT INTO public.attendance_site_members (site_id, company_id, employee_id, assigned_by)
           VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
          [s.id, companyId, empId, req.auth.userId]
        );
      }
      if (empId !== 'EMP-001') {
        const primarySiteLabel = validSites.map((s) => s.name).join(', ') || '';
        await client.query(
          'UPDATE public.employee_roster SET site = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3',
          [primarySiteLabel, companyId, empId]
        );
      }
    });

    res.json({ success: true, assignedSites: validSites });
  })
);

employeesRouter.get(
  '/next-id',
  asyncHandler(async (req, res) => {
    const { nextId } = await computeNextEmployeeId({ query }, req.company.companyId);
    res.json({ success: true, nextId });
  })
);

employeesRouter.get(
  '/count',
  asyncHandler(async (req, res) => {
    const cnt = await query('SELECT COUNT(*)::int AS cnt FROM public.employee_roster WHERE company_id = $1', [
      req.company.companyId,
    ]);
    res.json({ success: true, count: (cnt.rows[0]?.cnt || 0) + 1 });
  })
);

employeesRouter.post(
  '/',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = req.body || {};
    const name = String(body.name || `${body.firstName || ''} ${body.lastName || ''}`).trim();
    const email = String(body.email || '').trim().toLowerCase();
    if (!name) return res.json({ success: false, message: 'Employee name is required.' });
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.json({ success: false, message: 'A valid work email is required.' });
    }

    const empNumCheck = validateEmployeeNumber(body.employeeNumber ?? body.employee_number ?? '');
    if (!empNumCheck.valid) {
      return res.status(400).json({ success: false, code: 'INVALID_EMPLOYEE_ID', message: empNumCheck.message });
    }

    const companyId = req.company.companyId;
    const dup = await query(
      'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = $2 LIMIT 1',
      [companyId, email]
    );
    if (dup.rows.length > 0) {
      return res.json({ success: false, message: 'An employee with this email already exists.' });
    }

    // Optional classification validation on onboard
    const classResult = normalizeClassificationPayload({
      ...(body.residencyStatus !== undefined || body.residency_status !== undefined
        ? { residency_status: body.residencyStatus ?? body.residency_status }
        : {}),
      ...(body.workPassType !== undefined || body.work_pass_type !== undefined
        ? { work_pass_type: body.workPassType ?? body.work_pass_type }
        : {}),
      ...(body.cpfContributionConfig !== undefined || body.cpf_contribution_config !== undefined
        ? { cpf_contribution_config: body.cpfContributionConfig ?? body.cpf_contribution_config }
        : {}),
      ...(body.fwlApplicability !== undefined || body.fwl_applicability !== undefined
        ? { fwl_applicability: body.fwlApplicability ?? body.fwl_applicability }
        : {}),
      ...(body.fwlRateValue !== undefined || body.fwl_rate_value !== undefined
        ? { fwl_rate_value: body.fwlRateValue ?? body.fwl_rate_value }
        : {}),
    });
    if (!classResult.ok) {
      return res.status(400).json({ success: false, message: classResult.message });
    }

    let created;
    try {
      created = await withTransaction(async (client) => {
        const { nextId, nextPosition } = await computeNextEmployeeId(client, companyId);
        const requestedEmpNum = empNumCheck.value || nextId;
        const dupId = await checkDuplicateEmployeeNumber(client, companyId, requestedEmpNum, null);
        if (dupId.duplicate) {
          const err = new Error(dupId.message);
          err.statusCode = 409;
          err.code = 'DUPLICATE_EMPLOYEE_ID';
          throw err;
        }

        const ins = await client.query(
          `INSERT INTO public.employee_roster
            (company_id, id, position, name, first_name, last_name, email, department, role, app_role,
             manager, phone, site, address, joined_date, nationality, gender, date_of_birth, status, avatar,
             company_name, legal_entity_name, industry, company_size, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'Employee',$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,NOW())
           RETURNING *`,
          [
            companyId,
            nextId,
            nextPosition,
            name,
            body.firstName || name.split(' ')[0] || '',
            body.lastName || name.split(' ').slice(1).join(' ') || '',
            email,
            body.department || 'Unassigned',
            body.role || 'Employee',
            body.manager || '',
            body.phone || '',
            body.site || 'Headquarters',
            body.address || '',
            body.joinedDate || new Date().toISOString().slice(0, 10),
            body.nationality || '',
            body.gender || '',
            body.dateOfBirth || '',
            body.status || 'Active',
            body.avatar || null,
            req.company.companyName || '',
            req.company.legalCompanyName || '',
            req.company.sector || '',
            req.company.employeeCount || '',
          ]
        );

        const cf = classResult.fields || {};
        await client.query(
          `INSERT INTO public.employee_details
            (company_id, employee_id, employee_number, legal_name, preferred_name, first_name, last_name,
             work_email, main_department, designation, personal_mobile_number, joined_date, status,
             residency_status, pr_effective_date, work_pass_type, cpf_eligibility, cpf_contribution_config,
             fwl_applicability, fwl_rate_value, fwl_period, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,NOW())
           ON CONFLICT (company_id, employee_id) DO UPDATE SET
             employee_number = EXCLUDED.employee_number,
             updated_at = NOW()`,
          [
            companyId,
            nextId,
            requestedEmpNum,
            String(body.legalName || body.legal_name || '').trim() || null,
            String(body.preferredName || body.preferred_name || '').trim() || null,
            body.firstName || name.split(' ')[0] || '',
            body.lastName || name.split(' ').slice(1).join(' ') || '',
            email,
            body.department || 'Unassigned',
            body.role || 'Employee',
            body.phone || '',
            body.joinedDate || new Date().toISOString().slice(0, 10),
            body.status || 'Active',
            cf.residency_status || null,
            body.prEffectiveDate || body.pr_effective_date || cf.pr_effective_date || null,
            cf.work_pass_type || null,
            cf.cpf_eligibility || null,
            cf.cpf_contribution_config || null,
            cf.fwl_applicability || null,
            cf.fwl_rate_value || null,
            cf.fwl_period || null,
          ]
        );
        // Default salary_currency to SGD for all newly onboarded employees (FR-08)
        await client.query(
          `UPDATE public.employee_details
              SET salary_currency = COALESCE(NULLIF(btrim(salary_currency), ''), 'SGD')
            WHERE company_id = $1 AND employee_id = $2`,
          [companyId, nextId]
        );

        return { row: ins.rows[0], employeeNumber: requestedEmpNum };
      });
    } catch (err) {
      if (err?.code === 'DUPLICATE_EMPLOYEE_ID' || err?.code === '23505') {
        const msg =
          err.code === 'DUPLICATE_EMPLOYEE_ID'
            ? err.message
            : 'That Employee ID is already assigned to another employee. Please choose a unique Employee ID.';
        return res.status(409).json({ success: false, code: 'DUPLICATE_EMPLOYEE_ID', message: msg });
      }
      throw err;
    }

    res.json({
      success: true,
      employee: {
        ...mapRosterRow(created.row),
        employeeNumber: created.employeeNumber,
      },
    });
  })
);

employeesRouter.put(
  '/:employeeId/status',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (req.params.employeeId === 'EMP-001') {
      return res.json({ success: false, message: 'Administrator status cannot be modified here.' });
    }
    const status = String(req.body?.status || '').trim();
    const upd = await query(
      'UPDATE public.employee_roster SET status = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3 RETURNING *',
      [status, req.company.companyId, req.params.employeeId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Employee not found.' });
    res.json({ success: true, employee: mapRosterRow(upd.rows[0]) });
  })
);

employeesRouter.delete(
  '/:employeeId',
  requireSuperAdmin,
  asyncHandler(async (req, res) => {
    if (req.params.employeeId === 'EMP-001') {
      return res.json({ success: false, message: 'Administrator cannot be deleted.' });
    }
    const del = await query(
      'DELETE FROM public.employee_roster WHERE company_id = $1 AND id = $2 RETURNING id',
      [req.company.companyId, req.params.employeeId]
    );
    if (del.rows.length === 0) return res.json({ success: false, message: 'Employee not found.' });
    res.json({ success: true });
  })
);

employeesRouter.post(
  '/transfer',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const ids = Array.isArray(req.body?.employeeIds) ? req.body.employeeIds : [];
    const targetDept = String(req.body?.targetDepartment || req.body?.department || '').trim();
    if (!ids.length || !targetDept) {
      return res.json({ success: false, message: 'Select employees and a target department.' });
    }
    await query(
      'UPDATE public.employee_roster SET department = $1, updated_at = NOW() WHERE company_id = $2 AND id = ANY($3::text[])',
      [targetDept, req.company.companyId, ids]
    );
    res.json({ success: true });
  })
);

employeesRouter.get(
  '/:employeeId/edit',
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const companyId = req.company.companyId;
    const [rosterRes, detailsRes] = await Promise.all([
      query('SELECT * FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1', [companyId, empId]),
      query('SELECT * FROM public.employee_details WHERE company_id = $1 AND employee_id = $2 LIMIT 1', [companyId, empId]),
    ]);

    let employee = null;
    if (empId === 'EMP-001') {
      employee = await getAdminEmployeeRow(companyId, req.company.companyName);
    } else if (rosterRes.rows.length > 0) {
      employee = mapRosterRow(rosterRes.rows[0]);
    }
    if (!employee) return res.json({ success: false, message: 'Employee not found.' });

    const rawDetails = detailsRes.rows[0] || {};
    if (rawDetails.date_of_birth) {
      rawDetails.date_of_birth =
        rawDetails.date_of_birth instanceof Date
          ? `${rawDetails.date_of_birth.getFullYear()}-${String(rawDetails.date_of_birth.getMonth() + 1).padStart(2, '0')}-${String(rawDetails.date_of_birth.getDate()).padStart(2, '0')}`
          : String(rawDetails.date_of_birth).slice(0, 10);
    }
    if (rawDetails.joined_date) {
      rawDetails.joined_date =
        rawDetails.joined_date instanceof Date
          ? `${rawDetails.joined_date.getFullYear()}-${String(rawDetails.joined_date.getMonth() + 1).padStart(2, '0')}-${String(rawDetails.joined_date.getDate()).padStart(2, '0')}`
          : String(rawDetails.joined_date).slice(0, 10);
    }

    const statutoryDecision = evaluateResidencyDecision({
      residency_status: rawDetails.residency_status,
      date_of_birth: rawDetails.date_of_birth || employee.dateOfBirth,
      pr_effective_date: rawDetails.pr_effective_date,
      work_pass_type: rawDetails.work_pass_type || extractLegacyWorkPass(rawDetails.residency_status),
      cpf_arrangement: rawDetails.cpf_contribution_config,
      levy_liable: rawDetails.fwl_applicability === 'Yes',
      levy_amount_sgd: rawDetails.fwl_rate_value,
    });

    res.json({
      success: true,
      employee,
      details: rawDetails,
      statutoryDecision,
    });
  })
);

employeesRouter.put(
  '/:employeeId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const companyId = req.company.companyId;
    const data = req.body || {};

    // Update basic roster columns when applicable
    if (empId !== 'EMP-001') {
      const fullName =
        data.display_name ||
        `${data.first_name || ''} ${data.last_name || ''}`.trim() ||
        data.name;
      await query(
        `UPDATE public.employee_roster
            SET name = COALESCE($1, name),
                first_name = COALESCE($2, first_name),
                last_name = COALESCE($3, last_name),
                email = COALESCE($4, email),
                department = COALESCE($5, department),
                role = COALESCE($6, role),
                manager = COALESCE($7, manager),
                phone = COALESCE($8, phone),
                site = COALESCE($9, site),
                status = COALESCE($10, status),
                nationality = COALESCE($11, nationality),
                gender = COALESCE($12, gender),
                date_of_birth = COALESCE($13, date_of_birth),
                avatar = COALESCE($14, avatar),
                updated_at = NOW()
          WHERE company_id = $15 AND id = $16`,
        [
          fullName || null,
          data.first_name || data.firstName || null,
          data.last_name || data.lastName || null,
          data.work_email || data.email || null,
          data.main_department || data.department || null,
          data.designation || data.job_title || data.role || null,
          data.reporting_manager || data.manager || null,
          data.personal_mobile_number || data.phone || null,
          data.work_location || data.site || null,
          data.status || null,
          data.nationality || null,
          data.gender || null,
          data.date_of_birth || data.dateOfBirth || null,
          data.avatar || null,
          companyId,
          empId,
        ]
      );
    }

    // Upsert only columns that actually exist in employee_details
    const colRes = await query(
      `SELECT column_name FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'employee_details'`
    );
    const validCols = new Set(colRes.rows.map((r) => r.column_name));
    validCols.delete('company_id');
    validCols.delete('employee_id');
    validCols.delete('updated_at');

    const rawDetailsInput = data.details && typeof data.details === 'object' ? { ...data.details } : { ...data };

    // Validate Employee ID (employee_number) format & uniqueness before saving
    if (Object.prototype.hasOwnProperty.call(rawDetailsInput, 'employee_number')) {
      const empNumCheck = validateEmployeeNumber(rawDetailsInput.employee_number);
      if (!empNumCheck.valid) {
        return res.status(400).json({ success: false, code: 'INVALID_EMPLOYEE_ID', message: empNumCheck.message });
      }
      if (empNumCheck.value) {
        const dupId = await checkDuplicateEmployeeNumber({ query }, companyId, empNumCheck.value, empId);
        if (dupId.duplicate) {
          return res.status(409).json({ success: false, code: 'DUPLICATE_EMPLOYEE_ID', message: dupId.message });
        }
        rawDetailsInput.employee_number = empNumCheck.value;
      } else {
        rawDetailsInput.employee_number = null;
      }
    }

    // Normalize residency/pass/CPF/levy classification fields (NO hardcoded statutory rates)
    const classResult = normalizeClassificationPayload(rawDetailsInput);
    if (!classResult.ok) {
      return res.status(400).json({ success: false, message: classResult.message });
    }
    const detailsInput = { ...rawDetailsInput, ...classResult.fields };
    // FR-08: Default empty/unspecified salary_currency to SGD on save without altering existing rows
    if (
      Object.prototype.hasOwnProperty.call(detailsInput, 'basic_salary') &&
      !String(detailsInput.salary_currency || '').trim()
    ) {
      detailsInput.salary_currency = 'SGD';
    }

    const cols = [];
    const vals = [companyId, empId];
    for (const [k, v] of Object.entries(detailsInput)) {
      if (validCols.has(k) && (typeof v !== 'object' || v === null)) {
        cols.push(k);
        vals.push(v === '' ? null : v);
      }
    }

    if (cols.length > 0) {
      const insertCols = ['company_id', 'employee_id', ...cols].join(', ');
      const placeholders = vals.map((_, i) => `$${i + 1}`).join(', ');
      const updates = cols.map((c) => `${c} = EXCLUDED.${c}`).join(', ');
      try {
        await query(
          `INSERT INTO public.employee_details (${insertCols}, updated_at)
           VALUES (${placeholders}, NOW())
           ON CONFLICT (company_id, employee_id) DO UPDATE SET ${updates}, updated_at = NOW()`,
          vals
        );
      } catch (err) {
        if (err?.code === '23505' && String(err?.constraint || '').includes('emp_number')) {
          return res.status(409).json({
            success: false,
            code: 'DUPLICATE_EMPLOYEE_ID',
            message: `Employee ID "${detailsInput.employee_number}" is already assigned to another employee.`,
          });
        }
        throw err;
      }
    }

    // Keep EMP-001 synced with owner's public.profiles so Settings -> Personal Info never drifts
    if (empId === 'EMP-001') {
      const ownerRes = await query(
        `SELECT user_id FROM public.company_memberships
          WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator')
          ORDER BY created_at ASC LIMIT 1`,
        [companyId]
      );
      const ownerUserId = ownerRes.rows[0]?.user_id;
      if (ownerUserId) {
        const cleanVal = (v) => (v !== undefined && v !== null && String(v).trim() !== '' && String(v).trim() !== '—' ? String(v).trim() : null);
        const fullName = cleanVal(detailsInput.full_name || data.display_name || data.name);
        const [fn, ...lnParts] = fullName ? fullName.split(/\s+/) : [];
        const lastName = lnParts.length ? lnParts.join(' ') : null;
        const dobRaw = cleanVal(detailsInput.date_of_birth || data.date_of_birth);
        const dob = dobRaw && /^\d{4}-\d{2}-\d{2}$/.test(dobRaw.slice(0, 10)) ? dobRaw.slice(0, 10) : null;
        await query(
          `UPDATE public.profiles
              SET full_name = COALESCE($1, full_name),
                  first_name = COALESCE($2, first_name),
                  last_name = COALESCE($3, last_name),
                  designation = COALESCE($4, designation),
                  mobile = COALESCE($5, mobile),
                  nationality = COALESCE($6, nationality),
                  gender = COALESCE($7, gender),
                  date_of_birth = COALESCE($8::date, date_of_birth),
                  avatar_url = COALESCE($9, avatar_url),
                  updated_at = NOW()
            WHERE id = $10`,
          [
            fullName,
            fn || null,
            lastName,
            cleanVal(detailsInput.designation || detailsInput.job_title || data.role),
            cleanVal(detailsInput.personal_mobile_number || data.phone),
            cleanVal(detailsInput.nationality || data.nationality),
            cleanVal(detailsInput.gender || data.gender),
            dob,
            cleanVal(detailsInput.avatar || data.avatar),
            ownerUserId,
          ]
        ).catch((err) => console.warn('[EMP-001 PROFILE SYNC]', err.message));
      }
    }

    res.json({ success: true, message: 'Employee profile saved.' });
  })
);

function computeTotalExperienceYears(rows, asOfDate = new Date()) {
  const intervals = [];
  for (const r of rows) {
    if (!r.start_date) continue;
    const start = new Date(`${String(r.start_date).slice(0, 10)}T00:00:00Z`).getTime();
    const endRaw = r.is_ongoing || !r.end_date
      ? asOfDate.toISOString().slice(0, 10)
      : String(r.end_date).slice(0, 10);
    const end = new Date(`${endRaw}T00:00:00Z`).getTime();
    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) continue;
    intervals.push([start, end]);
  }
  if (intervals.length === 0) return 0;
  intervals.sort((a, b) => a[0] - b[0]);
  const merged = [intervals[0]];
  for (let i = 1; i < intervals.length; i += 1) {
    const [s, e] = intervals[i];
    const last = merged[merged.length - 1];
    if (s <= last[1]) {
      last[1] = Math.max(last[1], e);
    } else {
      merged.push([s, e]);
    }
  }
  const totalDays = merged.reduce((sum, [s, e]) => sum + Math.round((e - s) / 86400000), 0);
  return Math.round((totalDays / 365.25) * 10) / 10;
}

function mapHistoryRow(r) {
  return {
    id: r.id,
    employeeId: r.employee_id,
    employerName: r.employer_name,
    designation: r.designation,
    industry: r.industry || '',
    country: r.country,
    startDate: r.start_date ? String(r.start_date).slice(0, 10) : '',
    endDate: r.end_date ? String(r.end_date).slice(0, 10) : '',
    isOngoing: Boolean(r.is_ongoing),
    responsibilities: r.responsibilities || '',
    reasonForLeaving: r.reason_for_leaving || '',
    certificateFileId: r.certificate_file_id || '',
    certificateFileName: r.certificate_file_name || '',
    updatedAt: r.updated_at,
  };
}

employeesRouter.get(
  '/:employeeId/employment-history',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const empId = req.params.employeeId;
    const result = await query(
      `SELECT id, employee_id, employer_name, designation, industry, country,
              start_date::text AS start_date, end_date::text AS end_date,
              is_ongoing, responsibilities, reason_for_leaving,
              certificate_file_id, certificate_file_name, updated_at
         FROM public.employee_employment_history
        WHERE company_id = $1 AND employee_id = $2
        ORDER BY is_ongoing DESC, start_date DESC`,
      [companyId, empId]
    );
    const entries = result.rows.map(mapHistoryRow);
    const totalExperienceYears = computeTotalExperienceYears(result.rows);
    res.json({ success: true, entries, totalExperienceYears });
  })
);

employeesRouter.post(
  '/:employeeId/employment-history',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const empId = req.params.employeeId;
    const body = req.body || {};
    const employerName = String(body.employerName || body.employer_name || '').trim();
    const designation = String(body.designation || '').trim();
    const country = String(body.country || '').trim();
    const startDate = String(body.startDate || body.start_date || '').trim().slice(0, 10);
    const isOngoing = Boolean(body.isOngoing ?? body.is_ongoing);
    const endDate = isOngoing ? null : (String(body.endDate || body.end_date || '').trim().slice(0, 10) || null);

    if (!employerName || !designation || !country || !/^\d{4}-\d{2}-\d{2}$/.test(startDate)) {
      return res.status(400).json({
        success: false,
        message: 'Employer name, designation, country, and start date are required.',
      });
    }
    if (endDate && (!/^\d{4}-\d{2}-\d{2}$/.test(endDate) || endDate < startDate)) {
      return res.status(400).json({
        success: false,
        message: 'End date must be on or after the start date.',
      });
    }

    const ins = await query(
      `INSERT INTO public.employee_employment_history
        (company_id, employee_id, employer_name, designation, industry, country,
         start_date, end_date, is_ongoing, responsibilities, reason_for_leaving,
         certificate_file_id, certificate_file_name, created_by, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7::date,$8::date,$9,$10,$11,$12,$13,$14,NOW())
       RETURNING id, employee_id, employer_name, designation, industry, country,
                 start_date::text AS start_date, end_date::text AS end_date,
                 is_ongoing, responsibilities, reason_for_leaving,
                 certificate_file_id, certificate_file_name, updated_at`,
      [
        companyId,
        empId,
        employerName,
        designation,
        String(body.industry || '').trim() || null,
        country,
        startDate,
        endDate,
        isOngoing,
        String(body.responsibilities || '').trim() || null,
        String(body.reasonForLeaving || body.reason_for_leaving || '').trim() || null,
        String(body.certificateFileId || body.certificate_file_id || '').trim() || null,
        String(body.certificateFileName || body.certificate_file_name || '').trim() || null,
        req.auth.userId,
      ]
    );
    const allRes = await query(
      `SELECT start_date::text AS start_date, end_date::text AS end_date, is_ongoing
         FROM public.employee_employment_history WHERE company_id = $1 AND employee_id = $2`,
      [companyId, empId]
    );
    const totalExperienceYears = computeTotalExperienceYears(allRes.rows);
    res.json({ success: true, entry: mapHistoryRow(ins.rows[0]), totalExperienceYears });
  })
);

employeesRouter.put(
  '/:employeeId/employment-history/:entryId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const { employeeId: empId, entryId } = req.params;
    const body = req.body || {};
    const employerName = String(body.employerName || body.employer_name || '').trim();
    const designation = String(body.designation || '').trim();
    const country = String(body.country || '').trim();
    const startDate = String(body.startDate || body.start_date || '').trim().slice(0, 10);
    const isOngoing = Boolean(body.isOngoing ?? body.is_ongoing);
    const endDate = isOngoing ? null : (String(body.endDate || body.end_date || '').trim().slice(0, 10) || null);

    if (!employerName || !designation || !country || !/^\d{4}-\d{2}-\d{2}$/.test(startDate)) {
      return res.status(400).json({
        success: false,
        message: 'Employer name, designation, country, and start date are required.',
      });
    }
    if (endDate && (!/^\d{4}-\d{2}-\d{2}$/.test(endDate) || endDate < startDate)) {
      return res.status(400).json({
        success: false,
        message: 'End date must be on or after the start date.',
      });
    }

    const upd = await query(
      `UPDATE public.employee_employment_history
          SET employer_name = $1, designation = $2, industry = $3, country = $4,
              start_date = $5::date, end_date = $6::date, is_ongoing = $7,
              responsibilities = $8, reason_for_leaving = $9,
              certificate_file_id = $10, certificate_file_name = $11, updated_at = NOW()
        WHERE id = $12 AND company_id = $13 AND employee_id = $14
        RETURNING id, employee_id, employer_name, designation, industry, country,
                  start_date::text AS start_date, end_date::text AS end_date,
                  is_ongoing, responsibilities, reason_for_leaving,
                  certificate_file_id, certificate_file_name, updated_at`,
      [
        employerName,
        designation,
        String(body.industry || '').trim() || null,
        country,
        startDate,
        endDate,
        isOngoing,
        String(body.responsibilities || '').trim() || null,
        String(body.reasonForLeaving || body.reason_for_leaving || '').trim() || null,
        String(body.certificateFileId || body.certificate_file_id || '').trim() || null,
        String(body.certificateFileName || body.certificate_file_name || '').trim() || null,
        entryId,
        companyId,
        empId,
      ]
    );
    if (upd.rows.length === 0) return res.status(404).json({ success: false, message: 'History record not found.' });
    const allRes = await query(
      `SELECT start_date::text AS start_date, end_date::text AS end_date, is_ongoing
         FROM public.employee_employment_history WHERE company_id = $1 AND employee_id = $2`,
      [companyId, empId]
    );
    const totalExperienceYears = computeTotalExperienceYears(allRes.rows);
    res.json({ success: true, entry: mapHistoryRow(upd.rows[0]), totalExperienceYears });
  })
);

employeesRouter.delete(
  '/:employeeId/employment-history/:entryId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const { employeeId: empId, entryId } = req.params;
    const del = await query(
      'DELETE FROM public.employee_employment_history WHERE id = $1 AND company_id = $2 AND employee_id = $3 RETURNING id',
      [entryId, companyId, empId]
    );
    if (del.rows.length === 0) return res.status(404).json({ success: false, message: 'History record not found.' });
    const allRes = await query(
      `SELECT start_date::text AS start_date, end_date::text AS end_date, is_ongoing
         FROM public.employee_employment_history WHERE company_id = $1 AND employee_id = $2`,
      [companyId, empId]
    );
    const totalExperienceYears = computeTotalExperienceYears(allRes.rows);
    res.json({ success: true, totalExperienceYears });
  })
);

employeesRouter.get(
  '/:employeeId/companies',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const companyId = req.company.companyId;
    const adminCompanies = await getUserCompanies(req.auth.userId);

    let empEmail = '';
    if (empId === 'EMP-001') {
      const adminRow = await getAdminEmployeeRow(companyId, req.company.companyName);
      empEmail = String(adminRow?.email || '').trim().toLowerCase();
    } else {
      const r = await query(
        'SELECT email FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1',
        [companyId, empId]
      );
      empEmail = String(r.rows[0]?.email || '').trim().toLowerCase();
    }

    let memberships = [];
    if (empEmail) {
      const user = await findUserByEmail(empEmail);
      if (user) {
        const memRes = await query(
          `SELECT cm.company_id AS id, c.name, c.sector, cm.role,
                  el.employee_id AS "employeeId", el.login_role AS "loginRole",
                  COALESCE(el.blocked, FALSE) AS blocked
             FROM public.company_memberships cm
             JOIN public.companies c ON c.id = cm.company_id
             LEFT JOIN public.employee_logins el
               ON el.company_id = cm.company_id AND el.user_id = cm.user_id
            WHERE cm.user_id = $1
            ORDER BY cm.created_at ASC`,
          [user.id]
        );
        memberships = memRes.rows;
      }
    }

    res.json({
      success: true,
      hasLoginAccount: memberships.length > 0 || Boolean(empEmail && (await findUserByEmail(empEmail))),
      email: empEmail,
      companies: adminCompanies,
      memberships,
    });
  })
);

employeesRouter.post(
  '/:employeeId/grant-company',
  requireSuperAdmin,
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const sourceCompanyId = req.company.companyId;
    const targetCompanyId = String(req.body?.targetCompanyId || '').trim();
    const rawRole = String(req.body?.role || 'Employee').trim();
    const loginRole = ['Super Admin', 'Admin', 'Employee'].includes(rawRole) ? rawRole : 'Employee';
    const membershipRole = loginRole === 'Employee' ? 'member' : 'administrator';

    if (!targetCompanyId) {
      return res.status(400).json({ success: false, message: 'Select a target company.' });
    }
    const targetAccess = await getActiveCompany(req.auth.userId, targetCompanyId);
    if (!targetAccess || String(targetAccess.companyId) !== targetCompanyId || !targetAccess.isSuperAdmin) {
      return res.status(403).json({
        success: false,
        message: 'You must be a Super Admin of the target company to grant access.',
      });
    }

    let emp = null;
    if (empId === 'EMP-001') {
      emp = await getAdminEmployeeRow(sourceCompanyId, req.company.companyName);
    } else {
      const rRes = await query(
        'SELECT * FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1',
        [sourceCompanyId, empId]
      );
      if (rRes.rows.length > 0) emp = mapRosterRow(rRes.rows[0]);
    }
    if (!emp || !emp.email) {
      return res.status(404).json({ success: false, message: 'Employee or work email not found.' });
    }

    const user = await findUserByEmail(String(emp.email).trim().toLowerCase());
    if (!user) {
      return res.status(400).json({
        success: false,
        message: 'Create a login account for this employee first before granting access to another company.',
      });
    }

    const granted = await withTransaction(async (client) => {
      const existingRoster = await client.query(
        'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = $2 LIMIT 1',
        [targetCompanyId, emp.email.toLowerCase()]
      );
      let targetEmpId = existingRoster.rows[0]?.id || null;
      if (!targetEmpId) {
        const { nextId, nextPosition } = await computeNextEmployeeId(client, targetCompanyId);
        targetEmpId = nextId;
        await client.query(
          `INSERT INTO public.employee_roster
            (company_id, id, position, name, first_name, last_name, email, department, role, app_role,
             phone, site, joined_date, nationality, gender, status, company_name, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'Employee',$10,'Headquarters',$11,$12,$13,'Active',$14,NOW())`,
          [
            targetCompanyId,
            targetEmpId,
            nextPosition,
            emp.name,
            emp.firstName || emp.name.split(' ')[0] || '',
            emp.lastName || emp.name.split(' ').slice(1).join(' ') || '',
            emp.email.toLowerCase(),
            emp.department || 'Unassigned',
            emp.role || 'Employee',
            emp.phone || '',
            emp.joinedDate || new Date().toISOString().slice(0, 10),
            emp.nationality || '',
            emp.gender || '',
            targetAccess.companyName || '',
          ]
        );
      }

      await client.query(
        `INSERT INTO public.company_memberships (id, company_id, user_id, role)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (company_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
        [crypto.randomUUID(), targetCompanyId, user.id, membershipRole]
      );
      await client.query(
        `INSERT INTO public.employee_logins
          (company_id, employee_id, user_id, login_role, blocked, must_change_password, activated_at, updated_at)
         VALUES ($1,$2,$3,$4,FALSE,FALSE,NOW(),NOW())
         ON CONFLICT (company_id, employee_id) DO UPDATE SET
           user_id = EXCLUDED.user_id, login_role = EXCLUDED.login_role,
           blocked = FALSE, deactivated_at = NULL, updated_at = NOW()`,
        [targetCompanyId, targetEmpId, user.id, loginRole]
      );
      return targetEmpId;
    });

    res.json({
      success: true,
      targetCompanyId,
      targetCompanyName: targetAccess.companyName,
      targetEmployeeId: granted,
      loginRole,
      message: `${emp.name} can now access ${targetAccess.companyName} as ${loginRole}.`,
    });
  })
);

employeesRouter.delete(
  '/:employeeId/revoke-company/:targetCompanyId',
  requireSuperAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId: empId, targetCompanyId } = req.params;
    const sourceCompanyId = req.company.companyId;
    const targetAccess = await getActiveCompany(req.auth.userId, targetCompanyId);
    if (!targetAccess || String(targetAccess.companyId) !== targetCompanyId || !targetAccess.isSuperAdmin) {
      return res.status(403).json({
        success: false,
        message: 'You must be a Super Admin of the target company to revoke access.',
      });
    }

    let empEmail = '';
    if (empId === 'EMP-001') {
      const adminRow = await getAdminEmployeeRow(sourceCompanyId, req.company.companyName);
      empEmail = String(adminRow?.email || '').trim().toLowerCase();
    } else {
      const r = await query(
        'SELECT email FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1',
        [sourceCompanyId, empId]
      );
      empEmail = String(r.rows[0]?.email || '').trim().toLowerCase();
    }
    const user = empEmail ? await findUserByEmail(empEmail) : null;
    if (!user) {
      return res.status(404).json({ success: false, message: 'Login account not found.' });
    }
    const ownerRes = await query(
      `SELECT user_id FROM public.company_memberships
        WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator', 'super_admin')
        ORDER BY created_at ASC LIMIT 1`,
      [targetCompanyId]
    );
    if (
      String(ownerRes.rows[0]?.user_id || '') === String(user.id) ||
      (String(user.id) === String(req.auth.userId) && String(targetCompanyId) === String(sourceCompanyId))
    ) {
      return res.status(400).json({ success: false, message: 'Cannot revoke the primary owner from their company.' });
    }
    const memCount = await query(
      'SELECT COUNT(*)::int AS cnt FROM public.company_memberships WHERE user_id = $1',
      [user.id]
    );
    if ((memCount.rows[0]?.cnt || 0) <= 1) {
      return res.status(400).json({ success: false, message: 'Employee must belong to at least one company.' });
    }

    await withTransaction(async (client) => {
      await client.query(
        'DELETE FROM public.company_memberships WHERE company_id = $1 AND user_id = $2',
        [targetCompanyId, user.id]
      );
      await client.query(
        'UPDATE public.employee_logins SET blocked = TRUE, deactivated_at = NOW(), updated_at = NOW() WHERE company_id = $1 AND user_id = $2',
        [targetCompanyId, user.id]
      );
    });

    res.json({ success: true, message: `Access to ${targetAccess.companyName} revoked.` });
  })
);

employeesRouter.post(
  '/:employeeId/documents',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file uploaded.' });
    const field = sanitizeSegment(req.body?.field || 'document');
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `employees/${sanitizeSegment(req.company.companyId)}/${sanitizeSegment(req.params.employeeId)}/${field}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({
      success: true,
      document: {
        field,
        name: filename,
        originalName: req.file.originalname,
        size: req.file.size,
        url: `/api/v1/hrms/employees/${req.params.employeeId}/documents/${field}/${filename}`,
        storagePath: saved.path,
      },
    });
  })
);

employeesRouter.get(
  '/:employeeId/documents',
  asyncHandler(async (req, res) => {
    res.json({ success: true, documents: [] });
  })
);

employeesRouter.get(
  '/:employeeId/documents/:field/:name',
  asyncHandler(async (req, res) => {
    const rel = `employees/${sanitizeSegment(req.company.companyId)}/${sanitizeSegment(req.params.employeeId)}/${sanitizeSegment(req.params.field)}/${sanitizeSegment(req.params.name)}`;
    const data = await readStorageFile(rel);
    res.setHeader('Content-Type', contentTypeFromName(req.params.name));
    res.send(data);
  })
);
