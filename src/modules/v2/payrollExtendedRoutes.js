import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { attachAccessContext, requireHrAdmin, logAudit } from './rbac.js';
import { evaluateResidencyDecision, calculateFrsPayrollLine } from '../frs/statutoryRules.js';

// ============================================================================
// PAYROLL AUTOMATION, OVERRIDES & PARTIAL PAYMENTS (PDF p.12, p.13)
// ============================================================================
export const payrollRouter = Router();
payrollRouter.use(requireAuth, requireMfa, attachAccessContext);

// External supervisors NEVER have access to payroll/payslips (PDF p.7, p.12)
payrollRouter.use((req, res, next) => {
  if (req.access?.isExternalSupervisor) {
    return res.status(403).json({ success: false, message: 'External supervisors cannot access payroll data.' });
  }
  return next();
});

payrollRouter.get(
  '/runs',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const runs = await query(
      'SELECT * FROM public.payroll_runs WHERE company_id = $1 ORDER BY period_month DESC',
      [req.access.companyId]
    );
    res.json({ success: true, runs: runs.rows });
  })
);

payrollRouter.get(
  '/items',
  asyncHandler(async (req, res) => {
    const period = req.query.period ? String(req.query.period) : null;
    if (req.access.isAdmin) {
      const [rows, runRes] = await Promise.all([
        query(
          `SELECT p.*,
                  CASE
                    WHEN p.employee_id = 'EMP-001' THEN COALESCE(
                      (SELECT COALESCE(pr.full_name, split_part(u.email, '@', 1))
                         FROM public.company_memberships cm
                         JOIN auth.users u ON u.id = cm.user_id
                         LEFT JOIN public.profiles pr ON pr.id = u.id
                        WHERE cm.company_id = p.company_id AND lower(cm.role) IN ('owner', 'admin', 'administrator')
                        ORDER BY cm.created_at ASC LIMIT 1),
                      'Administrator'
                    )
                    ELSE r.name
                  END AS employee_name,
                  CASE WHEN p.employee_id = 'EMP-001' THEN 'Executive' ELSE r.department END AS department
             FROM public.payroll_items p
             LEFT JOIN public.employee_roster r ON r.company_id = p.company_id AND r.id = p.employee_id
            WHERE p.company_id = $1 AND ($2::text IS NULL OR p.period_month = $2)
            ORDER BY p.period_month DESC, p.employee_id ASC`,
          [req.access.companyId, period]
        ),
        period
          ? query(
              'SELECT * FROM public.payroll_runs WHERE company_id = $1 AND period_month = $2 LIMIT 1',
              [req.access.companyId, period]
            )
          : Promise.resolve({ rows: [] }),
      ]);
      return res.json({ success: true, items: rows.rows, run: runRes.rows[0] || null });
    }

    // Employee mobile view (PDF p.12, p.13):
    // Only own released payslips; partial payments hide full breakdown until fully paid
    const rows = await query(
      `SELECT id, period_month, payment_status, paid_amount, outstanding_balance,
              payslip_released, payslip_released_at, payslip_file_id,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN basic_salary ELSE NULL END AS basic_salary,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN normal_hours ELSE NULL END AS normal_hours,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN ot_hours ELSE NULL END AS ot_hours,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN ot_pay ELSE NULL END AS ot_pay,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN allowances ELSE NULL END AS allowances,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN reimbursements ELSE NULL END AS reimbursements,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN gross_earnings ELSE NULL END AS gross_earnings,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN unpaid_leave_days ELSE NULL END AS unpaid_leave_days,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN unpaid_leave_deduction ELSE NULL END AS unpaid_leave_deduction,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN employee_cpf ELSE NULL END AS employee_cpf,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN shg_deduction ELSE NULL END AS shg_deduction,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN employee_deductions ELSE NULL END AS employee_deductions,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN net_payable ELSE NULL END AS net_payable
         FROM public.payroll_items
        WHERE company_id = $1 AND employee_id = $2 AND (payslip_released = TRUE OR paid_amount > 0)
        ORDER BY period_month DESC`,
      [req.access.companyId, req.access.employeeId]
    );
    res.json({ success: true, items: rows.rows });
  })
);

// Calculate payroll run server-side from employee_details + approved timesheets + unpaid leave + claims
payrollRouter.post(
  '/runs/calculate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const period = String(req.body?.periodMonth || new Date().toISOString().slice(0, 7));
    if (!/^\d{4}-\d{2}$/.test(period)) {
      return res.json({ success: false, message: 'periodMonth must be YYYY-MM.' });
    }
    const companyId = req.access.companyId;

    const result = await withTransaction(async (client) => {
      const runUp = await client.query(
        `INSERT INTO public.payroll_runs (id, company_id, period_month, status, created_by)
         VALUES ($1,$2,$3,'calculated',$4)
         ON CONFLICT (company_id, period_month) DO UPDATE SET status = CASE WHEN payroll_runs.status = 'locked' THEN 'locked' ELSE 'calculated' END, updated_at = NOW()
         RETURNING *`,
        [crypto.randomUUID(), companyId, period, req.auth.userId]
      );
      const run = runUp.rows[0];
      if (run.status === 'locked') return { error: 'Payroll run for this period is locked.' };

      const periodEndObj = new Date(Number(period.slice(0, 4)), Number(period.slice(5, 7)), 0);
      const periodEnd = `${period}-${String(periodEndObj.getDate()).padStart(2, '0')}`;

      const [roster, details, revisions, allowances, deductions, resHist, rateTables, timesheets, unpaidLeaves, approvedClaims] = await Promise.all([
        client.query('SELECT id FROM public.employee_roster WHERE company_id = $1', [companyId]),
        client.query('SELECT employee_id, basic_salary, residency_status, date_of_birth, pr_effective_date, work_pass_type, cpf_contribution_config AS cpf_arrangement, fwl_applicability, fwl_rate_value FROM public.employee_details WHERE company_id = $1', [companyId]),
        client.query('SELECT employee_id, effective_date, new_salary FROM public.employee_salary_revisions WHERE company_id = $1 AND effective_date <= $2 ORDER BY effective_date DESC', [companyId, periodEnd]),
        client.query("SELECT employee_id, amount FROM public.employee_allowances WHERE company_id = $1 AND is_active = TRUE AND (effective_from IS NULL OR effective_from <= $2::date)", [companyId, periodEnd]),
        client.query("SELECT employee_id, amount FROM public.employee_deductions WHERE company_id = $1 AND is_active = TRUE AND (effective_from IS NULL OR effective_from <= $2::date)", [companyId, periodEnd]),
        client.query('SELECT * FROM public.employee_residency_history WHERE company_id = $1 AND effective_from <= $2::date ORDER BY effective_from DESC', [companyId, periodEnd]),
        client.query('SELECT * FROM public.statutory_rate_tables WHERE company_id = $1 AND is_active = TRUE', [companyId]),
        client.query('SELECT * FROM public.monthly_timesheets WHERE company_id = $1 AND period_month = $2', [companyId, period]),
        client.query(
          `SELECT employee_id, COALESCE(SUM(excess_days), 0)::numeric AS days
             FROM public.leave_requests
            WHERE company_id = $1 AND status = 'approved' AND excess_treatment = 'unpaid'
              AND to_char(start_date, 'YYYY-MM') = $2
            GROUP BY employee_id`,
          [companyId, period]
        ),
        client.query(
          `SELECT employee_id, COALESCE(SUM(amount), 0)::numeric AS amt
             FROM public.expense_claims
            WHERE company_id = $1 AND status = 'approved' AND to_char(claim_date, 'YYYY-MM') = $2
            GROUP BY employee_id`,
          [companyId, period]
        ),
      ]);

      const detMap = new Map(details.rows.map((d) => [d.employee_id, d]));
      const tsMap = new Map(timesheets.rows.map((t) => [t.employee_id, t]));
      const ulMap = new Map(unpaidLeaves.rows.map((u) => [u.employee_id, Number(u.days)]));
      const clMap = new Map(approvedClaims.rows.map((c) => [c.employee_id, Number(c.amt)]));

      const empIds = [...new Set(['EMP-001', ...roster.rows.map((r) => r.id)])];
      const items = [];

      for (const empId of empIds) {
        const det = detMap.get(empId) || {};
        // AC-06: Pick latest salary revision effective on or before periodEnd
        const rev = revisions.rows.find((r) => r.employee_id === empId);
        const basic = Number(String((rev ? rev.new_salary : det.basic_salary) || 0).replace(/[^0-9.]/g, ''));
        const salaryVersionDate = rev?.effective_date || null;

        const empAllow = allowances.rows
          .filter((a) => a.employee_id === empId)
          .reduce((s, a) => s + Number(String(a.amount || 0).replace(/[^0-9.]/g, '')), 0);
        const empDed = deductions.rows
          .filter((d) => d.employee_id === empId)
          .reduce((s, d) => s + Number(String(d.amount || 0).replace(/[^0-9.]/g, '')), 0);

        const rh = resHist.rows.find((r) => r.employee_id === empId);
        const decision = evaluateResidencyDecision(
          {
            residency_status: rh?.residency_status || det.residency_status,
            date_of_birth: det.date_of_birth,
            pr_effective_date: rh?.pr_effective_date || det.pr_effective_date,
            work_pass_type: rh?.work_pass_type || det.work_pass_type,
            cpf_arrangement: rh?.cpf_arrangement || det.cpf_arrangement,
            levy_liable: rh?.levy_liable ?? (det.fwl_applicability === 'Yes'),
            levy_amount_sgd: rh?.levy_amount_sgd ?? det.fwl_rate_value,
          },
          new Date(periodEnd)
        );

        const ts = tsMap.get(empId);
        const normalHrs = Number(ts?.total_normal_hours || 0);
        const otHrs = Number(ts?.total_ot_hours || 0);
        const hourlyRate = basic > 0 ? basic / 173.33 : 0;
        const otPay = Number((otHrs * hourlyRate * 1.5).toFixed(2));
        const unpaidDays = ulMap.get(empId) || 0;
        const unpaidDed = Number(((basic / 22) * unpaidDays).toFixed(2));
        const reimb = clMap.get(empId) || 0;

        // Exact FRS p.5 calculation contract (zero hardcoded CPF/SDL rates, flags missing config)
        const calc = calculateFrsPayrollLine({
          basicSalary: basic,
          allowances: empAllow,
          otPay,
          otherEarnings: reimb,
          otherDeductions: empDed + unpaidDed,
          decision,
          rateRows: rateTables.rows,
          periodDate: periodEnd,
        });

        const itemUp = await client.query(
          `INSERT INTO public.payroll_items
            (id, company_id, payroll_run_id, employee_id, period_month, basic_salary, normal_hours, ot_hours,
             ot_pay, unpaid_leave_days, unpaid_leave_deduction, allowances, employee_deductions, reimbursements,
             gross_earnings, employee_cpf, employer_cpf, foreign_worker_levy, employer_sdl, shg_deduction,
             employer_payroll_cost, statutory_flags, salary_version_date, residency_snapshot,
             calculated_net, net_payable, outstanding_balance, payment_status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22::jsonb,$23,$24,$25,$25,$25,'unpaid')
           ON CONFLICT (payroll_run_id, employee_id) DO UPDATE SET
             basic_salary = EXCLUDED.basic_salary,
             normal_hours = EXCLUDED.normal_hours,
             ot_hours = EXCLUDED.ot_hours,
             ot_pay = EXCLUDED.ot_pay,
             unpaid_leave_days = EXCLUDED.unpaid_leave_days,
             unpaid_leave_deduction = EXCLUDED.unpaid_leave_deduction,
             allowances = EXCLUDED.allowances,
             employee_deductions = EXCLUDED.employee_deductions,
             reimbursements = EXCLUDED.reimbursements,
             gross_earnings = EXCLUDED.gross_earnings,
             employee_cpf = EXCLUDED.employee_cpf,
             employer_cpf = EXCLUDED.employer_cpf,
             foreign_worker_levy = EXCLUDED.foreign_worker_levy,
             employer_sdl = EXCLUDED.employer_sdl,
             shg_deduction = EXCLUDED.shg_deduction,
             employer_payroll_cost = EXCLUDED.employer_payroll_cost,
             statutory_flags = EXCLUDED.statutory_flags,
             salary_version_date = EXCLUDED.salary_version_date,
             residency_snapshot = EXCLUDED.residency_snapshot,
             calculated_net = EXCLUDED.calculated_net,
             net_payable = COALESCE(payroll_items.override_amount, EXCLUDED.calculated_net),
             outstanding_balance = GREATEST(0, COALESCE(payroll_items.override_amount, EXCLUDED.calculated_net) - payroll_items.paid_amount),
             updated_at = NOW()
           RETURNING *`,
          [
            crypto.randomUUID(),
            companyId,
            run.id,
            empId,
            period,
            basic,
            normalHrs,
            otHrs,
            otPay,
            unpaidDays,
            unpaidDed,
            empAllow,
            empDed,
            reimb,
            calc.grossEarnings,
            calc.employeeCpf,
            calc.employerCpf,
            calc.foreignWorkerLevy,
            calc.sdl,
            calc.shg,
            calc.employerPayrollCost,
            JSON.stringify(calc.flags),
            salaryVersionDate,
            decision.residencyStatus || null,
            calc.netPayable,
          ]
        );
        items.push(itemUp.rows[0]);
      }
      return { run, items };
    });

    if (result.error) return res.json({ success: false, message: result.error });
    res.json({ success: true, ...result });
  })
);

// Payroll run workflow: calculated -> approved -> locked (or reopen with reason)
payrollRouter.post(
  '/runs/:period/transition',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const period = String(req.params.period || '');
    const { action, reason } = req.body || {};
    if (!/^\d{4}-\d{2}$/.test(period)) {
      return res.json({ success: false, message: 'Invalid period format (YYYY-MM).' });
    }
    const rRes = await query(
      'SELECT * FROM public.payroll_runs WHERE company_id = $1 AND period_month = $2 LIMIT 1',
      [req.access.companyId, period]
    );
    if (rRes.rows.length === 0) {
      return res.json({ success: false, message: 'No payroll run found for this period. Calculate Run first.' });
    }
    const run = rRes.rows[0];
    let nextStatus = null;
    if (action === 'approve') {
      if (run.status !== 'calculated') return res.json({ success: false, message: `Cannot approve run from "${run.status}".` });
      nextStatus = 'approved';
    } else if (action === 'lock') {
      if (!['calculated', 'approved'].includes(run.status)) {
        return res.json({ success: false, message: `Cannot lock run from "${run.status}".` });
      }
      nextStatus = 'locked';
    } else if (action === 'reopen') {
      if (!String(reason || '').trim()) {
        return res.json({ success: false, message: 'A reason is required to reopen a locked payroll run.' });
      }
      if (!['approved', 'locked'].includes(run.status)) {
        return res.json({ success: false, message: `Run is already "${run.status}".` });
      }
      nextStatus = 'calculated';
    } else {
      return res.json({ success: false, message: 'Invalid run action.' });
    }

    const upd = await query(
      `UPDATE public.payroll_runs
          SET status = $1,
              approved_by = CASE WHEN $1 = 'approved' THEN $2 ELSE approved_by END,
              approved_at = CASE WHEN $1 = 'approved' THEN NOW() ELSE approved_at END,
              released_at = CASE WHEN $1 = 'locked' THEN NOW() ELSE released_at END,
              version = CASE WHEN $3 = 'reopen' THEN version + 1 ELSE version END,
              updated_at = NOW()
        WHERE id = $4 RETURNING *`,
      [nextStatus, req.auth.userId, action, run.id]
    );

    if (nextStatus === 'locked') {
      const sumRes = await query(
        `SELECT COUNT(*)::int AS headcount,
                COALESCE(SUM(gross_earnings), 0)::numeric AS total_gross,
                COALESCE(SUM(net_payable), 0)::numeric AS total_net,
                COALESCE(SUM(employer_payroll_cost), 0)::numeric AS total_employer_cost
           FROM public.payroll_items WHERE payroll_run_id = $1`,
        [run.id]
      );
      await query(
        `INSERT INTO public.paynote_sync_log (id, company_id, source_type, source_id, revision, payload, status)
         VALUES ($1,$2,'payroll',$3,$4,$5::jsonb,'pending')`,
        [
          crypto.randomUUID(),
          req.access.companyId,
          run.id,
          upd.rows[0].version,
          JSON.stringify({ period, ...sumRes.rows[0] }),
        ]
      );
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'payroll_run',
      entityId: run.id,
      action: `PAYROLL_RUN_${action.toUpperCase()}`,
      oldValue: { status: run.status },
      newValue: { status: nextStatus },
      reason: reason || null,
    });

    res.json({ success: true, run: upd.rows[0] });
  })
);

// Item detail + payment history
payrollRouter.get(
  '/items/:id/details',
  asyncHandler(async (req, res) => {
    const iRes = await query(
      `SELECT p.*, r.name AS employee_name, r.department
         FROM public.payroll_items p
         LEFT JOIN public.employee_roster r ON r.company_id = p.company_id AND r.id = p.employee_id
        WHERE p.id = $1 AND p.company_id = $2 LIMIT 1`,
      [req.params.id, req.access.companyId]
    );
    if (iRes.rows.length === 0) return res.json({ success: false, message: 'Payroll item not found.' });
    const item = iRes.rows[0];
    if (!req.access.isAdmin && item.employee_id !== req.access.employeeId) {
      return res.status(403).json({ success: false, message: 'Not authorised.' });
    }
    const payRes = await query(
      'SELECT * FROM public.payroll_payments WHERE company_id = $1 AND payroll_item_id = $2 ORDER BY payment_date DESC, created_at DESC',
      [req.access.companyId, item.id]
    );
    res.json({ success: true, item, payments: payRes.rows });
  })
);

// Toggle payslip release for an employee item + notify
payrollRouter.post(
  '/items/:id/release',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const release = req.body?.release !== undefined ? Boolean(req.body.release) : true;
    const upd = await query(
      `UPDATE public.payroll_items
          SET payslip_released = $1,
              payslip_released_at = CASE WHEN $1 THEN NOW() ELSE NULL END,
              updated_at = NOW()
        WHERE id = $2 AND company_id = $3 RETURNING *`,
      [release, req.params.id, req.access.companyId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Payroll item not found.' });
    const item = upd.rows[0];

    if (release) {
      const target = await query(
        'SELECT user_id FROM public.employee_logins WHERE company_id = $1 AND employee_id = $2 LIMIT 1',
        [req.access.companyId, item.employee_id]
      );
      if (target.rows[0]?.user_id) {
        await query(
          `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
           VALUES ($1,$2,'payroll',$3,$4,'/dashboard/payroll')`,
          [
            crypto.randomUUID(),
            target.rows[0].user_id,
            `Payslip Released — ${item.period_month}`,
            `Your payslip for ${item.period_month} is now available (${item.payment_status}).`,
          ]
        ).catch(() => {});
      }
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'payroll_item',
      entityId: item.id,
      action: release ? 'PAYSLIP_RELEASED' : 'PAYSLIP_HIDDEN',
    });
    res.json({ success: true, item });
  })
);

// Audited manual override before release (PDF p.12: retain calculated + revised + reason + actor)
payrollRouter.post(
  '/items/:id/override',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { overrideAmount, reason } = req.body || {};
    if (overrideAmount == null || !String(reason || '').trim()) {
      return res.json({ success: false, message: 'Override amount and reason are required.' });
    }
    const curRes = await query(
      `SELECT p.*, r.status AS run_status
         FROM public.payroll_items p
         JOIN public.payroll_runs r ON r.id = p.payroll_run_id
        WHERE p.id = $1 AND p.company_id = $2 LIMIT 1`,
      [req.params.id, req.access.companyId]
    );
    if (curRes.rows.length === 0) return res.json({ success: false, message: 'Payroll item not found.' });
    const cur = curRes.rows[0];
    if (cur.run_status === 'locked') {
      return res.json({ success: false, message: 'Payroll run is locked. Reopen it with a reason before overriding.' });
    }
    const nextNet = Math.max(0, Number(overrideAmount));
    const nextOut = Math.max(0, nextNet - Number(cur.paid_amount || 0));

    const upd = await query(
      `UPDATE public.payroll_items
          SET override_amount = $1, override_reason = $2, override_by = $3, override_at = NOW(),
              net_payable = $1, outstanding_balance = $4,
              payment_status = CASE WHEN paid_amount >= $1 THEN 'paid' WHEN paid_amount > 0 THEN 'partial' ELSE 'unpaid' END,
              updated_at = NOW()
        WHERE id = $5 RETURNING *`,
      [nextNet, String(reason).trim(), req.auth.userId, nextOut, cur.id]
    );

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'payroll_item',
      entityId: cur.id,
      action: 'PAYROLL_MANUAL_OVERRIDE',
      oldValue: { calculatedNet: Number(cur.calculated_net), netPayable: Number(cur.net_payable) },
      newValue: { overrideAmount: nextNet },
      reason,
    });

    res.json({ success: true, item: upd.rows[0] });
  })
);

// Record partial or full salary payment (PDF p.13: 1500/2000 = partial, 500 outstanding)
payrollRouter.post(
  '/items/:id/payments',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { amount, paymentDate, paymentReference, notes } = req.body || {};
    const payAmt = Number(amount);
    if (!payAmt || payAmt <= 0) {
      return res.json({ success: false, message: 'Payment amount must be greater than zero.' });
    }

    const result = await withTransaction(async (client) => {
      const iRes = await client.query(
        'SELECT * FROM public.payroll_items WHERE id = $1 AND company_id = $2 FOR UPDATE',
        [req.params.id, req.access.companyId]
      );
      if (iRes.rows.length === 0) return { error: 'Payroll item not found.' };
      const item = iRes.rows[0];
      const newPaid = Number((Number(item.paid_amount) + payAmt).toFixed(2));
      if (newPaid > Number(item.net_payable) + 0.01) {
        return { error: `Overpayment blocked. Outstanding balance is ${item.outstanding_balance}.` };
      }

      const outstanding = Math.max(0, Number((Number(item.net_payable) - newPaid).toFixed(2)));
      const nextStatus = outstanding <= 0.01 ? 'paid' : 'partial';

      await client.query(
        `INSERT INTO public.payroll_payments (id, company_id, payroll_item_id, amount, payment_date, payment_reference, notes, recorded_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          crypto.randomUUID(),
          item.company_id,
          item.id,
          payAmt,
          paymentDate || new Date().toISOString().slice(0, 10),
          paymentReference || null,
          notes || null,
          req.auth.userId,
        ]
      );

      const upd = await client.query(
        `UPDATE public.payroll_items
            SET paid_amount = $1, outstanding_balance = $2, payment_status = $3,
                payslip_released = CASE WHEN $3 = 'paid' THEN TRUE ELSE payslip_released END,
                payslip_released_at = CASE WHEN $3 = 'paid' THEN COALESCE(payslip_released_at, NOW()) ELSE payslip_released_at END,
                updated_at = NOW()
          WHERE id = $4 RETURNING *`,
        [newPaid, outstanding, nextStatus, item.id]
      );

      await client.query(
        `INSERT INTO public.paynote_sync_log (id, company_id, source_type, source_id, revision, payload, status)
         VALUES ($1,$2,'payment',$3,1,$4::jsonb,'pending')`,
        [
          crypto.randomUUID(),
          item.company_id,
          item.id,
          JSON.stringify({
            employeeId: item.employee_id,
            period: item.period_month,
            netPayable: Number(item.net_payable),
            paidAmount: newPaid,
            outstandingBalance: outstanding,
            paymentStatus: nextStatus,
            paymentReference,
          }),
        ]
      );

      return { item: upd.rows[0] };
    });

    if (result.error) return res.json({ success: false, message: result.error });

    if (result.item.payment_status === 'paid') {
      const target = await query(
        'SELECT user_id FROM public.employee_logins WHERE company_id = $1 AND employee_id = $2 LIMIT 1',
        [req.access.companyId, result.item.employee_id]
      );
      if (target.rows[0]?.user_id) {
        await query(
          `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
           VALUES ($1,$2,'payroll',$3,$4,'/dashboard/payroll')`,
          [
            crypto.randomUUID(),
            target.rows[0].user_id,
            `Salary Paid — ${result.item.period_month}`,
            `Your salary for ${result.item.period_month} has been fully paid and your payslip is released.`,
          ]
        ).catch(() => {});
      }
    }

    res.json({ success: true, item: result.item });
  })
);

// ============================================================================
// CLAIMS / REIMBURSEMENTS (PDF p.14) - No self-approval enforced on server
// ============================================================================
export const claimsRouter = Router();
claimsRouter.use(requireAuth, requireMfa, attachAccessContext);

claimsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const rows = req.access.isAdmin
      ? await query(
          `SELECT c.id, c.company_id, c.employee_id, c.submitted_by_user_id, c.category,
                  c.amount, c.currency, c.project_code, c.description, c.receipt_file_id,
                  c.claim_date::text AS claim_date, c.status, c.reviewed_by, c.reviewed_at,
                  c.review_note, c.payment_reference, c.created_at,
                  CASE
                    WHEN c.employee_id = 'EMP-001' THEN COALESCE(
                      (SELECT COALESCE(pr.full_name, split_part(u.email, '@', 1))
                         FROM public.company_memberships cm
                         JOIN auth.users u ON u.id = cm.user_id
                         LEFT JOIN public.profiles pr ON pr.id = u.id
                        WHERE cm.company_id = c.company_id AND lower(cm.role) IN ('owner', 'admin', 'administrator')
                        ORDER BY cm.created_at ASC LIMIT 1),
                      'Administrator'
                    )
                    ELSE r.name
                  END AS employee_name
             FROM public.expense_claims c
             LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
            WHERE c.company_id = $1 ORDER BY c.created_at DESC`,
          [req.access.companyId]
        )
      : await query(
          `SELECT id, company_id, employee_id, submitted_by_user_id, category,
                  amount, currency, project_code, description, receipt_file_id,
                  claim_date::text AS claim_date, status, reviewed_by, reviewed_at,
                  review_note, payment_reference, created_at
             FROM public.expense_claims
            WHERE company_id = $1 AND employee_id = $2
            ORDER BY created_at DESC`,
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, claims: rows.rows });
  })
);

claimsRouter.post(
  '/',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const empId = req.access.isAdmin && b.employeeId ? String(b.employeeId).trim() : req.access.employeeId;
    if (!empId) return res.status(403).json({ success: false, message: 'Employee profile required.' });
    const amount = Number(b.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.json({ success: false, message: 'Claim amount must be greater than zero.' });
    }
    const category = String(b.category || 'Transport').trim() || 'Transport';
    const currency = String(b.currency || 'SGD').toUpperCase().slice(0, 6);
    const claimDate = String(b.claimDate || new Date().toISOString().slice(0, 10)).slice(0, 10);

    const ins = await query(
      `INSERT INTO public.expense_claims
        (id, company_id, employee_id, submitted_by_user_id, category, amount, currency, project_code, description, receipt_file_id, claim_date)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::date)
       RETURNING id, company_id, employee_id, submitted_by_user_id, category,
                 amount, currency, project_code, description, receipt_file_id,
                 claim_date::text AS claim_date, status, created_at`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        empId,
        req.auth.userId,
        category,
        amount,
        currency,
        b.projectCode ? String(b.projectCode).trim() : null,
        b.description ? String(b.description).trim() : null,
        b.receiptFileId || null,
        claimDate,
      ]
    );

    const claim = ins.rows[0];
    // Notify company HR/Admins
    const admins = await query(
      `SELECT DISTINCT user_id FROM public.company_memberships
        WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator')`,
      [req.access.companyId]
    ).catch(() => ({ rows: [] }));
    for (const adm of admins.rows) {
      await query(
        `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
         VALUES ($1,$2,'claim',$3,$4,'/dashboard/approvals?tab=claims')`,
        [
          crypto.randomUUID(),
          adm.user_id,
          `New Expense Claim — ${category}`,
          `${empId} submitted a ${currency} ${amount.toFixed(2)} ${category} claim (${claimDate}).`,
        ]
      ).catch(() => {});
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'expense_claim',
      entityId: claim.id,
      action: 'CLAIM_SUBMITTED',
      newValue: { employeeId: empId, category, amount, currency, claimDate },
      reason: claim.description || null,
    });

    res.json({ success: true, claim });
  })
);

claimsRouter.post(
  '/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, note, paymentReference } = req.body || {};
    if (!['approved', 'rejected', 'paid'].includes(decision)) {
      return res.json({ success: false, message: 'Invalid decision.' });
    }
    const existing = await query('SELECT * FROM public.expense_claims WHERE id = $1 AND company_id = $2 LIMIT 1', [
      req.params.id,
      req.access.companyId,
    ]);
    if (existing.rows.length === 0) return res.json({ success: false, message: 'Claim not found.' });
    const cur = existing.rows[0];
    if (cur.submitted_by_user_id === req.auth.userId && decision === 'approved') {
      return res.status(403).json({ success: false, message: 'Self-approval of claims is not permitted.' });
    }
    if (decision === 'paid' && cur.status !== 'approved') {
      return res.json({ success: false, message: 'Only approved claims can be marked as paid.' });
    }
    if (['approved', 'rejected'].includes(decision) && cur.status !== 'pending') {
      return res.json({ success: false, message: `Claim is already ${cur.status}.` });
    }

    const upd = await query(
      `UPDATE public.expense_claims
          SET status = $1,
              reviewed_by = $2,
              reviewed_at = NOW(),
              review_note = COALESCE($3, review_note),
              payment_reference = COALESCE($4, payment_reference)
        WHERE id = $5
        RETURNING id, company_id, employee_id, category, amount, currency, project_code,
                  description, receipt_file_id, claim_date::text AS claim_date, status,
                  reviewed_by, reviewed_at, review_note, payment_reference, created_at`,
      [decision, req.auth.userId, note || null, paymentReference || null, req.params.id]
    );
    const updated = upd.rows[0];

    // Notify employee
    const target = await query(
      'SELECT user_id FROM public.employee_logins WHERE company_id = $1 AND employee_id = $2 LIMIT 1',
      [req.access.companyId, updated.employee_id]
    ).catch(() => ({ rows: [] }));
    if (target.rows[0]?.user_id) {
      await query(
        `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
         VALUES ($1,$2,'claim',$3,$4,'/dashboard/claims')`,
        [
          crypto.randomUUID(),
          target.rows[0].user_id,
          `Claim ${decision.charAt(0).toUpperCase() + decision.slice(1)} — ${updated.category}`,
          `Your ${updated.currency} ${Number(updated.amount).toFixed(2)} ${updated.category} claim was marked ${decision}.${note ? ` Note: ${note}` : ''}`,
        ]
      ).catch(() => {});
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'expense_claim',
      entityId: updated.id,
      action: `CLAIM_${decision.toUpperCase()}`,
      oldValue: { status: cur.status },
      newValue: { status: decision, paymentReference: updated.payment_reference },
      reason: note || null,
    });

    res.json({ success: true, claim: updated });
  })
);

// ============================================================================
// CAREER PROGRESSION (PDF p.14)
// ============================================================================
export const careerRouter = Router();
careerRouter.use(requireAuth, requireMfa, attachAccessContext);

careerRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const rows = req.access.isAdmin
      ? await query(
          `SELECT c.*, r.name AS employee_name
             FROM public.career_progressions c
             LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
            WHERE c.company_id = $1 ORDER BY c.effective_date DESC`,
          [req.access.companyId]
        )
      : await query(
          "SELECT id, employee_id, old_designation, new_designation, effective_date, letter_file_id, status, released_at FROM public.career_progressions WHERE company_id = $1 AND employee_id = $2 AND status = 'released' ORDER BY effective_date DESC",
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, progressions: rows.rows });
  })
);

careerRouter.post(
  '/',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.career_progressions
        (id, company_id, employee_id, old_designation, new_designation, old_salary, new_salary, effective_date, status, initiated_by, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending_management',$9,$10) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        b.employeeId,
        b.oldDesignation || null,
        b.newDesignation,
        b.oldSalary != null ? Number(b.oldSalary) : null,
        b.newSalary != null ? Number(b.newSalary) : null,
        b.effectiveDate || new Date().toISOString().slice(0, 10),
        req.auth.userId,
        b.notes || null,
      ]
    );
    res.json({ success: true, progression: ins.rows[0] });
  })
);

careerRouter.post(
  '/:id/release',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const upd = await query(
      `UPDATE public.career_progressions
          SET status = 'released', approved_by = COALESCE(approved_by, $1), released_by = $1, released_at = NOW()
        WHERE id = $2 AND company_id = $3 RETURNING *`,
      [req.auth.userId, req.params.id, req.access.companyId]
    );
    if (upd.rows.length > 0 && upd.rows[0].new_designation) {
      await query('UPDATE public.employee_roster SET role = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3', [
        upd.rows[0].new_designation,
        req.access.companyId,
        upd.rows[0].employee_id,
      ]);
    }
    res.json({ success: true, progression: upd.rows[0] });
  })
);

// ============================================================================
// WORKFORCE INTELLIGENCE (Management-Only - PDF p.14)
// ============================================================================
export const intelligenceRouter = Router();
intelligenceRouter.use(requireAuth, requireMfa, attachAccessContext, requireHrAdmin);

intelligenceRouter.get(
  '/summary',
  asyncHandler(async (req, res) => {
    const companyId = req.access.companyId;
    const period = req.query.period && /^\d{4}-\d{2}$/.test(String(req.query.period))
      ? String(req.query.period)
      : null;

    const [roster, events, webAtt, leaves, payroll, claims, timesheets, sites, members, rates, compAlerts] =
      await Promise.all([
        query('SELECT id, department, joined_date, status FROM public.employee_roster WHERE company_id = $1', [companyId]),
        query(
          `SELECT verification_status, declared_hours, approved_hours, work_date
             FROM public.attendance_events
            WHERE company_id = $1 AND ($2::text IS NULL OR to_char(work_date, 'YYYY-MM') = $2)`,
          [companyId, period]
        ),
        query(
          `SELECT employee_id, work_date, check_in, check_out
             FROM public.attendance_records
            WHERE company_id = $1 AND ($2::text IS NULL OR to_char(work_date, 'YYYY-MM') = $2)`,
          [companyId, period]
        ).catch(() => ({ rows: [] })),
        query(
          `SELECT status, is_emergency, total_days
             FROM public.leave_requests
            WHERE company_id = $1 AND ($2::text IS NULL OR to_char(start_date, 'YYYY-MM') = $2)`,
          [companyId, period]
        ),
        query(
          `SELECT payment_status, net_payable, paid_amount, employer_payroll_cost, gross_earnings
             FROM public.payroll_items
            WHERE company_id = $1 AND ($2::text IS NULL OR period_month = $2)`,
          [companyId, period]
        ),
        query(
          `SELECT status, amount
             FROM public.expense_claims
            WHERE company_id = $1 AND ($2::text IS NULL OR to_char(claim_date, 'YYYY-MM') = $2)`,
          [companyId, period]
        ),
        query(
          `SELECT status, total_normal_hours, total_ot_hours
             FROM public.monthly_timesheets
            WHERE company_id = $1 AND ($2::text IS NULL OR period_month = $2)`,
          [companyId, period]
        ),
        query(
          `SELECT s.id, l.name, s.attendance_mode AS mode, s.radius_m AS "radiusM"
             FROM public.attendance_sites s
             JOIN public.company_locations l ON l.id = s.location_id
            WHERE s.company_id = $1
            ORDER BY l.name ASC`,
          [companyId]
        ).catch(() => ({ rows: [] })),
        query('SELECT site_id, employee_id FROM public.attendance_site_members WHERE company_id = $1', [companyId]).catch(() => ({ rows: [] })),
        query('SELECT rule_type, is_active FROM public.statutory_rate_tables WHERE company_id = $1 AND is_active = TRUE', [companyId]).catch(() => ({ rows: [] })),
        query(
          `SELECT COUNT(*)::int AS cnt FROM public.employee_compliance_records
            WHERE company_id = $1 AND expiry_date IS NOT NULL AND expiry_date <= CURRENT_DATE + INTERVAL '90 days'`,
          [companyId]
        ).catch(() => ({ rows: [{ cnt: 0 }] })),
      ]);

    const flagged = events.rows.filter((e) => e.verification_status === 'needs_review').length;
    const eventHours = events.rows.reduce((s, e) => s + Number(e.approved_hours || e.declared_hours || 0), 0);
    const webHours = webAtt.rows.reduce((s, r) => {
      if (r.check_in && r.check_out) {
        return s + Math.max(0, (new Date(r.check_out).getTime() - new Date(r.check_in).getTime()) / 3600000);
      }
      return s;
    }, 0);
    const openWebSessions = webAtt.rows.filter((r) => r.check_in && !r.check_out).length;

    const totalPayroll = payroll.rows.reduce((s, p) => s + Number(p.net_payable || 0), 0);
    const totalPaid = payroll.rows.reduce((s, p) => s + Number(p.paid_amount || 0), 0);
    const totalEmployerCost = payroll.rows.reduce((s, p) => s + Number(p.employer_payroll_cost || 0), 0);
    const totalGross = payroll.rows.reduce((s, p) => s + Number(p.gross_earnings || 0), 0);

    // Department headcount
    const deptCounts = new Map([['Executive', 1]]);
    for (const r of roster.rows) {
      const d = r.department || 'Unassigned';
      deptCounts.set(d, (deptCounts.get(d) || 0) + 1);
    }
    const byDepartment = [...deptCounts.entries()]
      .map(([department, count]) => ({ department, count }))
      .sort((a, b) => b.count - a.count);

    // Site coverage
    const bySite = sites.rows.map((s) => ({
      id: s.id,
      name: s.name,
      mode: s.mode || 'GPS',
      radiusM: Number(s.radiusM || 25),
      assignedCount: members.rows.filter((m) => String(m.site_id) === String(s.id)).length,
    }));

    // Statutory coverage
    const statCounts = {
      CPF: rates.rows.filter((r) => r.rule_type === 'CPF').length,
      SDL: rates.rows.filter((r) => r.rule_type === 'SDL').length,
      SHG: rates.rows.filter((r) => r.rule_type === 'SHG').length,
    };

    res.json({
      success: true,
      period: period || 'all',
      metrics: {
        activeHeadcount: roster.rows.filter((r) => r.status === 'Active').length + 1,
        probationCount: roster.rows.filter((r) => r.status === 'Probation').length,
        totalLoggedHours: Number((eventHours + webHours).toFixed(1)),
        totalOtHours: Number(timesheets.rows.reduce((s, t) => s + Number(t.total_ot_hours || 0), 0).toFixed(1)),
        flaggedAttendanceCount: flagged + openWebSessions,
        emergencyLeaveCount: leaves.rows.filter((l) => l.is_emergency).length,
        pendingLeaveCount: leaves.rows.filter((l) => l.status === 'pending').length,
        approvedLeaveDays: Number(leaves.rows.filter((l) => l.status === 'approved').reduce((s, l) => s + Number(l.total_days || 0), 0).toFixed(1)),
        totalGrossPayroll: Number(totalGross.toFixed(2)),
        totalPayrollLiability: Number(totalPayroll.toFixed(2)),
        totalPayrollPaid: Number(totalPaid.toFixed(2)),
        totalEmployerCost: Number(totalEmployerCost.toFixed(2)),
        outstandingPayroll: Number(Math.max(0, totalPayroll - totalPaid).toFixed(2)),
        pendingClaimsCount: claims.rows.filter((c) => c.status === 'pending').length,
        pendingClaimsAmount: Number(claims.rows.filter((c) => c.status === 'pending').reduce((s, c) => s + Number(c.amount || 0), 0).toFixed(2)),
        approvedClaimsAmount: Number(claims.rows.filter((c) => c.status === 'approved').reduce((s, c) => s + Number(c.amount || 0), 0).toFixed(2)),
        paidClaimsAmount: Number(claims.rows.filter((c) => c.status === 'paid').reduce((s, c) => s + Number(c.amount || 0), 0).toFixed(2)),
        timesheetsDraft: timesheets.rows.filter((t) => t.status === 'draft').length,
        timesheetsPending: timesheets.rows.filter((t) => ['submitted', 'supervisor_certified'].includes(t.status)).length,
        timesheetsLocked: timesheets.rows.filter((t) => t.status === 'payroll_locked').length,
        totalSites: sites.rows.length,
        assignedEmployeesCount: new Set(members.rows.map((m) => m.employee_id)).size,
        expiringDocsCount: compAlerts.rows[0]?.cnt || 0,
        statutoryCoverage: statCounts,
        byDepartment,
        bySite,
      },
    });
  })
);

// ============================================================================
// PAYNOTE DATA EXCHANGE LOG (PDF p.11, p.15)
// ============================================================================
export const paynoteRouter = Router();
paynoteRouter.use(requireAuth, requireMfa, attachAccessContext, requireHrAdmin);

paynoteRouter.get(
  '/exchange-log',
  asyncHandler(async (req, res) => {
    const rows = await query(
      'SELECT * FROM public.paynote_sync_log WHERE company_id = $1 ORDER BY created_at DESC LIMIT 100',
      [req.access.companyId]
    );
    res.json({ success: true, entries: rows.rows });
  })
);
