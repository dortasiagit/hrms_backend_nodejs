import { Router } from 'express';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany } from '../../middleware/auth.js';

export const homeRouter = Router();
homeRouter.use(requireAuth, requireMfa, requireCompany);

homeRouter.get(
  '/overview',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const today = new Date().toISOString().slice(0, 10);

    const [
      adminRes,
      rosterRes,
      detailsRes,
      deptRes,
      locRes,
      attSitesRes,
      siteMembersRes,
      todayAttRes,
      todayEventsRes,
      weekAttRes,
      weekEventsRes,
      totpRes,
      passkeyRes,
      sessRes,
      expRes,
      compExpRes,
      tsMonthRes,
      payRunRes,
      payItemsRes,
      statRatesRes,
    ] = await Promise.all([
      query(
        `SELECT u.id AS user_id, u.email, p.full_name, p.designation, p.avatar_url
           FROM public.company_memberships cm
           JOIN auth.users u ON u.id = cm.user_id
           LEFT JOIN public.profiles p ON p.id = u.id
          WHERE cm.company_id = $1 AND lower(cm.role) IN ('owner', 'admin', 'administrator')
          ORDER BY cm.created_at ASC
          LIMIT 1`,
        [companyId]
      ),
      query('SELECT id, name, department, role, status, avatar, joined_date::text AS joined_date, updated_at FROM public.employee_roster WHERE company_id = $1 ORDER BY position ASC, updated_at DESC', [companyId]).catch(() =>
        query('SELECT id, name, department, role, status, avatar, joined_date::text AS joined_date, updated_at FROM public.employee_roster WHERE company_id = $1 ORDER BY id ASC', [companyId])
      ),
      query('SELECT employee_id, residency_status, work_pass_type FROM public.employee_details WHERE company_id = $1', [companyId]),
      query(
        `SELECT id, name, department_type, palette_index, icon_name, status
           FROM public.departments
          WHERE organization_id = $1
          ORDER BY name ASC`,
        [companyId]
      ),
      query('SELECT id, name, address, city, country, latitude, longitude, is_hq FROM public.company_locations WHERE company_id = $1 ORDER BY is_hq DESC, name ASC', [companyId]),
      query(
        `SELECT id, location_id, attendance_mode, radius_m
           FROM public.attendance_sites
          WHERE company_id = $1`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT m.employee_id, s.id AS site_id, s.location_id, l.name AS site_name,
                s.attendance_mode AS mode, s.radius_m AS "radiusM"
           FROM public.attendance_site_members m
           JOIN public.attendance_sites s ON s.id = m.site_id
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE m.company_id = $1
          ORDER BY l.is_hq DESC, l.name ASC`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query('SELECT employee_id, site, site_id, check_in, check_out FROM public.attendance_records WHERE company_id = $1 AND work_date = $2::date', [companyId, today]),
      query(
        `SELECT employee_id, site_name AS site, site_id, clock_in_at AS check_in, clock_out_at AS check_out, mode, source
           FROM public.attendance_events
          WHERE company_id = $1 AND work_date = $2::date AND clock_in_at IS NOT NULL`,
        [companyId, today]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT work_date::text AS date, employee_id
           FROM public.attendance_records
          WHERE company_id = $1 AND work_date >= CURRENT_DATE - INTERVAL '6 days'`,
        [companyId]
      ),
      query(
        `SELECT work_date::text AS date, employee_id
           FROM public.attendance_events
          WHERE company_id = $1 AND work_date >= CURRENT_DATE - INTERVAL '6 days' AND clock_in_at IS NOT NULL`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query("SELECT COUNT(*)::int AS cnt FROM auth.mfa_factors WHERE user_id = $1 AND factor_type = 'totp' AND status = 'verified'", [req.auth.userId]),
      query('SELECT COUNT(*)::int AS cnt FROM public.user_passkeys WHERE user_id = $1', [req.auth.userId]),
      query('SELECT COUNT(*)::int AS cnt FROM public.user_sessions WHERE user_id = $1 AND is_revoked = FALSE', [req.auth.userId]),
      query(
        `SELECT employee_id,
                work_pass_type, work_pass_expiry_date::text AS work_pass_expiry_date,
                passport_expiry_date::text AS passport_expiry_date,
                identity_doc_type, identity_doc_expiry_date::text AS identity_doc_expiry_date
           FROM public.employee_details
          WHERE company_id = $1
            AND (
              work_pass_expiry_date IS NOT NULL
              OR passport_expiry_date IS NOT NULL
              OR identity_doc_expiry_date IS NOT NULL
            )`,
        [companyId]
      ),
      query(
        `SELECT employee_id, title, record_category, expiry_date::text AS expiry_date
           FROM public.employee_compliance_records
          WHERE company_id = $1 AND expiry_date IS NOT NULL`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT status FROM public.monthly_timesheets
          WHERE company_id = $1 AND period_month = $2`,
        [companyId, today.slice(0, 7)]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT status FROM public.payroll_runs
          WHERE company_id = $1 AND period_month = $2 LIMIT 1`,
        [companyId, today.slice(0, 7)]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT payment_status FROM public.payroll_items
          WHERE company_id = $1 AND period_month = $2`,
        [companyId, today.slice(0, 7)]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT rule_type FROM public.statutory_rate_tables
          WHERE company_id = $1 AND is_active = TRUE`,
        [companyId]
      ).catch(() => ({ rows: [] })),
    ]);

    const employees = rosterRes.rows;
    const totalEmployees = Math.max(1, employees.length + (adminRes.rows.length > 0 ? 1 : 0));

    // Unified employee lookup (EMP-001 + roster)
    const allPeople = [];
    if (adminRes.rows.length > 0) {
      const a = adminRes.rows[0];
      allPeople.push({
        id: 'EMP-001',
        name: a.full_name || a.email?.split('@')[0] || 'Administrator',
        role: a.designation || 'Administrator',
        department: 'Executive',
        avatar: a.avatar_url || null,
      });
    }
    for (const e of employees) {
      allPeople.push({
        id: e.id,
        name: e.name,
        role: e.role || 'Team Member',
        department: e.department || 'Unassigned',
        avatar: e.avatar || null,
      });
    }
    // Merge web attendance_records + mobile attendance_events for today
    const mergedTodayAtt = [...todayAttRes.rows, ...todayEventsRes.rows].sort((a, b) => {
      const ta = new Date(a.check_out || a.check_in || 0).getTime();
      const tb = new Date(b.check_out || b.check_in || 0).getTime();
      return tb - ta;
    });
    const personById = new Map(allPeople.map((p) => [p.id, p]));
    const todayAttByEmp = new Map();
    for (const a of mergedTodayAtt) {
      if (!todayAttByEmp.has(a.employee_id)) todayAttByEmp.set(a.employee_id, a);
    }

    // Assigned sites per employee
    const sitesByEmp = new Map();
    for (const m of siteMembersRes.rows) {
      if (!sitesByEmp.has(m.employee_id)) sitesByEmp.set(m.employee_id, []);
      sitesByEmp.get(m.employee_id).push({
        id: m.site_id,
        locationId: m.location_id,
        name: m.site_name,
        mode: m.mode || 'GPS',
        radiusM: Number(m.radiusM || 25),
      });
    }

    const employeeLocations = allPeople.map((p) => {
      const att = todayAttByEmp.get(p.id);
      const onSiteNow = Boolean(att?.check_in && !att?.check_out);
      const completedToday = Boolean(att?.check_in && att?.check_out);
      return {
        ...p,
        assignedSites: sitesByEmp.get(p.id) || [],
        todaySite: att?.site || null,
        checkIn: att?.check_in || null,
        checkOut: att?.check_out || null,
        attendanceStatus: onSiteNow ? 'on_site' : completedToday ? 'completed' : 'not_checked_in',
      };
    });

    // Category breakdown
    const categoryMap = { Citizen: 0, PR: 0, EP: 0, 'S Pass': 0, 'Work Permit': 0, Other: 0 };
    const seenIds = new Set();
    for (const d of detailsRes.rows) {
      seenIds.add(d.employee_id);
      const val = String(d.residency_status || d.work_pass_type || '').toLowerCase();
      if (val.includes('citizen')) categoryMap.Citizen++;
      else if (val.includes('pr') || val.includes('permanent')) categoryMap.PR++;
      else if (val.includes('ep') || val.includes('employment pass')) categoryMap.EP++;
      else if (val.includes('s pass') || val.includes('spass')) categoryMap['S Pass']++;
      else if (val.includes('work permit') || val.includes('wp')) categoryMap['Work Permit']++;
      else categoryMap.Other++;
    }
    const unassignedCount = Math.max(0, totalEmployees - seenIds.size);
    categoryMap.Other += unassignedCount;

    // Teams by head count
    const teams = deptRes.rows.map((d) => {
      const members = employees.filter(
        (e) => String(e.department || '').toLowerCase() === String(d.name || '').toLowerCase()
      );
      return {
        id: d.id,
        name: d.name,
        type: d.department_type,
        paletteIndex: d.palette_index,
        iconName: d.icon_name,
        count: members.length,
        avatars: members.slice(0, 4).map((m) => ({ name: m.name, avatar: m.avatar })),
      };
    }).sort((a, b) => b.count - a.count);

    const attSiteByLoc = new Map(attSitesRes.rows.map((s) => [s.location_id, s]));

    // Live sites with checked-in count AND assigned employees
    const liveSites = locRes.rows.map((loc) => {
      const attSite = attSiteByLoc.get(loc.id);
      const activeCount = new Set(
        mergedTodayAtt
          .filter(
            (a) =>
              a.check_in &&
              !a.check_out &&
              ((attSite && String(a.site_id) === String(attSite.id)) ||
                String(a.site || '').toLowerCase() === String(loc.name || '').toLowerCase())
          )
          .map((a) => a.employee_id)
      ).size;
      const assignedEmployees = siteMembersRes.rows
        .filter((m) => String(m.location_id) === String(loc.id))
        .map((m) => {
          const person = personById.get(m.employee_id);
          const att = todayAttByEmp.get(m.employee_id);
          return {
            id: m.employee_id,
            name: person?.name || m.employee_id,
            role: person?.role || '',
            avatar: person?.avatar || null,
            onSiteNow: Boolean(att?.check_in && !att?.check_out),
          };
        });
      return {
        id: loc.id,
        siteId: attSite?.id || null,
        name: loc.name,
        address: loc.address,
        city: loc.city,
        country: loc.country,
        latitude: loc.latitude,
        longitude: loc.longitude,
        isHq: Boolean(loc.is_hq),
        mode: attSite?.attendance_mode || null,
        radiusM: attSite ? Number(attSite.radius_m || 25) : null,
        activeCount,
        assignedCount: assignedEmployees.length,
        assignedEmployees,
      };
    });

    // Weekly attendance series (last 7 days, web + mobile combined)
    const weekSets = new Map();
    for (const r of [...weekAttRes.rows, ...weekEventsRes.rows]) {
      if (!weekSets.has(r.date)) weekSets.set(r.date, new Set());
      weekSets.get(r.date).add(r.employee_id);
    }
    const weeklyAttendance = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const iso = d.toISOString().slice(0, 10);
      weeklyAttendance.push({
        date: iso,
        label: d.toLocaleDateString('en-US', { weekday: 'short' }),
        present: weekSets.get(iso)?.size || 0,
        total: totalEmployees,
      });
    }

    // Recent activity — combine BOTH attendance events AND newly onboarded employees, newest first
    const attActivities = mergedTodayAtt.slice(0, 6).map((a) => {
      const p = personById.get(a.employee_id);
      const via = a.source ? ` (${String(a.source).toUpperCase()} ${String(a.mode || 'GPS').toUpperCase()})` : '';
      return {
        type: a.check_out ? 'check_out' : 'check_in',
        title: `${p?.name || a.employee_id} ${a.check_out ? 'punched out' : 'punched in'}`,
        subtitle: `${a.site || 'Headquarters'}${via}`,
        timestamp: a.check_out || a.check_in,
      };
    });
    const onboardActivities = [...employees]
      .sort((a, b) => new Date(b.updated_at || b.joined_date || 0).getTime() - new Date(a.updated_at || a.joined_date || 0).getTime())
      .slice(0, 5)
      .map((e) => ({
        type: 'onboard',
        title: `${e.name} joined`,
        subtitle: `${e.role || 'Team Member'} · ${e.department || 'Unassigned'}`,
        timestamp: e.updated_at || e.joined_date || null,
      }));
    const recentActivity = [...attActivities, ...onboardActivities]
      .sort((a, b) => new Date(b.timestamp || 0).getTime() - new Date(a.timestamp || 0).getTime())
      .slice(0, 6);

    // Payday Pulse — real readiness score for current YYYY-MM
    const currentPeriod = today.slice(0, 7);
    const tsRows = tsMonthRes.rows || [];
    const tsTotal = tsRows.length;
    const tsLocked = tsRows.filter((t) => t.status === 'payroll_locked').length;
    const hasCpfRate = (statRatesRes.rows || []).some((r) => r.rule_type === 'CPF');
    const hasSdlRate = (statRatesRes.rows || []).some((r) => r.rule_type === 'SDL');
    const runStatus = payRunRes.rows[0]?.status || 'not_started';
    const payItems = payItemsRes.rows || [];
    const payItemsCount = payItems.length;
    const payPaidCount = payItems.filter((p) => p.payment_status === 'paid').length;

    let readiness = 0;
    if (hasCpfRate) readiness += 25;
    if (tsTotal > 0) readiness += 25;
    if (tsTotal > 0) readiness += Math.round((tsLocked / tsTotal) * 25);
    if (runStatus === 'paid' || (payItemsCount > 0 && payPaidCount === payItemsCount)) readiness += 25;
    else if (runStatus === 'locked' || runStatus === 'approved') readiness += 20;
    else if (runStatus === 'draft' || payItemsCount > 0) readiness += 12;

    const paydayPulse = {
      period: currentPeriod,
      readinessPercent: Math.min(100, readiness),
      hasCpfRate,
      hasSdlRate,
      timesheetsTotal: tsTotal,
      timesheetsLocked: tsLocked,
      runStatus,
      payrollItemsCount: payItemsCount,
      payrollPaidCount: payPaidCount,
    };

    // Build upcoming / expired document alerts (admin only, 90-day window)
    const todayUtc = Date.UTC(
      new Date().getUTCFullYear(),
      new Date().getUTCMonth(),
      new Date().getUTCDate()
    );
    const calcDaysLeft = (dateStr) => {
      if (!dateStr) return null;
      const parts = String(dateStr).slice(0, 10).split('-').map(Number);
      if (parts.length !== 3 || parts.some((n) => !Number.isFinite(n))) return null;
      return Math.round((Date.UTC(parts[0], parts[1] - 1, parts[2]) - todayUtc) / 86400000);
    };

    const expiryAlerts = [];
    if (req.company.isAdmin) {
      const pushAlert = (employeeId, document, rawDate) => {
        const expiryDate = rawDate ? String(rawDate).slice(0, 10) : null;
        const daysLeft = calcDaysLeft(expiryDate);
        if (daysLeft === null || daysLeft > 90) return;
        const person = personById.get(employeeId);
        expiryAlerts.push({
          employeeId,
          employeeName: person?.name || employeeId,
          avatar: person?.avatar || null,
          document,
          expiryDate,
          daysLeft,
          link: `/dashboard/employees/${encodeURIComponent(employeeId)}?tab=documents`,
        });
      };

      for (const row of expRes.rows) {
        if (row.work_pass_expiry_date) {
          pushAlert(
            row.employee_id,
            row.work_pass_type ? `${row.work_pass_type}` : 'Work Pass',
            row.work_pass_expiry_date
          );
        }
        if (row.passport_expiry_date) {
          pushAlert(row.employee_id, 'Passport', row.passport_expiry_date);
        }
        if (row.identity_doc_expiry_date) {
          pushAlert(
            row.employee_id,
            row.identity_doc_type || 'Identity Document',
            row.identity_doc_expiry_date
          );
        }
      }
      for (const row of compExpRes.rows) {
        pushAlert(
          row.employee_id,
          row.title || row.record_category || 'Compliance Document',
          row.expiry_date
        );
      }
      expiryAlerts.sort((a, b) => a.daysLeft - b.daysLeft);
    }

    res.json({
      success: true,
      company: {
        name: req.company.companyName,
        logoUrl: req.company.logoUrl,
      },
      totalEmployees,
      presentToday: new Set(mergedTodayAtt.filter((a) => a.check_in).map((a) => a.employee_id)).size,
      categories: Object.entries(categoryMap).map(([label, count]) => ({ label, count })),
      teams,
      liveSites,
      employeeLocations,
      weeklyAttendance,
      recentActivity,
      paydayPulse,
      canSeeExpiryAlerts: Boolean(req.company.isAdmin),
      expiryAlerts,
      expiryAlertCount: expiryAlerts.length,
      security: {
        totpCount: totpRes.rows[0]?.cnt || 0,
        passkeyCount: passkeyRes.rows[0]?.cnt || 0,
        activeSessions: sessRes.rows[0]?.cnt || 0,
      },
    });
  })
);
