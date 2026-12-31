import { Router } from 'express';
import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';

function haversineMeters(lat1, lon1, lat2, lon2) {
  const R = 6371000;
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

async function resolveEmployeeId(companyId, userId, email) {
  const loginRes = await query(
    'SELECT employee_id FROM public.employee_logins WHERE company_id = $1 AND user_id = $2 LIMIT 1',
    [companyId, userId]
  );
  if (loginRes.rows.length > 0) return loginRes.rows[0].employee_id;
  const rosterRes = await query(
    'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = lower($2) LIMIT 1',
    [companyId, email]
  );
  if (rosterRes.rows.length > 0) return rosterRes.rows[0].id;
  return 'EMP-001';
}

export const attendanceRouter = Router();
attendanceRouter.use(requireAuth, requireMfa, requireCompany);

attendanceRouter.get(
  '/overview',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const today = req.query.date && /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date))
      ? String(req.query.date)
      : new Date().toISOString().slice(0, 10);

    const [sitesRes, membersRes, recordsRes, eventsRes, rosterRes] = await Promise.all([
      query(
        `SELECT s.*, l.name, l.address, l.city, l.country, l.latitude, l.longitude, l.is_hq
           FROM public.attendance_sites s
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE s.company_id = $1
          ORDER BY l.is_hq DESC, l.name ASC`,
        [companyId]
      ),
      query('SELECT site_id, employee_id, effective_from::text AS effective_from, effective_to::text AS effective_to FROM public.attendance_site_members WHERE company_id = $1', [companyId]),
      query(
        `SELECT company_id, employee_id, work_date::text AS work_date, check_in, check_out,
                site, site_id, in_source, out_source, early_out, early_reason
           FROM public.attendance_records
          WHERE company_id = $1 AND work_date = $2::date
          ORDER BY check_in DESC NULLS LAST`,
        [companyId, today]
      ),
      query(
        `SELECT id, event_id, employee_id, site_id, site_name, work_date::text AS work_date,
                mode, event_type, source, clock_in_at, clock_out_at,
                in_latitude, in_longitude, out_latitude, out_longitude,
                declared_hours, verification_status, flag_reasons
           FROM public.attendance_events
          WHERE company_id = $1 AND work_date = $2::date
          ORDER BY COALESCE(clock_out_at, clock_in_at, server_received_at) DESC NULLS LAST`,
        [companyId, today]
      ).catch(() => ({ rows: [] })),
      query('SELECT id, name, role, avatar, department FROM public.employee_roster WHERE company_id = $1', [companyId]),
    ]);

    const rosterMap = new Map(rosterRes.rows.map((r) => [r.id, r]));
    const siteNameMap = new Map(sitesRes.rows.map((s) => [String(s.id), s.name]));

    // Merge web attendance_records + mobile attendance_events into one normalized timeline
    const unified = [];
    for (const r of recordsRes.rows) {
      unified.push({
        employeeId: r.employee_id,
        siteId: r.site_id,
        siteName: r.site || (r.site_id ? siteNameMap.get(String(r.site_id)) : null) || 'Headquarters',
        workDate: r.work_date,
        checkIn: r.check_in,
        checkOut: r.check_out,
        earlyOut: Boolean(r.early_out),
        earlyReason: r.early_reason || null,
        source: String(r.in_source || 'web').toUpperCase(),
        mode: String(r.in_source || 'web').toUpperCase() === 'MOBILE' ? 'GPS' : 'WEB',
        verificationStatus: 'accepted',
        flagReasons: [],
        eventId: null,
      });
    }
    for (const e of eventsRes.rows) {
      if (!e.clock_in_at && !e.clock_out_at) continue;
      unified.push({
        employeeId: e.employee_id,
        siteId: e.site_id,
        siteName: e.site_name || (e.site_id ? siteNameMap.get(String(e.site_id)) : null) || 'Site',
        workDate: e.work_date,
        checkIn: e.clock_in_at,
        checkOut: e.clock_out_at,
        earlyOut: false,
        earlyReason: null,
        source: String(e.source || 'MOBILE').toUpperCase(),
        mode: String(e.mode || 'GPS').toUpperCase(),
        verificationStatus: e.verification_status || 'accepted',
        flagReasons: Array.isArray(e.flag_reasons) ? e.flag_reasons : [],
        eventId: e.event_id || e.id,
      });
    }

    unified.sort((a, b) => {
      const ta = new Date(a.checkOut || a.checkIn || 0).getTime();
      const tb = new Date(b.checkOut || b.checkIn || 0).getTime();
      return tb - ta;
    });

    const STALE_MS = 12 * 3600 * 1000;
    const nowMs = Date.now();
    for (const row of unified) {
      const open = Boolean(row.checkIn && !row.checkOut);
      row.isStale = open && nowMs - new Date(row.checkIn).getTime() > STALE_MS;
    }

    const sites = sitesRes.rows.map((s) => {
      const assignedIds = membersRes.rows.filter((m) => m.site_id === s.id).map((m) => m.employee_id);
      const siteRows = unified.filter(
        (r) =>
          (r.siteId && String(r.siteId) === String(s.id)) ||
          String(r.siteName || '').toLowerCase() === String(s.name || '').toLowerCase()
      );
      const presentSet = new Set(siteRows.filter((r) => r.checkIn).map((r) => r.employeeId));
      const activeSet = new Set(siteRows.filter((r) => r.checkIn && !r.checkOut).map((r) => r.employeeId));
      const staleSet = new Set(siteRows.filter((r) => r.isStale).map((r) => r.employeeId));
      return {
        id: s.id,
        locationId: s.location_id,
        name: s.name,
        address: s.address,
        city: s.city,
        country: s.country,
        latitude: s.latitude,
        longitude: s.longitude,
        radiusM: s.radius_m,
        mode: s.attendance_mode || 'GPS',
        gracePeriodMinutes: s.grace_period_minutes ?? 15,
        startTime: s.start_time,
        endTime: s.end_time,
        requiredHours: Number(s.required_hours || 8),
        managerEmployeeId: s.manager_employee_id,
        assignedCount: assignedIds.length,
        assignedEmployeeIds: assignedIds,
        presentCount: presentSet.size,
        activeCount: activeSet.size,
        staleCount: staleSet.size,
      };
    });

    const recentClocks = unified.map((r) => {
      const emp = rosterMap.get(r.employeeId);
      return {
        employeeId: r.employeeId,
        employeeName: emp?.name || (r.employeeId === 'EMP-001' ? 'Administrator' : r.employeeId),
        employeeRole: emp?.role || '',
        avatar: emp?.avatar || null,
        siteId: r.siteId,
        siteName: r.siteName,
        workDate: r.workDate,
        checkIn: r.checkIn,
        checkOut: r.checkOut,
        earlyOut: r.earlyOut,
        earlyReason: r.earlyReason,
        source: r.source,
        mode: r.mode,
        verificationStatus: r.verificationStatus,
        flagReasons: r.flagReasons,
        eventId: r.eventId,
        isStale: Boolean(r.isStale),
      };
    });

    const totalPresent = new Set(unified.filter((r) => r.checkIn).map((r) => r.employeeId)).size;
    const totalActive = new Set(unified.filter((r) => r.checkIn && !r.checkOut).map((r) => r.employeeId)).size;
    const totalStale = new Set(unified.filter((r) => r.isStale).map((r) => r.employeeId)).size;

    res.json({
      success: true,
      date: today,
      sites,
      recentClocks,
      totalPresent,
      totalActive,
      totalStale,
    });
  })
);

attendanceRouter.get(
  '/timesheet-calendar',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const period = req.query.period && /^\d{4}-\d{2}$/.test(String(req.query.period))
      ? String(req.query.period)
      : new Date().toISOString().slice(0, 7);

    const callerEmpId = req.company.isAdmin
      ? null
      : await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);

    const [recRes, evRes] = await Promise.all([
      query(
        `SELECT employee_id, work_date::text AS work_date, check_in, check_out,
                site, site_id, in_source, out_source, early_out, early_reason
           FROM public.attendance_records
          WHERE company_id = $1
            AND to_char(work_date, 'YYYY-MM') = $2
            AND ($3::text IS NULL OR employee_id = $3)
          ORDER BY work_date DESC, check_in DESC NULLS LAST`,
        [companyId, period, callerEmpId]
      ),
      query(
        `SELECT id, event_id, employee_id, site_id, site_name, work_date::text AS work_date,
                mode, source, clock_in_at, clock_out_at, verification_status
           FROM public.attendance_events
          WHERE company_id = $1
            AND to_char(work_date, 'YYYY-MM') = $2
            AND ($3::text IS NULL OR employee_id = $3)
            AND (clock_in_at IS NOT NULL OR clock_out_at IS NOT NULL)
          ORDER BY work_date DESC, COALESCE(clock_out_at, clock_in_at, server_received_at) DESC NULLS LAST`,
        [companyId, period, callerEmpId]
      ).catch(() => ({ rows: [] })),
    ]);

    const records = [
      ...recRes.rows.map((r) => ({
        id: `web-${r.employee_id}-${r.work_date}`,
        employee_id: r.employee_id,
        work_date: r.work_date,
        check_in: r.check_in,
        check_out: r.check_out,
        site: r.site || 'Headquarters',
        site_id: r.site_id,
        source: String(r.in_source || 'web').toUpperCase(),
        mode: String(r.in_source || 'web').toUpperCase() === 'MOBILE' ? 'GPS' : 'WEB',
        verification_status: 'accepted',
        early_out: Boolean(r.early_out),
        early_reason: r.early_reason || null,
      })),
      ...evRes.rows.map((e) => ({
        id: e.event_id || e.id,
        employee_id: e.employee_id,
        work_date: e.work_date,
        check_in: e.clock_in_at,
        check_out: e.clock_out_at,
        site: e.site_name || 'Site',
        site_id: e.site_id,
        source: String(e.source || 'MOBILE').toUpperCase(),
        mode: String(e.mode || 'GPS').toUpperCase(),
        verification_status: e.verification_status || 'accepted',
      })),
    ].sort((a, b) => {
      if (a.work_date !== b.work_date) return a.work_date < b.work_date ? 1 : -1;
      return new Date(b.check_in || 0).getTime() - new Date(a.check_in || 0).getTime();
    });

    res.json({ success: true, period, records });
  })
);

attendanceRouter.get(
  '/sites/config',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const [locs, configured, members, roster] = await Promise.all([
      query('SELECT * FROM public.company_locations WHERE company_id = $1 ORDER BY is_hq DESC, name ASC', [companyId]),
      query('SELECT * FROM public.attendance_sites WHERE company_id = $1', [companyId]),
      query('SELECT site_id, employee_id, effective_from::text AS effective_from, effective_to::text AS effective_to FROM public.attendance_site_members WHERE company_id = $1', [companyId]),
      query('SELECT id, name, role, department FROM public.employee_roster WHERE company_id = $1 ORDER BY name ASC', [companyId]),
    ]);
    res.json({
      success: true,
      locations: locs.rows,
      configuredSites: configured.rows,
      siteMembers: members.rows,
      employees: [{ id: 'EMP-001', name: 'Administrator', role: 'Administrator', department: 'Executive' }, ...roster.rows],
    });
  })
);

attendanceRouter.put(
  '/sites/config',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const sites = Array.isArray(req.body?.sites) ? req.body.sites : [];
    for (const s of sites) {
      if (!s.locationId) continue;
      if (s.enabled === false && s.id) {
        await query('DELETE FROM public.attendance_sites WHERE id = $1 AND company_id = $2', [s.id, companyId]);
        continue;
      }
      const mode = String(s.attendanceMode || s.mode || 'GPS').toUpperCase() === 'MANUAL' ? 'MANUAL' : 'GPS';
      const grace = s.gracePeriodMinutes != null ? Number(s.gracePeriodMinutes) : 15;
      await query(
        `INSERT INTO public.attendance_sites
          (id, company_id, location_id, manager_employee_id, radius_m, start_time, end_time, required_hours, attendance_mode, grace_period_minutes, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         ON CONFLICT (company_id, location_id) DO UPDATE SET
           manager_employee_id = EXCLUDED.manager_employee_id,
           radius_m = EXCLUDED.radius_m,
           start_time = EXCLUDED.start_time,
           end_time = EXCLUDED.end_time,
           required_hours = EXCLUDED.required_hours,
           attendance_mode = EXCLUDED.attendance_mode,
           grace_period_minutes = EXCLUDED.grace_period_minutes,
           updated_at = NOW()`,
        [
          s.id || crypto.randomUUID(),
          companyId,
          s.locationId,
          s.managerEmployeeId || 'EMP-001',
          Number(s.radiusM || 25),
          s.startTime || '09:00',
          s.endTime || '18:00',
          Number(s.requiredHours || 8),
          mode,
          Number.isFinite(grace) ? grace : 15,
          req.auth.userId,
        ]
      );
    }
    res.json({ success: true });
  })
);

attendanceRouter.get(
  '/sites/:siteId',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const siteRes = await query(
      `SELECT s.*, l.name, l.address, l.city, l.country, l.latitude, l.longitude
         FROM public.attendance_sites s
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE s.id = $1 AND s.company_id = $2 LIMIT 1`,
      [req.params.siteId, companyId]
    );
    if (siteRes.rows.length === 0) return res.json({ success: false, message: 'Site not found.' });

    const [membersRes, attRes] = await Promise.all([
      query(
        `SELECT m.employee_id, r.name, r.role, r.department, r.avatar
           FROM public.attendance_site_members m
           LEFT JOIN public.employee_roster r ON r.company_id = m.company_id AND r.id = m.employee_id
          WHERE m.site_id = $1 AND m.company_id = $2`,
        [req.params.siteId, companyId]
      ),
      query(
        `SELECT * FROM public.attendance_records
          WHERE company_id = $1 AND site_id = $2 AND work_date = CURRENT_DATE`,
        [companyId, req.params.siteId]
      ),
    ]);

    res.json({
      success: true,
      site: siteRes.rows[0],
      members: membersRes.rows,
      todayRecords: attRes.rows,
    });
  })
);

attendanceRouter.put(
  '/sites/:siteId/members',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const members = Array.isArray(req.body?.members)
      ? req.body.members
      : (Array.isArray(req.body?.employeeIds) ? req.body.employeeIds : []).map((employeeId) => ({
          employeeId,
          effectiveFrom: null,
          effectiveTo: null,
        }));

    await query('DELETE FROM public.attendance_site_members WHERE site_id = $1 AND company_id = $2', [
      req.params.siteId,
      companyId,
    ]);
    for (const m of members) {
      const empId = m?.employeeId;
      if (!empId) continue;
      const effFrom = m.effectiveFrom && /^\d{4}-\d{2}-\d{2}$/.test(String(m.effectiveFrom)) ? String(m.effectiveFrom) : null;
      const effTo = m.effectiveTo && /^\d{4}-\d{2}-\d{2}$/.test(String(m.effectiveTo)) ? String(m.effectiveTo) : null;
      await query(
        `INSERT INTO public.attendance_site_members (site_id, company_id, employee_id, assigned_by, effective_from, effective_to)
         VALUES ($1,$2,$3,$4,$5::date,$6::date) ON CONFLICT DO NOTHING`,
        [req.params.siteId, companyId, empId, req.auth.userId, effFrom, effTo]
      );
    }
    res.json({ success: true });
  })
);

attendanceRouter.post(
  '/sites/:siteId/transfer',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId, targetSiteId } = req.body || {};
    if (!employeeId || !targetSiteId) {
      return res.json({ success: false, message: 'Employee and target site are required.' });
    }
    await query(
      'DELETE FROM public.attendance_site_members WHERE site_id = $1 AND company_id = $2 AND employee_id = $3',
      [req.params.siteId, req.company.companyId, employeeId]
    );
    await query(
      `INSERT INTO public.attendance_site_members (site_id, company_id, employee_id, assigned_by)
       VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
      [targetSiteId, req.company.companyId, employeeId, req.auth.userId]
    );
    res.json({ success: true });
  })
);

attendanceRouter.get(
  '/sites/:siteId/members/:employeeId',
  asyncHandler(async (req, res) => {
    const records = await query(
      `SELECT * FROM public.attendance_records
        WHERE company_id = $1 AND site_id = $2 AND employee_id = $3
        ORDER BY work_date DESC LIMIT 60`,
      [req.company.companyId, req.params.siteId, req.params.employeeId]
    );
    res.json({ success: true, records: records.rows });
  })
);

async function handleGetMe(req, res) {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const [todayRes, siteRes] = await Promise.all([
    query(
      'SELECT * FROM public.attendance_records WHERE company_id = $1 AND employee_id = $2 AND work_date = CURRENT_DATE LIMIT 1',
      [companyId, employeeId]
    ),
    query(
      `SELECT s.*, l.name, l.address, l.latitude, l.longitude
         FROM public.attendance_site_members m
         JOIN public.attendance_sites s ON s.id = m.site_id
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE m.company_id = $1 AND m.employee_id = $2
        LIMIT 1`,
      [companyId, employeeId]
    ),
  ]);

  res.json({
    success: true,
    employeeId,
    today: todayRes.rows[0] || null,
    site: siteRes.rows[0] || null,
  });
}

async function handlePunchIn(req, res, source = 'web') {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const { latitude, longitude, siteId, siteName } = req.body || {};

  let siteLabel = siteName || 'Headquarters';
  let resolvedSiteId = siteId || null;
  let requiredHours = 8;

  if (resolvedSiteId) {
    const siteRes = await query(
      `SELECT s.id, s.radius_m, s.required_hours, l.name, l.latitude, l.longitude
         FROM public.attendance_sites s
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE s.id = $1 AND s.company_id = $2 LIMIT 1`,
      [resolvedSiteId, companyId]
    );
    if (siteRes.rows.length > 0) {
      const s = siteRes.rows[0];
      siteLabel = s.name;
      requiredHours = Number(s.required_hours || 8);
      const allowedRadiusM = Number(s.radius_m || 25);
      if (latitude != null && longitude != null && s.latitude != null && s.longitude != null) {
        const distanceM = Math.round(
          haversineMeters(Number(latitude), Number(longitude), Number(s.latitude), Number(s.longitude))
        );
        if (distanceM > allowedRadiusM) {
          const metersToMove = Math.max(1, distanceM - allowedRadiusM);
          return res.json({
            success: false,
            code: 'OUTSIDE_GEOFENCE',
            distanceM,
            allowedRadiusM,
            metersToMove,
            siteLatitude: Number(s.latitude),
            siteLongitude: Number(s.longitude),
            siteName: s.name,
            message: `You are ${distanceM}m away from ${s.name}. Move ${metersToMove}m closer (within ${allowedRadiusM}m) to mark attendance.`,
          });
        }
      }
    }
  }

  const ins = await query(
    `INSERT INTO public.attendance_records
      (company_id, employee_id, work_date, check_in, site, site_id, in_latitude, in_longitude, in_source, required_hours)
     VALUES ($1,$2,CURRENT_DATE,NOW(),$3,$4,$5,$6,$7,$8)
     ON CONFLICT (company_id, employee_id, work_date) DO UPDATE SET
       check_in = COALESCE(attendance_records.check_in, NOW()),
       site = EXCLUDED.site,
       site_id = EXCLUDED.site_id
     RETURNING *`,
    [companyId, employeeId, siteLabel, resolvedSiteId, latitude ?? null, longitude ?? null, source, requiredHours]
  );

  res.json({ success: true, record: ins.rows[0] });
}

async function handlePunchOut(req, res, source = 'web') {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const { latitude, longitude, earlyReason } = req.body || {};

  const curRes = await query(
    'SELECT * FROM public.attendance_records WHERE company_id = $1 AND employee_id = $2 AND work_date = CURRENT_DATE LIMIT 1',
    [companyId, employeeId]
  );
  if (curRes.rows.length === 0 || !curRes.rows[0].check_in) {
    return res.json({ success: false, message: 'You have not punched in today.' });
  }
  const cur = curRes.rows[0];
  const workedHours = (Date.now() - new Date(cur.check_in).getTime()) / 3600000;
  const earlyOut = workedHours < Number(cur.required_hours || 8);

  const upd = await query(
    `UPDATE public.attendance_records
        SET check_out = NOW(),
            out_latitude = $1,
            out_longitude = $2,
            out_source = $3,
            early_out = $4,
            early_reason = $5
      WHERE company_id = $6 AND employee_id = $7 AND work_date = CURRENT_DATE
      RETURNING *`,
    [latitude ?? null, longitude ?? null, source, earlyOut, earlyReason || null, companyId, employeeId]
  );

  res.json({ success: true, record: upd.rows[0], earlyOut });
}

attendanceRouter.get('/me', asyncHandler(handleGetMe));
attendanceRouter.post('/punch-in', asyncHandler((req, res) => handlePunchIn(req, res, 'web')));
attendanceRouter.post('/punch-out', asyncHandler((req, res) => handlePunchOut(req, res, 'web')));

// Mobile service routes (exact parity with mobile-service port 8040)
export const mobileServiceRouter = Router();
mobileServiceRouter.use(requireAuth, requireMfa, requireCompany);

mobileServiceRouter.get('/info', (req, res) => {
  res.json({
    success: true,
    service: 'xentra-mobile-api-node',
    version: '1.0.0',
    companyName: req.company.companyName,
  });
});
mobileServiceRouter.get('/attendance/me', asyncHandler(handleGetMe));
mobileServiceRouter.post('/attendance/punch-in', asyncHandler((req, res) => handlePunchIn(req, res, 'mobile')));
mobileServiceRouter.post('/attendance/punch-out', asyncHandler((req, res) => handlePunchOut(req, res, 'mobile')));
