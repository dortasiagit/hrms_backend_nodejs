import { verifyAccessToken } from '../utils/jwt.js';
import { query } from '../db/pool.js';

export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ success: false, message: 'Authentication required.' });
    }
    const token = authHeader.slice(7).trim();
    const payload = await verifyAccessToken(token);

    req.auth = {
      userId: String(payload.sub),
      email: String(payload.email || ''),
      sessionId: String(payload.sid || ''),
      mfaVerified: Boolean(payload.mfa),
      companyId: payload.cid ? String(payload.cid) : null,
      claims: payload,
    };
    return next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired access token.' });
  }
}

export function requireMfa(req, res, next) {
  if (!req.auth) {
    return res.status(401).json({ success: false, message: 'Authentication required.' });
  }
  if (!req.auth.mfaVerified) {
    return res.status(403).json({
      success: false,
      message: 'Complete the second-factor check first.',
      requiresMfa: true,
    });
  }
  return next();
}

/**
 * List all companies a user can access via active memberships or non-blocked employee logins.
 */
export async function getUserCompanies(userId) {
  const res = await query(
    `SELECT cm.company_id AS id, c.name, c.legal_name AS "legalName", c.logo_url AS "logoUrl",
            cm.role, el.employee_id AS "employeeId", el.login_role AS "loginRole",
            cm.created_at
       FROM public.company_memberships cm
       JOIN public.companies c ON c.id = cm.company_id
       LEFT JOIN public.employee_logins el
         ON el.company_id = cm.company_id AND el.user_id = cm.user_id
      WHERE cm.user_id = $1
        AND (el.blocked IS NULL OR el.blocked = FALSE)
      ORDER BY cm.created_at ASC`,
    [userId]
  );
  return res.rows.map((r) => ({
    id: r.id,
    name: r.name,
    legalName: r.legalName,
    logoUrl: r.logoUrl,
    role: r.role,
    loginRole: r.loginRole || r.role,
    employeeId: r.employeeId || null,
  }));
}

/**
 * Look up the caller's active company membership.
 * Honours preferredCompanyId (from JWT `cid` / `user_sessions.active_company_id`) when the user belongs to it.
 */
export async function getActiveCompany(userId, preferredCompanyId = null) {
  const baseQuery = `SELECT cm.company_id, cm.role, cm.role_source, cm.created_at,
            c.name AS company_name, c.legal_name AS legal_company_name,
            c.logo_url, c.sector, c.mobile, c.founded_date, c.employee_count,
            el.login_role,
            (
              SELECT owner_cm.user_id
                FROM public.company_memberships owner_cm
               WHERE owner_cm.company_id = cm.company_id
                 AND lower(owner_cm.role) IN ('owner', 'admin', 'administrator', 'super_admin')
               ORDER BY owner_cm.created_at ASC
               LIMIT 1
            ) AS owner_user_id
       FROM public.company_memberships cm
       JOIN public.companies c ON c.id = cm.company_id
       LEFT JOIN public.employee_logins el
         ON el.company_id = cm.company_id AND el.user_id = cm.user_id
      WHERE cm.user_id = $1`;
  let res = preferredCompanyId
    ? await query(`${baseQuery} AND cm.company_id = $2 LIMIT 1`, [userId, preferredCompanyId])
    : { rows: [] };
  if (res.rows.length === 0) {
    res = await query(`${baseQuery} ORDER BY cm.created_at ASC LIMIT 1`, [userId]);
  }
  if (res.rows.length === 0) return null;
  const row = res.rows[0];
  const roleLower = String(row.role || '').toLowerCase();
  const isAdmin = ['owner', 'admin', 'administrator', 'hr_admin', 'super_admin'].includes(roleLower);
  const isOwner = row.owner_user_id != null && String(row.owner_user_id) === String(userId);
  const isSuperAdmin =
    isAdmin &&
    (isOwner ||
      ['owner', 'super_admin'].includes(roleLower) ||
      String(row.login_role || '') === 'Super Admin');

  return {
    companyId: row.company_id,
    role: row.role,
    roleSource: row.role_source,
    loginRole: isSuperAdmin ? 'Super Admin' : isAdmin ? 'Admin' : 'Employee',
    isAdmin,
    isSuperAdmin,
    isOwner,
    companyName: row.company_name,
    legalCompanyName: row.legal_company_name,
    logoUrl: row.logo_url,
    sector: row.sector,
    mobile: row.mobile,
    foundedDate: row.founded_date,
    employeeCount: row.employee_count,
  };
}

export async function requireCompany(req, res, next) {
  try {
    const company = await getActiveCompany(req.auth.userId, req.auth.companyId);
    if (!company) {
      return res.status(403).json({
        success: false,
        message: 'Complete company onboarding first.',
      });
    }
    req.company = company;
    return next();
  } catch (err) {
    return next(err);
  }
}

export function requireAdmin(req, res, next) {
  if (!req.company?.isAdmin) {
    return res.status(403).json({
      success: false,
      message: 'Administrator access is required.',
    });
  }
  return next();
}

export function requireSuperAdmin(req, res, next) {
  if (!req.company?.isSuperAdmin) {
    return res.status(403).json({
      success: false,
      message: 'Super Admin access is required for this action.',
    });
  }
  return next();
}

export async function recordSecurityLog(userId, eventType, description) {
  try {
    await query('SELECT public.record_security_log($1, $2, $3)', [
      userId,
      eventType,
      description,
    ]);
  } catch (err) {
    // Fallback direct insert if eventType is outside the legacy function's allowlist
    try {
      await query(
        'INSERT INTO public.security_logs (user_id, event_type, description) VALUES ($1, $2, $3)',
        [userId, eventType, description]
      );
    } catch {
      console.warn('[SEC-LOG] skipped:', eventType, err.message);
    }
  }
}
