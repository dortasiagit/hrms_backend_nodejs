import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin, requireSuperAdmin, getUserCompanies, getActiveCompany } from '../../middleware/auth.js';
import { issueAccessToken, accessTokenSeconds } from '../../utils/jwt.js';
import { findUserById, toUserBean } from '../auth/authService.js';

export const settingsRouter = Router();
settingsRouter.use(requireAuth, requireMfa, requireCompany);

// --- Company Settings ---
settingsRouter.get(
  '/company',
  asyncHandler(async (req, res) => {
    const [compRes, linksRes] = await Promise.all([
      query('SELECT * FROM public.companies WHERE id = $1 LIMIT 1', [req.company.companyId]),
      query('SELECT id, platform, profile_url AS "profileUrl" FROM public.company_social_links WHERE company_id = $1', [
        req.company.companyId,
      ]),
    ]);
    const c = compRes.rows[0];
    res.json({
      success: true,
      company: c
        ? {
            id: c.id,
            name: c.name,
            legalName: c.legal_name,
            sector: c.sector,
            mobile: c.mobile,
            foundedDate: c.founded_date,
            employeeCount: c.employee_count,
            logoUrl: c.logo_url,
          }
        : null,
      socialLinks: linksRes.rows,
    });
  })
);

settingsRouter.put(
  '/company',
  requireSuperAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const upd = await query(
      `UPDATE public.companies
          SET name = COALESCE($1, name),
              legal_name = COALESCE($2, legal_name),
              sector = COALESCE($3, sector),
              mobile = COALESCE($4, mobile),
              founded_date = COALESCE($5, founded_date),
              employee_count = COALESCE($6, employee_count),
              logo_url = COALESCE($7, logo_url),
              updated_at = NOW()
        WHERE id = $8 RETURNING *`,
      [
        b.name || null,
        b.legalName || null,
        b.sector || null,
        b.mobile || null,
        b.foundedDate || null,
        b.employeeCount ? String(b.employeeCount) : null,
        b.logoUrl || null,
        req.company.companyId,
      ]
    );
    res.json({ success: true, company: upd.rows[0] });
  })
);

// Create a brand-new legal entity / company under the current Super Admin and switch into it
settingsRouter.post(
  '/companies',
  requireSuperAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) {
      return res.status(400).json({ success: false, message: 'Company name is required.' });
    }
    const legalName = String(b.legalName || name).trim() || name;
    const sector = String(b.sector || 'Technology').trim() || 'Technology';
    const mobile = String(b.mobile || '').trim() || null;
    const newCompanyId = crypto.randomUUID();

    await withTransaction(async (client) => {
      await client.query(
        `INSERT INTO public.companies (id, name, legal_name, sector, mobile, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW())`,
        [newCompanyId, name, legalName, sector, mobile]
      );
      // Must match company_memberships_role_check: administrator | manager | member
      // First administrator in a company is automatically resolved as owner & Super Admin
      await client.query(
        `INSERT INTO public.company_memberships (id, company_id, user_id, role)
         VALUES ($1, $2, $3, 'administrator')`,
        [crypto.randomUUID(), newCompanyId, req.auth.userId]
      );
      await client.query(
        'UPDATE public.user_sessions SET active_company_id = $1, last_active = NOW() WHERE id = $2 AND user_id = $3',
        [newCompanyId, req.auth.sessionId, req.auth.userId]
      );
    });

    const [user, company, companies] = await Promise.all([
      findUserById(req.auth.userId),
      getActiveCompany(req.auth.userId, newCompanyId),
      getUserCompanies(req.auth.userId),
    ]);
    const accessToken = await issueAccessToken({
      userId: req.auth.userId,
      email: req.auth.email,
      sessionId: req.auth.sessionId,
      mfaVerified: req.auth.mfaVerified,
      companyId: newCompanyId,
    });

    res.status(201).json({
      success: true,
      company: {
        id: newCompanyId,
        name,
        legalName,
        sector,
        mobile,
      },
      companies,
      accessToken,
      expiresIn: accessTokenSeconds(),
      user: toUserBean(user, {
        companyId: company?.companyId || newCompanyId,
        companyName: company?.companyName || name,
        companyLogoUrl: company?.logoUrl || null,
        companyRole: company?.role || 'administrator',
        loginRole: company?.loginRole || 'Super Admin',
        isAdmin: true,
        isSuperAdmin: true,
        isOwner: true,
        mfaVerified: req.auth.mfaVerified,
      }),
    });
  })
);

// --- Profile Settings ---
const ALLOWED_GENDERS = new Set(['', 'Male', 'Female', 'Non-binary', 'Prefer not to say']);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const MOBILE_RE = /^[+\d()\-\s]{6,20}$/;

function formatProfileRow(p, auth, company) {
  return {
    firstName: p?.first_name || '',
    lastName: p?.last_name || '',
    fullName: p?.full_name || '',
    designation: p?.designation || '',
    nationality: p?.nationality || '',
    mobile: p?.mobile || '',
    dateOfBirth: p?.date_of_birth ? String(p.date_of_birth).slice(0, 10) : '',
    gender: p?.gender || '',
    avatarUrl: p?.avatar_url || null,
    isPublicProfile: p ? Boolean(p.is_public_profile) : true,
    email: auth?.email || '',
    role: company?.role || '',
    isAdmin: Boolean(company?.isAdmin),
    updatedAt: p?.updated_at || null,
  };
}

settingsRouter.get(
  '/profile',
  asyncHandler(async (req, res) => {
    const pRes = await query(
      `SELECT id, first_name, last_name, full_name, designation, nationality,
              mobile, date_of_birth::text AS date_of_birth, gender, avatar_url,
              is_public_profile, updated_at
         FROM public.profiles
        WHERE id = $1
        LIMIT 1`,
      [req.auth.userId]
    );
    res.json({
      success: true,
      profile: formatProfileRow(pRes.rows[0], req.auth, req.company),
    });
  })
);

settingsRouter.put(
  '/profile',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const existingRes = await query(
      `SELECT id, first_name, last_name, full_name, designation, nationality,
              mobile, date_of_birth::text AS date_of_birth, gender, avatar_url,
              is_public_profile
         FROM public.profiles
        WHERE id = $1
        LIMIT 1`,
      [req.auth.userId]
    );
    const cur = existingRes.rows[0] || {};

    const has = (k) => Object.prototype.hasOwnProperty.call(b, k);
    const cleanText = (k, fallback, maxLen = 120) => {
      if (!has(k)) return fallback ?? null;
      const v = String(b[k] ?? '').trim();
      return v ? v.slice(0, maxLen) : null;
    };

    const firstName = cleanText('firstName', cur.first_name, 80);
    const lastName = cleanText('lastName', cur.last_name, 80);
    const designation = cleanText('designation', cur.designation, 120);
    const nationality = cleanText('nationality', cur.nationality, 80);
    const mobile = cleanText('mobile', cur.mobile, 24);
    const dateOfBirth = has('dateOfBirth')
      ? (String(b.dateOfBirth || '').trim() || null)
      : (cur.date_of_birth || null);
    const gender = has('gender')
      ? (String(b.gender || '').trim() || null)
      : (cur.gender || null);
    const isPublicProfile =
      has('isPublicProfile') && req.company.isAdmin
        ? Boolean(b.isPublicProfile)
        : (cur.is_public_profile !== undefined ? Boolean(cur.is_public_profile) : true);

    if (!firstName) {
      return res.status(400).json({ success: false, message: 'First name is required.' });
    }
    if (mobile && !MOBILE_RE.test(mobile)) {
      return res.status(400).json({ success: false, message: 'Enter a valid mobile number (digits, +, -, spaces).' });
    }
    if (dateOfBirth) {
      if (!DATE_RE.test(dateOfBirth) || Number.isNaN(Date.parse(`${dateOfBirth}T00:00:00Z`))) {
        return res.status(400).json({ success: false, message: 'Date of birth must be a valid YYYY-MM-DD date.' });
      }
      const todayIso = new Date().toISOString().slice(0, 10);
      if (dateOfBirth > todayIso) {
        return res.status(400).json({ success: false, message: 'Date of birth cannot be in the future.' });
      }
    }
    if (gender && !ALLOWED_GENDERS.has(gender)) {
      return res.status(400).json({ success: false, message: 'Invalid gender selection.' });
    }

    let avatarUrl = cur.avatar_url || null;
    if (b.removeAvatar) {
      avatarUrl = null;
    } else if (has('avatarUrl')) {
      const candidate = String(b.avatarUrl || '').trim();
      if (!candidate) {
        avatarUrl = null;
      } else if (/^https?:\/\//i.test(candidate) || (candidate.startsWith('/') && !candidate.startsWith('//'))) {
        avatarUrl = candidate.slice(0, 500);
      } else {
        return res.status(400).json({ success: false, message: 'Avatar URL must be a valid http(s) or relative path.' });
      }
    }

    const fullName = `${firstName} ${lastName || ''}`.trim();

    const upd = await query(
      `INSERT INTO public.profiles (
         id, first_name, last_name, full_name, designation, nationality,
         mobile, date_of_birth, gender, avatar_url, is_public_profile, updated_at
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
       ON CONFLICT (id) DO UPDATE SET
         first_name = EXCLUDED.first_name,
         last_name = EXCLUDED.last_name,
         full_name = EXCLUDED.full_name,
         designation = EXCLUDED.designation,
         nationality = EXCLUDED.nationality,
         mobile = EXCLUDED.mobile,
         date_of_birth = EXCLUDED.date_of_birth,
         gender = EXCLUDED.gender,
         avatar_url = EXCLUDED.avatar_url,
         is_public_profile = EXCLUDED.is_public_profile,
         updated_at = NOW()
       RETURNING id, first_name, last_name, full_name, designation, nationality,
                 mobile, date_of_birth::text AS date_of_birth, gender, avatar_url,
                 is_public_profile, updated_at`,
      [
        req.auth.userId,
        firstName,
        lastName,
        fullName,
        designation,
        nationality,
        mobile,
        dateOfBirth,
        gender,
        avatarUrl,
        isPublicProfile,
      ]
    );

    await query(
      `UPDATE auth.users
          SET raw_user_meta_data = COALESCE(raw_user_meta_data, '{}'::jsonb) || jsonb_build_object('full_name', $1::text),
              updated_at = NOW()
        WHERE id = $2`,
      [fullName, req.auth.userId]
    ).catch(() => {});

    res.json({
      success: true,
      profile: formatProfileRow(upd.rows[0], req.auth, req.company),
    });
  })
);

const DECIMAL_COORD_REGEX = /^-?\d+(\.\d+)?$/;

function parseCoord(val, min, max, label) {
  if (val === undefined || val === null || String(val).trim() === '') return { value: null };
  const s = String(val).trim();
  if (!DECIMAL_COORD_REGEX.test(s)) {
    return { error: `${label} must be a decimal number only (no letters or symbols).` };
  }
  const n = Number(s);
  if (!Number.isFinite(n) || n < min || n > max) {
    return { error: `${label} must be a valid number between ${min} and ${max}.` };
  }
  return { value: Number(n.toFixed(6)) };
}

// --- Company Locations ---
settingsRouter.get(
  '/locations',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, name, address, city, country, latitude, longitude, place_id AS "placeId",
              is_hq AS "isHq", created_at AS "createdAt"
         FROM public.company_locations
        WHERE company_id = $1
        ORDER BY is_hq DESC, name ASC`,
      [req.company.companyId]
    );
    res.json({ success: true, locations: rows.rows });
  })
);

settingsRouter.post(
  '/locations',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    if (!String(b.name || '').trim()) return res.json({ success: false, message: 'Location name is required.' });
    const lat = parseCoord(b.latitude, -90, 90, 'Latitude');
    if (lat.error) return res.json({ success: false, message: lat.error });
    const lng = parseCoord(b.longitude, -180, 180, 'Longitude');
    if (lng.error) return res.json({ success: false, message: lng.error });

    const locationId = crypto.randomUUID();
    const ins = await query(
      `INSERT INTO public.company_locations
        (id, company_id, name, address, city, country, latitude, longitude, place_id, is_hq, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [
        locationId,
        req.company.companyId,
        String(b.name).trim(),
        b.address || '',
        b.city || '',
        b.country || '',
        lat.value,
        lng.value,
        b.placeId || null,
        Boolean(b.isHq),
        req.auth.userId,
      ]
    );

    // Automatically enable every newly added company location as a selectable attendance site (GPS, 25m default)
    // so it appears immediately in Employees → Assign Working Site & Attendance without a separate manual step.
    await query(
      `INSERT INTO public.attendance_sites
        (id, company_id, location_id, manager_employee_id, radius_m, start_time, end_time, required_hours, attendance_mode, grace_period_minutes, created_by)
       VALUES ($1,$2,$3,'EMP-001',25,'09:00','18:00',8,'GPS',15,$4)
       ON CONFLICT (company_id, location_id) DO NOTHING`,
      [crypto.randomUUID(), req.company.companyId, locationId, req.auth.userId]
    ).catch((err) => {
      console.warn('[LOCATION AUTO-SITE]', err.message);
    });

    res.json({ success: true, location: ins.rows[0] });
  })
);

settingsRouter.put(
  '/locations/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const hasLat = b.latitude !== undefined;
    const hasLng = b.longitude !== undefined;
    const lat = hasLat ? parseCoord(b.latitude, -90, 90, 'Latitude') : { value: null };
    if (lat.error) return res.json({ success: false, message: lat.error });
    const lng = hasLng ? parseCoord(b.longitude, -180, 180, 'Longitude') : { value: null };
    if (lng.error) return res.json({ success: false, message: lng.error });

    const upd = await query(
      `UPDATE public.company_locations
          SET name = COALESCE($1, name),
              address = COALESCE($2, address),
              city = COALESCE($3, city),
              country = COALESCE($4, country),
              latitude = CASE WHEN $10 THEN $5 ELSE latitude END,
              longitude = CASE WHEN $11 THEN $6 ELSE longitude END,
              is_hq = COALESCE($7, is_hq),
              updated_at = NOW()
        WHERE id = $8 AND company_id = $9
        RETURNING *`,
      [
        b.name != null && String(b.name).trim() ? String(b.name).trim() : null,
        b.address !== undefined ? b.address : null,
        b.city !== undefined ? b.city : null,
        b.country !== undefined ? b.country : null,
        lat.value,
        lng.value,
        b.isHq !== undefined ? Boolean(b.isHq) : null,
        req.params.id,
        req.company.companyId,
        hasLat,
        hasLng,
      ]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Location not found.' });
    res.json({ success: true, location: upd.rows[0] });
  })
);

settingsRouter.delete(
  '/locations/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.company_locations WHERE id = $1 AND company_id = $2', [
      req.params.id,
      req.company.companyId,
    ]);
    res.json({ success: true });
  })
);

// --- Sites Overview ---
export const sitesRouter = Router();
sitesRouter.use(requireAuth, requireMfa, requireCompany);

sitesRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, name, address, city, country, latitude, longitude, is_hq AS "isHq"
         FROM public.company_locations
        WHERE company_id = $1
        ORDER BY is_hq DESC, name ASC`,
      [req.company.companyId]
    );
    res.json({ success: true, sites: rows.rows });
  })
);
