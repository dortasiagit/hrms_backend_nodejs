import { Router } from 'express';
import crypto from 'node:crypto';
import multer from 'multer';
import path from 'node:path';
import sanitizeHtml from 'sanitize-html';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin, getActiveCompany } from '../../middleware/auth.js';
import { attachAccessContext, requireHrAdmin, writeAudit } from '../v2/rbac.js';
import {
  saveStorageFile,
  readStorageFile,
  resolveSafeStoragePath,
  sanitizeSegment,
  contentTypeFromName,
  ALLOWED_UPLOAD_SCOPES,
} from '../../utils/storage.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });

// --- Notifications ---
export const notificationsRouter = Router();
notificationsRouter.use(requireAuth, requireMfa);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_NOTIF_TYPES = new Set([
  'system',
  'announcement',
  'leave',
  'claim',
  'payroll',
  'timesheet',
  'document_expiry',
  'attendance',
  'security',
]);

const DEFAULT_PREFS = {
  attendanceAlerts: true,
  earlyPunchOut: true,
  documentExpiry: true,
  leaveUpdates: true,
  claimUpdates: true,
  payrollUpdates: true,
  timesheetUpdates: true,
  supportUpdates: true,
  securityAlerts: true,
  employeeUpdates: true,
  departmentUpdates: true,
  systemAnnouncements: true,
};

function sanitizeInternalLink(raw) {
  const s = String(raw || '').trim();
  if (!s) return '/dashboard/notifications';
  if (s.startsWith('/') && !s.startsWith('//')) return s.slice(0, 240);
  return '/dashboard/notifications';
}

function daysUntilDateStr(dateStr) {
  if (!dateStr) return null;
  const parts = String(dateStr).slice(0, 10).split('-').map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isFinite(n))) return null;
  const target = Date.UTC(parts[0], parts[1] - 1, parts[2]);
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((target - today) / 86400000);
}

notificationsRouter.get(
  '/preferences',
  asyncHandler(async (req, res) => {
    const resDb = await query('SELECT preferences FROM public.notification_preferences WHERE user_id = $1', [
      req.auth.userId,
    ]);
    res.json({
      success: true,
      preferences: { ...DEFAULT_PREFS, ...(resDb.rows[0]?.preferences || {}) },
    });
  })
);

notificationsRouter.put(
  '/preferences',
  asyncHandler(async (req, res) => {
    const raw = req.body?.preferences || req.body || {};
    const prefs = { ...DEFAULT_PREFS };
    for (const key of Object.keys(DEFAULT_PREFS)) {
      if (raw[key] !== undefined) prefs[key] = Boolean(raw[key]);
    }
    await query(
      `INSERT INTO public.notification_preferences (user_id, preferences, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (user_id) DO UPDATE SET preferences = EXCLUDED.preferences, updated_at = NOW()`,
      [req.auth.userId, JSON.stringify(prefs)]
    );
    res.json({ success: true, preferences: prefs });
  })
);

notificationsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const statusFilter = String(req.query.status || 'all').toLowerCase();
    const typeFilter = String(req.query.type || 'all').toLowerCase();
    const q = String(req.query.q || '').trim().toLowerCase();

    const [rows, company] = await Promise.all([
      query(
        `SELECT id, type, title, message, link, created_at AS "createdAt", read_at AS "readAt"
           FROM public.user_notifications
          WHERE user_id = $1
          ORDER BY created_at DESC LIMIT 200`,
        [req.auth.userId]
      ),
      getActiveCompany(req.auth.userId).catch(() => null),
    ]);

    const all = rows.rows;
    const unreadCount = all.filter((n) => !n.readAt).length;
    const readCount = all.length - unreadCount;
    const countsByType = {};
    for (const n of all) {
      countsByType[n.type] = (countsByType[n.type] || 0) + 1;
    }

    const filtered = all.filter((n) => {
      if (statusFilter === 'unread' && n.readAt) return false;
      if (statusFilter === 'read' && !n.readAt) return false;
      if (typeFilter && typeFilter !== 'all' && n.type !== typeFilter) return false;
      if (q) {
        const hay = `${n.title || ''} ${n.message || ''} ${n.type || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    res.json({
      success: true,
      notifications: filtered,
      unreadCount,
      readCount,
      totalCount: all.length,
      countsByType,
      isAdmin: Boolean(company?.isAdmin),
    });
  })
);

notificationsRouter.get(
  '/recipients',
  attachAccessContext,
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.access.companyId;
    const [adminsRes, rosterRes] = await Promise.all([
      query(
        `SELECT DISTINCT cm.user_id AS "userId", cm.role, COALESCE(p.full_name, u.email) AS name, u.email
           FROM public.company_memberships cm
           LEFT JOIN auth.users u ON u.id = cm.user_id
           LEFT JOIN public.profiles p ON p.id = cm.user_id
          WHERE cm.company_id = $1 AND lower(cm.role) IN ('owner', 'admin', 'administrator')`,
        [companyId]
      ).catch(() => ({ rows: [] })),
      query(
        `SELECT r.id AS "employeeId", r.name, r.email, r.department, r.status,
                el.user_id AS "userId", COALESCE(el.blocked, FALSE) AS blocked
           FROM public.employee_roster r
           LEFT JOIN public.employee_logins el
             ON el.company_id = r.company_id AND el.employee_id = r.id
          WHERE r.company_id = $1
          ORDER BY r.name ASC`,
        [companyId]
      ),
    ]);

    res.json({
      success: true,
      adminCount: adminsRes.rows.length,
      employees: rosterRes.rows.map((r) => ({
        employeeId: r.employeeId,
        name: r.name,
        email: r.email,
        department: r.department,
        status: r.status,
        hasLogin: Boolean(r.userId && !r.blocked),
        userId: r.blocked ? null : r.userId,
      })),
    });
  })
);

notificationsRouter.post(
  '/send',
  attachAccessContext,
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.access.companyId;
    const b = req.body || {};
    const target = String(b.target || 'all').toLowerCase();
    const type = ALLOWED_NOTIF_TYPES.has(String(b.type || '').toLowerCase())
      ? String(b.type).toLowerCase()
      : 'announcement';
    const title = String(b.title || '').trim();
    const message = String(b.message || '').trim();
    const link = sanitizeInternalLink(b.link);

    if (!title) return res.status(400).json({ success: false, message: 'Title is required.' });
    if (!message) return res.status(400).json({ success: false, message: 'Message is required.' });
    if (title.length > 160) return res.status(400).json({ success: false, message: 'Title must be 160 characters or fewer.' });
    if (message.length > 1000) return res.status(400).json({ success: false, message: 'Message must be 1000 characters or fewer.' });

    let recipientUserIds = [];
    if (target === 'admins') {
      const r = await query(
        `SELECT DISTINCT user_id FROM public.company_memberships
          WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator')`,
        [companyId]
      );
      recipientUserIds = r.rows.map((x) => x.user_id).filter(Boolean);
    } else if (target === 'employee') {
      const employeeId = String(b.employeeId || '').trim();
      if (!employeeId) {
        return res.status(400).json({ success: false, message: 'Please select an employee recipient.' });
      }
      if (employeeId === 'EMP-001') {
        const adm = await query(
          `SELECT user_id FROM public.company_memberships
            WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator')
            ORDER BY created_at ASC LIMIT 1`,
          [companyId]
        );
        recipientUserIds = adm.rows.map((x) => x.user_id).filter(Boolean);
      } else {
        const el = await query(
          `SELECT user_id FROM public.employee_logins
            WHERE company_id = $1 AND employee_id = $2 AND COALESCE(blocked, FALSE) = FALSE
            LIMIT 1`,
          [companyId, employeeId]
        );
        recipientUserIds = el.rows.map((x) => x.user_id).filter(Boolean);
      }
      if (recipientUserIds.length === 0) {
        return res.status(400).json({
          success: false,
          message: 'Selected employee does not have an active login account to receive in-app notifications.',
        });
      }
    } else {
      const r = await query(
        `SELECT DISTINCT user_id FROM public.company_memberships WHERE company_id = $1`,
        [companyId]
      );
      recipientUserIds = r.rows.map((x) => x.user_id).filter(Boolean);
    }

    recipientUserIds = [...new Set(recipientUserIds)];
    if (recipientUserIds.length === 0) {
      return res.status(400).json({ success: false, message: 'No eligible recipients found.' });
    }

    for (const uid of recipientUserIds) {
      await query(
        `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [crypto.randomUUID(), uid, type, title, message, link]
      );
    }

    await writeAudit({
      companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'notification',
      entityId: target === 'employee' ? String(b.employeeId || '') : target,
      action: 'NOTIFICATION_SENT',
      newValue: { target, type, title, recipientCount: recipientUserIds.length, link },
    }).catch(() => {});

    res.json({
      success: true,
      recipientCount: recipientUserIds.length,
      message: `Notification sent to ${recipientUserIds.length} recipient(s).`,
    });
  })
);

notificationsRouter.post(
  '/test',
  asyncHandler(async (req, res) => {
    const ins = await query(
      `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
       VALUES ($1,$2,'system','Test Notification','Your in-app notification channel is working properly.','/dashboard/notifications')
       RETURNING id, type, title, message, link, created_at AS "createdAt", read_at AS "readAt"`,
      [crypto.randomUUID(), req.auth.userId]
    );
    res.json({ success: true, notification: ins.rows[0] });
  })
);

notificationsRouter.post(
  '/read-all',
  asyncHandler(async (req, res) => {
    const r = await query(
      'UPDATE public.user_notifications SET read_at = NOW() WHERE user_id = $1 AND read_at IS NULL',
      [req.auth.userId]
    );
    res.json({ success: true, updated: r.rowCount || 0 });
  })
);

notificationsRouter.post(
  '/:id/read',
  asyncHandler(async (req, res) => {
    if (!UUID_RE.test(String(req.params.id || ''))) {
      return res.status(400).json({ success: false, message: 'Invalid notification ID.' });
    }
    const r = await query(
      'UPDATE public.user_notifications SET read_at = COALESCE(read_at, NOW()) WHERE id = $1 AND user_id = $2',
      [req.params.id, req.auth.userId]
    );
    if ((r.rowCount || 0) === 0) {
      return res.status(404).json({ success: false, message: 'Notification not found.' });
    }
    res.json({ success: true });
  })
);

notificationsRouter.delete(
  '/',
  asyncHandler(async (req, res) => {
    const readOnly = String(req.query.readOnly || '').toLowerCase() === 'true';
    const r = readOnly
      ? await query('DELETE FROM public.user_notifications WHERE user_id = $1 AND read_at IS NOT NULL', [
          req.auth.userId,
        ])
      : await query('DELETE FROM public.user_notifications WHERE user_id = $1', [req.auth.userId]);
    res.json({ success: true, deleted: r.rowCount || 0 });
  })
);

notificationsRouter.delete(
  '/:id',
  asyncHandler(async (req, res) => {
    if (!UUID_RE.test(String(req.params.id || ''))) {
      return res.status(400).json({ success: false, message: 'Invalid notification ID.' });
    }
    const r = await query('DELETE FROM public.user_notifications WHERE id = $1 AND user_id = $2', [
      req.params.id,
      req.auth.userId,
    ]);
    if ((r.rowCount || 0) === 0) {
      return res.status(404).json({ success: false, message: 'Notification not found.' });
    }
    res.json({ success: true });
  })
);

// --- Employee Document Expiry Alerts ---
export const employeeAlertsRouter = Router();
employeeAlertsRouter.use(requireAuth, requireMfa, requireCompany);

async function fetchExpiryItems(companyId) {
  const [detailsRes, compRes] = await Promise.all([
    query(
      `SELECT d.employee_id, r.name, r.department, r.role,
              d.work_pass_type, d.work_pass_expiry_date::text AS work_pass_expiry_date,
              d.passport_number, d.passport_expiry_date::text AS passport_expiry_date,
              d.identity_doc_type, d.identity_doc_expiry_date::text AS identity_doc_expiry_date
         FROM public.employee_details d
         LEFT JOIN public.employee_roster r ON r.company_id = d.company_id AND r.id = d.employee_id
        WHERE d.company_id = $1
          AND (d.work_pass_expiry_date IS NOT NULL OR d.passport_expiry_date IS NOT NULL OR d.identity_doc_expiry_date IS NOT NULL)`,
      [companyId]
    ),
    query(
      `SELECT c.id, c.employee_id, r.name, r.department, r.role,
              c.record_category, c.title, c.reference_number, c.status,
              c.expiry_date::text AS expiry_date, c.reminder_days_before
         FROM public.employee_compliance_records c
         LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
        WHERE c.company_id = $1 AND c.expiry_date IS NOT NULL`,
      [companyId]
    ).catch(() => ({ rows: [] })),
  ]);

  const items = [];
  for (const d of detailsRes.rows) {
    if (d.work_pass_expiry_date) {
      items.push({
        id: `wp-${d.employee_id}`,
        employeeId: d.employee_id,
        employeeName: d.name || d.employee_id,
        department: d.department || '',
        documentType: d.work_pass_type ? `Work Pass (${d.work_pass_type})` : 'Work Pass',
        reference: '',
        expiryDate: d.work_pass_expiry_date,
        daysRemaining: daysUntilDateStr(d.work_pass_expiry_date),
        source: 'employee_details',
      });
    }
    if (d.passport_expiry_date) {
      items.push({
        id: `pp-${d.employee_id}`,
        employeeId: d.employee_id,
        employeeName: d.name || d.employee_id,
        department: d.department || '',
        documentType: 'Passport',
        reference: d.passport_number || '',
        expiryDate: d.passport_expiry_date,
        daysRemaining: daysUntilDateStr(d.passport_expiry_date),
        source: 'employee_details',
      });
    }
    if (d.identity_doc_expiry_date) {
      items.push({
        id: `id-${d.employee_id}`,
        employeeId: d.employee_id,
        employeeName: d.name || d.employee_id,
        department: d.department || '',
        documentType: d.identity_doc_type || 'Identity Document',
        reference: '',
        expiryDate: d.identity_doc_expiry_date,
        daysRemaining: daysUntilDateStr(d.identity_doc_expiry_date),
        source: 'employee_details',
      });
    }
  }
  for (const c of compRes.rows) {
    items.push({
      id: `cr-${c.id}`,
      employeeId: c.employee_id,
      employeeName: c.name || c.employee_id,
      department: c.department || '',
      documentType: c.title || c.record_category || 'Compliance Document',
      reference: c.reference_number || '',
      expiryDate: c.expiry_date,
      daysRemaining: daysUntilDateStr(c.expiry_date),
      source: 'compliance_record',
    });
  }
  items.sort((a, b) => (a.daysRemaining ?? 99999) - (b.daysRemaining ?? 99999));
  return { rawRows: detailsRes.rows, items };
}

employeeAlertsRouter.get(
  '/documents',
  asyncHandler(async (req, res) => {
    const windowDays = Math.max(1, Math.min(365, Number(req.query.days || 90)));
    const { rawRows, items } = await fetchExpiryItems(req.company.companyId);
    const expiringCount = items.filter((i) => i.daysRemaining !== null && i.daysRemaining <= windowDays).length;
    const expiredCount = items.filter((i) => i.daysRemaining !== null && i.daysRemaining < 0).length;
    res.json({
      success: true,
      alerts: rawRows,
      items,
      summary: { totalTracked: items.length, expiringCount, expiredCount, windowDays },
    });
  })
);

employeeAlertsRouter.post(
  '/documents/notify',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const windowDays = Math.max(1, Math.min(365, Number(req.body?.days || 90)));
    const { items } = await fetchExpiryItems(req.company.companyId);
    const expiring = items.filter((i) => i.daysRemaining !== null && i.daysRemaining <= windowDays);
    const count = expiring.length || Number(req.body?.count || 0);

    const admins = await query(
      `SELECT DISTINCT user_id FROM public.company_memberships
        WHERE company_id = $1 AND lower(role) IN ('owner', 'admin', 'administrator')`,
      [req.company.companyId]
    );
    const recipientIds = admins.rows.length > 0 ? admins.rows.map((r) => r.user_id) : [req.auth.userId];
    const msg =
      count > 0
        ? `Reminder: ${count} employee document(s) are expired or expiring within ${windowDays} day(s).`
        : `No employee documents are currently expiring within ${windowDays} day(s).`;

    for (const uid of recipientIds) {
      await query(
        `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
         VALUES ($1,$2,'document_expiry','Document Expiry Reminder',$3,'/dashboard/notifications?tab=alerts')`,
        [crypto.randomUUID(), uid, msg]
      );
    }
    res.json({ success: true, count, recipientCount: recipientIds.length, message: msg });
  })
);

// --- Support Tickets (backed by support_logs + in-memory ticket store fallback) ---
export const supportRouter = Router();
supportRouter.use(requireAuth, requireMfa, attachAccessContext);

function sanitizeRichText(html) {
  return sanitizeHtml(String(html || ''), {
    allowedTags: sanitizeHtml.defaults.allowedTags.concat(['img', 'h1', 'h2', 'u', 's']),
    allowedAttributes: {
      ...sanitizeHtml.defaults.allowedAttributes,
      img: ['src', 'alt'],
      a: ['href', 'target', 'rel'],
    },
  });
}

supportRouter.get(
  '/tickets',
  asyncHandler(async (req, res) => {
    const rows = req.access.isAdmin
      ? await query(
          `SELECT DISTINCT ON (ticket_reference)
                  ticket_reference AS reference, event_type AS status, actor_name AS "createdBy",
                  actor_email AS "createdByEmail", summary AS title, details, created_at AS "createdAt"
             FROM public.support_logs
            WHERE company_id = $1
            ORDER BY ticket_reference, created_at ASC`,
          [req.access.companyId]
        )
      : await query(
          `SELECT DISTINCT ON (ticket_reference)
                  ticket_reference AS reference, event_type AS status, actor_name AS "createdBy",
                  actor_email AS "createdByEmail", summary AS title, details, created_at AS "createdAt"
             FROM public.support_logs
            WHERE company_id = $1 AND event_type = 'TICKET_CREATED' AND actor_id = $2
            ORDER BY ticket_reference, created_at ASC`,
          [req.access.companyId, req.auth.userId]
        );
    const tickets = rows.rows.map((r) => ({
      reference: r.reference,
      title: r.title,
      description: r.details?.description || '',
      priority: r.details?.priority || 'medium',
      category: r.details?.category || 'General',
      status: r.details?.status || 'open',
      createdBy: r.createdBy,
      createdByEmail: r.createdByEmail,
      createdAt: r.createdAt,
    }));
    res.json({ success: true, tickets });
  })
);

supportRouter.get(
  '/logs',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, ticket_reference AS reference, event_type AS "eventType",
              actor_name AS "actorName", actor_email AS "actorEmail",
              summary, details, created_at AS "createdAt"
         FROM public.support_logs
        WHERE company_id = $1
        ORDER BY created_at DESC LIMIT 200`,
      [req.access.companyId]
    );
    res.json({ success: true, logs: rows.rows });
  })
);

supportRouter.get(
  '/tickets/assignees',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const rows = await query(
      'SELECT id, name, email, role FROM public.employee_roster WHERE company_id = $1 ORDER BY name ASC',
      [req.access.companyId]
    );
    res.json({ success: true, assignees: rows.rows });
  })
);

supportRouter.get(
  '/tickets/:reference',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT * FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at ASC`,
      [req.access.companyId, req.params.reference]
    );
    if (rows.rows.length === 0) return res.json({ success: false, message: 'Ticket not found.' });
    const first = rows.rows[0];
    if (!req.access.isAdmin && String(first.actor_id) !== String(req.auth.userId)) {
      return res.status(403).json({ success: false, message: 'Not authorised to view this ticket.' });
    }
    res.json({
      success: true,
      ticket: {
        reference: first.ticket_reference,
        title: first.summary,
        description: first.details?.description || '',
        priority: first.details?.priority || 'medium',
        category: first.details?.category || 'General',
        status: rows.rows[rows.rows.length - 1].details?.status || first.details?.status || 'open',
        createdBy: first.actor_name,
        createdByEmail: first.actor_email,
        createdAt: first.created_at,
        remarks: rows.rows.slice(1).map((r) => ({
          id: r.id,
          eventType: r.event_type,
          actorName: r.actor_name,
          summary: r.summary,
          details: r.details,
          createdAt: r.created_at,
        })),
      },
    });
  })
);

supportRouter.get(
  '/tickets/:reference/logs',
  asyncHandler(async (req, res) => {
    const ownerRes = await query(
      `SELECT actor_id FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at ASC LIMIT 1`,
      [req.access.companyId, req.params.reference]
    );
    if (ownerRes.rows.length === 0) return res.json({ success: true, logs: [] });
    if (!req.access.isAdmin && String(ownerRes.rows[0].actor_id) !== String(req.auth.userId)) {
      return res.status(403).json({ success: false, message: 'Not authorised to view this ticket.' });
    }
    const rows = await query(
      `SELECT * FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at DESC`,
      [req.access.companyId, req.params.reference]
    );
    res.json({ success: true, logs: rows.rows });
  })
);

supportRouter.post(
  '/tickets',
  upload.array('attachments', 10),
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const title = String(b.title || b.subject || '').trim();
    if (!title) return res.json({ success: false, message: 'Ticket title is required.' });
    const ref = `TKT-${Date.now().toString().slice(-6)}`;
    const details = {
      description: sanitizeRichText(b.description || ''),
      priority: b.priority || 'medium',
      category: b.category || 'General',
      status: 'open',
    };
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'TICKET_CREATED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        ref,
        req.auth.userId,
        b.actorName || req.auth.email,
        req.auth.email,
        title,
        JSON.stringify(details),
      ]
    );
    res.json({ success: true, ticket: { reference: ref, title, ...details } });
  })
);

supportRouter.put(
  '/tickets/:reference',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'TICKET_UPDATED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.params.reference,
        req.auth.userId,
        req.auth.email,
        req.auth.email,
        b.title || 'Ticket updated',
        JSON.stringify({ status: b.status || 'open', priority: b.priority || 'medium' }),
      ]
    );
    res.json({ success: true });
  })
);

supportRouter.post(
  '/tickets/:reference/remarks',
  asyncHandler(async (req, res) => {
    const text = String(req.body?.remark || req.body?.message || '').trim();
    if (!text) return res.json({ success: false, message: 'Remark cannot be empty.' });
    const ownerRes = await query(
      `SELECT actor_id FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at ASC LIMIT 1`,
      [req.access.companyId, req.params.reference]
    );
    if (ownerRes.rows.length === 0) return res.json({ success: false, message: 'Ticket not found.' });
    if (!req.access.isAdmin && String(ownerRes.rows[0].actor_id) !== String(req.auth.userId)) {
      return res.status(403).json({ success: false, message: 'Not authorised to update this ticket.' });
    }
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'REMARK_ADDED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.params.reference,
        req.auth.userId,
        req.auth.email,
        req.auth.email,
        text.slice(0, 120),
        JSON.stringify({ message: sanitizeRichText(text) }),
      ]
    );
    res.json({ success: true });
  })
);

supportRouter.delete(
  '/tickets/:reference',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2', [
      req.access.companyId,
      req.params.reference,
    ]);
    res.json({ success: true });
  })
);

// --- Feedback ---
export const feedbackRouter = Router();
feedbackRouter.use(requireAuth, requireMfa);
const feedbackList = [];

feedbackRouter.get('/', (_req, res) => res.json({ success: true, feedback: feedbackList }));
feedbackRouter.post('/', (req, res) => {
  const item = { id: crypto.randomUUID(), ...req.body, userId: req.auth.userId, createdAt: new Date().toISOString() };
  feedbackList.unshift(item);
  res.json({ success: true, feedback: item });
});

// --- File Upload & Public Serving ---
export const filesRouter = Router();

filesRouter.get(
  '/public/*',
  asyncHandler(async (req, res) => {
    const rel = req.params[0];
    const { full } = resolveSafeStoragePath(rel);
    const folder = path.relative(path.resolve(env.storage.root), full).split(path.sep)[0].replace(/[. ]+$/, '').toLowerCase();
    if (folder === 'private') return res.status(404).end();
    const data = await readStorageFile(rel);
    res.setHeader('Content-Type', contentTypeFromName(rel));
    res.send(data);
  })
);

filesRouter.post(
  '/upload',
  requireAuth,
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const scope = sanitizeSegment(req.body?.scope || 'company-logo');
    if (!ALLOWED_UPLOAD_SCOPES.has(scope)) {
      return res.json({ success: false, message: 'Invalid upload scope.' });
    }
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `${scope}/${sanitizeSegment(req.auth.userId)}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({
      success: true,
      url: saved.publicUrl,
      path: saved.path,
      filename,
      size: req.file.size,
      contentType: req.file.mimetype,
    });
  })
);

filesRouter.post(
  '/exports',
  requireAuth,
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `export/${sanitizeSegment(req.auth.userId)}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({ success: true, url: saved.publicUrl, path: saved.path });
  })
);

export const STORAGE_PUBLIC_BASE = env.storage.publicBaseUrl;
