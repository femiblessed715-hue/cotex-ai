import { Router } from 'express';
import { z } from 'zod';
import type { Db } from '../db/types';
import { asyncHandler, clientIp, userAgent } from '../lib/http';
import { HttpError } from '../lib/errors';
import { recordAudit } from '../lib/audit';
import { firstIssue, issuePath } from '../lib/validation';
import { requireRole } from '../middleware/auth';

export const IDENTITY_SETTINGS_KEY = 'identity';

export const identitySchema = z.object({
  assistantName: z.string().trim().min(1).max(40),
  tagline: z.string().trim().min(1).max(120),
  commandPrefix: z.string().trim().min(1).max(3),
  personality: z.enum(['professional', 'friendly', 'concise', 'mentor']),
  responseLanguage: z.enum(['auto', 'en', 'fr', 'es', 'pt', 'ar', 'yo', 'ha', 'ig']),
  introduction: z.string().trim().min(1).max(600),
  groupWelcome: z.string().trim().min(1).max(600),
});

export type IdentitySettings = z.infer<typeof identitySchema>;

export const defaultIdentity: IdentitySettings = {
  assistantName: 'CORTEX',
  tagline: 'Intelligence Behind Every Conversation',
  commandPrefix: '.',
  personality: 'professional',
  responseLanguage: 'auto',
  introduction:
    'I am CORTEX, an AI assistant. I help with group management, learning, and everyday questions — and I will always tell you when I am unsure.',
  groupWelcome: 'Welcome to the group. I am CORTEX, the AI assistant here. Say hello, or type .help to see what I can do.',
};

export async function readIdentity(db: Db): Promise<IdentitySettings> {
  const rows = await db.query<{ value: IdentitySettings }>('SELECT value FROM settings WHERE key = $1', [
    IDENTITY_SETTINGS_KEY,
  ]);
  const stored = rows[0]?.value;
  if (!stored) return { ...defaultIdentity };
  const parsed = identitySchema.safeParse({ ...defaultIdentity, ...stored });
  return parsed.success ? parsed.data : { ...defaultIdentity };
}

export function createSettingsRouter(db: Db): Router {
  const router = Router();

  // Settings are administrative data: reading them requires an authenticated
  // owner/admin, matching the write path. Unauthenticated requests get 401 and
  // other roles get 403 from requireRole.
  router.get(
    '/',
    requireRole('owner', 'admin'),
    asyncHandler(async (_req, res) => {
      res.json({ identity: await readIdentity(db) });
    }),
  );

  router.put(
    '/identity',
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      if (!req.user) throw HttpError.unauthorized();
      const parsed = identitySchema.safeParse(req.body);
      if (!parsed.success) {
        throw HttpError.badRequest(firstIssue(parsed.error), { path: issuePath(parsed.error) });
      }

      await db.query(
        `INSERT INTO settings (key, value, updated_at, updated_by)
         VALUES ($1, $2::jsonb, now(), $3)
         ON CONFLICT (key) DO UPDATE
           SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
        [IDENTITY_SETTINGS_KEY, JSON.stringify(parsed.data), req.user.id],
      );

      await recordAudit(db, {
        action: 'settings.identity.updated',
        actorUserId: req.user.id,
        actorEmail: req.user.email,
        targetType: 'settings',
        targetId: IDENTITY_SETTINGS_KEY,
        ip: clientIp(req),
        userAgent: userAgent(req),
        metadata: { fields: Object.keys(parsed.data) },
      });

      res.json({ identity: parsed.data });
    }),
  );

  return router;
}
