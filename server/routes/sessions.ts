import { Router } from 'express';
import type { Db } from '../db/types';
import type { Config } from '../config';
import { asyncHandler, clientIp, userAgent } from '../lib/http';
import { HttpError } from '../lib/errors';
import { recordAudit } from '../lib/audit';
import { listSessions, revokeSessionByPublicId } from '../modules/auth/service';

export function createSessionsRouter(db: Db, config: Config): Router {
  const router = Router();

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      if (!req.user) throw HttpError.unauthorized();
      const sessions = await listSessions(db, req.user.id, req.sessionContext?.publicId ?? null);
      res.json({ sessions, sessionTtlHours: config.sessionTtlHours });
    }),
  );

  router.delete(
    '/:publicId',
    asyncHandler(async (req, res) => {
      if (!req.user) throw HttpError.unauthorized();
      const rawId = req.params.publicId;
      const publicId = Array.isArray(rawId) ? (rawId[0] ?? '') : rawId;

      const owned = await db.query<{ public_id: string }>(
        'SELECT public_id FROM sessions WHERE public_id = $1 AND user_id = $2',
        [publicId, req.user.id],
      );
      if (owned.length === 0) throw HttpError.notFound('Session not found');

      await revokeSessionByPublicId(db, publicId);
      await recordAudit(db, {
        action: 'session.revoked',
        actorUserId: req.user.id,
        actorEmail: req.user.email,
        targetType: 'session',
        targetId: publicId,
        ip: clientIp(req),
        userAgent: userAgent(req),
      });

      if (publicId === req.sessionContext?.publicId) {
        res.clearCookie(config.sessionCookieName, { path: '/' });
      }
      res.status(204).end();
    }),
  );

  return router;
}
