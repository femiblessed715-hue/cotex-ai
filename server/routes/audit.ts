import { Router } from 'express';
import type { Db } from '../db/types';
import { asyncHandler } from '../lib/http';
import { listAuditEvents } from '../lib/audit';
import { requireRole } from '../middleware/auth';

export function createAuditRouter(db: Db): Router {
  const router = Router();

  router.get(
    '/',
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      const requested = Number.parseInt(String(req.query.limit ?? '50'), 10);
      const limit = Number.isFinite(requested) ? requested : 50;
      const events = await listAuditEvents(db, limit);
      res.json({ events });
    }),
  );

  return router;
}
