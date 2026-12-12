import crypto from 'node:crypto';
import type { Db } from '../db/types';

export type AuditOutcome = 'success' | 'failure';

export interface AuditInput {
  action: string;
  actorUserId?: string | null;
  actorEmail?: string | null;
  targetType?: string | null;
  targetId?: string | null;
  outcome?: AuditOutcome;
  ip?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
}

/**
 * Append-only audit trail. Failures never break the caller: an audit write
 * problem is logged, but a successful action is not rolled back because of it.
 */
export async function recordAudit(db: Db, input: AuditInput): Promise<void> {
  try {
    await db.query(
      `INSERT INTO audit_events
         (id, actor_user_id, actor_email, action, target_type, target_id, outcome, ip, user_agent, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
      [
        crypto.randomUUID(),
        input.actorUserId ?? null,
        input.actorEmail ?? null,
        input.action,
        input.targetType ?? null,
        input.targetId ?? null,
        input.outcome ?? 'success',
        input.ip ?? null,
        input.userAgent ?? null,
        JSON.stringify(input.metadata ?? {}),
      ],
    );
  } catch (error) {
    // eslint-disable-next-line no-console
    console.error('[cortex] audit write failed', { action: input.action, error: (error as Error).message });
  }
}

export interface AuditRow {
  id: string;
  created_at: string;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: string;
  ip: string | null;
  metadata: Record<string, unknown>;
}

export async function listAuditEvents(db: Db, limit = 50): Promise<AuditRow[]> {
  const safeLimit = Math.min(Math.max(limit, 1), 200);
  return db.query<AuditRow>(
    `SELECT id, created_at, actor_email, action, target_type, target_id, outcome, ip, metadata
       FROM audit_events
      ORDER BY created_at DESC
      LIMIT $1`,
    [safeLimit],
  );
}
