import crypto from 'node:crypto';
import type { Db } from '../db/types';

/**
 * Account-based login throttling.
 *
 * The IP limiter in `lib/rateLimit.ts` is in-process, so it cannot follow a
 * credential-stuffing run that rotates source addresses, and it does not travel
 * between application instances. This throttle lives in the database, so it is
 * shared by every instance and follows the targeted account instead of the
 * attacker's address.
 *
 * Design constraints:
 *   - **Bounded, never permanent.** A block lasts only until the current window
 *     elapses (15 minutes by default), so an attacker cannot permanently lock an
 *     owner out of their own account.
 *   - **No plaintext identifiers.** The key is a SHA-256 digest of the lower-cased
 *     email address; the table never stores an address.
 *   - **Account existence is not revealed.** Callers return the same generic 429
 *     for unknown and known addresses.
 */

export interface AccountThrottleOptions {
  maxFailures: number;
  windowSeconds: number;
}

export const LOGIN_ACCOUNT_THROTTLE: AccountThrottleOptions = {
  maxFailures: 10,
  windowSeconds: 15 * 60,
};

export interface ThrottleDecision {
  allowed: boolean;
  retryAfterSeconds: number;
  failures: number;
}

export function accountThrottleKey(email: string): string {
  return crypto.createHash('sha256').update(email.trim().toLowerCase()).digest('hex');
}

interface ThrottleRow {
  failures: number;
  window_started_at: string | Date;
}

function decide(row: ThrottleRow | undefined, options: AccountThrottleOptions): ThrottleDecision {
  if (!row) return { allowed: true, retryAfterSeconds: 0, failures: 0 };

  const startedAt = new Date(row.window_started_at).getTime();
  const windowMs = options.windowSeconds * 1000;
  const elapsed = Number.isFinite(startedAt) ? Date.now() - startedAt : windowMs;

  // The window elapsed: the record is historical, not a lockout.
  if (elapsed >= windowMs) return { allowed: true, retryAfterSeconds: 0, failures: 0 };

  if (row.failures < options.maxFailures) {
    return { allowed: true, retryAfterSeconds: 0, failures: row.failures };
  }

  return {
    allowed: false,
    retryAfterSeconds: Math.max(1, Math.ceil((windowMs - elapsed) / 1000)),
    failures: row.failures,
  };
}

/** Reads the current state for an account without consuming a failure. */
export async function checkAccountThrottle(
  db: Db,
  email: string,
  options: AccountThrottleOptions = LOGIN_ACCOUNT_THROTTLE,
): Promise<ThrottleDecision> {
  const rows = await db.query<ThrottleRow>(
    'SELECT failures, window_started_at FROM login_throttle WHERE key = $1',
    [accountThrottleKey(email)],
  );
  return decide(rows[0], options);
}

/**
 * Records a failed attempt atomically and reports whether the account is now
 * throttled. The window restarts after it has elapsed.
 */
export async function registerAccountFailure(
  db: Db,
  email: string,
  options: AccountThrottleOptions = LOGIN_ACCOUNT_THROTTLE,
): Promise<ThrottleDecision> {
  const rows = await db.query<ThrottleRow>(
    `INSERT INTO login_throttle (key, window_started_at, failures, last_failure_at)
     VALUES ($1, now(), 1, now())
     ON CONFLICT (key) DO UPDATE SET
       failures = CASE
         WHEN login_throttle.window_started_at < now() - ($2::text || ' seconds')::interval THEN 1
         ELSE login_throttle.failures + 1
       END,
       window_started_at = CASE
         WHEN login_throttle.window_started_at < now() - ($2::text || ' seconds')::interval THEN now()
         ELSE login_throttle.window_started_at
       END,
       last_failure_at = now()
     RETURNING failures, window_started_at`,
    [accountThrottleKey(email), String(options.windowSeconds)],
  );
  return decide(rows[0], options);
}

/** Clears the failure window after a successful sign-in. */
export async function clearAccountThrottle(db: Db, email: string): Promise<void> {
  await db.query('DELETE FROM login_throttle WHERE key = $1', [accountThrottleKey(email)]);
}

/** Housekeeping: drops windows that ended long ago. */
export async function pruneAccountThrottle(db: Db, olderThanHours = 24): Promise<number> {
  const rows = await db.query<{ key: string }>(
    `DELETE FROM login_throttle
      WHERE last_failure_at < now() - ($1::text || ' hours')::interval
      RETURNING key`,
    [String(olderThanHours)],
  );
  return rows.length;
}
