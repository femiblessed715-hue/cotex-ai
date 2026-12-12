import crypto from 'node:crypto';
import type { Db } from '../../db/types';
import { hashPassword, verifyPassword, verifyPasswordDummy, randomToken, sha256Hex } from '../../lib/crypto';
import { HttpError } from '../../lib/errors';

export type Role = 'owner' | 'admin' | 'member';

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface SessionContext {
  tokenHash: string;
  publicId: string;
  expiresAt: string;
}

export interface SessionView {
  publicId: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  ip: string | null;
  userAgent: string | null;
  current: boolean;
}

const USER_COLUMNS = 'id, email, name, role, is_active, created_at, last_login_at';

export async function countUsers(db: Db): Promise<number> {
  const rows = await db.query<{ count: number }>('SELECT count(*)::int AS count FROM users');
  return rows[0]?.count ?? 0;
}

export async function hasAnyUser(db: Db): Promise<boolean> {
  return (await countUsers(db)) > 0;
}

/**
 * Creates the first owner account. The "no users yet" check runs inside the
 * transaction so two concurrent setup requests cannot both succeed.
 */
export async function createOwner(
  db: Db,
  input: { email: string; name: string; password: string },
): Promise<User> {
  const email = input.email.trim().toLowerCase();
  return db.withTransaction(async (tx) => {
    const rows = await tx.query<{ count: number }>('SELECT count(*)::int AS count FROM users');
    const existing = rows[0]?.count ?? 0;
    if (existing > 0) {
      throw HttpError.conflict('An owner account already exists. Sign in instead.');
    }
    const created = await tx.query<User>(
      `INSERT INTO users (id, email, name, role, password_hash)
       VALUES ($1, $2, $3, 'owner', $4)
       RETURNING ${USER_COLUMNS}`,
      [crypto.randomUUID(), email, input.name.trim(), hashPassword(input.password)],
    );
    return created[0]!;
  });
}

export async function findUserByEmail(db: Db, email: string): Promise<User | null> {
  const rows = await db.query<User>(`SELECT ${USER_COLUMNS} FROM users WHERE lower(email) = lower($1)`, [email]);
  return rows[0] ?? null;
}

export async function authenticate(db: Db, email: string, password: string): Promise<User | null> {
  const row = await db.query<User & { password_hash: string }>(
    `SELECT ${USER_COLUMNS}, password_hash FROM users WHERE lower(email) = lower($1)`,
    [email],
  );
  const user = row[0];
  if (!user) {
    verifyPasswordDummy(password);
    return null;
  }
  if (!verifyPassword(password, user.password_hash)) return null;
  if (!user.is_active) throw HttpError.forbidden('This account is disabled');
  const { password_hash: _ignored, ...safeUser } = user;
  return safeUser;
}

export async function markLogin(db: Db, userId: string): Promise<void> {
  await db.query('UPDATE users SET last_login_at = now(), updated_at = now() WHERE id = $1', [userId]);
}

export async function createSession(
  db: Db,
  userId: string,
  options: { ip?: string | null; userAgent?: string | null; ttlHours: number },
): Promise<{ token: string; session: SessionContext }> {
  const token = randomToken(32);
  const tokenHash = sha256Hex(token);
  const publicId = randomToken(9);
  const rows = await db.query<{ expires_at: string }>(
    `INSERT INTO sessions (token_hash, public_id, user_id, expires_at, ip, user_agent)
     VALUES ($1, $2, $3, now() + ($4 || ' hours')::interval, $5, $6)
     RETURNING expires_at`,
    [tokenHash, publicId, userId, String(options.ttlHours), options.ip ?? null, options.userAgent ?? null],
  );
  return {
    token,
    session: { tokenHash, publicId, expiresAt: rows[0]!.expires_at },
  };
}

export async function resolveSession(
  db: Db,
  token: string,
): Promise<{ user: User; session: SessionContext } | null> {
  const tokenHash = sha256Hex(token);
  const rows = await db.query<User & { public_id: string; expires_at: string }>(
    `SELECT u.id, u.email, u.name, u.role, u.is_active, u.created_at, u.last_login_at,
            s.public_id, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1
        AND s.revoked_at IS NULL
        AND s.expires_at > now()
        AND u.is_active = true`,
    [tokenHash],
  );
  const row = rows[0];
  if (!row) return null;

  // Touch last_seen_at at most once every five minutes to avoid a write per request.
  await db.query(
    `UPDATE sessions SET last_seen_at = now()
      WHERE token_hash = $1 AND last_seen_at < now() - interval '5 minutes'`,
    [tokenHash],
  );

  const { public_id, expires_at, ...user } = row;
  return { user, session: { tokenHash, publicId: public_id, expiresAt: expires_at } };
}

export async function revokeSession(db: Db, tokenHash: string): Promise<void> {
  await db.query('UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL', [
    tokenHash,
  ]);
}

export async function revokeSessionByPublicId(db: Db, publicId: string): Promise<boolean> {
  const rows = await db.query<{ public_id: string }>(
    `UPDATE sessions SET revoked_at = now()
      WHERE public_id = $1 AND revoked_at IS NULL
      RETURNING public_id`,
    [publicId],
  );
  return rows.length > 0;
}

export async function revokeAllSessionsForUser(db: Db, userId: string): Promise<number> {
  const rows = await db.query<{ public_id: string }>(
    `UPDATE sessions SET revoked_at = now()
      WHERE user_id = $1 AND revoked_at IS NULL
      RETURNING public_id`,
    [userId],
  );
  return rows.length;
}

export async function listSessions(
  db: Db,
  userId: string,
  currentPublicId: string | null,
): Promise<SessionView[]> {
  const rows = await db.query<{
    public_id: string;
    created_at: string;
    last_seen_at: string;
    expires_at: string;
    ip: string | null;
    user_agent: string | null;
  }>(
    `SELECT public_id, created_at, last_seen_at, expires_at, ip, user_agent
       FROM sessions
      WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
      ORDER BY last_seen_at DESC`,
    [userId],
  );
  return rows.map((row) => ({
    publicId: row.public_id,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
    expiresAt: row.expires_at,
    ip: row.ip,
    userAgent: row.user_agent,
    current: row.public_id === currentPublicId,
  }));
}

export async function purgeExpiredSessions(db: Db): Promise<number> {
  const rows = await db.query<{ public_id: string }>(
    `DELETE FROM sessions
      WHERE expires_at < now() - interval '30 days'
         OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '30 days')
      RETURNING public_id`,
  );
  return rows.length;
}
