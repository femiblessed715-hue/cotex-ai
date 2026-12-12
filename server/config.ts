import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/** Minimal .env loader so local development needs no extra dependency. */
function loadDotEnv(file: string): void {
  if (!fs.existsSync(file)) return;
  const text = fs.readFileSync(file, 'utf8');
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (process.env[key] === undefined) process.env[key] = value;
  }
}

export interface Config {
  env: string;
  isProduction: boolean;
  port: number;
  host: string;
  sessionSecret: string;
  secureCookies: boolean;
  sessionCookieName: string;
  sessionTtlHours: number;
  databaseUrl: string | null;
  pgliteDir: string;
  publicDir: string;
  appVersion: string;
  trustProxy: boolean;
  allowInsecureSecret: boolean;
}

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');

function intFromEnv(value: string | undefined, fallback: number): number {
  const parsed = Number.parseInt(value ?? '', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/**
 * Reads a previously generated secret, or creates a new random one with owner-only
 * permissions. Falls back to an ephemeral secret if the path is not writable.
 */
function readOrCreateFileSecret(file: string): string {
  try {
    if (fs.existsSync(file)) {
      const existing = fs.readFileSync(file, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = crypto.randomBytes(48).toString('base64url');
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, generated, { mode: 0o600 });
    return generated;
  } catch (error) {
    // eslint-disable-next-line no-console
    console.warn(
      `[cortex] Could not persist a session secret (${(error as Error).message}); using an ephemeral one.`,
    );
    return crypto.randomBytes(48).toString('base64url');
  }
}

export function buildConfig(overrides: Partial<Config> = {}): Config {
  if (overrides.env === undefined) loadDotEnv(path.join(PROJECT_ROOT, '.env'));

  const env = overrides.env ?? process.env.NODE_ENV ?? 'development';
  const isProduction = env === 'production';

  const pgliteDir =
    overrides.pgliteDir ?? process.env.PGLITE_DIR ?? path.join(PROJECT_ROOT, 'data', 'pglite');

  let sessionSecret = overrides.sessionSecret ?? process.env.SESSION_SECRET ?? '';
  const allowInsecureSecret = !isProduction;

  if (!sessionSecret) {
    // No configured secret: use a random per-instance secret persisted next to the
    // data directory. It is never committed, never in the image and never exposed
    // over HTTP; sessions simply reset if that storage is recreated.
    sessionSecret = readOrCreateFileSecret(path.join(path.dirname(pgliteDir), '.session-secret'));
    // eslint-disable-next-line no-console
    console.warn(
      isProduction
        ? '[cortex] SESSION_SECRET is not set — generated a random instance secret. Set SESSION_SECRET for sessions that survive redeploys.'
        : '[cortex] SESSION_SECRET is not set — using a local instance secret.',
    );
  }

  if (sessionSecret.length < 32) {
    throw new Error('SESSION_SECRET must be at least 32 characters.');
  }

  const databaseUrl = (overrides.databaseUrl ?? process.env.DATABASE_URL ?? '').trim();

  return {
    env,
    isProduction,
    port: overrides.port ?? intFromEnv(process.env.PORT, 3000),
    host: overrides.host ?? '0.0.0.0',
    sessionSecret,
    secureCookies: overrides.secureCookies ?? isProduction,
    sessionCookieName: overrides.sessionCookieName ?? 'cortex_session',
    sessionTtlHours: overrides.sessionTtlHours ?? intFromEnv(process.env.SESSION_TTL_HOURS, 24 * 7),
    databaseUrl: databaseUrl.length > 0 ? databaseUrl : null,
    pgliteDir,
    publicDir: overrides.publicDir ?? path.join(PROJECT_ROOT, 'public'),
    appVersion: overrides.appVersion ?? '0.1.0',
    trustProxy: overrides.trustProxy ?? true,
    allowInsecureSecret,
  };
}
