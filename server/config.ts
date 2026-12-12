import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { assessSessionSecret } from './lib/secretPolicy';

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

/**
 * Where the session secret came from. Surfaced in logs and the health endpoint as
 * a non-secret label so an operator can tell a configured deployment from a local
 * development fallback.
 */
export type SessionSecretSource = 'environment' | 'development-file' | 'development-ephemeral';

export interface Config {
  env: string;
  isProduction: boolean;
  port: number;
  host: string;
  sessionSecret: string;
  sessionSecretSource: SessionSecretSource;
  secureCookies: boolean;
  sessionCookieName: string;
  sessionTtlHours: number;
  databaseUrl: string | null;
  /** Production requires Postgres; the embedded engine is development-only. */
  requirePostgres: boolean;
  pgliteDir: string;
  publicDir: string;
  appVersion: string;
  /** Number of reverse-proxy hops trusted for X-Forwarded-For (0 = none). */
  trustProxyHops: number;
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
 * permissions. Returns whether the value was actually persisted, because an
 * unpersisted secret silently invalidates sessions and encrypted credentials on
 * every restart.
 */
function readOrCreateFileSecret(file: string): { secret: string; persisted: boolean } {
  try {
    if (fs.existsSync(file)) {
      const existing = fs.readFileSync(file, 'utf8').trim();
      if (existing.length >= 32) return { secret: existing, persisted: true };
    }
    const generated = crypto.randomBytes(48).toString('base64url');
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, generated, { mode: 0o600 });
    return { secret: generated, persisted: true };
  } catch (error) {
    // eslint-disable-next-line no-console
    console.warn(
      `[cortex] Could not persist a development session secret (${(error as Error).message}); using an ephemeral one. Sessions and encrypted credentials will not survive a restart.`,
    );
    return { secret: crypto.randomBytes(48).toString('base64url'), persisted: false };
  }
}

function hopsFromEnv(value: string | undefined, fallback: number): number {
  const normalized = (value ?? '').trim().toLowerCase();
  if (!normalized) return fallback;
  if (normalized === 'false' || normalized === 'no' || normalized === 'off' || normalized === 'none') {
    return 0;
  }
  const parsed = Number.parseInt(normalized, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

/**
 * Resolves the session secret.
 *
 * Production: `SESSION_SECRET` is mandatory and must pass the entropy policy.
 * CORTEX never generates a production secret at startup, because a fresh value on
 * each container start would invalidate every session and render previously
 * encrypted provider credentials undecryptable. Secret rotation therefore requires
 * an explicit, planned migration — not a redeploy.
 *
 * Development/test: a configured value is used as-is (with a value-free warning
 * when it is weak); otherwise a random secret is created next to the data
 * directory so local sessions survive a restart.
 */
function resolveSessionSecret(input: {
  isProduction: boolean;
  pgliteDir: string;
  override?: string;
}): { secret: string; source: SessionSecretSource } {
  const configured = (input.override ?? process.env.SESSION_SECRET ?? '').trim();

  if (input.isProduction) {
    if (!configured) {
      throw new Error(
        'SESSION_SECRET is required when NODE_ENV=production. Generate one random value (for example 48 random bytes encoded as base64url), store it as a secret in the hosting environment, and keep it stable across deployments: changing it invalidates all sessions and makes stored provider credentials undecryptable.',
      );
    }
    const assessment = assessSessionSecret(configured);
    if (!assessment.ok) {
      // The reason never contains the secret itself.
      throw new Error(
        `SESSION_SECRET was rejected in production: ${assessment.reason}. Use a cryptographically random value (at least ${32} characters, e.g. base64url of 48 random bytes) and set it as a hosting secret. CORTEX will not generate or fall back to a weaker production secret.`,
      );
    }
    return { secret: configured, source: 'environment' };
  }

  if (configured) {
    const assessment = assessSessionSecret(configured);
    if (!assessment.ok) {
      // eslint-disable-next-line no-console
      console.warn(
        `[cortex] SESSION_SECRET is weak for local development (${assessment.reason}). Replace it with a random value before deploying.`,
      );
    }
    return { secret: configured, source: 'environment' };
  }

  // Local development only: the fallback secret is created inside the PGlite data
  // directory (never in a container's root path) so sessions survive a restart.
  const fileSecret = readOrCreateFileSecret(path.join(input.pgliteDir, '.session-secret'));
  // eslint-disable-next-line no-console
  console.warn(
    '[cortex] SESSION_SECRET is not set — using a local development secret. This fallback is never used when NODE_ENV=production.',
  );
  return {
    secret: fileSecret.secret,
    source: fileSecret.persisted ? 'development-file' : 'development-ephemeral',
  };
}

export function buildConfig(overrides: Partial<Config> = {}): Config {
  if (overrides.env === undefined) loadDotEnv(path.join(PROJECT_ROOT, '.env'));

  const env = overrides.env ?? process.env.NODE_ENV ?? 'development';
  const isProduction = env === 'production';

  const pgliteDir =
    overrides.pgliteDir ?? process.env.PGLITE_DIR ?? path.join(PROJECT_ROOT, 'data', 'pglite');

  const { secret: sessionSecret, source: sessionSecretSource } = resolveSessionSecret({
    isProduction,
    pgliteDir,
    override: overrides.sessionSecret,
  });

  const databaseUrl = (overrides.databaseUrl ?? process.env.DATABASE_URL ?? '').trim();

  // Behind a managed reverse proxy exactly one hop is added in front of the app.
  // Extra hops let a client forge X-Forwarded-For, so the default is 1 in
  // production and 0 (ignore the header) for local development.
  const trustProxyHops =
    overrides.trustProxyHops ?? hopsFromEnv(process.env.TRUST_PROXY_HOPS, isProduction ? 1 : 0);

  return {
    env,
    isProduction,
    port: overrides.port ?? intFromEnv(process.env.PORT, 3000),
    host: overrides.host ?? '0.0.0.0',
    sessionSecret,
    sessionSecretSource,
    secureCookies: overrides.secureCookies ?? isProduction,
    sessionCookieName: overrides.sessionCookieName ?? 'cortex_session',
    sessionTtlHours: overrides.sessionTtlHours ?? intFromEnv(process.env.SESSION_TTL_HOURS, 24 * 7),
    databaseUrl: databaseUrl.length > 0 ? databaseUrl : null,
    requirePostgres: overrides.requirePostgres ?? isProduction,
    pgliteDir,
    publicDir: overrides.publicDir ?? path.join(PROJECT_ROOT, 'public'),
    appVersion: overrides.appVersion ?? '0.1.0',
    trustProxyHops,
    trustProxy: overrides.trustProxy ?? trustProxyHops > 0,
    allowInsecureSecret: !isProduction,
  };
}
