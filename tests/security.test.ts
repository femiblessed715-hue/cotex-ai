import crypto from 'node:crypto';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildConfig, type Config } from '../server/config';
import { createDb, redactConnectionError } from '../server/db';
import { runMigrations } from '../server/db/migrate';
import { createApp } from '../server/app';
import type { Db } from '../server/db/types';
import { assessSessionSecret, shannonEntropyBitsPerChar } from '../server/lib/secretPolicy';
import {
  accountThrottleKey,
  checkAccountThrottle,
  clearAccountThrottle,
  pruneAccountThrottle,
  registerAccountFailure,
} from '../server/lib/loginThrottle';
import { listAuditEvents, recordAudit } from '../server/lib/audit';
import { encryptSecret, decryptSecret, hashPassword } from '../server/lib/crypto';
import { createSession } from '../server/modules/auth/service';

const TEST_SECRET = 'test-session-secret-value-with-enough-length';
const OWNER_EMAIL = 'owner@cortex.test';
const OWNER_PASSWORD = 'correct-horse-battery-staple';
const MEMBER_EMAIL = 'member@cortex.test';
const MEMBER_PASSWORD = 'member-password-long-enough';

interface Json {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  [key: string]: any;
}

interface Harness {
  baseUrl: string;
  close: () => Promise<void>;
}

async function startApp(db: Db, overrides: Partial<Config> = {}): Promise<Harness> {
  const config = buildConfig({
    env: 'test',
    sessionSecret: TEST_SECRET,
    databaseUrl: null,
    pgliteDir: ':memory:',
    secureCookies: false,
    sessionTtlHours: 2,
    publicDir: path.resolve(process.cwd(), 'public'),
    ...overrides,
  });
  const app = createApp({ db, config });
  const server: Server = await new Promise((resolve) => {
    const listening = app.listen(0, '0.0.0.0', () => resolve(listening));
  });
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function call(
  harness: Harness,
  pathname: string,
  options: { method?: string; body?: unknown; cookie?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: Json | null; cookie: string | null; headers: Headers; text: string }> {
  const headers: Record<string, string> = { Accept: 'application/json', ...(options.headers ?? {}) };
  if (options.cookie) headers.Cookie = options.cookie;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';

  const response = await fetch(`${harness.baseUrl}${pathname}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    redirect: 'manual',
  });

  const text = await response.text();
  let body: Json | null = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text) as Json;
    } catch {
      body = null;
    }
  }
  const raw = (response.headers.getSetCookie?.() ?? [])[0] ?? response.headers.get('set-cookie');
  return {
    status: response.status,
    body,
    cookie: raw ? (raw.split(';')[0] ?? null) : null,
    headers: response.headers,
    text,
  };
}

let db: Db;
let harness: Harness;
let ownerCookie = '';
let memberCookie = '';

beforeAll(async () => {
  db = await createDb({ pgliteDir: ':memory:' });
  await runMigrations(db);
  harness = await startApp(db);

  const setup = await call(harness, '/api/auth/setup', {
    method: 'POST',
    body: { name: 'Femi', email: OWNER_EMAIL, password: OWNER_PASSWORD },
  });
  expect(setup.status).toBe(201);
  ownerCookie = setup.cookie!;

  // A non-administrative account, used to prove role enforcement (403).
  const memberId = crypto.randomUUID();
  await db.query(
    `INSERT INTO users (id, email, name, role, password_hash) VALUES ($1, $2, $3, $4, $5)`,
    [memberId, MEMBER_EMAIL, 'Member', 'member', hashPassword(MEMBER_PASSWORD)],
  );
  const session = await createSession(db, memberId, {
    ip: '203.0.113.10',
    userAgent: 'security-test',
    ttlHours: 2,
  });
  memberCookie = `cortex_session=${session.token}`;
});

afterAll(async () => {
  await harness?.close();
  await db?.close();
});

describe('session secret policy', () => {
  it('accepts a generated secret and rejects weak or placeholder values', () => {
    expect(assessSessionSecret(crypto.randomBytes(48).toString('base64url')).ok).toBe(true);

    const short = assessSessionSecret('too-short');
    expect(short.ok).toBe(false);
    expect(short.reason).toContain('32 characters');

    const placeholder = assessSessionSecret('changeme-changeme-changeme-changeme-000');
    expect(placeholder.ok).toBe(false);
    expect(placeholder.reason).toContain('placeholder');

    const repeated = assessSessionSecret('ab'.repeat(24));
    expect(repeated.ok).toBe(false);

    expect(shannonEntropyBitsPerChar('a'.repeat(64))).toBe(0);
    // The assessment never echoes the value it was given.
    expect(JSON.stringify(assessSessionSecret('changeme-changeme-changeme-changeme-000'))).not.toContain(
      'changeme',
    );
  });

  it('refuses to start in production without SESSION_SECRET', () => {
    expect(() => buildConfig({ env: 'production', sessionSecret: '', databaseUrl: null })).toThrow(
      /SESSION_SECRET is required/,
    );
  });

  it('refuses a weak SESSION_SECRET in production and does not leak it', () => {
    const weak = 'changeme-changeme-changeme-changeme-000';
    let message = '';
    try {
      buildConfig({ env: 'production', sessionSecret: weak, databaseUrl: null });
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/SESSION_SECRET was rejected in production/);
    expect(message).not.toContain(weak);
  });

  it('accepts a strong configured secret and requires Postgres in production', () => {
    const secret = crypto.randomBytes(48).toString('base64url');
    const config = buildConfig({ env: 'production', sessionSecret: secret, databaseUrl: null });
    expect(config.sessionSecretSource).toBe('environment');
    expect(config.requirePostgres).toBe(true);
    expect(config.secureCookies).toBe(true);
    expect(config.trustProxyHops).toBeGreaterThan(0);
  });

  it('derives a stable encryption key from a stable secret across restarts', () => {
    const secret = crypto.randomBytes(48).toString('base64url');
    const stored = encryptSecret('provider-api-key-value', secret);
    // A second "process" with the same configured secret decrypts the same value.
    expect(decryptSecret(stored, secret)).toBe('provider-api-key-value');
    expect(stored).not.toContain('provider-api-key-value');
    // A different secret must not be able to read it.
    expect(() => decryptSecret(stored, crypto.randomBytes(48).toString('base64url'))).toThrow();
  });
});

describe('database fail-closed behaviour', () => {
  it('refuses the embedded engine when Postgres is required', async () => {
    await expect(createDb({ databaseUrl: null, requirePostgres: true })).rejects.toThrow(
      /DATABASE_URL is not set/,
    );
  });

  it('aborts startup when Postgres is unreachable and redacts the credentials', async () => {
    const url = 'postgresql://cortex:supersecretpassword@127.0.0.1:1/postgres';
    let message = '';
    try {
      await createDb({ databaseUrl: url, requirePostgres: true });
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/PostgreSQL is unreachable/);
    expect(message).not.toContain('supersecretpassword');
  });

  it('keeps the embedded engine available for development and reports it as non-durable', async () => {
    const embedded = await createDb({ pgliteDir: ':memory:' });
    expect(embedded.kind).toBe('embedded-postgres');
    expect(embedded.durable).toBe(false);
    await embedded.close();
  });

  it('redacts connection strings from driver messages', () => {
    const redacted = redactConnectionError(
      'connect ECONNREFUSED postgres://user:pw@db.example.com:5432/postgres password=pw',
    );
    expect(redacted).not.toContain('pw@db.example.com');
    expect(redacted).toContain('[redacted]');
  });
});

describe('health endpoint', () => {
  it('reports degraded (not healthy) on non-durable storage', async () => {
    const response = await call(harness, '/healthz');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(response.body?.status).toBe('degraded');
    expect(response.body?.app?.status).toBe('ok');
    expect(response.body?.checks?.database?.status).toBe('ok');
    expect(response.body?.checks?.database?.durable).toBe(false);
    expect(typeof response.body?.checks?.database?.latencyMs).toBe('number');
    expect(response.text).not.toContain('postgres://');
  });

  it('reports healthy when storage is durable', async () => {
    const durable = {
      kind: 'postgres',
      durable: true,
      query: async () => [],
      exec: async () => undefined,
      withTransaction: async <T>(fn: (tx: unknown) => Promise<T>) => fn(durable),
      close: async () => undefined,
    } as unknown as Db;
    const healthy = await startApp(durable);
    try {
      const response = await call(healthy, '/healthz');
      expect(response.status).toBe(200);
      expect(response.body?.status).toBe('healthy');
      expect(response.body?.checks?.database?.durable).toBe(true);
    } finally {
      await healthy.close();
    }
  });

  it('reports unhealthy with 503 and no driver details when the database fails', async () => {
    const broken = {
      kind: 'postgres',
      durable: true,
      query: async () => {
        throw new Error('connect ECONNREFUSED postgres://cortex:pw@10.0.0.5:5432/postgres');
      },
      exec: async () => undefined,
      withTransaction: async () => {
        throw new Error('unreachable');
      },
      close: async () => undefined,
    } as unknown as Db;
    const unhealthy = await startApp(broken);
    try {
      const response = await call(unhealthy, '/healthz');
      expect(response.status).toBe(503);
      expect(response.body?.status).toBe('unhealthy');
      expect(response.body?.checks?.database?.status).toBe('error');
      expect(response.body?.checks?.database?.error).toBe('database_unreachable');
      expect(response.text).not.toContain('ECONNREFUSED');
      expect(response.text).not.toContain('10.0.0.5');
      expect(response.text).not.toContain('pw@');
    } finally {
      await unhealthy.close();
    }
  });
});

describe('settings authorization', () => {
  it('rejects unauthenticated reads with 401', async () => {
    const response = await call(harness, '/api/settings');
    expect(response.status).toBe(401);
    expect(response.text).not.toContain('assistantName');
  });

  it('rejects non-administrative roles with 403', async () => {
    const read = await call(harness, '/api/settings', { cookie: memberCookie });
    expect(read.status).toBe(403);
    expect(read.text).not.toContain('assistantName');

    const write = await call(harness, '/api/settings/identity', {
      method: 'PUT',
      cookie: memberCookie,
      body: {
        assistantName: 'Hijacked',
        tagline: 'x',
        commandPrefix: '.',
        personality: 'professional',
        responseLanguage: 'auto',
        introduction: 'hi',
        groupWelcome: 'hi',
      },
    });
    expect(write.status).toBe(403);
  });

  it('still serves settings to an authorized owner', async () => {
    const response = await call(harness, '/api/settings', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    expect(typeof response.body?.identity?.assistantName).toBe('string');
    expect(response.body?.identity?.assistantName.length).toBeGreaterThan(0);
  });

  it('accepts a valid identity update from an owner', async () => {
    const response = await call(harness, '/api/settings/identity', {
      method: 'PUT',
      cookie: ownerCookie,
      body: {
        assistantName: 'CORTEX',
        tagline: 'Intelligence Behind Every Conversation',
        commandPrefix: '.',
        personality: 'professional',
        responseLanguage: 'auto',
        introduction: 'I am CORTEX, an AI assistant.',
        groupWelcome: 'Welcome to the group.',
      },
    });
    expect(response.status).toBe(200);
    const reread = await call(harness, '/api/settings', { cookie: ownerCookie });
    expect(reread.body?.identity?.commandPrefix).toBe('.');
  });
});

describe('audit integrity', () => {
  it('accepts inserts and reads but rejects UPDATE, DELETE and TRUNCATE', async () => {
    await recordAudit(db, { action: 'test.audit_integrity', outcome: 'success' });
    const before = await listAuditEvents(db, 200);
    expect(before.some((event) => event.action === 'test.audit_integrity')).toBe(true);

    await expect(
      db.query(`UPDATE audit_events SET action = 'tampered' WHERE action = 'test.audit_integrity'`),
    ).rejects.toThrow(/append-only/i);

    await expect(db.query(`DELETE FROM audit_events WHERE action = 'test.audit_integrity'`)).rejects.toThrow(
      /append-only/i,
    );

    await expect(db.query('TRUNCATE audit_events')).rejects.toThrow(/append-only/i);

    // Nothing was modified or removed by the rejected statements.
    const after = await listAuditEvents(db, 200);
    expect(after.some((event) => event.action === 'test.audit_integrity')).toBe(true);
    expect(after.some((event) => event.action === 'tampered')).toBe(false);
    expect(after.length).toBeGreaterThanOrEqual(before.length);
  });

  it('keeps the audit read API available to administrators', async () => {
    const response = await call(harness, '/api/audit?limit=10', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    expect(Array.isArray(response.body?.events)).toBe(true);

    const denied = await call(harness, '/api/audit', { cookie: memberCookie });
    expect(denied.status).toBe(403);
  });
});

describe('login throttling', () => {
  const options = { maxFailures: 3, windowSeconds: 60 };

  it('blocks an account after repeated failures and exposes a bounded retry window', async () => {
    const email = 'throttled@cortex.test';
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const decision = await registerAccountFailure(db, email, options);
      expect(decision.allowed).toBe(attempt < 2 ? true : decision.allowed);
    }
    const blocked = await checkAccountThrottle(db, email, options);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);
    expect(blocked.retryAfterSeconds).toBeLessThanOrEqual(options.windowSeconds);

    // Another account is unaffected: the throttle follows the account, not the IP.
    const other = await checkAccountThrottle(db, 'untouched@cortex.test', options);
    expect(other.allowed).toBe(true);
  });

  it('does not store the plaintext address and never locks permanently', async () => {
    const email = 'expiring@cortex.test';
    await registerAccountFailure(db, email, options);
    const rows = await db.query<{ key: string }>('SELECT key FROM login_throttle');
    expect(rows.some((row) => row.key.includes('@'))).toBe(false);
    expect(rows.some((row) => row.key === accountThrottleKey(email))).toBe(true);

    // Age the window past its duration: the block expires by itself.
    await db.query(
      `UPDATE login_throttle SET window_started_at = now() - interval '10 minutes'
        WHERE key = $1`,
      [accountThrottleKey(email)],
    );
    const afterWindow = await checkAccountThrottle(db, email, options);
    expect(afterWindow.allowed).toBe(true);

    await registerAccountFailure(db, email, options);
    const restarted = await checkAccountThrottle(db, email, options);
    expect(restarted.failures).toBe(1);
  });

  it('clears the window after a successful sign-in and prunes stale rows', async () => {
    const email = 'cleared@cortex.test';
    await registerAccountFailure(db, email, options);
    await clearAccountThrottle(db, email);
    expect((await checkAccountThrottle(db, email, options)).allowed).toBe(true);

    await registerAccountFailure(db, 'stale@cortex.test', options);
    await db.query(
      `UPDATE login_throttle SET last_failure_at = now() - interval '3 days' WHERE key = $1`,
      [accountThrottleKey('stale@cortex.test')],
    );
    expect(await pruneAccountThrottle(db, 24)).toBeGreaterThan(0);
  });

  it('returns 429 with Retry-After instead of unlimited password guessing', async () => {
    const isolated = await startApp(db);
    try {
      let last = await call(isolated, '/api/auth/login', {
        method: 'POST',
        body: { email: MEMBER_EMAIL, password: 'wrong-password-value' },
      });
      let attempts = 1;
      while (last.status === 401 && attempts < 12) {
        last = await call(isolated, '/api/auth/login', {
          method: 'POST',
          body: { email: MEMBER_EMAIL, password: 'wrong-password-value' },
        });
        attempts += 1;
      }
      expect(last.status).toBe(429);
      expect(Number(last.headers.get('retry-after'))).toBeGreaterThan(0);
      expect(last.body?.error?.code).toBe('rate_limited');

      const events = await listAuditEvents(db, 200);
      expect(events.some((event) => event.action === 'auth.login' && event.outcome === 'failure')).toBe(
        true,
      );
    } finally {
      await isolated.close();
    }
  });
});

describe('forwarded-for trust', () => {
  async function loginIp(harnessUnderTest: Harness, header: string): Promise<string | null> {
    await call(harnessUnderTest, '/api/auth/login', {
      method: 'POST',
      body: { email: 'audit-ip@cortex.test', password: 'wrong-password-value' },
      headers: { 'X-Forwarded-For': header },
    });
    const events = await listAuditEvents(db, 200);
    const match = events.find(
      (event) => event.action === 'auth.login' && event.actor_email === 'audit-ip@cortex.test',
    );
    return match?.ip ?? null;
  }

  it('ignores X-Forwarded-For when no proxy is trusted', async () => {
    const direct = await startApp(db, { trustProxy: false, trustProxyHops: 0 });
    try {
      const ip = await loginIp(direct, '198.51.100.7');
      expect(ip).toBe('127.0.0.1');
    } finally {
      await direct.close();
    }
  });

  it('uses the address appended by the trusted proxy, not a client-supplied prefix', async () => {
    const proxied = await startApp(db, { trustProxy: true, trustProxyHops: 1 });
    try {
      const ip = await loginIp(proxied, '198.51.100.7, 203.0.113.9');
      expect(ip).toBe('203.0.113.9');
    } finally {
      await proxied.close();
    }
  });
});
