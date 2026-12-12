import path from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildConfig, type Config } from '../server/config';
import { createDb, resolvePgConnection } from '../server/db';
import { runMigrations } from '../server/db/migrate';
import { createApp } from '../server/app';
import type { Db } from '../server/db/types';

let server: Server;
let baseUrl: string;
let db: Db;
let ownerCookie = '';
let ownerPassword = 'correct-horse-battery-staple';

interface Json {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  [key: string]: any;
}

async function call(
  pathname: string,
  options: { method?: string; body?: unknown; cookie?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: Json | null; cookie: string | null; headers: Headers }> {
  const headers: Record<string, string> = { Accept: 'application/json', ...(options.headers ?? {}) };
  if (options.cookie) headers.Cookie = options.cookie;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';

  const response = await fetch(`${baseUrl}${pathname}`, {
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

  const setCookie = response.headers.getSetCookie?.() ?? [];
  const raw = setCookie[0] ?? response.headers.get('set-cookie');
  const cookie = raw ? raw.split(';')[0] ?? null : null;
  return { status: response.status, body, cookie, headers: response.headers };
}

beforeAll(async () => {
  db = await createDb({ pgliteDir: ':memory:' });
  await runMigrations(db);

  const config: Config = buildConfig({
    env: 'test',
    sessionSecret: 'test-session-secret-value-with-enough-length',
    databaseUrl: null,
    pgliteDir: ':memory:',
    secureCookies: false,
    sessionTtlHours: 2,
    trustProxy: false,
    publicDir: path.resolve(process.cwd(), 'public'),
  });

  const app = createApp({ db, config });
  await new Promise<void>((resolve) => {
    // Bind all interfaces so the same code path is exercised as in production
    // (the container proxy reaches the app over 0.0.0.0:$PORT).
    server = app.listen(0, '0.0.0.0', () => resolve());
  });
  const address = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  await db.close();
});

describe('health and setup', () => {
  it('reports health without authentication', async () => {
    const response = await call('/healthz');
    expect(response.status).toBe(200);
    // The embedded test database is not durable, so the probe reports `degraded`
    // rather than claiming full health.
    expect(response.body?.status).toBe('degraded');
    expect(response.body?.checks?.database?.status).toBe('ok');
    expect(response.body?.checks?.database?.durable).toBe(false);
  });

  it('requires first-run setup before any account exists', async () => {
    const response = await call('/api/auth/status');
    expect(response.status).toBe(200);
    expect(response.body?.needsSetup).toBe(true);
    expect(response.body?.authenticated).toBe(false);
  });

  it('rejects a weak owner password', async () => {
    const response = await call('/api/auth/setup', {
      method: 'POST',
      body: { name: 'Femi', email: 'owner@cortex.test', password: 'short' },
    });
    expect(response.status).toBe(400);
    expect(response.body?.error?.code).toBe('bad_request');
  });

  it('creates the owner account and issues a session cookie', async () => {
    const response = await call('/api/auth/setup', {
      method: 'POST',
      body: { name: 'Femi', email: 'owner@cortex.test', password: ownerPassword },
    });
    expect(response.status).toBe(201);
    expect(response.body?.user?.role).toBe('owner');
    expect(response.cookie).toBeTruthy();
    expect(response.cookie).not.toContain(ownerPassword);
    ownerCookie = response.cookie!;
  });

  it('refuses a second owner account', async () => {
    const response = await call('/api/auth/setup', {
      method: 'POST',
      body: { name: 'Intruder', email: 'intruder@cortex.test', password: 'another-long-password' },
    });
    expect(response.status).toBe(409);
  });

  it('never exposes the password hash', async () => {
    const response = await call('/api/auth/me', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    const serialized = JSON.stringify(response.body);
    expect(serialized).not.toContain('password_hash');
    expect(serialized).not.toContain('scrypt');
  });
});

describe('authentication', () => {
  it('rejects a wrong password and audits the failure', async () => {
    const response = await call('/api/auth/login', {
      method: 'POST',
      body: { email: 'owner@cortex.test', password: 'definitely-not-the-password' },
    });
    expect(response.status).toBe(401);
    expect(response.body?.error?.code).toBe('invalid_credentials');
  });

  it('rejects unauthenticated access to the dashboard API', async () => {
    const response = await call('/api/overview');
    expect(response.status).toBe(401);
  });

  it('signs in with valid credentials', async () => {
    const response = await call('/api/auth/login', {
      method: 'POST',
      body: { email: 'owner@cortex.test', password: ownerPassword },
    });
    expect(response.status).toBe(200);
    expect(response.cookie).toBeTruthy();
  });

  it('blocks state-changing requests from another origin', async () => {
    const response = await call('/api/auth/login', {
      method: 'POST',
      body: { email: 'owner@cortex.test', password: ownerPassword },
      headers: { Origin: 'https://evil.example' },
    });
    expect(response.status).toBe(403);
    expect(response.body?.error?.code).toBe('cross_origin_blocked');
  });
});

describe('overview and audit', () => {
  it('returns real deployment state for an authenticated owner', async () => {
    const response = await call('/api/overview', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    expect(response.body?.system?.status).toBe('operational');
    expect(response.body?.database?.engine).toBe('embedded-postgres');
    expect(response.body?.database?.durable).toBe(false);
    expect(Array.isArray(response.body?.database?.migrations)).toBe(true);
    expect(response.body?.database?.migrations.length).toBeGreaterThan(0);
    expect(response.body?.security?.users).toBe(1);
  });

  it('records security events in the append-only audit log', async () => {
    const response = await call('/api/audit?limit=50', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    const actions = (response.body?.events ?? []).map((event: Json) => event.action);
    expect(actions).toContain('owner.created');
    expect(actions).toContain('auth.login');
    const failures = (response.body?.events ?? []).filter((event: Json) => event.outcome === 'failure');
    expect(failures.length).toBeGreaterThan(0);
  });
});

describe('settings', () => {
  it('returns defaults before anything is saved', async () => {
    const response = await call('/api/settings', { cookie: ownerCookie });
    expect(response.status).toBe(200);
    expect(response.body?.identity?.assistantName).toBe('CORTEX');
  });

  it('rejects an invalid identity payload', async () => {
    const response = await call('/api/settings/identity', {
      method: 'PUT',
      cookie: ownerCookie,
      body: { assistantName: '', tagline: 'x', commandPrefix: '.', personality: 'professional', responseLanguage: 'auto', introduction: 'hi', groupWelcome: 'hi' },
    });
    expect(response.status).toBe(400);
  });

  it('persists a valid identity payload', async () => {
    const identity = {
      assistantName: 'CORTEX',
      tagline: 'Intelligence Behind Every Conversation',
      commandPrefix: '!',
      personality: 'mentor',
      responseLanguage: 'auto',
      introduction: 'I am CORTEX, an AI assistant. I will always say when I am unsure.',
      groupWelcome: 'Welcome. Type !help to see what I can do.',
    };
    const response = await call('/api/settings/identity', {
      method: 'PUT',
      cookie: ownerCookie,
      body: identity,
    });
    expect(response.status).toBe(200);

    const reread = await call('/api/settings', { cookie: ownerCookie });
    expect(reread.body?.identity?.commandPrefix).toBe('!');
    expect(reread.body?.identity?.personality).toBe('mentor');
  });
});

describe('sessions', () => {
  it('lists the current session and revokes it', async () => {
    const listed = await call('/api/sessions', { cookie: ownerCookie });
    expect(listed.status).toBe(200);
    const current = (listed.body?.sessions ?? []).find((session: Json) => session.current);
    expect(current).toBeTruthy();

    const revoked = await call(`/api/sessions/${current.publicId}`, {
      method: 'DELETE',
      cookie: ownerCookie,
    });
    expect(revoked.status).toBe(204);

    const afterRevoke = await call('/api/auth/me', { cookie: ownerCookie });
    expect(afterRevoke.status).toBe(401);
  });
});

describe('postgres connection TLS handling', () => {
  it('strips sslmode so pg cannot force verify-full against a provider CA', () => {
    const resolved = resolvePgConnection(
      'postgresql://user:pass@db.example.com:5432/postgres?sslmode=require&application_name=cortex',
    );
    expect(resolved.connectionString).not.toContain('sslmode');
    expect(resolved.connectionString).toContain('application_name=cortex');
    expect(resolved.ssl).toEqual({ rejectUnauthorized: false });
  });

  it('verifies against a configured CA certificate, including escaped newlines', () => {
    const ca = '-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----';
    const resolved = resolvePgConnection('postgresql://u:p@db.supabase.co:5432/postgres?sslmode=require', {
      caCert: ca,
    });
    expect(resolved.ssl).toMatchObject({ rejectUnauthorized: true });
    expect((resolved.ssl as { ca?: string }).ca).toContain('\nMIIB\n');
  });

  it('keeps strict verification for verify-full and disables TLS on sslmode=disable', () => {
    expect(
      resolvePgConnection('postgresql://u:p@db.example.com:5432/postgres?sslmode=verify-full').ssl,
    ).toEqual({ rejectUnauthorized: true });
    expect(
      resolvePgConnection('postgresql://u:p@localhost:5432/postgres?sslmode=disable').ssl,
    ).toBe(false);
  });
});
