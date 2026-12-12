import fs from 'node:fs';
import path from 'node:path';
import type { Db, DbKind, Queryable } from './types';

/* eslint-disable @typescript-eslint/no-explicit-any */

function needsSsl(url: string): boolean {
  if (/sslmode=(require|verify-ca|verify-full)/i.test(url)) return true;
  if (/(supabase\.co|supabase\.com|render\.com|neon\.tech|amazonaws\.com|azure\.com)/i.test(url)) {
    return true;
  }
  return false;
}

/** A PEM CA certificate pasted into an env var may contain literal "\\n" escapes. */
function normalizeCa(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const text = value.includes('\\n') ? value.replace(/\\n/g, '\n') : value;
  return text.includes('BEGIN CERTIFICATE') ? text : undefined;
}

export interface PgConnectionConfig {
  connectionString: string;
  ssl: false | { rejectUnauthorized: boolean; ca?: string };
}

/**
 * Builds a pg connection config that respects the TLS intent of the URL.
 *
 * `pg` treats `sslmode=require` as `verify-full`, which fails against managed
 * Postgres providers that use their own CA ("self-signed certificate in
 * certificate chain"). We therefore strip the SSL query parameters (they would
 * otherwise override this explicit config) and map the mode ourselves:
 *   - `disable`/`allow`      → no TLS
 *   - a CA cert is available → TLS with full verification against that CA
 *   - `verify-full`/`verify-ca` → TLS with system CA verification
 *   - `require`/`prefer`     → encrypted TLS (libpq semantics: CA not verified)
 */
export function resolvePgConnection(
  url: string,
  options: { caCert?: string | null } = {},
): PgConnectionConfig {
  let connectionString = url;
  let sslmode: string | null = null;

  try {
    const parsed = new URL(url);
    sslmode = parsed.searchParams.get('sslmode');
    for (const key of ['sslmode', 'ssl', 'sslrootcert', 'sslcert', 'sslkey', 'uselibpqcompat']) {
      parsed.searchParams.delete(key);
    }
    connectionString = parsed.toString();
  } catch {
    // Not a parseable URL: leave it untouched and rely on the host heuristic below.
  }

  const mode = (sslmode ?? '').toLowerCase();
  const ca = normalizeCa(options.caCert);

  if (mode === 'disable' || mode === 'allow') return { connectionString, ssl: false };
  if (ca) return { connectionString, ssl: { ca, rejectUnauthorized: true } };
  if (mode === 'verify-full' || mode === 'verify-ca') {
    return { connectionString, ssl: { rejectUnauthorized: true } };
  }
  if (mode === 'require' || mode === 'prefer' || needsSsl(connectionString)) {
    return { connectionString, ssl: { rejectUnauthorized: false } };
  }
  return { connectionString, ssl: false };
}

async function createPostgresDb(url: string, caCert?: string | null): Promise<Db> {
  const { Pool } = require('pg') as typeof import('pg');
  const resolved = resolvePgConnection(url, { caCert });
  const pool = new Pool({
    connectionString: resolved.connectionString,
    ssl: resolved.ssl,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  });

  // Fail fast on a bad connection string instead of surfacing it on first request.
  const probe = await pool.connect();
  probe.release();

  const kind: DbKind = 'postgres';
  return {
    kind,
    durable: true,
    async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
      const result = await pool.query(sql, params as any[]);
      return result.rows as T[];
    },
    async exec(sql: string): Promise<void> {
      await pool.query(sql);
    },
    async withTransaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const tx: Queryable = {
          async query<R = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<R[]> {
            const result = await client.query(sql, params as any[]);
            return result.rows as R[];
          },
          async exec(sql: string): Promise<void> {
            await client.query(sql);
          },
        };
        const value = await fn(tx);
        await client.query('COMMIT');
        return value;
      } catch (error) {
        try {
          await client.query('ROLLBACK');
        } catch {
          /* connection already broken */
        }
        throw error;
      } finally {
        client.release();
      }
    },
    async close(): Promise<void> {
      await pool.end();
    },
  };
}

async function createEmbeddedDb(dir: string): Promise<Db> {
  // PGlite is a WASM build of real PostgreSQL, so the schema and SQL dialect are
  // identical to production Postgres. It keeps CORTEX runnable before a managed
  // database is connected, but its storage is only as durable as the host disk.
  const { PGlite } = require('@electric-sql/pglite') as {
    PGlite: new (dataDir?: string) => {
      query<T>(sql: string, params?: unknown[]): Promise<{ rows: T[] }>;
      exec(sql: string): Promise<unknown>;
      close(): Promise<void>;
    };
  };

  if (dir !== ':memory:') {
    fs.mkdirSync(path.dirname(dir), { recursive: true });
  }
  const engine = new PGlite(dir === ':memory:' ? undefined : dir);
  await engine.query('SELECT 1');

  const kind: DbKind = 'embedded-postgres';
  const db: Db = {
    kind,
    durable: dir !== ':memory:',
    async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
      const result = await engine.query<T>(sql, params);
      return result.rows;
    },
    async exec(sql: string): Promise<void> {
      await engine.exec(sql);
    },
    async withTransaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
      await engine.exec('BEGIN');
      try {
        const value = await fn(db);
        await engine.exec('COMMIT');
        return value;
      } catch (error) {
        try {
          await engine.exec('ROLLBACK');
        } catch {
          /* engine already reset */
        }
        throw error;
      }
    },
    async close(): Promise<void> {
      await engine.close();
    },
  };
  return db;
}

/**
 * Removes credentials and host details from a driver error before it is logged.
 * `pg` messages can embed the full connection string, so nothing raw reaches the
 * logs, the health endpoint or an HTTP response.
 */
export function redactConnectionError(message: string): string {
  return message
    .replace(/postgres(?:ql)?:\/\/[^\s'"<>]+/gi, 'postgres://[redacted]')
    .replace(/password\s*=\s*\S+/gi, 'password=[redacted]')
    .replace(/\buser\s*=\s*\S+/gi, 'user=[redacted]')
    .replace(/\bhost\s*=\s*\S+/gi, 'host=[redacted]')
    .replace(/\bport\s*=\s*\S+/gi, 'port=[redacted]')
    .replace(/\bdatabase\s*=\s*\S+/gi, 'database=[redacted]');
}

export interface CreateDbOptions {
  databaseUrl?: string | null;
  pgliteDir?: string;
  /**
   * When true the embedded engine is never used: a missing or unreachable
   * Postgres configuration aborts startup instead of silently running on
   * non-durable storage. Enabled automatically for production.
   */
  requirePostgres?: boolean;
}

export async function createDb(options: CreateDbOptions): Promise<Db> {
  const requirePostgres = options.requirePostgres === true;

  if (!options.databaseUrl) {
    if (requirePostgres) {
      throw new Error(
        'DATABASE_URL is not set. In production CORTEX refuses to start on the embedded database, whose storage is not durable. Configure DATABASE_URL with the Postgres (Supabase) connection string and restart.',
      );
    }
    return createEmbeddedDb(options.pgliteDir ?? ':memory:');
  }

  // Try the provider CA first (full verification), then encrypted-without-CA
  // (libpq `require` semantics) before giving up on the managed database.
  const caCert = process.env.SUPABASE_DB_CA_CERT;
  const attempts: Array<string | null> = caCert ? [caCert, null] : [null];
  let lastError: unknown;

  for (const ca of attempts) {
    try {
      return await createPostgresDb(options.databaseUrl, ca);
    } catch (error) {
      lastError = error;
      // eslint-disable-next-line no-console
      console.error(
        `[cortex] DATABASE_URL connection attempt failed (${redactConnectionError(
          error instanceof Error ? error.message : String(error),
        )}).`,
      );
    }
  }

  const reason = redactConnectionError(
    lastError instanceof Error ? lastError.message : String(lastError),
  );

  if (requirePostgres) {
    // Fail closed: never serve a production deployment from non-durable storage.
    throw new Error(
      `PostgreSQL is unreachable (${reason}). CORTEX refuses to start on the embedded database in production because its storage does not survive a restart. Fix DATABASE_URL connectivity (and SUPABASE_DB_CA_CERT if TLS verification is required), then restart.`,
    );
  }

  // eslint-disable-next-line no-console
  console.error(
    `[cortex] falling back to the embedded database, which is NOT durable (development only). Reason: ${reason}`,
  );
  return createEmbeddedDb(options.pgliteDir ?? ':memory:');
}
