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

async function createPostgresDb(url: string): Promise<Db> {
  const { Pool } = require('pg') as typeof import('pg');
  const pool = new Pool({
    connectionString: url,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    ssl: needsSsl(url) ? { rejectUnauthorized: false } : undefined,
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

export interface CreateDbOptions {
  databaseUrl?: string | null;
  pgliteDir?: string;
}

export async function createDb(options: CreateDbOptions): Promise<Db> {
  if (options.databaseUrl) {
    return createPostgresDb(options.databaseUrl);
  }
  return createEmbeddedDb(options.pgliteDir ?? ':memory:');
}
