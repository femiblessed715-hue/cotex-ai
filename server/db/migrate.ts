import type { Db } from './types';
import { migrations } from './migrations';

export interface MigrationResult {
  applied: string[];
  alreadyApplied: string[];
}

/** Applies every pending migration exactly once, in version order. */
export async function runMigrations(db: Db): Promise<MigrationResult> {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    text PRIMARY KEY,
      name       text NOT NULL,
      applied_at timestamptz NOT NULL DEFAULT now()
    );
  `);

  const rows = await db.query<{ version: string }>('SELECT version FROM schema_migrations');
  const applied = new Set(rows.map((row) => row.version));

  const newlyApplied: string[] = [];
  const alreadyApplied: string[] = [];

  for (const migration of migrations) {
    if (applied.has(migration.version)) {
      alreadyApplied.push(migration.version);
      continue;
    }
    await db.withTransaction(async (tx) => {
      await tx.exec(migration.sql);
      await tx.query('INSERT INTO schema_migrations (version, name) VALUES ($1, $2)', [
        migration.version,
        migration.name,
      ]);
    });
    newlyApplied.push(migration.version);
  }

  return { applied: newlyApplied, alreadyApplied };
}
