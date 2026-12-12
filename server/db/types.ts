export type DbKind = 'postgres' | 'embedded-postgres';

export interface Queryable {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  exec(sql: string): Promise<void>;
}

export interface Db extends Queryable {
  /** Which engine is actually serving queries; surfaced in the dashboard. */
  readonly kind: DbKind;
  /** True when data survives a restart (real Postgres with durable storage). */
  readonly durable: boolean;
  withTransaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}
