import type { Server } from 'node:http';
import { buildConfig } from './config';
import { createDb } from './db';
import { runMigrations } from './db/migrate';
import { createApp } from './app';
import { purgeExpiredSessions } from './modules/auth/service';
import { pruneAccountThrottle } from './lib/loginThrottle';

async function main(): Promise<void> {
  // Throws when production configuration is missing or weak (SESSION_SECRET).
  const config = buildConfig();
  // Fails closed in production: a missing or unreachable Postgres aborts startup
  // instead of silently serving from non-durable embedded storage.
  const db = await createDb({
    databaseUrl: config.databaseUrl,
    pgliteDir: config.pgliteDir,
    requirePostgres: config.requirePostgres,
  });

  const migrations = await runMigrations(db);
  if (migrations.applied.length > 0) {
    // eslint-disable-next-line no-console
    console.log(`[cortex] applied migrations: ${migrations.applied.join(', ')}`);
  }
  const purged = await purgeExpiredSessions(db).catch(() => 0);
  if (purged > 0) {
    // eslint-disable-next-line no-console
    console.log(`[cortex] purged ${purged} expired session(s)`);
  }
  const prunedThrottle = await pruneAccountThrottle(db).catch(() => 0);
  if (prunedThrottle > 0) {
    // eslint-disable-next-line no-console
    console.log(`[cortex] pruned ${prunedThrottle} expired login-throttle record(s)`);
  }

  const app = createApp({ db, config });
  const server: Server = app.listen(config.port, config.host, () => {
    // eslint-disable-next-line no-console
    console.log(
      `[cortex] ${config.appVersion} listening on http://${config.host}:${config.port} ` +
        `(env=${config.env}, db=${db.kind}${db.durable ? '' : ' [non-durable]'}, ` +
        `sessionSecret=${config.sessionSecretSource}, trustProxyHops=${config.trustProxyHops})`,
    );
    if (!db.durable) {
      // eslint-disable-next-line no-console
      console.warn(
        '[cortex] storage is NOT durable — data will not survive a restart or redeploy. This is development-only: production refuses to start on the embedded database.',
      );
    }
  });

  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 70_000;

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    // eslint-disable-next-line no-console
    console.log(`[cortex] ${signal} received, shutting down`);
    const force = setTimeout(() => process.exit(1), 15_000);
    force.unref();
    server.close(() => {
      db.close()
        .catch(() => undefined)
        .finally(() => {
          clearTimeout(force);
          process.exit(0);
        });
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

main().catch((error: unknown) => {
  // eslint-disable-next-line no-console
  console.error('[cortex] fatal startup error:', error instanceof Error ? error.message : error);
  process.exit(1);
});
