import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import type { Db } from './db/types';
import type { Config } from './config';
import { isHttpError } from './lib/errors';
import { isSecureRequest, parseCookies } from './lib/http';
import { resolveSession } from './modules/auth/service';
import { createAuthRouter } from './routes/auth';
import { createOverviewRouter } from './routes/overview';
import { createSessionsRouter } from './routes/sessions';
import { createSettingsRouter } from './routes/settings';
import { createAuditRouter } from './routes/audit';

export interface AppDeps {
  db: Db;
  config: Config;
}

/**
 * Builds the HTTP application. Kept free of listen() so tests can mount it on an
 * ephemeral port and exercise the real middleware chain.
 */
export function createApp({ db, config }: AppDeps): express.Express {
  const app = express();

  app.disable('x-powered-by');
  // Trust exactly the configured number of proxy hops. Express then takes the
  // client address from the right-hand side of X-Forwarded-For, so a client that
  // prepends its own value cannot spoof the address used for rate limiting.
  if (config.trustProxy && config.trustProxyHops > 0) {
    app.set('trust proxy', config.trustProxyHops);
  }

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (config.isProduction) {
      res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    }
    next();
  });

  app.use(express.json({ limit: '64kb' }));

  app.use((req, _res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.sessionCookieName];
    if (!token) {
      next();
      return;
    }
    resolveSession(db, token)
      .then((resolved) => {
        if (resolved) {
          req.user = resolved.user;
          req.sessionContext = resolved.session;
        }
        next();
      })
      .catch(next);
  });

  // Same-origin enforcement for state-changing requests (defence in depth on top
  // of the SameSite session cookie).
  app.use((req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      next();
      return;
    }
    const origin = req.headers.origin;
    if (typeof origin === 'string' && origin.length > 0) {
      let originHost: string | null = null;
      try {
        originHost = new URL(origin).host;
      } catch {
        originHost = null;
      }
      if (!originHost || originHost !== req.headers.host) {
        res.status(403).json({
          error: { code: 'cross_origin_blocked', message: 'Cross-origin request rejected' },
        });
        return;
      }
    }
    next();
  });

  /**
   * Liveness/readiness probe.
   *
   *   healthy   — the process serves requests and storage is durable.
   *   degraded  — serving, but storage is the non-durable embedded engine
   *               (development only; production refuses to start like this).
   *   unhealthy — the database does not answer; returns HTTP 503 so a platform
   *               health check stops routing traffic here.
   *
   * The payload is deliberately narrow: no secrets, no connection strings and no
   * raw driver errors (those are redacted at the source in db/index.ts).
   */
  app.get('/healthz', async (req, res) => {
    const startedAt = Date.now();
    let databaseOk = true;
    try {
      await db.query('SELECT 1');
    } catch {
      databaseOk = false;
    }
    const databaseLatencyMs = Date.now() - startedAt;

    const status: 'healthy' | 'degraded' | 'unhealthy' = !databaseOk
      ? 'unhealthy'
      : db.durable
        ? 'healthy'
        : 'degraded';

    res.status(status === 'unhealthy' ? 503 : 200).json({
      status,
      app: {
        status: 'ok',
        version: config.appVersion,
        environment: config.env,
        uptimeSeconds: Math.floor(process.uptime()),
      },
      checks: {
        database: {
          status: databaseOk ? 'ok' : 'error',
          engine: db.kind,
          durable: db.durable,
          latencyMs: databaseLatencyMs,
          // A stable code, never the driver message.
          ...(databaseOk ? {} : { error: 'database_unreachable' }),
        },
      },
      timestamp: new Date().toISOString(),
      secure: isSecureRequest(req),
    });
  });

  app.use('/api/auth', createAuthRouter(db, config));
  app.use('/api/overview', createOverviewRouter(db, config));
  app.use('/api/sessions', createSessionsRouter(db, config));
  app.use('/api/settings', createSettingsRouter(db));
  app.use('/api/audit', createAuditRouter(db));

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: { code: 'not_found', message: 'Unknown API endpoint' } });
  });

  const indexHtml = path.join(config.publicDir, 'index.html');
  if (fs.existsSync(config.publicDir)) {
    app.use(express.static(config.publicDir, { index: false, maxAge: '1h' }));
  }

  // SPA fallback: every non-API GET renders the dashboard shell.
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      next();
      return;
    }
    if (fs.existsSync(indexHtml)) {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(indexHtml);
      return;
    }
    res
      .status(503)
      .type('text/plain')
      .send('CORTEX dashboard bundle not built. Run `npm run build:web` or use the Vite dev server.');
  });

  app.use((error: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    if (isHttpError(error)) {
      res.status(error.status).json({
        error: { code: error.code, message: error.message, details: error.details },
      });
      return;
    }
    const maybeBodyError = error as { type?: string; status?: number };
    if (maybeBodyError?.type === 'entity.parse.failed') {
      res.status(400).json({ error: { code: 'invalid_json', message: 'Request body is not valid JSON' } });
      return;
    }
    if (maybeBodyError?.type === 'entity.too.large') {
      res.status(413).json({ error: { code: 'payload_too_large', message: 'Request body too large' } });
      return;
    }
    // eslint-disable-next-line no-console
    console.error('[cortex] unhandled request error:', error instanceof Error ? error.message : error);
    res.status(500).json({
      error: { code: 'internal_error', message: 'Something went wrong. The error was logged.' },
    });
  });

  return app;
}
