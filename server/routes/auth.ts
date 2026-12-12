import { Router, type Response } from 'express';
import { z } from 'zod';
import type { Db } from '../db/types';
import type { Config } from '../config';
import { asyncHandler, clientIp, userAgent } from '../lib/http';
import { HttpError } from '../lib/errors';
import { RateLimiter } from '../lib/rateLimit';
import { emailField, firstIssue } from '../lib/validation';
import { recordAudit } from '../lib/audit';
import {
  clearAccountThrottle,
  checkAccountThrottle,
  registerAccountFailure,
} from '../lib/loginThrottle';
import {
  authenticate,
  countUsers,
  createOwner,
  createSession,
  markLogin,
  revokeSession,
} from '../modules/auth/service';

const setupSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(80),
  email: emailField,
  password: z.string().min(12, 'Use at least 12 characters').max(200),
});

const loginSchema = z.object({
  email: emailField,
  password: z.string().min(1, 'Password is required').max(200),
});

function setSessionCookie(res: Response, config: Config, token: string): void {
  res.cookie(config.sessionCookieName, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.secureCookies,
    path: '/',
    maxAge: config.sessionTtlHours * 60 * 60 * 1000,
  });
}

export function createAuthRouter(db: Db, config: Config): Router {
  const router = Router();
  const loginLimiter = new RateLimiter(8, 15 * 60 * 1000);
  const setupLimiter = new RateLimiter(5, 60 * 60 * 1000);

  router.get(
    '/status',
    asyncHandler(async (req, res) => {
      const total = await countUsers(db);
      res.json({
        needsSetup: total === 0,
        authenticated: Boolean(req.user),
        user: req.user
          ? { id: req.user.id, email: req.user.email, name: req.user.name, role: req.user.role }
          : null,
      });
    }),
  );

  router.post(
    '/setup',
    asyncHandler(async (req, res) => {
      const ip = clientIp(req) ?? 'unknown';
      const limit = setupLimiter.check(`setup:${ip}`);
      if (!limit.allowed) {
        throw HttpError.tooManyRequests('Too many setup attempts. Try again later.', limit.retryAfterSeconds);
      }

      const parsed = setupSchema.safeParse(req.body);
      if (!parsed.success) throw HttpError.badRequest(firstIssue(parsed.error));

      const owner = await createOwner(db, parsed.data);
      const { token } = await createSession(db, owner.id, {
        ip: clientIp(req),
        userAgent: userAgent(req),
        ttlHours: config.sessionTtlHours,
      });
      setSessionCookie(res, config, token);
      await markLogin(db, owner.id);
      await recordAudit(db, {
        action: 'owner.created',
        actorUserId: owner.id,
        actorEmail: owner.email,
        targetType: 'user',
        targetId: owner.id,
        ip: clientIp(req),
        userAgent: userAgent(req),
      });
      res.status(201).json({
        user: { id: owner.id, email: owner.email, name: owner.name, role: owner.role },
      });
    }),
  );

  router.post(
    '/login',
    asyncHandler(async (req, res) => {
      const ip = clientIp(req) ?? 'unknown';
      const limit = loginLimiter.check(`login:${ip}`);
      if (!limit.allowed) {
        await recordAudit(db, {
          action: 'auth.login',
          outcome: 'failure',
          ip,
          userAgent: userAgent(req),
          metadata: { reason: 'rate_limited' },
        });
        res.setHeader('Retry-After', String(limit.retryAfterSeconds));
        throw HttpError.tooManyRequests(
          'Too many sign-in attempts. Please wait before trying again.',
          limit.retryAfterSeconds,
        );
      }

      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) throw HttpError.badRequest(firstIssue(parsed.error));

      // Account-based throttle, in addition to the per-IP limiter above. It is
      // stored in the database, so it is shared by every application instance and
      // cannot be bypassed by rotating source addresses. The block expires with
      // the window (15 minutes), so it cannot be used to lock an owner out
      // permanently.
      const accountLimit = await checkAccountThrottle(db, parsed.data.email);
      if (!accountLimit.allowed) {
        await recordAudit(db, {
          action: 'auth.login',
          outcome: 'failure',
          actorEmail: parsed.data.email,
          ip: clientIp(req),
          userAgent: userAgent(req),
          metadata: { reason: 'account_throttled' },
        });
        res.setHeader('Retry-After', String(accountLimit.retryAfterSeconds));
        throw HttpError.tooManyRequests(
          'Too many failed sign-in attempts for this account. Try again later.',
          accountLimit.retryAfterSeconds,
        );
      }

      const user = await authenticate(db, parsed.data.email, parsed.data.password);
      if (!user) {
        const failure = await registerAccountFailure(db, parsed.data.email);
        await recordAudit(db, {
          action: 'auth.login',
          outcome: 'failure',
          actorEmail: parsed.data.email,
          ip: clientIp(req),
          userAgent: userAgent(req),
          metadata: { reason: 'invalid_credentials' },
        });
        if (!failure.allowed) {
          res.setHeader('Retry-After', String(failure.retryAfterSeconds));
          throw HttpError.tooManyRequests(
            'Too many failed sign-in attempts for this account. Try again later.',
            failure.retryAfterSeconds,
          );
        }
        throw new HttpError(401, 'invalid_credentials', 'Email or password is incorrect');
      }

      await clearAccountThrottle(db, parsed.data.email).catch(() => undefined);
      loginLimiter.reset(`login:${ip}`);
      const { token } = await createSession(db, user.id, {
        ip: clientIp(req),
        userAgent: userAgent(req),
        ttlHours: config.sessionTtlHours,
      });
      setSessionCookie(res, config, token);
      await markLogin(db, user.id);
      await recordAudit(db, {
        action: 'auth.login',
        actorUserId: user.id,
        actorEmail: user.email,
        ip: clientIp(req),
        userAgent: userAgent(req),
      });
      res.json({ user: { id: user.id, email: user.email, name: user.name, role: user.role } });
    }),
  );

  router.post(
    '/logout',
    asyncHandler(async (req, res) => {
      if (req.sessionContext) {
        await revokeSession(db, req.sessionContext.tokenHash);
        await recordAudit(db, {
          action: 'auth.logout',
          actorUserId: req.user?.id ?? null,
          actorEmail: req.user?.email ?? null,
          ip: clientIp(req),
          userAgent: userAgent(req),
        });
      }
      res.clearCookie(config.sessionCookieName, { path: '/' });
      res.status(204).end();
    }),
  );

  router.get(
    '/me',
    asyncHandler(async (req, res) => {
      if (!req.user) throw HttpError.unauthorized();
      res.json({
        user: {
          id: req.user.id,
          email: req.user.email,
          name: req.user.name,
          role: req.user.role,
          createdAt: req.user.created_at,
          lastLoginAt: req.user.last_login_at,
        },
      });
    }),
  );

  return router;
}
