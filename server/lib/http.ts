import type { Request, Response, NextFunction } from 'express';
import type { SessionContext, User } from '../modules/auth/service';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: User;
      sessionContext?: SessionContext;
    }
  }
}

export type Handler = (req: Request, res: Response, next: NextFunction) => Promise<unknown> | unknown;

/** Wraps an async handler so rejected promises reach the error middleware. */
export function asyncHandler(fn: Handler) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(value);
    } catch {
      result[key] = value;
    }
  }
  return result;
}

export function clientIp(req: Request): string | null {
  // `req.ip` is computed by Express using the configured `trust proxy` hop count,
  // so X-Forwarded-For is only believed when a proxy we control actually appended
  // to it. Reading the raw header here would let any client choose the address
  // that rate limits and audit records are keyed on.
  const ip = req.ip ?? req.socket.remoteAddress ?? null;
  if (!ip) return null;
  // Normalise IPv4-mapped IPv6 (::ffff:127.0.0.1) so one client keeps one key.
  return ip.startsWith('::ffff:') ? ip.slice('::ffff:'.length) : ip;
}

export function userAgent(req: Request): string | null {
  const value = req.headers['user-agent'];
  return typeof value === 'string' ? value.slice(0, 400) : null;
}

export function isSecureRequest(req: Request): boolean {
  if (req.secure) return true;
  // Only honour the forwarded scheme when a proxy hop is actually trusted.
  const trustProxy = Boolean(req.app?.get('trust proxy'));
  return trustProxy && req.headers['x-forwarded-proto'] === 'https';
}
