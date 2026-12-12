import type { Request, Response, NextFunction } from 'express';
import { HttpError } from '../lib/errors';
import type { Role } from '../modules/auth/service';

/** Any authenticated user. */
export function requireAuth(req: Request, _res: Response, next: NextFunction): void {
  if (!req.user) {
    next(HttpError.unauthorized());
    return;
  }
  next();
}

/** Role-gated route. Enforced server-side; the dashboard never decides permissions. */
export function requireRole(...roles: Role[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(HttpError.unauthorized());
      return;
    }
    if (!roles.includes(req.user.role)) {
      next(HttpError.forbidden());
      return;
    }
    next();
  };
}
