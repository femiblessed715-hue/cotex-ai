import { z } from 'zod';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@.]+\.[^\s@]{2,}$/;

/** Email field with trimming and a bounded length, independent of Zod internals. */
export const emailField = z
  .string()
  .trim()
  .max(254, 'Email address is too long')
  .refine((value) => EMAIL_PATTERN.test(value), 'Enter a valid email address');

export function firstIssue(error: z.ZodError): string {
  return error.issues[0]?.message ?? 'Invalid request';
}

export function issuePath(error: z.ZodError): string | null {
  const path = error.issues[0]?.path;
  return path && path.length > 0 ? path.join('.') : null;
}
