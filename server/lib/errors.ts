export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }

  static badRequest(message: string, details?: unknown): HttpError {
    return new HttpError(400, 'bad_request', message, details);
  }

  static unauthorized(message = 'Authentication required'): HttpError {
    return new HttpError(401, 'unauthorized', message);
  }

  static forbidden(message = 'You do not have permission to do that'): HttpError {
    return new HttpError(403, 'forbidden', message);
  }

  static notFound(message = 'Not found'): HttpError {
    return new HttpError(404, 'not_found', message);
  }

  static conflict(message: string): HttpError {
    return new HttpError(409, 'conflict', message);
  }

  static tooManyRequests(message: string, retryAfterSeconds: number): HttpError {
    const error = new HttpError(429, 'rate_limited', message, { retryAfterSeconds });
    return error;
  }
}

export function isHttpError(error: unknown): error is HttpError {
  return error instanceof HttpError;
}
