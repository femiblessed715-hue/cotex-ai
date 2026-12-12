export type Role = 'owner' | 'admin' | 'member';

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  role: Role;
  createdAt?: string;
  lastLoginAt?: string | null;
}

export interface AuthStatus {
  needsSetup: boolean;
  authenticated: boolean;
  user: SessionUser | null;
}

export interface AuditEvent {
  id: string;
  action: string;
  actor_email: string | null;
  target_type: string | null;
  target_id: string | null;
  outcome: 'success' | 'failure';
  ip: string | null;
  created_at: string;
  metadata: Record<string, unknown> | null;
}

export interface OverviewResponse {
  system: {
    status: 'operational' | 'degraded';
    version: string;
    environment: string;
    uptimeSeconds: number;
  };
  database: {
    ok: boolean;
    engine: string;
    durable: boolean;
    latencyMs: number;
    error: string | null;
    migrations: { version: string; name: string; applied_at: string }[];
  };
  whatsapp: {
    credentialsPresent: boolean;
    connectedCount: number;
    connections: {
      status: string;
      displayPhone: string | null;
      phoneNumberId: string | null;
      lastError: string | null;
      lastConnectedAt: string | null;
    }[];
  };
  ai: {
    enabledCount: number;
    providers: {
      provider: string;
      model: string;
      enabled: boolean;
      keyConfigured: boolean;
      lastHealthStatus: string | null;
      lastHealthCheckAt: string | null;
    }[];
  };
  security: { users: number; activeSessions: number };
  recentActivity: AuditEvent[];
}

export interface SessionView {
  publicId: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  ip: string | null;
  userAgent: string | null;
  current: boolean;
}

export interface IdentitySettings {
  assistantName: string;
  tagline: string;
  commandPrefix: string;
  personality: 'professional' | 'friendly' | 'concise' | 'mentor';
  responseLanguage: 'auto' | 'en' | 'fr' | 'es' | 'pt' | 'ar' | 'yo' | 'ha' | 'ig';
  introduction: string;
  groupWelcome: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function request<T>(path: string, options: { method?: string; body?: unknown } = {}): Promise<T> {
  const init: RequestInit = {
    method: options.method ?? 'GET',
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  };
  if (options.body !== undefined) {
    init.headers = { ...init.headers, 'Content-Type': 'application/json' };
    init.body = JSON.stringify(options.body);
  }

  const response = await fetch(path, init);
  if (response.status === 204) return undefined as T;

  const text = await response.text();
  let payload: unknown = null;
  if (text.length > 0) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const error = (payload as { error?: { code?: string; message?: string; details?: unknown } } | null)?.error;
    throw new ApiError(
      response.status,
      error?.code ?? 'request_failed',
      error?.message ?? `Request failed with status ${response.status}`,
      error?.details,
    );
  }

  return payload as T;
}

export const api = {
  authStatus: () => request<AuthStatus>('/api/auth/status'),
  login: (email: string, password: string) =>
    request<{ user: SessionUser }>('/api/auth/login', { method: 'POST', body: { email, password } }),
  setup: (input: { name: string; email: string; password: string }) =>
    request<{ user: SessionUser }>('/api/auth/setup', { method: 'POST', body: input }),
  logout: () => request<void>('/api/auth/logout', { method: 'POST' }),
  overview: () => request<OverviewResponse>('/api/overview'),
  sessions: () => request<{ sessions: SessionView[]; sessionTtlHours: number }>('/api/sessions'),
  revokeSession: (publicId: string) =>
    request<void>(`/api/sessions/${encodeURIComponent(publicId)}`, { method: 'DELETE' }),
  settings: () => request<{ identity: IdentitySettings }>('/api/settings'),
  saveIdentity: (identity: IdentitySettings) =>
    request<{ identity: IdentitySettings }>('/api/settings/identity', { method: 'PUT', body: identity }),
  audit: (limit = 50) => request<{ events: AuditEvent[] }>(`/api/audit?limit=${limit}`),
};
