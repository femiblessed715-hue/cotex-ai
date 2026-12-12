import { useCallback, useEffect, useState } from 'react';
import { ApiError, api, type SessionView } from '../api';

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function describeAgent(userAgent: string | null): string {
  if (!userAgent) return 'Unknown client';
  const browser = /Edg\//.test(userAgent)
    ? 'Edge'
    : /Chrome\//.test(userAgent)
      ? 'Chrome'
      : /Safari\//.test(userAgent)
        ? 'Safari'
        : /Firefox\//.test(userAgent)
          ? 'Firefox'
          : 'Browser';
  const os = /Windows/.test(userAgent)
    ? 'Windows'
    : /Mac OS X/.test(userAgent)
      ? 'macOS'
      : /Android/.test(userAgent)
        ? 'Android'
        : /iPhone|iPad/.test(userAgent)
          ? 'iOS'
          : /Linux/.test(userAgent)
            ? 'Linux'
            : 'Unknown OS';
  return `${browser} on ${os}`;
}

export function SessionsPage(): React.JSX.Element {
  const [sessions, setSessions] = useState<SessionView[] | null>(null);
  const [ttlHours, setTtlHours] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const result = await api.sessions();
      setSessions(result.sessions);
      setTtlHours(result.sessionTtlHours);
      setError(null);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to load sessions.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const revoke = async (session: SessionView) => {
    const confirmed = window.confirm(
      session.current
        ? 'Revoke this session? You will be signed out of this browser.'
        : 'Revoke this session? That device will need to sign in again.',
    );
    if (!confirmed) return;
    setBusyId(session.publicId);
    try {
      await api.revokeSession(session.publicId);
      if (session.current) {
        window.location.reload();
        return;
      }
      await load();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to revoke session.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Active sessions</h1>
          <p className="muted">
            Server-side sessions{ttlHours ? ` expiring after ${Math.round(ttlHours / 24)} day(s) of inactivity limit` : ''}.
            Revoking a session invalidates its cookie immediately.
          </p>
        </div>
        <button className="btn btn--ghost" type="button" onClick={() => void load()}>
          Refresh
        </button>
      </header>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <section className="panel">
        {!sessions && <div className="spinner" aria-label="Loading sessions" />}
        {sessions && sessions.length === 0 && <p className="muted">No active sessions.</p>}
        {sessions && sessions.length > 0 && (
          <ul className="list">
            {sessions.map((session) => (
              <li key={session.publicId} className="list-row">
                <div>
                  <span className="list-title">
                    {describeAgent(session.userAgent)}
                    {session.current && <span className="tag">this device</span>}
                  </span>
                  <span className="list-sub">
                    IP {session.ip ?? 'unknown'} · started {formatTime(session.createdAt)} · last seen{' '}
                    {formatTime(session.lastSeenAt)}
                  </span>
                </div>
                <button
                  className="btn btn--danger btn--sm"
                  type="button"
                  onClick={() => void revoke(session)}
                  disabled={busyId === session.publicId}
                >
                  {busyId === session.publicId ? 'Revoking…' : 'Revoke'}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
