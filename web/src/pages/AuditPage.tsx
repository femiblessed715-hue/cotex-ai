import { useCallback, useEffect, useState } from 'react';
import { ApiError, api, type AuditEvent } from '../api';

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function AuditPage(): React.JSX.Element {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await api.audit(100);
      setEvents(result.events);
      setError(null);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to load the audit log.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">
            Security-relevant events recorded by the server. Entries are append-only and never edited by the
            dashboard.
          </p>
        </div>
        <button className="btn btn--ghost" type="button" onClick={() => void load()} disabled={loading}>
          {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </header>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <section className="panel">
        {!events && loading && <div className="spinner" aria-label="Loading audit log" />}
        {events && events.length === 0 && <p className="muted">No events recorded yet.</p>}
        {events && events.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Action</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Target</th>
                  <th scope="col">IP</th>
                  <th scope="col">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td className="muted">{formatTime(event.created_at)}</td>
                    <td>
                      <code>{event.action}</code>
                    </td>
                    <td>{event.actor_email ?? 'system'}</td>
                    <td className="muted">
                      {event.target_type ? `${event.target_type}:${event.target_id ?? '—'}` : '—'}
                    </td>
                    <td className="muted">{event.ip ?? '—'}</td>
                    <td>
                      <span className={`pill pill--${event.outcome === 'success' ? 'ok' : 'bad'}`}>
                        {event.outcome}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
