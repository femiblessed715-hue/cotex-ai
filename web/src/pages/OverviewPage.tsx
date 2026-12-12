import { useCallback, useEffect, useState } from 'react';
import { ApiError, api, type OverviewResponse, type SessionUser } from '../api';

function formatUptime(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ${minutes % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

function formatTime(value: string | null): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString();
}

function Pill({ tone, children }: { tone: 'ok' | 'warn' | 'bad' | 'idle'; children: React.ReactNode }) {
  return <span className={`pill pill--${tone}`}>{children}</span>;
}

export function OverviewPage({ user }: { user: SessionUser }): React.JSX.Element {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.overview());
      setError(null);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to load overview.');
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
          <h1>Overview</h1>
          <p className="muted">
            Welcome back, {user.name.split(' ')[0]}. Live state of your CORTEX deployment.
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

      {!data && loading && (
        <div className="panel">
          <div className="spinner" aria-label="Loading overview" />
        </div>
      )}

      {data && (
        <>
          <section className="grid grid--3" aria-label="System status">
            <article className="panel stat">
              <span className="stat-label">System</span>
              <span className="stat-value">
                {data.system.status === 'operational' ? 'Operational' : 'Degraded'}
                <Pill tone={data.system.status === 'operational' ? 'ok' : 'bad'}>
                  {data.system.status === 'operational' ? 'healthy' : 'check database'}
                </Pill>
              </span>
              <span className="stat-meta">
                v{data.system.version} · {data.system.environment} · up {formatUptime(data.system.uptimeSeconds)}
              </span>
            </article>

            <article className="panel stat">
              <span className="stat-label">Database</span>
              <span className="stat-value">
                {data.database.engine}
                <Pill tone={data.database.durable ? 'ok' : 'warn'}>
                  {data.database.durable ? 'durable' : 'non-durable'}
                </Pill>
              </span>
              <span className="stat-meta">
                {data.database.latencyMs}ms round trip · {data.database.migrations.length} migration(s) applied
              </span>
            </article>

            <article className="panel stat">
              <span className="stat-label">Active sessions</span>
              <span className="stat-value">{data.security.activeSessions}</span>
              <span className="stat-meta">
                {data.security.users} account(s) · owner-only administration
              </span>
            </article>
          </section>

          {!data.database.durable && (
            <div className="alert alert--warn" role="status">
              <strong>Storage is not durable.</strong> CORTEX is running on the embedded database because{' '}
              <code>DATABASE_URL</code> is not set. Connect Postgres (Supabase or Render Postgres) before relying on
              stored data across redeploys.
            </div>
          )}

          <section className="grid grid--2">
            <article className="panel">
              <header className="panel-head">
                <h2>WhatsApp connection</h2>
                <Pill tone={data.whatsapp.credentialsPresent ? 'ok' : 'idle'}>
                  {data.whatsapp.credentialsPresent ? 'credentials present' : 'not configured'}
                </Pill>
              </header>
              {data.whatsapp.connections.length === 0 ? (
                <p className="muted">
                  No WhatsApp account is linked yet. CORTEX uses the official WhatsApp Cloud API; add{' '}
                  <code>WHATSAPP_ACCESS_TOKEN</code> and <code>WHATSAPP_PHONE_NUMBER_ID</code> in Settings →
                  Environment variables, then the pairing workflow (Phase 2) can register the number.
                </p>
              ) : (
                <ul className="list">
                  {data.whatsapp.connections.map((connection) => (
                    <li key={connection.phoneNumberId ?? connection.status} className="list-row">
                      <div>
                        <span className="list-title">{connection.displayPhone ?? connection.phoneNumberId ?? 'Unknown number'}</span>
                        <span className="list-sub">
                          {connection.lastError ? connection.lastError : `Connected ${formatTime(connection.lastConnectedAt)}`}
                        </span>
                      </div>
                      <Pill tone={connection.status === 'connected' ? 'ok' : 'warn'}>{connection.status}</Pill>
                    </li>
                  ))}
                </ul>
              )}
            </article>

            <article className="panel">
              <header className="panel-head">
                <h2>AI providers</h2>
                <Pill tone={data.ai.enabledCount > 0 ? 'ok' : 'idle'}>
                  {data.ai.enabledCount} enabled
                </Pill>
              </header>
              {data.ai.providers.length === 0 ? (
                <p className="muted">
                  No AI provider configured. Keys are encrypted at rest and never sent to the browser. Add{' '}
                  <code>OPENAI_API_KEY</code> or <code>GEMINI_API_KEY</code> to enable the conversation engine
                  (Phase 5).
                </p>
              ) : (
                <ul className="list">
                  {data.ai.providers.map((provider) => (
                    <li key={provider.provider} className="list-row">
                      <div>
                        <span className="list-title">
                          {provider.provider} · {provider.model}
                        </span>
                        <span className="list-sub">
                          {provider.keyConfigured ? 'API key stored' : 'API key missing'} ·{' '}
                          {provider.lastHealthStatus ?? 'never checked'}
                        </span>
                      </div>
                      <Pill tone={provider.enabled && provider.keyConfigured ? 'ok' : 'warn'}>
                        {provider.enabled ? 'enabled' : 'disabled'}
                      </Pill>
                    </li>
                  ))}
                </ul>
              )}
            </article>
          </section>

          <section className="panel">
            <header className="panel-head">
              <h2>Recent activity</h2>
              <span className="muted">Append-only audit trail</span>
            </header>
            {data.recentActivity.length === 0 ? (
              <p className="muted">No activity recorded yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">Action</th>
                      <th scope="col">Actor</th>
                      <th scope="col">Outcome</th>
                      <th scope="col">When</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recentActivity.map((event) => (
                      <tr key={event.id}>
                        <td>
                          <code>{event.action}</code>
                        </td>
                        <td>{event.actor_email ?? 'system'}</td>
                        <td>
                          <Pill tone={event.outcome === 'success' ? 'ok' : 'bad'}>{event.outcome}</Pill>
                        </td>
                        <td className="muted">{formatTime(event.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
