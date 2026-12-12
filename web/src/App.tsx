import { useCallback, useEffect, useState } from 'react';
import { ApiError, api, type AuthStatus, type Role, type SessionUser } from './api';
import { AuthScreen } from './pages/AuthScreen';
import { OverviewPage } from './pages/OverviewPage';
import { SessionsPage } from './pages/SessionsPage';
import { SettingsPage } from './pages/SettingsPage';
import { AuditPage } from './pages/AuditPage';

type View = 'overview' | 'sessions' | 'settings' | 'audit';

interface NavItem {
  id: View;
  label: string;
  description: string;
  roles?: Role[];
}

const NAV: NavItem[] = [
  { id: 'overview', label: 'Overview', description: 'System, WhatsApp and AI status' },
  { id: 'sessions', label: 'Active sessions', description: 'Signed-in devices' },
  { id: 'settings', label: 'Assistant settings', description: 'Identity and personality', roles: ['owner', 'admin'] },
  { id: 'audit', label: 'Audit log', description: 'Security events', roles: ['owner', 'admin'] },
];

export function App() {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [view, setView] = useState<View>('overview');

  const loadStatus = useCallback(async () => {
    try {
      const next = await api.authStatus();
      setStatus(next);
      setBootError(null);
    } catch (error) {
      setBootError(error instanceof ApiError ? error.message : 'Cannot reach the CORTEX server.');
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const handleSignedIn = (user: SessionUser) => {
    setStatus({ needsSetup: false, authenticated: true, user });
    setView('overview');
  };

  const handleSignOut = async () => {
    try {
      await api.logout();
    } finally {
      setStatus({ needsSetup: false, authenticated: false, user: null });
    }
  };

  if (bootError && !status) {
    return (
      <div className="boot-screen">
        <div className="panel boot-panel">
          <h1>CORTEX is unreachable</h1>
          <p className="muted">{bootError}</p>
          <button className="btn" type="button" onClick={() => void loadStatus()}>
            Retry connection
          </button>
        </div>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="boot-screen">
        <div className="spinner" aria-label="Loading" />
      </div>
    );
  }

  if (status.needsSetup || !status.authenticated || !status.user) {
    return <AuthScreen mode={status.needsSetup ? 'setup' : 'login'} onAuthenticated={handleSignedIn} />;
  }

  const user = status.user;
  const nav = NAV.filter((item) => !item.roles || item.roles.includes(user.role));

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">CX</div>
          <div>
            <div className="brand-name">CORTEX AI</div>
            <div className="brand-tag">Intelligence Behind Every Conversation</div>
          </div>
        </div>

        <nav className="nav" aria-label="Dashboard sections">
          {nav.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item${view === item.id ? ' nav-item--active' : ''}`}
              onClick={() => setView(item.id)}
              aria-current={view === item.id ? 'page' : undefined}
            >
              <span className="nav-label">{item.label}</span>
              <span className="nav-hint">{item.description}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-chip">
            <span className="user-avatar" aria-hidden="true">
              {user.name.slice(0, 1).toUpperCase()}
            </span>
            <div className="user-meta">
              <span className="user-name">{user.name}</span>
              <span className="user-role">{user.role}</span>
            </div>
          </div>
          <button className="btn btn--ghost btn--sm" type="button" onClick={() => void handleSignOut()}>
            Sign out
          </button>
        </div>
      </aside>

      <main className="main">
        {view === 'overview' && <OverviewPage user={user} />}
        {view === 'sessions' && <SessionsPage />}
        {view === 'settings' && <SettingsPage user={user} />}
        {view === 'audit' && <AuditPage />}
      </main>
    </div>
  );
}
