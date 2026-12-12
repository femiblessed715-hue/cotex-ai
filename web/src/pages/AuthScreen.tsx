import { useState } from 'react';
import { ApiError, api, type SessionUser } from '../api';

interface AuthScreenProps {
  mode: 'setup' | 'login';
  onAuthenticated: (user: SessionUser) => void;
}

export function AuthScreen({ mode, onAuthenticated }: AuthScreenProps): React.JSX.Element {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isSetup = mode === 'setup';

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = isSetup
        ? await api.setup({ name, email, password })
        : await api.login(email, password);
      onAuthenticated(result.user);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to reach the CORTEX server.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-screen">
      <div className="auth-hero">
        <div className="brand-mark brand-mark--lg">CX</div>
        <h1 className="auth-title">CORTEX AI</h1>
        <p className="auth-tagline">Intelligence Behind Every Conversation</p>
        <ul className="auth-points">
          <li>WhatsApp group assistant with an owner command centre</li>
          <li>Group intelligence, moderation and learning tools</li>
          <li>Owner-only access, audited administrative actions</li>
        </ul>
      </div>

      <div className="panel auth-card">
        <h2>{isSetup ? 'Create the owner account' : 'Sign in'}</h2>
        <p className="muted">
          {isSetup
            ? 'This is the first run, so CORTEX needs its owner account. Only one owner can be created — keep these credentials safe.'
            : 'Enter your CORTEX credentials to open the control centre.'}
        </p>

        <form onSubmit={submit} className="form">
          {isSetup && (
            <label className="field">
              <span className="field-label">Your name</span>
              <input
                className="input"
                value={name}
                onChange={(event) => setName(event.target.value)}
                autoComplete="name"
                required
                minLength={2}
                maxLength={80}
              />
            </label>
          )}

          <label className="field">
            <span className="field-label">Email</span>
            <input
              className="input"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              autoComplete="username"
              required
            />
          </label>

          <label className="field">
            <span className="field-label">Password</span>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete={isSetup ? 'new-password' : 'current-password'}
              required
              minLength={isSetup ? 12 : 1}
            />
            {isSetup && <span className="field-hint">At least 12 characters.</span>}
          </label>

          {error && (
            <div className="alert alert--error" role="alert">
              {error}
            </div>
          )}

          <button className="btn btn--primary" type="submit" disabled={busy}>
            {busy ? 'Please wait…' : isSetup ? 'Create owner account' : 'Sign in'}
          </button>
        </form>

        <p className="auth-footnote">
          Sessions are stored server-side and can be revoked from the dashboard.
        </p>
      </div>
    </div>
  );
}
