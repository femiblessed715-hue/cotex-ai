import { useEffect, useState } from 'react';
import { ApiError, api, type IdentitySettings, type SessionUser } from '../api';

const PERSONALITIES: IdentitySettings['personality'][] = ['professional', 'friendly', 'concise', 'mentor'];
const LANGUAGES: IdentitySettings['responseLanguage'][] = ['auto', 'en', 'fr', 'es', 'pt', 'ar', 'yo', 'ha', 'ig'];

export function SettingsPage({ user }: { user: SessionUser }): React.JSX.Element {
  const [identity, setIdentity] = useState<IdentitySettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  const canEdit = user.role === 'owner' || user.role === 'admin';

  useEffect(() => {
    let cancelled = false;
    api
      .settings()
      .then((result) => {
        if (!cancelled) setIdentity(result.identity);
      })
      .catch((caught: unknown) => {
        if (!cancelled) setError(caught instanceof ApiError ? caught.message : 'Unable to load settings.');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const update = <K extends keyof IdentitySettings>(key: K, value: IdentitySettings[K]) => {
    setIdentity((current) => (current ? { ...current, [key]: value } : current));
    setSaved(false);
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!identity) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.saveIdentity(identity);
      setIdentity(result.identity);
      setSaved(true);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Unable to save settings.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Assistant settings</h1>
          <p className="muted">
            These values define how CORTEX presents itself in WhatsApp conversations and on this dashboard.
          </p>
        </div>
      </header>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      {!identity && !error && <div className="spinner" aria-label="Loading settings" />}

      {identity && (
        <form className="panel form" onSubmit={submit}>
          {!canEdit && (
            <div className="alert alert--warn" role="status">
              Your role is read-only for these settings. Ask the owner to make changes.
            </div>
          )}

          <div className="grid grid--2">
            <label className="field">
              <span className="field-label">Assistant name</span>
              <input
                className="input"
                value={identity.assistantName}
                maxLength={40}
                disabled={!canEdit}
                onChange={(event) => update('assistantName', event.target.value)}
                required
              />
            </label>

            <label className="field">
              <span className="field-label">Command prefix</span>
              <input
                className="input"
                value={identity.commandPrefix}
                maxLength={3}
                disabled={!canEdit}
                onChange={(event) => update('commandPrefix', event.target.value)}
                required
              />
              <span className="field-hint">Example: {identity.commandPrefix}help</span>
            </label>
          </div>

          <label className="field">
            <span className="field-label">Tagline</span>
            <input
              className="input"
              value={identity.tagline}
              maxLength={120}
              disabled={!canEdit}
              onChange={(event) => update('tagline', event.target.value)}
              required
            />
          </label>

          <div className="grid grid--2">
            <label className="field">
              <span className="field-label">Personality</span>
              <select
                className="input"
                value={identity.personality}
                disabled={!canEdit}
                onChange={(event) => update('personality', event.target.value as IdentitySettings['personality'])}
              >
                {PERSONALITIES.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>

            <label className="field">
              <span className="field-label">Response language</span>
              <select
                className="input"
                value={identity.responseLanguage}
                disabled={!canEdit}
                onChange={(event) =>
                  update('responseLanguage', event.target.value as IdentitySettings['responseLanguage'])
                }
              >
                {LANGUAGES.map((option) => (
                  <option key={option} value={option}>
                    {option === 'auto' ? 'auto (detect per conversation)' : option}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <label className="field">
            <span className="field-label">Introduction message</span>
            <textarea
              className="input textarea"
              value={identity.introduction}
              maxLength={600}
              rows={3}
              disabled={!canEdit}
              onChange={(event) => update('introduction', event.target.value)}
              required
            />
            <span className="field-hint">CORTEX always states that it is an AI assistant.</span>
          </label>

          <label className="field">
            <span className="field-label">Group welcome message</span>
            <textarea
              className="input textarea"
              value={identity.groupWelcome}
              maxLength={600}
              rows={3}
              disabled={!canEdit}
              onChange={(event) => update('groupWelcome', event.target.value)}
              required
            />
          </label>

          <div className="form-actions">
            <button className="btn btn--primary" type="submit" disabled={!canEdit || busy}>
              {busy ? 'Saving…' : 'Save settings'}
            </button>
            {saved && <span className="saved-note">Saved. Every change is written to the audit log.</span>}
          </div>
        </form>
      )}
    </div>
  );
}
