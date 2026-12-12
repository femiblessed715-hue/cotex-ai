export interface Migration {
  version: string;
  name: string;
  sql: string;
}

/**
 * Migrations are TypeScript modules so the compiled build always ships them
 * (no extra asset copying in the container image). Applied once, tracked in
 * schema_migrations, each inside its own transaction.
 */
export const migrations: Migration[] = [
  {
    version: '001',
    name: 'identity_and_settings',
    sql: `
      CREATE TABLE IF NOT EXISTS users (
        id            text PRIMARY KEY,
        email         text NOT NULL,
        name          text NOT NULL,
        role          text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
        password_hash text NOT NULL,
        is_active     boolean NOT NULL DEFAULT true,
        created_at    timestamptz NOT NULL DEFAULT now(),
        updated_at    timestamptz NOT NULL DEFAULT now(),
        last_login_at timestamptz
      );
      CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users (lower(email));

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash   text PRIMARY KEY,
        public_id    text NOT NULL,
        user_id      text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at   timestamptz NOT NULL DEFAULT now(),
        last_seen_at timestamptz NOT NULL DEFAULT now(),
        expires_at   timestamptz NOT NULL,
        revoked_at   timestamptz,
        ip           text,
        user_agent   text
      );
      CREATE UNIQUE INDEX IF NOT EXISTS sessions_public_id_unique ON sessions (public_id);
      CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);

      CREATE TABLE IF NOT EXISTS audit_events (
        id            text PRIMARY KEY,
        created_at    timestamptz NOT NULL DEFAULT now(),
        actor_user_id text REFERENCES users(id) ON DELETE SET NULL,
        actor_email   text,
        action        text NOT NULL,
        target_type   text,
        target_id     text,
        outcome       text NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'failure')),
        ip            text,
        user_agent    text,
        metadata      jsonb NOT NULL DEFAULT '{}'::jsonb
      );
      CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events (created_at DESC);
      CREATE INDEX IF NOT EXISTS audit_events_action_idx ON audit_events (action);

      CREATE TABLE IF NOT EXISTS settings (
        key        text PRIMARY KEY,
        value      jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(),
        updated_by text REFERENCES users(id) ON DELETE SET NULL
      );
    `,
  },
  {
    version: '002',
    name: 'integrations',
    sql: `
      CREATE TABLE IF NOT EXISTS whatsapp_connections (
        id                  text PRIMARY KEY,
        label               text NOT NULL,
        phone_number_id     text,
        business_account_id text,
        display_phone       text,
        status              text NOT NULL DEFAULT 'disconnected'
                            CHECK (status IN ('disconnected', 'pending', 'connected', 'error')),
        access_token_cipher text,
        verify_token_cipher text,
        last_error          text,
        last_connected_at   timestamptz,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now()
      );

      CREATE TABLE IF NOT EXISTS ai_providers (
        id                   text PRIMARY KEY,
        provider             text NOT NULL CHECK (provider IN ('openai', 'gemini')),
        model                text NOT NULL,
        api_key_cipher       text,
        is_enabled           boolean NOT NULL DEFAULT false,
        priority             integer NOT NULL DEFAULT 100,
        last_health_status   text,
        last_health_check_at timestamptz,
        last_error           text,
        created_at           timestamptz NOT NULL DEFAULT now(),
        updated_at           timestamptz NOT NULL DEFAULT now()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS ai_providers_provider_unique ON ai_providers (provider);
    `,
  },
];
