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
  {
    version: '003',
    name: 'audit_append_only_and_login_throttle',
    sql: `
      -- ---------------------------------------------------------------------
      -- 003: audit integrity + shared login throttle
      -- ---------------------------------------------------------------------

      -- Audit records are append-only. A row/statement trigger rejects every
      -- UPDATE, DELETE and TRUNCATE regardless of who is connected, so tampering
      -- fails even if application code (or SQL injection) attempts it.
      --
      -- Limit: a database superuser (or the table owner, who may disable the
      -- trigger) can still alter audit history. Full protection against a
      -- privileged administrator requires external log shipping or WORM storage;
      -- that is documented in README.md and is not claimed here.
      CREATE OR REPLACE FUNCTION cortex_audit_append_only() RETURNS trigger
      LANGUAGE plpgsql AS $fn$
      BEGIN
        RAISE EXCEPTION 'audit_events is append-only: % is not permitted', TG_OP
          USING ERRCODE = 'insufficient_privilege',
                HINT = 'Audit records may only be inserted and read.';
      END;
      $fn$;

      DROP TRIGGER IF EXISTS audit_events_append_only_row ON audit_events;
      CREATE TRIGGER audit_events_append_only_row
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION cortex_audit_append_only();

      DROP TRIGGER IF EXISTS audit_events_append_only_truncate ON audit_events;
      CREATE TRIGGER audit_events_append_only_truncate
        BEFORE TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION cortex_audit_append_only();

      -- Account-level login throttle. Shared by every application instance, so a
      -- credential-stuffing run cannot outrun a single process. The key is a
      -- SHA-256 digest of the normalised email address: no plaintext identifier
      -- is stored. Rows expire with the window; nothing here locks an account
      -- permanently.
      CREATE TABLE IF NOT EXISTS login_throttle (
        key               text PRIMARY KEY,
        window_started_at timestamptz NOT NULL DEFAULT now(),
        failures          integer NOT NULL DEFAULT 0,
        last_failure_at   timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX IF NOT EXISTS login_throttle_last_failure_idx
        ON login_throttle (last_failure_at);

      -- Separate application privileges from migration/administrative privileges.
      -- When a dedicated runtime role exists it is granted only the operations the
      -- application performs: SELECT/INSERT on audit_events, and no UPDATE/DELETE.
      -- The role name is taken from cortex.app_role (set by the migration runner
      -- when APP_DB_ROLE is configured) and defaults to cortex_app.
      DO $do$
      DECLARE
        app_role text := nullif(current_setting('cortex.app_role', true), '');
      BEGIN
        IF app_role IS NULL THEN
          app_role := 'cortex_app';
        END IF;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = app_role) THEN
          EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM %I', app_role);
          EXECUTE format('GRANT SELECT, INSERT ON audit_events TO %I', app_role);
          EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON schema_migrations FROM %I', app_role);
          EXECUTE format('GRANT SELECT, INSERT ON schema_migrations TO %I', app_role);
          EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON login_throttle TO %I', app_role);
        END IF;
      END;
      $do$;
    `,
  },
];
