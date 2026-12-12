# CORTEX AI

**Intelligence Behind Every Conversation.**

CORTEX is an AI-powered WhatsApp assistant, group-management and community-intelligence
platform. This repository contains the production foundation (Phase 1): a hardened API
server, a Postgres schema, an owner-authenticated dashboard and the security controls the
later phases build on.

> **Status — Phase 1 complete.** The dashboard, authentication, database, audit trail and
> settings are real and tested. AI providers, the WhatsApp connection, Telegram control,
> moderation, quizzes, memory, music and media are **not implemented yet**; the dashboard
> reports them as unconfigured instead of showing invented data.

---

## 1. What exists today

| Area | State |
| --- | --- |
| API server (Express 5 + TypeScript) | Implemented |
| Dashboard (React 19 + Vite 8) | Implemented |
| Postgres schema + migrations | Implemented (10 tables, migrations `001`–`003`) |
| Owner bootstrap, login, logout, sessions | Implemented |
| RBAC (`owner` / `admin` / `member`) | Implemented |
| Audit log (append-only, DB-enforced) | Implemented |
| Rate limiting (per-IP + per-account), CSRF origin check, security headers | Implemented |
| Health endpoint (`/healthz`) with healthy / degraded / unhealthy states | Implemented |
| Assistant identity settings | Implemented |
| AI providers / conversation engine | Phase 5 |
| WhatsApp Cloud API connection | Phase 2 |
| Telegram administration | Phase 4 |
| Moderation, quizzes, memory, music, media, scheduling | Phases 6–11 |

### Dashboard pages

- **Overview** — process/DB health, migration list, WhatsApp credential state, AI provider
  state, session count, recent audit events. Every value is read from the database or the
  running process.
- **Sessions** — active sessions with device, IP and expiry; revoke any session.
- **Assistant identity** — name, tagline, command prefix, personality, response language,
  introduction and group-welcome text.
- **Audit log** — owner/admin only; failures and successes with actor, IP and metadata.

---

## 2. Quick start

```bash
npm install
cp .env.example .env      # optional; sensible defaults apply
npm run dev               # API + dashboard on http://localhost:3000
```

The first visit to `/` shows the **first-run setup** screen: the first account created
becomes the owner. There is no default password and no seeded account.

Production build and start:

```bash
npm run build             # tsc → dist/server, vite → public/
npm start                 # serves API + dashboard on $PORT (default 3000)
```

Useful scripts:

| Script | Purpose |
| --- | --- |
| `npm run dev` | API with `tsx watch` (serves the built dashboard) |
| `npm run dev:web` | Vite dev server on :5173, proxying `/api` to :3000 |
| `npm run build` | Compile server + build dashboard |
| `npm start` | Run the compiled server |
| `npm test` | Vitest integration suite (real HTTP, in-memory Postgres) |
| `npm run typecheck` | `tsc --noEmit` for server and dashboard |

---

## 3. Architecture

```
server/
  index.ts              bootstrap: config → db → migrations → listen → graceful shutdown
  app.ts                Express app: security headers, JSON, session resolution,
                        CSRF origin check, /healthz, API routers, SPA fallback
  config.ts             env parsing + validation, instance secret provisioning
  db/
    types.ts            Db adapter interface (query/exec/close, kind, durable)
    index.ts            Postgres (pg) and embedded Postgres (PGlite) adapters
    migrate.ts          idempotent, transactional migration runner
    migrations/index.ts versioned schema
  lib/
    crypto.ts           scrypt password hashing, random tokens, AES-256-GCM secrets
    secretPolicy.ts     SESSION_SECRET strength policy (production requirement)
    audit.ts            append-only audit writes and reads
    loginThrottle.ts    database-backed per-account login throttle (shared state)
    rateLimit.ts        in-process sliding-window limiter
    validation.ts       shared Zod fields and error helpers
    errors.ts, http.ts  typed HTTP errors, cookie/IP/user-agent helpers
  middleware/auth.ts    requireAuth, requireRole
  modules/auth/service.ts  owner creation, sessions, RBAC helpers
  routes/               auth, overview, sessions, settings, audit

web/
  src/App.tsx           shell, navigation, auth gate
  src/api.ts            typed fetch client (credentials: same-origin)
  src/pages/            AuthScreen, Overview, Sessions, Settings, Audit
  src/styles.css        design system (dark, responsive)
```

**Single process, single port.** The compiled server serves both `/api` and the built
dashboard, bound to `0.0.0.0:$PORT` — no separate static host and no CORS surface.

### Database

Postgres only; no SQLite-specific SQL. Behaviour depends on `NODE_ENV`:

- **Production is fail-closed.** `DATABASE_URL` is required, and startup aborts with a
  redacted error if the connection cannot be established. CORTEX never falls back to the
  embedded engine in production, so a misconfigured deployment fails loudly instead of
  silently losing data on the next restart.
- **Development** may run without `DATABASE_URL`; the adapter then uses **PGlite** (Postgres
  compiled to WASM) so the app is runnable without provisioning. That engine is reported as
  non-durable in `/healthz` (`status: "degraded"`) and in the dashboard.

**Startup sequence** — `config` → database connect (fail-closed) → migrations in one
    transaction each (tracked in `schema_migrations`) → listen → periodic cleanup of expired
sessions and stale throttle rows. A failed connection or migration exits non-zero; the
platform restarts the container once the configuration is fixed. Re-running the server is
idempotent: already-applied migrations are skipped.

**Recovery.** Data lives in Postgres only, so restore is a database operation: restore the
provider snapshot/backup and start the app — it applies any migrations newer than the
restored snapshot. Nothing about sessions, settings or audit history is kept on the
container filesystem in production, so a redeploy does not lose state. There is no
automatic backup job in this repository; schedule snapshots in the database provider.

Tables (migration `001`–`003`): `users`, `sessions`, `audit_events`, `settings`,
`whatsapp_connections`, `ai_providers`, `usage_records`, `login_throttle`,
`schema_migrations`. Indexes cover session lookup by public id and user, audit reads by time
and action, provider uniqueness, and throttle expiry. Foreign keys use `ON DELETE CASCADE`
for session/audit ownership.

`whatsapp_connections`, `ai_providers` and `usage_records` exist as schema placeholders for
Phases 2 and 5; no application code writes to them yet.

### Security model

- Passwords: scrypt (N=16384, r=8, p=1), per-user salt, constant-time comparison, dummy
  verification on unknown accounts to avoid user enumeration through timing.
- Sessions: 256-bit random token, stored **hashed** (SHA-256); the cookie carries only the
  raw token. `HttpOnly`, `SameSite=Lax`, `Secure` in production, 7-day expiry, revocable.
- Secrets at rest: AES-256-GCM with a key derived from `SESSION_SECRET` via HKDF; helper
  `encryptSecret`/`decryptSecret` is ready for provider API keys (Phase 5).
- Transport/UI: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` lockdown, HSTS in production, no inline script in the dashboard shell.
- Abuse: sliding-window limits on setup and login (per IP, plus a database-backed
  per-account login throttle that is shared by every instance and expires with its window),
  cross-origin rejection for state-changing requests, 64 kB JSON body cap. Client addresses
  come from Express `req.ip` with an explicit trusted-proxy hop count, so a spoofed
  `X-Forwarded-For` cannot choose the limiter or audit key.
- Auditing: every auth, settings and session action is recorded with actor, IP, user agent
  and outcome. `audit_events` is append-only at the database level (migration `003`): a
  trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`, and the application role can only
  `SELECT`/`INSERT`. This is protection against application-level tampering, not against a
  database superuser — see the limits noted below.
- Secrets never reach the browser: API responses are explicit allow-lists and the provider
  key column is stored encrypted and only ever reported as `keyConfigured: true/false`.

---

## 4. Environment variables

| Name | Required | Meaning |
| --- | --- | --- |
| `SESSION_SECRET` | **Production** | Root of trust for session cookies and for the AES-256-GCM key that encrypts stored provider credentials. Must be at least 32 characters with real entropy (e.g. `openssl rand -base64 48`); weak or placeholder values are rejected at startup. Never commit it. In development an unset value falls back to a generated secret stored in the local data directory. |
| `DATABASE_URL` | **Production** | Postgres connection string (Supabase). Without it, production startup fails; development uses the embedded engine. |
| `PORT` | No | Listen port (default `3000`). |
| `NODE_ENV` | No | `production` enables secure cookies, HSTS, the mandatory-secret policy and fail-closed database startup. |
| `SESSION_TTL_HOURS` | No | Session lifetime (default `168`). |
| `TRUST_PROXY_HOPS` | No | Number of reverse-proxy hops to trust for `X-Forwarded-For`/`-Proto` (default `1` in production, `0` in development). Set it to the exact hop count of your platform; never larger than reality. |
| `PGLITE_DIR` | No | Embedded database directory for development (default `./data/pglite`). |
| `SUPABASE_DB_CA_CERT` | No | PEM CA certificate for verified TLS to the database (otherwise the connection is encrypted without CA verification). |

### Secret persistence requirements

- `SESSION_SECRET` must be a **stable, explicitly configured** value in production. CORTEX
  deliberately does not generate one at container start: a new secret would invalidate every
  session and make credentials encrypted with the old secret undecryptable.
- Store it in the hosting provider's secret/environment store, not in the repository or the
  image. Rotating it is a migration, not a restart: existing sessions are invalidated and
  `*_cipher` columns must be re-encrypted with the new key.
- `DATABASE_URL` (and any future provider key) follows the same rule; the database password
  must never appear in logs. Connection errors are redacted before they are logged or
  returned.

Later phases add `WHATSAPP_*`, `OPENAI_*`, `GEMINI_*` and `TELEGRAM_*` (see `.env.example`).
No integration key is read until its phase is implemented.

---

## 5. Platform limitations (stated up front)

- **WhatsApp group APIs.** The official WhatsApp Cloud API has limited group support; broad
  group administration (member add/remove, per-group settings) is not universally available.
  Phase 2 starts with a documented capability matrix and only claims what the chosen
  integration can actually do. No unofficial/bulk-messaging bypasses will be added.
- **Audio.** WhatsApp cannot stream arbitrary music. Phase 10 will share authorised audio
  files and legitimate links, and expose queue state, rather than promising a music player.
- **Always-on.** Schedules and automation need a continuously running instance; hosting
  plan uptime determines reliability.
- **Durability.** Without `DATABASE_URL` (or a persistent disk) the embedded database is
  ephemeral by design.

### Declined requests

Two requested features are intentionally **not** implemented, because they are privacy and
platform-safety bypasses rather than product features:

1. **Opening "view once" media (`.vv`)** — defeats a privacy control the sender relied on.
2. **Blocking a number from WhatsApp (`.bb`)** — an unauthorised account action outside the
   assistant's mandate, and not available through the official API.

Compliant substitutes are planned instead: an approval-gated **blocked-contact deny-list**
that stops CORTEX replying to chosen numbers, approval-gated participant removal where the
API permits it, and a metadata-only notice when a member sends view-once media (never the
content).

### Audit protection limits

The database-level protection stops the application (and anyone using its credentials) from
rewriting or removing audit history, and stops accidental `DELETE`/`TRUNCATE`. It does not
defend against a database superuser, the database provider's own operators, or someone who
alters the trigger definitions with DDL privileges. Stronger guarantees require shipping
audit records to external append-only storage (e.g. object storage with immutability or a
log sink) — planned for the production-readiness phase.

---

## 7. Roadmap

1. **Foundation — complete**: config, DB, auth, RBAC, audit, dashboard shell, tests.
2. WhatsApp integration: capability matrix, webhook verification, connection state, message
   ingestion, session persistence.
3. Dashboard expansion: pairing flow, group management, moderation and analytics surfaces.
4. Telegram control centre with strict owner authentication.
5. AI engine: provider adapter (OpenAI/Gemini), conversation context, command parsing.
6. Memory and knowledge base with strict group isolation.
7. Group intelligence: summaries, topics, quizzes, challenges, leaderboards.
8. Moderation: anti-spam/flood/link, warnings, appeals, approval-gated actions.
9. Community features: polls, raffles, events, reputation, badges, directory.
10. Music/audio and media management within platform limits.
11. Automation: scheduler with duplicate prevention, reminders, reports, offline queue.
12. Production readiness: backup/restore drills, load review, documentation.

---

## 7. Testing

`npm test` boots the real Express app against an in-memory Postgres and exercises it over
HTTP: first-run setup, weak-password rejection, duplicate-owner rejection, password-hash
non-exposure, wrong-password rejection, anonymous 401s, login, cross-origin 403, overview
payload shape, audit entries for success and failure, settings validation and persistence,
and session listing/revocation.

`tests/security.test.ts` adds the Phase 1 regression suite: settings authorization
(401 anonymous, 403 non-admin, 200 owner), `SESSION_SECRET` policy (missing, weak, strong,
stable key derivation), database fail-closed behaviour (missing and unreachable Postgres,
credential redaction), `/healthz` states (healthy, degraded, unhealthy with 503), audit
immutability (`UPDATE`/`DELETE`/`TRUNCATE` rejected while `INSERT`/`SELECT` work), account
throttling (window expiry, no plaintext email at rest, `429` with `Retry-After`), and
`X-Forwarded-For` trust.

```bash
npm run typecheck && npm test
```

A feature is only considered complete when its backend behaviour, permissions and error
handling are covered — not when a dashboard button exists.

---

## 8. License

UNLICENSED — proprietary. All rights reserved by the repository owner.
