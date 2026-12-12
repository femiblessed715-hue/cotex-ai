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
| Postgres schema + migrations | Implemented (8 tables) |
| Owner bootstrap, login, logout, sessions | Implemented |
| RBAC (`owner` / `admin` / `member`) | Implemented |
| Audit log (append-only) | Implemented |
| Rate limiting, CSRF origin check, security headers | Implemented |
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
    audit.ts            append-only audit writes and reads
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

Postgres only; no SQLite-specific SQL. The adapter uses `pg` when `DATABASE_URL` is set and
otherwise runs **PGlite** (Postgres compiled to WASM) so the app is runnable without
provisioning. The dashboard labels which engine is in use and whether storage survives a
redeploy.

Tables (migration `001`–`003`): `users`, `sessions`, `audit_events`, `settings`,
`whatsapp_connections`, `groups`, `ai_providers`, `usage_records`, `schema_migrations`.
Indexes cover session lookup by token hash, audit reads by time and group settings lookups.
Foreign keys use `ON DELETE CASCADE` for session/audit ownership.

### Security model

- Passwords: scrypt (N=16384, r=8, p=1), per-user salt, constant-time comparison, dummy
  verification on unknown accounts to avoid user enumeration through timing.
- Sessions: 256-bit random token, stored **hashed** (SHA-256); the cookie carries only the
  raw token. `HttpOnly`, `SameSite=Lax`, `Secure` in production, 7-day expiry, revocable.
- Secrets at rest: AES-256-GCM with a key derived from `SESSION_SECRET` via HKDF; helper
  `encryptSecret`/`decryptSecret` is ready for provider API keys (Phase 5).
- Transport/UI: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` lockdown, HSTS in production, no inline script in the dashboard shell.
- Abuse: sliding-window limits on setup and login, cross-origin rejection for
  state-changing requests, 64 kB JSON body cap.
- Auditing: every auth, settings and session action is recorded with actor, IP, user agent
  and outcome; nothing in the audit trail is editable through the API.
- Secrets never reach the browser: API responses are explicit allow-lists and the provider
  key column is stored encrypted and only ever reported as `keyConfigured: true/false`.

---

## 4. Environment variables

| Name | Required | Meaning |
| --- | --- | --- |
| `SESSION_SECRET` | Production | Signs session cookies. If unset, a random secret is generated and stored beside the data directory (never in Git or the image). Set it explicitly for sessions that survive redeploys. |
| `DATABASE_URL` | No | Postgres connection string. Without it the embedded Postgres is used and data resets when the container is recreated. |
| `PORT` | No | Listen port (default `3000`). |
| `NODE_ENV` | No | `production` enables secure cookies and HSTS. |
| `SESSION_TTL_HOURS` | No | Session lifetime (default `168`). |
| `PGLITE_DIR` | No | Embedded database directory (default `./data/pglite`). |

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

---

## 6. Roadmap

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

```bash
npm run typecheck && npm test
```

A feature is only considered complete when its backend behaviour, permissions and error
handling are covered — not when a dashboard button exists.

---

## 8. License

UNLICENSED — proprietary. All rights reserved by the repository owner.
