# Sahaayak — Secure Three-Portal Voice-First Elder Care Companion

**Sahaayak** is a single, serverless-ready FastAPI web application uniting three role-gated portals alongside the existing live interactive demo:

- **`/`** — Existing Split Live Demo (all demo paths A–E preserved 100%, DB-backed).
- **`/beneficiary`** — **Beneficiary** portal (phone + 6-digit OTP sign-in, big-button daily care, Moss record retrieval, private medical documents with per-document sharing, consent manager, "who viewed my data" log, multilingual EN/TE/HI & high-contrast themes).
- **`/care-partner`** — **Care Partner** portal (email + password + email verification, optional TOTP MFA, fresh re-authentication for sensitive actions, 48h single-use consent-first invites, family group roles `primary | family | view_only`, Beneficiary overview, doctors & hospitals by issue, appointment timeline, shared documents).
- **`/admin`** — Internal **Admin** portal (no public signup, mandatory TOTP MFA on every API, short 15-minute sessions, 5s live metrics dashboard with avg/p95 API latency & error rates from 7-day `request_log`, reminder delivery delay with `>30s` late flag, alerts & delivery retry, metadata-only accounts with reason-gated audited Reveal, filterable audit log viewer, and 5-flow Button Tester).

---

## Architecture & Security Design

- **Database & RLS:** Postgres (Supabase via `DATABASE_URL`) with full Row Level Security policies in [`supabase/schema.sql`](supabase/schema.sql), plus automatic SQLite fallback for zero-config local dev. Every primary key uses a random UUID (never sequential integers).
- **Serverless & Zero In-Memory State:** Sessions (`user_sessions`), rate limits (`rate_limits`), auth/invite tokens (`auth_tokens`, `invites`), request timing (`request_log`), and demo state (`demo_state_store`) are stored persistently in Postgres/SQLite. No background threads.
- **Server-Side Authorization:** Every route enforces role, active non-revoked consent, scope, Care Partner role (`primary`/`family` vs `view_only`), fresh re-auth (`428`), and mandatory Admin TOTP MFA (`403`).
- **Private Document Storage:** PDF/JPG/PNG (max 5 MB) stored in a private Supabase Storage bucket (or local private folder in dev) served strictly via short-lived (120s) signed URLs. Admins are always blocked (`403`) from reading document contents.

---

## Local Setup

### Option A: Docker Compose (Zero Secrets Required)
```bash
git clone <your-repo-url> && cd sahaayak
cp .env.example .env      # optional: configure Supabase / Moss keys
docker compose up --build
```
Open **http://localhost:8000** (or `/beneficiary`, `/care-partner`, `/admin`).

### Option B: Local Python 3.12
```bash
pip install -r requirements.txt
python seed.py
uvicorn app:app --reload --port 8000
```

---

## Environment Variables (`.env.example`)

Never commit `.env` (`.env` and `**/.env` are in `.gitignore`). All secrets are read from environment variables and `SUPABASE_SERVICE_ROLE_KEY` is strictly server-only.

| Variable | Required | Purpose |
| --- | --- | --- |
| `APP_ENV` | Optional (`development`) | Enables dev test OTP display (`+919848000001` → `123456`) in dev; set `production` on Vercel |
| `APP_BASE_URL` | Optional | Base URL used in generated 48h invite links (e.g. `https://your-app.vercel.app`) |
| `JWT_SECRET` | Prod Required | Secret used to sign session JWTs and local signed download URLs |
| `CRON_SECRET` | Prod Required | Secret required in `X-Cron-Secret` header for `/api/cron/tick` |
| `DATABASE_URL` | Prod Required | Supabase Postgres connection string (uses local SQLite if empty) |
| `SUPABASE_URL` | Optional | Supabase project URL for private Storage bucket |
| `SUPABASE_ANON_KEY` | Optional | Supabase anon key |
| `SUPABASE_SERVICE_ROLE_KEY` | Optional (Server-only) | Supabase service-role key for private Storage uploads & signed URLs |
| `SUPABASE_STORAGE_BUCKET` | Optional (`sahaayak-documents`) | Private bucket name in Supabase Storage |
| `MOSS_PROJECT_ID` | Optional | Moss project ID (server-only; falls back to local record search if unset) |
| `MOSS_PROJECT_KEY` | Optional | Moss project key (server-only) |
| `MOSS_INDEX_NAME` | Optional (`sahaayak-lakshmi`) | Moss index name |
| `ADMIN_SEED_EMAIL` | Seed only | First super admin email created by `seed.py` |
| `ADMIN_SEED_PASSWORD` | Seed only | First super admin password (min 10 chars) |
| `ADMIN_SEED_TOTP_SECRET` | Seed only | Optional fixed base32 TOTP secret; generated randomly if unset |

---

## Creating the First Admin & Setting Up TOTP MFA

Admin accounts have **no public signup**. Create the initial super admin with:

```bash
python seed.py
```

The seed script prints:
1. Admin email & password
2. Base32 **TOTP Secret** and `otpauth://` URI
3. Current 6-digit TOTP code

**To enroll your authenticator app (Google Authenticator / Authy / 1Password):**
1. Open your authenticator app → tap **+** → **Enter a setup key**.
2. Account name: `Sahaayak Admin`, Key: paste the printed `TOTP Secret` (time-based, 6 digits, 30s).
3. Go to `/admin`, sign in with email + password, and enter the 6-digit code. Every `/api/admin/*` endpoint rejects sessions until MFA is verified.

Seeded dev demo accounts:
- **Beneficiary:** `+919848000001` (dev OTP: `123456`)
- **Care Partner (primary):** `ravi@sahaayak.in` / `CarePartner-Ravi-2026!`
- **Care Partner (view_only):** `meera@sahaayak.in` / `CarePartner-Meera-2026!`

---

## Deploying to Vercel from GitHub (with Supabase)

1. **Create a free Supabase project:**
   - Open **SQL Editor** in Supabase and run [`supabase/schema.sql`](supabase/schema.sql) to create all tables and enable Row Level Security (RLS) policies on every table.
   - In **Storage**, create a **Private** bucket named `sahaayak-documents`.
   - Copy your Postgres connection string (`DATABASE_URL`), `SUPABASE_URL`, and `SUPABASE_SERVICE_ROLE_KEY`.
2. **Import to Vercel:**
   - Push this repo to GitHub and import it in [Vercel](https://vercel.com/new).
   - Add environment variables in **Project Settings → Environment Variables** (`APP_ENV=production`, `APP_BASE_URL=https://<your-app>.vercel.app`, `JWT_SECRET`, `CRON_SECRET`, `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, optional Moss keys).
   - Deploy — [`vercel.json`](vercel.json) routes `/`, `/beneficiary`, `/care-partner`, `/admin`, `/static/*`, and `/api/*` directly to FastAPI (`app.py`).
3. **Run `seed.py` once** pointing at your production `DATABASE_URL` to create the first Admin with TOTP MFA.

---

## Setting Up External Cron for `/api/cron/tick`

Sahaayak uses no background threads. Trigger reminders and 7-day `request_log` pruning from any free external cron service (e.g. **cron-job.org**, **GitHub Actions**, or **Vercel Cron**) every 1–5 minutes:

```bash
curl -X POST https://<your-app>.vercel.app/api/cron/tick \
  -H "X-Cron-Secret: <your-CRON_SECRET>"
```

- Missing or invalid `X-Cron-Secret` returns `401 Unauthorized`.
- Each tick fires due reminders into `reminder_log` (`due_at`, `fired_at`, `channel`, `status`) and deletes `request_log` entries older than 7 days.

---

## Running the Automated Access Matrix Test Suite

```bash
python test_access_matrix.py
```

Verifies unauthenticated `401`, unlinked Care Partner `403`, immediate consent revocation, `view_only` write blocks, Admin document-read blocks, mandatory Admin MFA rejection, expired/replayed/declined invite handling, fresh re-auth (`428`), reason-gated audited Reveal, cron secret protection, and all existing demo paths A–E.
