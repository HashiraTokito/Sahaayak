<div align="center">

# 🙏 Sahaayak
### Voice-First, Consent-First Elder Care Companion for India

**Gentle daily care for parents. Peace of mind for family. Bank-grade security at every layer.**

[![Live on Vercel](https://img.shields.io/badge/Live%20Demo-sahaayak--six.vercel.app-D94E28?style=for-the-badge&logo=vercel&logoColor=white)](https://sahaayak-six.vercel.app/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Security Tests](https://img.shields.io/badge/Access%20Matrix-44%2F44%20Passing-177854?style=for-the-badge&logo=checkmarx&logoColor=white)](#-automated-security-verification)
[![Languages](https://img.shields.io/badge/Languages-English%20%7C%20%E0%B0%A4%E0%B1%86%E0%B0%B2%E0%B1%81%E0%B0%97%E0%B1%81%20%7C%20%E0%A4%B9%E0%A4%BF%E0%A4%82%E0%A4%A6%E0%A5%80-F48C30?style=for-the-badge)](#-multilingual--real-time-voice)

<br />

**[🌐 Visit Live App](https://sahaayak-six.vercel.app/)** · **[🔐 Sign In](https://sahaayak-six.vercel.app/signin)** · **[🙏 Beneficiary Portal](https://sahaayak-six.vercel.app/beneficiary)** · **[🤝 Care Partner Portal](https://sahaayak-six.vercel.app/care-partner)** · **[🛡️ Admin Portal](https://sahaayak-six.vercel.app/admin)**

</div>

---

## 📋 Table of Contents

- [Why Sahaayak?](#-why-sahaayak)
- [Live Portals](#-live-portals)
- [Standout Features](#-standout-features)
- [Adaptive Accessibility Modes](#-adaptive-accessibility-modes)
- [System Architecture](#-system-architecture)
- [Security & Role Matrix](#-security--role-matrix)
- [Project Structure](#-project-structure)
- [Quick Start (Local & Docker)](#-quick-start-local--docker)
- [Cloud Deployment (Vercel + Supabase)](#-cloud-deployment-vercel--supabase)
- [Environment Variables](#-environment-variables)
- [Automated Security Verification](#-automated-security-verification)

---

## 💡 Why Sahaayak?

Caring for aging parents across cities shouldn't mean confusing apps, forgotten passwords, or compromised medical privacy.

**Sahaayak** unites an **elder-first, voice-guided daily companion** with a **consent-first Care Partner portal** and an **audited Operations Admin console** — all in a single, serverless-ready FastAPI application built with zero medical hallucination.

---

## 🌐 Live Portals

| Route | Portal | Designed For | Live Link |
| :--- | :--- | :--- | :--- |
| **`/`** | **Welcome Experience** | Warm elder-friendly home with live voice Q&A preview, text-size scaler, contrast switcher, and portal cards | [sahaayak-six.vercel.app](https://sahaayak-six.vercel.app/) |
| **`/signin`** | **Unified Sign In** | Role-switched authentication with remembered-device fast entry | [sahaayak-six.vercel.app/signin](https://sahaayak-six.vercel.app/signin) |
| **`/beneficiary`** | **Beneficiary Portal** | Elders — 5-step onboarding, adaptive disability UI, voice Yes/No medicine logging, AI doc checks, consent manager | [sahaayak-six.vercel.app/beneficiary](https://sahaayak-six.vercel.app/beneficiary) |
| **`/care-partner`** | **Care Partner Portal** | Families — live dose & stock alerts, missing-report reminders, issue-grouped meds, doctors & appointments | [sahaayak-six.vercel.app/care-partner](https://sahaayak-six.vercel.app/care-partner) |
| **`/admin`** | **Operations Admin** | Internal team — mandatory TOTP MFA, p95 latency dashboard, reason-gated audited Reveal, QA button tester | [sahaayak-six.vercel.app/admin](https://sahaayak-six.vercel.app/admin) |

---

## ✨ Standout Features

### 1. ⚡ Frictionless Trusted-Device Auth (No Repeated OTPs for Elders)
- **Beneficiaries** verify with a 6-digit mobile OTP **once** — Sahaayak issues a 90-day hashed trusted-device token (`trusted_devices`) so the web app opens directly on return visits without asking for OTP again.
- **Care Partners** also enjoy remembered-device direct access while keeping fresh password re-authentication (`428`) for sensitive actions (document downloads, member changes, contact updates).
- **Admins** have **zero public signup** and **mandatory TOTP MFA on every single login** with short 15-minute sessions.

### 2. 🗣️ Multilingual & Real-Time Voice (`English` · `తెలుగు` · `हिंदी`)
- Full UI and voice localization across English, Telugu, and Hindi.
- Built-in server-side audio fallback (`GET /api/tts`) guarantees clear native **Telugu** and **Hindi** speech even on Windows PCs without local OS voice packs.
- **Two-Way Medicine Confirmation:**
  - Pressing **Yes, I took it** or **No, I did not** reads aloud and repeats clearly what the elder chose.
  - Pressing **🎙️ Speak "Yes" or "No"** (or the Voice Orb) understands natural speech in all three languages (`yes / taken / అవును / అయ్యింది / हाँ / हो गया` vs `no / not yet / లేదు / కాదు / नहीं`).

### 3. 🩺 5-Step Personalized Onboarding + Missing-Report Care Partner Reminders
1. **About You:** Name, Age, Language, Height (cm), Weight (kg), and Respectful Relation title.
2. **Accessibility & Disability:** Adapts the entire interface style to the elder's physical needs.
3. **Health Issues & Optional Vitals:** Selects conditions (BP, Sugar, Thyroid, Heart, etc.) plus optional current BP & Sugar readings.
4. **Per-Issue Reports & Missing Reasons:** Requests reports per selected health issue; if a report is missing, captures the reason (*Check-up not done yet*, *Lost file*, *With doctor/family*) and automatically sends a **Missing Report Reminder** to the Care Partner portal.
5. **Doctor-Ready Grouped Medicines + Respectful Loading Screen:** Organizes medicines by health issue (`issue_group`) and greets the elder with a warm, respectful animated welcome (e.g., *स्वागत है, [Name] जी 🙏* / *స్వాగతం, [Name] గారు 🙏*).

### 4. 🤖 AI Document Ownership Verification
- On every PDF/JPG/PNG upload (`POST /api/beneficiary/documents`), Sahaayak's ownership verifier scans extracted text and metadata against the Beneficiary's **Name, Age, Height, and Weight** and displays an instant verification status (`verified`, `partial_match`, `mismatch_warning`, or `scan_needs_review`).

### 5. 💊 Issue-Grouped Medicines for Specialist Visits
- Medicines are grouped cleanly by health condition (e.g., *BP (Blood Pressure)*, *Sugar (Diabetes)*, *Thyroid*) across both the Beneficiary Dashboard and Care Partner Overview so doctors can inspect condition-specific prescriptions at a glance.

---

## ♿ Adaptive Accessibility Modes

Sahaayak dynamically transforms its interface (`data-disability`) based on the Beneficiary's selected needs — while keeping **real-time voice available in every mode**:

| Disability Mode | Automatic Interface Adaptation |
| :--- | :--- |
| **Blind** | High-contrast **Full Voice-Guided Mode** — oversized pulsing Voice Orb, auto-read prompts, Spacebar-to-speak shortcut |
| **Deaf / Hard of Hearing** | **Strong Visual Blink Alerts** — high-visibility pulsing amber alert banner flashes on every reminder & confirmation |
| **Mute / Speech-Impaired** | **Button-First Tap Mode** — extra-large high-contrast quick-response buttons prioritized at the top |
| **Low Vision** | Automatic **High-Contrast Dark Theme** + **Extra-Large (`XL`) Typography** |
| **Memory Problems** | Calm, slower-paced voice synthesis with clear step-by-step prompts |
| **None (Standard)** | Clean warm daylight UI with full real-time voice & one-tap buttons always ready |

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    subgraph Portals["Client Portals (HTML / CSS / Web Speech API)"]
        W["/ Welcome"]
        S["/signin Unified Auth"]
        B["/beneficiary Elder Portal"]
        C["/care-partner Family Portal"]
        A["/admin Ops Console"]
    end

    subgraph Backend["FastAPI Serverless Backend (app.py)"]
        AUTH["routes_auth.py\nOTP · Trusted Devices · TOTP MFA · Consent Invites"]
        PORT["routes_portals.py\nAI Doc Check · Issue-Grouped Meds · /api/tts"]
        ADM["routes_admin.py\np95 Metrics · Audited Reveal · Button Tester"]
        SEC["security.py\nServer-Side RBAC · Fresh Re-Auth (428) · Rate Limits"]
    end

    subgraph Data["Persistent Storage & Services"]
        DB[("Postgres (Supabase)\nor Local SQLite")]
        ST["Private Storage\n120s Signed URLs"]
        MOSS["Moss / Local\nZero-Hallucination Retrieval"]
    end

    Portals --> Backend
    AUTH --> SEC
    PORT --> SEC
    ADM --> SEC
    Backend --> DB
    PORT --> ST
    Backend --> MOSS
```

---

## 🔒 Security & Role Matrix

| Capability | Beneficiary | Care Partner (`primary` / `family`) | Care Partner (`view_only`) | Admin |
| :--- | :---: | :---: | :---: | :---: |
| **Authentication** | Phone OTP + Trusted Device | Email/Password + Trusted Device + Optional MFA | Email/Password + Trusted Device | Mandatory TOTP MFA every login (15m TTL) |
| **Read Own / Consented Care Data** | ✅ Own only | ✅ Active consent only | ✅ Active consent only | ❌ Metadata only |
| **Edit Doctors / Appointments / Stock** | ✅ Own profile | ✅ | ❌ Blocked (`403`) | ❌ |
| **Read Private Medical Documents** | ✅ Own only | ✅ Shared + Fresh Re-Auth (`428`) | ✅ Shared + Fresh Re-Auth (`428`) | ❌ Always Blocked (`403`) |
| **Instant Consent Revocation** | ✅ Revokes immediately | ❌ | ❌ | ❌ |
| **Reveal Contact Info** | ✅ Own | ❌ | ❌ | ⚠️ Typed reason required → `audit_log` |

---

## 📁 Project Structure

```text
sahaayak/
├── app.py                    # FastAPI app entry, portal routes, demo paths A–E, cron tick
├── db.py                     # SQLAlchemy 2.0 models (UUID PKs), TrustedDevice, auto-migrations
├── security.py               # JWT sessions, bcrypt, TOTP MFA, RBAC, consent & rate-limit guards
├── routes_auth.py            # OTP, trusted-device login, Care Partner auth, 48h consent invites
├── routes_portals.py         # Beneficiary & Care Partner APIs, AI doc verification, /api/tts
├── routes_admin.py           # Live p95 metrics, audited Reveal, alerts retry, QA button tester
├── storage.py                # Private document storage (Supabase Storage / local signed URLs)
├── seed.py                   # Seeds initial Admin (with TOTP secret) & demo accounts
├── test_access_matrix.py     # 44-check automated RBAC, consent, MFA & API test suite
├── vercel.json               # Vercel Python serverless deployment config
├── docker-compose.yml        # One-command local Docker setup
├── supabase/
│   └── schema.sql            # Full Postgres schema with Row Level Security (RLS) policies
└── static/
    ├── welcome.html          # Elder-friendly Welcome Page with live voice preview
    ├── index.html            # Unified Sign In / Create Account page (/signin)
    ├── beneficiary.html      # 5-step onboarding, adaptive disability UI, voice orb, grouped meds
    ├── care-partner.html     # Family dashboard, missing-report reminders, doctors & shared docs
    ├── admin.html            # Operations command center & Button Tester
    ├── portal.css            # Unified accessible design system (Warm / High-Contrast / Color-Blind)
    └── tour.js               # Interactive in-app guided walkthrough
```

---

## 🚀 Quick Start (Local & Docker)

### Option A — Local Python 3.12
```bash
git clone https://github.com/HashiraTokito/Sahaayak.git
cd Sahaayak
pip install -r requirements.txt
python seed.py
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```
Open **http://127.0.0.1:8000** in your browser.

### Option B — Docker Compose (Zero Secrets Required)
```bash
cp .env.example .env
docker compose up --build
```

### Seeded Demo Accounts (Local Dev)
- **Beneficiary:** `+919848000001` *(Dev OTP: `123456`)*
- **Care Partner (`primary`):** `ravi@sahaayak.in` / `CarePartner-Ravi-2026!`
- **Care Partner (`view_only`):** `meera@sahaayak.in` / `CarePartner-Meera-2026!`
- **Admin:** Created by `python seed.py` (prints email, password, and Base32 TOTP secret for Google Authenticator / Authy).

---

## ☁️ Cloud Deployment (Vercel + Supabase)

1. **Deploy on Vercel:** Import `HashiraTokito/Sahaayak` at [vercel.com/new](https://vercel.com/new) — `vercel.json` is preconfigured for FastAPI (`app.py` + `static/**`).
2. **Connect Permanent Database (Recommended):**
   - Create a free project on [supabase.com](https://supabase.com) and copy your **Transaction Pooler Postgres URI** into Vercel → **Settings → Environment Variables** as `DATABASE_URL`.
   - *(Optional)* Run [`supabase/schema.sql`](supabase/schema.sql) in the Supabase SQL Editor for Postgres RLS policies and create a private `sahaayak-documents` bucket for permanent file storage.
3. **External Cron (Optional):** Trigger `/api/cron/tick` every 1–5 minutes with header `X-Cron-Secret: <CRON_SECRET>` to fire scheduled reminders and prune 7-day `request_log` entries.

---

## 🔑 Environment Variables

See [`.env.example`](.env.example) for the complete template. Never commit `.env` files.

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `APP_ENV` | Optional (`development`) | `development` or `production` |
| `APP_BASE_URL` | Optional | Fallback base URL for invite links (auto-detects live Vercel domain) |
| `JWT_SECRET` | **Prod Required** | Signs session JWTs & 120s document download URLs |
| `CRON_SECRET` | **Prod Required** | Protects `/api/cron/tick` via `X-Cron-Secret` header |
| `DATABASE_URL` | **Prod Recommended** | Supabase Postgres URI (falls back to SQLite if unset) |
| `SUPABASE_URL` / `SUPABASE_SERVICE_ROLE_KEY` | Optional | Private Supabase Storage bucket for permanent medical PDFs/images |
| `SMS_PROVIDER` / `TWILIO_*` / `FAST2SMS_API_KEY` | Optional | Real SMS OTP delivery (shows on-screen test OTP if unset) |
| `MOSS_PROJECT_ID` / `MOSS_PROJECT_KEY` | Optional | Moss semantic health record retrieval (graceful local fallback if unset) |

---

## 🧪 Automated Security Verification

Run the full 44-check access-control & security matrix test suite anytime:

```bash
python test_access_matrix.py
```

Verifies unauthenticated `401` rejections, unlinked Care Partner `403` blocks, instant consent revocation, `view_only` write blocks, Admin document-read `403` blocks, mandatory Admin TOTP MFA enforcement, expired/replayed/declined invite handling, fresh re-authentication (`428`), reason-gated audited Reveal, cron secret protection, and all demo paths A–E.

---

<div align="center">
  <sub>Built with care by <strong>Sahaayak Labs</strong> · <a href="https://sahaayak-six.vercel.app/">sahaayak-six.vercel.app</a></sub>
</div>
