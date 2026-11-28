# Sahaayak — Voice-First Elder Care Companion for India

**Sahaayak** is a real-time, voice-first medicine reminder, wellbeing check-in, and verified health-record companion built for elderly parents in India (**Lakshmi, 72, Hyderabad**), their remote family caregivers (**Ravi, Bengaluru**), and an **Admin Command Center**.

Powered by **FastAPI**, **Moss** (millisecond semantic retrieval over Lakshmi's own records with graceful local fallback), and the browser **Web Speech API** (`en-IN`, `te-IN`, `hi-IN`), Sahaayak delivers **zero medical hallucination** and full accessibility across vision, color-blindness, hearing, speech, and memory needs.

---

## Architecture

```
Browser (Elder / Caregiver / Admin / Split Live Demo)
  ├── Web Speech API (en-IN / te-IN / hi-IN STT + TTS)
  ├── Accessible Theme Engine (Warm, High-Contrast Dark, Okabe-Ito Red-Green Safe, Tritanopia Safe)
  └── 5 Disability Modes (None, Speech-impaired, Deaf, Low vision, Memory problems)
          │
          ▼  REST + Real-Time Synced State (/api/*)
FastAPI Backend (app.py)
  ├── HTTP Security Middleware (nosniff, DENY framing, strict referrer)
  ├── MossClient (moss-minilm index: sahaayak-lakshmi · 7 verified records)
  └── Graceful Local Record Search Fallback (works with zero API keys / no .env)
```

---

## Quickstart with Docker (3 Commands)

Docker is the only requirement. **No `.env` file or secret keys are required** — Sahaayak starts cleanly out of the box and automatically uses local record search if Moss credentials are not set.

```bash
git clone <this-repo-url> && cd sahaayak
cp .env.example .env          # Optional: add your Moss Project ID & Key
docker compose up --build
```

Open **http://localhost:8000** in Chrome or Edge (for best Web Speech API support).

---

## Environment Variables (`.env.example`)

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `MOSS_PROJECT_ID` | Optional | *(empty)* | Moss project ID (read server-side only) |
| `MOSS_PROJECT_KEY` | Optional | *(empty)* | Moss project key (never sent to the browser) |
| `MOSS_INDEX_NAME` | Optional | `sahaayak-lakshmi` | Moss index created on startup with `moss-minilm` |

> When `MOSS_PROJECT_ID` or `MOSS_PROJECT_KEY` is unset, Sahaayak displays `Moss: key not set — using local record search` and keeps every feature 100% functional.

---

## 3-Minute YouTube Demo Script (Split Live Demo Mode)

Open **http://localhost:8000** — the app opens directly in **Split Live Demo** (Elder Portal on the left, Caregiver Portal on the right) with no blocking login wall.

1. **0:00 – 0:35 · Multilingual Voice Dose Confirmation & Stock Sync**
   - In Caregiver Portal, click **🔔 Simulate Dose Time**.
   - Elder Portal speaks: *"Amma, time for your BP Tablet. Did you take it?"*
   - Tap the pulsing **🎙️ Voice Orb** (or open **Demo Keyboard Input**) and say/type `"ayyindi"` or `"ho gaya"`.
   - Watch the BP Tablet log as taken, stock drop from 6 → 5 (triggering a Low Stock alert), and the **10-second gentle follow-up** upgrade confidence to **`Did it`**.
2. **0:35 – 1:20 · 4-Step No-Reply Escalation Ladder**
   - Click **🔔 Simulate Dose Time** again and stay silent.
   - Watch the live Escalation Ladder progress: `0s Gentle Voice → 10s Repeat Louder → 20s Flashing Screen + Vibration → 30s Caregiver Alert ("No response", never falsely logged as missed) → 40s Calling Caregiver (Ravi)`.
3. **1:20 – 1:55 · Zero-Hallucination Health Record Retrieval (Moss)**
   - Switch language to **తెలుగు** or **हिंदी**, then tap **🏥 When is my next visit?** or **🥗 What should I eat?**.
   - Show the **Verified from Lakshmi's Records** proof badge with Moss latency (`ms`) and exact record playback in Lakshmi's language.
4. **1:55 – 2:30 · Wellbeing & 10-Second Emergency Escalation**
   - Tap **Very unwell** (or type `"chest pain"` / `"gundenoppi"`).
   - Watch the **10-second live countdown** (*"Do you need help now?"*) dispatch an Emergency Alert to **Dr. Rao & Ravi** with Lakshmi's name, spoken words, timestamp, and latest medicine status.
5. **2:30 – 3:00 · Accessibility, Vision Themes & Admin Governance**
   - Tap **👁️ Red-Green Safe (Okabe-Ito)** and **🌙 High-Contrast**, and switch Disability Mode to **Deaf** or **Speech-impaired** to show live Elder UI adaptation.
   - Open **🛡️ Admin Center** to show multi-elder KPIs, Consent Matrix toggles, masked PII reveal audit logs, and Moss index health.

---

## Deploying to Vercel (`vercel.app`)

This repository includes `vercel.json` at the root so the exact same repo deploys directly to Vercel:

1. Push this repository to GitHub.
2. Import the repository in [Vercel](https://vercel.com/new).
3. *(Optional)* Add `MOSS_PROJECT_ID`, `MOSS_PROJECT_KEY`, and `MOSS_INDEX_NAME` in **Project Settings → Environment Variables**.
4. Click **Deploy** — Vercel serves both `/` and `/api/*` via FastAPI (`app.py`).

---

## Medical Safety & Privacy Design

- **Not Medical Advice / Zero Hallucination:** Sahaayak never diagnoses conditions or recommends dosage changes. Every record answer is retrieved strictly from Lakshmi's stored records.
- **Privacy & Security by Design:** Server-side-only API keys, HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`), Pydantic input validation, masked PII phone numbers with audited reveal, optional Caregiver PIN (`1234`), and explicit Consent & Data Access controls.
