"""
Sahaayak — Secure Three-Portal Elder Care Companion (FastAPI Backend)
Portals:
  - /             Existing Split Live Demo (demo paths A–E preserved 100%)
  - /beneficiary  Authenticated Beneficiary portal (phone + OTP)
  - /care-partner Authenticated Care Partner portal (email + password + MFA + re-auth)
  - /admin        Internal Admin portal (mandatory TOTP MFA + short sessions)

Serverless-safe: zero in-memory mutable state, no background threads, cron via /api/cron/tick.
Zero medical hallucination: record answers come strictly from Moss or local stored records.
"""
from __future__ import annotations

import copy
import json
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

BASE_DIR = Path(__file__).resolve().parent
IST = timezone(timedelta(hours=5, minutes=30))


def _load_dotenv_if_present() -> None:
    """Lightweight .env loader (no extra dependency) that never overrides existing env vars."""
    env_path = BASE_DIR / ".env"
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except Exception:
        pass


_load_dotenv_if_present()

from db import (  # noqa: E402
    DemoStateStore,
    Medicine,
    ReminderLog,
    RequestLog,
    SessionLocal,
    get_db,
    init_db,
    utcnow,
)
import routes_admin  # noqa: E402
import routes_auth  # noqa: E402
import routes_portals  # noqa: E402
from security import mask_phone  # noqa: E402

PID = os.getenv("MOSS_PROJECT_ID", "").strip()
KEY = os.getenv("MOSS_PROJECT_KEY", "").strip()
INDEX = os.getenv("MOSS_INDEX_NAME", "sahaayak-lakshmi").strip() or "sahaayak-lakshmi"
CRON_SECRET = os.getenv("CRON_SECRET", "").strip() or "dev-local-cron-secret-change-in-prod"
HAS_KEYS = (
    bool(PID and KEY)
    and "your_project" not in (PID + KEY).lower()
    and "placeholder" not in (PID + KEY).lower()
)

# Lakshmi's 7 verified health records (English indexed; te/hi stored in metadata for voice playback)
DOCS: list[dict[str, Any]] = [
    {
        "id": "m1",
        "type": "medicine",
        "keywords": ["bp", "blood pressure", "amlodipine", "morning", "8 am", "breakfast", "tablet", "udayam", "subah", "goli", "mandulu"],
        "en": "BP tablet: Amlodipine 5 mg, one tablet every morning at 8 AM after breakfast. Prescribed by Dr. Rao.",
        "te": "BP tablet (Amlodipine 5 mg) prathi udayam 8 gantalaku tiffin tarvata okkati teesukovali. Dr. Rao ichharu.",
        "hi": "BP ki goli (Amlodipine 5 mg) roz subah 8 baje nashte ke baad ek leni hai. Dr. Rao ne likhi hai.",
    },
    {
        "id": "m2",
        "type": "medicine",
        "keywords": ["sugar", "diabetes", "metformin", "afternoon", "lunch", "1 pm", "madhyahnam", "dopahar", "bhojanam", "khana"],
        "en": "Sugar tablet: Metformin 500 mg, one tablet daily at 1 PM with lunch. Prescribed by Dr. Rao.",
        "te": "Sugar tablet (Metformin 500 mg) prathi roju madhyahnam 1 gantalaku bhojanam tho paatu okkati. Dr. Rao ichharu.",
        "hi": "Sugar ki goli (Metformin 500 mg) roz dopahar 1 baje khane ke saath ek. Dr. Rao ne likhi hai.",
    },
    {
        "id": "m3",
        "type": "medicine",
        "keywords": ["vitamin", "vitamin d", "capsule", "sunday", "night", "8 pm", "weekly", "aadivaram", "ravivar", "raatri", "raat"],
        "en": "Vitamin D capsule: one capsule at 8 PM, once a week on Sundays.",
        "te": "Vitamin D capsule: aadivaram raatri 8 gantalaku okkati.",
        "hi": "Vitamin D capsule: har ravivar raat 8 baje ek.",
    },
    {
        "id": "d1",
        "type": "doctor_note",
        "keywords": ["note", "advice", "dr rao", "doctor", "walk", "exercise", "last visit", "report", "sweets", "chepparu", "kaha"],
        "en": "Doctor note, Dr. Rao: blood sugar was a little high at the last visit. Reduce sweets and rice, walk 20 minutes daily. Next visit and blood test on 5 December at 10 AM, Care Hospital, Banjara Hills.",
        "te": "Dr. Rao note: gata visit lo sugar konchem ekkuva undi. Teepi, annam tagginchandi, roju 20 nimishalu nadavandi. Tarvati visit blood test tho 5 December udayam 10 gantalaku, Care Hospital, Banjara Hills.",
        "hi": "Dr. Rao ka note: pichhli baar sugar thodi zyada thi. Mithai aur chawal kam karein, roz 20 minute chalein. Agli visit aur blood test 5 December subah 10 baje, Care Hospital, Banjara Hills.",
    },
    {
        "id": "v1",
        "type": "visit",
        "keywords": ["visit", "appointment", "next", "hospital", "when", "december", "banjara", "care hospital", "blood test", "eppudu", "kab", "tarvati", "agli"],
        "en": "Next doctor visit: 5 December, 10 AM, Care Hospital, Banjara Hills, Dr. Rao. Bring the old reports. Do not eat before the blood test.",
        "te": "Tarvati doctor visit: 5 December udayam 10 gantalaku, Care Hospital, Banjara Hills. Pata reports teesukelli. Blood test mundu emi tinakandi.",
        "hi": "Agli doctor visit: 5 December subah 10 baje, Care Hospital, Banjara Hills. Purani reports le jaayein. Blood test se pehle kuch na khayein.",
    },
    {
        "id": "f1",
        "type": "diet",
        "keywords": ["eat", "food", "diet", "rice", "salt", "water", "roti", "curd", "dal", "vegetables", "tinna", "tinali", "aahaaram", "khana", "kya khana"],
        "en": "Diet: low salt for BP, less rice and no sweets for sugar. Prefer jowar roti, vegetables, dal and curd. Drink 8 glasses of water daily.",
        "te": "Aahaaram: BP kosam uppu takkuva, sugar kosam annam takkuva, teepi vaddu. Jonna rotte, kooralu, pappu, perugu manchidi. Roju 8 glasulu neellu tagandi.",
        "hi": "Khana: BP ke liye namak kam, sugar ke liye chawal kam aur mithai nahi. Jowar roti, sabzi, dal aur dahi achhe hain. Roz 8 glass paani piyein.",
    },
    {
        "id": "c1",
        "type": "contact",
        "keywords": ["emergency", "contact", "call", "phone", "ravi", "son", "family", "help", "number", "sahayam", "madad"],
        "en": "Emergency contacts: Dr. Rao at Care Hospital, and her son Ravi in Bengaluru. Press Call Dr. Rao or Call Ravi on the screen.",
        "te": "Emergency contacts: Care Hospital lo Dr. Rao, mariyu abbayi Ravi (Bengaluru). Screen meeda Call Dr. Rao leda Call Ravi nokkandi.",
        "hi": "Emergency contacts: Care Hospital mein Dr. Rao aur beta Ravi (Bengaluru). Screen par Call Dr. Rao ya Call Ravi dabayein.",
    },
]

# Moss runtime client cache (read-only client handle; never holds user mutable state)
moss_client: Any = None
moss_ready: bool = False
moss_initialized: bool = False
moss_err: str = ""
moss_last_ms: Optional[float] = None


def _now_ist_str() -> str:
    return datetime.now(IST).strftime("%I:%M:%S %p IST")


async def _init_moss_once() -> None:
    global moss_client, moss_ready, moss_initialized, moss_err
    if moss_initialized:
        return
    moss_initialized = True
    if not HAS_KEYS:
        moss_err = "Moss: key not set — using local record search"
        return
    try:
        from moss import DocumentInfo, MossClient  # type: ignore[import-not-found]

        moss_client = MossClient(PID, KEY)
        docs = [
            DocumentInfo(
                id=d["id"],
                text=d["en"],
                metadata={"te": d["te"], "hi": d["hi"], "type": d["type"]},
            )
            for d in DOCS
        ]
        try:
            await moss_client.create_index(INDEX, docs, "moss-minilm")
        except Exception as exc:
            print("Moss create_index skipped:", exc)
        await moss_client.load_index(INDEX)
        moss_ready = True
        moss_err = ""
    except Exception as exc:
        moss_ready = False
        moss_err = f"Moss unavailable ({type(exc).__name__}) — using local record search"
        print("Moss init fallback:", exc)


def _initial_demo_state() -> dict[str, Any]:
    now_str = _now_ist_str()
    return {
        "version": 1,
        "active_elder": {
            "id": "elder-lakshmi",
            "name": "Lakshmi Devi",
            "nickname": "Lakshmi Amma",
            "age": 72,
            "city": "Hyderabad",
            "lang": "en",
            "disability_category": "None",
            "vision_theme": "warm",
            "font_scale": "large",
            "doctor_name": "Dr. Srinivas Rao",
            "doctor_hospital": "Care Hospital, Banjara Hills",
            "doctor_phone": "+91 98480 12345",
            "caregiver_name": "Ravi Kumar",
            "caregiver_relation": "Son",
            "caregiver_city": "Bengaluru",
            "caregiver_phone": "+91 98860 54321",
            "next_visit": "5 Dec, 10:00 AM · Care Hospital, Banjara Hills",
        },
        "elders": [
            {
                "id": "elder-lakshmi",
                "name": "Lakshmi Devi",
                "age": 72,
                "city": "Hyderabad",
                "caregiver": "Ravi Kumar (Bengaluru)",
                "lang": "Telugu / English",
                "disability_category": "None",
                "adherence": 94,
                "status": "Active",
                "last_checkin": "Morning BP due",
            },
            {
                "id": "elder-ramesh",
                "name": "Ramesh Sharma",
                "age": 76,
                "city": "Pune",
                "caregiver": "Priya Sharma (Mumbai)",
                "lang": "Hindi / English",
                "disability_category": "Low vision",
                "adherence": 88,
                "status": "Active",
                "last_checkin": "Took 8 AM Thyroid pill",
            },
            {
                "id": "elder-savitri",
                "name": "Savitri Subramanian",
                "age": 69,
                "city": "Chennai",
                "caregiver": "Karthik S. (Hyderabad)",
                "lang": "English",
                "disability_category": "Deaf",
                "adherence": 96,
                "status": "Active",
                "last_checkin": "Feeling Good",
            },
        ],
        "medicines": [
            {
                "id": "m1",
                "name": "BP Tablet",
                "generic": "Amlodipine 5 mg",
                "slot": "Morning",
                "icon": "☀️",
                "time": "8:00 AM",
                "instruction": "1 tablet after breakfast",
                "stock": 6,
                "max_stock": 30,
                "low": 5,
                "status": "pending",
                "confidence": "Pending",
                "last_updated": "Today 8:00 AM",
            },
            {
                "id": "m2",
                "name": "Sugar Tablet",
                "generic": "Metformin 500 mg",
                "slot": "Afternoon",
                "icon": "🌤️",
                "time": "1:00 PM",
                "instruction": "1 tablet with lunch",
                "stock": 14,
                "max_stock": 30,
                "low": 5,
                "status": "pending",
                "confidence": "Pending",
                "last_updated": "Scheduled 1:00 PM",
            },
            {
                "id": "m3",
                "name": "Vitamin D Capsule",
                "generic": "Cholecalciferol 60k IU",
                "slot": "Night (Sunday)",
                "icon": "🌙",
                "time": "8:00 PM",
                "instruction": "1 capsule weekly on Sundays",
                "stock": 4,
                "max_stock": 10,
                "low": 2,
                "status": "pending",
                "confidence": "Pending",
                "last_updated": "Weekly · Sunday",
            },
        ],
        "activity_log": [
            {
                "id": "act-init-1",
                "time": now_str,
                "kind": "system",
                "severity": "info",
                "title": "Sahaayak daily care schedule loaded",
                "detail": "3 medicines synced for Lakshmi Amma (Hyderabad). Zero-hallucination record retrieval ready.",
                "confidence": "System",
            }
        ],
        "alerts": [],
        "consent": {
            "doctor_access": True,
            "family_alerts": True,
            "voice_transcript_logging": True,
            "masked_pii_default": True,
        },
        "audit_log": [
            {
                "id": "aud-init-1",
                "time": now_str,
                "actor": "System",
                "action": "SECURITY_INIT",
                "detail": "HTTP security headers enabled (nosniff, DENY framing, strict referrer). PII phone numbers masked by default.",
            }
        ],
        "stats": {"doses_scheduled_today": 3, "doses_confirmed_today": 0},
    }


def _load_demo_state(db: Session) -> dict[str, Any]:
    row = db.query(DemoStateStore).filter(DemoStateStore.key == "demo_default").first()
    if row:
        try:
            return json.loads(row.payload_json)
        except Exception:
            pass
    st = _initial_demo_state()
    _save_demo_state(db, st)
    return st


def _save_demo_state(db: Session, state: dict[str, Any]) -> None:
    row = db.query(DemoStateStore).filter(DemoStateStore.key == "demo_default").first()
    payload = json.dumps(state)
    if row:
        row.payload_json = payload
        row.updated_at = utcnow()
    else:
        db.add(DemoStateStore(key="demo_default", payload_json=payload))
    db.commit()


def _add_demo_audit(state: dict[str, Any], actor: str, action: str, detail: str) -> None:
    state["audit_log"].insert(
        0,
        {
            "id": f"aud-{int(time.time() * 1000)}",
            "time": _now_ist_str(),
            "actor": actor,
            "action": action,
            "detail": detail,
        },
    )
    state["audit_log"] = state["audit_log"][:60]


def _add_demo_activity(
    state: dict[str, Any], kind: str, severity: str, title: str, detail: str, confidence: str = "Heard"
) -> None:
    state["activity_log"].insert(
        0,
        {
            "id": f"act-{int(time.time() * 1000)}",
            "time": _now_ist_str(),
            "kind": kind,
            "severity": severity,
            "title": title,
            "detail": detail,
            "confidence": confidence,
        },
    )
    state["activity_log"] = state["activity_log"][:50]


def _add_demo_alert(state: dict[str, Any], severity: str, title: str, detail: str, target: str) -> None:
    state["alerts"].insert(
        0,
        {
            "id": f"al-{int(time.time() * 1000)}",
            "time": _now_ist_str(),
            "severity": severity,
            "title": title,
            "detail": detail,
            "target": target,
        },
    )
    state["alerts"] = state["alerts"][:25]


def _local_best(query: str) -> Optional[dict[str, Any]]:
    q_low = query.lower().strip()
    words = set(re.findall(r"[\w\u0C00-\u0C7F\u0900-\u097F]+", q_low))
    best: Optional[dict[str, Any]] = None
    best_score = 0
    for doc in DOCS:
        score = 0
        for kw in doc.get("keywords", []):
            if kw in q_low:
                score += 3
        doc_tokens = set(
            re.findall(
                r"[\w\u0C00-\u0C7F\u0900-\u097F]+",
                f"{doc['en']} {doc['te']} {doc['hi']}".lower(),
            )
        )
        score += len(words & doc_tokens)
        if score > best_score:
            best = doc
            best_score = score
    return best if best_score > 0 else None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    await _init_moss_once()
    yield


app = FastAPI(title="Sahaayak", version="3.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
init_db()


def _ensure_default_admin_exists() -> None:
    """Ensure the default Admin account exists on fresh Vercel / Docker databases so /admin works immediately."""
    from db import Profile
    from security import generate_totp_secret, hash_password

    db = SessionLocal()
    try:
        admin_email = (os.getenv("ADMIN_SEED_EMAIL", "admin@sahaayak.in").strip() or "admin@sahaayak.in").lower()
        existing = db.query(Profile).filter(Profile.email == admin_email, Profile.role == "admin").first()
        if not existing:
            admin_pw = os.getenv("ADMIN_SEED_PASSWORD", "ChangeMe-Sahaayak-Admin-2026!").strip() or "ChangeMe-Sahaayak-Admin-2026!"
            admin_totp = os.getenv("ADMIN_SEED_TOTP_SECRET", "").strip() or generate_totp_secret()
            db.add(
                Profile(
                    role="admin",
                    full_name="Sahaayak Super Admin",
                    email=admin_email,
                    password_hash=hash_password(admin_pw),
                    email_verified=True,
                    totp_secret=admin_totp,
                    totp_enabled=True,
                    status="active",
                    admin_level="super",
                )
            )
            db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


_ensure_default_admin_exists()


@app.middleware("http")
async def security_and_timing_middleware(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Persist API request latency & status to request_log (serverless-safe observability)
    path = request.url.path
    if path.startswith("/api/") and not path.startswith("/api/admin/metrics"):
        try:
            db = SessionLocal()
            try:
                db.add(
                    RequestLog(
                        path=path[:200],
                        method=request.method[:12],
                        status=response.status_code,
                        ms=elapsed_ms,
                    )
                )
                db.commit()
            finally:
                db.close()
        except Exception:
            pass
    return response


# Register routers
app.include_router(routes_auth.router)
app.include_router(routes_portals.router)
app.include_router(routes_admin.router)


# --- Cron Tick Endpoint (Vercel-compatible, secret-header protected, zero threads) ---


def _run_cron_tick(db: Session) -> dict[str, Any]:
    now = utcnow()
    due_meds = (
        db.query(Medicine)
        .filter(Medicine.next_due_at.isnot(None), Medicine.next_due_at <= now, Medicine.status == "pending")
        .all()
    )
    fired = 0
    for m in due_meds:
        db.add(
            ReminderLog(
                beneficiary_id=m.beneficiary_id,
                medicine_id=m.id,
                due_at=m.next_due_at,
                fired_at=now,
                channel="voice_push",
                status="sent",
                detail=f"Scheduled reminder fired for {m.name} ({m.schedule_time}).",
            )
        )
        m.next_due_at = now + timedelta(hours=24)
        fired += 1

    # Retain request_log for 7 days only
    cutoff = now - timedelta(days=7)
    pruned = db.query(RequestLog).filter(RequestLog.created_at < cutoff).delete()
    db.commit()
    return {
        "ok": True,
        "reminders_fired": fired,
        "request_logs_pruned": pruned,
        "checked_at": now.isoformat(),
    }


@app.post("/api/cron/tick")
@app.get("/api/cron/tick")
def cron_tick(
    x_cron_secret: Optional[str] = Header(default=None, alias="X-Cron-Secret"),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    provided = (x_cron_secret or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    if not provided or provided != CRON_SECRET:
        raise HTTPException(status_code=401, detail="Invalid or missing cron secret header.")
    return _run_cron_tick(db)


# --- Portal HTML Routes ---


@app.get("/")
@app.get("/welcome")
def home():
    welcome = BASE_DIR / "static" / "welcome.html"
    return FileResponse(welcome if welcome.is_file() else BASE_DIR / "static" / "index.html")


@app.get("/signin")
@app.get("/login")
def signin_portal():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/beneficiary")
def beneficiary_portal():
    target = BASE_DIR / "static" / "beneficiary.html"
    return FileResponse(target if target.is_file() else BASE_DIR / "static" / "index.html")


@app.get("/care-partner")
def care_partner_portal():
    target = BASE_DIR / "static" / "care-partner.html"
    return FileResponse(target if target.is_file() else BASE_DIR / "static" / "index.html")


@app.get("/admin")
def admin_portal():
    target = BASE_DIR / "static" / "admin.html"
    return FileResponse(target if target.is_file() else BASE_DIR / "static" / "index.html")


# --- Existing Demo Paths A–E (100% preserved & DB-backed) ---


class AskRequest(BaseModel):
    q: str = Field(..., min_length=1, max_length=300)
    lang: Literal["en", "te", "hi"] = "en"


class DoseRequest(BaseModel):
    medicine_id: str = Field(..., min_length=1, max_length=36)
    event: Literal["taken", "not_yet", "no_response", "followup_confirmed"]
    confidence: Optional[Literal["Heard", "Said yes", "Did it", "No response"]] = None
    transcript: Optional[str] = Field(default="", max_length=300)
    escalation_step: Optional[str] = Field(default="", max_length=120)


class RestockRequest(BaseModel):
    medicine_id: str = Field(..., min_length=1, max_length=36)
    amount: int = Field(default=5, ge=1, le=90)
    actor: str = Field(default="Care Partner (Ravi)", max_length=80)


class FeelingRequest(BaseModel):
    feeling: Literal["Good", "Okay", "Not well", "Very unwell"]
    source: Literal["weekly_checkin", "adhoc", "voice_emergency"] = "adhoc"
    spoken_text: str = Field(default="", max_length=300)
    emergency_triggered: bool = False


class ElderUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=80)
    nickname: Optional[str] = Field(default=None, min_length=1, max_length=80)
    age: Optional[int] = Field(default=None, ge=40, le=120)
    city: Optional[str] = Field(default=None, max_length=80)
    lang: Optional[Literal["en", "te", "hi"]] = None
    disability_category: Optional[
        Literal["None", "Speech-impaired", "Deaf", "Low vision", "Memory problems"]
    ] = None
    vision_theme: Optional[Literal["warm", "high-contrast", "deuteranopia", "tritanopia"]] = None
    font_scale: Optional[Literal["standard", "large", "xl"]] = None
    doctor_name: Optional[str] = Field(default=None, max_length=80)
    doctor_hospital: Optional[str] = Field(default=None, max_length=120)
    doctor_phone: Optional[str] = Field(default=None, max_length=32)
    caregiver_name: Optional[str] = Field(default=None, max_length=80)
    caregiver_city: Optional[str] = Field(default=None, max_length=80)
    caregiver_phone: Optional[str] = Field(default=None, max_length=32)
    next_visit: Optional[str] = Field(default=None, max_length=140)


class ConsentUpdateRequest(BaseModel):
    doctor_access: Optional[bool] = None
    family_alerts: Optional[bool] = None
    voice_transcript_logging: Optional[bool] = None
    masked_pii_default: Optional[bool] = None
    actor: str = Field(default="Admin", max_length=80)


class AuditRequest(BaseModel):
    actor: str = Field(default="Care Partner (Ravi)", max_length=80)
    action: str = Field(..., min_length=2, max_length=60)
    detail: str = Field(..., min_length=2, max_length=300)


def _moss_status_payload(masked_pii: bool = True) -> dict[str, Any]:
    badge = (
        f"Moss: connected ({INDEX})"
        if moss_ready
        else (moss_err or "Moss: key not set — using local record search")
    )
    return {
        "moss": moss_ready,
        "badge": badge,
        "note": "" if moss_ready else badge,
        "index_name": INDEX,
        "doc_count": len(DOCS),
        "last_ms": moss_last_ms,
        "email_otp_configured": bool(
            os.getenv("SMTP_HOST", "").strip()
            and os.getenv("SMTP_USER", "").strip()
            and os.getenv("SMTP_PASS", "").strip()
        ),
        "sms_otp_configured": os.getenv("SMS_PROVIDER", "").strip().lower() in ("twilio", "fast2sms"),
        "database_mode": "postgres" if os.getenv("DATABASE_URL", "").strip().startswith("postgres") else "sqlite",
        "security_posture": {
            "server_side_keys_only": True,
            "http_security_headers": ["X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"],
            "pii_masked_by_default": masked_pii,
            "zero_medical_hallucination": True,
        },
    }


def _compute_demo_kpis(state: dict[str, Any]) -> dict[str, Any]:
    meds = state["medicines"]
    low_stock_count = sum(1 for m in meds if m["stock"] <= m["low"])
    out_of_stock_count = sum(1 for m in meds if m["stock"] == 0)
    confirmed = sum(1 for m in meds if m["status"] in ("taken", "followup_confirmed"))
    adherence_today = round((confirmed / max(len(meds), 1)) * 100)
    elder_rates = [e["adherence"] for e in state["elders"][1:]]
    lakshmi_rate = max(adherence_today, 94) if confirmed == 0 else min(100, 67 + round(adherence_today * 0.33))
    avg_adherence = round((lakshmi_rate + sum(elder_rates)) / (len(elder_rates) + 1))
    return {
        "active_elders": len(state["elders"]),
        "adherence_rate": avg_adherence,
        "today_confirmed": confirmed,
        "today_total": len(meds),
        "low_stock_alerts": low_stock_count,
        "out_of_stock_alerts": out_of_stock_count,
        "moss_latency_ms": moss_last_ms,
    }


def _format_demo_state(state: dict[str, Any]) -> dict[str, Any]:
    elder = copy.deepcopy(state["active_elder"])
    elder["doctor_phone_masked"] = mask_phone(elder["doctor_phone"])
    elder["caregiver_phone_masked"] = mask_phone(elder["caregiver_phone"])
    return {
        "version": state["version"],
        "active_elder": elder,
        "elders": state["elders"],
        "medicines": state["medicines"],
        "activity_log": state["activity_log"],
        "alerts": state["alerts"],
        "consent": state["consent"],
        "audit_log": state["audit_log"],
        "kpis": _compute_demo_kpis(state),
        "moss_status": _moss_status_payload(state["consent"]["masked_pii_default"]),
    }


@app.get("/api/status")
async def get_status(db: Session = Depends(get_db)):
    await _init_moss_once()
    state = _load_demo_state(db)
    return _moss_status_payload(state["consent"]["masked_pii_default"])


@app.post("/api/ask")
async def ask_records(req: AskRequest, db: Session = Depends(get_db)):
    global moss_last_ms
    await _init_moss_once()
    state = _load_demo_state(db)
    lang = req.lang
    t0 = time.perf_counter()

    if moss_ready and moss_client is not None:
        try:
            from moss import QueryOptions  # type: ignore[import-not-found]

            res = await moss_client.query(INDEX, req.q, QueryOptions(top_k=1))
            if res.docs:
                doc = res.docs[0]
                meta = doc.metadata or {}
                ans = doc.text if lang == "en" else (meta.get(lang) or doc.text)
                ms = getattr(res, "time_taken_ms", None)
                ms = round((time.perf_counter() - t0) * 1000, 1) if ms is None else round(float(ms), 1)
                moss_last_ms = ms
                _add_demo_audit(
                    state,
                    "Lakshmi Amma",
                    "MOSS_QUERY",
                    f"Retrieved record {doc.id} ({meta.get('type', 'record')}) via Moss in {ms} ms [{lang.upper()}].",
                )
                state["version"] += 1
                _save_demo_state(db, state)
                return {
                    "source": "moss",
                    "answer": ans,
                    "id": doc.id,
                    "type": meta.get("type", "record"),
                    "ms": ms,
                    "note": f"Verified from Lakshmi's Records · Moss · {ms} ms",
                }
        except Exception as exc:
            print("Moss query fallback:", exc)

    doc = _local_best(req.q)
    ms = round((time.perf_counter() - t0) * 1000, 1)
    moss_last_ms = ms
    if doc:
        _add_demo_audit(
            state,
            "Lakshmi Amma",
            "RECORD_QUERY_FALLBACK",
            f"Retrieved record {doc['id']} ({doc['type']}) via Local Search Fallback in {ms} ms [{lang.upper()}].",
        )
        state["version"] += 1
        _save_demo_state(db, state)
        return {
            "source": "local",
            "answer": doc[lang],
            "id": doc["id"],
            "type": doc["type"],
            "ms": ms,
            "note": "Moss: key not set — using local record search",
        }

    fallback_msg = {
        "en": "I could not find that in your health records, Amma. Please ask about your BP tablet, sugar tablet, Vitamin D, diet, doctor note, or next visit.",
        "te": "Adi mee health records lo kanipinchaledu, Amma. BP tablet, sugar tablet, Vitamin D, aahaaram leda next doctor visit gurinchi adagandi.",
        "hi": "Yeh aapke health records mein nahi mila, Amma. BP goli, sugar goli, Vitamin D, khana ya agli doctor visit ke baare mein poochiye.",
    }[lang]
    _add_demo_audit(state, "Lakshmi Amma", "RECORD_QUERY_NO_MATCH", f"No stored record matched query [{lang.upper()}].")
    state["version"] += 1
    _save_demo_state(db, state)
    return {
        "source": "none",
        "answer": fallback_msg,
        "id": None,
        "type": "none",
        "ms": ms,
        "note": "Zero-hallucination guard: only stored records are answered.",
    }


@app.get("/api/state")
async def get_state(db: Session = Depends(get_db)):
    await _init_moss_once()
    return _format_demo_state(_load_demo_state(db))


@app.post("/api/elder")
async def update_elder(req: ElderUpdateRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    elder = state["active_elder"]
    changed = []
    for field_name, val in req.model_dump(exclude_none=True).items():
        if elder.get(field_name) != val:
            elder[field_name] = val
            changed.append(f"{field_name}={val}")

    if state["elders"]:
        state["elders"][0]["name"] = elder["name"]
        state["elders"][0]["age"] = elder["age"]
        state["elders"][0]["city"] = elder["city"]
        state["elders"][0]["disability_category"] = elder["disability_category"]
        state["elders"][0]["caregiver"] = f"{elder['caregiver_name']} ({elder['caregiver_city']})"

    if changed:
        _add_demo_audit(state, "Care Partner / Beneficiary", "PROFILE_UPDATED", f"Updated profile: {', '.join(changed[:5])}.")
        _add_demo_activity(
            state,
            "profile",
            "info",
            "Beneficiary profile & accessibility updated",
            f"Mode: {elder['disability_category']} · Theme: {elder['vision_theme']} · Lang: {elder['lang'].upper()}",
            confidence="System",
        )
        state["version"] += 1
        _save_demo_state(db, state)
    return _format_demo_state(state)


@app.post("/api/dose")
async def log_dose(req: DoseRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    med = next((m for m in state["medicines"] if m["id"] == req.medicine_id), None)
    if not med:
        raise HTTPException(status_code=404, detail="Medicine not found")

    now_str = _now_ist_str()
    elder_name = state["active_elder"]["nickname"]
    caregiver = state["active_elder"]["caregiver_name"]
    transcript_note = (
        f' · Heard: "{req.transcript}"'
        if req.transcript and state["consent"]["voice_transcript_logging"]
        else ""
    )

    if req.event == "taken":
        already_taken = med["status"] in ("taken", "followup_confirmed")
        if not already_taken and med["stock"] > 0:
            med["stock"] = max(0, med["stock"] - 1)
        med["status"] = "taken"
        conf = req.confidence or ("Said yes" if req.transcript else "Heard")
        med["confidence"] = conf
        med["last_updated"] = f"Taken · {now_str}"
        _add_demo_activity(
            state,
            "dose",
            "success",
            f"{med['name']} confirmed by {elder_name}",
            f"{med['generic']} logged as taken. Remaining stock: {med['stock']} tablets.{transcript_note}",
            confidence=conf,
        )
        if state["elders"]:
            state["elders"][0]["last_checkin"] = f"Took {med['name']} ({now_str})"

        if med["stock"] == 0:
            _add_demo_alert(
                state,
                "critical",
                f"OUT OF STOCK: {med['name']}",
                f"{elder_name} has 0 tablets of {med['generic']} left. Please restock immediately.",
                caregiver,
            )
            _add_demo_audit(state, "System", "OUT_OF_STOCK_ALERT", f"{med['name']} reached 0 tablets. Alerted {caregiver}.")
        elif med["stock"] <= med["low"]:
            _add_demo_alert(
                state,
                "warning",
                f"Low Stock: {med['name']} ({med['stock']} left)",
                f"{med['generic']} is at or below threshold ({med['low']}). Refill recommended soon.",
                caregiver,
            )
            _add_demo_audit(state, "System", "LOW_STOCK_ALERT", f"{med['name']} dropped to {med['stock']} tablets.")

    elif req.event == "followup_confirmed":
        med["status"] = "followup_confirmed"
        med["confidence"] = "Did it"
        med["last_updated"] = f"Follow-up verified · {now_str}"
        _add_demo_activity(
            state,
            "dose",
            "success",
            f"Follow-up verified: {med['name']}",
            f"{elder_name} confirmed taking {med['generic']} on 10s gentle follow-up. Confidence upgraded to Did it.{transcript_note}",
            confidence="Did it",
        )

    elif req.event == "not_yet":
        med["status"] = "not_yet"
        med["confidence"] = "Heard"
        med["last_updated"] = f"Not yet · {now_str}"
        _add_demo_activity(
            state,
            "dose",
            "warning",
            f"{med['name']} — Not taken yet",
            f"{elder_name} indicated not yet. Sahaayak will remind gently again shortly.{transcript_note}",
            confidence="Heard",
        )

    elif req.event == "no_response":
        med["status"] = "no_response"
        med["confidence"] = "No response"
        med["last_updated"] = f"No response · {now_str}"
        step_txt = f" ({req.escalation_step})" if req.escalation_step else ""
        _add_demo_activity(
            state,
            "escalation",
            "warning",
            f"No response for {med['name']}{step_txt}",
            f"Logged as 'No response' (NOT marked missed) for {elder_name}. Care Partner {caregiver} notified with context.",
            confidence="No response",
        )
        if state["consent"]["family_alerts"]:
            _add_demo_alert(
                state,
                "warning",
                f"Care Partner Alert: No response ({med['name']})",
                f"{elder_name} did not respond to {med['slot']} reminder{step_txt}. Please check in.",
                caregiver,
            )
            _add_demo_audit(state, "Escalation Engine", "CARE_PARTNER_NOTIFIED", f"No-response alert sent to {caregiver} for {med['name']}.")

    state["version"] += 1
    _save_demo_state(db, state)
    return _format_demo_state(state)


@app.post("/api/restock")
async def restock_medicine(req: RestockRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    med = next((m for m in state["medicines"] if m["id"] == req.medicine_id), None)
    if not med:
        raise HTTPException(status_code=404, detail="Medicine not found")
    old_stock = med["stock"]
    med["stock"] = min(med["max_stock"], med["stock"] + req.amount)
    _add_demo_activity(
        state,
        "restock",
        "info",
        f"Restocked {med['name']} (+{req.amount})",
        f"{req.actor} updated {med['generic']} stock from {old_stock} to {med['stock']} tablets.",
        confidence="System",
    )
    _add_demo_audit(state, req.actor, "MEDICINE_RESTOCK", f"{med['name']} restocked +{req.amount} ({old_stock} → {med['stock']}).")
    state["version"] += 1
    _save_demo_state(db, state)
    return _format_demo_state(state)


@app.post("/api/feeling")
async def log_feeling(req: FeelingRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    elder = state["active_elder"]
    now_str = _now_ist_str()
    latest_med = state["medicines"][0]
    med_status_str = f"{latest_med['name']}: {latest_med['status']} ({latest_med['confidence']})"
    spoken_note = f' Spoken: "{req.spoken_text}"' if req.spoken_text else ""

    if req.feeling == "Very unwell" or req.emergency_triggered:
        _add_demo_activity(
            state,
            "emergency",
            "critical",
            f"EMERGENCY ALERT: {elder['nickname']} needs help",
            f"Feeling: {req.feeling}.{spoken_note} Latest medicine: {med_status_str}. Alerted {elder['doctor_name']} & {elder['caregiver_name']}.",
            confidence="Heard",
        )
        targets = []
        if state["consent"]["doctor_access"]:
            targets.append(elder["doctor_name"])
        if state["consent"]["family_alerts"]:
            targets.append(elder["caregiver_name"])
        target_str = " & ".join(targets) or "Emergency Contacts"
        _add_demo_alert(
            state,
            "critical",
            f"🚨 EMERGENCY ESCALATION — {elder['name']}",
            f"Time: {now_str} · Trigger: {req.feeling}.{spoken_note} · Latest Med: {med_status_str} · Notified: {target_str}.",
            target_str,
        )
        _add_demo_audit(state, "Emergency Engine", "EMERGENCY_ESCALATION", f"Dispatched emergency alert for {elder['name']} to {target_str}.")
        if state["elders"]:
            state["elders"][0]["last_checkin"] = "🚨 Emergency alert active"
    else:
        sev = "success" if req.feeling == "Good" else ("info" if req.feeling == "Okay" else "warning")
        _add_demo_activity(
            state,
            "feeling",
            sev,
            f"Wellbeing check-in: {req.feeling}",
            f"{elder['nickname']} reported feeling '{req.feeling}' ({req.source.replace('_', ' ')}).{spoken_note}",
            confidence="Heard",
        )
        if req.feeling == "Not well" and state["consent"]["family_alerts"]:
            _add_demo_alert(
                state,
                "warning",
                f"Wellbeing Note: {elder['nickname']} feels Not well",
                f"Logged at {now_str}.{spoken_note} Consider a quick call to check in.",
                elder["caregiver_name"],
            )
        if state["elders"]:
            state["elders"][0]["last_checkin"] = f"Feeling {req.feeling}"

    state["version"] += 1
    _save_demo_state(db, state)
    return _format_demo_state(state)


@app.post("/api/consent")
async def update_consent(req: ConsentUpdateRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    changes = []
    for k, v in req.model_dump(exclude={"actor"}, exclude_none=True).items():
        if state["consent"].get(k) != v:
            state["consent"][k] = v
            changes.append(f"{k}={'ON' if v else 'OFF'}")
    if changes:
        _add_demo_audit(state, req.actor, "CONSENT_UPDATED", f"Updated consent controls: {', '.join(changes)}.")
        state["version"] += 1
        _save_demo_state(db, state)
    return _format_demo_state(state)


@app.post("/api/audit")
async def log_audit(req: AuditRequest, db: Session = Depends(get_db)):
    state = _load_demo_state(db)
    _add_demo_audit(state, req.actor, req.action, req.detail)
    state["version"] += 1
    _save_demo_state(db, state)
    return {"ok": True, "version": state["version"]}


@app.post("/api/reset")
async def reset_demo(db: Session = Depends(get_db)):
    state = _initial_demo_state()
    _add_demo_audit(state, "Demo Control", "DEMO_RESET", "Reset Lakshmi's schedule, stock, alerts, and logs for a fresh demo.")
    state["version"] += 1
    _save_demo_state(db, state)
    return _format_demo_state(state)
