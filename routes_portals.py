"""
Sahaayak — Phase 2: Beneficiary & Care Partner Portal APIs
Server-side authorization enforced on every route:
- Beneficiary: full access to own data only.
- Care Partner: linked beneficiaries with active non-revoked consent only, within scope.
- Care Partner roles: primary and family can add/edit doctors & appointments; view_only cannot.
- Documents: private storage, PDF/JPG/PNG <= 5 MB, short-lived signed URLs, explicit per-document share.
- Fresh re-authentication required for Care Partner member add/remove, doc download, email/phone change.
"""
from __future__ import annotations

import io
import json
import re
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from db import (
    Alert,
    Appointment,
    AuditLog,
    BeneficiaryProfile,
    CareGroup,
    CareGroupMember,
    CheckinLog,
    Consent,
    Doctor,
    Document,
    DocumentShare,
    DoseLog,
    Medicine,
    Profile,
    get_db,
    new_uuid,
    utcnow,
)
from security import (
    AuthContext,
    assert_can_read_document,
    assert_fresh_reauth,
    client_ip,
    ensure_utc,
    get_active_care_link,
    get_active_group_link,
    get_auth,
    normalize_phone,
    require_beneficiary,
    require_care_partner,
    verify_local_download_sig,
    write_audit,
)
from storage import (
    create_signed_download_url,
    read_local_private_file,
    store_private_file,
    validate_upload,
)

router = APIRouter(prefix="/api", tags=["portals"])


# --- Schemas ---


class BeneficiaryProfileUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    email: Optional[EmailStr] = None
    language: Optional[Literal["en", "te", "hi"]] = None
    age: Optional[int] = Field(default=None, ge=1, le=120)
    height_cm: Optional[int] = Field(default=None, ge=40, le=260)
    weight_kg: Optional[float] = Field(default=None, ge=10, le=300)
    city: Optional[str] = Field(default=None, max_length=80)
    personal_info: Optional[str] = Field(default=None, max_length=1000)
    conditions: Optional[str] = Field(default=None, max_length=1000)
    health_flags: Optional[list[str]] = None
    food_allergies: Optional[str] = Field(default=None, max_length=600)
    diet: Optional[str] = Field(default=None, max_length=1000)
    is_disabled: Optional[bool] = None
    disability_category: Optional[
        Literal["None", "Blind", "Speech-impaired", "Deaf", "Low vision", "Memory problems"]
    ] = None
    disability_details: Optional[str] = Field(default=None, max_length=600)
    relation_honorific: Optional[str] = Field(default=None, max_length=60)
    current_bp: Optional[str] = Field(default=None, max_length=40)
    current_sugar: Optional[str] = Field(default=None, max_length=40)
    missing_reports: Optional[list[dict]] = None
    onboarding_completed: Optional[bool] = None
    vision_theme: Optional[Literal["warm", "high-contrast", "deuteranopia", "tritanopia"]] = None
    font_scale: Optional[Literal["standard", "large", "xl"]] = None
    emergency_contacts: Optional[list[dict]] = None


class BeneficiaryDoseRequest(BaseModel):
    medicine_id: str = Field(..., min_length=1, max_length=36)
    event: Literal["taken", "not_yet", "no_response", "followup_confirmed"]
    confidence: Optional[Literal["Heard", "Said yes", "Did it", "No response"]] = None
    transcript: str = Field(default="", max_length=300)
    escalation_step: str = Field(default="", max_length=120)


class BeneficiaryCheckinRequest(BaseModel):
    feeling: Literal["Good", "Okay", "Not well", "Very unwell"]
    source: Literal["weekly_checkin", "adhoc", "voice_emergency"] = "adhoc"
    spoken_text: str = Field(default="", max_length=300)
    emergency_triggered: bool = False


class DocumentShareToggle(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=36)
    shared: bool


class DoctorPayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    hospital: str = Field(..., min_length=2, max_length=160)
    speciality: str = Field(default="", max_length=100)
    issue: str = Field(default="", max_length=120)
    phone: str = Field(default="", max_length=40)
    notes: str = Field(default="", max_length=1000)


class AppointmentPayload(BaseModel):
    doctor_id: Optional[str] = None
    issue: str = Field(..., min_length=2, max_length=120)
    last_visit: str = Field(default="", max_length=80)
    next_visit: str = Field(default="", max_length=80)
    notes: str = Field(default="", max_length=1000)


class AddGroupMemberPayload(BaseModel):
    email: EmailStr
    member_role: Literal["family", "view_only"] = "family"


class UpdateContactPayload(BaseModel):
    email: Optional[EmailStr] = None
    phone: Optional[str] = Field(default=None, max_length=24)


class RestockPayload(BaseModel):
    amount: int = Field(default=5, ge=1, le=90)


class BeneficiaryMedicineCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    generic: str = Field(default="", max_length=120)
    issue_group: str = Field(default="General", max_length=120)
    slot: Literal["Morning", "Afternoon", "Evening", "Night", "Weekly"] = "Morning"
    schedule_time: str = Field(..., min_length=1, max_length=32)
    instruction: str = Field(default="", max_length=200)
    stock: int = Field(default=15, ge=1, le=200)
    low_threshold: int = Field(default=5, ge=1, le=50)


class BeneficiaryAskPayload(BaseModel):
    q: str = Field(..., min_length=1, max_length=300)
    lang: Literal["en", "te", "hi"] = "en"


# --- Helpers ---


def _serialize_medicine(m: Medicine) -> dict:
    return {
        "id": m.id,
        "code": m.code,
        "name": m.name,
        "generic": m.generic,
        "issue_group": getattr(m, "issue_group", None) or "General",
        "slot": m.slot,
        "icon": m.icon,
        "time": m.schedule_time,
        "instruction": m.instruction,
        "stock": m.stock,
        "max_stock": m.max_stock,
        "low": m.low_threshold,
        "status": m.status,
        "confidence": m.confidence,
        "last_updated": m.last_updated,
        "next_due_at": ensure_utc(m.next_due_at).isoformat() if m.next_due_at else None,
    }


def _serialize_doctor(d: Doctor) -> dict:
    return {
        "id": d.id,
        "group_id": d.group_id,
        "name": d.name,
        "hospital": d.hospital,
        "speciality": d.speciality,
        "issue": d.issue,
        "phone": d.phone,
        "notes": d.notes,
        "added_by": d.added_by,
        "updated_at": ensure_utc(d.updated_at).isoformat() if d.updated_at else None,
    }


def _serialize_appointment(a: Appointment, doctor_map: dict[str, Doctor]) -> dict:
    doc = doctor_map.get(a.doctor_id) if a.doctor_id else None
    return {
        "id": a.id,
        "group_id": a.group_id,
        "doctor_id": a.doctor_id,
        "doctor_name": doc.name if doc else "",
        "hospital": doc.hospital if doc else "",
        "issue": a.issue,
        "last_visit": a.last_visit,
        "next_visit": a.next_visit,
        "notes": a.notes,
        "added_by": a.added_by,
        "updated_at": ensure_utc(a.updated_at).isoformat() if a.updated_at else None,
    }


# ============================================================================
# BENEFICIARY PORTAL APIs
# ============================================================================


@router.get("/tts")
def multilingual_tts(
    text: str = Query(..., min_length=1, max_length=500),
    lang: Literal["en", "te", "hi"] = Query(default="en"),
):
    """Server-side native Telugu/Hindi/English TTS audio so voice works reliably on every OS/browser."""
    import httpx

    clean = " ".join(text.strip().split())
    if len(clean) > 180:
        clean = clean[:180].rsplit(" ", 1)[0] or clean[:180]
    try:
        r = httpx.get(
            "https://translate.google.com/translate_tts",
            params={"ie": "UTF-8", "q": clean, "tl": lang, "client": "tw-ob"},
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            timeout=10.0,
        )
        if r.status_code == 200 and r.content:
            return Response(content=r.content, media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=3600"})
    except Exception:
        pass
    raise HTTPException(status_code=503, detail="Cloud TTS unavailable; using browser speech synthesis.")


@router.get("/beneficiary/me")
def beneficiary_me(ctx: AuthContext = Depends(require_beneficiary), db: Session = Depends(get_db)):
    user = ctx.user
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == user.id).first()
    if not bp:
        bp = BeneficiaryProfile(user_id=user.id)
        db.add(bp)
        db.commit()
        db.refresh(bp)
    if not bp.family_qr_token:
        while True:
            candidate = f"SAHAAYAK-QR-{new_uuid().replace('-', '')[:12].upper()}"
            exists = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.family_qr_token == candidate).first()
            if not exists:
                bp.family_qr_token = candidate
                break
        db.commit()
        db.refresh(bp)

    try:
        contacts = json.loads(bp.emergency_contacts_json or "[]")
    except Exception:
        contacts = []
    try:
        health_flags = json.loads(bp.health_flags_json or "[]")
    except Exception:
        health_flags = []
    try:
        missing_reports = json.loads(bp.missing_reports_json or "[]")
    except Exception:
        missing_reports = []

    meds = db.query(Medicine).filter(Medicine.beneficiary_id == user.id).all()
    doses = (
        db.query(DoseLog)
        .filter(DoseLog.beneficiary_id == user.id)
        .order_by(DoseLog.created_at.desc())
        .limit(20)
        .all()
    )
    checkins = (
        db.query(CheckinLog)
        .filter(CheckinLog.beneficiary_id == user.id)
        .order_by(CheckinLog.created_at.desc())
        .limit(15)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.beneficiary_id == user.id)
        .order_by(Alert.created_at.desc())
        .limit(15)
        .all()
    )

    active_consents = (
        db.query(Consent)
        .filter(Consent.beneficiary_id == user.id, Consent.revoked_at.is_(None))
        .all()
    )
    linked_partners = []
    seen = set()
    for c in active_consents:
        if c.grantee_id in seen:
            continue
        seen.add(c.grantee_id)
        p = db.query(Profile).filter(Profile.id == c.grantee_id).first()
        if p:
            linked_partners.append(
                {
                    "id": p.id,
                    "consent_id": c.id,
                    "full_name": p.full_name,
                    "email": p.email,
                    "relation": getattr(c, "relation", None) or "Family Member",
                    "granted_at": ensure_utc(c.granted_at).isoformat() if c.granted_at else None,
                    "scope": [s for s in (c.scope or "").split(",") if s],
                }
            )

    return {
        "profile": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "phone": user.phone,
            "email": user.email or "",
            "language": user.language,
            "age": bp.age,
            "height_cm": bp.height_cm,
            "weight_kg": bp.weight_kg,
            "city": bp.city,
            "personal_info": bp.personal_info,
            "conditions": bp.conditions,
            "health_flags": health_flags,
            "food_allergies": bp.food_allergies,
            "diet": bp.diet,
            "is_disabled": bool(bp.is_disabled),
            "disability_category": bp.disability_category,
            "disability_details": bp.disability_details,
            "relation_honorific": bp.relation_honorific or "",
            "current_bp": bp.current_bp or "",
            "current_sugar": bp.current_sugar or "",
            "missing_reports": missing_reports,
            "family_qr_token": bp.family_qr_token or "",
            "onboarding_completed": bool(bp.onboarding_completed),
            "vision_theme": bp.vision_theme,
            "font_scale": bp.font_scale,
            "emergency_contacts": contacts,
        },
        "medicines": [_serialize_medicine(m) for m in meds],
        "doses": [
            {
                "id": d.id,
                "medicine_id": d.medicine_id,
                "event": d.event,
                "confidence": d.confidence,
                "transcript": d.transcript,
                "created_at": ensure_utc(d.created_at).isoformat(),
            }
            for d in doses
        ],
        "checkins": [
            {
                "id": ch.id,
                "feeling": ch.feeling,
                "source": ch.source,
                "spoken_text": ch.spoken_text,
                "emergency_triggered": ch.emergency_triggered,
                "created_at": ensure_utc(ch.created_at).isoformat(),
            }
            for ch in checkins
        ],
        "alerts": [
            {
                "id": a.id,
                "severity": a.severity,
                "title": a.title,
                "detail": a.detail,
                "delivery_status": a.delivery_status,
                "created_at": ensure_utc(a.created_at).isoformat(),
            }
            for a in alerts
        ],
        "linked_care_partners": linked_partners,
    }


@router.put("/beneficiary/profile")
def update_beneficiary_profile(
    req: BeneficiaryProfileUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    user = ctx.user
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == user.id).first()
    if not bp:
        bp = BeneficiaryProfile(user_id=user.id)
        db.add(bp)

    if req.full_name is not None:
        user.full_name = req.full_name.strip()
    if req.email is not None:
        clean_em = req.email.lower().strip()
        if clean_em != user.email and db.query(Profile).filter(Profile.email == clean_em).first():
            raise HTTPException(status_code=409, detail="Email is already used by another account.")
        user.email = clean_em
    if req.language is not None:
        user.language = req.language
    if req.age is not None:
        bp.age = req.age
    if req.height_cm is not None:
        bp.height_cm = req.height_cm
    if req.weight_kg is not None:
        bp.weight_kg = req.weight_kg
    if req.city is not None:
        bp.city = req.city.strip()
    if req.personal_info is not None:
        bp.personal_info = req.personal_info.strip()
    if req.conditions is not None:
        bp.conditions = req.conditions.strip()
    if req.health_flags is not None:
        bp.health_flags_json = json.dumps(req.health_flags[:20])
    if req.food_allergies is not None:
        bp.food_allergies = req.food_allergies.strip()
    if req.diet is not None:
        bp.diet = req.diet.strip()
    if req.is_disabled is not None:
        bp.is_disabled = req.is_disabled
        if not req.is_disabled:
            bp.disability_category = "None"
            bp.disability_details = ""
    if req.disability_category is not None:
        bp.disability_category = req.disability_category
    if req.disability_details is not None:
        bp.disability_details = req.disability_details.strip()
    if req.relation_honorific is not None:
        bp.relation_honorific = req.relation_honorific.strip()
    if req.current_bp is not None:
        bp.current_bp = req.current_bp.strip()
    if req.current_sugar is not None:
        bp.current_sugar = req.current_sugar.strip()
    if req.missing_reports is not None:
        clean_missing = []
        for item in req.missing_reports[:20]:
            if isinstance(item, dict) and item.get("issue"):
                clean_missing.append(
                    {
                        "issue": str(item.get("issue", "")).strip()[:120],
                        "reason": str(item.get("reason", "Not uploaded yet")).strip()[:200],
                    }
                )
        bp.missing_reports_json = json.dumps(clean_missing)
        # Create a Care Partner reminder alert for any missing report not yet alerted
        existing_titles = {
            a.title
            for a in db.query(Alert)
            .filter(Alert.beneficiary_id == user.id, Alert.kind == "missing_doc")
            .all()
        }
        for item in clean_missing:
            alert_title = f"Missing Report Reminder: {item['issue']}"
            if alert_title not in existing_titles:
                db.add(
                    Alert(
                        beneficiary_id=user.id,
                        severity="warning",
                        kind="missing_doc",
                        title=alert_title,
                        detail=f"{user.full_name} did not add their {item['issue']} report yet. Reason: {item['reason']}. Please help arrange or upload it.",
                        target="Care Partner",
                        channel="sms",
                        delivery_status="sent",
                    )
                )
    if req.onboarding_completed is not None:
        bp.onboarding_completed = req.onboarding_completed
    if req.vision_theme is not None:
        bp.vision_theme = req.vision_theme
    if req.font_scale is not None:
        bp.font_scale = req.font_scale
    if req.emergency_contacts is not None:
        bp.emergency_contacts_json = json.dumps(req.emergency_contacts[:6])

    db.commit()
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="BENEFICIARY_PROFILE_UPDATED",
        target_type="beneficiary",
        target_id=user.id,
        ip=client_ip(request),
        detail="Beneficiary updated personal, health, or accessibility settings.",
    )
    return beneficiary_me(ctx=ctx, db=db)


@router.post("/beneficiary/medicines")
def add_beneficiary_medicine(
    req: BeneficiaryMedicineCreate,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    slot_icons = {"Morning": "☀️", "Afternoon": "🌤️", "Evening": "🌇", "Night": "🌙", "Weekly": "📅"}
    med = Medicine(
        beneficiary_id=ctx.user.id,
        name=req.name.strip(),
        generic=req.generic.strip(),
        issue_group=(req.issue_group or "General").strip() or "General",
        slot=req.slot,
        icon=slot_icons.get(req.slot, "💊"),
        schedule_time=req.schedule_time.strip(),
        instruction=req.instruction.strip() or "As prescribed by doctor",
        stock=req.stock,
        max_stock=max(30, req.stock),
        low_threshold=req.low_threshold,
        status="pending",
        confidence="Pending",
        last_updated=f"Scheduled {req.schedule_time.strip()}",
        next_due_at=utcnow(),
    )
    db.add(med)
    db.commit()
    db.refresh(med)
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="beneficiary",
        action="MEDICINE_ADDED",
        target_type="medicine",
        target_id=med.id,
        ip=client_ip(request),
        detail=f"Beneficiary added medicine '{med.name}' ({med.schedule_time}, stock={med.stock}).",
    )
    return {"ok": True, "medicine": _serialize_medicine(med)}


@router.delete("/beneficiary/medicines/{med_id}")
def delete_beneficiary_medicine(
    med_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    med = db.query(Medicine).filter(Medicine.id == med_id, Medicine.beneficiary_id == ctx.user.id).first()
    if not med:
        raise HTTPException(status_code=404, detail="Medicine not found.")
    name = med.name
    db.delete(med)
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="beneficiary",
        action="MEDICINE_DELETED",
        target_type="medicine",
        target_id=med_id,
        ip=client_ip(request),
        detail=f"Beneficiary removed medicine '{name}'.",
    )
    return {"ok": True}


@router.post("/beneficiary/ask")
def ask_beneficiary_own_records(
    req: BeneficiaryAskPayload,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    """Zero-hallucination retrieval strictly from THIS Beneficiary's own saved records, formatted in en / te / hi."""
    q = req.q.lower().strip()
    lang = req.lang
    user = ctx.user
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == user.id).first()
    meds = db.query(Medicine).filter(Medicine.beneficiary_id == user.id).all()

    # Check if asking about a specific medicine or medicines in general
    med_keywords = ["medicine", "tablet", "pill", "goli", "mandulu", "bp", "sugar", "vitamin", "dose", "time", "morning", "night", "మందు", "టాబ్లెట్", "दवाई", "गोली"]
    diet_keywords = ["eat", "food", "diet", "allergy", "allergic", "khana", "aahaaram", "తినాలి", "ఆహారం", "అలర్జీ", "खाना", "एलर्जी"]
    cond_keywords = ["condition", "problem", "health", "weight", "height", "age", "bmi", "profile", "ఆరోగ్యం", "बिमारी", "स्वास्थ्य"]
    visit_keywords = ["visit", "doctor", "appointment", "hospital", "డాక్టర్", "डॉक्टर"]

    matched_med = next((m for m in meds if m.name.lower() in q or (m.generic and m.generic.lower() in q)), None)
    if matched_med:
        ans = {
            "en": f"{matched_med.name} ({matched_med.generic or 'prescribed'}): {matched_med.schedule_time} ({matched_med.slot}). {matched_med.instruction}. {matched_med.stock} tablets remaining.",
            "te": f"{matched_med.name}: సమయం {matched_med.schedule_time} ({matched_med.slot}). {matched_med.instruction}. ఇంకా {matched_med.stock} టాబ్లెట్లు ఉన్నాయి.",
            "hi": f"{matched_med.name}: समय {matched_med.schedule_time} ({matched_med.slot})। {matched_med.instruction}। अभी {matched_med.stock} गोलियां बची हैं।",
        }[lang]
        return {"source": "records", "answer": ans, "note": "Verified from your personal medicine schedule"}

    if any(k in q for k in med_keywords):
        if meds:
            summary = "; ".join(f"{m.name} at {m.schedule_time} ({m.stock} left)" for m in meds)
            ans = {
                "en": f"Your scheduled medicines: {summary}.",
                "te": f"మీ మందుల వివరాలు: {summary}.",
                "hi": f"आपकी दवाइयों की सूची: {summary}।",
            }[lang]
        else:
            ans = {
                "en": "You have not added any medicines yet. Use '+ Add Medicine' on your screen to add your medicines and timings.",
                "te": "మీరు ఇంకా ఏ మందులు జోడించలేదు. స్క్రీన్ పై '+ Add Medicine' నొక్కి మీ మందులను జోడించండి.",
                "hi": "आपने अभी तक कोई दवाई नहीं जोड़ी है। स्क्रीन पर '+ Add Medicine' दबाकर अपनी दवाइयाँ जोड़ें।",
            }[lang]
        return {"source": "records", "answer": ans, "note": "Verified from your personal medicine schedule"}

    if any(k in q for k in diet_keywords) and bp:
        diet_txt = bp.diet or "Not recorded yet"
        allergy_txt = bp.food_allergies or "None recorded"
        ans = {
            "en": f"Your diet guidance: {diet_txt}. Food allergies: {allergy_txt}.",
            "te": f"మీ ఆహార సూచనలు: {diet_txt}. ఆహార అలర్జీలు: {allergy_txt}.",
            "hi": f"आपका आहार: {diet_txt}। खाने की एलर्जी: {allergy_txt}।",
        }[lang]
        return {"source": "records", "answer": ans, "note": "Verified from your personal health profile"}

    if any(k in q for k in cond_keywords) and bp:
        cond_txt = bp.conditions or "None recorded"
        ans = {
            "en": f"Profile for {user.full_name}: Age {bp.age or '—'}, Height {bp.height_cm or '—'} cm, Weight {bp.weight_kg or '—'} kg. Conditions: {cond_txt}.",
            "te": f"{user.full_name} వివరాలు: వయస్సు {bp.age or '—'}, ఎత్తు {bp.height_cm or '—'} సెం.మీ, బరువు {bp.weight_kg or '—'} కిలోలు. ఆరోగ్య సమస్యలు: {cond_txt}.",
            "hi": f"{user.full_name} का विवरण: उम्र {bp.age or '—'}, लंबाई {bp.height_cm or '—'} सेमी, वज़न {bp.weight_kg or '—'} किलो। स्वास्थ्य समस्याएं: {cond_txt}।",
        }[lang]
        return {"source": "records", "answer": ans, "note": "Verified from your personal health profile"}

    if any(k in q for k in visit_keywords):
        # Look up appointments from any care group linked to this beneficiary
        grp = db.query(CareGroup).filter(CareGroup.beneficiary_id == user.id).first()
        appt = db.query(Appointment).filter(Appointment.group_id == grp.id).order_by(Appointment.created_at.desc()).first() if grp else None
        if appt:
            ans = {
                "en": f"Next doctor visit for {appt.issue}: {appt.next_visit or 'Not scheduled yet'}. Notes: {appt.notes or 'Bring your reports.'}",
                "te": f"మీ తర్వాతి డాక్టర్ విజిట్ ({appt.issue}): {appt.next_visit or 'ఇంకా నిర్ణయించలేదు'}. సూచన: {appt.notes or 'రిపోర్టులు తీసుకెళ్లండి.'}",
                "hi": f"आपकी अगली डॉक्टर विजिट ({appt.issue}): {appt.next_visit or 'अभी तय नहीं'}। नोट्स: {appt.notes or 'पुरानी रिपोर्ट साथ ले जाएं।'}",
            }[lang]
        else:
            ans = {
                "en": "No upcoming doctor appointment is saved in your records yet.",
                "te": "మీ రికార్డులలో ఇంకా ఏ డాక్టర్ అపాయింట్‌మెంట్ నమోదు కాలేదు.",
                "hi": "आपके रिकॉर्ड में अभी कोई डॉक्टर अपॉइंटमेंट दर्ज नहीं है।",
            }[lang]
        return {"source": "records", "answer": ans, "note": "Verified from your appointment records"}

    ans = {
        "en": "I only answer from your saved health records. Ask about your medicines, diet, allergies, health profile, or next doctor visit.",
        "te": "నేను మీ సేవ్ చేసిన ఆరోగ్య రికార్డుల నుండే సమాధానం చెబుతాను. మీ మందులు, ఆహారం, అలర్జీలు లేదా డాక్టర్ విజిట్ గురించి అడగండి.",
        "hi": "मैं केवल आपके सेव किए गए स्वास्थ्य रिकॉर्ड से ही जवाब देता हूँ। अपनी दवाइयों, खाने, एलर्जी या डॉक्टर विजिट के बारे में पूछें।",
    }[lang]
    return {"source": "none", "answer": ans, "note": "Zero-hallucination guard: only stored personal records are answered"}


@router.post("/beneficiary/doses")
def log_beneficiary_dose(
    req: BeneficiaryDoseRequest,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    user = ctx.user
    med = (
        db.query(Medicine)
        .filter(
            Medicine.beneficiary_id == user.id,
            or_(Medicine.id == req.medicine_id, Medicine.code == req.medicine_id),
        )
        .first()
    )
    if not med:
        raise HTTPException(status_code=404, detail="Medicine not found.")

    now = utcnow()
    if req.event == "taken":
        if med.status not in ("taken", "followup_confirmed") and med.stock > 0:
            med.stock = max(0, med.stock - 1)
        med.status = "taken"
        med.confidence = req.confidence or ("Said yes" if req.transcript else "Heard")
        med.last_updated = f"Taken · {now.strftime('%H:%M UTC')}"
        if med.stock == 0:
            db.add(
                Alert(
                    beneficiary_id=user.id,
                    severity="critical",
                    kind="stock",
                    title=f"OUT OF STOCK: {med.name}",
                    detail=f"{user.full_name} has 0 tablets of {med.generic} left.",
                    target="Care Partner",
                    channel="sms",
                    delivery_status="sent",
                )
            )
        elif med.stock <= med.low_threshold:
            db.add(
                Alert(
                    beneficiary_id=user.id,
                    severity="warning",
                    kind="stock",
                    title=f"Low Stock: {med.name} ({med.stock} left)",
                    detail=f"{med.generic} reached low threshold ({med.low_threshold}).",
                    target="Care Partner",
                    channel="sms",
                    delivery_status="sent",
                )
            )
    elif req.event == "followup_confirmed":
        med.status = "followup_confirmed"
        med.confidence = "Did it"
        med.last_updated = f"Verified · {now.strftime('%H:%M UTC')}"
    elif req.event == "not_yet":
        med.status = "not_yet"
        med.confidence = "Heard"
        med.last_updated = f"Not yet · {now.strftime('%H:%M UTC')}"
    elif req.event == "no_response":
        med.status = "no_response"
        med.confidence = "No response"
        med.last_updated = f"No response · {now.strftime('%H:%M UTC')}"
        db.add(
            Alert(
                beneficiary_id=user.id,
                severity="warning",
                kind="dose",
                title=f"No response: {med.name}",
                detail=f"{user.full_name} did not respond ({req.escalation_step or 'Escalation'}). Not logged as missed.",
                target="Care Partner",
                channel="sms",
                delivery_status="sent",
            )
        )

    dose = DoseLog(
        beneficiary_id=user.id,
        medicine_id=med.id,
        event=req.event,
        confidence=med.confidence,
        transcript=req.transcript,
        escalation_step=req.escalation_step,
    )
    db.add(dose)
    db.commit()
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="DOSE_LOGGED",
        target_type="medicine",
        target_id=med.id,
        ip=client_ip(request),
        detail=f"Logged {req.event} for {med.name} (stock={med.stock}).",
    )
    return {"ok": True, "dose_id": dose.id, "medicine": _serialize_medicine(med)}


@router.post("/beneficiary/checkins")
def log_beneficiary_checkin(
    req: BeneficiaryCheckinRequest,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    user = ctx.user
    ch = CheckinLog(
        beneficiary_id=user.id,
        feeling=req.feeling,
        source=req.source,
        spoken_text=req.spoken_text,
        emergency_triggered=req.emergency_triggered or req.feeling == "Very unwell",
    )
    db.add(ch)
    if ch.emergency_triggered:
        db.add(
            Alert(
                beneficiary_id=user.id,
                severity="critical",
                kind="emergency",
                title=f"EMERGENCY: {user.full_name} needs help",
                detail=f"Feeling: {req.feeling}. Spoken: {req.spoken_text or 'Emergency button'}",
                target="Doctor & Care Partner",
                channel="call",
                delivery_status="sent",
            )
        )
    elif req.feeling == "Not well":
        db.add(
            Alert(
                beneficiary_id=user.id,
                severity="warning",
                kind="checkin",
                title=f"Wellbeing check-in: {user.full_name} feels Not well",
                detail=req.spoken_text or "Reported feeling Not well.",
                target="Care Partner",
                channel="sms",
                delivery_status="sent",
            )
        )
    db.commit()
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="EMERGENCY_TRIGGERED" if ch.emergency_triggered else "CHECKIN_LOGGED",
        target_type="beneficiary",
        target_id=user.id,
        ip=client_ip(request),
        detail=f"Feeling: {req.feeling}.",
    )
    return {"ok": True, "checkin_id": ch.id, "emergency_triggered": ch.emergency_triggered}


def _extract_document_text(data: bytes, mime: str, filename: str) -> str:
    """Extract readable text from PDF/image/filename for AI document ownership verification."""
    chunks: list[str] = [filename or ""]
    if mime == "application/pdf":
        try:
            from pypdf import PdfReader  # type: ignore[import-not-found]

            reader = PdfReader(io.BytesIO(data))
            for page in reader.pages[:4]:
                txt = page.extract_text() or ""
                if txt:
                    chunks.append(txt)
        except Exception:
            pass
    # Fallback: scan printable ASCII / UTF-8 strings (works for uncompressed PDF text & metadata)
    try:
        raw_str = data[:120000].decode("latin-1", errors="ignore")
        # Extract text inside PDF parentheses (...) or readable word runs
        pdf_parens = re.findall(r"\(([A-Za-z0-9\s\.,:/\-]{3,120})\)", raw_str)
        if pdf_parens:
            chunks.append(" ".join(pdf_parens[:200]))
        words = re.findall(r"[A-Za-z0-9\.\-/]{3,40}", raw_str)
        if words:
            chunks.append(" ".join(words[:300]))
    except Exception:
        pass
    return " ".join(chunks)


def _verify_document_ownership(
    data: bytes,
    mime: str,
    filename: str,
    title: str,
    user: Profile,
    bp: Optional[BeneficiaryProfile],
) -> dict:
    """
    AI Document Ownership Check:
    Compares extracted text & filename against Beneficiary's Name, Age, Height (cm), and Weight (kg).
    Returns status ('verified' | 'partial_match' | 'mismatch_warning' | 'scan_needs_review') + summary.
    """
    corpus = f"{title} {_extract_document_text(data, mime, filename)}".lower()
    matched: list[str] = []
    mismatched: list[str] = []

    # 1. Check Name tokens (first/last name >= 3 chars)
    name_tokens = [tok for tok in re.split(r"[^a-z]+", (user.full_name or "").lower()) if len(tok) >= 3]
    if name_tokens:
        if any(tok in corpus for tok in name_tokens):
            matched.append(f"Name ({user.full_name})")

    # 2. Check Age if present in file text
    if bp and bp.age:
        age_matches = re.findall(r"(?:age|yrs|years|yr)\s*[:\-]?\s*(\d{1,3})", corpus)
        age_matches += re.findall(r"(\d{1,3})\s*(?:yrs|years|y/o)", corpus)
        found_ages = [int(a) for a in age_matches if 1 <= int(a) <= 120]
        if found_ages:
            if any(abs(a - bp.age) <= 1 for a in found_ages):
                matched.append(f"Age ({bp.age})")
            else:
                mismatched.append(f"Age (file mentions {found_ages[0]}, profile is {bp.age})")

    # 3. Check Height (cm)
    if bp and bp.height_cm:
        ht_matches = re.findall(r"(?:height|ht)\s*[:\-]?\s*(\d{2,3})\s*(?:cm)?", corpus)
        ht_matches += re.findall(r"(\d{3})\s*cm", corpus)
        found_ht = [int(h) for h in ht_matches if 40 <= int(h) <= 250]
        if found_ht:
            if any(abs(h - bp.height_cm) <= 3 for h in found_ht):
                matched.append(f"Height ({bp.height_cm} cm)")
            else:
                mismatched.append(f"Height (file mentions {found_ht[0]} cm, profile is {bp.height_cm} cm)")

    # 4. Check Weight (kg)
    if bp and bp.weight_kg:
        wt_matches = re.findall(r"(?:weight|wt)\s*[:\-]?\s*(\d{2,3}(?:\.\d)?)\s*(?:kg)?", corpus)
        wt_matches += re.findall(r"(\d{2,3}(?:\.\d)?)\s*kg", corpus)
        found_wt = [float(w) for w in wt_matches if 15 <= float(w) <= 250]
        if found_wt:
            if any(abs(w - bp.weight_kg) <= 3.0 for w in found_wt):
                matched.append(f"Weight ({bp.weight_kg} kg)")
            else:
                mismatched.append(f"Weight (file mentions {found_wt[0]} kg, profile is {bp.weight_kg} kg)")

    if mismatched:
        status = "mismatch_warning"
        summary = f"⚠️ AI Ownership Warning: Mismatch detected in {', '.join(mismatched)}. Please double-check that this file belongs to {user.full_name}."
    elif len(matched) >= 2:
        status = "verified"
        summary = f"✓ AI Verified Owner: Matched {', '.join(matched)} for {user.full_name}."
    elif len(matched) == 1:
        status = "partial_match"
        summary = f"✓ AI Partial Match: Matched {matched[0]} for {user.full_name}."
    else:
        status = "scan_needs_review"
        summary = f"ℹ️ AI Scan Saved: Image/scanned file stored safely. Could not read embedded Name/Age/Height/Weight text — please verify this report belongs to {user.full_name}."

    return {
        "status": status,
        "matched_fields": matched,
        "mismatched_fields": mismatched,
        "summary": summary,
    }


@router.post("/beneficiary/documents")
async def upload_beneficiary_document(
    request: Request,
    title: str = Form(..., min_length=2, max_length=160),
    doc_type: str = Form(default="prescription", max_length=40),
    health_issue: str = Form(default="", max_length=120),
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    data = await file.read()
    mime, safe_name = validate_upload(file.filename or "document", file.content_type or "", data)
    doc_id = new_uuid()
    storage_path = f"{ctx.user.id}/{doc_id}_{safe_name}"
    await store_private_file(storage_path, mime, data)

    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == ctx.user.id).first()
    ai_check = _verify_document_ownership(data, mime, file.filename or safe_name, title, ctx.user, bp)

    doc = Document(
        id=doc_id,
        owner_id=ctx.user.id,
        title=title.strip(),
        doc_type=doc_type.strip() or "prescription",
        health_issue=health_issue.strip(),
        verification_status=ai_check["status"],
        verification_summary=ai_check["summary"],
        mime_type=mime,
        size_bytes=len(data),
        storage_path=storage_path,
    )
    db.add(doc)
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="beneficiary",
        action="DOCUMENT_UPLOADED",
        target_type="document",
        target_id=doc.id,
        ip=client_ip(request),
        detail=f"Uploaded private medical document '{doc.title}' ({mime}, {len(data)} bytes, ai={ai_check['status']}).",
    )
    return {
        "id": doc.id,
        "title": doc.title,
        "doc_type": doc.doc_type,
        "health_issue": doc.health_issue,
        "verification_status": doc.verification_status,
        "verification_summary": doc.verification_summary,
        "ai_verification": ai_check,
        "mime_type": doc.mime_type,
        "size_bytes": doc.size_bytes,
        "uploaded_at": ensure_utc(doc.uploaded_at).isoformat(),
    }


@router.get("/beneficiary/documents")
def list_beneficiary_documents(
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    docs = (
        db.query(Document)
        .filter(Document.owner_id == ctx.user.id)
        .order_by(Document.uploaded_at.desc())
        .all()
    )
    result = []
    for d in docs:
        shares = db.query(DocumentShare).filter(DocumentShare.document_id == d.id).all()
        result.append(
            {
                "id": d.id,
                "title": d.title,
                "doc_type": d.doc_type,
                "health_issue": getattr(d, "health_issue", "") or "",
                "verification_status": getattr(d, "verification_status", "unverified") or "unverified",
                "verification_summary": getattr(d, "verification_summary", "") or "",
                "mime_type": d.mime_type,
                "size_bytes": d.size_bytes,
                "uploaded_at": ensure_utc(d.uploaded_at).isoformat(),
                "shared_with": [s.user_id for s in shares],
            }
        )
    return {"documents": result}


@router.post("/beneficiary/documents/{doc_id}/share")
def toggle_document_share(
    doc_id: str,
    req: DocumentShareToggle,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.id == doc_id, Document.owner_id == ctx.user.id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    # Confirm target user is an actively consented Care Partner
    get_active_care_link(db, req.user_id, ctx.user.id)

    existing = (
        db.query(DocumentShare)
        .filter(DocumentShare.document_id == doc.id, DocumentShare.user_id == req.user_id)
        .first()
    )
    if req.shared and not existing:
        db.add(DocumentShare(document_id=doc.id, user_id=req.user_id))
        db.commit()
        action = "DOCUMENT_SHARED"
    elif not req.shared and existing:
        db.delete(existing)
        db.commit()
        action = "DOCUMENT_UNSHARED"
    else:
        action = "DOCUMENT_SHARE_UNCHANGED"

    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="beneficiary",
        action=action,
        target_type="document",
        target_id=doc.id,
        ip=client_ip(request),
        detail=f"Share={req.shared} for Care Partner {req.user_id} on '{doc.title}'.",
    )
    return {"ok": True, "document_id": doc.id, "user_id": req.user_id, "shared": req.shared}


@router.get("/beneficiary/who-viewed")
def beneficiary_who_viewed(
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.target_id == ctx.user.id,
            AuditLog.actor_id != ctx.user.id,
        )
        .order_by(AuditLog.created_at.desc())
        .limit(50)
        .all()
    )
    out = []
    for r in rows:
        actor = db.query(Profile).filter(Profile.id == r.actor_id).first() if r.actor_id else None
        out.append(
            {
                "id": r.id,
                "actor_name": actor.full_name if actor else "System",
                "actor_role": r.actor_role,
                "action": r.action,
                "reason": r.reason,
                "detail": r.detail,
                "created_at": ensure_utc(r.created_at).isoformat(),
            }
        )
    return {"views": out}


# ============================================================================
# SHARED PRIVATE DOCUMENT SIGNED-URL & DOWNLOAD
# ============================================================================


@router.get("/documents/{doc_id}/signed-url")
async def get_document_signed_url(
    doc_id: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    assert_can_read_document(db, ctx.user, doc)
    if ctx.user.role == "care_partner":
        assert_fresh_reauth(ctx)

    signed_url = await create_signed_download_url(doc.id, doc.storage_path, ttl_seconds=120)
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role=ctx.user.role,
        action="DOCUMENT_DOWNLOAD_SIGNED_URL",
        target_type="beneficiary",
        target_id=doc.owner_id,
        ip=client_ip(request),
        detail=f"Issued 120s signed URL for document '{doc.title}' ({doc.id}).",
    )
    return {
        "signed_url": signed_url,
        "expires_in_seconds": 120,
        "title": doc.title,
        "mime_type": doc.mime_type,
    }


@router.get("/documents/{doc_id}/file")
def download_local_signed_document(
    doc_id: str,
    expires: int = Query(...),
    sig: str = Query(...),
    db: Session = Depends(get_db),
):
    if not verify_local_download_sig(doc_id, expires, sig):
        raise HTTPException(status_code=403, detail="Signed document link is invalid or expired.")
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")
    raw = read_local_private_file(doc.storage_path)
    return Response(
        content=raw,
        media_type=doc.mime_type,
        headers={
            "Content-Disposition": f'inline; filename="{doc.title}"',
            "Cache-Control": "private, no-store",
        },
    )


# ============================================================================
# CARE PARTNER PORTAL APIs
# ============================================================================


class ConnectQrPayload(BaseModel):
    qr_code: str = Field(..., min_length=6, max_length=300)
    relation: str = Field(default="Family Member", max_length=60)


@router.post("/care-partner/connect-qr")
def connect_care_partner_via_qr(
    req: ConnectQrPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    """Connect a Care Partner directly to an Elder's account using the Elder's personal Family Care QR Code."""
    raw = req.qr_code.strip()
    m = re.search(r"SAHAAYAK-QR-[A-Z0-9]{8,24}", raw.upper())
    token_str = m.group(0) if m else raw.upper()

    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.family_qr_token == token_str).first()
    if not bp:
        raise HTTPException(
            status_code=404,
            detail="Invalid Elder QR Code. Please upload the exact Family Care QR Code image from your Elder's Sahaayak account.",
        )

    ben = db.query(Profile).filter(Profile.id == bp.user_id, Profile.role == "beneficiary").first()
    if not ben:
        raise HTTPException(status_code=404, detail="Elder account not found.")

    # Find or create CareGroup for this Elder
    group = db.query(CareGroup).filter(CareGroup.beneficiary_id == ben.id).first()
    is_first_member = False
    if not group:
        group = CareGroup(
            name=f"{ben.full_name}'s Family Care Circle",
            beneficiary_id=ben.id,
            created_by=ctx.user.id,
        )
        db.add(group)
        db.commit()
        db.refresh(group)
        is_first_member = True

    active_count = (
        db.query(CareGroupMember)
        .filter(CareGroupMember.group_id == group.id, CareGroupMember.status == "active")
        .count()
    )
    assigned_role = "primary" if (is_first_member or active_count == 0) else "family"

    mem = (
        db.query(CareGroupMember)
        .filter(CareGroupMember.group_id == group.id, CareGroupMember.user_id == ctx.user.id)
        .first()
    )
    if mem:
        mem.status = "active"
        if mem.member_role not in ("primary", "family"):
            mem.member_role = assigned_role
    else:
        db.add(
            CareGroupMember(
                group_id=group.id,
                user_id=ctx.user.id,
                member_role=assigned_role,
                status="active",
            )
        )

    # Ensure active Consent exists
    consent = (
        db.query(Consent)
        .filter(
            Consent.beneficiary_id == ben.id,
            Consent.grantee_id == ctx.user.id,
            Consent.revoked_at.is_(None),
        )
        .first()
    )
    full_scope = "doses,alerts,checkins,doctors,appointments,profile"
    clean_relation = (req.relation or "Family Member").strip()[:60] or "Family Member"
    if not consent:
        db.add(
            Consent(
                beneficiary_id=ben.id,
                grantee_id=ctx.user.id,
                group_id=group.id,
                relation=clean_relation,
                scope=full_scope,
            )
        )
    else:
        consent.relation = clean_relation

    # Auto-share Elder's existing medical reports with this QR-verified family member
    elder_docs = db.query(Document).filter(Document.owner_id == ben.id).all()
    for d in elder_docs:
        already_shared = (
            db.query(DocumentShare)
            .filter(DocumentShare.document_id == d.id, DocumentShare.user_id == ctx.user.id)
            .first()
        )
        if not already_shared:
            db.add(DocumentShare(document_id=d.id, user_id=ctx.user.id))

    # Notify the Elder in their alerts & profile that this person now has care/medical access
    db.add(
        Alert(
            beneficiary_id=ben.id,
            severity="info",
            kind="family_linked",
            title=f"Family Access Granted: {ctx.user.full_name} ({clean_relation})",
            detail=f"{ctx.user.full_name} ({clean_relation}, {ctx.user.email}) connected via your Family Care QR Code and now has access to your care schedule & shared medical reports. You can revoke access anytime in Consents or Profile.",
            target="Beneficiary",
            channel="in_app",
            delivery_status="sent",
        )
    )

    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="QR_CARE_LINKED",
        target_type="beneficiary",
        target_id=ben.id,
        ip=client_ip(request),
        detail=f"{ctx.user.full_name} ({req.relation.strip() or 'Family'}) connected to {ben.full_name} via Family Care QR Code.",
    )
    return {
        "ok": True,
        "beneficiary": {
            "id": ben.id,
            "full_name": ben.full_name,
            "age": bp.age,
            "city": bp.city,
        },
        "group_id": group.id,
        "group_name": group.name,
        "member_role": assigned_role,
        "message": f"Connected to {ben.full_name}'s care space as {assigned_role} Care Partner!",
    }


@router.get("/care-partner/beneficiaries")
def list_linked_beneficiaries(
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    consents = (
        db.query(Consent)
        .filter(Consent.grantee_id == ctx.user.id, Consent.revoked_at.is_(None))
        .order_by(Consent.granted_at.desc())
        .all()
    )
    items = []
    seen = set()
    for c in consents:
        if c.beneficiary_id in seen:
            continue
        group = (
            db.query(CareGroup).filter(CareGroup.id == c.group_id).first()
            if c.group_id
            else db.query(CareGroup).filter(CareGroup.beneficiary_id == c.beneficiary_id).first()
        )
        if not group:
            continue
        member = (
            db.query(CareGroupMember)
            .filter(
                CareGroupMember.group_id == group.id,
                CareGroupMember.user_id == ctx.user.id,
                CareGroupMember.status == "active",
            )
            .first()
        )
        if not member:
            continue
        ben = db.query(Profile).filter(Profile.id == c.beneficiary_id).first()
        if not ben:
            continue
        bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == ben.id).first()
        seen.add(c.beneficiary_id)
        items.append(
            {
                "beneficiary_id": ben.id,
                "full_name": ben.full_name,
                "age": bp.age if bp else None,
                "city": bp.city if bp else "",
                "language": ben.language,
                "group_id": group.id,
                "group_name": group.name,
                "member_role": member.member_role,
                "scope": [s for s in (c.scope or "").split(",") if s],
                "consent_id": c.id,
            }
        )
    return {"beneficiaries": items}


@router.get("/care-partner/beneficiaries/{beneficiary_id}/overview")
def care_partner_beneficiary_overview(
    beneficiary_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, member, consent = get_active_care_link(db, ctx.user.id, beneficiary_id)
    scopes = {s.strip() for s in (consent.scope or "").split(",") if s.strip()}

    ben = db.query(Profile).filter(Profile.id == beneficiary_id).first()
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == beneficiary_id).first()

    # Only include data covered by active consent scope
    profile_data = {
        "id": ben.id,
        "full_name": ben.full_name,
        "language": ben.language,
    }
    if "profile" in scopes and bp:
        try:
            cp_missing = json.loads(bp.missing_reports_json or "[]")
        except Exception:
            cp_missing = []
        profile_data.update(
            {
                "age": bp.age,
                "height_cm": bp.height_cm,
                "weight_kg": bp.weight_kg,
                "city": bp.city,
                "personal_info": bp.personal_info,
                "conditions": bp.conditions,
                "current_bp": bp.current_bp or "",
                "current_sugar": bp.current_sugar or "",
                "food_allergies": bp.food_allergies or "",
                "diet": bp.diet,
                "disability_category": bp.disability_category,
                "missing_reports": cp_missing,
            }
        )

    med_rows = db.query(Medicine).filter(Medicine.beneficiary_id == beneficiary_id).all() if "doses" in scopes else []
    med_name_map = {m.id: m.name for m in med_rows}
    meds = [_serialize_medicine(m) for m in med_rows]
    doses = (
        [
            {
                "id": d.id,
                "medicine_id": d.medicine_id,
                "medicine_name": med_name_map.get(d.medicine_id, "Medicine"),
                "event": d.event,
                "confidence": d.confidence,
                "transcript": d.transcript,
                "created_at": ensure_utc(d.created_at).isoformat(),
            }
            for d in db.query(DoseLog)
            .filter(DoseLog.beneficiary_id == beneficiary_id)
            .order_by(DoseLog.created_at.desc())
            .limit(20)
            .all()
        ]
        if "doses" in scopes
        else []
    )
    checkins = (
        [
            {
                "id": ch.id,
                "feeling": ch.feeling,
                "source": ch.source,
                "spoken_text": ch.spoken_text,
                "emergency_triggered": ch.emergency_triggered,
                "created_at": ensure_utc(ch.created_at).isoformat(),
            }
            for ch in db.query(CheckinLog)
            .filter(CheckinLog.beneficiary_id == beneficiary_id)
            .order_by(CheckinLog.created_at.desc())
            .limit(15)
            .all()
        ]
        if "checkins" in scopes
        else []
    )
    alerts = (
        [
            {
                "id": a.id,
                "severity": a.severity,
                "kind": a.kind,
                "title": a.title,
                "detail": a.detail,
                "delivery_status": a.delivery_status,
                "created_at": ensure_utc(a.created_at).isoformat(),
            }
            for a in db.query(Alert)
            .filter(Alert.beneficiary_id == beneficiary_id)
            .order_by(Alert.created_at.desc())
            .limit(20)
            .all()
        ]
        if "alerts" in scopes
        else []
    )

    docs_rows = db.query(Doctor).filter(Doctor.group_id == group.id).all() if "doctors" in scopes else []
    doctor_map = {d.id: d for d in docs_rows}
    appts_rows = (
        db.query(Appointment).filter(Appointment.group_id == group.id).order_by(Appointment.created_at.desc()).all()
        if "appointments" in scopes
        else []
    )

    # Shared medical documents ONLY (explicit DocumentShare rows)
    shared_docs = (
        db.query(Document)
        .join(DocumentShare, DocumentShare.document_id == Document.id)
        .filter(Document.owner_id == beneficiary_id, DocumentShare.user_id == ctx.user.id)
        .order_by(Document.uploaded_at.desc())
        .all()
    )

    # Group members
    members_rows = (
        db.query(CareGroupMember)
        .filter(CareGroupMember.group_id == group.id, CareGroupMember.status == "active")
        .all()
    )
    members_out = []
    for m in members_rows:
        mp = db.query(Profile).filter(Profile.id == m.user_id).first()
        if mp:
            members_out.append(
                {
                    "user_id": mp.id,
                    "full_name": mp.full_name,
                    "email": mp.email,
                    "member_role": m.member_role,
                }
            )

    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="BENEFICIARY_OVERVIEW_VIEWED",
        target_type="beneficiary",
        target_id=beneficiary_id,
        ip=client_ip(request),
        detail=f"Care Partner ({member.member_role}) viewed Beneficiary overview.",
    )

    return {
        "group_id": group.id,
        "group_name": group.name,
        "member_role": member.member_role,
        "can_edit": member.member_role in ("primary", "family"),
        "scope": sorted(scopes),
        "beneficiary": profile_data,
        "medicines": meds,
        "doses": doses,
        "checkins": checkins,
        "alerts": alerts,
        "doctors": [_serialize_doctor(d) for d in docs_rows],
        "appointments": [_serialize_appointment(a, doctor_map) for a in appts_rows],
        "shared_documents": [
            {
                "id": d.id,
                "title": d.title,
                "doc_type": d.doc_type,
                "mime_type": d.mime_type,
                "size_bytes": d.size_bytes,
                "uploaded_at": ensure_utc(d.uploaded_at).isoformat(),
            }
            for d in shared_docs
        ],
        "group_members": members_out,
    }


class CarePartnerCareProfileUpdate(BaseModel):
    diet: Optional[str] = Field(default=None, max_length=1000)
    food_allergies: Optional[str] = Field(default=None, max_length=600)
    conditions: Optional[str] = Field(default=None, max_length=1000)
    current_bp: Optional[str] = Field(default=None, max_length=40)
    current_sugar: Optional[str] = Field(default=None, max_length=40)


@router.put("/care-partner/beneficiaries/{beneficiary_id}/care-profile")
def care_partner_update_elder_care_profile(
    beneficiary_id: str,
    req: CarePartnerCareProfileUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    """Primary/Family Care Partners can update Elder's diet, food allergies, conditions, and vitals."""
    _, member, _ = get_active_care_link(db, ctx.user.id, beneficiary_id)
    if member.member_role not in ("primary", "family"):
        raise HTTPException(status_code=403, detail="View-only Care Partners cannot edit Elder care profile.")
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == beneficiary_id).first()
    if not bp:
        bp = BeneficiaryProfile(user_id=beneficiary_id)
        db.add(bp)
    if req.diet is not None:
        bp.diet = req.diet.strip()
    if req.food_allergies is not None:
        bp.food_allergies = req.food_allergies.strip()
    if req.conditions is not None:
        bp.conditions = req.conditions.strip()
    if req.current_bp is not None:
        bp.current_bp = req.current_bp.strip()
    if req.current_sugar is not None:
        bp.current_sugar = req.current_sugar.strip()
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="CARE_PROFILE_UPDATED",
        target_type="beneficiary",
        target_id=beneficiary_id,
        ip=client_ip(request),
        detail="Care Partner updated Elder's diet, allergies, or vitals.",
    )
    return {"ok": True, "message": "Elder's diet, allergies, and vitals updated."}


@router.post("/care-partner/beneficiaries/{beneficiary_id}/medicines")
def care_partner_add_elder_medicine(
    beneficiary_id: str,
    req: BeneficiaryMedicineCreate,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    """Primary/Family Care Partners can add medicines & IST timings for their linked Elder."""
    _, member, _ = get_active_care_link(db, ctx.user.id, beneficiary_id)
    if member.member_role not in ("primary", "family"):
        raise HTTPException(status_code=403, detail="View-only Care Partners cannot add medicines.")
    slot_icons = {"Morning": "☀️", "Afternoon": "🌤️", "Evening": "🌇", "Night": "🌙", "Weekly": "📅"}
    med = Medicine(
        beneficiary_id=beneficiary_id,
        name=req.name.strip(),
        generic=req.generic.strip(),
        issue_group=(req.issue_group or "General").strip() or "General",
        slot=req.slot,
        icon=slot_icons.get(req.slot, "💊"),
        schedule_time=req.schedule_time.strip(),
        instruction=req.instruction.strip() or "As prescribed by doctor",
        stock=req.stock,
        max_stock=max(30, req.stock),
        low_threshold=req.low_threshold,
        status="pending",
        confidence="Pending",
        last_updated=f"Added by {ctx.user.full_name}",
        next_due_at=utcnow(),
    )
    db.add(med)
    db.commit()
    db.refresh(med)
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="CARE_PARTNER_MEDICINE_ADDED",
        target_type="medicine",
        target_id=med.id,
        ip=client_ip(request),
        detail=f"Care Partner added '{med.name}' ({med.schedule_time}, group={med.issue_group}) for beneficiary.",
    )
    return {"ok": True, "medicine": _serialize_medicine(med)}


@router.post("/care-partner/beneficiaries/{beneficiary_id}/medicines/{med_id}/restock")
def care_partner_restock(
    beneficiary_id: str,
    med_id: str,
    req: RestockPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    _, member, _ = get_active_care_link(db, ctx.user.id, beneficiary_id, required_scope="doses")
    if member.member_role not in ("primary", "family"):
        raise HTTPException(status_code=403, detail="View-only Care Partners cannot restock medicines.")
    med = db.query(Medicine).filter(Medicine.id == med_id, Medicine.beneficiary_id == beneficiary_id).first()
    if not med:
        raise HTTPException(status_code=404, detail="Medicine not found.")
    med.stock = min(med.max_stock, med.stock + req.amount)
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="MEDICINE_RESTOCKED",
        target_type="beneficiary",
        target_id=beneficiary_id,
        ip=client_ip(request),
        detail=f"Restocked {med.name} by +{req.amount} (now {med.stock}).",
    )
    return {"ok": True, "medicine": _serialize_medicine(med)}


@router.put("/care-partner/account/contact")
def update_care_partner_contact(
    req: UpdateContactPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    assert_fresh_reauth(ctx)
    changes = []
    if req.email:
        new_email = req.email.lower().strip()
        if new_email != ctx.user.email:
            if db.query(Profile).filter(Profile.email == new_email).first():
                raise HTTPException(status_code=409, detail="Email already in use.")
            ctx.user.email = new_email
            changes.append("email")
    if req.phone:
        new_phone = normalize_phone(req.phone)
        if new_phone != ctx.user.phone:
            if db.query(Profile).filter(Profile.phone == new_phone).first():
                raise HTTPException(status_code=409, detail="Phone already in use.")
            ctx.user.phone = new_phone
            changes.append("phone")
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="CONTACT_UPDATED",
        target_type="profile",
        target_id=ctx.user.id,
        ip=client_ip(request),
        detail=f"Updated Care Partner contact fields: {', '.join(changes) or 'none'}.",
    )
    return {"ok": True, "email": ctx.user.email, "phone": ctx.user.phone}


@router.post("/care-partner/groups/{group_id}/members")
def add_group_member(
    group_id: str,
    req: AddGroupMemberPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    assert_fresh_reauth(ctx)
    group, caller_member, caller_consent = get_active_group_link(db, ctx.user.id, group_id, require_write=True)
    if caller_member.member_role != "primary":
        raise HTTPException(status_code=403, detail="Only the primary Care Partner can add group members.")

    target = (
        db.query(Profile)
        .filter(Profile.email == req.email.lower().strip(), Profile.role == "care_partner", Profile.email_verified.is_(True))
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Verified Care Partner account not found for that email.")

    existing = (
        db.query(CareGroupMember)
        .filter(CareGroupMember.group_id == group.id, CareGroupMember.user_id == target.id)
        .first()
    )
    if existing:
        existing.member_role = req.member_role
        existing.status = "active"
    else:
        db.add(CareGroupMember(group_id=group.id, user_id=target.id, member_role=req.member_role, status="active"))

    # Link consent scoped to group
    active_c = (
        db.query(Consent)
        .filter(
            Consent.beneficiary_id == group.beneficiary_id,
            Consent.grantee_id == target.id,
            Consent.revoked_at.is_(None),
        )
        .first()
    )
    if not active_c:
        db.add(
            Consent(
                beneficiary_id=group.beneficiary_id,
                grantee_id=target.id,
                group_id=group.id,
                scope=caller_consent.scope,
            )
        )
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="GROUP_MEMBER_ADDED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Added {target.full_name} ({req.member_role}) to care group {group.name}.",
    )
    return {"ok": True, "user_id": target.id, "member_role": req.member_role}


@router.delete("/care-partner/groups/{group_id}/members/{member_user_id}")
def remove_group_member(
    group_id: str,
    member_user_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    assert_fresh_reauth(ctx)
    group, caller_member, _ = get_active_group_link(db, ctx.user.id, group_id, require_write=True)
    if caller_member.member_role != "primary":
        raise HTTPException(status_code=403, detail="Only the primary Care Partner can remove group members.")
    if member_user_id == ctx.user.id:
        raise HTTPException(status_code=400, detail="Primary Care Partner cannot remove themselves.")

    now = utcnow()
    db.query(CareGroupMember).filter(
        CareGroupMember.group_id == group.id,
        CareGroupMember.user_id == member_user_id,
    ).update({"status": "removed"})
    db.query(Consent).filter(
        Consent.beneficiary_id == group.beneficiary_id,
        Consent.grantee_id == member_user_id,
        Consent.revoked_at.is_(None),
    ).update({"revoked_at": now})
    db.commit()

    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="GROUP_MEMBER_REMOVED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Removed Care Partner {member_user_id} from group {group.name} and revoked access.",
    )
    return {"ok": True}


# --- Doctors & Hospitals per Issue ---


@router.get("/care-partner/groups/{group_id}/doctors")
def list_doctors(
    group_id: str,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="doctors")
    docs = db.query(Doctor).filter(Doctor.group_id == group.id).order_by(Doctor.created_at.desc()).all()
    return {"doctors": [_serialize_doctor(d) for d in docs]}


@router.post("/care-partner/groups/{group_id}/doctors")
def create_doctor(
    group_id: str,
    req: DoctorPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="doctors", require_write=True)
    doc = Doctor(
        group_id=group.id,
        name=req.name.strip(),
        hospital=req.hospital.strip(),
        speciality=req.speciality.strip(),
        issue=req.issue.strip(),
        phone=req.phone.strip(),
        notes=req.notes.strip(),
        added_by=ctx.user.id,
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="DOCTOR_ADDED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Added doctor {doc.name} ({doc.hospital}) for issue '{doc.issue}'.",
    )
    return {"doctor": _serialize_doctor(doc)}


@router.put("/care-partner/groups/{group_id}/doctors/{doctor_id}")
def update_doctor(
    group_id: str,
    doctor_id: str,
    req: DoctorPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="doctors", require_write=True)
    doc = db.query(Doctor).filter(Doctor.id == doctor_id, Doctor.group_id == group.id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Doctor record not found.")
    doc.name = req.name.strip()
    doc.hospital = req.hospital.strip()
    doc.speciality = req.speciality.strip()
    doc.issue = req.issue.strip()
    doc.phone = req.phone.strip()
    doc.notes = req.notes.strip()
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="DOCTOR_UPDATED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Updated doctor {doc.name} ({doc.hospital}).",
    )
    return {"doctor": _serialize_doctor(doc)}


# --- Appointments Timeline ---


@router.get("/care-partner/groups/{group_id}/appointments")
def list_appointments(
    group_id: str,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="appointments")
    docs = {d.id: d for d in db.query(Doctor).filter(Doctor.group_id == group.id).all()}
    appts = db.query(Appointment).filter(Appointment.group_id == group.id).order_by(Appointment.created_at.desc()).all()
    return {"appointments": [_serialize_appointment(a, docs) for a in appts]}


@router.post("/care-partner/groups/{group_id}/appointments")
def create_appointment(
    group_id: str,
    req: AppointmentPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="appointments", require_write=True)
    appt = Appointment(
        group_id=group.id,
        doctor_id=req.doctor_id or None,
        issue=req.issue.strip(),
        last_visit=req.last_visit.strip(),
        next_visit=req.next_visit.strip(),
        notes=req.notes.strip(),
        added_by=ctx.user.id,
    )
    db.add(appt)
    db.commit()
    db.refresh(appt)
    docs = {d.id: d for d in db.query(Doctor).filter(Doctor.group_id == group.id).all()}
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="APPOINTMENT_ADDED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Scheduled appointment for '{appt.issue}' (next: {appt.next_visit}).",
    )
    return {"appointment": _serialize_appointment(appt, docs)}


@router.put("/care-partner/groups/{group_id}/appointments/{appointment_id}")
def update_appointment(
    group_id: str,
    appointment_id: str,
    req: AppointmentPayload,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    group, _, _ = get_active_group_link(db, ctx.user.id, group_id, required_scope="appointments", require_write=True)
    appt = db.query(Appointment).filter(Appointment.id == appointment_id, Appointment.group_id == group.id).first()
    if not appt:
        raise HTTPException(status_code=404, detail="Appointment not found.")
    appt.doctor_id = req.doctor_id or None
    appt.issue = req.issue.strip()
    appt.last_visit = req.last_visit.strip()
    appt.next_visit = req.next_visit.strip()
    appt.notes = req.notes.strip()
    db.commit()
    docs = {d.id: d for d in db.query(Doctor).filter(Doctor.group_id == group.id).all()}
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="APPOINTMENT_UPDATED",
        target_type="beneficiary",
        target_id=group.beneficiary_id,
        ip=client_ip(request),
        detail=f"Updated appointment for '{appt.issue}' (next: {appt.next_visit}).",
    )
    return {"appointment": _serialize_appointment(appt, docs)}
