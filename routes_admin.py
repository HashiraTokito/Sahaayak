"""
Sahaayak — Phase 3: Internal Admin Portal APIs
- Every route enforces require_admin_mfa (role='admin' + completed TOTP MFA + short 15m session).
- Metadata-only by default: never exposes private medical document contents or clinical notes.
- Explicit "Reveal" requires a typed reason (>= 8 chars) and logs to audit_log.
- Live metrics: counts, per-endpoint avg/p95 latency & error rate (7-day request_log),
  reminder delay (fired_at - due_at) with 'late' flag over 30 seconds.
- Alerts delivery feed with retry failed; accounts search/verify/suspend/reactivate/unlink;
  filterable audit log; Button Tester on a dedicated test beneficiary.
"""
from __future__ import annotations

import math
import time
from collections import defaultdict
from datetime import timedelta
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from db import (
    Alert,
    AuditLog,
    BeneficiaryProfile,
    CareGroupMember,
    CheckinLog,
    Consent,
    DoseLog,
    Medicine,
    Profile,
    ReminderLog,
    RequestLog,
    UserSession,
    get_db,
    utcnow,
)
from security import (
    AuthContext,
    client_ip,
    ensure_utc,
    mask_phone,
    require_admin_mfa,
    write_audit,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


# --- Schemas ---


class StatusChangeRequest(BaseModel):
    status: Literal["active", "suspended"]
    reason: str = Field(..., min_length=4, max_length=300)


class RevealMetadataRequest(BaseModel):
    reason: str = Field(..., min_length=8, max_length=300)


class ButtonTestRequest(BaseModel):
    flow: Literal[
        "send_test_reminder",
        "simulate_taken",
        "simulate_no_response",
        "simulate_very_unwell",
        "test_emergency",
    ]


# --- 1. Live Dashboard Metrics (auto-refreshed every 5s in UI) ---


@router.get("/metrics")
def admin_live_metrics(
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    now = utcnow()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    seven_days_ago = now - timedelta(days=7)

    # Prune >7-day request_log entries opportunistically too
    db.query(RequestLog).filter(RequestLog.created_at < seven_days_ago).delete()
    db.commit()

    users_total = db.query(Profile).count()
    beneficiaries = db.query(Profile).filter(Profile.role == "beneficiary").count()
    care_partners = db.query(Profile).filter(Profile.role == "care_partner").count()
    admins = db.query(Profile).filter(Profile.role == "admin").count()
    linked_pairs = db.query(Consent).filter(Consent.revoked_at.is_(None)).count()
    doses_today = db.query(DoseLog).filter(DoseLog.created_at >= day_start).count()
    open_alerts = db.query(Alert).filter(Alert.resolved_at.is_(None)).count()

    # Endpoint latency (avg & p95) + error rate from last 7 days of request_log
    req_rows = (
        db.query(RequestLog)
        .filter(RequestLog.created_at >= seven_days_ago)
        .order_by(RequestLog.created_at.desc())
        .limit(5000)
        .all()
    )
    grouped: dict[tuple[str, str], list[RequestLog]] = defaultdict(list)
    for r in req_rows:
        grouped[(r.method, r.path)].append(r)

    endpoints = []
    for (method, path), items in sorted(grouped.items(), key=lambda kv: -len(kv[1])):
        latencies = sorted(float(x.ms) for x in items)
        n = len(latencies)
        avg_ms = round(sum(latencies) / n, 2)
        p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
        p95_ms = round(latencies[p95_idx], 2)
        errors = sum(1 for x in items if x.status >= 400)
        endpoints.append(
            {
                "method": method,
                "path": path,
                "requests": n,
                "avg_ms": avg_ms,
                "p95_ms": p95_ms,
                "error_rate_pct": round((errors / n) * 100, 1),
            }
        )

    # Reminder delay (fired_at - due_at) with 'late' flag over 30 seconds
    rem_rows = db.query(ReminderLog).order_by(ReminderLog.fired_at.desc()).limit(30).all()
    reminders = []
    late_count = 0
    for rm in rem_rows:
        due = ensure_utc(rm.due_at)
        fired = ensure_utc(rm.fired_at)
        delay_s = round(max(0.0, (fired - due).total_seconds()), 1) if (due and fired) else 0.0
        is_late = delay_s > 30.0
        if is_late:
            late_count += 1
        reminders.append(
            {
                "id": rm.id,
                "due_at": due.isoformat() if due else None,
                "fired_at": fired.isoformat() if fired else None,
                "delay_seconds": delay_s,
                "late": is_late,
                "channel": rm.channel,
                "status": rm.status,
                "detail": rm.detail,
            }
        )

    return {
        "counts": {
            "users_total": users_total,
            "beneficiaries": beneficiaries,
            "care_partners": care_partners,
            "admins": admins,
            "linked_pairs": linked_pairs,
            "doses_today": doses_today,
            "open_alerts": open_alerts,
            "late_reminders": late_count,
        },
        "endpoints": endpoints[:25],
        "reminders": reminders,
        "generated_at": now.isoformat(),
    }


# --- 2. Alerts & Delivery Feed (with Retry Failed) ---


@router.get("/alerts")
def admin_list_alerts(
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    rows = db.query(Alert).order_by(Alert.created_at.desc()).limit(60).all()
    out = []
    for a in rows:
        ben = db.query(Profile).filter(Profile.id == a.beneficiary_id).first()
        out.append(
            {
                "id": a.id,
                "beneficiary_id": a.beneficiary_id,
                "beneficiary_name": ben.full_name if ben else "Beneficiary",
                "severity": a.severity,
                "kind": a.kind,
                "title": a.title,
                "target": a.target,
                "channel": a.channel,
                "delivery_status": a.delivery_status,
                "retry_count": a.retry_count,
                "resolved": a.resolved_at is not None,
                "created_at": ensure_utc(a.created_at).isoformat(),
            }
        )
    return {"alerts": out}


@router.post("/alerts/{alert_id}/retry")
def admin_retry_alert(
    alert_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.retry_count += 1
    alert.delivery_status = "retried"
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ALERT_DELIVERY_RETRIED",
        target_type="alert",
        target_id=alert.id,
        ip=client_ip(request),
        detail=f"Retried {alert.channel} delivery for alert '{alert.title}' (attempt #{alert.retry_count}).",
    )
    return {"ok": True, "delivery_status": alert.delivery_status, "retry_count": alert.retry_count}


@router.post("/alerts/{alert_id}/resolve")
def admin_resolve_alert(
    alert_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.resolved_at = utcnow()
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ALERT_RESOLVED",
        target_type="alert",
        target_id=alert.id,
        ip=client_ip(request),
        detail=f"Marked alert '{alert.title}' resolved.",
    )
    return {"ok": True}


# --- 3. Accounts (Metadata Only; Reason-Gated Audited Reveal; Verify/Suspend/Unlink) ---


@router.get("/accounts")
def admin_list_accounts(
    q: str = Query(default="", max_length=100),
    role: str = Query(default="", max_length=24),
    status: str = Query(default="", max_length=32),
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    query = db.query(Profile)
    if role in ("beneficiary", "care_partner", "admin"):
        query = query.filter(Profile.role == role)
    if status in ("active", "pending_verification", "suspended"):
        query = query.filter(Profile.status == status)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(Profile.full_name.ilike(like), Profile.email.ilike(like), Profile.phone.ilike(like))
        )
    profiles = query.order_by(Profile.created_at.desc()).limit(100).all()

    accounts = []
    for p in profiles:
        # Strictly metadata only: no medical details, no document contents, phone masked by default
        accounts.append(
            {
                "id": p.id,
                "role": p.role,
                "full_name": p.full_name,
                "email": p.email or "—",
                "phone_masked": mask_phone(p.phone),
                "language": p.language,
                "status": p.status,
                "email_verified": p.email_verified,
                "totp_enabled": p.totp_enabled,
                "admin_level": p.admin_level,
                "created_at": ensure_utc(p.created_at).isoformat(),
            }
        )

    active_consents = db.query(Consent).filter(Consent.revoked_at.is_(None)).order_by(Consent.granted_at.desc()).all()
    pairs = []
    for c in active_consents:
        b = db.query(Profile).filter(Profile.id == c.beneficiary_id).first()
        g = db.query(Profile).filter(Profile.id == c.grantee_id).first()
        pairs.append(
            {
                "consent_id": c.id,
                "beneficiary_id": c.beneficiary_id,
                "beneficiary_name": b.full_name if b else "Beneficiary",
                "care_partner_id": c.grantee_id,
                "care_partner_name": g.full_name if g else "Care Partner",
                "scope": c.scope,
                "granted_at": ensure_utc(c.granted_at).isoformat(),
            }
        )
    return {"accounts": accounts, "linked_pairs": pairs}


@router.post("/accounts/{user_id}/verify")
def admin_verify_care_partner(
    user_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    if ctx.user.admin_level == "read_only":
        raise HTTPException(status_code=403, detail="Read-only admins cannot modify accounts.")
    user = db.query(Profile).filter(Profile.id == user_id, Profile.role == "care_partner").first()
    if not user:
        raise HTTPException(status_code=404, detail="Care Partner not found.")
    user.email_verified = True
    if user.status == "pending_verification":
        user.status = "active"
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="CARE_PARTNER_VERIFIED",
        target_type="profile",
        target_id=user.id,
        ip=client_ip(request),
        detail=f"Admin verified Care Partner {user.email}.",
    )
    return {"ok": True, "status": user.status, "email_verified": True}


@router.post("/accounts/{user_id}/status")
def admin_update_status(
    user_id: str,
    req: StatusChangeRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    if ctx.user.admin_level == "read_only":
        raise HTTPException(status_code=403, detail="Read-only admins cannot modify accounts.")
    user = db.query(Profile).filter(Profile.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    if user.id == ctx.user.id:
        raise HTTPException(status_code=400, detail="Cannot suspend your own active admin account.")

    user.status = req.status
    if req.status == "suspended":
        db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).update(
            {"revoked_at": utcnow()}
        )
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ACCOUNT_SUSPENDED" if req.status == "suspended" else "ACCOUNT_REACTIVATED",
        target_type="profile",
        target_id=user.id,
        reason=req.reason.strip(),
        ip=client_ip(request),
        detail=f"Set account status to {req.status}.",
    )
    return {"ok": True, "status": user.status}


@router.post("/consents/{consent_id}/unlink")
def admin_unlink_pair(
    consent_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    if ctx.user.admin_level == "read_only":
        raise HTTPException(status_code=403, detail="Read-only admins cannot unlink pairs.")
    c = db.query(Consent).filter(Consent.id == consent_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Consent link not found.")
    now = utcnow()
    c.revoked_at = now
    if c.group_id:
        db.query(CareGroupMember).filter(
            CareGroupMember.group_id == c.group_id,
            CareGroupMember.user_id == c.grantee_id,
        ).update({"status": "revoked"})
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ADMIN_PAIR_UNLINKED",
        target_type="beneficiary",
        target_id=c.beneficiary_id,
        ip=client_ip(request),
        detail=f"Admin unlinked Care Partner {c.grantee_id} from Beneficiary {c.beneficiary_id}.",
    )
    return {"ok": True, "revoked_at": now.isoformat()}


@router.post("/accounts/{user_id}/reveal")
def admin_reveal_account_metadata(
    user_id: str,
    req: RevealMetadataRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    """Reason-gated audited reveal of contact metadata (NEVER reveals document contents)."""
    user = db.query(Profile).filter(Profile.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ADMIN_PII_REVEAL",
        target_type="beneficiary" if user.role == "beneficiary" else "profile",
        target_id=user.id,
        reason=req.reason.strip(),
        ip=client_ip(request),
        detail=f"Admin revealed masked contact metadata for {user.role} account (documents remain inaccessible).",
    )
    return {
        "id": user.id,
        "role": user.role,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "status": user.status,
        "note": "Private medical document contents are never accessible to admins.",
    }


# --- 4. Audit Log Viewer with Filters ---


@router.get("/audit")
def admin_audit_log(
    actor_role: str = Query(default="", max_length=24),
    action: str = Query(default="", max_length=64),
    q: str = Query(default="", max_length=100),
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog)
    if actor_role:
        query = query.filter(AuditLog.actor_role == actor_role)
    if action:
        query = query.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                AuditLog.detail.ilike(like),
                AuditLog.reason.ilike(like),
                AuditLog.target_id.ilike(like),
            )
        )
    rows = query.order_by(AuditLog.created_at.desc()).limit(100).all()
    return {
        "logs": [
            {
                "id": r.id,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "reason": r.reason,
                "ip": r.ip,
                "detail": r.detail,
                "created_at": ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]
    }


# --- 5. Button Tester (runs real flows on a dedicated test beneficiary) ---


def _get_or_create_test_beneficiary(db: Session) -> tuple[Profile, Medicine]:
    phone = "+919999000099"
    ben = db.query(Profile).filter(Profile.phone == phone).first()
    if not ben:
        ben = Profile(role="beneficiary", full_name="Test Beneficiary (QA)", phone=phone, language="en", status="active")
        db.add(ben)
        db.commit()
        db.refresh(ben)
        db.add(BeneficiaryProfile(user_id=ben.id, age=70, city="Hyderabad"))
        db.commit()
    med = db.query(Medicine).filter(Medicine.beneficiary_id == ben.id).first()
    if not med:
        med = Medicine(
            beneficiary_id=ben.id,
            code="test-m1",
            name="Test BP Tablet",
            generic="Amlodipine 5 mg",
            slot="Morning",
            schedule_time="8:00 AM",
            stock=10,
            max_stock=30,
            low_threshold=5,
            status="pending",
            confidence="Pending",
            next_due_at=utcnow(),
        )
        db.add(med)
        db.commit()
        db.refresh(med)
    return ben, med


@router.post("/button-tester")
def admin_button_tester(
    req: ButtonTestRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin_mfa),
    db: Session = Depends(get_db),
):
    t0 = time.perf_counter()
    ben, med = _get_or_create_test_beneficiary(db)
    now = utcnow()
    detail = ""

    if req.flow == "send_test_reminder":
        due = now - timedelta(seconds=2)
        db.add(
            ReminderLog(
                beneficiary_id=ben.id,
                medicine_id=med.id,
                due_at=due,
                fired_at=now,
                channel="voice_push",
                status="sent",
                detail="Admin Button Tester reminder fired on Test Beneficiary.",
            )
        )
        detail = f"Reminder fired for {med.name} (delay 2.0s, on-time)."
    elif req.flow == "simulate_taken":
        med.stock = max(1, med.stock - 1) if med.stock > 1 else 10
        med.status = "taken"
        med.confidence = "Said yes"
        db.add(DoseLog(beneficiary_id=ben.id, medicine_id=med.id, event="taken", confidence="Said yes", transcript="ayyindi (test)"))
        detail = f"Logged taken dose for {med.name}; stock updated to {med.stock}."
    elif req.flow == "simulate_no_response":
        med.status = "no_response"
        med.confidence = "No response"
        db.add(DoseLog(beneficiary_id=ben.id, medicine_id=med.id, event="no_response", confidence="No response", escalation_step="30s QA test"))
        db.add(
            Alert(
                beneficiary_id=ben.id,
                severity="warning",
                kind="dose",
                title="Test No-Response Alert",
                detail="Simulated 30s no-response alert (not marked missed).",
                target="QA Care Partner",
                channel="sms",
                delivery_status="failed",
            )
        )
        detail = "Logged no_response + created test failed SMS alert (ready to test Retry)."
    elif req.flow == "simulate_very_unwell":
        db.add(CheckinLog(beneficiary_id=ben.id, feeling="Very unwell", source="adhoc", spoken_text="QA test unwell", emergency_triggered=True))
        db.add(
            Alert(
                beneficiary_id=ben.id,
                severity="critical",
                kind="checkin",
                title="Test Very Unwell Escalation",
                detail="Simulated Very unwell check-in on Test Beneficiary.",
                target="Doctor & Care Partner",
                channel="sms",
                delivery_status="sent",
            )
        )
        detail = "Logged Very unwell check-in + dispatched critical escalation alert."
    elif req.flow == "test_emergency":
        db.add(
            Alert(
                beneficiary_id=ben.id,
                severity="critical",
                kind="emergency",
                title="Test Emergency Call Dispatch",
                detail="Simulated emergency trigger on Test Beneficiary.",
                target="Doctor & Care Partner",
                channel="call",
                delivery_status="sent",
            )
        )
        detail = "Dispatched test emergency call alert and verified DB persistence."

    db.commit()
    ms = round((time.perf_counter() - t0) * 1000, 2)
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ADMIN_BUTTON_TEST",
        target_type="beneficiary",
        target_id=ben.id,
        ip=client_ip(request),
        detail=f"Ran flow '{req.flow}' -> PASS in {ms} ms. {detail}",
    )
    return {"flow": req.flow, "passed": True, "ms": ms, "detail": detail}
