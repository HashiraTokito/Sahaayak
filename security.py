"""
Sahaayak — Authentication, TOTP MFA, RBAC, Consent Enforcement & Rate Limiting
All checks are enforced server-side on every request. Zero in-memory state.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import quote

import bcrypt
from fastapi import Depends, HTTPException, Request
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from db import (
    IS_SQLITE,
    AuditLog,
    BeneficiaryProfile,
    CareGroup,
    CareGroupMember,
    Consent,
    Document,
    DocumentShare,
    Profile,
    RateLimit,
    UserSession,
    get_db,
    utcnow,
)

APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
JWT_SECRET = os.getenv("JWT_SECRET", "").strip() or "dev-local-jwt-secret-change-in-prod"
JWT_ALG = "HS256"
MIN_PASSWORD_LEN = 10
FRESH_REAUTH_SECONDS = 600  # 10 minutes
ADMIN_SESSION_MINUTES = 15  # Short sessions for admins
CARE_PARTNER_SESSION_HOURS = 8
BENEFICIARY_SESSION_HOURS = 24


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def client_ip(request: Optional[Request]) -> str:
    if request is None:
        return ""
    fwd = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd[:64]
    return (request.client.host if request.client else "")[:64]


# --- Passwords (bcrypt, min length 10, no forced rotation) ---


def validate_password_strength(password: str) -> None:
    if len(password) < MIN_PASSWORD_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"Password must be at least {MIN_PASSWORD_LEN} characters long.",
        )


def hash_password(password: str) -> str:
    validate_password_strength(password)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("utf-8")


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


# --- Tokens & Hashing (single-use, hashed at rest) ---


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def generate_otp_code() -> str:
    return f"{secrets.randbelow(1000000):06d}"


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_phone(phone: str) -> str:
    cleaned = re.sub(r"[^\d+]", "", phone.strip())
    if not cleaned:
        raise HTTPException(status_code=400, detail="Valid phone number is required.")
    if not cleaned.startswith("+"):
        if len(cleaned) == 10:
            cleaned = "+91" + cleaned
        elif len(cleaned) == 12 and cleaned.startswith("91"):
            cleaned = "+" + cleaned
    return cleaned


def mask_phone(phone: Optional[str]) -> str:
    if not phone:
        return "••••"
    digits = re.sub(r"\D", "", phone)
    if len(digits) < 4:
        return "••••"
    return f"+91 ••••• •{digits[-4:]}"


# --- RFC 6238 TOTP MFA (pure stdlib, compatible with Google Authenticator / Authy) ---


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def generate_totp_code(secret_b32: str, at_time: Optional[float] = None) -> str:
    ts = int(at_time if at_time is not None else time.time())
    return _totp_at(secret_b32, ts // 30)


def verify_totp(secret_b32: Optional[str], code: str, window: int = 1) -> bool:
    if not secret_b32:
        return False
    clean = re.sub(r"\s+", "", code or "")
    if not re.fullmatch(r"\d{6}", clean):
        return False
    step = int(time.time()) // 30
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret_b32, step + delta), clean):
            return True
    return False


def build_totp_uri(email: str, secret_b32: str, issuer: str = "Sahaayak") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"


# --- Serverless-safe DB Rate Limiting ---


def enforce_rate_limit(
    db: Session,
    bucket_key: str,
    max_hits: int = 8,
    window_seconds: int = 300,
) -> None:
    now = utcnow()
    row = db.query(RateLimit).filter(RateLimit.bucket_key == bucket_key).first()
    if row is None:
        db.add(RateLimit(bucket_key=bucket_key, window_start=now, count=1))
        db.commit()
        return

    win_start = ensure_utc(row.window_start) or now
    if (now - win_start).total_seconds() >= window_seconds:
        row.window_start = now
        row.count = 1
        db.commit()
        return

    if row.count >= max_hits:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please wait a few minutes and try again.",
        )
    row.count += 1
    db.commit()


# --- Audit Log Helper ---


def write_audit(
    db: Session,
    *,
    actor_id: Optional[str],
    actor_role: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    reason: str = "",
    ip: str = "",
    detail: str = "",
) -> None:
    db.add(
        AuditLog(
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            target_type=target_type,
            target_id=str(target_id or ""),
            reason=reason,
            ip=ip,
            detail=detail,
        )
    )
    db.commit()


# --- Persistent DB-Backed JWT Sessions ---


def create_session(
    db: Session,
    user: Profile,
    *,
    mfa_verified: bool = False,
    ip: str = "",
) -> tuple[str, UserSession]:
    now = utcnow()
    if user.role == "admin":
        exp = now + timedelta(minutes=ADMIN_SESSION_MINUTES)
    elif user.role == "care_partner":
        exp = now + timedelta(hours=CARE_PARTNER_SESSION_HOURS)
    else:
        exp = now + timedelta(hours=BENEFICIARY_SESSION_HOURS)

    sess = UserSession(
        user_id=user.id,
        role=user.role,
        mfa_verified=mfa_verified,
        reauth_at=now,
        expires_at=exp,
        ip=ip,
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)

    payload = {
        "sid": sess.id,
        "sub": user.id,
        "role": user.role,
        "name": user.full_name,
        "phone": user.phone or "",
        "email": user.email or "",
        "mfa": mfa_verified,
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)
    return token, sess


def _extract_bearer(request: Request) -> Optional[str]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    cookie_tok = request.cookies.get("sahaayak_session")
    if cookie_tok:
        return cookie_tok.strip()
    return None


class AuthContext:
    def __init__(self, user: Profile, session: UserSession):
        self.user = user
        self.session = session


def get_auth(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    token = _extract_bearer(request)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")

    sid = payload.get("sid")
    sub = payload.get("sub")
    if not sid or not sub:
        raise HTTPException(status_code=401, detail="Malformed session token.")

    now = utcnow()
    sess = db.query(UserSession).filter(UserSession.id == sid, UserSession.user_id == sub).first()
    # On Vercel ephemeral /tmp SQLite (when DATABASE_URL is not set), re-hydrate a valid signed JWT session across cold containers
    if not sess and os.getenv("VERCEL") and IS_SQLITE and payload.get("role") in ("beneficiary", "care_partner", "admin"):
        user_row = db.query(Profile).filter(Profile.id == sub).first()
        if not user_row:
            user_row = Profile(
                id=sub,
                role=payload.get("role", "beneficiary"),
                full_name=payload.get("name") or "User",
                phone=(payload.get("phone") or None),
                email=(payload.get("email") or None),
                email_verified=True,
                status="active",
                admin_level="super" if payload.get("role") == "admin" else None,
            )
            db.add(user_row)
            if user_row.role == "beneficiary":
                db.add(BeneficiaryProfile(user_id=user_row.id, onboarding_completed=True))
            db.commit()
        exp_ts = payload.get("exp")
        exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else (now + timedelta(hours=8))
        sess = UserSession(
            id=sid,
            user_id=sub,
            role=user_row.role,
            mfa_verified=bool(payload.get("mfa", False)),
            reauth_at=now,
            expires_at=exp_dt,
            ip=client_ip(request),
        )
        db.add(sess)
        db.commit()
        db.refresh(sess)

    if not sess or sess.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Session has been revoked.")

    if (ensure_utc(sess.expires_at) or now) <= now:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")

    user = db.query(Profile).filter(Profile.id == sub).first()
    if not user:
        raise HTTPException(status_code=401, detail="Account not found.")
    if user.status == "suspended":
        raise HTTPException(status_code=403, detail="Account is suspended.")
    if user.role == "care_partner" and not user.email_verified:
        raise HTTPException(status_code=403, detail="Email verification required before activation.")

    return AuthContext(user=user, session=sess)


def require_beneficiary(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
    if ctx.user.role != "beneficiary":
        raise HTTPException(status_code=403, detail="Beneficiary access required.")
    return ctx


def require_care_partner(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
    if ctx.user.role != "care_partner":
        raise HTTPException(status_code=403, detail="Care Partner access required.")
    return ctx


def require_admin_mfa(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
    if ctx.user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    if not ctx.user.totp_enabled or not ctx.session.mfa_verified:
        raise HTTPException(status_code=403, detail="Admin TOTP MFA verification is mandatory.")
    return ctx


def assert_fresh_reauth(ctx: AuthContext) -> None:
    now = utcnow()
    reauth = ensure_utc(ctx.session.reauth_at) or ensure_utc(ctx.session.created_at) or now
    if (now - reauth).total_seconds() > FRESH_REAUTH_SECONDS:
        raise HTTPException(
            status_code=428,
            detail="Fresh re-authentication required for this sensitive action. Please verify your password again.",
        )


# --- Consent & Role-Based Authorization Helpers ---


def get_active_care_link(
    db: Session,
    care_partner_id: str,
    beneficiary_id: str,
    required_scope: Optional[str] = None,
) -> tuple[CareGroup, CareGroupMember, Consent]:
    consent = (
        db.query(Consent)
        .filter(
            Consent.beneficiary_id == beneficiary_id,
            Consent.grantee_id == care_partner_id,
            Consent.revoked_at.is_(None),
        )
        .order_by(Consent.granted_at.desc())
        .first()
    )
    if not consent:
        raise HTTPException(
            status_code=403,
            detail="No active beneficiary consent for this Care Partner.",
        )
    if required_scope:
        scopes = {s.strip() for s in (consent.scope or "").split(",") if s.strip()}
        if required_scope not in scopes:
            raise HTTPException(
                status_code=403,
                detail=f"Consent does not include '{required_scope}' scope.",
            )

    group = (
        db.query(CareGroup).filter(CareGroup.id == consent.group_id).first()
        if consent.group_id
        else db.query(CareGroup).filter(CareGroup.beneficiary_id == beneficiary_id).first()
    )
    if not group:
        raise HTTPException(status_code=403, detail="Care group not found.")

    member = (
        db.query(CareGroupMember)
        .filter(
            CareGroupMember.group_id == group.id,
            CareGroupMember.user_id == care_partner_id,
            CareGroupMember.status == "active",
        )
        .first()
    )
    if not member:
        raise HTTPException(status_code=403, detail="Care group membership is not active.")

    return group, member, consent


def get_active_group_link(
    db: Session,
    care_partner_id: str,
    group_id: str,
    required_scope: Optional[str] = None,
    require_write: bool = False,
) -> tuple[CareGroup, CareGroupMember, Consent]:
    group = db.query(CareGroup).filter(CareGroup.id == group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Care group not found.")
    _, member, consent = get_active_care_link(
        db, care_partner_id, group.beneficiary_id, required_scope=required_scope
    )
    if require_write and member.member_role not in ("primary", "family"):
        raise HTTPException(
            status_code=403,
            detail="View-only Care Partners cannot add or edit doctors or appointments.",
        )
    return group, member, consent


def assert_can_read_document(db: Session, user: Profile, doc: Document) -> None:
    if user.role == "beneficiary":
        if doc.owner_id != user.id:
            raise HTTPException(status_code=403, detail="Cannot access another beneficiary's document.")
        return

    if user.role == "care_partner":
        # Must have active consent AND explicit per-document share
        get_active_care_link(db, user.id, doc.owner_id, required_scope=None)
        share = (
            db.query(DocumentShare)
            .filter(DocumentShare.document_id == doc.id, DocumentShare.user_id == user.id)
            .first()
        )
        if not share:
            raise HTTPException(
                status_code=403,
                detail="This document has not been shared with you by the Beneficiary.",
            )
        return

    # Admin NEVER sees document contents
    raise HTTPException(
        status_code=403,
        detail="Admins cannot access or download private medical document contents.",
    )


# --- Short-Lived HMAC Signed Document URLs (local fallback) ---


def sign_local_download_url(doc_id: str, ttl_seconds: int = 120) -> str:
    expires = int(time.time()) + ttl_seconds
    msg = f"{doc_id}:{expires}".encode("utf-8")
    sig = hmac.new(JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"/api/documents/{doc_id}/file?expires={expires}&sig={sig}"


def verify_local_download_sig(doc_id: str, expires: int, sig: str) -> bool:
    if expires < int(time.time()):
        return False
    msg = f"{doc_id}:{expires}".encode("utf-8")
    expected = hmac.new(JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
