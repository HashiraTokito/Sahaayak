"""
Sahaayak — Phase 1: Authentication, TOTP MFA, Consent-First Invites & Consents
Role slugs: beneficiary | care_partner | admin
Care Partner member roles: primary | family | view_only
"""
from __future__ import annotations

import json
import os
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from db import (
    AuthToken,
    BeneficiaryProfile,
    CareGroup,
    CareGroupMember,
    Consent,
    Invite,
    Medicine,
    Profile,
    TrustedDevice,
    UserSession,
    get_db,
    utcnow,
)
from security import (
    APP_ENV,
    AuthContext,
    assert_fresh_reauth,
    build_totp_uri,
    client_ip,
    create_session,
    enforce_rate_limit,
    ensure_utc,
    generate_otp_code,
    generate_token,
    generate_totp_secret,
    get_auth,
    hash_password,
    hash_token,
    normalize_phone,
    require_beneficiary,
    require_care_partner,
    verify_password,
    verify_totp,
    write_audit,
)

router = APIRouter(prefix="/api", tags=["auth-and-consent"])

APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:8000").rstrip("/")
DEV_TEST_OTPS = {
    "+919848000001": "123456",
    "+919848000002": "654321",
}


def _seed_default_medicines_for_beneficiary(db: Session, beneficiary_id: str) -> None:
    if db.query(Medicine).filter(Medicine.beneficiary_id == beneficiary_id).count() > 0:
        return
    now = utcnow()
    defaults = [
        Medicine(
            beneficiary_id=beneficiary_id,
            code="m1",
            name="BP Tablet",
            generic="Amlodipine 5 mg",
            slot="Morning",
            icon="☀️",
            schedule_time="8:00 AM",
            instruction="1 tablet after breakfast",
            stock=6,
            max_stock=30,
            low_threshold=5,
            status="pending",
            confidence="Pending",
            last_updated="Today 8:00 AM",
            next_due_at=now + timedelta(hours=1),
        ),
        Medicine(
            beneficiary_id=beneficiary_id,
            code="m2",
            name="Sugar Tablet",
            generic="Metformin 500 mg",
            slot="Afternoon",
            icon="🌤️",
            schedule_time="1:00 PM",
            instruction="1 tablet with lunch",
            stock=14,
            max_stock=30,
            low_threshold=5,
            status="pending",
            confidence="Pending",
            last_updated="Scheduled 1:00 PM",
            next_due_at=now + timedelta(hours=5),
        ),
        Medicine(
            beneficiary_id=beneficiary_id,
            code="m3",
            name="Vitamin D Capsule",
            generic="Cholecalciferol 60k IU",
            slot="Night (Sunday)",
            icon="🌙",
            schedule_time="8:00 PM",
            instruction="1 capsule weekly on Sundays",
            stock=4,
            max_stock=10,
            low_threshold=2,
            status="pending",
            confidence="Pending",
            last_updated="Weekly · Sunday",
            next_due_at=now + timedelta(days=2),
        ),
    ]
    db.add_all(defaults)
    db.commit()


# --- Schemas ---


class BeneficiaryOtpRequest(BaseModel):
    phone: str = Field(..., min_length=8, max_length=24)
    full_name: Optional[str] = Field(default=None, max_length=120)
    email: Optional[EmailStr] = None
    mode: Literal["signup", "login"] = "login"
    language: Literal["en", "te", "hi"] = "en"


class BeneficiaryOtpVerify(BaseModel):
    phone: str = Field(..., min_length=8, max_length=24)
    otp: str = Field(..., min_length=6, max_length=6)


class BeneficiaryDeviceLogin(BaseModel):
    phone: str = Field(..., min_length=8, max_length=24)
    device_token: str = Field(..., min_length=16, max_length=200)


class CarePartnerDeviceLogin(BaseModel):
    email: EmailStr
    device_token: str = Field(..., min_length=16, max_length=200)


class CarePartnerSignup(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    phone: Optional[str] = Field(default=None, max_length=24)
    language: Literal["en", "te", "hi"] = "en"


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=6, max_length=200)
    email: Optional[EmailStr] = None


class CarePartnerLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: Optional[str] = Field(default=None, max_length=12)


class ReauthRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(..., min_length=16, max_length=200)
    new_password: str = Field(..., min_length=1, max_length=128)


class AdminLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: Optional[str] = Field(default=None, max_length=12)


class TotpVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=12)


class CreateInviteRequest(BaseModel):
    group_id: Optional[str] = None
    group_name: Optional[str] = Field(default="Family Care Circle", max_length=120)
    beneficiary_phone: Optional[str] = Field(default=None, max_length=24)
    member_role: Literal["primary", "family", "view_only"] = "primary"
    scope: list[Literal["doses", "alerts", "checkins", "doctors", "appointments", "profile"]] = Field(
        default_factory=lambda: ["doses", "alerts", "checkins", "doctors", "appointments", "profile"]
    )


class RespondInviteRequest(BaseModel):
    decision: Literal["agree", "decline"]


# --- Beneficiary Auth (Phone + OTP, no password) ---


def _send_email_otp(to_email: str, subject: str, otp_code: str, purpose_text: str = "verification") -> tuple[bool, str]:
    """
    Send a branded HTML + plain-text 6-digit Email OTP via SMTP (e.g. Gmail App Password, Brevo, Resend SMTP).
    Only the site owner configures SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS once in env vars;
    users never need to set up anything. Automatically strips spaces from Google 16-char App Passwords.
    """
    host = os.getenv("SMTP_HOST", "").strip()
    user = os.getenv("SMTP_USER", "").strip()
    pwd = os.getenv("SMTP_PASS", "").strip().replace(" ", "")
    port = int(os.getenv("SMTP_PORT", "587").strip() or "587")
    sender = os.getenv("SMTP_FROM", "").strip() or user
    if not (user and pwd) and not pwd.startswith("xkeysib-"):
        return False, ""

    plain_body = (
        f"Namaste,\n\n"
        f"Your Sahaayak 6-digit {purpose_text} OTP is: {otp_code}\n\n"
        f"This code is valid for 10 minutes. Please do not share it with anyone.\n\n"
        f"— Sahaayak Voice-First Elder Care"
    )
    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#FAF6F0;font-family:'Segoe UI',Arial,sans-serif;color:#1B243B;">
  <div style="max-width:480px;margin:0 auto;background:#FFFFFF;border-radius:20px;border:1px solid #E8DDD0;overflow:hidden;box-shadow:0 12px 30px rgba(27,36,59,0.08);">
    <div style="background:linear-gradient(135deg,#D94E28,#F48C30);padding:22px 24px;color:#FFFFFF;text-align:center;">
      <div style="font-size:24px;font-weight:800;letter-spacing:-0.02em;">🙏 Sahaayak</div>
      <div style="font-size:13px;opacity:0.92;margin-top:4px;">Voice-First Elder Care · India</div>
    </div>
    <div style="padding:28px 24px;text-align:center;">
      <p style="margin:0 0 12px;font-size:16px;font-weight:600;">Namaste,</p>
      <p style="margin:0 0 20px;font-size:14px;color:#52607A;line-height:1.5;">
        Use the 6-digit OTP below to complete your <strong>{purpose_text}</strong>. This code expires in <strong>10 minutes</strong>.
      </p>
      <div style="display:inline-block;padding:14px 32px;border-radius:14px;background:#FFF0E8;border:2px dashed #D94E28;font-size:32px;font-weight:800;letter-spacing:8px;color:#B83C1B;">
        {otp_code}
      </div>
      <p style="margin:22px 0 0;font-size:12px;color:#6B7892;">
        If you did not request this code, you can safely ignore this email. Never share your OTP with anyone.
      </p>
    </div>
  </div>
</body>
</html>"""

    # Auto-support Brevo REST API if user pasted a Brevo API key (xkeysib-...)
    if pwd.startswith("xkeysib-"):
        import httpx

        try:
            r = httpx.post(
                "https://api.brevo.com/v3/smtp/email",
                headers={"api-key": pwd, "Content-Type": "application/json"},
                json={
                    "sender": {"name": "Sahaayak Care", "email": sender or "noreply@sahaayak.in"},
                    "to": [{"email": to_email}],
                    "subject": subject,
                    "htmlContent": html_body,
                    "textContent": plain_body,
                },
                timeout=12.0,
            )
            if r.status_code in (200, 201, 202):
                return True, ""
            return False, f"Brevo API ({r.status_code}): {r.text[:200]}"
        except Exception as exc:
            return False, f"Brevo API error: {exc}"

    if not host:
        return False, ""
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"Sahaayak Care <{sender}>"
        msg["To"] = to_email
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=12) as server:
                server.login(user, pwd)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=12) as server:
                server.starttls()
                server.login(user, pwd)
                server.send_message(msg)
        return True, ""
    except smtplib.SMTPAuthenticationError as exc:
        return False, f"SMTP login rejected ({exc.smtp_code}): check SMTP_HOST, SMTP_USER (Brevo Login e.g. c5ea6d001@smtp-brevo.com), and SMTP_PASS (xsmtpsib-... key)."
    except Exception as exc:
        print("SMTP email send skipped:", exc)
        return False, str(exc)


def _send_sms_otp_if_configured(phone: str, otp: str) -> tuple[bool, str, str]:
    """
    Optional free/trial real SMS dispatch:
    - Twilio Verify (recommended for Twilio 2026 free trial — works without custom-body template restrictions!)
    - Twilio Programmable SMS (/Messages.json)
    - Fast2SMS (India)
    Returns (sent_ok, channel, error_message).
    """
    import httpx

    provider = os.getenv("SMS_PROVIDER", "").strip().lower()
    msg_body = f"Your Sahaayak login OTP is {otp}. Valid for 5 minutes. Do not share."
    try:
        if provider == "twilio":
            sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
            tok = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
            verify_sid = os.getenv("TWILIO_VERIFY_SERVICE_SID", "").strip()
            if sid and tok and verify_sid:
                r = httpx.post(
                    f"https://verify.twilio.com/v2/Services/{verify_sid}/Verifications",
                    auth=(sid, tok),
                    data={"To": phone, "Channel": "sms"},
                    timeout=12.0,
                )
                if r.status_code in (200, 201):
                    return True, "twilio_verify", ""
                err_txt = r.json().get("message", r.text[:200]) if r.headers.get("content-type", "").startswith("application/json") else r.text[:200]
                print("Twilio Verify failed:", r.status_code, err_txt)
                return False, "dev_fallback", f"Twilio Verify ({r.status_code}): {err_txt}"

            frm = os.getenv("TWILIO_FROM_NUMBER", "").strip()
            if sid and tok and frm:
                r = httpx.post(
                    f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                    auth=(sid, tok),
                    data={"From": frm, "To": phone, "Body": msg_body},
                    timeout=10.0,
                )
                if r.status_code in (200, 201):
                    return True, "twilio", ""
                err_txt = r.json().get("message", r.text[:200]) if r.headers.get("content-type", "").startswith("application/json") else r.text[:200]
                print("Twilio SMS failed:", r.status_code, err_txt)
                return False, "dev_fallback", f"Twilio SMS ({r.status_code}): {err_txt}"
        elif provider == "fast2sms":
            api_key = os.getenv("FAST2SMS_API_KEY", "").strip()
            digits10 = "".join(ch for ch in phone if ch.isdigit())[-10:]
            if api_key and len(digits10) == 10:
                r = httpx.post(
                    "https://www.fast2sms.com/dev/bulkV2",
                    headers={"authorization": api_key},
                    json={"route": "q", "message": msg_body, "numbers": digits10},
                    timeout=10.0,
                )
                if r.status_code == 200 and r.json().get("return") is True:
                    return True, "fast2sms", ""
                return False, "dev_fallback", f"Fast2SMS ({r.status_code})"
    except Exception as exc:
        print("SMS provider dispatch skipped:", exc)
        return False, "dev_fallback", str(exc)
    return False, "dev_fallback", ""


def _check_twilio_verify_otp(phone: str, code: str) -> bool:
    import httpx

    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    tok = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    verify_sid = os.getenv("TWILIO_VERIFY_SERVICE_SID", "").strip()
    if not (sid and tok and verify_sid):
        return False
    try:
        r = httpx.post(
            f"https://verify.twilio.com/v2/Services/{verify_sid}/VerificationCheck",
            auth=(sid, tok),
            data={"To": phone, "Code": code},
            timeout=12.0,
        )
        return r.status_code == 200 and r.json().get("status") == "approved"
    except Exception as exc:
        print("Twilio Verify check error:", exc)
        return False


@router.post("/auth/beneficiary/request-otp")
def request_beneficiary_otp(req: BeneficiaryOtpRequest, request: Request, db: Session = Depends(get_db)):
    phone = normalize_phone(req.phone)
    ip = client_ip(request)
    enforce_rate_limit(db, f"otp:req:{ip}:{phone}", max_hits=8, window_seconds=300)

    user = db.query(Profile).filter(Profile.phone == phone).first()
    if user and user.role != "beneficiary":
        raise HTTPException(status_code=400, detail="This phone number is not registered as a Beneficiary.")
    if user and user.status == "suspended":
        raise HTTPException(status_code=403, detail="Account is suspended.")

    is_new = False
    clean_email = req.email.lower().strip() if req.email else None
    if not user:
        if req.mode == "signup" and not (req.full_name and req.full_name.strip()):
            raise HTTPException(status_code=400, detail="Please enter your full name to create your Beneficiary account.")
        if clean_email and db.query(Profile).filter(Profile.email == clean_email).first():
            raise HTTPException(status_code=409, detail="That email address is already linked to another account.")
        is_new = True
        user = Profile(
            role="beneficiary",
            full_name=(req.full_name or "Beneficiary").strip(),
            phone=phone,
            email=clean_email,
            language=req.language,
            status="active",
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        db.add(
            BeneficiaryProfile(
                user_id=user.id,
                age=None,
                city="Hyderabad",
                personal_info="",
                conditions="",
                health_flags_json="[]",
                food_allergies="",
                diet="",
                is_disabled=False,
                disability_category="None",
                disability_details="",
                onboarding_completed=False,
                emergency_contacts_json=json.dumps([]),
            )
        )
        db.commit()
    else:
        # Update name/email if explicitly provided on signup mode
        if req.mode == "signup" and req.full_name and req.full_name.strip():
            user.full_name = req.full_name.strip()
        if clean_email and not user.email and not db.query(Profile).filter(Profile.email == clean_email).first():
            user.email = clean_email
        db.commit()

    sms_configured = os.getenv("SMS_PROVIDER", "").strip().lower() in ("twilio", "fast2sms")
    otp = None if sms_configured else (DEV_TEST_OTPS.get(phone) if APP_ENV == "development" else None)
    if not otp:
        otp = generate_otp_code()

    sent_real_sms, channel, sms_error = _send_sms_otp_if_configured(phone, otp)

    # Also send 6-digit OTP to Beneficiary's Gmail/Email if they have an email & SMTP is configured!
    target_email = clean_email or (user.email if user else None)
    email_sent = False
    email_err = ""
    if target_email and channel != "twilio_verify":
        email_sent, email_err = _send_email_otp(
            target_email,
            "Your Sahaayak 6-Digit Login OTP",
            otp,
            purpose_text="Beneficiary login",
        )
        if email_sent and not sent_real_sms:
            channel = "email_otp"

    now = utcnow()
    stored_hash = (
        hash_token(f"{phone}:TWILIO_VERIFY")
        if channel == "twilio_verify"
        else hash_token(f"{phone}:{otp}")
    )
    db.add(
        AuthToken(
            user_id=user.id,
            purpose="otp",
            target=phone,
            token_hash=stored_hash,
            expires_at=now + timedelta(minutes=10 if channel == "twilio_verify" else 5),
        )
    )
    db.commit()
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="OTP_REQUESTED",
        target_type="profile",
        target_id=user.id,
        ip=ip,
        detail=f"One-time passcode generated via {channel} (5-10 min TTL).",
    )

    delivered = sent_real_sms or email_sent
    resp = {
        "ok": True,
        "phone": phone,
        "is_new_user": is_new,
        "sms_sent": sent_real_sms,
        "email_sent": email_sent,
        "channel": channel,
        "expires_in_seconds": 600 if channel == "twilio_verify" else 300,
        "message": (
            f"OTP sent via SMS to {phone}."
            if sent_real_sms
            else (
                f"6-digit OTP sent to your email ({target_email})."
                if email_sent
                else "Dev Mode (no SMS/Email gateway set on this server): enter the 6-digit test OTP below."
            )
        ),
    }
    if sms_error:
        resp["sms_error"] = sms_error
    if email_err:
        resp["email_error"] = email_err
    if not delivered and (APP_ENV == "development" or not sms_configured):
        resp["dev_otp"] = otp
    return resp


def _issue_trusted_device(db: Session, user: Profile, target: str) -> str:
    """Issue a 90-day remembered-device token for Beneficiary or Care Partner (never Admin)."""
    raw_tok = generate_token(32)
    now = utcnow()
    db.add(
        TrustedDevice(
            user_id=user.id,
            role=user.role,
            target=target,
            device_token_hash=hash_token(raw_tok),
            device_label="Remembered Device",
            expires_at=now + timedelta(days=90),
            last_used_at=now,
        )
    )
    db.commit()
    return raw_tok


@router.post("/auth/beneficiary/verify-otp")
def verify_beneficiary_otp(req: BeneficiaryOtpVerify, request: Request, db: Session = Depends(get_db)):
    phone = normalize_phone(req.phone)
    ip = client_ip(request)
    enforce_rate_limit(db, f"otp:ver:{ip}:{phone}", max_hits=10, window_seconds=300)

    now = utcnow()
    code = req.otp.strip()

    # Check if this phone has an active Twilio Verify OTP pending
    tv_row = (
        db.query(AuthToken)
        .filter(
            AuthToken.purpose == "otp",
            AuthToken.target == phone,
            AuthToken.token_hash == hash_token(f"{phone}:TWILIO_VERIFY"),
            AuthToken.used_at.is_(None),
        )
        .order_by(AuthToken.created_at.desc())
        .first()
    )
    row = None
    if tv_row and (ensure_utc(tv_row.expires_at) or now) > now:
        if _check_twilio_verify_otp(phone, code):
            row = tv_row

    if row is None:
        tok_hash = hash_token(f"{phone}:{code}")
        row = (
            db.query(AuthToken)
            .filter(
                AuthToken.purpose == "otp",
                AuthToken.target == phone,
                AuthToken.token_hash == tok_hash,
                AuthToken.used_at.is_(None),
            )
            .order_by(AuthToken.created_at.desc())
            .first()
        )
    if not row or (ensure_utc(row.expires_at) or now) <= now:
        raise HTTPException(status_code=401, detail="Invalid or expired OTP.")

    user = db.query(Profile).filter(Profile.id == row.user_id, Profile.role == "beneficiary").first()
    if not user or user.status == "suspended":
        raise HTTPException(status_code=403, detail="Beneficiary account unavailable.")

    row.used_at = now
    db.commit()

    token, sess = create_session(db, user, mfa_verified=True, ip=ip)
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="BENEFICIARY_LOGIN",
        target_type="session",
        target_id=sess.id,
        ip=ip,
        detail="Signed in via phone OTP.",
    )
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == user.id).first()
    device_tok = _issue_trusted_device(db, user, phone)
    return {
        "access_token": token,
        "token_type": "bearer",
        "device_token": device_tok,
        "onboarding_completed": bool(bp.onboarding_completed) if bp else False,
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "phone": user.phone,
            "email": user.email,
            "language": user.language,
        },
    }


@router.post("/auth/beneficiary/device-login")
def beneficiary_device_login(req: BeneficiaryDeviceLogin, request: Request, db: Session = Depends(get_db)):
    """Direct sign-in for a remembered Beneficiary device — no OTP needed again."""
    phone = normalize_phone(req.phone)
    ip = client_ip(request)
    enforce_rate_limit(db, f"devlogin:ben:{ip}:{phone}", max_hits=20, window_seconds=300)

    now = utcnow()
    td = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.role == "beneficiary",
            TrustedDevice.target == phone,
            TrustedDevice.device_token_hash == hash_token(req.device_token.strip()),
            TrustedDevice.revoked_at.is_(None),
        )
        .first()
    )
    if not td or (ensure_utc(td.expires_at) or now) <= now:
        raise HTTPException(status_code=401, detail="Remembered device expired or not recognized. Please sign in with OTP.")

    user = db.query(Profile).filter(Profile.id == td.user_id, Profile.role == "beneficiary").first()
    if not user or user.status == "suspended":
        raise HTTPException(status_code=403, detail="Beneficiary account unavailable.")

    td.last_used_at = now
    db.commit()

    token, sess = create_session(db, user, mfa_verified=True, ip=ip)
    write_audit(
        db,
        actor_id=user.id,
        actor_role="beneficiary",
        action="BENEFICIARY_DEVICE_LOGIN",
        target_type="session",
        target_id=sess.id,
        ip=ip,
        detail="Signed in directly via remembered device (no OTP required).",
    )
    bp = db.query(BeneficiaryProfile).filter(BeneficiaryProfile.user_id == user.id).first()
    return {
        "access_token": token,
        "token_type": "bearer",
        "onboarding_completed": bool(bp.onboarding_completed) if bp else False,
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "phone": user.phone,
            "email": user.email,
            "language": user.language,
        },
    }


# --- Care Partner Auth (Email + Password + Verification + Optional TOTP MFA + Re-Auth) ---


@router.post("/auth/care-partner/signup")
def signup_care_partner(req: CarePartnerSignup, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    email = req.email.lower().strip()
    enforce_rate_limit(db, f"signup:{ip}", max_hits=8, window_seconds=600)

    if db.query(Profile).filter(Profile.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    phone = normalize_phone(req.phone) if req.phone else None
    if phone and db.query(Profile).filter(Profile.phone == phone).first():
        raise HTTPException(status_code=409, detail="This phone number is already in use.")

    pw_hash = hash_password(req.password)
    user = Profile(
        role="care_partner",
        full_name=req.full_name.strip(),
        email=email,
        phone=phone,
        password_hash=pw_hash,
        email_verified=False,
        status="pending_verification",
        language=req.language,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    raw_verify = generate_token(32)
    email_otp = generate_otp_code()
    now = utcnow()
    db.add(
        AuthToken(
            user_id=user.id,
            purpose="email_verify",
            target=email,
            token_hash=hash_token(raw_verify),
            expires_at=now + timedelta(hours=24),
        )
    )
    db.add(
        AuthToken(
            user_id=user.id,
            purpose="email_verify_otp",
            target=email,
            token_hash=hash_token(f"{email}:{email_otp}"),
            expires_at=now + timedelta(minutes=10),
        )
    )
    db.commit()
    email_sent, email_err = _send_email_otp(
        email,
        "Your Sahaayak 6-Digit Verification OTP",
        email_otp,
        purpose_text="account verification",
    )
    write_audit(
        db,
        actor_id=user.id,
        actor_role="care_partner",
        action="CARE_PARTNER_SIGNUP",
        target_type="profile",
        target_id=user.id,
        ip=ip,
        detail=f"Care Partner registered; email OTP {'sent' if email_sent else 'dev fallback'}.",
    )
    resp = {
        "ok": True,
        "user_id": user.id,
        "email": email,
        "email_sent": email_sent,
        "message": (
            f"We sent a 6-digit OTP to {email}. Enter it below — after this, your device is remembered!"
            if email_sent
            else "Account created! Enter the 6-digit OTP below (configure SMTP_* in Vercel for real email delivery)."
        ),
    }
    if email_err:
        resp["email_error"] = email_err
    if not email_sent:
        resp["dev_email_otp"] = email_otp
        resp["dev_verify_token"] = raw_verify
    elif APP_ENV == "development":
        resp["dev_verify_token"] = raw_verify
    return resp


@router.post("/auth/care-partner/verify-email")
def verify_care_partner_email(req: VerifyEmailRequest, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    now = utcnow()
    code_or_tok = req.token.strip()
    row = None
    # 1. Check 6-digit Email OTP if email provided
    if req.email and len(code_or_tok) == 6 and code_or_tok.isdigit():
        clean_em = req.email.lower().strip()
        row = (
            db.query(AuthToken)
            .filter(
                AuthToken.purpose == "email_verify_otp",
                AuthToken.target == clean_em,
                AuthToken.token_hash == hash_token(f"{clean_em}:{code_or_tok}"),
                AuthToken.used_at.is_(None),
            )
            .order_by(AuthToken.created_at.desc())
            .first()
        )
    # 2. Fallback: check classic verification token (preserves backward compatibility)
    if row is None:
        row = (
            db.query(AuthToken)
            .filter(
                AuthToken.purpose == "email_verify",
                AuthToken.token_hash == hash_token(code_or_tok),
                AuthToken.used_at.is_(None),
            )
            .first()
        )
    if not row or (ensure_utc(row.expires_at) or now) <= now:
        raise HTTPException(status_code=400, detail="Invalid or expired verification OTP/token.")

    user = db.query(Profile).filter(Profile.id == row.user_id, Profile.role == "care_partner").first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")

    row.used_at = now
    user.email_verified = True
    if user.status == "pending_verification":
        user.status = "active"
    db.commit()

    # Immediately create session + remembered device token so Care Partner enters directly without signing in again!
    access_token, sess = create_session(db, user, mfa_verified=True, ip=ip)
    device_tok = _issue_trusted_device(db, user, user.email or "")
    write_audit(
        db,
        actor_id=user.id,
        actor_role="care_partner",
        action="EMAIL_VERIFIED",
        target_type="profile",
        target_id=user.id,
        ip=ip,
        detail="Care Partner email verified, signed in, and device remembered.",
    )
    return {
        "ok": True,
        "message": "Email verified! Opening your Care Partner portal and remembering this device.",
        "access_token": access_token,
        "device_token": device_tok,
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "email": user.email,
            "phone": user.phone,
            "language": user.language,
        },
    }


@router.post("/auth/care-partner/login")
def login_care_partner(req: CarePartnerLogin, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    email = req.email.lower().strip()
    enforce_rate_limit(db, f"login:cp:{ip}:{email}", max_hits=10, window_seconds=300)

    user = db.query(Profile).filter(Profile.email == email, Profile.role == "care_partner").first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.status == "suspended":
        raise HTTPException(status_code=403, detail="Account is suspended.")
    if not user.email_verified:
        raise HTTPException(status_code=403, detail="Please verify your email before signing in.")

    mfa_ok = True
    if user.totp_enabled:
        if not req.totp_code or not verify_totp(user.totp_secret, req.totp_code):
            raise HTTPException(status_code=401, detail="Valid 6-digit TOTP authenticator code required.")

    token, sess = create_session(db, user, mfa_verified=mfa_ok, ip=ip)
    write_audit(
        db,
        actor_id=user.id,
        actor_role="care_partner",
        action="CARE_PARTNER_LOGIN",
        target_type="session",
        target_id=sess.id,
        ip=ip,
        detail="Care Partner signed in.",
    )
    device_tok = _issue_trusted_device(db, user, email)
    return {
        "access_token": token,
        "token_type": "bearer",
        "device_token": device_tok,
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "email": user.email,
            "phone": user.phone,
            "language": user.language,
            "totp_enabled": user.totp_enabled,
        },
    }


@router.post("/auth/care-partner/device-login")
def care_partner_device_login(req: CarePartnerDeviceLogin, request: Request, db: Session = Depends(get_db)):
    """Direct sign-in for a remembered Care Partner device."""
    email = req.email.lower().strip()
    ip = client_ip(request)
    enforce_rate_limit(db, f"devlogin:cp:{ip}:{email}", max_hits=20, window_seconds=300)

    now = utcnow()
    td = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.role == "care_partner",
            TrustedDevice.target == email,
            TrustedDevice.device_token_hash == hash_token(req.device_token.strip()),
            TrustedDevice.revoked_at.is_(None),
        )
        .first()
    )
    if not td or (ensure_utc(td.expires_at) or now) <= now:
        raise HTTPException(status_code=401, detail="Remembered device expired or not recognized. Please sign in normally.")

    user = db.query(Profile).filter(Profile.id == td.user_id, Profile.role == "care_partner").first()
    if not user or user.status == "suspended" or not user.email_verified:
        raise HTTPException(status_code=403, detail="Care Partner account unavailable.")

    td.last_used_at = now
    db.commit()

    token, sess = create_session(db, user, mfa_verified=True, ip=ip)
    write_audit(
        db,
        actor_id=user.id,
        actor_role="care_partner",
        action="CARE_PARTNER_DEVICE_LOGIN",
        target_type="session",
        target_id=sess.id,
        ip=ip,
        detail="Care Partner signed in directly via remembered device.",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "email": user.email,
            "phone": user.phone,
            "language": user.language,
            "totp_enabled": user.totp_enabled,
        },
    }


@router.post("/auth/care-partner/mfa/enroll")
def enroll_care_partner_mfa(
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    secret = generate_totp_secret()
    ctx.user.totp_secret = secret
    ctx.user.totp_enabled = False
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="MFA_ENROLL_STARTED",
        target_type="profile",
        target_id=ctx.user.id,
        ip=client_ip(request),
        detail="Generated TOTP MFA secret (awaiting code confirmation).",
    )
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(ctx.user.email or ctx.user.id, secret),
    }


@router.post("/auth/care-partner/mfa/confirm")
def confirm_care_partner_mfa(
    req: TotpVerifyRequest,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    if not verify_totp(ctx.user.totp_secret, req.code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code.")
    ctx.user.totp_enabled = True
    ctx.session.mfa_verified = True
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="MFA_ENABLED",
        target_type="profile",
        target_id=ctx.user.id,
        ip=client_ip(request),
        detail="Care Partner TOTP MFA enabled.",
    )
    return {"ok": True, "totp_enabled": True}


@router.post("/auth/reauth")
def fresh_reauth(
    req: ReauthRequest,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    enforce_rate_limit(db, f"reauth:{ctx.user.id}", max_hits=10, window_seconds=300)
    if not verify_password(req.password, ctx.user.password_hash):
        raise HTTPException(status_code=401, detail="Password verification failed.")
    ctx.session.reauth_at = utcnow()
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="FRESH_REAUTH",
        target_type="session",
        target_id=ctx.session.id,
        ip=ip,
        detail="Care Partner completed fresh password re-authentication.",
    )
    return {"ok": True, "reauth_valid_seconds": 600}


@router.post("/auth/password-reset/request")
def request_password_reset(req: PasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    email = req.email.lower().strip()
    enforce_rate_limit(db, f"pwreset:{ip}:{email}", max_hits=5, window_seconds=600)

    # Non-enumerating response: identical message whether account exists or not
    generic_message = "If an account exists for that email, a single-use password reset link has been issued."
    user = db.query(Profile).filter(Profile.email == email, Profile.role == "care_partner").first()
    if user:
        raw_tok = generate_token(32)
        db.add(
            AuthToken(
                user_id=user.id,
                purpose="password_reset",
                target=email,
                token_hash=hash_token(raw_tok),
                expires_at=utcnow() + timedelta(minutes=30),
            )
        )
        db.commit()
        write_audit(
            db,
            actor_id=user.id,
            actor_role="care_partner",
            action="PASSWORD_RESET_REQUESTED",
            target_type="profile",
            target_id=user.id,
            ip=ip,
            detail="Single-use 30m password reset token generated.",
        )
    return {"ok": True, "message": generic_message}


@router.post("/auth/password-reset/confirm")
def confirm_password_reset(req: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    enforce_rate_limit(db, f"pwreset:confirm:{ip}", max_hits=10, window_seconds=300)
    now = utcnow()
    row = (
        db.query(AuthToken)
        .filter(
            AuthToken.purpose == "password_reset",
            AuthToken.token_hash == hash_token(req.token.strip()),
            AuthToken.used_at.is_(None),
        )
        .first()
    )
    if not row or (ensure_utc(row.expires_at) or now) <= now:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token.")

    user = db.query(Profile).filter(Profile.id == row.user_id).first()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid reset token.")

    user.password_hash = hash_password(req.new_password)
    row.used_at = now
    # Revoke active sessions after password reset
    db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).update(
        {"revoked_at": now}
    )
    db.commit()
    write_audit(
        db,
        actor_id=user.id,
        actor_role=user.role,
        action="PASSWORD_RESET_COMPLETED",
        target_type="profile",
        target_id=user.id,
        ip=ip,
        detail="Password updated via single-use reset token; previous sessions revoked.",
    )
    return {"ok": True, "message": "Password updated. Please sign in with your new password."}


# --- Admin Auth (NO public signup; TOTP MFA mandatory; short 15m sessions) ---


@router.post("/auth/admin/login")
def admin_login(req: AdminLoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    email = req.email.lower().strip()
    enforce_rate_limit(db, f"login:admin:{ip}:{email}", max_hits=6, window_seconds=300)

    user = db.query(Profile).filter(Profile.email == email, Profile.role == "admin").first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid admin credentials.")
    if user.status == "suspended":
        raise HTTPException(status_code=403, detail="Admin account is suspended.")
    if not user.totp_enabled or not user.totp_secret:
        raise HTTPException(status_code=403, detail="Admin MFA is not enrolled. Contact a super admin.")

    mfa_verified = False
    if req.totp_code:
        if not verify_totp(user.totp_secret, req.totp_code):
            raise HTTPException(status_code=401, detail="Invalid TOTP MFA code.")
        mfa_verified = True

    token, sess = create_session(db, user, mfa_verified=mfa_verified, ip=ip)

    # Always email a 6-digit Admin OTP when MFA step is pending (no authenticator app required!)
    email_sent = False
    dev_admin_otp = None
    if not mfa_verified:
        admin_otp = generate_otp_code()
        db.add(
            AuthToken(
                user_id=user.id,
                purpose="admin_email_otp",
                target=email,
                token_hash=hash_token(f"{email}:{admin_otp}"),
                expires_at=utcnow() + timedelta(minutes=10),
            )
        )
        db.commit()
        email_sent, _ = _send_email_otp(
            email,
            "Sahaayak Admin Login — 6-Digit Email OTP",
            admin_otp,
            purpose_text="Admin login",
        )
        if not email_sent:
            dev_admin_otp = admin_otp

    write_audit(
        db,
        actor_id=user.id,
        actor_role="admin",
        action="ADMIN_LOGIN_MFA" if mfa_verified else "ADMIN_LOGIN_PENDING_MFA",
        target_type="session",
        target_id=sess.id,
        ip=ip,
        detail="Admin signed in (short 15m session).",
    )
    resp = {
        "access_token": token,
        "token_type": "bearer",
        "mfa_verified": mfa_verified,
        "mfa_required": not mfa_verified,
        "email_otp_sent": email_sent,
        "session_ttl_minutes": 15,
        "user": {
            "id": user.id,
            "role": user.role,
            "full_name": user.full_name,
            "email": user.email,
            "admin_level": user.admin_level,
        },
    }
    if dev_admin_otp:
        resp["dev_admin_otp"] = dev_admin_otp
    return resp


@router.post("/auth/admin/verify-mfa")
def admin_verify_mfa(
    req: TotpVerifyRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: Session = Depends(get_db),
):
    if ctx.user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    ip = client_ip(request)
    enforce_rate_limit(db, f"mfa:admin:{ctx.user.id}", max_hits=8, window_seconds=300)

    code = req.code.strip()
    now = utcnow()
    ok = False
    # 1. Check 6-digit Admin Email OTP
    otp_row = (
        db.query(AuthToken)
        .filter(
            AuthToken.purpose == "admin_email_otp",
            AuthToken.user_id == ctx.user.id,
            AuthToken.token_hash == hash_token(f"{(ctx.user.email or '').lower()}:{code}"),
            AuthToken.used_at.is_(None),
        )
        .order_by(AuthToken.created_at.desc())
        .first()
    )
    if otp_row and (ensure_utc(otp_row.expires_at) or now) > now:
        otp_row.used_at = now
        ok = True
    # 2. Also accept TOTP authenticator code if provided
    elif ctx.user.totp_secret and verify_totp(ctx.user.totp_secret, code):
        ok = True

    if not ok:
        raise HTTPException(status_code=401, detail="Invalid or expired 6-digit Admin OTP.")

    ctx.session.mfa_verified = True
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="admin",
        action="ADMIN_MFA_VERIFIED",
        target_type="session",
        target_id=ctx.session.id,
        ip=ip,
        detail="Admin completed mandatory Email OTP / MFA verification.",
    )
    return {"ok": True, "mfa_verified": True}


@router.get("/auth/me")
def auth_me(ctx: AuthContext = Depends(get_auth)):
    now = utcnow()
    reauth_dt = ensure_utc(ctx.session.reauth_at) or now
    return {
        "user": {
            "id": ctx.user.id,
            "role": ctx.user.role,
            "full_name": ctx.user.full_name,
            "email": ctx.user.email,
            "phone": ctx.user.phone,
            "language": ctx.user.language,
            "status": ctx.user.status,
            "admin_level": ctx.user.admin_level,
            "totp_enabled": ctx.user.totp_enabled,
        },
        "session": {
            "id": ctx.session.id,
            "mfa_verified": ctx.session.mfa_verified,
            "reauth_age_seconds": int((now - reauth_dt).total_seconds()),
            "expires_at": ensure_utc(ctx.session.expires_at).isoformat(),
        },
    }


@router.post("/auth/logout")
def auth_logout(request: Request, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    ctx.session.revoked_at = utcnow()
    db.commit()
    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role=ctx.user.role,
        action="LOGOUT",
        target_type="session",
        target_id=ctx.session.id,
        ip=client_ip(request),
        detail="Session revoked on sign out.",
    )
    return {"ok": True}


# --- Consent-First Linking Flow (Single-use hashed 48h invites & revocable consents) ---


@router.post("/invites")
def create_invite(
    req: CreateInviteRequest,
    request: Request,
    ctx: AuthContext = Depends(require_care_partner),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    assert_fresh_reauth(ctx)

    group: Optional[CareGroup] = None
    if req.group_id:
        group = db.query(CareGroup).filter(CareGroup.id == req.group_id).first()
        if not group:
            raise HTTPException(status_code=404, detail="Care group not found.")
        # Verify caller belongs to group as primary or created it
        caller_mem = (
            db.query(CareGroupMember)
            .filter(
                CareGroupMember.group_id == group.id,
                CareGroupMember.user_id == ctx.user.id,
                CareGroupMember.status == "active",
            )
            .first()
        )
        if group.created_by != ctx.user.id and (not caller_mem or caller_mem.member_role not in ("primary", "family")):
            raise HTTPException(status_code=403, detail="Only primary or family Care Partners can create invites for this group.")
    else:
        # Resolve target beneficiary if phone provided, else temporary placeholder bound on acceptance
        ben_id = ctx.user.id
        ben_phone = normalize_phone(req.beneficiary_phone) if req.beneficiary_phone else None
        if ben_phone:
            ben = db.query(Profile).filter(Profile.phone == ben_phone, Profile.role == "beneficiary").first()
            if ben:
                ben_id = ben.id
        group = CareGroup(
            name=(req.group_name or "Family Care Circle").strip(),
            beneficiary_id=ben_id,
            created_by=ctx.user.id,
        )
        db.add(group)
        db.commit()
        db.refresh(group)

    raw_token = generate_token(32)
    expires_at = utcnow() + timedelta(hours=48)
    scope_csv = ",".join(sorted(set(req.scope)))
    inv = Invite(
        group_id=group.id,
        beneficiary_phone=normalize_phone(req.beneficiary_phone) if req.beneficiary_phone else None,
        member_role=req.member_role,
        scope=scope_csv,
        token_hash=hash_token(raw_token),
        expires_at=expires_at,
        created_by=ctx.user.id,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="care_partner",
        action="INVITE_CREATED",
        target_type="invite",
        target_id=inv.id,
        ip=ip,
        detail=f"Created 48h single-use invite for role={req.member_role}, scope={scope_csv}.",
    )
    req_origin = str(request.base_url).rstrip("/")
    base_url = (
        req_origin
        if req_origin and ("localhost" not in req_origin and "127.0.0.1" not in req_origin)
        else APP_BASE_URL
    )
    return {
        "invite_id": inv.id,
        "group_id": group.id,
        "token": raw_token,
        "invite_url": f"{base_url}/beneficiary?invite={raw_token}",
        "expires_at": expires_at.isoformat(),
        "member_role": req.member_role,
        "scope": scope_csv.split(","),
    }


@router.get("/invites/{token}")
def preview_invite(token: str, db: Session = Depends(get_db)):
    now = utcnow()
    inv = db.query(Invite).filter(Invite.token_hash == hash_token(token.strip())).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Invite link not found.")
    if inv.used_at is not None:
        raise HTTPException(status_code=410, detail="This invite link has already been used.")
    if (ensure_utc(inv.expires_at) or now) <= now:
        raise HTTPException(status_code=410, detail="This invite link has expired.")

    creator = db.query(Profile).filter(Profile.id == inv.created_by).first()
    group = db.query(CareGroup).filter(CareGroup.id == inv.group_id).first()
    scopes = [s for s in inv.scope.split(",") if s]
    scope_descriptions = {
        "doses": "Medicine schedule, doses taken, and tablet stock",
        "alerts": "Missed-dose and emergency alerts",
        "checkins": "How you feel check-ins",
        "doctors": "Doctors and hospital details",
        "appointments": "Past and upcoming appointment timeline",
        "profile": "Age, diet, conditions, and accessibility preferences",
    }
    return {
        "invite_id": inv.id,
        "group_name": group.name if group else "Family Care Circle",
        "care_partner_name": creator.full_name if creator else "Care Partner",
        "care_partner_email": creator.email if creator else "",
        "member_role": inv.member_role,
        "scope": scopes,
        "plain_language_summary": [scope_descriptions.get(s, s) for s in scopes],
        "expires_at": ensure_utc(inv.expires_at).isoformat(),
    }


@router.post("/invites/{token}/respond")
def respond_invite(
    token: str,
    req: RespondInviteRequest,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    now = utcnow()
    inv = db.query(Invite).filter(Invite.token_hash == hash_token(token.strip())).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Invite link not found.")
    if inv.used_at is not None:
        raise HTTPException(status_code=410, detail="Invite token has already been used.")
    if (ensure_utc(inv.expires_at) or now) <= now:
        raise HTTPException(status_code=410, detail="Invite token has expired.")

    if inv.beneficiary_phone and ctx.user.phone and inv.beneficiary_phone != ctx.user.phone:
        raise HTTPException(status_code=403, detail="This invite was created for a different phone number.")

    inv.used_at = now
    if req.decision == "decline":
        db.commit()
        write_audit(
            db,
            actor_id=ctx.user.id,
            actor_role="beneficiary",
            action="INVITE_DECLINED",
            target_type="invite",
            target_id=inv.id,
            ip=ip,
            detail="Beneficiary declined linking invite. No consent or membership created.",
        )
        return {"ok": True, "decision": "declined", "message": "Request declined. Nothing was shared."}

    group = db.query(CareGroup).filter(CareGroup.id == inv.group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Care group not found.")

    # Bind group to this beneficiary if it was created as a placeholder
    if group.beneficiary_id == inv.created_by:
        group.beneficiary_id = ctx.user.id

    # Create or reactivate CareGroupMember for the inviting Care Partner
    member = (
        db.query(CareGroupMember)
        .filter(CareGroupMember.group_id == group.id, CareGroupMember.user_id == inv.created_by)
        .first()
    )
    if member:
        member.member_role = inv.member_role
        member.status = "active"
    else:
        member = CareGroupMember(
            group_id=group.id,
            user_id=inv.created_by,
            member_role=inv.member_role,
            status="active",
        )
        db.add(member)

    consent = Consent(
        beneficiary_id=ctx.user.id,
        grantee_id=inv.created_by,
        group_id=group.id,
        scope=inv.scope,
        granted_at=now,
        revoked_at=None,
    )
    db.add(consent)
    db.commit()
    db.refresh(consent)

    write_audit(
        db,
        actor_id=ctx.user.id,
        actor_role="beneficiary",
        action="CONSENT_GRANTED",
        target_type="consent",
        target_id=consent.id,
        ip=ip,
        detail=f"Beneficiary agreed to link Care Partner {inv.created_by} ({inv.member_role}) with scope {inv.scope}.",
    )
    return {
        "ok": True,
        "decision": "agreed",
        "consent_id": consent.id,
        "group_id": group.id,
        "scope": inv.scope.split(","),
    }


@router.get("/consents")
def list_beneficiary_consents(
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(Consent)
        .filter(Consent.beneficiary_id == ctx.user.id)
        .order_by(Consent.granted_at.desc())
        .all()
    )
    result = []
    for c in rows:
        grantee = db.query(Profile).filter(Profile.id == c.grantee_id).first()
        member = (
            db.query(CareGroupMember)
            .filter(CareGroupMember.group_id == c.group_id, CareGroupMember.user_id == c.grantee_id)
            .first()
            if c.group_id
            else None
        )
        result.append(
            {
                "id": c.id,
                "grantee_id": c.grantee_id,
                "grantee_name": grantee.full_name if grantee else "Care Partner",
                "grantee_email": grantee.email if grantee else "",
                "member_role": member.member_role if member else "family",
                "scope": [s for s in (c.scope or "").split(",") if s],
                "granted_at": ensure_utc(c.granted_at).isoformat(),
                "revoked_at": ensure_utc(c.revoked_at).isoformat() if c.revoked_at else None,
                "active": c.revoked_at is None,
            }
        )
    return {"consents": result}


@router.post("/consents/{consent_id}/revoke")
def revoke_consent(
    consent_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_beneficiary),
    db: Session = Depends(get_db),
):
    c = (
        db.query(Consent)
        .filter(Consent.id == consent_id, Consent.beneficiary_id == ctx.user.id)
        .first()
    )
    if not c:
        raise HTTPException(status_code=404, detail="Consent record not found.")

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
        actor_role="beneficiary",
        action="CONSENT_REVOKED",
        target_type="consent",
        target_id=c.id,
        ip=client_ip(request),
        detail=f"Beneficiary revoked access for Care Partner {c.grantee_id}. Access blocked immediately.",
    )
    return {"ok": True, "revoked_at": now.isoformat()}
