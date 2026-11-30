"""
Sahaayak — Database Layer (SQLAlchemy 2.0)
Serverless-safe persistent storage: uses Supabase Postgres via DATABASE_URL
when configured, or falls back to local SQLite for zero-config Docker/local dev.
Every primary key is a random UUID (never sequential integers).
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

BASE_DIR = Path(__file__).resolve().parent


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


def _resolve_database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://") :]
        return url
    # On Vercel serverless read-only filesystem, use /tmp
    if os.getenv("VERCEL") or not os.access(BASE_DIR, os.W_OK):
        return "sqlite:////tmp/sahaayak.db"
    return f"sqlite:///{(BASE_DIR / 'sahaayak.db').as_posix()}"


DATABASE_URL = _resolve_database_url()
IS_SQLITE = DATABASE_URL.startswith("sqlite")

engine_kwargs = {"pool_pre_ping": True}
if IS_SQLITE:
    engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class Profile(Base):
    __tablename__ = "profiles"

    id = Column(String(36), primary_key=True, default=new_uuid)
    role = Column(String(20), nullable=False, index=True)  # beneficiary | care_partner | admin
    full_name = Column(String(120), nullable=False)
    phone = Column(String(32), unique=True, nullable=True, index=True)
    email = Column(String(160), unique=True, nullable=True, index=True)
    password_hash = Column(String(200), nullable=True)
    email_verified = Column(Boolean, nullable=False, default=False)
    totp_secret = Column(String(64), nullable=True)
    totp_enabled = Column(Boolean, nullable=False, default=False)
    language = Column(String(8), nullable=False, default="en")
    status = Column(String(32), nullable=False, default="active")  # active | pending_verification | suspended
    admin_level = Column(String(20), nullable=True)  # super | support | read_only
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class BeneficiaryProfile(Base):
    __tablename__ = "beneficiary_profiles"

    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), primary_key=True)
    age = Column(Integer, nullable=True, default=72)
    height_cm = Column(Integer, nullable=True)
    weight_kg = Column(Float, nullable=True)
    city = Column(String(80), nullable=False, default="Hyderabad")
    personal_info = Column(Text, nullable=False, default="")
    conditions = Column(Text, nullable=False, default="")
    health_flags_json = Column(Text, nullable=False, default="[]")
    food_allergies = Column(Text, nullable=False, default="")
    diet = Column(Text, nullable=False, default="")
    is_disabled = Column(Boolean, nullable=False, default=False)
    disability_category = Column(String(32), nullable=False, default="None")
    disability_details = Column(Text, nullable=False, default="")
    relation_honorific = Column(String(60), nullable=False, default="")
    current_bp = Column(String(40), nullable=False, default="")
    current_sugar = Column(String(40), nullable=False, default="")
    missing_reports_json = Column(Text, nullable=False, default="[]")
    family_qr_token = Column(String(64), nullable=False, default="")
    onboarding_completed = Column(Boolean, nullable=False, default=False)
    vision_theme = Column(String(32), nullable=False, default="warm")
    font_scale = Column(String(16), nullable=False, default="large")
    emergency_contacts_json = Column(Text, nullable=False, default="[]")
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class CareGroup(Base):
    __tablename__ = "care_groups"

    id = Column(String(36), primary_key=True, default=new_uuid)
    name = Column(String(120), nullable=False)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by = Column(String(36), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class CareGroupMember(Base):
    __tablename__ = "care_group_members"
    __table_args__ = (UniqueConstraint("group_id", "user_id", name="uq_group_member"),)

    id = Column(String(36), primary_key=True, default=new_uuid)
    group_id = Column(String(36), ForeignKey("care_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    member_role = Column(String(20), nullable=False, default="primary")  # primary | family | view_only
    status = Column(String(20), nullable=False, default="active")  # active | revoked | removed
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class Invite(Base):
    __tablename__ = "invites"

    id = Column(String(36), primary_key=True, default=new_uuid)
    group_id = Column(String(36), ForeignKey("care_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    beneficiary_phone = Column(String(32), nullable=True)
    member_role = Column(String(20), nullable=False, default="primary")
    scope = Column(String(200), nullable=False, default="doses,alerts,checkins,doctors,appointments")
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String(36), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class Consent(Base):
    __tablename__ = "consents"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    grantee_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id = Column(String(36), ForeignKey("care_groups.id", ondelete="SET NULL"), nullable=True)
    relation = Column(String(60), nullable=False, default="Family Member")
    scope = Column(String(200), nullable=False, default="doses,alerts,checkins,doctors,appointments")
    granted_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class Document(Base):
    __tablename__ = "documents"

    id = Column(String(36), primary_key=True, default=new_uuid)
    owner_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(160), nullable=False)
    doc_type = Column(String(40), nullable=False, default="prescription")
    health_issue = Column(String(120), nullable=False, default="")
    verification_status = Column(String(32), nullable=False, default="unverified")
    verification_summary = Column(Text, nullable=False, default="")
    mime_type = Column(String(80), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    storage_path = Column(String(300), unique=True, nullable=False)
    uploaded_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class DocumentShare(Base):
    __tablename__ = "document_shares"
    __table_args__ = (UniqueConstraint("document_id", "user_id", name="uq_doc_share"),)

    id = Column(String(36), primary_key=True, default=new_uuid)
    document_id = Column(String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    shared_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class Doctor(Base):
    __tablename__ = "doctors"

    id = Column(String(36), primary_key=True, default=new_uuid)
    group_id = Column(String(36), ForeignKey("care_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    hospital = Column(String(160), nullable=False)
    speciality = Column(String(100), nullable=False, default="")
    issue = Column(String(120), nullable=False, default="")
    phone = Column(String(40), nullable=False, default="")
    notes = Column(Text, nullable=False, default="")
    added_by = Column(String(36), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class Appointment(Base):
    __tablename__ = "appointments"

    id = Column(String(36), primary_key=True, default=new_uuid)
    group_id = Column(String(36), ForeignKey("care_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    doctor_id = Column(String(36), ForeignKey("doctors.id", ondelete="SET NULL"), nullable=True)
    issue = Column(String(120), nullable=False, default="")
    last_visit = Column(String(80), nullable=False, default="")
    next_visit = Column(String(80), nullable=False, default="")
    notes = Column(Text, nullable=False, default="")
    added_by = Column(String(36), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class Medicine(Base):
    __tablename__ = "medicines"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    code = Column(String(24), nullable=True)  # m1, m2, m3 for demo compatibility
    name = Column(String(120), nullable=False)
    generic = Column(String(120), nullable=False, default="")
    issue_group = Column(String(120), nullable=False, default="General")
    slot = Column(String(40), nullable=False, default="Morning")
    icon = Column(String(16), nullable=False, default="☀️")
    schedule_time = Column(String(32), nullable=False, default="8:00 AM")
    instruction = Column(String(200), nullable=False, default="")
    stock = Column(Integer, nullable=False, default=10)
    max_stock = Column(Integer, nullable=False, default=30)
    low_threshold = Column(Integer, nullable=False, default=5)
    status = Column(String(32), nullable=False, default="pending")
    confidence = Column(String(32), nullable=False, default="Pending")
    last_updated = Column(String(80), nullable=False, default="")
    next_due_at = Column(DateTime(timezone=True), nullable=True)


class DoseLog(Base):
    __tablename__ = "doses"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    medicine_id = Column(String(36), ForeignKey("medicines.id", ondelete="CASCADE"), nullable=False, index=True)
    event = Column(String(32), nullable=False)  # taken | not_yet | no_response | followup_confirmed
    confidence = Column(String(32), nullable=False, default="Heard")
    transcript = Column(Text, nullable=False, default="")
    escalation_step = Column(String(120), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class CheckinLog(Base):
    __tablename__ = "checkins"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    feeling = Column(String(32), nullable=False)  # Good | Okay | Not well | Very unwell
    source = Column(String(32), nullable=False, default="adhoc")
    spoken_text = Column(Text, nullable=False, default="")
    emergency_triggered = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="warning")  # info | warning | critical
    kind = Column(String(32), nullable=False, default="dose")  # dose | emergency | stock | checkin
    title = Column(String(200), nullable=False)
    detail = Column(Text, nullable=False)
    target = Column(String(160), nullable=False, default="")
    channel = Column(String(32), nullable=False, default="sms")  # sms | call | voice_push
    delivery_status = Column(String(20), nullable=False, default="sent")  # queued | sent | failed | retried
    retry_count = Column(Integer, nullable=False, default=0)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(String(36), primary_key=True, default=new_uuid)
    actor_id = Column(String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_role = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(40), nullable=False, default="")
    target_id = Column(String(64), nullable=False, default="", index=True)
    reason = Column(Text, nullable=False, default="")
    ip = Column(String(64), nullable=False, default="")
    detail = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class RequestLog(Base):
    __tablename__ = "request_log"
    __table_args__ = (Index("idx_reqlog_created", "created_at"),)

    id = Column(String(36), primary_key=True, default=new_uuid)
    path = Column(String(200), nullable=False, index=True)
    method = Column(String(12), nullable=False)
    status = Column(Integer, nullable=False)
    ms = Column(Float, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class ReminderLog(Base):
    __tablename__ = "reminder_log"

    id = Column(String(36), primary_key=True, default=new_uuid)
    beneficiary_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=True, index=True)
    medicine_id = Column(String(36), ForeignKey("medicines.id", ondelete="SET NULL"), nullable=True)
    due_at = Column(DateTime(timezone=True), nullable=False)
    fired_at = Column(DateTime(timezone=True), nullable=False)
    channel = Column(String(32), nullable=False, default="voice_push")
    status = Column(String(32), nullable=False, default="sent")
    detail = Column(Text, nullable=False, default="")


class AuthToken(Base):
    __tablename__ = "auth_tokens"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=True, index=True)
    purpose = Column(String(32), nullable=False)  # otp | email_verify | password_reset
    target = Column(String(160), nullable=False, default="", index=True)
    token_hash = Column(String(128), nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)
    mfa_verified = Column(Boolean, nullable=False, default=False)
    reauth_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    ip = Column(String(64), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)  # beneficiary | care_partner (never admin)
    target = Column(String(160), nullable=False, index=True)  # normalized phone or email
    device_token_hash = Column(String(128), unique=True, nullable=False, index=True)
    device_label = Column(String(120), nullable=False, default="Remembered Browser")
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class RateLimit(Base):
    __tablename__ = "rate_limits"

    id = Column(String(36), primary_key=True, default=new_uuid)
    bucket_key = Column(String(160), unique=True, nullable=False, index=True)
    window_start = Column(DateTime(timezone=True), nullable=False)
    count = Column(Integer, nullable=False, default=1)


class DemoStateStore(Base):
    """Persists the Split Live Demo state in DB (zero in-memory state on Vercel)."""

    __tablename__ = "demo_state_store"

    id = Column(String(36), primary_key=True, default=new_uuid)
    key = Column(String(64), unique=True, nullable=False, index=True)
    payload_json = Column(Text, nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    # Safe additive column migration for existing SQLite/Postgres databases
    from sqlalchemy import inspect, text

    try:
        insp = inspect(engine)
        if "beneficiary_profiles" in insp.get_table_names():
            existing = {c["name"] for c in insp.get_columns("beneficiary_profiles")}
            additions = [
                ("height_cm", "INTEGER"),
                ("weight_kg", "FLOAT"),
                ("health_flags_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("food_allergies", "TEXT NOT NULL DEFAULT ''"),
                ("is_disabled", "BOOLEAN NOT NULL DEFAULT 0" if IS_SQLITE else "BOOLEAN NOT NULL DEFAULT FALSE"),
                ("disability_details", "TEXT NOT NULL DEFAULT ''"),
                ("relation_honorific", "VARCHAR(60) NOT NULL DEFAULT ''"),
                ("current_bp", "VARCHAR(40) NOT NULL DEFAULT ''"),
                ("current_sugar", "VARCHAR(40) NOT NULL DEFAULT ''"),
                ("missing_reports_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("family_qr_token", "VARCHAR(64) NOT NULL DEFAULT ''"),
                ("onboarding_completed", "BOOLEAN NOT NULL DEFAULT 0" if IS_SQLITE else "BOOLEAN NOT NULL DEFAULT FALSE"),
            ]
            with engine.begin() as conn:
                for col_name, col_def in additions:
                    if col_name not in existing:
                        conn.execute(text(f"ALTER TABLE beneficiary_profiles ADD COLUMN {col_name} {col_def}"))
        if "documents" in insp.get_table_names():
            existing_doc = {c["name"] for c in insp.get_columns("documents")}
            doc_adds = [
                ("health_issue", "VARCHAR(120) NOT NULL DEFAULT ''"),
                ("verification_status", "VARCHAR(32) NOT NULL DEFAULT 'unverified'"),
                ("verification_summary", "TEXT NOT NULL DEFAULT ''"),
            ]
            with engine.begin() as conn:
                for col_name, col_def in doc_adds:
                    if col_name not in existing_doc:
                        conn.execute(text(f"ALTER TABLE documents ADD COLUMN {col_name} {col_def}"))
        if "medicines" in insp.get_table_names():
            existing_med = {c["name"] for c in insp.get_columns("medicines")}
            if "issue_group" not in existing_med:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE medicines ADD COLUMN issue_group VARCHAR(120) NOT NULL DEFAULT 'General'"))
        if "consents" in insp.get_table_names():
            existing_con = {c["name"] for c in insp.get_columns("consents")}
            if "relation" not in existing_con:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE consents ADD COLUMN relation VARCHAR(60) NOT NULL DEFAULT 'Family Member'"))
    except Exception as exc:
        print("Migration check skipped:", exc)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
