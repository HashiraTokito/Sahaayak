"""
Sahaayak — Phase 4 Seed Script
Creates (idempotently):
  - 1 Super Admin (with TOTP MFA enabled + prints Authenticator setup URI & code)
  - 1 Beneficiary (Lakshmi Devi, +919848000001, dev test OTP: 123456)
  - 2 Care Partners:
      * Ravi Kumar (ravi@sahaayak.in, primary)
      * Meera Devi (meera@sahaayak.in, view_only)
  - 1 Family Care Group with active consents
  - Sample doctors, appointments, medicines, doses, check-in, reminder logs, and alerts
"""
from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path

# Load .env if present
BASE_DIR = Path(__file__).resolve().parent
env_file = BASE_DIR / ".env"
if env_file.is_file():
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

from db import (  # noqa: E402
    Alert,
    Appointment,
    BeneficiaryProfile,
    CareGroup,
    CareGroupMember,
    CheckinLog,
    Consent,
    Doctor,
    DoseLog,
    Medicine,
    Profile,
    ReminderLog,
    SessionLocal,
    init_db,
    utcnow,
)
from security import (  # noqa: E402
    build_totp_uri,
    generate_totp_code,
    generate_totp_secret,
    hash_password,
    write_audit,
)


def seed() -> None:
    init_db()
    db = SessionLocal()
    try:
        now = utcnow()

        # 1. Super Admin (NO public signup; created strictly via seed script)
        admin_email = os.getenv("ADMIN_SEED_EMAIL", "admin@sahaayak.in").strip().lower()
        admin_pass = os.getenv("ADMIN_SEED_PASSWORD", "ChangeMe-Sahaayak-Admin-2026!").strip()
        admin_totp = os.getenv("ADMIN_SEED_TOTP_SECRET", "").strip() or generate_totp_secret()

        admin = db.query(Profile).filter(Profile.email == admin_email).first()
        if not admin:
            admin = Profile(
                role="admin",
                full_name="Sahaayak Super Admin",
                email=admin_email,
                password_hash=hash_password(admin_pass),
                email_verified=True,
                totp_secret=admin_totp,
                totp_enabled=True,
                language="en",
                status="active",
                admin_level="super",
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            print(f"[SEED] Created Admin: {admin_email}")
        else:
            admin_totp = admin.totp_secret or admin_totp
            print(f"[SEED] Admin already exists: {admin_email}")

        # 2. Beneficiary: Lakshmi Devi (+919848000001)
        ben = db.query(Profile).filter(Profile.phone == "+919848000001").first()
        if not ben:
            ben = Profile(
                role="beneficiary",
                full_name="Lakshmi Devi",
                phone="+919848000001",
                language="te",
                status="active",
            )
            db.add(ben)
            db.commit()
            db.refresh(ben)
            db.add(
                BeneficiaryProfile(
                    user_id=ben.id,
                    age=72,
                    height_cm=155,
                    weight_kg=62.0,
                    city="Hyderabad",
                    personal_info="Prefers Telugu or simple English; takes morning walk at 7 AM.",
                    conditions="BP (Blood Pressure), Sugar (Diabetes)",
                    health_flags_json=json.dumps(["BP (Blood Pressure)", "Sugar (Diabetes)"]),
                    food_allergies="No food allergies",
                    diet="Low salt for BP, less rice and no sweets. Prefer jowar roti, vegetables, dal, curd, 8 glasses water daily.",
                    is_disabled=False,
                    disability_category="None",
                    disability_details="",
                    onboarding_completed=True,
                    vision_theme="warm",
                    font_scale="large",
                    emergency_contacts_json=json.dumps(
                        [
                            {"name": "Dr. Srinivas Rao (Care Hospital)", "phone": "+919848012345"},
                            {"name": "Ravi Kumar (Son, Bengaluru)", "phone": "+919886054321"},
                        ]
                    ),
                )
            )
            db.commit()
            print("[SEED] Created Beneficiary: Lakshmi Devi (+919848000001)")

        # 3. Care Partner 1: Ravi Kumar (primary)
        ravi = db.query(Profile).filter(Profile.email == "ravi@sahaayak.in").first()
        if not ravi:
            ravi = Profile(
                role="care_partner",
                full_name="Ravi Kumar",
                email="ravi@sahaayak.in",
                phone="+919886054321",
                password_hash=hash_password("CarePartner-Ravi-2026!"),
                email_verified=True,
                language="en",
                status="active",
            )
            db.add(ravi)
            db.commit()
            db.refresh(ravi)
            print("[SEED] Created Care Partner (primary): ravi@sahaayak.in")

        # 4. Care Partner 2: Meera Devi (view_only)
        meera = db.query(Profile).filter(Profile.email == "meera@sahaayak.in").first()
        if not meera:
            meera = Profile(
                role="care_partner",
                full_name="Meera Devi",
                email="meera@sahaayak.in",
                phone="+919886054322",
                password_hash=hash_password("CarePartner-Meera-2026!"),
                email_verified=True,
                language="te",
                status="active",
            )
            db.add(meera)
            db.commit()
            db.refresh(meera)
            print("[SEED] Created Care Partner (view_only): meera@sahaayak.in")

        # 5. Care Group + Members + Consents
        group = db.query(CareGroup).filter(CareGroup.beneficiary_id == ben.id).first()
        if not group:
            group = CareGroup(
                name="Lakshmi Family Care Circle",
                beneficiary_id=ben.id,
                created_by=ravi.id,
            )
            db.add(group)
            db.commit()
            db.refresh(group)

            full_scope = "alerts,appointments,checkins,doctors,doses,profile"
            for cp, mrole in [(ravi, "primary"), (meera, "view_only")]:
                db.add(CareGroupMember(group_id=group.id, user_id=cp.id, member_role=mrole, status="active"))
                db.add(
                    Consent(
                        beneficiary_id=ben.id,
                        grantee_id=cp.id,
                        group_id=group.id,
                        scope=full_scope,
                        granted_at=now,
                    )
                )
            db.commit()
            print("[SEED] Linked Lakshmi with Ravi (primary) and Meera (view_only)")

        # 6. Medicines + Sample Doses + Reminder Logs
        if db.query(Medicine).filter(Medicine.beneficiary_id == ben.id).count() == 0:
            m1 = Medicine(
                beneficiary_id=ben.id,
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
                status="taken",
                confidence="Did it",
                last_updated="Today 8:02 AM",
                next_due_at=now - timedelta(minutes=2),  # Ready for /api/cron/tick demo
            )
            m2 = Medicine(
                beneficiary_id=ben.id,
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
                next_due_at=now + timedelta(hours=3),
            )
            m3 = Medicine(
                beneficiary_id=ben.id,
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
            )
            db.add_all([m1, m2, m3])
            db.commit()
            db.refresh(m1)
            db.refresh(m2)

            db.add(
                DoseLog(
                    beneficiary_id=ben.id,
                    medicine_id=m1.id,
                    event="taken",
                    confidence="Did it",
                    transcript="ayyindi",
                )
            )
            db.add(
                CheckinLog(
                    beneficiary_id=ben.id,
                    feeling="Good",
                    source="weekly_checkin",
                    spoken_text="Feeling good after morning walk",
                )
            )
            # Sample on-time reminder + one >30s late reminder for Admin dashboard visibility
            db.add(
                ReminderLog(
                    beneficiary_id=ben.id,
                    medicine_id=m1.id,
                    due_at=now - timedelta(hours=2, seconds=5),
                    fired_at=now - timedelta(hours=2),
                    channel="voice_push",
                    status="sent",
                    detail="Morning BP Tablet reminder delivered on time.",
                )
            )
            db.add(
                ReminderLog(
                    beneficiary_id=ben.id,
                    medicine_id=m2.id,
                    due_at=now - timedelta(hours=1, seconds=48),
                    fired_at=now - timedelta(hours=1),
                    channel="voice_push",
                    status="sent",
                    detail="Afternoon Sugar Tablet reminder delayed by 48s (late flag demo).",
                )
            )
            db.add(
                Alert(
                    beneficiary_id=ben.id,
                    severity="warning",
                    kind="dose",
                    title="Sample Failed SMS Delivery (Test Retry)",
                    detail="Initial SMS carrier timeout for afternoon reminder — ready to test Retry in Admin.",
                    target="Ravi Kumar",
                    channel="sms",
                    delivery_status="failed",
                )
            )
            db.commit()
            print("[SEED] Created 3 medicines, sample doses, reminder logs, and demo alert")

        # 7. Sample Doctors & Appointments
        if db.query(Doctor).filter(Doctor.group_id == group.id).count() == 0:
            d1 = Doctor(
                group_id=group.id,
                name="Dr. Srinivas Rao",
                hospital="Care Hospital, Banjara Hills",
                speciality="Internal Medicine & Diabetology",
                issue="BP & Blood Sugar",
                phone="+91 98480 12345",
                notes="Primary physician. Fasting blood test before next visit.",
                added_by=ravi.id,
            )
            d2 = Doctor(
                group_id=group.id,
                name="Dr. Anitha Reddy",
                hospital="LV Prasad Eye Institute, Hyderabad",
                speciality="Ophthalmology",
                issue="Routine Vision Check",
                phone="+91 98480 67890",
                notes="Annual cataract and retina screening.",
                added_by=ravi.id,
            )
            db.add_all([d1, d2])
            db.commit()
            db.refresh(d1)
            db.refresh(d2)

            db.add_all(
                [
                    Appointment(
                        group_id=group.id,
                        doctor_id=d1.id,
                        issue="BP & Diabetes Follow-up",
                        last_visit="5 Nov 2026",
                        next_visit="5 Dec 2026 · 10:00 AM",
                        notes="Bring old reports. Do not eat before blood test.",
                        added_by=ravi.id,
                    ),
                    Appointment(
                        group_id=group.id,
                        doctor_id=d2.id,
                        issue="Annual Eye Check",
                        last_visit="12 Aug 2026",
                        next_visit="15 Feb 2027 · 11:30 AM",
                        notes="Carry current reading glasses.",
                        added_by=ravi.id,
                    ),
                ]
            )
            db.commit()
            print("[SEED] Created 2 sample doctors and 2 appointments")

        write_audit(
            db,
            actor_id=admin.id,
            actor_role="admin",
            action="SEED_COMPLETED",
            target_type="system",
            target_id="seed",
            detail="Seeded Admin, Beneficiary (Lakshmi), 2 Care Partners, doctors, appointments, and doses.",
        )

        print("\n================ ADMIN MFA SETUP ================")
        print(f"Admin Email   : {admin_email}")
        print(f"Admin Password: {admin_pass}")
        print(f"TOTP Secret   : {admin_totp}")
        print(f"otpauth URI   : {build_totp_uri(admin_email, admin_totp)}")
        print(f"Current Code  : {generate_totp_code(admin_totp)}")
        print("Steps: Open Google Authenticator / Authy -> '+' -> Enter setup key -> paste TOTP Secret above.")
        print("=================================================\n")
        print("Beneficiary   : +919848000001 (Dev test OTP: 123456)")
        print("Care Partner 1: ravi@sahaayak.in / CarePartner-Ravi-2026! (primary)")
        print("Care Partner 2: meera@sahaayak.in / CarePartner-Meera-2026! (view_only)")
    finally:
        db.close()


if __name__ == "__main__":
    seed()
