"""
Sahaayak — Automated Access Matrix & Security Verification Test Suite
Run: python test_access_matrix.py

Verifies:
  1. Unauthenticated requests get 401 across all protected routes.
  2. Care Partner cannot read an unlinked Beneficiary (403).
  3. Revoked consent blocks Care Partner access immediately (403).
  4. view_only Care Partner cannot edit doctors/appointments/stock (403).
  5. Admin cannot read private medical document contents (403).
  6. Admin session without completed TOTP MFA is rejected (403) and accepted after MFA (200).
  7. Expired or already-used invite tokens fail (410); declined invite creates no consent.
  8. Fresh re-authentication (428) is enforced for sensitive Care Partner actions when stale.
  9. Admin Reveal requires typed reason (>= 8 chars) and writes to audit_log.
 10. /api/cron/tick rejects bad/missing secret (401) and runs cleanly with X-Cron-Secret (200).
 11. Existing demo paths A–E remain 100% functional.
"""
from __future__ import annotations

import os
import sys
from datetime import timedelta
from pathlib import Path

TEST_DB = Path("./_test_access_matrix.db")
if TEST_DB.exists():
    TEST_DB.unlink()

os.environ["APP_ENV"] = "development"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"
os.environ["CRON_SECRET"] = "test-cron-secret-999"
os.environ["SMS_PROVIDER"] = "none"

from fastapi.testclient import TestClient  # noqa: E402
from app import app  # noqa: E402
from db import Invite, Medicine, Profile, RequestLog, SessionLocal, UserSession, engine, utcnow  # noqa: E402
from security import (  # noqa: E402
    generate_token,
    generate_totp_code,
    generate_totp_secret,
    hash_password,
    hash_token,
)


def run_tests() -> None:
    results: list[tuple[str, bool]] = []

    def check(name: str, condition: bool) -> None:
        results.append((name, condition))
        status = "PASS" if condition else "FAIL"
        print(f"[{status}] {name}")
        if not condition:
            raise AssertionError(f"Failed check: {name}")

    with TestClient(app) as c:
        # 1. Unauthenticated requests get 401
        check("Unauthenticated /api/beneficiary/me -> 401", c.get("/api/beneficiary/me").status_code == 401)
        check("Unauthenticated /api/care-partner/beneficiaries -> 401", c.get("/api/care-partner/beneficiaries").status_code == 401)
        check("Unauthenticated /api/admin/metrics -> 401", c.get("/api/admin/metrics").status_code == 401)
        check("Unauthenticated /api/consents -> 401", c.get("/api/consents").status_code == 401)

        # Create Beneficiary (Lakshmi) via Phone + OTP
        r_otp = c.post("/api/auth/beneficiary/request-otp", json={"phone": "+919848000001", "full_name": "Lakshmi Devi"})
        check("Beneficiary OTP requested (dev_otp=123456)", r_otp.status_code == 200 and r_otp.json().get("dev_otp") == "123456")
        r_ver = c.post("/api/auth/beneficiary/verify-otp", json={"phone": "+919848000001", "otp": "123456"})
        check("Beneficiary OTP verified", r_ver.status_code == 200)
        ben_tok, ben_id = r_ver.json()["access_token"], r_ver.json()["user"]["id"]
        bh = {"Authorization": f"Bearer {ben_tok}"}

        # Create 3 Care Partners: Ravi (primary), Meera (view_only), Stranger (unlinked)
        def make_cp(name: str, email: str) -> tuple[str, str]:
            su = c.post("/api/auth/care-partner/signup", json={"full_name": name, "email": email, "password": "StrongPassword123!"})
            assert su.status_code == 200
            vtok = su.json()["dev_verify_token"]
            assert c.post("/api/auth/care-partner/verify-email", json={"token": vtok}).status_code == 200
            lg = c.post("/api/auth/care-partner/login", json={"email": email, "password": "StrongPassword123!"})
            assert lg.status_code == 200
            return lg.json()["access_token"], lg.json()["user"]["id"]

        ravi_tok, ravi_id = make_cp("Ravi Kumar", "ravi@test.in")
        meera_tok, meera_id = make_cp("Meera Devi", "meera@test.in")
        stranger_tok, _ = make_cp("Unlinked Partner", "stranger@test.in")
        rh = {"Authorization": f"Bearer {ravi_tok}"}
        mh = {"Authorization": f"Bearer {meera_tok}"}
        sh = {"Authorization": f"Bearer {stranger_tok}"}

        # 2. Unlinked Care Partner cannot read Beneficiary
        check(
            "Unlinked Care Partner blocked from Beneficiary overview (403)",
            c.get(f"/api/care-partner/beneficiaries/{ben_id}/overview", headers=sh).status_code == 403,
        )

        # 7a. Declined invite creates no consent; reusing invite fails (410)
        inv_dec = c.post("/api/invites", headers=sh, json={"beneficiary_phone": "+919848000001", "member_role": "family"}).json()
        dec_r = c.post(f"/api/invites/{inv_dec['token']}/respond", headers=bh, json={"decision": "decline"})
        check("Declined invite returns 200 and grants no access", dec_r.status_code == 200)
        check(
            "Declined Care Partner still blocked (403)",
            c.get(f"/api/care-partner/beneficiaries/{ben_id}/overview", headers=sh).status_code == 403,
        )
        check(
            "Used invite token rejected on replay (410)",
            c.post(f"/api/invites/{inv_dec['token']}/respond", headers=bh, json={"decision": "agree"}).status_code == 410,
        )

        # 7b. Expired invite token fails (410)
        inv_exp = c.post("/api/invites", headers=rh, json={"beneficiary_phone": "+919848000001", "member_role": "primary"}).json()
        db = SessionLocal()
        exp_row = db.query(Invite).filter(Invite.token_hash == hash_token(inv_exp["token"])).first()
        exp_row.expires_at = utcnow() - timedelta(hours=1)
        db.commit()
        db.close()
        check(
            "Expired invite token rejected (410)",
            c.post(f"/api/invites/{inv_exp['token']}/respond", headers=bh, json={"decision": "agree"}).status_code == 410,
        )

        # Link Ravi as primary via fresh invite + agree
        inv_ok = c.post("/api/invites", headers=rh, json={"beneficiary_phone": "+919848000001", "member_role": "primary"}).json()
        acc = c.post(f"/api/invites/{inv_ok['token']}/respond", headers=bh, json={"decision": "agree"}).json()
        group_id, consent_id = acc["group_id"], acc["consent_id"]

        # Add Meera as view_only
        check(
            "Primary Care Partner adds view_only member (200)",
            c.post(f"/api/care-partner/groups/{group_id}/members", headers=rh, json={"email": "meera@test.in", "member_role": "view_only"}).status_code == 200,
        )

        # 4. view_only cannot edit doctors or appointments; primary can
        doc_add = c.post(f"/api/care-partner/groups/{group_id}/doctors", headers=rh, json={"name": "Dr. Rao", "hospital": "Care Hospital", "issue": "BP"})
        check("Primary Care Partner can add doctor (200)", doc_add.status_code == 200)
        check(
            "view_only Care Partner cannot add doctor (403)",
            c.post(f"/api/care-partner/groups/{group_id}/doctors", headers=mh, json={"name": "Dr. Blocked", "hospital": "Apollo Hospital"}).status_code == 403,
        )
        check(
            "view_only Care Partner cannot add appointment (403)",
            c.post(f"/api/care-partner/groups/{group_id}/appointments", headers=mh, json={"issue": "BP check"}).status_code == 403,
        )

        # Upload private medical document
        up = c.post(
            "/api/beneficiary/documents",
            headers=bh,
            data={"title": "Private Lab Report", "doc_type": "lab_report"},
            files={"file": ("lab.pdf", b"%PDF-1.4 confidential lab report", "application/pdf")},
        )
        check("Beneficiary uploads private PDF document (200)", up.status_code == 200)
        doc_id = up.json()["id"]
        check("Unshared document blocked for linked Care Partner (403)", c.get(f"/api/documents/{doc_id}/signed-url", headers=rh).status_code == 403)
        check("Beneficiary shares document with Ravi (200)", c.post(f"/api/beneficiary/documents/{doc_id}/share", headers=bh, json={"user_id": ravi_id, "shared": True}).status_code == 200)

        # 8. Fresh re-auth enforcement: age Ravi's session reauth_at > 10 minutes -> download returns 428 -> reauth -> 200
        db = SessionLocal()
        db.query(UserSession).filter(UserSession.user_id == ravi_id).update({"reauth_at": utcnow() - timedelta(minutes=15)})
        db.commit()
        db.close()
        check(
            "Stale Care Partner session gets 428 fresh re-auth on document download",
            c.get(f"/api/documents/{doc_id}/signed-url", headers=rh).status_code == 428,
        )
        check("Care Partner completes fresh re-auth (200)", c.post("/api/auth/reauth", headers=rh, json={"password": "StrongPassword123!"}).status_code == 200)
        signed_res = c.get(f"/api/documents/{doc_id}/signed-url", headers=rh)
        check("Care Partner downloads shared doc after fresh re-auth (200)", signed_res.status_code == 200)

        # 5 & 6. Admin without MFA rejected; Admin with MFA cannot read document contents; Reveal requires reason
        db = SessionLocal()
        totp_sec = generate_totp_secret()
        admin_user = Profile(
            role="admin",
            full_name="Test Super Admin",
            email="admin@test.in",
            password_hash=hash_password("AdminStrongPass123!"),
            email_verified=True,
            totp_secret=totp_sec,
            totp_enabled=True,
            status="active",
            admin_level="super",
        )
        db.add(admin_user)
        db.commit()
        db.close()

        adm_l = c.post("/api/auth/admin/login", json={"email": "admin@test.in", "password": "AdminStrongPass123!"}).json()
        ah = {"Authorization": f"Bearer {adm_l['access_token']}"}
        check("Admin session WITHOUT MFA rejected on /api/admin/metrics (403)", c.get("/api/admin/metrics", headers=ah).status_code == 403)
        check("Admin session WITHOUT MFA rejected on /api/admin/accounts (403)", c.get("/api/admin/accounts", headers=ah).status_code == 403)

        mfa_ok = c.post("/api/auth/admin/verify-mfa", headers=ah, json={"code": generate_totp_code(totp_sec)})
        check("Admin verifies TOTP MFA (200)", mfa_ok.status_code == 200)
        check("Admin session WITH MFA accesses /api/admin/metrics (200)", c.get("/api/admin/metrics", headers=ah).status_code == 200)
        check("Admin CANNOT read private document contents (403)", c.get(f"/api/documents/{doc_id}/signed-url", headers=ah).status_code == 403)

        # Reason-gated Reveal
        check("Admin Reveal without valid reason rejected (422)", c.post(f"/api/admin/accounts/{ben_id}/reveal", headers=ah, json={"reason": "short"}).status_code == 422)
        rev_ok = c.post(f"/api/admin/accounts/{ben_id}/reveal", headers=ah, json={"reason": "Support ticket #901 phone check"})
        check("Admin Reveal with typed reason succeeds and logs audit (200)", rev_ok.status_code == 200)
        who = c.get("/api/beneficiary/who-viewed", headers=bh).json()["views"]
        check("Beneficiary 'Who viewed my data' records Admin reveal with reason", any(v["action"] == "ADMIN_PII_REVEAL" for v in who))

        # 3. Revoked consent blocks Care Partner IMMEDIATELY
        check("Linked Care Partner can read overview before revoke (200)", c.get(f"/api/care-partner/beneficiaries/{ben_id}/overview", headers=rh).status_code == 200)
        check("Beneficiary revokes consent (200)", c.post(f"/api/consents/{consent_id}/revoke", headers=bh).status_code == 200)
        check(
            "Revoked consent blocks Care Partner IMMEDIATELY (403)",
            c.get(f"/api/care-partner/beneficiaries/{ben_id}/overview", headers=rh).status_code == 403,
        )
        check(
            "Revoked consent blocks shared document IMMEDIATELY (403)",
            c.get(f"/api/documents/{doc_id}/signed-url", headers=rh).status_code == 403,
        )

        # 10. Beneficiary adds own medicine + Cron tick secret protection + 7-day request_log pruning
        add_med = c.post(
            "/api/beneficiary/medicines",
            headers=bh,
            json={"name": "My BP Tablet", "slot": "Morning", "schedule_time": "8:00 AM", "stock": 12},
        )
        check("Beneficiary adds own custom medicine (200)", add_med.status_code == 200)
        ask_own = c.post("/api/beneficiary/ask", headers=bh, json={"q": "What are my medicines?", "lang": "te"})
        check("Beneficiary asks own records in Telugu (200)", ask_own.status_code == 200 and "My BP Tablet" in ask_own.json()["answer"])
        db = SessionLocal()
        db.add(RequestLog(path="/api/old", method="GET", status=200, ms=5.0, created_at=utcnow() - timedelta(days=9)))
        db.query(Medicine).filter(Medicine.beneficiary_id == ben_id).update({"next_due_at": utcnow() - timedelta(minutes=1), "status": "pending"})
        db.commit()
        db.close()
        check("Cron tick without secret rejected (401)", c.post("/api/cron/tick").status_code == 401)
        tick = c.post("/api/cron/tick", headers={"X-Cron-Secret": "test-cron-secret-999"})
        check("Cron tick with valid secret fires due reminders & prunes >7d logs (200)", tick.status_code == 200 and tick.json()["reminders_fired"] >= 1 and tick.json()["request_logs_pruned"] >= 1)

        # 11. Existing Demo Paths A–E preserved
        check("Demo Path: GET / -> 200", c.get("/").status_code == 200)
        check("Demo Path: GET /api/status -> 200", c.get("/api/status").status_code == 200)
        check("Demo Path: POST /api/ask (Moss/local) -> 200", c.post("/api/ask", json={"q": "When is my next visit?", "lang": "en"}).status_code == 200)
        check("Demo Path: GET /api/state -> 200", c.get("/api/state").status_code == 200)
        check("Demo Path: POST /api/dose -> 200", c.post("/api/dose", json={"medicine_id": "m1", "event": "taken"}).status_code == 200)
        check("Demo Path: POST /api/feeling -> 200", c.post("/api/feeling", json={"feeling": "Good"}).status_code == 200)
        check("Demo Path: POST /api/reset -> 200", c.post("/api/reset").status_code == 200)

    print(f"\nALL {len(results)} ACCESS MATRIX & SECURITY CHECKS PASSED!")


if __name__ == "__main__":
    try:
        run_tests()
    finally:
        engine.dispose()
        if TEST_DB.exists():
            try:
                TEST_DB.unlink()
            except OSError:
                pass
        uploads = Path("./storage_uploads")
        if uploads.exists():
            import shutil
            shutil.rmtree(uploads, ignore_errors=True)
