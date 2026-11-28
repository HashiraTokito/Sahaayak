"""
Sahaayak — Private Medical Document Storage
Uses Supabase Storage private bucket + short-lived signed URLs when SUPABASE_URL
and SUPABASE_SERVICE_ROLE_KEY are set; falls back to private local storage served
strictly via short-lived HMAC-signed URLs.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Tuple

import httpx
from fastapi import HTTPException

from security import sign_local_download_url

BASE_DIR = Path(__file__).resolve().parent
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
SUPABASE_BUCKET = os.getenv("SUPABASE_STORAGE_BUCKET", "sahaayak-documents").strip() or "sahaayak-documents"

MAX_DOC_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_MIME_EXT = {
    "application/pdf": ".pdf",
    "image/jpeg": ".jpg",
    "image/png": ".png",
}


def _local_storage_dir() -> Path:
    if os.getenv("VERCEL") or not os.access(BASE_DIR, os.W_OK):
        p = Path("/tmp/sahaayak_uploads")
    else:
        p = BASE_DIR / "storage_uploads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def using_supabase_storage() -> bool:
    return bool(SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY)


def validate_upload(filename: str, content_type: str, data: bytes) -> Tuple[str, str]:
    ct = (content_type or "").lower().strip()
    if ct not in ALLOWED_MIME_EXT:
        raise HTTPException(
            status_code=400,
            detail="Only PDF, JPG, and PNG medical documents are allowed.",
        )
    if len(data) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(data) > MAX_DOC_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {MAX_DOC_BYTES // (1024 * 1024)} MB size limit.",
        )
    ext = ALLOWED_MIME_EXT[ct]
    safe_base = re.sub(r"[^a-zA-Z0-9_-]+", "_", Path(filename or "document").stem)[:60] or "document"
    return ct, f"{safe_base}{ext}"


async def store_private_file(storage_path: str, content_type: str, data: bytes) -> None:
    if using_supabase_storage():
        url = f"{SUPABASE_URL}/storage/v1/object/{SUPABASE_BUCKET}/{storage_path}"
        headers = {
            "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
            "apikey": SUPABASE_SERVICE_ROLE_KEY,
            "Content-Type": content_type,
            "x-upsert": "false",
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers=headers, content=data)
            if resp.status_code not in (200, 201):
                raise HTTPException(
                    status_code=502,
                    detail=f"Supabase storage upload failed ({resp.status_code}).",
                )
        return

    dest = _local_storage_dir() / storage_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


async def create_signed_download_url(doc_id: str, storage_path: str, ttl_seconds: int = 120) -> str:
    if using_supabase_storage():
        url = f"{SUPABASE_URL}/storage/v1/object/sign/{SUPABASE_BUCKET}/{storage_path}"
        headers = {
            "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
            "apikey": SUPABASE_SERVICE_ROLE_KEY,
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json={"expiresIn": ttl_seconds})
            if resp.status_code == 200:
                signed = resp.json().get("signedURL") or resp.json().get("signedUrl")
                if signed:
                    return f"{SUPABASE_URL}/storage/v1{signed}" if signed.startswith("/") else signed
        raise HTTPException(status_code=502, detail="Failed to generate Supabase signed URL.")

    return sign_local_download_url(doc_id, ttl_seconds=ttl_seconds)


def read_local_private_file(storage_path: str) -> bytes:
    target = (_local_storage_dir() / storage_path).resolve()
    root = _local_storage_dir().resolve()
    if root not in target.parents or not target.is_file():
        raise HTTPException(status_code=404, detail="Document file not found.")
    return target.read_bytes()
