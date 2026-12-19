"""Signed WORM-oriented audit archive export (filesystem + optional S3)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import event_to_public
from .config import get_settings
from .db import AuditEvent
from .domain import new_id


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sign_manifest(manifest: dict[str, Any], secret: str) -> str:
    unsigned = {key: value for key, value in manifest.items() if key != "hmac"}
    return hmac.new(secret.encode("utf-8"), _canonical(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_archive_manifest(manifest_path: str | Path) -> dict[str, Any]:
    path = Path(manifest_path)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    events_file = path.parent / manifest["events_file"]
    if not events_file.exists():
        return {"valid": False, "reason": "events file missing"}
    body = events_file.read_bytes()
    actual_sha = hashlib.sha256(body).hexdigest()
    if actual_sha != manifest.get("sha256"):
        return {"valid": False, "reason": "events file checksum mismatch"}
    settings = get_settings()
    expected = sign_manifest(manifest, settings.secret_key)
    if not hmac.compare_digest(expected, str(manifest.get("hmac", ""))):
        return {"valid": False, "reason": "manifest signature mismatch"}
    return {"valid": True, "reason": "", "event_count": manifest.get("event_count", 0)}


async def create_audit_archive(
    session: AsyncSession,
    tenant_id: str,
    *,
    archive_dir: str | None = None,
    limit: int = 50_000,
) -> dict[str, Any]:
    settings = get_settings()
    rows = (
        await session.execute(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.ts.asc(), AuditEvent.id.asc())
            .limit(limit)
        )
    ).scalars().all()
    lines = []
    for row in rows:
        item = event_to_public(row)
        item["ts"] = item["ts"].isoformat() if hasattr(item["ts"], "isoformat") else str(item["ts"])
        lines.append(json.dumps(item, default=str, separators=(",", ":")))
    body = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    sha256 = hashlib.sha256(body).hexdigest()
    archive_id = new_id("arc")
    generated_at = datetime.now(UTC).isoformat()
    manifest: dict[str, Any] = {
        "archive_id": archive_id,
        "format": "aegis-audit-archive/v1",
        "tenant_id": tenant_id,
        "region": settings.region,
        "generated_at": generated_at,
        "event_count": len(rows),
        "sha256": sha256,
        "events_file": f"{archive_id}.jsonl",
    }
    manifest["hmac"] = sign_manifest(manifest, settings.secret_key)
    root = Path(archive_dir or settings.archive_dir) / tenant_id
    root.mkdir(parents=True, exist_ok=True)
    events_path = root / manifest["events_file"]
    manifest_path = root / f"{archive_id}.manifest.json"
    events_path.write_bytes(body)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    try:
        os.chmod(events_path, 0o444)
        os.chmod(manifest_path, 0o444)
    except OSError:
        pass

    s3_result: dict[str, Any] | None = None
    if settings.archive_s3_bucket:
        s3_result = _upload_s3(settings.archive_s3_bucket, f"{tenant_id}/{manifest['events_file']}", body, sha256)
        manifest["s3"] = s3_result
        manifest_path.chmod(0o644)
        manifest["hmac"] = sign_manifest(manifest, settings.secret_key)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        try:
            os.chmod(manifest_path, 0o444)
        except OSError:
            pass
    return {
        "manifest": manifest,
        "events_path": str(events_path),
        "manifest_path": str(manifest_path),
        "verified": verify_archive_manifest(manifest_path)["valid"],
    }


def _upload_s3(bucket: str, key: str, body: bytes, sha256: str) -> dict[str, Any]:
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("S3 archive backend requires boto3 (pip install boto3)") from exc
    client = boto3.client("s3")
    client.put_object(
        Bucket=bucket,
        Key=key,
        Body=body,
        ChecksumSHA256=__import__("base64").b64encode(bytes.fromhex(sha256)).decode(),
        ObjectLockMode="GOVERNANCE",
    )
    return {"bucket": bucket, "key": key}


def list_archives(tenant_id: str, archive_dir: str | None = None) -> list[dict[str, Any]]:
    settings = get_settings()
    root = Path(archive_dir or settings.archive_dir) / tenant_id
    if not root.exists():
        return []
    manifests = []
    for path in sorted(root.glob("*.manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            manifests.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception:  # noqa: BLE001
            continue
    return manifests


async def purge_expired_payloads(session: AsyncSession, tenant_id: str | None = None) -> int:
    from .db import AuditPayload

    now = datetime.now(UTC)
    query = select(AuditPayload).where(AuditPayload.legal_hold.is_(False))
    if tenant_id:
        query = query.where(AuditPayload.tenant_id == tenant_id)
    rows = (await session.execute(query)).scalars().all()
    removed = 0
    for row in rows:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC) if row.expires_at else None
        if expires is not None and expires < now:
            await session.delete(row)
            removed += 1
    await session.commit()
    return removed
