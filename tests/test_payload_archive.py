from pathlib import Path

import pytest
from aegis.archive import verify_archive_manifest
from aegis.config import get_settings
from aegis.gateway.app import app
from aegis.gateway.seed import init_app_data
from httpx import ASGITransport, AsyncClient

AUTH = {"Authorization": "Bearer " + "aegis_" + "test_" + "0123456789abcdef"}


@pytest.fixture()
async def client():
    await init_app_data()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test", headers=AUTH, timeout=30.0) as c:
        yield c


async def test_encrypted_payload_store_and_reveal(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "payload_store_enabled", True)
    r = await client.patch("/v1/admin/settings", json={"allow_payload_storage": True})
    assert r.status_code == 200

    r = await client.post("/v1/rails/input", json={"prompt": "Confidential launch plan for project atlas."})
    assert r.status_code == 200
    decision = r.json()
    audit_id = decision["audit_id"]

    r = await client.get("/v1/audit/events", params={"limit": 5, "q": audit_id})
    assert r.status_code == 200
    # Retrieve event directly by id to check metadata flag
    r = await client.get(f"/v1/audit/events/{audit_id}")
    event = r.json()
    assert event["metadata"].get("payload_stored") is True

    r = await client.get(f"/v1/audit/events/{audit_id}/payload")
    assert r.status_code == 200
    payload = r.json()
    assert payload["input"] == "Confidential launch plan for project atlas."
    assert payload["audit_id"] == audit_id

    r = await client.get("/v1/admin/admin-audit")
    actions = [row["action"] for row in r.json()]
    assert "audit.payload_revealed" in actions

    # Non-stored event returns 404
    await client.patch("/v1/admin/settings", json={"allow_payload_storage": False})
    r = await client.post("/v1/rails/input", json={"prompt": "not stored prompt"})
    other_audit = r.json()["audit_id"]
    r = await client.get(f"/v1/audit/events/{other_audit}/payload")
    assert r.status_code == 404


async def test_worm_archive_export_and_tamper_detection(client, monkeypatch, tmp_path):
    settings = get_settings()
    monkeypatch.setattr(settings, "archive_dir", str(tmp_path))
    await client.post("/v1/rails/input", json={"prompt": "archive seed prompt"})
    r = await client.post("/v1/admin/audit/archive")
    assert r.status_code == 200
    result = r.json()
    manifest = result["manifest"]
    assert manifest["event_count"] >= 1
    assert result["verified"] is True
    manifest_path = Path(result["manifest_path"])
    events_path = Path(result["events_path"])
    assert manifest_path.exists() and events_path.exists()
    # Archive files are read-only (WORM-like)
    assert oct(events_path.stat().st_mode)[-3:] == "444"

    check = verify_archive_manifest(manifest_path)
    assert check["valid"] is True

    r = await client.get("/v1/admin/audit/archives")
    assert r.status_code == 200
    assert any(item["archive_id"] == manifest["archive_id"] for item in r.json())

    r = await client.get(f"/v1/admin/audit/archives/{manifest['archive_id']}/verify")
    assert r.status_code == 200
    assert r.json()["valid"] is True

    # Tamper with events content after verification should be detected
    events_path.chmod(0o644)
    events_path.write_text(events_path.read_text() + "\n{}\n")
    tampered = verify_archive_manifest(manifest_path)
    assert tampered["valid"] is False
    assert "checksum" in tampered["reason"]


async def test_purge_expired_payloads(client, monkeypatch, tmp_path):
    settings = get_settings()
    monkeypatch.setattr(settings, "payload_store_enabled", True)
    await client.patch("/v1/admin/settings", json={"allow_payload_storage": True})
    r = await client.post("/v1/rails/input", json={"prompt": "payload for purge test"})
    audit_id = r.json()["audit_id"]
    from datetime import UTC, datetime, timedelta

    from aegis.db import AuditPayload, get_session_factory
    from sqlalchemy import select

    factory = get_session_factory()
    async with factory() as session:
        row = (
            await session.execute(select(AuditPayload).where(AuditPayload.audit_id == audit_id))
        ).scalar_one()
        row.expires_at = datetime.now(UTC) - timedelta(days=1)
        await session.commit()

    r = await client.post("/v1/admin/audit/purge-payloads")
    assert r.status_code == 200
    assert r.json()["removed"] >= 1
    r = await client.get(f"/v1/audit/events/{audit_id}/payload")
    assert r.status_code == 404
