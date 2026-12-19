import pytest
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


async def test_four_eyes_policy_publish_flow(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "require_policy_approval", True)

    r = await client.post("/v1/admin/policies", json={"name": "approval-policy-test", "yaml": None, "publish": True})
    assert r.status_code == 201
    pid = r.json()["id"]
    r = await client.post(f"/v1/admin/policies/{pid}/versions")
    draft = r.json()

    # First publish attempt creates a pending approval and returns 409
    r = await client.post(f"/v1/admin/policies/{pid}/versions/{draft['id']}/publish")
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "AEG-4096"
    assert err["approval_required"] is True
    approval_id = err["approval_id"]

    # Repeating returns the same pending approval
    r2 = await client.post(f"/v1/admin/policies/{pid}/versions/{draft['id']}/publish")
    assert r2.status_code == 409
    assert r2.json()["error"]["approval_id"] == approval_id

    # Requester cannot self-approve
    r = await client.post(f"/v1/admin/approvals/{approval_id}/approve", json={})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "AEG-4097"

    # Second admin approves
    r = await client.post("/v1/admin/keys", json={"name": "second-admin", "scopes": ["*"]})
    assert r.status_code == 201
    second_secret = r.json()["secret"]
    second_headers = {"Authorization": f"Bearer {second_secret}"}

    r = await client.get("/v1/admin/approvals", params={"status": "pending"})
    assert r.status_code == 200
    assert any(a["id"] == approval_id and a["kind"] == "policy_publish" for a in r.json())

    r = await client.post(f"/v1/admin/approvals/{approval_id}/approve", json={"reason": "reviewed"}, headers=second_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    assert r.json()["decided_by"] == "second-admin"

    # Publish now succeeds
    r = await client.post(f"/v1/admin/policies/{pid}/versions/{draft['id']}/publish")
    assert r.status_code == 200
    assert r.json()["version"]["status"] == "published"
    assert r.json()["policy"]["active_version"] == 2


async def test_four_eyes_reject_flow(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "require_policy_approval", True)
    r = await client.post("/v1/admin/policies", json={"name": "reject-policy-test", "yaml": None, "publish": True})
    pid = r.json()["id"]
    draft = (await client.post(f"/v1/admin/policies/{pid}/versions")).json()
    r = await client.post(f"/v1/admin/policies/{pid}/versions/{draft['id']}/publish")
    approval_id = r.json()["error"]["approval_id"]

    r = await client.post("/v1/admin/keys", json={"name": "reject-admin", "scopes": ["*"]})
    headers = {"Authorization": f"Bearer {r.json()['secret']}"}
    r = await client.post(f"/v1/admin/approvals/{approval_id}/reject", json={"reason": "needs changes"}, headers=headers)
    assert r.status_code == 200
    assert r.json()["status"] == "rejected"

    # Cannot approve after rejection
    r = await client.post(f"/v1/admin/approvals/{approval_id}/approve", json={}, headers=headers)
    assert r.status_code == 409


async def test_features_flag_exposed(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "require_policy_approval", True)
    r = await client.get("/v1/auth/verify")
    assert r.status_code == 200
    assert r.json()["features"]["require_policy_approval"] is True
