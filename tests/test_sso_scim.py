from urllib.parse import parse_qs, urlparse

import pytest
from aegis.config import get_settings
from aegis.gateway.app import app
from aegis.gateway.seed import init_app_data
from httpx import ASGITransport, AsyncClient

AUTH = {"Authorization": "Bearer " + "aegis_" + "test_" + "0123456789abcdef"}


@pytest.fixture(scope="module", autouse=True)
async def _init():
    await init_app_data()
    yield


@pytest.fixture()
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test", headers=AUTH, timeout=30.0) as c:
        yield c


async def test_oidc_config_disabled_by_default(client):
    r = await client.get("/v1/auth/oidc/config")
    assert r.status_code == 200
    assert r.json()["enabled"] is False


async def test_oidc_login_callback_and_session(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "oidc_enabled", True)
    monkeypatch.setattr(settings, "oidc_issuer", "https://idp.example.test")
    monkeypatch.setattr(settings, "oidc_client_id", "aegis-console")
    monkeypatch.setattr(settings, "oidc_client_secret", "oidc-client-secret-value")
    monkeypatch.setattr(settings, "oidc_redirect_uri", "http://test/v1/auth/oidc/callback")
    monkeypatch.setattr(settings, "oidc_admin_emails", "alice@example.test")
    monkeypatch.setattr(settings, "oidc_frontend_redirect", "/")

    async def fake_discover():
        return {
            "authorization_endpoint": "https://idp.example.test/authorize",
            "token_endpoint": "https://idp.example.test/token",
            "jwks_uri": "https://idp.example.test/jwks",
        }

    async def fake_exchange(code: str, nonce: str | None = None):
        assert code == "auth-code-1"
        return {"sub": "oidc-sub-alice", "email": "alice@example.test", "name": "Alice Admin", "nonce": nonce}

    monkeypatch.setattr("aegis.gateway.oidc.discover_provider", fake_discover)
    monkeypatch.setattr("aegis.gateway.oidc.exchange_and_verify", fake_exchange)

    r = await client.get("/v1/auth/oidc/login")
    assert r.status_code == 302
    location = r.headers["location"]
    parsed = urlparse(location)
    assert parsed.netloc == "idp.example.test"
    state = parse_qs(parsed.query)["state"][0]
    assert "client_id=aegis-console" in location

    r = await client.get(f"/v1/auth/oidc/callback?code=auth-code-1&state={state}", follow_redirects=False)
    assert r.status_code == 302
    assert "#sso_token=sess_" in r.headers["location"]
    token = r.headers["location"].split("#sso_token=")[1]
    r = await client.get("/v1/auth/verify", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    profile = r.json()
    assert profile["name"] == "alice@example.test"
    assert profile["auth_method"] == "session"
    assert profile["is_admin"] is True

    # SCIM deactivation revokes the live console session.
    monkeypatch.setattr(settings, "scim_token", "scim-test-token-12345")
    scim_headers = {"Authorization": "Bearer scim-test-token-12345"}
    r = await client.get("/scim/v2/Users?filter=userName%20eq%20%22alice@example.test%22", headers=scim_headers)
    assert r.status_code == 200
    users = r.json()["Resources"]
    alice = next(u for u in users if u["userName"] == "alice@example.test")
    r = await client.patch(
        f"/scim/v2/Users/{alice['id']}",
        headers=scim_headers,
        json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "active", "value": False}]},
    )
    assert r.status_code == 200
    assert r.json()["active"] is False
    r = await client.get("/v1/auth/verify", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


async def test_scim_crud_and_auth(client, monkeypatch):
    settings = get_settings()
    # Unconfigured SCIM rejects requests
    r = await client.get("/scim/v2/Users", headers={"Authorization": "Bearer anything"})
    assert r.status_code == 403
    monkeypatch.setattr(settings, "scim_token", "scim-test-token-12345")
    scim_headers = {"Authorization": "Bearer scim-test-token-12345"}

    r = await client.get("/scim/v2/Users", headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    assert r.json()["schemas"][0].endswith("Error")

    r = await client.get("/scim/v2/ServiceProviderConfig", headers=scim_headers)
    assert r.status_code == 200
    assert r.json()["patch"]["supported"] is True

    r = await client.post(
        "/scim/v2/Users",
        headers=scim_headers,
        json={"userName": "bob@example.test", "displayName": "Bob Builder", "externalId": "ext-42", "roles": [{"value": "admin"}]},
    )
    assert r.status_code == 201
    user = r.json()
    assert user["userName"] == "bob@example.test"
    assert user["active"] is True
    uid = user["id"]

    r = await client.get("/scim/v2/Users", headers=scim_headers)
    assert r.status_code == 200
    assert any(u["id"] == uid for u in r.json()["Resources"])

    r = await client.get(f"/scim/v2/Users/{uid}", headers=scim_headers)
    assert r.status_code == 200

    r = await client.patch(
        f"/scim/v2/Users/{uid}",
        headers=scim_headers,
        json={"Operations": [{"op": "replace", "path": "displayName", "value": "Robert Builder"}]},
    )
    assert r.status_code == 200
    assert r.json()["displayName"] == "Robert Builder"

    r = await client.put(
        f"/scim/v2/Users/{uid}",
        headers=scim_headers,
        json={"userName": "bob@example.test", "displayName": "Bob B", "active": True, "roles": [{"value": "admin"}]},
    )
    assert r.status_code == 200
    assert r.json()["displayName"] == "Bob B"

    r = await client.delete(f"/scim/v2/Users/{uid}", headers=scim_headers)
    assert r.status_code == 204
    r = await client.get(f"/scim/v2/Users/{uid}", headers=scim_headers)
    assert r.status_code == 200
    assert r.json()["active"] is False

    r = await client.get("/v1/admin/admin-audit", params={"limit": 20})
    assert r.status_code == 200
    assert any(entry["action"].startswith("scim.user") for entry in r.json())


async def test_logout_revokes_session(client):
    from datetime import UTC, datetime, timedelta

    from aegis.db import AdminSession, AdminUser, get_session_factory
    from aegis.security import hash_session_token

    token = "sess_" + "logout-test-token-123456"
    factory = get_session_factory()
    async with factory() as session:
        user = AdminUser(tenant_id="ten_default", username="logout@example.test", display_name="Logout User", roles=["admin"], active=True)
        session.add(user)
        await session.flush()
        session.add(
            AdminSession(
                tenant_id="ten_default",
                user_id=user.id,
                token_hash=hash_session_token(token),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        await session.commit()
    headers = {"Authorization": f"Bearer {token}"}
    r = await client.get("/v1/auth/verify", headers=headers)
    assert r.status_code == 200
    r = await client.post("/v1/auth/logout", headers=headers)
    assert r.status_code == 200
    r = await client.get("/v1/auth/verify", headers=headers)
    assert r.status_code == 401
