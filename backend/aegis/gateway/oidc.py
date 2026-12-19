"""OpenID Connect authorization-code flow helpers."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException

from ..config import get_settings
from ..db import OidcState
from ..security import generate_session_token, hash_session_token

_DISCOVERY_CACHE: dict[str, dict[str, Any]] = {}


def oidc_configured() -> bool:
    settings = get_settings()
    return bool(
        settings.oidc_enabled
        and settings.oidc_issuer
        and settings.oidc_client_id
        and settings.oidc_client_secret
        and settings.oidc_redirect_uri
    )


async def discover_provider() -> dict[str, Any]:
    settings = get_settings()
    issuer = (settings.oidc_issuer or "").rstrip("/")
    if not oidc_configured():
        raise HTTPException(status_code=404, detail={"code": "AEG-4048", "message": "OIDC is not configured"})
    if issuer in _DISCOVERY_CACHE:
        return _DISCOVERY_CACHE[issuer]
    url = f"{issuer}/.well-known/openid-configuration"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            data = response.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail={"code": "AEG-5022", "message": f"OIDC discovery failed: {exc}"}) from exc
    if not isinstance(data, dict) or not data.get("authorization_endpoint") or not data.get("token_endpoint") or not data.get("jwks_uri"):
        raise HTTPException(status_code=502, detail={"code": "AEG-5022", "message": "OIDC discovery document is incomplete"})
    _DISCOVERY_CACHE[issuer] = data
    return data


async def exchange_and_verify(code: str, nonce: str | None = None) -> dict[str, Any]:
    """Exchange authorization code for tokens and verify the id_token."""
    settings = get_settings()
    provider = await discover_provider()
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                provider["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings.oidc_redirect_uri,
                    "client_id": settings.oidc_client_id,
                    "client_secret": settings.oidc_client_secret,
                },
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            tokens = response.json()
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail={"code": "AEG-5023", "message": f"OIDC token exchange failed: {exc}"}) from exc
    id_token = tokens.get("id_token")
    if not id_token:
        raise HTTPException(status_code=502, detail={"code": "AEG-5023", "message": "OIDC provider did not return an id_token"})
    try:
        jwks_client = jwt.PyJWKClient(provider["jwks_uri"], cache_keys=True)
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)
        algorithms = ["RS256", "RS384", "RS512", "ES256", "PS256"]
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=algorithms,
            audience=settings.oidc_client_id,
            issuer=settings.oidc_issuer,
            options={"require": ["exp", "sub", "iat"]},
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=401, detail={"code": "AEG-4012", "message": f"Invalid OIDC token: {exc}"}) from exc
    if nonce and claims.get("nonce") and claims["nonce"] != nonce:
        raise HTTPException(status_code=401, detail={"code": "AEG-4012", "message": "OIDC nonce mismatch"})
    return claims


def allowed_admin(email: str) -> bool:
    settings = get_settings()
    allowed = [e.strip().lower() for e in (settings.oidc_admin_emails or "").split(",") if e.strip()]
    if not allowed:
        return True
    return email.lower() in allowed


def create_state() -> OidcState:
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    return OidcState(state=state, nonce=nonce, expires_at=datetime.now(UTC) + timedelta(minutes=10))


def build_authorize_url(provider: dict[str, Any], state: str, nonce: str) -> str:
    settings = get_settings()
    params = {
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": settings.oidc_redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
    }
    separator = "&" if "?" in provider["authorization_endpoint"] else "?"
    return f"{provider['authorization_endpoint']}{separator}{urlencode(params)}"


def issue_session_token() -> tuple[str, str]:
    token = generate_session_token()
    return token, hash_session_token(token)
