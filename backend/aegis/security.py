"""Cryptographic helpers: API key hashing, secret masking, AES-GCM encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import get_settings


def _derive_key(purpose: str, tenant_id: str = "") -> bytes:
    secret = get_settings().secret_key.encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"aegis-guardrails-v2", info=f"{purpose}:{tenant_id}".encode())
    return hkdf.derive(secret)


def encrypt_value(plaintext: str, *, purpose: str = "vault", tenant_id: str = "") -> str:
    key = _derive_key(purpose, tenant_id)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), tenant_id.encode("utf-8") or None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_value(token: str, *, purpose: str = "vault", tenant_id: str = "") -> str:
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    key = _derive_key(purpose, tenant_id)
    return AESGCM(key).decrypt(nonce, ciphertext, tenant_id.encode("utf-8") or None).decode("utf-8")


def generate_api_key() -> tuple[str, str, str]:
    """Return (full_secret_key, lookup_prefix, key_hash)."""
    prefix = secrets.token_hex(4)
    secret = secrets.token_urlsafe(32)
    full_key = f"aegis_{prefix}_{secret}"
    return full_key, prefix, hash_api_key(full_key)


def hash_api_key(full_key: str) -> str:
    pepper = get_settings().secret_key.encode("utf-8")
    return hmac.new(pepper, full_key.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_api_key(full_key: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(full_key), stored_hash)


def key_prefix_from(full_key: str) -> str | None:
    parts = full_key.split("_")
    if len(parts) >= 3 and parts[0] == "aegis":
        return parts[1]
    return None


def mask_secret(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "••••"
    return f"{value[:3]}…{value[-4:]}"


def new_canary() -> str:
    return f"AEGIS-CANARY-{secrets.token_hex(8)}"


def generate_session_token() -> str:
    """Opaque console session token issued after OIDC login."""
    return "sess_" + secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    pepper = get_settings().secret_key.encode("utf-8")
    return hmac.new(pepper, token.encode("utf-8"), hashlib.sha256).hexdigest()
