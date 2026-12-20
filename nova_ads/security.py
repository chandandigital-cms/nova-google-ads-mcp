"""Cryptography: AES-256-GCM sealing with key rotation, plan signatures, password and token hashing, TOTP.

Sealed format (compatible in spirit with the TypeScript edition): ``v1.<key_id>.<iv>.<ciphertext+tag>`` in base64url.
The AAD binds a ciphertext to its row, so a value copied into another row will not decrypt.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import NovaError, get_settings


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def random_token(nbytes: int = 32) -> str:
    return b64u(secrets.token_bytes(nbytes))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def fingerprint(value: Any) -> str:
    return sha256_hex(canonical_json(value))


# ------------------------------------------------------------------ AES-256-GCM
def _load_key(raw: str) -> tuple[str, AESGCM]:
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except Exception as e:  # noqa: BLE001
        raise NovaError("bad_encryption_key", "TOKEN_ENCRYPTION_KEY is not valid base64.", 500) from e
    if len(key) != 32:
        raise NovaError("bad_encryption_key", "TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes.", 500)
    return sha256_hex("keyid:" + raw.strip())[:8], AESGCM(key)


def _keys() -> list[tuple[str, AESGCM]]:
    s = get_settings()
    if not s.token_encryption_key:
        raise NovaError("missing_encryption_key", "TOKEN_ENCRYPTION_KEY is not set.", 500)
    out = [_load_key(s.token_encryption_key)]
    if s.token_encryption_key_previous:
        out.append(_load_key(s.token_encryption_key_previous))
    return out


def seal(plaintext: str, aad: str) -> str:
    key_id, aes = _keys()[0]
    iv = secrets.token_bytes(12)
    return f"v1.{key_id}.{b64u(iv)}.{b64u(aes.encrypt(iv, plaintext.encode(), aad.encode()))}"


def unseal(sealed: str, aad: str) -> str:
    parts = sealed.split(".")
    if len(parts) != 4 or parts[0] != "v1":
        raise NovaError("bad_ciphertext", "Stored secret has an unknown format.", 500)
    for key_id, aes in _keys():
        if key_id != parts[1]:
            continue
        try:
            return aes.decrypt(b64u_decode(parts[2]), b64u_decode(parts[3]), aad.encode()).decode()
        except Exception as e:  # noqa: BLE001
            raise NovaError("decrypt_failed", "A stored secret could not be decrypted (wrong key or tampered data).", 500) from e
    raise NovaError("encryption_key_changed", "No configured key matches this secret. Restore the old key as TOKEN_ENCRYPTION_KEY_PREVIOUS or reconnect.", 500)


def needs_reseal(sealed: str) -> bool:
    """True when a value was sealed with the previous key (used by the key-rotation command)."""
    return sealed.split(".")[1] != _keys()[0][0]


# ------------------------------------------------------------------ plan signatures
def sign(value: str) -> str:
    """HMAC-SHA256 with PLAN_SIGNING_KEY. A database writer without the key cannot forge an approved plan."""
    key = get_settings().plan_signing_key
    if not key:
        raise NovaError("missing_signing_key", "PLAN_SIGNING_KEY is not set.", 500)
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()


def verify_signature(value: str, signature: str) -> bool:
    return hmac.compare_digest(sign(value), signature or "")


# ------------------------------------------------------------------ passwords, tokens, TOTP
_ph = PasswordHasher()  # argon2id with the library's current recommended parameters


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise NovaError("weak_password", "Use at least 12 characters.", 400)
    return _ph.hash(password)


def verify_password(stored: str, password: str) -> bool:
    try:
        return _ph.verify(stored, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_api_token(prefix: str = "nova_api") -> tuple[str, str]:
    """Returns (token shown once, hash stored). Tokens are 256-bit random so a fast hash is sufficient."""
    token = f"{prefix}_{random_token(32)}"
    return token, sha256_hex(token)


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, account: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name="Nova Ads Platform")


def verify_totp(secret: str, code: str) -> bool:
    return bool(code) and pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
