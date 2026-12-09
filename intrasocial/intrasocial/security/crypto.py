"""Password hashing, HMAC session tokens, and X25519 + AES-GCM end-to-end encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

_E2EE_INFO = b"intrasocial-e2ee-v1"
_KEYWRAP_INFO = b"intrasocial-keywrap-v1"


def _require_cryptography():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:
        raise RuntimeError(
            "The 'cryptography' package is required for X25519 + AES-GCM encryption. "
            "Install dependencies with: pip install -r requirements.txt"
        ) from exc
    return {
        "hashes": hashes,
        "serialization": serialization,
        "X25519PrivateKey": X25519PrivateKey,
        "X25519PublicKey": X25519PublicKey,
        "AESGCM": AESGCM,
        "HKDF": HKDF,
        "PBKDF2HMAC": PBKDF2HMAC,
    }


def hash_password(password: str) -> str:
    """Hash a user password with per-user salt using scrypt."""
    if len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{base64.b64encode(salt).decode('ascii')}${base64.b64encode(derived).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt salt$digest string."""
    try:
        salt_b64, digest_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
    except (ValueError, Exception):
        return False
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(candidate, expected)


def issue_access_token(
    user_id: int,
    username: str,
    role: str,
    secret: str,
    ttl_seconds: int = 86_400,
) -> str:
    """Create an HMAC-SHA256 signed bearer token."""
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "exp": int(time.time()) + ttl_seconds,
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{payload_b64}.{sig_b64}"


def verify_access_token(token: str, secret: str) -> dict[str, Any] | None:
    """Verify signature and expiry of a bearer token and return its claims."""
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        return claims
    except Exception:
        return None


def generate_x25519_keypair() -> tuple[str, str]:
    """Generate a base64-encoded (public_key, private_key) X25519 pair."""
    c = _require_cryptography()
    priv = c["X25519PrivateKey"].generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=c["serialization"].Encoding.Raw,
        format=c["serialization"].PrivateFormat.Raw,
        encryption_algorithm=c["serialization"].NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=c["serialization"].Encoding.Raw,
        format=c["serialization"].PublicFormat.Raw,
    )
    return (
        base64.b64encode(pub_raw).decode("ascii"),
        base64.b64encode(priv_raw).decode("ascii"),
    )


def encrypt_private_key_for_storage(private_key_b64: str, passphrase: str) -> str:
    """Wrap the user's X25519 private key with a passphrase-derived AES-256-GCM key."""
    c = _require_cryptography()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kdf = c["PBKDF2HMAC"](
        algorithm=c["hashes"].SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    wrap_key = kdf.derive(passphrase.encode("utf-8"))
    ciphertext = c["AESGCM"](wrap_key).encrypt(nonce, private_key_b64.encode("ascii"), _KEYWRAP_INFO)
    return json.dumps(
        {
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ciphertext).decode("ascii"),
        },
        separators=(",", ":"),
    )


def decrypt_private_key_from_storage(wrapped_json: str, passphrase: str) -> str:
    """Unwrap a stored X25519 private key using the user's login passphrase."""
    c = _require_cryptography()
    data = json.loads(wrapped_json)
    salt = base64.b64decode(data["salt"])
    nonce = base64.b64decode(data["nonce"])
    ct = base64.b64decode(data["ct"])
    kdf = c["PBKDF2HMAC"](
        algorithm=c["hashes"].SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    wrap_key = kdf.derive(passphrase.encode("utf-8"))
    plaintext = c["AESGCM"](wrap_key).decrypt(nonce, ct, _KEYWRAP_INFO)
    return plaintext.decode("ascii")


def derive_shared_aes_key(my_private_b64: str, peer_public_b64: str) -> bytes:
    """Compute a 256-bit AES-GCM key via X25519 ECDH + HKDF-SHA256."""
    c = _require_cryptography()
    my_priv = c["X25519PrivateKey"].from_private_bytes(base64.b64decode(my_private_b64))
    peer_pub = c["X25519PublicKey"].from_public_bytes(base64.b64decode(peer_public_b64))
    shared_secret = my_priv.exchange(peer_pub)
    return c["HKDF"](
        algorithm=c["hashes"].SHA256(),
        length=32,
        salt=None,
        info=_E2EE_INFO,
    ).derive(shared_secret)


def encrypt_message_text(
    plaintext: str,
    my_private_b64: str,
    peer_public_b64: str,
    aad: bytes = b"",
) -> tuple[str, str]:
    """Encrypt a direct message with AES-256-GCM; returns (ciphertext_b64, nonce_b64)."""
    if not plaintext.strip():
        raise ValueError("Message text cannot be empty.")
    c = _require_cryptography()
    aes_key = derive_shared_aes_key(my_private_b64, peer_public_b64)
    nonce = os.urandom(12)
    ciphertext = c["AESGCM"](aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad or None)
    return (
        base64.b64encode(ciphertext).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_message_text(
    ciphertext_b64: str,
    nonce_b64: str,
    my_private_b64: str,
    peer_public_b64: str,
    aad: bytes = b"",
) -> str:
    """Decrypt an AES-256-GCM direct message using the shared X25519 secret."""
    c = _require_cryptography()
    aes_key = derive_shared_aes_key(my_private_b64, peer_public_b64)
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    plaintext = c["AESGCM"](aes_key).decrypt(nonce, ciphertext, aad or None)
    return plaintext.decode("utf-8")


def key_fingerprint(public_key_b64: str) -> str:
    """Return a short human-verifiable SHA-256 fingerprint for an X25519 public key."""
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest().upper()
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))
