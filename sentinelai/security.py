from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310_000)
    return f"{salt}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    salt, _, _expected = stored.partition("$")
    return hmac.compare_digest(hash_password(password, salt), stored)


def issue_token(subject: str, role: str, secret: str, ttl_minutes: int) -> str:
    payload = {"sub": subject, "role": role, "exp": int(time.time()) + ttl_minutes * 60}
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    signature = hmac.new(secret.encode(), encoded.encode(), hashlib.sha256).hexdigest()
    return f"{encoded}.{signature}"


def read_token(token: str, secret: str) -> dict[str, str]:
    encoded, separator, signature = token.partition(".")
    expected = hmac.new(secret.encode(), encoded.encode(), hashlib.sha256).hexdigest()
    if not separator or not hmac.compare_digest(signature, expected):
        raise ValueError("invalid token")
    payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    if payload.get("exp", 0) < time.time():
        raise ValueError("expired token")
    return payload
