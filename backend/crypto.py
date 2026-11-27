from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12
ENC_PREFIX = "enc1:"


class KeysProblem(Exception):
    pass


class IntegrityFailed(Exception):
    pass


@dataclass(frozen=True)
class Keys:
    audit: bytes
    data: bytes

    def check_value(self) -> str:
        # lets the server notice a keys file that belongs to a different database
        return hmac.new(self.audit, b"firmwarelens key check", hashlib.sha256).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def load_or_create(path: Path) -> tuple[Keys, bool]:
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        keys = Keys(secrets.token_bytes(KEY_BYTES), secrets.token_bytes(KEY_BYTES))
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        content = {"version": 1, "created_at": created, "audit": _b64(keys.audit), "data": _b64(keys.data)}
        with open(path, "x", encoding="utf-8") as out:
            json.dump(content, out, indent=1)
        os.chmod(path, 0o600)
        return keys, True
    try:
        content = json.loads(path.read_text("utf-8"))
        keys = Keys(*(base64.b64decode(content[name], validate=True) for name in ("audit", "data")))
    except (ValueError, KeyError, TypeError):
        raise KeysProblem(f"The keys file {path} is damaged. Restore it from a backup.")
    if any(len(key) != KEY_BYTES for key in (keys.audit, keys.data)):
        raise KeysProblem(f"The keys file {path} is damaged. Restore it from a backup.")
    return keys, False


def mac(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt(key: bytes, plaintext: str, bound_to: str) -> str:
    # the scan id is tied to the ciphertext so results cant be swapped between scans
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), bound_to.encode("utf-8"))
    return ENC_PREFIX + _b64(nonce + sealed)


def decrypt(key: bytes, stored: str, bound_to: str) -> str:
    if not stored.startswith(ENC_PREFIX):
        return stored
    try:
        raw = base64.b64decode(stored[len(ENC_PREFIX):], validate=True)
        return AESGCM(key).decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], bound_to.encode("utf-8")).decode("utf-8")
    except (InvalidTag, ValueError):
        raise IntegrityFailed()
