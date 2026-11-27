from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

import bcrypt

from . import settings


class Passwords:
    def __init__(self, rounds: int = settings.BCRYPT_ROUNDS):
        self.rounds = rounds
        # checked when the username doesnt exist so it takes the same time as a wrong password
        self._dummy = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(rounds))

    def hash(self, password: str) -> str:
        raw = password.encode("utf-8")
        if len(raw) > settings.PASSWORD_MAX_BYTES:
            raise ValueError("password too long")
        # gensalt makes a new random salt for every password
        return bcrypt.hashpw(raw, bcrypt.gensalt(self.rounds)).decode("ascii")

    def check(self, password: str, stored: str | None) -> bool:
        raw = password.encode("utf-8")
        if stored is None or len(raw) > settings.PASSWORD_MAX_BYTES:
            bcrypt.checkpw(b"x", self._dummy)
            return False
        try:
            return bcrypt.checkpw(raw, stored.encode("ascii"))
        except ValueError:
            return False


def generate_password() -> str:
    return secrets.token_urlsafe(12)


@dataclass
class SessionUser:
    id: int
    username: str
    role: str
    csrf_token: str
    token: str

    def public(self) -> dict:
        return {"id": self.id, "username": self.username, "role": self.role}


def _token_hash(token: str) -> str:
    # only the hash is stored so a copy of the db cant be used to log in
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def start_session(conn: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = time.time()
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                 (_token_hash(token), user_id, csrf, now, now))
    return token, csrf


def load_session(conn: sqlite3.Connection, token: str | None) -> SessionUser | None:
    if not token or len(token) > 200:
        return None
    key = _token_hash(token)
    row = conn.execute(
        "SELECT s.csrf_token, s.created_at, s.last_seen, u.id, u.username, u.role, u.active "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (key,)).fetchone()
    if row is None:
        return None
    now = time.time()
    expired = (now - row["last_seen"] > settings.SESSION_IDLE_SECONDS
               or now - row["created_at"] > settings.SESSION_MAX_SECONDS)
    if expired or not row["active"]:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (key,))
        return None
    conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, key))
    return SessionUser(row["id"], row["username"], row["role"], row["csrf_token"], token)


def end_session(conn: sqlite3.Connection, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def end_user_sessions(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def same(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and secrets.compare_digest(a, b)


class RateLimiter:
    def __init__(self):
        self._hits: dict[tuple, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: tuple, window: float, now: float) -> deque:
        hits = self._hits[key]
        while hits and now - hits[0] > window:
            hits.popleft()
        return hits

    def blocked(self, key: tuple, limit: int, window: float) -> bool:
        with self._lock:
            return len(self._trim(key, window, time.monotonic())) >= limit

    def add(self, key: tuple, window: float) -> None:
        with self._lock:
            now = time.monotonic()
            self._trim(key, window, now).append(now)

    def take(self, key: tuple, limit: int, window: float) -> bool:
        with self._lock:
            now = time.monotonic()
            hits = self._trim(key, window, now)
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True

    def reset(self, key: tuple) -> None:
        with self._lock:
            self._hits.pop(key, None)
