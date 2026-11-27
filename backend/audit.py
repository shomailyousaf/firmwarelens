from __future__ import annotations

import hmac
import re
import sqlite3

from . import crypto
from .db import now_iso, transaction

GENESIS = "0" * 64
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_LIMITS = {"actor": 64, "role": 16, "event": 40, "outcome": 16, "target": 300, "detail": 1000, "ip": 64}
FIELDS = ("ts", "actor", "role", "event", "outcome", "target", "detail", "ip")


def _clean(value, limit: int) -> str:
    # control chars are replaced so a file name cant fake extra log lines
    return _CONTROL.sub("?", str(value if value is not None else ""))[:limit]


def _digest(key: bytes, prev_hash: str, row: dict) -> str:
    # hmac and not a plain hash so someone with only the db file cant rebuild the chain
    joined = "\x1f".join(str(row[field]) for field in FIELDS)
    return crypto.mac(key, prev_hash + "\x1e" + joined)


def record(conn: sqlite3.Connection, event: str, *, actor: str = "anonymous", role: str = "-",
           outcome: str = "ok", target: str = "", detail: str = "", ip: str = "") -> None:
    row = {"ts": now_iso(), "actor": actor, "role": role, "event": event, "outcome": outcome,
           "target": target, "detail": detail, "ip": ip}
    row = {key: _clean(value, _LIMITS.get(key, 64)) for key, value in row.items()}
    with transaction(conn):
        last = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["hash"] if last else GENESIS
        conn.execute(
            "INSERT INTO audit (ts, actor, role, event, outcome, target, detail, ip, prev_hash, hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*(row[field] for field in FIELDS), prev_hash, _digest(conn.keys.audit, prev_hash, row)))


def verify(conn: sqlite3.Connection) -> dict:
    prev_hash = GENESIS
    checked = 0
    for row in conn.execute("SELECT * FROM audit ORDER BY id"):
        data = {field: row[field] for field in FIELDS}
        expected = _digest(conn.keys.audit, prev_hash, data)
        if row["prev_hash"] != prev_hash or not hmac.compare_digest(row["hash"], expected):
            return {"ok": False, "rows_checked": checked, "first_bad_id": row["id"]}
        prev_hash = row["hash"]
        checked += 1
    return {"ok": True, "rows_checked": checked, "first_bad_id": None}


def public(row: sqlite3.Row) -> dict:
    return {"id": row["id"], **{field: row[field] for field in FIELDS}}
