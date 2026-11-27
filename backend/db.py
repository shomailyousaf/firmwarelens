from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    active        INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT    NOT NULL,
    created_at REAL    NOT NULL,
    last_seen  REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS config_versions (
    version     INTEGER PRIMARY KEY,
    config_json TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    updated_by  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id             TEXT    PRIMARY KEY,
    label          TEXT    NOT NULL,
    filename       TEXT    NOT NULL,
    sha256         TEXT,
    size_bytes     INTEGER NOT NULL,
    uploaded_by    TEXT    NOT NULL,
    created_at     TEXT    NOT NULL,
    status         TEXT    NOT NULL CHECK (status IN ('completed', 'rejected', 'failed')),
    score          INTEGER,
    level          TEXT,
    finding_count  INTEGER NOT NULL DEFAULT 0,
    config_version INTEGER NOT NULL,
    result_json    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_by_date ON scans (created_at);
CREATE INDEX IF NOT EXISTS scans_by_hash ON scans (sha256, config_version);

CREATE TABLE IF NOT EXISTS audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    role      TEXT NOT NULL,
    event     TEXT NOT NULL,
    outcome   TEXT NOT NULL,
    target    TEXT NOT NULL,
    detail    TEXT NOT NULL,
    ip        TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_by_event ON audit (event);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def transaction(conn: sqlite3.Connection):
    if conn.in_transaction:
        yield conn
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


class Connection(sqlite3.Connection):
    keys = None


class Store:
    def __init__(self, data_dir: Path, key_file: Path):
        self.data_dir = Path(data_dir).resolve()
        self.db_path = self.data_dir / "firmwarelens.db"
        self.tmp_dir = self.data_dir / "tmp"
        self.key_file = Path(key_file).resolve()
        self.keys = None

    def connect(self) -> Connection:
        conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None, check_same_thread=False,
                               factory=Connection)
        conn.row_factory = sqlite3.Row
        conn.keys = self.keys
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def prepare(self) -> None:
        from . import crypto

        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.tmp_dir.exists():
            shutil.rmtree(self.tmp_dir, ignore_errors=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        # the keys are kept in a separate file outside the data folder
        self.keys, _ = crypto.load_or_create(self.key_file)
        conn = self.connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            if conn.execute("SELECT COUNT(*) FROM config_versions").fetchone()[0] == 0:
                conn.execute(
                    "INSERT INTO config_versions (version, config_json, updated_at, updated_by) VALUES (1, ?, ?, ?)",
                    (json.dumps(settings.DEFAULT_CONFIG), now_iso(), "system"))
            check = self.keys.check_value()
            stored = conn.execute("SELECT value FROM meta WHERE key = 'key_check'").fetchone()
            if stored is None and conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
                raise crypto.KeysProblem(
                    f"The database in {self.data_dir} was made by an older version without keys. "
                    "Delete the data folder to start again.")
            if stored is None:
                conn.execute("INSERT INTO meta (key, value) VALUES ('key_check', ?)", (check,))
            elif stored["value"] != check:
                raise crypto.KeysProblem(
                    f"The keys file {self.key_file} does not belong to the database in {self.data_dir}. "
                    "Put the right keys file back, or delete the data folder to start again.")
        finally:
            conn.close()


def current_config(conn: sqlite3.Connection) -> dict:
    row = conn.execute(
        "SELECT version, config_json, updated_at, updated_by FROM config_versions ORDER BY version DESC LIMIT 1"
    ).fetchone()
    return {"version": row["version"], "config": json.loads(row["config_json"]),
            "updated_at": row["updated_at"], "updated_by": row["updated_by"]}
