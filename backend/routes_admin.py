from __future__ import annotations

import json
import re
import sqlite3

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import JSONResponse

from . import audit, config_schema, engine_bridge, settings
from .db import current_config, now_iso, transaction
from .deps import client_ip, db, guard
from .errors import ApiError
from .security import SessionUser, end_user_sessions

router = APIRouter(prefix="/api/admin")
admin_only = guard("admin")
USERNAME = re.compile(settings.USERNAME_PATTERN)


def _public_user(row) -> dict:
    return {"id": row["id"], "username": row["username"], "role": row["role"], "active": bool(row["active"]),
            "created_at": row["created_at"]}


@router.get("/config")
def get_config(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(admin_only)):
    return current_config(conn)


@router.put("/config")
def save_config(request: Request, payload: dict = Body(...), conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(admin_only)):
    new = config_schema.validate(payload.get("config"), engine_bridge.rule_ids(request.app.state.engine))
    with transaction(conn):
        old = current_config(conn)
        changed = config_schema.changes(old["config"], new)
        if not changed:
            return {**old, "changed": []}
        version = old["version"] + 1
        conn.execute("INSERT INTO config_versions (version, config_json, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                     (version, json.dumps(new), now_iso(), user.username))
        audit.record(conn, "config.changed", actor=user.username, role=user.role, target=f"v{old['version']} -> v{version}",
                     detail="; ".join(changed), ip=client_ip(request))
    return {**current_config(conn), "changed": changed}


@router.get("/audit")
def list_audit(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(admin_only),
               event: str = Query("", max_length=40), actor: str = Query("", max_length=64),
               outcome: str = Query("", max_length=16), limit: int = Query(50, ge=1, le=200),
               offset: int = Query(0, ge=0)):
    where, args = [], []
    if event:
        where.append("event LIKE ? ESCAPE '\\'")
        args.append(event.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if actor:
        where.append("actor = ?")
        args.append(actor)
    if outcome:
        where.append("outcome = ?")
        args.append(outcome)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM audit{clause}", args).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM audit{clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*args, limit, offset])
    return {"items": [audit.public(r) for r in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/audit/verify")
def verify_audit(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(admin_only)):
    return audit.verify(conn)


@router.get("/users")
def list_users(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(admin_only)):
    rows = conn.execute("SELECT id, username, role, active, created_at FROM users ORDER BY id")
    return {"items": [_public_user(r) for r in rows]}


@router.post("/users")
def create_user(request: Request, payload: dict = Body(...), conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(admin_only)):
    username = payload.get("username")
    password = payload.get("password")
    role = payload.get("role")
    if not isinstance(username, str) or not USERNAME.match(username):
        raise ApiError(422, "FL-USR-003", "Usernames need 3 to 32 lowercase letters, digits, dots, dashes or underscores.")
    if not isinstance(password, str) or len(password) < settings.PASSWORD_MIN \
            or len(password.encode("utf-8")) > settings.PASSWORD_MAX_BYTES:
        raise ApiError(422, "FL-USR-004", f"Passwords need {settings.PASSWORD_MIN} to {settings.PASSWORD_MAX_BYTES} characters.")
    if role not in settings.ROLES:
        raise ApiError(422, "FL-USR-005", "Role must be admin, analyst or viewer.")
    hashed = request.app.state.passwords.hash(password)
    try:
        cursor = conn.execute("INSERT INTO users (username, password_hash, role, active, created_at) VALUES (?, ?, ?, 1, ?)",
                              (username, hashed, role, now_iso()))
    except sqlite3.IntegrityError:
        raise ApiError(409, "FL-USR-001", "That username is already taken.")
    audit.record(conn, "user.created", actor=user.username, role=user.role, target=username, detail=f"role {role}",
                 ip=client_ip(request))
    row = conn.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return JSONResponse({"user": _public_user(row)}, status_code=201)


@router.patch("/users/{user_id}")
def update_user(user_id: int, request: Request, payload: dict = Body(...), conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(admin_only)):
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError(404, "FL-RES-404", "Not found.")
    if row["id"] == user.id:
        raise ApiError(422, "FL-USR-002", "You cannot change your own role or disable your own account.")
    role, active = payload.get("role"), payload.get("active")
    if role is not None and role not in settings.ROLES:
        raise ApiError(422, "FL-USR-005", "Role must be admin, analyst or viewer.")
    if active is not None and not isinstance(active, bool):
        raise ApiError(422, "FL-REQ-001", "The request was not in the expected format.")

    changes = []
    with transaction(conn):
        if role is not None and role != row["role"]:
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
            changes.append(f"role {row['role']} -> {role}")
        if active is not None and active != bool(row["active"]):
            conn.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))
            changes.append("enabled" if active else "disabled")
            if not active:
                end_user_sessions(conn, user_id)
        if changes:
            audit.record(conn, "user.updated", actor=user.username, role=user.role, target=row["username"],
                         detail=", ".join(changes), ip=client_ip(request))
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return {"user": _public_user(row)}
