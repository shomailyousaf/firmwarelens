from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from . import audit, settings
from .db import transaction
from .deps import client_ip, db, guard, signed_in
from .errors import ApiError
from .security import SessionUser, end_session, start_session

router = APIRouter(prefix="/api/auth")


class Credentials(BaseModel):
    username: str = Field(max_length=200)
    password: str = Field(max_length=200)


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(settings.SESSION_COOKIE, token, httponly=True, samesite="strict",
                        secure=settings.COOKIE_SECURE, path="/", max_age=settings.SESSION_MAX_SECONDS)


@router.post("/login")
def login(body: Credentials, request: Request, response: Response, conn: sqlite3.Connection = Depends(db)):
    state = request.app.state
    ip = client_ip(request)
    name = body.username.strip().lower()[:64]
    account_key, address_key = ("login", ip, name), ("login-ip", ip)
    window = settings.LOGIN_WINDOW_SECONDS

    if (state.limiter.blocked(account_key, settings.LOGIN_FAILURES_PER_ACCOUNT, window)
            or state.limiter.blocked(address_key, settings.LOGIN_FAILURES_PER_ADDRESS, window)):
        audit.record(conn, "rate.limited", actor=name, outcome="denied", target="POST /api/auth/login",
                     detail="too many failed sign-ins", ip=ip)
        raise ApiError(429, "FL-RATE-001", "Too many failed sign-in attempts. Wait 15 minutes and try again.")

    row = conn.execute("SELECT id, username, password_hash, role, active FROM users WHERE username = ?",
                       (name,)).fetchone()
    password_ok = state.passwords.check(body.password, row["password_hash"] if row else None)
    if row is None or not password_ok or not row["active"]:
        state.limiter.add(account_key, window)
        state.limiter.add(address_key, window)
        reason = "unknown user" if row is None else ("wrong password" if not password_ok else "account disabled")
        audit.record(conn, "login.failed", actor=name, outcome="denied", detail=reason, ip=ip)
        raise ApiError(401, "FL-AUTH-002", "Username or password is incorrect.")

    state.limiter.reset(account_key)
    with transaction(conn):
        end_session(conn, request.cookies.get(settings.SESSION_COOKIE))
        token, csrf = start_session(conn, row["id"])
    audit.record(conn, "login.ok", actor=row["username"], role=row["role"], ip=ip)
    _set_cookie(response, token)
    return {"user": {"id": row["id"], "username": row["username"], "role": row["role"]}, "csrf_token": csrf}


@router.get("/me")
def me(user: SessionUser = Depends(signed_in)):
    return {"user": user.public(), "csrf_token": user.csrf_token, "idle_seconds": settings.SESSION_IDLE_SECONDS}


@router.post("/logout")
def logout(request: Request, response: Response, conn: sqlite3.Connection = Depends(db),
           user: SessionUser = Depends(guard())):
    end_session(conn, user.token)
    audit.record(conn, "logout", actor=user.username, role=user.role, ip=client_ip(request))
    response.delete_cookie(settings.SESSION_COOKIE, path="/", httponly=True, samesite="strict",
                           secure=settings.COOKIE_SECURE)
    return {"ok": True}
