from __future__ import annotations

import sqlite3
from typing import Iterator

from fastapi import Depends, Request

from . import audit, settings
from .errors import DENIED, ApiError
from .security import SessionUser, load_session, same

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


def db(request: Request) -> Iterator[sqlite3.Connection]:
    conn = request.app.state.store.connect()
    try:
        yield conn
    finally:
        conn.close()


def signed_in(request: Request, conn: sqlite3.Connection = Depends(db)) -> SessionUser:
    user = load_session(conn, request.cookies.get(settings.SESSION_COOKIE))
    if user is None:
        raise ApiError(401, "FL-AUTH-001", "Sign in to continue.")
    return user


def guard(*roles: str, csrf: bool = True):
    def check(request: Request, conn: sqlite3.Connection = Depends(db),
              user: SessionUser = Depends(signed_in)) -> SessionUser:
        target = f"{request.method} {request.url.path}"
        # anything that changes data needs the csrf token from the session
        if csrf and request.method not in SAFE_METHODS:
            if not same(request.headers.get("X-CSRF-Token"), user.csrf_token):
                audit.record(conn, "authz.denied", actor=user.username, role=user.role, outcome="denied",
                             target=target, detail="missing or wrong CSRF token", ip=client_ip(request))
                raise ApiError(403, "FL-AUTH-004", "The request could not be verified. Reload the page and try again.")
        if roles and user.role not in roles:
            audit.record(conn, "authz.denied", actor=user.username, role=user.role, outcome="denied",
                         target=target, ip=client_ip(request))
            raise ApiError(403, *DENIED)
        return user
    return check
