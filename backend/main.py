from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import engine_bridge, errors, settings
from .db import Store, now_iso
from .security import Passwords, RateLimiter, generate_password
from .routes_admin import router as admin_router
from .routes_auth import router as auth_router
from .routes_scans import router as scans_router

log = logging.getLogger("firmwarelens")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' https://cdn.jsdelivr.net; "
       "img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
MB = 1024 * 1024


def seed_users(app: FastAPI) -> dict[str, str]:
    store: Store = app.state.store
    conn = store.connect()
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return {}
        created = {}
        for role in settings.ROLES:
            password = os.environ.get(f"FL_{role.upper()}_PASSWORD") or generate_password()
            conn.execute("INSERT INTO users (username, password_hash, role, active, created_at) VALUES (?, ?, ?, 1, ?)",
                         (role, app.state.passwords.hash(password), role, now_iso()))
            created[role] = password
    finally:
        conn.close()
    path = store.data_dir / "initial-passwords.txt"
    path.write_text("FirmwareLens accounts created on first run. Change or delete this file after noting them.\n"
                    + "".join(f"{name:8} {pw}\n" for name, pw in created.items()), encoding="utf-8")
    path.chmod(0o600)
    print(f"\nFirmwareLens: new database, accounts created (also saved to {path}):")
    for name, pw in created.items():
        print(f"    {name:8} {pw}")
    print()
    return created


def create_app(data_dir: Path | str | None = None, *, key_file: Path | str | None = None,
               frontend_dir: Path | None = settings.FRONTEND_DIR,
               bcrypt_rounds: int = settings.BCRYPT_ROUNDS) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = app.state.store
        store.prepare()
        app.state.passwords = Passwords(bcrypt_rounds)
        app.state.initial_passwords = seed_users(app)
        log.info("Keys file: %s", store.key_file)
        log.info("Engine: %s %s", app.state.engine.ENGINE["name"], app.state.engine.ENGINE["version"])
        yield

    app = FastAPI(title="FirmwareLens", lifespan=lifespan, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.store = Store(Path(data_dir) if data_dir else settings.DEFAULT_DATA_DIR,
                            Path(key_file) if key_file else settings.DEFAULT_KEY_FILE)
    app.state.limiter = RateLimiter()
    app.state.engine = engine_bridge.load()
    errors.install(app)

    @app.middleware("http")
    async def guard_and_headers(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit():
            is_upload = request.url.path == "/api/scans" and request.method == "POST"
            cap = (settings.CEILINGS["max_upload_mb"] + 1) * MB if is_upload else MB
            if int(length) > cap:
                return JSONResponse(errors.body("FL-UPL-001" if is_upload else "FL-REQ-413",
                                                "The request is too large."), status_code=413)
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            if name == "Content-Security-Policy" and request.url.path == "/api/docs":
                continue
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        else:
            # pages and scripts are re-checked on every load so an updated file is never mixed with a cached old one
            response.headers.setdefault("Cache-Control", "no-cache")
        return response

    app.include_router(auth_router)
    app.include_router(scans_router)
    app.include_router(admin_router)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def unknown_api(rest: str):
        return JSONResponse(errors.body("FL-RES-404", "Not found."), status_code=404)

    if frontend_dir and Path(frontend_dir).is_dir():
        app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")
    return app


app = create_app()
