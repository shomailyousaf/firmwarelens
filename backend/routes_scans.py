from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from pathlib import PurePath
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response

from . import audit, crypto, engine_bridge, inventory, reports, settings, upload
from .db import current_config, now_iso
from .deps import client_ip, db, guard
from .engine_bridge import EngineError
from .errors import ApiError
from .security import SessionUser

router = APIRouter(prefix="/api")

SUMMARY = ("id", "label", "filename", "sha256", "size_bytes", "uploaded_by", "created_at",
           "status", "score", "level", "finding_count", "config_version")
SCAN_ID = re.compile(r"^[0-9a-f]{32}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
STAGES = [("manifest", "Manifest import"), ("inventory", "File and type inventory"),
          ("indicators", "Entropy and string indicators"), ("checks", "Credential and config checks"),
          ("score", "Risk score"), ("report", "Evidence report")]


def summary(row) -> dict:
    return {key: row[key] for key in SUMMARY}


def full(conn: sqlite3.Connection, row, user: SessionUser) -> dict:
    try:
        result = json.loads(crypto.decrypt(conn.keys.data, row["result_json"], row["id"]))
    except crypto.IntegrityFailed:
        audit.record(conn, "integrity.failed", actor=user.username, role=user.role, outcome="failed",
                     target=row["id"], detail="stored result could not be decrypted so it was changed or moved")
        raise ApiError(500, "FL-INT-001", "The stored result of this scan failed its integrity check, so it was not shown.")
    return {**summary(row), "result": result}


def load_scan(conn: sqlite3.Connection, scan_id: str):
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone() if SCAN_ID.match(scan_id) else None
    if row is None:
        raise ApiError(404, "FL-RES-404", "Not found.")
    return row


def clean_name(value: str | None, limit: int) -> str:
    return _CONTROL.sub("", value or "").strip()[:limit]


@router.get("/meta")
def meta(request: Request, conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(guard())):
    engine = request.app.state.engine
    cfg = current_config(conn)
    return {"engine": engine.ENGINE, "rules": engine.RULES, "config_version": cfg["version"],
            "limits": {"max_upload_mb": min(cfg["config"]["limits"]["max_upload_mb"],
                                            settings.CEILINGS["max_upload_mb"])},
            "disabled_rules": cfg["config"]["disabled_rules"]}


@router.get("/stats")
def stats(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(guard())):
    total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    by_level = dict(conn.execute(
        "SELECT level, COUNT(*) FROM scans WHERE status = 'completed' GROUP BY level").fetchall())
    completed = sum(by_level.values())
    return {"total": total, "completed": completed, "rejected": total - completed,
            "by_level": {level: by_level.get(level, 0) for level in settings.LEVELS}}


@router.get("/scans")
def list_scans(conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(guard()),
               q: str = Query("", max_length=80), level: str = Query("", max_length=16),
               status: str = Query("", max_length=16), limit: int = Query(20, ge=1, le=100),
               offset: int = Query(0, ge=0)):
    where, args = [], []
    if level:
        where.append("level = ?")
        args.append(level)
    if status:
        where.append("status = ?")
        args.append(status)
    if q:
        needle = "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(lower(label) LIKE ? ESCAPE '\\' OR lower(filename) LIKE ? ESCAPE '\\')")
        args += [needle, needle]
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM scans{clause}", args).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM scans{clause} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                        [*args, limit, offset]).fetchall()
    return {"items": [summary(r) for r in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, conn: sqlite3.Connection = Depends(db), user: SessionUser = Depends(guard())):
    return {"scan": full(conn, load_scan(conn, scan_id), user)}


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, request: Request, conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(guard("admin"))):
    row = load_scan(conn, scan_id)
    conn.execute("DELETE FROM scans WHERE id = ?", (row["id"],))
    audit.record(conn, "scan.deleted", actor=user.username, role=user.role, target=row["id"],
                 detail=f"{row['label']} ({row['status']})", ip=client_ip(request))
    return {"ok": True}


def _export(fmt: str, scan_id: str, request: Request, conn: sqlite3.Connection, user: SessionUser) -> Response:
    row = load_scan(conn, scan_id)
    scan = full(conn, row, user)
    filename = f"firmwarelens-{row['id'][:8]}.{fmt}"
    if fmt == "json":
        response = JSONResponse(reports.as_json(scan, summary(row), user.username))
    else:
        response = Response(reports.as_pdf(scan, user.username), media_type="application/pdf")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    audit.record(conn, "report.exported", actor=user.username, role=user.role, target=row["id"], detail=fmt,
                 ip=client_ip(request))
    return response


@router.get("/scans/{scan_id}/report.json")
def report_json(scan_id: str, request: Request, conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(guard("admin", "analyst"))):
    return _export("json", scan_id, request, conn, user)


@router.get("/scans/{scan_id}/report.pdf")
def report_pdf(scan_id: str, request: Request, conn: sqlite3.Connection = Depends(db),
               user: SessionUser = Depends(guard("admin", "analyst"))):
    return _export("pdf", scan_id, request, conn, user)


def _stages_stopped(message: str, done: list[dict] | None = None) -> list[dict]:
    # stages that already finished keep their result, the next one is where it stopped, the rest never ran
    done = list(done or [])
    rest = STAGES[len(done):]
    return done + [{"key": key, "name": name, "status": "failed" if i == 0 else "skipped",
                    "detail": message if i == 0 else ""} for i, (key, name) in enumerate(rest)]


def _store(conn: sqlite3.Connection, scan: dict) -> dict:
    conn.execute(
        "INSERT INTO scans (id, label, filename, sha256, size_bytes, uploaded_by, created_at, status, score, level, "
        "finding_count, config_version, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (*(scan[key] for key in SUMMARY), crypto.encrypt(conn.keys.data, json.dumps(scan["result"]), scan["id"])))
    return {key: scan[key] for key in SUMMARY}


@router.post("/scans")
def submit_scan(request: Request, conn: sqlite3.Connection = Depends(db),
                user: SessionUser = Depends(guard("admin", "analyst")),
                file: Optional[UploadFile] = File(None), label: str = Form("", max_length=500)):
    state = request.app.state
    ip = client_ip(request)
    who = {"actor": user.username, "role": user.role, "ip": ip}

    if not state.limiter.take(("upload", user.id), settings.UPLOADS_PER_MINUTE, 60):
        audit.record(conn, "rate.limited", outcome="denied", target="POST /api/scans",
                     detail="too many uploads in a minute", **who)
        raise ApiError(429, "FL-RATE-002", "Too many uploads in a short time. Wait a minute and try again.")

    filename = PurePath(clean_name(file.filename if file else "", settings.MAX_FILENAME).replace("\\", "/")).name
    if file is None or not filename.lower().endswith(".zip"):
        audit.record(conn, "scan.submitted", outcome="rejected", target=filename or "(no file)",
                     detail="not a .zip file name", **who)
        raise ApiError(400, "FL-UPL-007", "Choose a .zip file. Zip the unpacked firmware folder first.")

    cfg = current_config(conn)
    config, version = cfg["config"], cfg["version"]
    limits = upload.Limits.from_config(config)
    label = clean_name(label, settings.MAX_LABEL) or filename[:-4][:settings.MAX_LABEL] or "snapshot"
    engine = state.engine
    started = time.perf_counter()
    scan = {"id": uuid.uuid4().hex, "label": label, "filename": filename, "sha256": None, "size_bytes": 0,
            "uploaded_by": user.username, "created_at": now_iso(), "config_version": version}
    saved = workdir = snapshot = None
    try:
        try:
            saved = upload.save(file.file, state.store.tmp_dir, limits)
        except upload.Rejected:
            audit.record(conn, "scan.submitted", target=filename, detail="over the size limit, not hashed", **who)
            raise
        scan.update(sha256=saved.sha256, size_bytes=saved.size)
        audit.record(conn, "scan.submitted", target=filename, detail=f"{saved.size} bytes, sha256 {saved.sha256}", **who)

        same = conn.execute("SELECT * FROM scans WHERE sha256 = ? AND config_version = ? AND status = 'completed' "
                            "ORDER BY created_at DESC LIMIT 1", (saved.sha256, version)).fetchone()
        if same is not None:
            audit.record(conn, "scan.decision", target=same["id"], detail=f"duplicate of {same['id']}, stored result shown",
                         **who)
            return {"scan": summary(same), "duplicate": True}

        checked = upload.inspect(saved.path, limits, saved.size)
        workdir = state.store.tmp_dir / f"snapshot-{scan['id']}"
        upload.extract(saved.path, checked.files, workdir, limits)
        snapshot = inventory.scan(workdir, checked.skipped)
        analysed = engine_bridge.run(engine, workdir, config, snapshot)

        findings = analysed["findings"]
        stages = snapshot["stages"] + analysed["stages"] + [
            {"key": "report", "name": "Evidence report", "status": "passed", "ms": 0.0,
             "detail": f"{len(findings)} findings with evidence, ready to export"}]
        score = analysed["score"]
        scan.update(status="completed", score=score["value"], level=score["level"], finding_count=len(findings))
        scan["result"] = {"status": "completed", "error": None, "stages": stages, "engine": engine.ENGINE,
                          "config": config, "config_version": version, "manifest": snapshot["manifest"],
                          "inventory": snapshot["inventory"], "findings": findings,
                          "suppressed": analysed["suppressed"], "score": score,
                          "timing_ms": round((time.perf_counter() - started) * 1000, 1)}
        stored = _store(conn, scan)
        audit.record(conn, "scan.decision", target=scan["id"],
                     detail=f"score {score['value']} {score['level']}, {scan['finding_count']} findings, "
                            f"engine {engine.ENGINE['version']}, config v{version}", **who)
        return {"scan": stored}

    except (upload.Rejected, EngineError) as problem:
        rejected = isinstance(problem, upload.Rejected)
        code = problem.code if rejected else "FL-ENG-001"
        message = problem.message if rejected else str(problem)
        status = problem.status if rejected else 500
        scan.update(status="rejected" if rejected else "failed", score=None, level=None, finding_count=0)
        scan["result"] = {"status": scan["status"], "error": {"code": code, "message": message},
                          "stages": _stages_stopped(message, snapshot["stages"] if snapshot else None),
                          "engine": engine.ENGINE, "config": config,
                          "config_version": version, "manifest": None, "inventory": [], "findings": [],
                          "suppressed": [], "score": None,
                          "timing_ms": round((time.perf_counter() - started) * 1000, 1)}
        stored = _store(conn, scan)
        audit.record(conn, "scan.decision", outcome=scan["status"], target=scan["id"], detail=f"{code} {message}",
                     **who)
        raise ApiError(status, code, message, scan=stored)
    finally:
        # nothing from the archive is kept
        upload.remove(workdir)
        upload.remove(saved.path if saved else None)
