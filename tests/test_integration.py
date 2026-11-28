"""Integration tests (Member C): the three parts working together.

The backend tests use a stand-in engine and the engine tests call the engine
directly. These tests run the whole path the way a user does: HTTP request ->
backend -> real engine -> encrypted result in the database -> page data and
reports. They cover the evaluation cases T1 to T6 and T-final, and they check
that the pages and the backend still agree with each other.
"""
from __future__ import annotations

import io
import re
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from testdata import build_testdata as td
from tests.conftest import Client

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
PLANTED_SECRETS = ("Summer2024Camera", "fl_test_FAKE000000000000", "AKIAFAKETESTKEY01234", "FAKE-KEY-FOR-TESTING-ONLY")
SIX_STAGES = ["manifest", "inventory", "indicators", "checks", "score", "report"]


@pytest.fixture(scope="module")
def firmware() -> dict[str, bytes]:
    return {name: td.make_zip(files) for name, files in td.build_all().items()}


@pytest.fixture
def stack(tmp_path, monkeypatch):
    monkeypatch.delenv("FL_ENGINE", raising=False)          # the real engine, not the stand-in
    paths = SimpleNamespace(data=tmp_path / "data", key_file=tmp_path / "keys" / "keys.json")
    app = create_app(paths.data, key_file=paths.key_file, bcrypt_rounds=4)
    with TestClient(app) as http:
        def signed_in(role: str) -> Client:
            client = Client(TestClient(app, raise_server_exceptions=False), app)
            assert client.login(role).status_code == 200
            return client
        yield SimpleNamespace(app=app, http=http, signed_in=signed_in, **vars(paths))


def scan_of(client: Client, response) -> dict:
    assert response.status_code == 200, response.text
    return client.get(f"/api/scans/{response.json()['scan']['id']}").json()["scan"]


def rules_hit(scan: dict) -> set[str]:
    return {finding["rule_id"] for finding in scan["result"]["findings"]}


def audit_rows(admin: Client, **filters) -> list[dict]:
    return admin.get("/api/admin/audit", params={"limit": 200, **filters}).json()["items"]


def pdf_text(pdf: bytes) -> str:
    chunks = []
    for stream in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        try:
            chunks.append(zlib.decompress(stream).decode("latin-1"))
        except zlib.error:
            pass
    return "".join(chunks).replace("\\(", "(").replace("\\)", ")")


# ---------------------------------------------------------------- the parts are connected

def test_backend_uses_the_real_engine_and_serves_the_pages(stack):
    assert stack.app.state.engine.ENGINE["name"] == "firmwarelens-engine"
    analyst = stack.signed_in("analyst")
    meta = analyst.get("/api/meta").json()
    assert meta["engine"]["ruleset"] and len(meta["rules"]) >= 16
    assert {"id", "name", "category", "severity", "description"} <= set(meta["rules"][0])
    home = stack.http.get("/")
    assert home.status_code == 200 and "FirmwareLens" in home.text


def test_baseline_clean_snapshot_passes_all_six_stages(stack, firmware):
    """Input: clean_router.zip. Expected: completed, score 0, low risk."""
    analyst = stack.signed_in("analyst")
    scan = scan_of(analyst, analyst.upload(firmware["clean_router"], "clean_router.zip", "HomeRouter R1"))
    assert (scan["status"], scan["score"], scan["level"], scan["finding_count"]) == ("completed", 0, "low", 0)
    assert [stage["key"] for stage in scan["result"]["stages"]] == SIX_STAGES
    assert all(stage["status"] == "passed" for stage in scan["result"]["stages"])
    assert scan["result"]["manifest"]["declared"] and scan["result"]["manifest"]["vendor"] == "Example Networks"
    assert len(scan["result"]["inventory"]) == scan["result"]["manifest"]["file_count"] == 9


# ---------------------------------------------------------------- T1 to T6

def test_T1_planted_secrets_are_found_explained_and_masked(stack, firmware):
    """Input: secrets_camera.zip. Expected: every planted secret named by rule, file and line; nothing shown in full."""
    analyst = stack.signed_in("analyst")
    scan = scan_of(analyst, analyst.upload(firmware["secrets_camera"], "secrets_camera.zip"))
    assert rules_hit(scan) == {"SEC-001", "SEC-002", "SEC-003", "CRED-001", "CRED-002", "CFG-001", "CFG-002"}
    assert (scan["score"], scan["level"], scan["finding_count"]) == (100, "critical", 8)
    password = next(f for f in scan["result"]["findings"] if f["evidence"].startswith("admin_password"))
    assert (password["rule_id"], password["path"], password["line"]) == ("SEC-002", "etc/camera.conf", 3)
    assert all(f["reason"] and f["recommendation"] and f["rule_name"] for f in scan["result"]["findings"])

    shown = analyst.get(f"/api/scans/{scan['id']}").text + analyst.get(f"/api/scans/{scan['id']}/report.json").text \
        + pdf_text(analyst.get(f"/api/scans/{scan['id']}/report.pdf").content)
    assert not any(secret in shown for secret in PLANTED_SECRETS)

    database = (stack.data / "firmwarelens.db").read_bytes() if (stack.data / "firmwarelens.db").exists() \
        else b"".join(p.read_bytes() for p in stack.data.glob("*.db"))
    assert database and b"admin_password" not in database          # stored results are encrypted
    assert not any(secret.encode() in database for secret in PLANTED_SECRETS)


def test_T2_suspicious_startup_entries(stack, firmware):
    """Input: startup_gateway.zip. Expected: remote shell, download-and-run and /tmp execution at boot, plus the changed file."""
    analyst = stack.signed_in("analyst")
    scan = scan_of(analyst, analyst.upload(firmware["startup_gateway"], "startup_gateway.zip"))
    assert {"START-001", "START-002", "START-003", "CFG-003", "MAN-001"} <= rules_hit(scan)
    assert scan["level"] == "critical"
    changed = next(f for f in scan["result"]["findings"] if f["rule_id"] == "MAN-001")
    assert changed["path"] == "etc/init.d/rcS"


def test_T3_packed_files_then_a_traceable_threshold_change(stack, firmware):
    """Input: packed_sensor.zip twice. Expected: medium with two packed files; after the admin raises the
    threshold, a new result under configuration 2, and the change is in the audit log."""
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    first = scan_of(analyst, analyst.upload(firmware["packed_sensor"], "packed_sensor.zip"))
    assert (first["score"], first["level"]) == (20, "medium")
    assert {f["path"] for f in first["result"]["findings"]} == {"lib/modules/blob.bin", "usr/bin/sensord"}
    assert rules_hit(first) == {"ENT-001"}

    config = admin.get("/api/admin/config").json()["config"]
    config["entropy_threshold"] = 8.0
    saved = admin.put("/api/admin/config", json={"config": config})
    assert saved.status_code == 200 and saved.json()["version"] == 2

    second = scan_of(analyst, analyst.upload(firmware["packed_sensor"], "packed_sensor.zip"))
    assert second["id"] != first["id"] and second["sha256"] == first["sha256"]
    assert (second["config_version"], second["score"], second["level"], second["finding_count"]) == (2, 0, "low", 0)
    assert second["result"]["config"]["entropy_threshold"] == 8.0      # the result records the setting it used
    assert first["result"]["config"]["entropy_threshold"] == 7.2       # and the old result keeps its own

    change = audit_rows(admin, event="config.changed")[0]
    assert change["actor"] == "admin" and "entropy_threshold: 7.2 -> 8.0" in change["detail"]
    assert analyst.get("/api/scans").json()["total"] == 2


def test_T4_malformed_input_is_refused_and_recorded(stack):
    """Input: a text file named .zip, and a zip with a path that escapes the snapshot. Expected: refused, nothing analysed."""
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("etc/hostname", b"device\n")
        archive.writestr("../../outside.txt", b"must never be written\n")
    cases = [(b"this is not a zip archive\n", "FL-UPL-002"), (traversal.getvalue(), "FL-UPL-003")]
    for data, code in cases:
        response = analyst.upload(data, "broken.zip")
        assert response.status_code in (400, 422) and response.json()["error"]["code"] == code
        record = analyst.get(f"/api/scans/{response.json()['scan']['id']}").json()["scan"]
        assert (record["status"], record["score"], record["finding_count"]) == ("rejected", None, 0)
        statuses = [stage["status"] for stage in record["result"]["stages"]]
        assert statuses == ["failed"] + ["skipped"] * 5
        assert record["result"]["inventory"] == [] and record["result"]["findings"] == []
    assert len(audit_rows(admin, event="scan.decision", outcome="rejected")) == 2
    assert not (stack.data.parent / "outside.txt").exists() and not (stack.data / "outside.txt").exists()
    assert list((stack.data / "tmp").iterdir()) == []


def test_T5_size_limits(stack, firmware):
    """Input: 2 MB with the limit set to 1 MB, then a zip bomb. Expected: both refused; a normal upload still works."""
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    config = admin.get("/api/admin/config").json()["config"]
    config["limits"]["max_upload_mb"] = 1
    assert admin.put("/api/admin/config", json={"config": config}).status_code == 200
    assert analyst.get("/api/meta").json()["limits"]["max_upload_mb"] == 1

    big = io.BytesIO()
    with zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("data/filler.bin", bytes(range(256)) * (2 * 4096))
    too_big = analyst.upload(big.getvalue(), "oversized.zip")
    assert too_big.status_code == 413 and too_big.json()["error"]["code"] == "FL-UPL-001"

    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("data/zeros.bin", b"\0" * (30 * 1024 * 1024))
    refused = analyst.upload(bomb.getvalue(), "bomb.zip")
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "FL-UPL-005"

    assert analyst.upload(firmware["clean_router"], "clean_router.zip").status_code == 200


def test_T6_false_positives_are_set_aside_with_a_reason(stack, firmware):
    """Input: false_positives.zip. Expected: no findings; each look-alike listed with why it was not reported."""
    analyst = stack.signed_in("analyst")
    scan = scan_of(analyst, analyst.upload(firmware["false_positives"], "false_positives.zip"))
    assert (scan["score"], scan["level"], scan["finding_count"]) == (0, "low", 0)
    aside = scan["result"]["suppressed"]
    assert len(aside) >= 10 and all(item["reason"] and item["rule_name"] for item in aside)
    assert {"ENT-001", "SEC-002", "SEC-003", "START-001", "STR-001"} <= {item["rule_id"] for item in aside}
    assert scan["result"]["score"]["breakdown"] == []


# ---------------------------------------------------------------- T-final

def test_final_unauthorised_requests(stack, firmware):
    analyst, viewer, admin = stack.signed_in("analyst"), stack.signed_in("viewer"), stack.signed_in("admin")
    scan_id = analyst.upload(firmware["secrets_camera"], "secrets_camera.zip").json()["scan"]["id"]

    anonymous = TestClient(stack.app)
    for path in ("/api/scans", f"/api/scans/{scan_id}", "/api/admin/audit", "/api/meta"):
        assert anonymous.get(path).status_code == 401

    assert viewer.get(f"/api/scans/{scan_id}").status_code == 200                # a viewer may read results
    denied = [viewer.upload(firmware["clean_router"]), viewer.get(f"/api/scans/{scan_id}/report.pdf"),
              viewer.get("/api/admin/config"), viewer.delete(f"/api/scans/{scan_id}"),
              analyst.get("/api/admin/users"), analyst.delete(f"/api/scans/{scan_id}")]
    for response in denied:
        assert response.status_code == 403
        assert response.json() == {"error": {"code": "FL-AUTH-003", "message": "You do not have permission to do that."}}
    logged = audit_rows(admin, event="authz.denied")
    assert len(logged) == 6 and {row["actor"] for row in logged} == {"viewer", "analyst"}
    assert not any(secret in str(logged) for secret in PLANTED_SECRETS)

    forged = analyst.upload(firmware["clean_router"], csrf=False)                # no CSRF token
    assert forged.status_code == 403 and forged.json()["error"]["code"] == "FL-AUTH-004"
    assert analyst.get(f"/api/scans/{scan_id}").status_code == 200               # the record is untouched


def test_final_repeated_submission_returns_the_stored_decision(stack, firmware):
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    first = analyst.upload(firmware["startup_gateway"], "startup_gateway.zip").json()
    again = analyst.upload(firmware["startup_gateway"], "renamed-copy.zip").json()
    assert again["duplicate"] is True and again["scan"]["id"] == first["scan"]["id"]
    assert analyst.get("/api/scans").json()["total"] == 1
    assert any("duplicate" in row["detail"] for row in audit_rows(admin, event="scan.decision"))


def test_final_engine_failure_is_contained(stack, firmware, monkeypatch):
    """If the engine breaks, the user gets a safe message, the right stage is marked, and nothing is kept."""
    from engine import scoring
    monkeypatch.setattr(scoring, "score", lambda *args, **kwargs: 1 / 0)
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    response = analyst.upload(firmware["clean_router"], "clean_router.zip")
    assert response.status_code == 500 and response.json()["error"]["code"] == "FL-ENG-001"
    assert not any(word in response.text for word in ("Traceback", "ZeroDivisionError", "scoring.py"))

    record = analyst.get(f"/api/scans/{response.json()['scan']['id']}").json()["scan"]
    assert (record["status"], record["score"]) == ("failed", None)
    statuses = [stage["status"] for stage in record["result"]["stages"]]
    assert statuses == ["passed", "passed", "failed", "skipped", "skipped", "skipped"]   # upload and inventory were fine
    assert list((stack.data / "tmp").iterdir()) == []                                    # the unpacked firmware is gone
    assert audit_rows(admin, outcome="failed")[0]["event"] == "scan.decision"

    monkeypatch.undo()
    assert analyst.upload(firmware["clean_router"], "clean_router.zip").status_code == 200


def test_final_recovery_after_restart(tmp_path, monkeypatch, firmware):
    monkeypatch.delenv("FL_ENGINE", raising=False)
    data, key_file = tmp_path / "data", tmp_path / "keys" / "keys.json"
    first = create_app(data, key_file=key_file, bcrypt_rounds=4)
    with TestClient(first) as http:
        passwords = dict(first.state.initial_passwords)
        client = Client(http, first)
        client.login("analyst")
        scan_id = client.upload(firmware["secrets_camera"], "secrets_camera.zip").json()["scan"]["id"]

    second = create_app(data, key_file=key_file, bcrypt_rounds=4)       # same data folder, new process
    with TestClient(second) as http:
        assert second.state.initial_passwords == {}                     # accounts are not re-created
        analyst = Client(http, second)
        assert analyst.login("analyst", passwords["analyst"]).status_code == 200
        scan = analyst.get(f"/api/scans/{scan_id}").json()["scan"]
        assert (scan["level"], scan["finding_count"]) == ("critical", 8)        # the encrypted result still opens
        admin = Client(TestClient(second), second)
        assert admin.login("admin", passwords["admin"]).status_code == 200
        check = admin.get("/api/admin/audit/verify").json()
        assert check["ok"] is True and check["rows_checked"] >= 4


# ---------------------------------------------------------------- reports and audit trail

def test_reports_carry_what_is_needed_to_reproduce_the_decision(stack, firmware):
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    scan_id = analyst.upload(firmware["false_positives"], "false_positives.zip", "HomeRouter R1 v1.2.0").json()["scan"]["id"]

    exported = analyst.get(f"/api/scans/{scan_id}/report.json").json()
    assert exported["report"]["sanitised"] is True and exported["report"]["generated_by"] == "analyst"
    assert exported["scan"]["sha256"] and exported["result"]["engine"]["version"]
    assert exported["result"]["config"]["level_thresholds"] and exported["result"]["suppressed"]

    pdf = analyst.get(f"/api/scans/{scan_id}/report.pdf")
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-")
    text = pdf_text(pdf.content)
    for expected in ("HomeRouter R1 v1.2.0", "Settings used for this decision", "medium from 20", "Matches set aside",
                     "Analysis stages", "rule set"):
        assert expected in text, expected
    assert [row["detail"] for row in audit_rows(admin, event="report.exported")] == ["pdf", "json"]


def test_audit_trail_covers_the_workflow_and_verifies(stack, firmware):
    analyst, admin = stack.signed_in("analyst"), stack.signed_in("admin")
    scan_id = analyst.upload(firmware["clean_router"], "clean_router.zip").json()["scan"]["id"]
    analyst.get(f"/api/scans/{scan_id}/report.json")
    admin.delete(f"/api/scans/{scan_id}")
    analyst.post("/api/auth/logout")
    events = {row["event"] for row in audit_rows(admin)}
    assert {"login.ok", "scan.submitted", "scan.decision", "report.exported", "scan.deleted", "logout"} <= events
    check = admin.get("/api/admin/audit/verify").json()
    assert check == {"ok": True, "rows_checked": admin.get("/api/admin/audit").json()["total"], "first_bad_id": None}


# ---------------------------------------------------------------- the pages and the backend agree

def test_every_route_the_pages_call_exists_in_the_backend(stack):
    """Reads frontend/js/api.js and checks each request against the backend's own route list."""
    source = (FRONTEND / "js" / "api.js").read_text(encoding="utf-8")
    calls = re.findall(r'request\("([A-Z]+)",\s*[`"](/api/[^`"$?]*)', source)
    assert len(calls) >= 15
    routes = stack.http.get("/api/openapi.json").json()["paths"]
    for method, prefix in calls:
        matches = [path for path, methods in routes.items() if method.lower() in methods
                   and (path == prefix.rstrip("/") or path.startswith(prefix))]
        assert matches, f"the pages call {method} {prefix} but the backend has no such route"


def test_pages_follow_the_frontend_safety_rules():
    pages = sorted(FRONTEND.glob("*.html"))
    assert len(pages) == 6
    for page in pages:
        html = page.read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), f"inline script in {page.name}"
        assert not re.search(r"<[^>!]+\son\w+\s*=", html), f"inline event handler in {page.name}"
        assert not re.search(r"<[^>!]+\sstyle\s*=", html), f"inline style in {page.name}"
        for link in re.findall(r'(?:src|href)="([^"#]+)"', html):
            if link.startswith("https://"):
                assert link.startswith("https://cdn.jsdelivr.net/"), f"{page.name} loads from {link}"
                assert "integrity=" in html
            elif not link.startswith(("mailto:", "data:")):
                assert (FRONTEND / link.split("?")[0]).is_file(), f"{page.name} links to missing {link}"

    scripts = sorted((FRONTEND / "js").glob("*.js"))
    for script in scripts:
        code = script.read_text(encoding="utf-8")
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert banned not in code.replace("never with innerHTML", ""), f"{banned} in {script.name}"
        if script.name != "api.js":
            assert "fetch(" not in code, f"{script.name} must go through api.js"
        assert "DEMO_MODE" not in code and "demo" not in script.name       # preview mode is gone
        for imported in re.findall(r'from "\./([^"]+)"', code):
            assert (FRONTEND / "js" / imported).is_file(), f"{script.name} imports missing {imported}"


def test_content_security_policy_allows_what_the_pages_use(stack):
    policy = stack.http.get("/").headers["content-security-policy"]
    assert "script-src 'self'" in policy and "'unsafe-inline'" not in policy and "'unsafe-eval'" not in policy
    assert "https://cdn.jsdelivr.net" in policy.split("style-src")[1].split(";")[0]     # Bootstrap stylesheet
    assert "img-src 'self'" in policy                                                   # background picture
    css = (FRONTEND / "css" / "app.css").read_text(encoding="utf-8")
    for url in re.findall(r'url\("?([^")]+)"?\)', css):
        assert not url.startswith("http"), f"app.css loads {url} from another site"
        assert (FRONTEND / "css" / url).resolve().is_file(), f"app.css refers to missing {url}"
    for asset in ("/css/app.css", "/img/bg-landscape.jpg", "/vendor/bootstrap.min.css", "/js/api.js", "/favicon.svg"):
        response = stack.http.get(asset)
        assert response.status_code == 200, asset
        assert response.headers["cache-control"] == "no-cache"      # a refresh always picks up updated pages
