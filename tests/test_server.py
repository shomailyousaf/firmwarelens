from fastapi.testclient import TestClient

from backend.main import create_app
from tests.conftest import Client, make_zip


def test_frontend_pages_are_served_unchanged(server):
    from backend import settings
    home = server.http.get("/")
    assert home.status_code == 200 and "<html" in home.text.lower()
    config = server.http.get("/js/config.js").content
    assert config == (settings.FRONTEND_DIR / "js" / "config.js").read_bytes()


def test_security_headers(server):
    for path in ("/", "/api/auth/me"):
        headers = server.http.get(path).headers
        assert "script-src 'self'" in headers["content-security-policy"]
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
    assert server.http.get("/api/auth/me").headers["cache-control"] == "no-store"


def test_api_explorer_is_available(server):
    r = server.http.get("/api/docs")
    assert r.status_code == 200 and "swagger" in r.text.lower()
    assert "content-security-policy" not in r.headers
    assert "/api/scans" in server.http.get("/api/openapi.json").json()["paths"]


def test_unknown_api_route_is_json_404(server):
    r = server.http.get("/api/does-not-exist")
    assert r.status_code == 404 and r.json()["error"]["code"] == "FL-RES-404"


def test_bad_request_body_is_a_clean_422(server):
    r = server.http.post("/api/auth/login", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "FL-REQ-001"


def test_unexpected_errors_hide_details(server, analyst, monkeypatch):
    from backend import routes_scans

    def boom(*args, **kwargs):
        raise RuntimeError("Traceback with /secret/path")
    monkeypatch.setattr(routes_scans, "current_config", boom)
    client = TestClient(server.app, raise_server_exceptions=False)
    client.cookies = analyst.http.cookies
    r = client.get("/api/meta")
    assert r.status_code == 500 and r.json()["error"]["code"] == "FL-GEN-500"
    assert "secret" not in r.text and "Traceback" not in r.text


def test_oversized_body_is_refused_before_reading(server):
    r = server.http.post("/api/auth/login", content=b"x", headers={"Content-Length": str(5 * 1024 * 1024),
                                                                    "Content-Type": "application/json"})
    assert r.status_code == 413


def test_first_run_creates_three_accounts_with_random_passwords(server):
    passwords = server.app.state.initial_passwords
    assert set(passwords) == {"admin", "analyst", "viewer"}
    assert len(set(passwords.values())) == 3 and all(len(p) >= 16 for p in passwords.values())
    saved = (server.data / "initial-passwords.txt").read_text()
    assert all(p in saved for p in passwords.values())


def test_data_survives_a_restart_and_leftover_temp_files_are_cleared(tmp_path, monkeypatch):
    monkeypatch.setenv("FL_ENGINE", "standin")
    data = tmp_path / "data"
    first = create_app(data, bcrypt_rounds=4)
    with TestClient(first) as http:
        passwords = dict(first.state.initial_passwords)
        c = Client(http, first)
        c.login("analyst")
        scan_id = c.upload(make_zip()).json()["scan"]["id"]
    (data / "tmp" / "half-finished-upload.zip").write_bytes(b"partial")

    second = create_app(data, bcrypt_rounds=4)
    with TestClient(second) as http:
        assert second.state.initial_passwords == {}
        c = Client(http, second)
        assert c.login("analyst", passwords["analyst"]).status_code == 200
        assert c.get(f"/api/scans/{scan_id}").json()["scan"]["status"] == "completed"
        assert list((data / "tmp").iterdir()) == []
