from backend import settings


def test_login_returns_user_and_csrf_and_sets_safe_cookie(server):
    c = server.client()
    r = c.login("analyst")
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["username"] == "analyst" and body["user"]["role"] == "analyst"
    assert len(body["csrf_token"]) >= 32
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "password" not in r.text


def test_wrong_password_and_unknown_user_get_the_same_answer(server):
    c = server.client()
    wrong = c.login("analyst", "not-the-password")
    unknown = c.login("nobody", "not-the-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert wrong.json()["error"]["code"] == "FL-AUTH-002"


def test_me_requires_sign_in(server):
    r = server.client().get("/api/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "FL-AUTH-001"


def test_me_and_logout(analyst):
    me = analyst.get("/api/auth/me").json()
    assert me["user"]["username"] == "analyst" and me["idle_seconds"] == settings.SESSION_IDLE_SECONDS
    assert analyst.post("/api/auth/logout").json() == {"ok": True}
    assert analyst.get("/api/auth/me").status_code == 401


def test_session_ends_after_idle_time(analyst, monkeypatch):
    monkeypatch.setattr(settings, "SESSION_IDLE_SECONDS", -1)
    assert analyst.get("/api/auth/me").status_code == 401


def test_forged_cookie_is_refused(server):
    c = server.client()
    c.http.cookies.set(settings.SESSION_COOKIE, "made-up-token")
    assert c.get("/api/scans").status_code == 401


def test_login_is_rate_limited_after_five_failures(server):
    c = server.client()
    for _ in range(settings.LOGIN_FAILURES_PER_ACCOUNT):
        assert c.login("analyst", "wrong-password-1").status_code == 401
    blocked = c.login("analyst")
    assert blocked.status_code == 429 and blocked.json()["error"]["code"] == "FL-RATE-001"
    assert c.login("viewer").status_code == 200


def test_post_without_csrf_token_is_refused(analyst):
    r = analyst.post("/api/auth/logout", csrf=None)
    assert r.status_code == 403 and r.json()["error"]["code"] == "FL-AUTH-004"
    r = analyst.post("/api/auth/logout", csrf="wrong-token")
    assert r.status_code == 403
    assert analyst.get("/api/auth/me").status_code == 200


def test_viewer_cannot_upload_export_or_administer(viewer, analyst):
    from tests.conftest import make_zip
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    assert viewer.upload(make_zip()).status_code == 403
    assert viewer.get(f"/api/scans/{scan_id}/report.json").status_code == 403
    assert viewer.get(f"/api/scans/{scan_id}/report.pdf").status_code == 403
    assert viewer.get("/api/admin/config").status_code == 403
    assert viewer.get(f"/api/scans/{scan_id}").status_code == 200
    denied = viewer.get("/api/admin/audit").json()
    assert denied["error"]["code"] == "FL-AUTH-003" and "scan" not in denied


def test_analyst_cannot_delete_or_administer(analyst):
    from tests.conftest import make_zip
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    assert analyst.delete(f"/api/scans/{scan_id}").status_code == 403
    for path in ("/api/admin/config", "/api/admin/users", "/api/admin/audit"):
        assert analyst.get(path).status_code == 403


def test_disabled_account_is_signed_out_and_cannot_sign_in(server, admin):
    target = server.client()
    target.login("analyst")
    analyst_id = next(u["id"] for u in admin.get("/api/admin/users").json()["items"] if u["username"] == "analyst")
    assert admin.patch(f"/api/admin/users/{analyst_id}", json={"active": False}).status_code == 200
    assert target.get("/api/auth/me").status_code == 401
    assert target.login("analyst").status_code == 401


def test_role_change_applies_on_next_request(server, admin):
    target = server.client()
    target.login("viewer")
    viewer_id = next(u["id"] for u in admin.get("/api/admin/users").json()["items"] if u["username"] == "viewer")
    assert target.get("/api/admin/users").status_code == 403
    admin.patch(f"/api/admin/users/{viewer_id}", json={"role": "admin"})
    assert target.get("/api/admin/users").status_code == 200
