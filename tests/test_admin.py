import pytest

from tests.conftest import make_zip


def test_config_change_creates_a_new_version_and_is_logged(admin):
    cfg = admin.get("/api/admin/config").json()
    assert cfg["version"] == 1 and cfg["updated_by"] == "system"
    cfg["config"]["entropy_threshold"] = 7.8
    saved = admin.put("/api/admin/config", json={"config": cfg["config"]}).json()
    assert saved["version"] == 2 and saved["changed"] == ["entropy_threshold: 7.2 -> 7.8"]
    assert saved["updated_by"] == "admin"
    log = admin.get("/api/admin/audit?event=config").json()["items"][0]
    assert log["target"] == "v1 -> v2" and "7.2 -> 7.8" in log["detail"]


def test_saving_unchanged_settings_keeps_the_version(admin):
    cfg = admin.get("/api/admin/config").json()
    saved = admin.put("/api/admin/config", json={"config": cfg["config"]}).json()
    assert saved["version"] == 1 and saved["changed"] == []


def test_new_settings_lead_to_a_fresh_analysis_not_a_duplicate(admin, analyst):
    first = analyst.upload(make_zip()).json()["scan"]
    cfg = admin.get("/api/admin/config").json()["config"]
    cfg["entropy_threshold"] = 8.0
    admin.put("/api/admin/config", json={"config": cfg})
    second = analyst.upload(make_zip()).json()
    assert "duplicate" not in second and second["scan"]["id"] != first["id"]
    assert second["scan"]["config_version"] == 2


@pytest.mark.parametrize("change, message", [
    (lambda c: c["level_thresholds"].update(medium=50), "Level boundaries must go up"),
    (lambda c: c.update(entropy_threshold=9), "entropy_threshold must be between"),
    (lambda c: c.update(max_hits_per_rule=True), "must be a number"),
    (lambda c: c["severity_weights"].update(high=2.5), "must be a whole number"),
    (lambda c: c["limits"].update(max_upload_mb=5000), "limits.max_upload_mb must be between"),
    (lambda c: c.update(extra=1), "Unknown setting: extra"),
    (lambda c: c.pop("max_hits_per_rule"), "Missing setting: max_hits_per_rule"),
    (lambda c: c.update(disabled_rules=["NOPE-001"]), "Unknown rule"),
])
def test_invalid_settings_are_refused(admin, change, message):
    cfg = admin.get("/api/admin/config").json()["config"]
    change(cfg)
    r = admin.put("/api/admin/config", json={"config": cfg})
    assert r.status_code == 422 and r.json()["error"]["code"] == "FL-CFG-001"
    assert message in r.json()["error"]["message"]
    assert admin.get("/api/admin/config").json()["version"] == 1


def test_users_list_never_includes_password_hashes(admin):
    users = admin.get("/api/admin/users").json()["items"]
    assert [u["username"] for u in users] == ["admin", "analyst", "viewer"]
    assert all(set(u) == {"id", "username", "role", "active", "created_at"} for u in users)


def test_create_user_then_sign_in(server, admin):
    r = admin.post("/api/admin/users", json={"username": "shafaq", "password": "long-enough-pw", "role": "analyst"})
    assert r.status_code == 201 and r.json()["user"]["role"] == "analyst"
    assert server.client().login("shafaq", "long-enough-pw").status_code == 200
    assert admin.get("/api/admin/audit?event=user.created").json()["items"][0]["target"] == "shafaq"


@pytest.mark.parametrize("payload, code", [
    ({"username": "analyst", "password": "long-enough-pw", "role": "viewer"}, "FL-USR-001"),
    ({"username": "Bad Name", "password": "long-enough-pw", "role": "viewer"}, "FL-USR-003"),
    ({"username": "newuser", "password": "short", "role": "viewer"}, "FL-USR-004"),
    ({"username": "newuser", "password": "x" * 73, "role": "viewer"}, "FL-USR-004"),
    ({"username": "newuser", "password": "long-enough-pw", "role": "root"}, "FL-USR-005"),
])
def test_bad_new_users_are_refused(admin, payload, code):
    r = admin.post("/api/admin/users", json=payload)
    assert r.json()["error"]["code"] == code


def test_admin_cannot_change_own_account(admin):
    me = admin.get("/api/auth/me").json()["user"]
    r = admin.patch(f"/api/admin/users/{me['id']}", json={"role": "viewer"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "FL-USR-002"


def test_update_unknown_user_is_404(admin):
    assert admin.patch("/api/admin/users/999", json={"active": False}).status_code == 404
