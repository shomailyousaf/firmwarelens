import sqlite3

import pytest

from backend import audit
from tests.conftest import make_zip


def test_key_actions_are_recorded(server, analyst, admin, viewer):
    server.client().login("analyst", "wrong-password")
    analyst.upload(make_zip())
    analyst.upload(make_zip({"../x": "1"}))
    viewer.get("/api/admin/users")
    events = [(r["event"], r["outcome"]) for r in admin.get("/api/admin/audit?limit=200").json()["items"]]
    for expected in [("login.failed", "denied"), ("login.ok", "ok"), ("scan.submitted", "ok"),
                     ("scan.decision", "ok"), ("scan.decision", "rejected"), ("authz.denied", "denied")]:
        assert expected in events


def test_filters_and_paging(server, admin):
    for _ in range(3):
        server.client().login("viewer", "wrong-password")
    page = admin.get("/api/admin/audit?event=login&outcome=denied&limit=2").json()
    assert page["total"] == 3 and len(page["items"]) == 2
    assert admin.get("/api/admin/audit?actor=viewer&outcome=denied").json()["total"] == 3
    assert admin.get("/api/admin/audit?event=%25").json()["total"] == 0


def test_no_secrets_in_the_log(server, admin):
    server.client().login("analyst", "my-secret-guess")
    text = str(admin.get("/api/admin/audit?limit=200").json())
    assert "my-secret-guess" not in text and server.app.state.initial_passwords["admin"] not in text


def test_log_cannot_be_changed_or_deleted(server, admin):
    conn = server.app.state.store.connect()
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit SET actor = 'someone-else'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit")
    conn.close()


def test_hash_chain_detects_tampering(server, admin):
    conn = server.app.state.store.connect()
    assert audit.verify(conn)["ok"] is True
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit SET actor = 'innocent' WHERE id = 1")
    result = audit.verify(conn)
    assert result["ok"] is False and result["first_bad_id"] == 1
    conn.close()


def test_control_characters_cannot_forge_log_lines(server, admin):
    server.client().login("evil\nadmin login.ok", "x")
    row = admin.get("/api/admin/audit?event=login.failed").json()["items"][0]
    assert "\n" not in row["actor"]
