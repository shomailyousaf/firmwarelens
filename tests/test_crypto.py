import base64
import hashlib
import json
import sqlite3

import bcrypt
import pytest
from fastapi.testclient import TestClient

from backend import audit, crypto, settings
from backend.main import create_app
from tests.conftest import make_zip


def raw_db(server) -> sqlite3.Connection:
    conn = sqlite3.connect(server.data / "firmwarelens.db")
    conn.row_factory = sqlite3.Row
    return conn


# salted passwords

def test_same_password_gives_different_hashes_because_of_the_salt(server, admin):
    for name in ("user-one", "user-two"):
        admin.post("/api/admin/users", json={"username": name, "password": "same-password-1", "role": "viewer"})
    rows = raw_db(server).execute("SELECT password_hash FROM users WHERE username LIKE 'user-%'").fetchall()
    first, second = rows[0][0], rows[1][0]
    assert first.startswith("$2b$") and first != second
    assert first[7:29] != second[7:29]                     # the 22 characters after the cost are the salt
    assert bcrypt.checkpw(b"same-password-1", first.encode()) and bcrypt.checkpw(b"same-password-1", second.encode())


# hmac audit chain

def test_verify_route_reports_an_intact_log(admin, analyst, viewer):
    result = admin.get("/api/admin/audit/verify").json()
    assert result["ok"] is True and result["rows_checked"] >= 3 and result["first_bad_id"] is None
    assert analyst.get("/api/admin/audit/verify").status_code == 403
    assert viewer.get("/api/admin/audit/verify").status_code == 403


def test_rebuilding_the_chain_without_the_key_is_detected(server, admin):
    conn = raw_db(server)
    conn.execute("DROP TRIGGER audit_no_update")
    rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = audit.GENESIS
    # the attacker edits a row and recomputes every hash but has no key so uses plain sha256
    for row in rows:
        data = {field: row[field] for field in audit.FIELDS}
        if row["id"] == 1:
            data["actor"] = "someone-else"
        new_hash = hashlib.sha256((prev + "\x1e" + "\x1f".join(data[f] for f in audit.FIELDS)).encode()).hexdigest()
        conn.execute("UPDATE audit SET actor = ?, prev_hash = ?, hash = ? WHERE id = ?",
                     (data["actor"], prev, new_hash, row["id"]))
        prev = new_hash
    conn.commit()
    result = admin.get("/api/admin/audit/verify").json()
    assert result["ok"] is False and result["first_bad_id"] == 1


def test_verify_audit_command(server, admin, monkeypatch, capsys):
    from backend.__main__ import verify_audit
    monkeypatch.setattr(settings, "DEFAULT_DATA_DIR", server.data)
    monkeypatch.setattr(settings, "DEFAULT_KEY_FILE", server.key_file)
    assert verify_audit() == 0 and "Audit log OK" in capsys.readouterr().out
    conn = raw_db(server)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit SET detail = 'edited' WHERE id = 1")
    conn.commit()
    assert verify_audit() == 2 and "row 1" in capsys.readouterr().out


# encryption at rest

def test_results_are_encrypted_in_the_database(server, analyst):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    stored = raw_db(server).execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()[0]
    assert stored.startswith("enc1:")
    assert "etc/passwd" not in stored and "inventory" not in stored
    result = analyst.get(f"/api/scans/{scan_id}").json()["scan"]["result"]
    assert any(item["path"] == "etc/passwd" for item in result["inventory"])


def test_changed_ciphertext_is_caught(server, analyst, admin):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    conn = raw_db(server)
    stored = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()[0]
    raw = bytearray(base64.b64decode(stored[5:]))
    raw[20] ^= 1
    conn.execute("UPDATE scans SET result_json = ? WHERE id = ?", ("enc1:" + base64.b64encode(raw).decode(), scan_id))
    conn.commit()
    r = analyst.get(f"/api/scans/{scan_id}")
    assert r.status_code == 500 and r.json()["error"]["code"] == "FL-INT-001"
    assert analyst.get(f"/api/scans/{scan_id}/report.pdf").json()["error"]["code"] == "FL-INT-001"
    assert admin.get("/api/admin/audit?event=integrity").json()["total"] == 2


def test_result_moved_to_another_scan_is_caught(server, analyst):
    first = analyst.upload(make_zip({"a.txt": "1"})).json()["scan"]["id"]
    second = analyst.upload(make_zip({"b.txt": "2"})).json()["scan"]["id"]
    conn = raw_db(server)
    other = conn.execute("SELECT result_json FROM scans WHERE id = ?", (first,)).fetchone()[0]
    conn.execute("UPDATE scans SET result_json = ? WHERE id = ?", (other, second))
    conn.commit()
    assert analyst.get(f"/api/scans/{second}").json()["error"]["code"] == "FL-INT-001"
    assert analyst.get(f"/api/scans/{first}").status_code == 200


def test_unencrypted_rows_from_before_still_open(server, analyst):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    conn = raw_db(server)
    plain = crypto.decrypt(server.app.state.store.keys.data,
                           conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()[0], scan_id)
    conn.execute("UPDATE scans SET result_json = ? WHERE id = ?", (plain, scan_id))
    conn.commit()
    assert analyst.get(f"/api/scans/{scan_id}").json()["scan"]["status"] == "completed"


# keys file

def test_keys_file_is_outside_the_data_folder(server):
    keys = json.loads(server.key_file.read_text())
    assert {"audit", "data"} <= set(keys)
    assert all(len(base64.b64decode(keys[name])) == 32 for name in ("audit", "data"))
    assert server.data not in server.key_file.parents
    assert not list(server.data.rglob("keys.json"))


def test_wrong_keys_file_stops_the_server(tmp_path, monkeypatch):
    monkeypatch.setenv("FL_ENGINE", "standin")
    data = tmp_path / "data"
    with TestClient(create_app(data, key_file=tmp_path / "a.json", bcrypt_rounds=4)):
        pass
    with pytest.raises(crypto.KeysProblem, match="does not belong"):
        with TestClient(create_app(data, key_file=tmp_path / "b.json", bcrypt_rounds=4)):
            pass


def test_damaged_keys_file_stops_the_server(tmp_path, monkeypatch):
    monkeypatch.setenv("FL_ENGINE", "standin")
    (tmp_path / "keys.json").write_text("{not json")
    with pytest.raises(crypto.KeysProblem, match="damaged"):
        with TestClient(create_app(tmp_path / "data", key_file=tmp_path / "keys.json", bcrypt_rounds=4)):
            pass
