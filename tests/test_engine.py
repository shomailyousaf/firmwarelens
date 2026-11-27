import types

import pytest

from backend import engine_bridge, settings
from tests.conftest import CLEAN_FILES, make_zip

RULES = [{"id": "SEC-001", "name": "Private key in image", "category": "secrets", "severity": "critical",
          "confidence": "high", "description": "A PEM private key block is stored in the firmware."}]


def fake_engine(analyse):
    return types.SimpleNamespace(ENGINE={"name": "test-engine", "version": "9.9", "ruleset": "t1"},
                                 RULES=RULES, analyse=analyse)


def good_result(root, config, inventory, manifest):
    return {
        "findings": [{"rule_id": "SEC-001", "severity": "critical", "path": "etc/key.pem", "line": 1,
                      "evidence": "-----BEGIN RSA PRIVATE KEY-----" + "x" * 1000, "reason": "PEM header",
                      "recommendation": "Remove the key."}],
        "suppressed": [],
        "score": {"value": 35, "raw_points": 35, "level": "medium",
                  "breakdown": [{"rule_id": "SEC-001", "severity": "critical", "hits": 1, "counted": 1, "points": 35}],
                  "recommended_action": "Review", "method": "sum"},
        "stages": [{"key": "inventory", "name": "should be dropped", "status": "passed", "detail": ""},
                   {"key": "indicators", "name": "Entropy and string indicators", "status": "passed", "ms": 1, "detail": "ok"},
                   {"key": "checks", "name": "Credential and config checks", "status": "passed", "ms": 1, "detail": "ok"},
                   {"key": "score", "name": "Risk score", "status": "passed", "ms": 0, "detail": "35 of 100"}],
    }


@pytest.fixture
def use_engine(server):
    def install(analyse):
        server.app.state.engine = fake_engine(analyse)
    return install


def test_engine_result_is_stored_with_backend_inventory(server, analyst, use_engine):
    use_engine(good_result)
    scan = analyst.upload(make_zip()).json()["scan"]
    assert (scan["score"], scan["level"], scan["finding_count"]) == (35, "medium", 1)
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    finding = result["findings"][0]
    assert finding["rule_name"] == "Private key in image" and finding["id"] == "F001"
    assert len(finding["evidence"]) == 300
    assert result["engine"]["name"] == "test-engine"
    assert [s["key"] for s in result["stages"]] == ["manifest", "inventory", "indicators", "checks", "score", "report"]
    assert {i["path"] for i in result["inventory"]} == set(CLEAN_FILES)
    assert analyst.get(f"/api/scans/{scan['id']}/report.pdf").content.startswith(b"%PDF")


def test_engine_crash_is_recorded_as_failed_without_details(server, analyst, admin, use_engine):
    def crash(*args):
        raise RuntimeError("secret internal detail")
    use_engine(crash)
    r = analyst.upload(make_zip())
    assert r.status_code == 500 and r.json()["error"]["code"] == "FL-ENG-001"
    assert "secret internal detail" not in r.text
    scan = analyst.get(f"/api/scans/{r.json()['scan']['id']}").json()["scan"]
    assert scan["status"] == "failed" and scan["score"] is None
    assert list((server.data / "tmp").iterdir()) == []
    assert admin.get("/api/admin/audit?outcome=failed").json()["total"] == 1


def test_engine_with_the_wrong_signature_fails_safely(analyst, use_engine):
    use_engine(lambda root, config: good_result(root, config, [], {}))
    r = analyst.upload(make_zip())
    assert r.status_code == 500 and r.json()["error"]["code"] == "FL-ENG-001"


@pytest.mark.parametrize("breaks", [
    lambda r: r.pop("findings"),
    lambda r: r.pop("score"),
    lambda r: r["score"].update(value=150),
    lambda r: r["score"].update(level="extreme"),
    lambda r: r["findings"][0].update(severity="apocalyptic"),
])
def test_malformed_engine_output_is_refused(analyst, use_engine, breaks):
    def bad(*args):
        result = good_result(*args)
        breaks(result)
        return result
    use_engine(bad)
    r = analyst.upload(make_zip())
    assert r.status_code == 500 and r.json()["error"]["code"] == "FL-ENG-001"
    assert r.json()["scan"]["status"] == "failed"


def test_engine_gets_files_settings_inventory_and_manifest(analyst, use_engine):
    seen = {}

    def spy(root, config, inventory, manifest):
        seen["files"] = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
        seen["threshold"] = config["entropy_threshold"]
        seen["inventory"] = sorted(i["path"] for i in inventory)
        seen["manifest"] = manifest
        inventory.clear()
        return good_result(root, config, inventory, manifest)
    use_engine(spy)
    files = {"manifest.json": '{"name": "R1", "files": {"etc/a.conf": "' + "a" * 64 + '"}}', "etc/a.conf": "x", "bin/b": "y"}
    scan = analyst.upload(make_zip(files)).json()["scan"]
    assert seen["files"] == seen["inventory"] == ["bin/b", "etc/a.conf", "manifest.json"]
    assert seen["threshold"] == 7.2
    assert seen["manifest"]["name"] == "R1" and seen["manifest"]["declared_hashes"] == {"etc/a.conf": "a" * 64}
    stored = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    assert len(stored["inventory"]) == 3
    assert "declared_hashes" not in stored["manifest"]


def test_slow_engine_is_stopped(analyst, use_engine, monkeypatch):
    import time
    monkeypatch.setattr(settings, "ENGINE_TIMEOUT_SECONDS", 0.2)
    use_engine(lambda *args: time.sleep(1) or good_result(*args))
    r = analyst.upload(make_zip())
    assert r.json()["error"]["code"] == "FL-ENG-001" and "longer than" in r.json()["error"]["message"]


def test_stand_in_is_used_when_no_engine_package(monkeypatch):
    monkeypatch.delenv("FL_ENGINE", raising=False)
    import sys
    monkeypatch.setitem(sys.modules, "engine", None)
    assert engine_bridge.load().ENGINE["version"] == "0.1.0-standin"
