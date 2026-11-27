import stat
import zipfile

import pytest

from tests.conftest import CLEAN_FILES, make_zip, symlink_entry


def leftovers(server) -> list:
    return list((server.data / "tmp").iterdir())


def test_clean_snapshot_is_analysed_and_nothing_is_kept(server, analyst):
    r = analyst.upload(make_zip(), label="Test router")
    assert r.status_code == 200
    scan = r.json()["scan"]
    assert scan["status"] == "completed" and scan["label"] == "Test router" and len(scan["sha256"]) == 64
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    paths = {item["path"] for item in result["inventory"]}
    assert paths == set(CLEAN_FILES)
    busybox = next(i for i in result["inventory"] if i["path"] == "bin/busybox")
    assert busybox["type"] == "elf" and busybox["category"] == "executable"
    assert [s["key"] for s in result["stages"]] == ["manifest", "inventory", "indicators", "checks", "score", "report"]
    assert result["config"]["limits"]["max_upload_mb"] == 20 and result["config_version"] == 1
    assert leftovers(server) == []


def test_same_archive_and_settings_returns_the_stored_result(analyst):
    first = analyst.upload(make_zip()).json()["scan"]
    again = analyst.upload(make_zip()).json()
    assert again["duplicate"] is True and again["scan"]["id"] == first["id"]
    assert analyst.get("/api/scans").json()["total"] == 1


def test_label_defaults_to_file_name_and_is_cleaned(analyst):
    scan = analyst.upload(make_zip(), name="DoorCam_v2.zip").json()["scan"]
    assert scan["label"] == "DoorCam_v2"
    scan = analyst.upload(make_zip({"a.txt": "x"}), label="bad\x1b[31mlabel\n").json()["scan"]
    assert scan["label"] == "bad[31mlabel"


def rejected(response, code: str, status: int = 422) -> dict:
    assert response.status_code == status, response.text
    body = response.json()
    assert body["error"]["code"] == code
    return body


def test_path_traversal_is_rejected_and_recorded(server, analyst):
    body = rejected(analyst.upload(make_zip({"../../etc/evil.sh": "boom"})), "FL-UPL-003")
    scan = analyst.get(f"/api/scans/{body['scan']['id']}").json()["scan"]
    assert scan["status"] == "rejected" and scan["score"] is None
    assert scan["result"]["stages"][0]["status"] == "failed"
    assert all(s["status"] == "skipped" for s in scan["result"]["stages"][1:])
    assert not (server.data.parent / "etc").exists() and leftovers(server) == []


@pytest.mark.parametrize("name", ["/etc/passwd", "C:/Windows/evil.dll", "a/../../b", "dir\\..\\evil", ".."])
def test_unsafe_paths_are_rejected(analyst, name):
    rejected(analyst.upload(make_zip({name: "x"})), "FL-UPL-003")


def test_symbolic_links_and_device_files_are_listed_but_never_unpacked(analyst):
    device = zipfile.ZipInfo("dev/console")
    device.external_attr = (stat.S_IFCHR | 0o600) << 16
    data = make_zip(entries=[symlink_entry("etc/shadow-link", "/etc/shadow"), (device, "")])
    scan = analyst.upload(data).json()["scan"]
    assert scan["status"] == "completed"
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    assert {i["path"] for i in result["inventory"]} == set(CLEAN_FILES)
    skipped = {s["path"]: s["reason"] for s in result["manifest"]["skipped"]}
    assert "symbolic link" in skipped["etc/shadow-link"] and "special file" in skipped["dev/console"]


def test_symbolic_link_with_traversal_name_still_rejects_the_archive(analyst):
    rejected(analyst.upload(make_zip(entries=[symlink_entry("../escape", "/etc")])), "FL-UPL-003")


def test_zipped_folder_and_macos_extras_are_handled(analyst):
    files = {f"clean_router/{path}": content for path, content in CLEAN_FILES.items()}
    files["__MACOSX/clean_router/._passwd"] = b"\0\5\x16\7"
    files["clean_router/.DS_Store"] = b"\0\0\0\1Bud1"
    scan = analyst.upload(make_zip(files)).json()["scan"]
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    assert {i["path"] for i in result["inventory"]} == set(CLEAN_FILES)
    assert len(result["manifest"]["skipped"]) == 2


def test_only_links_means_nothing_to_analyse(analyst):
    rejected(analyst.upload(make_zip({}, entries=[symlink_entry("bin/sh", "busybox")])), "FL-UPL-002")


def test_duplicate_paths_differing_only_in_case_are_rejected(analyst):
    rejected(analyst.upload(make_zip({"etc/Passwd": "a", "etc/passwd": "b"})), "FL-UPL-003")


def test_not_a_zip_is_rejected(analyst):
    rejected(analyst.upload(b"this is not a zip file at all"), "FL-UPL-002")


def test_truncated_zip_is_rejected(analyst):
    rejected(analyst.upload(make_zip()[:-40]), "FL-UPL-002")


def test_empty_zip_is_rejected(analyst):
    rejected(analyst.upload(make_zip({})), "FL-UPL-002")


def test_wrong_extension_is_refused_without_a_record(analyst):
    r = analyst.upload(make_zip(), name="firmware.bin")
    assert r.status_code == 400 and r.json()["error"]["code"] == "FL-UPL-007"
    assert analyst.get("/api/scans").json()["total"] == 0


def test_missing_file_is_refused(analyst):
    r = analyst.post("/api/scans", data={"label": "x"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "FL-UPL-007"


def test_encrypted_entry_is_rejected(analyst):
    data = bytearray(make_zip({"secret.txt": "x"}, method=zipfile.ZIP_STORED))
    local, central = data.find(b"PK\x03\x04"), data.find(b"PK\x01\x02")
    data[local + 6] |= 0x1
    data[central + 8] |= 0x1
    rejected(analyst.upload(bytes(data)), "FL-UPL-006")


def test_too_many_files_is_rejected(admin, analyst):
    cfg = admin.get("/api/admin/config").json()["config"]
    cfg["limits"]["max_files"] = 5
    assert admin.put("/api/admin/config", json={"config": cfg}).status_code == 200
    rejected(analyst.upload(make_zip({f"f{i}.txt": "x" for i in range(6)})), "FL-UPL-004")


def test_oversized_upload_is_rejected_413_and_not_hashed(admin, analyst):
    cfg = admin.get("/api/admin/config").json()["config"]
    cfg["limits"]["max_upload_mb"] = 1
    admin.put("/api/admin/config", json={"config": cfg})
    big = make_zip({"blob.bin": bytes(range(256)) * 6000}, method=zipfile.ZIP_STORED)
    body = rejected(analyst.upload(big), "FL-UPL-001", status=413)
    assert body["scan"]["sha256"] is None and body["scan"]["status"] == "rejected"


def test_zip_bomb_is_rejected_before_unpacking(server, analyst):
    bomb = make_zip({"zeros.bin": b"\0" * (20 * 1024 * 1024)})
    rejected(analyst.upload(bomb), "FL-UPL-005")
    assert leftovers(server) == []


def test_file_over_per_file_limit_is_rejected(admin, analyst):
    cfg = admin.get("/api/admin/config").json()["config"]
    cfg["limits"]["max_file_mb"] = 1
    admin.put("/api/admin/config", json={"config": cfg})
    rejected(analyst.upload(make_zip({"big.bin": bytes(range(256)) * 5000}, method=zipfile.ZIP_STORED)), "FL-UPL-005")


def test_unpacking_counts_real_bytes_not_header_sizes(tmp_path):
    from backend import upload
    archive = tmp_path / "a.zip"
    archive.write_bytes(make_zip({"data.bin": b"A" * 5000}))
    generous = upload.Limits(10**8, 100, 10**8, 10**8, 10**6)
    checked = upload.inspect(archive, generous, archive.stat().st_size)
    strict = upload.Limits(10**8, 100, 10**8, 1000, 10**6)
    with pytest.raises(upload.Rejected) as caught:
        upload.extract(archive, checked.files, tmp_path / "out", strict)
    assert caught.value.code == "FL-UPL-005"
    assert (tmp_path / "out" / "data.bin").stat().st_size <= 1000


def test_upload_rate_limit(analyst, monkeypatch):
    from backend import settings
    monkeypatch.setattr(settings, "UPLOADS_PER_MINUTE", 2)
    analyst.upload(make_zip({"a.txt": "1"}))
    analyst.upload(make_zip({"a.txt": "2"}))
    r = analyst.upload(make_zip({"a.txt": "3"}))
    assert r.status_code == 429 and r.json()["error"]["code"] == "FL-RATE-002"
