import json
import os

from backend import inventory
from tests.conftest import make_zip


def scan_files(tmp_path, files: dict) -> dict:
    root = tmp_path / "snap"
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    return inventory.scan(root, [])


def test_types_and_categories(tmp_path):
    snap = scan_files(tmp_path, {
        "bin/busybox": b"\x7fELF" + b"\0" * 50,
        "etc/init.d/rcS": "#!/bin/sh\nmount -a\n",
        "etc/passwd": "root:x:0:0::/root:/bin/sh\n",
        "www/logo.png": b"\x89PNG\r\n" + b"\1" * 20,
        "data/blob": b"\xff\xfe\x00\x01" * 10,
        "manifest.json": "{}",
    })
    found = {item["path"]: (item["type"], item["category"]) for item in snap["inventory"]}
    assert found == {
        "bin/busybox": ("elf", "executable"),
        "etc/init.d/rcS": ("script", "startup"),
        "etc/passwd": ("text", "config"),
        "www/logo.png": ("png", "archive"),
        "data/blob": ("binary", "other"),
        "manifest.json": ("text", "manifest"),
    }


def test_hashes_sizes_and_entropy(tmp_path):
    snap = scan_files(tmp_path, {"zeros.bin": b"\0" * 4096, "random.bin": os.urandom(4096)})
    items = {item["path"]: item for item in snap["inventory"]}
    assert items["zeros.bin"]["entropy"] == 0.0
    assert items["random.bin"]["entropy"] > 7.5
    assert items["zeros.bin"]["size"] == 4096 and len(items["zeros.bin"]["sha256"]) == 64
    assert snap["stages"][1]["detail"] == "2 files hashed, 1 file types"


def test_manifest_is_read(tmp_path):
    manifest = {"name": "DoorCam C2", "vendor": "Example Vision", "version": "2.4.0",
                "files": [{"path": "./etc/a.conf", "sha256": "A" * 64}, {"path": "/bin/b", "sha256": "bad"}]}
    snap = scan_files(tmp_path, {"manifest.json": json.dumps(manifest), "etc/a.conf": "x", "bin/b": "y"})
    m = snap["manifest"]
    assert (m["declared"], m["name"], m["vendor"], m["version"]) == (True, "DoorCam C2", "Example Vision", "2.4.0")
    assert m["declared_files"] == 2 and m["file_count"] == 3
    assert snap["declared"] == {"etc/a.conf": "a" * 64, "bin/b": None}
    assert snap["stages"][0]["detail"] == "3 files, manifest.json found and valid"


def test_missing_or_broken_manifest_is_noted_not_fatal(tmp_path):
    assert scan_files(tmp_path / "a", {"x.txt": "1"})["stages"][0]["detail"] == "1 files, no manifest.json"
    broken = scan_files(tmp_path / "b", {"manifest.json": "{not json"})
    assert broken["manifest"]["declared"] is False
    assert "could not be read" in broken["stages"][0]["detail"]


def test_inventory_and_manifest_show_up_on_the_scan(analyst):
    files = {"manifest.json": json.dumps({"name": "R1", "vendor": "V", "version": "1", "files": {"etc/a": "0" * 64}}),
             "etc/a": "hello"}
    scan = analyst.upload(make_zip(files)).json()["scan"]
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    assert result["manifest"]["name"] == "R1" and result["manifest"]["declared_files"] == 1
    assert [s["key"] for s in result["stages"][:2]] == ["manifest", "inventory"]
    assert all(s["status"] == "passed" for s in result["stages"][:2])
