from __future__ import annotations

import hashlib
import json
import math
import time
from collections import Counter
from pathlib import Path

MAGIC = [
    (b"\x7fELF", "elf"), (b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"hsqs", "squashfs"), (b"sqsh", "squashfs"),
    (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"),
]
COMPRESSED = {"zip", "gzip", "bzip2", "xz", "zstd", "squashfs", "png", "jpeg", "gif"}
MANIFEST_MAX_BYTES = 1024 * 1024


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def file_type(head: bytes) -> str:
    # decided from the first bytes of the file and not from its name
    for magic, name in MAGIC:
        if head.startswith(magic):
            return name
    if head.startswith(b"#!"):
        return "script"
    if b"\x00" in head:
        return "binary"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def category(path: str, kind: str) -> str:
    if path == "manifest.json":
        return "manifest"
    if path.startswith(("etc/init.d/", "etc/rc", "etc/systemd/")) or path == "etc/inittab":
        return "startup"
    if kind == "elf" or path.startswith(("bin/", "sbin/", "usr/bin/", "usr/sbin/")):
        return "executable"
    if path.startswith("etc/"):
        return "config"
    if kind in COMPRESSED:
        return "archive"
    return "other"


def _clean_path(value) -> str | None:
    if not isinstance(value, str):
        return None
    path = value.strip()
    while path.startswith("./"):
        path = path[2:]
    path = path.lstrip("/")
    return path[:1024] or None


def _clean_hash(value) -> str | None:
    if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
        return value.lower()
    return None


def read_manifest(root: Path) -> tuple[dict, dict, str]:
    summary = {"declared": False, "name": None, "vendor": None, "version": None, "declared_files": 0}
    path = root / "manifest.json"
    if not path.is_file():
        return summary, {}, "no manifest.json"
    if path.stat().st_size > MANIFEST_MAX_BYTES:
        return summary, {}, "manifest.json is too large so it was ignored"
    try:
        data = json.loads(path.read_text("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return summary, {}, "manifest.json could not be read so it was ignored"
    if not isinstance(data, dict):
        return summary, {}, "manifest.json is not an object so it was ignored"

    files = data.get("files")
    pairs = files.items() if isinstance(files, dict) else (
        [(f.get("path"), f.get("sha256")) for f in files if isinstance(f, dict)] if isinstance(files, list) else [])
    declared = {}
    for raw_path, raw_hash in list(pairs)[:10_000]:
        clean = _clean_path(raw_path)
        if clean:
            declared[clean] = _clean_hash(raw_hash)

    summary["declared"] = True
    summary["declared_files"] = len(declared)
    for key in ("name", "vendor", "version"):
        if isinstance(data.get(key), (str, int, float)) and not isinstance(data.get(key), bool):
            summary[key] = str(data[key])[:80]
    return summary, declared, "manifest.json found and valid"


def scan(root: Path, skipped: list[dict]) -> dict:
    started = time.perf_counter()
    inventory = []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        data = path.read_bytes()
        rel = path.relative_to(root).as_posix()
        kind = file_type(data[:4096])
        inventory.append({"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                          "type": kind, "category": category(rel, kind), "entropy": round(entropy(data), 3)})
    inventory_ms = round((time.perf_counter() - started) * 1000, 1)

    started = time.perf_counter()
    manifest, declared, note = read_manifest(root)
    manifest.update(file_count=len(inventory), total_bytes=sum(item["size"] for item in inventory), skipped=skipped)
    manifest_ms = round((time.perf_counter() - started) * 1000, 1)

    types = len({item["type"] for item in inventory})
    stages = [
        {"key": "manifest", "name": "Manifest import", "status": "passed", "ms": manifest_ms,
         "detail": f"{len(inventory)} files, {note}"},
        {"key": "inventory", "name": "File and type inventory", "status": "passed", "ms": inventory_ms,
         "detail": f"{len(inventory)} files hashed, {types} file types"},
    ]
    return {"manifest": manifest, "declared": declared, "inventory": inventory, "stages": stages}
