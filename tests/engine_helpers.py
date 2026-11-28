"""Small helpers so engine tests can run the engine on a folder the way the backend does (Member B)."""
from __future__ import annotations

import copy
from pathlib import Path

import engine
from backend import inventory, settings
from testdata import build_testdata as td


def write_files(root: Path, files: dict) -> Path:
    for path, data in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data.encode() if isinstance(data, str) else data)
    return root


def run_engine(root: Path, **config_changes) -> dict:
    """Inventory the folder with the backend's own code, then call engine.analyse()."""
    config = copy.deepcopy(settings.DEFAULT_CONFIG)
    config.update(config_changes)
    snapshot = inventory.scan(root, [])
    manifest = {**snapshot["manifest"], "declared_hashes": dict(snapshot["declared"])}
    return engine.analyse(root, config, snapshot["inventory"], manifest)


def scan_files(tmp_path: Path, files: dict, **config_changes) -> dict:
    return run_engine(write_files(tmp_path / "snapshot", files), **config_changes)


def scan_firmware(tmp_path: Path, name: str, **config_changes) -> dict:
    return scan_files(tmp_path, td.BUILDERS[name](), **config_changes)


def pairs(items: list, with_line: bool = True) -> set:
    """{(rule_id, path, line)} for findings or suppressed items."""
    return {(i["rule_id"], i["path"], i["line"]) if with_line else (i["rule_id"], i["path"]) for i in items}