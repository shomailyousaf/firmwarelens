
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from .rules import RULES

RULE_BY_ID = {rule["id"]: rule for rule in RULES}


MAX_READ_BYTES = 2 * 1024 * 1024

TEXT_TYPES = {"text", "script"}            
BINARY_TYPES = {"elf", "binary"}
KNOWN_COMPRESSED = {"zip", "gzip", "bzip2", "xz", "zstd", "squashfs", "png", "jpeg", "gif"}

_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")


def make_finding(rule_id: str, path: str, line: int | None, evidence: str, reason: str,
                 recommendation: str) -> dict:
    rule = RULE_BY_ID[rule_id]
    return {
        "rule_id": rule_id, "rule_name": rule["name"], "category": rule["category"],
        "severity": rule["severity"], "confidence": rule["confidence"],
        "path": path, "line": line, "evidence": evidence, "reason": reason,
        "recommendation": recommendation,
    }


def make_suppressed(rule_id: str, path: str, line: int | None, reason: str) -> dict:
    return {"rule_id": rule_id, "rule_name": RULE_BY_ID[rule_id]["name"], "path": path,
            "line": line, "reason": reason}


def read_file(root: Path, relative: str, limit: int = MAX_READ_BYTES) -> tuple[bytes, bool] | None:
    
    try:
        target = root / relative
        if target.is_symlink():
            return None
        resolved = target.resolve()
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
            return None
        with resolved.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        return None
    return data[:limit], len(data) > limit


def numbered_lines(data: bytes) -> Iterator[tuple[int, str]]:
 
    text = data.decode("utf-8", errors="replace")
    for number, line in enumerate(text.split("\n"), start=1):
        yield number, line.rstrip("\r")


def is_comment(line: str) -> bool:
    return line.lstrip().startswith("#")


def printable_strings(data: bytes) -> list[str]:
   
    return [run.decode("ascii") for run in _PRINTABLE_RUN.findall(data)]