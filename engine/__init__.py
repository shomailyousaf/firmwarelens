"""FirmwareLens detection engine (Member B).

The backend imports this package by itself and calls analyse().
Contract: backend/ENGINE_CONTRACT.md
"""
from __future__ import annotations

import time
from pathlib import Path

from . import checks, indicators, scoring
from .rules import RULES

ENGINE = {"name": "firmwarelens-engine", "version": "1.0.0", "ruleset": "2026.11.1"}

__all__ = ["ENGINE", "RULES", "analyse"]


def _order(items: list) -> list:
    return sorted(items, key=lambda item: (item["path"], item["line"] or 0, item["rule_id"]))


def analyse(root: Path, config: dict, inventory: list, manifest: dict) -> dict:
    """Runs the detection modules: indicators (entropy, strings) and checks (secrets, accounts, config,
    startup, manifest). The risk score (scoring.py) is then worked out from the findings."""
    disabled = set(config.get("disabled_rules", []))

    started = time.perf_counter()
    found = indicators.run(root, config, inventory, disabled)
    indicators_ms = round((time.perf_counter() - started) * 1000, 1)
    detail = f"{len(found['findings'])} indicators, {len(found['suppressed'])} suppressed"
    if found["unreadable"]:
        detail += f", {len(found['unreadable'])} files could not be read"
    if found["truncated"]:
        detail += f", {found['truncated']} large files only partly read"

    started = time.perf_counter()
    checked = checks.run(root, config, inventory, manifest, disabled)
    checks_ms = round((time.perf_counter() - started) * 1000, 1)
    checks_detail = f"{len(checked['findings'])} issues, {len(checked['suppressed'])} suppressed"
    if not checked["manifest_checked"]:
        checks_detail += ", no manifest hashes to compare"
    if checked["unreadable"]:
        checks_detail += f", {len(checked['unreadable'])} files could not be read"
    if checked["truncated"]:
        checks_detail += f", {checked['truncated']} large files only partly read"

    findings = _order(found["findings"] + checked["findings"])
    suppressed = _order(found["suppressed"] + checked["suppressed"])

    started = time.perf_counter()
    score = scoring.score(findings, config)
    value = score["value"]
    score_ms = round((time.perf_counter() - started) * 1000, 1)

    stages = [
        {"key": "indicators", "name": "Entropy and string indicators", "status": "passed",
         "ms": indicators_ms, "detail": detail},
        {"key": "checks", "name": "Credential and config checks", "status": "passed", "ms": checks_ms,
         "detail": checks_detail},
        {"key": "score", "name": "Risk score", "status": "passed", "ms": score_ms,
         "detail": f"{value} of 100, {score['level']}"},
    ]
    return {"findings": findings, "suppressed": suppressed, "score": score, "stages": stages}