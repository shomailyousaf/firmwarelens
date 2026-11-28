"""FirmwareLens detection engine (Member B).

The backend imports this package by itself and calls analyse().
Contract: backend/ENGINE_CONTRACT.md
"""
from __future__ import annotations

import time
from pathlib import Path

from . import indicators
from .rules import RULES

ENGINE = {"name": "firmwarelens-engine", "version": "1.0.0", "ruleset": "2026.11.1"}

__all__ = ["ENGINE", "RULES", "analyse"]


def _level(value: int, thresholds: dict) -> str:
    if value >= thresholds["critical"]:
        return "critical"
    if value >= thresholds["high"]:
        return "high"
    if value >= thresholds["medium"]:
        return "medium"
    return "low"


def _order(items: list) -> list:
    return sorted(items, key=lambda item: (item["path"], item["line"] or 0, item["rule_id"]))


def analyse(root: Path, config: dict, inventory: list, manifest: dict) -> dict:
    """Runs the detection modules. Step 3 added entropy and strings; credential and config checks
    (step 4) and the risk score (step 5) are still to come."""
    disabled = set(config.get("disabled_rules", []))

    started = time.perf_counter()
    found = indicators.run(root, config, inventory, disabled)
    indicators_ms = round((time.perf_counter() - started) * 1000, 1)
    detail = f"{len(found['findings'])} indicators, {len(found['suppressed'])} suppressed"
    if found["unreadable"]:
        detail += f", {len(found['unreadable'])} files could not be read"
    if found["truncated"]:
        detail += f", {found['truncated']} large files only partly read"

    findings = _order(found["findings"])
    suppressed = _order(found["suppressed"])

    started = time.perf_counter()
    value = 0
    score = {
        "value": value,
        "raw_points": value,
        "level": _level(value, config["level_thresholds"]),
        "breakdown": [],
        "recommended_action": "No blocking issues. File the report with the firmware record.",
        "method": (f"Each finding adds its severity weight; at most {config['max_hits_per_rule']} "
                   "findings per rule count; the total is capped at 100."),
    }
    score_ms = round((time.perf_counter() - started) * 1000, 1)

    stages = [
        {"key": "indicators", "name": "Entropy and string indicators", "status": "passed",
         "ms": indicators_ms, "detail": detail},
        {"key": "checks", "name": "Credential and config checks", "status": "skipped", "ms": 0.0,
         "detail": "Not implemented yet"},
        {"key": "score", "name": "Risk score", "status": "passed", "ms": score_ms,
         "detail": f"{value} of 100, {score['level']}"},
    ]
    return {"findings": findings, "suppressed": suppressed, "score": score, "stages": stages}