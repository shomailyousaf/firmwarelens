"""

The backend imports this package by itself and calls analyse().
Contract: backend/ENGINE_CONTRACT.md
"""
from __future__ import annotations

import time
from pathlib import Path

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


def analyse(root: Path, config: dict, inventory: list, manifest: dict) -> dict:
    """Skeleton: runs no checks yet. Steps 3 to 5 fill in the findings and the score."""
    findings: list[dict] = []
    suppressed: list[dict] = []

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
        {"key": "indicators", "name": "Entropy and string indicators", "status": "skipped", "ms": 0.0,
         "detail": "Not implemented yet"},
        {"key": "checks", "name": "Credential and config checks", "status": "skipped", "ms": 0.0,
         "detail": "Not implemented yet"},
        {"key": "score", "name": "Risk score", "status": "passed", "ms": score_ms,
         "detail": f"{value} of 100, {score['level']}"},
    ]
    return {"findings": findings, "suppressed": suppressed, "score": score, "stages": stages}