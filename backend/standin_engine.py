from __future__ import annotations

from pathlib import Path

ENGINE = {"name": "firmwarelens-standin", "version": "0.1.0-standin", "ruleset": "none"}
RULES: list[dict] = []


# placeholder until the engine folder is added and it runs no rules
def analyse(root: Path, config: dict, inventory: list[dict], manifest: dict) -> dict:
    waiting = "No detection rules yet, waiting for the engine"
    return {
        "findings": [],
        "suppressed": [],
        "score": {"value": 0, "raw_points": 0, "level": "low", "breakdown": [],
                  "recommended_action": "No rules ran yet. Add the engine before relying on this result.",
                  "method": "Each finding adds its severity weight; at most "
                            f"{config['max_hits_per_rule']} findings per rule count; the total is capped at 100."},
        "stages": [
            {"key": "indicators", "name": "Entropy and string indicators", "status": "skipped", "detail": waiting},
            {"key": "checks", "name": "Credential and config checks", "status": "skipped", "detail": waiting},
            {"key": "score", "name": "Risk score", "status": "passed", "ms": 0.0, "detail": "0 of 100, low"},
        ],
    }
