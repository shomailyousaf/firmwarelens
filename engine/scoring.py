
from __future__ import annotations

LEVELS = ("low", "medium", "high", "critical")

RECOMMENDED_ACTION = {
    "low": "No blocking issues. File the report with the firmware record.",
    "medium": "Review the listed findings before the image is approved.",
    "high": "Do not approve the image until the high-severity findings are fixed.",
    "critical": "Reject the image. Treat exposed secrets and credentials as compromised.",
}


def level_for(value: int, thresholds: dict) -> str:
    if value >= thresholds["critical"]:
        return "critical"
    if value >= thresholds["high"]:
        return "high"
    if value >= thresholds["medium"]:
        return "medium"
    return "low"


def score(findings: list, config: dict) -> dict:
    weights = config["severity_weights"]
    max_hits = max(0, int(config["max_hits_per_rule"]))

    grouped: dict[str, dict] = {}
    for finding in findings:
        entry = grouped.setdefault(finding["rule_id"], {
            "rule_id": finding["rule_id"], "rule_name": finding["rule_name"],
            "severity": finding["severity"], "hits": 0})
        entry["hits"] += 1

    breakdown = []
    for entry in grouped.values():
        entry["counted"] = min(entry["hits"], max_hits)
        entry["points"] = entry["counted"] * int(weights.get(entry["severity"], 0))
        breakdown.append(entry)
    breakdown.sort(key=lambda item: (-item["points"], item["rule_id"]))

    raw_points = sum(item["points"] for item in breakdown)
    value = min(100, raw_points)
    level = level_for(value, config["level_thresholds"])
    return {
        "value": value,
        "raw_points": raw_points,
        "level": level,
        "breakdown": breakdown,
        "recommended_action": RECOMMENDED_ACTION[level],
        "method": (f"Each finding adds its severity weight; at most {config['max_hits_per_rule']} "
                   "findings per rule count; the total is capped at 100."),
    }