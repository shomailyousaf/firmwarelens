from __future__ import annotations

from . import settings
from .errors import ApiError


def _fail(message: str):
    raise ApiError(422, "FL-CFG-001", message)


def _number(value, name: str, low, high, *, whole: bool = True):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{name} must be a number.")
    if whole and value != int(value):
        _fail(f"{name} must be a whole number.")
    if not low <= value <= high:
        _fail(f"{name} must be between {low} and {high}.")
    return int(value) if whole else float(value)


def _exact_keys(value, expected, name: str) -> None:
    if not isinstance(value, dict):
        _fail(f"{name} must be an object.")
    unknown = set(value) - set(expected)
    missing = set(expected) - set(value)
    if unknown:
        _fail(f"Unknown setting: {sorted(unknown)[0]}.")
    if missing:
        _fail(f"Missing setting: {sorted(missing)[0]}.")


def validate(raw, known_rules: set[str]) -> dict:
    default = settings.DEFAULT_CONFIG
    _exact_keys(raw, default, "config")
    _exact_keys(raw["level_thresholds"], default["level_thresholds"], "level_thresholds")
    _exact_keys(raw["severity_weights"], default["severity_weights"], "severity_weights")
    _exact_keys(raw["limits"], default["limits"], "limits")

    thresholds = {k: _number(raw["level_thresholds"][k], f"level_thresholds.{k}", 1, 100)
                  for k in ("medium", "high", "critical")}
    if not thresholds["medium"] < thresholds["high"] < thresholds["critical"]:
        _fail("Level boundaries must go up: medium below high, high below critical.")

    disabled = raw["disabled_rules"]
    if not isinstance(disabled, list) or not all(isinstance(r, str) for r in disabled):
        _fail("disabled_rules must be a list of rule ids.")
    if len(set(disabled)) != len(disabled):
        _fail("disabled_rules lists a rule twice.")
    unknown = [r for r in disabled if r not in known_rules]
    if unknown:
        _fail(f"Unknown rule: {unknown[0][:40]}.")

    ceil = settings.CEILINGS
    limits = {
        "max_upload_mb": _number(raw["limits"]["max_upload_mb"], "limits.max_upload_mb", 1, ceil["max_upload_mb"]),
        "max_files": _number(raw["limits"]["max_files"], "limits.max_files", 1, ceil["max_files"]),
        "max_unpacked_mb": _number(raw["limits"]["max_unpacked_mb"], "limits.max_unpacked_mb", 1, ceil["max_unpacked_mb"]),
        "max_file_mb": _number(raw["limits"]["max_file_mb"], "limits.max_file_mb", 1, ceil["max_file_mb"]),
        "max_ratio": _number(raw["limits"]["max_ratio"], "limits.max_ratio", 1, ceil["max_ratio"]),
    }

    return {
        "entropy_threshold": _number(raw["entropy_threshold"], "entropy_threshold", 0.1, 8.0, whole=False),
        "entropy_min_bytes": _number(raw["entropy_min_bytes"], "entropy_min_bytes", 1, 100 * 1024 * 1024),
        "level_thresholds": thresholds,
        "severity_weights": {k: _number(raw["severity_weights"][k], f"severity_weights.{k}", 0, 100)
                             for k in ("info", "low", "medium", "high", "critical")},
        "max_hits_per_rule": _number(raw["max_hits_per_rule"], "max_hits_per_rule", 1, 100),
        "disabled_rules": sorted(disabled),
        "limits": limits,
    }


def flatten(config: dict, prefix: str = "") -> dict:
    flat = {}
    for key, value in config.items():
        if isinstance(value, dict):
            flat.update(flatten(value, f"{prefix}{key}."))
        else:
            flat[prefix + key] = ", ".join(value) or "none" if isinstance(value, list) else value
    return flat


def changes(before: dict, after: dict) -> list[str]:
    old, new = flatten(before), flatten(after)
    return [f"{key}: {old.get(key)} -> {new[key]}" for key in new if str(old.get(key)) != str(new[key])]
