from __future__ import annotations

import concurrent.futures
import copy
import importlib
import logging
import os
from pathlib import Path
from types import ModuleType

from . import settings, standin_engine

log = logging.getLogger("firmwarelens")
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="engine")


class EngineError(Exception):
    pass


def load() -> ModuleType:
    if os.environ.get("FL_ENGINE") == "standin":
        return standin_engine
    try:
        module = importlib.import_module("engine")
    except ModuleNotFoundError as exc:
        if exc.name != "engine":
            raise
        log.warning("No engine package found: using the stand-in engine (no detection rules).")
        return standin_engine
    missing = [name for name in ("ENGINE", "RULES", "analyse") if not hasattr(module, name)]
    if missing:
        log.warning("engine/ is missing %s: using the stand-in engine.", ", ".join(missing))
        return standin_engine
    return module


def rule_ids(engine: ModuleType) -> set[str]:
    return {rule["id"] for rule in engine.RULES}


def run(engine: ModuleType, root: Path, config: dict, snapshot: dict) -> dict:
    # the engine gets copies so it cant change what the backend stores
    inventory = copy.deepcopy(snapshot["inventory"])
    manifest = {**copy.deepcopy(snapshot["manifest"]), "declared_hashes": dict(snapshot["declared"])}
    future = _pool.submit(engine.analyse, root, copy.deepcopy(config), inventory, manifest)
    try:
        raw = future.result(timeout=settings.ENGINE_TIMEOUT_SECONDS)
    except concurrent.futures.TimeoutError:
        raise EngineError(f"The analysis took longer than {settings.ENGINE_TIMEOUT_SECONDS} seconds and was stopped.")
    except Exception:
        log.exception("The engine raised an error")
        raise EngineError("The analysis stopped safely because the engine reported an error.")
    try:
        return normalise(raw, engine)
    except (KeyError, TypeError, ValueError) as exc:
        log.error("The engine returned an unexpected result: %s", exc)
        raise EngineError("The analysis stopped safely because the engine returned an unexpected result.")


def _text(value, limit: int) -> str:
    return str(value if value is not None else "")[:limit]


def normalise(raw: dict, engine: ModuleType) -> dict:
    if not isinstance(raw, dict):
        raise TypeError("result is not a dict")
    rules = {rule["id"]: rule for rule in engine.RULES}

    findings = []
    for number, item in enumerate(raw["findings"], start=1):
        rule = rules.get(item["rule_id"], {})
        severity = item.get("severity") or rule.get("severity")
        if severity not in settings.SEVERITIES:
            raise ValueError(f"finding {number} has severity {severity!r}")
        line = item.get("line")
        findings.append({
            "rule_id": _text(item["rule_id"], 40),
            "rule_name": _text(item.get("rule_name") or rule.get("name"), 120),
            "category": _text(item.get("category") or rule.get("category"), 40),
            "severity": severity,
            "confidence": _text(item.get("confidence") or rule.get("confidence") or "medium", 16),
            "path": _text(item["path"], settings.MAX_PATH),
            "line": int(line) if isinstance(line, int) and not isinstance(line, bool) else None,
            "evidence": _text(item.get("evidence"), 300),
            "reason": _text(item.get("reason"), 500),
            "recommendation": _text(item.get("recommendation"), 500),
            "id": _text(item.get("id") or f"F{number:03d}", 16),
        })

    suppressed = [{"rule_id": _text(s["rule_id"], 40),
                   "rule_name": _text(s.get("rule_name") or rules.get(s["rule_id"], {}).get("name"), 120),
                   "path": _text(s["path"], settings.MAX_PATH),
                   "line": s.get("line") if isinstance(s.get("line"), int) else None,
                   "reason": _text(s.get("reason"), 500)} for s in raw.get("suppressed", [])]

    score = raw["score"]
    value = int(score["value"])
    if not 0 <= value <= 100 or score["level"] not in settings.LEVELS:
        raise ValueError(f"score {value} / level {score['level']!r} out of range")
    score = {
        "value": value,
        "raw_points": int(score.get("raw_points", value)),
        "level": score["level"],
        "breakdown": [{"rule_id": _text(b["rule_id"], 40),
                       "rule_name": _text(b.get("rule_name") or rules.get(b["rule_id"], {}).get("name"), 120),
                       "severity": b["severity"], "hits": int(b["hits"]), "counted": int(b["counted"]),
                       "points": int(b["points"])} for b in score.get("breakdown", [])],
        "recommended_action": _text(score.get("recommended_action"), 300),
        "method": _text(score.get("method"), 300),
    }

    # the backend makes the manifest inventory and report stages itself
    stages = [{"key": _text(s["key"], 32), "name": _text(s["name"], 80),
               "status": s["status"] if s["status"] in ("passed", "failed", "skipped") else "passed",
               **({"ms": float(s["ms"])} if isinstance(s.get("ms"), (int, float)) else {}),
               "detail": _text(s.get("detail"), 300)}
              for s in raw.get("stages", []) if s["key"] not in ("manifest", "inventory", "report")]

    return {"findings": findings, "suppressed": suppressed, "score": score, "stages": stages}
