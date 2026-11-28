"""The rules file (Member B): every rule has a name, a threshold and a reason, and RULES agrees with the
settings, the pages' sample data, the detection modules and the generated document."""
import json
from pathlib import Path

import pytest

from backend import settings
from engine import RULES, checks, indicators, rules_file, scoring
from engine.checks import WORDING

ROOT = Path(__file__).resolve().parent.parent
FIELDS = ("id", "name", "category", "severity", "confidence", "description", "threshold", "reason", "set_aside_when")
INDICATOR_RULES = {"ENT-001", "STR-001", "STR-002"}


def test_there_are_16_rules_with_unique_ids():
    ids = [rule["id"] for rule in RULES]
    assert len(ids) == 16 and len(set(ids)) == 16


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule["id"])
def test_every_rule_has_every_field_filled_in(rule):
    assert set(rule) == set(FIELDS)
    for field in FIELDS:
        assert isinstance(rule[field], str) and rule[field].strip(), field
    for field in ("name", "description", "threshold", "reason", "set_aside_when"):
        assert len(rule[field]) >= 10, field
    assert rule["threshold"] != rule["description"]


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule["id"])
def test_severity_and_confidence_are_known_and_the_id_matches_the_category(rule):
    assert rule["severity"] in settings.DEFAULT_CONFIG["severity_weights"]
    assert rule["confidence"] in ("low", "medium", "high")
    assert rule["id"].split("-")[0] in {"MAN": "manifest", "ENT": "entropy", "STR": "strings", "SEC": "secrets",
                                        "CRED": "credentials", "CFG": "config", "START": "startup"}
    prefix = {"manifest": "MAN", "entropy": "ENT", "strings": "STR", "secrets": "SEC", "credentials": "CRED",
              "config": "CFG", "startup": "START"}[rule["category"]]
    assert rule["id"].startswith(prefix + "-")


def test_every_rule_is_implemented_by_a_module_and_nothing_else_is():
    assert INDICATOR_RULES | set(checks.ALL_RULES) == {rule["id"] for rule in RULES}
    assert not INDICATOR_RULES & set(checks.ALL_RULES)


def test_the_wording_table_covers_exactly_the_rules_of_the_checks_module():
    assert set(WORDING) == set(checks.ALL_RULES)


def test_the_entropy_numbers_in_the_threshold_are_the_default_settings():
    config = settings.DEFAULT_CONFIG
    text = next(rule["threshold"] for rule in RULES if rule["id"] == "ENT-001")
    assert str(config["entropy_threshold"]) in text and str(config["entropy_min_bytes"]) in text
    assert indicators.BINARY_URL_LIMIT == 5 and "At most 5" in next(r["threshold"] for r in RULES if r["id"] == "STR-002")


def test_the_scoring_levels_cover_every_severity_weight():
    assert set(settings.DEFAULT_CONFIG["severity_weights"]) == {"info", "low", "medium", "high", "critical"}
    assert set(scoring.RECOMMENDED_ACTION) == set(scoring.LEVELS)


def test_the_core_fields_match_the_pages_sample_data():
    sample = ROOT / "frontend" / "js" / "demo-data.js"
    if not sample.exists():
        pytest.skip("demo-data.js was removed")
    text = sample.read_text(encoding="utf-8")
    start = text.index('"rules": ') + len('"rules": ')
    expected = json.loads(text[start:text.index("\n ],", start) + 3])
    core = ("id", "name", "category", "severity", "confidence", "description")
    assert {r["id"]: {k: r[k] for k in core} for r in RULES} == {r["id"]: {k: r[k] for k in core} for r in expected}


def test_the_rules_document_is_up_to_date():
    assert rules_file.OUTPUT.read_text(encoding="utf-8") == rules_file.render(), \
        "engine/DETECTION_RULES.md is out of date: run python -m engine.rules_file"


def test_the_rules_document_mentions_every_rule_with_its_threshold():
    text = rules_file.render()
    for rule in RULES:
        assert f"## {rule['id']}: {rule['name']}" in text and rule["threshold"] in text and rule["reason"] in text