"""The risk score (Member B): severity weights, per-rule cap, 100 cap, levels, breakdown."""
import copy

import pytest

import engine
from backend import engine_bridge, settings
from engine import scoring
from tests.engine_helpers import scan_firmware
from testdata import build_testdata as td

CONFIG = settings.DEFAULT_CONFIG


def fake(rule_id, severity, name="x"):
    return {"rule_id": rule_id, "rule_name": name, "severity": severity}


def config(**changes):
    new = copy.deepcopy(CONFIG)
    new.update(changes)
    return new


# ----------------------------------------------------------------------------- the five folders (sample data)

@pytest.mark.parametrize("name, value, raw, level", [
    ("clean_router", 0, 0, "low"),
    ("secrets_camera", 100, 180, "critical"),
    ("startup_gateway", 100, 125, "critical"),
    ("packed_sensor", 20, 20, "medium"),
    ("false_positives", 0, 0, "low"),
])
def test_sample_folders_get_the_expected_score(tmp_path, name, value, raw, level):
    score = scan_firmware(tmp_path, name)["score"]
    assert (score["value"], score["raw_points"], score["level"]) == (value, raw, level)


def test_secrets_camera_breakdown_matches_the_sample_data(tmp_path):
    breakdown = scan_firmware(tmp_path, "secrets_camera")["score"]["breakdown"]
    assert [(b["rule_id"], b["severity"], b["hits"], b["counted"], b["points"]) for b in breakdown] == [
        ("SEC-002", "high", 2, 2, 40), ("CRED-001", "critical", 1, 1, 35), ("SEC-001", "critical", 1, 1, 35),
        ("CFG-002", "high", 1, 1, 20), ("CRED-002", "high", 1, 1, 20), ("SEC-003", "high", 1, 1, 20),
        ("CFG-001", "medium", 1, 1, 10)]
    assert breakdown[0]["rule_name"] == "Hard-coded password or token"


def test_startup_gateway_breakdown_lists_info_rules_with_zero_points(tmp_path):
    breakdown = scan_firmware(tmp_path, "startup_gateway")["score"]["breakdown"]
    assert [(b["rule_id"], b["hits"], b["points"]) for b in breakdown] == [
        ("START-001", 2, 40), ("START-002", 1, 35), ("CFG-003", 1, 20), ("MAN-001", 1, 20),
        ("START-003", 1, 10), ("STR-002", 1, 0)]


@pytest.mark.parametrize("name, action", [
    ("clean_router", "No blocking issues. File the report with the firmware record."),
    ("packed_sensor", "Review the listed findings before the image is approved."),
    ("secrets_camera", "Reject the image. Treat exposed secrets and credentials as compromised."),
])
def test_recommended_action_and_method_use_the_sample_wording(tmp_path, name, action):
    score = scan_firmware(tmp_path, name)["score"]
    assert score["recommended_action"] == action
    assert score["method"] == ("Each finding adds its severity weight; at most 3 findings per rule count; "
                               "the total is capped at 100.")


def test_the_score_stage_reports_the_result(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor")
    assert result["stages"][2]["detail"] == "20 of 100, medium"
    engine_bridge.normalise(result, engine)


# ----------------------------------------------------------------------------- the rules of the sum

def test_no_findings_scores_zero():
    score = scoring.score([], CONFIG)
    assert (score["value"], score["raw_points"], score["level"], score["breakdown"]) == (0, 0, "low", [])


@pytest.mark.parametrize("severity, points", [("info", 0), ("low", 3), ("medium", 10), ("high", 20), ("critical", 35)])
def test_each_severity_adds_its_weight(severity, points):
    assert scoring.score([fake("A-1", severity)], CONFIG)["raw_points"] == points


def test_at_most_max_hits_per_rule_count():
    score = scoring.score([fake("A-1", "high")] * 7, CONFIG)
    assert score["raw_points"] == 60 and score["breakdown"][0]["hits"] == 7 and score["breakdown"][0]["counted"] == 3


def test_the_cap_setting_is_used():
    assert scoring.score([fake("A-1", "high")] * 7, config(max_hits_per_rule=1))["raw_points"] == 20
    assert scoring.score([fake("A-1", "high")] * 7, config(max_hits_per_rule=0))["raw_points"] == 0


def test_the_total_is_capped_at_100_but_raw_points_keep_the_real_sum():
    score = scoring.score([fake("A-1", "critical")] * 3 + [fake("B-1", "critical")] * 3, CONFIG)
    assert (score["value"], score["raw_points"], score["level"]) == (100, 210, "critical")


def test_weights_come_from_the_settings():
    weights = {"info": 0, "low": 1, "medium": 2, "high": 50, "critical": 60}
    assert scoring.score([fake("A-1", "high")], config(severity_weights=weights))["value"] == 50


def test_an_unknown_severity_counts_zero_instead_of_crashing():
    assert scoring.score([fake("A-1", "weird")], CONFIG)["raw_points"] == 0


@pytest.mark.parametrize("value, level", [(0, "low"), (19, "low"), (20, "medium"), (44, "medium"),
                                          (45, "high"), (69, "high"), (70, "critical"), (100, "critical")])
def test_level_boundaries(value, level):
    assert scoring.level_for(value, CONFIG["level_thresholds"]) == level


def test_high_level_has_its_own_recommended_action():
    score = scoring.score([fake("A-1", "critical"), fake("B-1", "high")], CONFIG)     # 55 points
    assert score["level"] == "high" and score["recommended_action"].startswith("Do not approve")


def test_thresholds_come_from_the_settings(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor", level_thresholds={"medium": 50, "high": 60, "critical": 90})
    assert result["score"]["level"] == "low"


def test_breakdown_is_sorted_by_points_then_rule_id():
    findings = [fake("B-1", "high"), fake("A-1", "high"), fake("C-1", "critical"), fake("D-1", "low")]
    assert [b["rule_id"] for b in scoring.score(findings, CONFIG)["breakdown"]] == ["C-1", "A-1", "B-1", "D-1"]


def test_suppressed_items_never_add_points(tmp_path):
    result = scan_firmware(tmp_path, "false_positives")
    assert result["suppressed"] and result["score"]["value"] == 0


def test_disabling_a_rule_removes_its_points(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor", disabled_rules=["ENT-001"])
    assert result["score"]["value"] == 0 and result["score"]["breakdown"] == []


@pytest.mark.parametrize("name", list(td.BUILDERS))
def test_the_score_is_the_same_on_every_run(tmp_path, name):
    first = scan_firmware(tmp_path / "a", name)["score"]
    assert first == scan_firmware(tmp_path / "b", name)["score"]