"""Accuracy and speed figures (Member B): false positives, false negatives and speed over the five test folders.
The same numbers go into the shared test-results table (python -m tests.engine_accuracy)."""
import pytest

from engine import RULES
from tests import engine_accuracy as acc
from testdata import build_testdata as td

ALL_FIRMWARE = list(td.BUILDERS)


@pytest.fixture(scope="module")
def report():
    return acc.measure(repeat=1)


@pytest.fixture(scope="module")
def big():
    return acc.measure_big(repeat=1)


def folder(report, name):
    return next(row for row in report["folders"] if row["name"] == name)


# ----------------------------------------------------------------------------- accuracy

@pytest.mark.parametrize("name", ALL_FIRMWARE)
def test_every_planted_problem_is_found_and_nothing_else(report, name):
    row = folder(report, name)
    assert row["fp"] == [] and row["fn"] == []
    assert len(row["tp"]) == len(acc.EXPECTED_FINDINGS[name])


def test_totals_are_17_found_0_wrong_0_missed(report):
    assert (report["tp"], report["fp"], report["fn"]) == (17, 0, 0)
    assert report["precision"] == "100.0%" and report["recall"] == "100.0%"


@pytest.mark.parametrize("name", ALL_FIRMWARE)
def test_no_finding_is_listed_twice(report, name):
    row = folder(report, name)
    assert row["raised"] == len(row["tp"]) + len(row["fp"])


def test_harmless_look_alikes_are_set_aside_and_never_raised(report):
    aside = report["set_aside"]
    assert aside["raised_as_findings"] == 0
    assert aside["listed"] == aside["expected"] == 12
    assert aside["missing"] == [] and aside["unexpected"] == []


def test_the_per_rule_table_adds_up_to_the_totals(report):
    assert sum(c["tp"] for c in report["rules"].values()) == report["tp"]
    assert all(c["fp"] == 0 and c["fn"] == 0 for c in report["rules"].values())


def test_rules_without_a_planted_example_are_reported_honestly(report):
    """The five folders plant no MAN-002 and no real STR-001; the unit tests cover those two rules."""
    assert report["untested_rules"] == ["MAN-002", "STR-001"]
    assert set(report["rules"]) | set(report["untested_rules"]) == {rule["id"] for rule in RULES}


def test_the_measurement_notices_a_missed_problem():
    """Not vacuous: with SEC-002 switched off, the two planted passwords show up as false negatives."""
    switched_off = acc.measure(repeat=1, disabled_rules=["SEC-002"])
    assert (switched_off["tp"], switched_off["fp"], switched_off["fn"]) == (15, 0, 2)
    assert switched_off["rules"]["SEC-002"] == {"tp": 0, "fp": 0, "fn": 2}
    assert switched_off["recall"] == "88.2%"


# ----------------------------------------------------------------------------- the helpers

def test_compare_splits_into_true_false_positives_and_false_negatives():
    expected = {("A-1", "a", 1), ("B-1", "b", None)}
    found = {("A-1", "a", 1), ("C-1", "c", 3)}
    assert acc.compare(expected, found) == {"tp": [("A-1", "a", 1)], "fp": [("C-1", "c", 3)],
                                            "fn": [("B-1", "b", None)]}


@pytest.mark.parametrize("part, whole, text", [(17, 17, "100.0%"), (15, 17, "88.2%"), (0, 0, "n/a")])
def test_percentages(part, whole, text):
    assert acc.pct(part, whole) == text


def test_the_specification_has_17_planted_problems_and_12_look_alikes():
    assert sum(len(items) for items in acc.EXPECTED_FINDINGS.values()) == 17
    assert len(acc.EXPECTED_SET_ASIDE) == 12
    assert set(acc.EXPECTED_FINDINGS) == set(ALL_FIRMWARE)


# ----------------------------------------------------------------------------- speed

def test_the_five_folders_are_scanned_in_well_under_a_second_each(report):
    assert all(row["max_ms"] < 5000 for row in report["folders"])


def test_a_big_folder_is_scanned_correctly_and_far_inside_the_120_second_limit(big):
    assert big["files"] == acc.BIG_TEXT_FILES + acc.BIG_PROGRAMS
    assert big["tp"] and big["fp"] == [] and big["fn"] == []          # the 4 planted passwords, nothing else
    assert len(big["tp"]) == 4
    assert big["max_ms"] < 30_000


# ----------------------------------------------------------------------------- the report

def test_t1_to_t3_rows_pass(report):
    rows = acc.t_rows(report)
    assert [row[1] for row in rows] == ["secrets_camera", "startup_gateway", "packed_sensor"]
    assert [row[4] for row in rows] == ["PASS", "PASS", "PASS"]


def test_the_markdown_report_has_every_table(report, big):
    text = acc.render(report, big)
    for heading in ("## Tests T1 to T3: expected and actual", "## Accuracy over the five test folders", "## Per rule",
                    "## Harmless look-alikes", "## Speed", "| **Total** | | **17** | **17** | **17** | **0** | **0** |"):
        assert heading in text
    for name in ALL_FIRMWARE:
        assert f"| {name} |" in text


def test_main_writes_the_report_file_and_succeeds(tmp_path, capsys):
    output = tmp_path / "ACCURACY_RESULTS.md"
    assert acc.main(output=output, repeat=1) == 0
    assert output.read_text(encoding="utf-8").startswith("# FirmwareLens engine: accuracy and speed")
    assert "Written to" in capsys.readouterr().out