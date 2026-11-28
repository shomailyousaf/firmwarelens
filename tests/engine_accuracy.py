"""Accuracy and speed figures for the shared test-results table (Member B).

Run it from the project folder:   python -m tests.engine_accuracy
It scans the five test folders with the real engine, compares what was found with what the test data
is MEANT to contain, and writes the result as tables to engine/ACCURACY_RESULTS.md.

Words used (the same as in the documentation):
  true positive   (TP)  a planted problem the engine found
  false positive  (FP)  a finding about something that is not a problem
  false negative  (FN)  a planted problem the engine missed
  precision = TP / (TP + FP)   "how many findings were right"
  recall    = TP / (TP + FN)   "how many problems were found"
"""
from __future__ import annotations

import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

import engine
from tests.engine_helpers import scan_files, scan_firmware
from testdata import build_testdata as td

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "engine" / "ACCURACY_RESULTS.md"
REPEAT = 5                      # every folder is scanned this many times and the median time is reported

# ------------------------------------------------------------------------------ the specification
# What each test folder is MEANT to contain: (rule, file, line). This is written down here by hand,
# not taken from the engine's output, so the engine is judged against something it did not produce.
EXPECTED_FINDINGS = {
    "clean_router": set(),
    "secrets_camera": {
        ("SEC-002", "etc/camera.conf", 3), ("SEC-002", "etc/camera.conf", 4),
        ("CRED-001", "etc/shadow", 1), ("CRED-002", "etc/shadow", 2),
        ("CFG-001", "etc/ssh/sshd_config", 1), ("CFG-002", "etc/ssh/sshd_config", 2),
        ("SEC-001", "etc/ssl/device.key", 1), ("SEC-003", "usr/bin/uploader", None)},
    "startup_gateway": {
        ("MAN-001", "etc/init.d/rcS", None), ("CFG-003", "etc/inetd.conf", 1),
        ("START-001", "etc/init.d/S99monitor", 2), ("START-001", "etc/init.d/rcS", 4),
        ("START-002", "etc/init.d/rcS", 5), ("START-003", "etc/init.d/rcS", 6),
        ("STR-002", "etc/init.d/rcS", 5)},
    "packed_sensor": {("ENT-001", "lib/modules/blob.bin", None), ("ENT-001", "usr/bin/sensord", None)},
    "false_positives": set(),
}

# The look-alikes in false_positives: harmless, so they must NOT be findings, but they must be listed
# as set aside (with a reason) so nothing is dropped silently.
EXPECTED_SET_ASIDE = {
    ("STR-001", "etc/app.conf", 5), ("STR-001", "etc/app.conf", 6), ("STR-001", "etc/app.conf", 7),
    ("STR-002", "usr/share/README", 1),
    ("ENT-001", "usr/share/help.zip", None), ("ENT-001", "usr/share/logo.png", None),
    ("SEC-002", "etc/app.conf", 1), ("SEC-002", "etc/app.conf", 2),
    ("SEC-002", "etc/app.conf", 3), ("SEC-002", "etc/app.conf", 4),
    ("START-001", "etc/init.d/rcS", 3), ("SEC-003", "usr/share/README", 2)}

# The three tests of the project list: which folder, and what they must show.
T_TESTS = [
    ("T1 planted secrets", "secrets_camera", "all 8 planted secrets and weak settings found, masked"),
    ("T2 suspicious startup entries", "startup_gateway", "all 7 startup, telnet and manifest findings"),
    ("T3 packed-looking files", "packed_sensor", "both packed files flagged, nothing else"),
]

BIG_TEXT_FILES = 400
BIG_PROGRAMS = 20
BIG_PLANTED = {("SEC-002", f"etc/conf.d/app{i:03}.conf", 3) for i in (7, 107, 207, 307)}


# ------------------------------------------------------------------------------ small helpers

def key(item: dict) -> tuple:
    return (item["rule_id"], item["path"], item["line"])


def sort_key(item: tuple) -> tuple:
    return (item[1], item[2] or 0, item[0])


def compare(expected: set, found: set) -> dict:
    """Splits the two sets into true positives, false positives and false negatives."""
    return {"tp": sorted(expected & found, key=sort_key),
            "fp": sorted(found - expected, key=sort_key),
            "fn": sorted(expected - found, key=sort_key)}


def pct(part: int, whole: int) -> str:
    return "n/a" if whole == 0 else f"{100 * part / whole:.1f}%"


def engine_ms(result: dict) -> float:
    """Time the engine itself took: the sum of its three stages (indicators, checks, score)."""
    return sum(stage["ms"] for stage in result["stages"])


def size_of(content) -> int:
    return len(content if isinstance(content, bytes) else content.encode("utf-8"))


def _scan_repeatedly(run, repeat: int):
    """Calls run(folder) `repeat` times, each in a fresh temporary folder. Returns last result and the times."""
    times = []
    result = None
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for number in range(repeat):
            result = run(Path(tmp) / f"run{number}")
            times.append(engine_ms(result))
    return result, times


# ------------------------------------------------------------------------------ the big folder (speed)

def big_firmware() -> dict:
    """400 small config files and 20 programs (about 1.6 MB) with 4 planted passwords, built the same way every time."""
    files = {}
    for number in range(BIG_TEXT_FILES):
        lines = [f"# generated file {number}", f"name=device{number}", "mode=auto", "timeout=30"]
        lines += [f"option{n}=value{n}" for n in range(80)]
        if number % 100 == 7:
            lines.insert(2, f"admin_password=Planted{number}Pw")          # becomes line 3
        files[f"etc/conf.d/app{number:03}.conf"] = "\n".join(lines) + "\n"
    for number in range(BIG_PROGRAMS):
        files[f"usr/bin/prog{number:02}"] = b"\x7fELF\x02\x01\x01" + bytes(9) + f"main{number}\x00".encode() * 8000
    return files


def measure_big(repeat: int = 3) -> dict:
    files = big_firmware()
    result, times = _scan_repeatedly(lambda folder: scan_files(folder, files), repeat)
    found = {key(f) for f in result["findings"]}
    megabytes = sum(size_of(content) for content in files.values()) / 1_000_000
    median = statistics.median(times)
    return {"files": len(files), "megabytes": megabytes, "median_ms": median, "max_ms": max(times),
            "mb_per_s": megabytes / (median / 1000) if median else 0.0,
            "found": found, **compare(BIG_PLANTED, found)}


# ------------------------------------------------------------------------------ the measurement

def measure(repeat: int = REPEAT, **config_changes) -> dict:
    """Scans the five folders. config_changes (for example disabled_rules=[...]) go to the engine settings."""
    folders = []
    for name, build in td.BUILDERS.items():
        files = build()
        result, times = _scan_repeatedly(lambda folder: scan_firmware(folder, name, **config_changes), repeat)
        found = {key(f) for f in result["findings"]}
        row = {"name": name, "files": len(files), "bytes": sum(size_of(c) for c in files.values()),
               "raised": len(result["findings"]), "score": result["score"]["value"],
               "level": result["score"]["level"], "median_ms": statistics.median(times), "max_ms": max(times),
               "expected": EXPECTED_FINDINGS[name], "found": found,
               "suppressed": {key(s) for s in result["suppressed"]}}
        row.update(compare(row["expected"], found))
        folders.append(row)

    tp = sum(len(row["tp"]) for row in folders)
    fp = sum(len(row["fp"]) for row in folders)
    fn = sum(len(row["fn"]) for row in folders)

    rules = {}
    for row in folders:
        for group in ("tp", "fp", "fn"):
            for rule_id, _path, _line in row[group]:
                rules.setdefault(rule_id, {"tp": 0, "fp": 0, "fn": 0})[group] += 1
    untested = sorted({rule["id"] for rule in engine.RULES} - set(rules))

    benign = next(row for row in folders if row["name"] == "false_positives")
    set_aside = {"expected": len(EXPECTED_SET_ASIDE), "listed": len(benign["suppressed"] & EXPECTED_SET_ASIDE),
                 "missing": sorted(EXPECTED_SET_ASIDE - benign["suppressed"], key=sort_key),
                 "unexpected": sorted(benign["suppressed"] - EXPECTED_SET_ASIDE, key=sort_key),
                 "raised_as_findings": benign["raised"]}

    return {"folders": folders, "tp": tp, "fp": fp, "fn": fn,
            "precision": pct(tp, tp + fp), "recall": pct(tp, tp + fn),
            "false_positive_share": pct(fp, tp + fp), "false_negative_share": pct(fn, tp + fn),
            "rules": dict(sorted(rules.items())), "untested_rules": untested, "set_aside": set_aside}


# ------------------------------------------------------------------------------ the Markdown report

def t_rows(report: dict) -> list:
    """T1-T3 as rows: test, folder, expected, actual, PASS or FAIL."""
    rows = []
    for title, folder, meaning in T_TESTS:
        row = next(r for r in report["folders"] if r["name"] == folder)
        passed = not row["fp"] and not row["fn"]
        rows.append((title, folder, f"{len(row['expected'])} findings: {meaning}",
                     f"{row['raised']} findings, {len(row['fp'])} wrong, {len(row['fn'])} missed",
                     "PASS" if passed else "FAIL"))
    return rows


def render(report: dict, big: dict) -> str:
    out = ["# FirmwareLens engine: accuracy and speed", "",
           f"Generated by `python -m tests.engine_accuracy` on {time.strftime('%Y-%m-%d %H:%M')}, "
           f"Python {platform.python_version()} on {platform.system()}, ruleset {engine.ENGINE['ruleset']}. "
           "Speed figures change from machine to machine; the accuracy figures do not.", "",
           "## Tests T1 to T3: expected and actual", "",
           "| Test | Folder | Expected | Actual | Result |", "|---|---|---|---|---|"]
    out += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in t_rows(report)]

    out += ["", "## Accuracy over the five test folders", "",
            "| Folder | Files | Planted problems | Findings raised | Found (TP) | Wrong (FP) | Missed (FN) | Score |",
            "|---|---|---|---|---|---|---|---|"]
    for row in report["folders"]:
        out.append(f"| {row['name']} | {row['files']} | {len(row['expected'])} | {row['raised']} | {len(row['tp'])} "
                   f"| {len(row['fp'])} | {len(row['fn'])} | {row['score']} ({row['level']}) |")
    planted = report["tp"] + report["fn"]
    out += [f"| **Total** | | **{planted}** | **{report['tp'] + report['fp']}** | **{report['tp']}** "
            f"| **{report['fp']}** | **{report['fn']}** | |", "",
            f"- Precision (how many findings were right): **{report['precision']}**",
            f"- Recall (how many planted problems were found): **{report['recall']}**",
            f"- False positives: {report['fp']} wrong findings, {report['false_positive_share']} of all findings",
            f"- False negatives: {report['fn']} missed problems, {report['false_negative_share']} of all planted problems"]
    for row in report["folders"]:
        for group, label in (("fp", "Wrong finding"), ("fn", "Missed")):
            for rule_id, path, line in row[group]:
                out.append(f"- {label} in {row['name']}: {rule_id} {path} line {line}")

    out += ["", "## Per rule", "", "| Rule | Found (TP) | Wrong (FP) | Missed (FN) |", "|---|---|---|---|"]
    out += [f"| {rule_id} | {c['tp']} | {c['fp']} | {c['fn']} |" for rule_id, c in report["rules"].items()]
    if report["untested_rules"]:
        out += ["", "No planted example in the five folders (covered by the unit tests only): "
                + ", ".join(report["untested_rules"]) + "."]

    aside = report["set_aside"]
    out += ["", "## Harmless look-alikes (folder false_positives)", "",
            f"- Look-alikes in the folder: {aside['expected']}",
            f"- Raised as findings: {aside['raised_as_findings']}",
            f"- Set aside and listed with a reason: {aside['listed']} of {aside['expected']}"]

    out += ["", "## Speed", "",
            f"Median of {REPEAT} runs, engine only (indicators + checks + score), without unpacking the zip.", "",
            "| Folder | Files | Size | Median | Slowest |", "|---|---|---|---|---|"]
    for row in report["folders"]:
        out.append(f"| {row['name']} | {row['files']} | {row['bytes'] / 1000:.1f} KB "
                   f"| {row['median_ms']:.1f} ms | {row['max_ms']:.1f} ms |")
    out.append(f"| big folder (generated) | {big['files']} | {big['megabytes']:.1f} MB "
               f"| {big['median_ms']:.0f} ms | {big['max_ms']:.0f} ms |")
    out += ["", f"On the big folder the engine reads about {big['mb_per_s']:.1f} MB per second. "
                "The backend stops any scan that takes longer than 120 s (error FL-ENG-001).", "",
            "## What these numbers do and do not show", "",
            "The test folders were written together with the rules, so 0 wrong and 0 missed shows that the engine "
            "does what the rules say. It does not prove the same accuracy on real firmware, which has far more "
            "variety. See the section \"Limitations and ethics\"."]
    return "\n".join(out) + "\n"


def main(output: Path = OUTPUT, repeat: int = REPEAT) -> int:
    report = measure(repeat)
    big = measure_big()
    text = render(report, big)
    output.write_text(text, encoding="utf-8")
    print(text)
    print(f"Written to {output}")
    return 0 if not (report["fp"] or report["fn"] or big["fp"] or big["fn"]) else 1


if __name__ == "__main__":
    sys.exit(main())