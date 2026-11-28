"""Writes engine/DETECTION_RULES.md from the RULES list (Member B).

    python -m engine.rules_file

The document is generated, never typed by hand, so it can not disagree with the code.
A test fails if the file on disk is out of date.
"""
from __future__ import annotations

from pathlib import Path

from .rules import RULES

OUTPUT = Path(__file__).resolve().parent / "DETECTION_RULES.md"
ORDER = ("critical", "high", "medium", "low", "info")


def render() -> str:
    lines = [
        "# FirmwareLens detection rules",
        "",
        "Generated from `engine/rules.py` by `python -m engine.rules_file`. Do not edit by hand.",
        "",
        "Every rule has a fixed **threshold** (exactly when it fires), a **reason** (why a match matters) and a list",
        "of what is **set aside** as harmless. Set-aside matches are never dropped silently: they are listed under",
        "`suppressed` in the report with the reason. The same firmware and the same settings always give the same result.",
        "",
        "| Rule | Name | Severity | Confidence | Category |",
        "|---|---|---|---|---|",
    ]
    for rule in sorted(RULES, key=lambda r: (ORDER.index(r["severity"]), r["id"])):
        lines.append(f"| {rule['id']} | {rule['name']} | {rule['severity']} | {rule['confidence']} | {rule['category']} |")
    for rule in sorted(RULES, key=lambda r: r["id"]):
        lines += [
            "", f"## {rule['id']}: {rule['name']}", "",
            f"- **Severity / confidence:** {rule['severity']} / {rule['confidence']}",
            f"- **What it looks for:** {rule['description']}",
            f"- **Threshold (when it fires):** {rule['threshold']}",
            f"- **Why it matters:** {rule['reason']}",
            f"- **Set aside as harmless:** {rule['set_aside_when']}",
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    OUTPUT.write_bytes(render().encode("utf-8"))        # bytes, so Windows never changes the line endings
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()