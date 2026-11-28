from __future__ import annotations

import re

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos

from .db import now_iso

NOTE = "Evidence is masked. No file contents are included."
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
SUPPRESSED_SHOWN = 60


def as_json(scan: dict, summary: dict, username: str) -> dict:
    return {"report": {"tool": "FirmwareLens", "generated_at": now_iso(), "generated_by": username,
                       "sanitised": True, "note": NOTE},
            "scan": summary, "result": scan["result"]}


def _t(value) -> str:
    text = _CONTROL.sub("?", str(value if value is not None else ""))
    return text.encode("latin-1", "replace").decode("latin-1")


class _Pdf(FPDF):
    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", size=8)
        self.set_text_color(110)
        self.cell(0, 8, _t(f"FirmwareLens evidence report  |  page {self.page_no()}"), align="C")


def as_pdf(scan: dict, username: str) -> bytes:
    result = scan["result"]
    pdf = _Pdf(format="A4")
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.set_margins(16, 16, 16)
    pdf.add_page()
    width = pdf.epw

    def heading(text: str, size: int = 13):
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", size)
        pdf.set_text_color(20)
        pdf.multi_cell(width, 7, _t(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", size=9.5)

    def para(text: str, *, mono: bool = False, color: int = 30):
        pdf.set_font("Courier" if mono else "Helvetica", size=8.5 if mono else 9.5)
        pdf.set_text_color(color)
        pdf.multi_cell(width, 5, _t(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode=WrapMode.CHAR)
        pdf.set_font("Helvetica", size=9.5)

    def pairs(rows: list[tuple[str, str]]):
        for key, value in rows:
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(60)
            pdf.cell(42, 5.5, _t(key))
            pdf.set_font("Helvetica", size=9)
            pdf.set_text_color(20)
            pdf.multi_cell(width - 42, 5.5, _t(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode=WrapMode.CHAR)

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(width, 10, "FirmwareLens evidence report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    para(f"Generated {now_iso()} by {username}. {NOTE}", color=90)

    engine = result.get("engine") or {}
    manifest = result.get("manifest") or {}
    heading("Scan record")
    pairs([
        ("Label", scan["label"]),
        ("Scan ID", scan["id"]),
        ("Archive", scan["filename"]),
        ("Archive SHA-256", scan["sha256"] or "not recorded"),
        ("Archive size", f"{scan['size_bytes']} bytes"),
        ("Submitted", f"{scan['created_at']} by {scan['uploaded_by']}"),
        ("Status", scan["status"]),
        ("Engine", f"{engine.get('name', '-')} {engine.get('version', '')}, rule set {engine.get('ruleset', '-')}"),
        ("Configuration", f"version {scan['config_version']}"),
        ("Analysis time", f"{result.get('timing_ms', 0)} ms"),
        ("Device", " ".join(str(v) for v in (manifest.get("vendor"), manifest.get("name"), manifest.get("version")) if v)
         or "not declared"),
    ])

    if scan["status"] != "completed":
        error = result.get("error") or {}
        heading("Decision: no score")
        para(f"{error.get('code', '')}  {error.get('message', '')}")
        para("Nothing from the archive was kept.", color=90)
        return bytes(pdf.output())

    score = result["score"]
    heading(f"Decision: {score['value']} of 100, {score['level']} risk")
    para(score["recommended_action"])
    para(score["method"], color=90)
    if score["breakdown"]:
        pdf.ln(1)
        pdf.set_font("Helvetica", "B", 9)
        with pdf.table(col_widths=(18, 44, 14, 10, 10, 10), text_align=("LEFT", "LEFT", "LEFT", "RIGHT", "RIGHT", "RIGHT"),
                       line_height=5, first_row_as_headings=True) as table:
            table.row(["Rule", "Name", "Severity", "Hits", "Counted", "Points"])
            pdf.set_font("Helvetica", size=8.5)
            for row in score["breakdown"]:
                table.row([_t(row["rule_id"]), _t(row["rule_name"]), _t(row["severity"]), str(row["hits"]),
                           str(row["counted"]), str(row["points"])])

    # what a reviewer needs to reproduce the decision: the settings the score was worked out with
    config = result.get("config") or {}
    thresholds, weights = config.get("level_thresholds") or {}, config.get("severity_weights") or {}
    heading("Settings used for this decision")
    pairs([
        ("Configuration", f"version {scan['config_version']}"),
        ("Risk levels", f"medium from {thresholds.get('medium', '-')}, high from {thresholds.get('high', '-')}, "
                        f"critical from {thresholds.get('critical', '-')}"),
        ("Points per finding", ", ".join(f"{name} {weights[name]}" for name in ("critical", "high", "medium", "low", "info")
                                         if name in weights) or "-"),
        ("Counted per rule", f"at most {config.get('max_hits_per_rule', '-')} findings"),
        ("Packed-file check", f"entropy of {config.get('entropy_threshold', '-')} bits per byte or more, "
                              f"on files of at least {config.get('entropy_min_bytes', '-')} bytes"),
        ("Rules switched off", ", ".join(config.get("disabled_rules") or []) or "none"),
    ])

    heading(f"Findings ({len(result['findings'])})")
    if not result["findings"]:
        para("No findings. Every enabled rule ran and none matched.")
    order = ["critical", "high", "medium", "low", "info"]
    for f in sorted(result["findings"], key=lambda f: (order.index(f["severity"]), f["id"])):
        pdf.ln(1.5)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(20)
        pdf.multi_cell(width, 5.5, _t(f"{f['id']}  [{f['severity'].upper()}]  {f['rule_id']}  {f['rule_name']}"),
                       new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        where = f"{f['path']} : line {f['line']}" if f.get("line") else f["path"]
        para(where, mono=True, color=60)
        para(f"Evidence: {f['evidence']}", mono=True)
        para(f"Why: {f['reason']}")
        para(f"What to do: {f['recommendation']}   (confidence: {f['confidence']})")

    suppressed = result.get("suppressed") or []
    heading(f"Matches set aside ({len(suppressed)})")
    if suppressed:
        para("These looked like a match but were not reported, for the reason shown. They do not affect the score.",
             color=90)
        for item in suppressed[:SUPPRESSED_SHOWN]:
            where = f"{item['path']} : line {item['line']}" if item.get("line") else item["path"]
            para(f"{item['rule_id']}  {where}", mono=True, color=60)
            para(item.get("reason", ""))
        if len(suppressed) > SUPPRESSED_SHOWN:
            para(f"First {SUPPRESSED_SHOWN} of {len(suppressed)} shown. The JSON export lists them all.", color=90)
    else:
        para("None.")

    heading("Analysis stages")
    for i, stage in enumerate(result["stages"], start=1):
        para(f"{i}. {stage['name']}: {stage['status']}" + (f" - {stage['detail']}" if stage.get("detail") else ""))

    inventory = result["inventory"]
    heading(f"Files in the snapshot ({len(inventory)})")
    shown = inventory[:200]
    with pdf.table(col_widths=(70, 14, 14, 12, 34), line_height=4.6, first_row_as_headings=True,
                   text_align=("LEFT", "LEFT", "RIGHT", "RIGHT", "LEFT")) as table:
        table.row(["Path", "Type", "Bytes", "Entropy", "SHA-256 (first 16)"])
        pdf.set_font("Courier", size=7.5)
        for item in shown:
            table.row([_t(item["path"]), _t(item["type"]), str(item["size"]), f"{item['entropy']:.2f}",
                       _t(item["sha256"][:16])])
    if len(inventory) > len(shown):
        para(f"First {len(shown)} of {len(inventory)} files shown. The JSON export lists them all.", color=90)
    skipped = manifest.get("skipped") or []
    if skipped:
        para(f"{len(skipped)} archive entries were not unpacked (for example symbolic links). "
             "They are listed in the JSON export.", color=90)
    return bytes(pdf.output())
