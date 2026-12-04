"""Export findings as JSON, CSV or HTML."""

import csv
import html
import json
import os
from datetime import datetime, timezone

FORMATS = ("json", "csv", "html")


def build_report(root: str, findings, errors, files_scanned: int) -> dict:
    summary = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f.risk in summary:
            summary[f.risk] += 1
    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": os.path.abspath(root),
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "scan_errors": errors,
    }


def _write_json(report, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection (cells starting with = + - @)."""
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


def _write_csv(report, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["change", "path", "risk", "score", "indicators", "old_sha256", "new_sha256"])
        for f in report["findings"]:
            rules = ";".join(f"{i['rule']}({i['severity']})" for i in f["indicators"])
            writer.writerow([f["change"], _csv_safe(f["path"]), f["risk"], f["score"],
                             rules, f["old_sha256"], f["new_sha256"]])


def _write_html(report, path):
    e = html.escape  # file names are attacker-controlled: always escape
    rows = []
    for f in report["findings"]:
        rules = "<br>".join(e(f"{i['rule']} [{i['severity']}]: {i['detail']}") for i in f["indicators"]) or "-"
        rows.append(
            f"<tr class='{e(f['risk'].lower())}'><td>{e(f['change'])}</td><td>{e(f['path'])}</td>"
            f"<td>{e(f['risk'])}</td><td>{f['score']}</td><td>{rules}</td></tr>")
    s = report["summary"]
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>FIM-Guard Report</title>
<style>
body{{font-family:Arial,sans-serif;margin:2em}} table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #bbb;padding:6px;text-align:left;vertical-align:top}} th{{background:#eee}}
tr.high td{{background:#fdd}} tr.medium td{{background:#ffe9c7}} tr.low td{{background:#fffbd0}}
</style></head><body>
<h1>FIM-Guard Integrity Report</h1>
<p>Generated: {e(report['generated'])}<br>Root: {e(report['root'])}<br>
Files scanned: {report['files_scanned']} &mdash; Findings: {report['total_findings']}
(HIGH {s['HIGH']}, MEDIUM {s['MEDIUM']}, LOW {s['LOW']})</p>
<table><tr><th>Change</th><th>Path</th><th>Risk</th><th>Score</th><th>Indicators</th></tr>
{''.join(rows)}</table>
<p>Scan errors: {len(report['scan_errors'])}</p>
</body></html>"""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(doc)


def write_reports(report: dict, outdir: str, formats) -> list:
    """Write the requested formats into `outdir`; return the list of paths."""
    os.makedirs(outdir, exist_ok=True)
    writers = {"json": _write_json, "csv": _write_csv, "html": _write_html}
    written = []
    for fmt in formats:
        path = os.path.join(outdir, f"fim_report.{fmt}")
        writers[fmt](report, path)
        written.append(path)
    return written
