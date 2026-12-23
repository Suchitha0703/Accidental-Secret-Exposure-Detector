# scanner/report_generator.py
# Job: turn a saved (masked) scan into downloadable JSON or CSV text.
# Reports are built from masked data only, so they never contain raw secrets.

import csv
import io
import json

CSV_COLUMNS = [
    "severity", "file", "line", "column", "rule", "category",
    "confidence", "entropy", "masked_value", "explanation",
]

# Spreadsheet programs treat cells starting with these characters as formulas.
FORMULA_STARTERS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Convert a value to text that a spreadsheet will not run as a formula."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_STARTERS):
        return "'" + text
    return text


def build_json_report(scan):
    """Return the whole scan as pretty-printed JSON text."""
    report = {
        "report_type": "Accidental Secret Exposure Detector scan report",
        "note": "All secret values are masked. This report never contains raw credentials.",
        "scan_id": scan.get("id"),
        "target": scan["target"],
        "scanned_at": scan["scanned_at"],
        "duration_seconds": scan["duration_seconds"],
        "files_scanned": scan["files_scanned"],
        "files_skipped": scan["files_skipped"],
        "filtered_out": scan["filtered_out"],
        "summary": scan["summary"],
        "findings": scan["findings"],
        "skipped": scan["skipped"],
    }
    return json.dumps(report, indent=2)


def build_csv_report(scan):
    """Return the findings as CSV text (one row per finding)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    writer.writerow(CSV_COLUMNS)
    for finding in scan["findings"]:
        row = []
        for column in CSV_COLUMNS:
            row.append(csv_safe(finding.get(column)))
        writer.writerow(row)

    return buffer.getvalue()
