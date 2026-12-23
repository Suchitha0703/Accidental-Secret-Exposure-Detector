# scanner/scan_engine.py
# Job: run the whole detection pipeline in the right order and return one
# structured, masked scan result. The dashboard and the Git hook both use this.

import os
import time
from datetime import datetime

from scanner.file_scanner import scan_target
from scanner.pattern_detector import detect_secrets
from scanner.entropy_analyzer import detect_entropy, combine_findings
from scanner.validator import validate_findings
from scanner.risk_classifier import classify_findings, summarize_findings


def get_base_folder(target_path):
    """Folder used to shorten file paths in the result."""
    absolute = os.path.abspath(target_path)
    if os.path.isfile(absolute):
        return os.path.dirname(absolute)
    return absolute


def analyze_scan_result(scan_result, base_folder, target_name, start_time):
    """
    Run detection, validation and classification on an already-read scan.
    scan_result looks like: {"files": [{"path": ..., "lines": [(1, "text")]}],
                             "skipped": [(path, reason)]}
    """
    # 1. Detect, combine and validate.
    pattern_findings = detect_secrets(scan_result)
    entropy_findings = detect_entropy(scan_result)
    combined = combine_findings(pattern_findings, entropy_findings)
    valid, rejected = validate_findings(combined)

    # 2. Classify and mask. After this step no raw secret value remains.
    safe_findings = classify_findings(valid, base_folder)

    skipped = []
    for path, reason in scan_result["skipped"]:
        skipped.append({"path": os.path.relpath(path, base_folder), "reason": reason})

    return {
        "target": target_name,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "duration_seconds": round(time.perf_counter() - start_time, 3),
        "files_scanned": len(scan_result["files"]),
        "files_skipped": len(skipped),
        "filtered_out": len(rejected),
        "summary": summarize_findings(safe_findings),
        "findings": safe_findings,
        "skipped": skipped,
    }


def scan_path(target_path):
    """
    Scan a file or folder and return the structured result.
    Raises FileNotFoundError if the path does not exist.
    """
    start_time = time.perf_counter()

    scan_result = scan_target(target_path)
    base_folder = get_base_folder(target_path)
    target_name = os.path.basename(os.path.abspath(target_path))

    return analyze_scan_result(scan_result, base_folder, target_name, start_time)
