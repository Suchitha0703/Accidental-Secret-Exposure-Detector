# scanner/risk_classifier.py
# Job: decide how dangerous each finding is, mask the secret, and
# return result dictionaries that contain NO raw secret values.

import os

# Used for sorting: Critical first, Medium last.
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2}

# Base severity for each category of secret.
BASE_SEVERITY = {
    "private_key": "Critical",
    "cloud_credential": "Critical",
    "database_credential": "Critical",
    "access_token": "High",
    "api_key": "High",
    "password": "High",  # secretscan:ignore
    "generic_secret": "Medium",
    "high_entropy": "Medium",
}

# A plain-English reason shown in reports.
SEVERITY_REASONS = {
    "private_key": "A private key can be used to impersonate a server or a user.",
    "cloud_credential": "Cloud credentials can give direct access to cloud resources and billing.",
    "database_credential": "Database credentials can expose or destroy stored data.",
    "access_token": "Access tokens let others act as the account or service.",
    "api_key": "API keys grant access to a service and may expose data or cost money.",
    "password": "A hardcoded password can be reused to log in.",
    "generic_secret": "A variable named like a secret holds a long value.",
    "high_entropy": "A random-looking string may be a secret, but this is not certain.",
}

# A generic finding whose value is at least this random is raised to High.
UPGRADE_ENTROPY = 4.0


def mask_secret(value):
    """
    Hide most of a secret so it is safe to print, log or store.
    Short values are hidden completely. Longer ones keep a few starting
    characters (so a human can recognise them) followed by 8 stars.
    The number of stars is fixed so the real length is not revealed.
    """
    length = len(value)

    if length < 8:
        return "*" * length

    visible = min(4, length // 4)      # show at most 4 characters, never more than 1/4
    return value[:visible] + "*" * 8


def determine_severity(finding):
    """Return (severity, explanation) for one finding."""
    category = finding["category"]
    severity = BASE_SEVERITY.get(category, "Medium")
    explanation = SEVERITY_REASONS.get(category, "A possible sensitive value.")

    entropy = finding.get("entropy") or 0
    if category == "generic_secret" and entropy >= UPGRADE_ENTROPY:
        severity = "High"
        explanation += " Raised to High because the value is also very random."

    return severity, explanation


def severity_sort_key(safe_finding):
    """Sort by severity (Critical first), then file, line and column."""
    return (
        SEVERITY_ORDER[safe_finding["severity"]],
        safe_finding["file"],
        safe_finding["line"],
        safe_finding["column"],
    )


def classify_findings(findings, base_folder=None):
    """
    Turn raw findings into safe, classified dictionaries.
    The raw 'value' is NOT copied: only the masked version is kept.
    If base_folder is given, file paths are shortened relative to it.
    """
    safe_findings = []

    for finding in findings:
        severity, explanation = determine_severity(finding)

        file_path = finding["file"]
        if base_folder:
            file_path = os.path.relpath(file_path, base_folder)

        safe_findings.append({
            "file": file_path,
            "line": finding["line"],
            "column": finding["column"],
            "rule": finding["rule"],
            "category": finding["category"],
            "severity": severity,
            "confidence": finding.get("confidence", "medium"),
            "entropy": finding.get("entropy"),
            "masked_value": mask_secret(finding["value"]),
            "explanation": explanation,
        })

    safe_findings.sort(key=severity_sort_key)
    return safe_findings


def summarize_findings(safe_findings):
    """Count findings per severity, e.g. {'Critical': 1, 'High': 2, 'Medium': 0, 'total': 3}."""
    summary = {"Critical": 0, "High": 0, "Medium": 0}
    for finding in safe_findings:
        summary[finding["severity"]] += 1
    summary["total"] = len(safe_findings)
    return summary

