# scanner/pattern_detector.py
# Job: apply regex rules to lines of text and report possible secrets.

import re

# Lines longer than this are skipped. Minified files can have one enormous
# line, and running many patterns on it would make the scan very slow.
MAX_LINE_LENGTH = 1000

# Each rule is a dictionary:
#   name     -> shown in reports
#   category -> which kind of secret this is
#   pattern  -> the regular expression
#   group    -> which part of the match is the secret (0 = whole match)
RULES = [
    {
        "name": "AWS Access Key ID",
        "category": "cloud_credential",
        "pattern": r"""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b""",
        "group": 0,
    },
    {
        "name": "AWS Secret Access Key",
        "category": "cloud_credential",
        "pattern": r"""(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?""",
        "group": 1,
    },
    {
        "name": "Google API Key",
        "category": "api_key",
        "pattern": r"""\bAIza[0-9A-Za-z_-]{35}""",
        "group": 0,
    },
    {
        "name": "GitHub Token",
        "category": "access_token",
        "pattern": r"""\bgh[pousr]_[A-Za-z0-9]{36,}""",
        "group": 0,
    },
    {
        "name": "Slack Token",
        "category": "access_token",
        "pattern": r"""\bxox[baprs]-[A-Za-z0-9-]{10,}""",
        "group": 0,
    },
    {
        "name": "JSON Web Token",
        "category": "access_token",
        "pattern": r"""\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}""",
        "group": 0,
    },
    {
        "name": "Private Key Block",
        "category": "private_key",
        "pattern": r"""-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----""",
        "group": 0,
    },
    {
        "name": "Database URL Password",
        "category": "database_credential",
        "pattern": r"""\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@"']+:([^\s@/"']+)@[^\s"']+""",
        "group": 1,
    },
    {
        "name": "Password (quoted)",
        "category": "password",
        "pattern": r"""(?i)\b[\w.-]*(?:password|passwd|pwd)[\w.-]*["']?\s*[:=]\s*["']([^"'\s]{4,})["']""",
        "group": 1,
    },
    {
        "name": "Password (unquoted)",
        "category": "password",
        "pattern": r"""(?i)^\s*[\w.-]*(?:password|passwd|pwd)[\w.-]*\s*[:=]\s*([^\s"'#()]{4,})\s*$""",
        "group": 1,
    },
    {
        "name": "Generic Secret Assignment",
        "category": "generic_secret",
        "pattern": r"""(?i)\b[\w.-]*(?:api[_-]?key|secret|token|access[_-]?key)[\w.-]*["']?\s*[:=]\s*["']([A-Za-z0-9_\-/+=.]{16,})["']""",
        "group": 1,
    },
]

# Compile every pattern once, when this file is first imported.
# Compiling is slow, matching is fast, so we compile only one time.
COMPILED_RULES = []
for _rule in RULES:
    COMPILED_RULES.append({
        "name": _rule["name"],
        "category": _rule["category"],
        "regex": re.compile(_rule["pattern"]),
        "group": _rule["group"],
    })


def detect_in_line(line_text):
    """Apply every rule to one line. Returns a list of findings."""
    findings = []

    if len(line_text) > MAX_LINE_LENGTH:
        return findings

    for rule in COMPILED_RULES:
        for match in rule["regex"].finditer(line_text):
            findings.append({
                "rule": rule["name"],
                "category": rule["category"],
                "value": match.group(rule["group"]),     # raw value: never print it!
                "column": match.start(rule["group"]) + 1,
            })
    return findings


def detect_in_lines(file_path, lines):
    """Apply the rules to a list of (line_number, line_text) pairs."""
    findings = []
    for line_number, line_text in lines:
        for finding in detect_in_line(line_text):
            finding["file"] = file_path
            finding["line"] = line_number
            findings.append(finding)
    return findings


def detect_secrets(scan_result):
    """Run detection on everything returned by scanner.file_scanner.scan_target()."""
    all_findings = []
    for file_item in scan_result["files"]:
        all_findings.extend(detect_in_lines(file_item["path"], file_item["lines"]))
    return all_findings
