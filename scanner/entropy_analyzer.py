# scanner/entropy_analyzer.py
# Job: find random-looking strings (possible secrets) using Shannon entropy,
# and combine those findings with the regex findings.

import math
import re
import string
from collections import Counter

# ---- Settings (we may move these to config.py later) ----
BASE64_THRESHOLD = 4.5      # letters + digits + a few symbols: max possible is 6.0
HEX_THRESHOLD = 3.0         # only 0-9 and a-f: max possible is 4.0
MAX_LINE_LENGTH = 1000      # skip enormous lines (e.g. minified files)

# If a line contains one of these words, we trust the finding a bit more.
SENSITIVE_WORDS = ("secret", "key", "token", "passw", "pwd", "auth", "credential", "api")

# A "candidate" is a run of 20 or more characters from this alphabet,
# optionally ending with = or == (base64 padding).
TOKEN_REGEX = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")


def calculate_entropy(text):
    """Return the Shannon entropy of a string, in bits per character."""
    if not text:
        return 0.0

    total_characters = len(text)
    counts = Counter(text)            # e.g. "aab" -> {"a": 2, "b": 1}

    entropy = 0.0
    for count in counts.values():
        probability = count / total_characters
        entropy -= probability * math.log2(probability)
    return entropy


def classify_token(token):
    """
    Decide what kind of string this is.
    Returns "hex", "base64", or None if it is not worth checking.
    """
    has_letter = any(character.isalpha() for character in token)
    has_digit = any(character.isdigit() for character in token)

    if not (has_letter and has_digit):
        return None                   # plain words or plain numbers

    if all(character in string.hexdigits for character in token):
        return "hex"
    return "base64"


def has_value_context(line_text, start_index):
    """True if the text just before the token is a quote, '=' or ':'."""
    before = line_text[:start_index].rstrip()
    return bool(before) and before[-1] in "\"'=:"


def line_has_sensitive_word(line_text):
    """True if the line mentions words like secret, key, token or password."""
    lowered = line_text.lower()
    return any(word in lowered for word in SENSITIVE_WORDS)


def detect_entropy_in_line(line_text):
    """Return a list of high-entropy findings found in one line."""
    findings = []

    if len(line_text) > MAX_LINE_LENGTH:
        return findings

    for match in TOKEN_REGEX.finditer(line_text):
        token = match.group().rstrip("=")

        kind = classify_token(token)
        if kind is None:
            continue

        if not has_value_context(line_text, match.start()):
            continue

        entropy = calculate_entropy(token)
        threshold = HEX_THRESHOLD if kind == "hex" else BASE64_THRESHOLD
        if entropy < threshold:
            continue

        if kind == "hex":
            rule_name = "High Entropy Hex String"
        else:
            rule_name = "High Entropy Base64 String"

        if line_has_sensitive_word(line_text):
            confidence = "medium"
        else:
            confidence = "low"

        findings.append({
            "rule": rule_name,
            "category": "high_entropy",
            "value": token,                      # raw value: never print it!
            "column": match.start() + 1,
            "entropy": round(entropy, 2),
            "confidence": confidence,
        })
    return findings


def detect_entropy_in_lines(file_path, lines):
    """Run entropy detection on a list of (line_number, line_text) pairs."""
    findings = []
    for line_number, line_text in lines:
        for finding in detect_entropy_in_line(line_text):
            finding["file"] = file_path
            finding["line"] = line_number
            findings.append(finding)
    return findings


def detect_entropy(scan_result):
    """Run entropy detection on everything returned by scan_target()."""
    all_findings = []
    for file_item in scan_result["files"]:
        all_findings.extend(detect_entropy_in_lines(file_item["path"], file_item["lines"]))
    return all_findings


def add_entropy_scores(findings):
    """Give every finding an 'entropy' score (used by later phases)."""
    for finding in findings:
        finding["entropy"] = round(calculate_entropy(finding["value"]), 2)


def overlaps_existing(entropy_finding, pattern_findings):
    """True if a regex finding already covers the same value on the same line."""
    for pattern_finding in pattern_findings:
        same_place = (pattern_finding["file"] == entropy_finding["file"]
                      and pattern_finding["line"] == entropy_finding["line"])
        if same_place:
            entropy_value = entropy_finding["value"]
            pattern_value = pattern_finding["value"]
            if entropy_value in pattern_value or pattern_value in entropy_value:
                return True
    return False


def sort_key(finding):
    """Sort findings by file, then line, then column."""
    return (finding["file"], finding["line"], finding["column"])


def combine_findings(pattern_findings, entropy_findings):
    """
    Merge regex findings and entropy findings into one list.
    If both found the same value, we keep only the regex finding
    (it has a clear name), but it now also carries an entropy score.
    """
    add_entropy_scores(pattern_findings)

    combined = list(pattern_findings)
    for entropy_finding in entropy_findings:
        if not overlaps_existing(entropy_finding, pattern_findings):
            combined.append(entropy_finding)

    combined.sort(key=sort_key)
    return combined
