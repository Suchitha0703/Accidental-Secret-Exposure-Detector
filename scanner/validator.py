# scanner/validator.py
# Job: remove false positives (placeholders, hashes, code references)
# and duplicate findings. Also assigns a confidence level.

# Whole values that are almost always dummy values.
COMMON_PLACEHOLDER_WORDS = {
    "password", "passwd", "pass", "secret", "changeme", "change_me",
    "test", "testing", "demo", "example", "sample", "dummy", "default",
    "none", "null", "todo", "tbd", "12345", "123456", "12345678", "qwerty",
}

# Phrases that, when found INSIDE a value, suggest a placeholder.
PLACEHOLDER_PHRASES = (
    "your_", "your-", "yourapi", "example", "placeholder", "replace",
    "insert", "dummy", "sample", "fake", "<", ">",
)

# Text that suggests the value is a reference to a secret, not the secret itself.
REFERENCE_MARKERS = (
    "(", ")", "${", "{{", "$(", "process.env", "os.environ", "getenv",
)

# Only these categories get the placeholder check (the "weak" rules).
WEAK_CATEGORIES = {"password", "generic_secret", "high_entropy", "database_credential"}

# Hex strings of exactly these lengths are usually MD5, SHA-1 or SHA-256 hashes.
HASH_LENGTHS = (32, 40, 64)

# When two findings overlap, the one with the higher number is kept.
CATEGORY_PRIORITY = {
    "cloud_credential": 4,
    "api_key": 4,
    "access_token": 4,
    "private_key": 4,
    "database_credential": 4,
    "password": 3,
    "generic_secret": 2,
    "high_entropy": 1,
}

# Default confidence for findings that do not have one yet.
CONFIDENCE_BY_CATEGORY = {
    "cloud_credential": "high",
    "api_key": "high",
    "access_token": "high",
    "private_key": "high",
    "database_credential": "high",
    "password": "medium",  # secretscan:ignore
    "generic_secret": "medium",
}


def looks_like_reference(value):
    """True if the value looks like a variable or function call, not a literal."""
    lowered = value.lower()
    for marker in REFERENCE_MARKERS:
        if marker in lowered:
            return True
    if value.startswith("$"):                              # shell variable: $DB_PASS
        return True
    if value.startswith("%") and value.endswith("%"):      # Windows variable: %DB_PASS%
        return True
    return False


def placeholder_reason(value):
    """
    Check a single value.
    Returns a short reason (text) if it looks like a placeholder,
    or None if it looks real.
    """
    lowered = value.lower()

    if looks_like_reference(value):
        return "variable or code reference"

    if lowered in COMMON_PLACEHOLDER_WORDS:
        return "common placeholder word"

    for phrase in PLACEHOLDER_PHRASES:
        if phrase in lowered:
            return "placeholder phrase"

    if len(set(lowered)) <= 2:                  # e.g. "xxxxxxxx" or "abababab"
        return "repeated characters"

    return None


def is_probable_hash(finding):
    """True for a low-confidence hex finding that has the length of a hash."""
    return (finding["rule"] == "High Entropy Hex String"
            and len(finding["value"]) in HASH_LENGTHS
            and finding.get("confidence") == "low")


def rejection_reason(finding):
    """Return the reason to reject this finding, or None to keep it."""
    if is_probable_hash(finding):
        return "looks like a hash"

    if finding["category"] in WEAK_CATEGORIES:
        return placeholder_reason(finding["value"])

    return None


def has_better_duplicate(index, group):
    """
    group is a list of (position, finding) pairs that share the same file and line.
    Returns True if another finding in the group covers the same value and
    should be kept instead of the one at 'index'.
    """
    my_finding = group[index][1]
    my_priority = CATEGORY_PRIORITY.get(my_finding["category"], 0)

    for other_index, (_, other_finding) in enumerate(group):
        if other_index == index:
            continue

        my_value = my_finding["value"]
        other_value = other_finding["value"]
        if my_value not in other_value and other_value not in my_value:
            continue                                    # different secrets

        other_priority = CATEGORY_PRIORITY.get(other_finding["category"], 0)
        if other_priority > my_priority:
            return True
        if other_priority == my_priority and other_index < index:
            return True                                 # tie: keep the first one
    return False


def remove_duplicates(findings):
    """Return (kept, removed). 'removed' items are {"finding": ..., "reason": ...}."""
    # Group the findings by (file, line) so we only compare findings that are close.
    groups = {}
    for position, finding in enumerate(findings):
        key = (finding["file"], finding["line"])
        groups.setdefault(key, []).append((position, finding))

    removed_positions = set()
    for group in groups.values():
        for index in range(len(group)):
            if has_better_duplicate(index, group):
                removed_positions.add(group[index][0])

    kept = []
    removed = []
    for position, finding in enumerate(findings):
        if position in removed_positions:
            removed.append({"finding": finding, "reason": "duplicate finding"})
        else:
            kept.append(finding)
    return kept, removed


def validate_findings(findings):
    """
    Main entry point of this module.
    Returns (valid, rejected):
      valid    -> findings worth reporting (each now has a 'confidence')
      rejected -> list of {"finding": ..., "reason": ...}
    """
    remaining = []
    rejected = []

    for finding in findings:
        reason = rejection_reason(finding)
        if reason:
            rejected.append({"finding": finding, "reason": reason})
        else:
            remaining.append(finding)

    valid, duplicates = remove_duplicates(remaining)
    rejected.extend(duplicates)

    for finding in valid:
        default = CONFIDENCE_BY_CATEGORY.get(finding["category"], "medium")
        finding.setdefault("confidence", default)

    return valid, rejected

