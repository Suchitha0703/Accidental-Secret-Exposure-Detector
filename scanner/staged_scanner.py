# scanner/staged_scanner.py
# Job: scan the lines ADDED in Git's staging area (what is about to be committed)
# and decide whether the commit should be blocked.

import fnmatch
import os
import re
import subprocess
import time

import config
from scanner.file_scanner import is_supported_file
from scanner.risk_classifier import SEVERITY_ORDER
from scanner.scan_engine import analyze_scan_result

IGNORE_FILE_NAME = ".secretscanignore"
INLINE_IGNORE_MARKER = "secretscan:ignore"
DEFAULT_BLOCK_LEVEL = "High"
VALID_BLOCK_LEVELS = ("Critical", "High", "Medium", "Off")
BANNER = "=" * 62

# Matches a hunk header such as "@@ -10,0 +11,3 @@" and captures the new start line.
HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GitError(Exception):
    """Raised when a Git command fails."""


# ---------------------------------------------------------------- Git helpers

def run_git(arguments, cwd=None):
    """Run a Git command and return its output as text."""
    try:
        completed = subprocess.run(
            ["git"] + arguments, cwd=cwd, capture_output=True, check=False
        )
    except OSError as error:
        raise GitError("Git could not be started.") from error

    if completed.returncode != 0:
        raise GitError("A Git command failed: git " + " ".join(arguments[:2]))
    return completed.stdout.decode("utf-8", errors="replace")


def get_repo_root(cwd=None):
    try:
        output = run_git(["rev-parse", "--show-toplevel"], cwd)
    except GitError as error:
        raise GitError("This folder is not inside a Git repository.") from error
    return output.strip()


def get_block_level(cwd=None):
    """Read 'git config secretscan.blockLevel'. Unset or invalid means High."""
    try:
        value = run_git(["config", "--get", "secretscan.blockLevel"], cwd).strip()
    except GitError:
        return DEFAULT_BLOCK_LEVEL            # git config exits with 1 when unset

    for level in VALID_BLOCK_LEVELS:
        if value.lower() == level.lower():
            return level
    return DEFAULT_BLOCK_LEVEL


def get_staged_diff(cwd=None):
    """The staged changes as a unified diff with zero lines of context."""
    return run_git(
        ["-c", "core.quotepath=off", "diff", "--cached", "-U0", "--no-color",
         "--no-ext-diff", "--diff-filter=ACMR"],
        cwd,
    )


# ---------------------------------------------------------------- diff parsing

def path_from_header(header_line):
    """Turn '+++ b/src/app.py' into 'src/app.py' (None for deleted files)."""
    target = header_line[4:].split("\t")[0].strip()
    if target == "/dev/null":
        return None
    if target.startswith("b/"):
        return target[2:]
    return target


def parse_added_lines(diff_text):
    """
    Return {path: [(line_number, text), ...]} containing only the ADDED lines.
    We split on "\n" only (not splitlines) so odd characters inside a source
    line cannot break the parser.
    """
    files = {}
    current_path = None
    in_header = False
    line_number = 0

    for raw_line in diff_text.split("\n"):
        if raw_line.startswith("diff --git "):
            in_header = True
            current_path = None
            continue

        if in_header:
            if raw_line.startswith("+++ "):
                current_path = path_from_header(raw_line)
                if current_path is not None:
                    files.setdefault(current_path, [])
                continue
            if not raw_line.startswith("@@"):
                continue                      # other header lines (index, ---, mode ...)
            in_header = False                 # first hunk header: real content starts

        match = HUNK_HEADER.match(raw_line)
        if match:
            line_number = int(match.group(1))
            continue

        if current_path is None:
            continue

        if raw_line.startswith("+"):
            files[current_path].append((line_number, raw_line[1:].rstrip("\r")))
            line_number += 1

    return files


# ---------------------------------------------------------------- what to scan

def load_ignore_patterns(repo_root):
    """Read .secretscanignore (one pattern per line, # starts a comment)."""
    patterns = []
    ignore_path = os.path.join(repo_root, IGNORE_FILE_NAME)
    try:
        with open(ignore_path, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    patterns.append(cleaned)
    except OSError:
        pass                                  # no ignore file: nothing is ignored
    return patterns


def should_scan_path(path, patterns):
    """Return (True, "") or (False, reason). 'path' uses forward slashes."""
    for folder in path.split("/")[:-1]:
        if folder in config.SKIP_DIRECTORIES:
            return False, "excluded folder"

    if not is_supported_file(path):
        return False, "unsupported file type"

    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern):
            return False, "ignored by " + IGNORE_FILE_NAME

    return True, ""


def build_scan_result(added_by_path, repo_root, patterns):
    """Convert added lines into the same structure that scan_target() returns."""
    files = []
    skipped = []

    for path, added_lines in added_by_path.items():
        full_path = os.path.join(repo_root, path)

        is_ok, reason = should_scan_path(path, patterns)
        if not is_ok:
            skipped.append((full_path, reason))
            continue

        kept_lines = []
        for line_number, text in added_lines:
            if INLINE_IGNORE_MARKER in text:
                continue                      # developer marked this line as reviewed
            kept_lines.append((line_number, text))

        if kept_lines:
            files.append({"path": full_path, "lines": kept_lines})

    return {"files": files, "skipped": skipped}


def scan_staged_changes(cwd=None):
    """Scan the staged changes and return the structured, masked result."""
    start_time = time.perf_counter()

    repo_root = get_repo_root(cwd)
    added_by_path = parse_added_lines(get_staged_diff(cwd))
    patterns = load_ignore_patterns(repo_root)
    scan_result = build_scan_result(added_by_path, repo_root, patterns)

    return analyze_scan_result(
        scan_result, repo_root, os.path.basename(repo_root), start_time
    )


# ---------------------------------------------------------------- decisions

def get_blocking_findings(findings, level):
    """Findings whose severity is at or above the blocking level."""
    if level == "Off":
        return []

    limit = SEVERITY_ORDER[level]
    blocking = []
    for finding in findings:
        if SEVERITY_ORDER[finding["severity"]] <= limit:
            blocking.append(finding)
    return blocking


def format_findings(findings):
    lines = []
    for finding in findings:
        path = finding["file"].replace("\\", "/")
        lines.append(
            f" [{finding['severity']}] {path}:{finding['line']}  "
            f"{finding['rule']}  {finding['masked_value']}"
        )
        lines.append(f"     {finding['explanation']}")
    return "\n".join(lines)


def format_block_message(findings, blocking, level):
    lines = [
        BANNER,
        " COMMIT BLOCKED: possible secrets found in staged changes",
        BANNER,
        format_findings(findings),
        "-" * 62,
        f" {len(blocking)} finding(s) at or above the blocking level ({level}).",
        " What to do:",
        "  1. Remove the secret and load it from an environment variable instead.",
        "  2. If a real secret was exposed, revoke or rotate it at the provider.",
        "  3. If this is a reviewed false alarm, add  # secretscan:ignore  to that line.",
        "  4. To skip this check once (use with care):  git commit --no-verify",
        " Change the blocking level with:  git config secretscan.blockLevel Critical",
        BANNER,
    ]
    return "\n".join(lines)


def build_hook_response(result, level):
    """
    Decide what the hook should do.
    Returns (exit_code, message, use_stderr).
    """
    findings = result["findings"]

    if not findings:
        if result["files_scanned"] == 0:
            return 0, "Secret scan: no scannable staged changes.", False
        message = (f"Secret scan: no secrets found in staged changes "
                   f"({result['files_scanned']} file(s) checked).")
        return 0, message, False

    blocking = get_blocking_findings(findings, level)
    if blocking:
        return 1, format_block_message(findings, blocking, level), True

    if level == "Off":
        note = "blocking is turned off"
    else:
        note = f"below the blocking level ({level})"

    message = (
        "Secret scan: possible secrets found, but the commit is allowed.\n"
        + format_findings(findings) + "\n"
        + f"Secret scan: {len(findings)} finding(s), {note}."
    )
    return 0, message, True
