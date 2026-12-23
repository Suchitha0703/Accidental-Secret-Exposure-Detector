# database/db_manager.py
# Job: store and retrieve scan history in SQLite.
# Only MASKED findings are ever stored. There is no column for raw secrets.

import os
import sqlite3

DATABASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(DATABASE_FOLDER, "scan_history.db")

MAX_SKIPPED_STORED = 200      # keep the database small for huge scans
MAX_MASKED_LENGTH = 12        # mask_secret() never returns more than 12 characters


class DatabaseError(Exception):
    """Raised when something goes wrong with the scan-history database."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    target           TEXT    NOT NULL,
    scanned_at       TEXT    NOT NULL,
    duration_seconds REAL    NOT NULL,
    files_scanned    INTEGER NOT NULL,
    files_skipped    INTEGER NOT NULL,
    filtered_out     INTEGER NOT NULL,
    critical_count   INTEGER NOT NULL,
    high_count       INTEGER NOT NULL,
    medium_count     INTEGER NOT NULL,
    total_count      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    file          TEXT    NOT NULL,
    line          INTEGER NOT NULL,
    column_number INTEGER NOT NULL,
    rule          TEXT    NOT NULL,
    category      TEXT    NOT NULL,
    severity      TEXT    NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium')),
    confidence    TEXT    NOT NULL,
    entropy       REAL,
    masked_value  TEXT    NOT NULL,
    explanation   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS skipped_items (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path    TEXT    NOT NULL,
    reason  TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_skipped_scan ON skipped_items(scan_id);
"""


def get_connection(db_path=None):
    """Open a connection with foreign keys on and rows readable by column name."""
    connection = sqlite3.connect(db_path or DEFAULT_DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(db_path=None):
    """Create the tables if they do not exist yet."""
    try:
        connection = get_connection(db_path)
        try:
            connection.executescript(SCHEMA)
        finally:
            connection.close()
    except sqlite3.Error as error:
        raise DatabaseError("Could not initialise the scan history database.") from error


def check_no_raw_values(findings):
    """Safety net: refuse to store anything that might be an unmasked secret."""
    for finding in findings:
        if "value" in finding:
            raise DatabaseError("Refusing to store a finding that contains a raw value.")

        masked = finding.get("masked_value", "")
        if "*" not in masked or len(masked) > MAX_MASKED_LENGTH:
            raise DatabaseError("Refusing to store a value that does not look masked.")


def save_scan(result, db_path=None):
    """
    Save one scan result (as returned by scan_path) and return its new id.
    Everything is saved in a single transaction: all or nothing.
    """
    check_no_raw_values(result.get("findings", []))

    try:
        summary = result["summary"]

        finding_rows = []
        for f in result["findings"]:
            finding_rows.append((
                f["file"], f["line"], f["column"], f["rule"], f["category"],
                f["severity"], f["confidence"], f.get("entropy"),
                f["masked_value"], f["explanation"],
            ))

        skipped_rows = []
        for item in result["skipped"][:MAX_SKIPPED_STORED]:
            skipped_rows.append((item["path"], item["reason"]))

        scan_values = (
            result["target"], result["scanned_at"], result["duration_seconds"],
            result["files_scanned"], result["files_skipped"], result["filtered_out"],
            summary["Critical"], summary["High"], summary["Medium"], summary["total"],
        )
    except (KeyError, TypeError) as error:
        raise DatabaseError("The scan result has an unexpected format.") from error

    try:
        connection = get_connection(db_path)
        try:
            with connection:                      # one transaction
                cursor = connection.execute(
                    "INSERT INTO scans (target, scanned_at, duration_seconds, files_scanned, "
                    "files_skipped, filtered_out, critical_count, high_count, medium_count, "
                    "total_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    scan_values,
                )
                scan_id = cursor.lastrowid

                connection.executemany(
                    "INSERT INTO findings (scan_id, file, line, column_number, rule, category, "
                    "severity, confidence, entropy, masked_value, explanation) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(scan_id,) + row for row in finding_rows],
                )
                connection.executemany(
                    "INSERT INTO skipped_items (scan_id, path, reason) VALUES (?, ?, ?)",
                    [(scan_id,) + row for row in skipped_rows],
                )
        finally:
            connection.close()
    except sqlite3.Error as error:
        raise DatabaseError("Could not save the scan to the history database.") from error

    return scan_id


def list_scans(limit=50, db_path=None):
    """Return the most recent scans (newest first) as a list of dictionaries."""
    try:
        connection = get_connection(db_path)
        try:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        finally:
            connection.close()
    except (sqlite3.Error, ValueError) as error:
        raise DatabaseError("Could not read the scan history.") from error

    scans = []
    for row in rows:
        scans.append(dict(row))
    return scans


def get_scan(scan_id, db_path=None):
    """
    Load one saved scan in the same shape that scan_path() returns.
    Returns None if there is no scan with that id.
    """
    try:
        connection = get_connection(db_path)
        try:
            scan = connection.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if scan is None:
                return None

            finding_rows = connection.execute(
                "SELECT file, line, column_number, rule, category, severity, confidence, "
                "entropy, masked_value, explanation FROM findings WHERE scan_id = ? "
                "ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END, "
                "file, line, column_number, id",
                (scan_id,),
            ).fetchall()

            skipped_rows = connection.execute(
                "SELECT path, reason FROM skipped_items WHERE scan_id = ? ORDER BY id",
                (scan_id,),
            ).fetchall()
        finally:
            connection.close()
    except sqlite3.Error as error:
        raise DatabaseError("Could not read the scan from the history database.") from error

    findings = []
    for row in finding_rows:
        findings.append({
            "file": row["file"],
            "line": row["line"],
            "column": row["column_number"],
            "rule": row["rule"],
            "category": row["category"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "entropy": row["entropy"],
            "masked_value": row["masked_value"],
            "explanation": row["explanation"],
        })

    skipped = []
    for row in skipped_rows:
        skipped.append({"path": row["path"], "reason": row["reason"]})

    return {
        "id": scan["id"],
        "target": scan["target"],
        "scanned_at": scan["scanned_at"],
        "duration_seconds": scan["duration_seconds"],
        "files_scanned": scan["files_scanned"],
        "files_skipped": scan["files_skipped"],
        "filtered_out": scan["filtered_out"],
        "summary": {
            "Critical": scan["critical_count"],
            "High": scan["high_count"],
            "Medium": scan["medium_count"],
            "total": scan["total_count"],
        },
        "findings": findings,
        "skipped": skipped,
    }


def delete_scan(scan_id, db_path=None):
    """Delete a scan and (by cascade) its findings. Returns True if it existed."""
    try:
        connection = get_connection(db_path)
        try:
            with connection:
                cursor = connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
                deleted = cursor.rowcount > 0
        finally:
            connection.close()
    except sqlite3.Error as error:
        raise DatabaseError("Could not delete the scan.") from error
    return deleted
