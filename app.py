# app.py
# Flask web dashboard for the Accidental Secret Exposure Detector.

import os
import shutil
import tempfile

from flask import Flask, Response, abort, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from database.db_manager import (
    DEFAULT_DB_PATH, DatabaseError, delete_scan, get_scan, init_db, list_scans, save_scan,
)
from scanner.file_scanner import is_supported_file
from scanner.report_generator import build_csv_report, build_json_report
from scanner.scan_engine import scan_path

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

MAX_UPLOAD_BYTES = 10 * 1024 * 1024      # 10 MB for the whole upload
MAX_FILES_PER_SCAN = 20

HOST = "127.0.0.1"
PORT = 5000
# "localhost" without a port is only used by Flask's test client.
ALLOWED_HOSTS = {f"{HOST}:{PORT}", f"localhost:{PORT}", "localhost"}
ALLOWED_ORIGINS = {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "dashboard", "templates"),
    static_folder=os.path.join(BASE_DIR, "dashboard", "static"),
)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["DB_PATH"] = DEFAULT_DB_PATH


if os.name != "nt":
    public_host = "accidental-secret-exposure-detector-nine.vercel.app"
    ALLOWED_HOSTS.add(public_host)
    ALLOWED_ORIGINS.add("https://" + public_host)
    UPLOAD_FOLDER = "/tmp"
    app.config["DB_PATH"] = "/tmp/scan_history.db"


def current_db_path():
    return app.config["DB_PATH"]


def setup_database():
    try:
        init_db(current_db_path())
    except DatabaseError:
        app.logger.error("The scan history database could not be initialised.")


setup_database()


# ---------------------------------------------------------------- security

@app.before_request
def protect_local_app():
    """Reject requests that did not come from our own address."""
    if os.name == "nt" and request.host not in ALLOWED_HOSTS:
        abort(400)                                    # DNS rebinding defence

    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin is not None and origin not in ALLOWED_ORIGINS and origin != "https://" + request.host:
            abort(403)                                # cross-site request defence


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


# ---------------------------------------------------------------- uploads

def make_safe_filename(original_name):
    """Turn a user-supplied file name into a safe one (no folders, no tricks)."""
    base_name = os.path.basename(original_name.replace("\\", "/"))
    cleaned = secure_filename(base_name)

    # secure_filename removes leading dots (".env" -> "env"). Put the dot back.
    if cleaned and base_name.startswith(".") and not cleaned.startswith("."):
        cleaned = "." + cleaned
    return cleaned


def make_unique(folder, file_name):
    """If a file with this name already exists in the folder, add _2, _3, ..."""
    stem, extension = os.path.splitext(file_name)
    candidate = file_name
    counter = 2
    while os.path.exists(os.path.join(folder, candidate)):
        candidate = f"{stem}_{counter}{extension}"
        counter += 1
    return candidate


def save_uploads(uploaded_files, folder):
    """
    Validate and save uploaded files.
    Returns (saved_count, rejected) where rejected is a list of
    {"path": name, "reason": text} for files we refused.
    """
    rejected = []
    saved = 0

    for uploaded in uploaded_files:
        original_name = uploaded.filename or ""
        if original_name == "":
            continue                                   # empty file field

        safe_name = make_safe_filename(original_name)
        if not safe_name:
            rejected.append({"path": "(unnamed file)", "reason": "invalid file name"})
            continue

        if not is_supported_file(safe_name):
            rejected.append({"path": safe_name, "reason": "unsupported file type"})
            continue

        final_name = make_unique(folder, safe_name)
        uploaded.save(os.path.join(folder, final_name))
        saved += 1

    return saved, rejected


# ---------------------------------------------------------------- pages

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    errors = []

    if request.method == "POST":
        uploaded_files = request.files.getlist("files")

        if len(uploaded_files) > MAX_FILES_PER_SCAN:
            errors.append(f"Please upload at most {MAX_FILES_PER_SCAN} files at a time.")
        else:
            scan_folder = tempfile.mkdtemp(dir=UPLOAD_FOLDER)    # private folder for this scan
            try:
                saved, rejected = save_uploads(uploaded_files, scan_folder)

                if saved == 0:
                    for item in rejected:
                        errors.append(f"Skipped {item['path']}: {item['reason']}.")
                    errors.append("No supported files were uploaded.")
                else:
                    result = scan_path(scan_folder)
                    result["target"] = "Uploaded files"
                    result["skipped"].extend(rejected)
                    result["files_skipped"] += len(rejected)
            except OSError:
                errors.append("The scan could not be completed.")
            finally:
                shutil.rmtree(scan_folder, ignore_errors=True)   # always delete the uploads

        if result is not None:
            try:
                scan_id = save_scan(result, current_db_path())
                return redirect(url_for("view_scan", scan_id=scan_id), code=303)
            except DatabaseError:
                errors.append("The scan finished, but it could not be saved to the history.")

    return render_template("index.html", result=result, errors=errors)


@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    scan = get_scan(scan_id, current_db_path())
    if scan is None:
        abort(404)
    return render_template("scan.html", result=scan, scan_id=scan_id)


@app.route("/history")
def history():
    scans = list_scans(limit=100, db_path=current_db_path())
    return render_template("history.html", scans=scans)


@app.route("/scan/<int:scan_id>/delete", methods=["POST"])
def remove_scan(scan_id):
    if not delete_scan(scan_id, current_db_path()):
        abort(404)
    return redirect(url_for("history"), code=303)


# ---------------------------------------------------------------- reports

def report_response(body, mimetype, filename):
    response = Response(body, mimetype=mimetype)
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    return response


@app.route("/scan/<int:scan_id>/report.json")
def download_json(scan_id):
    scan = get_scan(scan_id, current_db_path())
    if scan is None:
        abort(404)
    return report_response(
        build_json_report(scan), "application/json", f"scan-{scan_id}-report.json"
    )


@app.route("/scan/<int:scan_id>/report.csv")
def download_csv(scan_id):
    scan = get_scan(scan_id, current_db_path())
    if scan is None:
        abort(404)
    return report_response(
        build_csv_report(scan), "text/csv", f"scan-{scan_id}-report.csv"
    )


# ---------------------------------------------------------------- errors

@app.errorhandler(413)
def upload_too_large(error):
    message = "Upload too large. The total limit is 10 MB."
    return render_template("index.html", result=None, errors=[message]), 413


@app.errorhandler(HTTPException)
def handle_http_error(error):
    messages = {
        400: "That request was not accepted.",
        403: "That request was not allowed.",
        404: "That page or scan does not exist.",
    }
    message = messages.get(error.code, "Something went wrong.")
    return render_template("index.html", result=None, errors=[message]), error.code


@app.errorhandler(DatabaseError)
def database_problem(error):
    message = "The scan history is not available right now."
    return render_template("index.html", result=None, errors=[message]), 500


if __name__ == "__main__":
    # 127.0.0.1 = this computer only. Debug mode stays off for safety.
    app.run(host=HOST, port=PORT, debug=False)



