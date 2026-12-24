from flask import abort, jsonify

from database.db_manager import get_scan, list_scans


def register_dashboard(app):
    @app.route("/dashboard")
    def dashboard():
        return app.send_static_file("dashboard.html")

    @app.route("/api/scans")
    def api_scans():
        return jsonify(list_scans(limit=100, db_path=app.config["DB_PATH"]))

    @app.route("/api/scans/<int:scan_id>")
    def api_scan(scan_id):
        scan = get_scan(scan_id, app.config["DB_PATH"])
        if scan is None:
            abort(404)
        return jsonify(scan)
