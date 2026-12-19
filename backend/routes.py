"""
Flask routes serving frontend pages and REST API endpoints for authentication,
dashboard telemetry, firewall rule management, packet simulation, live traffic,
logs/reports export, settings, and interactive network topology.
"""

import os
from flask import Blueprint, Response, jsonify, redirect, request, send_from_directory

from backend.auth import AuthManager, admin_required, login_required
from backend.firewall_engine import FirewallEngine, Packet
from backend.intrusion_detection import IntrusionDetectionSystem
from backend.logger import LogManager
from backend.packet_processor import SCAPY_AVAILABLE, PacketProcessor
from backend.report_generator import ReportGenerator
from backend.rule_manager import RuleManager
from backend.traffic_generator import TrafficGenerator
from backend.utils import BASE_DIR, get_db_connection, validate_ip_or_cidr

FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

# Core singletons shared across Flask routes
firewall_engine = FirewallEngine()
ids_engine = IntrusionDetectionSystem()
packet_processor = PacketProcessor(firewall_engine, ids_engine)
traffic_generator = TrafficGenerator(packet_processor)

api_bp = Blueprint("api", __name__)
pages_bp = Blueprint("pages", __name__)


def ok(data=None, message: str = "Success", code: int = 200):
    return jsonify({"status": "success", "message": message, "data": data}), code


def err(message: str = "Error", code: int = 400, data=None):
    return jsonify({"status": "error", "message": message, "data": data}), code


# ---------------------------------------------------------------------------
# Static / HTML Page Routes
# ---------------------------------------------------------------------------
@pages_bp.route("/")
def root_page():
    return send_from_directory(FRONTEND_DIR, "dashboard.html")


@pages_bp.route("/login")
@pages_bp.route("/login.html")
def login_redirect():
    return redirect("/dashboard.html")


@pages_bp.route("/<path:filename>")
def serve_frontend(filename: str):
    if filename.startswith("api/"):
        return err("Endpoint not found", 404)
    target = os.path.join(FRONTEND_DIR, filename)
    if os.path.isfile(target):
        return send_from_directory(FRONTEND_DIR, filename)
    # Convenience: allow /dashboard -> /dashboard.html
    html_target = os.path.join(FRONTEND_DIR, f"{filename}.html")
    if os.path.isfile(html_target):
        return redirect(f"/{filename}.html")
    return send_from_directory(FRONTEND_DIR, "dashboard.html")


# ---------------------------------------------------------------------------
# Authentication Endpoints
# ---------------------------------------------------------------------------
@api_bp.route("/api/login", methods=["POST"])
def api_login():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    user = AuthManager.authenticate(username, password)
    if not user:
        return err("Invalid username or password.", 401)
    AuthManager.login_user(user)
    return ok({"user": user}, "Login successful.")


@api_bp.route("/api/logout", methods=["POST"])
def api_logout():
    AuthManager.logout_user()
    return ok(None, "Logged out successfully.")


@api_bp.route("/api/health", methods=["GET"])
def api_health():
    return ok({"status": "healthy"}, "OK")


@api_bp.route("/api/me", methods=["GET"])
def api_me():
    user = AuthManager.current_user()
    if not user:
        return err("Not authenticated.", 401)
    return ok({"user": user, "scapy_available": SCAPY_AVAILABLE}, "Authenticated session active.")


# ---------------------------------------------------------------------------
# Dashboard Endpoints
# ---------------------------------------------------------------------------
@api_bp.route("/api/dashboard-stats", methods=["GET"])
@login_required
def api_dashboard_stats():
    stats = LogManager.get_dashboard_stats()
    stats["simulation"] = traffic_generator.status()
    return ok(stats, "Dashboard statistics retrieved.")


# ---------------------------------------------------------------------------
# Firewall Rules CRUD & Import/Export
# ---------------------------------------------------------------------------
@api_bp.route("/api/rules", methods=["GET"])
@login_required
def api_get_rules():
    rules = RuleManager.list_rules(
        search=request.args.get("search", ""),
        action=request.args.get("action", ""),
        protocol=request.args.get("protocol", ""),
        status=request.args.get("status", ""),
    )
    return ok(rules, "Firewall rules retrieved.")


@api_bp.route("/api/rules", methods=["POST"])
@admin_required
def api_create_rule():
    body = request.get_json(silent=True) or {}
    rule, error = RuleManager.create_rule(body)
    if error:
        return err(error, 400)
    return ok(rule, "Firewall rule created.", 201)


@api_bp.route("/api/rules/<int:rule_id>", methods=["PUT"])
@admin_required
def api_update_rule(rule_id: int):
    body = request.get_json(silent=True) or {}
    rule, error = RuleManager.update_rule(rule_id, body)
    if error:
        code = 404 if "not found" in error.lower() else 400
        return err(error, code)
    return ok(rule, "Firewall rule updated.")


@api_bp.route("/api/rules/<int:rule_id>", methods=["DELETE"])
@admin_required
def api_delete_rule(rule_id: int):
    deleted, msg = RuleManager.delete_rule(rule_id)
    if not deleted:
        return err(msg, 404)
    return ok(None, msg)


@api_bp.route("/api/rules/import", methods=["POST"])
@admin_required
def api_import_rules():
    body = request.get_json(silent=True) or {}
    content = body.get("content", "")
    fmt = body.get("format", "json")
    if not content:
        return err("Import content cannot be empty.", 400)
    count, errors = RuleManager.import_rules(content, fmt=fmt)
    if count == 0 and errors:
        return err("Import failed: " + "; ".join(errors[:3]), 400, {"errors": errors})
    return ok({"imported": count, "errors": errors}, f"Imported {count} rule(s).")


@api_bp.route("/api/export/rules", methods=["GET"])
@login_required
def api_export_rules():
    fmt = request.args.get("format", "json").lower()
    content, mime = RuleManager.export_rules(fmt)
    ext = "csv" if fmt == "csv" else "json"
    return Response(
        content,
        mimetype=mime,
        headers={"Content-Disposition": f"attachment; filename=firewall_rules.{ext}"},
    )


# ---------------------------------------------------------------------------
# Packet Simulator & Optional Scapy Capture
# ---------------------------------------------------------------------------
@api_bp.route("/api/packet/check", methods=["POST"])
@login_required
def api_packet_check():
    body = request.get_json(silent=True) or {}
    pkt, error = Packet.from_dict(body)
    if error:
        return err(error, 400)
    result = packet_processor.process_packet(pkt, from_simulator=True)
    return ok(result, f"Packet {result['action']} by {result['matched_rule']}.")


@api_bp.route("/api/packet/scapy-sample", methods=["GET"])
@login_required
def api_scapy_sample():
    res = packet_processor.capture_local_sample()
    return ok(res, res["message"])


# ---------------------------------------------------------------------------
# Live Traffic Generator
# ---------------------------------------------------------------------------
@api_bp.route("/api/traffic/start", methods=["POST"])
@admin_required
def api_traffic_start():
    body = request.get_json(silent=True) or {}
    status = traffic_generator.start(
        mode=body.get("mode"),
        profile=body.get("profile"),
        attack_enabled=body.get("attack_enabled"),
    )
    return ok(status, "Traffic simulation started.")


@api_bp.route("/api/traffic/stop", methods=["POST"])
@admin_required
def api_traffic_stop():
    status = traffic_generator.stop()
    return ok(status, "Traffic simulation stopped.")


@api_bp.route("/api/traffic/status", methods=["GET"])
@login_required
def api_traffic_status():
    return ok(traffic_generator.status(), "Traffic simulation status retrieved.")


# ---------------------------------------------------------------------------
# Logs, Alerts & Exports
# ---------------------------------------------------------------------------
@api_bp.route("/api/logs", methods=["GET"])
@login_required
def api_get_logs():
    logs = LogManager.get_logs(
        search=request.args.get("search", ""),
        decision=request.args.get("decision", ""),
        protocol=request.args.get("protocol", ""),
        ip_filter=request.args.get("ip", ""),
        port_filter=request.args.get("port", ""),
        risk_level=request.args.get("risk_level", ""),
        attack_type=request.args.get("attack_type", ""),
        limit=int(request.args.get("limit", 250)),
    )
    return ok(logs, "Security logs retrieved.")


@api_bp.route("/api/logs", methods=["DELETE"])
@admin_required
def api_clear_logs():
    LogManager.clear_logs()
    packet_processor.clear_live_packets()
    ids_engine.reset_state()
    return ok(None, "All packet logs and alerts cleared.")


@api_bp.route("/api/export/logs", methods=["GET"])
@login_required
def api_export_logs():
    fmt = request.args.get("format", "csv").lower()
    if fmt in {"txt", "text"}:
        txt = ReportGenerator.export_summary_text()
        return Response(
            txt,
            mimetype="text/plain",
            headers={"Content-Disposition": "attachment; filename=security_summary_report.txt"},
        )
    if fmt == "pdf":
        pdf_bytes, mime = ReportGenerator.export_summary_pdf()
        return Response(
            pdf_bytes,
            mimetype=mime,
            headers={"Content-Disposition": "attachment; filename=security_summary_report.pdf"},
        )

    csv_data = ReportGenerator.export_logs_csv(request.args)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=firewall_logs.csv"},
    )


@api_bp.route("/api/export/report", methods=["GET"])
@login_required
def api_export_report():
    fmt = request.args.get("format", "pdf").lower()
    if fmt == "txt":
        txt = ReportGenerator.export_summary_text()
        return Response(
            txt,
            mimetype="text/plain",
            headers={"Content-Disposition": "attachment; filename=security_summary_report.txt"},
        )
    pdf_bytes, mime = ReportGenerator.export_summary_pdf()
    return Response(
        pdf_bytes,
        mimetype=mime,
        headers={"Content-Disposition": "attachment; filename=security_summary_report.pdf"},
    )


@api_bp.route("/api/alerts", methods=["GET"])
@login_required
def api_get_alerts():
    alerts = LogManager.get_alerts(
        limit=int(request.args.get("limit", 50)),
        status=request.args.get("status"),
    )
    return ok(alerts, "Security alerts retrieved.")


@api_bp.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
@admin_required
def api_ack_alert(alert_id: int):
    body = request.get_json(silent=True) or {}
    new_status = str(body.get("status", "ACKNOWLEDGED")).upper()
    if not LogManager.acknowledge_alert(alert_id, new_status):
        return err("Alert not found or invalid status.", 400)
    return ok(None, f"Alert marked as {new_status}.")


# ---------------------------------------------------------------------------
# Settings, Blacklist & Whitelist
# ---------------------------------------------------------------------------
@api_bp.route("/api/settings", methods=["GET"])
@login_required
def api_get_settings():
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT key, value, description FROM settings").fetchall()
        settings = {r["key"]: r["value"] for r in rows}
        blacklist = [
            dict(r)
            for r in conn.execute("SELECT * FROM blacklisted_ips ORDER BY id DESC").fetchall()
        ]
        whitelist = [
            dict(r)
            for r in conn.execute("SELECT * FROM whitelisted_ips ORDER BY id DESC").fetchall()
        ]
        return ok(
            {
                "settings": settings,
                "blacklisted_ips": blacklist,
                "whitelisted_ips": whitelist,
            },
            "Settings retrieved.",
        )
    finally:
        conn.close()


@api_bp.route("/api/settings", methods=["PUT"])
@admin_required
def api_update_settings():
    body = request.get_json(silent=True) or {}
    allowed_keys = {
        "firewall_enabled",
        "default_policy",
        "logging_enabled",
        "alert_threshold",
        "port_scan_threshold",
        "ping_flood_threshold",
        "simulation_speed",
    }
    updates = {}
    for k, v in body.items():
        if k not in allowed_keys:
            continue
        val_str = str(v).strip()
        if k in {"firewall_enabled", "logging_enabled"}:
            if val_str.lower() not in {"true", "false"}:
                return err(f"{k} must be true or false.", 400)
            val_str = val_str.lower()
        elif k == "default_policy":
            if val_str.upper() not in {"ALLOW", "BLOCK"}:
                return err("default_policy must be ALLOW or BLOCK.", 400)
            val_str = val_str.upper()
        elif k in {"alert_threshold", "port_scan_threshold", "ping_flood_threshold"}:
            if not val_str.isdigit() or not (2 <= int(val_str) <= 500):
                return err(f"{k} must be an integer between 2 and 500.", 400)
        elif k == "simulation_speed":
            if val_str.lower() not in {"low", "medium", "high", "attack"}:
                return err("simulation_speed must be low, medium, high, or attack.", 400)
            val_str = val_str.lower()
        updates[k] = val_str

    conn = get_db_connection()
    try:
        for k, v in updates.items():
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now', 'localtime')) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (k, v),
            )
        conn.commit()
    finally:
        conn.close()

    if "simulation_speed" in updates:
        traffic_generator.update_config(mode=updates["simulation_speed"])

    return ok(updates, "Settings updated successfully.")


@api_bp.route("/api/blacklist", methods=["POST"])
@admin_required
def api_add_blacklist():
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip_address", "")).strip()
    reason = str(body.get("reason", "Manually blacklisted by administrator")).strip()[:200]
    if not validate_ip_or_cidr(ip) or ip.upper() in {"ANY", "EXTERNAL", "INTERNAL"} or "/" in ip or ip.startswith("!"):
        return err("Please enter a valid single IPv4 address.", 400)

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO blacklisted_ips (ip_address, reason, added_by) VALUES (?, ?, ?)",
            (ip, reason, AuthManager.current_user()["username"]),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM blacklisted_ips WHERE ip_address = ?", (ip,)).fetchone()
        return ok(dict(row), f"{ip} added to blacklist.", 201)
    finally:
        conn.close()


@api_bp.route("/api/blacklist/<int:item_id>", methods=["DELETE"])
@admin_required
def api_delete_blacklist(item_id: int):
    conn = get_db_connection()
    try:
        cur = conn.execute("DELETE FROM blacklisted_ips WHERE id = ?", (item_id,))
        conn.commit()
        if cur.rowcount == 0:
            return err("Blacklist entry not found.", 404)
        return ok(None, "IP removed from blacklist.")
    finally:
        conn.close()


@api_bp.route("/api/whitelist", methods=["POST"])
@admin_required
def api_add_whitelist():
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip_address", "")).strip()
    reason = str(body.get("reason", "Manually whitelisted by administrator")).strip()[:200]
    if not validate_ip_or_cidr(ip) or ip.upper() in {"ANY", "EXTERNAL", "INTERNAL"} or "/" in ip or ip.startswith("!"):
        return err("Please enter a valid single IPv4 address.", 400)

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO whitelisted_ips (ip_address, reason, added_by) VALUES (?, ?, ?)",
            (ip, reason, AuthManager.current_user()["username"]),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM whitelisted_ips WHERE ip_address = ?", (ip,)).fetchone()
        return ok(dict(row), f"{ip} added to whitelist.", 201)
    finally:
        conn.close()


@api_bp.route("/api/whitelist/<int:item_id>", methods=["DELETE"])
@admin_required
def api_delete_whitelist(item_id: int):
    conn = get_db_connection()
    try:
        cur = conn.execute("DELETE FROM whitelisted_ips WHERE id = ?", (item_id,))
        conn.commit()
        if cur.rowcount == 0:
            return err("Whitelist entry not found.", 404)
        return ok(None, "IP removed from whitelist.")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Network Topology Endpoints
# ---------------------------------------------------------------------------
@api_bp.route("/api/topology/devices", methods=["GET"])
@login_required
def api_topology_devices():
    return ok(LogManager.get_topology_devices(), "Topology devices retrieved.")


@api_bp.route("/api/topology/connections", methods=["GET"])
@login_required
def api_topology_connections():
    return ok(LogManager.get_topology_connections(), "Topology connections retrieved.")


@api_bp.route("/api/topology/live-packets", methods=["GET"])
@login_required
def api_topology_live_packets():
    after_seq = int(request.args.get("after_seq", 0))
    limit = int(request.args.get("limit", 25))
    packets = packet_processor.get_live_packets(after_seq=after_seq, limit=limit)
    return ok(
        {
            "packets": packets,
            "simulation": traffic_generator.status(),
        },
        "Live topology packets retrieved.",
    )


@api_bp.route("/api/topology/start", methods=["POST"])
@admin_required
def api_topology_start():
    body = request.get_json(silent=True) or {}
    status = traffic_generator.start(
        mode=body.get("mode"),
        profile=body.get("profile", "mixed"),
        attack_enabled=body.get("attack_enabled"),
    )
    return ok(status, "Topology traffic simulation started.")


@api_bp.route("/api/topology/pause", methods=["POST"])
@admin_required
def api_topology_pause():
    status = traffic_generator.pause()
    return ok(status, "Topology traffic simulation paused.")


@api_bp.route("/api/topology/reset", methods=["POST"])
@admin_required
def api_topology_reset():
    status = traffic_generator.reset()
    return ok(status, "Topology traffic simulation reset.")


@api_bp.route("/api/topology/alerts", methods=["GET"])
@login_required
def api_topology_alerts():
    return ok(LogManager.get_alerts(limit=15), "Topology alerts retrieved.")


@api_bp.route("/api/topology/statistics", methods=["GET"])
@login_required
def api_topology_statistics():
    stats = LogManager.get_topology_statistics()
    stats["simulation"] = traffic_generator.status()
    return ok(stats, "Topology statistics retrieved.")
