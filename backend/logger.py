"""
Log Manager and analytics aggregator for dashboard metrics, filtering logs,
alerts management, and topology device statistics.
"""

from typing import Dict, List, Optional
from backend.utils import NETWORK_DEVICES, TOPOLOGY_CONNECTIONS, get_db_connection


class LogManager:
    """Queries and aggregates packet, log, alert, and topology statistics."""

    @staticmethod
    def get_logs(
        search: str = "",
        decision: str = "",
        protocol: str = "",
        ip_filter: str = "",
        port_filter: str = "",
        risk_level: str = "",
        attack_type: str = "",
        limit: int = 200,
    ) -> List[Dict]:
        """Retrieve security logs matching multi-criteria filters."""
        conn = get_db_connection()
        try:
            query = "SELECT * FROM logs WHERE 1=1"
            params: List = []

            if search:
                like = f"%{search.strip()}%"
                query += (
                    " AND (packet_uid LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?"
                    " OR matched_rule LIKE ? OR reason LIKE ? OR attack_type LIKE ? OR payload_snippet LIKE ?)"
                )
                params.extend([like] * 7)

            if decision and decision.upper() in {"ALLOWED", "BLOCKED"}:
                query += " AND decision = ?"
                params.append(decision.upper())

            if protocol and protocol.upper() in {"TCP", "UDP", "ICMP"}:
                query += " AND protocol = ?"
                params.append(protocol.upper())

            if ip_filter:
                ip_like = f"%{ip_filter.strip()}%"
                query += " AND (src_ip LIKE ? OR dst_ip LIKE ?)"
                params.extend([ip_like, ip_like])

            if port_filter and str(port_filter).strip().isdigit():
                port_val = int(str(port_filter).strip())
                query += " AND (src_port = ? OR dst_port = ?)"
                params.extend([port_val, port_val])

            if risk_level and risk_level.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                query += " AND risk_level = ?"
                params.append(risk_level.upper())

            if attack_type:
                query += " AND attack_type LIKE ?"
                params.append(f"%{attack_type.strip()}%")

            query += " ORDER BY id DESC LIMIT ?"
            params.append(min(max(1, int(limit)), 1000))
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    @staticmethod
    def clear_logs() -> None:
        """Clear logs and packet telemetry history while preserving rules and users."""
        conn = get_db_connection()
        try:
            conn.execute("DELETE FROM logs")
            conn.execute("DELETE FROM packets")
            conn.execute("DELETE FROM alerts")
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def get_alerts(limit: int = 50, status: Optional[str] = None) -> List[Dict]:
        """Return recent security alerts."""
        conn = get_db_connection()
        try:
            query = "SELECT * FROM alerts"
            params: List = []
            if status and status.upper() in {"ACTIVE", "ACKNOWLEDGED", "RESOLVED"}:
                query += " WHERE status = ?"
                params.append(status.upper())
            query += " ORDER BY id DESC LIMIT ?"
            params.append(min(max(1, int(limit)), 300))
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    @staticmethod
    def acknowledge_alert(alert_id: int, new_status: str = "ACKNOWLEDGED") -> bool:
        """Update alert status."""
        if new_status not in {"ACTIVE", "ACKNOWLEDGED", "RESOLVED"}:
            return False
        conn = get_db_connection()
        try:
            cur = conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (new_status, alert_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    @staticmethod
    def get_dashboard_stats() -> Dict:
        """Compute live KPI totals and Chart.js datasets for the SOC dashboard."""
        conn = get_db_connection()
        try:
            total_packets = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
            allowed_packets = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE action = 'ALLOWED'"
            ).fetchone()[0]
            blocked_packets = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE action = 'BLOCKED'"
            ).fetchone()[0]
            suspicious_packets = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE is_suspicious = 1"
            ).fetchone()[0]
            active_rules = conn.execute(
                "SELECT COUNT(*) FROM firewall_rules WHERE enabled = 1"
            ).fetchone()[0]
            detected_attacks = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            blocked_ips_count = conn.execute(
                "SELECT COUNT(DISTINCT src_ip) FROM packets WHERE action = 'BLOCKED'"
            ).fetchone()[0]

            fw_setting = conn.execute(
                "SELECT value FROM settings WHERE key = 'firewall_enabled'"
            ).fetchone()
            fw_active = (fw_setting["value"].lower() == "true") if fw_setting else True

            # Protocol counts
            proto_rows = conn.execute(
                "SELECT protocol, COUNT(*) AS cnt FROM packets GROUP BY protocol"
            ).fetchall()
            protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}
            for r in proto_rows:
                if r["protocol"] in protocol_counts:
                    protocol_counts[r["protocol"]] = r["cnt"]

            # Risk level counts
            risk_rows = conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM packets GROUP BY risk_level"
            ).fetchall()
            risk_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
            for r in risk_rows:
                if r["risk_level"] in risk_counts:
                    risk_counts[r["risk_level"]] = r["cnt"]

            # Top blocked source IPs
            top_blocked_rows = conn.execute(
                """
                SELECT src_ip, COUNT(*) AS cnt
                FROM packets
                WHERE action = 'BLOCKED'
                GROUP BY src_ip
                ORDER BY cnt DESC
                LIMIT 6
                """
            ).fetchall()
            top_blocked_ips = [
                {"ip": r["src_ip"], "count": r["cnt"]} for r in top_blocked_rows
            ]

            # Packets over time (latest 15 time buckets by minute/second)
            timeline_rows = conn.execute(
                """
                SELECT substr(timestamp, 12, 8) AS label,
                       COUNT(*) AS total,
                       SUM(CASE WHEN action = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
                       SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked
                FROM (
                    SELECT timestamp, action FROM packets ORDER BY id DESC LIMIT 120
                )
                GROUP BY substr(timestamp, 12, 7)
                ORDER BY label ASC
                LIMIT 15
                """
            ).fetchall()
            timeline = [
                {
                    "label": r["label"] or "00:00:00",
                    "total": r["total"],
                    "allowed": r["allowed"],
                    "blocked": r["blocked"],
                }
                for r in timeline_rows
            ]

            recent_alerts = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alerts ORDER BY id DESC LIMIT 8"
                ).fetchall()
            ]
            recent_decisions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM logs ORDER BY id DESC LIMIT 10"
                ).fetchall()
            ]

            return {
                "kpis": {
                    "total_packets": total_packets,
                    "allowed_packets": allowed_packets,
                    "blocked_packets": blocked_packets,
                    "suspicious_packets": suspicious_packets,
                    "active_rules": active_rules,
                    "detected_attacks": detected_attacks,
                    "blocked_ips": blocked_ips_count,
                    "firewall_status": "ACTIVE" if fw_active else "INACTIVE",
                },
                "charts": {
                    "allowed_vs_blocked": {
                        "allowed": allowed_packets,
                        "blocked": blocked_packets,
                    },
                    "protocols": protocol_counts,
                    "timeline": timeline,
                    "top_blocked_ips": top_blocked_ips,
                    "risk_distribution": risk_counts,
                },
                "recent_alerts": recent_alerts,
                "recent_decisions": recent_decisions,
            }
        finally:
            conn.close()

    @staticmethod
    def get_topology_devices() -> List[Dict]:
        """Return topology devices enriched with live traffic stats, status, and last 5 packets."""
        conn = get_db_connection()
        try:
            blacklisted = {
                r["ip_address"]
                for r in conn.execute("SELECT ip_address FROM blacklisted_ips").fetchall()
            }
            fw_setting = conn.execute(
                "SELECT value FROM settings WHERE key = 'firewall_enabled'"
            ).fetchone()
            fw_active = (fw_setting["value"].lower() == "true") if fw_setting else True

            total_allowed = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE action = 'ALLOWED'"
            ).fetchone()[0]
            total_blocked = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE action = 'BLOCKED'"
            ).fetchone()[0]

            enriched = []
            for dev in NETWORK_DEVICES:
                ip = dev["ip"]
                if dev["id"] == "firewall-gw":
                    allowed_cnt = total_allowed
                    blocked_cnt = total_blocked
                    last_5 = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT packet_uid, timestamp, src_ip, dst_ip, protocol, dst_port, action, matched_rule_name FROM packets ORDER BY id DESC LIMIT 5"
                        ).fetchall()
                    ]
                    last_alert_row = conn.execute(
                        "SELECT description FROM alerts ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    status = "Online" if fw_active else "Offline"
                    sec_status = "Safe" if fw_active else "Suspicious"
                else:
                    allowed_cnt = conn.execute(
                        "SELECT COUNT(*) FROM packets WHERE (src_ip = ? OR dst_ip = ?) AND action = 'ALLOWED'",
                        (ip, ip),
                    ).fetchone()[0]
                    blocked_cnt = conn.execute(
                        "SELECT COUNT(*) FROM packets WHERE (src_ip = ? OR dst_ip = ?) AND action = 'BLOCKED'",
                        (ip, ip),
                    ).fetchone()[0]
                    suspicious_cnt = conn.execute(
                        "SELECT COUNT(*) FROM packets WHERE (src_ip = ? OR dst_ip = ?) AND is_suspicious = 1",
                        (ip, ip),
                    ).fetchone()[0]
                    last_5 = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT packet_uid, timestamp, src_ip, dst_ip, protocol, dst_port, action, matched_rule_name
                            FROM packets
                            WHERE src_ip = ? OR dst_ip = ?
                            ORDER BY id DESC LIMIT 5
                            """,
                            (ip, ip),
                        ).fetchall()
                    ]
                    last_alert_row = conn.execute(
                        "SELECT description FROM alerts WHERE source_ip = ? OR target_ip = ? ORDER BY id DESC LIMIT 1",
                        (ip, ip),
                    ).fetchone()

                    if ip in blacklisted or dev["id"] == "attacker":
                        status = "Blocked" if blocked_cnt > 0 else dev["default_status"]
                        sec_status = "Blocked" if ip in blacklisted or blocked_cnt > 3 else "Suspicious"
                    elif suspicious_cnt > 0 or last_alert_row:
                        status = "Suspicious" if blocked_cnt > allowed_cnt else "Online"
                        sec_status = "Suspicious"
                    else:
                        status = dev["default_status"]
                        sec_status = "Safe"

                enriched.append(
                    {
                        **dev,
                        "status": status,
                        "security_status": sec_status,
                        "allowed_connections": allowed_cnt,
                        "blocked_connections": blocked_cnt,
                        "last_alert": last_alert_row["description"] if last_alert_row else "None",
                        "last_5_packets": last_5,
                    }
                )
            return enriched
        finally:
            conn.close()

    @staticmethod
    def get_topology_connections() -> List[Dict]:
        """Return topology network links."""
        return TOPOLOGY_CONNECTIONS

    @staticmethod
    def get_topology_statistics() -> Dict:
        """Return summary statistics for topology side & bottom panels."""
        stats = LogManager.get_dashboard_stats()
        conn = get_db_connection()
        try:
            blocked_ip_rows = conn.execute(
                """
                SELECT src_ip, COUNT(*) AS blocked_count, MAX(timestamp) AS last_seen
                FROM packets
                WHERE action = 'BLOCKED'
                GROUP BY src_ip
                ORDER BY blocked_count DESC
                LIMIT 10
                """
            ).fetchall()
            return {
                "kpis": stats["kpis"],
                "protocols": stats["charts"]["protocols"],
                "timeline": stats["charts"]["timeline"],
                "blocked_ip_list": [dict(r) for r in blocked_ip_rows],
                "recent_decisions": stats["recent_decisions"],
                "recent_alerts": stats["recent_alerts"],
            }
        finally:
            conn.close()
