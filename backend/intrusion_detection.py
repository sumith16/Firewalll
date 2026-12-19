"""
Intrusion Detection System (IDS) for anomaly detection, signature inspection,
port-scan detection, ICMP ping-flood detection, blacklist/whitelist enforcement,
risk scoring, and automated alert generation.
"""

import threading
import time
from collections import defaultdict
from typing import Dict, List, Tuple

from backend.firewall_engine import Packet
from backend.utils import get_db_connection, is_internal_ip

SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL Database",
    445: "SMB File Share",
}

PAYLOAD_SIGNATURES = [
    ("DROP TABLE", "SQL Injection", "CRITICAL"),
    ("SELECT * FROM", "SQL Injection", "CRITICAL"),
    ("UNION SELECT", "SQL Injection", "CRITICAL"),
    ("OR 1=1", "SQL Injection", "HIGH"),
    ("<script>", "Cross-Site Scripting (XSS)", "CRITICAL"),
    ("../", "Directory Traversal", "HIGH"),
    ("admin", "Suspicious Credential Probe", "MEDIUM"),
    ("password", "Suspicious Credential Probe", "MEDIUM"),
]


class IntrusionDetectionSystem:
    """Stateful anomaly & signature-based IDS engine."""

    def __init__(self):
        self._lock = threading.Lock()
        # Sliding-window state keyed by source IP
        self._attempt_times: Dict[str, List[float]] = defaultdict(list)
        self._port_history: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._icmp_times: Dict[str, List[float]] = defaultdict(list)
        self._recent_alert_keys: Dict[Tuple[str, str], float] = {}

    def reset_state(self) -> None:
        """Clear sliding-window anomaly counters."""
        with self._lock:
            self._attempt_times.clear()
            self._port_history.clear()
            self._icmp_times.clear()
            self._recent_alert_keys.clear()

    @staticmethod
    def _load_lists_and_thresholds() -> Tuple[set, set, Dict[str, int]]:
        conn = get_db_connection()
        try:
            blacklisted = {
                r["ip_address"] for r in conn.execute("SELECT ip_address FROM blacklisted_ips").fetchall()
            }
            whitelisted = {
                r["ip_address"] for r in conn.execute("SELECT ip_address FROM whitelisted_ips").fetchall()
            }
            settings_rows = conn.execute("SELECT key, value FROM settings").fetchall()
            settings = {r["key"]: r["value"] for r in settings_rows}
            thresholds = {
                "alert_threshold": max(2, int(settings.get("alert_threshold", 5))),
                "port_scan_threshold": max(2, int(settings.get("port_scan_threshold", 5))),
                "ping_flood_threshold": max(2, int(settings.get("ping_flood_threshold", 8))),
            }
            return blacklisted, whitelisted, thresholds
        finally:
            conn.close()

    def inspect(self, packet: Packet, rule_decision: str, from_simulator: bool = False) -> Dict:
        """
        Inspect packet for intrusions, blacklisted IPs, payload signatures,
        sensitive port access, port scanning, and ICMP ping floods.
        """
        blacklisted, whitelisted, thresholds = self._load_lists_and_thresholds()
        now = time.time()

        is_whitelisted = packet.src_ip in whitelisted
        is_blacklisted = (packet.src_ip in blacklisted) and not is_whitelisted

        findings: List[str] = []
        attack_types: List[str] = []
        risk_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        risk_level = "LOW"
        override_block = False
        override_reason = ""

        def elevate(level: str, attack_label: str, detail: str):
            nonlocal risk_level
            if risk_rank[level] > risk_rank[risk_level]:
                risk_level = level
                if attack_label in attack_types:
                    attack_types.remove(attack_label)
                attack_types.insert(0, attack_label)
            elif attack_label not in attack_types:
                attack_types.append(attack_label)
            findings.append(detail)

        # 1. Blacklist check
        if is_blacklisted:
            elevate("CRITICAL", "Blacklisted IP", f"Source IP {packet.src_ip} is on the IP Blacklist.")
            override_block = True
            override_reason = f"Blocked by IDS: Source IP {packet.src_ip} is blacklisted."

        # 2. Payload keyword signature check
        lower_payload = packet.payload.lower()
        if lower_payload:
            for kw, label, sev in PAYLOAD_SIGNATURES:
                if kw.lower() in lower_payload:
                    # Do not over-flag whitelisted internal admin queries unless destructive
                    if is_whitelisted and sev == "MEDIUM":
                        continue
                    elevate(sev, label, f"Suspicious payload keyword '{kw}' detected.")
                    if sev == "CRITICAL":
                        override_block = True
                        override_reason = f"Blocked by IDS: {label} signature '{kw}' detected."

        # 3. Sensitive port monitoring (22, 3389, 3306, 445)
        if packet.protocol in {"TCP", "UDP"} and packet.dst_port in SENSITIVE_PORTS:
            svc = SENSITIVE_PORTS[packet.dst_port]
            if not is_internal_ip(packet.src_ip):
                sev = "HIGH"
                label = f"SSH Brute Force" if packet.dst_port == 22 else f"Sensitive Port Access ({svc})"
                elevate(sev, label, f"External access targeting sensitive port {packet.dst_port} ({svc}).")
            elif packet.src_ip != "192.168.1.50" and packet.dst_port in {3306, 22, 3389}:
                elevate("MEDIUM", f"Unauthorized {svc} Access", f"Non-admin internal host {packet.src_ip} targeting port {packet.dst_port}.")

        # 4. Behavioral sliding windows (Port Scan, ICMP Ping Flood, Repeated Attempts)
        with self._lock:
            # Prune expired timestamps
            self._attempt_times[packet.src_ip] = [
                t for t in self._attempt_times[packet.src_ip] if now - t <= 60
            ]
            self._port_history[packet.src_ip] = [
                (t, p) for (t, p) in self._port_history[packet.src_ip] if now - t <= 60
            ]
            self._icmp_times[packet.src_ip] = [
                t for t in self._icmp_times[packet.src_ip] if now - t <= 30
            ]

            self._attempt_times[packet.src_ip].append(now)
            if packet.protocol in {"TCP", "UDP"} and packet.dst_port > 0:
                self._port_history[packet.src_ip].append((now, packet.dst_port))
            if packet.protocol == "ICMP":
                self._icmp_times[packet.src_ip].append(now)

            distinct_ports = {p for (_, p) in self._port_history[packet.src_ip]}
            icmp_count = len(self._icmp_times[packet.src_ip])
            attempt_count = len(self._attempt_times[packet.src_ip])

        if not is_whitelisted:
            if len(distinct_ports) >= thresholds["port_scan_threshold"]:
                elevate(
                    "CRITICAL",
                    "Port Scan",
                    f"Port scan detected from {packet.src_ip} across {len(distinct_ports)} distinct ports in 60s.",
                )
                override_block = True
                override_reason = f"Blocked by IDS: Port scan detected ({len(distinct_ports)} ports)."

            if packet.protocol == "ICMP" and icmp_count >= thresholds["ping_flood_threshold"]:
                elevate(
                    "HIGH",
                    "ICMP Ping Flood",
                    f"ICMP ping flood detected from {packet.src_ip} ({icmp_count} packets in 30s).",
                )
                override_block = True
                override_reason = f"Blocked by IDS: ICMP ping flood protection triggered ({icmp_count} packets)."

            if attempt_count >= thresholds["alert_threshold"] and (rule_decision == "BLOCKED" or findings):
                elevate(
                    "HIGH",
                    "Repeated Connection Attempts",
                    f"High rate of blocked/suspicious attempts from {packet.src_ip} ({attempt_count} in 60s).",
                )

        # Known external attacker device classification
        if packet.src_ip == "45.33.32.156" and not findings:
            elevate("HIGH", "Known Attacker Probe", "Traffic originating from known malicious IP 45.33.32.156.")

        is_suspicious = len(findings) > 0 or risk_level in {"MEDIUM", "HIGH", "CRITICAL"}
        primary_attack = attack_types[0] if attack_types else "None"

        alert_record = None
        if risk_level in {"HIGH", "CRITICAL"}:
            alert_record = self._create_alert_if_needed(
                packet=packet,
                alert_type=primary_attack,
                severity=risk_level,
                description=" | ".join(findings),
                dedup_seconds=0 if from_simulator else 4,
            )

        return {
            "risk_level": risk_level,
            "attack_type": primary_attack,
            "is_suspicious": is_suspicious,
            "findings": findings,
            "override_block": override_block,
            "override_reason": override_reason,
            "alert": alert_record,
        }

    def _create_alert_if_needed(
        self,
        packet: Packet,
        alert_type: str,
        severity: str,
        description: str,
        dedup_seconds: int = 0,
    ):
        """Persist HIGH/CRITICAL alerts into SQLite with optional flood deduplication."""
        now = time.time()
        if dedup_seconds > 0:
            key = (packet.src_ip, alert_type)
            with self._lock:
                last = self._recent_alert_keys.get(key, 0)
                if now - last < dedup_seconds:
                    return None
                self._recent_alert_keys[key] = now

        conn = get_db_connection()
        try:
            cur = conn.execute(
                """
                INSERT INTO alerts
                (timestamp, alert_type, severity, source_ip, target_ip, target_port, protocol, description, packet_uid, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
                """,
                (
                    packet.timestamp,
                    alert_type,
                    severity,
                    packet.src_ip,
                    packet.dst_ip,
                    packet.dst_port,
                    packet.protocol,
                    description[:400],
                    packet.packet_uid,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()
