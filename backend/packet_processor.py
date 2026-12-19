"""
Packet processing pipeline coordinating FirewallEngine, IntrusionDetectionSystem,
SQLite persistence, live topology packet queue, and optional Scapy integration.
"""

import threading
from collections import deque
from typing import Deque, Dict, List

from backend.firewall_engine import FirewallEngine, Packet
from backend.intrusion_detection import IntrusionDetectionSystem
from backend.utils import get_db_connection

# Optional Scapy integration (project works 100% without Scapy)
try:
    import scapy.all as scapy  # type: ignore

    SCAPY_AVAILABLE = True
except Exception:
    scapy = None
    SCAPY_AVAILABLE = False


class PacketProcessor:
    """Processes packets through the firewall engine and IDS, logs results, and feeds live topology."""

    def __init__(self, firewall_engine: FirewallEngine, ids: IntrusionDetectionSystem):
        self.firewall_engine = firewall_engine
        self.ids = ids
        self._live_lock = threading.Lock()
        self._live_packets: Deque[Dict] = deque(maxlen=150)

    def get_live_packets(self, after_seq: int = 0, limit: int = 25) -> List[Dict]:
        """Return recent live packets for topology animations and side panels."""
        with self._live_lock:
            items = [p for p in self._live_packets if p["seq"] > after_seq]
            return items[-limit:]

    def clear_live_packets(self) -> None:
        with self._live_lock:
            self._live_packets.clear()

    def process_packet(self, packet: Packet, from_simulator: bool = False) -> Dict:
        """
        Run a Packet through FirewallEngine and IntrusionDetectionSystem,
        persist to packets & logs tables, and push to the live topology feed.
        """
        fw_result = self.firewall_engine.evaluate(packet)
        ids_result = self.ids.inspect(
            packet,
            rule_decision=fw_result["decision"],
            from_simulator=from_simulator,
        )

        # Determine final action (IDS active protection may override ALLOW -> BLOCK)
        final_decision = fw_result["decision"]
        reason = fw_result["reason"]
        matched_rule_name = fw_result["matched_rule_name"]
        matched_rule_id = fw_result["matched_rule_id"]

        if ids_result["override_block"]:
            final_decision = "BLOCKED"
            reason = ids_result["override_reason"]
            if fw_result["decision"] == "ALLOWED":
                matched_rule_name = f"IDS Protection ({ids_result['attack_type']})"

        # Persist packet and optional log
        conn = get_db_connection()
        try:
            logging_row = conn.execute(
                "SELECT value FROM settings WHERE key = 'logging_enabled'"
            ).fetchone()
            logging_enabled = (logging_row["value"].lower() == "true") if logging_row else True

            conn.execute(
                """
                INSERT INTO packets
                (packet_uid, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, direction,
                 size, payload, src_device, dst_device, action, matched_rule_id,
                 matched_rule_name, reason, risk_level, attack_type, is_suspicious)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    packet.packet_uid,
                    packet.timestamp,
                    packet.src_ip,
                    packet.dst_ip,
                    packet.src_port,
                    packet.dst_port,
                    packet.protocol,
                    packet.direction,
                    packet.size,
                    packet.payload,
                    packet.src_device,
                    packet.dst_device,
                    final_decision,
                    matched_rule_id,
                    matched_rule_name,
                    reason,
                    ids_result["risk_level"],
                    ids_result["attack_type"],
                    1 if ids_result["is_suspicious"] else 0,
                ),
            )

            if logging_enabled:
                conn.execute(
                    """
                    INSERT INTO logs
                    (packet_uid, timestamp, src_ip, src_port, dst_ip, dst_port, protocol, direction,
                     packet_size, decision, matched_rule, reason, risk_level, attack_type, payload_snippet)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        packet.packet_uid,
                        packet.timestamp,
                        packet.src_ip,
                        packet.src_port,
                        packet.dst_ip,
                        packet.dst_port,
                        packet.protocol,
                        packet.direction,
                        packet.size,
                        final_decision,
                        matched_rule_name,
                        reason,
                        ids_result["risk_level"],
                        ids_result["attack_type"],
                        packet.payload[:120],
                    ),
                )

            pkt_row_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            conn.commit()
        finally:
            conn.close()

        event = {
            "seq": pkt_row_id,
            **packet.to_dict(),
            "action": final_decision,
            "matched_rule_id": matched_rule_id,
            "matched_rule": matched_rule_name,
            "matched_priority": fw_result["matched_priority"],
            "reason": reason,
            "risk_level": ids_result["risk_level"],
            "attack_type": ids_result["attack_type"],
            "is_suspicious": ids_result["is_suspicious"],
            "findings": ids_result["findings"],
            "alert": ids_result["alert"],
            "trace": fw_result["trace"],
            "scapy_available": SCAPY_AVAILABLE,
        }

        with self._live_lock:
            self._live_packets.append(event)

        return event

    @staticmethod
    def capture_local_sample(count: int = 3) -> Dict:
        """
        Optional passive Scapy capture helper. Safely degrades when Scapy is
        unavailable or when running without packet capture privileges.
        """
        if not SCAPY_AVAILABLE:
            return {
                "scapy_available": False,
                "captured": [],
                "message": "Scapy is not installed; using built-in offline packet simulator.",
            }
        try:
            pkts = scapy.sniff(count=min(max(1, count), 10), timeout=1)
            summaries = [p.summary() for p in pkts]
            return {
                "scapy_available": True,
                "captured": summaries,
                "message": f"Captured {len(summaries)} passive packet summaries.",
            }
        except Exception as exc:
            return {
                "scapy_available": True,
                "captured": [],
                "message": f"Passive Scapy capture unavailable in current privilege context: {exc}",
            }
