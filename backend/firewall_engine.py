"""
Core packet filtering engine implementing first-match rule evaluation,
IPv4/CIDR matching, port ranges, protocol/direction filtering, time windows,
and default-deny policy.
"""

import ipaddress
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from backend.utils import (
    VALID_DIRECTIONS,
    VALID_PROTOCOLS,
    get_db_connection,
    is_internal_ip,
    resolve_device_by_ip,
    validate_ipv4,
)


class Packet:
    """Represents a simulated TCP/IP network packet."""

    def __init__(
        self,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        src_port: int = 0,
        dst_port: int = 0,
        size: int = 64,
        payload: str = "",
        direction: Optional[str] = None,
        packet_uid: Optional[str] = None,
        timestamp: Optional[str] = None,
    ):
        self.packet_uid = packet_uid or f"PKT-{uuid.uuid4().hex[:8].upper()}"
        self.timestamp = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.src_ip = src_ip.strip()
        self.dst_ip = dst_ip.strip()
        self.protocol = protocol.strip().upper()
        self.src_port = int(src_port) if src_port not in (None, "") else 0
        self.dst_port = int(dst_port) if dst_port not in (None, "") else 0
        self.size = int(size) if size not in (None, "") else 64
        self.payload = str(payload or "")
        self.direction = (
            direction.strip().upper()
            if direction
            else self.infer_direction(self.src_ip, self.dst_ip)
        )
        src_dev = resolve_device_by_ip(self.src_ip)
        dst_dev = resolve_device_by_ip(self.dst_ip)
        self.src_device = src_dev["name"]
        self.dst_device = dst_dev["name"]
        self.src_device_id = src_dev["id"]
        self.dst_device_id = dst_dev["id"]

    @staticmethod
    def infer_direction(src_ip: str, dst_ip: str) -> str:
        """Infer INBOUND vs OUTBOUND based on enterprise 192.168.1.0/24 boundary."""
        src_int = is_internal_ip(src_ip)
        dst_int = is_internal_ip(dst_ip)
        if not src_int and dst_int:
            return "INBOUND"
        if src_int and not dst_int:
            return "OUTBOUND"
        return "OUTBOUND" if src_int else "INBOUND"

    @classmethod
    def from_dict(cls, data: Dict) -> Tuple[Optional["Packet"], Optional[str]]:
        """Validate dictionary input and construct a Packet instance."""
        if not isinstance(data, dict):
            return None, "Invalid packet payload format."

        src_ip = str(data.get("src_ip", "")).strip()
        dst_ip = str(data.get("dst_ip", "")).strip()
        protocol = str(data.get("protocol", "")).strip().upper()

        if not validate_ipv4(src_ip):
            return None, f"Invalid source IPv4 address: '{src_ip}'."
        if not validate_ipv4(dst_ip):
            return None, f"Invalid destination IPv4 address: '{dst_ip}'."
        if protocol not in {"TCP", "UDP", "ICMP"}:
            return None, "Protocol must be TCP, UDP, or ICMP."

        try:
            src_port = int(data.get("src_port", 0) or 0)
            dst_port = int(data.get("dst_port", 0) or 0)
        except (TypeError, ValueError):
            return None, "Source and destination ports must be integers."

        if not (0 <= src_port <= 65535) or not (0 <= dst_port <= 65535):
            return None, "Ports must be between 0 and 65535."

        try:
            size = int(data.get("size", 64) or 64)
        except (TypeError, ValueError):
            return None, "Packet size must be an integer."
        if not (20 <= size <= 65535):
            return None, "Packet size must be between 20 and 65535 bytes."

        direction = data.get("direction")
        if direction:
            direction = str(direction).strip().upper()
            if direction not in {"INBOUND", "OUTBOUND"}:
                return None, "Direction must be INBOUND or OUTBOUND."

        payload = str(data.get("payload", "") or "")[:500]
        return (
            cls(
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=protocol,
                src_port=0 if protocol == "ICMP" else src_port,
                dst_port=0 if protocol == "ICMP" else dst_port,
                size=size,
                payload=payload,
                direction=direction,
            ),
            None,
        )

    def to_dict(self) -> Dict:
        return {
            "packet_uid": self.packet_uid,
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "direction": self.direction,
            "size": self.size,
            "payload": self.payload,
            "src_device": self.src_device,
            "dst_device": self.dst_device,
            "src_device_id": self.src_device_id,
            "dst_device_id": self.dst_device_id,
        }


class FirewallRule:
    """Represents a single ordered firewall filtering rule."""

    def __init__(self, row: Dict):
        self.id = row["id"]
        self.name = row["name"]
        self.description = row.get("description", "") or ""
        self.action = str(row["action"]).upper()
        self.src_ip = str(row["src_ip"]).strip()
        self.dst_ip = str(row["dst_ip"]).strip()
        self.protocol = str(row["protocol"]).strip().upper()
        self.src_port = str(row["src_port"]).strip().upper()
        self.dst_port = str(row["dst_port"]).strip().upper()
        self.direction = str(row["direction"]).strip().upper()
        self.priority = int(row["priority"])
        self.enabled = bool(row["enabled"])
        self.start_time = row.get("start_time") or None
        self.end_time = row.get("end_time") or None
        self.payload_keywords = row.get("payload_keywords") or ""
        self.hit_count = int(row.get("hit_count", 0))

    @staticmethod
    def _match_ip(rule_expr: str, packet_ip: str) -> bool:
        expr = rule_expr.strip()
        upper = expr.upper()
        if upper == "ANY":
            return True
        if upper == "INTERNAL":
            return is_internal_ip(packet_ip)
        if upper == "EXTERNAL":
            return not is_internal_ip(packet_ip)

        negate = False
        if expr.startswith("!"):
            negate = True
            expr = expr[1:].strip()

        try:
            ip_obj = ipaddress.ip_address(packet_ip)
            net_obj = ipaddress.ip_network(expr, strict=False)
            matched = ip_obj in net_obj
            return (not matched) if negate else matched
        except ValueError:
            return False

    @staticmethod
    def _match_port(rule_port: str, packet_port: int, protocol: str) -> bool:
        spec = rule_port.strip().upper()
        if spec == "ANY":
            return True
        if protocol == "ICMP":
            return False
        for part in [p.strip() for p in spec.split(",")]:
            if "-" in part:
                lo_s, hi_s = part.split("-", 1)
                if lo_s.isdigit() and hi_s.isdigit():
                    if int(lo_s) <= packet_port <= int(hi_s):
                        return True
            elif part.isdigit() and int(part) == packet_port:
                return True
        return False

    def _match_time_window(self, now_dt: Optional[datetime] = None) -> bool:
        if not self.start_time or not self.end_time:
            return True
        now_dt = now_dt or datetime.now()
        current_hm = now_dt.strftime("%H:%M")
        if self.start_time <= self.end_time:
            return self.start_time <= current_hm <= self.end_time
        # Overnight window (e.g., 22:00 to 06:00)
        return current_hm >= self.start_time or current_hm <= self.end_time

    def _match_payload(self, payload: str) -> bool:
        if not self.payload_keywords.strip():
            return True
        if not payload:
            return False
        lower_payload = payload.lower()
        keywords = [k.strip().lower() for k in self.payload_keywords.split(",") if k.strip()]
        return any(kw in lower_payload for kw in keywords)

    def matches(self, packet: Packet, now_dt: Optional[datetime] = None) -> bool:
        """Return True if this enabled rule matches all packet attributes."""
        if not self.enabled:
            return False
        if not self._match_time_window(now_dt):
            return False
        if self.direction != "BOTH" and self.direction != packet.direction:
            return False
        if self.protocol != "ANY" and self.protocol != packet.protocol:
            return False
        if not self._match_ip(self.src_ip, packet.src_ip):
            return False
        if not self._match_ip(self.dst_ip, packet.dst_ip):
            return False
        if not self._match_port(self.src_port, packet.src_port, packet.protocol):
            return False
        if not self._match_port(self.dst_port, packet.dst_port, packet.protocol):
            return False
        if not self._match_payload(packet.payload):
            return False
        return True


class FirewallEngine:
    """
    Evaluates packets against ordered SQLite firewall rules using first-match semantics.
    """

    def load_rules(self) -> List[FirewallRule]:
        """Load firewall rules ordered by ascending priority."""
        conn = get_db_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM firewall_rules ORDER BY priority ASC, id ASC"
            ).fetchall()
            return [FirewallRule(dict(r)) for r in rows]
        finally:
            conn.close()

    def get_settings(self) -> Dict[str, str]:
        """Retrieve all firewall configuration settings."""
        conn = get_db_connection()
        try:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}
        finally:
            conn.close()

    def _increment_rule_hit(self, rule_id: int) -> None:
        conn = get_db_connection()
        try:
            conn.execute(
                "UPDATE firewall_rules SET hit_count = hit_count + 1 WHERE id = ?",
                (rule_id,),
            )
            conn.commit()
        finally:
            conn.close()

    def evaluate(self, packet: Packet, now_dt: Optional[datetime] = None) -> Dict:
        """
        Evaluate a packet against active rules and settings.
        Returns decision metadata including matched rule, action, and evaluation trace.
        """
        settings = self.get_settings()
        firewall_enabled = settings.get("firewall_enabled", "true").lower() == "true"
        default_policy = settings.get("default_policy", "BLOCK").upper()
        if default_policy not in {"ALLOW", "BLOCK"}:
            default_policy = "BLOCK"

        if not firewall_enabled:
            return {
                "decision": "ALLOWED",
                "matched_rule_id": None,
                "matched_rule_name": "Firewall Disabled",
                "matched_priority": None,
                "reason": "Firewall status is INACTIVE (pass-through mode).",
                "trace": [],
            }

        rules = self.load_rules()
        trace = []
        for rule in rules:
            if not rule.enabled:
                trace.append(
                    {
                        "priority": rule.priority,
                        "name": rule.name,
                        "status": "SKIPPED (Disabled)",
                    }
                )
                continue

            if rule.matches(packet, now_dt=now_dt):
                self._increment_rule_hit(rule.id)
                decision = "ALLOWED" if rule.action == "ALLOW" else "BLOCKED"
                trace.append(
                    {
                        "priority": rule.priority,
                        "name": rule.name,
                        "status": f"MATCHED -> {decision}",
                    }
                )
                return {
                    "decision": decision,
                    "matched_rule_id": rule.id,
                    "matched_rule_name": rule.name,
                    "matched_priority": rule.priority,
                    "reason": f"Matched rule #{rule.priority} ({rule.name}): {rule.action}",
                    "trace": trace,
                }
            trace.append(
                {
                    "priority": rule.priority,
                    "name": rule.name,
                    "status": "NO MATCH",
                }
            )

        decision = "ALLOWED" if default_policy == "ALLOW" else "BLOCKED"
        return {
            "decision": decision,
            "matched_rule_id": None,
            "matched_rule_name": f"Default Policy ({default_policy})",
            "matched_priority": 999,
            "reason": f"No rule matched; applied default policy ({default_policy}).",
            "trace": trace,
        }
