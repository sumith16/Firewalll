"""
Firewall Rule Manager providing CRUD operations, priority reordering,
searching/filtering, and JSON/CSV import & export.
"""

import csv
import io
import json
from typing import Dict, List, Optional, Tuple

from backend.utils import (
    VALID_ACTIONS,
    VALID_DIRECTIONS,
    VALID_PROTOCOLS,
    get_db_connection,
    validate_ip_or_cidr,
    validate_port_spec,
    validate_time_hhmm,
)


class RuleManager:
    """Manages firewall rules stored in SQLite."""

    @staticmethod
    def validate_rule_payload(data: Dict, partial: bool = False) -> Tuple[Optional[Dict], Optional[str]]:
        """Validate firewall rule fields before creation or update."""
        if not isinstance(data, dict):
            return None, "Invalid JSON rule payload."

        cleaned = {}
        required = ["name", "action", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "direction"]
        if not partial:
            for field in required:
                if field not in data or str(data[field]).strip() == "":
                    return None, f"Missing required rule field: '{field}'."

        if "name" in data:
            name = str(data["name"]).strip()
            if not name or len(name) > 120:
                return None, "Rule name must be 1 to 120 characters."
            cleaned["name"] = name

        if "description" in data:
            cleaned["description"] = str(data["description"] or "").strip()[:300]

        if "action" in data:
            action = str(data["action"]).strip().upper()
            if action not in VALID_ACTIONS:
                return None, "Action must be ALLOW or BLOCK."
            cleaned["action"] = action

        if "src_ip" in data:
            src_ip = str(data["src_ip"]).strip()
            if not validate_ip_or_cidr(src_ip):
                return None, f"Invalid source IP/CIDR: '{src_ip}'."
            cleaned["src_ip"] = src_ip.upper() if src_ip.upper() in {"ANY", "EXTERNAL", "INTERNAL"} else src_ip

        if "dst_ip" in data:
            dst_ip = str(data["dst_ip"]).strip()
            if not validate_ip_or_cidr(dst_ip):
                return None, f"Invalid destination IP/CIDR: '{dst_ip}'."
            cleaned["dst_ip"] = dst_ip.upper() if dst_ip.upper() in {"ANY", "EXTERNAL", "INTERNAL"} else dst_ip

        if "protocol" in data:
            protocol = str(data["protocol"]).strip().upper()
            if protocol not in VALID_PROTOCOLS:
                return None, "Protocol must be TCP, UDP, ICMP, or ANY."
            cleaned["protocol"] = protocol

        if "src_port" in data:
            sp = str(data["src_port"]).strip().upper()
            if not validate_port_spec(sp):
                return None, f"Invalid source port specification: '{sp}'."
            cleaned["src_port"] = sp

        if "dst_port" in data:
            dp = str(data["dst_port"]).strip().upper()
            if not validate_port_spec(dp):
                return None, f"Invalid destination port specification: '{dp}'."
            cleaned["dst_port"] = dp

        if "direction" in data:
            direction = str(data["direction"]).strip().upper()
            if direction not in VALID_DIRECTIONS:
                return None, "Direction must be INBOUND, OUTBOUND, or BOTH."
            cleaned["direction"] = direction

        if "priority" in data:
            try:
                priority = int(data["priority"])
                if priority < 1 or priority > 9999:
                    return None, "Priority must be between 1 and 9999."
                cleaned["priority"] = priority
            except (TypeError, ValueError):
                return None, "Priority must be an integer."

        if "enabled" in data:
            val = data["enabled"]
            if isinstance(val, bool):
                cleaned["enabled"] = 1 if val else 0
            elif str(val).strip().isdigit():
                cleaned["enabled"] = 1 if int(str(val).strip()) != 0 else 0
            else:
                cleaned["enabled"] = 1 if str(val).strip().lower() in {"true", "yes", "on"} else 0

        if "start_time" in data:
            st = str(data["start_time"] or "").strip()
            if st and not validate_time_hhmm(st):
                return None, "Start time must be in HH:MM (24h) format."
            cleaned["start_time"] = st or None

        if "end_time" in data:
            et = str(data["end_time"] or "").strip()
            if et and not validate_time_hhmm(et):
                return None, "End time must be in HH:MM (24h) format."
            cleaned["end_time"] = et or None

        if "payload_keywords" in data:
            cleaned["payload_keywords"] = str(data["payload_keywords"] or "").strip()[:300]

        return cleaned, None

    @staticmethod
    def list_rules(search: str = "", action: str = "", protocol: str = "", status: str = "") -> List[Dict]:
        """List firewall rules ordered by priority with optional filters."""
        conn = get_db_connection()
        try:
            query = "SELECT * FROM firewall_rules WHERE 1=1"
            params: List = []
            if search:
                like = f"%{search.strip()}%"
                query += " AND (name LIKE ? OR description LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)"
                params.extend([like, like, like, like])
            if action and action.upper() in VALID_ACTIONS:
                query += " AND action = ?"
                params.append(action.upper())
            if protocol and protocol.upper() in VALID_PROTOCOLS:
                query += " AND protocol = ?"
                params.append(protocol.upper())
            if status == "enabled":
                query += " AND enabled = 1"
            elif status == "disabled":
                query += " AND enabled = 0"

            query += " ORDER BY priority ASC, id ASC"
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    @staticmethod
    def create_rule(data: Dict) -> Tuple[Optional[Dict], Optional[str]]:
        """Validate and insert a new firewall rule."""
        cleaned, err = RuleManager.validate_rule_payload(data, partial=False)
        if err:
            return None, err

        conn = get_db_connection()
        try:
            if "priority" not in cleaned:
                max_p = conn.execute("SELECT COALESCE(MAX(priority), 0) FROM firewall_rules").fetchone()[0]
                cleaned["priority"] = int(max_p) + 1

            cur = conn.execute(
                """
                INSERT INTO firewall_rules
                (name, description, action, src_ip, dst_ip, protocol, src_port, dst_port,
                 direction, priority, enabled, start_time, end_time, payload_keywords)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cleaned["name"],
                    cleaned.get("description", ""),
                    cleaned["action"],
                    cleaned["src_ip"],
                    cleaned["dst_ip"],
                    cleaned["protocol"],
                    cleaned["src_port"],
                    cleaned["dst_port"],
                    cleaned["direction"],
                    cleaned["priority"],
                    cleaned.get("enabled", 1),
                    cleaned.get("start_time"),
                    cleaned.get("end_time"),
                    cleaned.get("payload_keywords", ""),
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM firewall_rules WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row), None
        finally:
            conn.close()

    @staticmethod
    def update_rule(rule_id: int, data: Dict) -> Tuple[Optional[Dict], Optional[str]]:
        """Update an existing firewall rule, toggle enabled state, or move priority."""
        conn = get_db_connection()
        try:
            existing = conn.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,)).fetchone()
            if not existing:
                return None, "Firewall rule not found."

            # Handle convenient move_up / move_down actions
            move = data.get("move")
            if move in ("up", "down"):
                RuleManager._swap_priority(conn, dict(existing), move)
                conn.commit()
                updated = conn.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,)).fetchone()
                return dict(updated), None

            cleaned, err = RuleManager.validate_rule_payload(data, partial=True)
            if err:
                return None, err
            if not cleaned:
                return dict(existing), None

            fields = []
            values = []
            for k, v in cleaned.items():
                fields.append(f"{k} = ?")
                values.append(v)
            fields.append("updated_at = datetime('now', 'localtime')")
            values.append(rule_id)

            conn.execute(f"UPDATE firewall_rules SET {', '.join(fields)} WHERE id = ?", values)
            conn.commit()
            updated = conn.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,)).fetchone()
            return dict(updated), None
        finally:
            conn.close()

    @staticmethod
    def _swap_priority(conn, rule: Dict, direction: str) -> None:
        """Swap priority with adjacent rule in ordered list."""
        ordered = [
            dict(r)
            for r in conn.execute("SELECT * FROM firewall_rules ORDER BY priority ASC, id ASC").fetchall()
        ]
        # Normalize priorities 1..N first for deterministic swapping
        for idx, r in enumerate(ordered, start=1):
            r["priority"] = idx
            conn.execute("UPDATE firewall_rules SET priority = ? WHERE id = ?", (idx, r["id"]))

        pos = next((i for i, r in enumerate(ordered) if r["id"] == rule["id"]), None)
        if pos is None:
            return
        swap_pos = pos - 1 if direction == "up" else pos + 1
        if 0 <= swap_pos < len(ordered):
            a, b = ordered[pos], ordered[swap_pos]
            conn.execute("UPDATE firewall_rules SET priority = ? WHERE id = ?", (b["priority"], a["id"]))
            conn.execute("UPDATE firewall_rules SET priority = ? WHERE id = ?", (a["priority"], b["id"]))

    @staticmethod
    def delete_rule(rule_id: int) -> Tuple[bool, str]:
        """Delete a firewall rule by ID."""
        conn = get_db_connection()
        try:
            cur = conn.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
            conn.commit()
            if cur.rowcount == 0:
                return False, "Firewall rule not found."
            return True, "Firewall rule deleted."
        finally:
            conn.close()

    @staticmethod
    def export_rules(fmt: str = "json") -> Tuple[str, str]:
        """Export all rules as JSON or CSV string."""
        rules = RuleManager.list_rules()
        if fmt.lower() == "csv":
            output = io.StringIO()
            fieldnames = [
                "priority",
                "name",
                "description",
                "action",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "direction",
                "enabled",
                "start_time",
                "end_time",
                "payload_keywords",
                "hit_count",
            ]
            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()
            for r in rules:
                writer.writerow({k: r.get(k, "") for k in fieldnames})
            return output.getvalue(), "text/csv"
        return json.dumps(rules, indent=2), "application/json"

    @staticmethod
    def import_rules(raw_content: str, fmt: str = "json") -> Tuple[int, List[str]]:
        """Import firewall rules from JSON or CSV text."""
        errors = []
        imported = 0
        records: List[Dict] = []

        try:
            if fmt.lower() == "csv":
                reader = csv.DictReader(io.StringIO(raw_content))
                records = list(reader)
            else:
                parsed = json.loads(raw_content)
                if isinstance(parsed, dict) and "rules" in parsed:
                    records = parsed["rules"]
                elif isinstance(parsed, list):
                    records = parsed
                else:
                    return 0, ["JSON must be a list of rule objects."]
        except Exception as exc:
            return 0, [f"Failed to parse {fmt.upper()} import: {exc}"]

        for idx, rec in enumerate(records, start=1):
            _, err = RuleManager.create_rule(rec)
            if err:
                errors.append(f"Row {idx}: {err}")
            else:
                imported += 1

        return imported, errors
