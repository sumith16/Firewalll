"""
Utility helpers, input validation, enterprise topology device definitions,
and resilient SQLite database initialization / recovery.
"""

import ipaddress
import os
import re
import shutil
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.environ.get("FIREWALL_DB_PATH") or os.path.join(DATABASE_DIR, "firewall.db")
SCHEMA_PATH = os.path.join(DATABASE_DIR, "schema.sql")

REQUIRED_TABLES = {
    "users",
    "firewall_rules",
    "packets",
    "logs",
    "alerts",
    "blacklisted_ips",
    "whitelisted_ips",
    "settings",
}

VALID_PROTOCOLS = {"TCP", "UDP", "ICMP", "ANY"}
VALID_ACTIONS = {"ALLOW", "BLOCK"}
VALID_DIRECTIONS = {"INBOUND", "OUTBOUND", "BOTH"}

# Enterprise network topology devices matching project specification
NETWORK_DEVICES = [
    # Internet / Untrusted Zone
    {
        "id": "internet-cloud",
        "name": "Internet Cloud",
        "ip": "1.1.1.1",
        "display_ip": "0.0.0.0/0 (WAN)",
        "mac": "00:00:00:00:00:01",
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
        "type": "cloud",
        "services": ["Global WAN Routing", "External Traffic"],
        "ports": "ANY",
        "default_status": "Online",
        "x": 0.50,
        "y": 0.10,
    },
    {
        "id": "trusted-office",
        "name": "Trusted External Office",
        "ip": "203.0.113.10",
        "display_ip": "203.0.113.10",
        "mac": "00:1A:2B:3C:4D:10",
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
        "type": "desktop",
        "services": ["HTTPS Client", "Partner Portal"],
        "ports": "Ephemeral",
        "default_status": "Online",
        "x": 0.20,
        "y": 0.14,
    },
    {
        "id": "attacker",
        "name": "External Attacker",
        "ip": "45.33.32.156",
        "display_ip": "45.33.32.156",
        "mac": "DE:AD:BE:EF:45:33",
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
        "type": "attacker",
        "services": ["Port Scanner", "Brute-Force Tool"],
        "ports": "Dynamic",
        "default_status": "Suspicious",
        "x": 0.80,
        "y": 0.14,
    },
    {
        "id": "public-dns",
        "name": "Public DNS",
        "ip": "8.8.8.8",
        "display_ip": "8.8.8.8",
        "mac": "00:1A:2B:3C:4D:88",
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
        "type": "dns",
        "services": ["DNS Resolver (UDP 53)"],
        "ports": "UDP 53",
        "default_status": "Online",
        "x": 0.34,
        "y": 0.25,
    },
    {
        "id": "isp-router",
        "name": "ISP Router",
        "ip": "198.51.100.1",
        "display_ip": "198.51.100.1",
        "mac": "00:1A:2B:3C:4D:01",
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
        "type": "router",
        "services": ["BGP / WAN Gateway"],
        "ports": "WAN Uplink",
        "default_status": "Online",
        "x": 0.50,
        "y": 0.27,
    },
    # Central Firewall Gateway
    {
        "id": "firewall-gw",
        "name": "Firewall Gateway",
        "ip": "192.168.1.1",
        "display_ip": "WAN: 198.51.100.2 | DMZ: 192.168.1.2 | LAN: 192.168.1.1",
        "mac": "00:1B:44:11:3A:01",
        "zone": "Firewall Gateway",
        "zone_key": "firewall",
        "type": "firewall",
        "services": ["Stateful Packet Filter", "IDS Engine", "NAT / ACL"],
        "ports": "WAN / DMZ / LAN",
        "default_status": "Online",
        "x": 0.50,
        "y": 0.48,
    },
    # DMZ Zone (left side)
    {
        "id": "reverse-proxy",
        "name": "Reverse Proxy",
        "ip": "192.168.1.18",
        "display_ip": "192.168.1.18",
        "mac": "00:1B:44:11:3A:18",
        "zone": "DMZ Zone",
        "zone_key": "dmz",
        "type": "proxy",
        "services": ["Nginx Reverse Proxy", "TLS Termination"],
        "ports": "TCP 80, 443",
        "default_status": "Online",
        "x": 0.22,
        "y": 0.48,
    },
    {
        "id": "web-server",
        "name": "Public Web Server",
        "ip": "192.168.1.10",
        "display_ip": "192.168.1.10",
        "mac": "00:1B:44:11:3A:10",
        "zone": "DMZ Zone",
        "zone_key": "dmz",
        "type": "server",
        "services": ["HTTP (TCP 80)", "HTTPS (TCP 443)"],
        "ports": "TCP 80, 443",
        "default_status": "Online",
        "x": 0.14,
        "y": 0.65,
    },
    {
        "id": "mail-server",
        "name": "Mail Server",
        "ip": "192.168.1.15",
        "display_ip": "192.168.1.15",
        "mac": "00:1B:44:11:3A:15",
        "zone": "DMZ Zone",
        "zone_key": "dmz",
        "type": "server",
        "services": ["SMTP Relay (TCP 25)"],
        "ports": "TCP 25",
        "default_status": "Online",
        "x": 0.28,
        "y": 0.65,
    },
    # Internal Trusted LAN (right / bottom side)
    {
        "id": "core-switch",
        "name": "Core Switch",
        "ip": "192.168.1.254",
        "display_ip": "192.168.1.254",
        "mac": "00:1B:44:11:3A:FE",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "switch",
        "services": ["L2/L3 VLAN Switching"],
        "ports": "24-Port Gigabit",
        "default_status": "Online",
        "x": 0.72,
        "y": 0.56,
    },
    {
        "id": "db-server",
        "name": "Database Server",
        "ip": "192.168.1.20",
        "display_ip": "192.168.1.20",
        "mac": "00:1B:44:11:3A:20",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "database",
        "services": ["MySQL (TCP 3306)"],
        "ports": "TCP 3306",
        "default_status": "Online",
        "x": 0.54,
        "y": 0.80,
    },
    {
        "id": "file-server",
        "name": "File Server",
        "ip": "192.168.1.30",
        "display_ip": "192.168.1.30",
        "mac": "00:1B:44:11:3A:30",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "server",
        "services": ["SMB / CIFS (TCP 445)"],
        "ports": "TCP 445",
        "default_status": "Online",
        "x": 0.66,
        "y": 0.82,
    },
    {
        "id": "admin-pc",
        "name": "Admin PC",
        "ip": "192.168.1.50",
        "display_ip": "192.168.1.50",
        "mac": "00:1B:44:11:3A:50",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "desktop",
        "services": ["SOC Console", "SSH Admin Client"],
        "ports": "Ephemeral",
        "default_status": "Online",
        "x": 0.78,
        "y": 0.82,
    },
    {
        "id": "student-pc-1",
        "name": "Student PC 1",
        "ip": "192.168.1.60",
        "display_ip": "192.168.1.60",
        "mac": "00:1B:44:11:3A:60",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "desktop",
        "services": ["Web Browser", "Lab Workstation"],
        "ports": "Ephemeral",
        "default_status": "Online",
        "x": 0.89,
        "y": 0.72,
    },
    {
        "id": "student-pc-2",
        "name": "Student PC 2",
        "ip": "192.168.1.61",
        "display_ip": "192.168.1.61",
        "mac": "00:1B:44:11:3A:61",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "desktop",
        "services": ["Web Browser", "Lab Workstation"],
        "ports": "Ephemeral",
        "default_status": "Online",
        "x": 0.89,
        "y": 0.85,
    },
    {
        "id": "printer",
        "name": "Network Printer",
        "ip": "192.168.1.70",
        "display_ip": "192.168.1.70",
        "mac": "00:1B:44:11:3A:70",
        "zone": "Internal Trusted LAN",
        "zone_key": "internal",
        "type": "printer",
        "services": ["IPP / RAW Print (TCP 9100)"],
        "ports": "TCP 9100",
        "default_status": "Online",
        "x": 0.42,
        "y": 0.80,
    },
]

TOPOLOGY_CONNECTIONS = [
    {"from": "internet-cloud", "to": "isp-router", "label": "WAN Fiber", "zone": "untrusted"},
    {"from": "trusted-office", "to": "isp-router", "label": "VPN / HTTPS", "zone": "untrusted"},
    {"from": "attacker", "to": "isp-router", "label": "Untrusted Link", "zone": "untrusted"},
    {"from": "public-dns", "to": "isp-router", "label": "UDP 53", "zone": "untrusted"},
    {"from": "isp-router", "to": "firewall-gw", "label": "WAN Interface", "zone": "firewall"},
    {"from": "firewall-gw", "to": "reverse-proxy", "label": "DMZ Interface", "zone": "dmz"},
    {"from": "reverse-proxy", "to": "web-server", "label": "HTTP/HTTPS", "zone": "dmz"},
    {"from": "reverse-proxy", "to": "mail-server", "label": "SMTP", "zone": "dmz"},
    {"from": "firewall-gw", "to": "core-switch", "label": "LAN Interface", "zone": "internal"},
    {"from": "core-switch", "to": "db-server", "label": "VLAN 10", "zone": "internal"},
    {"from": "core-switch", "to": "file-server", "label": "VLAN 10", "zone": "internal"},
    {"from": "core-switch", "to": "admin-pc", "label": "VLAN 20", "zone": "internal"},
    {"from": "core-switch", "to": "student-pc-1", "label": "VLAN 30", "zone": "internal"},
    {"from": "core-switch", "to": "student-pc-2", "label": "VLAN 30", "zone": "internal"},
    {"from": "core-switch", "to": "printer", "label": "VLAN 40", "zone": "internal"},
]

IP_TO_DEVICE = {d["ip"]: d for d in NETWORK_DEVICES}


def resolve_device_by_ip(ip_str: str) -> dict:
    """Resolve an IP address to a known enterprise topology device or generic node."""
    if ip_str in IP_TO_DEVICE:
        return IP_TO_DEVICE[ip_str]
    if is_internal_ip(ip_str):
        return {
            "id": "core-switch",
            "name": f"Internal Host ({ip_str})",
            "ip": ip_str,
            "zone": "Internal Trusted LAN",
            "zone_key": "internal",
        }
    return {
        "id": "internet-cloud",
        "name": f"External Host ({ip_str})",
        "ip": ip_str,
        "zone": "Internet / Untrusted Zone",
        "zone_key": "untrusted",
    }


def is_internal_ip(ip_str: str) -> bool:
    """Check if an IPv4 address belongs to the internal 192.168.1.0/24 enterprise subnet."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        internal_net = ipaddress.ip_network("192.168.1.0/24")
        return ip_obj in internal_net
    except ValueError:
        return False


def validate_ipv4(ip_str: str) -> bool:
    """Validate a single IPv4 address."""
    try:
        ipaddress.IPv4Address(str(ip_str).strip())
        return True
    except ValueError:
        return False


def validate_ip_or_cidr(expr: str) -> bool:
    """
    Validate rule IP expressions:
    - ANY, EXTERNAL, INTERNAL
    - Single IPv4 (e.g. 192.168.1.10)
    - CIDR subnet (e.g. 192.168.1.0/24)
    - Negated IP/CIDR (e.g. !192.168.1.0/24)
    """
    if not expr or not isinstance(expr, str):
        return False
    val = expr.strip().upper()
    if val in {"ANY", "EXTERNAL", "INTERNAL"}:
        return True
    raw = expr.strip()
    if raw.startswith("!"):
        raw = raw[1:].strip()
    try:
        ipaddress.ip_network(raw, strict=False)
        return True
    except ValueError:
        return False


def validate_port_spec(port_spec) -> bool:
    """
    Validate rule port expressions:
    - ANY
    - Single port 0..65535
    - Comma-separated list (e.g. 80,443)
    - Range (e.g. 8000-8080)
    """
    if port_spec is None:
        return False
    s = str(port_spec).strip().upper()
    if s in {"ANY", ""}:
        return s == "ANY"
    parts = [p.strip() for p in s.split(",")]
    for part in parts:
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                return False
            lo, hi = int(bounds[0]), int(bounds[1])
            if lo < 0 or hi > 65535 or lo > hi:
                return False
        else:
            if not part.isdigit():
                return False
            p = int(part)
            if p < 0 or p > 65535:
                return False
    return True


def validate_time_hhmm(time_str: str) -> bool:
    """Validate optional HH:MM 24-hour time format."""
    if not time_str:
        return True
    return bool(re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(time_str).strip()))


def get_db_connection(db_path: str = None) -> sqlite3.Connection:
    """Create a SQLite connection configured with Row factory and safe timeout."""
    target_path = db_path or DB_PATH
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    conn = sqlite3.connect(target_path, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _verify_database_integrity(db_path: str) -> bool:
    """Verify the SQLite database is readable and contains all required tables."""
    if not os.path.exists(db_path):
        return False
    conn = None
    try:
        conn = sqlite3.connect(db_path, timeout=5.0)
        cur = conn.cursor()
        res = cur.execute("PRAGMA quick_check;").fetchone()
        if not res or res[0] != "ok":
            return False
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        return REQUIRED_TABLES.issubset(tables)
    except sqlite3.DatabaseError:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def init_database(db_path: str = DB_PATH, schema_path: str = SCHEMA_PATH) -> None:
    """
    Initialize SQLite database on first run or recover gracefully if corrupted.
    Seeds default users, firewall rules, settings, IP lists, and demo data.
    """
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    if os.path.exists(db_path) and not _verify_database_integrity(db_path):
        # Back up corrupted DB file instead of crashing
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = f"{db_path}.corrupted_{ts}"
        try:
            shutil.move(db_path, backup_path)
        except OSError:
            os.remove(db_path)

    with open(schema_path, "r", encoding="utf-8") as f:
        schema_sql = f.read()

    conn = get_db_connection(db_path)
    try:
        conn.executescript(schema_sql)
        _seed_default_data(conn)
        conn.commit()
    finally:
        conn.close()


def _seed_default_data(conn: sqlite3.Connection) -> None:
    """Seed initial users, rules, settings, IP lists, and sample traffic if empty."""
    cur = conn.cursor()

    # 1. Seed default users (admin & viewer) with hashed passwords
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)",
            ("admin", generate_password_hash("admin123"), "admin", "SOC Administrator"),
        )
        cur.execute(
            "INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)",
            ("viewer", generate_password_hash("viewer123"), "viewer", "Security Analyst (Viewer)"),
        )

    # 2. Seed default settings
    default_settings = [
        ("firewall_enabled", "true", "Master firewall packet-filtering switch"),
        ("default_policy", "BLOCK", "Default policy for unmatched packets (ALLOW or BLOCK)"),
        ("logging_enabled", "true", "Write packet inspection events to SQLite logs"),
        ("alert_threshold", "5", "Repeated attempts threshold from single IP within 60s"),
        ("port_scan_threshold", "5", "Distinct destination ports threshold within 60s"),
        ("ping_flood_threshold", "8", "ICMP packets threshold from single IP within 30s"),
        ("simulation_speed", "medium", "Traffic simulation speed (low, medium, high, attack)"),
    ]
    for key, val, desc in default_settings:
        cur.execute(
            "INSERT OR IGNORE INTO settings (key, value, description) VALUES (?, ?, ?)",
            (key, val, desc),
        )

    # 3. Seed default whitelisted and blacklisted IPs
    if cur.execute("SELECT COUNT(*) FROM whitelisted_ips").fetchone()[0] == 0:
        cur.executemany(
            "INSERT OR IGNORE INTO whitelisted_ips (ip_address, reason, added_by) VALUES (?, ?, ?)",
            [
                ("203.0.113.10", "Trusted External Branch Office", "admin"),
                ("192.168.1.50", "SOC Administrator Workstation", "admin"),
            ],
        )

    if cur.execute("SELECT COUNT(*) FROM blacklisted_ips").fetchone()[0] == 0:
        cur.executemany(
            "INSERT OR IGNORE INTO blacklisted_ips (ip_address, reason, added_by) VALUES (?, ?, ?)",
            [
                ("185.220.101.45", "Known External C2 / Tor Exit Node", "admin"),
                ("198.51.100.99", "Automated Vulnerability Scanner", "admin"),
            ],
        )

    # 4. Seed default firewall rules
    if cur.execute("SELECT COUNT(*) FROM firewall_rules").fetchone()[0] == 0:
        default_rules = [
            (
                "Allow Trusted Office Web Access",
                "Allow trusted IP 203.0.113.10 to access Public Web Server on TCP ports 80 and 443",
                "ALLOW",
                "203.0.113.10",
                "192.168.1.10",
                "TCP",
                "ANY",
                "80,443",
                "INBOUND",
                1,
                1,
                "",
                12,
            ),
            (
                "Allow Internal LAN Web Access",
                "Allow internal network 192.168.1.0/24 to access Public Web Server on TCP port 80",
                "ALLOW",
                "192.168.1.0/24",
                "192.168.1.10",
                "TCP",
                "ANY",
                "80",
                "BOTH",
                2,
                1,
                "",
                18,
            ),
            (
                "Block Known Attacker IP",
                "Block attacker IP 45.33.32.156 from accessing any internal server",
                "BLOCK",
                "45.33.32.156",
                "192.168.1.0/24",
                "ANY",
                "ANY",
                "ANY",
                "INBOUND",
                3,
                1,
                "",
                9,
            ),
            (
                "Block External MySQL Database Access",
                "Block external access to Database Server on TCP port 3306",
                "BLOCK",
                "EXTERNAL",
                "192.168.1.20",
                "TCP",
                "ANY",
                "3306",
                "INBOUND",
                4,
                1,
                "",
                5,
            ),
            (
                "Block External File Server SMB Access",
                "Block external access to File Server on TCP port 445",
                "BLOCK",
                "EXTERNAL",
                "192.168.1.30",
                "TCP",
                "ANY",
                "445",
                "INBOUND",
                5,
                1,
                "",
                4,
            ),
            (
                "Block External SSH Access",
                "Block external SSH access to internal servers on TCP port 22",
                "BLOCK",
                "EXTERNAL",
                "192.168.1.0/24",
                "TCP",
                "ANY",
                "22",
                "INBOUND",
                6,
                1,
                "",
                6,
            ),
            (
                "Allow Internal DNS Queries",
                "Allow internal DNS queries to Public DNS 8.8.8.8 on UDP port 53",
                "ALLOW",
                "192.168.1.0/24",
                "8.8.8.8",
                "UDP",
                "ANY",
                "53",
                "OUTBOUND",
                7,
                1,
                "",
                14,
            ),
            (
                "Block External ICMP Ping Flood",
                "Block ICMP ping traffic from external untrusted IPs",
                "BLOCK",
                "EXTERNAL",
                "192.168.1.0/24",
                "ICMP",
                "ANY",
                "ANY",
                "INBOUND",
                8,
                1,
                "",
                7,
            ),
            (
                "Block SQL Injection and XSS Payloads",
                "Deep payload check for SQL injection or XSS attack signatures",
                "BLOCK",
                "ANY",
                "ANY",
                "ANY",
                "ANY",
                "ANY",
                "BOTH",
                9,
                1,
                "DROP TABLE,SELECT * FROM,<script>,../,UNION SELECT,OR 1=1",
                3,
            ),
            (
                "Allow Internal Outbound ICMP Ping",
                "Allow normal internal ICMP diagnostics (subject to IDS ping-flood threshold)",
                "ALLOW",
                "192.168.1.0/24",
                "EXTERNAL",
                "ICMP",
                "ANY",
                "ANY",
                "OUTBOUND",
                10,
                1,
                "",
                5,
            ),
            (
                "Allow Admin PC Internal Management",
                "Allow Admin PC (192.168.1.50) to manage internal servers",
                "ALLOW",
                "192.168.1.50",
                "192.168.1.0/24",
                "TCP",
                "ANY",
                "ANY",
                "BOTH",
                11,
                1,
                "",
                8,
            ),
            (
                "Default Deny All Unmatched Packets",
                "Default-deny policy for any packet not matched by preceding rules",
                "BLOCK",
                "ANY",
                "ANY",
                "ANY",
                "ANY",
                "ANY",
                "BOTH",
                12,
                1,
                "",
                4,
            ),
        ]
        cur.executemany(
            """
            INSERT INTO firewall_rules
            (name, description, action, src_ip, dst_ip, protocol, src_port, dst_port,
             direction, priority, enabled, payload_keywords, hit_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            default_rules,
        )

    # 5. Seed initial demo packets, logs, and alerts so dashboard has rich initial metrics
    if cur.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0:
        sample_packets = [
            ("PKT-1001", "192.168.1.60", "192.168.1.10", 51422, 80, "TCP", "OUTBOUND", 512, "GET /index.html HTTP/1.1", "Student PC 1", "Public Web Server", "ALLOWED", 2, "Allow Internal LAN Web Access", "Matched rule #2: Allow Internal LAN Web Access", "LOW", "None", 0),
            ("PKT-1002", "203.0.113.10", "192.168.1.10", 49210, 443, "TCP", "INBOUND", 1024, "TLSv1.3 ClientHello", "Trusted External Office", "Public Web Server", "ALLOWED", 1, "Allow Trusted Office Web Access", "Matched rule #1: Allow Trusted Office Web Access", "LOW", "None", 0),
            ("PKT-1003", "192.168.1.50", "8.8.8.8", 53911, 53, "UDP", "OUTBOUND", 96, "DNS Standard Query A portal.edu", "Admin PC", "Public DNS", "ALLOWED", 7, "Allow Internal DNS Queries", "Matched rule #7: Allow Internal DNS Queries", "LOW", "None", 0),
            ("PKT-1004", "45.33.32.156", "192.168.1.20", 44812, 3306, "TCP", "INBOUND", 256, "MySQL Handshake / DROP TABLE users;", "External Attacker", "Database Server", "BLOCKED", 3, "Block Known Attacker IP", "Matched rule #3 & IDS SQLi/Sensitive Port", "CRITICAL", "SQL Injection", 1),
            ("PKT-1005", "45.33.32.156", "192.168.1.10", 39201, 22, "TCP", "INBOUND", 128, "SSH-2.0-OpenSSH_BruteForce admin", "External Attacker", "Public Web Server", "BLOCKED", 3, "Block Known Attacker IP", "Matched rule #3 & IDS SSH Brute Force", "HIGH", "SSH Brute Force", 1),
            ("PKT-1006", "45.33.32.156", "192.168.1.30", 50112, 445, "TCP", "INBOUND", 340, "SMB2 Negotiate Protocol Request", "External Attacker", "File Server", "BLOCKED", 3, "Block Known Attacker IP", "Matched rule #3 & IDS Sensitive Port 445", "HIGH", "Unauthorized SMB Access", 1),
            ("PKT-1007", "192.168.1.50", "192.168.1.20", 52100, 3306, "TCP", "OUTBOUND", 420, "SELECT version();", "Admin PC", "Database Server", "ALLOWED", 11, "Allow Admin PC Internal Management", "Matched rule #11: Allow Admin PC Internal Management", "LOW", "None", 0),
            ("PKT-1008", "192.168.1.61", "192.168.1.10", 55020, 80, "TCP", "OUTBOUND", 640, "GET /courses/cns.pdf HTTP/1.1", "Student PC 2", "Public Web Server", "ALLOWED", 2, "Allow Internal LAN Web Access", "Matched rule #2: Allow Internal LAN Web Access", "LOW", "None", 0),
            ("PKT-1009", "198.51.100.99", "192.168.1.10", 41200, 80, "TCP", "INBOUND", 512, "GET /search?q=<script>alert(1)</script>", "External Host (198.51.100.99)", "Public Web Server", "BLOCKED", 9, "Block SQL Injection and XSS Payloads", "Blacklisted IP + XSS payload signature", "CRITICAL", "XSS / Blacklisted IP", 1),
            ("PKT-1010", "192.168.1.60", "8.8.8.8", 0, 0, "ICMP", "OUTBOUND", 64, "ICMP Echo Request seq=1", "Student PC 1", "Public DNS", "ALLOWED", 10, "Allow Internal Outbound ICMP Ping", "Matched rule #10: Allow Internal Outbound ICMP Ping", "LOW", "None", 0),
            ("PKT-1011", "192.168.1.60", "192.168.1.20", 59011, 3306, "TCP", "OUTBOUND", 180, "MySQL Connect Attempt", "Student PC 1", "Database Server", "BLOCKED", 12, "Default Deny All Unmatched Packets", "Unauthorized internal DB access blocked by default deny", "MEDIUM", "Sensitive Port Access", 1),
            ("PKT-1012", "185.220.101.45", "192.168.1.15", 37112, 25, "TCP", "INBOUND", 220, "EHLO scanner.bad", "External Host (185.220.101.45)", "Mail Server", "BLOCKED", 12, "Default Deny All Unmatched Packets", "Source IP is blacklisted", "HIGH", "Blacklisted IP", 1),
        ]
        cur.executemany(
            """
            INSERT INTO packets
            (packet_uid, src_ip, dst_ip, src_port, dst_port, protocol, direction, size, payload,
             src_device, dst_device, action, matched_rule_id, matched_rule_name, reason,
             risk_level, attack_type, is_suspicious)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_packets,
        )
        for p in sample_packets:
            cur.execute(
                """
                INSERT INTO logs
                (packet_uid, src_ip, src_port, dst_ip, dst_port, protocol, direction,
                 packet_size, decision, matched_rule, reason, risk_level, attack_type, payload_snippet)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (p[0], p[1], p[3], p[2], p[4], p[5], p[6], p[7], p[11], p[13], p[14], p[15], p[16], p[8][:120]),
            )

    if cur.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0:
        sample_alerts = [
            ("SQL Injection", "CRITICAL", "45.33.32.156", "192.168.1.20", 3306, "TCP", "SQL injection signature 'DROP TABLE' targeting Database Server (3306)", "PKT-1004", "ACTIVE"),
            ("SSH Brute Force", "HIGH", "45.33.32.156", "192.168.1.10", 22, "TCP", "External SSH brute-force attempt blocked on Public Web Server", "PKT-1005", "ACTIVE"),
            ("Unauthorized SMB Access", "HIGH", "45.33.32.156", "192.168.1.30", 445, "TCP", "External SMB probe on File Server port 445 blocked", "PKT-1006", "ACTIVE"),
            ("XSS / Blacklisted IP", "CRITICAL", "198.51.100.99", "192.168.1.10", 80, "TCP", "Blacklisted IP attempted XSS payload <script> on Web Server", "PKT-1009", "ACTIVE"),
        ]
        cur.executemany(
            """
            INSERT INTO alerts
            (alert_type, severity, source_ip, target_ip, target_port, protocol, description, packet_uid, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_alerts,
        )
