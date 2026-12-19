-- ============================================================================
-- Advanced Firewall Rule Simulation and Packet Filtering System
-- SQLite Database Schema
-- ============================================================================

PRAGMA foreign_keys = ON;

-- 1. Users table (role-based access control: admin / viewer)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    full_name TEXT NOT NULL DEFAULT 'User',
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

-- 2. Firewall rules table (ordered by priority ascending)
CREATE TABLE IF NOT EXISTS firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'BLOCK')),
    src_ip TEXT NOT NULL DEFAULT 'ANY',
    dst_ip TEXT NOT NULL DEFAULT 'ANY',
    protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ICMP', 'ANY')),
    src_port TEXT NOT NULL DEFAULT 'ANY',
    dst_port TEXT NOT NULL DEFAULT 'ANY',
    direction TEXT NOT NULL CHECK (direction IN ('INBOUND', 'OUTBOUND', 'BOTH')),
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    start_time TEXT DEFAULT NULL,
    end_time TEXT DEFAULT NULL,
    payload_keywords TEXT DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

-- 3. Simulated & processed packets table
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_uid TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER DEFAULT 0,
    dst_port INTEGER DEFAULT 0,
    protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ICMP')),
    direction TEXT NOT NULL CHECK (direction IN ('INBOUND', 'OUTBOUND')),
    size INTEGER NOT NULL DEFAULT 64,
    payload TEXT DEFAULT '',
    src_device TEXT DEFAULT 'Unknown',
    dst_device TEXT DEFAULT 'Unknown',
    action TEXT NOT NULL CHECK (action IN ('ALLOWED', 'BLOCKED')),
    matched_rule_id INTEGER DEFAULT NULL,
    matched_rule_name TEXT NOT NULL DEFAULT 'Default Policy',
    reason TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    attack_type TEXT NOT NULL DEFAULT 'None',
    is_suspicious INTEGER NOT NULL DEFAULT 0 CHECK (is_suspicious IN (0, 1))
);

-- 4. Security event logs table
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_uid TEXT NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    src_ip TEXT NOT NULL,
    src_port INTEGER DEFAULT 0,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER DEFAULT 0,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    packet_size INTEGER NOT NULL DEFAULT 64,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOWED', 'BLOCKED')),
    matched_rule TEXT NOT NULL,
    reason TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    attack_type TEXT NOT NULL DEFAULT 'None',
    payload_snippet TEXT DEFAULT ''
);

-- 5. Intrusion detection & security alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    source_ip TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    target_port INTEGER DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    description TEXT NOT NULL,
    packet_uid TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ACKNOWLEDGED', 'RESOLVED'))
);

-- 6. Blacklisted IPs table
CREATE TABLE IF NOT EXISTS blacklisted_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT 'Malicious activity detected',
    added_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

-- 7. Whitelisted IPs table
CREATE TABLE IF NOT EXISTS whitelisted_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT 'Trusted host',
    added_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

-- 8. System settings key-value table
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    description TEXT DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

-- Helpful indexes for fast dashboard queries and filtering
CREATE INDEX IF NOT EXISTS idx_rules_priority ON firewall_rules(priority);
CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_action ON packets(action);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_decision ON logs(decision);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
