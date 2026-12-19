"""
Automated verification tests for Advanced Firewall Rule Simulation and Packet Filtering System.
Tests database init & recovery, authentication & RBAC, rule engine matching,
IDS thresholds & signatures, REST API endpoints, and report exports.
"""

import os
import sys
import tempfile
import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app import create_app
from backend.utils import init_database


@pytest.fixture()
def client():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        test_db = os.path.join(tmpdir, "test_firewall.db")
        app = create_app(db_path=test_db)
        app.config["TESTING"] = True
        with app.test_client() as test_client:
            yield test_client, test_db
        from backend.routes import traffic_generator
        traffic_generator.stop()


def login(client, username, password):
    return client.post("/api/login", json={"username": username, "password": password})


def test_corrupted_db_recovery():
    with tempfile.TemporaryDirectory() as tmpdir:
        corrupt_db = os.path.join(tmpdir, "corrupt.db")
        with open(corrupt_db, "wb") as f:
            f.write(b"NOT A VALID SQLITE FILE")
        init_database(db_path=corrupt_db)
        assert os.path.exists(corrupt_db)
        backups = [n for n in os.listdir(tmpdir) if "corrupted_" in n]
        assert len(backups) == 1


def test_auth_and_rbac(client):
    c, _ = client
    # Direct access works immediately without login page
    assert c.get("/").status_code == 200
    assert c.get("/api/rules").status_code == 200
    assert c.get("/api/dashboard-stats").status_code == 200

    # Invalid login rejected if API called directly
    bad = login(c, "admin", "wrongpass")
    assert bad.status_code == 401

    # Viewer session enforces read-only RBAC
    v = login(c, "viewer", "viewer123")
    assert v.status_code == 200
    assert c.get("/api/rules").status_code == 200
    assert c.post("/api/rules", json={"name": "X"}).status_code == 403
    assert c.delete("/api/logs").status_code == 403

    # Admin session has full access
    a = login(c, "admin", "admin123")
    assert a.status_code == 200
    assert c.get("/api/dashboard-stats").status_code == 200


def test_packet_filtering_and_ids(client):
    c, _ = client
    login(c, "admin", "admin123")

    # 1. Student PC -> Web Server HTTP 80 should be ALLOWED by Rule #2
    res1 = c.post(
        "/api/packet/check",
        json={
            "src_ip": "192.168.1.60",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "src_port": 51000,
            "dst_port": 80,
            "direction": "OUTBOUND",
            "size": 400,
            "payload": "GET / HTTP/1.1",
        },
    )
    assert res1.status_code == 200
    d1 = res1.get_json()["data"]
    assert d1["action"] == "ALLOWED"

    # 2. Attacker -> DB Server with SQL injection should be BLOCKED & generate CRITICAL alert
    res2 = c.post(
        "/api/packet/check",
        json={
            "src_ip": "45.33.32.156",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
            "src_port": 44000,
            "dst_port": 3306,
            "direction": "INBOUND",
            "size": 250,
            "payload": "SELECT * FROM users; DROP TABLE accounts;",
        },
    )
    d2 = res2.get_json()["data"]
    assert d2["action"] == "BLOCKED"
    assert d2["risk_level"] == "CRITICAL"
    assert d2["alert"] is not None

    # 3. Admin PC -> Public DNS UDP 53 should be ALLOWED
    res3 = c.post(
        "/api/packet/check",
        json={
            "src_ip": "192.168.1.50",
            "dst_ip": "8.8.8.8",
            "protocol": "UDP",
            "src_port": 55000,
            "dst_port": 53,
            "direction": "OUTBOUND",
            "size": 80,
            "payload": "DNS query",
        },
    )
    assert res3.get_json()["data"]["action"] == "ALLOWED"

    # 4. Port scan detection from external IP across 5 ports
    last_scan = None
    for port in [21, 22, 23, 80, 3389]:
        r = c.post(
            "/api/packet/check",
            json={
                "src_ip": "198.51.100.77",
                "dst_ip": "192.168.1.10",
                "protocol": "TCP",
                "src_port": 40000 + port,
                "dst_port": port,
                "direction": "INBOUND",
                "size": 64,
                "payload": "SYN scan",
            },
        )
        last_scan = r.get_json()["data"]
    assert last_scan["action"] == "BLOCKED"
    assert last_scan["risk_level"] == "CRITICAL"
    assert "Port Scan" in last_scan["attack_type"]


def test_rules_crud_and_exports(client):
    c, _ = client
    login(c, "admin", "admin123")

    created = c.post(
        "/api/rules",
        json={
            "name": "Allow Mail Relay",
            "description": "Test rule",
            "action": "ALLOW",
            "src_ip": "203.0.113.10",
            "dst_ip": "192.168.1.15",
            "protocol": "TCP",
            "src_port": "ANY",
            "dst_port": "25",
            "direction": "INBOUND",
            "priority": 1,
        },
    )
    assert created.status_code == 201
    rule_id = created.get_json()["data"]["id"]

    # Move down & toggle
    assert c.put(f"/api/rules/{rule_id}", json={"move": "down"}).status_code == 200
    assert c.put(f"/api/rules/{rule_id}", json={"enabled": 0}).status_code == 200
    assert c.delete(f"/api/rules/{rule_id}").status_code == 200

    # Exports
    assert c.get("/api/export/rules?format=json").status_code == 200
    assert c.get("/api/export/rules?format=csv").status_code == 200
    assert c.get("/api/export/logs?format=csv").status_code == 200
    assert c.get("/api/export/report?format=txt").status_code == 200
    pdf_resp = c.get("/api/export/report?format=pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF")


def test_topology_and_settings_endpoints(client):
    c, _ = client
    login(c, "admin", "admin123")

    assert c.get("/api/topology/devices").status_code == 200
    assert c.get("/api/topology/connections").status_code == 200
    assert c.get("/api/topology/statistics").status_code == 200
    assert c.get("/api/topology/alerts").status_code == 200
    assert c.post("/api/topology/start", json={"mode": "low"}).status_code == 200
    assert c.post("/api/topology/pause").status_code == 200
    assert c.get("/api/topology/live-packets").status_code == 200
    assert c.post("/api/topology/reset").status_code == 200

    # Settings & Blacklist
    assert c.get("/api/settings").status_code == 200
    assert c.put("/api/settings", json={"default_policy": "BLOCK", "firewall_enabled": "true"}).status_code == 200
    bl = c.post("/api/blacklist", json={"ip_address": "198.51.100.200", "reason": "Unit test"})
    assert bl.status_code == 201
    bl_id = bl.get_json()["data"]["id"]
    assert c.delete(f"/api/blacklist/{bl_id}").status_code == 200
