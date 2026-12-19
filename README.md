# Advanced Firewall Rule Simulation and Packet Filtering System

A full-stack, offline-ready Computer Network Security (CNS) web application built with **Python Flask**, **SQLite**, **HTML5/CSS3**, **Vanilla JavaScript**, **Chart.js**, and **HTML5 Canvas** to simulate enterprise packet filtering, intrusion detection, and real-time Security Operations Center (SOC) monitoring.

---

## 1. Objective

To design and implement an interactive, safe, offline enterprise firewall simulator that demonstrates:
- How a packet-filtering firewall inspects TCP/IP packet headers (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `direction`) and payloads.
- How ordered ACL rules are evaluated top-to-bottom using **first-match semantics** and a **default-deny** fallback policy.
- How an **Intrusion Detection System (IDS)** detects port scans, SSH brute-force attempts, ICMP ping floods, sensitive port access, blacklisted IPs, and SQL injection / XSS payloads.
- How SOC analysts monitor network zones (Untrusted Internet, DMZ, Firewall Gateway, Internal Trusted LAN), analyze logs, and export forensic reports.

---

## 2. Key Features

- **Role-Based Authentication (`admin` / `viewer`)**: Session-based authentication with salted PBKDF2-SHA256 password hashes stored in SQLite.
- **Interactive Network Topology Console (`topology.html`)**:
  - High-DPI HTML5 Canvas rendering 4 segmented network zones and 16 enterprise devices with custom vector icons.
  - Multi-hop animated packet flows with particle trails, firewall scanning aura, inspection popups, green `ALLOWED` pulses, red `BLOCKED` badges, and orange `SUSPICIOUS` alerts.
  - Floating device inspection card (hover/click) showing IP, MAC, zone, open ports, allowed/blocked counts, last alert, and last 5 packets.
  - Live Left/Right/Bottom SOC telemetry panels and throughput graph.
- **Live SOC Dashboard (`dashboard.html`)**: 8 real-time KPI cards + 5 Chart.js visualizations (Pie, Protocol Bar, Time-Series Line, Top Blocked IPs Bar, Risk-Level Donut).
- **Firewall Rules Manager (`rules.html`)**: Full CRUD, enable/disable toggle, priority reordering (`↑`/`↓`), search/filter, optional time-window scheduling, payload keyword inspection, hit counters, and JSON/CSV import & export.
- **Packet Simulator (`simulator.html`)**: Custom TCP/UDP/ICMP packet crafting, 10 one-click security test scenarios, first-match rule evaluation trace, IDS findings, and optional passive Scapy check.
- **Live Traffic Generator (`traffic.html`)**: Multi-threaded background simulation with Low, Medium, High, and Attack Mode intensities.
- **Logs & Forensic Reports (`logs.html`)**: Multi-criteria log search/filtering, alert acknowledgement, log clearing, CSV export, and executive PDF/TXT summary report generation.
- **System Settings (`settings.html`)**: Master Firewall ON/OFF switch, Default Policy (`BLOCK`/`ALLOW`), Logging toggle, IDS thresholds, and IP Blacklist/Whitelist management.

---

## 3. Technologies Used

- **Backend**: Python 3, Flask, Werkzeug Security (`PBKDF2-SHA256`), SQLite3 (WAL mode), PyMuPDF (optional PDF formatting with pure-Python PDF fallback), optional Scapy
- **Frontend**: HTML5, CSS3 (SOC dark theme), Vanilla JavaScript (ES6+), HTML5 Canvas, Chart.js v4 (bundled locally for 100% offline execution)

---

## 4. Installation & How to Run

### Prerequisites
- Python 3.9+ installed on your machine.

### Installation Steps
```bash
# 1. Navigate to the project root directory
cd firewall-project

# 2. (Optional) Create and activate a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
```

### Run the Application
```bash
python app.py
```
On first startup, the application automatically creates `database/firewall.db` from `database/schema.sql` and seeds users, default rules, settings, IP lists, and sample traffic.

Open your browser to: **http://127.0.0.1:5000**

---

## 5. Login Credentials

| Role | Username | Password | Permissions |
|---|---|---|---|
| **Administrator** | `admin` | `admin123` | Full access: manage rules, settings, blacklists/whitelists, clear logs, start/stop simulation |
| **Viewer** | `viewer` | `viewer123` | Read-only SOC access: view dashboard, topology, packet simulator, logs, and export reports |

---

## 6. Default Enterprise Network & Sample Firewall Rules

### Enterprise Network Zones & Devices
- **Internet / Untrusted Zone**: Internet Cloud, ISP Router (`198.51.100.1`), Trusted External Office (`203.0.113.10`), External Attacker (`45.33.32.156`), Public DNS (`8.8.8.8`)
- **Firewall Gateway**: Central Dual/Tri-Homed Firewall (`192.168.1.1`)
- **DMZ Zone**: Reverse Proxy (`192.168.1.18`), Public Web Server (`192.168.1.10`, TCP `80, 443`), Mail Server (`192.168.1.15`, TCP `25`)
- **Internal Trusted LAN (`192.168.1.0/24`)**: Core Switch (`192.168.1.254`), Database Server (`192.168.1.20`, TCP `3306`), File Server (`192.168.1.30`, TCP `445`), Admin PC (`192.168.1.50`), Student PC 1 (`192.168.1.60`), Student PC 2 (`192.168.1.61`), Network Printer (`192.168.1.70`)

### Default Ordered Firewall Rules
1. **Allow Trusted Office Web Access**: `203.0.113.10` → `192.168.1.10` TCP `80,443` (`INBOUND`) → `ALLOW`
2. **Allow Internal LAN Web Access**: `192.168.1.0/24` → `192.168.1.10` TCP `80` (`BOTH`) → `ALLOW`
3. **Block Known Attacker IP**: `45.33.32.156` → `192.168.1.0/24` ANY (`INBOUND`) → `BLOCK`
4. **Block External MySQL Database Access**: `EXTERNAL` → `192.168.1.20` TCP `3306` (`INBOUND`) → `BLOCK`
5. **Block External File Server SMB Access**: `EXTERNAL` → `192.168.1.30` TCP `445` (`INBOUND`) → `BLOCK`
6. **Block External SSH Access**: `EXTERNAL` → `192.168.1.0/24` TCP `22` (`INBOUND`) → `BLOCK`
7. **Allow Internal DNS Queries**: `192.168.1.0/24` → `8.8.8.8` UDP `53` (`OUTBOUND`) → `ALLOW`
8. **Block External ICMP Ping Flood**: `EXTERNAL` → `192.168.1.0/24` ICMP (`INBOUND`) → `BLOCK`
9. **Block SQL Injection and XSS Payloads**: Payload inspection (`DROP TABLE`, `SELECT * FROM`, `<script>`, `../`) → `BLOCK`
10. **Allow Internal Outbound ICMP Ping**: `192.168.1.0/24` → `EXTERNAL` ICMP (`OUTBOUND`) → `ALLOW` (protected by IDS ping-flood threshold)
11. **Allow Admin PC Internal Management**: `192.168.1.50` → `192.168.1.0/24` TCP (`BOTH`) → `ALLOW`
12. **Default Deny All Unmatched Packets**: `ANY` → `ANY` (`BOTH`) → `BLOCK`

---

## 7. Sample Test Cases & Attack Scenarios

| # | Test Case / Attack Scenario | Source → Destination | Protocol / Port | Expected Result |
|---|---|---|---|---|
| TC-1 | Normal HTTP request | `192.168.1.60` → `192.168.1.10` | TCP / 80 | **ALLOWED** (Rule #2), Risk: `LOW` |
| TC-2 | Trusted Office HTTPS | `203.0.113.10` → `192.168.1.10` | TCP / 443 | **ALLOWED** (Rule #1), Risk: `LOW` |
| TC-3 | SSH Brute-Force Attack | `45.33.32.156` → `192.168.1.10` | TCP / 22 | **BLOCKED** (Rule #3 + IDS SSH Alert), Risk: `HIGH` |
| TC-4 | Port Scan (5+ distinct ports) | `45.33.32.156` → `192.168.1.10` | TCP / 21,22,23,80,3306 | **BLOCKED** + `CRITICAL` Port Scan Alert |
| TC-5 | SQL Injection to Database | `45.33.32.156` → `192.168.1.20` | TCP / 3306 | **BLOCKED** + `CRITICAL` SQL Injection Alert |
| TC-6 | ICMP Ping Flood (8+ pings) | `45.33.32.156` or `192.168.1.60` → Target | ICMP | **BLOCKED** by IDS Ping-Flood Protection |
| TC-7 | Internal DNS Lookup | `192.168.1.50` → `8.8.8.8` | UDP / 53 | **ALLOWED** (Rule #7), Risk: `LOW` |
| TC-8 | Unauthorized Student DB Access | `192.168.1.60` → `192.168.1.20` | TCP / 3306 | **BLOCKED** (Default Deny), Risk: `MEDIUM` |
| TC-9 | External SMB File Server Probe | `45.33.32.156` → `192.168.1.30` | TCP / 445 | **BLOCKED** + `HIGH` Sensitive Port Alert |
| TC-10 | XSS Payload via Web Request | `198.51.100.99` → `192.168.1.10` | TCP / 80 | **BLOCKED** (Blacklist + `<script>`), Risk: `CRITICAL` |

---

## 8. Screenshots Instructions (For College Project Report)

1. Run `python app.py` and open `http://127.0.0.1:5000`.
2. **Login Screen**: Capture `login.html` showing the SOC login card and invalid-credential alert test.
3. **Dashboard**: Log in as `admin`, start traffic simulation in **Attack Mode** for 10 seconds, then capture `dashboard.html` showing populated KPIs and all 5 Chart.js graphs.
4. **Network Topology**: Open `topology.html`, click **Start Simulation**, click one of the **Demo Paths** (e.g., *Attacker → DB*) and click the **Database Server** node to capture animated packets, firewall scanning popup, and the floating device inspection card simultaneously.
5. **Firewall Rules**: Capture `rules.html` showing the ordered ACL table and the Add/Edit Rule modal.
6. **Packet Simulator**: Open `simulator.html`, run preset *5. SQL Injection to DB Server*, and capture the rule trace and generated `CRITICAL` alert.
7. **Logs & Reports**: Capture `logs.html` with filtered logs and downloaded PDF/CSV report proof.

---

## 9. Project Report Outline (CNS Viva & Documentation)

1. **Introduction**: Overview of perimeter network security, packet filtering, and Security Operations Centers (SOC) in enterprise networks.
2. **Problem Statement**: Traditional command-line firewalls (`iptables`/`ufw`) are difficult for students to visualize in real time when learning rule precedence, CIDR matching, DMZ segmentation, and intrusion detection.
3. **Objectives**: Build a modular, safe, offline simulator combining rule-based packet filtering, stateful anomaly/signature IDS, real-time animated network topology, and forensic reporting.
4. **Firewall Concepts**: Stateless vs. stateful packet filtering, ACL rule ordering (first-match wins), default-deny vs. default-allow policies, DMZ architecture, ingress/egress filtering, and IP blacklisting/whitelisting.
5. **TCP/IP Packet Structure**: Explanation of IPv4 header fields (`Source IP`, `Destination IP`, `Protocol`), Transport layer (`Source Port`, `Destination Port` for TCP/UDP, ICMP types), directionality (`INBOUND`/`OUTBOUND`), packet size, and application payload.
6. **System Architecture**: Three-tier architecture — HTML5/CSS3/Vanilla JS SOC Frontend ↔ Flask REST API & Session Auth Layer ↔ `FirewallEngine`, `IntrusionDetectionSystem`, `TrafficGenerator`, and SQLite3 Persistence.
7. **Frontend and Backend Explanation**:
   - *Backend Modules*: `firewall_engine.py` (`Packet`, `FirewallRule`, `FirewallEngine`), `rule_manager.py`, `intrusion_detection.py`, `packet_processor.py`, `traffic_generator.py`, `logger.py`, `report_generator.py`, `auth.py`, `routes.py`, `utils.py`.
   - *Frontend Modules*: Shared shell (`main.js`), Chart.js dashboard (`dashboard.js`, `charts.js`), HTML5 Canvas topology animator (`topology.js`), rule CRUD (`rules.js`), packet crafting (`simulator.js`), live generator (`traffic.js`), and log forensics (`logs.js`).
8. **Database Design**: Relational SQLite schema (`database/schema.sql`) comprising 8 tables (`users`, `firewall_rules`, `packets`, `logs`, `alerts`, `blacklisted_ips`, `whitelisted_ips`, `settings`) with WAL journaling and automatic corruption recovery.
9. **Rule-Matching Algorithm**: Top-to-bottom priority traversal checking enabled state, time window (`HH:MM`), direction, protocol, IP/CIDR/negated ranges, port/range/list specs, and optional payload keywords, falling back to configurable default policy.
10. **Intrusion Detection Logic**: Sliding time-window tracking per source IP for port scanning (distinct ports in 60s), ICMP ping floods (30s window), repeated connection attempts, sensitive port monitoring (`22, 3389, 3306, 445`), blacklist/whitelist enforcement, and regex/substring signature detection (`DROP TABLE`, `SELECT * FROM`, `<script>`, `../`).
11. **Topology Visualization**: High-DPI HTML5 Canvas coordinate architecture dividing Untrusted WAN, DMZ, Firewall Gateway, and Internal Trusted LAN; multi-hop path interpolation; firewall scanning ring; and interactive device telemetry cards.
12. **Screenshots**: Placeholder section for captured UI screenshots from Section 8 above.
13. **Test Cases**: Verification matrix (TC-1 through TC-10) plus automated `pytest` unit/integration suite (`tests/test_firewall_system.py`).
14. **Results**: Demonstration of accurate rule matching, hit-counter increments, real-time alert generation, Attack Mode topology visualization, and CSV/TXT/PDF report exports.
15. **Advantages**: Zero cloud/paid dependencies, 100% offline execution, safe simulation without real network attacks, intuitive SOC visual learning, and modular OOP Python code.
16. **Limitations**: Operates on simulated TCP/IP packet objects by default (real NIC capture via Scapy is optional and passive), and does not perform kernel-level OS packet dropping.
17. **Future Scope**: Stateful TCP handshake tracking (SYN/ACK/FIN state table), GeoIP threat map, multi-tenant user management, WebSocket push streaming, and real `nftables`/`iptables` rule export.
18. **Conclusion**: Successfully delivers an enterprise-grade educational CNS platform suitable for live demonstration and academic evaluation.
