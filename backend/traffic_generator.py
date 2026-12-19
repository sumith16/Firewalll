"""
Threaded Live Traffic Generator supporting normal enterprise flows,
random TCP/UDP/ICMP packets, and simulated Attack Mode scenarios
(port scans, SSH brute-force, ICMP ping floods, SQL injection, SMB probes).
"""

import random
import threading
import time
from typing import Dict

from backend.firewall_engine import Packet
from backend.packet_processor import PacketProcessor
from backend.utils import get_db_connection

SPEED_INTERVALS = {
    "low": 1.8,
    "medium": 0.95,
    "high": 0.45,
    "attack": 0.35,
}


class TrafficGenerator:
    """Thread-safe background packet simulation engine."""

    def __init__(self, processor: PacketProcessor):
        self.processor = processor
        self._lock = threading.Lock()
        self._running = False
        self._paused = False
        self._mode = "medium"  # low, medium, high, attack
        self._profile = "mixed"  # mixed, normal, attack, random
        self._attack_enabled = True
        self._thread = None
        self._scan_port_cycle = [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080]
        self._scan_idx = 0

    def status(self) -> Dict:
        with self._lock:
            return {
                "running": self._running,
                "paused": self._paused,
                "mode": self._mode,
                "profile": self._profile,
                "attack_enabled": self._attack_enabled,
            }

    def start(self, mode: str = None, profile: str = None, attack_enabled: bool = None) -> Dict:
        with self._lock:
            if mode and mode.lower() in SPEED_INTERVALS:
                self._mode = mode.lower()
            if profile and profile.lower() in {"mixed", "normal", "attack", "random"}:
                self._profile = profile.lower()
            if attack_enabled is not None:
                self._attack_enabled = bool(attack_enabled)

            self._paused = False
            if not self._running:
                self._running = True
                self._thread = threading.Thread(target=self._run_loop, daemon=True)
                self._thread.start()
        return self.status()

    def pause(self) -> Dict:
        with self._lock:
            self._paused = True
        return self.status()

    def stop(self) -> Dict:
        thread_to_join = None
        with self._lock:
            self._running = False
            self._paused = False
            thread_to_join = self._thread
        if thread_to_join and thread_to_join.is_alive() and thread_to_join is not threading.current_thread():
            thread_to_join.join(timeout=1.5)
        return self.status()

    def reset(self) -> Dict:
        self.stop()
        self.processor.clear_live_packets()
        self.processor.ids.reset_state()
        return self.status()

    def update_config(self, mode: str = None, profile: str = None, attack_enabled: bool = None) -> Dict:
        with self._lock:
            if mode and mode.lower() in SPEED_INTERVALS:
                self._mode = mode.lower()
            if profile and profile.lower() in {"mixed", "normal", "attack", "random"}:
                self._profile = profile.lower()
            if attack_enabled is not None:
                self._attack_enabled = bool(attack_enabled)
        return self.status()

    def _run_loop(self) -> None:
        while True:
            with self._lock:
                if not self._running:
                    break
                paused = self._paused
                mode = self._mode
                profile = self._profile
                attack_enabled = self._attack_enabled

            if paused:
                time.sleep(0.25)
                continue

            try:
                pkt = self._generate_packet(mode, profile, attack_enabled)
                self.processor.process_packet(pkt, from_simulator=False)
            except Exception:
                # Never crash background simulation thread
                pass

            interval = SPEED_INTERVALS.get(mode, 0.95)
            time.sleep(interval)

    def _generate_packet(self, mode: str, profile: str, attack_enabled: bool) -> Packet:
        """Select a realistic enterprise normal, random, or attack packet."""
        # Decide whether to generate an attack packet
        if profile == "attack" or mode == "attack":
            attack_prob = 0.78 if attack_enabled else 0.0
        elif profile == "normal":
            attack_prob = 0.0
        elif profile == "random":
            return self._random_packet()
        else:
            attack_prob = 0.30 if attack_enabled else 0.0

        if random.random() < attack_prob:
            return self._attack_packet()
        return self._normal_packet()

    @staticmethod
    def _normal_packet() -> Packet:
        scenarios = [
            # 1. Student PC 1 -> Web Server (HTTP 80)
            ("192.168.1.60", "192.168.1.10", "TCP", random.randint(49152, 65000), 80, 480, "GET /portal/dashboard HTTP/1.1", "OUTBOUND"),
            # 2. Student PC 2 -> Web Server (HTTP 80)
            ("192.168.1.61", "192.168.1.10", "TCP", random.randint(49152, 65000), 80, 620, "GET /static/notes.pdf HTTP/1.1", "OUTBOUND"),
            # 3. Trusted Office -> Web Server (HTTPS 443)
            ("203.0.113.10", "192.168.1.10", "TCP", random.randint(40000, 60000), 443, 1280, "TLSv1.3 Encrypted Partner Sync", "INBOUND"),
            # 4. Admin PC -> Public DNS (UDP 53)
            ("192.168.1.50", "8.8.8.8", "UDP", random.randint(49152, 65000), 53, 88, "DNS Query A security.updates.org", "OUTBOUND"),
            # 5. Student PC 1 -> Public DNS (UDP 53)
            ("192.168.1.60", "8.8.8.8", "UDP", random.randint(49152, 65000), 53, 76, "DNS Query AAAA campus.edu", "OUTBOUND"),
            # 6. Admin PC -> Database Server (TCP 3306)
            ("192.168.1.50", "192.168.1.20", "TCP", random.randint(49152, 65000), 3306, 360, "SELECT count(*) FROM audit_summary;", "OUTBOUND"),
            # 7. Admin PC -> File Server (TCP 445)
            ("192.168.1.50", "192.168.1.30", "TCP", random.randint(49152, 65000), 445, 940, "SMB2 Read BackupManifest.json", "OUTBOUND"),
            # 8. Student PC 2 -> Internet ICMP Ping
            ("192.168.1.61", "8.8.8.8", "ICMP", 0, 0, 64, "ICMP Echo Request ttl=64", "OUTBOUND"),
        ]
        s = random.choice(scenarios)
        return Packet(
            src_ip=s[0],
            dst_ip=s[1],
            protocol=s[2],
            src_port=s[3],
            dst_port=s[4],
            size=s[5],
            payload=s[6],
            direction=s[7],
        )

    def _attack_packet(self) -> Packet:
        choice = random.choice(["port_scan", "ssh_brute", "sqli_db", "smb_probe", "icmp_flood", "xss_web"])
        if choice == "port_scan":
            port = self._scan_port_cycle[self._scan_idx % len(self._scan_port_cycle)]
            self._scan_idx += 1
            return Packet(
                src_ip="45.33.32.156",
                dst_ip=random.choice(["192.168.1.10", "192.168.1.20", "192.168.1.30"]),
                protocol="TCP",
                src_port=random.randint(35000, 60000),
                dst_port=port,
                size=64,
                payload=f"SYN Stealth Port Scan -> port {port}",
                direction="INBOUND",
            )
        if choice == "ssh_brute":
            return Packet(
                src_ip="45.33.32.156",
                dst_ip=random.choice(["192.168.1.10", "192.168.1.20"]),
                protocol="TCP",
                src_port=random.randint(35000, 60000),
                dst_port=22,
                size=148,
                payload="SSH auth attempt user=admin password=root123",
                direction="INBOUND",
            )
        if choice == "sqli_db":
            return Packet(
                src_ip="45.33.32.156",
                dst_ip="192.168.1.20",
                protocol="TCP",
                src_port=random.randint(35000, 60000),
                dst_port=3306,
                size=320,
                payload="SELECT * FROM users WHERE id=1 OR 1=1; DROP TABLE students;",
                direction="INBOUND",
            )
        if choice == "smb_probe":
            return Packet(
                src_ip="45.33.32.156",
                dst_ip="192.168.1.30",
                protocol="TCP",
                src_port=random.randint(35000, 60000),
                dst_port=445,
                size=280,
                payload="SMB EternalBlue / Unauthorized Share Enum",
                direction="INBOUND",
            )
        if choice == "icmp_flood":
            return Packet(
                src_ip=random.choice(["45.33.32.156", "192.168.1.60"]),
                dst_ip=random.choice(["192.168.1.10", "8.8.8.8"]),
                protocol="ICMP",
                src_port=0,
                dst_port=0,
                size=1024,
                payload="ICMP Flood Echo Burst",
                direction=None,
            )
        return Packet(
            src_ip="198.51.100.99",
            dst_ip="192.168.1.10",
            protocol="TCP",
            src_port=random.randint(35000, 60000),
            dst_port=80,
            size=410,
            payload="GET /login?user=<script>alert('xss')</script> HTTP/1.1",
            direction="INBOUND",
        )

    @staticmethod
    def _random_packet() -> Packet:
        src_pool = ["192.168.1.50", "192.168.1.60", "192.168.1.61", "203.0.113.10", "45.33.32.156"]
        dst_pool = ["192.168.1.10", "192.168.1.15", "192.168.1.20", "192.168.1.30", "8.8.8.8"]
        proto = random.choice(["TCP", "UDP", "ICMP"])
        port = 0 if proto == "ICMP" else random.choice([22, 25, 53, 80, 443, 445, 3306, 8080])
        return Packet(
            src_ip=random.choice(src_pool),
            dst_ip=random.choice(dst_pool),
            protocol=proto,
            src_port=0 if proto == "ICMP" else random.randint(40000, 65000),
            dst_port=port,
            size=random.randint(64, 1400),
            payload=f"Random {proto} simulation frame",
        )
