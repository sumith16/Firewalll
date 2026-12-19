"""
Report Generator for exporting security logs to CSV and executive security
summary reports to TXT or PDF.
"""

import csv
import io
from datetime import datetime
from typing import Dict, List, Tuple

from backend.logger import LogManager
from backend.utils import get_db_connection

try:
    import pymupdf as fitz  # PyMuPDF

    PYMUPDF_AVAILABLE = True
except Exception:
    fitz = None
    PYMUPDF_AVAILABLE = False


class ReportGenerator:
    """Exports logs and analytical security reports in CSV, TXT, and PDF formats."""

    @staticmethod
    def export_logs_csv(filters: Dict) -> str:
        """Export filtered security logs to CSV string."""
        logs = LogManager.get_logs(
            search=filters.get("search", ""),
            decision=filters.get("decision", ""),
            protocol=filters.get("protocol", ""),
            ip_filter=filters.get("ip", ""),
            port_filter=filters.get("port", ""),
            risk_level=filters.get("risk_level", ""),
            attack_type=filters.get("attack_type", ""),
            limit=1000,
        )
        output = io.StringIO()
        fieldnames = [
            "id",
            "packet_uid",
            "timestamp",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "direction",
            "packet_size",
            "decision",
            "matched_rule",
            "reason",
            "risk_level",
            "attack_type",
            "payload_snippet",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for row in logs:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
        return output.getvalue()

    @staticmethod
    def _build_report_lines() -> List[str]:
        """Build structured lines for security summary report."""
        stats = LogManager.get_dashboard_stats()
        kpis = stats["kpis"]
        protocols = stats["charts"]["protocols"]
        risks = stats["charts"]["risk_distribution"]
        top_blocked = stats["charts"]["top_blocked_ips"]
        alerts = LogManager.get_alerts(limit=15)

        conn = get_db_connection()
        try:
            rules = conn.execute(
                "SELECT priority, name, action, hit_count, enabled FROM firewall_rules ORDER BY priority ASC"
            ).fetchall()
        finally:
            conn.close()

        generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "==========================================================================",
            "   ADVANCED FIREWALL RULE SIMULATION & PACKET FILTERING SYSTEM (CNS)      ",
            "                        EXECUTIVE SECURITY REPORT                         ",
            "==========================================================================",
            f"Generated At       : {generated_at}",
            f"Firewall Status    : {kpis['firewall_status']}",
            f"Active Rules       : {kpis['active_rules']}",
            "",
            "1. TRAFFIC OVERVIEW",
            "--------------------------------------------------------------------------",
            f"  Total Packets Processed : {kpis['total_packets']}",
            f"  Allowed Packets         : {kpis['allowed_packets']}",
            f"  Blocked Packets         : {kpis['blocked_packets']}",
            f"  Suspicious Packets      : {kpis['suspicious_packets']}",
            f"  Detected Security Alerts: {kpis['detected_attacks']}",
            f"  Unique Blocked Sources  : {kpis['blocked_ips']}",
            "",
            "2. PROTOCOL & RISK DISTRIBUTION",
            "--------------------------------------------------------------------------",
            f"  TCP: {protocols['TCP']}   |   UDP: {protocols['UDP']}   |   ICMP: {protocols['ICMP']}",
            f"  Risk -> LOW: {risks['LOW']} | MEDIUM: {risks['MEDIUM']} | HIGH: {risks['HIGH']} | CRITICAL: {risks['CRITICAL']}",
            "",
            "3. TOP BLOCKED SOURCE IP ADDRESSES",
            "--------------------------------------------------------------------------",
        ]
        if top_blocked:
            for item in top_blocked:
                lines.append(f"  - {item['ip']:<18} : {item['count']} blocked packets")
        else:
            lines.append("  No blocked source IPs recorded.")

        lines.extend(
            [
                "",
                "4. FIREWALL RULE HIT SUMMARY",
                "--------------------------------------------------------------------------",
            ]
        )
        for r in rules:
            state = "ENABLED " if r["enabled"] else "DISABLED"
            lines.append(
                f"  #{r['priority']:<2} [{state}] [{r['action']:<5}] Hits: {r['hit_count']:<4} | {r['name']}"
            )

        lines.extend(
            [
                "",
                "5. RECENT HIGH/CRITICAL SECURITY ALERTS",
                "--------------------------------------------------------------------------",
            ]
        )
        if alerts:
            for a in alerts:
                lines.append(
                    f"  [{a['timestamp']}] [{a['severity']}] {a['alert_type']} | "
                    f"{a['source_ip']} -> {a['target_ip']}:{a['target_port']} | {a['description']}"
                )
        else:
            lines.append("  No active security alerts.")

        lines.append("==========================================================================")
        return lines

    @staticmethod
    def export_summary_text() -> str:
        """Generate plain-text security summary report."""
        return "\n".join(ReportGenerator._build_report_lines())

    @staticmethod
    def export_summary_pdf() -> Tuple[bytes, str]:
        """
        Generate a clean multi-page PDF security report using PyMuPDF if available,
        or a minimal standards-compliant raw PDF fallback.
        """
        lines = ReportGenerator._build_report_lines()

        if PYMUPDF_AVAILABLE:
            doc = fitz.open()
            page = doc.new_page(width=595, height=842)  # A4
            y = 48
            for line in lines:
                if y > 790:
                    page = doc.new_page(width=595, height=842)
                    y = 48
                is_header = line.startswith("===") or line[:2] in {"1.", "2.", "3.", "4.", "5."}
                fontsize = 9.5 if is_header else 8.2
                color = (0.05, 0.25, 0.45) if is_header else (0.12, 0.14, 0.18)
                page.insert_text((36, y), line[:102], fontsize=fontsize, fontname="cour", color=color)
                y += 13
            pdf_bytes = doc.tobytes()
            doc.close()
            return pdf_bytes, "application/pdf"

        # Pure-Python minimal valid PDF fallback (zero external dependencies)
        escaped = [
            ln[:95].replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            for ln in lines[:52]
        ]
        text_ops = ["BT", "/F1 9 Tf", "36 800 Td", "13 TL"]
        for ln in escaped:
            text_ops.append(f"({ln}) Tj T*")
        text_ops.append("ET")
        stream_data = "\n".join(text_ops).encode("latin-1", errors="replace")

        objects = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
            f"5 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii")
            + stream_data
            + b"\nendstream endobj\n",
        ]
        pdf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for obj in objects:
            offsets.append(len(pdf))
            pdf.extend(obj)
        xref_pos = len(pdf)
        pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        pdf.extend(
            f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(pdf), "application/pdf"
