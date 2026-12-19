/**
 * Packet Simulator Controller with 10 Preset Security Scenarios,
 * Rule Evaluation Trace, IDS Findings, and Optional Scapy Probe.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("TCP/IP Packet Simulator");
  if (!user) return;

  const PRESETS = [
    {
      label: "1. Normal HTTP to Web Server",
      data: { src_ip: "192.168.1.60", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 51420, dst_port: 80, size: 512, direction: "OUTBOUND", payload: "GET /index.html HTTP/1.1" },
    },
    {
      label: "2. HTTPS from Trusted Office",
      data: { src_ip: "203.0.113.10", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 49210, dst_port: 443, size: 1024, direction: "INBOUND", payload: "TLSv1.3 ClientHello Partner Sync" },
    },
    {
      label: "3. SSH Brute-Force (Attacker)",
      data: { src_ip: "45.33.32.156", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 39201, dst_port: 22, size: 148, direction: "INBOUND", payload: "SSH-2.0 auth user=admin password=toor" },
    },
    {
      label: "4. Port Scan Burst (5 Ports)",
      burst: [21, 22, 23, 80, 3306].map((p) => ({
        src_ip: "45.33.32.156", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 40000 + p, dst_port: p, size: 64, direction: "INBOUND", payload: `SYN Port Scan -> ${p}`,
      })),
    },
    {
      label: "5. SQL Injection to DB Server",
      data: { src_ip: "45.33.32.156", dst_ip: "192.168.1.20", protocol: "TCP", src_port: 44812, dst_port: 3306, size: 320, direction: "INBOUND", payload: "SELECT * FROM users WHERE id=1 OR 1=1; DROP TABLE students;" },
    },
    {
      label: "6. Ping Flood Burst (Attacker)",
      burst: Array.from({ length: 8 }, (_, idx) => ({
        src_ip: "45.33.32.156", dst_ip: "192.168.1.10", protocol: "ICMP", src_port: 0, dst_port: 0, size: 1024, direction: "INBOUND", payload: `ICMP Flood Echo seq=${idx + 1}`,
      })),
    },
    {
      label: "7. DNS Query to 8.8.8.8",
      data: { src_ip: "192.168.1.50", dst_ip: "8.8.8.8", protocol: "UDP", src_port: 53911, dst_port: 53, size: 96, direction: "OUTBOUND", payload: "DNS Standard Query A cns.lab.edu" },
    },
    {
      label: "8. Unauthorized DB Access",
      data: { src_ip: "192.168.1.60", dst_ip: "192.168.1.20", protocol: "TCP", src_port: 59011, dst_port: 3306, size: 180, direction: "OUTBOUND", payload: "MySQL Connect Attempt from Student PC" },
    },
    {
      label: "9. Student Accessing Blocked Site",
      data: { src_ip: "192.168.1.61", dst_ip: "198.51.100.66", protocol: "TCP", src_port: 54012, dst_port: 443, size: 300, direction: "OUTBOUND", payload: "GET /blocked-gaming-site HTTP/1.1" },
    },
    {
      label: "10. Attacker -> File Server (445)",
      data: { src_ip: "45.33.32.156", dst_ip: "192.168.1.30", protocol: "TCP", src_port: 50112, dst_port: 445, size: 340, direction: "INBOUND", payload: "SMB2 Negotiate Share Enumeration" },
    },
  ];

  function populateForm(d) {
    document.getElementById("pktSrcIp").value = d.src_ip;
    document.getElementById("pktDstIp").value = d.dst_ip;
    document.getElementById("pktProtocol").value = d.protocol;
    document.getElementById("pktDirection").value = d.direction;
    document.getElementById("pktSrcPort").value = d.src_port;
    document.getElementById("pktDstPort").value = d.dst_port;
    document.getElementById("pktSize").value = d.size;
    document.getElementById("pktPayload").value = d.payload;
  }

  async function sendPacket(payload) {
    const res = await SOC.api("/api/packet/check", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    renderResult(res.data);
    SOC.refreshGlobalStatus();
  }

  function renderResult(r) {
    const badge = document.getElementById("simResultBadge");
    badge.textContent = r.action;
    badge.className = `badge ${r.action === "ALLOWED" ? "badge-allowed" : "badge-blocked"}`;

    const riskCls = `badge-${r.risk_level.toLowerCase()}`;
    const alertHtml = r.alert
      ? `<div class="feed-item blocked" style="margin-top:12px;">
           <strong>Security Alert Generated (#${r.alert.id})</strong>:
           <span class="badge badge-${r.alert.severity.toLowerCase()}">${SOC.escapeHtml(r.alert.severity)}</span>
           <div style="margin-top:4px;color:var(--text-secondary);">${SOC.escapeHtml(r.alert.description)}</div>
         </div>`
      : "";

    const findingsHtml =
      r.findings && r.findings.length
        ? `<ul style="margin:6px 0 0 18px;color:var(--orange);font-size:12.5px;">${r.findings.map((f) => `<li>${SOC.escapeHtml(f)}</li>`).join("")}</ul>`
        : `<div style="font-size:12px;color:var(--green);margin-top:4px;">No IDS anomalies or malicious signatures detected.</div>`;

    const traceHtml = (r.trace || [])
      .map((t) => {
        const matched = t.status.startsWith("MATCHED");
        return `
          <tr>
            <td class="mono">#${t.priority}</td>
            <td>${SOC.escapeHtml(t.name)}</td>
            <td><span class="badge ${matched ? (r.action === "ALLOWED" ? "badge-allowed" : "badge-blocked") : "badge-muted"}">${SOC.escapeHtml(t.status)}</span></td>
          </tr>`;
      })
      .join("");

    document.getElementById("simResultContainer").innerHTML = `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;">
        <div class="feed-item ${r.action === "ALLOWED" ? "allowed" : "blocked"}">
          <div style="font-size:11px;color:var(--text-muted);">Firewall Decision</div>
          <div style="font-size:20px;font-weight:800;color:${r.action === "ALLOWED" ? "var(--green)" : "var(--red)"};">${SOC.escapeHtml(r.action)}</div>
        </div>
        <div class="feed-item">
          <div style="font-size:11px;color:var(--text-muted);">Risk Level &amp; Attack Classification</div>
          <div style="margin-top:4px;display:flex;gap:8px;align-items:center;">
            <span class="badge ${riskCls}">${SOC.escapeHtml(r.risk_level)}</span>
            <span style="font-weight:600;">${SOC.escapeHtml(r.attack_type)}</span>
          </div>
        </div>
      </div>

      <div class="feed-item" style="margin-bottom:12px;">
        <div><strong>Packet UID:</strong> <span class="mono">${SOC.escapeHtml(r.packet_uid)}</span></div>
        <div><strong>Route:</strong> <span class="mono">${SOC.escapeHtml(r.src_device)} (${SOC.escapeHtml(r.src_ip)}:${r.src_port}) → ${SOC.escapeHtml(r.dst_device)} (${SOC.escapeHtml(r.dst_ip)}:${r.dst_port}) [${SOC.escapeHtml(r.protocol)}, ${SOC.escapeHtml(r.direction)}]</span></div>
        <div><strong>Matched Rule:</strong> ${SOC.escapeHtml(r.matched_rule)} (Priority: ${r.matched_priority ?? "N/A"})</div>
        <div><strong>Reason:</strong> ${SOC.escapeHtml(r.reason)}</div>
      </div>

      <div class="feed-item">
        <strong>Intrusion Detection Findings</strong>
        ${findingsHtml}
      </div>

      ${alertHtml}

      <div style="margin-top:14px;">
        <div style="font-size:12px;font-weight:700;color:var(--text-secondary);margin-bottom:6px;">First-Match Rule Evaluation Trace</div>
        <div class="table-wrap" style="max-height:220px;overflow-y:auto;">
          <table>
            <thead><tr><th>Priority</th><th>Rule</th><th>Evaluation</th></tr></thead>
            <tbody>${traceHtml || `<tr><td colspan="3" style="color:var(--text-muted);">Bypass mode active.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  // Render preset buttons
  const presetsBox = document.getElementById("presetButtons");
  PRESETS.forEach((p) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-outline btn-sm";
    btn.style.justifyContent = "flex-start";
    btn.textContent = p.label;
    btn.addEventListener("click", async () => {
      try {
        if (p.burst) {
          populateForm(p.burst[p.burst.length - 1]);
          for (const pkt of p.burst) {
            await sendPacket(pkt);
          }
          SOC.toast(`Executed burst scenario: ${p.label}`, "warning");
        } else {
          populateForm(p.data);
          await sendPacket(p.data);
          SOC.toast(`Evaluated: ${p.label}`, "info");
        }
      } catch (err) {
        SOC.toast(err.message, "error");
      }
    });
    presetsBox.appendChild(btn);
  });

  document.getElementById("quickHostSelect").addEventListener("change", (e) => {
    if (e.target.value) document.getElementById("pktDstIp").value = e.target.value;
  });

  document.getElementById("packetForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await sendPacket({
        src_ip: document.getElementById("pktSrcIp").value.trim(),
        dst_ip: document.getElementById("pktDstIp").value.trim(),
        protocol: document.getElementById("pktProtocol").value,
        direction: document.getElementById("pktDirection").value,
        src_port: Number(document.getElementById("pktSrcPort").value || 0),
        dst_port: Number(document.getElementById("pktDstPort").value || 0),
        size: Number(document.getElementById("pktSize").value || 64),
        payload: document.getElementById("pktPayload").value,
      });
      SOC.toast("Packet inspected and logged.", "success");
    } catch (err) {
      SOC.toast(err.message, "error");
    }
  });

  document.getElementById("scapySampleBtn").addEventListener("click", async () => {
    try {
      const res = await SOC.api("/api/packet/scapy-sample");
      SOC.toast(res.data.message, res.data.scapy_available ? "success" : "info");
    } catch (err) {
      SOC.toast(err.message, "error");
    }
  });
});
