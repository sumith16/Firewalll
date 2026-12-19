/**
 * Security Logs, Alerts, and Report Export Controller.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("Security Logs & Forensic Reports");
  if (!user) return;

  function buildFilterParams() {
    return new URLSearchParams({
      search: document.getElementById("logSearch").value.trim(),
      decision: document.getElementById("logDecision").value,
      protocol: document.getElementById("logProtocol").value,
      risk_level: document.getElementById("logRisk").value,
      ip: document.getElementById("logIp").value.trim(),
      port: document.getElementById("logPort").value.trim(),
      attack_type: document.getElementById("logAttack").value.trim(),
    });
  }

  async function loadLogsAndAlerts() {
    const params = buildFilterParams();
    const [logsRes, alertsRes] = await Promise.all([
      SOC.api(`/api/logs?${params.toString()}`),
      SOC.api("/api/alerts?limit=50"),
    ]);

    const logs = logsRes.data || [];
    const alerts = alertsRes.data || [];

    document.getElementById("logCountBadge").textContent = `${logs.length} Events`;
    document.getElementById("logsTableBody").innerHTML =
      logs
        .map((l) => {
          const decCls = l.decision === "ALLOWED" ? "badge-allowed" : "badge-blocked";
          const riskCls = `badge-${l.risk_level.toLowerCase()}`;
          return `
          <tr>
            <td class="mono" style="font-size:11.5px;white-space:nowrap;">${SOC.escapeHtml(l.timestamp)}</td>
            <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(l.packet_uid)}</td>
            <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(l.src_ip)}:${l.src_port}</td>
            <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(l.dst_ip)}:${l.dst_port}</td>
            <td><span class="badge badge-info">${SOC.escapeHtml(l.protocol)}</span></td>
            <td>${SOC.escapeHtml(l.direction)}</td>
            <td class="mono">${l.packet_size} B</td>
            <td><span class="badge ${decCls}">${SOC.escapeHtml(l.decision)}</span></td>
            <td style="font-size:12px;">${SOC.escapeHtml(l.matched_rule)}</td>
            <td style="font-size:11.5px;color:var(--text-secondary);max-width:240px;">${SOC.escapeHtml(l.reason)}</td>
            <td><span class="badge ${riskCls}">${SOC.escapeHtml(l.risk_level)}</span></td>
            <td style="font-size:12px;">${SOC.escapeHtml(l.attack_type)}</td>
          </tr>`;
        })
        .join("") || `<tr><td colspan="12" style="text-align:center;color:var(--text-muted);">No log entries match your filters.</td></tr>`;

    document.getElementById("alertsCountBadge").textContent = `${alerts.length} Alerts`;
    const isAdmin = SOC.isAdmin();
    document.getElementById("alertsTableBody").innerHTML =
      alerts
        .map(
          (a) => `
        <tr>
          <td class="mono" style="font-size:11.5px;white-space:nowrap;">${SOC.escapeHtml(a.timestamp)}</td>
          <td><span class="badge badge-${a.severity.toLowerCase()}">${SOC.escapeHtml(a.severity)}</span></td>
          <td style="font-weight:600;">${SOC.escapeHtml(a.alert_type)}</td>
          <td class="mono">${SOC.escapeHtml(a.source_ip)}</td>
          <td class="mono">${SOC.escapeHtml(a.target_ip)}:${a.target_port} (${SOC.escapeHtml(a.protocol)})</td>
          <td style="font-size:12px;color:var(--text-secondary);">${SOC.escapeHtml(a.description)}</td>
          <td><span class="badge ${a.status === "ACTIVE" ? "badge-blocked" : "badge-allowed"}">${SOC.escapeHtml(a.status)}</span></td>
          <td>
            <button class="btn btn-outline btn-sm" onclick="window.__ackAlert(${a.id})" ${!isAdmin || a.status !== "ACTIVE" ? "disabled" : ""}>
              Acknowledge
            </button>
          </td>
        </tr>`
        )
        .join("") || `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);">No security alerts generated.</td></tr>`;
  }

  window.__ackAlert = async (id) => {
    try {
      await SOC.api(`/api/alerts/${id}/ack`, {
        method: "POST",
        body: JSON.stringify({ status: "ACKNOWLEDGED" }),
      });
      SOC.toast("Alert acknowledged.", "success");
      await loadLogsAndAlerts();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  };

  document.getElementById("exportCsvBtn").addEventListener("click", () => {
    const params = buildFilterParams();
    params.set("format", "csv");
    window.location.href = `/api/export/logs?${params.toString()}`;
  });

  document.getElementById("clearLogsBtn").addEventListener("click", async () => {
    const confirmed = await SOC.confirmDialog(
      "Clear All Security Logs",
      "This will delete all logged packets, traffic history, and security alerts. Firewall rules and settings remain intact."
    );
    if (!confirmed) return;
    try {
      await SOC.api("/api/logs", { method: "DELETE" });
      SOC.toast("All logs and alerts cleared.", "success");
      await loadLogsAndAlerts();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  ["logSearch", "logDecision", "logProtocol", "logRisk", "logIp", "logPort", "logAttack"].forEach((id) => {
    document.getElementById(id).addEventListener("input", loadLogsAndAlerts);
    document.getElementById(id).addEventListener("change", loadLogsAndAlerts);
  });

  await loadLogsAndAlerts();
  setInterval(loadLogsAndAlerts, 4000);
});
