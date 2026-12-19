/**
 * Live SOC Dashboard Controller.
 * Automatically polls /api/dashboard-stats and updates KPIs, Chart.js graphs,
 * recent alerts, and recent firewall decisions.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("Security Operations Dashboard");
  if (!user) return;

  async function refreshDashboard() {
    try {
      const res = await SOC.api("/api/dashboard-stats");
      const { kpis, charts, recent_alerts, recent_decisions } = res.data;

      document.getElementById("kpiTotal").textContent = kpis.total_packets;
      document.getElementById("kpiAllowed").textContent = kpis.allowed_packets;
      document.getElementById("kpiBlocked").textContent = kpis.blocked_packets;
      document.getElementById("kpiSuspicious").textContent = kpis.suspicious_packets;
      document.getElementById("kpiRules").textContent = kpis.active_rules;
      document.getElementById("kpiAttacks").textContent = kpis.detected_attacks;
      document.getElementById("kpiBlockedIps").textContent = kpis.blocked_ips;

      const fwEl = document.getElementById("kpiFwStatus");
      const fwCard = document.getElementById("kpiFwStatusCard");
      fwEl.textContent = kpis.firewall_status;
      if (kpis.firewall_status === "ACTIVE") {
        fwEl.style.color = "var(--green)";
        fwCard.className = "kpi-card green";
      } else {
        fwEl.style.color = "var(--red)";
        fwCard.className = "kpi-card red";
      }

      SOCCharts.updateAll(charts);

      // Render Recent Alerts
      const alertsBody = document.getElementById("dashAlertsBody");
      alertsBody.innerHTML =
        (recent_alerts || [])
          .map(
            (a) => `
          <tr>
            <td class="mono" style="font-size:11.5px;color:var(--text-secondary);">${SOC.escapeHtml((a.timestamp || "").slice(11))}</td>
            <td><span class="badge badge-${a.severity.toLowerCase()}">${SOC.escapeHtml(a.severity)}</span></td>
            <td>
              <div style="font-weight:600;">${SOC.escapeHtml(a.alert_type)}</div>
              <div style="font-size:11px;color:var(--text-muted);">${SOC.escapeHtml(a.description)}</div>
            </td>
            <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(a.source_ip)} → ${SOC.escapeHtml(a.target_ip)}:${a.target_port}</td>
          </tr>`
          )
          .join("") || `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);">No security alerts recorded.</td></tr>`;

      // Render Recent Decisions
      const decBody = document.getElementById("dashDecisionsBody");
      decBody.innerHTML =
        (recent_decisions || [])
          .map((d) => {
            const cls = d.decision === "ALLOWED" ? "badge-allowed" : "badge-blocked";
            return `
            <tr>
              <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(d.packet_uid)}</td>
              <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(d.src_ip)}:${d.src_port} → ${SOC.escapeHtml(d.dst_ip)}:${d.dst_port}</td>
              <td><span class="badge badge-info">${SOC.escapeHtml(d.protocol)}</span></td>
              <td><span class="badge ${cls}">${SOC.escapeHtml(d.decision)}</span></td>
              <td style="font-size:12px;">${SOC.escapeHtml(d.matched_rule)}</td>
            </tr>`;
          })
          .join("") || `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No firewall decisions recorded.</td></tr>`;

      SOC.refreshGlobalStatus();
    } catch {
      // Silent retry next interval
    }
  }

  await refreshDashboard();
  setInterval(refreshDashboard, 2000);
});
