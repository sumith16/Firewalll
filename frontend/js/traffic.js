/**
 * Live Traffic Generator Controller.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("Live Traffic Generator");
  if (!user) return;

  let liveChart = null;

  async function refreshTrafficView() {
    try {
      const [statsRes, statusRes] = await Promise.all([
        SOC.api("/api/dashboard-stats"),
        SOC.api("/api/traffic/status"),
      ]);
      const sim = statusRes.data;
      const kpis = statsRes.data.kpis;
      const decisions = statsRes.data.recent_decisions || [];
      const timeline = statsRes.data.charts.timeline || [];

      const badge = document.getElementById("trafficStateBadge");
      if (sim.running && !sim.paused) {
        badge.textContent = `RUNNING • ${sim.mode.toUpperCase()}`;
        badge.className = sim.mode === "attack" ? "badge badge-blocked" : "badge badge-allowed";
      } else if (sim.paused) {
        badge.textContent = "PAUSED";
        badge.className = "badge badge-suspicious";
      } else {
        badge.textContent = "IDLE";
        badge.className = "badge badge-muted";
      }

      document.getElementById("trTotal").textContent = kpis.total_packets;
      document.getElementById("trAllowed").textContent = kpis.allowed_packets;
      document.getElementById("trBlocked").textContent = kpis.blocked_packets;
      document.getElementById("trAlerts").textContent = kpis.detected_attacks;

      document.getElementById("trafficStreamBody").innerHTML =
        decisions
          .map((d) => {
            const decCls = d.decision === "ALLOWED" ? "badge-allowed" : "badge-blocked";
            const riskCls = `badge-${d.risk_level.toLowerCase()}`;
            return `
            <tr>
              <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(d.packet_uid)}</td>
              <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(d.src_ip)}:${d.src_port} → ${SOC.escapeHtml(d.dst_ip)}:${d.dst_port}</td>
              <td><span class="badge badge-info">${SOC.escapeHtml(d.protocol)}</span></td>
              <td><span class="badge ${decCls}">${SOC.escapeHtml(d.decision)}</span></td>
              <td><span class="badge ${riskCls}">${SOC.escapeHtml(d.risk_level)}</span></td>
              <td style="font-size:12px;">${SOC.escapeHtml(d.matched_rule)}</td>
            </tr>`;
          })
          .join("") || `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">No packets processed yet.</td></tr>`;

      const chartEl = document.getElementById("trafficLiveChart");
      if (window.Chart && chartEl) {
        const labels = timeline.map((t) => t.label);
        const allowed = timeline.map((t) => t.allowed);
        const blocked = timeline.map((t) => t.blocked);
        if (!liveChart) {
          liveChart = new Chart(chartEl, {
            type: "line",
            data: {
              labels,
              datasets: [
                { label: "Allowed", data: allowed, borderColor: "#10b981", backgroundColor: "rgba(16,185,129,0.12)", fill: true, tension: 0.35 },
                { label: "Blocked", data: blocked, borderColor: "#ef4444", backgroundColor: "rgba(239,68,68,0.12)", fill: true, tension: 0.35 },
              ],
            },
            options: {
              responsive: true,
              maintainAspectRatio: false,
              animation: false,
              plugins: { legend: { labels: { color: "#94a3b8" } } },
              scales: {
                x: { ticks: { color: "#64748b" }, grid: { color: "rgba(30,47,77,0.35)" } },
                y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0 }, grid: { color: "rgba(30,47,77,0.35)" } },
              },
            },
          });
        } else {
          liveChart.data.labels = labels;
          liveChart.data.datasets[0].data = allowed;
          liveChart.data.datasets[1].data = blocked;
          liveChart.update("none");
        }
      }

      SOC.refreshGlobalStatus();
    } catch {
      // Ignore background poll error
    }
  }

  document.getElementById("startTrafficBtn").addEventListener("click", async () => {
    try {
      const profile = document.getElementById("trafficProfile").value;
      const mode = document.getElementById("trafficSpeed").value;
      const attack_enabled = document.getElementById("trafficAttackToggle").value === "true";
      await SOC.api("/api/traffic/start", {
        method: "POST",
        body: JSON.stringify({ profile, mode, attack_enabled }),
      });
      SOC.toast("Live traffic simulation started.", "success");
      refreshTrafficView();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  document.getElementById("stopTrafficBtn").addEventListener("click", async () => {
    try {
      await SOC.api("/api/traffic/stop", { method: "POST" });
      SOC.toast("Traffic simulation stopped.", "warning");
      refreshTrafficView();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  await refreshTrafficView();
  setInterval(refreshTrafficView, 1100);
});
