/**
 * Chart.js Dashboard Chart Factory & Live Updaters.
 * Renders the 5 required SOC dashboard charts:
 *  1. Pie chart: Allowed vs Blocked traffic
 *  2. Bar chart: TCP, UDP, and ICMP traffic
 *  3. Line chart: Packets processed over time
 *  4. Bar chart: Top blocked source IPs
 *  5. Donut chart: Risk-level distribution
 */

const SOCCharts = (() => {
  const instances = {};

  const commonLegend = {
    labels: {
      color: "#94a3b8",
      font: { family: "Segoe UI, sans-serif", size: 11.5 },
      boxWidth: 12,
    },
  };

  const commonAxes = {
    x: {
      ticks: { color: "#94a3b8", font: { size: 11 } },
      grid: { color: "rgba(30, 47, 77, 0.35)" },
    },
    y: {
      beginAtZero: true,
      ticks: { color: "#94a3b8", font: { size: 11 }, precision: 0 },
      grid: { color: "rgba(30, 47, 77, 0.35)" },
    },
  };

  function upsert(key, canvasId, configBuilder) {
    const el = document.getElementById(canvasId);
    if (!el || !window.Chart) return;
    if (!instances[key]) {
      instances[key] = new Chart(el, configBuilder());
    } else {
      const next = configBuilder();
      instances[key].data.labels = next.data.labels;
      instances[key].data.datasets.forEach((ds, idx) => {
        ds.data = next.data.datasets[idx].data;
      });
      instances[key].update("none");
    }
  }

  function updateAll(chartsData) {
    const ab = chartsData.allowed_vs_blocked || { allowed: 0, blocked: 0 };
    upsert("allowedBlocked", "chartAllowedBlocked", () => ({
      type: "pie",
      data: {
        labels: ["Allowed", "Blocked"],
        datasets: [
          {
            data: [ab.allowed, ab.blocked],
            backgroundColor: ["rgba(16, 185, 129, 0.85)", "rgba(239, 68, 68, 0.85)"],
            borderColor: ["#10b981", "#ef4444"],
            borderWidth: 1.5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "bottom", ...commonLegend } },
      },
    }));

    const protos = chartsData.protocols || { TCP: 0, UDP: 0, ICMP: 0 };
    upsert("protocols", "chartProtocols", () => ({
      type: "bar",
      data: {
        labels: ["TCP", "UDP", "ICMP"],
        datasets: [
          {
            label: "Packets",
            data: [protos.TCP || 0, protos.UDP || 0, protos.ICMP || 0],
            backgroundColor: [
              "rgba(59, 130, 246, 0.8)",
              "rgba(6, 182, 212, 0.8)",
              "rgba(245, 158, 11, 0.8)",
            ],
            borderColor: ["#3b82f6", "#06b6d4", "#f59e0b"],
            borderWidth: 1.5,
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: commonAxes,
      },
    }));

    const timeline = chartsData.timeline || [];
    upsert("timeline", "chartTimeline", () => ({
      type: "line",
      data: {
        labels: timeline.map((t) => t.label),
        datasets: [
          {
            label: "Total",
            data: timeline.map((t) => t.total),
            borderColor: "#06b6d4",
            backgroundColor: "rgba(6, 182, 212, 0.14)",
            fill: true,
            tension: 0.35,
          },
          {
            label: "Allowed",
            data: timeline.map((t) => t.allowed),
            borderColor: "#10b981",
            tension: 0.35,
          },
          {
            label: "Blocked",
            data: timeline.map((t) => t.blocked),
            borderColor: "#ef4444",
            tension: 0.35,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "top", ...commonLegend } },
        scales: commonAxes,
      },
    }));

    const topBlocked = chartsData.top_blocked_ips || [];
    upsert("topBlocked", "chartTopBlocked", () => ({
      type: "bar",
      data: {
        labels: topBlocked.length ? topBlocked.map((i) => i.ip) : ["None"],
        datasets: [
          {
            label: "Blocked Packets",
            data: topBlocked.length ? topBlocked.map((i) => i.count) : [0],
            backgroundColor: "rgba(239, 68, 68, 0.78)",
            borderColor: "#ef4444",
            borderWidth: 1.5,
            borderRadius: 6,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: commonAxes.y,
          y: { ticks: { color: "#94a3b8", font: { family: "Consolas, monospace", size: 11 } }, grid: { display: false } },
        },
      },
    }));

    const risk = chartsData.risk_distribution || { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    upsert("risk", "chartRisk", () => ({
      type: "doughnut",
      data: {
        labels: ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        datasets: [
          {
            data: [risk.LOW || 0, risk.MEDIUM || 0, risk.HIGH || 0, risk.CRITICAL || 0],
            backgroundColor: [
              "rgba(16, 185, 129, 0.85)",
              "rgba(59, 130, 246, 0.85)",
              "rgba(245, 158, 11, 0.85)",
              "rgba(239, 68, 68, 0.9)",
            ],
            borderColor: "#0c1322",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "62%",
        plugins: { legend: { position: "bottom", ...commonLegend } },
      },
    }));
  }

  return { updateAll };
})();
