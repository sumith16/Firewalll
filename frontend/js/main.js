/**
 * Shared SOC Frontend Utilities, Sidebar/Topbar Shell, API Client,
 * Toast Notifications, and Confirmation Dialogs.
 */

const SOC = (() => {
  let currentUser = null;

  const NAV_ITEMS = [
    { href: "/dashboard.html", label: "Dashboard", icon: "grid", section: "Monitoring" },
    { href: "/topology.html", label: "Network Topology", icon: "share", section: "Monitoring" },
    { href: "/traffic.html", label: "Live Traffic", icon: "activity", section: "Monitoring" },
    { href: "/rules.html", label: "Firewall Rules", icon: "shield", section: "Security Policy" },
    { href: "/simulator.html", label: "Packet Simulator", icon: "send", section: "Security Policy" },
    { href: "/logs.html", label: "Logs & Reports", icon: "file", section: "Forensics" },
    { href: "/settings.html", label: "Settings", icon: "settings", section: "System" },
  ];

  const ICONS = {
    grid: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>`,
    share: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><circle cx="19" cy="5" r="2.5"/><circle cx="5" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M14.2 10.2 17.2 7M9.8 10.2 6.8 7M9.8 13.8 6.8 17M14.2 13.8 17.2 17"/></svg>`,
    activity: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    send: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>`,
    file: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>`,
    settings: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1.02 1.44 1.09H21a2 2 0 1 1 0 4h-.09c-.65.07-1.18.49-1.51 1z"/></svg>`,
  };

  async function api(url, options = {}) {
    const cfg = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      credentials: "same-origin",
      ...options,
    };
    const resp = await fetch(url, cfg);
    const contentType = resp.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      return resp;
    }
    const payload = await resp.json();
    if (!resp.ok || payload.status === "error") {
      throw new Error(payload.message || `Request failed (${resp.status})`);
    }
    return payload;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function toast(message, type = "info") {
    let container = document.getElementById("toastContainer");
    if (!container) {
      container = document.createElement("div");
      container.id = "toastContainer";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3400);
  }

  function confirmDialog(title, message) {
    return new Promise((resolve) => {
      let modal = document.getElementById("socConfirmModal");
      if (!modal) {
        modal = document.createElement("div");
        modal.id = "socConfirmModal";
        modal.className = "modal-backdrop";
        modal.innerHTML = `
          <div class="modal-card" style="max-width:440px;">
            <div class="modal-header">
              <strong id="socConfirmTitle">Confirm Action</strong>
            </div>
            <div class="modal-body">
              <p id="socConfirmMsg" style="color:var(--text-secondary);"></p>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline" id="socConfirmCancel">Cancel</button>
              <button class="btn btn-danger" id="socConfirmOk">Confirm</button>
            </div>
          </div>`;
        document.body.appendChild(modal);
      }
      document.getElementById("socConfirmTitle").textContent = title;
      document.getElementById("socConfirmMsg").textContent = message;
      modal.classList.add("open");

      const cleanup = (val) => {
        modal.classList.remove("open");
        resolve(val);
      };
      document.getElementById("socConfirmCancel").onclick = () => cleanup(false);
      document.getElementById("socConfirmOk").onclick = () => cleanup(true);
    });
  }

  async function initShell(pageTitle) {
    try {
      const res = await api("/api/me");
      currentUser = res.data.user;
    } catch {
      currentUser = {
        id: 1,
        username: "admin",
        role: "admin",
        full_name: "SOC Administrator",
      };
    }

    const path = window.location.pathname;
    let lastSection = "";
    const navHtml = NAV_ITEMS.map((item) => {
      const sectionHtml =
        item.section !== lastSection
          ? `<div class="nav-section-label">${item.section}</div>`
          : "";
      lastSection = item.section;
      const active = path.endsWith(item.href) ? "active" : "";
      return `${sectionHtml}
        <a class="nav-link ${active}" href="${item.href}">
          ${ICONS[item.icon] || ""}
          <span>${item.label}</span>
        </a>`;
    }).join("");

    const sidebarEl = document.getElementById("sidebar");
    if (sidebarEl) {
      sidebarEl.innerHTML = `
        <div class="sidebar-brand">
          <div class="brand-shield">${ICONS.shield}</div>
          <div>
            <div class="brand-title">CyberShield FW</div>
            <div class="brand-sub">CNS SOC Console</div>
          </div>
        </div>
        <nav class="sidebar-nav">${navHtml}</nav>
        <div class="sidebar-footer">
          <div class="net-badge"><span class="status-dot"></span> Enterprise Lab</div>
          <div>192.168.1.0/24 • Offline Mode</div>
        </div>`;
    }

    const topbarEl = document.getElementById("topbar");
    if (topbarEl) {
      const initials = (currentUser.username || "U").slice(0, 2).toUpperCase();
      const roleClass = currentUser.role === "admin" ? "role-admin" : "role-viewer";
      topbarEl.innerHTML = `
        <div class="topbar-left">
          <h1 class="page-title">${escapeHtml(pageTitle)}</h1>
          <span id="globalFwPill" class="status-pill">
            <span class="status-dot"></span>
            <span id="globalFwLabel">Firewall: ACTIVE</span>
          </span>
          <span id="globalSimPill" class="status-pill" style="display:none;">
            <span class="status-dot" style="background:var(--cyan);box-shadow:0 0 8px var(--cyan);"></span>
            <span id="globalSimLabel">Simulation: IDLE</span>
          </span>
        </div>
        <div class="topbar-right">
          <div class="user-chip">
            <div class="user-avatar">${escapeHtml(initials)}</div>
            <div>
              <div style="font-size:12.5px;font-weight:600;line-height:1.1;">${escapeHtml(currentUser.full_name || currentUser.username)}</div>
              <div style="font-size:10.5px;color:var(--text-muted);">@${escapeHtml(currentUser.username)}</div>
            </div>
            <span class="role-badge ${roleClass}">${escapeHtml(currentUser.role)}</span>
          </div>
        </div>`;
    }

    if (currentUser.role !== "admin") {
      document.querySelectorAll("[data-admin-only]").forEach((el) => {
        if (el.tagName === "BUTTON" || el.tagName === "INPUT" || el.tagName === "SELECT") {
          el.disabled = true;
          el.title = "Administrator role required";
        } else {
          el.classList.add("viewer-locked");
        }
      });
    }

    refreshGlobalStatus();
    return currentUser;
  }

  async function refreshGlobalStatus() {
    try {
      const res = await api("/api/dashboard-stats");
      const fwStatus = res.data.kpis.firewall_status;
      const pill = document.getElementById("globalFwPill");
      const label = document.getElementById("globalFwLabel");
      if (pill && label) {
        label.textContent = `Firewall: ${fwStatus}`;
        pill.classList.toggle("inactive", fwStatus !== "ACTIVE");
      }
      const sim = res.data.simulation;
      const simPill = document.getElementById("globalSimPill");
      const simLabel = document.getElementById("globalSimLabel");
      if (simPill && simLabel && sim) {
        simPill.style.display = "inline-flex";
        const stateText = sim.running ? (sim.paused ? "PAUSED" : `LIVE (${sim.mode.toUpperCase()})`) : "IDLE";
        simLabel.textContent = `Traffic: ${stateText}`;
      }
    } catch {
      // Ignore background status poll errors
    }
  }

  function isAdmin() {
    return currentUser && currentUser.role === "admin";
  }

  return {
    api,
    toast,
    confirmDialog,
    initShell,
    refreshGlobalStatus,
    escapeHtml,
    isAdmin,
    getUser: () => currentUser,
  };
})();
