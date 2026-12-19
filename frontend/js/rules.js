/**
 * Firewall Rules Manager Controller.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("Firewall Rules Manager");
  if (!user) return;

  let rulesCache = [];
  const ruleModal = document.getElementById("ruleModal");
  const importModal = document.getElementById("importModal");

  async function loadRules() {
    const params = new URLSearchParams({
      search: document.getElementById("ruleSearch").value.trim(),
      action: document.getElementById("ruleActionFilter").value,
      protocol: document.getElementById("ruleProtoFilter").value,
      status: document.getElementById("ruleStatusFilter").value,
    });
    const res = await SOC.api(`/api/rules?${params.toString()}`);
    rulesCache = res.data || [];
    renderRules();
  }

  function renderRules() {
    document.getElementById("ruleCountBadge").textContent = `${rulesCache.length} Rules`;
    const tbody = document.getElementById("rulesTableBody");
    const isAdmin = SOC.isAdmin();

    tbody.innerHTML =
      rulesCache
        .map((r) => {
          const actionCls = r.action === "ALLOW" ? "badge-allow" : "badge-block";
          const statusCls = r.enabled ? "badge-allowed" : "badge-muted";
          const sched = r.start_time && r.end_time ? `${r.start_time}–${r.end_time}` : "Always";
          const disabledAttr = isAdmin ? "" : "disabled";
          return `
          <tr>
            <td class="mono" style="font-weight:700;">#${r.priority}</td>
            <td>
              <div style="font-weight:600;">${SOC.escapeHtml(r.name)}</div>
              <div style="font-size:11px;color:var(--text-muted);">${SOC.escapeHtml(r.description || "")}</div>
              ${r.payload_keywords ? `<div class="mono" style="font-size:10.5px;color:var(--orange);">Payload: ${SOC.escapeHtml(r.payload_keywords)}</div>` : ""}
            </td>
            <td><span class="badge ${actionCls}">${SOC.escapeHtml(r.action)}</span></td>
            <td class="mono">${SOC.escapeHtml(r.src_ip)}</td>
            <td class="mono">${SOC.escapeHtml(r.dst_ip)}</td>
            <td class="mono">${SOC.escapeHtml(r.protocol)} (${SOC.escapeHtml(r.src_port)} → ${SOC.escapeHtml(r.dst_port)})</td>
            <td><span class="badge badge-info">${SOC.escapeHtml(r.direction)}</span></td>
            <td class="mono" style="font-size:11.5px;">${SOC.escapeHtml(sched)}</td>
            <td class="mono" style="font-weight:700;">${r.hit_count}</td>
            <td><span class="badge ${statusCls}">${r.enabled ? "Enabled" : "Disabled"}</span></td>
            <td>
              <div style="display:flex;gap:4px;flex-wrap:nowrap;">
                <button class="btn btn-outline btn-sm" onclick="window.__ruleAction('up', ${r.id})" title="Move Up" ${disabledAttr}>↑</button>
                <button class="btn btn-outline btn-sm" onclick="window.__ruleAction('down', ${r.id})" title="Move Down" ${disabledAttr}>↓</button>
                <button class="btn btn-outline btn-sm" onclick="window.__ruleAction('toggle', ${r.id})" ${disabledAttr}>${r.enabled ? "Disable" : "Enable"}</button>
                <button class="btn btn-outline btn-sm" onclick="window.__ruleAction('edit', ${r.id})" ${disabledAttr}>Edit</button>
                <button class="btn btn-danger btn-sm" onclick="window.__ruleAction('delete', ${r.id})" ${disabledAttr}>Del</button>
              </div>
            </td>
          </tr>`;
        })
        .join("") || `<tr><td colspan="11" style="text-align:center;color:var(--text-muted);">No firewall rules match the current filters.</td></tr>`;
  }

  window.__ruleAction = async (type, id) => {
    const rule = rulesCache.find((x) => x.id === id);
    if (!rule) return;

    try {
      if (type === "up" || type === "down") {
        await SOC.api(`/api/rules/${id}`, { method: "PUT", body: JSON.stringify({ move: type }) });
        SOC.toast(`Rule priority moved ${type}.`, "success");
        await loadRules();
      } else if (type === "toggle") {
        await SOC.api(`/api/rules/${id}`, { method: "PUT", body: JSON.stringify({ enabled: rule.enabled ? 0 : 1 }) });
        SOC.toast(`Rule ${rule.enabled ? "disabled" : "enabled"}.`, "info");
        await loadRules();
      } else if (type === "edit") {
        openRuleModal(rule);
      } else if (type === "delete") {
        const ok = await SOC.confirmDialog("Delete Firewall Rule", `Delete rule "${rule.name}"? This cannot be undone.`);
        if (!ok) return;
        await SOC.api(`/api/rules/${id}`, { method: "DELETE" });
        SOC.toast("Firewall rule deleted.", "success");
        await loadRules();
      }
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  };

  function openRuleModal(rule = null) {
    document.getElementById("ruleModalTitle").textContent = rule ? "Edit Firewall Rule" : "Add Firewall Rule";
    document.getElementById("ruleId").value = rule ? rule.id : "";
    document.getElementById("ruleName").value = rule ? rule.name : "";
    document.getElementById("ruleDesc").value = rule ? rule.description || "" : "";
    document.getElementById("ruleAction").value = rule ? rule.action : "ALLOW";
    document.getElementById("ruleSrcIp").value = rule ? rule.src_ip : "ANY";
    document.getElementById("ruleDstIp").value = rule ? rule.dst_ip : "ANY";
    document.getElementById("ruleProtocol").value = rule ? rule.protocol : "TCP";
    document.getElementById("ruleDirection").value = rule ? rule.direction : "INBOUND";
    document.getElementById("ruleSrcPort").value = rule ? rule.src_port : "ANY";
    document.getElementById("ruleDstPort").value = rule ? rule.dst_port : "ANY";
    document.getElementById("rulePriority").value = rule ? rule.priority : rulesCache.length + 1;
    document.getElementById("ruleEnabled").value = rule ? String(rule.enabled) : "1";
    document.getElementById("ruleStartTime").value = rule && rule.start_time ? rule.start_time : "";
    document.getElementById("ruleEndTime").value = rule && rule.end_time ? rule.end_time : "";
    document.getElementById("rulePayloadKeywords").value = rule ? rule.payload_keywords || "" : "";
    ruleModal.classList.add("open");
  }

  document.getElementById("addRuleBtn").addEventListener("click", () => openRuleModal(null));
  document.getElementById("closeRuleModalBtn").addEventListener("click", () => ruleModal.classList.remove("open"));
  document.getElementById("cancelRuleModalBtn").addEventListener("click", () => ruleModal.classList.remove("open"));

  document.getElementById("ruleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("ruleId").value;
    const payload = {
      name: document.getElementById("ruleName").value.trim(),
      description: document.getElementById("ruleDesc").value.trim(),
      action: document.getElementById("ruleAction").value,
      src_ip: document.getElementById("ruleSrcIp").value.trim(),
      dst_ip: document.getElementById("ruleDstIp").value.trim(),
      protocol: document.getElementById("ruleProtocol").value,
      direction: document.getElementById("ruleDirection").value,
      src_port: document.getElementById("ruleSrcPort").value.trim(),
      dst_port: document.getElementById("ruleDstPort").value.trim(),
      priority: Number(document.getElementById("rulePriority").value),
      enabled: Number(document.getElementById("ruleEnabled").value),
      start_time: document.getElementById("ruleStartTime").value || null,
      end_time: document.getElementById("ruleEndTime").value || null,
      payload_keywords: document.getElementById("rulePayloadKeywords").value.trim(),
    };
    try {
      if (id) {
        await SOC.api(`/api/rules/${id}`, { method: "PUT", body: JSON.stringify(payload) });
        SOC.toast("Firewall rule updated.", "success");
      } else {
        await SOC.api("/api/rules", { method: "POST", body: JSON.stringify(payload) });
        SOC.toast("New firewall rule created.", "success");
      }
      ruleModal.classList.remove("open");
      await loadRules();
    } catch (err) {
      SOC.toast(err.message, "error");
    }
  });

  // Import modal
  document.getElementById("importRulesBtn").addEventListener("click", () => importModal.classList.add("open"));
  document.getElementById("closeImportModalBtn").addEventListener("click", () => importModal.classList.remove("open"));
  document.getElementById("cancelImportBtn").addEventListener("click", () => importModal.classList.remove("open"));

  document.getElementById("importFileInput").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.name.toLowerCase().endsWith(".csv")) document.getElementById("importFormat").value = "csv";
    else document.getElementById("importFormat").value = "json";
    const reader = new FileReader();
    reader.onload = () => {
      document.getElementById("importContent").value = reader.result;
    };
    reader.readAsText(file);
  });

  document.getElementById("confirmImportBtn").addEventListener("click", async () => {
    const fmt = document.getElementById("importFormat").value;
    const content = document.getElementById("importContent").value.trim();
    if (!content) {
      SOC.toast("Please upload or paste JSON/CSV rules.", "warning");
      return;
    }
    try {
      const res = await SOC.api("/api/rules/import", {
        method: "POST",
        body: JSON.stringify({ format: fmt, content }),
      });
      SOC.toast(res.message, "success");
      importModal.classList.remove("open");
      await loadRules();
    } catch (err) {
      SOC.toast(err.message, "error");
    }
  });

  ["ruleSearch", "ruleActionFilter", "ruleProtoFilter", "ruleStatusFilter"].forEach((id) => {
    document.getElementById(id).addEventListener("input", loadRules);
    document.getElementById(id).addEventListener("change", loadRules);
  });

  await loadRules();
});
