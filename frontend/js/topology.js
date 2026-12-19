/**
 * Enterprise Network Topology Visualization & Animated Packet Flow Engine.
 * Renders zones, vector device icons, status rings, multi-hop packet animations,
 * firewall deep-inspection scanning popups, floating device inspection cards,
 * and live SOC side/bottom telemetry panels.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const user = await SOC.initShell("Enterprise Network Topology Console");
  if (!user) return;

  const canvas = document.getElementById("topologyCanvas");
  const ctx = canvas.getContext("2d");
  const tooltipEl = document.getElementById("deviceTooltip");

  // Visualization state
  let devices = [];
  let deviceMap = {};
  let connections = [];
  let animatedPackets = [];
  let ripples = [];
  let lastSeq = 0;
  let selectedDeviceId = null;
  let hoveredDeviceId = null;
  let showLabels = true;
  let showLines = true;
  let attackEnabled = true;
  let trafficFilter = "all";
  let attackModeActive = false;
  let firewallInspectingUntil = 0;
  let inspectionPopup = null;
  let throughputChart = null;
  let fwScanAngle = 0;

  // Logical coordinate system resized dynamically to devicePixelRatio
  let viewW = 900;
  let viewH = 670;

  function resizeCanvas() {
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    viewW = Math.max(640, rect.width);
    viewH = 670;
    canvas.width = Math.floor(viewW * dpr);
    canvas.height = Math.floor(viewH * dpr);
    canvas.style.width = `${viewW}px`;
    canvas.style.height = `${viewH}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  window.addEventListener("resize", resizeCanvas);
  resizeCanvas();

  // Compute node screen coordinates
  function getPos(dev) {
    return { x: dev.x * viewW, y: dev.y * viewH };
  }

  // Build multi-hop path from source device -> firewall -> destination device
  function buildPacketPath(pkt) {
    const srcId = pkt.src_device_id || "internet-cloud";
    const dstId = pkt.dst_device_id || "web-server";

    const getHopToFw = (id) => {
      if (["internet-cloud", "trusted-office", "attacker", "public-dns"].includes(id)) {
        return [id, "isp-router", "firewall-gw"];
      }
      if (id === "isp-router") return ["isp-router", "firewall-gw"];
      if (["web-server", "mail-server"].includes(id)) return [id, "reverse-proxy", "firewall-gw"];
      if (id === "reverse-proxy") return ["reverse-proxy", "firewall-gw"];
      if (["db-server", "file-server", "admin-pc", "student-pc-1", "student-pc-2", "printer"].includes(id)) {
        return [id, "core-switch", "firewall-gw"];
      }
      if (id === "core-switch") return ["core-switch", "firewall-gw"];
      return [id, "firewall-gw"];
    };

    const getHopFromFw = (id) => {
      if (["internet-cloud", "trusted-office", "attacker", "public-dns"].includes(id)) {
        return ["firewall-gw", "isp-router", id];
      }
      if (id === "isp-router") return ["firewall-gw", "isp-router"];
      if (["web-server", "mail-server"].includes(id)) return ["firewall-gw", "reverse-proxy", id];
      if (id === "reverse-proxy") return ["firewall-gw", "reverse-proxy"];
      if (["db-server", "file-server", "admin-pc", "student-pc-1", "student-pc-2", "printer"].includes(id)) {
        return ["firewall-gw", "core-switch", id];
      }
      if (id === "core-switch") return ["firewall-gw", "core-switch"];
      return ["firewall-gw", id];
    };

    const toFw = getHopToFw(srcId);
    const fromFw = getHopFromFw(dstId);
    const fwIndex = toFw.length - 1;
    const fullNodes = [...toFw, ...fromFw.slice(1)];
    return { nodes: fullNodes, fwIndex };
  }

  function enqueuePacketAnimation(pkt) {
    // Apply display filter
    const isBlocked = pkt.action === "BLOCKED";
    const isSuspicious = Boolean(pkt.is_suspicious);
    if (trafficFilter === "allowed" && isBlocked) return;
    if (trafficFilter === "blocked" && !isBlocked) return;
    if (trafficFilter === "suspicious" && !isSuspicious) return;

    const { nodes, fwIndex } = buildPacketPath(pkt);
    animatedPackets.push({
      pkt,
      nodes,
      fwIndex,
      segIndex: 0,
      segProgress: 0,
      phase: "to_fw", // to_fw -> inspecting -> after_fw -> done
      inspectTimer: 0,
      trail: [],
      alpha: 1,
      badgeTimer: 0,
    });
    if (animatedPackets.length > 35) {
      animatedPackets.shift();
    }
  }

  // -------------------------------------------------------------------------
  // Canvas Vector Drawing Helpers
  // -------------------------------------------------------------------------
  function drawGrid() {
    ctx.save();
    ctx.strokeStyle = "rgba(30, 47, 77, 0.35)";
    ctx.lineWidth = 1;
    const step = 32;
    for (let x = 0; x < viewW; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, viewH);
      ctx.stroke();
    }
    for (let y = 0; y < viewH; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(viewW, y);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawZones() {
    const zones = [
      {
        label: "INTERNET / UNTRUSTED ZONE",
        x: 16,
        y: 12,
        w: viewW - 32,
        h: viewH * 0.315,
        stroke: "rgba(239, 68, 68, 0.38)",
        fill: "rgba(239, 68, 68, 0.035)",
        labelColor: "#f87171",
      },
      {
        label: "DMZ ZONE (PUBLIC SERVERS)",
        x: 16,
        y: viewH * 0.365,
        w: viewW * 0.33,
        h: viewH * 0.38,
        stroke: "rgba(245, 158, 11, 0.38)",
        fill: "rgba(245, 158, 11, 0.035)",
        labelColor: "#fbbf24",
      },
      {
        label: "FIREWALL GATEWAY",
        x: viewW * 0.37,
        y: viewH * 0.365,
        w: viewW * 0.25,
        h: viewH * 0.23,
        stroke: "rgba(6, 182, 212, 0.55)",
        fill: "rgba(6, 182, 212, 0.05)",
        labelColor: "#22d3ee",
      },
      {
        label: "INTERNAL TRUSTED LAN (192.168.1.0/24)",
        x: viewW * 0.37,
        y: viewH * 0.62,
        w: viewW * 0.61,
        h: viewH * 0.345,
        stroke: "rgba(59, 130, 246, 0.42)",
        fill: "rgba(59, 130, 246, 0.035)",
        labelColor: "#60a5fa",
      },
    ];

    // Extend Internal Trusted LAN upper right box for Core Switch + Student PC 1
    ctx.save();
    zones.forEach((z) => {
      ctx.fillStyle = z.fill;
      ctx.strokeStyle = z.stroke;
      ctx.lineWidth = 1.4;
      ctx.setLineDash([6, 4]);
      roundRect(ctx, z.x, z.y, z.w, z.h, 12);
      ctx.fill();
      ctx.stroke();

      ctx.setLineDash([]);
      ctx.fillStyle = z.labelColor;
      ctx.font = "700 10.5px Segoe UI, sans-serif";
      ctx.fillText(z.label, z.x + 12, z.y + 18);
    });

    // Core switch enclave box connecting right upper
    ctx.strokeStyle = "rgba(59, 130, 246, 0.3)";
    ctx.setLineDash([4, 4]);
    roundRect(ctx, viewW * 0.64, viewH * 0.45, viewW * 0.34, viewH * 0.16, 10);
    ctx.stroke();
    ctx.restore();
  }

  function roundRect(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }

  function drawConnections() {
    if (!showLines) return;
    ctx.save();
    connections.forEach((conn) => {
      const a = deviceMap[conn.from];
      const b = deviceMap[conn.to];
      if (!a || !b) return;
      const p1 = getPos(a);
      const p2 = getPos(b);

      ctx.beginPath();
      ctx.moveTo(p1.x, p1.y);
      ctx.lineTo(p2.x, p2.y);
      if (conn.zone === "untrusted") ctx.strokeStyle = "rgba(239, 68, 68, 0.32)";
      else if (conn.zone === "dmz") ctx.strokeStyle = "rgba(245, 158, 11, 0.36)";
      else if (conn.zone === "firewall") ctx.strokeStyle = "rgba(6, 182, 212, 0.52)";
      else ctx.strokeStyle = "rgba(59, 130, 246, 0.38)";
      ctx.lineWidth = 2;
      ctx.stroke();

      if (showLabels && conn.label) {
        const mx = (p1.x + p2.x) / 2;
        const my = (p1.y + p2.y) / 2;
        ctx.fillStyle = "rgba(100, 116, 139, 0.85)";
        ctx.font = "600 9.5px Consolas, monospace";
        ctx.textAlign = "center";
        ctx.fillText(conn.label, mx, my - 4);
      }
    });
    ctx.restore();
  }

  function drawDeviceIcon(type, x, y, color) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = 1.8;

    if (type === "cloud") {
      ctx.beginPath();
      ctx.arc(x - 8, y + 2, 7, Math.PI * 0.5, Math.PI * 1.5);
      ctx.arc(x, y - 4, 9, Math.PI, 0);
      ctx.arc(x + 9, y + 2, 7, Math.PI * 1.5, Math.PI * 0.5);
      ctx.closePath();
      ctx.stroke();
    } else if (type === "router") {
      ctx.beginPath();
      ctx.arc(x, y, 12, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 7, y); ctx.lineTo(x + 7, y);
      ctx.moveTo(x, y - 7); ctx.lineTo(x, y + 7);
      ctx.stroke();
    } else if (type === "firewall") {
      // Shield icon
      ctx.beginPath();
      ctx.moveTo(x, y - 16);
      ctx.lineTo(x + 14, y - 9);
      ctx.lineTo(x + 12, y + 4);
      ctx.quadraticCurveTo(x, y + 16, x, y + 16);
      ctx.quadraticCurveTo(x, y + 16, x - 12, y + 4);
      ctx.lineTo(x - 14, y - 9);
      ctx.closePath();
      ctx.fillStyle = "rgba(6, 182, 212, 0.18)";
      ctx.fill();
      ctx.stroke();
      // Brick / lock line inside shield
      ctx.beginPath();
      ctx.moveTo(x - 6, y - 2); ctx.lineTo(x + 6, y - 2);
      ctx.moveTo(x, y - 8); ctx.lineTo(x, y + 6);
      ctx.stroke();
    } else if (type === "switch") {
      roundRect(ctx, x - 14, y - 8, 28, 16, 3);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 8, y - 2); ctx.lineTo(x + 8, y - 2);
      ctx.moveTo(x - 8, y + 3); ctx.lineTo(x + 8, y + 3);
      ctx.stroke();
    } else if (type === "database") {
      ctx.beginPath();
      ctx.ellipse(x, y - 8, 11, 4.5, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 11, y - 8);
      ctx.lineTo(x - 11, y + 7);
      ctx.ellipse(x, y + 7, 11, 4.5, 0, Math.PI, 0, true);
      ctx.lineTo(x + 11, y - 8);
      ctx.stroke();
    } else if (type === "server" || type === "proxy" || type === "dns") {
      roundRect(ctx, x - 11, y - 12, 22, 24, 3);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 7, y - 4); ctx.lineTo(x + 7, y - 4);
      ctx.moveTo(x - 7, y + 3); ctx.lineTo(x + 7, y + 3);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(x - 6, y - 8, 1.5, 0, Math.PI * 2);
      ctx.arc(x - 6, y + 8, 1.5, 0, Math.PI * 2);
      ctx.fill();
    } else if (type === "printer") {
      roundRect(ctx, x - 11, y - 4, 22, 11, 2);
      ctx.stroke();
      roundRect(ctx, x - 7, y - 11, 14, 7, 1);
      ctx.stroke();
      roundRect(ctx, x - 7, y + 4, 14, 6, 1);
      ctx.stroke();
    } else {
      // Desktop / Attacker PC
      roundRect(ctx, x - 12, y - 11, 24, 16, 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x, y + 5); ctx.lineTo(x, y + 10);
      ctx.moveTo(x - 7, y + 10); ctx.lineTo(x + 7, y + 10);
      ctx.stroke();
      if (type === "attacker") {
        ctx.beginPath();
        ctx.moveTo(x - 5, y - 6); ctx.lineTo(x + 5, y + 1);
        ctx.moveTo(x + 5, y - 6); ctx.lineTo(x - 5, y + 1);
        ctx.stroke();
      }
    }
    ctx.restore();
  }

  function drawDevices(nowMs) {
    const pulse = (Math.sin(nowMs / 240) + 1) / 2;

    devices.forEach((dev) => {
      const { x, y } = getPos(dev);
      const isFirewall = dev.id === "firewall-gw";
      const radius = isFirewall ? 28 : 21;
      const isSelected = dev.id === selectedDeviceId || dev.id === hoveredDeviceId;

      let borderColor = "#3b82f6";
      let statusColor = "#10b981";
      if (dev.zone_key === "dmz") borderColor = "#06b6d4";
      if (dev.status === "Suspicious" || dev.security_status === "Suspicious") {
        borderColor = "#f59e0b";
        statusColor = "#f59e0b";
      }
      if (dev.status === "Blocked" || dev.security_status === "Blocked" || dev.id === "attacker") {
        borderColor = "#ef4444";
        statusColor = "#ef4444";
      }
      if (dev.status === "Offline") {
        borderColor = "#64748b";
        statusColor = "#ef4444";
      }

      // Attack Mode highlight on attacker & targeted servers
      const highlightThreat =
        attackModeActive && ["attacker", "db-server", "web-server", "file-server"].includes(dev.id);

      ctx.save();

      // Firewall continuous scanning aura when inspecting a packet
      if (isFirewall) {
        if (nowMs < firewallInspectingUntil) {
          fwScanAngle += 0.14;
          ctx.beginPath();
          ctx.arc(x, y, radius + 11, fwScanAngle, fwScanAngle + Math.PI * 1.25);
          ctx.strokeStyle = "#22d3ee";
          ctx.lineWidth = 3;
          ctx.stroke();
        }
        ctx.shadowColor = "rgba(6, 182, 212, 0.55)";
        ctx.shadowBlur = 18;
      } else if (highlightThreat || isSelected) {
        ctx.shadowColor = borderColor;
        ctx.shadowBlur = 14 + pulse * 8;
      }

      // Node circle
      ctx.beginPath();
      ctx.arc(x, y, radius, 0, Math.PI * 2);
      ctx.fillStyle = isFirewall ? "#0d2236" : "#111b2e";
      ctx.fill();
      ctx.lineWidth = isSelected ? 3 : 2;
      ctx.strokeStyle = isSelected ? "#22d3ee" : borderColor;
      ctx.stroke();
      ctx.restore();

      // Icon inside node
      drawDeviceIcon(dev.type, x, y, isFirewall ? "#22d3ee" : borderColor);

      // Status dot indicator
      ctx.save();
      ctx.beginPath();
      ctx.arc(x + radius * 0.72, y - radius * 0.72, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = statusColor;
      ctx.fill();
      ctx.strokeStyle = "#060a13";
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.restore();

      // Labels
      ctx.save();
      ctx.textAlign = "center";
      ctx.fillStyle = "#f1f5f9";
      ctx.font = isFirewall ? "700 12px Segoe UI, sans-serif" : "600 11px Segoe UI, sans-serif";
      ctx.fillText(dev.name, x, y + radius + 14);
      ctx.fillStyle = "#94a3b8";
      ctx.font = "500 10px Consolas, monospace";
      ctx.fillText(dev.ip, x, y + radius + 26);
      ctx.restore();
    });
  }

  function updateAndDrawPackets(nowMs) {
    const fwDev = deviceMap["firewall-gw"];
    const fwPos = fwDev ? getPos(fwDev) : { x: viewW / 2, y: viewH / 2 };

    for (let i = animatedPackets.length - 1; i >= 0; i--) {
      const anim = animatedPackets[i];
      const { pkt, nodes, fwIndex } = anim;

      let pos = { x: fwPos.x, y: fwPos.y };

      if (anim.phase === "to_fw") {
        const a = deviceMap[nodes[anim.segIndex]];
        const b = deviceMap[nodes[anim.segIndex + 1]];
        if (!a || !b) {
          animatedPackets.splice(i, 1);
          continue;
        }
        const p1 = getPos(a);
        const p2 = getPos(b);
        anim.segProgress += 0.032;
        pos = {
          x: p1.x + (p2.x - p1.x) * Math.min(1, anim.segProgress),
          y: p1.y + (p2.y - p1.y) * Math.min(1, anim.segProgress),
        };
        if (anim.segProgress >= 1) {
          anim.segIndex += 1;
          anim.segProgress = 0;
          if (anim.segIndex >= fwIndex) {
            anim.phase = "inspecting";
            anim.inspectTimer = 24;
            firewallInspectingUntil = nowMs + 550;
            inspectionPopup = {
              pkt,
              until: nowMs + 850,
            };
          }
        }
      } else if (anim.phase === "inspecting") {
        pos = { x: fwPos.x, y: fwPos.y };
        anim.inspectTimer -= 1;
        if (anim.inspectTimer <= 0) {
          if (pkt.action === "BLOCKED") {
            anim.phase = "blocked_badge";
            anim.badgeTimer = 42;
            ripples.push({ x: fwPos.x, y: fwPos.y, r: 24, maxR: 62, color: "#ef4444", alpha: 0.9 });
          } else {
            anim.phase = "after_fw";
            anim.segIndex = fwIndex;
            anim.segProgress = 0;
          }
        }
      } else if (anim.phase === "after_fw") {
        if (anim.segIndex >= nodes.length - 1) {
          const dstDev = deviceMap[nodes[nodes.length - 1]];
          if (dstDev) {
            const dp = getPos(dstDev);
            ripples.push({
              x: dp.x,
              y: dp.y,
              r: 18,
              maxR: 46,
              color: pkt.is_suspicious ? "#f59e0b" : "#10b981",
              alpha: 0.85,
            });
          }
          animatedPackets.splice(i, 1);
          continue;
        }
        const a = deviceMap[nodes[anim.segIndex]];
        const b = deviceMap[nodes[anim.segIndex + 1]];
        if (!a || !b) {
          animatedPackets.splice(i, 1);
          continue;
        }
        const p1 = getPos(a);
        const p2 = getPos(b);
        anim.segProgress += 0.036;
        pos = {
          x: p1.x + (p2.x - p1.x) * Math.min(1, anim.segProgress),
          y: p1.y + (p2.y - p1.y) * Math.min(1, anim.segProgress),
        };
        if (anim.segProgress >= 1) {
          anim.segIndex += 1;
          anim.segProgress = 0;
        }
      } else if (anim.phase === "blocked_badge") {
        pos = { x: fwPos.x, y: fwPos.y - 26 };
        anim.badgeTimer -= 1;
        anim.alpha = Math.max(0, anim.badgeTimer / 42);
        if (anim.badgeTimer <= 0) {
          animatedPackets.splice(i, 1);
          continue;
        }
      }

      // Packet color semantics
      let color = "#3b82f6";
      let statusLabel = "INSPECTING";
      if (anim.phase === "after_fw") {
        color = pkt.is_suspicious ? "#f59e0b" : "#10b981";
        statusLabel = pkt.is_suspicious ? "SUSPICIOUS" : "ALLOWED";
      } else if (anim.phase === "blocked_badge") {
        color = "#ef4444";
        statusLabel = "BLOCKED";
      } else if (pkt.is_suspicious) {
        color = "#f59e0b";
      }

      // Trail
      if (anim.phase !== "blocked_badge") {
        anim.trail.push({ x: pos.x, y: pos.y });
        if (anim.trail.length > 10) anim.trail.shift();
        for (let t = 0; t < anim.trail.length; t++) {
          const tp = anim.trail[t];
          ctx.beginPath();
          ctx.arc(tp.x, tp.y, 2 + (t / anim.trail.length) * 3, 0, Math.PI * 2);
          ctx.fillStyle = hexAlpha(color, (t + 1) / (anim.trail.length * 2.2));
          ctx.fill();
        }
      }

      // Glowing packet orb
      ctx.save();
      ctx.globalAlpha = anim.alpha;
      ctx.shadowColor = color;
      ctx.shadowBlur = 12;
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, 6, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 1.2;
      ctx.stroke();

      // Blocked badge or packet label
      if (anim.phase === "blocked_badge") {
        ctx.fillStyle = "rgba(239, 68, 68, 0.95)";
        roundRect(ctx, pos.x - 42, pos.y - 26, 84, 20, 5);
        ctx.fill();
        ctx.fillStyle = "#ffffff";
        ctx.font = "700 10.5px Consolas, monospace";
        ctx.textAlign = "center";
        ctx.fillText("BLOCKED", pos.x, pos.y - 12);
      } else if (showLabels) {
        const portTxt = pkt.dst_port ? `:${pkt.dst_port}` : "";
        const txt = `${pkt.src_ip}→${pkt.dst_ip}${portTxt} [${pkt.protocol}] ${statusLabel}`;
        ctx.font = "600 9.8px Consolas, monospace";
        const tw = ctx.measureText(txt).width + 12;
        ctx.fillStyle = "rgba(6, 10, 19, 0.88)";
        ctx.strokeStyle = color;
        ctx.lineWidth = 1;
        roundRect(ctx, pos.x - tw / 2, pos.y - 24, tw, 17, 4);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#f1f5f9";
        ctx.textAlign = "center";
        ctx.fillText(txt, pos.x, pos.y - 12);
      }
      ctx.restore();
    }

    // Draw expanding ripples
    for (let i = ripples.length - 1; i >= 0; i--) {
      const rp = ripples[i];
      rp.r += 1.6;
      rp.alpha -= 0.028;
      if (rp.alpha <= 0 || rp.r >= rp.maxR) {
        ripples.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
      ctx.strokeStyle = hexAlpha(rp.color, rp.alpha);
      ctx.lineWidth = 2.2;
      ctx.stroke();
      ctx.restore();
    }

    // Firewall deep-inspection popup card
    if (inspectionPopup && nowMs < inspectionPopup.until) {
      const p = inspectionPopup.pkt;
      const boxW = 228;
      const boxH = 66;
      const bx = fwPos.x - boxW / 2;
      const by = fwPos.y - 98;
      ctx.save();
      ctx.fillStyle = "rgba(12, 19, 34, 0.95)";
      ctx.strokeStyle = p.action === "BLOCKED" ? "#ef4444" : "#22d3ee";
      ctx.lineWidth = 1.4;
      roundRect(ctx, bx, by, boxW, boxH, 8);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#22d3ee";
      ctx.font = "700 10px Segoe UI, sans-serif";
      ctx.fillText("FIREWALL RULE INSPECTION", bx + 10, by + 15);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "500 10px Consolas, monospace";
      ctx.fillText(`${p.src_ip}:${p.src_port} -> ${p.dst_ip}:${p.dst_port}`, bx + 10, by + 31);
      ctx.fillStyle = p.action === "BLOCKED" ? "#f87171" : "#34d399";
      ctx.fillText(`${p.action} | ${(p.matched_rule || "").slice(0, 26)}`, bx + 10, by + 47);
      ctx.restore();
    }
  }

  function hexAlpha(hex, alpha) {
    const r = parseInt(hex.slice(1, 3), 16);
    const g = parseInt(hex.slice(3, 5), 16);
    const b = parseInt(hex.slice(5, 7), 16);
    return `rgba(${r}, ${g}, ${b}, ${Math.max(0, Math.min(1, alpha))})`;
  }

  function renderFrame(nowMs) {
    ctx.clearRect(0, 0, viewW, viewH);
    drawGrid();
    drawZones();
    drawConnections();
    drawDevices(nowMs);
    updateAndDrawPackets(nowMs);
    requestAnimationFrame(renderFrame);
  }
  requestAnimationFrame(renderFrame);

  // -------------------------------------------------------------------------
  // Interactive Hover & Click Floating Device Card
  // -------------------------------------------------------------------------
  function findDeviceAt(mx, my) {
    for (const dev of devices) {
      const p = getPos(dev);
      const r = dev.id === "firewall-gw" ? 30 : 23;
      if (Math.hypot(mx - p.x, my - p.y) <= r) {
        return dev;
      }
    }
    return null;
  }

  function showDeviceTooltip(dev) {
    if (!dev) {
      tooltipEl.style.display = "none";
      return;
    }
    const p = getPos(dev);
    let left = p.x + 28;
    let top = p.y - 40;
    if (left + 315 > viewW) left = p.x - 325;
    if (left < 10) left = 10;
    if (top + 280 > viewH) top = viewH - 290;
    if (top < 10) top = 10;

    const secClass =
      dev.security_status === "Blocked"
        ? "badge-blocked"
        : dev.security_status === "Suspicious"
        ? "badge-suspicious"
        : "badge-safe";

    const lastPktsHtml =
      dev.last_5_packets && dev.last_5_packets.length
        ? dev.last_5_packets
            .map(
              (lp) =>
                `<div class="mono" style="font-size:10.5px;display:flex;justify-content:space-between;padding:2px 0;border-bottom:1px solid rgba(30,47,77,0.4);">
                  <span>${SOC.escapeHtml(lp.src_ip)}→${SOC.escapeHtml(lp.dst_ip)} (${SOC.escapeHtml(lp.protocol)}:${lp.dst_port})</span>
                  <span style="color:${lp.action === "ALLOWED" ? "var(--green)" : "var(--red)"};font-weight:700;">${SOC.escapeHtml(lp.action)}</span>
                </div>`
            )
            .join("")
        : `<div style="font-size:11px;color:var(--text-muted);">No packets recorded yet.</div>`;

    tooltipEl.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <div>
          <div style="font-weight:700;font-size:14px;">${SOC.escapeHtml(dev.name)}</div>
          <div class="mono" style="font-size:11.5px;color:var(--cyan);">${SOC.escapeHtml(dev.display_ip || dev.ip)}</div>
        </div>
        <span class="badge ${secClass}">${SOC.escapeHtml(dev.security_status)}</span>
      </div>
      <div style="font-size:11.5px;color:var(--text-secondary);display:grid;grid-template-columns:1fr 1fr;gap:4px 8px;margin-bottom:8px;">
        <div><strong>Zone:</strong> ${SOC.escapeHtml(dev.zone)}</div>
        <div><strong>Status:</strong> ${SOC.escapeHtml(dev.status)}</div>
        <div><strong>MAC:</strong> <span class="mono">${SOC.escapeHtml(dev.mac)}</span></div>
        <div><strong>Ports:</strong> ${SOC.escapeHtml(dev.ports)}</div>
        <div><strong>Allowed:</strong> <span style="color:var(--green);font-weight:700;">${dev.allowed_connections}</span></div>
        <div><strong>Blocked:</strong> <span style="color:var(--red);font-weight:700;">${dev.blocked_connections}</span></div>
      </div>
      <div style="font-size:11px;margin-bottom:8px;padding:6px 8px;background:var(--bg-surface);border-radius:6px;border:1px solid var(--border);">
        <strong>Last Alert:</strong> <span style="color:var(--orange);">${SOC.escapeHtml(dev.last_alert || "None")}</span>
      </div>
      <div style="font-size:11px;font-weight:700;color:var(--text-muted);margin-bottom:4px;">Last 5 Packets</div>
      ${lastPktsHtml}
    `;
    tooltipEl.style.left = `${left}px`;
    tooltipEl.style.top = `${top}px`;
    tooltipEl.style.display = "block";
  }

  canvas.addEventListener("mousemove", (e) => {
    const rect = canvas.getBoundingClientRect();
    const dev = findDeviceAt(e.clientX - rect.left, e.clientY - rect.top);
    hoveredDeviceId = dev ? dev.id : null;
    canvas.style.cursor = dev ? "pointer" : "default";
    if (!selectedDeviceId) {
      showDeviceTooltip(dev);
    }
  });

  canvas.addEventListener("click", (e) => {
    const rect = canvas.getBoundingClientRect();
    const dev = findDeviceAt(e.clientX - rect.left, e.clientY - rect.top);
    if (dev) {
      selectedDeviceId = selectedDeviceId === dev.id ? null : dev.id;
      showDeviceTooltip(selectedDeviceId ? dev : null);
    } else {
      selectedDeviceId = null;
      showDeviceTooltip(null);
    }
  });

  // -------------------------------------------------------------------------
  // Data Fetching & Side Panels Update
  // -------------------------------------------------------------------------
  async function loadTopologyBase() {
    const [devRes, connRes] = await Promise.all([
      SOC.api("/api/topology/devices"),
      SOC.api("/api/topology/connections"),
    ]);
    devices = devRes.data;
    deviceMap = Object.fromEntries(devices.map((d) => [d.id, d]));
    connections = connRes.data;
    renderDeviceInventory();
    if (selectedDeviceId && deviceMap[selectedDeviceId]) {
      showDeviceTooltip(deviceMap[selectedDeviceId]);
    }
  }

  function renderDeviceInventory() {
    document.getElementById("deviceCountBadge").textContent = `${devices.length} Nodes`;
    const zonesCount = { untrusted: 0, dmz: 0, firewall: 0, internal: 0 };
    devices.forEach((d) => {
      if (zonesCount[d.zone_key] !== undefined) zonesCount[d.zone_key] += 1;
    });
    document.getElementById("zoneSummaryBox").innerHTML = `
      <div class="feed-item"><div style="color:var(--text-muted);font-size:10.5px;">Untrusted</div><strong>${zonesCount.untrusted}</strong></div>
      <div class="feed-item"><div style="color:var(--text-muted);font-size:10.5px;">DMZ Zone</div><strong>${zonesCount.dmz}</strong></div>
      <div class="feed-item"><div style="color:var(--text-muted);font-size:10.5px;">Firewall</div><strong>${zonesCount.firewall}</strong></div>
      <div class="feed-item"><div style="color:var(--text-muted);font-size:10.5px;">Trusted LAN</div><strong>${zonesCount.internal}</strong></div>
    `;

    document.getElementById("deviceListPanel").innerHTML = devices
      .map((d) => {
        const badgeCls =
          d.status === "Blocked"
            ? "badge-blocked"
            : d.status === "Suspicious"
            ? "badge-suspicious"
            : d.status === "Offline"
            ? "badge-offline"
            : "badge-online";
        return `
          <div class="feed-item" style="cursor:pointer;display:flex;justify-content:space-between;align-items:center;" data-dev-id="${SOC.escapeHtml(d.id)}">
            <div>
              <div style="font-weight:600;font-size:12px;">${SOC.escapeHtml(d.name)}</div>
              <div class="mono" style="font-size:10.5px;color:var(--text-muted);">${SOC.escapeHtml(d.ip)}</div>
            </div>
            <span class="badge ${badgeCls}">${SOC.escapeHtml(d.status)}</span>
          </div>`;
      })
      .join("");

    document.querySelectorAll("[data-dev-id]").forEach((el) => {
      el.addEventListener("click", () => {
        const id = el.getAttribute("data-dev-id");
        selectedDeviceId = id;
        showDeviceTooltip(deviceMap[id]);
      });
    });
  }

  async function pollLivePackets() {
    try {
      const res = await SOC.api(`/api/topology/live-packets?after_seq=${lastSeq}&limit=15`);
      const pkts = res.data.packets || [];
      const sim = res.data.simulation;
      attackModeActive = Boolean(sim && (sim.mode === "attack" || sim.profile === "attack") && sim.running && !sim.paused);

      const badge = document.getElementById("liveFeedBadge");
      if (sim.running && !sim.paused) {
        badge.textContent = sim.mode === "attack" ? "ATTACK MODE" : "SIMULATING";
        badge.className = sim.mode === "attack" ? "badge badge-blocked" : "badge badge-allowed";
      } else if (sim.paused) {
        badge.textContent = "PAUSED";
        badge.className = "badge badge-suspicious";
      } else {
        badge.textContent = "IDLE";
        badge.className = "badge badge-muted";
      }

      if (pkts.length) {
        pkts.forEach((p) => {
          lastSeq = Math.max(lastSeq, p.seq);
          enqueuePacketAnimation(p);
        });
      }
    } catch {
      // Silent retry next tick
    }
  }

  async function refreshTopologyStats() {
    try {
      const [statsRes, devRes] = await Promise.all([
        SOC.api("/api/topology/statistics"),
        SOC.api("/api/topology/devices"),
      ]);
      devices = devRes.data;
      deviceMap = Object.fromEntries(devices.map((d) => [d.id, d]));
      renderDeviceInventory();

      const data = statsRes.data;
      const k = data.kpis;

      // Right panel: Live feed from recent_decisions
      const feedHtml = (data.recent_decisions || [])
        .slice(0, 8)
        .map((d) => {
          const cls = d.decision === "ALLOWED" ? "allowed" : d.risk_level === "MEDIUM" ? "suspicious" : "blocked";
          return `
            <div class="feed-item ${cls}">
              <div style="display:flex;justify-content:space-between;font-weight:700;">
                <span class="mono">${SOC.escapeHtml(d.src_ip)} → ${SOC.escapeHtml(d.dst_ip)}:${d.dst_port}</span>
                <span style="color:${d.decision === "ALLOWED" ? "var(--green)" : "var(--red)"};">${SOC.escapeHtml(d.decision)}</span>
              </div>
              <div style="font-size:11px;color:var(--text-secondary);">${SOC.escapeHtml(d.protocol)} • ${SOC.escapeHtml(d.matched_rule)}</div>
            </div>`;
        })
        .join("");
      document.getElementById("livePacketFeed").innerHTML = feedHtml || `<div style="color:var(--text-muted);font-size:12px;">Waiting for traffic...</div>`;

      // Alerts panel
      const alerts = data.recent_alerts || [];
      document.getElementById("topoAlertCount").textContent = alerts.length;
      document.getElementById("topoAlertsList").innerHTML =
        alerts
          .slice(0, 6)
          .map(
            (a) => `
          <div class="feed-item blocked">
            <div style="display:flex;justify-content:space-between;">
              <strong>${SOC.escapeHtml(a.alert_type)}</strong>
              <span class="badge badge-${a.severity.toLowerCase()}">${SOC.escapeHtml(a.severity)}</span>
            </div>
            <div style="font-size:11px;color:var(--text-secondary);">${SOC.escapeHtml(a.description)}</div>
          </div>`
          )
          .join("") || `<div style="color:var(--text-muted);font-size:12px;">No active alerts.</div>`;

      // Blocked IP list
      document.getElementById("blockedIpList").innerHTML =
        (data.blocked_ip_list || [])
          .map(
            (b) => `
          <div class="feed-item blocked" style="display:flex;justify-content:space-between;align-items:center;">
            <span class="mono">${SOC.escapeHtml(b.src_ip)}</span>
            <span class="badge badge-blocked">${b.blocked_count} hits</span>
          </div>`
          )
          .join("") || `<div style="color:var(--text-muted);font-size:12px;">No blocked IPs yet.</div>`;

      // Bottom summary
      document.getElementById("topoSummaryStats").innerHTML = `
        <div class="feed-item"><div style="color:var(--text-muted);font-size:11px;">Total Packets</div><div class="mono" style="font-size:18px;font-weight:800;">${k.total_packets}</div></div>
        <div class="feed-item allowed"><div style="color:var(--text-muted);font-size:11px;">Allowed</div><div class="mono" style="font-size:18px;font-weight:800;color:var(--green);">${k.allowed_packets}</div></div>
        <div class="feed-item blocked"><div style="color:var(--text-muted);font-size:11px;">Blocked</div><div class="mono" style="font-size:18px;font-weight:800;color:var(--red);">${k.blocked_packets}</div></div>
      `;

      const protos = data.protocols || { TCP: 0, UDP: 0, ICMP: 0 };
      const pTotal = Math.max(1, protos.TCP + protos.UDP + protos.ICMP);
      document.getElementById("topoProtocolBars").innerHTML = ["TCP", "UDP", "ICMP"]
        .map((pr) => {
          const pct = Math.round((protos[pr] / pTotal) * 100);
          return `
            <div style="margin-bottom:6px;">
              <div style="display:flex;justify-content:space-between;font-size:11.5px;">
                <span>${pr}</span><span class="mono">${protos[pr]} (${pct}%)</span>
              </div>
              <div style="height:6px;background:var(--bg-surface);border-radius:4px;overflow:hidden;">
                <div style="height:100%;width:${pct}%;background:var(--cyan);"></div>
              </div>
            </div>`;
        })
        .join("");

      // Timeline list
      document.getElementById("topoTimelineList").innerHTML = (data.recent_decisions || [])
        .slice(0, 6)
        .map(
          (d) => `
          <div style="font-size:11.5px;padding:5px 0;border-bottom:1px solid rgba(30,47,77,0.45);display:flex;justify-content:space-between;gap:8px;">
            <span class="mono" style="color:var(--text-muted);">${SOC.escapeHtml((d.timestamp || "").slice(11))}</span>
            <span style="flex:1;">${SOC.escapeHtml(d.packet_uid)} (${SOC.escapeHtml(d.protocol)}:${d.dst_port})</span>
            <span class="badge ${d.decision === "ALLOWED" ? "badge-allowed" : "badge-blocked"}">${SOC.escapeHtml(d.decision)}</span>
          </div>`
        )
        .join("");

      // Throughput Chart
      updateThroughputChart(data.timeline || []);
    } catch {
      // Ignore transient poll errors
    }
  }

  function updateThroughputChart(timeline) {
    const labels = timeline.map((t) => t.label);
    const allowed = timeline.map((t) => t.allowed);
    const blocked = timeline.map((t) => t.blocked);
    const chartCanvas = document.getElementById("topoThroughputChart");

    if (!throughputChart && window.Chart) {
      throughputChart = new Chart(chartCanvas, {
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
          plugins: { legend: { labels: { color: "#94a3b8", boxWidth: 10 } } },
          scales: {
            x: { ticks: { color: "#64748b", maxTicksLimit: 6 }, grid: { color: "rgba(30,47,77,0.35)" } },
            y: { beginAtZero: true, ticks: { color: "#64748b" }, grid: { color: "rgba(30,47,77,0.35)" } },
          },
        },
      });
    } else if (throughputChart) {
      throughputChart.data.labels = labels;
      throughputChart.data.datasets[0].data = allowed;
      throughputChart.data.datasets[1].data = blocked;
      throughputChart.update("none");
    }
  }

  // -------------------------------------------------------------------------
  // Controls & Demo Path Triggers
  // -------------------------------------------------------------------------
  document.getElementById("topoStartBtn").addEventListener("click", async () => {
    try {
      const mode = document.getElementById("topoIntensity").value;
      await SOC.api("/api/topology/start", {
        method: "POST",
        body: JSON.stringify({ mode, attack_enabled: attackEnabled }),
      });
      SOC.toast("Topology simulation started.", "success");
      pollLivePackets();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  document.getElementById("topoPauseBtn").addEventListener("click", async () => {
    try {
      await SOC.api("/api/topology/pause", { method: "POST" });
      SOC.toast("Topology simulation paused.", "warning");
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  document.getElementById("topoResetBtn").addEventListener("click", async () => {
    try {
      await SOC.api("/api/topology/reset", { method: "POST" });
      animatedPackets = [];
      ripples = [];
      lastSeq = 0;
      SOC.toast("Topology simulation reset.", "info");
      refreshTopologyStats();
    } catch (e) {
      SOC.toast(e.message, "error");
    }
  });

  document.getElementById("topoIntensity").addEventListener("change", async (e) => {
    if (!SOC.isAdmin()) return;
    try {
      await SOC.api("/api/topology/start", {
        method: "POST",
        body: JSON.stringify({ mode: e.target.value, attack_enabled: attackEnabled }),
      });
    } catch (err) {
      SOC.toast(err.message, "error");
    }
  });

  document.getElementById("topoFilter").addEventListener("change", (e) => {
    trafficFilter = e.target.value;
  });

  document.getElementById("toggleLabelsBtn").addEventListener("click", (e) => {
    showLabels = !showLabels;
    e.target.textContent = `Labels: ${showLabels ? "ON" : "OFF"}`;
  });

  document.getElementById("toggleLinesBtn").addEventListener("click", (e) => {
    showLines = !showLines;
    e.target.textContent = `Links: ${showLines ? "ON" : "OFF"}`;
  });

  document.getElementById("toggleAttackBtn").addEventListener("click", async (e) => {
    attackEnabled = !attackEnabled;
    e.target.textContent = `Attacks: ${attackEnabled ? "ON" : "OFF"}`;
    try {
      await SOC.api("/api/traffic/start", {
        method: "POST",
        body: JSON.stringify({ attack_enabled: attackEnabled }),
      });
    } catch {
      // Ignore if simulation idle
    }
  });

  const DEMO_PACKETS = {
    "student-web": { src_ip: "192.168.1.60", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 52100, dst_port: 80, direction: "OUTBOUND", size: 480, payload: "GET /index.html HTTP/1.1" },
    "attacker-db": { src_ip: "45.33.32.156", dst_ip: "192.168.1.20", protocol: "TCP", src_port: 44120, dst_port: 3306, direction: "INBOUND", size: 240, payload: "SELECT * FROM users; DROP TABLE users;" },
    "attacker-ssh": { src_ip: "45.33.32.156", dst_ip: "192.168.1.10", protocol: "TCP", src_port: 39012, dst_port: 22, direction: "INBOUND", size: 128, payload: "SSH brute-force login admin" },
    "admin-dns": { src_ip: "192.168.1.50", dst_ip: "8.8.8.8", protocol: "UDP", src_port: 54120, dst_port: 53, direction: "OUTBOUND", size: 92, payload: "DNS Standard Query A campus.edu" },
    "attacker-smb": { src_ip: "45.33.32.156", dst_ip: "192.168.1.30", protocol: "TCP", src_port: 51220, dst_port: 445, direction: "INBOUND", size: 310, payload: "SMB2 Negotiate Share Access" },
    "student-ping": { src_ip: "192.168.1.60", dst_ip: "8.8.8.8", protocol: "ICMP", src_port: 0, dst_port: 0, direction: "OUTBOUND", size: 64, payload: "ICMP Echo Request" },
  };

  document.querySelectorAll(".demo-path-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const key = btn.getAttribute("data-path");
      const pktPayload = DEMO_PACKETS[key];
      if (!pktPayload) return;
      try {
        const res = await SOC.api("/api/packet/check", {
          method: "POST",
          body: JSON.stringify(pktPayload),
        });
        enqueuePacketAnimation(res.data);
        lastSeq = Math.max(lastSeq, res.data.seq || 0);
        refreshTopologyStats();
      } catch (err) {
        SOC.toast(err.message, "error");
      }
    });
  });

  // Initial load and polling loops
  await loadTopologyBase();
  await refreshTopologyStats();
  await pollLivePackets();

  setInterval(pollLivePackets, 750);
  setInterval(refreshTopologyStats, 2200);
});
