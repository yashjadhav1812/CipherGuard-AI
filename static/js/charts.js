const Charts = {

  /* ── POSTURE RING (SVG donut) ──────────────────────────────── */
  buildPostureRing(pct) {
    const r = 52, cx = 64, cy = 64;
    const circ = 2 * Math.PI * r;
    const dash = (pct / 100) * circ;
    const color = pct >= 75 ? '#22c55e' : pct >= 50 ? '#FFB547' : '#FF4D5E';
    return `
      <svg width="128" height="128" viewBox="0 0 128 128" style="display:block">
        <defs>
          <linearGradient id="postureGrad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="${color}" stop-opacity="1"/>
            <stop offset="100%" stop-color="${color}" stop-opacity="0.6"/>
          </linearGradient>
        </defs>
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(39,77,96,0.4)" stroke-width="10"/>
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="url(#postureGrad)" stroke-width="10"
          stroke-dasharray="${dash.toFixed(1)} ${(circ - dash).toFixed(1)}"
          stroke-dashoffset="${(circ / 4).toFixed(1)}"
          stroke-linecap="round"
          transform="rotate(-90 ${cx} ${cy})"
          style="filter:drop-shadow(0 0 6px ${color}66)"/>
        <text x="${cx}" y="${cy - 6}" fill="#F0F7F7" font-size="22" font-weight="800" text-anchor="middle" font-family="Inter,sans-serif">${pct}</text>
        <text x="${cx}" y="${cy + 12}" fill="#6BA3BE" font-size="11" text-anchor="middle" font-family="Inter,sans-serif">POSTURE</text>
      </svg>`;
  },

  /* ── TREND LINE CHART (improved with smooth curves) ────────── */
  renderTrendLineChart(containerId, labels, seriesA, seriesB) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const w = 560, h = 230, padL = 36, padR = 18, padT = 24, padB = 32;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxVal = Math.max(4, ...seriesA, ...seriesB);

    const pts = (arr) => arr.map((v, i) => {
      const x = padL + (i / Math.max(1, arr.length - 1)) * plotW;
      const y = padT + plotH - (v / maxVal) * plotH;
      return { x, y, v, label: labels[i] || "" };
    });

    const pA = pts(seriesA);
    const pB = pts(seriesB);

    // Smooth polyline using cardinal spline helper
    const smoothPath = (points) => {
      if (points.length < 2) return points.map(p => `${p.x},${p.y}`).join(" ");
      let d = `M ${points[0].x} ${points[0].y}`;
      for (let i = 0; i < points.length - 1; i++) {
        const cp1x = points[i].x + (points[i + 1].x - points[i].x) / 3;
        const cp1y = points[i].y;
        const cp2x = points[i + 1].x - (points[i + 1].x - points[i].x) / 3;
        const cp2y = points[i + 1].y;
        d += ` C ${cp1x} ${cp1y} ${cp2x} ${cp2y} ${points[i + 1].x} ${points[i + 1].y}`;
      }
      return d;
    };

    const pathA = smoothPath(pA);
    const pathB = smoothPath(pB);
    const areaPathA = pathA + ` L ${pA[pA.length-1].x} ${padT + plotH} L ${padL} ${padT + plotH} Z`;

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map(f => {
      const y = padT + plotH * (1 - f);
      const val = Math.round(maxVal * f);
      return `
        <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(10,112,117,0.22)" stroke-dasharray="3 4" stroke-width="1"/>
        <text x="${padL - 5}" y="${y + 4}" fill="#8EC0D6" font-size="10" text-anchor="end">${val}</text>`;
    }).join("");

    // Interactive dots for series A
    const dotsA = pA.map(p => `
      <circle cx="${p.x}" cy="${p.y}" r="4.5" fill="#0C969C" stroke="#031716" stroke-width="2" style="cursor:pointer">
        <title>${p.label}: ${p.v} threat events</title>
      </circle>
      <circle cx="${p.x}" cy="${p.y}" r="8" fill="rgba(12,150,156,0.15)" stroke="none">
        <title>${p.label}: ${p.v} threat events</title>
      </circle>`).join("");

    const dotsB = pB.map(p => `
      <circle cx="${p.x}" cy="${p.y}" r="3.5" fill="#6BA3BE" stroke="#031716" stroke-width="1.8" style="cursor:pointer">
        <title>${p.label}: ${p.v} file scans</title>
      </circle>`).join("");

    const xLabels = pA.map((p, idx) =>
      (idx % 2 === 0 || pA.length <= 7)
        ? `<text x="${p.x}" y="${h - 8}" fill="#8EC0D6" font-size="10" text-anchor="middle">${esc(p.label)}</text>`
        : ""
    ).join("");

    // Live data point highlight on last item
    const lastA = pA[pA.length - 1];
    const liveIndicator = lastA ? `
      <circle cx="${lastA.x}" cy="${lastA.y}" r="10" fill="rgba(12,150,156,0.15)" stroke="none">
        <animate attributeName="r" values="8;14;8" dur="2.5s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.4;0;0.4" dur="2.5s" repeatCount="indefinite"/>
      </circle>
      <circle cx="${lastA.x}" cy="${lastA.y}" r="4.5" fill="#0C969C" stroke="#fff" stroke-width="2"/>` : "";

    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;display:block;overflow:visible">
        <defs>
          <linearGradient id="tealAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#0C969C" stop-opacity="0.35"/>
            <stop offset="100%" stop-color="#031716" stop-opacity="0"/>
          </linearGradient>
          <filter id="glow">
            <feGaussianBlur stdDeviation="2" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>
        ${gridLines}
        <path d="${areaPathA}" fill="url(#tealAreaGrad)"/>
        <path d="${pathB}" fill="none" stroke="#274D60" stroke-width="1.8" stroke-dasharray="5 3"/>
        <path d="${pathA}" fill="none" stroke="#0C969C" stroke-width="2.5" filter="url(#glow)"/>
        ${dotsB}
        ${dotsA}
        ${liveIndicator}
        ${xLabels}
      </svg>
      <div style="display:flex;gap:18px;font-size:11px;color:#6BA3BE;margin-top:8px;padding-left:${padL}px">
        <span style="display:flex;align-items:center;gap:5px">
          <span style="width:14px;height:3px;background:#0C969C;border-radius:2px;display:inline-block"></span>
          Threat Detections
        </span>
        <span style="display:flex;align-items:center;gap:5px">
          <span style="width:14px;height:3px;background:#274D60;border-radius:2px;display:inline-block;border-top:1px dashed #6BA3BE"></span>
          File Scans
        </span>
        <span style="margin-left:auto;color:#0C969C;font-weight:600">● Live</span>
      </div>`;
  },

  /* ── SEVERITY PANEL (bar chart + donut distribution) ───────── */
  renderSeverityPanel(containerId, barSeries, sevDist) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const maxBar = Math.max(1, ...barSeries.map(b => b.value));

    const sevColors = {
      Critical: "#FF4D5E",
      High:     "#FF8A45",
      Medium:   "#FFB547",
      Low:      "#0C969C",
      Info:     "#6BA3BE",
    };

    const barsHtml = barSeries.map(b => {
      const pct = Math.max(10, Math.round((b.value / maxBar) * 100));
      const col = sevColors[b.label] || "#0C969C";
      const isHi = !!b.highlight;
      return `
        <div style="display:flex;flex-direction:column;align-items:center;gap:5px;flex:1;min-width:0">
          ${isHi
            ? `<span style="background:${col};color:#fff;font-size:9.5px;font-weight:700;padding:2px 7px;border-radius:999px">+${b.value}</span>`
            : `<span style="font-size:10px;color:#6BA3BE">${b.value}</span>`}
          <div style="width:28px;height:110px;display:flex;align-items:flex-end;background:rgba(3,23,22,0.7);border:1px solid rgba(10,112,117,0.25);border-radius:9px;padding:3px;overflow:hidden">
            <div style="width:100%;height:${pct}%;border-radius:6px;background:${isHi ? col : '#274D60'};transition:height 0.5s cubic-bezier(0.16,1,0.3,1);box-shadow:${isHi ? `0 0 10px ${col}66` : 'none'}"></div>
          </div>
          <span style="font-size:10px;color:#96C5D9;text-align:center;writing-mode:horizontal-tb">${esc(b.label)}</span>
        </div>`;
    }).join("");

    const total = Math.max(1, Object.values(sevDist).reduce((a, b) => a + b, 0));
    const items = [
      { key: "Critical", color: "#FF4D5E" },
      { key: "High",     color: "#FF8A45" },
      { key: "Medium",   color: "#FFB547" },
      { key: "Low",      color: "#0C969C" },
      { key: "Safe",     color: "#22c55e" },
    ];
    const sevHtml = items.map(it => {
      const cnt = sevDist[it.key] || 0;
      const pct = Math.round((cnt / total) * 100);
      return `
        <div style="background:rgba(3,23,22,0.6);border:1px solid rgba(10,112,117,0.25);border-radius:9px;padding:7px 11px;display:flex;justify-content:space-between;align-items:center;transition:border-color 0.2s" onmouseenter="this.style.borderColor='${it.color}44'" onmouseleave="this.style.borderColor='rgba(10,112,117,0.25)'">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="width:8px;height:8px;border-radius:50%;background:${it.color};box-shadow:0 0 6px ${it.color}99;flex-shrink:0"></span>
            <span style="font-size:12px;color:#F0F7F7;font-weight:500">${it.key}</span>
          </div>
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:12px;font-weight:700;color:${it.color}">${pct}%</span>
            <span style="font-size:11px;color:#8EC0D6">(${cnt})</span>
          </div>
        </div>`;
    }).join("");

    el.innerHTML = `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;align-items:center;padding:4px 0">
        <div style="display:flex;align-items:flex-end;justify-content:center;gap:7px;padding-top:8px">${barsHtml}</div>
        <div style="display:flex;flex-direction:column;gap:6px">${sevHtml}</div>
      </div>`;
  },

  /* ── DIGITAL TWIN SVG ──────────────────────────────────────── */
  renderDigitalTwin(containerId, graph, onNodeClick) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const w = 820, h = 420;
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];

    const layers = { gateway: [], endpoint: [], process: [], resource: [] };
    nodes.forEach(n => (layers[n.type] || layers.resource).push(n));

    const pos = {};
    const placeLayer = (arr, x) => {
      const step = h / (arr.length + 1);
      arr.forEach((n, idx) => { pos[n.id] = { x, y: step * (idx + 1), node: n }; });
    };
    placeLayer(layers.gateway, 90);
    placeLayer(layers.endpoint, 290);
    placeLayer(layers.process, 520);
    placeLayer(layers.resource, 720);

    const sevColor = (s) => ({ Critical: "#FF4D5E", High: "#FF8A45", Medium: "#FFB547", Low: "#0C969C", Safe: "#22c55e" }[s] || "#6BA3BE");

    const edgesSvg = edges.map(e => {
      const a = pos[e.source], b = pos[e.target];
      if (!a || !b) return "";
      const isIso = e.label === "isolated";
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${isIso ? '#FF4D5E' : 'rgba(10,112,117,0.45)'}" stroke-width="1.6" ${isIso ? 'stroke-dasharray="4 3"' : ''}/>`;
    }).join("");

    const nodesSvg = Object.values(pos).map(({ x, y, node }) => {
      const c = sevColor(node.severity);
      return `
        <g class="twin-node" data-id="${esc(node.id)}" style="cursor:pointer">
          <circle cx="${x}" cy="${y}" r="20" fill="rgba(3,47,48,0.9)" stroke="${c}" stroke-width="2.5"/>
          <circle cx="${x}" cy="${y}" r="6" fill="${c}" opacity="0.9"/>
          <text x="${x}" y="${y + 34}" fill="#F0F7F7" font-size="10.5" font-weight="600" text-anchor="middle" font-family="Inter,sans-serif">${esc(node.label.slice(0, 16))}</text>
        </g>`;
    }).join("");

    el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;background:#031716;border-radius:12px;border:1px solid rgba(10,112,117,0.35)">${edgesSvg}${nodesSvg}</svg>`;
    el.querySelectorAll(".twin-node").forEach(g => {
      g.addEventListener("click", () => {
        const id = g.getAttribute("data-id");
        const found = nodes.find(n => n.id === id);
        if (found && onNodeClick) onNodeClick(found);
      });
      g.addEventListener("mouseenter", () => {
        g.querySelector("circle:first-child").style.filter = "brightness(1.4)";
      });
      g.addEventListener("mouseleave", () => {
        g.querySelector("circle:first-child").style.filter = "";
      });
    });
  },
};
