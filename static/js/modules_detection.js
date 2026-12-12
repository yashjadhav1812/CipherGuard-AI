let radarState = "stopped"; // "stopped" | "running" | "paused"
let radarDataCache = null;
let radarPollTimer = null;
let radarClearedIds = new Set();

const DetectionModules = {
  async renderThreatRadar(root) {
    const sevColor = (s) => ({ Critical: "#FF4D5E", High: "#FF8A45", Medium: "#FFB547", Low: "#0C969C", Safe: "#22c55e" }[s] || "#0C969C");

    const drawRadar = () => {
      const blips = (radarState === "stopped" || !radarDataCache) ? [] : (radarDataCache.blips || []);
      const blipDots = blips.map((b, i) => {
        const rad = (b.angle * Math.PI) / 180;
        const r = b.distance * 44;
        const x = 50 + r * Math.cos(rad);
        const y = 50 + r * Math.sin(rad);
        const c = sevColor(b.severity);
        return `<button class="radar-blip" data-idx="${i}" title="${esc(b.title)}"
          style="position:absolute;left:${x}%;top:${y}%;transform:translate(-50%,-50%);width:13px;height:13px;border-radius:50%;background:${c};border:2px solid #031716;box-shadow:0 0 12px ${c};cursor:pointer;z-index:5"></button>`;
      }).join("");

      const statusText = radarState === "running"
        ? `${blips.length} Active / Investigating Signals`
        : radarState === "paused"
          ? `Paused — ${blips.length} Signals Frozen`
          : "Radar Idle — Press Start to scan";

      const sweepStyle = radarState === "running"
        ? ""
        : radarState === "paused"
          ? "animation-play-state:paused;"
          : "display:none;";

      const meta = radarDataCache?.telemetry_meta || null;
      const metaHtml = meta && radarState !== "stopped"
        ? `<div style="display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px;padding:10px 14px;background:rgba(3,23,22,0.72);border:1px solid rgba(12,150,156,0.3);border-radius:10px;font-size:11.5px;color:#96C5D9">
            <span><strong style="color:#00E5A8">Host:</strong> ${esc(meta.hostname)} (${esc(meta.os)})</span>
            <span>·</span>
            <span><strong style="color:#0C969C">${meta.live_processes}</strong> Live OS Processes (<code>ps</code>)</span>
            <span>·</span>
            <span><strong style="color:#0C969C">${meta.live_sockets}</strong> Listening Sockets (<code>lsof</code>)</span>
            <span>·</span>
            <span><strong style="color:#0C969C">${meta.live_files}</strong> Flagged Files (Entropy)</span>
            <span style="margin-left:auto;color:#6BA3BE">Last Poll: ${new Date(meta.polled_at).toLocaleTimeString()}</span>
          </div>`
        : "";

      root.innerHTML = `
        <div class="soc-panel">
          <div class="panel-header" style="flex-wrap:wrap;gap:12px">
            <div class="panel-title">
              <i data-lucide="radar"></i> AI Threat Radar
              <span class="badge ${radarState === 'running' ? 'badge-safe' : radarState === 'paused' ? 'badge-medium' : 'badge-lime'}" style="margin-left:6px;text-transform:uppercase;font-size:10px">${radarState}</span>
            </div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <span class="muted-text" style="margin-right:6px">${statusText}</span>
              <button id="radar-start-btn" class="btn-primary" style="padding:7px 14px;font-size:12px" ${radarState === 'running' ? 'disabled style="opacity:0.5;cursor:not-allowed;padding:7px 14px;font-size:12px"' : ''}>
                <i data-lucide="play" style="width:14px;height:14px"></i> Start
              </button>
              <button id="radar-pause-btn" class="btn-secondary" style="padding:7px 14px;font-size:12px" ${radarState !== 'running' ? 'disabled style="opacity:0.5;cursor:not-allowed;padding:7px 14px;font-size:12px"' : ''}>
                <i data-lucide="pause" style="width:14px;height:14px"></i> Pause
              </button>
              <button id="radar-stop-btn" class="btn-danger" style="padding:7px 14px;font-size:12px" ${radarState === 'stopped' ? 'disabled style="opacity:0.5;cursor:not-allowed;padding:7px 14px;font-size:12px"' : ''}>
                <i data-lucide="square" style="width:14px;height:14px"></i> Stop
              </button>
              <button id="radar-clear-btn" class="btn-secondary" style="padding:7px 14px;font-size:12px" title="Clear threat list and radar dots">
                <i data-lucide="trash-2" style="width:14px;height:14px"></i> Clear
              </button>
            </div>
          </div>
          ${metaHtml}
          <div class="radar-wrap">
            <div class="radar-stage">
              <div style="position:absolute;left:50%;top:0;bottom:0;width:1px;background:rgba(12,150,156,0.22);pointer-events:none"></div>
              <div style="position:absolute;top:50%;left:0;right:0;height:1px;background:rgba(12,150,156,0.22);pointer-events:none"></div>
              <div style="position:absolute;inset:12%;border:1px dashed rgba(12,150,156,0.52);border-radius:50%;pointer-events:none"></div>
              <div style="position:absolute;inset:26%;border:1px dashed rgba(12,150,156,0.48);border-radius:50%;pointer-events:none"></div>
              <div style="position:absolute;inset:40%;border:1px dashed rgba(12,150,156,0.45);border-radius:50%;pointer-events:none"></div>
              <div style="position:absolute;inset:48%;border:1.5px solid #00E5A8;border-radius:50%;background:#0C969C;box-shadow:0 0 14px #00E5A8;pointer-events:none"></div>
              <div class="radar-sweep" style="${sweepStyle}"></div>
              ${blipDots}
            </div>
            <div>
              <div id="radar-detail" class="soc-panel" style="background:rgba(3,23,22,0.75);margin-bottom:12px">
                <div class="muted-text">${radarState === 'stopped' ? 'Radar is clean. Click <strong>Start</strong> to begin live AI threat radar scanning.' : 'Click any radar blip to inspect threat correlation, MITRE technique, and endpoint context.'}</div>
              </div>
              <div class="table-wrap" style="max-height:280px;overflow-y:auto">
                <table class="soc-table">
                  <thead><tr><th>Threat</th><th>Endpoint</th><th>Severity</th><th>Risk</th></tr></thead>
                  <tbody>
                    ${blips.length ? blips.slice(0, 8).map((b, i) => `
                      <tr class="radar-row" data-idx="${i}" style="cursor:pointer">
                        <td>${esc(b.title)}</td>
                        <td>${esc(b.endpoint)}</td>
                        <td><span class="badge badge-${esc(b.severity)}">${esc(b.severity)}</span></td>
                        <td><strong style="color:#0C969C">${b.risk_score}</strong></td>
                      </tr>`).join("") : `<tr><td colspan="4" class="muted-text" style="text-align:center;padding:24px">${radarState === 'stopped' ? 'No active radar signals. Press Start to scan.' : 'No threats detected.'}</td></tr>`}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>`;

      const showBlip = (idx) => {
        const b = blips[idx];
        if (!b) return;
        document.getElementById("radar-detail").innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <strong>${esc(b.title)}</strong>
            <span class="badge badge-${esc(b.severity)}">${esc(b.severity)}</span>
          </div>
          <div class="muted-text" style="margin-bottom:8px">
            Endpoint: <strong>${esc(b.endpoint)}</strong> · Process: <code>${esc(b.process_name || "N/A")}</code> · Source: ${esc(b.source_type)}
          </div>
          <div style="display:flex;gap:14px;font-size:12px">
            <span>Risk Score: <strong class="accent-text">${b.risk_score}</strong></span>
            <span>Confidence: <strong>${b.confidence}%</strong></span>
            <span>MITRE: <strong>${esc(b.mitre_technique || "N/A")}</strong></span>
          </div>`;
      };

      root.querySelectorAll(".radar-blip, .radar-row").forEach(el => {
        el.addEventListener("click", () => showBlip(Number(el.getAttribute("data-idx"))));
      });
      if (blips.length) showBlip(0);

      document.getElementById("radar-start-btn")?.addEventListener("click", async () => {
        radarClearedIds.clear();
        radarDataCache = await API.get("/api/dashboard/radar");
        radarState = "running";
        drawRadar();
        if (radarPollTimer) clearInterval(radarPollTimer);
        radarPollTimer = setInterval(async () => {
          if (radarState !== "running" || currentModule !== "threat-radar") {
            clearInterval(radarPollTimer);
            radarPollTimer = null;
            return;
          }
          try {
            const fresh = await API.get("/api/dashboard/radar");
            if (radarClearedIds.size > 0) {
              fresh.blips = (fresh.blips || []).filter(b => !radarClearedIds.has(String(b.id)));
              fresh.total_active = fresh.blips.length;
            }
            radarDataCache = fresh;
            drawRadar();
          } catch (_) {}
        }, 4000);
      });
      document.getElementById("radar-pause-btn")?.addEventListener("click", () => {
        radarState = "paused";
        if (radarPollTimer) { clearInterval(radarPollTimer); radarPollTimer = null; }
        drawRadar();
      });
      document.getElementById("radar-stop-btn")?.addEventListener("click", () => {
        radarState = "stopped";
        radarDataCache = null;
        radarClearedIds.clear();
        if (radarPollTimer) { clearInterval(radarPollTimer); radarPollTimer = null; }
        drawRadar();
      });
      document.getElementById("radar-clear-btn")?.addEventListener("click", () => {
        if (radarDataCache && Array.isArray(radarDataCache.blips)) {
          radarDataCache.blips.forEach(b => radarClearedIds.add(String(b.id)));
          radarDataCache = { ...radarDataCache, blips: [], total_active: 0 };
        }
        drawRadar();
        showToast("Radar dots and threat list cleared (radar still active).");
      });

      if (window.lucide) lucide.createIcons();
    };

    drawRadar();
  },

  async renderEndpoints(root) {
    const endpoints = await API.get("/api/endpoints");
    const drawTable = (list) => {
      const tbody = document.getElementById("ep-tbody");
      if (!tbody) return;
      tbody.innerHTML = list.length ? list.map(e => `
        <tr>
          <td><strong>${esc(e.hostname)}</strong> ${e.is_demo ? '<span class="muted-text">(demo)</span>' : ''}</td>
          <td><code>${esc(e.ip_address)}</code></td>
          <td>${esc(e.os_name)} ${esc(e.os_version)}</td>
          <td><span class="badge ${e.is_isolated ? 'badge-Critical' : 'badge-lime'}">${esc(e.agent_status)}</span></td>
          <td><span class="badge badge-${e.health_status === 'critical' || e.health_status === 'isolated' ? 'Critical' : (e.health_status === 'warning' ? 'Medium' : 'Safe')}">${esc(e.health_status)}</span></td>
          <td><strong>${e.risk_score}</strong></td>
          <td>${e.suspicious_processes}</td>
          <td>
            <button class="btn-secondary ep-inspect" data-id="${e.id}">Inspect</button>
          </td>
        </tr>`).join("") : `<tr><td colspan="8" class="muted-text">No endpoints match current filter.</td></tr>`;

      tbody.querySelectorAll(".ep-inspect").forEach(btn => {
        btn.addEventListener("click", () => DetectionModules.openEndpointDetail(Number(btn.getAttribute("data-id"))));
      });
    };

    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="monitor"></i> Endpoint Security Management</div>
          <span class="muted-text">${endpoints.length} Registered Devices</span>
        </div>
        <div class="filter-bar">
          <input id="ep-search" type="text" placeholder="Filter by hostname or IP..." />
          <select id="ep-health-filter">
            <option value="">All Health States</option>
            <option value="critical">Critical</option>
            <option value="warning">Warning</option>
            <option value="healthy">Healthy</option>
            <option value="isolated">Isolated</option>
          </select>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Hostname</th><th>IP Address</th><th>OS</th><th>Agent</th><th>Health</th><th>Risk Score</th><th>Susp. Procs</th><th>Actions</th></tr></thead>
            <tbody id="ep-tbody"></tbody>
          </table>
        </div>
      </div>`;

    const applyFilter = () => {
      const q = (document.getElementById("ep-search").value || "").toLowerCase();
      const h = document.getElementById("ep-health-filter").value;
      drawTable(endpoints.filter(e =>
        (!q || e.hostname.toLowerCase().includes(q) || e.ip_address.includes(q)) &&
        (!h || e.health_status === h)
      ));
    };
    document.getElementById("ep-search").addEventListener("input", applyFilter);
    document.getElementById("ep-health-filter").addEventListener("change", applyFilter);
    drawTable(endpoints);
  },

  async openEndpointDetail(id) {
    try {
      const d = await API.get(`/api/endpoints/${id}`);
      const ep = d.endpoint;
      const ew = d.early_warning;
      const evRows = (d.behavioral_events || []).map(ev => `
        <tr>
          <td><code>${esc(ev.process_name)}</code></td>
          <td>${esc(ev.event_type)}</td>
          <td><span class="badge badge-${esc(ev.severity)}">${esc(ev.severity)}</span></td>
          <td>${ev.files_affected}</td>
          <td>${ev.entropy_delta > 0 ? '+' : ''}${ev.entropy_delta}</td>
        </tr>`).join("") || `<tr><td colspan="5" class="muted-text">No recent behavioral events.</td></tr>`;

      openModal(
        `Endpoint: ${ep.hostname}`,
        `
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:14px">
          <div class="soc-panel" style="margin:0;padding:12px">
            <div class="muted-text">Early-Warning Risk Level</div>
            <div style="font-size:20px;font-weight:700;margin-top:4px"><span class="badge badge-${esc(ew.risk_level)}">${esc(ew.risk_level)}</span> (${ew.risk_score})</div>
            <div class="muted-text" style="margin-top:4px">${esc(ew.escalation_stage)}</div>
          </div>
          <div class="soc-panel" style="margin:0;padding:12px">
            <div class="muted-text">System & Agent</div>
            <div style="margin-top:4px"><strong>${esc(ep.os_name)} ${esc(ep.os_version)}</strong></div>
            <div class="muted-text">IP: ${esc(ep.ip_address)} · Agent v${esc(ep.agent_version)} (${esc(ep.agent_status)})</div>
          </div>
        </div>
        <div style="margin-bottom:12px">
          <strong>Why Flagged:</strong>
          <ul style="margin:6px 0 0 18px;color:#96C5D9">${(ew.why_flagged || []).map(w => `<li>${esc(w)}</li>`).join("")}</ul>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Process</th><th>Event</th><th>Severity</th><th>Files</th><th>ΔEntropy</th></tr></thead>
            <tbody>${evRows}</tbody>
          </table>
        </div>
        <div style="margin-top:14px;padding:10px;background:rgba(3, 23, 22, 0.78);border-radius:8px">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:12px">
            <input type="checkbox" id="human-approve-iso" style="width:auto" />
            <span>I confirm human analyst authorization to ${ep.is_isolated ? "reconnect" : "isolate"} <strong>${esc(ep.hostname)}</strong></span>
          </label>
        </div>`,
        `
        <button class="btn-secondary" onclick="closeModal()">Close</button>
        <button class="${ep.is_isolated ? 'btn-primary' : 'btn-danger'}" id="modal-iso-btn">
          ${ep.is_isolated ? "Restore Network Access" : "Isolate Endpoint"}
        </button>`
      );
      document.getElementById("modal-iso-btn").addEventListener("click", async () => {
        const approved = document.getElementById("human-approve-iso").checked;
        if (!approved) {
          showToast("Check the human authorization box first.", true);
          return;
        }
        try {
          const res = await API.post(`/api/endpoints/${ep.id}/isolate`, {
            isolate: !ep.is_isolated,
            reason: "SOC analyst manual containment decision",
            approved_by_human: true,
          });
          showToast(res.message);
          closeModal();
          navigateTo("endpoints");
        } catch (err) {
          showToast(err.message, true);
        }
      });
    } catch (err) {
      showToast(err.message, true);
    }
  },

  async renderFileScanner(root) {
    const history = await API.get("/api/scanner/history");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="file-search"></i> Intelligent Static File Scanner</div>
          <span class="muted-text">Safe static parsing & ML classification — uploaded files are never executed</span>
        </div>
        <div id="dropzone" class="dropzone">
          <i data-lucide="upload-cloud" style="width:32px;height:32px;color:#0C969C;margin-bottom:8px"></i>
          <div style="font-size:14px;font-weight:600">Drag & drop files here or click to browse</div>
          <div class="muted-text" style="margin-top:4px">Supports multiple files up to 25 MB each · Computes SHA-256, Shannon entropy, PE sections & ML feature contributions</div>
          <input id="file-input" type="file" multiple class="hidden" />
        </div>
        <div id="scan-results-box"></div>
      </div>
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title">Recent File Scan History</div>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Filename</th><th>SHA-256</th><th>Entropy</th><th>Classification</th><th>Confidence</th><th>Report</th></tr></thead>
            <tbody>
              ${history.length ? history.map(s => `
                <tr>
                  <td><strong>${esc(s.filename)}</strong></td>
                  <td><code>${esc(s.sha256.slice(0, 16))}...</code></td>
                  <td>${s.entropy} / 8.0</td>
                  <td><span class="badge badge-${s.classification === 'Malicious' ? 'Critical' : (s.classification === 'Suspicious' ? 'High' : 'Safe')}">${esc(s.classification)}</span></td>
                  <td>${s.confidence}%</td>
                  <td><a class="btn-secondary" href="/api/scanner/${s.id}/report" target="_blank">JSON Report</a></td>
                </tr>`).join("") : `<tr><td colspan="6" class="muted-text">No files scanned yet. Upload a file above to test static ML analysis.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>`;

    const dz = document.getElementById("dropzone");
    const fi = document.getElementById("file-input");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files.length) uploadAndScan(e.dataTransfer.files);
    });
    fi.addEventListener("change", () => { if (fi.files.length) uploadAndScan(fi.files); });

    async function uploadAndScan(fileList) {
      const fd = new FormData();
      for (const f of fileList) fd.append("files", f);
      document.getElementById("scan-results-box").innerHTML = `<div class="skeleton"></div>`;
      try {
        const res = await API.post("/api/scanner/upload", fd);
        showToast(`Scanned ${res.scans.length} file(s) successfully.`);
        document.getElementById("scan-results-box").innerHTML = res.scans.map(s => `
          <div class="soc-panel" style="background:rgba(3,23,22,0.8);margin-top:12px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
              <strong>${esc(s.filename)} (${(s.file_size / 1024).toFixed(1)} KB)</strong>
              <span class="badge badge-${s.classification === 'Malicious' ? 'Critical' : (s.classification === 'Suspicious' ? 'High' : 'Safe')}">${esc(s.classification)} · ${s.confidence}% confidence</span>
            </div>
            <div class="muted-text" style="margin-bottom:8px">SHA-256: <code>${esc(s.sha256)}</code> · Entropy: <strong>${s.entropy}</strong> · PE: ${s.is_pe ? esc(s.pe_machine || "Yes") : "No"}</div>
            ${s.indicators.length ? `<div style="margin-bottom:8px"><strong>Indicators:</strong> ${s.indicators.map(i => `<span class="badge badge-Medium" style="margin:2px">${esc(i)}</span>`).join("")}</div>` : ""}
            <div style="font-size:12px"><strong>Top ML Feature Contributions:</strong></div>
            <div class="grid-2" style="margin-top:6px;gap:8px">
              ${(s.feature_contributions || []).slice(0, 4).map(fc => `
                <div style="background:rgba(3, 47, 48, 0.7);padding:8px;border-radius:8px;border:1px solid rgba(10, 112, 117, 0.35);display:flex;justify-content:space-between">
                  <span>${esc(fc.feature)} (${fc.value})</span>
                  <span style="color:${fc.direction === 'increases_risk' ? '#FF8A45' : '#75C99A'};font-weight:600">${fc.contribution_score > 0 ? '+' : ''}${fc.contribution_score}</span>
                </div>`).join("")}
            </div>
          </div>`).join("");
      } catch (err) {
        document.getElementById("scan-results-box").innerHTML = "";
        showToast(err.message, true);
      }
    }
  },

  async renderBehavioralAnalysis(root) {
    const [events, rules] = await Promise.all([
      API.get("/api/behavioral/events"),
      API.get("/api/behavioral/rules"),
    ]);
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="activity"></i> Behavioral Ransomware Detection Engine</div>
          <span class="muted-text">Distinguishes Observed, Inferred, and Confirmed activity</span>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Endpoint</th><th>Event Type</th><th>Tier</th><th>Process</th><th>Files</th><th>ΔEntropy</th><th>Anomaly</th><th>Severity</th></tr></thead>
            <tbody>
              ${events.map(ev => `
                <tr>
                  <td><strong>${esc(ev.hostname)}</strong></td>
                  <td><code>${esc(ev.event_type)}</code></td>
                  <td><span class="badge badge-lime">${esc(ev.evidence_tier)}</span></td>
                  <td><code>${esc(ev.process_name)}</code></td>
                  <td>${ev.files_affected}</td>
                  <td>${ev.entropy_delta > 0 ? '+' : ''}${ev.entropy_delta}</td>
                  <td>${ev.anomaly_score}</td>
                  <td><span class="badge badge-${esc(ev.severity)}">${esc(ev.severity)}</span></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title">Configurable Detection Rules</div>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Rule ID</th><th>Name</th><th>MITRE</th><th>Threshold</th><th>Severity</th><th>Status</th></tr></thead>
            <tbody>
              ${rules.map(r => `
                <tr>
                  <td><code>${esc(r.rule_id)}</code></td>
                  <td><strong>${esc(r.name)}</strong><div class="muted-text">${esc(r.description)}</div></td>
                  <td>${esc(r.mitre_technique)}</td>
                  <td>${r.threshold}</td>
                  <td><span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span></td>
                  <td>
                    <button class="btn-secondary toggle-rule" data-id="${r.id}" data-enabled="${r.enabled}">
                      ${r.enabled ? "Enabled (Disable)" : "Disabled (Enable)"}
                    </button>
                  </td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`;

    root.querySelectorAll(".toggle-rule").forEach(btn => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-id");
        const cur = btn.getAttribute("data-enabled") === "true";
        try {
          await API.patch(`/api/behavioral/rules/${id}`, { enabled: !cur });
          showToast("Detection rule updated.");
          DetectionModules.renderBehavioralAnalysis(root);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  },

  async renderEarlyWarning(root) {
    const data = await API.get("/api/early-warning/assessments");
    root.innerHTML = `
      <div class="soc-panel" style="border-color:rgba(213,255,82,0.35)">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="zap"></i> Predictive Early-Warning Engine</div>
          <span class="badge badge-lime">Pre-Encryption Defense</span>
        </div>
        <p class="muted-text">${esc(data.model_note)}</p>
      </div>
      <div class="grid-2">
        ${data.assessments.map(a => `
          <div class="soc-panel">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
              <strong style="font-size:15px">${esc(a.hostname)}</strong>
              <span class="badge badge-${esc(a.risk_level)}">${esc(a.risk_level)} · Risk ${a.risk_score}</span>
            </div>
            <div class="muted-text" style="margin-bottom:8px">${esc(a.escalation_stage)} · Model Confidence: <strong>${a.confidence}%</strong></div>
            <div class="bar-meter" style="margin-bottom:12px"><div class="bar-meter-fill" style="width:${Math.min(100, a.risk_score)}%;background:${a.risk_score >= 75 ? '#FF5252' : (a.risk_score >= 45 ? '#FFB547' : '#0C969C')}"></div></div>
            <div style="font-size:12px;margin-bottom:8px"><strong>Why Flagged:</strong>
              <ul style="margin:4px 0 0 16px;color:#96C5D9">${a.why_flagged.map(w => `<li>${esc(w)}</li>`).join("")}</ul>
            </div>
            <div style="font-size:12px;margin-bottom:8px"><strong>Recommended Actions:</strong>
              <ul style="margin:4px 0 0 16px;color:#BDEB67">${a.recommended_actions.map(act => `<li>${esc(act)}</li>`).join("")}</ul>
            </div>
            <div class="muted-text" style="font-size:11px;border-top:1px solid rgba(10, 112, 117, 0.35);padding-top:8px">${esc(a.limitations)}</div>
          </div>`).join("")}
      </div>`;
  },

  async renderAIIntelligence(root) {
    const data = await API.get("/api/ai/intelligence");
    const ev = data.evaluation || {};
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="cpu"></i> Explainable AI & ML Model Evaluation</div>
          <button id="retrain-btn" class="btn-secondary">Re-Run Offline Benchmark</button>
        </div>
        <p class="muted-text" style="margin-bottom:14px">${esc(ev.dataset_note || "")}</p>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Algorithm</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th><th>ROC-AUC</th><th>FPR / FNR</th><th>Confusion Matrix</th></tr></thead>
            <tbody>
              ${(ev.models || []).map(m => `
                <tr>
                  <td><strong>${esc(m.algorithm)}</strong></td>
                  <td>${(m.accuracy * 100).toFixed(1)}%</td>
                  <td>${(m.precision * 100).toFixed(1)}%</td>
                  <td>${(m.recall * 100).toFixed(1)}%</td>
                  <td><strong>${(m.f1_score * 100).toFixed(1)}%</strong></td>
                  <td>${m.roc_auc}</td>
                  <td>${m.fpr} / ${m.fnr}</td>
                  <td><code>TN:${m.confusion_matrix[0][0]} FP:${m.confusion_matrix[0][1]} | FN:${m.confusion_matrix[1][0]} TP:${m.confusion_matrix[1][1]}</code></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>
      <div class="grid-2">
        <div class="soc-panel">
          <div class="panel-title" style="margin-bottom:12px">Global Feature Importance (Random Forest)</div>
          ${(ev.global_feature_importance || []).map(f => `
            <div style="margin-bottom:10px">
              <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px">
                <span>${esc(f.feature)}</span>
                <span class="accent-text">${(f.importance * 100).toFixed(1)}%</span>
              </div>
              <div class="bar-meter"><div class="bar-meter-fill" style="width:${Math.min(100, f.importance * 220)}%"></div></div>
            </div>`).join("")}
        </div>
        <div class="soc-panel">
          <div class="panel-title" style="margin-bottom:12px">Recent Explainable Detections</div>
          ${(data.explainable_detections || []).slice(0, 5).map(d => `
            <div style="padding:10px;background:rgba(3, 23, 22, 0.78);border-radius:8px;margin-bottom:8px;border:1px solid rgba(10, 112, 117, 0.35)">
              <div style="display:flex;justify-content:space-between">
                <strong>${esc(d.target)}</strong>
                <span class="badge badge-${esc(d.prediction)}">${esc(d.prediction)} (${d.confidence}%)</span>
              </div>
              <div class="muted-text" style="margin-top:4px">${esc(d.reason)}</div>
            </div>`).join("")}
        </div>
      </div>`;

    document.getElementById("retrain-btn").addEventListener("click", async () => {
      try {
        await API.post("/api/ai/retrain", {});
        showToast("ML models retrained & evaluated successfully.");
        DetectionModules.renderAIIntelligence(root);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  },
};
