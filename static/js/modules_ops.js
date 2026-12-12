const OpsModules = {
  async renderThreatIntel(root) {
    const data = await API.get("/api/intel/families");
    const families = data.families || [];
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="shield-alert"></i> Ransomware Family Intelligence</div>
          <span class="muted-text">Curated Reference Profiles & MITRE ATT&CK Mapping</span>
        </div>
        <p class="muted-text" style="margin-bottom:14px">${esc(data.disclaimer)}</p>
        <div class="grid-2">
          ${families.map(f => `
            <div class="soc-panel" style="background:rgba(3, 23, 22, 0.78);margin:0">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
                <strong style="font-size:15px">${esc(f.name)}</strong>
                <span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span>
              </div>
              <div class="muted-text" style="margin-bottom:8px">First Seen: ${esc(f.first_seen)} · Encryption: <code>${esc(f.encryption)}</code></div>
              <div style="font-size:12px;margin-bottom:6px"><strong>Extensions:</strong> ${f.extensions.map(e => `<code>${esc(e)}</code>`).join(", ")} · <strong>Note:</strong> <code>${esc(f.ransom_note)}</code></div>
              <div style="font-size:12px;margin-bottom:8px;color:#96C5D9">${esc(f.characteristics)}</div>
              <div style="display:flex;flex-wrap:wrap;gap:6px">
                ${f.mitre_techniques.map(m => `<span class="badge badge-lime">${esc(m)}</span>`).join("")}
              </div>
            </div>`).join("")}
        </div>
      </div>`;
  },

  async renderAttackSimulation(root) {
    const [scData, history] = await Promise.all([
      API.get("/api/simulations/scenarios"),
      API.get("/api/simulations/history"),
    ]);

    root.innerHTML = `
      <div class="soc-panel" style="border-color:rgba(213,255,82,0.35)">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="flask-conical"></i> Controlled Attack Simulation Lab</div>
          <span class="badge badge-lime">Isolated Sandbox Only</span>
        </div>
        <p class="muted-text" style="margin-bottom:14px">${esc(scData.safety_guarantee)}</p>
        <div class="grid-3">
          ${scData.scenarios.map(s => `
            <div class="soc-panel" style="background:rgba(3, 23, 22, 0.78);margin:0;display:flex;flex-direction:column;justify-content:space-between">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:start;gap:8px;margin-bottom:6px">
                  <strong>${esc(s.name)}</strong>
                  <span class="badge badge-Medium">${esc(s.mitre)}</span>
                </div>
                <p class="muted-text" style="margin-bottom:12px">${esc(s.description)}</p>
              </div>
              <button class="btn-primary run-sim-btn" data-key="${esc(s.key)}">Run Safe Simulation</button>
            </div>`).join("")}
        </div>
      </div>
      <div id="sim-live-output"></div>
      <div class="soc-panel">
        <div class="panel-title" style="margin-bottom:12px">Simulation Execution History</div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Scenario</th><th>Events</th><th>Peak Risk</th><th>Contained</th><th>Analyst</th><th>Timestamp</th></tr></thead>
            <tbody>
              ${history.length ? history.map(h => `
                <tr>
                  <td><strong>${esc(h.scenario_name)}</strong></td>
                  <td>${h.events_generated}</td>
                  <td><strong class="accent-text">${h.peak_risk_score}</strong></td>
                  <td><span class="badge badge-Safe">${h.contained ? "Contained" : "Active"}</span></td>
                  <td>${esc(h.started_by)}</td>
                  <td>${fmtDate(h.started_at)}</td>
                </tr>`).join("") : `<tr><td colspan="6" class="muted-text">No simulations run yet. Select a scenario above to test live detection.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>`;

    root.querySelectorAll(".run-sim-btn").forEach(btn => {
      btn.addEventListener("click", async () => {
        const key = btn.getAttribute("data-key");
        btn.disabled = true;
        btn.textContent = "Running in Sandbox...";
        try {
          const res = await API.post("/api/simulations/run", { scenario_key: key });
          showToast(`Simulation completed (Peak Risk: ${res.peak_risk_score}).`);
          document.getElementById("sim-live-output").innerHTML = `
            <div class="soc-panel" style="border-color:#0C969C">
              <div class="panel-header">
                <div class="panel-title">Live Simulation Result: ${esc(res.scenario_name)}</div>
                <span class="badge badge-Critical">Peak Risk: ${res.peak_risk_score}</span>
              </div>
              ${res.measured_sandbox_entropy ? `<div class="muted-text" style="margin-bottom:8px">Measured Sandbox Dummy Entropy: <strong>${res.measured_sandbox_entropy} / 8.0</strong></div>` : ""}
              <div class="table-wrap">
                <table class="soc-table">
                  <thead><tr><th>Step</th><th>Phase</th><th>Description</th><th>Severity</th><th>Risk</th></tr></thead>
                  <tbody>
                    ${res.events.map(e => `
                      <tr>
                        <td>#${e.step}</td>
                        <td><code>${esc(e.event_type)}</code></td>
                        <td>${esc(e.description)}</td>
                        <td><span class="badge badge-${esc(e.severity)}">${esc(e.severity)}</span></td>
                        <td>${e.risk_score}</td>
                      </tr>`).join("")}
                  </tbody>
                </table>
              </div>
            </div>`;
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = "Run Safe Simulation";
        }
      });
    });
  },

  async renderDigitalTwin(root) {
    const graph = await API.get("/api/digital-twin/graph");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="share-2"></i> Digital Twin Security Visualization</div>
          <span class="muted-text">Click any node (SOC Core → Endpoint → Process → File) to inspect telemetry</span>
        </div>
        <div id="twin-canvas"></div>
        <div id="twin-inspector" class="soc-panel" style="background:rgba(3, 23, 22, 0.78);margin-top:14px;margin-bottom:0">
          <span class="muted-text">Select a node in the graph above to view details.</span>
        </div>
      </div>`;

    Charts.renderDigitalTwin("twin-canvas", graph, (node) => {
      document.getElementById("twin-inspector").innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <strong>${esc(node.label)} <span class="muted-text">(${esc(node.type)})</span></strong>
          <span class="badge badge-${esc(node.severity)}">${esc(node.severity)}</span>
        </div>
        <div class="muted-text">${esc(node.details)}</div>`;
    });
  },

  async renderThreatReplay(root) {
    const incidents = await API.get("/api/replay/incidents");
    let currentInc = incidents[0] || null;
    let stepIdx = 0;
    let timer = null;
    let speedMs = 1200;
    let replayState = "stopped"; // "stopped" | "playing" | "paused"

    const THREAT_ENGINES = [
      {
        name: "Behavioral Entropy Engine",
        icon: "activity",
        status: "Active",
        coverage: "T1486 · Data Encrypted for Impact",
        desc: "Monitors rapid file write bursts and Shannon entropy spikes (ΔH > 1.5) across user & system directories in real time.",
      },
      {
        name: "Process Lineage & CLI Analyzer",
        icon: "terminal",
        status: "Active",
        coverage: "T1059 / T1490 · Shadow Copy & Shell",
        desc: "Inspects parent-child process trees and command-line arguments for backup deletion (vssadmin, wbadmin) and script execution.",
      },
      {
        name: "Static ML Ensemble (RF + GB + IF)",
        icon: "cpu",
        status: "Active",
        coverage: "T1027 · Obfuscated Payloads",
        desc: "Evaluates PE headers, byte histograms, and section entropy using Random Forest, Gradient Boosting, and Isolation Forest.",
      },
      {
        name: "Predictive Early-Warning Scorer",
        icon: "zap",
        status: "Active",
        coverage: "Pre-Encryption Correlation",
        desc: "Fuses pre-encryption anomalies into an escalating risk score to trigger containment warnings before widespread damage.",
      },
      {
        name: "Network & Socket Guard",
        icon: "radio",
        status: "Active",
        coverage: "T1071 / T1021 · C2 & Lateral Movement",
        desc: "Tracks unexpected listening TCP ports, outbound C2 beacons, and lateral SMB/RDP scanning across monitored endpoints.",
      },
    ];

    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header" style="flex-wrap:wrap;gap:10px">
          <div class="panel-title">
            <i data-lucide="play-circle"></i> Threat Replay Engine
            <span id="replay-state-badge" class="badge badge-lime" style="margin-left:8px;font-size:10px;text-transform:uppercase">STOPPED</span>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <select id="replay-select" style="width:auto;max-width:260px">
              ${incidents.map((i, idx) => `<option value="${idx}">${esc(i.incident_code)} — ${esc(i.title)}</option>`).join("")}
            </select>
            <button id="replay-play" class="btn-primary" style="padding:7px 14px"><i data-lucide="play" style="width:14px;height:14px"></i> Start</button>
            <button id="replay-pause" class="btn-secondary" style="padding:7px 14px"><i data-lucide="pause" style="width:14px;height:14px"></i> Pause</button>
            <button id="replay-stop" class="btn-danger" style="padding:7px 14px"><i data-lucide="square" style="width:14px;height:14px"></i> Stop</button>
            <select id="replay-speed" style="width:auto">
              <option value="2000">0.5x Speed</option>
              <option value="1200" selected>1x Speed</option>
              <option value="600">2x Speed</option>
              <option value="300">4x Speed</option>
            </select>
          </div>
        </div>
        <div id="replay-stage"></div>
      </div>

      <!-- Threat Detection Engines Info Section -->
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="layers"></i> Threat Detection Engines &amp; Telemetry Pipeline</div>
          <span class="badge badge-safe">${THREAT_ENGINES.length} Engines Online</span>
        </div>
        <div class="grid-3">
          ${THREAT_ENGINES.map((eng, idx) => `
            <div class="soc-panel replay-engine-card" data-eng-idx="${idx}" style="background:rgba(3,23,22,0.78);margin:0;padding:16px;cursor:pointer" title="Click to load ${esc(eng.name)} in Threat Replay">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
                <div style="display:flex;align-items:center;gap:8px">
                  <i data-lucide="${eng.icon}" style="width:16px;height:16px;color:#0C969C"></i>
                  <strong style="font-size:13px">${esc(eng.name)}</strong>
                </div>
                <span class="badge badge-safe" style="font-size:10px">${eng.status}</span>
              </div>
              <div style="font-size:11px;color:#00E5A8;margin-bottom:6px;font-weight:600">${esc(eng.coverage)}</div>
              <p class="muted-text" style="font-size:12px;line-height:1.5">${esc(eng.desc)}</p>
            </div>`).join("")}
        </div>
      </div>`;

    const updateBadge = () => {
      const b = document.getElementById("replay-state-badge");
      if (!b) return;
      b.textContent = replayState.toUpperCase();
      b.className = `badge ${replayState === "playing" ? "badge-safe" : replayState === "paused" ? "badge-medium" : "badge-lime"}`;
    };

    const drawStage = () => {
      const stage = document.getElementById("replay-stage");
      if (!stage) return;
      updateBadge();
      if (!currentInc || !currentInc.steps || !currentInc.steps.length) {
        stage.innerHTML = `<div class="muted-text" style="padding:16px">No replayable steps for this incident.</div>`;
        return;
      }
      const visible = currentInc.steps.slice(0, stepIdx + 1);
      const latest = visible[visible.length - 1];
      stage.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
          <span>Target Endpoint: <strong>${esc(currentInc.endpoint)}</strong> · Step <strong>${stepIdx + 1}</strong> of <strong>${currentInc.steps.length}</strong></span>
          <span class="badge badge-${esc(latest.severity)}">Current Risk: ${latest.risk_score}</span>
        </div>
        <div class="bar-meter" style="margin-bottom:16px">
          <div class="bar-meter-fill" style="width:${((stepIdx + 1) / currentInc.steps.length) * 100}%"></div>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px">
          ${visible.map(s => `
            <div style="padding:12px;background:rgba(3, 23, 22, 0.78);border-left:3px solid ${s.severity === 'Critical' ? '#FF4D5E' : '#0C969C'};border-radius:8px;display:flex;justify-content:space-between;align-items:center;gap:12px">
              <div>
                <strong>[${esc(s.timestamp)}] ${esc(s.phase)}</strong>
                <div class="muted-text">${esc(s.description)}</div>
              </div>
              <span class="badge badge-${esc(s.severity)}">${esc(s.severity)}</span>
            </div>`).join("")}
        </div>`;
    };

    const stopTimer = () => {
      if (timer) { clearInterval(timer); timer = null; }
    };

    const startPlayback = () => {
      stopTimer();
      if (!currentInc || !currentInc.steps || !currentInc.steps.length) return;
      if (stepIdx >= currentInc.steps.length - 1) {
        stepIdx = 0;
        drawStage();
      }
      replayState = "playing";
      updateBadge();
      timer = setInterval(() => {
        if (!currentInc || stepIdx >= currentInc.steps.length - 1) {
          stopTimer();
          replayState = "stopped";
          updateBadge();
          return;
        }
        stepIdx++;
        drawStage();
      }, speedMs);
    };

    document.getElementById("replay-select").addEventListener("change", (e) => {
      stopTimer();
      replayState = "stopped";
      currentInc = incidents[Number(e.target.value)];
      stepIdx = 0;
      drawStage();
    });
    document.getElementById("replay-speed").addEventListener("change", (e) => {
      speedMs = Number(e.target.value);
      if (replayState === "playing") {
        startPlayback();
      }
    });
    document.getElementById("replay-play").addEventListener("click", startPlayback);
    document.getElementById("replay-pause").addEventListener("click", () => {
      stopTimer();
      replayState = "paused";
      updateBadge();
    });
    document.getElementById("replay-stop").addEventListener("click", () => {
      stopTimer();
      replayState = "stopped";
      stepIdx = 0;
      drawStage();
    });

    root.querySelectorAll(".replay-engine-card").forEach(card => {
      card.addEventListener("click", () => {
        const engName = THREAT_ENGINES[Number(card.getAttribute("data-eng-idx"))]?.name;
        const matchIdx = incidents.findIndex(inc => inc.endpoint === engName);
        if (matchIdx >= 0) {
          document.getElementById("replay-select").value = String(matchIdx);
          currentInc = incidents[matchIdx];
          stepIdx = 0;
          drawStage();
          startPlayback();
        }
      });
    });

    drawStage();
    if (window.lucide) lucide.createIcons();
  },
};
