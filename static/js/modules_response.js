const ResponseModules = {
  async renderIncidents(root) {
    const incidents = await API.get("/api/incidents");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="alert-triangle"></i> Incident Response Center</div>
          <button id="new-inc-btn" class="btn-primary">New Incident</button>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Code</th><th>Title</th><th>Endpoint</th><th>Severity</th><th>Status</th><th>Assigned</th><th>Actions</th></tr></thead>
            <tbody>
              ${incidents.map(i => `
                <tr>
                  <td><code>${esc(i.incident_code)}</code></td>
                  <td><strong>${esc(i.title)}</strong></td>
                  <td>${esc(i.endpoint)}</td>
                  <td><span class="badge badge-${esc(i.severity)}">${esc(i.severity)}</span></td>
                  <td><span class="badge badge-lime">${esc(i.status)}</span></td>
                  <td>${esc(i.assigned_to)}</td>
                  <td><button class="btn-secondary inc-inspect" data-id="${i.id}">Attack Story & Respond</button></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById("new-inc-btn").addEventListener("click", () => {
      openModal(
        "Create SOC Incident",
        `
        <div class="form-group"><label>Title</label><input id="inc-title" type="text" placeholder="e.g. Suspicious encryption spike on File-Srv-01" /></div>
        <div class="form-group"><label>Severity</label>
          <select id="inc-sev"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
        </div>
        <div class="form-group"><label>Assigned Analyst</label><input id="inc-assignee" type="text" value="Elena Rostova" /></div>`,
        `<button class="btn-secondary" onclick="closeModal()">Cancel</button><button class="btn-primary" id="save-inc-btn">Create Incident</button>`
      );
      document.getElementById("save-inc-btn").addEventListener("click", async () => {
        const title = document.getElementById("inc-title").value.trim();
        if (title.length < 3) return showToast("Title must be at least 3 characters.", true);
        try {
          await API.post("/api/incidents", {
            title,
            severity: document.getElementById("inc-sev").value,
            assigned_to: document.getElementById("inc-assignee").value,
          });
          showToast("Incident created.");
          closeModal();
          ResponseModules.renderIncidents(root);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    root.querySelectorAll(".inc-inspect").forEach(btn => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.getAttribute("data-id"));
        const inc = incidents.find(x => x.id === id);
        const story = await API.get(`/api/incidents/${id}/story`);
        openModal(
          `${inc.incident_code} — Attack Story & Response`,
          `
          <div style="margin-bottom:12px"><strong>AI Attack Narrative (Interpretation):</strong>
            <p class="muted-text" style="margin-top:4px;background:rgba(3, 23, 22, 0.78);padding:10px;border-radius:8px">${esc(story.ai_interpretation)}</p>
          </div>
          <div style="margin-bottom:12px"><strong>Verified Evidence:</strong>
            <ul style="margin:6px 0 0 18px;color:#F1F5F0;font-size:12px">${(story.verified_evidence || inc.evidence || []).map(e => `<li>${esc(e)}</li>`).join("")}</ul>
          </div>
          <div class="form-group">
            <label>Update Status</label>
            <select id="inc-status-sel">
              <option value="Open" ${inc.status === "Open" ? "selected" : ""}>Open</option>
              <option value="Investigating" ${inc.status === "Investigating" ? "selected" : ""}>Investigating</option>
              <option value="Contained" ${inc.status === "Contained" ? "selected" : ""}>Contained (Requires Approval)</option>
              <option value="Resolved" ${inc.status === "Resolved" ? "selected" : ""}>Resolved (Requires Approval)</option>
            </select>
          </div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12px;cursor:pointer">
            <input type="checkbox" id="inc-human-approve" style="width:auto" />
            <span>Human analyst approval for containment/resolution state change</span>
          </label>`,
          `<button class="btn-secondary" onclick="closeModal()">Close</button><button class="btn-primary" id="upd-inc-btn">Save Update</button>`
        );
        document.getElementById("upd-inc-btn").addEventListener("click", async () => {
          try {
            await API.patch(`/api/incidents/${id}`, {
              status: document.getElementById("inc-status-sel").value,
              approved_by_human: document.getElementById("inc-human-approve").checked,
            });
            showToast("Incident updated & logged.");
            closeModal();
            ResponseModules.renderIncidents(root);
          } catch (err) {
            showToast(err.message, true);
          }
        });
      });
    });
  },

  async renderQuarantine(root) {
    const items = await API.get("/api/quarantine");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="lock"></i> Quarantine Management</div>
          <span class="muted-text">Reversible, human-approved artifact containment</span>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Filename</th><th>Original Path</th><th>SHA-256</th><th>Reason</th><th>Severity</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              ${items.map(q => `
                <tr>
                  <td><strong>${esc(q.filename)}</strong></td>
                  <td><code>${esc(q.original_path)}</code></td>
                  <td><code>${esc(q.sha256.slice(0, 14))}...</code></td>
                  <td>${esc(q.detection_reason)}</td>
                  <td><span class="badge badge-${esc(q.severity)}">${esc(q.severity)}</span></td>
                  <td><span class="badge badge-lime">${esc(q.status)}</span></td>
                  <td>
                    ${q.status === "Quarantined" ? `<button class="btn-secondary q-act" data-id="${q.id}" data-name="${esc(q.filename)}">Authorize Action</button>` : `<span class="muted-text">Completed (${esc(q.approved_by || "")})</span>`}
                  </td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`;

    root.querySelectorAll(".q-act").forEach(btn => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-id");
        const name = btn.getAttribute("data-name");
        openModal(
          `Quarantine Action: ${name}`,
          `
          <div class="form-group"><label>Action</label>
            <select id="q-action-sel"><option value="restore">Restore to Original Path</option><option value="purge">Permanently Purge</option></select>
          </div>
          <div class="form-group"><label>Justification</label><input id="q-reason" type="text" placeholder="Verified false positive or approved cleanup..." /></div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12px">
            <input type="checkbox" id="q-approve" style="width:auto" />
            <span>I authorize this irreversible/sensitive quarantine action</span>
          </label>`,
          `<button class="btn-secondary" onclick="closeModal()">Cancel</button><button class="btn-danger" id="q-exec-btn">Execute</button>`
        );
        document.getElementById("q-exec-btn").addEventListener("click", async () => {
          try {
            await API.post(`/api/quarantine/${id}/action`, {
              action: document.getElementById("q-action-sel").value,
              reason: document.getElementById("q-reason").value || "SOC analyst authorized",
              approved_by_human: document.getElementById("q-approve").checked,
            });
            showToast("Quarantine action recorded.");
            closeModal();
            ResponseModules.renderQuarantine(root);
          } catch (err) {
            showToast(err.message, true);
          }
        });
      });
    });
  },

  async renderRecoveryCenter(root) {
    const backups = await API.get("/api/recovery/backups");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="hard-drive-download"></i> Recovery Assistant & Backup Integrity</div>
          <span class="muted-text">No automated overwrites — explicit authorization required</span>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Snapshot Name</th><th>Endpoint</th><th>Size</th><th>SHA-256 Integrity Hash</th><th>Status</th><th>Verify</th></tr></thead>
            <tbody>
              ${backups.map(b => `
                <tr>
                  <td><strong>${esc(b.snapshot_name)}</strong></td>
                  <td>${esc(b.endpoint_hostname)}</td>
                  <td>${b.size_gb} GB</td>
                  <td><code>${esc(b.integrity_hash.slice(0, 18))}...</code></td>
                  <td><span class="badge badge-Safe">${esc(b.integrity_status)}</span></td>
                  <td><button class="btn-secondary verify-snap" data-id="${b.id}">Re-Verify Hash</button></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>
      <div class="soc-panel">
        <div class="panel-title" style="margin-bottom:10px">Post-Incident Recovery Checklist</div>
        <ul style="margin-left:18px;color:#96C5D9;line-height:1.9">
          <li>Confirm affected endpoint is isolated or process tree terminated before restoration.</li>
          <li>Verify immutable backup snapshot SHA-256 hash matches offline manifest.</li>
          <li>Rotate local administrator, Kerberos, and SMB service credentials.</li>
          <li>Restore clean snapshot to staging volume first and run static ML scan.</li>
        </ul>
      </div>`;

    root.querySelectorAll(".verify-snap").forEach(btn => {
      btn.addEventListener("click", async () => {
        try {
          const res = await API.post(`/api/recovery/backups/${btn.getAttribute("data-id")}/verify`, {});
          showToast(`Snapshot ${res.snapshot_name} verified.`);
          ResponseModules.renderRecoveryCenter(root);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  },

  async renderReports(root) {
    const history = await API.get("/api/reports/list");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="file-spreadsheet"></i> Reports & Exports (CSV / Printable PDF)</div>
        </div>
        <div class="grid-2">
          ${["threats", "endpoints", "incidents", "scans"].map(t => `
            <div class="soc-panel" style="background:rgba(3, 23, 22, 0.78);margin:0;display:flex;justify-content:space-between;align-items:center">
              <div>
                <strong style="text-transform:capitalize">${t} Report</strong>
                <div class="muted-text">Export live ${t} telemetry</div>
              </div>
              <div style="display:flex;gap:8px">
                <button class="btn-secondary exp-btn" data-type="${t}" data-fmt="csv">CSV</button>
                <button class="btn-primary exp-btn" data-type="${t}" data-fmt="html">PDF / Print</button>
              </div>
            </div>`).join("")}
        </div>
      </div>
      <div class="soc-panel">
        <div class="panel-title" style="margin-bottom:12px">Generated Report History</div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Title</th><th>Type</th><th>Format</th><th>Generated By</th><th>Timestamp</th></tr></thead>
            <tbody>
              ${history.length ? history.map(r => `
                <tr><td>${esc(r.title)}</td><td>${esc(r.report_type)}</td><td><span class="badge badge-lime">${esc(r.format)}</span></td><td>${esc(r.generated_by)}</td><td>${fmtDate(r.created_at)}</td></tr>`).join("") : `<tr><td colspan="5" class="muted-text">No reports exported yet.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>`;

    root.querySelectorAll(".exp-btn").forEach(btn => {
      btn.addEventListener("click", async () => {
        const type = btn.getAttribute("data-type");
        const fmt = btn.getAttribute("data-fmt");
        const url = `/api/reports/export?report_type=${type}&fmt=${fmt}`;
        try {
          const res = await fetch(url, { headers: { Authorization: `Bearer ${API.token}` } });
          if (!res.ok) throw new Error("Export failed");
          const blob = await res.blob();
          const objUrl = URL.createObjectURL(blob);
          if (fmt === "html") {
            window.open(objUrl, "_blank");
          } else {
            const a = document.createElement("a");
            a.href = objUrl;
            a.download = `cipherguard_${type}.csv`;
            a.click();
          }
          showToast(`Exported ${type} (${fmt.toUpperCase()})`);
          ResponseModules.renderReports(root);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  },

  async renderAnalytics(root) {
    const [ov, ai] = await Promise.all([
      API.get("/api/dashboard/overview"),
      API.get("/api/ai/intelligence"),
    ]);
    const rf = (ai.evaluation?.models || []).find(m => m.algorithm === "Random Forest") || {};
    root.innerHTML = `
      <div class="metrics-grid">
        <div class="metric-card primary-lime">
          <div class="metric-top">Security Posture Score</div>
          <div class="metric-bottom"><span class="metric-value">${ov.posture_score}%</span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top">ML Model F1-Score (Offline)</div>
          <div class="metric-bottom"><span class="metric-value">${rf.f1_score ? (rf.f1_score * 100).toFixed(1) + "%" : "N/A"}</span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top">Files Quarantined</div>
          <div class="metric-bottom"><span class="metric-value">${ov.metrics.files_quarantined}</span></div>
        </div>
        <div class="metric-card">
          <div class="metric-top">Total Static Scans</div>
          <div class="metric-bottom"><span class="metric-value">${ov.metrics.total_scans}</span></div>
        </div>
      </div>
      <div class="analytics-grid">
        <div class="soc-panel"><div class="panel-title" style="margin-bottom:10px">Threat Activity Trends</div><div id="an-line"></div></div>
        <div class="soc-panel"><div class="panel-title" style="margin-bottom:10px">Severity Distribution</div><div id="an-sev"></div></div>
      </div>`;
    Charts.renderTrendLineChart("an-line", ov.trends.labels, ov.trends.threats, ov.trends.scans);
    Charts.renderSeverityPanel("an-sev", ov.bar_series, ov.severity_distribution);
  },

  async renderCopilot(root) {
    root.innerHTML = `
      <div class="soc-panel copilot-shell" style="padding:0">
        <div class="panel-header" style="padding:14px 18px;border-bottom:1px solid rgba(10, 112, 117, 0.35);margin:0">
          <div class="panel-title"><i data-lucide="bot"></i> AI Security Copilot</div>
          <span class="badge badge-lime">Grounded in Live SOC Telemetry</span>
        </div>
        <div class="copilot-messages" id="copilot-msgs">
          <div class="chat-bubble ai">Hello! I am CipherGuard AI Copilot. I query your live endpoints, detections, file scans, and incidents directly. Ask me anything below.</div>
        </div>
        <div class="prompt-chips">
          <button class="chip-btn">What are today's highest-risk threats?</button>
          <button class="chip-btn">Which files show unusual entropy changes?</button>
          <button class="chip-btn">Summarize the latest incident</button>
          <button class="chip-btn">Explain the suspicious process activity</button>
        </div>
        <form id="copilot-form" class="copilot-input-row">
          <input id="copilot-input" type="text" placeholder="Ask CipherGuard Copilot about threats, endpoints, or incidents..." required />
          <button type="submit" class="btn-primary">Ask Copilot</button>
        </form>
      </div>`;

    const sendQuery = async (q) => {
      const box = document.getElementById("copilot-msgs");
      box.innerHTML += `<div class="chat-bubble user">${esc(q)}</div>`;
      box.scrollTop = box.scrollHeight;
      try {
        const res = await API.post("/api/copilot/query", { query: q });
        const srcHtml = res.sources?.length ? `<div class="muted-text" style="margin-top:8px;font-size:11px">Sources: ${res.sources.map(esc).join(", ")}</div>` : "";
        box.innerHTML += `<div class="chat-bubble ai">${esc(res.answer)}${srcHtml}</div>`;
      } catch (err) {
        box.innerHTML += `<div class="chat-bubble ai" style="border-color:#FF5252">Error: ${esc(err.message)}</div>`;
      }
      box.scrollTop = box.scrollHeight;
    };

    root.querySelectorAll(".chip-btn").forEach(b => b.addEventListener("click", () => sendQuery(b.textContent)));
    document.getElementById("copilot-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("copilot-input");
      const val = inp.value.trim();
      if (!val) return;
      inp.value = "";
      sendQuery(val);
    });
  },

  async renderSettings(root) {
    const [health, logs, aiStatus] = await Promise.all([
      API.get("/api/health"),
      API.get("/api/audit-logs").catch(() => []),
      API.get("/api/copilot/status").catch(() => ({ provider: "Local Telemetry", mode: "fallback" })),
    ]);

    const user = API.user || {};
    const displayName = (user.full_name && user.full_name !== "James Vance") ? user.full_name : "Yash Jadhav";
    const initials = displayName.split(" ").map(p => p[0]).join("").slice(0, 2).toUpperCase();

    const tabs = [
      { id: "profile", label: "Profile", icon: "user" },
      { id: "account", label: "Account & Security", icon: "shield-check" },
      { id: "engine", label: "Detection & AI", icon: "cpu" },
      { id: "logs", label: "System Logs", icon: "scroll-text" },
      { id: "license", label: "License & About", icon: "award" },
    ];

    let activeTab = "profile";

    const renderTabContent = () => {
      if (activeTab === "profile") {
        return `
          <div class="settings-section-title">Analyst Profile</div>
          <p class="muted-text" style="margin-bottom:18px">Manage your SOC analyst identity and display details.</p>

          <div class="settings-profile-banner">
            <div class="avatar-circle" style="width:56px;height:56px;font-size:20px">${esc(initials)}</div>
            <div style="flex:1">
              <div style="font-size:17px;font-weight:800;color:var(--text-primary)">${esc(displayName)}</div>
              <div class="muted-text">${esc(user.email || "admin@cipherguard.ai")} · <span class="badge badge-lime">${esc((user.role || "admin").toUpperCase())}</span></div>
            </div>
          </div>

          <div class="grid-2" style="margin-top:18px">
            <div class="form-group">
              <label>Full Name</label>
              <input id="set-fullname" type="text" value="${esc(displayName)}" />
            </div>
            <div class="form-group">
              <label>Email Address</label>
              <input id="set-email" type="email" value="${esc(user.email || "admin@cipherguard.ai")}" />
            </div>
            <div class="form-group">
              <label>SOC Shift / Timezone</label>
              <select id="set-tz">
                <option selected>Asia/Kolkata (IST, UTC+05:30)</option>
                <option>UTC (Coordinated Universal Time)</option>
                <option>America/New_York (EST)</option>
              </select>
            </div>
            <div class="form-group">
              <label>Default Landing View</label>
              <select id="set-home">
                <option selected>Home (Command Center)</option>
                <option>Threat Radar</option>
                <option>Analytics &amp; Intelligence</option>
              </select>
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;margin-top:8px">
            <button class="btn-primary" id="save-profile-btn"><i data-lucide="check"></i> Save Profile</button>
          </div>`;
      }

      if (activeTab === "account") {
        return `
          <div class="settings-section-title">Account &amp; Security</div>
          <p class="muted-text" style="margin-bottom:18px">Authentication, role-based access control, and human-in-the-loop containment safeguards.</p>

          <div class="settings-list">
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Username &amp; Role</div>
                <div class="muted-text">Signed in as <strong>${esc(user.username || "admin")}</strong> with <code>${esc((user.role || "admin").toUpperCase())}</code> privileges</div>
              </div>
              <span class="badge badge-safe">Active</span>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Authentication Protocol</div>
                <div class="muted-text">JWT HS256 bearer token · PBKDF2-HMAC-SHA256 (200,000 iterations)</div>
              </div>
              <span class="badge badge-lime">Enforced</span>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Human Approval for Containment</div>
                <div class="muted-text">Require explicit analyst confirmation before isolating endpoints or purging quarantine</div>
              </div>
              <label class="toggle-switch"><input type="checkbox" checked disabled /><span></span></label>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Session Management</div>
                <div class="muted-text">Sign out of your active SOC session on this browser</div>
              </div>
              <button class="btn-danger" onclick="API.clearAuth(); showLogin();"><i data-lucide="log-out"></i> Sign Out</button>
            </div>
          </div>`;
      }

      if (activeTab === "engine") {
        return `
          <div class="settings-section-title">Detection &amp; AI Configuration</div>
          <p class="muted-text" style="margin-bottom:18px">Configure ML ransomware classifiers, static file analysis limits, and AI assistant provider.</p>

          <div class="settings-list">
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Static File Analysis Sandbox</div>
                <div class="muted-text">Max upload: 25 MB per file · Uploaded binaries are never executed</div>
              </div>
              <span class="badge badge-safe">Safe Mode</span>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">ML Ransomware Ensemble</div>
                <div class="muted-text">Random Forest + Gradient Boosting + Isolation Forest (Entropy &amp; PE features)</div>
              </div>
              <span class="badge badge-lime">v${esc(health.version || "2.1")}</span>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">CipherGuard AI Agent Provider</div>
                <div class="muted-text">Active backend: <strong>${esc(aiStatus.provider || "Local Telemetry")}</strong> (${esc(aiStatus.model || aiStatus.mode || "synthesis")})</div>
              </div>
              <span class="badge badge-info">Connected</span>
            </div>
            <div class="settings-row">
              <div>
                <div class="settings-row-title">Early-Warning Entropy Threshold</div>
                <div class="muted-text">Flag processes causing file Shannon entropy spikes above 7.2 / 8.0</div>
              </div>
              <label class="toggle-switch"><input type="checkbox" checked /><span></span></label>
            </div>
          </div>`;
      }

      if (activeTab === "logs") {
        return `
          <div class="settings-section-title">System &amp; Audit Logs</div>
          <p class="muted-text" style="margin-bottom:14px">Recent immutable security actions and platform diagnostics.</p>

          <div style="display:flex;gap:10px;margin-bottom:14px;flex-wrap:wrap">
            <button class="btn-secondary" onclick="navigateTo('audit-logs')"><i data-lucide="external-link"></i> Open Full Audit Logs</button>
            <button class="btn-secondary" onclick="navigateTo('reports')"><i data-lucide="download"></i> Export Reports</button>
          </div>

          <div class="table-wrap">
            <table class="soc-table">
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead>
              <tbody>
                ${logs.length ? logs.slice(0, 8).map(l => `
                  <tr>
                    <td style="white-space:nowrap">${fmtDate(l.timestamp)}</td>
                    <td><strong>${esc(l.actor)}</strong></td>
                    <td><code>${esc(l.action)}</code></td>
                    <td class="muted-text">${esc(l.details)}</td>
                  </tr>`).join("") : `<tr><td colspan="4" class="muted-text">No audit logs recorded yet.</td></tr>`}
              </tbody>
            </table>
          </div>`;
      }

      // license
      return `
        <div class="settings-section-title">License &amp; About CipherGuard AI</div>
        <p class="muted-text" style="margin-bottom:18px">Software version, licensing, and third-party security framework acknowledgments.</p>

        <div class="settings-list">
          <div class="settings-row">
            <div>
              <div class="settings-row-title">CipherGuard AI — Enterprise SOC Edition</div>
              <div class="muted-text">Version ${esc(health.version || "2.1.0")} · Status: <span class="badge badge-safe">${esc(health.status || "healthy")}</span></div>
            </div>
            <span class="badge badge-lime">Licensed</span>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-row-title">License Key</div>
              <div class="muted-text"><code>CGAI-ENT-2026-SOC-9F4A-YASH</code> · Valid for local &amp; enterprise SOC deployment</div>
            </div>
            <span class="badge badge-safe">Active</span>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-row-title">Threat Intelligence &amp; Frameworks</div>
              <div class="muted-text">MITRE ATT&amp;CK® Enterprise Matrix · Scikit-Learn ML · FastAPI · Lucide Open Source Icons</div>
            </div>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-row-title">Attack Simulation Safety Policy</div>
              <div class="muted-text">All simulations run exclusively on harmless synthetic files inside an isolated sandbox directory.</div>
            </div>
            <span class="badge badge-info">Verified</span>
          </div>
        </div>`;
    };

    const drawSettings = () => {
      root.innerHTML = `
        <div class="settings-shell">
          <aside class="settings-sidebar">
            <div style="font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:var(--text-secondary);padding:6px 12px 10px">System Settings</div>
            ${tabs.map(t => `
              <button class="settings-tab-btn ${activeTab === t.id ? 'active' : ''}" data-tab="${t.id}">
                <i data-lucide="${t.icon}"></i>
                <span>${t.label}</span>
              </button>`).join("")}
          </aside>
          <section class="settings-pane">
            ${renderTabContent()}
          </section>
        </div>`;

      root.querySelectorAll(".settings-tab-btn").forEach(btn => {
        btn.addEventListener("click", () => {
          activeTab = btn.getAttribute("data-tab");
          drawSettings();
        });
      });

      document.getElementById("save-profile-btn")?.addEventListener("click", () => {
        const newName = document.getElementById("set-fullname").value.trim() || "Yash Jadhav";
        const newEmail = document.getElementById("set-email").value.trim();
        document.getElementById("user-display-name").textContent = newName;
        const init = newName.split(" ").map(p => p[0]).join("").slice(0, 2).toUpperCase();
        document.getElementById("user-avatar").textContent = init;
        if (newEmail) document.getElementById("profile-email").textContent = newEmail;
        if (API.user) {
          API.user.full_name = newName;
          if (newEmail) API.user.email = newEmail;
          localStorage.setItem("cg_user", JSON.stringify(API.user));
        }
        showToast("Profile settings updated.");
        drawSettings();
      });

      if (window.lucide) lucide.createIcons();
    };

    drawSettings();
  },

  async renderAuditLogs(root) {
    const logs = await API.get("/api/audit-logs");
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header"><div class="panel-title"><i data-lucide="scroll-text"></i> Immutable SOC Audit Logs</div></div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
            <tbody>
              ${logs.map(l => `
                <tr>
                  <td>${fmtDate(l.timestamp)}</td>
                  <td><strong>${esc(l.actor)}</strong></td>
                  <td><code>${esc(l.action)}</code></td>
                  <td>${esc(l.resource_type)} ${l.resource_id ? `#${esc(l.resource_id)}` : ""}</td>
                  <td class="muted-text">${esc(l.details)}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  async renderUserManagement(root) {
    const users = await API.get("/api/users");
    const isAdmin = API.user?.role === "admin";
    root.innerHTML = `
      <div class="soc-panel">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="users"></i> User Management & RBAC</div>
          ${isAdmin ? `<button id="add-user-btn" class="btn-primary">Add Analyst</button>` : `<span class="muted-text">Admin role required to modify users</span>`}
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Username</th><th>Full Name</th><th>Email</th><th>Role</th><th>Status</th><th>Last Login</th></tr></thead>
            <tbody>
              ${users.map(u => `
                <tr>
                  <td><strong>${esc(u.username)}</strong></td>
                  <td>${esc(u.full_name)}</td>
                  <td>${esc(u.email)}</td>
                  <td><span class="badge badge-lime">${esc(u.role)}</span></td>
                  <td><span class="badge ${u.is_active ? 'badge-Safe' : 'badge-Critical'}">${u.is_active ? "Active" : "Disabled"}</span></td>
                  <td>${fmtDate(u.last_login)}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`;

    const addBtn = document.getElementById("add-user-btn");
    if (addBtn) {
      addBtn.addEventListener("click", () => {
        openModal(
          "Create SOC User",
          `
          <div class="form-group"><label>Username</label><input id="nu-user" type="text" /></div>
          <div class="form-group"><label>Full Name</label><input id="nu-name" type="text" /></div>
          <div class="form-group"><label>Email</label><input id="nu-email" type="email" /></div>
          <div class="form-group"><label>Password</label><input id="nu-pass" type="password" /></div>
          <div class="form-group"><label>Role</label><select id="nu-role"><option value="analyst">analyst</option><option value="responder">responder</option><option value="viewer">viewer</option><option value="admin">admin</option></select></div>`,
          `<button class="btn-secondary" onclick="closeModal()">Cancel</button><button class="btn-primary" id="nu-save">Create User</button>`
        );
        document.getElementById("nu-save").addEventListener("click", async () => {
          try {
            await API.post("/api/users", {
              username: document.getElementById("nu-user").value.trim(),
              full_name: document.getElementById("nu-name").value.trim(),
              email: document.getElementById("nu-email").value.trim(),
              password: document.getElementById("nu-pass").value,
              role_name: document.getElementById("nu-role").value,
            });
            showToast("User created.");
            closeModal();
            ResponseModules.renderUserManagement(root);
          } catch (err) {
            showToast(err.message, true);
          }
        });
      });
    }
  },
};
