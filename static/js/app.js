const NAV_SECTIONS = [
  {
    section: "MAIN",
    items: [
      { id: "home", label: "Home", icon: "layout-grid" },
      { id: "threat-radar", label: "Threat Radar", icon: "radar" },
      { id: "endpoints", label: "Endpoints", icon: "monitor" },
    ],
  },
  {
    section: "DETECTION",
    items: [
      { id: "file-scanner", label: "File Scanner", icon: "file-search" },
      { id: "behavioral-analysis", label: "Behavioral Analysis", icon: "activity" },
      { id: "early-warning", label: "Early Warning", icon: "zap" },
      { id: "ai-intelligence", label: "AI Intelligence", icon: "cpu" },
    ],
  },
  {
    section: "THREAT OPS",
    items: [
      { id: "threat-intelligence", label: "Threat Intel", icon: "shield-alert" },
      { id: "attack-simulation", label: "Attack Simulation", icon: "flask-conical" },
      { id: "digital-twin", label: "Digital Twin", icon: "share-2" },
      { id: "threat-replay", label: "Threat Replay", icon: "play-circle" },
    ],
  },
  {
    section: "RESPONSE",
    items: [
      { id: "incidents", label: "Incidents", icon: "alert-triangle" },
      { id: "quarantine", label: "Quarantine", icon: "lock" },
      { id: "recovery-center", label: "Recovery Center", icon: "hard-drive-download" },
    ],
  },
  {
    section: "ANALYTICS",
    items: [
      { id: "reports", label: "Reports", icon: "file-spreadsheet" },
      { id: "analytics", label: "Analytics", icon: "bar-chart-2" },
    ],
  },
  {
    section: "SYSTEM",
    items: [
      { id: "audit-logs", label: "Audit Logs", icon: "scroll-text" },
      { id: "user-management", label: "User Management", icon: "users" },
      { id: "settings", label: "Settings", icon: "settings" },
    ],
  },
];

let currentModule = "home";
let currentDays = 7;

function buildSidebar() {
  const nav = document.getElementById("sidebar-nav");
  nav.innerHTML = NAV_SECTIONS.map(sec => `
    ${sec.section && sec.section !== "MAIN" ? `<div class="nav-section-label">${sec.section}</div>` : ""}
    ${sec.items.map(it => `
      <button class="nav-item ${it.id === currentModule ? 'active' : ''}" data-module="${it.id}" title="${it.label}">
        <span class="nav-icon"><i data-lucide="${it.icon}"></i></span>
        <span class="nav-label">${it.label}</span>
      </button>`).join("")}
  `).join("");

  document.querySelectorAll(".nav-item[data-module]").forEach(btn => {
    btn.addEventListener("click", () => navigateTo(btn.getAttribute("data-module")));
  });
  if (window.lucide) lucide.createIcons();
}

async function navigateTo(moduleId) {
  currentModule = moduleId;
  document.querySelectorAll(".nav-item[data-module]").forEach(b => {
    b.classList.toggle("active", b.getAttribute("data-module") === moduleId);
  });

  for (const sec of NAV_SECTIONS) {
    const found = sec.items.find(i => i.id === moduleId);
    if (found) {
      const bs = document.getElementById("breadcrumb-section");
      const bp = document.getElementById("breadcrumb-page");
      if (bs) bs.textContent = sec.section;
      if (bp) bp.textContent = found.label;
      break;
    }
  }
  if (moduleId === "settings") {
    const bs = document.getElementById("breadcrumb-section");
    const bp = document.getElementById("breadcrumb-page");
    if (bs) bs.textContent = "SYSTEM";
    if (bp) bp.textContent = "Settings";
  }

  const root = document.getElementById("module-content");
  root.innerHTML = `<div class="metrics-grid"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>`;

  try {
    switch (moduleId) {
      case "home": await renderHome(root); break;
      case "threat-radar": await DetectionModules.renderThreatRadar(root); break;
      case "endpoints": await DetectionModules.renderEndpoints(root); break;
      case "file-scanner": await DetectionModules.renderFileScanner(root); break;
      case "behavioral-analysis": await DetectionModules.renderBehavioralAnalysis(root); break;
      case "early-warning": await DetectionModules.renderEarlyWarning(root); break;
      case "ai-intelligence": await DetectionModules.renderAIIntelligence(root); break;
      case "threat-intelligence": await OpsModules.renderThreatIntel(root); break;
      case "attack-simulation": await OpsModules.renderAttackSimulation(root); break;
      case "digital-twin": await OpsModules.renderDigitalTwin(root); break;
      case "threat-replay": await OpsModules.renderThreatReplay(root); break;
      case "incidents": await ResponseModules.renderIncidents(root); break;
      case "quarantine": await ResponseModules.renderQuarantine(root); break;
      case "recovery-center": await ResponseModules.renderRecoveryCenter(root); break;
      case "reports": await ResponseModules.renderReports(root); break;
      case "analytics": await renderAnalyticsPage(root); break;
      case "settings": await ResponseModules.renderSettings(root); break;
      case "audit-logs": await ResponseModules.renderAuditLogs(root); break;
      case "user-management": await ResponseModules.renderUserManagement(root); break;
      default: await renderHome(root);
    }
  } catch (err) {
    root.innerHTML = `<div class="soc-panel"><div style="display:flex;align-items:center;gap:10px"><i data-lucide="alert-circle" style="color:#FF5252"></i><strong style="color:#FF5252">Error loading module</strong></div><p class="muted-text" style="margin-top:8px">${esc(err.message)}</p></div>`;
  }
  root.classList.remove("animate-in");
  void root.offsetWidth;
  root.classList.add("animate-in");
  if (window.lucide) lucide.createIcons();
}

/* ── HOME PAGE ─────────────────────────────────────────────── */
async function renderHome(root) {
  const ov = await API.get(`/api/dashboard/overview?days=${currentDays}`);

  const m = ov.metrics;
  const posture = ov.posture_score || 0;

  const tlHtml = (ov.timeline || []).map(ev => `
    <div class="timeline-node" onclick="navigateTo('incidents')">
      <div class="timeline-callout sev-${esc(ev.severity)}">${esc(ev.title)}</div>
      <div class="timeline-stem"></div>
      <div class="timeline-dot"></div>
      <span class="timeline-time-pill">${esc(ev.time)}</span>
    </div>`).join("");

  root.innerHTML = `
    <!-- Hero Section -->
    <div class="home-hero">
      <div class="hero-bg-rings"></div>
      <span class="float-tag t1"><i data-lucide="alert-circle" style="width:11px;height:11px"></i> THREAT ACTIVE</span>
      <span class="float-tag t2"><i data-lucide="lock" style="width:11px;height:11px"></i> PROTECTED</span>
      <span class="float-tag t3"><i data-lucide="eye" style="width:11px;height:11px"></i> MONITORING</span>
      <span class="float-tag t4"><i data-lucide="shield-check" style="width:11px;height:11px"></i> AI GUARD</span>

      <div class="hero-pill">
        <span class="pulse-dot"></span>
        REAL-TIME RANSOMWARE DETECTION &amp; EARLY-WARNING SYSTEM
      </div>
      <h1 class="hero-title">Detect <span class="accent-text">Ransomware</span> Before<br>Encryption Begins.</h1>
      <p class="hero-sub">${esc(ov.ai_summary)}</p>
      <div class="hero-actions">
        <button class="btn-primary" onclick="navigateTo('early-warning')">
          <i data-lucide="zap"></i> View Early Warnings
        </button>
        <button class="btn-secondary" onclick="navigateTo('threat-radar')">
          <i data-lucide="radar"></i> Open Threat Radar
        </button>
        <button class="btn-secondary" onclick="navigateTo('attack-simulation')">
          <i data-lucide="flask-conical"></i> Run Simulation
        </button>
      </div>
    </div>

    <!-- CyBer-style 4 Metric Cards with posture detail -->
    <div class="metrics-grid">
      <div class="metric-card primary-lime" onclick="navigateTo('threat-radar')">
        <div class="metric-top"><i data-lucide="alert-circle"></i><span>Total Alerts</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${m.total_alerts.toLocaleString()}</span>
          <span class="metric-delta" style="background:rgba(255,255,255,0.18);border-color:rgba(255,255,255,0.25)">Live</span>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('endpoints')">
        <div class="metric-top"><i data-lucide="shield-check"></i><span>Tagged Endpoints</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${m.protected_endpoints}</span>
          <span class="metric-delta">+${Math.max(0, m.protected_endpoints - 2)}</span>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('incidents')">
        <div class="metric-top"><i data-lucide="alert-triangle"></i><span>Critical Incidents</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${m.critical_incidents}</span>
          <span class="metric-delta" style="background:rgba(255,77,94,0.15);border-color:rgba(255,77,94,0.3);color:#ff9ca8">HIGH</span>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('user-management')">
        <div class="metric-top"><i data-lucide="users"></i><span>SOC Analysts Online</span></div>
        <div class="metric-bottom">
          <span class="metric-value">3</span>
          <span class="metric-delta">+2</span>
        </div>
      </div>
    </div>

    <!-- Incident Timeline (CyBer horizontal style) -->
    <div class="soc-panel">
      <div class="panel-header">
        <div class="panel-title"><i data-lucide="git-branch"></i> Incident Timeline — <span class="muted-text">#${esc(ov.active_incident_target)}</span></div>
        <button class="btn-secondary" onclick="navigateTo('threat-replay')">
          <i data-lucide="play"></i> Replay
        </button>
      </div>
      <div class="timeline-track">
        <div class="timeline-axis"></div>
        <div class="timeline-items" style="display:flex;gap:0;min-width:max-content;padding:0 20px">
          ${tlHtml || '<div class="muted-text" style="padding:12px">No timeline events recorded.</div>'}
        </div>
      </div>
    </div>

    <!-- Two Analytical Panels -->
    <div class="analytics-grid">
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="trending-up"></i> Total Vulnerability Trend</div>
          <button class="btn-secondary" onclick="navigateTo('analytics')"><i data-lucide="maximize-2"></i> Expand</button>
        </div>
        <div id="ov-trend-chart"></div>
      </div>
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="pie-chart"></i> Current Threats by Severity</div>
        </div>
        <div id="ov-sev-chart"></div>
      </div>
    </div>

    <!-- Security Posture + Recent Events -->
    <div class="analytics-grid" style="margin-top:16px">
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="shield"></i> Security Posture</div>
          <span class="badge badge-${posture >= 75 ? 'safe' : posture >= 50 ? 'medium' : 'critical'}">${posture >= 75 ? 'Good' : posture >= 50 ? 'Fair' : 'At Risk'}</span>
        </div>
        <div style="display:flex;align-items:center;gap:24px;padding:8px 0">
          <div style="flex-shrink:0">
            ${Charts.buildPostureRing(posture)}
          </div>
          <div style="flex:1;display:flex;flex-direction:column;gap:12px">
            ${[
              { label: 'Endpoints Protected', val: Math.round(posture), color: '#0C969C' },
              { label: 'Files Quarantined', val: Math.min(100, m.files_quarantined * 10), color: '#FFB547' },
              { label: 'Processes Monitored', val: Math.min(100, m.suspicious_processes * 8), color: '#FF8A45' },
              { label: 'Threats Resolved', val: Math.max(10, posture - 15), color: '#22c55e' },
            ].map(r => `
              <div>
                <div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:4px">
                  <span style="color:var(--text-secondary)">${r.label}</span>
                  <span style="color:var(--text-primary);font-weight:600">${r.val}%</span>
                </div>
                <div class="bar-meter"><div class="bar-meter-fill" style="width:${r.val}%;background:${r.color}"></div></div>
              </div>`).join('')}
          </div>
        </div>
      </div>

      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="list"></i> Recent Security Events</div>
          <button class="btn-secondary" onclick="navigateTo('behavioral-analysis')">View All</button>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead><tr><th>Event</th><th>Severity</th><th>Confidence</th><th>MITRE</th></tr></thead>
            <tbody>
              ${(ov.recent_events || []).slice(0, 5).map(ev => `
                <tr>
                  <td>
                    <div style="font-weight:600;font-size:12.5px">${esc(ev.title)}</div>
                    <div style="color:var(--text-muted);font-size:11px">${esc(ev.source_type)}</div>
                  </td>
                  <td><span class="badge badge-${esc(ev.severity)}">${esc(ev.severity)}</span></td>
                  <td><span style="color:#0C969C;font-weight:700">${ev.confidence}%</span></td>
                  <td><code style="font-size:11px;color:#6BA3BE">${esc(ev.mitre_technique || "—")}</code></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>
    </div>`;

  Charts.renderTrendLineChart("ov-trend-chart", ov.trends.labels, ov.trends.threats, ov.trends.scans);
  Charts.renderSeverityPanel("ov-sev-chart", ov.bar_series, ov.severity_distribution);
  if (window.lucide) lucide.createIcons();
}


/* ── ANALYTICS PAGE ────────────────────────────────────────── */
async function renderAnalyticsPage(root) {
  const [ov, ai] = await Promise.all([
    API.get("/api/dashboard/overview"),
    API.get("/api/ai/intelligence"),
  ]);
  const rf = (ai.evaluation?.models || []).find(m => m.algorithm === "Random Forest") || {};
  const ev = ai.evaluation || {};
  const posture = ov.posture_score || 0;
  const m = ov.metrics;

  root.innerHTML = `
    <!-- Page header -->
    <div style="margin-bottom:20px;display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:12px">
      <div>
        <h2 style="font-size:20px;font-weight:800;letter-spacing:-0.03em;margin-bottom:4px">
          <span class="accent-text">Analytics</span> &amp; Intelligence
        </h2>
        <p class="muted-text">ML model performance, threat trends and platform security metrics.</p>
      </div>
      <div style="display:flex;gap:10px;flex-shrink:0">
        <button class="btn-secondary" onclick="navigateTo('reports')"><i data-lucide="download"></i> Export</button>
        <button class="btn-primary" onclick="navigateTo('ai-intelligence')"><i data-lucide="cpu"></i> AI Intelligence</button>
      </div>
    </div>

    <!-- Top KPI Row -->
    <div class="metrics-grid" style="margin-bottom:20px">
      <div class="metric-card primary-lime" style="cursor:default">
        <div class="metric-top"><i data-lucide="shield"></i><span>Security Posture</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${posture}%</span>
          <span class="metric-delta">${posture >= 75 ? '✓ Good' : posture >= 50 ? '⚠ Fair' : '✗ At Risk'}</span>
        </div>
      </div>
      <div class="metric-card" style="cursor:default">
        <div class="metric-top"><i data-lucide="cpu"></i><span>Best ML F1-Score</span></div>
        <div class="metric-bottom">
          <span class="metric-value" style="color:#0C969C">${rf.f1_score ? (rf.f1_score * 100).toFixed(1) + "%" : "N/A"}</span>
          <span class="metric-delta">Random Forest</span>
        </div>
      </div>
      <div class="metric-card" style="cursor:default">
        <div class="metric-top"><i data-lucide="lock"></i><span>Files Quarantined</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${m.files_quarantined}</span>
          <span class="metric-delta">${m.total_alerts} alerts</span>
        </div>
      </div>
      <div class="metric-card" style="cursor:default">
        <div class="metric-top"><i data-lucide="file-search"></i><span>Total Scans</span></div>
        <div class="metric-bottom">
          <span class="metric-value">${m.total_scans}</span>
          <span class="metric-delta">${m.suspicious_processes} suspicious</span>
        </div>
      </div>
    </div>

    <!-- Secondary stats strip -->
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:20px">
      ${[
        { label:'Detection Rate', val: rf.recall ? (rf.recall*100).toFixed(1)+'%' : 'N/A', sub:'Recall (RF)', icon:'target', color:'#0C969C' },
        { label:'False Positive Rate', val: rf.fpr || 'N/A', sub:'Analyst noise ratio', icon:'alert-circle', color:'#FFB547' },
        { label:'ROC-AUC Score', val: rf.roc_auc || 'N/A', sub:'Classifier quality', icon:'activity', color:'#6BA3BE' },
      ].map(s => `
        <div class="an-stat">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
            <div style="width:28px;height:28px;border-radius:8px;background:rgba(12,150,156,0.12);display:flex;align-items:center;justify-content:center;color:${s.color}">
              <i data-lucide="${s.icon}" style="width:14px;height:14px"></i>
            </div>
            <span class="an-stat-label">${s.label}</span>
          </div>
          <div class="an-stat-value" style="color:${s.color}">${s.val}</div>
          <div class="an-stat-sub">${s.sub}</div>
        </div>`).join('')}
    </div>

    <!-- Charts Row -->
    <div class="analytics-grid" style="margin-bottom:20px">
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="trending-up"></i>Threat Activity &amp; Scan Trends</div>
          <span style="font-size:11px;color:var(--text-muted);background:rgba(12,150,156,0.1);padding:3px 9px;border-radius:999px;border:1px solid rgba(12,150,156,0.2)">Last ${currentDays}d</span>
        </div>
        <div id="an-line-chart"></div>
      </div>
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="pie-chart"></i>Threats by Severity</div>
          <button class="btn-secondary" onclick="navigateTo('threat-radar')"><i data-lucide="radar"></i> Radar</button>
        </div>
        <div id="an-sev-chart"></div>
      </div>
    </div>

    <!-- ML Model Comparison Table -->
    <div class="soc-panel" style="margin-bottom:20px">
      <div class="panel-header">
        <div class="panel-title"><i data-lucide="bar-chart-2"></i> ML Model Comparison</div>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="badge badge-safe">Active</span>
          <span class="badge badge-lime">${esc(ev.active_model || "CipherGuard-RF v2.1")}</span>
        </div>
      </div>
      ${ev.dataset_note ? `<p class="muted-text" style="margin-bottom:12px;font-size:11.5px">${esc(ev.dataset_note)}</p>` : ''}
      <div class="table-wrap">
        <table class="soc-table">
          <thead>
            <tr><th>Algorithm</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th><th>ROC-AUC</th><th>FPR</th><th>FNR</th></tr>
          </thead>
          <tbody>
            ${(ev.models || []).map((mdl, idx) => `
              <tr style="${idx === 0 ? 'background:rgba(12,150,156,0.06)' : ''}">
                <td>
                  <div style="display:flex;align-items:center;gap:8px">
                    <span style="width:7px;height:7px;border-radius:50%;background:${idx === 0 ? '#22c55e' : '#274D60'};box-shadow:${idx === 0 ? '0 0 6px #22c55e' : 'none'};flex-shrink:0"></span>
                    <strong>${esc(mdl.algorithm)}</strong>
                    ${idx === 0 ? '<span class="badge badge-safe" style="font-size:9px">best</span>' : ''}
                  </div>
                </td>
                <td>${(mdl.accuracy * 100).toFixed(1)}%</td>
                <td>${(mdl.precision * 100).toFixed(1)}%</td>
                <td>${(mdl.recall * 100).toFixed(1)}%</td>
                <td><strong style="color:#0C969C;font-size:13px">${(mdl.f1_score * 100).toFixed(1)}%</strong></td>
                <td><span style="color:#6BA3BE">${mdl.roc_auc}</span></td>
                <td><span style="color:#FFB547;font-weight:600">${mdl.fpr}</span></td>
                <td><span style="color:#FF8A45;font-weight:600">${mdl.fnr}</span></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <!-- Feature Importance + Posture breakdown side by side -->
    <div class="analytics-grid">
      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="sliders-horizontal"></i> Feature Importance (RF)</div>
          <span class="muted-text" style="font-size:11px">Top indicators</span>
        </div>
        <div style="display:flex;flex-direction:column;gap:11px;padding-top:4px">
          ${(ev.global_feature_importance || []).map((f, i) => `
            <div>
              <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:5px">
                <div style="display:flex;align-items:center;gap:7px">
                  <span style="font-size:10px;color:var(--text-muted);font-weight:700;width:16px;flex-shrink:0">#${i+1}</span>
                  <span style="color:var(--text-primary);font-weight:500">${esc(f.feature)}</span>
                </div>
                <span style="color:#0C969C;font-weight:700;flex-shrink:0">${(f.importance * 100).toFixed(1)}%</span>
              </div>
              <div class="bar-meter">
                <div class="bar-meter-fill" style="width:${Math.min(100, f.importance * 240)}%;background:${i === 0 ? '#0C969C' : i === 1 ? '#6BA3BE' : '#274D60'}"></div>
              </div>
            </div>`).join("")}
        </div>
      </div>

      <div class="soc-panel" style="margin-bottom:0">
        <div class="panel-header">
          <div class="panel-title"><i data-lucide="shield"></i> Posture Breakdown</div>
          <span class="badge badge-${posture >= 75 ? 'safe' : posture >= 50 ? 'medium' : 'critical'}">${posture >= 75 ? 'Good' : posture >= 50 ? 'Fair' : 'At Risk'}</span>
        </div>
        <div style="display:flex;align-items:center;gap:24px;margin-bottom:16px">
          ${Charts.buildPostureRing(posture)}
          <div>
            <div style="font-size:28px;font-weight:800;letter-spacing:-0.04em;color:var(--text-primary)">${posture}%</div>
            <div class="muted-text" style="font-size:12px;margin-top:2px">Platform Security Score</div>
            <div style="margin-top:10px;font-size:12px;color:${posture >= 75 ? '#22c55e' : posture >= 50 ? '#FFB547' : '#FF4D5E'};font-weight:600">
              ${posture >= 75 ? '✓ Healthy — continue monitoring' : posture >= 50 ? '⚠ Fair — review open incidents' : '✗ At risk — immediate action needed'}
            </div>
          </div>
        </div>
        <div style="display:flex;flex-direction:column;gap:9px">
          ${[
            { label:'Endpoints Protected', val: Math.round(posture), color:'#0C969C' },
            { label:'Threats Detected', val: Math.min(100, m.total_alerts * 4), color:'#6BA3BE' },
            { label:'Files Quarantined', val: Math.min(100, m.files_quarantined * 10), color:'#FFB547' },
            { label:'Incidents Resolved', val: Math.max(10, posture - 15), color:'#22c55e' },
          ].map(r => `
            <div>
              <div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:4px">
                <span style="color:var(--text-secondary)">${r.label}</span>
                <span style="color:var(--text-primary);font-weight:600">${r.val}%</span>
              </div>
              <div class="bar-meter"><div class="bar-meter-fill" style="width:${r.val}%;background:${r.color}"></div></div>
            </div>`).join('')}
        </div>
      </div>
    </div>`;

  Charts.renderTrendLineChart("an-line-chart", ov.trends.labels, ov.trends.threats, ov.trends.scans);
  Charts.renderSeverityPanel("an-sev-chart", ov.bar_series, ov.severity_distribution);
  if (window.lucide) lucide.createIcons();
}


/* ── NOTIFICATIONS ─────────────────────────────────────────── */
async function loadNotifications() {
  try {
    const res = await API.get("/api/notifications");
    const badge = document.getElementById("notif-count");
    badge.textContent = res.unread_count;
    badge.classList.toggle("hidden", res.unread_count === 0);
    document.getElementById("notif-list").innerHTML = res.items.map(n => `
      <div class="dropdown-item" onclick="markNotif(${n.id}, '${esc(n.link_module)}')">
        <span class="badge badge-${esc(n.severity)}" style="flex-shrink:0">${esc(n.severity)}</span>
        <div><div style="font-weight:600;font-size:12px">${esc(n.title)}</div><div class="muted-text" style="font-size:11px">${esc(n.message)}</div></div>
      </div>`).join("") || `<div class="muted-text" style="padding:12px">No notifications.</div>`;
  } catch (_) {}
}

async function markNotif(id, mod) {
  await API.post(`/api/notifications/${id}/read`, {});
  document.getElementById("notif-dropdown").classList.add("hidden");
  loadNotifications();
  if (mod) navigateTo(mod);
}

async function clearAllNotifications() {
  try {
    await API.post("/api/notifications/clear", {});
    const badge = document.getElementById("notif-count");
    badge.textContent = "0";
    badge.classList.add("hidden");
    document.getElementById("notif-list").innerHTML = `<div class="muted-text" style="padding:14px;text-align:center">No notifications.</div>`;
    showToast("All notifications cleared.");
  } catch (err) {
    showToast(err.message, true);
  }
}

/* ── COMMAND PALETTE ───────────────────────────────────────── */
function openCommandPalette() {
  const cp = document.getElementById("command-palette");
  cp.classList.remove("hidden");
  const inp = document.getElementById("cmd-input");
  inp.value = "";
  inp.focus();
  renderCmdList("");
}

function renderCmdList(q) {
  const list = document.getElementById("cmd-list");
  const all = NAV_SECTIONS.flatMap(s => s.items.map(i => ({ ...i, section: s.section })));
  const filtered = all.filter(i => !q || i.label.toLowerCase().includes(q.toLowerCase()) || i.section.toLowerCase().includes(q.toLowerCase()));
  list.innerHTML = filtered.map(i => `
    <div class="cmd-item" data-mod="${i.id}">
      <span><strong>${esc(i.label)}</strong></span>
      <span class="muted-text">${esc(i.section)}</span>
    </div>`).join("");
  list.querySelectorAll(".cmd-item").forEach(el => {
    el.addEventListener("click", () => {
      document.getElementById("command-palette").classList.add("hidden");
      navigateTo(el.getAttribute("data-mod"));
    });
  });
}

/* ── FLOATING AI ASSISTANT ─────────────────────────────────── */
function initFloatingAI() {
  const btn = document.getElementById("floating-ai-btn");
  const drawer = document.getElementById("floating-ai-drawer");
  const closeBtn = document.getElementById("close-ai-drawer");
  const form = document.getElementById("floating-ai-form");
  const inp = document.getElementById("floating-ai-input");

  // Load provider status
  API.get("/api/copilot/status").then(s => {
    const badge = document.getElementById("ai-provider-badge");
    if (badge) badge.textContent = `${s.provider} · ${s.model || s.mode}`;
  }).catch(() => {});

  btn.addEventListener("click", () => {
    drawer.classList.toggle("hidden");
    const popup = document.getElementById("ai-popup-msg");
    if (popup && !drawer.classList.contains("hidden")) popup.classList.add("hidden");
    if (!drawer.classList.contains("hidden") && window.lucide) lucide.createIcons();
  });
  closeBtn.addEventListener("click", () => {
    drawer.classList.add("hidden");
  });

  // Periodic popup bubble every 30-60 seconds (shown for 6s, hidden otherwise)
  if (!window._cgPopupScheduled) {
    window._cgPopupScheduled = true;
    const scheduleNextPopup = () => {
      const delayMs = 30000 + Math.floor(Math.random() * 30000); // 30s to 60s
      setTimeout(() => {
        const popup = document.getElementById("ai-popup-msg");
        const drw = document.getElementById("floating-ai-drawer");
        const widget = document.getElementById("floating-ai-widget");
        if (popup && drw && widget && !widget.classList.contains("hidden") && drw.classList.contains("hidden")) {
          popup.classList.remove("hidden");
          setTimeout(() => {
            popup.classList.add("hidden");
          }, 6000);
        }
        scheduleNextPopup();
      }, delayMs);
    };
    scheduleNextPopup();
  }

  document.querySelectorAll(".ai-quick-chip").forEach(c => {
    c.addEventListener("click", () => sendAIQuery(c.textContent.trim()));
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const val = inp.value.trim();
    if (!val) return;
    inp.value = "";
    sendAIQuery(val);
  });
}

async function sendAIQuery(query) {
  const box = document.getElementById("floating-ai-msgs");
  box.innerHTML += `<div class="chat-bubble user">${esc(query)}</div>`;
  box.innerHTML += `<div class="chat-bubble ai" id="ai-typing" style="color:#6BA3BE">
    <span style="display:inline-flex;gap:4px">
      <span style="animation:fadeSlideUp 0.6s ease infinite alternate;animation-delay:0s">●</span>
      <span style="animation:fadeSlideUp 0.6s ease infinite alternate;animation-delay:0.2s">●</span>
      <span style="animation:fadeSlideUp 0.6s ease infinite alternate;animation-delay:0.4s">●</span>
    </span>
  </div>`;
  box.scrollTop = box.scrollHeight;

  try {
    const res = await API.post("/api/copilot/query", { query });
    document.getElementById("ai-typing")?.remove();
    const providerTag = res.provider ? `<div class="muted-text" style="margin-top:8px;font-size:10px">via ${esc(res.provider)}</div>` : "";
    const srcHtml = res.sources?.length ? `<div class="muted-text" style="margin-top:5px;font-size:10px">Sources: ${res.sources.map(esc).join(", ")}</div>` : "";
    box.innerHTML += `<div class="chat-bubble ai">${esc(res.answer)}${srcHtml}${providerTag}</div>`;
  } catch (err) {
    document.getElementById("ai-typing")?.remove();
    box.innerHTML += `<div class="chat-bubble ai" style="border-color:#FF5252;color:#ff9898">Error: ${esc(err.message)}</div>`;
  }
  box.scrollTop = box.scrollHeight;
}

/* ── AUTH & APP BOOT ───────────────────────────────────────── */
function showLogin() {
  if (typeof radarState !== "undefined") {
    radarState = "stopped";
    radarDataCache = null;
  }
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("floating-ai-widget").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
}

function startLiveClock() {
  const update = () => {
    const now = new Date();
    const days = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    const months = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];
    const dateStr = `${days[now.getDay()]} ${String(now.getDate()).padStart(2, "0")} ${months[now.getMonth()]} ${now.getFullYear()}`;
    const timeStr = `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}:${String(now.getSeconds()).padStart(2, "0")}`;
    const dEl = document.getElementById("live-clock-date");
    const tEl = document.getElementById("live-clock-time");
    if (dEl) dEl.textContent = dateStr;
    if (tEl) tEl.textContent = timeStr;
  };
  update();
  if (!window._cgClockTimer) {
    window._cgClockTimer = setInterval(update, 1000);
  }
}

function showApp(user) {
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("floating-ai-widget").classList.remove("hidden");
  startLiveClock();

  const displayName = (user.full_name && user.full_name !== "James Vance") ? user.full_name : "Yash Jadhav";
  document.getElementById("user-display-name").textContent = displayName;
  document.getElementById("profile-role-badge").textContent = (user.role || "viewer").toUpperCase();
  document.getElementById("profile-email").textContent = user.email || "";
  const initials = displayName.split(" ").map(p => p[0]).join("").slice(0, 2).toUpperCase();
  document.getElementById("user-avatar").textContent = initials;

  // Clear recent file scan history on every project open
  API.post("/api/scanner/clear", {}).catch(() => {});

  buildSidebar();
  navigateTo("home");
  loadNotifications();
  initFloatingAI();

  API.connectWebSocket((msg) => {
    showToast(`Live Update: ${msg.type.replace(/_/g, " ")}`);
    loadNotifications();
    if (currentModule === "home") renderHome(document.getElementById("module-content"));
  });
}

document.addEventListener("DOMContentLoaded", () => {
  // Login
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.classList.add("hidden");
    try {
      const res = await API.post("/api/auth/login", {
        username: document.getElementById("login-username").value.trim(),
        password: document.getElementById("login-password").value,
      });
      API.setAuth(res.access_token, res.user);
      showApp(res.user);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  // Logout
  document.getElementById("logout-btn").addEventListener("click", () => { API.clearAuth(); showLogin(); });
  document.getElementById("dropdown-logout")?.addEventListener("click", () => { API.clearAuth(); showLogin(); });

  // Mobile menu (sidebar)
  document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("mobile-open");
  });

  // Notifications
  document.getElementById("notif-btn").addEventListener("click", (e) => {
    e.stopPropagation();
    document.getElementById("notif-dropdown").classList.toggle("hidden");
    document.getElementById("profile-dropdown").classList.add("hidden");
  });

  // Profile
  document.getElementById("profile-btn").addEventListener("click", (e) => {
    e.stopPropagation();
    document.getElementById("profile-dropdown").classList.toggle("hidden");
    document.getElementById("notif-dropdown").classList.add("hidden");
  });

  // Close dropdowns on outside click
  document.addEventListener("click", () => {
    document.getElementById("notif-dropdown").classList.add("hidden");
    document.getElementById("profile-dropdown").classList.add("hidden");
    document.getElementById("search-dropdown").classList.add("hidden");
  });

  // Date window selector
  const windows = [1, 7, 30];
  let wIdx = 1;
  const updateWin = () => {
    currentDays = windows[wIdx];
    document.getElementById("date-label").textContent = currentDays === 1 ? "Today, 24h" : `Last ${currentDays} Days`;
    if (currentModule === "home") navigateTo("home");
  };
  document.getElementById("date-prev").addEventListener("click", () => { wIdx = (wIdx + 2) % 3; updateWin(); });
  document.getElementById("date-next").addEventListener("click", () => { wIdx = (wIdx + 1) % 3; updateWin(); });

  // Global search
  let searchTimer = null;
  document.getElementById("global-search").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    const q = e.target.value.trim();
    const dd = document.getElementById("search-dropdown");
    if (!q) { dd.classList.add("hidden"); return; }
    searchTimer = setTimeout(async () => {
      try {
        const res = await API.get(`/api/search?q=${encodeURIComponent(q)}`);
        const items = [...res.endpoints, ...res.detections, ...res.incidents, ...res.scans];
        dd.innerHTML = items.length
          ? items.map(it => `<div class="cmd-item" onclick="navigateTo('${it.module}')"><span>${esc(it.label)}</span><span class="muted-text">${esc(it.sub)}</span></div>`).join("")
          : `<div class="muted-text" style="padding:8px">No matching records.</div>`;
        dd.classList.remove("hidden");
      } catch (_) {}
    }, 220);
  });

  // Settings nav item in sidebar footer
  document.querySelectorAll(".nav-item[data-module='settings']").forEach(b => {
    b.addEventListener("click", () => navigateTo("settings"));
  });

  // Ctrl+K Command Palette
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCommandPalette();
    } else if (e.key === "Escape") {
      document.getElementById("command-palette").classList.add("hidden");
      closeModal();
    }
  });
  document.getElementById("cmd-input").addEventListener("input", (e) => renderCmdList(e.target.value));

  // Auto-restore session
  if (API.token && API.user) {
    API.get("/api/auth/me").then(u => showApp(u)).catch(() => showLogin());
  } else {
    showLogin();
  }

  if (window.lucide) lucide.createIcons();
});
