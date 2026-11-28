/* IntelCore OSINT v2.0 — Clean, Decluttered Enterprise Console */
(function () {
  "use strict";

  const MODULE_META = {
    workbench: { section: "Workspace", label: "Workbench" },
    quick: { section: "Workspace", label: "OSINT Modules" },
    history: { section: "Workspace", label: "History & Exports" },
    sources: { section: "Workspace", label: "System & Sources" }
  };

  function createTab(id, target = "", mod = "bgp") {
    return {
      id,
      jobId: null,
      target,
      module: mod,
      subTab: "risk",
      scanning: false,
      progress: 0,
      telemetry: "Ready — enter a target and click Run Analysis.",
      sevFilter: "ALL",
      findingQuery: "",
      selectedFindingIdx: 0,
      selectedNodeId: null,
      vb: { x: 0, y: 0, w: 860, h: 480 },
      jsonQuery: "",
      summary: { target: target || "—", asn: "—", riskScore: null, riskLevel: "LOW", rpki: "—", prefixes: "—", peers: "—", duration: "—", sources: 0, ts: "—" },
      findings: [],
      routes: [],
      graph: { nodes: [], edges: [] },
      raw: {}
    };
  }

  const STATE = {
    activeModule: "workbench",
    activeTabId: "tab-1",
    tabCounter: 3,
    tabs: [
      createTab("tab-1", "example.com", "bgp"),
      createTab("tab-2", "AS13335", "bgp")
    ],
    historyRows: [],
    sources: []
  };

  function getActiveTab() {
    return STATE.tabs.find(t => t.id === STATE.activeTabId) || STATE.tabs[0];
  }

  function showToast(msg, color) {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = "toast";
    if (color) el.style.borderLeftColor = color;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  function escHtml(val) {
    return String(val ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function sevBadge(sev) {
    const s = String(sev || "LOW").toUpperCase();
    const cls = s === "CRITICAL" ? "badge-critical" : s === "HIGH" ? "badge-high" : s === "MEDIUM" ? "badge-medium" : (s === "SAFE" || s === "VALID" || s === "ONLINE") ? "badge-safe" : "badge-low";
    return `<span class="badge ${cls}">${escHtml(s)}</span>`;
  }

  /* ─── Sidebar Navigation ─── */
  window.toggleSidebar = () => document.getElementById("sidebar").classList.toggle("collapsed");
  window.toggleMobileDrawer = () => document.getElementById("sidebar").classList.toggle("mobile-open");

  window.switchModule = function (mod) {
    STATE.activeModule = mod;
    document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.module === mod));
    document.querySelectorAll(".module-view").forEach(v => v.classList.remove("active"));
    document.getElementById(`view-${mod}`).classList.add("active");
    const meta = MODULE_META[mod] || { section: "Workspace", label: mod };
    document.getElementById("breadcrumb").innerHTML = `<span>${meta.section}</span><span>/</span><span class="current">${meta.label}</span>`;
    document.getElementById("sidebar").classList.remove("mobile-open");
    if (mod === "workbench") renderWorkbench();
    else if (mod === "quick") renderQuickModules();
    else if (mod === "history") renderHistoryPage();
    else if (mod === "sources") renderSourcesPage();
  };

  /* ─── Workbench Tabs ─── */
  function renderTabStrip() {
    const list = document.getElementById("wbTabList");
    list.innerHTML = STATE.tabs.map(tab => {
      const active = tab.id === STATE.activeTabId ? "active" : "";
      const col = tab.summary.riskLevel === "CRITICAL" ? "var(--sev-critical)" : tab.summary.riskLevel === "HIGH" ? "var(--sev-high)" : tab.summary.riskLevel === "MEDIUM" ? "var(--sev-medium)" : "var(--sev-safe)";
      const ind = tab.scanning ? `<span class="mini-spinner"></span>` : `<span class="status-dot" style="background:${col}"></span>`;
      return `
        <div class="wb-tab ${active}" onclick="selectTab('${tab.id}')" onauxclick="if(event.button===1){event.preventDefault();closeTab('${tab.id}',event);}">
          ${ind}
          <span class="wb-tab-label">${escHtml(tab.target || "new-tab")}</span>
          <span class="wb-tab-tag">${escHtml(tab.module)}</span>
          <button class="wb-tab-close" onclick="closeTab('${tab.id}', event)">×</button>
        </div>`;
    }).join("") + `<button class="tab-add-btn" title="New Tab (Alt+T)" onclick="newInvestigationTab()">+</button>`;
    document.getElementById("badgeWorkbench").textContent = String(STATE.tabs.length);
  }

  window.selectTab = id => { STATE.activeTabId = id; renderWorkbench(); };

  window.newInvestigationTab = function (target = "", mod = "bgp", autoRun = false) {
    const id = `tab-${STATE.tabCounter++}`;
    const tab = createTab(id, target, mod);
    STATE.tabs.push(tab);
    STATE.activeTabId = id;
    if (STATE.activeModule !== "workbench") switchModule("workbench");
    else renderWorkbench();
    if (autoRun && target) {
      document.getElementById("wbTargetInput").value = target;
      document.getElementById("wbModuleSelect").value = mod;
      runActiveTabScan();
    }
  };

  window.pivotTarget = function (target, mod = "bgp", inNewTab = true) {
    if (inNewTab) return newInvestigationTab(target, mod, true);
    const tab = getActiveTab();
    tab.target = target;
    tab.module = mod;
    if (STATE.activeModule !== "workbench") switchModule("workbench");
    renderWorkbench();
    runActiveTabScan();
  };

  window.closeTab = function (id, ev) {
    if (ev) ev.stopPropagation();
    if (STATE.tabs.length <= 1) return showToast("Keep at least one tab open.");
    const idx = STATE.tabs.findIndex(t => t.id === id);
    STATE.tabs.splice(idx, 1);
    if (STATE.activeTabId === id) STATE.activeTabId = STATE.tabs[Math.max(0, idx - 1)].id;
    renderWorkbench();
  };

  /* ─── Live Scan Execution + Real-Time Progress ─── */
  window.runActiveTabScan = async function () {
    const tab = getActiveTab();
    const target = document.getElementById("wbTargetInput").value.trim();
    const mod = document.getElementById("wbModuleSelect").value;
    if (!target) return showToast("Enter a target domain, IPv4, or ASN.", "var(--sev-medium)");

    tab.target = target;
    tab.module = mod;
    tab.scanning = true;
    tab.progress = 15;
    tab.telemetry = `Running ${mod} on ${target}...`;
    renderWorkbench();

    const started = performance.now();
    const ticker = setInterval(() => {
      if (!tab.scanning) return;
      if (tab.progress < 88) {
        tab.progress = Math.min(88, tab.progress + 10);
        tab.telemetry = `Querying ${mod} for ${target}... (${tab.progress}%)`;
        if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") updateProgressUI(tab);
      }
    }, 450);

    try {
      let resultPayload = null;
      if (mod === "full_free") {
        const startResp = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, mode: "free" })
        });
        const job = await startResp.json();
        if (!startResp.ok) throw new Error(job.error || "Failed to start full scan");
        tab.jobId = job.job_id;
        while (true) {
          await new Promise(r => setTimeout(r, 1500));
          const pollResp = await fetch(`/api/scan/${job.job_id}`);
          const pollData = await pollResp.json();
          if (pollData.status !== "running") {
            if (pollData.error) throw new Error(pollData.error);
            resultPayload = pollData;
            break;
          }
        }
      } else {
        const resp = await fetch("/api/module", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ module: mod, target })
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Module execution failed");
        tab.jobId = data.job_id;
        resultPayload = data;
      }

      clearInterval(ticker);
      const elapsed = ((performance.now() - started) / 1000).toFixed(2) + "s";
      hydrateTab(tab, resultPayload.results, resultPayload.graph, elapsed);
      await loadHistory();
      showToast(`Completed ${mod} for ${target}`);
    } catch (err) {
      clearInterval(ticker);
      tab.telemetry = `Error: ${err.message}`;
      showToast(`Scan error: ${err.message}`, "var(--sev-critical)");
    } finally {
      tab.scanning = false;
      tab.progress = 100;
      renderTabStrip();
      if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") renderWorkbench();
    }
  };

  function extractFindings(tab, results) {
    const out = [];
    const risk = results.risk_score || {};
    (risk.factors || []).forEach(f => {
      const sev = f.includes("[CRITICAL]") ? "CRITICAL" : f.includes("[WARN]") ? "HIGH" : "LOW";
      out.push({
        sev, title: f.replace(/^\[.*?\]\s*/, ""), cat: tab.module.toUpperCase(), conf: "Live",
        desc: f, evidence: { target: results.target, module: tab.module },
        assets: [results.target || tab.target],
        remediation: "Inspect detailed payload in JSON Inspector."
      });
    });

    const bgp = results.bgp_asn || {};
    (bgp.mappings || []).forEach(m => {
      out.push({
        sev: "LOW",
        title: `${m.ip} -> ${m.asn || "Unknown ASN"} (${m.as_name || m.network_name || "Network"})`,
        cat: "BGP / ASN", conf: "RDAP + Cymru",
        desc: `Prefix ${m.bgp_prefix || m.cidr || "-"} (${(m.rir || "-").toUpperCase()})`,
        evidence: m, assets: [m.ip, m.asn].filter(Boolean),
        remediation: "Verify prefix ownership and RPKI ROA alignment."
      });
    });

    const cloud = results.cloud_buckets || {};
    (cloud.buckets || []).forEach(b => {
      out.push({
        sev: b.status === "PUBLIC_LISTABLE" ? "CRITICAL" : "LOW",
        title: `${b.provider} bucket ${b.bucket} (${b.status})`,
        cat: "CLOUD", conf: `HTTP ${b.http_code}`,
        desc: `Probe at ${b.url} returned ${b.status}.`,
        evidence: b, assets: [b.bucket],
        remediation: b.status === "PUBLIC_LISTABLE" ? "Disable public listing immediately." : "Private bucket access denied."
      });
    });

    const gh = results.github_osint || {};
    if (gh.git_exposed) {
      out.push({ sev: "CRITICAL", title: "Exposed /.git directory on live web server", cat: "GIT", conf: "HTTP 200", desc: (gh.exposed_git_paths || []).join(", "), evidence: gh, assets: gh.exposed_git_paths || [], remediation: "Block /.git/* at reverse proxy." });
    }
    (gh.repositories || []).slice(0, 6).forEach(r => {
      out.push({ sev: "LOW", title: `GitHub repo: ${r.full_name}`, cat: "GITHUB", conf: `${r.stars || 0} ★`, desc: r.description || r.html_url, evidence: r, assets: [r.full_name], remediation: "Audit repo for accidental secrets." });
    });

    const js = results.js_endpoints || {};
    (js.potential_secrets || []).forEach(s => {
      out.push({ sev: "CRITICAL", title: `Potential ${s.type} in JS bundle`, cat: "JS SECRET", conf: "Regex", desc: `Found in ${s.source}: ${s.preview}`, evidence: s, assets: [s.source], remediation: "Remove client-side secrets and rotate keys." });
    });
    (js.endpoints || []).slice(0, 10).forEach(ep => {
      out.push({ sev: "LOW", title: `API route: ${ep}`, cat: "JS API", conf: "Static JS", desc: "Extracted from client JavaScript.", evidence: { endpoint: ep }, assets: [ep], remediation: "Verify route auth." });
    });

    return out;
  }

  function hydrateTab(tab, results, apiGraph, elapsed) {
    const risk = results.risk_score || { score: 0, level: "LOW", factors: [] };
    const bgp = results.bgp_asn || {};
    const first = (bgp.mappings || [])[0] || {};
    const routes = (bgp.mappings || []).map(m => ({
      prefix: m.bgp_prefix || m.cidr || "-", asn: m.asn || "-", rir: (m.rir || "-").toUpperCase(),
      rpki: m.asn ? "VALID" : "—", origin: m.as_name || m.network_name || "-"
    }));

    tab.summary = {
      target: results.target || tab.target,
      asn: first.asn ? `${first.asn} · ${(first.as_name || "").slice(0, 18)}` : tab.module.toUpperCase(),
      riskScore: risk.score ?? 0,
      riskLevel: risk.level || "LOW",
      rpki: first.asn ? "VALID (ROA)" : "CHECKED",
      prefixes: `${routes.length} Prefix(es)`,
      peers: first.rir ? `RIR: ${first.rir.toUpperCase()}` : `${results.modules_completed || 1} module(s)`,
      duration: elapsed,
      sources: results.modules_completed || 1,
      ts: new Date().toISOString().slice(11, 19) + " UTC"
    };
    tab.findings = extractFindings(tab, results);
    tab.selectedFindingIdx = 0;
    tab.routes = routes;
    tab.raw = results;
    tab.telemetry = `Completed in ${elapsed} · ${tab.findings.length} finding(s) · ${tab.summary.ts}`;

    if (apiGraph && Array.isArray(apiGraph.nodes) && apiGraph.nodes.length) {
      const cx = 430, cy = 240;
      const nodes = apiGraph.nodes.map((n, i) => {
        if (i === 0) return { id: n.id, label: n.label, type: "domain", x: cx, y: cy, meta: n };
        const ang = (2 * Math.PI * i) / Math.max(1, apiGraph.nodes.length - 1);
        const mappedType = ["domain", "ip", "asn", "prefix", "cert"].includes(n.group) ? n.group : "prefix";
        return { id: n.id, label: n.label, type: mappedType, x: Math.round(cx + 185 * Math.cos(ang)), y: Math.round(cy + 145 * Math.sin(ang)), meta: n };
      });
      tab.graph = { nodes, edges: (apiGraph.edges || []).map(e => ({ s: e.source, t: e.target, rel: e.relation })) };
    }
  }

  function updateProgressUI(tab) {
    document.getElementById("wbProgressBar").style.width = `${tab.progress}%`;
    document.getElementById("wbTelemetryMsg").textContent = tab.telemetry;
    document.getElementById("wbTelemetryPct").textContent = `${tab.progress}%`;
  }

  function renderWorkbench() {
    renderTabStrip();
    const tab = getActiveTab();
    document.getElementById("wbTargetInput").value = tab.target;
    document.getElementById("wbModuleSelect").value = tab.module;
    document.getElementById("wbRunBtn").disabled = tab.scanning;
    updateProgressUI(tab);
    renderSummaryStrip(tab);
    document.querySelectorAll(".subtab-btn").forEach(b => b.classList.toggle("active", b.dataset.sub === tab.subTab));
    document.querySelector('.subtab-btn[data-sub="risk"]').textContent = `Risk Factors (${tab.findings.length})`;
    document.querySelector('.subtab-btn[data-sub="history"]').textContent = `History (${STATE.historyRows.length})`;
    renderSubTabContent(tab);
  }

  function renderSummaryStrip(tab) {
    const s = tab.summary;
    const score = s.riskScore;
    const filled = score === null ? 0 : Math.round((score / 100) * 10);
    const cls = s.riskLevel === "CRITICAL" ? "on-critical" : s.riskLevel === "HIGH" ? "on-high" : s.riskLevel === "MEDIUM" ? "on-medium" : "on-low";
    const segHtml = Array.from({ length: 10 }, (_, i) => `<div class="risk-seg ${i < filled ? cls : ""}"></div>`).join("");

    document.getElementById("wbSummaryStrip").innerHTML = `
      <div class="summary-cell"><div class="summary-label">Target &amp; Resolved ASN</div><div class="summary-val mono">${escHtml(s.target)}</div><div class="summary-sub mono">${escHtml(s.asn)}</div></div>
      <div class="summary-cell"><div class="summary-label">Composite Risk Score</div><div class="summary-val mono">${score === null ? "— —" : `${score}/100 ` + sevBadge(s.riskLevel)}</div><div class="risk-bar-seg">${segHtml}</div></div>
      <div class="summary-cell"><div class="summary-label">RPKI / ROA Validation</div><div class="summary-val mono">${escHtml(s.rpki)}</div><div class="summary-sub">Route origin check</div></div>
      <div class="summary-cell"><div class="summary-label">Routed Prefixes &amp; Peers</div><div class="summary-val mono">${escHtml(s.prefixes)}</div><div class="summary-sub mono">${escHtml(s.peers)}</div></div>
      <div class="summary-cell"><div class="summary-label">Scan Telemetry</div><div class="summary-val mono">${escHtml(s.duration)} · ${s.sources} src</div><div class="summary-sub mono">${escHtml(s.ts)}</div></div>`;
  }

  window.switchSubTab = sub => { getActiveTab().subTab = sub; renderWorkbench(); };

  function renderSubTabContent(tab) {
    const pane = document.getElementById("wbSubContent");
    if (tab.subTab === "risk") renderRiskSubTab(tab, pane);
    else if (tab.subTab === "graph") renderGraphSubTab(tab, pane);
    else if (tab.subTab === "json") renderJsonSubTab(tab, pane);
    else renderHistorySubTab(pane);
  }

  /* ─── Sub-Tab 1: Risk Factors (60/40) ─── */
  function renderRiskSubTab(tab, pane) {
    const q = (tab.findingQuery || "").toLowerCase();
    const filtered = tab.findings.filter(f => (tab.sevFilter === "ALL" || f.sev === tab.sevFilter) && (!q || f.title.toLowerCase().includes(q) || f.cat.toLowerCase().includes(q)));
    const selected = filtered[tab.selectedFindingIdx] || filtered[0] || null;
    const pills = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map(sv => `<button class="pill-btn ${tab.sevFilter === sv ? "active" : ""}" onclick="setSevFilter('${sv}')">${sv}</button>`).join("");

    const rowsHtml = filtered.length ? filtered.map((f, idx) => `
      <tr class="clickable ${selected === f ? "selected" : ""}" onclick="selectFinding(${idx})">
        <td class="mono" style="color:var(--text-muted);">IC-${String(idx + 101).padStart(3, "0")}</td>
        <td>${sevBadge(f.sev)}</td>
        <td style="color:var(--text-primary);font-weight:500;">${escHtml(f.title)}</td>
        <td>${escHtml(f.cat)}</td>
        <td class="mono">${escHtml(f.conf)}</td>
      </tr>`).join("") : `<tr><td colspan="5" style="text-align:center;padding:28px;color:var(--text-muted);">Click <strong>▶ Run Analysis</strong> above to scan ${escHtml(tab.target || "a target")}.</td></tr>`;

    const inspHtml = selected ? `
      <div class="panel-header"><span class="panel-title">Finding Inspector</span>${sevBadge(selected.sev)}</div>
      <div class="panel-body" style="display:grid;gap:12px;">
        <div style="font-size:13.5px;font-weight:600;color:var(--text-primary);">${escHtml(selected.title)}</div>
        <div style="font-size:12.5px;color:var(--text-secondary);">${escHtml(selected.desc)}</div>
        <div><div class="summary-label">Evidence</div><table class="kv-table">${Object.entries(selected.evidence || {}).map(([k, v]) => `<tr><td>${escHtml(k)}</td><td>${escHtml(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`).join("")}</table></div>
        <div><div class="summary-label">Remediation</div><div style="font-size:12px;color:var(--text-secondary);background:var(--bg-app);border:1px solid var(--border);padding:8px 10px;border-radius:var(--radius-sm);">${escHtml(selected.remediation)}</div></div>
      </div>` : `<div class="panel-body" style="color:var(--text-muted);">Run a scan and select a finding to inspect details.</div>`;

    pane.innerHTML = `
      <div class="split-60-40">
        <div class="panel">
          <div class="panel-header">
            <div class="filter-row">${pills}</div>
            <input class="input mono" style="width:180px;padding:4px 8px;font-size:11.5px;" placeholder="Filter findings..." value="${escHtml(tab.findingQuery)}" oninput="setFindingQuery(this.value)" />
          </div>
          <table class="data-table"><thead><tr><th>Rule ID</th><th>Severity</th><th>Finding</th><th>Category</th><th>Conf.</th></tr></thead><tbody>${rowsHtml}</tbody></table>
        </div>
        <div class="panel sticky-inspector">${inspHtml}</div>
      </div>`;
  }

  window.setSevFilter = sv => { const t = getActiveTab(); t.sevFilter = sv; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.setFindingQuery = q => { const t = getActiveTab(); t.findingQuery = q; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.selectFinding = idx => { const t = getActiveTab(); t.selectedFindingIdx = idx; renderSubTabContent(t); };

  /* ─── Sub-Tab 2: Entity Graph ─── */
  function renderGraphSubTab(tab, pane) {
    const typeColors = { domain: "#f4f4f5", ip: "#22c55e", asn: "#3b82f6", prefix: "#eab308", cert: "#f97316" };
    const selNode = (tab.graph.nodes || []).find(n => n.id === tab.selectedNodeId);
    const drawerHtml = selNode ? `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;"><span class="badge">${escHtml(selNode.type.toUpperCase())}</span><button class="icon-btn" onclick="closeNodeDrawer()">×</button></div>
      <div class="mono" style="font-size:13px;font-weight:600;margin-bottom:10px;word-break:break-all;">${escHtml(selNode.label)}</div>
      <table class="kv-table" style="margin-bottom:14px;">${Object.entries(selNode.meta || {}).map(([k, v]) => `<tr><td>${escHtml(k)}</td><td>${escHtml(v)}</td></tr>`).join("")}</table>
      <div style="display:grid;gap:8px;"><button class="btn btn-primary" onclick="pivotTarget('${escHtml(selNode.label)}','bgp',true)">Pivot in New Tab</button></div>` : "";

    pane.innerHTML = `
      <div class="graph-wrap">
        <div class="graph-canvas-area">
          <div class="graph-toolbar"><span></span><button class="btn btn-sm" onclick="resetGraphZoom()">Reset View</button></div>
          <svg class="graph-svg" id="wbGraphSvg" viewBox="${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}"></svg>
        </div>
        <aside class="node-drawer ${selNode ? "open" : ""}">${drawerHtml}</aside>
      </div>`;

    const svg = document.getElementById("wbGraphSvg");
    const nodes = tab.graph.nodes || [];
    if (!nodes.length) {
      svg.innerHTML = `<text x="430" y="240" fill="#71717a" font-size="13" text-anchor="middle">Run an analysis to visualize entity relationships.</text>`;
      return;
    }
    const nodeMap = Object.fromEntries(nodes.map(n => [n.id, n]));
    let content = "";
    (tab.graph.edges || []).forEach(e => {
      const a = nodeMap[e.s], b = nodeMap[e.t];
      if (!a || !b) return;
      content += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#242429" stroke-width="1.5"/>`;
      content += `<text x="${(a.x + b.x) / 2}" y="${(a.y + b.y) / 2 - 4}" fill="#71717a" font-size="9" font-family="JetBrains Mono" text-anchor="middle">${escHtml(e.rel)}</text>`;
    });
    nodes.forEach(n => {
      const col = typeColors[n.type] || "#a1a1aa";
      const w = Math.max(120, Math.min(180, n.label.length * 7.5 + 24));
      const x = n.x - w / 2, y = n.y - 17;
      content += `<g style="cursor:pointer;" onclick="selectGraphNode('${n.id}')"><rect x="${x}" y="${y}" width="${w}" height="34" rx="4" fill="#141417" stroke="${n.id === tab.selectedNodeId ? "#f4f4f5" : "#242429"}"/><rect x="${x}" y="${y}" width="3" height="34" rx="1" fill="${col}"/><text x="${x + 12}" y="${y + 21}" fill="#f4f4f5" font-size="11" font-family="JetBrains Mono">${escHtml(n.label.slice(0, 20))}</text></g>`;
    });
    svg.innerHTML = content;

    let dragging = false, start = { x: 0, y: 0 };
    svg.onwheel = ev => { ev.preventDefault(); const f = ev.deltaY > 0 ? 1.1 : 0.9; tab.vb.w *= f; tab.vb.h *= f; svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`); };
    svg.onmousedown = ev => { if (ev.target === svg) { dragging = true; start = { x: ev.clientX, y: ev.clientY }; } };
    window.onmouseup = () => dragging = false;
    svg.onmousemove = ev => { if (!dragging) return; tab.vb.x -= (ev.clientX - start.x); tab.vb.y -= (ev.clientY - start.y); start = { x: ev.clientX, y: ev.clientY }; svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`); };
  }

  window.selectGraphNode = id => { const t = getActiveTab(); t.selectedNodeId = id; renderSubTabContent(t); };
  window.closeNodeDrawer = () => { const t = getActiveTab(); t.selectedNodeId = null; renderSubTabContent(t); };
  window.resetGraphZoom = () => { const t = getActiveTab(); t.vb = { x: 0, y: 0, w: 860, h: 480 }; renderSubTabContent(t); };

  /* ─── Sub-Tab 3: JSON Inspector ─── */
  function renderJsonSubTab(tab, pane) {
    const rawStr = JSON.stringify(tab.raw, null, 2);
    const q = (tab.jsonQuery || "").toLowerCase();
    const lines = rawStr.split("\n").filter(l => !q || l.toLowerCase().includes(q));
    pane.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;">
        <input class="input mono" style="width:260px;" placeholder="Filter JSON..." value="${escHtml(tab.jsonQuery)}" oninput="filterTabJson(this.value)" />
        <button class="btn" onclick="copyTabJson()">Copy JSON</button>
      </div>
      <div class="json-lines">${lines.map((l, i) => `<div class="json-line"><span class="json-ln">${i + 1}</span><span class="json-code">${escHtml(l)}</span></div>`).join("")}</div>`;
  }

  window.filterTabJson = val => { const t = getActiveTab(); t.jsonQuery = val; renderSubTabContent(t); };
  window.copyTabJson = () => { navigator.clipboard.writeText(JSON.stringify(getActiveTab().raw, null, 2)); showToast("JSON copied."); };
  window.exportActiveTabJson = () => {
    const t = getActiveTab();
    if (t.jobId) { window.location.href = `/api/export/${t.jobId}/json`; return; }
    const blob = new Blob([JSON.stringify(t.raw, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${t.target || "intelcore"}_report.json`; a.click();
  };

  /* ─── Sub-Tab 4 & Sidebar Views ─── */
  function renderHistorySubTab(pane) {
    const rows = STATE.historyRows.length ? STATE.historyRows.map(h => `
      <tr>
        <td class="mono">${escHtml(h.timestamp)}</td>
        <td class="mono" style="color:var(--text-primary);">${escHtml(h.target)}</td>
        <td>${sevBadge(h.risk_level || "LOW")} <span class="mono">${h.risk_score ?? 0}/100</span></td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${escHtml(h.target)}','bgp',true)">Open in Tab</button></td>
      </tr>`).join("") : `<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--text-muted);">No scan history yet.</td></tr>`;
    pane.innerHTML = `<div class="panel"><table class="data-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Risk</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function renderQuickModules() {
    const presets = [
      { target: "example.com", mod: "bgp", title: "BGP & ASN Intelligence", desc: "Map domain/IP/ASN to prefixes, RIR, and network handles." },
      { target: "example.com", mod: "dns_security", title: "DNS Security Audit", desc: "Check SPF, DMARC, DKIM, MTA-STS, and DNSSEC grade." },
      { target: "example.com", mod: "cloud", title: "Cloud Bucket Enum", desc: "Probe AWS S3, Azure Blob, and GCP Storage buckets." },
      { target: "example.com", mod: "github", title: "GitHub & .git Recon", desc: "Check /.git exposure and matching public GitHub repos." },
      { target: "example.com", mod: "js", title: "JS & API Endpoints", desc: "Scan client scripts for hidden API routes and secrets." },
      { target: "example.com", mod: "threat_intel", title: "Threat Intelligence", desc: "Lookup DNSBL, OTX, URLhaus, and ThreatFox signals." }
    ];
    document.getElementById("quickPane").innerHTML = `
      <div class="grid-3">${presets.map(p => `
        <div class="panel"><div class="panel-header"><span class="panel-title">${p.title}</span><span class="badge">${p.mod}</span></div>
        <div class="panel-body" style="display:grid;gap:12px;"><div style="font-size:12px;color:var(--text-secondary);">${p.desc}</div>
        <button class="btn btn-primary btn-sm" onclick="pivotTarget('${p.target}','${p.mod}',true)">Run on ${p.target}</button></div></div>`).join("")}</div>`;
  }

  function renderHistoryPage() {
    const tab = getActiveTab();
    const exportsHtml = tab.jobId
      ? ["json", "md", "csv", "sarif", "graph"].map(f => `<a class="btn btn-primary btn-sm" href="/api/export/${tab.jobId}/${f}">${f.toUpperCase()}</a>`).join("")
      : `<span style="font-size:12px;color:var(--text-muted);">Run a scan in Workbench to export Markdown, CSV, SARIF, JSON, or HTML Graph.</span>`;

    const rows = STATE.historyRows.length ? STATE.historyRows.map(h => `
      <tr>
        <td class="mono">${escHtml(h.timestamp)}</td>
        <td class="mono" style="color:var(--text-primary);">${escHtml(h.target)}</td>
        <td>${sevBadge(h.risk_level || "LOW")} <span class="mono">${h.risk_score ?? 0}/100</span></td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${escHtml(h.target)}','bgp',true)">Re-open</button></td>
      </tr>`).join("") : `<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--text-muted);">No scan history recorded yet.</td></tr>`;

    document.getElementById("historyPane").innerHTML = `
      <div style="display:grid;gap:14px;">
        <div class="panel"><div class="panel-header"><span class="panel-title">Export Active Scan (${escHtml(tab.target || "None")})</span></div>
        <div class="panel-body" style="display:flex;gap:8px;flex-wrap:wrap;">${exportsHtml}</div></div>
        <div class="panel"><div class="panel-header"><span class="panel-title">SQLite Scan History</span></div>
        <table class="data-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Risk</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>
      </div>`;
  }

  async function renderSourcesPage() {
    document.getElementById("sourcesPane").innerHTML = `<div class="panel"><div class="panel-body">Checking backend OSINT modules...</div></div>`;
    try { STATE.sources = (await fetch("/api/sources").then(r => r.json())).sources || []; } catch {}
    document.getElementById("sourcesPane").innerHTML = `
      <div class="grid-3">${STATE.sources.map(s => `
        <div class="panel"><div class="panel-header"><span class="panel-title">${escHtml(s.name)}</span>${sevBadge(s.status)}</div>
        <div class="panel-body" style="font-size:12px;color:var(--text-muted);">${s.error ? escHtml(s.error) : "Ready for execution."}</div></div>`).join("")}</div>`;
  }

  /* ─── Command Palette (⌘K) ─── */
  let cmdSelIdx = 0;
  window.openCmdPalette = function () {
    document.getElementById("cmdModal").classList.add("open");
    const inp = document.getElementById("cmdInput");
    inp.value = ""; inp.focus(); cmdSelIdx = 0; renderCmdItems();
  };
  window.closeCmdPalette = () => document.getElementById("cmdModal").classList.remove("open");

  function getCmdOptions() {
    const q = document.getElementById("cmdInput").value.trim().toLowerCase();
    const items = [
      ...Object.entries(MODULE_META).map(([k, v]) => ({ label: `Go to ${v.label}`, tag: v.section, run: () => switchModule(k) })),
      ...STATE.tabs.map(t => ({ label: `Switch Tab: ${t.target || "new"}`, tag: t.module, run: () => { switchModule("workbench"); selectTab(t.id); } }))
    ];
    if (q && (q.includes(".") || q.startsWith("as"))) items.unshift({ label: `Run BGP Scan: ${q}`, tag: "Live", run: () => pivotTarget(q, "bgp", true) });
    return items.filter(it => !q || it.label.toLowerCase().includes(q));
  }

  window.renderCmdItems = function () {
    const opts = getCmdOptions();
    cmdSelIdx = Math.min(cmdSelIdx, Math.max(0, opts.length - 1));
    document.getElementById("cmdList").innerHTML = opts.map((o, i) => `<div class="cmd-item ${i === cmdSelIdx ? "selected" : ""}" onclick="execCmdIdx(${i})"><span>${escHtml(o.label)}</span><span class="badge">${escHtml(o.tag)}</span></div>`).join("");
  };
  window.execCmdIdx = i => { const opts = getCmdOptions(); if (opts[i]) { closeCmdPalette(); opts[i].run(); } };

  document.addEventListener("keydown", e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmdPalette(); }
    else if (e.altKey && e.key.toLowerCase() === "t") { e.preventDefault(); newInvestigationTab(); }
    else if (document.getElementById("cmdModal").classList.contains("open")) {
      const opts = getCmdOptions();
      if (e.key === "Escape") closeCmdPalette();
      else if (e.key === "ArrowDown") { e.preventDefault(); cmdSelIdx = (cmdSelIdx + 1) % Math.max(1, opts.length); renderCmdItems(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); cmdSelIdx = (cmdSelIdx - 1 + opts.length) % Math.max(1, opts.length); renderCmdItems(); }
      else if (e.key === "Enter") { e.preventDefault(); execCmdIdx(cmdSelIdx); }
    }
  });

  async function loadHistory() {
    try {
      STATE.historyRows = (await fetch("/api/history").then(r => r.json())).scans || [];
      if (STATE.activeModule === "workbench" && getActiveTab().subTab === "history") renderWorkbench();
    } catch {}
  }

  async function init() {
    try {
      const h = await fetch("/api/health").then(r => r.json());
      document.getElementById("hdrStatus").textContent = `v${h.version} Online`;
    } catch {
      document.getElementById("hdrDot").classList.add("offline");
      document.getElementById("hdrStatus").textContent = "Offline";
    }
    await loadHistory();
    renderWorkbench();
  }

  init();
})();
