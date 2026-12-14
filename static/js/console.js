/* IntelCore OSINT v2.0 — Dark Intelligence Console & Host Dossier Engine */
(function () {
  "use strict";

  const MODULE_META = {
    workbench: { section: "Investigations", label: "Case File" },
    quick:     { section: "Investigations", label: "OSINT Matrix" },
    history:   { section: "Archive & Engine", label: "History & Exports" },
    sources:   { section: "Archive & Engine", label: "Sources & Cache" }
  };

  const ALL_FREE_MODULES = [
    { id: "dns_enum", label: "DNS Enumeration", def: true },
    { id: "dns_security", label: "DNS Security (SPF/DMARC)", def: true },
    { id: "certificate", label: "TLS & CT Logs", def: true },
    { id: "whois_extended", label: "WHOIS / RDAP", def: true },
    { id: "http_headers", label: "HTTP Security Headers", def: true },
    { id: "technology", label: "Tech Stack Fingerprint", def: true },
    { id: "ip_intelligence", label: "IP Geo & Ownership", def: true },
    { id: "bgp_asn", label: "BGP & ASN Intelligence", def: true },
    { id: "subdomain_takeover", label: "Subdomain Takeover", def: true },
    { id: "cloud_buckets", label: "Cloud Buckets (S3/GCS)", def: true },
    { id: "github_osint", label: "GitHub & /.git Audit", def: true },
    { id: "js_endpoints", label: "JS Endpoints & Secrets", def: true },
    { id: "wayback", label: "Wayback Archive", def: true },
    { id: "google_dorking", label: "Recon Dork Builder", def: true },
    { id: "threat_intel", label: "Threat Intel (OTX/DNSBL)", def: true },
    { id: "knowledge_sources", label: "Public Knowledge Sources", def: true },
    { id: "port_scan", label: "Top 18 Port Scanner", def: false },
    { id: "waf_detection", label: "WAF Fingerprinting", def: false },
    { id: "metadata", label: "EXIF & Doc Metadata", def: false },
    { id: "leak_check", label: "Public Breach Check", def: false }
  ];

  const DEFAULT_SELECTED = ALL_FREE_MODULES.filter(m => m.def).map(m => m.id);

  function createTab(id, target = "", mod = "full_free") {
    return {
      id,
      jobId: null,
      scanId: null,
      target,
      module: mod,
      selectedModules: [...DEFAULT_SELECTED],
      pickerOpen: false,
      subTab: "triage",
      surfaceFilter: "ALL",
      scanning: false,
      cancelled: false,
      progress: 0,
      telemetry: "Ready — enter a domain, IP, ASN, email, phone, or username.",
      modulesState: {},
      events: [],
      showFeed: false,
      sevFilter: "ALL",
      dispFilter: "ALL",
      findingQuery: "",
      selectedFindingIdx: 0,
      triageFocusIdx: 0,
      selectedNodeId: null,
      graphHiddenTypes: [],
      graphSearch: "",
      vb: { x: 0, y: 0, w: 860, h: 520 },
      jsonQuery: "",
      summary: {
        target: target || "—",
        entityType: detectEntityType(target),
        primaryIp: "—",
        asn: "—",
        isp: "—",
        location: "—",
        lat: null,
        lon: null,
        timezone: "—",
        riskScore: null,
        riskLevel: "LOW",
        dnsGrade: "—",
        duration: "—",
        sources: 0,
        ts: "—"
      },
      findings: [],
      dnsData: { records: [], nameservers: [], mx: [], zoneTransfer: null, security: null, whois: null, cert: null, ctSubs: [] },
      assetsData: { ips: [], subdomains: [], ports: [], wafs: [], cloud: [], repos: [], gitExposed: [], endpoints: [], secrets: [], headers: [], tech: [], waybackUrls: [], dorks: [], dnsbls: [], metadataFiles: [] },
      identityData: { email: null, phone: null, social: null, leaks: null },
      graph: { nodes: [], edges: [] },
      raw: {}
    };
  }

  const STATE = {
    activeModule: "workbench",
    activeTabId: "tab-1",
    tabCounter: 2,
    tabs: [createTab("tab-1", "nmap.org", "full_free")],
    historyRows: [],
    historyQuery: "",
    diffResult: null,
    sources: [],
    quickTarget: "nmap.org",
    matrixFilter: "ALL",
    theme: "dark",
    notebookOpen: (localStorage.getItem("intelcore_notebook_open") ?? "1") === "1"
  };

  function getActiveTab() {
    return STATE.tabs.find(t => t.id === STATE.activeTabId) || STATE.tabs[0];
  }

  /* ─── Case file: analyst state persisted per target ───
     The scan is evidence; the case is the analyst's work on it. Status,
     notes, per-finding dispositions and an audit trail survive reloads. */
  const CASE_STORE = "intelcore_cases_v1";
  const CASE_STATUS = {
    new: { label: "New", cls: "is-new" },
    review: { label: "In review", cls: "is-review" },
    escalated: { label: "Escalated", cls: "is-escalated" },
    closed: { label: "Closed", cls: "is-closed" }
  };
  const DISPOSITIONS = [
    ["open", "Open"],
    ["ack", "Acknowledged"],
    ["follow", "Follow-up"],
    ["fp", "False positive"]
  ];

  function loadCases() {
    try { return JSON.parse(localStorage.getItem(CASE_STORE) || "{}") || {}; } catch { return {}; }
  }
  function saveCases(cases) {
    try { localStorage.setItem(CASE_STORE, JSON.stringify(cases)); } catch {}
  }
  function caseKeyFor(target) {
    return String(target || "").trim().toLowerCase() || "untitled";
  }
  function caseFor(target) {
    const cases = loadCases();
    const key = caseKeyFor(target);
    if (!cases[key]) cases[key] = { status: "new", notes: [], dispositions: {}, audit: [], updatedAt: 0 };
    const rec = cases[key];
    rec.notes = Array.isArray(rec.notes) ? rec.notes : [];
    rec.audit = Array.isArray(rec.audit) ? rec.audit : [];
    rec.dispositions = rec.dispositions || {};
    return { key, rec, cases };
  }
  function mutateCase(target, fn) {
    const { rec, cases } = caseFor(target);
    fn(rec);
    rec.updatedAt = Date.now();
    saveCases(cases);
    return rec;
  }
  function auditCase(rec, kind, text) {
    rec.audit.unshift({ ts: Date.now(), kind, text });
    rec.audit = rec.audit.slice(0, 120);
  }
  function findingKey(f, idx) {
    return `${f.cat || "F"}|${f.title || idx}`;
  }
  function dispositionOf(rec, f, idx) {
    return rec.dispositions[findingKey(f, idx)] || "open";
  }
  function fmtTs(ts) {
    if (!ts) return "—";
    try {
      return new Date(ts).toLocaleString([], { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
    } catch { return String(ts); }
  }

  function showToast(msg, color) {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = "toast";
    if (color) el.style.borderLeftColor = color;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function escHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function detectEntityType(val) {
    const s = String(val || "").trim();
    if (!s) return "DOMAIN";
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) return "EMAIL";
    if (/^as\d+$/i.test(s)) return "ASN";
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)) return "IPv4";
    const digits = s.replace(/\D/g, "");
    if (/^\+?[\d\s\-().]{7,20}$/.test(s) && digits.length >= 7 && !/[a-z]/i.test(s)) return "PHONE";
    if (s.includes(".")) return "DOMAIN";
    return "USERNAME";
  }

  function sevBadge(sev) {
    const s = String(sev || "LOW").toUpperCase();
    const cls =
      s === "CRITICAL" ? "badge-critical" :
      s === "HIGH" ? "badge-high" :
      s === "MEDIUM" ? "badge-medium" :
      (s === "SAFE" || s === "VALID" || s === "ONLINE" || s === "PRESENT" || s === "CLEAN" || s === "ENABLED") ? "badge-safe" :
      "badge-low";
    return `<span class="badge ${cls}">${escHtml(s)}</span>`;
  }

  function riskGaugeSvg(score, level) {
    const s = score === null || score === undefined ? 0 : Math.max(0, Math.min(100, Number(score)));
    const r = 22;
    const c = 2 * Math.PI * r;
    const offset = c - (s / 100) * c;
    const col =
      level === "CRITICAL" ? "var(--sev-critical)" :
      level === "HIGH" ? "var(--sev-high)" :
      level === "MEDIUM" ? "var(--sev-medium)" : "var(--sev-low)";
    return `
      <svg width="54" height="54" viewBox="0 0 56 56" style="flex-shrink:0;">
        <circle cx="28" cy="28" r="${r}" fill="none" style="stroke:var(--line-2)" stroke-width="4"/>
        <circle cx="28" cy="28" r="${r}" fill="none" style="stroke:${col}" stroke-width="4"
          stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"
          stroke-linecap="round" transform="rotate(-90 28 28)"/>
        <text x="28" y="33" text-anchor="middle" style="fill:var(--fg)" font-size="13" font-weight="600" font-family="JetBrains Mono">${score === null ? "—" : s}</text>
      </svg>`;
  }

  /* ─── GeoIP World Map Widget ─── */
  function renderGeoMapSvg(lat, lon, label) {
    const hasCoords = typeof lat === "number" && typeof lon === "number" && !Number.isNaN(lat) && !Number.isNaN(lon);
    const px = hasCoords ? ((lon + 180) / 360) * 360 : 180;
    const py = hasCoords ? ((90 - lat) / 180) * 170 : 85;
    const continents = [
      "M 32,38 L 96,26 L 114,48 L 92,72 L 74,78 L 62,68 L 42,58 Z",
      "M 86,84 L 112,92 L 122,118 L 106,154 L 90,148 L 84,114 Z",
      "M 164,34 L 210,28 L 218,52 L 194,64 L 166,58 Z",
      "M 164,68 L 204,70 L 222,96 L 208,136 L 188,138 L 176,104 L 160,88 Z",
      "M 218,30 L 308,28 L 324,56 L 298,86 L 266,92 L 240,80 L 218,62 Z",
      "M 282,112 L 326,112 L 332,140 L 294,142 Z"
    ];
    return `
      <div class="geo-map-box">
        <svg viewBox="0 0 360 170" width="100%" style="display:block;max-height:155px;">
          <line x1="0" y1="85" x2="360" y2="85" style="stroke:var(--map-grid)" stroke-dasharray="3 3"/>
          <line x1="180" y1="0" x2="180" y2="170" style="stroke:var(--map-grid)" stroke-dasharray="3 3"/>
          ${continents.map(d => `<path d="${d}" style="fill:var(--map-land);stroke:var(--map-edge);stroke-width:0.8"/>`).join("")}
          ${hasCoords ? `
            <line x1="${px}" y1="0" x2="${px}" y2="170" style="stroke:var(--map-cross)" stroke-width="0.8"/>
            <line x1="0" y1="${py}" x2="360" y2="${py}" style="stroke:var(--map-cross)" stroke-width="0.8"/>
            <circle cx="${px}" cy="${py}" r="12" style="fill:var(--map-halo)"/>
            <circle cx="${px}" cy="${py}" r="4.5" style="fill:var(--map-dot);stroke:var(--map-ring)" stroke-width="1.5"/>
            <text x="${Math.min(265, Math.max(12, px + 8))}" y="${Math.max(18, py - 8)}" style="fill:var(--map-label)" font-size="8.5" font-family="JetBrains Mono">${escHtml(label || "")}</text>
          ` : `<text x="180" y="90" text-anchor="middle" style="fill:var(--muted-fg)" font-size="10" font-family="JetBrains Mono">Coordinates available after IP Geo lookup</text>`}
        </svg>
      </div>`;
  }

  /* ─── Dark / Light Theme Toggle ─── */
  function applyTheme(theme) {
    STATE.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", STATE.theme);
    try { localStorage.setItem("intelcore_theme", STATE.theme); } catch {}
    const sun = document.getElementById("themeIconSun");
    const moon = document.getElementById("themeIconMoon");
    if (sun && moon) {
      sun.style.display = STATE.theme === "dark" ? "block" : "none";
      moon.style.display = STATE.theme === "light" ? "block" : "none";
    }
  }
  window.toggleTheme = () => applyTheme(STATE.theme === "dark" ? "light" : "dark");

  /* ─── Live Clock ─── */
  setInterval(() => {
    const el = document.getElementById("liveClock");
    if (el) el.textContent = new Date().toLocaleTimeString("en-GB", { hour12: false }) + " UTC";
  }, 1000);

  /* ─── Sidebar & Responsive Mobile Drawer ─── */
  window.toggleSidebar = () => document.getElementById("sidebar").classList.toggle("collapsed");
  window.toggleMobileDrawer = () => {
    document.getElementById("sidebar").classList.toggle("mobile-open");
    document.getElementById("mobileBackdrop").classList.toggle("open");
  };
  window.closeMobileDrawer = () => {
    document.getElementById("sidebar").classList.remove("mobile-open");
    document.getElementById("mobileBackdrop").classList.remove("open");
  };

  window.switchModule = function (mod) {
    STATE.activeModule = mod;
    document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.module === mod));
    document.querySelectorAll(".module-view").forEach(v => v.classList.remove("active"));
    document.getElementById(`view-${mod}`).classList.add("active");
    const meta = MODULE_META[mod] || { section: "Investigations", label: mod };
    document.getElementById("breadcrumb").innerHTML =
      `<span>${meta.section}</span><span class="sep">/</span><span class="current">${meta.label}</span>`;
    closeMobileDrawer();
    if (mod === "workbench") renderWorkbench();
    else if (mod === "quick") renderQuickModules();
    else if (mod === "history") renderHistoryPage();
    else if (mod === "sources") renderSourcesPage();
  };

  /* ─── Command Deck Input, Entity Detection & External Pivots ─── */
  window.onTargetInputChange = function (val) {
    const tab = getActiveTab();
    tab.target = val;
    const et = detectEntityType(val);
    const badge = document.getElementById("wbEntityBadge");
    if (badge) badge.textContent = et;
    renderExternalPivots(val.trim(), et);
  };

  window.onModuleSelectChange = function (val) {
    const tab = getActiveTab();
    tab.module = val;
    if (val === "custom") {
      tab.pickerOpen = true;
      renderModulePicker(tab);
    }
  };

  window.toggleModulePicker = function () {
    const tab = getActiveTab();
    tab.pickerOpen = !tab.pickerOpen;
    if (tab.pickerOpen && tab.module !== "custom" && tab.module !== "full_free") {
      tab.module = "custom";
      document.getElementById("wbModuleSelect").value = "custom";
    }
    renderModulePicker(tab);
  };

  window.toggleSingleModule = function (modId) {
    const tab = getActiveTab();
    const idx = tab.selectedModules.indexOf(modId);
    if (idx >= 0) tab.selectedModules.splice(idx, 1);
    else tab.selectedModules.push(modId);
    tab.module = "custom";
    document.getElementById("wbModuleSelect").value = "custom";
    renderModulePicker(tab);
  };

  window.applyModulePreset = function (preset) {
    const tab = getActiveTab();
    if (preset === "default") tab.selectedModules = [...DEFAULT_SELECTED];
    else if (preset === "all") tab.selectedModules = ALL_FREE_MODULES.map(m => m.id);
    else if (preset === "net") tab.selectedModules = ["dns_enum", "dns_security", "certificate", "whois_extended", "ip_intelligence", "bgp_asn", "port_scan", "waf_detection"];
    else if (preset === "web") tab.selectedModules = ["http_headers", "technology", "cloud_buckets", "github_osint", "js_endpoints", "wayback", "metadata", "waf_detection"];
    else tab.selectedModules = [];
    tab.module = "custom";
    document.getElementById("wbModuleSelect").value = "custom";
    renderModulePicker(tab);
  };

  function renderModulePicker(tab) {
    const el = document.getElementById("wbModulePicker");
    const btn = document.getElementById("wbModulePickerBtn");
    if (btn) btn.classList.toggle("open", !!tab.pickerOpen);
    if (!tab.pickerOpen) { el.style.display = "none"; return; }
    el.style.display = "block";
    el.innerHTML = `
      <div class="picker-head">
        <span style="font-size:11.5px;color:var(--fg);font-weight:600;">Custom Module Playbook (${tab.selectedModules.length} active)</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button class="deck-chip" onclick="applyModulePreset('default')">Default (15)</button>
          <button class="deck-chip" onclick="applyModulePreset('all')">Deep + Ports/WAF (19)</button>
          <button class="deck-chip" onclick="applyModulePreset('net')">Network &amp; DNS</button>
          <button class="deck-chip" onclick="applyModulePreset('web')">Web &amp; Leaks</button>
        </div>
      </div>
      <div class="picker-grid">
        ${ALL_FREE_MODULES.map(m => {
          const on = tab.selectedModules.includes(m.id);
          return `<label class="mod-toggle ${on ? "on" : ""}"><input type="checkbox" ${on ? "checked" : ""} onchange="toggleSingleModule('${m.id}')" /><span>${escHtml(m.label)}</span></label>`;
        }).join("")}
      </div>`;
  }

  function renderExternalPivots(target, entityType) {
    const bar = document.getElementById("wbExternalPivots");
    if (!bar) return;
    if (!target) {
      bar.innerHTML = `<span class="chips-lbl">Enter target to unlock external pivots</span>`;
      return;
    }
    const enc = encodeURIComponent(target);
    let links = [];
    if (entityType === "DOMAIN") {
      links = [
        { name: "Shodan", url: `https://www.shodan.io/search?query=hostname:${enc}` },
        { name: "Censys", url: `https://search.censys.io/search?resource=hosts&q=${enc}` },
        { name: "crt.sh", url: `https://crt.sh/?q=%25.${enc}` },
        { name: "VirusTotal", url: `https://www.virustotal.com/gui/domain/${enc}` },
        { name: "Wayback", url: `https://web.archive.org/web/*/${enc}/*` },
        { name: "SecurityTrails", url: `https://securitytrails.com/domain/${enc}/dns` }
      ];
    } else if (entityType === "IPv4") {
      links = [
        { name: "Shodan", url: `https://www.shodan.io/host/${enc}` },
        { name: "Censys", url: `https://search.censys.io/hosts/${enc}` },
        { name: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${enc}` },
        { name: "BGP.he.net", url: `https://bgp.he.net/ip/${enc}` },
        { name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${enc}` }
      ];
    } else if (entityType === "ASN") {
      links = [
        { name: "BGP.he.net", url: `https://bgp.he.net/${enc.toUpperCase()}` },
        { name: "CF Radar", url: `https://radar.cloudflare.com/as${enc.replace(/^as/i, "")}` },
        { name: "PeeringDB", url: `https://www.peeringdb.com/asn/${enc.replace(/^as/i, "")}` }
      ];
    } else if (entityType === "EMAIL") {
      links = [
        { name: "HIBP", url: `https://haveibeenpwned.com/account/${enc}` },
        { name: "Epieos", url: `https://epieos.com/?q=${enc}&t=email` }
      ];
    } else if (entityType === "USERNAME") {
      links = [
        { name: "GitHub", url: `https://github.com/${enc}` },
        { name: "Reddit", url: `https://www.reddit.com/user/${enc}` },
        { name: "Keybase", url: `https://keybase.io/${enc}` }
      ];
    }
    bar.innerHTML = links.map(l =>
      `<a class="pivot-link" href="${l.url}" target="_blank" rel="noopener noreferrer">${escHtml(l.name)} ↗</a>`
    ).join("");
  }

  /* ─── Tabs ─── */
  function renderTabStrip() {
    const list = document.getElementById("wbTabList");
    list.innerHTML = STATE.tabs.map(tab => {
      const active = tab.id === STATE.activeTabId ? "active" : "";
      const col =
        tab.summary.riskLevel === "CRITICAL" ? "var(--sev-critical)" :
        tab.summary.riskLevel === "HIGH" ? "var(--sev-high)" :
        tab.summary.riskLevel === "MEDIUM" ? "var(--sev-medium)" : "var(--sev-safe)";
      const ind = tab.scanning
        ? `<span class="mini-spinner"></span>`
        : `<span class="pulse-dot" style="width:7px;height:7px;background:${col};animation:none;"></span>`;
      return `
        <div class="wb-tab ${active}" onclick="selectTab('${tab.id}')">
          ${ind}
          <span class="wb-tab-label">${escHtml(tab.target || "new-tab")}</span>
          <span class="wb-tab-tag">${escHtml(tab.module)}</span>
          <button class="wb-tab-close" title="Close tab" onclick="closeTab('${tab.id}', event)">×</button>
        </div>`;
    }).join("") + `<button class="tab-add-btn" title="New Tab (Alt+T)" onclick="newInvestigationTab()">+</button>`;
    document.getElementById("badgeWorkbench").textContent = String(STATE.tabs.length);
  }

  window.selectTab = id => { STATE.activeTabId = id; renderWorkbench(); };

  window.useQuickTarget = (target, mod) => {
    const tab = getActiveTab();
    tab.target = target;
    tab.module = mod;
    document.getElementById("wbTargetInput").value = target;
    document.getElementById("wbModuleSelect").value = mod;
    onTargetInputChange(target);
    runActiveTabScan();
  };

  window.newInvestigationTab = function (target = "", mod = "full_free", autoRun = false) {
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

  window.pivotTarget = function (target, mod = "full_free", inNewTab = true) {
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
    if (STATE.tabs.length <= 1) return showToast("Keep at least one investigation tab open.", "var(--sev-medium)");
    const idx = STATE.tabs.findIndex(t => t.id === id);
    STATE.tabs.splice(idx, 1);
    if (STATE.activeTabId === id) STATE.activeTabId = STATE.tabs[Math.max(0, idx - 1)].id;
    renderWorkbench();
  };

  window.toggleLiveFeed = () => {
    const tab = getActiveTab();
    tab.showFeed = !tab.showFeed;
    updateProgressUI(tab);
  };

  window.cancelActiveTabScan = async function () {
    const tab = getActiveTab();
    if (!tab.scanning || !tab.jobId) return;
    tab.cancelled = true;
    try {
      await fetch(`/api/scan/${tab.jobId}/cancel`, { method: "POST" });
      showToast("Cancellation requested…", "var(--sev-medium)");
    } catch {
      showToast("Failed to send cancel request.", "var(--sev-critical)");
    }
  };

  /* ─── Inline Quick Ports & WAF Enrich on Existing Host Dossier ─── */
  window.probePortsQuick = async function () {
    const tab = getActiveTab();
    if (!tab.target) return;
    showToast(`Probing top 18 TCP ports & WAF on ${tab.target}…`, "var(--accent)");
    try {
      const [pResp, wResp] = await Promise.all([
        fetch("/api/module", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ module: "ports", target: tab.target }) }).then(r => r.json()),
        fetch("/api/module", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ module: "waf", target: tab.target }) }).then(r => r.json())
      ]);
      const merged = Object.assign({}, tab.raw, {
        target: tab.target,
        port_scan: (pResp.results || {}).port_scan || {},
        waf_detection: (wResp.results || {}).waf_detection || {}
      });
      hydrateTab(tab, merged, tab.graph, tab.summary.duration);
      renderWorkbench();
      showToast(`Port & WAF probe complete on ${tab.target}`, "var(--sev-safe)");
    } catch (e) {
      showToast(`Probe error: ${e.message}`, "var(--sev-critical)");
    }
  };

  /* ─── Execute Scan with Real-Time Feedback ─── */
  window.runActiveTabScan = async function () {
    const tab = getActiveTab();
    const target = document.getElementById("wbTargetInput").value.trim();
    const mod = document.getElementById("wbModuleSelect").value;
    if (!target) return showToast("Enter a domain, IPv4, ASN, email, phone, or username.", "var(--sev-medium)");
    if (mod === "custom" && !tab.selectedModules.length) return showToast("Select at least one module.", "var(--sev-medium)");

    STATE.quickTarget = target;
    tab.target = target;
    tab.module = mod;
    tab.scanId = null;
    tab.jobId = null;
    tab.scanning = true;
    tab.cancelled = false;
    tab.progress = 5;
    tab.modulesState = {};
    tab.events = [{ message: `[${new Date().toLocaleTimeString("en-GB")}] Initializing ${mod} investigation on ${target}…`, status: "info" }];
    tab.showFeed = true;
    tab.telemetry = `Running ${mod} on ${target}…`;
    tab.subTab = "triage";
    renderWorkbench();

    const started = performance.now();

    try {
      let resultPayload = null;
      if (mod === "full_free" || mod === "deep_ports" || mod === "custom" || mod === "auto" || mod === "all") {
        const bodyPayload = { target, mode: mod === "auto" ? "auto" : (mod === "all" ? "all" : "free") };
        if (mod === "custom") bodyPayload.modules = tab.selectedModules;
        else if (mod === "deep_ports") bodyPayload.modules = [...DEFAULT_SELECTED, "port_scan", "waf_detection"];

        const startResp = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(bodyPayload)
        });
        const job = await startResp.json();
        if (!startResp.ok) throw new Error(job.error || "Failed to start scan");
        tab.jobId = job.job_id;
        tab.modulesState = job.modules || {};

        while (true) {
          await new Promise(r => setTimeout(r, 650));
          const pollResp = await fetch(`/api/scan/${job.job_id}`);
          const pollData = await pollResp.json();
          if (pollData.modules) tab.modulesState = pollData.modules;
          if (Array.isArray(pollData.events) && pollData.events.length) tab.events = pollData.events;
          const doneCnt = pollData.completed_modules || 0;
          const totCnt = pollData.total_modules || job.total_modules || 15;
          const secNow = ((performance.now() - started) / 1000).toFixed(1);
          tab.progress = pollData.progress || Math.max(tab.progress, 5);
          tab.telemetry = `Executing ${doneCnt}/${totCnt} modules (${secNow}s)` +
            (pollData.current_module ? ` · active: ${pollData.current_module}` : "");
          if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") updateProgressUI(tab);

          if (pollData.status !== "running") {
            if (pollData.status === "cancelled" || tab.cancelled) throw new Error("Scan cancelled");
            if (pollData.error) throw new Error(pollData.error);
            resultPayload = pollData;
            break;
          }
        }
      } else {
        tab.modulesState = { [mod]: { status: "running" } };
        tab.progress = 40;
        tab.telemetry = `Running ${mod} on ${target}…`;
        updateProgressUI(tab);
        const resp = await fetch("/api/module", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ module: mod, target })
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Module failed");
        tab.jobId = data.job_id;
        const sec = ((performance.now() - started) / 1000).toFixed(2);
        tab.modulesState = { [mod]: { status: "completed", duration: sec } };
        tab.events.push({ message: `[${new Date().toLocaleTimeString("en-GB")}] ✓ ${mod}: completed (${sec}s)`, status: "completed" });
        resultPayload = data;
      }

      const elapsed = ((performance.now() - started) / 1000).toFixed(2) + "s";
      hydrateTab(tab, resultPayload.results, resultPayload.graph, elapsed);
      await loadHistory();
      showToast(`Completed ${target} (${tab.findings.length} findings)`, "var(--sev-safe)");
    } catch (err) {
      tab.telemetry = `Stopped: ${err.message}`;
      tab.events.push({ message: `[${new Date().toLocaleTimeString("en-GB")}] ! ${err.message}`, status: "failed" });
      showToast(err.message, tab.cancelled ? "var(--sev-medium)" : "var(--sev-critical)");
    } finally {
      tab.scanning = false;
      tab.progress = 100;
      renderTabStrip();
      if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") renderWorkbench();
    }
  };

  /* ─── Parsers ─── */
  function extractFindings(tab, results) {
    const out = [];
    const seen = new Set();
    const push = item => {
      if (!item || !item.title || seen.has(item.title)) return;
      seen.add(item.title);
      out.push(item);
    };

    // Preferred path: the backend already normalised every module into
    // `results.findings`, each with severity + confidence + evidence. Rendering
    // that directly keeps the console consistent with the exported report and
    // the risk score, instead of re-deriving (and over-stating) findings here.
    if (Array.isArray(results.findings) && results.findings.length) {
      const remediationByCategory = {
        cloud_buckets: "Verify bucket ownership; if attributed, remove public access.",
        github_osint: "Remove secrets from the repository and rotate credentials.",
        js_endpoints: "Move credentials server-side and rotate any exposed keys.",
        subdomain_takeover: "Delete or re-point the dangling DNS record.",
        threat_intel: "Investigate the listing and request delisting once resolved.",
        dns_security: "Enforce SPF, DMARC, DKIM, CAA and MTA-STS.",
        http_headers: "Add HSTS, CSP, X-Frame-Options and X-Content-Type-Options.",
        dns_enum: "Restrict AXFR to trusted secondaries; publish SPF/DMARC.",
        domain_intel: "Review registration age and expiry with the registrar.",
        metadata: "Strip EXIF/GPS metadata from published files.",
        waf: "Front the origin with a WAF and restrict direct origin access.",
        knowledge_sources: "Patch prioritized CVEs, verify RPKI ROAs, and investigate flagged IP/URL reputation."
      };
      results.findings.forEach(f => {
        const cat = String(f.category || "finding").toLowerCase();
        push({
          sev: String(f.severity || "LOW").toUpperCase(),
          title: f.title || "",
          cat: String(f.category || "FINDING").toUpperCase(),
          conf: f.confidence || "low",
          desc: f.detail || "",
          evidence: {
            severity: f.severity,
            confidence: f.confidence,
            source: f.source,
            evidence: f.evidence || []
          },
          assets: (f.evidence || []).slice(0, 4),
          remediation: remediationByCategory[cat] || "Review the source module evidence."
        });
      });

      // Positive context, so a low-risk result still shows what was verified.
      const dnsSec = results.dns_security || {};
      if ((dnsSec.spf || {}).exists) {
        push({ sev: "SAFE", title: `SPF published (${dnsSec.spf.policy || "configured"})`, cat: "DNS SECURITY", conf: "high", desc: dnsSec.spf.record || "", evidence: dnsSec.spf, assets: [results.target], remediation: "Maintain the record." });
      }
      const ti = results.threat_intel || {};
      if (ti.threat_level === "CLEAN") {
        push({ sev: "SAFE", title: "No blocklist listings confirmed", cat: "THREAT INTEL", conf: ti.confidence || "medium", desc: `${(ti.dnsbl_results || []).length} IP DNSBLs and ${(ti.domain_dnsbl_results || []).length} domain lists queried`, evidence: ti.sources || {}, assets: [ti.ip, ti.domain].filter(Boolean), remediation: "No action needed." });
      }
      const rdap = (results.domain_intel || {}).rdap || {};
      if (rdap.age_days) {
        push({ sev: "SAFE", title: `Domain age ${rdap.age_days} days`, cat: "DOMAIN", conf: "RDAP", desc: `Registrar: ${rdap.registrar || "redacted"}`, evidence: rdap, assets: [results.target], remediation: "No action needed." });
      }

      const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
      out.sort((a, b) => (rank[a.sev] ?? 9) - (rank[b.sev] ?? 9));
      return out;
    }

    const risk = results.risk_score || {};
    (risk.factors || []).forEach(f => {
      if (f.includes("No significant risk factors detected")) return;
      const sev = f.includes("[CRITICAL]") ? "CRITICAL" : f.includes("[WARN]") ? "HIGH" : "LOW";
      push({ sev, title: f.replace(/^\[.*?\]\s*/, ""), cat: "RISK ENGINE", conf: "Correlated", desc: f, evidence: { target: results.target, risk_score: risk.score }, assets: [results.target || tab.target], remediation: "Review correlated finding evidence and remediate exposed surface." });
    });

    ((results.bgp_asn || {}).mappings || []).forEach(m => {
      push({ sev: "LOW", title: `${m.ip} routed via ${m.asn || "ASN"} (${m.as_name || m.network_name || "Network"})`, cat: "BGP / ASN", conf: "RDAP + Cymru", desc: `Prefix ${m.bgp_prefix || m.cidr || "-"} · RIR ${(m.rir || "-").toUpperCase()}`, evidence: m, assets: [m.ip, m.asn].filter(Boolean), remediation: "Verify prefix ownership and RPKI ROA coverage." });
    });

    const dnsSec = results.dns_security || {};
    if (dnsSec.module === "dns_security_analyzer") {
      (dnsSec.all_issues || []).forEach(issue => {
        push({ sev: /no dmarc|no spf/i.test(issue) ? "HIGH" : "MEDIUM", title: issue, cat: "DNS SECURITY", conf: `Grade ${dnsSec.security_grade || "?"}`, desc: `Score ${dnsSec.security_score ?? 0}/100`, evidence: { spf: (dnsSec.spf || {}).policy || "None", dmarc: (dnsSec.dmarc || {}).policy || "None", dnssec: (dnsSec.dnssec || {}).enabled ? "Enabled" : "Disabled" }, assets: [results.target || tab.target], remediation: (dnsSec.all_recommendations || []).join(" ") || "Enforce SPF, DMARC, and DNSSEC." });
      });
      if ((dnsSec.spf || {}).exists) push({ sev: "SAFE", title: `SPF record active (${dnsSec.spf.policy || "Configured"})`, cat: "DNS SECURITY", conf: "TXT", desc: dnsSec.spf.record || "", evidence: dnsSec.spf, assets: [results.target || tab.target], remediation: "Ensure -all hard fail." });
      if (((dnsSec.dkim || {}).selectors_found || []).length) push({ sev: "SAFE", title: `DKIM keys verified: ${dnsSec.dkim.selectors_found.map(s => s.selector).join(", ")}`, cat: "DNS SECURITY", conf: "TXT", desc: "Active DKIM public keys published.", evidence: dnsSec.dkim, assets: [results.target || tab.target], remediation: "Rotate keys periodically." });
    }

    const takeover = results.subdomain_takeover || results.takeover || {};
    (takeover.findings || []).forEach(f => push({ sev: f.vulnerable ? (f.severity || "HIGH") : "MEDIUM", title: `${f.subdomain} -> ${f.cname_target} (${f.service_name || "CNAME"})`, cat: "TAKEOVER", conf: f.vulnerable ? "Confirmed" : "CNAME", desc: f.risk_reason || "Third-party CNAME", evidence: f, assets: [f.subdomain, f.cname_target].filter(Boolean), remediation: f.vulnerable ? "Delete dangling DNS CNAME immediately." : "Confirm CNAME service ownership." }));

    const ti = results.threat_intel || {};
    if (ti.module === "threat_intel_lookup" || ti.threat_level) {
      const listed = (ti.dnsbl_results || []).concat(ti.domain_dnsbl_results || []).filter(r => r.listed);
      listed.forEach(bl => push({ sev: "HIGH", title: `Blocklist hit: ${bl.blocklist}`, cat: "THREAT INTEL", conf: bl.response || "Listed", desc: `${ti.domain} / ${ti.ip || ""} listed`, evidence: bl, assets: [ti.ip, ti.domain].filter(Boolean), remediation: "Investigate abuse reports and request delisting." }));
      if ((ti.otx_domain || {}).pulse_count > 0) push({ sev: "MEDIUM", title: `AlienVault OTX: ${ti.otx_domain.pulse_count} threat pulse(s)`, cat: "THREAT INTEL", conf: "OTX", desc: (ti.otx_domain.related_attacks || []).join("; ") || "OTX mentions", evidence: ti.otx_domain, assets: [ti.domain], remediation: "Review OTX threat pulses." });
      if ((ti.urlhaus || {}).in_urlhaus) push({ sev: "CRITICAL", title: `URLhaus malware host match (${ti.urlhaus.url_count || 0})`, cat: "THREAT INTEL", conf: "URLhaus", desc: (ti.urlhaus.sample_urls || []).join(", "), evidence: ti.urlhaus, assets: [ti.domain], remediation: "Quarantine compromised host." });
      if ((ti.threatfox_domain || {}).found || (ti.threatfox_ip || {}).found) push({ sev: "CRITICAL", title: "ThreatFox IOC match", cat: "THREAT INTEL", conf: "ThreatFox", desc: "Active malware IOC", evidence: ti, assets: [ti.ip, ti.domain].filter(Boolean), remediation: "Contain host immediately." });
      if (!listed.length && !(ti.urlhaus || {}).in_urlhaus) push({ sev: "SAFE", title: `Threat Intel clean (${(ti.dnsbl_results || []).length} DNSBLs checked)`, cat: "THREAT INTEL", conf: ti.threat_level || "CLEAN", desc: `OTX pulses: ${(ti.otx_domain || {}).pulse_count ?? 0}`, evidence: ti.summary || ti, assets: [ti.ip, ti.domain].filter(Boolean), remediation: "No action needed." });
    }

    const ports = results.port_scan || {};
    (ports.open_ports || []).forEach(p => {
      const svc = (ports.services || {})[p] || (ports.services || {})[String(p)] || {};
      push({ sev: [21, 23, 445, 3389, 6379].includes(Number(p)) ? "HIGH" : "LOW", title: `Open TCP Port ${p} (${typeof svc === "string" ? svc : (svc.service || "Service")})`, cat: "PORT SCAN", conf: "TCP", desc: `Open on ${ports.target_ip || results.target}`, evidence: { port: p, service: svc }, assets: [ports.target_ip || results.target], remediation: "Restrict exposed ports via firewall." });
    });

    ((results.cloud_buckets || {}).buckets || []).forEach(b => push({ sev: b.status === "PUBLIC_LISTABLE" ? "CRITICAL" : "LOW", title: `${b.provider} bucket ${b.bucket} (${b.status})`, cat: "CLOUD", conf: `HTTP ${b.http_code}`, desc: b.url, evidence: b, assets: [b.bucket], remediation: b.status === "PUBLIC_LISTABLE" ? "Disable public bucket ACLs immediately." : "Private access enforced." }));

    const gh = results.github_osint || {};
    if (gh.git_exposed) push({ sev: "CRITICAL", title: "Exposed /.git directory on web root", cat: "GIT EXPOSURE", conf: "HTTP 200", desc: (gh.exposed_git_paths || []).join(", "), evidence: gh, assets: gh.exposed_git_paths || [], remediation: "Block /.git/* at web server." });
    (gh.repositories || []).slice(0, 6).forEach(r => push({ sev: "LOW", title: `GitHub repo: ${r.full_name}`, cat: "GITHUB", conf: `${r.stars || 0} stars`, desc: r.description || r.html_url, evidence: r, assets: [r.full_name], remediation: "Audit repo for leaked credentials." }));

    const js = results.js_endpoints || {};
    (js.potential_secrets || []).forEach(s => push({ sev: "CRITICAL", title: `Potential ${s.type} in client JS`, cat: "JS SECRET", conf: "Pattern", desc: `${s.source}: ${s.preview}`, evidence: s, assets: [s.source], remediation: "Remove hardcoded secrets and rotate keys." }));

    const missingHdrs = ((results.http_headers || {}).security_headers || {}).missing || [];
    if (missingHdrs.length) push({ sev: missingHdrs.length >= 4 ? "MEDIUM" : "LOW", title: `Missing ${missingHdrs.length} HTTP security header(s): ${missingHdrs.slice(0, 4).join(", ")}`, cat: "HTTP HEADERS", conf: `HTTP ${(results.http_headers || {}).response_code || "?"}`, desc: missingHdrs.join(", "), evidence: (results.http_headers || {}).security_headers || {}, assets: [results.target || tab.target], remediation: "Configure HSTS, CSP, X-Frame-Options, and X-Content-Type-Options." });

    const cert = results.certificate || results.certificates_free || {};
    if (cert.certificate && cert.certificate.info) {
      const ci = cert.certificate.info;
      push({ sev: (cert.issues || []).length ? "MEDIUM" : "SAFE", title: `TLS Cert: ${ci.subject || results.target} (${ci.issuer || "Unknown"})`, cat: "SSL / TLS", conf: `${(cert.subdomains_from_certs || []).length} CT subs`, desc: `Valid ${ci.valid_from || "?"} -> ${ci.valid_until || "?"}`, evidence: ci, assets: (cert.subdomains_from_certs || []).slice(0, 8), remediation: "Monitor TLS expiry." });
    }

    const em = results.email_osint || {};
    if (em.summary) push({ sev: em.hibp && em.hibp.breached ? "HIGH" : "LOW", title: `Email OSINT: ${em.summary.email} (${em.summary.mail_provider || "Mail"})`, cat: "EMAIL", conf: `${em.platforms_found || 0} platforms`, desc: `Breached: ${em.summary.is_breached ? "Yes" : "No"}`, evidence: em.summary, assets: [em.summary.domain].filter(Boolean), remediation: "Verify MFA & rotate breached credentials." });

    const ph = results.phone_osint || {};
    if (ph.summary) push({ sev: ph.summary.is_spam ? "HIGH" : "LOW", title: `Phone OSINT: ${ph.summary.formatted || ph.summary.phone} (${ph.summary.carrier || ph.summary.country || "Carrier"})`, cat: "PHONE", conf: ph.summary.number_type || "E.164", desc: `Valid: ${ph.summary.valid} · Spam reports: ${ph.summary.spam_reports || 0}`, evidence: ph.summary, assets: [], remediation: "Check carrier & fraud flags." });

    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
    out.sort((a, b) => (rank[a.sev] ?? 9) - (rank[b.sev] ?? 9));
    return out;
  }

  function extractDnsData(results) {
    const dnsEnum = results.dns_enum || {};
    const records = [];
    Object.entries(dnsEnum.dns_records || {}).forEach(([rtype, vals]) => {
      if (Array.isArray(vals)) vals.forEach(v => records.push({ type: rtype, value: typeof v === "object" ? JSON.stringify(v) : String(v) }));
      else if (vals) records.push({ type: rtype, value: String(vals) });
    });
    const whoisRaw = results.whois_extended || results.whois || null;
    const certRaw = results.certificate || results.certificates_free || null;
    return {
      records,
      nameservers: dnsEnum.nameservers || (whoisRaw && whoisRaw.nameservers) || [],
      mx: dnsEnum.mx_servers || [],
      zoneTransfer: dnsEnum.zone_transfer || null,
      security: results.dns_security || null,
      whois: whoisRaw,
      cert: certRaw,
      ctSubs: (certRaw && certRaw.subdomains_from_certs) ? certRaw.subdomains_from_certs : []
    };
  }

  function extractAssets(results) {
    const ips = [], seenIp = new Set();
    ((results.bgp_asn || {}).mappings || []).forEach(m => {
      if (m.ip && !seenIp.has(m.ip)) {
        seenIp.add(m.ip);
        ips.push({ ip: m.ip, asn: m.asn || "—", prefix: m.bgp_prefix || m.cidr || "—", rir: (m.rir || "—").toUpperCase(), org: m.as_name || m.network_name || "—", country: m.country || "—" });
      }
    });
    const ipInt = results.ip_intelligence || {};
    if (ipInt.ip_address && !seenIp.has(ipInt.ip_address)) {
      seenIp.add(ipInt.ip_address);
      const geo = ipInt.geolocation || {}, asn = ipInt.asn_info || {};
      ips.push({ ip: ipInt.ip_address, asn: asn.asn || "—", prefix: asn.prefix || "—", rir: "GEO", org: geo.isp || asn.asn_name || "—", country: [geo.city, geo.country].filter(Boolean).join(", ") || "—" });
    }
    (((results.dns_enum || {}).dns_records || {}).A || []).forEach(ip => {
      if (ip && !seenIp.has(ip)) { seenIp.add(ip); ips.push({ ip, asn: "DNS A", prefix: "—", rir: "DNS", org: "Resolved", country: "—" }); }
    });

    const subdomains = [], seenSub = new Set(), tkMap = {};
    ((results.subdomain_takeover || results.takeover || {}).findings || []).forEach(f => {
      if (f.subdomain) tkMap[f.subdomain] = `${f.service_name || "CNAME"} (${f.vulnerable ? "VULNERABLE" : "CNAME"})`;
    });
    ((results.certificate || results.certificates_free || {}).subdomains_from_certs || []).forEach(s => {
      if (s && !seenSub.has(s)) { seenSub.add(s); subdomains.push({ host: s, source: "CT Logs", info: tkMap[s] || "Certificate SAN" }); }
    });
    ((results.dns_enum || {}).subdomains || []).forEach(s => {
      const host = s.subdomain || s;
      if (host && !seenSub.has(host)) { seenSub.add(host); subdomains.push({ host, source: "DNS Enum", info: tkMap[host] || (s.ips || []).join(", ") || "Resolved" }); }
    });
    (((results.domain_intel || {}).ct || {}).subdomains || []).forEach(s => {
      if (s && !seenSub.has(s)) { seenSub.add(s); subdomains.push({ host: s, source: "CT (crt.sh)", info: tkMap[s] || "Certificate SAN" }); }
    });
    ((((results.certificate || {}).certificate || {}).info || {}).san || []).forEach(s => {
      if (s && !seenSub.has(s)) { seenSub.add(s); subdomains.push({ host: s, source: "TLS SAN", info: tkMap[s] || "Live Cert" }); }
    });

    const ps = results.port_scan || {};
    const ports = (ps.open_ports || []).map(p => {
      const svc = (ps.services || {})[p] || (ps.services || {})[String(p)] || {};
      return { port: p, ip: ps.target_ip || results.target || "—", service: typeof svc === "string" ? svc : (svc.service || "TCP"), banner: typeof svc === "object" ? (svc.banner || svc.version || "Open") : "Open" };
    });
    const wafRaw = results.waf_detection || {};
    const wafs = Array.isArray(wafRaw.waf_results) ? wafRaw.waf_results : (Array.isArray(wafRaw) ? wafRaw : []);
    const headers = [];
    const sh = (results.http_headers || {}).security_headers || {};
    (sh.present || []).forEach(h => headers.push({ category: "Header", item: h, status: "PRESENT" }));
    (sh.missing || []).forEach(h => headers.push({ category: "Header", item: h, status: "MISSING" }));
    const tech = [];
    Object.entries((results.technology || {}).technologies || {}).forEach(([k, arr]) => {
      if (Array.isArray(arr)) arr.forEach(item => tech.push({ category: k.replace(/_/g, " "), item, status: "DETECTED" }));
    });
    const wb = results.wayback || results.wayback_analysis || {};
    const waybackUrls = ((wb.discovered_urls || {}).sample_urls || []).length
      ? (wb.discovered_urls || {}).sample_urls
      : (wb.snapshots || []).slice(0, 25).map(s => s.url || s.original).filter(Boolean);
    const dorks = [];
    Object.entries((results.google_dorking || {}).dorks || {}).forEach(([k, qs]) => {
      if (Array.isArray(qs)) qs.forEach(q => dorks.push({ category: k.replace(/_/g, " "), query: q }));
    });
    const ti = results.threat_intel || {};
    const ks = results.knowledge_sources || {};
    return {
      ips, subdomains, ports, wafs,
      knowledge: ks && ks.module === "knowledge_sources" ? ks : null,
      cloud: ((results.cloud_buckets || {}).buckets || []).map(b => ({
        ...b,
        attribution: b.attribution || "unverified",
        confidence: b.confidence || "low"
      })),
      cloudWarnings: (results.cloud_buckets || {}).warnings || [],
      repos: (results.github_osint || {}).repositories || [],
      repoNoise: (results.github_osint || {}).excluded_noise_count || 0,
      gitExposed: (results.github_osint || {}).exposed_git_paths || [],
      endpoints: ((results.js_endpoints || {}).endpoints || []).map(e => ({ endpoint: e })),
      secrets: (results.js_endpoints || {}).potential_secrets || [],
      headers, tech, waybackUrls, dorks,
      dnsbls: (ti.dnsbl_results || []).concat(ti.domain_dnsbl_results || []),
      metadataFiles: (results.metadata || {}).extracted_metadata || [],
      // Autonomous mode: how the target was interpreted, what was planned, and
      // the ready-to-apply remediation the backend generated.
      autoProfile: results.auto_profile || null,
      autoPlan: results.auto_plan || null,
      actions: results.actions || [],
      wrapper: results.wrapper || null
    };
  }

  /* ─── Physics Force-Directed Layout ─── */
  function layoutForceGraph(apiGraph) {
    if (!apiGraph || !Array.isArray(apiGraph.nodes) || !apiGraph.nodes.length) return { nodes: [], edges: [] };

    const W = 860, H = 520, cx = W / 2, cy = H / 2;
    const edges = (apiGraph.edges || []).map(e => ({ s: e.source, t: e.target, rel: e.relation }));
    const nodes = apiGraph.nodes.map((n, i) => ({
      id: n.id,
      label: n.label,
      type: i === 0 ? "domain" : (n.group || "prefix"),
      x: cx,
      y: cy,
      meta: n
    }));

    // Deterministic spiral layout: the target sits in the middle and every
    // discovered node gets its own ring slot on a golden-angle spiral. It never
    // overlaps regardless of how many nodes come back, and it reads the same
    // way on every scan.
    if (nodes.length > 1) {
      const priority = ["ip", "asn", "prefix", "api_endpoint", "email", "subdomain", "cloud_bucket", "github_repo"];
      const rank = t => {
        const i = priority.indexOf(t);
        return i === -1 ? priority.length : i;
      };
      const rest = nodes.slice(1).sort((a, b) => rank(a.type) - rank(b.type));
      const golden = 2.399963229728653;
      const inner = 138;
      const maxRadius = 296;
      const step = rest.length > 1 ? Math.min(58, (maxRadius - inner) / (rest.length - 1)) : 0;

      rest.forEach((n, i) => {
        const angle = -Math.PI / 2 + i * golden;
        const radius = inner + i * step;
        n.x = cx + radius * Math.cos(angle);
        n.y = cy + radius * Math.sin(angle);
      });

      nodes.forEach(n => {
        n.x = Math.max(104, Math.min(W - 104, n.x));
        n.y = Math.max(34, Math.min(H - 34, n.y));
      });
      nodes[0].x = cx;
      nodes[0].y = cy;
    }

    return { nodes, edges };
  }

  function hydrateTab(tab, results, apiGraph, elapsed) {
    const risk = results.risk_score || { score: 0, level: "LOW", factors: [] };
    const bgp = results.bgp_asn || {};
    const first = (bgp.mappings || [])[0] || {};
    const ipInt = results.ip_intelligence || {};
    const geo = ipInt.geolocation || {};
    const fallbackIp = first.ip || ipInt.ip_address || (((results.dns_enum || {}).dns_records || {}).A || [])[0] || "—";

    tab.findings = extractFindings(tab, results);
    tab.dnsData = extractDnsData(results);
    tab.assetsData = extractAssets(results);
    tab.identityData = { email: results.email_osint || null, phone: results.phone_osint || null, social: results.social_media || null, leaks: results.leak_check || null };
    tab.summary = {
      target: results.target || tab.target,
      entityType: detectEntityType(results.target || tab.target),
      primaryIp: fallbackIp,
      asn: first.asn || (ipInt.asn_info || {}).asn || "—",
      isp: first.as_name || first.network_name || geo.isp || "—",
      location: [geo.city, geo.country].filter(Boolean).join(", ") || "—",
      lat: typeof geo.latitude === "number" ? geo.latitude : null,
      lon: typeof geo.longitude === "number" ? geo.longitude : null,
      timezone: geo.timezone || "—",
      riskScore: risk.score ?? 0,
      riskLevel: risk.level || "LOW",
      dnsGrade: (results.dns_security || {}).security_grade || "—",
      duration: elapsed,
      sources: results.modules_completed || 1,
      ts: new Date().toISOString().slice(11, 19) + " UTC"
    };
    tab.selectedFindingIdx = 0;
    tab.raw = results;
    tab.telemetry = `Ready · ${tab.target} · ${elapsed} · ${tab.findings.length} findings · ${tab.assetsData.subdomains.length} subdomains`;
    tab.graph = layoutForceGraph(apiGraph);
  }

  /* ─── Progress Telemetry ─── */
  function updateProgressUI(tab) {
    document.getElementById("wbProgressBar").style.width = `${tab.progress}%`;
    document.getElementById("wbTelemetryMsg").textContent = tab.telemetry;
    document.getElementById("wbTelemetryPct").textContent = `${tab.progress}%`;

    const modGrid = document.getElementById("wbModuleGrid");
    const entries = Object.entries(tab.modulesState || {});
    if (entries.length) {
      modGrid.style.display = "grid";
      modGrid.innerHTML = entries.map(([name, info]) => {
        const st = info.status || "running";
        const dur = info.duration !== undefined && info.duration !== null ? `${info.duration}s` : (st === "running" ? "live" : "");
        return `<div class="mod-pill"><div class="mod-pill-left"><span class="mod-dot ${escHtml(st)}"></span><span class="mod-pill-name" title="${escHtml(name)}">${escHtml(name)}</span></div><span class="mod-dur">${escHtml(dur)}</span></div>`;
      }).join("");
    } else {
      modGrid.style.display = "none";
    }

    const feedBtn = document.getElementById("toggleFeedBtn");
    const feedEl = document.getElementById("wbLiveFeed");
    if (tab.events && tab.events.length) {
      feedBtn.style.display = "inline-flex";
      feedBtn.textContent = tab.showFeed ? "Hide Feed" : `Telemetry (${tab.events.length})`;
      feedEl.style.display = tab.showFeed ? "block" : "none";
      if (tab.showFeed) {
        feedEl.innerHTML = tab.events.map(ev => {
          const cls = ev.status === "completed" ? "ok" : (ev.status === "failed" || ev.status === "timeout") ? "err" : "";
          return `<div class="feed-line ${cls}">${escHtml(ev.message)}</div>`;
        }).join("");
        feedEl.scrollTop = feedEl.scrollHeight;
      }
    } else {
      feedBtn.style.display = "none";
      feedEl.style.display = "none";
    }
  }

  /* ─── Main Workbench Render ─── */
  function renderWorkbench() {
    const scrollEl = document.getElementById("workbenchScroll");
    const prevScroll = scrollEl ? scrollEl.scrollTop : 0;
    renderTabStrip();
    const tab = getActiveTab();
    document.getElementById("wbTargetInput").value = tab.target;
    document.getElementById("wbModuleSelect").value = tab.module;
    onTargetInputChange(tab.target);
    renderModulePicker(tab);

    const btn = document.getElementById("wbRunBtn");
    const stopBtn = document.getElementById("wbStopBtn");
    const lbl = document.getElementById("wbRunBtnLabel");
    btn.disabled = tab.scanning;
    lbl.innerHTML = tab.scanning ? `<span class="mini-spinner"></span> Scanning…` : `Investigate`;
    stopBtn.style.display = tab.scanning && tab.jobId && ["full_free", "deep_ports", "custom", "auto", "all"].includes(tab.module) ? "inline-flex" : "none";

    updateProgressUI(tab);

    document.querySelectorAll(".mode-btn").forEach(b => b.classList.toggle("active", b.dataset.sub === tab.subTab));
    const setCount = (id, value) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(value);
    };
    const surfaceCount = (tab.assetsData.subdomains || []).length + (tab.assetsData.ports || []).length;
    const { rec } = caseFor(tab.target);
    setCount("cntFindings", tab.findings.length);
    setCount("cntSurface", surfaceCount);
    setCount("cntGraph", (tab.graph.nodes || []).length);
    setCount("cntTimeline", tab.findings.length + rec.notes.length + rec.audit.length);
    setCount("cntHistory", STATE.historyRows.length);
    renderSubTabContent(tab);
    renderNotebook(tab);
    if (scrollEl && prevScroll > 0) scrollEl.scrollTop = prevScroll;
  }

  window.switchSubTab = sub => { getActiveTab().subTab = sub; renderWorkbench(); };
  window.setSurfaceFilter = sf => { getActiveTab().surfaceFilter = sf; renderSubTabContent(getActiveTab()); };

  function renderSubTabContent(tab) {
    const pane = document.getElementById("wbSubContent");
    if (tab.subTab === "triage") renderTriageSubTab(tab, pane);
    else if (tab.subTab === "graph") renderGraphSubTab(tab, pane);
    else if (tab.subTab === "timeline") renderTimelineSubTab(tab, pane);
    else if (tab.subTab === "history" || tab.subTab === "raw") renderHistorySubTab(tab, pane);
    else renderHostDossier(tab, pane);
  }

  /* ─── Mode 1: Shodan / Censys Style Unified Host & Entity Dossier ─── */
  function renderHostDossier(tab, pane) {
    const s = tab.summary, a = tab.assetsData, d = tab.dnsData, id = tab.identityData;
    const hasData = Object.keys(tab.raw || {}).length > 0;

    if (!hasData && !tab.scanning) {
      pane.innerHTML = `
        <div class="panel">
          <div class="panel-body" style="padding:36px 24px;text-align:center;">
            <div style="font-family:var(--font-display);font-size:1.45rem;margin-bottom:8px;">Ready to Profile <span class="grad-text">${escHtml(tab.target || "Any Target")}</span></div>
            <p style="color:var(--muted-fg);max-width:560px;margin:0 auto 18px;">Click <strong>Investigate</strong> above to gather DNS, Mail Security, TLS certificates, GeoIP, BGP/ASN, subdomains, threat feeds, and open ports — or pick a sample dossier:</p>
            <div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;">
              <button class="btn btn-primary btn-sm" onclick="useQuickTarget('nmap.org','full_free')">Run nmap.org Host Dossier</button>
              <button class="btn btn-outline btn-sm" onclick="useQuickTarget('nmap.org','deep_ports')">Run Deep Recon + Ports &amp; WAF</button>
              <button class="btn btn-outline btn-sm" onclick="useQuickTarget('1.1.1.1','ip_intel')">Inspect IP 1.1.1.1</button>
              <button class="btn btn-outline btn-sm" onclick="useQuickTarget('security@nmap.org','email')">Email Intelligence</button>
            </div>
          </div>
        </div>`;
      return;
    }

    const bannerHtml = `
      <div class="host-banner">
        <div class="host-id-block">
          ${riskGaugeSvg(s.riskScore, s.riskLevel)}
          <div style="min-width:0;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class="host-title mono">${escHtml(s.target)}</span>
              ${sevBadge(s.riskLevel)}
              <span class="badge badge-low">${escHtml(s.entityType)}</span>
            </div>
            <div class="host-meta-chips mono" style="font-size:11.5px;color:var(--muted-fg);">
              <span>IP: <strong style="color:var(--fg);">${escHtml(s.primaryIp)}</strong></span>
              <span>·</span>
              <span>ASN: <strong style="color:var(--fg);">${escHtml(s.asn)}</strong></span>
              <span>·</span>
              <span>${escHtml(s.isp)}</span>
              <span>·</span>
              <span>${escHtml(s.location)}</span>
            </div>
          </div>
        </div>
        <div class="host-metrics-right">
          <div class="mini-kpi"><div class="mini-kpi-val">${a.subdomains.length}</div><div class="mini-kpi-lbl">Subdomains</div></div>
          <div class="mini-kpi"><div class="mini-kpi-val">${d.records.length}</div><div class="mini-kpi-lbl">DNS Records</div></div>
          <div class="mini-kpi"><div class="mini-kpi-val">${a.ports.length}</div><div class="mini-kpi-lbl">Open Ports</div></div>
          <div class="mini-kpi"><div class="mini-kpi-val">${tab.findings.length}</div><div class="mini-kpi-lbl">Findings</div></div>
          <div class="mini-kpi"><div class="mini-kpi-val">${escHtml(s.duration)}</div><div class="mini-kpi-lbl">${s.sources} Modules</div></div>
        </div>
      </div>`;

    /* Left Rail: GeoIP Map + Open Ports + Auth Scorecard + Headers/Tech */
    const sec = d.security || {};
    const spf = sec.spf || {}, dmarc = sec.dmarc || {}, dkim = sec.dkim || {}, dnssec = sec.dnssec || {};
    const certInfo = (d.cert && d.cert.certificate && d.cert.certificate.info) || {};
    const whois = d.whois || {};
    const hdrTech = a.headers.concat(a.tech);

    const railHtml = `
      <div class="dossier-rail">
        <!-- GeoIP & BGP Network Card -->
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Geolocation &amp; Routing</span><span class="badge">${escHtml(s.asn)}</span></div>
          <div class="panel-body">
            ${renderGeoMapSvg(s.lat, s.lon, s.location !== "—" ? s.location : s.primaryIp)}
            <table class="kv-table">
              <tr><td>Primary IP</td><td>${escHtml(s.primaryIp)}</td></tr>
              <tr><td>Organization</td><td>${escHtml(s.isp)}</td></tr>
              <tr><td>Location</td><td>${escHtml(s.location)}</td></tr>
              <tr><td>Timezone</td><td>${escHtml(s.timezone)}</td></tr>
              <tr><td>BGP Prefix</td><td>${escHtml((a.ips[0] || {}).prefix || "—")}</td></tr>
            </table>
          </div>
        </div>

        <!-- Open Ports & Perimeter WAF (Shodan Style) -->
        <div class="panel">
          <div class="panel-header">
            <span class="panel-title">Open Ports &amp; WAF</span>
            <button class="btn btn-outline btn-xs" onclick="probePortsQuick()">Probe Ports &amp; WAF</button>
          </div>
          <div class="panel-body">
            ${a.ports.length
              ? `<div class="port-grid">${a.ports.map(p => `<div class="port-badge"><span class="port-num">${escHtml(p.port)}</span><span>${escHtml(p.service)}</span></div>`).join("")}</div>`
              : `<div style="font-size:12px;color:var(--muted-fg);margin-bottom:8px;">No ports probed yet — click <strong>Probe Ports &amp; WAF</strong> to scan top 18 service ports cleanly.</div>`}
            ${a.wafs.length ? `<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;">${a.wafs.map(w => `<span class="badge badge-safe">WAF: ${escHtml(w.waf_detected || "None")}</span>`).join("")}</div>` : ""}
          </div>
        </div>

        <!-- Mail, DNS Auth, WHOIS & TLS -->
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Mail Auth, WHOIS &amp; TLS</span><span class="badge">Grade ${escHtml(sec.security_grade || "—")}</span></div>
          <div class="panel-body">
            <div class="auth-grid">
              <div class="auth-tile"><span class="auth-tile-lbl">SPF</span>${sevBadge(spf.exists ? "PRESENT" : "MEDIUM")}</div>
              <div class="auth-tile"><span class="auth-tile-lbl">DMARC</span>${sevBadge(dmarc.exists ? "PRESENT" : "HIGH")}</div>
              <div class="auth-tile"><span class="auth-tile-lbl">DKIM</span>${sevBadge((dkim.selectors_found || []).length ? "PRESENT" : "LOW")}</div>
              <div class="auth-tile"><span class="auth-tile-lbl">DNSSEC</span>${sevBadge(dnssec.enabled ? "ENABLED" : "MEDIUM")}</div>
              <div class="auth-tile"><span class="auth-tile-lbl">AXFR</span>${sevBadge(d.zoneTransfer && d.zoneTransfer.success ? "CRITICAL" : "SAFE")}</div>
              <div class="auth-tile"><span class="auth-tile-lbl">TLS Cert</span>${sevBadge(certInfo.issuer ? "VALID" : "LOW")}</div>
            </div>
            <table class="kv-table">
              <tr><td>Registrar</td><td>${escHtml((whois.registrar_info || {}).name || "—")}</td></tr>
              <tr><td>Domain Expiry</td><td>${escHtml((whois.dates || {}).expires || "—")}</td></tr>
              <tr><td>TLS Issuer</td><td>${escHtml(certInfo.issuer || "—")}</td></tr>
              <tr><td>TLS Expires</td><td>${escHtml(certInfo.valid_until || "—")}</td></tr>
            </table>
          </div>
        </div>

        <!-- Tech Stack & HTTP Security Headers -->
        <div class="panel">
          <div class="panel-header"><span class="panel-title">HTTP Headers &amp; Tech Stack</span><span class="badge">${hdrTech.length}</span></div>
          <div class="table-scroll" style="max-height:260px;overflow-y:auto;">
            <table class="data-table">
              <tbody>${hdrTech.length ? hdrTech.map(h => `<tr><td style="font-size:12px;">${escHtml(h.item)}</td><td>${sevBadge(h.status === "MISSING" ? "MEDIUM" : h.status === "PRESENT" ? "SAFE" : "LOW")}</td></tr>`).join("")
                : `<tr><td style="text-align:center;padding:18px;color:var(--muted-fg);">No HTTP/tech items yet.</td></tr>`}</tbody>
            </table>
          </div>
        </div>
      </div>`;

    /* Right Main Column: Prioritized Findings + Inline Inspector + Unified Surface Tables */
    const q = (tab.findingQuery || "").toLowerCase();
    const sevCounts = { ALL: tab.findings.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, SAFE: 0 };
    tab.findings.forEach(f => { if (sevCounts[f.sev] !== undefined) sevCounts[f.sev]++; });
    const filtered = tab.findings.filter(f =>
      (tab.sevFilter === "ALL" || f.sev === tab.sevFilter) &&
      (!q || f.title.toLowerCase().includes(q) || f.cat.toLowerCase().includes(q) || f.desc.toLowerCase().includes(q))
    );
    const selected = filtered[tab.selectedFindingIdx] || filtered[0] || null;
    const pills = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"].map(sv =>
      `<button class="pill-btn ${tab.sevFilter === sv ? "active" : ""}" onclick="setSevFilter('${sv}')">${sv} (${sevCounts[sv]})</button>`
    ).join("");

    const sf = tab.surfaceFilter || "ALL";
    const showSf = k => sf === "ALL" || sf === k;
    const sfPills = [
      ["ALL", "All Surface"], ["SUBS", `Subdomains (${a.subdomains.length})`],
      ["DNS", `DNS (${d.records.length})`], ["THREAT", `Threat Intel (${a.dnsbls.length})`],
      ["CLOUD", `Cloud & Git (${a.cloud.length + a.repos.length})`],
      ["WEB", `JS & Archive (${a.endpoints.length + a.waybackUrls.length})`],
      ["DORKS", `Dorks (${a.dorks.length})`]
    ].map(([k, lbl]) => `<button class="pill-btn ${sf === k ? "active" : ""}" onclick="setSurfaceFilter('${k}')">${escHtml(lbl)}</button>`).join("");

    const identityCards = (id.email || id.phone || id.social || id.leaks) ? renderIdentityCardsHtml(id) : "";

    // Autonomous layer: show what the target was interpreted as and the fixes
    // the backend prepared, so the analyst never has to guess the next step.
    const autoHtml = (a.autoProfile || (a.actions && a.actions.length)) ? `
      <div class="panel">
        <div class="panel-header">
          <span class="panel-title">Autonomous Investigation</span>
          <span class="badge">${a.actions ? a.actions.length : 0} action(s)</span>
        </div>
        <div style="padding:10px 12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:12px;">
          <span style="color:var(--muted-fg);">Interpreted as</span>
          <span class="badge">${escHtml((a.autoProfile && a.autoProfile.kind) || "unknown")}</span>
          <span style="color:var(--muted-fg);">confidence</span>
          <span class="badge">${escHtml((a.autoProfile && a.autoProfile.confidence) || "-")}</span>
          ${a.autoPlan && a.autoPlan.step_count ? `<span style="color:var(--muted-fg);">·</span><span class="badge">${a.autoPlan.step_count} modules planned</span>` : ""}
        </div>
        ${(a.autoProfile && a.autoProfile.notes && a.autoProfile.notes.length) ? `<div style="padding:0 12px 8px;font-size:11px;color:var(--muted-fg);">${a.autoProfile.notes.map(escHtml).join(" · ")}</div>` : ""}
        ${(a.actions && a.actions.length) ? `
        <div class="table-scroll" style="max-height:260px;overflow-y:auto;">
          <table class="data-table">
            <thead><tr><th>Severity</th><th>Remediation</th><th>Verify</th></tr></thead>
            <tbody>
              ${a.actions.map(act => `
                <tr>
                  <td>${sevBadge(act.severity)}</td>
                  <td>
                    <div style="font-weight:600;">${escHtml(act.title)}</div>
                    <details style="margin-top:4px;"><summary style="cursor:pointer;color:var(--muted-fg);font-size:11px;">show fix</summary>
                      <pre class="mono" style="white-space:pre-wrap;font-size:11px;margin:6px 0 0;color:var(--muted-fg);">${escHtml(act.fix)}</pre>
                    </details>
                  </td>
                  <td class="mono" style="font-size:11px;color:var(--muted-fg);">${escHtml(act.verify)}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>` : `<div style="padding:10px 12px;font-size:12px;color:var(--muted-fg);">No remediation actions were generated.</div>`}
      </div>` : "";

    const wrapperHtml = (a.wrapper && a.wrapper.summary) ? `
      <div class="panel">
        <div class="panel-header">
          <span class="panel-title">Wrapper Coverage - every probe and tool method</span>
          <span class="badge">${a.wrapper.summary.probes_run} probes</span>
        </div>
        <div style="padding:10px 12px;display:flex;gap:8px;flex-wrap:wrap;font-size:12px;">
          <span class="badge">ok ${a.wrapper.summary.ok}</span>
          <span class="badge">empty ${a.wrapper.summary.empty}</span>
          <span class="badge">error ${a.wrapper.summary.error}</span>
          <span class="badge">timeout ${a.wrapper.summary.timeout}</span>
          <span class="badge">${a.wrapper.summary.external_installed} tool binaries</span>
          <span class="badge">${a.wrapper.summary.external_native} native fallbacks</span>
          <span style="color:var(--muted-fg);">risk ${a.wrapper.summary.risk_score}/100</span>
        </div>
        ${(a.wrapper.tool_inventory && a.wrapper.tool_inventory.length) ? `
        <div class="table-scroll" style="max-height:240px;overflow-y:auto;">
          <table class="data-table">
            <thead><tr><th>Tool</th><th>Mode</th><th>Version</th><th>Method</th></tr></thead>
            <tbody>
              ${a.wrapper.tool_inventory.map(t => `<tr>
                <td class="mono">${escHtml(t.name)}</td>
                <td>${t.installed ? '<span class="badge badge-low">binary</span>' : '<span class="badge">native</span>'}</td>
                <td class="mono" style="color:var(--muted-fg);">${escHtml(t.version || "-")}</td>
                <td style="color:var(--muted-fg);font-size:11px;">${escHtml(t.method || "")}</td>
              </tr>`).join("")}
            </tbody>
          </table>
        </div>` : ""}
        ${(a.wrapper.skipped && a.wrapper.skipped.length) ? `<div style="padding:8px 12px;font-size:11px;color:var(--muted-fg);">
          ${a.wrapper.skipped.length} probe(s) skipped - see the exported JSON for reasons.</div>` : ""}
      </div>` : "";

    const mainHtml = `
      <div class="dossier-main">
        ${identityCards}
        ${autoHtml}
        ${wrapperHtml}

        <!-- Findings + Inline Evidence Inspector -->
        <div class="panel">
          <div class="panel-header">
            <div class="filter-row">${pills}</div>
            <input class="input mono" style="height:31px;width:190px;font-size:12px;" placeholder="Filter findings…" value="${escHtml(tab.findingQuery)}" oninput="setFindingQuery(this.value)" />
          </div>
          <div class="table-scroll" style="max-height:330px;overflow-y:auto;">
            <table class="data-table">
              <thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Category</th><th>Signal</th></tr></thead>
              <tbody>
                ${filtered.length ? filtered.map((f, idx) => `
                  <tr class="clickable ${selected === f ? "selected" : ""}" onclick="selectFinding(${idx})">
                    <td class="mono nowrap" style="color:var(--muted-fg);">IC-${String(idx + 101).padStart(3, "0")}</td>
                    <td>${sevBadge(f.sev)}</td>
                    <td style="font-weight:600;">${escHtml(f.title)}</td>
                    <td><span class="badge">${escHtml(f.cat)}</span></td>
                    <td class="mono nowrap" style="color:var(--muted-fg);">${escHtml(f.conf)}</td>
                  </tr>`).join("") : `<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--muted-fg);">No findings match current filter.</td></tr>`}
              </tbody>
            </table>
          </div>
          ${selected ? `
            <div class="finding-inspector-inline">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  ${sevBadge(selected.sev)}
                  <strong style="font-size:13.5px;">${escHtml(selected.title)}</strong>
                </div>
                <button class="btn btn-outline btn-xs" onclick="copySelectedFinding()">Copy Evidence</button>
              </div>
              <div style="font-size:12px;color:var(--muted-fg);">${escHtml(selected.desc)}</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                <span style="font-size:11px;color:var(--muted-fg);">Remediation:</span>
                <span style="font-size:12px;">${escHtml(selected.remediation)}</span>
              </div>
              ${(selected.assets && selected.assets.length) ? `
                <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                  <span style="font-size:11px;color:var(--muted-fg);">Pivot:</span>
                  ${selected.assets.slice(0, 6).map(x => `<button class="pill-btn" data-pivot="${escHtml(x)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">${escHtml(x)} ↗</button>`).join("")}
                </div>` : ""}
            </div>` : ""}
        </div>

        <!-- Attack Surface Tables Filter -->
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Intelligence Tables</span><div class="filter-row">${sfPills}</div></div>
        </div>

        ${showSf("SUBS") ? `
          <div class="panel">
            <div class="panel-header"><span class="panel-title">Subdomains &amp; CT Discovery</span><span class="badge">${a.subdomains.length}</span></div>
            <div class="table-scroll" style="max-height:260px;overflow-y:auto;">
              <table class="data-table"><thead><tr><th>Hostname (Click to Investigate)</th><th>Source</th><th>Details</th></tr></thead><tbody>
                ${a.subdomains.length ? a.subdomains.map(sub => `<tr><td class="mono"><button class="btn btn-xs btn-ghost" data-pivot="${escHtml(sub.host)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">${escHtml(sub.host)} ↗</button></td><td><span class="badge badge-low">${escHtml(sub.source)}</span></td><td class="mono" style="color:var(--muted-fg);">${escHtml(sub.info)}</td></tr>`).join("")
                : `<tr><td colspan="3" style="text-align:center;padding:18px;color:var(--muted-fg);">No subdomains discovered.</td></tr>`}
              </tbody></table>
            </div>
          </div>` : ""}

        ${showSf("DNS") ? `
          <div class="panel">
            <div class="panel-header"><span class="panel-title">DNS Resource Records</span><span class="badge">${d.records.length}</span></div>
            <div class="table-scroll" style="max-height:250px;overflow-y:auto;">
              <table class="data-table"><thead><tr><th>Type</th><th>Value</th><th>Action</th></tr></thead><tbody>
                ${d.records.length ? d.records.map(r => `<tr><td><span class="badge badge-low">${escHtml(r.type)}</span></td><td class="mono" style="word-break:break-all;">${escHtml(r.value)}</td><td>${/^\d+\.\d+\.\d+\.\d+$/.test(r.value) ? `<button class="btn btn-xs btn-outline" data-pivot="${escHtml(r.value)}" onclick="pivotTarget(this.dataset.pivot,'ip_intel',true)">IP Intel</button>` : ""}</td></tr>`).join("")
                : `<tr><td colspan="3" style="text-align:center;padding:18px;color:var(--muted-fg);">No DNS records available.</td></tr>`}
              </tbody></table>
            </div>
          </div>` : ""}

        ${showSf("THREAT") ? `
          ${a.knowledge ? `
          <div class="panel">
            <div class="panel-header">
              <span class="panel-title">Public Knowledge Sources (Zero-Key)</span>
              <span class="badge">${escHtml(a.knowledge.asn || a.knowledge.ip || a.knowledge.target || "")}</span>
            </div>
            <div class="panel-body">
              <table class="kv-table">
                <tr><td>Shodan InternetDB Ports</td><td class="mono">${escHtml((a.knowledge.passive_ports || []).join(", ") || "None observed")}</td></tr>
                <tr><td>Known CVEs (EPSS-ranked)</td><td class="mono">${(a.knowledge.cve_details && a.knowledge.cve_details.length)
                  ? a.knowledge.cve_details.slice(0, 6).map(c => `${escHtml(c.cve)}${typeof c.epss === "number" ? ` (${(c.epss * 100).toFixed(1)}%)` : ""}`).join(", ")
                  : escHtml((a.knowledge.cves || []).join(", ") || "None listed")}</td></tr>
                <tr><td>GreyNoise Community</td><td>${escHtml((a.knowledge.greynoise || {}).classification || "unknown")}${(a.knowledge.greynoise || {}).riot ? " · RIOT Benign" : ""}${(a.knowledge.greynoise || {}).noise ? " · Scanner Noise" : ""}</td></tr>
                <tr><td>SANS ISC DShield</td><td class="mono">${(a.knowledge.dshield || {}).attacks ?? 0} attacks · ${(a.knowledge.dshield || {}).count ?? 0} targets</td></tr>
                <tr><td>RIPEstat RPKI ROA</td><td>${sevBadge(a.knowledge.rpki_status === "valid" ? "SAFE" : a.knowledge.rpki_status === "invalid" ? "HIGH" : "LOW")} <span class="mono">${escHtml(a.knowledge.rpki_status || "unknown")}</span></td></tr>
                <tr><td>PeeringDB Network</td><td>${escHtml((a.knowledge.peeringdb || {}).name || "—")} (${escHtml((a.knowledge.peeringdb || {}).info_type || "—")})</td></tr>
                <tr><td>Abuse Contacts</td><td class="mono">${escHtml((a.knowledge.abuse_contacts || []).join(", ") || "—")}</td></tr>
                <tr><td>Tor Exit Relay</td><td>${(a.knowledge.tor_exit || {}).is_tor_exit ? sevBadge("MEDIUM") : sevBadge("SAFE")} <span class="mono">${(a.knowledge.tor_exit || {}).is_tor_exit ? "Active Exit" : "No"}</span></td></tr>
                <tr><td>urlscan.io Captures</td><td>${(a.knowledge.urlscan && (a.knowledge.urlscan.scans || []).length)
                  ? a.knowledge.urlscan.scans.slice(0, 3).map(s => `<a class="pivot-link" href="${escHtml(s.result || s.url || "#")}" target="_blank" rel="noopener noreferrer">${escHtml(s.server || s.status || "scan")}${s.malicious ? " [MAL]" : ""} ↗</a>`).join(" ")
                  : `<span class="mono" style="color:var(--muted-fg);">None observed</span>`}</td></tr>
              </table>
            </div>
          </div>` : ""}
          <div class="panel">
            <div class="panel-header"><span class="panel-title">Threat Intel &amp; DNSBL Matrix</span><span class="badge">${a.dnsbls.length} feeds</span></div>
            <div class="table-scroll" style="max-height:230px;overflow-y:auto;">
              <table class="data-table"><thead><tr><th>Blocklist</th><th>Host / Zone</th><th>Status</th></tr></thead><tbody>
                ${a.dnsbls.length ? a.dnsbls.map(bl => {
                  const v = bl.verdict || (bl.listed ? "listed" : "clean");
                  const badge = v === "listed" ? "HIGH" : v === "refused" ? "MEDIUM" : v === "unavailable" ? "LOW" : "CLEAN";
                  return `<tr><td class="mono">${escHtml(bl.blocklist)}</td><td class="mono" style="color:var(--muted-fg);">${escHtml(bl.host || "—")}</td><td>${sevBadge(badge)} <span style="color:var(--muted-fg);font-size:10px;">${escHtml(v)}</span></td></tr>`;
                }).join("")
                : `<tr><td colspan="3" style="text-align:center;padding:18px;color:var(--muted-fg);">No DNSBL telemetry yet.</td></tr>`}
              </tbody></table>
            </div>
          </div>` : ""}

        ${showSf("CLOUD") && (a.cloud.length || a.repos.length) ? `
          <div class="grid-2">
            <div class="panel">
              <div class="panel-header"><span class="panel-title">Cloud Buckets</span><span class="badge">${a.cloud.filter(b => b.attribution === "confirmed").length} attributed / ${a.cloud.length}</span></div>
              <div class="table-scroll"><table class="data-table"><thead><tr><th>Bucket</th><th>Attribution</th><th>Status</th></tr></thead><tbody>
                ${a.cloud.length ? a.cloud.map(b => `<tr><td class="mono">${escHtml(b.bucket)}</td><td>${escHtml(b.attribution)}</td><td>${sevBadge(b.attribution === "confirmed" ? (b.status === "PUBLIC_LISTABLE" ? "CRITICAL" : "HIGH") : "LOW")}</td></tr>`).join("") : `<tr><td colspan="3" style="padding:16px;color:var(--muted-fg);">None detected.</td></tr>`}
              </tbody></table></div>
              ${a.cloudWarnings.length ? `<div style="padding:8px 12px;font-size:11px;color:var(--muted-fg);">${escHtml(a.cloudWarnings[0])}</div>` : ""}
            </div>
            <div class="panel">
              <div class="panel-header"><span class="panel-title">GitHub Repositories</span><span class="badge">${a.repos.length}</span></div>
              <div class="table-scroll"><table class="data-table"><tbody>
                ${a.repos.length ? a.repos.map(r => `<tr><td><a href="${escHtml(r.html_url || "#")}" target="_blank" style="color:var(--accent-text);" class="mono">${escHtml(r.full_name)}</a></td><td class="mono">${r.stars ?? 0}★</td></tr>`).join("") : `<tr><td style="padding:16px;color:var(--muted-fg);">None detected.</td></tr>`}
              </tbody></table></div>
            </div>
          </div>` : ""}

        ${showSf("WEB") && (a.endpoints.length || a.waybackUrls.length) ? `
          <div class="grid-2">
            <div class="panel"><div class="panel-header"><span class="panel-title">JS / API Endpoints</span><span class="badge">${a.endpoints.length}</span></div><div class="table-scroll" style="max-height:220px;overflow-y:auto;"><table class="data-table"><tbody>${a.endpoints.slice(0, 30).map(e => `<tr><td class="mono">${escHtml(e.endpoint)}</td></tr>`).join("")}</tbody></table></div></div>
            <div class="panel"><div class="panel-header"><span class="panel-title">Wayback Archive URLs</span><span class="badge">${a.waybackUrls.length}</span></div><div class="table-scroll" style="max-height:220px;overflow-y:auto;"><table class="data-table"><tbody>${a.waybackUrls.slice(0, 25).map(u => `<tr><td class="mono" style="word-break:break-all;"><a href="${escHtml(u)}" target="_blank" style="color:var(--accent-text);">${escHtml(u)}</a></td></tr>`).join("")}</tbody></table></div></div>
          </div>` : ""}

        ${showSf("DORKS") && a.dorks.length ? `
          <div class="panel">
            <div class="panel-header"><span class="panel-title">Google OSINT Recon Dorks</span><span class="badge">${a.dorks.length}</span></div>
            <div class="table-scroll" style="max-height:220px;overflow-y:auto;"><table class="data-table"><tbody>
              ${a.dorks.slice(0, 20).map(dk => `<tr><td><span class="badge">${escHtml(dk.category)}</span></td><td class="mono">${escHtml(dk.query)}</td><td><a class="btn btn-xs btn-outline" href="https://www.google.com/search?q=${encodeURIComponent(dk.query)}" target="_blank">Search ↗</a></td></tr>`).join("")}
            </tbody></table></div>
          </div>` : ""}
      </div>`;

    pane.innerHTML = bannerHtml + `<div class="dossier-grid">${railHtml}${mainHtml}</div>`;
  }

  function renderIdentityCardsHtml(id) {
    const parts = [];
    if (id.email) {
      const em = id.email, sum = em.summary || {}, plats = em.platform_presence || [];
      parts.push(`
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Email Intelligence: ${escHtml(sum.email || "")}</span>${sevBadge(em.risk_level || "LOW")}</div>
          <div class="panel-body">
            <table class="kv-table" style="margin-bottom:10px;">
              <tr><td>Mail Provider</td><td>${escHtml(sum.mail_provider || "—")}</td></tr>
              <tr><td>Breached (HIBP)</td><td>${sum.is_breached ? `YES (${sum.breach_count})` : "No public breach"}</td></tr>
              <tr><td>Disposable / Role</td><td>${sum.is_disposable ? "Disposable" : "Standard"} · ${sum.is_role_account ? "Role" : "Personal"}</td></tr>
            </table>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">${plats.filter(p => p.found).map(p => `<a class="pivot-link" href="${escHtml(p.url || "#")}" target="_blank">${escHtml(p.platform)} ↗</a>`).join("") || `<span style="color:var(--muted-fg);font-size:12px;">Platforms checked: ${plats.length}</span>`}</div>
          </div>
        </div>`);
    }
    if (id.phone) {
      const ph = id.phone, p = ph.parsing || {}, s = ph.summary || {};
      parts.push(`
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Phone Number Intelligence</span>${sevBadge(s.risk_level || "LOW")}</div>
          <div class="panel-body">
            <table class="kv-table">
              <tr><td>Formatted E.164</td><td>${escHtml(p.formatted_e164 || s.formatted || "—")}</td></tr>
              <tr><td>Country / Carrier</td><td>${escHtml(s.country || p.country_name || "—")} · ${escHtml(s.carrier || p.carrier || "—")}</td></tr>
              <tr><td>Line Type</td><td>${escHtml(s.number_type || p.number_type || "—")}</td></tr>
              <tr><td>Spam Reputation</td><td>${s.is_spam ? `FLAGGED (${s.spam_reports} reports)` : "Clean"}</td></tr>
            </table>
          </div>
        </div>`);
    }
    if (id.social) {
      const sc = id.social, list = sc.verified_platforms || sc.profiles_found || [];
      parts.push(`<div class="panel"><div class="panel-header"><span class="panel-title">Social Profiles (${escHtml(sc.search_term || "")})</span><span class="badge">${list.length}</span></div><div class="panel-body" style="display:flex;gap:6px;flex-wrap:wrap;">${list.map(u => `<a class="pivot-link" href="${escHtml(u.url || "#")}" target="_blank">${escHtml(u.platform || u.name || u.url)} ↗</a>`).join("") || "No verified profiles."}</div></div>`);
    }
    if (id.leaks) {
      const lk = id.leaks;
      parts.push(`<div class="panel"><div class="panel-header"><span class="panel-title">Breach &amp; Leak Check</span>${sevBadge(lk.risk_level || "LOW")}</div><div class="panel-body">${escHtml(lk.summary || "")}</div></div>`);
    }
    return parts.join("");
  }

  function getSurfaceFilteredFindings(tab) {
    const q = (tab.findingQuery || "").toLowerCase();
    return (tab.findings || []).filter(f =>
      (tab.sevFilter === "ALL" || f.sev === tab.sevFilter) &&
      (!q || f.title.toLowerCase().includes(q) || f.cat.toLowerCase().includes(q) || f.desc.toLowerCase().includes(q))
    );
  }

  window.setSevFilter = sv => { const t = getActiveTab(); t.sevFilter = sv; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.setDispFilter = df => { const t = getActiveTab(); t.dispFilter = df; renderSubTabContent(t); };
  window.setFindingQuery = q => { const t = getActiveTab(); t.findingQuery = q; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.selectFinding = idx => { const t = getActiveTab(); t.selectedFindingIdx = idx; renderSubTabContent(t); };
  window.copySelectedFinding = () => {
    const t = getActiveTab();
    const list = getSurfaceFilteredFindings(t);
    const f = list[t.selectedFindingIdx] || list[0];
    if (!f) return;
    window.copyText(JSON.stringify(f, null, 2));
  };



  /* ─── Case header: identity, risk and state, shared by triage and timeline ─── */
  function caseHeaderHtml(tab) {
    const { rec } = caseFor(tab.target);
    const st = CASE_STATUS[rec.status] || CASE_STATUS.new;
    const s = tab.summary;
    const meta = [s.entityType, s.primaryIp !== "—" ? s.primaryIp : "", s.asn !== "—" ? s.asn : "", s.isp !== "—" ? s.isp : "", s.ts && s.ts !== "—" ? `scan ${s.ts}` : ""]
      .filter(Boolean)
      .join("  ·  ");
    const open = (tab.findings || []).filter((f, i) => dispositionOf(rec, f, i) === "open").length;
    return `
      <section class="case-header">
        <div class="case-id">
          ${riskGaugeSvg(s.riskScore, s.riskLevel)}
          <div class="case-id-text">
            <div class="case-title mono">${escHtml(s.target || tab.target || "—")}</div>
            <div class="case-sub mono">${escHtml(meta || "no scan data yet")}</div>
          </div>
        </div>
        <div class="case-facts">
          <span class="case-status ${st.cls}">${escHtml(st.label)}</span>
          <span class="case-fact"><b>${open}</b> open</span>
          <span class="case-fact"><b>${(tab.findings || []).length}</b> findings</span>
          <span class="case-fact"><b>${s.sources || 0}</b> modules</span>
        </div>
      </section>`;
  }

  function getTriageFiltered(tab, rec) {
    const findings = tab.findings || [];
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
    const q = (tab.findingQuery || "").toLowerCase();
    const df = tab.dispFilter || "ALL";
    return findings
      .map((f, idx) => ({ f, idx, disp: dispositionOf(rec, f, idx) }))
      .filter(({ f, disp }) =>
        (tab.sevFilter === "ALL" || f.sev === tab.sevFilter) &&
        (df === "ALL" || disp === df) &&
        (!q || f.title.toLowerCase().includes(q) || f.cat.toLowerCase().includes(q) || (f.desc || "").toLowerCase().includes(q))
      )
      .sort((a, b) => (order[a.f.sev] ?? 9) - (order[b.f.sev] ?? 9) || String(a.f.title).localeCompare(String(b.f.title)));
  }

  /* ─── Triage: the analyst's queue, ranked by severity ─── */
  function renderTriageSubTab(tab, pane) {
    const { rec } = caseFor(tab.target);
    const findings = tab.findings || [];
    const counts = { ALL: findings.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, SAFE: 0 };
    findings.forEach(f => { if (counts[f.sev] !== undefined) counts[f.sev]++; });

    const dispCount = { open: 0, ack: 0, follow: 0, fp: 0 };
    findings.forEach((f, i) => { dispCount[dispositionOf(rec, f, i)]++; });

    const df = tab.dispFilter || "ALL";
    const filtered = getTriageFiltered(tab, rec);
    tab.triageFocusIdx = Math.max(0, Math.min(tab.triageFocusIdx || 0, Math.max(0, filtered.length - 1)));

    const dispPills = [["ALL", "All"], ...DISPOSITIONS].map(([k, lbl]) =>
      `<button class="pill-btn ${df === k ? "active" : ""}" onclick="setDispFilter('${k}')">${lbl}</button>`
    ).join("");

    const summary = `
      <div class="triage-summary">
        <div class="triage-kpis">
          ${[["Findings", findings.length], ["Untriaged", dispCount.open], ["Follow-up", dispCount.follow], ["False positive", dispCount.fp]]
            .map(([lbl, val]) => `<div class="triage-kpi"><span class="triage-kpi-val">${val}</span><span class="triage-kpi-lbl">${lbl}</span></div>`).join("")}
        </div>
        <div class="triage-filter">
          ${["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"].map(sv =>
            `<button class="pill-btn ${tab.sevFilter === sv ? "active" : ""}" onclick="setSevFilter('${sv}')">${sv} (${counts[sv]})</button>`).join("")}
        </div>
        <div class="triage-controls">
          <div class="triage-filter">${dispPills}</div>
          <input class="input mono triage-search" placeholder="Filter findings…" value="${escHtml(tab.findingQuery)}" oninput="setFindingQuery(this.value)" />
        </div>
      </div>`;

    const cards = filtered.map(({ f, idx }, pos) => {
      const disp = dispositionOf(rec, f, idx);
      const ev = f.evidence && typeof f.evidence === "object" ? f.evidence : {};
      const evList = Array.isArray(ev.evidence) ? ev.evidence.filter(Boolean) : [];
      const dispLabel = (DISPOSITIONS.find(([k]) => k === disp) || ["", "Open"])[1];
      const focusedCls = pos === tab.triageFocusIdx ? "is-focused" : "";
      return `
        <article class="triage-card ${focusedCls}" data-sev="${escHtml(f.sev)}" data-triage-pos="${pos}">
          <div class="triage-card-head">
            <span class="badge badge-${String(f.sev).toLowerCase()}">${escHtml(f.sev)}</span>
            <h3 class="triage-title">${escHtml(f.title)}</h3>
            <span class="triage-chip">${escHtml(f.cat)}</span>
            <span class="triage-chip">conf ${escHtml(f.conf)}</span>
            ${disp !== "open" ? `<span class="triage-flag is-${escHtml(disp)}">${escHtml(dispLabel)}</span>` : ""}
          </div>
          ${f.desc ? `<p class="triage-desc">${escHtml(f.desc)}</p>` : ""}
          ${evList.length ? `<div class="triage-evidence-chips">${evList.slice(0, 8).map(x =>
            `<button class="pivot-link" data-pivot="${escHtml(x)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">${escHtml(x)}</button>`).join("")}</div>` : ""}
          ${ev.source || ev.confidence ? `<div class="triage-source mono">source ${escHtml(ev.source || "module")} · confidence ${escHtml(ev.confidence || f.conf || "—")}</div>` : ""}
          ${f.remediation ? `<div class="triage-remed"><span class="triage-remed-lbl">Remediation</span>${escHtml(f.remediation)}</div>` : ""}
          <div class="triage-foot">
            <div class="triage-dispo" role="group" aria-label="Triage disposition">
              ${DISPOSITIONS.map(([k, lbl]) =>
                `<button class="disp-btn ${disp === k ? "active" : ""} is-${k}" data-idx="${idx}" data-disp="${k}" onclick="setDisposition(this.dataset.idx, this.dataset.disp)">${lbl}</button>`).join("")}
            </div>
            <div class="triage-tools">
              <button class="btn btn-ghost btn-xs" onclick="noteFromFinding(${idx})">Note</button>
              <button class="btn btn-ghost btn-xs" onclick="copyFinding(${idx})">Copy JSON</button>
            </div>
          </div>
          ${Object.keys(ev).length ? `<details class="triage-raw"><summary>Evidence &amp; source data</summary><pre class="json-code">${escHtml(JSON.stringify(ev, null, 2).slice(0, 4000))}</pre></details>` : ""}
        </article>`;
    }).join("");

    pane.innerHTML = `
      ${caseHeaderHtml(tab)}
      ${summary}
      <div class="triage-list">
        ${cards || `<div class="empty-state"><h3>Nothing in this severity</h3><p>No findings match the current filter. Widen the filter or run another scan.</p></div>`}
      </div>`;
  }

  /* ─── Timeline: case activity + scan evidence in one history ─── */
  function renderTimelineSubTab(tab, pane) {
    const { rec } = caseFor(tab.target);
    const activity = [];
    rec.audit.forEach(a => activity.push({ ts: a.ts, kind: a.kind, text: a.text }));
    rec.notes.forEach(n => activity.push({ ts: n.ts, kind: "note", text: n.text }));
    activity.sort((a, b) => (b.ts || 0) - (a.ts || 0));

    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
    const evidence = (tab.findings || [])
      .map(f => f)
      .sort((a, b) => (order[a.sev] ?? 9) - (order[b.sev] ?? 9));

    const activityHtml = activity.length
      ? activity.map(a => `
          <div class="tl-row">
            <span class="tl-time mono">${escHtml(fmtTs(a.ts))}</span>
            <span class="tl-dot ${a.kind === "note" ? "is-note" : a.kind === "triage" ? "is-triage" : "is-status"}"></span>
            <div class="tl-body">
              <span class="tl-kind mono">${escHtml(a.kind)}</span>
              <p>${escHtml(a.text)}</p>
            </div>
          </div>`).join("")
      : `<div class="tl-empty">No analyst activity yet. Notes and triage decisions you record appear here, which makes the case defensible later.</div>`;

    const evidenceHtml = evidence.length
      ? evidence.map(f => `
          <div class="tl-row">
            <span class="tl-time mono">${escHtml(tab.summary.ts || "scan")}</span>
            <span class="tl-dot sev" data-sev="${escHtml(f.sev)}"></span>
            <div class="tl-body">
              <span class="tl-kind mono">${escHtml(f.cat)}</span>
              <p>${escHtml(f.title)}</p>
            </div>
          </div>`).join("")
      : `<div class="tl-empty">No scan evidence yet.</div>`;

    pane.innerHTML = `
      ${caseHeaderHtml(tab)}
      <div class="timeline">
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Case Activity</span><span class="badge">${activity.length}</span></div>
          <div class="tl-list">${activityHtml}</div>
        </div>
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Scan Evidence</span><span class="badge">${evidence.length}</span></div>
          <div class="tl-list">${evidenceHtml}</div>
        </div>
      </div>`;
  }

  /* ─── Notebook rail: status, notes and indicators for the active case ─── */
  function renderNotebook(tab) {
    const rail = document.getElementById("notebookRail");
    const body = document.getElementById("caseBody");
    if (!rail || !body) return;

    const open = !!STATE.notebookOpen;
    body.classList.toggle("has-notebook", open);
    rail.style.display = open ? "" : "none";
    if (!open) return;

    const { rec } = caseFor(tab.target);
    const findings = tab.findings || [];
    const dispCount = { open: 0, ack: 0, follow: 0, fp: 0 };
    findings.forEach((f, i) => { dispCount[dispositionOf(rec, f, i)]++; });

    const iocSource = [
      ...findings.flatMap(f => f.assets || []),
      ...(tab.assetsData.ips || []).map(x => (typeof x === "object" ? x.ip : x)),
      ...(tab.assetsData.subdomains || []).map(s => (typeof s === "object" ? (s.host || s.subdomain || "") : s)),
      ...(tab.assetsData.ports || []).map(p => (typeof p === "object" && p.port ? `port:${p.port}` : String(p || "")))
    ].filter(Boolean).map(String);
    const iocs = [...new Set(iocSource)].slice(0, 18);

    rail.innerHTML = `
      <div class="notebook-head">
        <span class="notebook-title mono">Case Notebook</span>
        <button class="icon-btn" onclick="toggleNotebook()" title="Hide notebook" aria-label="Hide notebook">×</button>
      </div>
      <div class="notebook-status" role="group" aria-label="Case status">
        ${Object.entries(CASE_STATUS).map(([k, v]) =>
          `<button class="status-btn ${rec.status === k ? "active" : ""} ${v.cls}" onclick="setCaseStatus('${k}')">${v.label}</button>`).join("")}
      </div>
      <div class="notebook-sec">
        <div class="notebook-lbl">Triage</div>
        <div class="notebook-counts mono">${dispCount.open} open · ${dispCount.ack} ack · ${dispCount.follow} follow · ${dispCount.fp} FP</div>
      </div>
      <div class="notebook-sec">
        <div class="notebook-lbl">Notes</div>
        <div class="note-list">
          ${rec.notes.length ? rec.notes.map(n => `
            <div class="note-row">
              <div class="note-meta"><span class="mono">${escHtml(fmtTs(n.ts))}</span><button class="note-del" data-id="${escHtml(n.id)}" onclick="deleteNote(this.dataset.id)" aria-label="Delete note">×</button></div>
              <p>${escHtml(n.text)}</p>
            </div>`).join("") : `<p class="notebook-empty">No notes yet. Record observations, hypotheses or the next step.</p>`}
        </div>
        <textarea id="noteInput" class="note-input" rows="3" placeholder="Observation, hypothesis, next step… (Ctrl+Enter saves)" onkeydown="if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){e.preventDefault();addNote();}"></textarea>
        <button class="btn btn-primary btn-sm note-add" onclick="addNote()">Add note</button>
      </div>
      <div class="notebook-sec">
        <div class="notebook-lbl">Indicators <button class="btn btn-ghost btn-xs" onclick="copyAllIocs()">Copy all</button></div>
        <div class="ioc-list">
          ${iocs.length ? iocs.map(x => `<button class="ioc" data-ioc="${escHtml(x)}" onclick="copyText(this.dataset.ioc)">${escHtml(x)}</button>`).join("") : `<p class="notebook-empty">No indicators extracted yet.</p>`}
        </div>
      </div>
      <div class="notebook-sec">
        <div class="notebook-lbl">Case Handover</div>
        <div class="notebook-actions">
          <button class="btn btn-outline btn-xs" onclick="exportCaseBundle()">Export Case</button>
          <label class="btn btn-outline btn-xs" style="cursor:pointer;">Import<input type="file" accept="application/json,.json" style="display:none" onchange="importCaseBundle(this)" /></label>
          <button class="btn btn-ghost btn-xs" onclick="resetCaseFile()">Reset</button>
        </div>
      </div>`;
  }

  /* ─── Notebook actions ─── */
  window.toggleNotebook = () => {
    STATE.notebookOpen = !STATE.notebookOpen;
    try { localStorage.setItem("intelcore_notebook_open", STATE.notebookOpen ? "1" : "0"); } catch {}
    renderNotebook(getActiveTab());
  };

  window.addNote = () => {
    const input = document.getElementById("noteInput");
    const text = ((input && input.value) || "").trim();
    if (!text) { showToast("Write a note first"); return; }
    const tab = getActiveTab();
    mutateCase(tab.target, rec => {
      rec.notes.unshift({ id: String(Date.now()), ts: Date.now(), text });
    });
    showToast("Note saved to case");
    renderWorkbench();
  };

  window.deleteNote = id => {
    const tab = getActiveTab();
    mutateCase(tab.target, rec => { rec.notes = rec.notes.filter(n => n.id !== id); });
    renderWorkbench();
  };

  window.setCaseStatus = status => {
    if (!CASE_STATUS[status]) return;
    const tab = getActiveTab();
    mutateCase(tab.target, rec => {
      rec.status = status;
      auditCase(rec, "status", `Case status set to ${CASE_STATUS[status].label}`);
    });
    showToast(`Case marked ${CASE_STATUS[status].label}`);
    renderWorkbench();
  };

  window.setDisposition = (idx, disp) => {
    const tab = getActiveTab();
    const i = Number(idx);
    const f = tab.findings[i];
    if (!f) return;
    mutateCase(tab.target, rec => {
      rec.dispositions[findingKey(f, i)] = disp;
      const label = (DISPOSITIONS.find(([k]) => k === disp) || ["", disp])[1];
      auditCase(rec, "triage", `${f.title} → ${label}`);
    });
    renderWorkbench();
  };

  window.noteFromFinding = idx => {
    const tab = getActiveTab();
    const f = tab.findings[Number(idx)];
    if (!f) return;
    STATE.notebookOpen = true;
    try { localStorage.setItem("intelcore_notebook_open", "1"); } catch {}
    renderNotebook(tab);
    const input = document.getElementById("noteInput");
    if (input) { input.value = `${f.title} — `; input.focus(); }
  };

  window.copyFinding = idx => {
    const f = getActiveTab().findings[Number(idx)];
    if (!f) return;
    window.copyText(JSON.stringify(f, null, 2));
  };

  window.copyAllIocs = () => {
    const rail = document.getElementById("notebookRail");
    if (!rail) return;
    const text = [...rail.querySelectorAll(".ioc")].map(b => b.dataset.ioc).join("\n");
    if (!text) { showToast("No indicators to copy"); return; }
    window.copyText(text);
  };

  window.exportCaseBundle = () => {
    const tab = getActiveTab();
    const { key, rec } = caseFor(tab.target);
    const payload = {
      schema: "intelcore_case_v1",
      target: tab.target || key,
      exportedAt: new Date().toISOString(),
      case: rec
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${(tab.target || "case").replace(/[^a-z0-9._-]+/gi, "_")}_case.json`;
    a.click();
    showToast("Case bundle exported.");
  };

  window.importCaseBundle = input => {
    const file = input && input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(String(reader.result || "{}"));
        const rec = data.case || data;
        if (!rec || typeof rec !== "object" || (!Array.isArray(rec.notes) && !rec.dispositions && !rec.status)) {
          throw new Error("Invalid case bundle");
        }
        const tab = getActiveTab();
        const targetName = tab.target || data.target || "untitled";
        const cases = loadCases();
        const key = caseKeyFor(targetName);
        cases[key] = {
          status: CASE_STATUS[rec.status] ? rec.status : "new",
          notes: Array.isArray(rec.notes) ? rec.notes : [],
          dispositions: rec.dispositions && typeof rec.dispositions === "object" ? rec.dispositions : {},
          audit: Array.isArray(rec.audit) ? rec.audit : [],
          updatedAt: Date.now()
        };
        auditCase(cases[key], "status", "Imported case bundle");
        saveCases(cases);
        renderWorkbench();
        showToast("Case bundle imported.", "var(--sev-safe)");
      } catch (err) {
        showToast(`Import failed: ${err.message}`, "var(--sev-critical)");
      } finally {
        input.value = "";
      }
    };
    reader.readAsText(file);
  };

  window.resetCaseFile = () => {
    const tab = getActiveTab();
    const cases = loadCases();
    delete cases[caseKeyFor(tab.target)];
    saveCases(cases);
    renderWorkbench();
    showToast("Case file reset.");
  };

  window.copyText = text => {
    if (!text) return;
    const done = () => showToast("Copied to clipboard");
    const fallbackCopy = () => {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        if (ok) done();
        else showToast("Copy not available");
      } catch {
        showToast("Copy not available");
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(fallbackCopy);
    } else {
      fallbackCopy();
    }
  };

  /* ─── Mode 2: Interactive Draggable Force-Directed Graph ─── */
  function renderGraphSubTab(tab, pane) {
    const typeOpacity = {
      domain: 1, ip: 0.55, asn: 0.85, subdomain: 0.75, cloud_bucket: 0.65,
      github_repo: 0.45, api_endpoint: 0.7, email: 0.55, prefix: 0.6
    };
    const typeColors = Object.fromEntries(
      Object.entries(typeOpacity).map(([k, a]) => [k, `var(--fg);opacity:${a}`])
    );
    const hidden = new Set(tab.graphHiddenTypes || []);
    const allNodes = tab.graph.nodes || [];
    const visNodes = allNodes.filter(n => !hidden.has(n.type) && (!tab.graphSearch || n.label.toLowerCase().includes(tab.graphSearch.toLowerCase())));
    const visSet = new Set(visNodes.map(n => n.id));
    const selNode = allNodes.find(n => n.id === tab.selectedNodeId);

    const drawerHtml = selNode ? `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;"><span class="badge badge-low">${escHtml(selNode.type.toUpperCase())}</span><button class="icon-btn" onclick="closeNodeDrawer()">×</button></div>
      <div class="mono" style="font-size:13.5px;font-weight:700;margin-bottom:12px;word-break:break-all;">${escHtml(selNode.label)}</div>
      <table class="kv-table" style="margin-bottom:14px;">${Object.entries(selNode.meta || {}).map(([k, v]) => `<tr><td>${escHtml(k)}</td><td>${escHtml(v)}</td></tr>`).join("")}</table>
      <div style="display:grid;gap:8px;">
        <button class="btn btn-primary btn-sm" data-pivot="${escHtml(selNode.label)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">Investigate in New Tab</button>
        <button class="btn btn-outline btn-sm" data-pivot="${escHtml(selNode.label)}" onclick="pivotTarget(this.dataset.pivot,'bgp',true)">Run BGP / ASN Lookup</button>
        <button class="btn btn-outline btn-sm" data-pivot="${escHtml(selNode.label)}" onclick="pivotTarget(this.dataset.pivot,'threat_intel',true)">Check Threat Intel</button>
        <button class="btn btn-ghost btn-sm" data-copy="${escHtml(selNode.label)}" onclick="copyText(this.dataset.copy)">Copy IOC</button>
      </div>` : "";

    const legendItems = [
      ["domain", "Target"], ["ip", "IP"], ["asn", "ASN"], ["prefix", "Prefix"],
      ["subdomain", "Subdomain"], ["cloud_bucket", "Cloud"], ["github_repo", "GitHub"],
      ["api_endpoint", "API"], ["email", "Email"]
    ].map(([k, lbl]) =>
      `<span class="legend-filter ${hidden.has(k) ? "off" : ""}" onclick="toggleGraphType('${k}')"><i class="legend-dot" style="background:var(--fg);opacity:${typeOpacity[k] ?? 0.7}"></i>${lbl}</span>`
    ).join("");

    pane.innerHTML = `
      <div class="graph-wrap">
        <div class="graph-canvas-area">
          <div class="graph-toolbar">
            <div class="graph-legend">${legendItems}</div>
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
              <input class="input mono graph-filter" placeholder="Filter nodes…" value="${escHtml(tab.graphSearch)}" oninput="setGraphSearch(this.value)" />
              <button class="btn btn-sm" onclick="zoomGraph(0.85)">+</button>
              <button class="btn btn-sm" onclick="zoomGraph(1.18)">-</button>
              <button class="btn btn-sm" onclick="resetGraphZoom()">Reset</button>
            </div>
          </div>
          <svg class="graph-svg" id="wbGraphSvg" viewBox="${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}"></svg>
        </div>
        <aside class="node-drawer ${selNode ? "open" : ""}">${drawerHtml}</aside>
      </div>`;

    const svg = document.getElementById("wbGraphSvg");
    if (!visNodes.length) {
      svg.innerHTML = `<text x="430" y="260" style="fill:var(--fg-mute)" font-size="13.5" text-anchor="middle">Run an investigation to populate the entity graph.</text>`;
      return;
    }

    function paintGraph() {
      const nodeMap = Object.fromEntries(visNodes.map(n => [n.id, n]));
      let content = "";
      (tab.graph.edges || []).forEach(e => {
        if (!visSet.has(e.s) || !visSet.has(e.t)) return;
        const a = nodeMap[e.s], b = nodeMap[e.t];
        if (!a || !b) return;
        content += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" style="stroke:var(--line-3)" stroke-width="1.2"/>`;
        content += `<text x="${(a.x + b.x) / 2}" y="${(a.y + b.y) / 2 - 4}" style="fill:var(--fg-mute)" font-size="8.5" font-family="JetBrains Mono" text-anchor="middle">${escHtml(e.rel)}</text>`;
      });
      visNodes.forEach(n => {
        const col = typeColors[n.type] || "var(--fg);opacity:0.6";
        const w = Math.max(122, Math.min(185, n.label.length * 7.2 + 24));
        const x = n.x - w / 2, y = n.y - 16;
        const sel = n.id === tab.selectedNodeId;
        const stroke = sel ? "var(--fg)" : "var(--line-2)";
        content += `<g data-node="${escHtml(n.id)}" class="${sel ? "selected" : ""}" style="cursor:pointer;"><rect x="${x}" y="${y}" width="${w}" height="32" rx="6" style="fill:var(--panel-2);stroke:${stroke}" stroke-width="${sel ? 1.6 : 1}"/><rect x="${x}" y="${y}" width="3" height="32" rx="1.5" style="fill:${col}"/><text x="${x + 11}" y="${y + 20}" style="fill:var(--fg)" font-size="10.5" font-family="JetBrains Mono">${escHtml(n.label.slice(0, 21))}</text></g>`;
      });
      svg.innerHTML = content;
    }
    paintGraph();

    let dragMode = null, draggedNode = null, didDrag = false, start = { x: 0, y: 0 };
    const clampViewBox = f => {
      const nextW = Math.max(260, Math.min(2800, tab.vb.w * f));
      const scale = nextW / tab.vb.w;
      tab.vb.w = nextW;
      tab.vb.h = tab.vb.h * scale;
    };
    svg.onwheel = ev => { ev.preventDefault(); clampViewBox(ev.deltaY > 0 ? 1.1 : 0.9); svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`); };
    svg.onmousedown = ev => {
      const g = ev.target.closest("g[data-node]");
      didDrag = false;
      start = { x: ev.clientX, y: ev.clientY };
      if (g) {
        dragMode = "node";
        draggedNode = visNodes.find(n => n.id === g.dataset.node) || null;
      } else {
        dragMode = "pan";
        draggedNode = null;
      }
    };
    const onMouseUp = () => {
      if (!svg.isConnected) {
        window.removeEventListener("mouseup", onMouseUp);
        return;
      }
      if (dragMode === "node" && draggedNode && !didDrag) {
        tab.selectedNodeId = draggedNode.id;
        renderSubTabContent(tab);
      }
      dragMode = null; draggedNode = null;
    };
    window.addEventListener("mouseup", onMouseUp);
    svg.onmousemove = ev => {
      if (!dragMode) return;
      const dx = (ev.clientX - start.x) * (tab.vb.w / Math.max(1, svg.clientWidth));
      const dy = (ev.clientY - start.y) * (tab.vb.h / Math.max(1, svg.clientHeight));
      if (Math.abs(ev.clientX - start.x) > 3 || Math.abs(ev.clientY - start.y) > 3) didDrag = true;
      start = { x: ev.clientX, y: ev.clientY };
      if (dragMode === "pan") {
        tab.vb.x -= dx; tab.vb.y -= dy;
        svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`);
      } else if (dragMode === "node" && draggedNode) {
        draggedNode.x += dx; draggedNode.y += dy;
        paintGraph();
      }
    };
  }

  window.toggleGraphType = k => { const t = getActiveTab(); const i = t.graphHiddenTypes.indexOf(k); if (i >= 0) t.graphHiddenTypes.splice(i, 1); else t.graphHiddenTypes.push(k); renderSubTabContent(t); };
  window.setGraphSearch = v => { const t = getActiveTab(); t.graphSearch = v; renderSubTabContent(t); };
  window.closeNodeDrawer = () => { const t = getActiveTab(); t.selectedNodeId = null; renderSubTabContent(t); };
  window.zoomGraph = f => {
    const t = getActiveTab();
    const nextW = Math.max(260, Math.min(2800, t.vb.w * f));
    const scale = nextW / t.vb.w;
    t.vb.w = nextW;
    t.vb.h = t.vb.h * scale;
    renderSubTabContent(t);
  };
  window.resetGraphZoom = () => { const t = getActiveTab(); t.vb = { x: 0, y: 0, w: 860, h: 520 }; renderSubTabContent(t); };

  /* ─── Mode 3: History Diff & Raw JSON Inspector ─── */
  window.openSavedScan = async function (scanId, replaceCurrent = false) {
    try {
      const resp = await fetch(`/api/history/${scanId}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Failed to load scan");

      let tab;
      if (replaceCurrent) {
        tab = getActiveTab();
        tab.target = data.results.target || "saved";
        tab.module = "full_free";
      } else {
        const id = `tab-${STATE.tabCounter++}`;
        tab = createTab(id, data.results.target || "saved", "saved");
        STATE.tabs.push(tab);
        STATE.activeTabId = id;
      }
      tab.jobId = null;
      tab.scanId = scanId;
      const dur = data.scan && data.scan.duration ? `${data.scan.duration}s` : "Saved";
      hydrateTab(tab, data.results, data.graph, dur);
      tab.progress = 100;
      tab.subTab = "triage";
      if (!replaceCurrent) {
        switchModule("workbench");
        showToast(`Loaded saved dossier for ${tab.target}`, "var(--sev-safe)");
      } else {
        renderWorkbench();
      }
    } catch (err) {
      if (!replaceCurrent) showToast(`Could not load scan: ${err.message}`, "var(--sev-critical)");
    }
  };

  window.runScanDiff = async function () {
    const idA = document.getElementById("diffSelectA").value;
    const idB = document.getElementById("diffSelectB").value;
    if (!idA || !idB || idA === idB) return showToast("Select two distinct saved scans.", "var(--sev-medium)");
    try {
      const [aData, bData] = await Promise.all([
        fetch(`/api/history/${idA}`).then(r => r.json()),
        fetch(`/api/history/${idB}`).then(r => r.json())
      ]);
      const aFind = new Set(extractFindings(getActiveTab(), aData.results).map(f => f.title));
      const bFind = new Set(extractFindings(getActiveTab(), bData.results).map(f => f.title));
      STATE.diffResult = {
        aTarget: aData.results.target,
        bTarget: bData.results.target,
        delta: ((bData.results.risk_score || {}).score ?? 0) - ((aData.results.risk_score || {}).score ?? 0),
        added: [...bFind].filter(x => !aFind.has(x)),
        resolved: [...aFind].filter(x => !bFind.has(x))
      };
      renderSubTabContent(getActiveTab());
    } catch {
      showToast("Failed to compare selected scans.", "var(--sev-critical)");
    }
  };

  function renderHistorySubTab(tab, pane) {
    const opts = STATE.historyRows.map(h =>
      `<option value="${Number(h.id)}">#${h.id} · ${escHtml(h.target)} (${h.risk_score ?? 0}/100)</option>`
    ).join("");
    const diffBox = STATE.diffResult ? `
      <div class="diff-banner">
        <div><div style="font-size:10px;color:var(--fg-mute);font-family:var(--font-mono);text-transform:uppercase;">Snapshot Diff</div><strong>${escHtml(STATE.diffResult.aTarget)} vs ${escHtml(STATE.diffResult.bTarget)}</strong></div>
        <div class="mono" style="display:flex;gap:14px;font-size:12px;">
          <span>Risk Delta: <strong>${STATE.diffResult.delta >= 0 ? "+" : ""}${STATE.diffResult.delta}</strong></span>
          <span style="color:var(--fg);">New: <strong>${STATE.diffResult.added.length}</strong></span>
          <span style="color:var(--fg-mute);">Resolved: <strong>${STATE.diffResult.resolved.length}</strong></span>
        </div>
        ${(STATE.diffResult.added.length || STATE.diffResult.resolved.length) ? `
          <div class="diff-details">
            <div>
              <div class="diff-col-lbl">New findings (${STATE.diffResult.added.length})</div>
              <div class="diff-list">${STATE.diffResult.added.length ? STATE.diffResult.added.slice(0, 8).map(t => `<span>+ ${escHtml(t)}</span>`).join("") : `<span>None</span>`}</div>
            </div>
            <div>
              <div class="diff-col-lbl">Resolved findings (${STATE.diffResult.resolved.length})</div>
              <div class="diff-list">${STATE.diffResult.resolved.length ? STATE.diffResult.resolved.slice(0, 8).map(t => `<span>− ${escHtml(t)}</span>`).join("") : `<span>None</span>`}</div>
            </div>
          </div>` : ""}
      </div>` : "";
    const rows = STATE.historyRows.length ? STATE.historyRows.map(h => `
      <tr>
        <td class="mono" style="color:var(--muted-fg);">${escHtml(h.timestamp)}</td>
        <td class="mono" style="font-weight:600;">${escHtml(h.target)}</td>
        <td>${sevBadge(h.risk_level || "LOW")} <span class="mono">${h.risk_score ?? 0}/100</span></td>
        <td class="mono">${h.modules_completed ?? 0}/${h.modules_total ?? 0}</td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm btn-primary" style="height:28px;padding:0 12px;font-size:11.5px;" onclick="openSavedScan(${Number(h.id)})">Load</button>
          <button class="btn btn-sm btn-outline" style="height:28px;" data-pivot="${escHtml(h.target)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">Re-scan</button>
        </td>
      </tr>`).join("") : `<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--muted-fg);">No saved scans yet.</td></tr>`;

    const rawStr = JSON.stringify(tab.raw, null, 2);
    const q = (tab.jsonQuery || "").toLowerCase();
    const lines = rawStr.split("\n").filter(l => !q || l.toLowerCase().includes(q));

    pane.innerHTML = `
      <div class="assets-stack">
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Compare Scan Snapshots</span></div>
          <div class="panel-body" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
            <select class="select" id="diffSelectA" style="height:36px;flex:1;min-width:200px;"><option value="">Select Baseline Scan…</option>${opts}</select>
            <select class="select" id="diffSelectB" style="height:36px;flex:1;min-width:200px;"><option value="">Select Target Scan…</option>${opts}</select>
            <button class="btn btn-primary btn-sm" style="height:36px;" onclick="runScanDiff()">Compare</button>
          </div>
        </div>
        ${diffBox}
        <div class="panel">
          <div class="panel-header"><span class="panel-title">SQLite Scan History</span><span class="badge">${STATE.historyRows.length}</span></div>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Risk</th><th>Modules</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
        </div>
        <div class="panel">
          <div class="panel-header">
            <span class="panel-title">Raw Payload JSON</span>
            <div style="display:flex;gap:8px;align-items:center;">
              <input class="input mono" style="height:30px;width:210px;font-size:11.5px;" placeholder="Filter JSON…" value="${escHtml(tab.jsonQuery)}" oninput="filterTabJson(this.value)" />
              <button class="btn btn-outline btn-xs" onclick="copyTabJson()">Copy JSON</button>
            </div>
          </div>
          <div class="json-lines">${lines.map((l, i) => `<div class="json-line"><span class="json-ln">${i + 1}</span><span class="json-code">${escHtml(l)}</span></div>`).join("")}</div>
        </div>
      </div>`;
  }

  window.filterTabJson = val => { const t = getActiveTab(); t.jsonQuery = val; renderSubTabContent(t); };
  window.copyTabJson = () => { window.copyText(JSON.stringify(getActiveTab().raw, null, 2)); };
  window.exportActiveTab = (fmt = "json") => {
    const t = getActiveTab();
    if (t.jobId) { window.location.href = `/api/export/${t.jobId}/${fmt}`; showToast(`Downloading ${fmt.toUpperCase()} export…`, "var(--accent)"); return; }
    if (t.scanId) { window.location.href = `/api/history/${t.scanId}/export/${fmt}`; showToast(`Downloading ${fmt.toUpperCase()} export…`, "var(--accent)"); return; }
    if (fmt !== "json") return showToast(`Run or load a scan to export ${fmt.toUpperCase()}.`, "var(--sev-medium)");
    const blob = new Blob([JSON.stringify(t.raw, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${t.target || "intelcore"}_report.json`; a.click();
    showToast("Exported JSON report.");
  };

  /* ─── Inline Report Brief Modal ─── */
  let lastPreviewMd = "";

  /* ─── Analyst appendix for the exported brief ─── */
  function analystBriefMarkdown(tab, rec) {
    const st = CASE_STATUS[rec.status] || CASE_STATUS.new;
    const findings = tab.findings || [];
    const counts = { open: 0, ack: 0, follow: 0, fp: 0 };
    findings.forEach((f, i) => { counts[dispositionOf(rec, f, i)]++; });

    const lines = [];
    lines.push("");
    lines.push("## Analyst case file");
    lines.push("");
    lines.push(`- **Case status:** ${st.label}`);
    lines.push(`- **Triage:** ${counts.open} open, ${counts.ack} acknowledged, ${counts.follow} follow-up, ${counts.fp} false positive`);
    if (rec.notes.length) {
      lines.push("");
      lines.push("### Analyst notes");
      lines.push("");
      rec.notes.forEach(n => lines.push(`- ${fmtTs(n.ts)} — ${String(n.text).replace(/\n/g, " ")}`));
    }
    const triaged = findings
      .map((f, i) => ({ f, disp: dispositionOf(rec, f, i) }))
      .filter(x => x.disp !== "open");
    if (triaged.length) {
      lines.push("");
      lines.push("### Dispositions");
      lines.push("");
      lines.push("| Finding | Severity | Disposition |");
      lines.push("|---|---|---|");
      triaged.forEach(({ f, disp }) => {
        const label = (DISPOSITIONS.find(([k]) => k === disp) || ["", disp])[1];
        lines.push(`| ${f.title} | ${f.sev} | ${label} |`);
      });
    }
    if (rec.audit.length) {
      lines.push("");
      lines.push("### Activity log (most recent first)");
      lines.push("");
      rec.audit.slice(0, 20).forEach(a => lines.push(`- ${fmtTs(a.ts)} — ${a.text}`));
    }
    return lines.join("\n");
  }

  window.openReportPreview = async function () {
    const tab = getActiveTab();
    document.getElementById("reportModal").classList.add("open");
    const bodyEl = document.getElementById("reportPreviewBody");
    if (!tab.raw || !tab.raw.target) {
      lastPreviewMd = "No active investigation loaded yet. Run or load a scan first.";
      bodyEl.textContent = lastPreviewMd;
      return;
    }
    bodyEl.textContent = "Generating executive intelligence brief…";
    try {
      const d = await fetch("/api/report/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(tab.raw)
      }).then(r => r.json());
      lastPreviewMd = d.markdown || d.error || "Unable to generate brief.";
      const { rec } = caseFor(tab.target);
      if (rec.notes.length || rec.audit.length || Object.keys(rec.dispositions).length) {
        lastPreviewMd += analystBriefMarkdown(tab, rec);
      }
      bodyEl.textContent = lastPreviewMd;
    } catch {
      bodyEl.textContent = "Failed to load executive brief.";
    }
  };
  window.closeReportPreview = () => document.getElementById("reportModal").classList.remove("open");
  window.copyReportMarkdown = () => {
    if (!lastPreviewMd) return;
    window.copyText(lastPreviewMd);
  };

  /* ─── View 2: OSINT Matrix (22 Categorized Playbooks) ─── */
  window.setQuickModuleTarget = val => { STATE.quickTarget = val.trim(); };
  window.setMatrixCategory = cat => { STATE.matrixFilter = cat; renderQuickModules(); };

  function renderQuickModules() {
    const categories = [
      {
        cat: "DOMAIN_DNS", title: "Domain, DNS & WHOIS", items: [
          { mod: "auto", title: "Auto Investigate", badge: "AUTO", desc: "Detects whether the target is a domain, IP, ASN, email, phone or handle, runs only the modules that apply, and generates ready-to-apply remediation." },
          { mod: "full_free", title: "Full Host Dossier (16)", badge: "SUITE", desc: "Concurrent reconnaissance across DNS, WHOIS/RDAP, CT Logs, Headers, Cloud, GitHub, JS, BGP, Takeover & Threat Intel." },
          { mod: "dns_enum", title: "DNS Records & Brute", badge: "DNS", desc: "A, AAAA, MX, NS, TXT, CNAME, SOA records, wildcard filtering, and AXFR check." },
          { mod: "dns_security", title: "DNS & Mail Security", badge: "AUTH", desc: "Audits SPF, DMARC, DKIM selectors, MTA-STS, and DNSSEC with A-F grading." },
          { mod: "takeover", title: "Subdomain Takeover", badge: "DNS", desc: "CNAME dangling audit across 19 cloud services with HTTP verification." },
          { mod: "certificate", title: "TLS Cert & CT Logs", badge: "TLS", desc: "Extracts TLS subject, issuer, SANs, and Certificate Transparency subdomains." },
          { mod: "whois", title: "WHOIS / RDAP Lookup", badge: "RDAP", desc: "Registrar details, creation/expiry dates, nameservers, and registration history." }
        ]
      },
      {
        cat: "NETWORK_IP", title: "IP, BGP & Infrastructure", items: [
          { mod: "bgp", title: "BGP & ASN Mapping", badge: "BGP", desc: "Team Cymru + RDAP IP-to-ASN mapping, routed prefixes, and RIR allocation." },
          { mod: "ip_intel", title: "IP Geo & Ownership", badge: "GEO", desc: "Geolocation coordinates, city/country, ISP ownership, and ASN linkage." },
          { mod: "ports", title: "Top 18 TCP Ports", badge: "TCP", desc: "Fast port & service detection across SSH, HTTP/S, SMB, RDP, and databases." },
          { mod: "waf", title: "WAF Fingerprinting", badge: "WAF", desc: "Detects Cloudflare, AWS WAF, Akamai, Imperva, F5, and Sucuri." }
        ]
      },
      {
        cat: "IDENTITY_LEAKS", title: "Email, Phone, Social & Breaches", items: [
          { mod: "email", title: "Email OSINT Profile", badge: "EMAIL", desc: "MX provider, disposable check, Gravatar, breach reputation & 15+ sites." },
          { mod: "phone", title: "Phone Carrier & Spam", badge: "PHONE", desc: "E.164 validation, carrier, line type (Mobile/VoIP), timezone & spam reports." },
          { mod: "username", title: "Social Enumeration", badge: "SOCIAL", desc: "Cross-platform username discovery & verification across public networks." },
          { mod: "leaks", title: "Public Breach Check", badge: "LEAKS", desc: "Checks password exposure & public breach directories cleanly." }
        ]
      },
      {
        cat: "CLOUD_WEB", title: "Cloud, Code, Web & Archives", items: [
          { mod: "cloud", title: "Cloud Storage Enum", badge: "CLOUD", desc: "AWS S3, Azure Blob, and GCS bucket enumeration & public ACL probes." },
          { mod: "github", title: "GitHub & /.git Audit", badge: "CODE", desc: "Tests /.git/HEAD exposure and searches public repositories." },
          { mod: "js", title: "JS Secrets & APIs", badge: "WEB", desc: "Extracts API routes and hardcoded key patterns from client JavaScript." },
          { mod: "http_headers", title: "HTTP Security Headers", badge: "HTTP", desc: "Audits HSTS, CSP, X-Frame-Options, and missing defensive headers." },
          { mod: "technology", title: "Web Stack Detection", badge: "STACK", desc: "Fingerprints web servers, CDNs, CMS, frameworks, and analytics." },
          { mod: "wayback", title: "Wayback Archive", badge: "ARCHIVE", desc: "Historical archive.org snapshots and previously exposed URLs." },
          { mod: "metadata", title: "Document / EXIF Meta", badge: "FILES", desc: "Extracts authors, usernames, software, emails, and GPS from public files." },
          { mod: "dorking", title: "Recon Dork Builder", badge: "DORKS", desc: "Generates targeted OSINT search queries for exposed files & emails." }
        ]
      },
      {
        cat: "THREAT", title: "Threat & IOC Feeds", items: [
          { mod: "threat_intel", title: "Threat Intel (DNSBL/OTX)", badge: "IOC", desc: "Checks 12 DNSBLs, AlienVault OTX pulses, URLhaus, and ThreatFox IOCs." },
          { mod: "knowledge", title: "Public Knowledge Sources", badge: "ZERO-KEY", desc: "Shodan InternetDB (ports/CVEs), RIPEstat (BGP/RPKI/abuse), GreyNoise Community, SANS DShield, PeeringDB & Tor DNSEL." }
        ]
      }
    ];
    const tVal = STATE.quickTarget || getActiveTab().target || "nmap.org";
    const filterPills = [["ALL", "All Categories"], ...categories.map(c => [c.cat, c.title])].map(([k, lbl]) =>
      `<button class="pill-btn ${STATE.matrixFilter === k ? "active" : ""}" onclick="setMatrixCategory('${k}')">${escHtml(lbl)}</button>`
    ).join("");
    const shownCats = categories.filter(c => STATE.matrixFilter === "ALL" || STATE.matrixFilter === c.cat);
    document.getElementById("quickPane").innerHTML = `
      <div class="search-deck" style="margin-bottom:16px;">
        <div class="deck-glow" aria-hidden="true"></div>
        <div style="font-family:var(--font-display);font-size:1.45rem;margin-bottom:10px;">OSINT <span class="grad-text">Reconnaissance Matrix</span></div>
        <div class="search-row">
          <div class="input-icon-wrap">
            <span class="in-icon"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></span>
            <input class="deck-input mono" id="quickTargetInput" value="${escHtml(tVal)}" placeholder="Enter domain, IP, ASN, email, +phone, or username" oninput="setQuickModuleTarget(this.value)" />
          </div>
        </div>
      </div>
      <div class="filter-row" style="margin-bottom:16px;">${filterPills}</div>
      ${shownCats.map(sec => `
        <div class="matrix-section">
          <div class="matrix-sec-title"><span>${escHtml(sec.title)}</span><div class="matrix-sec-line"></div></div>
          <div class="grid-3">${sec.items.map(p => `
            <div class="mod-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
                  <strong style="font-size:13.5px;">${escHtml(p.title)}</strong>
                  <span class="badge badge-low">${escHtml(p.badge)}</span>
                </div>
                <p style="font-size:12px;color:var(--muted-fg);line-height:1.5;">${escHtml(p.desc)}</p>
              </div>
              <button class="btn btn-primary btn-sm" style="height:34px;" onclick="pivotTarget(document.getElementById('quickTargetInput').value.trim() || 'nmap.org','${p.mod}',true)">Launch ${escHtml(p.mod)}</button>
            </div>`).join("")}
          </div>
        </div>`).join("")}`;
  }

  /* ─── View 3: History & Exports ─── */
  window.filterHistoryPage = q => { STATE.historyQuery = q; renderHistoryPage(); };
  window.deleteSavedScan = async scanId => {
    try {
      const resp = await fetch(`/api/history/${scanId}`, { method: "DELETE" });
      if (!resp.ok) throw new Error("Delete failed");
      await loadHistory();
      renderHistoryPage();
      showToast("Removed scan from history.");
    } catch {
      showToast("Failed to delete scan.", "var(--sev-critical)");
    }
  };

  function renderHistoryPage() {
    const tab = getActiveTab();
    const exportBase = tab.jobId ? `/api/export/${tab.jobId}` : (tab.scanId ? `/api/history/${tab.scanId}/export` : null);
    const exportsHtml = exportBase
      ? ["json", "md", "csv", "sarif", "graph"].map(f =>
          `<a class="btn btn-primary btn-sm" style="height:34px;" href="${exportBase}/${f}" onclick="showToast('Downloading ${f.toUpperCase()}…','var(--accent)')">Export ${f.toUpperCase()}</a>`
        ).join("")
      : `<span style="font-size:12.5px;color:var(--muted-fg);">Run or load a scan to generate downloadable JSON, Markdown, CSV, SARIF, or standalone HTML Graph files.</span>`;
    const q = (STATE.historyQuery || "").toLowerCase();
    const filtered = STATE.historyRows.filter(h => !q || (h.target || "").toLowerCase().includes(q));
    const rows = filtered.length ? filtered.map(h => `
      <tr>
        <td class="mono" style="color:var(--muted-fg);">${escHtml(h.timestamp)}</td>
        <td class="mono" style="font-weight:600;">${escHtml(h.target)}</td>
        <td>${sevBadge(h.risk_level || "LOW")} <span class="mono">${h.risk_score ?? 0}/100</span></td>
        <td class="mono">${h.modules_completed ?? 0}/${h.modules_total ?? 0}</td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm btn-primary" style="height:28px;padding:0 12px;font-size:11.5px;" onclick="openSavedScan(${Number(h.id)})">Load</button>
          <button class="btn btn-sm btn-outline" style="height:28px;" data-pivot="${escHtml(h.target)}" onclick="pivotTarget(this.dataset.pivot,'full_free',true)">Re-scan</button>
          <button class="btn btn-sm btn-ghost" style="height:28px;" onclick="deleteSavedScan(${Number(h.id)})" title="Delete saved scan">Delete</button>
        </td>
      </tr>`).join("") : `<tr><td colspan="5" style="text-align:center;padding:28px;color:var(--muted-fg);">No matching scan history records.</td></tr>`;

    document.getElementById("historyPane").innerHTML = `
      <div class="assets-stack">
        <div class="panel"><div class="panel-header"><span class="panel-title">Executive Exports (${escHtml(tab.target || "None")})</span></div><div class="panel-body" style="display:flex;gap:10px;flex-wrap:wrap;">${exportsHtml}</div></div>
        <div class="panel">
          <div class="panel-header">
            <span class="panel-title">SQLite Scan Archive (${filtered.length})</span>
            <input class="input mono" style="height:31px;width:220px;font-size:12px;" placeholder="Search history…" value="${escHtml(STATE.historyQuery)}" oninput="filterHistoryPage(this.value)" />
          </div>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Risk</th><th>Modules</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
        </div>
      </div>`;
  }

  /* ─── View 4: Sources & Cache ─── */
  window.clearPlatformCache = async () => {
    try {
      const r = await fetch("/api/cache/clear", { method: "POST" });
      const d = await r.json();
      showToast(`Cleared ${d.cleared ?? 0} cached artifact(s).`, "var(--sev-safe)");
      if (STATE.activeModule === "sources") renderSourcesPage();
    } catch {
      showToast("Failed to clear cache.", "var(--sev-critical)");
    }
  };

  async function renderSourcesPage() {
    document.getElementById("sourcesPane").innerHTML = `<div class="panel"><div class="panel-body">Checking backend OSINT sources…</div></div>`;
    let feeds = [], knowledgeSources = [], stats = { database: {}, cache: {} };
    try {
      const [srcRes, statRes] = await Promise.all([
        fetch("/api/sources").then(r => r.json()),
        fetch("/api/stats").then(r => r.json()).catch(() => ({ database: {}, cache: {} }))
      ]);
      STATE.sources = srcRes.sources || [];
      feeds = srcRes.feeds || [];
      knowledgeSources = srcRes.knowledge_sources || [];
      stats = statRes || stats;
    } catch {}
    const dbStats = stats.database || {};
    const cacheStats = stats.cache || {};
    document.getElementById("sourcesPane").innerHTML = `
      <div class="assets-stack">
        <div class="search-deck" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
          <div>
            <div style="font-size:10px;font-family:var(--font-mono);color:var(--fg-mute);text-transform:uppercase;">Engine Diagnostics</div>
            <div style="font-family:var(--font-display);font-size:1.45rem;">Sources &amp; <span class="grad-text">Cache Management</span></div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn deck-cfg-btn" onclick="renderSourcesPage()">Refresh Health</button>
            <button class="btn btn-primary" onclick="clearPlatformCache()">Clear Scan Cache</button>
          </div>
        </div>
        <div class="triage-summary">
          <div class="triage-kpis">
            <div class="triage-kpi"><span class="triage-kpi-val">${dbStats.total_scans ?? 0}</span><span class="triage-kpi-lbl">Saved Scans</span></div>
            <div class="triage-kpi"><span class="triage-kpi-val">${dbStats.average_risk_score ?? 0}</span><span class="triage-kpi-lbl">Avg Risk</span></div>
            <div class="triage-kpi"><span class="triage-kpi-val">${cacheStats.cache_files ?? 0}</span><span class="triage-kpi-lbl">Cached Items</span></div>
            <div class="triage-kpi"><span class="triage-kpi-val">${cacheStats.total_size_mb ?? 0} MB</span><span class="triage-kpi-lbl">Cache Size</span></div>
            <div class="triage-kpi"><span class="triage-kpi-val">${cacheStats.ttl_hours ?? 24}h</span><span class="triage-kpi-lbl">Cache TTL</span></div>
          </div>
          <span class="mono" style="font-size:10.5px;color:var(--fg-mute);">build ${escHtml(cacheStats.code_fingerprint || "—")}</span>
        </div>
        <div class="matrix-section">
          <div class="matrix-sec-title"><span>Registered OSINT Modules (${STATE.sources.length})</span><div class="matrix-sec-line"></div></div>
          <div class="grid-3">${STATE.sources.map(s => `
            <div class="mod-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong>${escHtml(s.name)}</strong>
                ${sevBadge(s.status)}
              </div>
              <div style="font-size:12px;color:var(--muted-fg);">${s.error ? escHtml(s.error) : "Operational — ready for zero-key execution."}</div>
            </div>`).join("")}
          </div>
        </div>
        ${knowledgeSources.length ? `
        <div class="matrix-section">
          <div class="matrix-sec-title"><span>Public Zero-Key Knowledge Sources (${knowledgeSources.length})</span><div class="matrix-sec-line"></div></div>
          <div class="grid-3">${knowledgeSources.map(k => `
            <div class="mod-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong>${escHtml(k.name)}</strong>
                ${sevBadge(k.status)}
              </div>
              <div style="font-size:12px;color:var(--muted-fg);">${escHtml(k.scope || "")} · <span class="mono">${escHtml(k.auth || "Zero-Key")}</span></div>
            </div>`).join("")}
          </div>
        </div>` : ""}
        ${feeds.length ? `
        <div class="matrix-section">
          <div class="matrix-sec-title"><span>Keyed Threat Feeds (${feeds.length})</span><div class="matrix-sec-line"></div></div>
          <div class="grid-3">${feeds.map(f => `
            <div class="mod-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong>${escHtml(f.name)}</strong>
                ${sevBadge(f.status === "CONFIGURED" ? "ONLINE" : "MEDIUM")}
              </div>
              <div class="mono" style="font-size:11px;color:var(--muted-fg);">${escHtml(f.id)} · ${escHtml(f.status)}</div>
            </div>`).join("")}
          </div>
        </div>` : ""}
      </div>`;
  }

  /* ─── Command Palette (Ctrl+K) ─── */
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
    if (q) {
      const et = detectEntityType(q);
      const suggestedMod = et === "EMAIL" ? "email" : et === "PHONE" ? "phone" : et === "ASN" ? "bgp" : et === "USERNAME" ? "username" : "full_free";
      items.unshift({ label: `Investigate ${q} (${suggestedMod})`, tag: et, run: () => pivotTarget(q, suggestedMod, true) });
    }
    return items.filter(it => !q || it.label.toLowerCase().includes(q) || it.tag.toLowerCase().includes(q));
  }

  window.renderCmdItems = function () {
    const opts = getCmdOptions();
    cmdSelIdx = Math.min(cmdSelIdx, Math.max(0, opts.length - 1));
    document.getElementById("cmdList").innerHTML = opts.map((o, i) =>
      `<div class="cmd-item ${i === cmdSelIdx ? "selected" : ""}" onclick="execCmdIdx(${i})"><span>${escHtml(o.label)}</span><span class="badge">${escHtml(o.tag)}</span></div>`
    ).join("");
  };
  window.execCmdIdx = i => { const opts = getCmdOptions(); if (opts[i]) { closeCmdPalette(); opts[i].run(); } };

  document.addEventListener("keydown", e => {
    const cmdModal = document.getElementById("cmdModal");
    const reportModal = document.getElementById("reportModal");
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmdPalette(); }
    else if (e.altKey && e.key.toLowerCase() === "t") { e.preventDefault(); newInvestigationTab(); }
    else if (cmdModal && cmdModal.classList.contains("open")) {
      const opts = getCmdOptions();
      if (e.key === "Escape") closeCmdPalette();
      else if (e.key === "ArrowDown") { e.preventDefault(); cmdSelIdx = (cmdSelIdx + 1) % Math.max(1, opts.length); renderCmdItems(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); cmdSelIdx = (cmdSelIdx - 1 + opts.length) % Math.max(1, opts.length); renderCmdItems(); }
      else if (e.key === "Enter") { e.preventDefault(); execCmdIdx(cmdSelIdx); }
    } else if (e.key === "Escape") {
      if (reportModal && reportModal.classList.contains("open")) closeReportPreview();
      else if (getActiveTab().pickerOpen) {
        getActiveTab().pickerOpen = false;
        renderModulePicker(getActiveTab());
      }
    } else if (!e.metaKey && !e.ctrlKey && !e.altKey) {
      const tag = (e.target && e.target.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || (e.target && e.target.isContentEditable)) return;
      if (STATE.activeModule !== "workbench") return;
      const tab = getActiveTab();
      if (tab.subTab !== "triage") return;
      const key = e.key.toLowerCase();
      const { rec } = caseFor(tab.target);
      const filtered = getTriageFiltered(tab, rec);
      if (key === "j" || key === "k") {
        if (!filtered.length) return;
        e.preventDefault();
        tab.triageFocusIdx = key === "j"
          ? Math.min(filtered.length - 1, (tab.triageFocusIdx || 0) + 1)
          : Math.max(0, (tab.triageFocusIdx || 0) - 1);
        renderSubTabContent(tab);
        const card = document.querySelector(`.triage-card[data-triage-pos="${tab.triageFocusIdx}"]`);
        if (card) card.scrollIntoView({ block: "nearest" });
      } else if (["o", "a", "f", "x"].includes(key)) {
        const entry = filtered[tab.triageFocusIdx || 0];
        if (!entry) return;
        e.preventDefault();
        const map = { o: "open", a: "ack", f: "follow", x: "fp" };
        window.setDisposition(entry.idx, map[key]);
      } else if (key === "n") {
        e.preventDefault();
        STATE.notebookOpen = true;
        try { localStorage.setItem("intelcore_notebook_open", "1"); } catch {}
        renderNotebook(tab);
        const inp = document.getElementById("noteInput");
        if (inp) inp.focus();
      }
    }
  });

  function renderSidebarRecents() {
    const el = document.getElementById("sidebarRecentTargets");
    if (!el) return;
    if (!STATE.historyRows.length) {
      el.innerHTML = `<div style="padding:4px 8px;font-size:11px;color:var(--muted-fg);">No saved targets yet</div>`;
      return;
    }
    const cases = loadCases();
    el.innerHTML = STATE.historyRows.slice(0, 6).map(h => {
      const rec = cases[caseKeyFor(h.target)] || { status: "new" };
      const cls = (CASE_STATUS[rec.status] || CASE_STATUS.new).cls;
      return `
      <button class="recent-side-btn" onclick="openSavedScan(${Number(h.id)})" title="${escHtml((CASE_STATUS[rec.status] || CASE_STATUS.new).label)}">
        <span class="case-dot ${cls}"></span>
        <span class="case-row-name">${escHtml(h.target)}</span>
        <span class="case-row-risk mono">${h.risk_score ?? 0}</span>
      </button>`;
    }).join("");
  }

  async function loadHistory() {
    try {
      STATE.historyRows = (await fetch("/api/history").then(r => r.json())).scans || [];
      const b = document.getElementById("badgeHistory");
      if (b) b.textContent = String(STATE.historyRows.length);
      renderSidebarRecents();
      if (STATE.activeModule === "workbench" && ["history", "raw"].includes(getActiveTab().subTab)) renderWorkbench();
    } catch {}
  }

  async function init() {
    let savedTheme = "dark";
    try { savedTheme = localStorage.getItem("intelcore_theme") || "dark"; } catch {}
    applyTheme(savedTheme);
    renderWorkbench();

    fetch("/api/health").then(r => r.json()).then(h => {
      document.getElementById("hdrStatus").textContent = `v${h.version} Operational`;
    }).catch(() => {
      document.getElementById("hdrDot").classList.add("offline");
      document.getElementById("hdrStatus").textContent = "Server Offline";
    });

    await loadHistory();
    const firstTab = getActiveTab();
    if (STATE.historyRows.length && !Object.keys(firstTab.raw || {}).length && !firstTab.scanning) {
      await openSavedScan(STATE.historyRows[0].id, true);
    }
  }

  init();
})();

