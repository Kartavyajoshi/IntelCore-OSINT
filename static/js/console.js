/* IntelCore OSINT v2.0 — Enterprise Console State & Views */
(function () {
  "use strict";

  const MODULE_META = {
    workbench: { section: "Intelligence", label: "Workbench" },
    radar: { section: "Intelligence", label: "BGP & ASN Radar" },
    surface: { section: "Intelligence", label: "Attack Surface" },
    feeds: { section: "Intelligence", label: "Threat Feeds & IOCs" },
    watchlists: { section: "Operations", label: "Watchlists" },
    cases: { section: "Operations", label: "Cases & Reports" },
    audit: { section: "Operations", label: "Audit & History" },
    sources: { section: "Platform", label: "Data Sources" },
    settings: { section: "Platform", label: "Settings" }
  };

  function makeSeedTab(id, target, mod, riskScore, riskLevel, asn, rpki, prefixes, peers, findings, routes, graph) {
    return {
      id,
      target,
      module: mod,
      subTab: "risk",
      scanning: false,
      progress: 100,
      telemetry: `Completed in 1.42s · 4 sources · ${new Date().toISOString().slice(11, 19)} UTC`,
      sevFilter: "ALL",
      selectedFindingIdx: 0,
      routesExpanded: false,
      graphFilter: { domain: true, ip: true, asn: true, prefix: true, cert: true },
      selectedNodeId: null,
      vb: { x: 0, y: 0, w: 860, h: 480 },
      jsonQuery: "",
      summary: { target, asn, riskScore, riskLevel, rpki, prefixes, peers, duration: "1.42s", sources: 4, ts: "2026-11-28 11:02 UTC" },
      findings,
      routes,
      graph,
      raw: { target, module: mod, asn, rpki, risk_score: { score: riskScore, level: riskLevel }, findings, routes }
    };
  }

  const STATE = {
    activeModule: "workbench",
    activeTabId: "tab-1",
    tabCounter: 4,
    tabs: [
      makeSeedTab(
        "tab-1", "nexus-corp.io", "bgp", 74, "HIGH", "AS13335 · CLOUDFLARENET", "VALID (ROA)", "14 Prefixes", "1,420 Peers",
        [
          { sev: "CRITICAL", title: "Exposed /.git/HEAD & config on staging edge", cat: "Source Exposure", conf: "98% · CVSS 9.1", detected: "2m ago", desc: "Publicly reachable .git metadata allows repository reconstruction and potential secret extraction.", evidence: { endpoint: "https://staging.nexus-corp.io/.git/HEAD", http_status: "200 OK", response: "ref: refs/heads/main" }, assets: ["staging.nexus-corp.io", "104.21.48.12"], remediation: "Deny access to /.git/* at reverse proxy / WAF and rotate any committed credentials." },
          { sev: "HIGH", title: "Publicly listable AWS S3 bucket (nexus-corp-backups)", cat: "Cloud Storage", conf: "95% · CVSS 7.8", detected: "5m ago", desc: "S3 bucket permits unauthenticated ListBucket XML responses revealing archived database snapshots.", evidence: { bucket: "nexus-corp-backups.s3.amazonaws.com", acl: "public-read", objects_listed: "42" }, assets: ["nexus-corp-backups"], remediation: "Enable S3 Block Public Access and restrict IAM bucket policy to internal VPC endpoints." },
          { sev: "MEDIUM", title: "DMARC policy set to p=none (monitoring only)", cat: "Email Security", conf: "92% · CVSS 5.3", detected: "8m ago", desc: "Domain lacks enforcement on spoofed sender headers, increasing phishing susceptibility.", evidence: { record: "v=DMARC1; p=none; rua=mailto:sec@nexus-corp.io", spf: "~all" }, assets: ["nexus-corp.io"], remediation: "Transition DMARC policy from p=none to p=quarantine and then p=reject." },
          { sev: "LOW", title: "TLS 1.1 legacy cipher suite advertised on MX relay", cat: "TLS & Certs", conf: "88% · CVSS 3.1", detected: "12m ago", desc: "Mail relay supports deprecated TLS 1.1 alongside TLS 1.3.", evidence: { host: "mail.nexus-corp.io:465", cipher: "TLS_RSA_WITH_AES_128_CBC_SHA" }, assets: ["mail.nexus-corp.io"], remediation: "Disable TLS 1.0/1.1 in Postfix/Exim configuration." }
        ],
        [
          { prefix: "104.21.48.0/20", asn: "AS13335", rir: "ARIN", rpki: "VALID", origin: "Cloudflare Inc." },
          { prefix: "172.67.140.0/22", asn: "AS13335", rir: "ARIN", rpki: "VALID", origin: "Cloudflare Inc." }
        ],
        {
          nodes: [
            { id: "d1", label: "nexus-corp.io", type: "domain", x: 430, y: 240, meta: { registrar: "Cloudflare Registrar", age: "6.4 yrs" } },
            { id: "ip1", label: "104.21.48.12", type: "ip", x: 220, y: 150, meta: { asn: "AS13335", country: "US" } },
            { id: "ip2", label: "172.67.140.9", type: "ip", x: 220, y: 330, meta: { asn: "AS13335", country: "US" } },
            { id: "asn1", label: "AS13335", type: "asn", x: 640, y: 150, meta: { name: "CLOUDFLARENET", peers: "1,420" } },
            { id: "pfx1", label: "104.21.48.0/20", type: "prefix", x: 640, y: 330, meta: { rpki: "VALID", rir: "ARIN" } },
            { id: "crt1", label: "*.nexus-corp.io", type: "cert", x: 430, y: 90, meta: { issuer: "Google Trust Services", expires: "2027-02-14" } }
          ],
          edges: [
            { s: "d1", t: "ip1", rel: "A" }, { s: "d1", t: "ip2", rel: "A" },
            { s: "ip1", t: "asn1", rel: "ORIGIN" }, { s: "asn1", t: "pfx1", rel: "ANNOUNCES" },
            { s: "d1", t: "crt1", rel: "TLS_SAN" }
          ]
        }
      ),
      makeSeedTab(
        "tab-2", "185.220.101.42", "threat_intel", 88, "CRITICAL", "AS205100 · F3NETZE", "INVALID (UNAUTH)", "3 Prefixes", "48 Peers",
        [
          { sev: "CRITICAL", title: "Active Tor Exit Node & AbuseIPDB High Confidence", cat: "Threat Intel", conf: "99% · CVSS 9.4", detected: "1m ago", desc: "IPv4 address observed in 14+ brute-force and credential-stuffing feeds over the past 24 hours.", evidence: { abuse_score: "100/100", reports_24h: "412", tags: "tor-exit, ssh-bruteforce" }, assets: ["185.220.101.42"], remediation: "Block or challenge inbound authentication traffic from AS205100 exit ranges." },
          { sev: "HIGH", title: "RPKI Route Origin Authorization (ROA) Mismatch", cat: "BGP Routing", conf: "91% · CVSS 7.2", detected: "4m ago", desc: "Announced /24 prefix length exceeds maxLength policy on RIPE RPKI validator.", evidence: { prefix: "185.220.101.0/24", expected_asn: "AS205100", status: "INVALID_LENGTH" }, assets: ["185.220.101.0/24"], remediation: "Drop RPKI-invalid announcements at border BGP peers." }
        ],
        [{ prefix: "185.220.101.0/24", asn: "AS205100", rir: "RIPE", rpki: "INVALID", origin: "F3 Netze e.V." }],
        {
          nodes: [
            { id: "ip1", label: "185.220.101.42", type: "ip", x: 340, y: 240, meta: { country: "DE", role: "Tor Exit" } },
            { id: "asn1", label: "AS205100", type: "asn", x: 580, y: 170, meta: { name: "F3NETZE", rir: "RIPE" } },
            { id: "pfx1", label: "185.220.101.0/24", type: "prefix", x: 580, y: 310, meta: { rpki: "INVALID" } }
          ],
          edges: [{ s: "ip1", t: "asn1", rel: "ORIGIN" }, { s: "asn1", t: "pfx1", rel: "ANNOUNCES" }]
        }
      ),
      makeSeedTab(
        "tab-3", "AS13335", "bgp", 22, "LOW", "AS13335 · CLOUDFLARENET", "VALID (ROA)", "2,184 Prefixes", "1,420 Peers",
        [
          { sev: "LOW", title: "Minor BGP path prepending variance in APNIC region", cat: "BGP Telemetry", conf: "76% · CVSS 2.0", detected: "18m ago", desc: "Observed transient AS-path length increase across Tokyo/Singapore IXPs.", evidence: { ixp: "Equinix TY2", avg_path_len: "3.4" }, assets: ["AS13335"], remediation: "Informational only; no action required." }
        ],
        [{ prefix: "1.1.1.0/24", asn: "AS13335", rir: "APNIC", rpki: "VALID", origin: "Cloudflare DNS" }],
        {
          nodes: [
            { id: "asn1", label: "AS13335", type: "asn", x: 430, y: 240, meta: { name: "CLOUDFLARENET", country: "US" } },
            { id: "pfx1", label: "1.1.1.0/24", type: "prefix", x: 650, y: 240, meta: { rpki: "VALID" } },
            { id: "ip1", label: "1.1.1.1", type: "ip", x: 210, y: 240, meta: { service: "Anycast DNS" } }
          ],
          edges: [{ s: "asn1", t: "pfx1", rel: "ANNOUNCES" }, { s: "pfx1", t: "ip1", rel: "CONTAINS" }]
        }
      )
    ],
    radarEvents: [
      { id: "EV-901", type: "Route Hijack", sev: "CRITICAL", asn: "AS48266", prefix: "193.142.146.0/24", peer: "DE-CIX Frankfurt", time: "11:04:12 UTC" },
      { id: "EV-900", type: "RPKI Invalid", sev: "HIGH", asn: "AS205100", prefix: "185.220.101.0/24", peer: "AMS-IX", time: "10:58:40 UTC" },
      { id: "EV-899", type: "Route Leak", sev: "MEDIUM", asn: "AS55836", prefix: "49.36.0.0/16", peer: "NIXI Mumbai", time: "10:42:05 UTC" },
      { id: "EV-898", type: "Origin Change", sev: "LOW", asn: "AS13335", prefix: "104.21.48.0/20", peer: "LINX LON1", time: "10:15:33 UTC" }
    ],
    radarFilter: "ALL",
    surfaceAssets: [
      { host: "api.nexus-corp.io", ip: "104.21.48.12", port: 443, service: "HTTPS / Envoy", tls: "TLS 1.3", cves: ["CVE-2024-23322"], sev: "HIGH" },
      { host: "bastion.nexus-corp.io", ip: "198.51.100.24", port: 22, service: "OpenSSH 8.9", tls: "N/A", cves: [], sev: "LOW" },
      { host: "kibana.nexus-corp.io", ip: "198.51.100.88", port: 8080, service: "HTTP / Kibana", tls: "None", cves: ["CVE-2023-31415"], sev: "CRITICAL" },
      { host: "rdp-gw.nexus-corp.io", ip: "203.0.113.19", port: 3389, service: "MS-WBT-Server", tls: "TLS 1.2", cves: [], sev: "HIGH" },
      { host: "db-replica.nexus-corp.io", ip: "203.0.113.45", port: 5432, service: "PostgreSQL 15", tls: "TLS 1.2", cves: [], sev: "CRITICAL" }
    ],
    surfacePortFilter: "ALL",
    iocs: [
      { indicator: "185.220.101.42", type: "IPv4", tlp: "TLP:RED", conf: 99, source: "AbuseIPDB + Tor", seen: "1m ago" },
      { indicator: "nexus-corp-backups.s3.amazonaws.com", type: "Cloud", tlp: "TLP:AMBER", conf: 95, source: "CloudEnum", seen: "5m ago" },
      { indicator: "c2-sync.darkrelay.top", type: "Domain", tlp: "TLP:RED", conf: 94, source: "URLhaus", seen: "14m ago" },
      { indicator: "44d88612fea8a8f36de82e1278abb02f", type: "MD5", tlp: "TLP:GREEN", conf: 88, source: "ThreatFox", seen: "29m ago" },
      { indicator: "AS205100", type: "ASN", tlp: "TLP:CLEAR", conf: 82, source: "RIPEstat", seen: "41m ago" }
    ],
    iocTlpFilter: "ALL",
    watchlists: [
      { id: "WL-01", target: "nexus-corp.io", rule: "Certificate Transparency", hits: 3, active: true },
      { id: "WL-02", target: "AS13335", rule: "BGP Prefix Hijack", hits: 0, active: true },
      { id: "WL-03", target: "nexus-corp-backups", rule: "Cloud Bucket Exposure", hits: 1, active: true },
      { id: "WL-04", target: "staging.nexus-corp.io", rule: "Subdomain Takeover", hits: 0, active: false },
      { id: "WL-05", target: "185.220.101.0/24", rule: "RPKI ROA Drift", hits: 2, active: true }
    ],
    cases: [
      { id: "CASE-2026-084", title: "Staging .git & Public S3 Exposure on nexus-corp.io", sev: "CRITICAL", status: "OPEN", owner: "Kartavya Joshi", updated: "11:02 UTC", observables: ["nexus-corp.io", "104.21.48.12", "AS13335"], notes: ["11:02 UTC — Confirmed /.git/HEAD returning 200 OK on staging edge.", "10:55 UTC — Flagged public-read ACL on nexus-corp-backups."] },
      { id: "CASE-2026-081", title: "AS205100 RPKI Invalid Origin & Tor Exit Abuse", sev: "HIGH", status: "TRIAGED", owner: "SOC Tier-2", updated: "09:40 UTC", observables: ["185.220.101.42", "AS205100"], notes: ["09:40 UTC — Added temporary WAF rate limit for 185.220.101.0/24."] },
      { id: "CASE-2026-079", title: "Unencrypted Kibana Endpoint on Port 8080", sev: "HIGH", status: "IN_PROGRESS", owner: "Infra Sec", updated: "Yesterday", observables: ["203.0.113.19", "nexus-corp.io"], notes: ["Requested firewall restriction to VPN CIDR only."] }
    ],
    selectedCaseId: "CASE-2026-084",
    auditLog: [
      { ts: "11:04:12 UTC", actor: "Kartavya Joshi", action: "SCAN_COMPLETED", target: "nexus-corp.io", module: "bgp" },
      { ts: "10:58:03 UTC", actor: "Auto-Scheduler", action: "RPKI_ALERT", target: "185.220.101.42", module: "threat_intel" },
      { ts: "10:42:19 UTC", actor: "Kartavya Joshi", action: "EXPORT_SARIF", target: "nexus-corp.io", module: "export_manager" },
      { ts: "10:15:00 UTC", actor: "Kartavya Joshi", action: "PIVOT_TAB", target: "AS13335", module: "bgp" }
    ],
    auditQuery: "",
    sources: [
      { name: "RIPEstat BGP", status: "ONLINE", latency: "42ms", quota: 78, enabled: true },
      { name: "Shodan", status: "ONLINE", latency: "118ms", quota: 64, enabled: true },
      { name: "Censys", status: "ONLINE", latency: "95ms", quota: 52, enabled: true },
      { name: "VirusTotal", status: "ONLINE", latency: "134ms", quota: 41, enabled: true },
      { name: "AbuseIPDB", status: "ONLINE", latency: "67ms", quota: 85, enabled: true },
      { name: "PassiveDNS", status: "DEGRADED", latency: "310ms", quota: 29, enabled: true },
      { name: "CertStream", status: "ONLINE", latency: "24ms", quota: 92, enabled: true },
      { name: "GreyNoise", status: "ONLINE", latency: "88ms", quota: 60, enabled: true },
      { name: "URLScan.io", status: "ONLINE", latency: "145ms", quota: 71, enabled: false }
    ],
    apiKeys: [
      { name: "SHODAN_API_KEY", val: "shdn_live_9f8a7b6c5d4e3f2a1b0c", revealed: false },
      { name: "VT_API_KEY", val: "vt_prod_4c3b2a1f0e9d8c7b6a5f", revealed: false },
      { name: "GITHUB_TOKEN", val: "ghp_IntelCoreDemoToken000123", revealed: false }
    ],
    webhooks: { slack: "https://hooks.slack.com/services/T000/B000/XXXX", pagerduty: "pd_int_88412a90f" },
    scanDepth: "standard",
    historyRows: []
  };

  function getActiveTab() {
    return STATE.tabs.find(t => t.id === STATE.activeTabId) || STATE.tabs[0];
  }

  function showToast(msg, borderCol) {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = "toast";
    if (borderCol) el.style.borderLeftColor = borderCol;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function sevBadgeClass(sev) {
    const s = (sev || "LOW").toUpperCase();
    if (s === "CRITICAL") return "badge badge-critical";
    if (s === "HIGH") return "badge badge-high";
    if (s === "MEDIUM") return "badge badge-medium";
    if (s === "SAFE" || s === "VALID" || s === "ONLINE") return "badge badge-safe";
    return "badge badge-low";
  }

  /* ─── Navigation & Sidebar ─── */
  window.toggleSidebar = function () {
    document.getElementById("sidebar").classList.toggle("collapsed");
  };
  window.toggleMobileDrawer = function () {
    document.getElementById("sidebar").classList.toggle("mobile-open");
  };
  window.switchModule = function (mod) {
    STATE.activeModule = mod;
    document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.module === mod));
    document.querySelectorAll(".module-view").forEach(v => v.classList.remove("active"));
    document.getElementById(`view-${mod}`).classList.add("active");
    const meta = MODULE_META[mod] || { section: "Intelligence", label: mod };
    document.getElementById("breadcrumb").innerHTML = `<span>${meta.section}</span><span>/</span><span class="current">${meta.label}</span>`;
    document.getElementById("sidebar").classList.remove("mobile-open");
    renderActiveModuleView();
  };

  function renderActiveModuleView() {
    const m = STATE.activeModule;
    if (m === "workbench") renderWorkbench();
    else if (m === "radar") renderRadar();
    else if (m === "surface") renderSurface();
    else if (m === "feeds") renderFeeds();
    else if (m === "watchlists") renderWatchlists();
    else if (m === "cases") renderCases();
    else if (m === "audit") renderAudit();
    else if (m === "sources") renderSources();
    else if (m === "settings") renderSettings();
  }

  /* ─── Workbench Tabs ─── */
  function renderTabStrip() {
    const list = document.getElementById("wbTabList");
    list.innerHTML = STATE.tabs.map(tab => {
      const active = tab.id === STATE.activeTabId ? "active" : "";
      const dotColor = tab.summary.riskLevel === "CRITICAL" ? "var(--sev-critical)" : tab.summary.riskLevel === "HIGH" ? "var(--sev-high)" : tab.summary.riskLevel === "MEDIUM" ? "var(--sev-medium)" : "var(--sev-safe)";
      const indicator = tab.scanning
        ? `<span class="mini-spinner" title="Scanning..."></span>`
        : `<span class="status-dot" style="background:${dotColor}"></span>`;
      return `
        <div class="wb-tab ${active}" data-id="${tab.id}" onclick="selectTab('${tab.id}')" onauxclick="if(event.button===1){event.preventDefault();closeTab('${tab.id}',event);}">
          ${indicator}
          <span class="wb-tab-label">${tab.target || "new-investigation"}</span>
          <span class="wb-tab-tag">${tab.module}</span>
          <button class="wb-tab-close" title="Close tab" onclick="closeTab('${tab.id}', event)">×</button>
        </div>`;
    }).join("") + `<button class="tab-add-btn" title="New Tab (Alt+T)" onclick="newInvestigationTab()">+</button>`;
    document.getElementById("wbTabCount").textContent = `${STATE.tabs.length} tab${STATE.tabs.length === 1 ? "" : "s"}`;
    document.getElementById("badgeWorkbench").textContent = String(STATE.tabs.length);
  }

  window.selectTab = function (id) {
    STATE.activeTabId = id;
    renderWorkbench();
  };

  window.newInvestigationTab = function (target = "", mod = "bgp", autoRun = false) {
    const id = `tab-${STATE.tabCounter++}`;
    const tab = makeSeedTab(
      id, target || "target.example", mod, 0, "LOW", "Pending", "UNCHECKED", "0 Prefixes", "0 Peers",
      [], [], { nodes: [], edges: [] }
    );
    tab.progress = 0;
    tab.telemetry = "Ready — enter target and click Run Analysis.";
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
    if (inNewTab) {
      newInvestigationTab(target, mod, true);
    } else {
      const tab = getActiveTab();
      tab.target = target;
      tab.module = mod;
      if (STATE.activeModule !== "workbench") switchModule("workbench");
      renderWorkbench();
      runActiveTabScan();
    }
  };

  window.closeTab = function (id, ev) {
    if (ev) ev.stopPropagation();
    if (STATE.tabs.length <= 1) return showToast("At least one investigation tab must remain open.");
    const idx = STATE.tabs.findIndex(t => t.id === id);
    STATE.tabs.splice(idx, 1);
    if (STATE.activeTabId === id) STATE.activeTabId = STATE.tabs[Math.max(0, idx - 1)].id;
    renderWorkbench();
  };

  window.duplicateActiveTab = function () {
    const src = getActiveTab();
    const copy = JSON.parse(JSON.stringify(src));
    copy.id = `tab-${STATE.tabCounter++}`;
    copy.scanning = false;
    STATE.tabs.push(copy);
    STATE.activeTabId = copy.id;
    renderWorkbench();
  };

  window.closeOtherTabs = function () {
    const active = getActiveTab();
    STATE.tabs = [active];
    renderWorkbench();
  };

  window.quickFillTarget = function (val) {
    const inp = document.getElementById("wbTargetInput");
    inp.value = val;
    inp.focus();
  };

  window.clearActiveTab = function () {
    const tab = getActiveTab();
    tab.findings = [];
    tab.routes = [];
    tab.graph = { nodes: [], edges: [] };
    tab.progress = 0;
    tab.telemetry = "Cleared.";
    renderWorkbench();
  };

  /* ─── Concurrent Background Scan + Real-Time Progress ─── */
  window.runActiveTabScan = async function () {
    const tab = getActiveTab();
    const targetInput = document.getElementById("wbTargetInput").value.trim();
    const modSelect = document.getElementById("wbModuleSelect").value;
    if (!targetInput) return showToast("Enter a target domain, IP, or ASN.", "var(--sev-medium)");

    tab.target = targetInput;
    tab.module = modSelect;
    tab.scanning = true;
    tab.progress = 12;
    tab.telemetry = `[1/4] Resolving target ${targetInput}...`;
    renderWorkbench();

    const steps = [
      { p: 32, msg: `[2/4] Querying ${modSelect} intelligence sources...` },
      { p: 64, msg: `[3/4] Correlating ASN, prefixes, and exposure signals...` },
      { p: 86, msg: `[4/4] Computing composite risk score & entity graph...` }
    ];
    let stepIdx = 0;
    const timer = setInterval(() => {
      if (!tab.scanning || stepIdx >= steps.length) return;
      tab.progress = steps[stepIdx].p;
      tab.telemetry = steps[stepIdx].msg;
      stepIdx++;
      if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") updateProgressUI(tab);
      renderTabStrip();
    }, 450);

    try {
      const endpoint = modSelect === "full_free" ? "/api/scan" : "/api/module";
      const payload = modSelect === "full_free" ? { target: targetInput, mode: "free" } : { module: modSelect, target: targetInput };
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await resp.json();
      clearInterval(timer);

      if (resp.ok && data.results) {
        hydrateTabFromApi(tab, data.results, data.graph);
      } else {
        tab.telemetry = `Completed with fallback (${data.error || "offline mode"}).`;
      }
    } catch (err) {
      clearInterval(timer);
      tab.telemetry = `Error: ${err.message}`;
    } finally {
      tab.scanning = false;
      tab.progress = 100;
      STATE.auditLog.unshift({ ts: new Date().toISOString().slice(11, 19) + " UTC", actor: "Kartavya Joshi", action: "SCAN_COMPLETED", target: tab.target, module: tab.module });
      if (STATE.activeTabId !== tab.id || STATE.activeModule !== "workbench") {
        showToast(`Background scan finished for ${tab.target} (${tab.summary.riskLevel})`);
      }
      renderTabStrip();
      if (STATE.activeTabId === tab.id && STATE.activeModule === "workbench") renderWorkbench();
    }
  };

  function hydrateTabFromApi(tab, results, apiGraph) {
    const risk = results.risk_score || { score: 15, level: "LOW", factors: [] };
    const bgp = results.bgp_asn || {};
    const firstMap = (bgp.mappings || [])[0] || {};
    tab.summary = {
      target: results.target || tab.target,
      asn: firstMap.asn ? `${firstMap.asn} · ${(firstMap.as_name || "").slice(0, 18)}` : "Resolved",
      riskScore: risk.score || 0,
      riskLevel: risk.level || "LOW",
      rpki: firstMap.asn ? "VALID (ROA)" : "CHECKED",
      prefixes: `${(bgp.mappings || []).length || 1} Prefix(es)`,
      peers: firstMap.rir ? `RIR: ${firstMap.rir.toUpperCase()}` : "Live",
      duration: "Live",
      sources: results.modules_completed || 1,
      ts: new Date().toISOString().slice(11, 19) + " UTC"
    };
    tab.findings = (risk.factors || []).map((f, i) => ({
      sev: f.includes("[CRITICAL]") ? "CRITICAL" : f.includes("[WARN]") ? "HIGH" : "LOW",
      title: f.replace(/^\[.*?\]\s*/, ""),
      cat: tab.module.toUpperCase(),
      conf: "95% · Live",
      detected: "just now",
      desc: f,
      evidence: firstMap.ip ? firstMap : { target: tab.target, module: tab.module },
      assets: [tab.target],
      remediation: "Review finding details in JSON Inspector and apply standard hardening."
    }));
    tab.routes = (bgp.mappings || []).map(m => ({
      prefix: m.bgp_prefix || m.cidr || "-",
      asn: m.asn || "-",
      rir: (m.rir || "-").toUpperCase(),
      rpki: "VALID",
      origin: m.as_name || m.network_name || "-"
    }));
    if (apiGraph && Array.isArray(apiGraph.nodes) && apiGraph.nodes.length) {
      const cx = 430, cy = 240;
      const gNodes = apiGraph.nodes.map((n, i) => {
        if (i === 0) return { id: n.id, label: n.label, type: n.group === "domain" ? "domain" : n.group, x: cx, y: cy, meta: n };
        const ang = (2 * Math.PI * i) / Math.max(1, apiGraph.nodes.length - 1);
        return { id: n.id, label: n.label, type: ["domain", "ip", "asn", "prefix", "cert"].includes(n.group) ? n.group : "prefix", x: Math.round(cx + 185 * Math.cos(ang)), y: Math.round(cy + 145 * Math.sin(ang)), meta: n };
      });
      tab.graph = { nodes: gNodes, edges: (apiGraph.edges || []).map(e => ({ s: e.source, t: e.target, rel: e.relation })) };
    }
    tab.raw = results;
    tab.telemetry = `Completed · ${tab.findings.length} finding(s) · ${tab.summary.ts}`;
  }

  function updateProgressUI(tab) {
    document.getElementById("wbProgressBar").style.width = `${tab.progress}%`;
    document.getElementById("wbTelemetryMsg").textContent = tab.telemetry;
    document.getElementById("wbTelemetryPct").textContent = `${tab.progress}%`;
  }

  /* ─── Render Workbench ─── */
  function renderWorkbench() {
    renderTabStrip();
    const tab = getActiveTab();
    document.getElementById("wbTargetInput").value = tab.target;
    document.getElementById("wbModuleSelect").value = tab.module;
    document.getElementById("wbRunBtn").disabled = tab.scanning;
    updateProgressUI(tab);
    renderSummaryStrip(tab);
    document.querySelectorAll(".subtab-btn").forEach(b => b.classList.toggle("active", b.dataset.sub === tab.subTab));
    renderSubTabContent(tab);
  }

  function renderSummaryStrip(tab) {
    const s = tab.summary;
    const segs = 10;
    const filled = Math.round((s.riskScore / 100) * segs);
    const cls = s.riskLevel === "CRITICAL" ? "on-critical" : s.riskLevel === "HIGH" ? "on-high" : s.riskLevel === "MEDIUM" ? "on-medium" : "on-low";
    const segHtml = Array.from({ length: segs }, (_, i) => `<div class="risk-seg ${i < filled ? cls : ""}"></div>`).join("");

    document.getElementById("wbSummaryStrip").innerHTML = `
      <div class="summary-cell">
        <div class="summary-label">Target &amp; ASN</div>
        <div class="summary-val mono">${s.target}</div>
        <div class="summary-sub mono">${s.asn}</div>
      </div>
      <div class="summary-cell">
        <div class="summary-label">Composite Risk</div>
        <div class="summary-val mono">${s.riskScore}/100 <span class="${sevBadgeClass(s.riskLevel)}" style="margin-left:4px;">${s.riskLevel}</span></div>
        <div class="risk-bar-seg">${segHtml}</div>
      </div>
      <div class="summary-cell">
        <div class="summary-label">RPKI / ROA Status</div>
        <div class="summary-val mono">${s.rpki}</div>
        <div class="summary-sub">Route origin check</div>
      </div>
      <div class="summary-cell">
        <div class="summary-label">Routed Prefixes</div>
        <div class="summary-val mono">${s.prefixes}</div>
        <div class="summary-sub mono">${s.peers}</div>
      </div>
      <div class="summary-cell">
        <div class="summary-label">Scan Telemetry</div>
        <div class="summary-val mono">${s.duration} · ${s.sources} src</div>
        <div class="summary-sub mono">${s.ts}</div>
      </div>`;
  }

  window.switchSubTab = function (sub) {
    getActiveTab().subTab = sub;
    renderWorkbench();
  };

  function renderSubTabContent(tab) {
    const pane = document.getElementById("wbSubContent");
    if (tab.subTab === "risk") renderRiskSubTab(tab, pane);
    else if (tab.subTab === "graph") renderGraphSubTab(tab, pane);
    else if (tab.subTab === "json") renderJsonSubTab(tab, pane);
    else renderHistorySubTab(tab, pane);
  }

  /* ─── Sub-Tab 1: Risk Factors (60/40 Master-Detail) ─── */
  function renderRiskSubTab(tab, pane) {
    const q = (tab.findingQuery || "").toLowerCase();
    const filtered = tab.findings.filter(f =>
      (tab.sevFilter === "ALL" || f.sev === tab.sevFilter) &&
      (!q || f.title.toLowerCase().includes(q) || f.cat.toLowerCase().includes(q))
    );
    const selected = filtered[tab.selectedFindingIdx] || filtered[0] || null;
    const pills = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map(sv =>
      `<button class="pill-btn ${tab.sevFilter === sv ? "active" : ""}" onclick="setSevFilter('${sv}')">${sv}</button>`
    ).join("");

    const rowsHtml = filtered.length ? filtered.map((f, idx) => `
      <tr class="clickable ${selected === f ? "selected" : ""}" onclick="selectFinding(${idx})">
        <td class="mono" style="color:var(--text-muted);">IC-${String(idx + 101).padStart(3, "0")}</td>
        <td><span class="${sevBadgeClass(f.sev)}">${f.sev}</span></td>
        <td style="color:var(--text-primary);font-weight:500;">${f.title}</td>
        <td>${f.cat}</td>
        <td class="mono">${f.conf}</td>
      </tr>`).join("") : `<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">No findings match this filter.</td></tr>`;

    const routeRows = tab.routes.length ? tab.routes.map(r => `
      <tr>
        <td class="mono">${r.prefix}</td><td class="mono">${r.asn}</td>
        <td>${r.rir}</td><td><span class="${sevBadgeClass(r.rpki)}">${r.rpki}</span></td><td>${r.origin}</td>
      </tr>`).join("") : `<tr><td colspan="5" style="color:var(--text-muted);">No BGP routes recorded.</td></tr>`;

    const inspHtml = selected ? `
      <div class="panel-header">
        <span class="panel-title">Finding Inspector</span>
        <span class="${sevBadgeClass(selected.sev)}">${selected.sev}</span>
      </div>
      <div class="panel-body" style="display:grid;gap:12px;">
        <div style="font-size:13.5px;font-weight:600;color:var(--text-primary);">${selected.title}</div>
        <div style="font-size:12.5px;color:var(--text-secondary);">${selected.desc}</div>
        <div>
          <div class="summary-label" style="margin-bottom:6px;">Technical Evidence</div>
          <table class="kv-table">
            ${Object.entries(selected.evidence || {}).map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join("")}
          </table>
        </div>
        <div>
          <div class="summary-label" style="margin-bottom:6px;">Affected Assets</div>
          <div class="filter-row">${(selected.assets || []).map(a => `<span class="badge mono" style="cursor:pointer;" onclick="pivotTarget('${a}','bgp',true)">${a} ↗</span>`).join("")}</div>
        </div>
        <div>
          <div class="summary-label" style="margin-bottom:4px;">Remediation</div>
          <div style="font-size:12px;color:var(--text-secondary);background:var(--bg-app);border:1px solid var(--border);padding:8px 10px;border-radius:var(--radius-sm);">${selected.remediation}</div>
        </div>
      </div>` : `<div class="panel-body" style="color:var(--text-muted);">Select a finding row to inspect evidence and remediation.</div>`;

    pane.innerHTML = `
      <div class="split-60-40">
        <div style="display:grid;gap:12px;">
          <div class="panel">
            <div class="panel-header">
              <div class="filter-row">${pills}</div>
              <input class="input mono" style="width:190px;padding:4px 8px;font-size:11.5px;" placeholder="Filter findings..." value="${tab.findingQuery || ""}" oninput="setFindingQuery(this.value)" />
            </div>
            <table class="data-table">
              <thead><tr><th>Rule ID</th><th>Severity</th><th>Finding</th><th>Category</th><th>Conf.</th></tr></thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
          <div class="panel">
            <div class="panel-header" style="cursor:pointer;" onclick="toggleRoutes()">
              <span class="panel-title">BGP Prefix &amp; Route Table (${tab.routes.length})</span>
              <span class="mono" style="font-size:11px;color:var(--text-muted);">${tab.routesExpanded ? "▾ Collapse" : "▸ Expand"}</span>
            </div>
            ${tab.routesExpanded ? `<table class="data-table"><thead><tr><th>Prefix</th><th>ASN</th><th>RIR</th><th>RPKI</th><th>Origin</th></tr></thead><tbody>${routeRows}</tbody></table>` : ""}
          </div>
        </div>
        <div class="panel sticky-inspector">${inspHtml}</div>
      </div>`;
  }

  window.setSevFilter = function (sv) { const t = getActiveTab(); t.sevFilter = sv; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.setFindingQuery = function (q) { const t = getActiveTab(); t.findingQuery = q; t.selectedFindingIdx = 0; renderSubTabContent(t); };
  window.selectFinding = function (idx) { const t = getActiveTab(); t.selectedFindingIdx = idx; renderSubTabContent(t); };
  window.toggleRoutes = function () { const t = getActiveTab(); t.routesExpanded = !t.routesExpanded; renderSubTabContent(t); };

  /* ─── Sub-Tab 2: Entity Graph ─── */
  function renderGraphSubTab(tab, pane) {
    const types = ["domain", "ip", "asn", "prefix", "cert"];
    const typeColors = { domain: "#f4f4f5", ip: "#22c55e", asn: "#3b82f6", prefix: "#eab308", cert: "#f97316" };
    const filterPills = types.map(tp =>
      `<button class="pill-btn ${tab.graphFilter[tp] ? "active" : ""}" onclick="toggleGraphType('${tp}')">${tp.toUpperCase()}</button>`
    ).join("");

    const selNode = (tab.graph.nodes || []).find(n => n.id === tab.selectedNodeId);
    const drawerHtml = selNode ? `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <span class="badge">${selNode.type.toUpperCase()}</span>
        <button class="icon-btn" onclick="closeNodeDrawer()">×</button>
      </div>
      <div class="mono" style="font-size:13px;font-weight:600;margin-bottom:10px;word-break:break-all;">${selNode.label}</div>
      <table class="kv-table" style="margin-bottom:14px;">
        ${Object.entries(selNode.meta || {}).map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join("")}
      </table>
      <div style="display:grid;gap:8px;">
        <button class="btn btn-primary" onclick="pivotTarget('${selNode.label}','bgp',true)">Pivot in New Tab</button>
        <button class="btn" onclick="pivotTarget('${selNode.label}','bgp',false)">Pivot in Current Tab</button>
      </div>` : "";

    pane.innerHTML = `
      <div class="graph-wrap">
        <div class="graph-canvas-area">
          <div class="graph-toolbar">
            <div class="filter-row">${filterPills}</div>
            <button class="btn btn-sm" onclick="resetGraphZoom()">Reset View</button>
          </div>
          <svg class="graph-svg" id="wbGraphSvg" viewBox="${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}"></svg>
        </div>
        <aside class="node-drawer ${selNode ? "open" : ""}">${drawerHtml}</aside>
      </div>`;

    const svg = document.getElementById("wbGraphSvg");
    const visibleNodes = (tab.graph.nodes || []).filter(n => tab.graphFilter[n.type] !== false);
    const visIds = new Set(visibleNodes.map(n => n.id));
    const nodeMap = Object.fromEntries(visibleNodes.map(n => [n.id, n]));

    let svgContent = `<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#32323a"/></marker></defs>`;
    (tab.graph.edges || []).forEach(e => {
      if (!visIds.has(e.s) || !visIds.has(e.t)) return;
      const a = nodeMap[e.s], b = nodeMap[e.t];
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
      svgContent += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#242429" stroke-width="1.5" marker-end="url(#arrow)"/>`;
      svgContent += `<text x="${mx}" y="${my - 4}" fill="#71717a" font-size="9" font-family="JetBrains Mono" text-anchor="middle">${e.rel}</text>`;
    });

    visibleNodes.forEach(n => {
      const col = typeColors[n.type] || "#a1a1aa";
      const w = Math.max(120, Math.min(180, n.label.length * 7.5 + 24));
      const h = 34;
      const x = n.x - w / 2, y = n.y - h / 2;
      const selBorder = n.id === tab.selectedNodeId ? "#f4f4f5" : "#242429";
      svgContent += `
        <g style="cursor:pointer;" onclick="selectGraphNode('${n.id}')">
          <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="4" fill="#141417" stroke="${selBorder}" stroke-width="1"/>
          <rect x="${x}" y="${y}" width="3" height="${h}" rx="1" fill="${col}"/>
          <text x="${x + 12}" y="${y + 21}" fill="#f4f4f5" font-size="11" font-family="JetBrains Mono">${n.label.slice(0, 20)}</text>
        </g>`;
    });
    svg.innerHTML = svgContent;

    let dragging = false, start = { x: 0, y: 0 };
    svg.onwheel = ev => {
      ev.preventDefault();
      const f = ev.deltaY > 0 ? 1.1 : 0.9;
      tab.vb.w *= f; tab.vb.h *= f;
      svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`);
    };
    svg.onmousedown = ev => { if (ev.target === svg) { dragging = true; start = { x: ev.clientX, y: ev.clientY }; } };
    window.onmouseup = () => dragging = false;
    svg.onmousemove = ev => {
      if (!dragging) return;
      tab.vb.x -= (ev.clientX - start.x); tab.vb.y -= (ev.clientY - start.y);
      start = { x: ev.clientX, y: ev.clientY };
      svg.setAttribute("viewBox", `${tab.vb.x} ${tab.vb.y} ${tab.vb.w} ${tab.vb.h}`);
    };
  }

  window.toggleGraphType = function (tp) { const t = getActiveTab(); t.graphFilter[tp] = !t.graphFilter[tp]; renderSubTabContent(t); };
  window.selectGraphNode = function (id) { const t = getActiveTab(); t.selectedNodeId = id; renderSubTabContent(t); };
  window.closeNodeDrawer = function () { const t = getActiveTab(); t.selectedNodeId = null; renderSubTabContent(t); };
  window.resetGraphZoom = function () { const t = getActiveTab(); t.vb = { x: 0, y: 0, w: 860, h: 480 }; renderSubTabContent(t); };

  /* ─── Sub-Tab 3: JSON Inspector ─── */
  function renderJsonSubTab(tab, pane) {
    const rawStr = JSON.stringify(tab.raw, null, 2);
    const q = (tab.jsonQuery || "").toLowerCase();
    const lines = rawStr.split("\n").filter(l => !q || l.toLowerCase().includes(q));
    const linesHtml = lines.map((line, i) => {
      const esc = line.replace(/&/g, "&amp;").replace(/</g, "&lt;");
      return `<div class="json-line"><span class="json-ln">${i + 1}</span><span class="json-code">${esc}</span></div>`;
    }).join("");

    pane.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
        <input class="input mono" style="width:280px;" placeholder="Filter JSON lines..." value="${tab.jsonQuery}" oninput="filterTabJson(this.value)" />
        <div style="display:flex;gap:8px;">
          <button class="btn" onclick="copyTabJson()">Copy JSON</button>
          <button class="btn btn-primary" onclick="exportActiveTabJson()">Download .json</button>
        </div>
      </div>
      <div class="json-lines">${linesHtml}</div>`;
  }

  window.filterTabJson = function (val) { const t = getActiveTab(); t.jsonQuery = val; renderSubTabContent(t); };
  window.copyTabJson = function () { navigator.clipboard.writeText(JSON.stringify(getActiveTab().raw, null, 2)); showToast("JSON copied to clipboard."); };
  window.exportActiveTabJson = function () {
    const t = getActiveTab();
    const blob = new Blob([JSON.stringify(t.raw, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${t.target || "intelcore"}_report.json`;
    a.click();
  };

  /* ─── Sub-Tab 4: History ─── */
  function renderHistorySubTab(tab, pane) {
    const rows = (STATE.historyRows.length ? STATE.historyRows : STATE.auditLog).map(h => `
      <tr>
        <td class="mono">${h.timestamp || h.ts}</td>
        <td class="mono" style="color:var(--text-primary);">${h.target}</td>
        <td><span class="badge">${h.module || "scan"}</span></td>
        <td><span class="${sevBadgeClass(h.risk_level || "LOW")}">${h.risk_score ?? 45}/100</span></td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm" onclick="pivotTarget('${h.target}','bgp',true)">Open in New Tab</button>
          <button class="btn btn-sm" onclick="pivotTarget('${h.target}','bgp',false)">Load Here</button>
        </td>
      </tr>`).join("");
    pane.innerHTML = `<div class="panel"><table class="data-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Module</th><th>Risk</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  /* ─── Remaining 8 Sidebar Modules ─── */
  function renderRadar() {
    const pills = ["ALL", "Route Hijack", "RPKI Invalid", "Route Leak", "Origin Change"].map(tp =>
      `<button class="pill-btn ${STATE.radarFilter === tp ? "active" : ""}" onclick="STATE.radarFilter='${tp}';renderRadar();">${tp}</button>`
    ).join("");
    const rows = STATE.radarEvents.filter(e => STATE.radarFilter === "ALL" || e.type === STATE.radarFilter).map(e => `
      <tr>
        <td class="mono">${e.id}</td>
        <td><span class="${sevBadgeClass(e.sev)}">${e.sev}</span></td>
        <td>${e.type}</td>
        <td class="mono" style="color:var(--text-primary);">${e.asn}</td>
        <td class="mono">${e.prefix}</td>
        <td>${e.peer}</td>
        <td class="mono">${e.time}</td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${e.asn}','bgp',true)">Investigate</button></td>
      </tr>`).join("");
    document.getElementById("radarPane").innerHTML = `
      <div class="panel">
        <div class="panel-header"><span class="panel-title">BGP &amp; ASN Anomaly Feed</span><div class="filter-row">${pills}</div></div>
        <table class="data-table"><thead><tr><th>ID</th><th>Severity</th><th>Event</th><th>ASN</th><th>Prefix</th><th>Collector</th><th>Time</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }

  function renderSurface() {
    const ports = ["ALL", "443", "22", "8080", "3389", "5432"].map(p =>
      `<button class="pill-btn ${STATE.surfacePortFilter === p ? "active" : ""}" onclick="STATE.surfacePortFilter='${p}';renderSurface();">${p === "ALL" ? "All Ports" : ":" + p}</button>`
    ).join("");
    const rows = STATE.surfaceAssets.filter(a => STATE.surfacePortFilter === "ALL" || String(a.port) === STATE.surfacePortFilter).map(a => `
      <tr>
        <td class="mono" style="color:var(--text-primary);">${a.host}</td>
        <td class="mono">${a.ip}</td>
        <td class="mono">${a.port}</td>
        <td>${a.service}</td>
        <td>${a.tls}</td>
        <td>${a.cves.length ? a.cves.map(c => `<span class="badge badge-critical">${c}</span>`).join(" ") : `<span class="badge">None</span>`}</td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${a.host}','js',true)">Pivot</button></td>
      </tr>`).join("");
    document.getElementById("surfacePane").innerHTML = `
      <div class="panel">
        <div class="panel-header"><span class="panel-title">External Port &amp; Service Inventory</span><div class="filter-row">${ports}</div></div>
        <table class="data-table"><thead><tr><th>Host</th><th>IPv4</th><th>Port</th><th>Service</th><th>TLS</th><th>CVEs</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }

  function renderFeeds() {
    const tlps = ["ALL", "TLP:RED", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR"].map(t =>
      `<button class="pill-btn ${STATE.iocTlpFilter === t ? "active" : ""}" onclick="STATE.iocTlpFilter='${t}';renderFeeds();">${t}</button>`
    ).join("");
    const rows = STATE.iocs.filter(i => STATE.iocTlpFilter === "ALL" || i.tlp === STATE.iocTlpFilter).map(i => `
      <tr>
        <td class="mono" style="color:var(--text-primary);cursor:pointer;" title="Click to copy" onclick="navigator.clipboard.writeText('${i.indicator}');showToast('Copied ${i.indicator}')">${i.indicator}</td>
        <td><span class="badge">${i.type}</span></td>
        <td><span class="${i.tlp === "TLP:RED" ? "badge badge-critical" : i.tlp === "TLP:AMBER" ? "badge badge-medium" : "badge badge-safe"}">${i.tlp}</span></td>
        <td class="mono">${i.conf}%</td>
        <td>${i.source}</td>
        <td class="mono">${i.seen}</td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${i.indicator}','threat_intel',true)">Investigate</button></td>
      </tr>`).join("");
    document.getElementById("feedsPane").innerHTML = `
      <div class="panel">
        <div class="panel-header"><span class="panel-title">Threat Feeds &amp; IOCs (Click indicator to copy)</span><div class="filter-row">${tlps}</div></div>
        <table class="data-table"><thead><tr><th>Indicator</th><th>Type</th><th>TLP</th><th>Confidence</th><th>Source</th><th>Last Seen</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }

  function renderWatchlists() {
    const rows = STATE.watchlists.map((w, idx) => `
      <tr>
        <td class="mono">${w.id}</td>
        <td class="mono" style="color:var(--text-primary);">${w.target}</td>
        <td>${w.rule}</td>
        <td class="mono">${w.hits}</td>
        <td><label class="switch"><input type="checkbox" ${w.active ? "checked" : ""} onchange="STATE.watchlists[${idx}].active=this.checked;showToast('${w.target} monitor '+(this.checked?'enabled':'paused'))"><span class="slider"></span></label></td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${w.target}','bgp',true)">Investigate</button></td>
      </tr>`).join("");
    document.getElementById("watchlistsPane").innerHTML = `
      <div class="panel">
        <div class="panel-header"><span class="panel-title">Active Asset Watchlists</span><button class="btn btn-primary btn-sm" onclick="openMonitorModal()">+ Add Monitor</button></div>
        <table class="data-table"><thead><tr><th>ID</th><th>Asset</th><th>Monitor Rule</th><th>Hits (24h)</th><th>Enabled</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }
  window.openMonitorModal = function () { document.getElementById("monitorModal").classList.add("open"); };
  window.closeMonitorModal = function () { document.getElementById("monitorModal").classList.remove("open"); };
  window.saveNewMonitor = function () {
    const target = document.getElementById("monTarget").value.trim();
    const rule = document.getElementById("monType").value;
    if (!target) return;
    STATE.watchlists.unshift({ id: `WL-0${STATE.watchlists.length + 1}`, target, rule, hits: 0, active: true });
    document.getElementById("badgeWatchlists").textContent = String(STATE.watchlists.length);
    closeMonitorModal();
    renderWatchlists();
    showToast(`Added monitor for ${target}`);
  };

  function renderCases() {
    const sel = STATE.cases.find(c => c.id === STATE.selectedCaseId) || STATE.cases[0];
    const rows = STATE.cases.map(c => `
      <tr class="clickable ${c.id === sel.id ? "selected" : ""}" onclick="STATE.selectedCaseId='${c.id}';renderCases();">
        <td class="mono">${c.id}</td>
        <td><span class="${sevBadgeClass(c.sev)}">${c.sev}</span></td>
        <td style="color:var(--text-primary);font-weight:500;">${c.title}</td>
        <td><span class="badge">${c.status}</span></td>
        <td class="mono">${c.updated}</td>
      </tr>`).join("");
    document.getElementById("casesPane").innerHTML = `
      <div class="split-60-40">
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Incident Cases (${STATE.cases.length})</span></div>
          <table class="data-table"><thead><tr><th>Case ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Updated</th></tr></thead><tbody>${rows}</tbody></table>
        </div>
        <div class="panel">
          <div class="panel-header"><span class="panel-title">${sel.id}</span><button class="btn btn-sm" onclick="exportCaseJson('${sel.id}')">Export Report JSON</button></div>
          <div class="panel-body" style="display:grid;gap:12px;">
            <div style="font-weight:600;color:var(--text-primary);">${sel.title}</div>
            <div class="filter-row">${sel.observables.map(o => `<span class="badge mono" style="cursor:pointer;" onclick="pivotTarget('${o}','bgp',true)">${o} ↗</span>`).join("")}</div>
            <div><div class="summary-label" style="margin-bottom:6px;">Timeline Notes</div>${sel.notes.map(n => `<div style="padding:6px 8px;background:var(--bg-app);border:1px solid var(--border);border-radius:4px;margin-bottom:6px;font-size:12px;">${n}</div>`).join("")}</div>
          </div>
        </div>
      </div>`;
  }
  window.exportCaseJson = function (id) {
    const c = STATE.cases.find(x => x.id === id);
    const blob = new Blob([JSON.stringify(c, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${id}.json`; a.click();
  };

  function renderAudit() {
    const q = (STATE.auditQuery || "").toLowerCase();
    const rows = STATE.auditLog.filter(a => !q || JSON.stringify(a).toLowerCase().includes(q)).map(a => `
      <tr>
        <td class="mono">${a.ts}</td><td>${a.actor}</td><td><span class="badge">${a.action}</span></td>
        <td class="mono" style="color:var(--text-primary);">${a.target}</td><td class="mono">${a.module}</td>
        <td><button class="btn btn-sm" onclick="pivotTarget('${a.target}','${a.module === "export_manager" ? "bgp" : a.module}',true)">Re-open in Workbench</button></td>
      </tr>`).join("");
    document.getElementById("auditPane").innerHTML = `
      <div class="panel">
        <div class="panel-header"><span class="panel-title">Cross-Module Audit Ledger</span><input class="input" style="width:240px;" placeholder="Filter audit log..." value="${STATE.auditQuery}" oninput="STATE.auditQuery=this.value;renderAudit();" /></div>
        <table class="data-table"><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th><th>Module</th><th>Pivot</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }

  function renderSources() {
    const cards = STATE.sources.map((s, idx) => `
      <div class="panel">
        <div class="panel-header">
          <span class="panel-title">${s.name}</span>
          <span class="${sevBadgeClass(s.status === "ONLINE" ? "ONLINE" : "MEDIUM")}">${s.status}</span>
        </div>
        <div class="panel-body" style="display:grid;gap:10px;">
          <div style="display:flex;justify-content:space-between;font-size:12px;"><span style="color:var(--text-muted);">Latency</span><span class="mono">${s.latency}</span></div>
          <div>
            <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-muted);margin-bottom:4px;"><span>API Quota Remaining</span><span class="mono">${s.quota}%</span></div>
            <div style="height:4px;background:var(--bg-app);border-radius:2px;overflow:hidden;"><div style="width:${s.quota}%;height:100%;background:var(--sev-safe);"></div></div>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="font-size:11.5px;color:var(--text-muted);">Connector Enabled</span>
            <label class="switch"><input type="checkbox" ${s.enabled ? "checked" : ""} onchange="STATE.sources[${idx}].enabled=this.checked;showToast('${s.name} '+(this.checked?'enabled':'disabled'))"><span class="slider"></span></label>
          </div>
        </div>
      </div>`).join("");
    document.getElementById("sourcesPane").innerHTML = `<div class="grid-3">${cards}</div>`;
  }

  function renderSettings() {
    const keysHtml = STATE.apiKeys.map((k, i) => `
      <tr>
        <td class="mono" style="color:var(--text-primary);">${k.name}</td>
        <td class="mono">${k.revealed ? k.val : "••••••••••••••••••••"}</td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm" onclick="STATE.apiKeys[${i}].revealed=!STATE.apiKeys[${i}].revealed;renderSettings();">${k.revealed ? "Hide" : "Reveal"}</button>
          <button class="btn btn-sm" onclick="navigator.clipboard.writeText('${k.val}');showToast('Copied ${k.name}')">Copy</button>
          <button class="btn btn-sm" onclick="STATE.apiKeys[${i}].val='rot_'+Math.random().toString(36).slice(2,14);renderSettings();showToast('Rotated ${k.name}')">Rotate</button>
        </td>
      </tr>`).join("");
    document.getElementById("settingsPane").innerHTML = `
      <div class="grid-2">
        <div class="panel">
          <div class="panel-header"><span class="panel-title">API Key Vault</span></div>
          <table class="data-table"><thead><tr><th>Key</th><th>Value</th><th>Actions</th></tr></thead><tbody>${keysHtml}</tbody></table>
        </div>
        <div class="panel">
          <div class="panel-header"><span class="panel-title">Alert Webhooks &amp; Scan Depth</span></div>
          <div class="panel-body" style="display:grid;gap:12px;">
            <div><div class="summary-label">Slack Webhook</div><div style="display:flex;gap:8px;"><input class="input mono" style="flex:1;" value="${STATE.webhooks.slack}" /><button class="btn btn-sm" onclick="showToast('Slack test alert dispatched')">Test</button></div></div>
            <div><div class="summary-label">PagerDuty Integration Key</div><div style="display:flex;gap:8px;"><input class="input mono" style="flex:1;" value="${STATE.webhooks.pagerduty}" /><button class="btn btn-sm" onclick="showToast('PagerDuty test event sent')">Test</button></div></div>
            <div><div class="summary-label">Default Scan Depth</div><select class="select" onchange="STATE.scanDepth=this.value;showToast('Scan depth updated')"><option value="fast">Fast (Passive Only)</option><option value="standard" selected>Standard (Balanced)</option><option value="deep">Deep (Full Enumeration)</option></select></div>
          </div>
        </div>
      </div>`;
  }

  /* ─── Command Palette (⌘K / Ctrl+K) ─── */
  let cmdSelIdx = 0;
  window.openCmdPalette = function () {
    document.getElementById("cmdModal").classList.add("open");
    const inp = document.getElementById("cmdInput");
    inp.value = "";
    inp.focus();
    cmdSelIdx = 0;
    renderCmdItems();
  };
  window.closeCmdPalette = function () { document.getElementById("cmdModal").classList.remove("open"); };

  function getCmdOptions() {
    const q = document.getElementById("cmdInput").value.trim().toLowerCase();
    const items = [
      ...Object.entries(MODULE_META).map(([k, v]) => ({ label: `Go to ${v.label}`, tag: v.section, run: () => switchModule(k) })),
      ...STATE.tabs.map(t => ({ label: `Switch Tab: ${t.target}`, tag: t.module, run: () => { switchModule("workbench"); selectTab(t.id); } })),
      { label: "New Investigation Tab (Alt+T)", tag: "Action", run: () => newInvestigationTab() }
    ];
    if (q && (q.includes(".") || q.startsWith("as"))) {
      items.unshift({ label: `Quick Scan: ${q}`, tag: "Launch", run: () => pivotTarget(q, "bgp", true) });
    }
    return items.filter(it => !q || it.label.toLowerCase().includes(q));
  }

  window.renderCmdItems = function () {
    const opts = getCmdOptions();
    cmdSelIdx = Math.min(cmdSelIdx, Math.max(0, opts.length - 1));
    document.getElementById("cmdList").innerHTML = opts.map((o, i) => `
      <div class="cmd-item ${i === cmdSelIdx ? "selected" : ""}" onclick="execCmdIdx(${i})">
        <span>${o.label}</span><span class="badge">${o.tag}</span>
      </div>`).join("");
  };
  window.execCmdIdx = function (i) { const opts = getCmdOptions(); if (opts[i]) { closeCmdPalette(); opts[i].run(); } };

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

  async function initHealthAndHistory() {
    try {
      const h = await fetch("/api/health").then(r => r.json());
      document.getElementById("hdrStatus").textContent = `v${h.version} LIVE`;
    } catch {
      document.getElementById("hdrDot").classList.add("offline");
      document.getElementById("hdrStatus").textContent = "OFFLINE";
    }
    try {
      const hist = await fetch("/api/history").then(r => r.json());
      STATE.historyRows = hist.scans || [];
    } catch {}
  }

  initHealthAndHistory();
  renderWorkbench();
})();
