<div align="center">

# ⬡ IntelCore OSINT Platform

**Advanced Open Source Intelligence & Reconnaissance Framework**

![Python](https://img.shields.io/badge/Python-3.10%2B-1A1A1A?logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Security-Advanced-333333)
![Modules](https://img.shields.io/badge/Modules-23-4D4D4D)
![License](https://img.shields.io/badge/License-MIT-666666)
![Theme](https://img.shields.io/badge/Theme-Black%20%26%20Grey-000000)

A multi-threaded intelligence gathering framework with a professional desktop GUI.  
Automates network reconnaissance, breach analysis, and forensic extraction.

</div>

<div align="center">
  <img src="screenshots/02-module-library.png" alt="IntelCore OSINT console — OSINT Reconnaissance Matrix in the black and grey theme" width="100%">
</div>

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/your-username/IntelCore-OSINT.git
cd IntelCore-OSINT

# 2. Create virtual environment
python -m venv .venv
.venv\Scripts\activate   # Windows
source .venv/bin/activate # Linux/macOS

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure API keys (optional)
copy .env.example .env
# Edit .env with your API keys

# 5. Launch the Desktop GUI, Web Dashboard, or CLI
python gui.py
python cli.py web --port 5000
python cli.py all example.com            # wrapper: every probe + every tool method
python cli.py auto example.com --apply    # autonomous: detect, scan, fix
python cli.py scan example.com --mode free --format json,md,csv,sarif,graph
python cli.py scan example.com --mode free --no-cache   # bypass cached results
```

### Optional API keys

Free sources need no keys. These unlock extra feeds and are reported as
`unavailable` (never as "clean") when absent:

| Variable | Feed | Effect if unset |
|----------|------|-----------------|
| `GITHUB_TOKEN` | GitHub API | Lower rate limits, partial repo results |
| `ABUSECH_AUTH_KEY` | URLhaus, ThreatFox | Feeds reported `unavailable` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | Reported `unavailable` |
| `SHODAN_API_KEY` | Shodan | Module skipped |
| `VT_API_KEY` | VirusTotal | Module skipped |

---

## 🆕 What's New in v2.3 — One Command, Every Probe

`intelcore all` is the wrapper: it runs the entire collection in a single pass and
rolls everything into one report.

```bash
python cli.py all example.com                 # everything applicable
python cli.py all google.com --profile quick  # fast pass: skips slow probes + binary tools
python cli.py all 1.1.1.1 --json              # machine-readable report
python cli.py all example.com --categories dns,web,tls
```

Three layers run behind it:

| Layer | Contents | Always available |
|---|---|---|
| **Built-in modules** | 23 modules already in `functions/` (DNS, RDAP, TLS, header, BGP, buckets, GitHub, JS, takeover, wayback, identity) | yes |
| **Extra probes** | `probes_extra.py`: security.txt (RFC 9116), robots/sitemap, HTTP methods + TRACE, CORS policy, favicon fingerprint, TLS SANs, BIMI/TLS-RPT/MTA-STS file, JavaScript source maps | yes |
| **External tools** | `external_tools.py`: 26 adapters — subfinder, amass, dnsx, dig, nslookup, massdns, shuffledns, nmap, naabu, httpx, whatweb, wafw00f, sslscan, openssl, whois, gau, waybackurls, katana, theHarvester, subzy, dnsrecon, gobuster, nuclei, shodan, spiderfoot, recon-ng | **method parity** |

**Method parity** is the point. Each tool entry has a native implementation, so a
missing binary downgrades the *execution mode*, not the coverage:

```
tool      mode              what actually ran
subfinder native fallback   certificate-transparency + DNS brute force
nmap      binary            nmap -sT -Pn --top-ports 100 -oX -
dnsx      native fallback   shared DNS client, typed records
```

Every probe record carries `layer`, `status`, `duration`, `confidence` and
`warnings`; built-in and external records also carry `mode`. Every finding carries
`severity`, `confidence`, `source` and evidence. One risk score is computed from
the built-in module payloads, and probe findings are merged into the same list.

Outputs: `reports/<target>_wrapper.json` (full structure) and
`reports/<target>_wrapper.md` (tool inventory, findings, per-category probe
results, entities, skipped probes and warnings).

---

## 🆕 What's New in v2.2 — Autonomous Mode

The scanner no longer needs an operator to decide what to do with a target, and it
no longer stops at "here are some findings".

```bash
python cli.py auto example.com                      # detect, plan, scan
python cli.py auto 1.1.1.1                          # same command, IP pipeline
python cli.py auto analyst@example.com --apply      # writes the remediation bundle
python cli.py auto example.com --deep --apply       # adds port + WAF checks
```

`auto` chains four steps that used to be manual:

1. **Classify** — works out whether the input is a domain, URL, IP (v4/v6), ASN,
   email address, phone number or username, and reports how confident that guess is.
2. **Plan** — selects only the modules that apply. An IP skips WHOIS and the
   domain registry pipeline; an ASN runs BGP only; an email runs mailbox modules
   plus the *domain's* mail-authentication posture. Every step states its reason,
   and skipped steps state why they were skipped.
3. **Execute** — runs the plan, scores it with the severity × confidence engine,
   and resolves canonical module names so exports and the entity graph work for
   non-domain targets too.
4. **Apply** — turns findings into copy-pasteable fixes: BIND zone records,
   nginx/Apache header directives, provider CLI commands for buckets, and the
   exact command that verifies each fix. `--apply` writes them under
   `remediation/<target>/` as `PLAN.md` and `actions.json`, plus only the
   artifact files the generated actions need (`dns-records.txt`,
   `http-headers.conf`, `provider-commands.txt`, `identity-review.md`).

Auto-apply is deliberately scoped: the tool never mutates a system it does not
own. It writes the change set and the verification command; you apply it and
re-run the scan to confirm. The same flow is available in the dashboard
("Auto Investigate") and over the API with `{"mode": "auto"}`.

---

## 🆕 What's New in v2.1 — Trustworthy Intelligence

v2.0 could collect data but could not tell a real finding from a coincidence. v2.1
fixes the attribution and verification problems that made reports misleading, and
adds passive reconnaissance.

**False positives eliminated**

- **Cloud buckets were never attributed.** Bucket names are global, so
  `example-assets` was reported as a *critical exposure of example.com* even
  though it belongs to an unrelated party. Buckets are now classified
  `confirmed` / `probable` / `unverified` using DNS CNAME evidence and content
  references; only `confirmed` buckets score as exposures, while unproven ones
  surface as a single low-confidence note.
- **DNSBL return codes were misread.** URIBL answers `127.0.0.1` to mean *"your
  query is blocked"*, and Spamhaus answers `127.255.255.254` to refuse public
  resolvers — both were counted as listings. Codes are now decoded per provider,
  and every lookup reports `listed`, `clean`, `refused` or `unavailable`.
- **GitHub search results were treated as the target's infrastructure.**
  Searching for `example.com` matches any repo containing "example". Hits are now
  only kept when the domain appears in the repo name, homepage, description or
  topics, and irrelevant hits are counted and discarded.
- **Security headers were reported missing because of letter case.** HTTP/2
  servers send lowercase header names; a plain `dict()` lookup then reported
  every security header as absent. Lookups are case-insensitive now.
- **Subdomain takeover fired on any 404 page**, because fingerprints included the
  bare string `"404"`. Only provider-specific unclaimed-service markers count, and
  verdicts are `CONFIRMED` / `DANGLING` / `AT_RISK` / `NONE`.
- **MX records were mangled.** A null MX (`0 .`, RFC 7505) rendered as `"0 "` with
  an empty host. Records are parsed per type by one shared DNS client.

**New capability**

- `domain_intel.py` — passive recon with **RDAP** (registrar, creation/expiry,
  domain age, status flags) and **crt.sh** certificate-transparency subdomains.
- `dns_client.py` — one shared, pooled resolver: DoH first, OS resolver fallback,
  per-process caching, and a hard distinction between *"record absent"* and
  *"lookup failed"*. A full DNS enumeration dropped from ~308s to ~20s.
- `findings.py` — a unified finding model carrying `severity`, `confidence`,
  `evidence` and `source`. Risk is now `severity × confidence` with a per-category
  cap, so unverified claims cannot dominate a report.
- Certificate-transparency subdomains now seed the subdomain-takeover scan.
- CAA records and RFC 7208 SPF lookup counting in the DNS security analyzer.

**Operational fixes**

- The module cache is keyed by a fingerprint of the module sources, so editing a
  module invalidates its cached output instead of replaying stale answers for 24h.
  Cache files are JSON, not pickle, and never store failed lookups.
- `python cli.py scan <target> --no-cache` forces fresh collection.
- Console and exports show confidence and evidence alongside every finding.

---

## 🆕 What's New in v2.0

- **4 New OSINT Modules (Zero API Keys Required):**
  - `github_osint.py`: GitHub org/repo recon, secret keyword indicators, and live `/.git/HEAD` exposure checks
  - `cloud_bucket_enum.py`: Concurrent AWS S3, Azure Blob, and GCP Storage bucket discovery
  - `js_endpoint_scanner.py`: Client-side JS bundle crawling for hidden API routes and hardcoded tokens
  - `bgp_asn_intel.py`: Team Cymru DNS + RDAP BGP prefix and ASN mapping
- **CLI Runner (`cli.py`):** Headless scanning, single-module execution, SQLite history, and multi-format exports
- **Flask Web Dashboard (`web_app.py`):** Browser-based scan launcher, live job polling, and interactive SVG entity graph
- **Multi-Format Exports (`functions/export_manager.py`):** JSON, Markdown, CSV, **SARIF v2.1.0**, and standalone interactive Entity Graph HTML
- **Unified Risk Engine (`functions/calculate_risk.py`):** Consolidated 0–100 scoring with per-category breakdown and `pytest` coverage (`tests/test_v2_suite.py`)

---

## 📖 Overview

IntelCore is designed for security researchers and investigators who need to go beyond simple lookups. It automates the correlation of data across multiple intelligence sources while performing active discovery — all from a single desktop interface.

### Key Capabilities
- **23 built-in modules** covering DNS, WHOIS, SSL, HTTP, ports, email, phone, social media, and more, plus 8 extra probes and 26 external-tool adapters
- **Multi-threaded execution** with configurable worker pools and per-module timeouts
- **Risk scoring engine** that calculates composite security posture from all collected data
- **PDF/HTML/JSON reporting** with professional formatting
- **SQLite database** for persistent scan history and trend analysis
- **Caching system** to avoid redundant API calls
- **Dark web monitoring** via Ahmia and hidden service scanning
- **Chained scanning** — automated multi-stage security pipelines

---

## 🔎 Investigator Workflow

A scan is evidence; a case is the work done on it. The console is built around
that difference, so a result is something you can triage, annotate and hand over
rather than a wall of panels.

```text
Case queue ──► Triage ──► Notebook ──► Activity ──► Brief
     ▲             │          │           │          │
     └─────────────┴──────────┴───────────┴──────────┘
             state persists per target
```

- **Case queue** — saved targets with a status dot and last risk score.
- **Triage** — the default view, ranked by severity. Each finding carries
  confidence, category, source, evidence and remediation, plus one of four
  dispositions: *open*, *acknowledged*, *follow-up* or *false positive*.
- **Notebook** — case status (`New → In review → Escalated → Closed`),
  timestamped notes and a one-click IOC list.
- **Timeline** — scan evidence and your own actions in one ordered history.
- **Brief** — the generated report plus an analyst appendix with the status,
  triage counts, notes, dispositions and activity log.

Case state is stored per target in the browser (`localStorage`), so triage
survives reloads and the scans stay in SQLite for anyone else to reload. Full
detail, including the storage schema and keyboard shortcuts, is in
[docs/WORKFLOW.md](docs/WORKFLOW.md).

---

## 🖤 Interface

The console is a monochrome, instrument-grade UI: near-black surfaces, hairline
borders, mono micro-labels and one accent that is simply light. Severity is
expressed through lightness instead of hue, so nothing depends on colour
perception. The web dashboard, the standalone landing page, the Tkinter desktop
app and the exported report HTML all draw from one token set, so retheming is a
token edit rather than a rewrite.

The layout is a persistent sidebar rail plus a workspace column: a target query
deck with profile selection and live telemetry, a segmented dossier / graph / JSON
switch, and panel-based results. Every preview below is a real capture of the
running dashboard.

| Triage board with the case notebook | Case activity timeline |
|---|---|
| ![Triage board](screenshots/10-case-triage.png) | ![Case timeline](screenshots/11-case-timeline.png) |
| **Surface inventory** | **Entity graph** |
| ![Surface inventory](screenshots/08-surface.png) | ![Entity graph](screenshots/06-graph.png) |
| **OSINT reconnaissance matrix** | **Command palette** |
| ![OSINT reconnaissance matrix](screenshots/02-module-library.png) | ![Command palette](screenshots/07-palette.png) |
| **Sources & cache** | **Light theme** |
| ![Sources and cache](screenshots/03-sources.png) | ![Light theme](screenshots/05-workbench-light.png) |
| **History & exports** | |
| ![History and exports](screenshots/04-history.png) | |

Regenerate the screenshots against a running dashboard:

```bash
python cli.py web --port 5055
python scripts/capture_screenshots.py --base-url http://127.0.0.1:5055 --browser chrome
python scripts/capture_case_flow.py --base-url http://127.0.0.1:5055   # triage + timeline
```

The token reference, the severity ramp and the retheme procedure are documented in
[docs/THEME.md](docs/THEME.md).

---

## 📊 Sample Analysis

These charts are generated from real JSON reports in `reports/` by
`scripts/make_charts.py` — no mock data.

![Risk posture across sample targets](docs/charts/risk-posture.png)

![Findings by module and severity](docs/charts/findings-by-module.png)

![Collection layers: built-in modules, extra probes, external tools](docs/charts/collection-layers.png)

```bash
python scripts/make_charts.py --reports reports --out docs/charts
```

---

## ✨ Module Reference

### 🎯 Reconnaissance
| Module | Description | API Key |
|--------|-------------|---------|
| Full Domain Scan | Orchestrated scan using all enabled modules | Optional |
| DNS Enumeration | Subdomain bruteforce, zone transfer, record analysis | None |
| WHOIS & IP Intel | Domain registration, IP geolocation, ASN lookup | None |
| SSL/TLS Certs | Certificate chain analysis, CT log scanning | None |
| HTTP & Technology | Header analysis, tech fingerprinting, WAF detection | None |
| Port Scanner | TCP port scanning with service banner grabbing | None |

### 🔍 Intelligence
| Module | Description | API Key |
|--------|-------------|---------|
| Email OSINT | Breach check, Gravatar, platform presence | Optional |
| Phone OSINT | Number validation, carrier lookup, spam check | None |
| Social Media | Username search across 300+ platforms | None |
| Google Dorking | Advanced OSINT dork query generation | None |
| Wayback Machine | Historical snapshot analysis via Archive.org | None |

### ⚡ Advanced
| Module | Description | API Key |
|--------|-------------|---------|
| Threat Intel | DNSBL, OTX, URLhaus, ThreatFox, AbuseIPDB | None |
| Dark Web Scanner | Ahmia search, hidden service monitoring | None |
| Chained Deep Scan | Multi-stage automated security pipeline | None |
| Subdomain Takeover | Dangling CNAME detection across cloud services | None |

### 🛠 Tools
| Module | Description | API Key |
|--------|-------------|---------|
| Metadata Extractor | EXIF, PDF, Office document metadata | None |
| Directory Enum | Web path and directory bruteforce | None |
| Shodan | Internet-wide device intelligence | **Required** |
| VirusTotal | Domain/URL/IP reputation check | **Required** |
| Forensics | Email, secret, API key extraction from web pages | None |
| Credentials | HIBP, DeHashed, paste site analysis | Optional |
| WiFi / Devices | Network device discovery and profiling | None |
| Gov Data | Public records, corporate filings | None |
| Quick Lookup | Ping, DNS resolve, traceroute, reverse DNS | None |

---

## 🏗 Project Structure

```text
IntelCore-OSINT/
├── gui.py                  # Main desktop application (Tkinter)
├── scan_orchestrator.py    # Multi-phase scan orchestration engine
├── enhanced_executor.py    # Parallel execution with timeout/retry
├── config.py               # Centralized configuration (dataclasses)
├── database.py             # SQLite storage and query layer
├── cache_manager.py        # Code-fingerprinted result caching
├── logger.py               # Structured logging
├── api_utils.py            # HTTP session management & validation
├── requirements.txt        # Python dependencies
├── .env.example            # API key template
│
├── functions/              # 23 built-in modules + probe/tool adapters
│   ├── dns_client.py           # Shared resolver: DoH + OS fallback, typed records
│   ├── domain_intel.py         # RDAP registry + crt.sh passive subdomains
│   ├── findings.py             # Unified findings: severity, confidence, evidence
│   ├── dns_enum_advanced.py
│   ├── whois_extended.py
│   ├── certificate_analysis_free.py
│   ├── technology_detection.py
│   ├── network_scanner_free.py
│   ├── cloud_bucket_enum.py    # Bucket discovery with ownership attribution
│   ├── github_osint.py         # Repo/org attribution and .git exposure
│   ├── subdomain_takeover_scanner.py
│   └── ... (30 more modules)
│
├── docs/                   # Architecture, CLI, API, module and theme docs
│   └── charts/             # Generated documentation charts
├── screenshots/            # Console screenshots used by the docs
├── scripts/                # Screenshot and chart generators
├── reports/                # Generated PDF/HTML/JSON reports
├── cache/                  # Cached scan results
└── logs/                   # Application logs
```

---

## 📚 Documentation

| Document | Contents |
|----------|----------|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline, packages, module result contract, report writers |
| [docs/CLI.md](docs/CLI.md) | Every subcommand and flag with examples |
| [docs/API.md](docs/API.md) | Flask JSON API, async job lifecycle, exports |
| [docs/MODULES.md](docs/MODULES.md) | Module catalogue, extra probes, external tools, native fallback |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) | Case lifecycle, triage dispositions, notebook storage, shortcuts |
| [docs/THEME.md](docs/THEME.md) | Black-and-grey design tokens and severity ramp |

---

## ⚙️ Configuration

The platform is configured via `config.py` using Python dataclasses. A `config.json` file is auto-generated on first run. Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `max_threads` | 12 | Maximum concurrent scanning threads |
| `timeout_per_module` | 120s | Per-module execution timeout |
| `port_range` | 1-1000 | Default port scan range |
| `cache_ttl` | 24h | How long cached results remain valid |

API keys can be configured via:
1. The **Settings** panel in the GUI
2. A `.env` file (copy `.env.example`)
3. System environment variables

---

## ⚠️ Legal Disclaimer

> **This tool is intended for authorized security testing and educational purposes only.**  
> Always obtain proper authorization before scanning any target.  
> The developers are not responsible for misuse of this software.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
