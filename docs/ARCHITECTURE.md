# IntelCore OSINT Architecture

This document describes how a scan moves through IntelCore OSINT: how a target is
classified and planned, which execution paths exist, how module output is
normalised into findings and scored, and where reports and remediation artifacts
are written. Every statement below is derived from the current source files named
in each section; the pipeline has three entry points (`cli.py`, `web_app.py` and
the desktop `gui.py`) that share the same orchestrator, risk engine and exporters.

## Pipeline at a glance

```mermaid
flowchart TD
    T["Target string"] --> E{"Entry point"}

    E -->|"scan / API mode=free or full"| V["validate_target()<br/>domain only"]
    E -->|"auto / API mode=auto"| C["classify_target()<br/>domain, URL, IP, ASN,<br/>email, phone, username"]
    E -->|"all / API mode=all"| K["wrapper catalog<br/>builtins + probes + tools"]

    V --> FS["fixed module set<br/>run_free_osint_scan() or run_full_scan()"]
    C --> PL["build_plan()<br/>steps, skipped, capabilities"]
    PL -->|"domain or URL"| FS
    PL -->|"IP, ASN, email,<br/>phone, username"| GP["per-kind ThreadPoolExecutor<br/>_run_module() dispatch"]
    K --> WF["filter: category, kind,<br/>layer, cost, installed"]

    FS --> EX["execute_parallel_modules()<br/>retry + per-module timeout"]
    GP --> EX2["ThreadPoolExecutor(max_workers=4)"]
    WF --> EX3["ThreadPoolExecutor(max_workers)"]

    EX --> MR["completed module payloads"]
    EX2 --> MR
    EX3 --> WR["wrapper records + builtin payloads"]

    MR --> FB["build_findings()"]
    WR --> RB["calculate_risk_score(results)<br/>builtin payloads only"]
    RB --> FB
    FB --> SC["score_findings()<br/>severity x confidence,<br/>per-category cap"]
    SC --> RS["risk_score: score, level,<br/>breakdown, findings"]
    RS --> AC["build_actions()"]
    AC --> AR["write_artifacts()<br/>remediation/&lt;target&gt;/"]

    MR --> EXP["JSON / Markdown / CSV /<br/>SARIF / graph HTML"]
    WR --> EXP
    RS --> EXP
```

Two details in that flow are easy to miss and are covered again below: `scan`
does not plan per target kind (it validates a domain and runs a fixed set), and
the wrapper computes its single risk score from the built-in payloads before it
merges probe findings.

## Stage 1: target classification and validation

There are two separate normalisers, and which one runs depends on the command.

- `scan_orchestrator.ScanOrchestrator.validate_target()` strips `http://` or
  `https://`, drops the path, lowercases the value and delegates to
  `api_utils.ValidationUtils.validate_domain()`. If validation fails the scan
  returns `scan_status: "failed"` with an `error` field; no module runs.
- `auto_mode.classify_target()` classifies free-text targets and returns a
  profile with `raw`, `kind`, `value`, `domain`, `confidence` and `notes`. The
  kinds are `url`, `asn`, `ip`, `email`, `username` (an explicit `@handle` or a
  bare handle), `domain` and `phone`. A URL keeps the scheme and host and
  derives `domain` unless the host is an IP literal. An IP profile records
  `ip_version` and `is_private`; private addresses get a note that public intel
  will return nothing. Unrecognised input is `kind: "unknown"` with confidence
  `low`, and `run_auto()` rejects it without running modules.

`wrapper.run_wrapper()` reuses the same classifier through `wrapper._classify()`,
falling back to `kind: "domain"` if `auto_mode` cannot be imported.

## Stage 2: planning and module selection

Planning differs by entry point.

### `auto`: plan per target kind

`auto_mode.build_plan()` returns `{"kind", "step_count", "steps", "skipped",
"capabilities", "notes"}`. Each step has an `id`, `label`, `reason` and
`requires_key`; each skipped entry has an `id` and a reason. The module sets are:

| Target kind | Planned modules |
|---|---|
| domain, URL | 16: `domain_intel`, `dns_enum`, `dns_security`, `whois_extended`, `certificate`, `http_headers`, `technology`, `ip_intelligence`, `bgp_asn`, `threat_intel`, `subdomain_takeover`, `cloud_buckets`, `js_endpoints`, `github_osint`, `wayback`, `google_dorking` |
| domain, URL with `--deep` | The same 16 plus `port_scan` and `waf_detection` |
| IP | `ip_intel`, `bgp`, `threat_intel`, `ports`, `waf` |
| ASN | `bgp` only |
| email | `email`, `leaks`, `dns_security`, `threat_intel` (the last two target the mailbox's domain) |
| phone | `phone` only |
| username | `username`, `leaks` |

The `capabilities` map reports whether the keyed feeds (`shodan`, `virustotal`,
`breaches`, `urlhaus`, `threatfox`, `abuseipdb`, `github`) have their environment
variables set, so a gap is explained rather than hidden.

For domain and URL targets `auto_mode._run_domain()` intersects the plan with
`_DOMAIN_FREE_KEYS` and calls `run_free_osint_scan(..., selected_modules=...,
use_cache=from_cache)`. The CLI passes `from_cache=False`, so autonomous runs
always collect live evidence. Non-domain plans run through
`auto_mode._run_generic()`, a four-worker pool that dispatches each step through
`cli._run_module()` and translates short ids to canonical result keys with
`_CANONICAL_KEYS` (`ip_intel` → `ip_intelligence`, `bgp` → `bgp_asn`, `ports` →
`port_scan`, `waf` → `waf_detection`, `email` → `email_osint`, `phone` →
`phone_osint`, `username` → `social_media`, `leaks` → `leak_check`).

### `scan`: fixed module sets

`ScanOrchestrator.run_free_osint_scan()` builds its own dictionary of module
callables (the `free_modules` keys listed in [MODULES](MODULES.md)) and optionally
filters it with `selected_modules`. It always uses
`config.scan.max_threads`, `config.scan.timeout_per_module` and one retry.

`ScanOrchestrator.run_full_scan()` runs `_setup_modules()` in phase 1, then
`_setup_phase2_modules()` after phase 1 results are available:

- phase 1 registers the free modules plus the premium modules enabled by
  `ScanConfig` flags (WAF, directory enumeration, forensics, email validation,
  breach checks, CT-log scanning and the passive DNS lookup), and optionally
  Shodan/VirusTotal when `api_keys` is non-empty;
- phase 2 adds the crawler, credential intelligence (fed by emails collected in
  phase 1), government data (fed by IPs collected in phase 1) and the v2 modules
  `github_osint`, `cloud_buckets`, `js_endpoints` and `bgp_asn`; it uses
  `max_workers=min(max_threads, 4)` and `timeout_per_module * 2`;
- phase 3 runs `correlate_all_data(results)` when `enable_correlation` is set.

Shodan and VirusTotal are registered in `_setup_modules()` only when
`api_keys["shodan"]` / `api_keys["virustotal"]` are non-empty. The GUI full-scan
panel passes those values; the CLI and the HTTP API call `run_full_scan()` with
no `api_keys`, so those two modules do not run from those entry points.

### `all`: catalog filtering

`wrapper.build_catalog()` concatenates three lists:

| Layer | Source | Entries |
|---|---|---|
| built-in modules | `wrapper.BUILTIN_MODULES` | 23, each with a canonical result `key` |
| extra probes | `probes_extra.PROBES` | 8 |
| external tools | `external_tools.TOOL_SPECS` | 26 |

`run_wrapper()` filters the catalog in this order: category, external layer
enabled, tool availability (`installed` or `native_fallback`), `include_slow`,
and target-kind applicability (`entry["kinds"]`). A skipped entry keeps its `id`
and a human-readable reason. `profile="quick"` forces `include_slow=False` and
`include_external=False`; `profile="full"` and `profile="deep"` take the same
code path.

## Stage 3: execution

### Parallel executor

`enhanced_executor.execute_parallel_modules()` wraps
`EnhancedExecutor.execute_modules()` and returns `(results, status_report)`.
Each module runs in a thread with `_run_with_timeout()`; it makes up to
`retry_count` attempts and sleeps `2 ** attempt` seconds between failed attempts.
The status vocabulary is `pending`, `running`, `completed`, `failed`, `timeout`,
`skipped`.

`get_results()` returns only modules whose status is `completed`. A failed or
timed-out module therefore appears in `results["execution_report"]` (its
`status_summary` and `modules` list) but contributes no payload to the scan
results dictionary. A callback passed as `module_callback` receives
`{module, status, completed, total, duration, error}` events.

### Cache

`ScanOrchestrator._cached_call()` consults `cache_manager.CacheManager` before a
module call and stores the result after it, unless the run set `_use_cache=False`.
The cache key combines `CACHE_SCHEMA_VERSION`, a fingerprint of the module
sources, the module name, the target and any parameters. Entries are JSON files
in `cache/` (default TTL 24 hours); payloads whose status is `error`, `failed`
or `unavailable` are not cached. `scan --no-cache` clears the cache directory
before the run rather than disabling caching inside the orchestrator.

### Wrapper layers

Each layer has a different runner and record shape:

- **built-ins** go through `cli._run_module()`; the returned dictionary is the
  canonical payload under the entry's `key`.
- **extra probes** are called as `func(target, ctx)` where `ctx` carries
  `domain`, `url`, `kind` and `timeout: 8`. Probes return `status`,
  `confidence`, `warnings`, `data` and optional `findings_seed`.
- **external tools** go through `external_tools.run_tool(tool_id, target,
  timeout=per_probe_timeout)`.

`run_wrapper()` runs the selected entries in a `ThreadPoolExecutor` while
redirecting module stdout, waits up to `global_timeout` (600 s default), and
marks anything still running as `status: "timeout"` with a warning. Probe
`findings_seed` entries are appended to the merged finding list with
`source: "probe:<id>"`. External tools return an empty `findings_seed`, so tool
output is evidence in `sections`/`entities`, never a finding.

### Cancellation

`ScanOrchestrator.cancel_scan()` sets `_cancelled`; `_check_cancelled()` raises
`InterruptedError` between execution phases, which sets
`scan_status: "cancelled"`. Module threads are not forcibly stopped. For wrapper
and auto jobs started over HTTP there is no orchestrator handle, so the API
cancel endpoint only flips the in-memory job record (see [API](API.md)).

## Module result contract

Wrapper records are assembled in `wrapper._run_builtin`, `_run_probe`,
`_run_external` and `task()`.

| Field | Built-in module | Extra probe | External tool |
|---|---|---|---|
| `layer` | `builtin` | `probe` | `tool` |
| `status` | payload status normalised: `ok`/`success`/`completed` become `ok`; others pass through | `ok`, `empty`, `error`, `unavailable` | `ok`, `unavailable`, `error`, `timeout`, `blocked` |
| `mode` | `native` | not set (report rendering shows `-`) | `binary`, `native` or `None` |
| `duration` | seconds, rounded to 2 decimals | seconds, rounded to 2 decimals | seconds from the tool envelope |
| `confidence` | payload `confidence` or `medium` | payload `confidence` or `medium` | `high` for parsed binary output, `medium` for a successful native run, otherwise `low` |
| `warnings` | payload `warnings` or `[]` | probe `warnings` or `[]` | tool `warnings` |
| `error` | exception text or `None` | exception text or `None` | tool `error` |
| extra | `id`, `label`, `category`, `layer`, `method` | same plus `data`, `findings_seed` | same plus `data`, `command`, `exit_code`, `raw_excerpt` |

The wrapper `summary` counts `ok`, `empty`, `error`, `timeout` and `unavailable`
from these records, alongside `probes_selected`, `probes_run`, the external
mode split and the risk score.

## Stage 4: findings and scoring

`functions/calculate_risk.calculate_risk_score()` is the single scoring entry
point used by the orchestrator, auto mode and the API. It:

1. calls `findings.build_findings(data)`, which normalises each module's own
   payload shape into finding dictionaries with `category`, `severity`,
   `confidence`, `title`, `detail`, `evidence` and `source`;
2. calls `findings.score_findings(findings)` to produce `score` and `breakdown`;
3. sorts findings by severity and title, builds up to 15 `factors` strings, and
   returns `findings`, `verified_findings` (confidence `high`) and
   `unverified_findings`.

Scoring weights are defined by severity, and each finding's contribution is then
scaled by confidence:

| Severity | Weight |
|---|---|
| `CRITICAL` | 25 |
| `HIGH` | 15 |
| `MEDIUM` | 8 |
| `LOW` | 3 |
| `INFO` | 0 |

| Confidence | Multiplier |
|---|---|
| `high` | 1.0 |
| `medium` | 0.6 |
| `low` | 0.25 |

Each finding contributes `weight × multiplier`. Contributions are summed per
category and each category is capped at `CATEGORY_CAP = 35`. The final score is
`round(min(sum(breakdown), 100))`. A score of 70 or more is `CRITICAL`, 50 or more
`HIGH`, 30 or more `MEDIUM`, otherwise `LOW`
(`findings.level_for_score`).

The normaliser applies attribution guards: only `confirmed` buckets
are scored as exposures; `probable` buckets become one aggregated `MEDIUM`/`low`
lead; header gaps are aggregated and capped at `MEDIUM`; a mailbox target's
provider DNS posture is re-categorised as `provider_posture` and downgraded to
`LOW`.

The wrapper computes its risk before merging probe findings:
`run_wrapper()` calls `calculate_risk_score(results)` where `results` contains
only built-in payloads, then concatenates `risk["findings"]` with the probe
seeds. Probe findings are therefore reported in `report["findings"]`, but they do
not change `report["summary"]["risk_score"]` or the per-category breakdown.

## Stage 5: remediation bundle

`auto_mode.build_actions(profile, findings, results)` maps findings to actions
with `id`, `severity`, `title`, `why`, `fix`, `verify` and `artifact`. Domain
actions cover SPF, DMARC, CAA, MTA-STS, DKIM, security headers, AXFR, exposed
`.git`, confirmed buckets and dangling CNAMEs; identity targets (email, phone,
username) get a separate action set in `_identity_actions()`.

`auto_mode.write_artifacts()` writes to `remediation/<sanitised target>/`, where
the target is reduced to `[A-Za-z0-9._-]` and truncated to 80 characters:

| File | Written when | Contents |
|---|---|---|
| one file per `artifact` value | At least one action uses that artifact | Header comment, then per action: severity/title, `# why:`, the fix text, `# verify:` |
| `PLAN.md` | Always when `--apply` is used | Ordered checklist with `Why`, the fix in a fenced block and `Verify` |
| `actions.json` | Always when `--apply` is used | `{"target": <profile>, "actions": [...]}` |

Artifact names produced by the current action set are `dns-records.txt`,
`http-headers.conf`, `provider-commands.txt`, `review.md` and
`identity-review.md`. `write_artifacts()` never mutates the target; it only
writes the change set and the verification command. `run_auto()` returns the
written paths in `artifacts` and a `next_step` string.

## Report writing

All exporters live in `functions/export_manager.py` and accept
`(scan_data, output_path)`.

| Format | Function | Content |
|---|---|---|
| JSON | `export_json` | The scan dictionary unchanged, serialised with `default=str` |
| Markdown | `export_markdown` | Header bullets (target, generated time, scan type, risk, module counts, entity-graph node/edge counts), a `Category/Severity/Confidence/Finding/Detail` table, and optional `Autonomous Plan` and `Remediation` sections when `auto_plan`/`actions` are present |
| CSV | `export_csv` | UTF-8 with BOM, columns `target, category, severity, confidence, finding, detail` |
| SARIF | `export_sarif` | SARIF v2.1.0, one run, driver `IntelCore-OSINT` version `2.3.0`; `ruleId` is `INTELCORE-<CATEGORY>-<n>`; `CRITICAL`/`HIGH` map to `error`, `MEDIUM` to `warning`, `LOW`/`INFO` to `note`; severity and confidence are repeated in `properties` |
| Graph HTML | `export_graph_html` | A standalone HTML page with the graph JSON embedded, a radial layout computed in the page, typed node ids and hardcoded greyscale colours |

Finding rows come from `scan_data["findings"]` (or
`scan_data["risk_score"]["findings"]`). If neither exists, the exporter falls
back to scraping legacy module payloads (risk factors, correlations, buckets,
JS secrets, `.git` paths, DNS issues, missing headers, takeover verdicts).

`build_entity_graph()` creates nodes for the root (`domain:`, `ip:` or `asn:`),
IPs, ASNs, subdomains, buckets (with attribution), GitHub repositories, JS
endpoints and breached emails. Edge relations include `resolves_to`,
`announced_by`, `has_subdomain`, `cloud_asset`, `possible_cloud_asset`,
`unrelated_bucket_name_match`, `mentioned_in`, `exposes_api` and
`associated_email`.

### Where files land

| Producer | Path pattern |
|---|---|
| `cli.py scan` / `auto` exports | `<--output>/<target>_report.json`, `_report.md`, `_findings.csv`, `_report.sarif`, `_graph.html` |
| `cli.py all` | `<--output>/<safe target>_wrapper.json` and `_wrapper.md` |
| wrapper Markdown | Tool inventory, findings, per-category probe tables, entities, skipped probes and warnings |
| orchestrator full scan | `reports/<domain>_<timestamp>_dump.json`, `reports/<domain>_<timestamp>_report.html`, plus a PDF when `generate_premium_report` is importable |
| HTTP exports | `reports/web_exports/<target>_<job_id>.<fmt>` and `..._graph.html` |
| HTTP Markdown preview | `reports/web_exports/<target>_<job_id>_preview.md` or `..._inline_preview.md` |

The CLI `_export_results()` uses the normalised `results["target"]` and replaces
`:` with `_`; the wrapper sanitises every character outside `[A-Za-z0-9._-]` and
truncates to 80. Orchestrator dumps always use `config.report.report_dir`
(`reports`), independently of the CLI `--output` flag.

## Package and file responsibilities

| Path | Responsibility |
|---|---|
| `cli.py` | `argparse` surface, `MODULE_NAMES` registry, single-module dispatch (`_run_module`), export helper, exit codes |
| `web_app.py` | Flask app, in-memory `_JOBS`/`_ORCHESTRATORS`, asynchronous scan worker, JSON API, export download |
| `scan_orchestrator.py` | `ScanOrchestrator`, target validation, free/full module sets, phase sequencing, risk call, DB persistence |
| `wrapper.py` | Three-layer catalog, filtering, execution, report assembly, wrapper Markdown/JSON writer |
| `enhanced_executor.py` | Thread-pool execution with per-module timeout, retry and status reporting |
| `cache_manager.py` | Code-fingerprinted JSON cache with TTL and failure exclusion |
| `database.py` | SQLite schema and persistence for scans and module results; history queries |
| `config.py` | Dataclass configuration loaded from `.env`/`config.json` |
| `api_utils.py` | Domain validation and shared HTTP session |
| `logger.py` | Logging setup |
| `gui.py` | Tkinter desktop client; has its own monochrome palette and calls the same orchestrator |
| `functions/auto_mode.py` | Classification, planning, generic execution, action generation, artifact writing |
| `functions/findings.py` | Finding normalisation, severity/confidence weights, category cap, level thresholds |
| `functions/calculate_risk.py` | Public scoring wrapper that returns score, level, factors, breakdown and findings |
| `functions/dns_client.py` | Shared pooled resolver with DoH-first lookup, OS fallback and tri-state absence |
| `functions/probes_extra.py` | Eight keyless probes and their `PROBES` registry |
| `functions/external_tools.py` | 26 tool specs, binary detection/identity checks, parsers, native fallbacks, `run_tool` |
| `functions/export_manager.py` | JSON/Markdown/CSV/SARIF/HTML writers and the entity graph builder |
| `functions/*.py` | Individual scanners addressed by the CLI and orchestrator registries |
| `static/css/console.css`, `static/js/console.js` | Web console theme and client (polling, exports, theme toggle) |
| `templates/dashboard.html` | Dashboard shell |
| `tests/` | Behavioural coverage for auto mode, wrapper, probes, external tools and v2 scoring/exports |

## Persistence and history

`database.DatabaseManager.save_scan()` stores a scan row keyed by the unique
`target` and replaces any previous scan for that target, deleting its child rows
first. `get_recent_scans()` returns the `scans` table without module payloads;
`get_scan_by_id()` additionally loads `scan_results` into `scan["modules"]`.
`/api/history` uses the former, `/api/history/<id>` the latter. Because of the
unique target constraint, history contains the latest scan per target rather
than every run.

## Client-side case model

The scan pipeline is server-side; the analyst layer is deliberately not. `console.js`
keeps a case file per target in `localStorage` under `intelcore_cases_v1`:

```text
{ "<target>": {
    status: "new" | "review" | "escalated" | "closed",
    notes: [{ id, ts, text }],
    dispositions: { "<category>|<title>": "open" | "ack" | "follow" | "fp" },
    audit: [{ ts, kind, text }],       // status changes, triage decisions
    updatedAt: 0
} }
```

`caseFor(target)` reads it, `mutateCase(target, fn)` writes it and appends audit
entries, and the renderers (`renderTriageSubTab`, `renderTimelineSubTab`,
`renderNotebook`) read from it. Nothing is posted to Flask, so the API stays
stateless and a case file can never corrupt scan data. `openReportPreview()` appends
the analyst appendix (`analystBriefMarkdown`) to the server-generated markdown
before the brief is shown or copied.
