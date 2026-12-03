# IntelCore OSINT CLI Reference

`cli.py` is the headless entry point for IntelCore OSINT. It exposes six
subcommands — `scan`, `module`, `history`, `auto`, `all` and `web` — and shares the
orchestrator, export manager and database with the web dashboard and desktop GUI.
This page documents every flag defined by `build_parser()`, the files each command
writes, and the exit codes the code returns.

## Invocation

```bash
python cli.py <command> [arguments]
```

The parser's program name is `intelcore`, every subcommand is required, and
`--help` is available at the top level and on each subcommand. The process ends
through `os._exit(exit_code)` after flushing stdout, stderr and logging, so COM
teardown noise from pywin32 cannot look like a crash.

## Exit codes

| Code | Where it comes from |
|---|---|
| `0` | `scan` completed; `module` returned; `history` printed (including "No scan history found."); `all` returned after saving its report; `web` returned when the server stops |
| `1` | `scan` finished with any `scan_status` other than `completed`; `auto` finished with any status other than `completed`; an uncaught Python exception |
| `2` | `auto` rejected the target (`scan_status: "rejected"`); argparse usage errors, including an unknown `module` name or an invalid `--mode`/`--profile` choice |

`all` always returns `0` once the wrapper completes, even when individual probes
error or time out; read `summary.error` / `summary.timeout` from the report.

## `scan`

Runs a domain scan through `ScanOrchestrator`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `target` | positional string | required | Domain to scan; the orchestrator strips scheme and path and validates it |
| `--mode` | `free` \| `full` | `free` | `free` calls `run_free_osint_scan()`; `full` calls `run_full_scan()` |
| `--format` | comma-separated string | `json,md` | Any of `json`, `md`, `csv`, `sarif`, `graph`; unknown values are skipped with a warning |
| `--output` | string | `reports` | Directory for the exported files |
| `--no-cache` | flag | off | Clears the module cache before running, forcing fresh collection |

Behaviour notes:

- `--no-cache` empties the cache directory for every target, not only the current
  one, then runs with the orchestrator's normal caching enabled.
- `--mode full` does not accept API keys. Shodan and VirusTotal are registered by
  the orchestrator only when `api_keys` is passed, so a CLI full scan runs the
  modules that need no keys. The GUI's full-scan panel is the entry point that
  supplies Shodan/VirusTotal keys.
- `--output` affects only the five exports below. The full scan's own JSON dump,
  HTML report and optional PDF are written to `config.report.report_dir`
  (`reports`) regardless.

Output paths (`<target>` is `results["target"]` with `:` replaced by `_`):

| Format | Path |
|---|---|
| json | `<output>/<target>_report.json` |
| md | `<output>/<target>_report.md` |
| csv | `<output>/<target>_findings.csv` |
| sarif | `<output>/<target>_report.sarif` |
| graph | `<output>/<target>_graph.html` |

Examples:

```bash
python cli.py scan example.com
```

```bash
python cli.py scan example.com --mode full --format json,md,csv,sarif,graph
```

```bash
python cli.py scan example.com --format sarif --output reports/ci
```

```bash
python cli.py scan example.com --no-cache
```

## `module`

Runs exactly one module synchronously and prints its raw dictionary as indented
JSON.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `name` | positional choice | required | One of the 23 keys in `MODULE_NAMES` |
| `target` | positional string | required | Domain, address, handle or email, depending on the module |

Available names:

```text
github        cloud         js            bgp           dns_security
takeover      threat_intel  dns_enum      whois         certificate
http_headers  technology    ip_intel      wayback       dorking
email         phone         username      leaks         waf
ports         metadata      domain_intel
```

The `name` → result-key mapping used when the module is wrapped is defined in
`web_app.key_map`; for example `bgp` produces `bgp_asn`, `whois` produces
`whois_extended` and `ip_intel` produces `ip_intelligence`.

Behaviour notes:

- `ports` scans the fixed list `21,22,25,53,80,110,143,443,445,993,995,1433,3306,3389,5432,6379,8080,8443`
  with a 2-second timeout.
- `waf` is wrapped as `{"status": "completed", "target": ..., "waf_results": detect_waf(target, [])}`.
- `technology` prefixes the target with `https://` when no scheme is supplied.
- No report file is written; the payload goes to stdout. Module logging can still
  append to `logs/osint_scan.log` through the shared logger. Use `scan` or `all`
  for persisted reports.

Examples:

```bash
python cli.py module dns_security example.com
```

```bash
python cli.py module bgp 1.1.1.1
```

```bash
python cli.py module email analyst@example.com
```

```bash
python cli.py module ports 192.0.2.10
```

## `history`

Prints the most recent rows from the SQLite `scans` table.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--limit` | integer | `20` | Maximum rows passed to `get_recent_scans(limit=...)` |

Each row is printed as one line:

```text
#12 | example.com | 35/100 (MEDIUM) | 2026-12-03T10:42:07
```

`scans.target` is `UNIQUE` and `save_scan()` uses `INSERT OR REPLACE`, so the
history lists the latest scan per target rather than every run. When the table is
empty the command prints `No scan history found.` and still returns `0`.

Examples:

```bash
python cli.py history
```

```bash
python cli.py history --limit 5
```

## `auto`

Classifies the target, plans the applicable modules, executes the plan, scores
the findings and optionally writes a remediation bundle.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `target` | positional string | required | Domain, URL, IP, ASN, email, phone number or username |
| `--apply` | flag | off | Writes the remediation bundle to `remediation/<target>/` |
| `--deep` | flag | off | Adds `port_scan` and `waf_detection` to a domain/URL plan |
| `--verbose` | flag | off | Appends the planned and skipped steps with their reasons |
| `--json` | flag | off | Prints a structured JSON result instead of the human summary |
| `--format` | comma-separated string | `json,md` | Export formats for the underlying scan plus auto plan/actions |
| `--output` | string | `reports` | Directory for the exported files |

Auto mode always calls `run_auto(..., from_cache=False)`, so it collects live
evidence instead of replaying cached module output.

`--apply` writes `remediation/<sanitised target>/`. `PLAN.md` and `actions.json`
are always produced; the other files depend on the actions that were generated
(`dns-records.txt`, `http-headers.conf`, `provider-commands.txt`, `review.md`,
`identity-review.md`). A run that produces no actions writes only `PLAN.md` and
`actions.json`.

Rejected targets are reported and return `2`:

```text
[AUTO] cannot investigate 'not a target': could not classify the target; provide a domain, IP, ASN, email, phone or handle
```

Examples:

```bash
python cli.py auto example.com
```

```bash
python cli.py auto example.com --deep --apply
```

```bash
python cli.py auto analyst@example.com --apply
```

```bash
python cli.py auto 1.1.1.1 --json
```

## `all`

Runs the wrapper: every built-in module that applies, the eight extra probes and
all external tool methods, in one pass.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `target` | positional string | required | Domain, URL, IP, ASN, email, phone number or username |
| `--profile` | `quick` \| `full` \| `deep` | `full` | `quick` excludes slow probes and the external layer; `full` is the default |
| `--categories` | comma-separated string | none (all) | Subset of `recon,dns,web,tls,mail,cloud,intel,identity,external` |
| `--no-external` | flag | off | Skips the external tool layer |
| `--workers` | integer | `8` | Thread-pool concurrency |
| `--json` | flag | off | Prints the full report JSON instead of the summary |
| `--verbose` | flag | off | Keeps module logging and progress output |
| `--output` | string | `reports` | Directory for the wrapper report |

Behaviour notes:

- `--profile quick` sets `include_slow=False` and `include_external=False`.
  `--profile full` and `--profile deep` execute the same code path in
  `run_wrapper()`; `deep` is accepted for interface compatibility but adds no
  behaviour of its own.
- The external layer is included by default; each tool runs as a binary when
  installed and identified, otherwise through its native fallback. Tools with
  neither are skipped with a reason recorded in `skipped`.
- Output is written before `--json` prints it, so both modes persist the report:

| File | Content |
|---|---|
| `<output>/<safe target>_wrapper.json` | Full report structure |
| `<output>/<safe target>_wrapper.md` | Tool inventory, findings, per-category probe results, entities, skipped probes, warnings |

`<safe target>` keeps only `[A-Za-z0-9._-]` and is truncated to 80 characters.

Examples:

```bash
python cli.py all example.com
```

```bash
python cli.py all google.com --profile quick
```

```bash
python cli.py all example.com --categories dns,web,tls --workers 12
```

```bash
python cli.py all 1.1.1.1 --json --no-external
```

## `web`

Starts the Flask dashboard and JSON API from `web_app.py`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--host` | string | `127.0.0.1` | Bind host |
| `--port` | integer | `5000` | Bind port |

The server runs with `debug=False` and blocks until stopped; the command returns
`0` when `app.run()` returns. No authentication layer is implemented in
`web_app.py`, and the default bind address is loopback.

Examples:

```bash
python cli.py web
```

```bash
python cli.py web --host 0.0.0.0 --port 8080
```

## Output-path summary

| Command | Files |
|---|---|
| `scan` | Exports under `--output`; full scans additionally write `reports/<domain>_<timestamp>_dump.json` and `reports/<domain>_<timestamp>_report.html` (and a PDF when available) |
| `module` | None (stdout only; the shared logger may append to `logs/osint_scan.log`) |
| `history` | None (stdout only) |
| `auto` | Exports under `--output`; with `--apply`, the bundle under `remediation/<target>/` |
| `all` | `<output>/<safe target>_wrapper.json` and `_wrapper.md` |
| `web` | Browser exports are written on demand to `reports/web_exports/` |
