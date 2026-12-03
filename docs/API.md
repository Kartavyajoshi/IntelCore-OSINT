# IntelCore OSINT HTTP API

`web_app.py` exposes a Flask application that serves the dashboard at `/` and a
JSON API under `/api/`. This page documents every route, the JSON fields each
handler reads, representative responses, and the error cases defined in the
handlers. All scans started through `/api/scan` are asynchronous: the POST
returns a job id immediately and the caller polls the status route, cancels with
the cancel route, and downloads a finished report through the export routes.

## Conventions

- Base URL is whatever `python cli.py web --host/--port` binds; defaults are
  `http://127.0.0.1:5000`.
- Responses are JSON except `/` (HTML), the export download (a file), and Flask's
  own errors for unmatched routes.
- Request bodies are read with `request.get_json(silent=True) or {}`. A missing
  or malformed JSON body is therefore treated as `{}` and usually produces the
  handler's `400`.
- No authentication or authorisation is implemented in `web_app.py`.
- Job state (`_JOBS`, `_ORCHESTRATORS`) is in-process only. A restart loses job
  ids and their results, while `/api/module` and completed orchestrator scans
  persist to SQLite and remain visible through `/api/history`.

## Route summary

| Method | Path | Purpose | Success |
|---|---|---|---|
| `GET` | `/` | Dashboard HTML | `200` |
| `GET` | `/api/health` | Liveness and reported service version | `200` |
| `GET` | `/api/sources` | Import-check the backend modules and report keyed-feed configuration | `200` |
| `GET` | `/api/history` | 30 most recent scans | `200` |
| `GET` | `/api/history/<int:scan_id>` | One stored scan plus its module results and graph | `200` |
| `POST` | `/api/cache/clear` | Delete cache files | `200` |
| `POST` | `/api/module` | Run one module synchronously | `200` |
| `POST` | `/api/scan` | Start an asynchronous scan job | `202` |
| `GET` | `/api/scan/<job_id>` | Poll a job | `200` |
| `POST` | `/api/scan/<job_id>/cancel` | Request cancellation | `200` |
| `GET` | `/api/export/<job_id>/<fmt>` | Download a finished report | `200` file |
| `GET` | `/api/export/<job_id>/preview` | Render a finished job's Markdown | `200` |
| `POST` | `/api/report/preview` | Render Markdown from an arbitrary results payload | `200` |

## `GET /api/health`

Reads nothing. Returns the hardcoded service identity:

```json
{
  "status": "ok",
  "service": "IntelCore-OSINT",
  "version": "2.3.0"
}
```

The version string is defined in `web_app.py`; it is not derived from the README
or a package version. There are no error cases.

## `GET /api/sources`

Imports each backend module named in the handler and reports whether the import
succeeds, then reports each keyed feed's environment-variable presence.

No parameters.

```json
{
  "sources": [
    {"id": "bgp", "name": "BGP & ASN Intelligence", "status": "ONLINE", "error": null},
    {"id": "full_scan", "name": "Full Scan Orchestrator", "status": "ONLINE", "error": null}
  ],
  "feeds": [
    {"id": "GITHUB_TOKEN", "name": "GitHub API (elevated rate limit)", "status": "NO KEY"},
    {"id": "ABUSECH_AUTH_KEY", "name": "URLhaus / ThreatFox", "status": "NO KEY"},
    {"id": "ABUSEIPDB_API_KEY", "name": "AbuseIPDB", "status": "NO KEY"},
    {"id": "SHODAN_API_KEY", "name": "Shodan", "status": "NO KEY"},
    {"id": "VT_API_KEY", "name": "VirusTotal", "status": "NO KEY"}
  ]
}
```

`status` for a source is `ONLINE` or `DEGRADED` (with the import exception in
`error`); for a feed it is `CONFIGURED` or `NO KEY`. The ten source ids are
`bgp`, `cloud`, `github`, `js`, `domain_intel`, `dns`, `dns_security`,
`takeover`, `threat_intel` and `full_scan`.

## `GET /api/history`

Returns `get_recent_scans(limit=30)` from SQLite. The limit is fixed at 30 in the
handler.

No parameters.

```json
{
  "scans": [
    {
      "id": 12,
      "target": "example.com",
      "timestamp": "2026-12-03T10:42:07.123456",
      "status": "completed",
      "risk_score": 35,
      "risk_level": "MEDIUM",
      "modules_completed": 15,
      "modules_total": 15,
      "duration": null,
      "report_file": null,
      "dump_file": null
    }
  ]
}
```

Rows come from the `scans` table only; module payloads are not included. Because
`target` is `UNIQUE` and saves replace the previous row, the list contains the
latest scan per target. A database failure inside `get_recent_scans()` is caught
and yields an empty list rather than an error response.

## `GET /api/history/<int:scan_id>`

Loads one scan, merges its module payloads into a result-shaped dictionary,
computes a risk score if the stored payload has none, and builds the entity
graph.

Path parameter: `scan_id` (integer).

```json
{
  "scan": {
    "id": 12,
    "target": "example.com",
    "timestamp": "2026-12-03T10:42:07.123456",
    "status": "completed",
    "risk_score": 35,
    "risk_level": "MEDIUM",
    "modules_completed": 15,
    "modules_total": 15,
    "duration": null,
    "report_file": null,
    "dump_file": null,
    "modules": {
      "dns_enum": {"status": "completed", "target": "example.com"}
    }
  },
  "results": {
    "target": "example.com",
    "timestamp": "2026-12-03T10:42:07.123456",
    "scan_status": "completed",
    "modules_completed": 15,
    "modules_total": 15,
    "dns_enum": {"status": "completed", "target": "example.com"},
    "risk_score": {"score": 35, "level": "MEDIUM", "breakdown": {"http_headers": 8}}
  },
  "graph": {
    "nodes": [{"id": "domain:example.com", "label": "example.com", "group": "domain", "risk": "MEDIUM"}],
    "edges": []
  }
}
```

If `build_entity_graph()` finds no relationships the graph has only the root node.
Errors:

| Status | Body | Cause |
|---|---|---|
| `404` | `{"error": "Scan not found"}` | No `scans` row with that id |

## `POST /api/cache/clear`

Deletes every regular file directly inside the cache directory
(`get_cache_manager().cache_dir`). Subdirectories are not traversed; individual
unlink failures are ignored.

Request body: ignored.

```json
{"status": "ok", "cleared": 12}
```

`cleared` is the number of files successfully removed. There are no error cases;
a missing cache directory yields `{"status": "ok", "cleared": 0}`.

## `POST /api/module`

Runs one module synchronously through `cli._run_module()`, wraps the payload in an
orchestrator-shaped result, saves it to SQLite, builds a graph and returns a job
id. Unlike `/api/scan`, the response is immediate and status is already
`completed`.

Request body:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `module` | string | yes | A key from `cli.MODULE_NAMES` |
| `target` | string | yes | Target passed to the module |

```json
{"module": "bgp", "target": "example.com"}
```

Response (`200`):

```json
{
  "job_id": "c4f1e0a9b273",
  "status": "completed",
  "results": {
    "target": "example.com",
    "scan_type": "module:bgp",
    "scan_status": "completed",
    "modules_completed": 1,
    "modules_total": 1,
    "bgp_asn": {
      "status": "completed",
      "target": "example.com",
      "unique_asns": ["AS15133"],
      "mappings": [
        {"ip": "93.184.216.34", "asn": "AS15133", "as_name": "EDGECAST, US"}
      ]
    },
    "timestamp": "2026-12-03T10:42:07.123456",
    "risk_score": {
      "score": 0,
      "level": "LOW",
      "breakdown": {},
      "factors": ["[OK] No significant risk factors detected"]
    }
  },
  "graph": {
    "nodes": [
      {"id": "domain:example.com", "label": "example.com", "group": "domain", "risk": "LOW"},
      {"id": "ip:93.184.216.34", "label": "93.184.216.34", "group": "ip", "risk": "INFO"},
      {"id": "asn:AS15133", "label": "AS15133 (EDGECAST, US)", "group": "asn", "risk": "INFO"}
    ],
    "edges": [
      {"source": "domain:example.com", "target": "ip:93.184.216.34", "relation": "resolves_to"},
      {"source": "ip:93.184.216.34", "target": "asn:AS15133", "relation": "announced_by"}
    ]
  }
}
```

The wrapped result key for the module is taken from the handler's `key_map`
(`bgp` → `bgp_asn`, `whois` → `whois_extended`, `ip_intel` → `ip_intelligence`,
`domain_intel` → `domain_intel`, and so on), falling back to the module name.
`results["risk_score"]` is the module's own numeric `risk_score` when it provides
one, otherwise `calculate_risk_score(wrapped)`.

Errors:

| Status | Body | Cause |
|---|---|---|
| `400` | `{"error": "Both 'module' and 'target' are required"}` | Either field missing or empty after `.strip()` |
| `400` | `{"error": "Unknown module '<name>'. Available: ..."}` | `_run_module()` raised `ValueError` |
| `500` | `{"error": "<exception text>"}` | Any other exception |

## `POST /api/scan`

Starts an asynchronous scan in a daemon thread and returns `202`.

Request body:

| Field | Type | Required | Default | Meaning |
|---|---|---|---|---|
| `target` | string | yes | — | Domain or other target string |
| `mode` | string | no | `free` | One of `free`, `full`, `auto`, `all` |
| `modules` | array of strings | no | — | For `free`, restricts the module set; values are the orchestrator's result keys (`dns_enum`, `whois_extended`, `ip_intelligence`, `port_scan`, `waf_detection`, ...), not the CLI module names |

```json
{"target": "example.com", "mode": "free", "modules": ["dns_enum", "waf_detection"]}
```

Response (`202`):

```json
{
  "job_id": "3f9c2a71b4de",
  "status": "running",
  "target": "example.com",
  "mode": "free",
  "total_modules": 2
}
```

`job_id` is `uuid4().hex[:12]`. The initial `total_modules` is an estimate:
`len(modules)` when a list is supplied, otherwise `15` for `free`, `20` for
`full`, `16` for `auto` and `48` for `all`. It is replaced with the real count as
events arrive.

Mode semantics:

| Mode | Execution |
|---|---|
| `free` | `run_free_osint_scan(target, module_callback=..., selected_modules=modules)` |
| `full` | `run_full_scan(target, module_callback=...)`; no API keys are passed and `modules` is ignored |
| `auto` | `run_auto(target, apply=False, from_cache=False)`; results gain `auto_profile`, `auto_plan` and `actions` |
| `all` | `run_wrapper(target, profile="full", include_external=True)`; results gain `wrapper` with `summary`, `sections`, `entities`, `skipped`, `tool_inventory` and `warnings` |

The job record is created before the thread starts with `status: "running"`,
`progress: 3`, `completed_modules: 0`, the estimated `total_modules`,
`current_module: "initializing"`, empty `modules` and empty `events`.

For `free` jobs, module keys that match nothing are ignored. If none of the
requested keys match, `run_free_osint_scan()` keeps its full default module set,
so an all-unknown `modules` list does not produce an empty scan.

Errors:

| Status | Body | Cause |
|---|---|---|
| `400` | `{"error": "Target domain is required"}` | `target` missing or empty |
| `400` | `{"error": "Mode must be 'free', 'full', 'auto' or 'all'"}` | Unrecognised `mode` |

## `GET /api/scan/<job_id>`

Returns the live job dictionary. Polling this route is the only progress
mechanism; there is no websocket or server-sent-event endpoint.

Path parameter: `job_id` (12-character hex string).

While running:

```json
{
  "job_id": "3f9c2a71b4de",
  "target": "example.com",
  "mode": "free",
  "status": "running",
  "progress": 47,
  "completed_modules": 7,
  "total_modules": 15,
  "current_module": "threat_intel",
  "modules": {
    "dns_enum": {"status": "completed", "duration": 3.81, "error": null},
    "threat_intel": {"status": "running", "duration": null, "error": null}
  },
  "events": [
    {
      "ts": "10:42:07",
      "module": "dns_enum",
      "status": "completed",
      "message": "[10:42:07] ✓ dns_enum: completed (3.81s)"
    }
  ]
}
```

After completion the same object has `status` equal to the results'
`scan_status` (normally `completed`), `progress: 100`, plus `results` and `graph`:

```json
{
  "job_id": "3f9c2a71b4de",
  "target": "example.com",
  "mode": "free",
  "status": "completed",
  "progress": 100,
  "completed_modules": 15,
  "total_modules": 15,
  "current_module": "threat_intel",
  "modules": {
    "dns_enum": {"status": "completed", "duration": 3.81, "error": null}
  },
  "events": [],
  "results": {
    "target": "example.com",
    "scan_status": "completed",
    "modules_completed": 15,
    "modules_total": 15,
    "risk_score": {"score": 35, "level": "MEDIUM"},
    "findings": []
  },
  "graph": {
    "nodes": [{"id": "domain:example.com", "label": "example.com", "group": "domain", "risk": "MEDIUM"}],
    "edges": []
  }
}
```

Terminal states observed by clients are `completed`, `failed` and `cancelled`.
On an exception the handler sets `status: "failed"`, `progress: 100` and an
`error` string. Errors:

| Status | Body | Cause |
|---|---|---|
| `404` | `{"error": "Job not found"}` | Unknown or expired `job_id` |

## `POST /api/scan/<job_id>/cancel`

Requests cancellation and marks the job record cancelled.

Path parameter: `job_id`.

No request body.

```json
{"status": "cancelled", "job_id": "3f9c2a71b4de"}
```

Semantics:

- For `free`/`full` jobs the handler calls `orchestrator.cancel_scan()` on the
  stored orchestrator. The orchestrator checks the flag between execution phases
  and raises `InterruptedError`, so in-flight module threads are not killed.
- For `auto`/`all` jobs no orchestrator is stored; the handler only flips the job
  record. The worker thread can later overwrite `status` when it finishes.
- A `cancelled` job with no `results` cannot be exported.

Errors:

| Status | Body | Cause |
|---|---|---|
| `404` | `{"error": "Job not found"}` | Unknown `job_id` |

## `GET /api/export/<job_id>/<fmt>`

Writes the finished job's results through the requested exporter and returns the
file as an attachment.

Path parameters:

| Parameter | Values |
|---|---|
| `job_id` | A completed job id |
| `fmt` | `json`, `md`, `csv`, `sarif`, `graph` (lowercase) |

No body.

The file is written to `reports/web_exports/` and downloaded with
`Content-Disposition: attachment`. Names:

| `fmt` | File name |
|---|---|
| `json` | `<target>_<job_id>.json` |
| `md` | `<target>_<job_id>.md` |
| `csv` | `<target>_<job_id>.csv` |
| `sarif` | `<target>_<job_id>.sarif` |
| `graph` | `<target>_<job_id>_graph.html` |

`<target>` is `results["target"]` with `:` replaced by `_`.

Errors:

| Status | Body | Cause |
|---|---|---|
| `404` | `{"error": "Completed scan results not found for job"}` | Unknown job, or the job has not produced `results` |
| `400` | `{"error": "Unsupported format '<fmt>'"}` | `fmt` is not one of the five lowercase values |

## `GET /api/export/<job_id>/preview`

Renders the job's Markdown report and returns it inline as a JSON string. The
file is written to `reports/web_exports/<target>_<job_id>_preview.md`. The route
is registered with a literal `preview` segment, so it is matched instead of the
generic `<fmt>` route for that path.

No body.

```json
{
  "markdown": "# IntelCore OSINT Report: `example.com`\n\n- **Generated:** 2026-12-03T10:44:11\n- **Scan Type:** free_osint\n- **Risk Score:** **35/100 (MEDIUM)**\n"
}
```

Errors:

| Status | Body | Cause |
|---|---|---|
| `404` | `{"error": "Completed scan results not found for job"}` | Unknown job, or no `results` yet |

## `POST /api/report/preview`

Renders Markdown from a caller-supplied results object. This is the route the
dashboard uses for its report modal; it does not require a job id.

Request body: a scan-results dictionary that must contain `target`. Other keys
are passed to `export_markdown()` unchanged.

```json
{
  "target": "example.com",
  "scan_type": "free_osint",
  "modules_completed": 15,
  "modules_total": 15,
  "risk_score": {"score": 35, "level": "MEDIUM"}
}
```

Response (`200`):

```json
{
  "markdown": "# IntelCore OSINT Report: `example.com`\n\n- **Generated:** 2026-12-03T10:44:11\n- **Risk Score:** **35/100 (MEDIUM)**\n"
}
```

The file is written to `reports/web_exports/<target>_inline_preview.md`.

Errors:

| Status | Body | Cause |
|---|---|---|
| `400` | `{"error": "Scan results payload required"}` | Empty body, or no `target` key |

## Asynchronous workflow

1. `POST /api/scan` returns `202` with `job_id` and `status: "running"`.
2. Poll `GET /api/scan/<job_id>`. Between polls, `progress` advances from 5 to at
   most 96 based on completed modules; `current_module` names the running module;
   `modules` accumulates per-module `status`, `duration` and `error`; `events`
   accumulates timestamped feed lines.
3. On completion the handler sets `progress: 100`, stores `results` and `graph`,
   and appends a final `core` event containing the risk score. `status` becomes
   the orchestrator's `scan_status` (`completed`, `cancelled` or `failed`).
4. Call `GET /api/export/<job_id>/<fmt>` or
   `GET /api/export/<job_id>/preview`. Both require `results`, so an unfinished
   or cancelled-before-execution job returns `404`.
5. `POST /api/scan/<job_id>/cancel` is best-effort: cooperative inside the
   orchestrator, record-only for `auto`/`all`.

The dashboard polls every 650 ms in `static/js/console.js`; the API itself
imposes no interval.
