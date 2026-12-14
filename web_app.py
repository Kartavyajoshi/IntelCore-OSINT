"""Flask Web Dashboard & REST API for IntelCore-OSINT v2."""

import copy
import datetime
import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict

from flask import Flask, jsonify, render_template, request, send_file

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "functions"))

from database import get_database
from export_manager import (
    build_entity_graph,
    export_csv,
    export_graph_html,
    export_json,
    export_markdown,
    export_sarif,
)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
app.config["TEMPLATES_AUTO_RELOAD"] = True
_JOBS: Dict[str, Dict[str, Any]] = {}
_ORCHESTRATORS: Dict[str, Any] = {}
_JOBS_LOCK = threading.Lock()
_EXPORT_DIR = Path("reports") / "web_exports"
_MAX_JOBS = 100


def _safe_slug(value: Any, default: str = "scan") -> str:
    """Sanitize an arbitrary target string into a safe single-segment filename stem."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or default)).strip("._")
    return cleaned[:100] or default


def _prune_jobs_locked() -> None:
    """Keep the in-memory job table bounded by evicting oldest completed jobs."""
    if len(_JOBS) <= _MAX_JOBS:
        return
    removable = [jid for jid, job in _JOBS.items() if job.get("status") != "running"]
    excess = len(_JOBS) - _MAX_JOBS
    for jid in removable[:excess]:
        _JOBS.pop(jid, None)
        _ORCHESTRATORS.pop(jid, None)


def _wrap_db_scan(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Reconstruct a normalized scan results payload from a database row."""
    from calculate_risk import calculate_risk_score

    modules = scan.get("modules") or {}
    wrapped: Dict[str, Any] = {
        "target": scan.get("target", ""),
        "timestamp": scan.get("timestamp", ""),
        "scan_status": scan.get("status", "completed"),
        "duration": scan.get("duration"),
        "modules_completed": scan.get("modules_completed") or len(modules),
        "modules_total": scan.get("modules_total") or len(modules),
    }
    wrapped.update(modules)
    if "risk_score" not in wrapped:
        wrapped["risk_score"] = calculate_risk_score(wrapped)
    if "findings" not in wrapped and isinstance(wrapped.get("risk_score"), dict):
        wrapped["findings"] = wrapped["risk_score"].get("findings", [])
    return wrapped


def _run_scan_job(job_id: str, target: str, mode: str, selected_modules=None) -> None:
    from scan_orchestrator import ScanOrchestrator
    started_at = time.monotonic()
    orch = ScanOrchestrator()
    with _JOBS_LOCK:
        _ORCHESTRATORS[job_id] = orch

    def _on_module_event(ev: Dict[str, Any]) -> None:
        mod = ev.get("module", "core")
        status = ev.get("status", "running")
        total = int(ev.get("total", 0))
        duration = ev.get("duration")
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if not job:
                return
            mods = job.setdefault("modules", {})
            mods[mod] = {
                "status": status,
                "duration": duration,
                "error": ev.get("error"),
            }
            done_count = sum(1 for m in mods.values() if m.get("status") != "running")
            effective_total = max(job.get("total_modules", 0), len(mods), total)
            if effective_total > 0:
                job["total_modules"] = effective_total
            job["completed_modules"] = done_count
            if effective_total > 0:
                # Start at 5%, scale completed modules up to 96% until finalized
                job["progress"] = min(96, max(5, int((done_count / effective_total) * 95)))
            if status == "running":
                job["current_module"] = mod
            else:
                icon = "✓" if status == "completed" else "!"
                dur_str = f" ({duration}s)" if duration is not None else ""
                job.setdefault("events", []).append({
                    "ts": ts,
                    "module": mod,
                    "status": status,
                    "message": f"[{ts}] {icon} {mod}: {status}{dur_str}",
                })

    try:
        if mode == "auto":
            from auto_mode import run_auto

            with _JOBS_LOCK:
                if job_id in _JOBS:
                    _JOBS[job_id]["current_module"] = "classify + plan"
                    _JOBS[job_id]["progress"] = 8

            outcome = run_auto(target, apply=False, from_cache=False)
            results = dict(outcome.get("results") or {})
            results.setdefault("target", target)
            results["auto_profile"] = outcome.get("profile")
            results["auto_plan"] = outcome.get("plan")
            results["actions"] = outcome.get("actions") or []
            if outcome.get("scan_status") == "rejected":
                err_msg = outcome.get("error") or "Target rejected by autonomous planner"
                ts = datetime.datetime.now().strftime("%H:%M:%S")
                with _JOBS_LOCK:
                    _JOBS[job_id]["status"] = "failed"
                    _JOBS[job_id]["progress"] = 100
                    _JOBS[job_id]["error"] = err_msg
                    _JOBS[job_id].setdefault("events", []).append({
                        "ts": ts,
                        "module": "auto",
                        "status": "failed",
                        "message": f"[{ts}] ! {err_msg}",
                    })
                    _ORCHESTRATORS.pop(job_id, None)
                return
            results.setdefault("timestamp", datetime.datetime.now().isoformat())
            results.setdefault("scan_status", "completed")
            results["duration"] = round(time.monotonic() - started_at, 2)
            get_database().save_scan(results)
        elif mode == "all":
            from wrapper import _run_quiet, run_wrapper

            with _JOBS_LOCK:
                if job_id in _JOBS:
                    _JOBS[job_id]["current_module"] = "wrapper: all probes + tool methods"
                    _JOBS[job_id]["progress"] = 10
            report = _run_quiet(lambda: run_wrapper(target, profile="full", include_external=True))
            results = dict(report.get("results") or {})
            results["target"] = target
            results.setdefault("timestamp", datetime.datetime.now().isoformat())
            results["scan_status"] = "completed"
            results["duration"] = round(time.monotonic() - started_at, 2)
            results["findings"] = report.get("findings") or []
            results["risk_score"] = {
                "score": report["summary"]["risk_score"],
                "level": report["summary"]["risk_level"],
                "breakdown": (report.get("risk") or {}).get("breakdown", {}),
                "factors": [],
            }
            results["modules_completed"] = report["summary"]["probes_run"]
            results["modules_total"] = report["summary"]["probes_selected"]
            results["wrapper"] = {
                "summary": report.get("summary"),
                "sections": report.get("sections"),
                "entities": report.get("entities"),
                "skipped": report.get("skipped"),
                "tool_inventory": report.get("tool_inventory"),
                "warnings": report.get("warnings"),
            }
            get_database().save_scan(results)
        else:
            results = (
                orch.run_free_osint_scan(
                    target,
                    module_callback=_on_module_event,
                    selected_modules=selected_modules,
                )
                if mode == "free"
                else orch.run_full_scan(target, module_callback=_on_module_event)
            )
        graph = build_entity_graph(results)
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = results.get("scan_status", "completed")
            _JOBS[job_id]["progress"] = 100
            _JOBS[job_id]["results"] = results
            _JOBS[job_id]["graph"] = graph
            _JOBS[job_id]["completed_modules"] = results.get("modules_completed", _JOBS[job_id].get("completed_modules", 0))
            _JOBS[job_id]["total_modules"] = results.get("modules_total", _JOBS[job_id].get("total_modules", 0))
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            _JOBS[job_id].setdefault("events", []).append({
                "ts": ts,
                "module": "core",
                "status": "completed",
                "message": f"[{ts}] Scan finalized — Risk {results.get('risk_score', {}).get('score', 0)}/100",
            })
            _ORCHESTRATORS.pop(job_id, None)
    except Exception as exc:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "failed"
            _JOBS[job_id]["progress"] = 100
            _JOBS[job_id]["error"] = str(exc)
            _JOBS[job_id].setdefault("events", []).append({
                "ts": ts,
                "module": "core",
                "status": "failed",
                "message": f"[{ts}] ! Scan failed: {exc}",
            })
            _ORCHESTRATORS.pop(job_id, None)


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "service": "IntelCore-OSINT", "version": "2.3.0"})


@app.route("/api/sources")
def sources_status():
    """Report live availability of registered backend OSINT modules."""
    checks = [
        ("bgp", "BGP & ASN Intelligence", "bgp_asn_intel"),
        ("cloud", "Cloud Storage Enum", "cloud_bucket_enum"),
        ("github", "GitHub & .git Recon", "github_osint"),
        ("js", "JS & API Endpoints", "js_endpoint_scanner"),
        ("domain_intel", "RDAP & Certificate Transparency", "domain_intel"),
        ("dns", "DNS Enumeration", "dns_enum_advanced"),
        ("dns_security", "DNS Security Analysis", "dns_security_analyzer"),
        ("takeover", "Subdomain Takeover", "subdomain_takeover_scanner"),
        ("threat_intel", "Threat Intelligence", "threat_intel_lookup"),
        ("full_scan", "Full Scan Orchestrator", "scan_orchestrator"),
    ]
    # Third-party feeds that need no key are always available; the keyed ones are
    # reported individually so an analyst can see why a feed produced no verdict.
    keyed_feeds = {
        "GITHUB_TOKEN": "GitHub API (elevated rate limit)",
        "ABUSECH_AUTH_KEY": "URLhaus / ThreatFox",
        "ABUSEIPDB_API_KEY": "AbuseIPDB",
        "SHODAN_API_KEY": "Shodan",
        "VT_API_KEY": "VirusTotal",
    }
    out = []
    for mod_id, label, py_mod in checks:
        ok = True
        err = None
        try:
            __import__(py_mod)
        except BaseException as exc:
            ok = False
            err = str(exc)
        out.append({"id": mod_id, "name": label, "status": "ONLINE" if ok else "DEGRADED", "error": err})
    feeds = [
        {"id": env, "name": label, "status": "CONFIGURED" if os.getenv(env) else "NO KEY"}
        for env, label in keyed_feeds.items()
    ]
    knowledge_sources = [
        {"id": "internetdb", "name": "Shodan InternetDB", "scope": "IP / Passive Ports & CVEs", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "ripestat", "name": "RIPEstat (BGP / RPKI / Abuse)", "scope": "IP / ASN Routing & ROA", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "greynoise", "name": "GreyNoise Community", "scope": "IP Scanner / RIOT Classification", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "dshield", "name": "SANS ISC DShield", "scope": "IP Attack Reports & Threat Feeds", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "peeringdb", "name": "PeeringDB Network Registry", "scope": "ASN Network Type & Policy", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "tor_dnsel", "name": "Tor Project DNSEL", "scope": "IPv4 Active Tor Exit Relays", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "urlscan", "name": "urlscan.io Public Search", "scope": "Historical Web Captures & Verdicts", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "epss", "name": "FIRST.org EPSS", "scope": "CVE Exploitation Probability", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "mitre_cve", "name": "MITRE CVE v5 API", "scope": "Official CVE Summaries", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "crt_sh", "name": "crt.sh + CertSpotter CT Logs", "scope": "Domain Certificate Transparency", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "rdap", "name": "RDAP Registry Lookup", "scope": "Domain / IP Ownership & Dates", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "cymru", "name": "Team Cymru IP-to-ASN", "scope": "IP / BGP Origin ASN", "auth": "Zero-Key", "status": "ONLINE"},
        {"id": "wayback", "name": "Internet Archive Wayback", "scope": "Historical URLs & Snapshots", "auth": "Zero-Key", "status": "ONLINE"},
    ]
    return jsonify({"sources": out, "feeds": feeds, "knowledge_sources": knowledge_sources})


@app.route("/api/stats")
def platform_stats():
    from cache_manager import get_cache_manager

    return jsonify({
        "database": get_database().get_statistics(),
        "cache": get_cache_manager().get_stats(),
    })


@app.route("/api/history")
def history():
    scans = get_database().get_recent_scans(limit=30)
    return jsonify({"scans": scans})


@app.route("/api/history/<int:scan_id>")
def history_detail(scan_id: int):
    scan = get_database().get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    wrapped = _wrap_db_scan(scan)
    graph = build_entity_graph(wrapped)
    return jsonify({"scan": scan, "results": wrapped, "graph": graph})


@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def history_delete(scan_id: int):
    if not get_database().delete_scan(scan_id):
        return jsonify({"error": "Scan not found"}), 404
    return jsonify({"status": "deleted", "id": scan_id})


@app.route("/api/history/<int:scan_id>/export/<fmt>")
def export_history_scan(scan_id: int, fmt: str):
    scan = get_database().get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    wrapped = _wrap_db_scan(scan)
    return _send_export(wrapped, f"scan{scan_id}", fmt)


@app.route("/api/cache/clear", methods=["POST"])
def clear_cache():
    from cache_manager import get_cache_manager

    removed = get_cache_manager().clear()
    return jsonify({"status": "ok", "cleared": removed})


@app.route("/api/module", methods=["POST"])
def run_single_module():
    from cli import _run_module
    payload = request.get_json(silent=True) or {}
    module_name = str(payload.get("module", "")).strip()
    target = str(payload.get("target", "")).strip()
    if not target or not module_name:
        return jsonify({"error": "Both 'module' and 'target' are required"}), 400
    try:
        data = _run_module(module_name, target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    key_map = {
        "github": "github_osint",
        "cloud": "cloud_buckets",
        "js": "js_endpoints",
        "bgp": "bgp_asn",
        "takeover": "subdomain_takeover",
        "ip_intel": "ip_intelligence",
        "whois": "whois_extended",
        "dorking": "google_dorking",
        "email": "email_osint",
        "phone": "phone_osint",
        "username": "social_media",
        "leaks": "leak_check",
        "ports": "port_scan",
        "waf": "waf_detection",
        "domain_intel": "domain_intel",
        "knowledge": "knowledge_sources",
    }
    wrapped = {
        "target": target,
        "scan_type": f"module:{module_name}",
        "scan_status": data.get("status", "completed"),
        "modules_completed": 1,
        "modules_total": 1,
        key_map.get(module_name, module_name): data,
    }
    from calculate_risk import calculate_risk_score
    wrapped["timestamp"] = datetime.datetime.now().isoformat()
    risk_info = calculate_risk_score(wrapped)
    wrapped["findings"] = risk_info.get("findings", [])
    if isinstance(data, dict) and isinstance(data.get("risk_score"), (int, float)):
        wrapped["risk_score"] = {
            "score": int(data["risk_score"]),
            "level": data.get("risk_level", "LOW"),
            "factors": risk_info.get("factors", []),
        }
    else:
        wrapped["risk_score"] = risk_info
    get_database().save_scan(wrapped)
    job_id = uuid.uuid4().hex[:12]
    graph = build_entity_graph(wrapped)
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "target": target,
            "mode": f"module:{module_name}",
            "status": "completed",
            "results": wrapped,
            "graph": graph,
        }
        _prune_jobs_locked()
    return jsonify({"job_id": job_id, "status": "completed", "results": wrapped, "graph": graph})


@app.route("/api/scan", methods=["POST"])
def start_scan():
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("target", "")).strip()
    mode = str(payload.get("mode", "free")).strip().lower()
    selected_modules = payload.get("modules")
    if selected_modules is not None and not isinstance(selected_modules, list):
        selected_modules = None
    if not target:
        return jsonify({"error": "Target domain is required"}), 400
    if mode not in ("free", "full", "auto", "all"):
        return jsonify({"error": "Mode must be 'free', 'full', 'auto' or 'all'"}), 400

    job_id = uuid.uuid4().hex[:12]
    if mode == "all":
        total_est = 48
    elif mode == "auto":
        total_est = 16
    else:
        total_est = len(selected_modules) if selected_modules else (16 if mode == "free" else 21)
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "target": target,
            "mode": mode,
            "status": "running",
            "progress": 3,
            "completed_modules": 0,
            "total_modules": total_est,
            "current_module": "initializing",
            "modules": {},
            "events": [],
        }
        _prune_jobs_locked()

    worker = threading.Thread(target=_run_scan_job, args=(job_id, target, mode, selected_modules), daemon=True)
    worker.start()
    return jsonify({"job_id": job_id, "status": "running", "target": target, "mode": mode, "total_modules": total_est}), 202


@app.route("/api/scan/<job_id>")
def get_scan_status(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        snapshot = copy.deepcopy(job)
    return jsonify(snapshot)


@app.route("/api/scan/<job_id>/cancel", methods=["POST"])
def cancel_scan_job(job_id: str):
    with _JOBS_LOCK:
        orch = _ORCHESTRATORS.get(job_id)
        job = _JOBS.get(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        if orch is not None:
            orch.cancel_scan()
        job["status"] = "cancelled"
        job["progress"] = 100
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        job.setdefault("events", []).append({
            "ts": ts,
            "module": "core",
            "status": "failed",
            "message": f"[{ts}] Scan cancelled by analyst",
        })
    return jsonify({"status": "cancelled", "job_id": job_id})


def _send_export(results: Dict[str, Any], suffix: str, fmt: str):
    target = _safe_slug(results.get("target", "scan"))
    exporters = {
        "json": (export_json, f"{target}_{suffix}.json"),
        "md": (export_markdown, f"{target}_{suffix}.md"),
        "csv": (export_csv, f"{target}_{suffix}.csv"),
        "sarif": (export_sarif, f"{target}_{suffix}.sarif"),
        "graph": (export_graph_html, f"{target}_{suffix}_graph.html"),
    }
    if fmt not in exporters:
        return jsonify({"error": f"Unsupported format '{fmt}'"}), 400

    fn, filename = exporters[fmt]
    out_path = fn(results, _EXPORT_DIR / filename)
    return send_file(out_path.resolve(), as_attachment=True, download_name=filename)


@app.route("/api/export/<job_id>/<fmt>")
def export_job(job_id: str, fmt: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        results = copy.deepcopy(job["results"]) if job and "results" in job else None
    if results is None:
        return jsonify({"error": "Completed scan results not found for job"}), 404
    return _send_export(results, job_id, fmt)


@app.route("/api/export/<job_id>/preview")
def preview_job_report(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        results = copy.deepcopy(job["results"]) if job and "results" in job else None
    if results is None:
        return jsonify({"error": "Completed scan results not found for job"}), 404
    target = _safe_slug(results.get("target", "scan"))
    out_path = export_markdown(results, _EXPORT_DIR / f"{target}_{job_id}_preview.md")
    return jsonify({"markdown": out_path.read_text(encoding="utf-8")})


@app.route("/api/report/preview", methods=["POST"])
def preview_inline_report():
    results = request.get_json(silent=True) or {}
    if not results or not results.get("target"):
        return jsonify({"error": "Scan results payload required"}), 400
    target = _safe_slug(results.get("target", "scan"))
    out_path = export_markdown(results, _EXPORT_DIR / f"{target}_inline_preview.md")
    return jsonify({"markdown": out_path.read_text(encoding="utf-8")})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
