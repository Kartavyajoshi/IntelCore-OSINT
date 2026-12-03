"""Flask Web Dashboard & REST API for IntelCore-OSINT v2."""

import os
import sys
import threading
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


def _run_scan_job(job_id: str, target: str, mode: str, selected_modules=None) -> None:
    import datetime
    from scan_orchestrator import ScanOrchestrator
    orch = ScanOrchestrator()
    with _JOBS_LOCK:
        _ORCHESTRATORS[job_id] = orch

    def _on_module_event(ev: Dict[str, Any]) -> None:
        mod = ev.get("module", "core")
        status = ev.get("status", "running")
        completed = int(ev.get("completed", 0))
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
            if total > 0:
                job["total_modules"] = total
            if completed > job.get("completed_modules", 0):
                job["completed_modules"] = completed
            if total > 0:
                # Start at 5%, scale completed modules up to 96% until finalized
                job["progress"] = min(96, max(5, int((job["completed_modules"] / total) * 95)))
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
                with _JOBS_LOCK:
                    _JOBS[job_id]["status"] = "failed"
                    _JOBS[job_id]["progress"] = 100
                    _JOBS[job_id]["error"] = outcome.get("error")
                return
        elif mode == "all":
            from wrapper import _run_quiet, run_wrapper

            with _JOBS_LOCK:
                if job_id in _JOBS:
                    _JOBS[job_id]["current_module"] = "wrapper: all probes + tool methods"
                    _JOBS[job_id]["progress"] = 10
            report = _run_quiet(lambda: run_wrapper(target, profile="full", include_external=True))
            results = dict(report.get("results") or {})
            results["target"] = target
            results["scan_status"] = "completed"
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
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "failed"
            _JOBS[job_id]["progress"] = 100
            _JOBS[job_id]["error"] = str(exc)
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
    return jsonify({"sources": out, "feeds": feeds})


@app.route("/api/history")
def history():
    scans = get_database().get_recent_scans(limit=30)
    return jsonify({"scans": scans})


@app.route("/api/history/<int:scan_id>")
def history_detail(scan_id: int):
    scan = get_database().get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    modules = scan.get("modules") or {}
    from calculate_risk import calculate_risk_score
    wrapped: Dict[str, Any] = {
        "target": scan.get("target", ""),
        "timestamp": scan.get("timestamp", ""),
        "scan_status": scan.get("status", "completed"),
        "modules_completed": scan.get("modules_completed") or len(modules),
        "modules_total": scan.get("modules_total") or len(modules),
    }
    wrapped.update(modules)
    if "risk_score" not in wrapped:
        wrapped["risk_score"] = calculate_risk_score(wrapped)
    graph = build_entity_graph(wrapped)
    return jsonify({"scan": scan, "results": wrapped, "graph": graph})


@app.route("/api/cache/clear", methods=["POST"])
def clear_cache():
    from cache_manager import get_cache_manager
    removed = 0
    cache_dir = Path(get_cache_manager().cache_dir)
    if cache_dir.exists():
        for f in cache_dir.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                    removed += 1
                except Exception:
                    pass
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
    import datetime
    wrapped["timestamp"] = datetime.datetime.now().isoformat()
    if isinstance(data, dict) and isinstance(data.get("risk_score"), (int, float)):
        wrapped["risk_score"] = {
            "score": int(data["risk_score"]),
            "level": data.get("risk_level", "LOW"),
            "factors": [],
        }
    else:
        wrapped["risk_score"] = calculate_risk_score(wrapped)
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
        total_est = len(selected_modules) if selected_modules else (15 if mode == "free" else 20)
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

    worker = threading.Thread(target=_run_scan_job, args=(job_id, target, mode, selected_modules), daemon=True)
    worker.start()
    return jsonify({"job_id": job_id, "status": "running", "target": target, "mode": mode, "total_modules": total_est}), 202


@app.route("/api/scan/<job_id>")
def get_scan_status(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/scan/<job_id>/cancel", methods=["POST"])
def cancel_scan_job(job_id: str):
    import datetime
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


@app.route("/api/export/<job_id>/<fmt>")
def export_job(job_id: str, fmt: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job or "results" not in job:
        return jsonify({"error": "Completed scan results not found for job"}), 404

    results = job["results"]
    target = results.get("target", "scan").replace(":", "_")
    exporters = {
        "json": (export_json, f"{target}_{job_id}.json"),
        "md": (export_markdown, f"{target}_{job_id}.md"),
        "csv": (export_csv, f"{target}_{job_id}.csv"),
        "sarif": (export_sarif, f"{target}_{job_id}.sarif"),
        "graph": (export_graph_html, f"{target}_{job_id}_graph.html"),
    }
    if fmt not in exporters:
        return jsonify({"error": f"Unsupported format '{fmt}'"}), 400

    fn, filename = exporters[fmt]
    out_path = fn(results, _EXPORT_DIR / filename)
    return send_file(out_path.resolve(), as_attachment=True, download_name=filename)


@app.route("/api/export/<job_id>/preview")
def preview_job_report(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job or "results" not in job:
        return jsonify({"error": "Completed scan results not found for job"}), 404
    results = job["results"]
    target = results.get("target", "scan").replace(":", "_")
    out_path = export_markdown(results, _EXPORT_DIR / f"{target}_{job_id}_preview.md")
    return jsonify({"markdown": out_path.read_text(encoding="utf-8")})


@app.route("/api/report/preview", methods=["POST"])
def preview_inline_report():
    results = request.get_json(silent=True) or {}
    if not results or not results.get("target"):
        return jsonify({"error": "Scan results payload required"}), 400
    target = str(results.get("target", "scan")).replace(":", "_")
    out_path = export_markdown(results, _EXPORT_DIR / f"{target}_inline_preview.md")
    return jsonify({"markdown": out_path.read_text(encoding="utf-8")})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
