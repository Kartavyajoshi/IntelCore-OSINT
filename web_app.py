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

app = Flask(__name__, template_folder="templates")
_JOBS: Dict[str, Dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()
_EXPORT_DIR = Path("reports") / "web_exports"


def _run_scan_job(job_id: str, target: str, mode: str) -> None:
    from scan_orchestrator import get_orchestrator
    orch = get_orchestrator()
    try:
        results = orch.run_free_osint_scan(target) if mode == "free" else orch.run_full_scan(target)
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = results.get("scan_status", "completed")
            _JOBS[job_id]["results"] = results
            _JOBS[job_id]["graph"] = build_entity_graph(results)
    except Exception as exc:
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "failed"
            _JOBS[job_id]["error"] = str(exc)


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "service": "IntelCore-OSINT", "version": "2.0.0"})


@app.route("/api/history")
def history():
    scans = get_database().get_recent_scans(limit=30)
    return jsonify({"scans": scans})


@app.route("/api/scan", methods=["POST"])
def start_scan():
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("target", "")).strip()
    mode = str(payload.get("mode", "free")).strip().lower()
    if not target:
        return jsonify({"error": "Target domain is required"}), 400
    if mode not in ("free", "full"):
        return jsonify({"error": "Mode must be 'free' or 'full'"}), 400

    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {"job_id": job_id, "target": target, "mode": mode, "status": "running"}

    worker = threading.Thread(target=_run_scan_job, args=(job_id, target, mode), daemon=True)
    worker.start()
    return jsonify({"job_id": job_id, "status": "running", "target": target, "mode": mode}), 202


@app.route("/api/scan/<job_id>")
def get_scan_status(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
