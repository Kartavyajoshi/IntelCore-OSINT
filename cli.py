"""Command-line interface for IntelCore-OSINT v2."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable, Dict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "functions"))

from database import get_database
from export_manager import (
    export_csv,
    export_graph_html,
    export_json,
    export_markdown,
    export_sarif,
)


def _run_module(module_name: str, target: str) -> Dict:
    from bgp_asn_intel import bgp_asn_intel
    from cloud_bucket_enum import cloud_bucket_enum
    from dns_security_analyzer import dns_security_analyzer
    from github_osint import github_osint_scan
    from js_endpoint_scanner import js_endpoint_scanner
    from subdomain_takeover_scanner import subdomain_takeover_scanner
    from threat_intel_lookup import threat_intel_lookup

    registry: Dict[str, Callable[[str], Dict]] = {
        "github": github_osint_scan,
        "cloud": cloud_bucket_enum,
        "js": js_endpoint_scanner,
        "bgp": bgp_asn_intel,
        "dns_security": dns_security_analyzer,
        "takeover": subdomain_takeover_scanner,
        "threat_intel": threat_intel_lookup,
    }
    if module_name not in registry:
        raise ValueError(f"Unknown module '{module_name}'. Available: {', '.join(sorted(registry))}")
    return registry[module_name](target)


def _export_results(results: Dict, formats: str, output_dir: Path) -> None:
    target = results.get("target", "scan").replace(":", "_")
    exporters = {
        "json": (export_json, f"{target}_report.json"),
        "md": (export_markdown, f"{target}_report.md"),
        "csv": (export_csv, f"{target}_findings.csv"),
        "sarif": (export_sarif, f"{target}_report.sarif"),
        "graph": (export_graph_html, f"{target}_graph.html"),
    }
    for fmt in [f.strip().lower() for f in formats.split(",") if f.strip()]:
        if fmt not in exporters:
            print(f"[WARN] Unsupported export format '{fmt}', skipping.")
            continue
        fn, filename = exporters[fmt]
        out_path = fn(results, output_dir / filename)
        print(f"[EXPORT] {fmt.upper()} -> {out_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="intelcore",
        description="IntelCore-OSINT v2 CLI — Automated Reconnaissance & Intelligence Framework",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run an OSINT scan against a target domain")
    scan_p.add_argument("target", help="Target domain (e.g., example.com)")
    scan_p.add_argument("--mode", choices=["free", "full"], default="free", help="Scan mode (default: free)")
    scan_p.add_argument(
        "--format",
        default="json,md",
        help="Comma-separated export formats: json,md,csv,sarif,graph (default: json,md)",
    )
    scan_p.add_argument("--output", default="reports", help="Output directory for reports (default: reports)")

    mod_p = sub.add_parser("module", help="Run a single OSINT module directly")
    mod_p.add_argument(
        "name",
        choices=["github", "cloud", "js", "bgp", "dns_security", "takeover", "threat_intel"],
        help="Module name",
    )
    mod_p.add_argument("target", help="Target domain")

    hist_p = sub.add_parser("history", help="Show recent scan history from SQLite")
    hist_p.add_argument("--limit", type=int, default=20, help="Maximum rows to display")

    web_p = sub.add_parser("web", help="Launch the Flask Web Dashboard")
    web_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    web_p.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000)")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        from scan_orchestrator import get_orchestrator
        orch = get_orchestrator()
        print(f"[*] Starting {args.mode} scan for {args.target}...")
        results = orch.run_free_osint_scan(args.target) if args.mode == "free" else orch.run_full_scan(args.target)
        risk = results.get("risk_score", {})
        print(f"[+] Scan status: {results.get('scan_status')} | Risk: {risk.get('score', 0)}/100 ({risk.get('level', 'LOW')})")
        _export_results(results, args.format, Path(args.output))
        return 0 if results.get("scan_status") == "completed" else 1

    if args.command == "module":
        data = _run_module(args.name, args.target)
        print(json.dumps(data, indent=2, default=str))
        return 0

    if args.command == "history":
        scans = get_database().get_recent_scans(limit=args.limit)
        if not scans:
            print("No scan history found.")
            return 0
        for row in scans:
            print(
                f"#{row.get('id')} | {row.get('target')} | "
                f"{row.get('risk_score', 0)}/100 ({row.get('risk_level', 'LOW')}) | {row.get('timestamp')}"
            )
        return 0

    if args.command == "web":
        from web_app import app
        print(f"[*] Starting IntelCore Web Dashboard at http://{args.host}:{args.port}")
        app.run(host=args.host, port=args.port, debug=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
