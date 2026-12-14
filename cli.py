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

# Single source of truth: these are exactly the keys `_run_module` can dispatch.
MODULE_NAMES = [
    "github", "cloud", "js", "bgp", "dns_security", "takeover", "threat_intel",
    "dns_enum", "whois", "certificate", "http_headers", "technology", "ip_intel",
    "wayback", "dorking", "email", "phone", "username", "leaks", "waf", "ports",
    "metadata", "domain_intel", "knowledge",
]


def _run_module(module_name: str, target: str) -> Dict:
    from bgp_asn_intel import bgp_asn_intel
    from certificate_analysis_free import certificate_analysis_free
    from cloud_bucket_enum import cloud_bucket_enum
    from detect_waf import detect_waf
    from dns_enum_advanced import dns_enum_advanced
    from dns_security_analyzer import dns_security_analyzer
    from domain_intel import passive_domain_recon
    from email_osint_platform import email_osint_platform
    from github_osint import github_osint_scan
    from google_dorking_osint import google_dorking_osint
    from http_headers_analysis import http_headers_analysis
    from ip_intelligence_free import ip_intelligence_free
    from js_endpoint_scanner import js_endpoint_scanner
    from knowledge_sources import gather_knowledge_sources
    from metadata_extractor import metadata_extractor
    from network_scanner_free import network_scanner_free
    from phone_osint_platform import phone_osint_platform
    from public_leak_checker import public_leak_checker
    from social_media_enum import social_media_enum
    from subdomain_takeover_scanner import subdomain_takeover_scanner
    from technology_detection import technology_detection
    from threat_intel_lookup import threat_intel_lookup
    from wayback_machine_analyzer import wayback_machine_analyzer
    from whois_extended import whois_extended

    url_target = target if target.startswith(("http://", "https://")) else f"https://{target}"
    registry: Dict[str, Callable[[], Dict]] = {
        "github": lambda: github_osint_scan(target),
        "cloud": lambda: cloud_bucket_enum(target),
        "js": lambda: js_endpoint_scanner(target),
        "bgp": lambda: bgp_asn_intel(target),
        "dns_security": lambda: dns_security_analyzer(target),
        "takeover": lambda: subdomain_takeover_scanner(target),
        "threat_intel": lambda: threat_intel_lookup(target),
        "dns_enum": lambda: dns_enum_advanced(target, True, True),
        "whois": lambda: whois_extended(target),
        "certificate": lambda: certificate_analysis_free(target),
        "http_headers": lambda: http_headers_analysis(target),
        "technology": lambda: technology_detection(url_target),
        "ip_intel": lambda: ip_intelligence_free(target),
        "wayback": lambda: wayback_machine_analyzer(target),
        "dorking": lambda: google_dorking_osint(target),
        "email": lambda: email_osint_platform(target),
        "phone": lambda: phone_osint_platform(target),
        "username": lambda: social_media_enum(target),
        "leaks": lambda: public_leak_checker(target),
        "waf": lambda: {"status": "completed", "target": target, "waf_results": detect_waf(target, [])},
        "ports": lambda: network_scanner_free(
            target,
            "21,22,25,53,80,110,143,443,445,993,995,1433,3306,3389,5432,6379,8080,8443",
            2,
        ),
        "metadata": lambda: metadata_extractor(target),
        "domain_intel": lambda: passive_domain_recon(target),
        "knowledge": lambda: gather_knowledge_sources(target),
    }
    if module_name not in registry:
        raise ValueError(f"Unknown module '{module_name}'. Available: {', '.join(sorted(registry))}")
    return registry[module_name]()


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


def _table(headers, rows, max_widths=None) -> str:
    """Render a plain-ASCII table that stays readable in any Windows console."""
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    if max_widths:
        widths = [min(w, m) for w, m in zip(widths, max_widths)]
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def fmt(cells):
        parts = []
        for cell, width in zip(cells, widths):
            text = cell if len(cell) <= width else cell[: max(1, width - 1)] + "~"
            parts.append(" " + text.ljust(width) + " ")
        return "|" + "|".join(parts) + "|"

    lines = [sep, fmt([str(h) for h in headers]), sep]
    lines.extend(fmt(row) for row in rows)
    lines.append(sep)
    return "\n".join(lines)


def _print_auto_summary(outcome: Dict) -> None:
    """Concise, structured view of an autonomous investigation."""
    profile = outcome["profile"]
    plan = outcome["plan"]
    results = outcome.get("results") or {}
    risk = outcome.get("risk_score") or {}
    findings = outcome.get("findings") or []
    actions = outcome.get("actions") or []

    print()
    print("=" * 78)
    print(f" INTELCORE AUTO   target: {profile.get('value')}")
    print("=" * 78)
    print(f" interpreted   {profile.get('kind')}  (confidence: {profile.get('confidence')})")
    if profile.get("domain"):
        print(f" domain        {profile['domain']}")
    print(f" modules       {results.get('modules_completed', 0)}/{results.get('modules_total', plan.get('step_count', 0))} completed")
    print(f" risk          {risk.get('score', 0)}/100  {risk.get('level', 'LOW')}")

    errors = results.get("errors") or []
    if errors:
        print(f" errors        {len(errors)} module(s) failed (see --json)")

    for note in profile.get("notes") or []:
        print(f" note          {note}")

    print()
    print(f" FINDINGS ({len(findings)})")
    if findings:
        print(_table(
            ["SEVERITY", "CONF", "CATEGORY", "FINDING"],
            [[f.get("severity", ""), f.get("confidence", ""), f.get("category", ""),
              f.get("title", "")] for f in findings],
            max_widths=[9, 6, 18, 52],
        ))
    else:
        print("   none - no actionable findings for this target")

    print()
    print(f" ACTIONS ({len(actions)})")
    if actions:
        print(_table(
            ["#", "SEVERITY", "REMEDIATION"],
            [[str(i), a.get("severity", ""), a.get("title", "")] for i, a in enumerate(actions, 1)],
            max_widths=[3, 9, 60],
        ))
        print(" verify each fix with:")
        for i, action in enumerate(actions, 1):
            print(f"   {i}. {action.get('verify')}")
    else:
        print("   none - nothing to change")

    if outcome.get("artifacts"):
        print()
        print(" ARTIFACTS")
        for path in outcome["artifacts"]:
            print(f"   {path}")

    print()
    print(f" next: {outcome.get('next_step')}")
    print("=" * 78)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="intelcore",
        description="IntelCore-OSINT v2 CLI - Automated Reconnaissance & Intelligence Framework",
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
    scan_p.add_argument(
        "--no-cache",
        action="store_true",
        help="Ignore cached module results and force fresh collection",
    )

    mod_p = sub.add_parser("module", help="Run a single OSINT module directly")
    mod_p.add_argument(
        "name",
        choices=MODULE_NAMES,
        help="Module name",
    )
    mod_p.add_argument("target", help="Target domain")

    hist_p = sub.add_parser("history", help="Show recent scan history from SQLite")
    hist_p.add_argument("--limit", type=int, default=20, help="Maximum rows to display")

    auto_p = sub.add_parser(
        "auto",
        help="Autonomous investigation: detect the target type, plan, scan and apply fixes",
    )
    auto_p.add_argument("target", help="Domain, URL, IP, ASN, email, phone number or username")
    auto_p.add_argument(
        "--apply",
        action="store_true",
        help="Write a ready-to-apply remediation bundle to remediation/<target>/",
    )
    auto_p.add_argument("--deep", action="store_true", help="Also run port and WAF checks (domains)")
    auto_p.add_argument("--verbose", action="store_true", help="Also show the planned modules")
    auto_p.add_argument("--json", action="store_true", help="Print a structured JSON result instead of tables")
    auto_p.add_argument(
        "--format",
        default="json,md",
        help="Comma-separated export formats: json,md,csv,sarif,graph (default: json,md)",
    )
    auto_p.add_argument("--output", default="reports", help="Output directory for reports (default: reports)")

    all_p = sub.add_parser(
        "all",
        help="Run EVERY probe and external tool method in one pass (the wrapper)",
    )
    all_p.add_argument("target", help="Domain, URL, IP, ASN, email, phone number or username")
    all_p.add_argument("--profile", choices=["quick", "full", "deep"], default="full",
                       help="quick = fast built-ins; full = everything applicable (default); deep = all")
    all_p.add_argument("--categories", default=None,
                       help="comma separated subset: recon,dns,web,tls,mail,cloud,intel,identity,external")
    all_p.add_argument("--no-external", action="store_true", help="Skip the external tool layer")
    all_p.add_argument("--workers", type=int, default=8, help="Concurrency (default 8)")
    all_p.add_argument("--json", action="store_true", help="Print the full report JSON")
    all_p.add_argument("--verbose", action="store_true", help="Keep module logging and progress output")
    all_p.add_argument("--output", default="reports", help="Output directory (default: reports)")

    web_p = sub.add_parser("web", help="Launch the Flask Web Dashboard")
    web_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    web_p.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000)")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if getattr(args, "no_cache", False):
            from cache_manager import get_cache_manager
            cleared = get_cache_manager().clear()
            print(f"[*] Cache bypassed ({cleared} entr{'y' if cleared == 1 else 'ies'} cleared)")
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

    if args.command == "auto":
        from auto_mode import run_auto

        outcome = run_auto(
            args.target,
            apply=args.apply,
            deep=args.deep,
            from_cache=False,   # autonomous mode always collects live evidence
        )

        profile = outcome["profile"]
        plan = outcome["plan"]

        if outcome.get("scan_status") == "rejected":
            print(f"\n[AUTO] cannot investigate '{args.target}': {outcome.get('error')}")
            print("[AUTO] give a domain, URL, IP, ASN, email, phone number or username")
            return 2

        if args.json:
            print(json.dumps({
                "target": profile.get("value"),
                "profile": profile,
                "plan": {"steps": plan.get("steps"), "skipped": plan.get("skipped")},
                "risk": outcome.get("risk_score"),
                "findings": outcome.get("findings"),
                "actions": outcome.get("actions"),
                "artifacts": outcome.get("artifacts"),
                "module_errors": (outcome.get("results") or {}).get("errors") or [],
            }, indent=2, default=str))
        else:
            _print_auto_summary(outcome)

            if args.verbose:
                print("\n PLAN")
                for step in plan["steps"]:
                    print(f"   + {step['id']:<20} {step['reason']}")
                for skip in plan.get("skipped") or []:
                    print(f"   - {skip['id']:<20} {skip['reason']}")

        # Export the underlying scan plus the autonomous layer (plan + actions),
        # so a report is self-contained instead of just a findings table.
        export_payload = dict(outcome.get("results") or {})
        export_payload.setdefault("target", profile["value"])
        export_payload["auto_profile"] = profile
        export_payload["auto_plan"] = plan
        export_payload["actions"] = outcome.get("actions") or []
        if outcome.get("risk_score"):
            export_payload["risk_score"] = outcome["risk_score"]
        if outcome.get("findings"):
            export_payload["findings"] = outcome["findings"]
        _export_results(export_payload, args.format, Path(args.output))
        return 0 if outcome.get("scan_status") == "completed" else 1

    if args.command == "all":
        from wrapper import _run_quiet, run_wrapper, save_report

        categories = [c.strip() for c in args.categories.split(",")] if args.categories else None
        report = _run_quiet(
            lambda: run_wrapper(
                args.target,
                profile=args.profile,
                categories=categories,
                include_external=not args.no_external,
                max_workers=args.workers,
            ),
            quiet=not args.verbose,
        )
        paths = save_report(report, Path(args.output))

        if args.json:
            print(json.dumps(report, indent=2, default=str))
            return 0

        summary = report["summary"]
        print()
        print("=" * 78)
        print(f" INTELCORE ALL   target: {report['target']} "
              f"({report['classification'].get('kind')}, profile {report['profile']})")
        print("=" * 78)
        print(f" risk        {summary['risk_score']}/100  {summary['risk_level']}")
        print(f" probes      {summary['probes_run']} run  ok={summary['ok']} empty={summary['empty']} "
              f"error={summary['error']} timeout={summary['timeout']}")
        print(f" tools       {summary['external_installed']} installed, "
              f"{summary['external_native']} via native equivalent")
        print(f" duration    {report['duration']}s")
        findings = [f for f in report["findings"] if str(f.get("severity", "")).upper() != "INFO"]
        notes = len(report["findings"]) - len(findings)
        if findings:
            print()
            print(f" FINDINGS ({len(findings)})")
            print(_table(
                ["SEVERITY", "CONF", "CATEGORY", "FINDING"],
                [[f.get("severity", ""), f.get("confidence", ""),
                  f.get("category", ""), f.get("title", "")] for f in findings],
                max_widths=[9, 6, 14, 44],
            ))
            if notes:
                print(f" + {notes} informational note(s) - see the JSON/Markdown report")
        else:
            print("\n FINDINGS    none")
        entities = report.get("entities") or {}
        if entities:
            print()
            print(" ENTITIES")
            for key, values in entities.items():
                print(f"   {key:<14} {len(values)}")
        print()
        print(f" report      {paths['markdown']}")
        print(f" json        {paths['json']}")
        print("=" * 78)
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
    exit_code = main()
    # On Windows, pywin32 initialises COM at interpreter start (via pywin32.pth).
    # Its shutdown release prints "Win32 exception occurred releasing IUnknown"
    # to fd 2 on Python 3.13/3.14, which looks like a crash and pollutes piped
    # output. Flush everything we care about, then skip COM teardown entirely.
    import logging

    logging.shutdown()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(exit_code)
