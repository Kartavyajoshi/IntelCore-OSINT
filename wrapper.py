"""IntelCore wrapper: one command that runs every probe and every tool method.

The framework grew a large module library plus an "auto" mode that picks a
subset.  This wrapper is the opposite: it exposes the *whole* collection behind
one entry point, in three layers.

1. **Built-in modules** (``functions/*.py``) - already implemented here.
2. **Extra probes** (``probes_extra``) - gaps in the module library, each
   reproducing a known open-source methodology (security.txt, CORS, TRACE,
   favicon hashing, source maps, TLS SANs, BIMI/TLS-RPT, robots/sitemap).
3. **External tools** (``external_tools``) - the well-known OSINT binaries
   (subfinder, amass, nmap, httpx, nuclei, gau, theHarvester, ...).  Each runs
   as a binary when installed, or through a native equivalent when it is not, so
   the *method* is always available rather than the answer depending on which
   tools happen to be on the machine.

Everything returns the same record shape, carries provenance (which layer and
which tool produced it), and rolls up into one JSON + Markdown report with a
single risk score.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from logger import get_logger

logger = get_logger()

# ─────────────────────────────────────────────────────────────────────────────
# Module catalogue
# ─────────────────────────────────────────────────────────────────────────────
# (module id, label, category, kinds, cost, canonical result key, method note)

BUILTIN_MODULES: List[Dict[str, Any]] = [
    {"id": "domain_intel", "label": "RDAP registry + certificate transparency",
     "category": "dns", "kinds": ("domain", "url"), "cost": "fast",
     "key": "domain_intel", "method": "amass/subfinder passive layer, WHOIS replacement via RDAP"},
    {"id": "dns_enum", "label": "DNS records, brute force, AXFR, wildcard",
     "category": "dns", "kinds": ("domain",), "cost": "slow",
     "key": "dns_enum", "method": "dnsx/dnsrecon/fierce equivalent"},
    {"id": "dns_security", "label": "SPF, DMARC, DKIM, CAA, MTA-STS, DNSSEC",
     "category": "mail", "kinds": ("domain",), "cost": "fast",
     "key": "dns_security", "method": "mail auth posture analysis"},
    {"id": "whois", "label": "WHOIS / RDAP ownership",
     "category": "recon", "kinds": ("domain",), "cost": "fast",
     "key": "whois_extended", "method": "whois(1) equivalent, registry + registrar"},
    {"id": "certificate", "label": "TLS certificate, chain, CT logs",
     "category": "tls", "kinds": ("domain", "url"), "cost": "slow",
     "key": "certificate", "method": "openssl s_client + sslscan + crt.sh"},
    {"id": "http_headers", "label": "HTTP headers, redirects, cookies",
     "category": "web", "kinds": ("domain", "url"), "cost": "fast",
     "key": "http_headers", "method": "httpx/curl -I equivalent"},
    {"id": "technology", "label": "Technology and server fingerprint",
     "category": "web", "kinds": ("domain", "url"), "cost": "fast",
     "key": "technology", "method": "whatweb/wappalyzer equivalent"},
    {"id": "ip_intel", "label": "IP geolocation and ownership",
     "category": "recon", "kinds": ("domain", "ip"), "cost": "fast",
     "key": "ip_intelligence", "method": "ip-api + Team Cymru + RDAP"},
    {"id": "bgp", "label": "BGP prefix and ASN mapping",
     "category": "recon", "kinds": ("domain", "ip", "asn"), "cost": "fast",
     "key": "bgp_asn", "method": "Team Cymru origin ASN lookup"},
    {"id": "threat_intel", "label": "DNSBL and threat feeds",
     "category": "intel", "kinds": ("domain", "ip"), "cost": "slow",
     "key": "threat_intel", "method": "Spamhaus/URIBL/SURBL + OTX + abuse.ch"},
    {"id": "knowledge", "label": "Zero-key public knowledge sources",
     "category": "intel", "kinds": ("domain", "ip", "asn"), "cost": "fast",
     "key": "knowledge_sources", "method": "Shodan InternetDB + RIPEstat RPKI + GreyNoise + DShield + PeeringDB + Tor DNSEL"},
    {"id": "takeover", "label": "Subdomain takeover (CNAME analysis)",
     "category": "web", "kinds": ("domain",), "cost": "slow",
     "key": "subdomain_takeover", "method": "subzy/nuclei takeover templates"},
    {"id": "cloud", "label": "Cloud bucket discovery and attribution",
     "category": "cloud", "kinds": ("domain",), "cost": "slow",
     "key": "cloud_buckets", "method": "S3/GCS/Azure bucket enumeration"},
    {"id": "js", "label": "JavaScript endpoints and secrets",
     "category": "web", "kinds": ("domain", "url"), "cost": "fast",
     "key": "js_endpoints", "method": "katana/hakrawler link + secret extraction"},
    {"id": "github", "label": "GitHub org/repo recon and .git exposure",
     "category": "recon", "kinds": ("domain",), "cost": "fast",
     "key": "github_osint", "method": "GitHub API + /.git/HEAD probing"},
    {"id": "wayback", "label": "Wayback Machine history",
     "category": "recon", "kinds": ("domain",), "cost": "slow",
     "key": "wayback", "method": "gau/waybackurls equivalent"},
    {"id": "dorking", "label": "Google dork generation",
     "category": "intel", "kinds": ("domain",), "cost": "fast",
     "key": "google_dorking", "method": "dork corpus generator"},
    {"id": "ports", "label": "TCP port and service scan",
     "category": "recon", "kinds": ("domain", "ip"), "cost": "slow",
     "key": "port_scan", "method": "nmap/naabu equivalent (non-invasive)"},
    {"id": "waf", "label": "WAF detection",
     "category": "web", "kinds": ("domain", "url"), "cost": "fast",
     "key": "waf_detection", "method": "wafw00f equivalent"},
    {"id": "metadata", "label": "Public file metadata extraction",
     "category": "web", "kinds": ("domain",), "cost": "slow",
     "key": "metadata", "method": "metagoofil/foca equivalent"},
    {"id": "email", "label": "Email OSINT (breach, platforms, gravatar)",
     "category": "identity", "kinds": ("email",), "cost": "slow",
     "key": "email_osint", "method": "holehe/h8mail equivalent"},
    {"id": "phone", "label": "Phone OSINT (carrier, line type, spam)",
     "category": "identity", "kinds": ("phone",), "cost": "fast",
     "key": "phone_osint", "method": "phonenumbers + carrier lookup"},
    {"id": "username", "label": "Username enumeration across platforms",
     "category": "identity", "kinds": ("username", "email"), "cost": "slow",
     "key": "social_media", "method": "sherlock/maigret equivalent"},
    {"id": "leaks", "label": "Public leak and paste exposure",
     "category": "identity", "kinds": ("email", "username", "domain"), "cost": "slow",
     "key": "leak_check", "method": "psbdmp/leakcheck equivalent"},
]

CATEGORY_ORDER = ["recon", "dns", "web", "tls", "mail", "cloud", "intel", "identity", "external"]


# ─────────────────────────────────────────────────────────────────────────────
# Probe catalogue assembly
# ─────────────────────────────────────────────────────────────────────────────

def _load_extra_probes() -> List[Dict[str, Any]]:
    try:
        from probes_extra import PROBES

        return [
            {
                "id": p["id"],
                "label": p.get("label", p["id"]),
                "category": p.get("category", "web"),
                "kinds": tuple(p.get("kinds", ("domain",))),
                "cost": p.get("cost", "fast"),
                "method": p.get("method", ""),
                "layer": "probe",
                "func": p["func"],
                "needs_network": p.get("needs_network", True),
            }
            for p in PROBES
        ]
    except Exception as exc:  # probes layer is optional
        logger.warning(f"[WRAPPER] extra probes unavailable: {exc}")
        return []


def _load_external_tools() -> List[Dict[str, Any]]:
    try:
        from external_tools import TOOL_SPECS, detect_tools

        detected = {d["id"]: d for d in detect_tools()}
        out = []
        for tool_id, spec in TOOL_SPECS.items():
            info = detected.get(tool_id, {})
            out.append({
                "id": tool_id,
                "label": spec["name"],
                "category": "external",
                "kinds": tuple(spec.get("kinds", ("domain",))),
                "cost": spec.get("cost", "slow"),
                "method": spec.get("method", ""),
                "layer": "tool",
                "installed": bool(info.get("installed")),
                "native_fallback": bool(spec.get("native_fallback")),
                "func": None,  # dispatched through run_tool
            })
        return out
    except Exception as exc:
        logger.warning(f"[WRAPPER] external tool layer unavailable: {exc}")
        return []


def build_catalog() -> List[Dict[str, Any]]:
    """Every probe/tool available to the wrapper, across all three layers."""
    catalog: List[Dict[str, Any]] = []
    for entry in BUILTIN_MODULES:
        catalog.append(dict(entry, layer="builtin"))
    catalog.extend(_load_extra_probes())
    catalog.extend(_load_external_tools())
    return catalog


# ─────────────────────────────────────────────────────────────────────────────
# Execution
# ─────────────────────────────────────────────────────────────────────────────

def _classify(target: str) -> Dict[str, Any]:
    """Reuse the auto-mode classifier so both entry points agree."""
    try:
        from auto_mode import classify_target

        return classify_target(target)
    except Exception as exc:
        logger.warning(f"[WRAPPER] classifier unavailable: {exc}")
        return {"kind": "domain", "value": target, "domain": target,
                "confidence": "low", "notes": []}


def _run_builtin(module_id: str, target: str) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Execute one built-in module; return (record, canonical result payload)."""
    from cli import _run_module

    started = time.time()
    try:
        data = _run_module(module_id, target)
        status = str((data or {}).get("status", "ok")).lower()
        status = "ok" if status in ("ok", "success", "completed") else status
        return (
            {"status": status, "duration": round(time.time() - started, 2),
             "warnings": (data or {}).get("warnings") or [],
             "confidence": (data or {}).get("confidence", "medium"),
             "error": None, "mode": "native"},
            data,
        )
    except Exception as exc:
        return (
            {"status": "error", "duration": round(time.time() - started, 2),
             "warnings": [], "confidence": "low", "error": str(exc), "mode": "native"},
            None,
        )


def _run_probe(probe: Dict[str, Any], target: str, ctx: Dict[str, Any]) -> Dict[str, Any]:
    started = time.time()
    try:
        out = probe["func"](target, ctx) or {}
        return {
            "status": out.get("status", "ok"),
            "duration": round(time.time() - started, 2),
            "confidence": out.get("confidence", "medium"),
            "warnings": out.get("warnings") or [],
            "error": None,
            "data": out.get("data") or {},
            "findings_seed": out.get("findings_seed") or [],
        }
    except Exception as exc:
        return {"status": "error", "duration": round(time.time() - started, 2),
                "confidence": "low", "warnings": [], "error": str(exc), "data": {},
                "findings_seed": []}


def _run_external(tool_id: str, target: str, timeout: int) -> Dict[str, Any]:
    from external_tools import run_tool

    out = run_tool(tool_id, target, timeout=timeout)
    return {
        "status": out.get("status", "error"),
        "duration": out.get("duration", 0.0),
        "confidence": out.get("confidence", "medium"),
        "warnings": out.get("warnings") or [],
        "error": out.get("error"),
        "data": out.get("data"),
        "mode": out.get("mode"),
        "command": out.get("command"),
        "exit_code": out.get("exit_code"),
        "raw_excerpt": out.get("raw_excerpt", ""),
        "findings_seed": [],
    }


def run_wrapper(
    target: str,
    profile: str = "full",
    categories: Optional[List[str]] = None,
    include_external: bool = True,
    include_slow: bool = True,
    max_workers: int = 8,
    per_probe_timeout: int = 120,
    global_timeout: int = 600,
) -> Dict[str, Any]:
    """Run every applicable probe/tool for ``target`` and return one report.

    Args:
        target: domain, URL, IP, ASN, email, phone or username.
        profile: ``quick`` (fast+builtin only), ``full`` (default), ``deep`` (all).
        categories: restrict to these categories (e.g. ``["dns","web"]``).
        include_external: run the external-tool layer (binary or native fallback).
        include_slow: include probes marked cost=slow.
        max_workers: concurrency.
        per_probe_timeout: seconds handed to tools that accept a timeout.
        global_timeout: hard ceiling for the whole run.
    """
    started = time.time()
    profile = (profile or "full").lower()
    if profile == "quick":
        include_slow = False
        include_external = False

    classified = _classify(target)
    kind = classified.get("kind", "domain")
    value = classified.get("value", target)

    catalog = build_catalog()
    selected: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    for entry in catalog:
        if categories and entry["category"] not in categories:
            skipped.append({"id": entry["id"], "reason": "category filtered"})
            continue
        if entry["layer"] == "tool" and not include_external:
            skipped.append({"id": entry["id"], "reason": "external layer disabled"})
            continue
        if entry["layer"] == "tool" and not (entry.get("installed") or entry.get("native_fallback")):
            skipped.append({"id": entry["id"], "reason": "binary not installed and no native equivalent"})
            continue
        if not include_slow and entry.get("cost") == "slow":
            skipped.append({"id": entry["id"], "reason": "slow probe excluded by profile"})
            continue
        if kind not in entry.get("kinds", ()):
            skipped.append({"id": entry["id"], "reason": f"not applicable to a {kind} target"})
            continue
        selected.append(entry)

    ctx = {
        "domain": classified.get("domain") or (value if kind == "domain" else None),
        "url": value if kind in ("url", "domain") else None,
        "kind": kind,
        "timeout": 8,
    }

    records: Dict[str, Dict[str, Any]] = {}
    results: Dict[str, Any] = {}
    findings: List[Dict[str, Any]] = []

    def task(entry: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if entry["layer"] == "builtin":
            record, payload = _run_builtin(entry["id"], value)
            record.update({"id": entry["id"], "label": entry["label"],
                           "category": entry["category"], "layer": "builtin",
                           "method": entry.get("method", "")})
            return record, {"key": entry["key"], "payload": payload}
        if entry["layer"] == "probe":
            record = _run_probe(entry, value, ctx)
            record.update({"id": entry["id"], "label": entry["label"],
                           "category": entry["category"], "layer": "probe",
                           "method": entry.get("method", "")})
            return record, {}
        record = _run_external(entry["id"], value, per_probe_timeout)
        record.update({"id": entry["id"], "label": entry["label"],
                       "category": "external", "layer": "tool",
                       "method": entry.get("method", "")})
        return record, {}

    pool = ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(selected) or 1)))
    # Modules still use print() for progress. Capture stdout for the duration of
    # the run so `--json` emits clean JSON and the wrapper's own output is not
    # buried in module chatter. The tail is kept in the report for debugging.
    import contextlib
    import io

    captured = io.StringIO()
    futures = {}
    not_done = set()
    try:
        with contextlib.redirect_stdout(captured):
            futures = {pool.submit(task, entry): entry for entry in selected}
            done, not_done = wait(futures, timeout=global_timeout)
            for future in done:
                entry = futures[future]
                try:
                    record, extra = future.result()
                except Exception as exc:
                    record = {"id": entry["id"], "label": entry["label"],
                              "category": entry["category"], "layer": entry["layer"],
                              "status": "error", "error": str(exc), "duration": 0.0,
                              "warnings": [], "confidence": "low",
                              "method": entry.get("method", "")}
                    extra = {}
                records[entry["id"]] = record
                if extra.get("payload") is not None:
                    results[extra["key"]] = extra["payload"]
                for seed in record.get("findings_seed") or []:
                    findings.append({
                        "category": record["category"],
                        "severity": seed.get("severity", "LOW"),
                        "confidence": seed.get("confidence", "medium"),
                        "title": seed.get("title", record["label"]),
                        "detail": seed.get("detail", ""),
                        "evidence": seed.get("evidence") or [],
                        "source": f"probe:{record['id']}",
                    })
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    module_output = captured.getvalue()

    for future in not_done:
        entry = futures[future]
        records[entry["id"]] = {
            "id": entry["id"], "label": entry["label"], "category": entry["category"],
            "layer": entry["layer"], "status": "timeout", "duration": global_timeout,
            "warnings": ["global timeout reached"], "confidence": "low",
            "error": f"exceeded global timeout of {global_timeout}s",
            "method": entry.get("method", ""),
        }

    # Roll the built-in module payloads through the risk engine, then merge the
    # probe findings on top so everything is scored by the same model.
    risk: Dict[str, Any] = {"score": 0, "level": "LOW", "breakdown": {}, "findings": []}
    if results:
        try:
            from calculate_risk import calculate_risk_score

            risk = calculate_risk_score(results)
        except Exception as exc:
            logger.warning(f"[WRAPPER] risk scoring failed: {exc}")
    merged = list(risk.get("findings") or []) + findings
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    merged.sort(key=lambda f: (order.get(str(f.get("severity", "INFO")).upper(), 5),
                               str(f.get("title", ""))))

    entities = _extract_entities(results, records)
    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for record in records.values():
        by_category.setdefault(record["category"], []).append(record)

    statuses = [r.get("status") for r in records.values()]
    report = {
        "target": value,
        "raw_target": target,
        "profile": profile,
        "classification": classified,
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration": round(time.time() - started, 2),
        "summary": {
            "probes_selected": len(selected),
            "probes_run": len(records),
            "ok": statuses.count("ok"),
            "empty": statuses.count("empty"),
            "error": statuses.count("error"),
            "timeout": statuses.count("timeout"),
            "unavailable": statuses.count("unavailable"),
            "external_installed": sum(1 for e in selected if e["layer"] == "tool" and e.get("installed")),
            "external_native": sum(1 for e in selected if e["layer"] == "tool" and not e.get("installed")),
            "risk_score": risk.get("score", 0),
            "risk_level": risk.get("level", "LOW"),
            "findings": len(merged),
        },
        "findings": merged,
        "risk": {"score": risk.get("score", 0), "level": risk.get("level", "LOW"),
                 "breakdown": risk.get("breakdown", {})},
        "sections": {cat: by_category.get(cat, []) for cat in CATEGORY_ORDER},
        "entities": entities,
        "skipped": skipped,
        "warnings": sorted({w for r in records.values() for w in (r.get("warnings") or [])}),
        "module_output_excerpt": module_output[-4000:] if module_output else "",
        "results": results,
    }
    if include_external:
        try:
            from external_tools import detect_tools

            report["tool_inventory"] = detect_tools()
        except Exception:
            report["tool_inventory"] = []
    return report


def _extract_entities(results: Dict[str, Any], records: Dict[str, Any]) -> Dict[str, List[str]]:
    """Collect pivotable entities from every layer."""
    entities: Dict[str, set] = {
        "subdomains": set(), "ips": set(), "asns": set(), "emails": set(),
        "urls": set(), "certificates": set(), "buckets": set(),
    }

    dns_enum = results.get("dns_enum") or {}
    for sub in dns_enum.get("subdomains") or []:
        if isinstance(sub, dict) and sub.get("subdomain"):
            entities["subdomains"].add(sub["subdomain"])
        elif isinstance(sub, str):
            entities["subdomains"].add(sub)
    for ip in dns_enum.get("dns_records", {}).get("A") or []:
        entities["ips"].add(str(ip))

    domain_intel = results.get("domain_intel") or {}
    for sub in (domain_intel.get("ct") or {}).get("subdomains") or []:
        entities["subdomains"].add(sub)

    bgp = results.get("bgp_asn") or {}
    for mapping in bgp.get("mappings") or []:
        if mapping.get("ip"):
            entities["ips"].add(mapping["ip"])
        if mapping.get("asn"):
            entities["asns"].add(mapping["asn"])

    ip_intel = results.get("ip_intelligence") or {}
    if ip_intel.get("ip_address"):
        entities["ips"].add(ip_intel["ip_address"])
    asn = (ip_intel.get("asn_info") or {}).get("asn")
    if asn:
        entities["asns"].add(asn)

    cert = results.get("certificate") or {}
    for sub in cert.get("subdomains_from_certs") or []:
        entities["subdomains"].add(sub)
    for log in cert.get("transparency_logs") or []:
        for name in str(log.get("name_value") or "").splitlines():
            if name.strip():
                entities["subdomains"].add(name.strip().lstrip("*."))

    for bucket in (results.get("cloud_buckets") or {}).get("buckets") or []:
        if bucket.get("bucket"):
            entities["buckets"].add(f"{bucket.get('provider')}:{bucket.get('bucket')}")

    email = results.get("email_osint") or {}
    if (email.get("summary") or {}).get("email"):
        entities["emails"].add(email["summary"]["email"])

    js = results.get("js_endpoints") or {}
    for ep in js.get("endpoints") or []:
        entities["urls"].add(str(ep))

    # Probe layer contributes pivotable artifacts too.
    for record in records.values():
        data = record.get("data") or {}
        if not isinstance(data, dict):
            continue
        for san in data.get("san_dns_names") or []:
            entities["subdomains"].add(str(san))
        for url in data.get("sample_urls") or []:
            entities["urls"].add(str(url))
        if data.get("favicon_sha256"):
            entities["certificates"].add(f"favicon:{data['favicon_sha256'][:16]}")

    return {key: sorted(value) for key, value in entities.items() if value}


# ─────────────────────────────────────────────────────────────────────────────
# Rendering
# ─────────────────────────────────────────────────────────────────────────────

def _md_table(headers: List[str], rows: List[List[Any]]) -> List[str]:
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def render_markdown(report: Dict[str, Any]) -> str:
    summary = report["summary"]
    lines: List[str] = [
        f"# IntelCore Wrapper Report: `{report['target']}`",
        "",
        f"- **Generated:** {report['generated']}",
        f"- **Target type:** {report['classification'].get('kind')} "
        f"(confidence: {report['classification'].get('confidence')})",
        f"- **Profile:** {report['profile']}",
        f"- **Risk:** **{summary['risk_score']}/100 ({summary['risk_level']})**",
        f"- **Probes:** {summary['probes_run']} run "
        f"({summary['ok']} ok, {summary['empty']} empty, {summary['error']} error, "
        f"{summary['timeout']} timeout)",
        f"- **External tools:** {summary['external_installed']} installed binary(ies), "
        f"{summary['external_native']} running through native equivalents",
        f"- **Duration:** {report['duration']}s",
        "",
    ]

    if report.get("tool_inventory"):
        lines += ["## Tool Inventory", ""]
        rows = []
        for tool in report["tool_inventory"]:
            rows.append([
                tool.get("name"), tool.get("binary") or "-",
                "installed" if tool.get("installed") else "native fallback",
                tool.get("version") or "-",
                tool.get("method") or "",
            ])
        lines += _md_table(["Tool", "Binary", "Mode", "Version", "Method"], rows)
        lines.append("")

    lines += ["## Findings", ""]
    if report["findings"]:
        rows = [[f.get("severity"), f.get("confidence"), f.get("category"),
                 f.get("title"), f.get("source", "")] for f in report["findings"]]
        lines += _md_table(["Severity", "Confidence", "Category", "Finding", "Source"], rows)
    else:
        lines.append("_No findings._")
    lines.append("")

    lines += ["## Probe Results", ""]
    for category in CATEGORY_ORDER:
        records = report["sections"].get(category) or []
        if not records:
            continue
        lines += [f"### {category.upper()}", ""]
        rows = [[r.get("label"), r.get("layer"), r.get("status"),
                 r.get("mode") or "-", f"{r.get('duration', 0)}s"] for r in sorted(records, key=lambda x: x["id"])]
        lines += _md_table(["Probe", "Layer", "Status", "Mode", "Time"], rows)
        lines.append("")

    entities = report.get("entities") or {}
    if entities:
        lines += ["## Entities", ""]
        for key, values in entities.items():
            sample = ", ".join(values[:12])
            more = f" (+{len(values) - 12} more)" if len(values) > 12 else ""
            lines.append(f"- **{key}** ({len(values)}): {sample}{more}")
        lines.append("")

    if report.get("skipped"):
        lines += ["## Skipped", ""]
        for item in report["skipped"][:40]:
            lines.append(f"- `{item['id']}` - {item['reason']}")
        lines.append("")

    if report.get("warnings"):
        lines += ["## Warnings", ""]
        for warning in report["warnings"][:40]:
            lines.append(f"- {warning}")
        lines.append("")

    return "\n".join(lines)


def _run_quiet(fn, quiet: bool = True):
    """Run ``fn`` with the logger muted unless the caller asked for chatter.

    Modules log through a StreamHandler bound to the original stdout, so
    ``redirect_stdout`` alone does not silence them; the logging level has to be
    raised as well or ``--json`` output would be interleaved with INFO lines.
    """
    import logging

    if not quiet:
        return fn()
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        return fn()
    finally:
        logging.disable(previous)


def save_report(report: Dict[str, Any], out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in str(report["target"]))[:80]
    json_path = out_dir / f"{safe}_wrapper.json"
    md_path = out_dir / f"{safe}_wrapper.md"
    json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(md_path)}


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="intelcore-wrapper",
        description="Run every probe and every external OSINT tool method in one pass",
    )
    parser.add_argument("target", help="domain, URL, IP, ASN, email, phone or username")
    parser.add_argument("--profile", choices=["quick", "full", "deep"], default="full",
                        help="quick = fast built-ins; full = everything applicable (default); deep = all")
    parser.add_argument("--categories", default=None,
                        help="comma separated subset: recon,dns,web,tls,mail,cloud,intel,identity,external")
    parser.add_argument("--no-external", action="store_true", help="skip the external tool layer")
    parser.add_argument("--workers", type=int, default=8, help="concurrency (default 8)")
    parser.add_argument("--out", default="reports", help="output directory (default reports)")
    parser.add_argument("--json", action="store_true", help="print the report JSON instead of a summary")
    parser.add_argument("--verbose", action="store_true", help="keep module logging/progress output")
    args = parser.parse_args(argv)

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
    paths = save_report(report, Path(args.out))

    if args.json:
        print(json.dumps(report, indent=2, default=str))
        return 0

    summary = report["summary"]
    print()
    print("=" * 78)
    print(f" INTELCORE WRAPPER   target: {report['target']} ({report['classification'].get('kind')})")
    print("=" * 78)
    print(f" risk        {summary['risk_score']}/100  {summary['risk_level']}")
    print(f" probes      {summary['probes_run']} run  ok={summary['ok']} empty={summary['empty']} "
          f"error={summary['error']} timeout={summary['timeout']}")
    print(f" tools       {summary['external_installed']} installed, "
          f"{summary['external_native']} via native equivalent")
    print(f" duration    {report['duration']}s")
    print()
    if report["findings"]:
        print(f" FINDINGS ({len(report['findings'])})")
        for finding in report["findings"][:20]:
            print(f"   {finding['severity']:<8} {finding['confidence']:<6} "
                  f"{finding['category']:<9} {str(finding['title'])[:70]}")
    else:
        print(" FINDINGS    none")
    print()
    print(f" report      {paths['markdown']}")
    print(f" json        {paths['json']}")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
