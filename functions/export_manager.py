"""Multi-format export manager (JSON, Markdown, CSV, SARIF 2.1.0, Interactive Entity Graph) for IntelCore-OSINT."""

import csv
import datetime
import html
import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


def build_entity_graph(scan_data: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Build a node/edge graph of discovered OSINT entities from scan results."""
    target = scan_data.get("target", "unknown")
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, str]] = []
    seen_nodes: Set[str] = set()

    def _add_node(node_id: str, label: str, group: str, risk: str = "INFO") -> None:
        if node_id not in seen_nodes:
            seen_nodes.add(node_id)
            nodes.append({"id": node_id, "label": label, "group": group, "risk": risk})

    def _add_edge(src: str, dst: str, rel: str) -> None:
        edges.append({"source": src, "target": dst, "relation": rel})

    root_id = f"domain:{target}"
    risk_level = (scan_data.get("risk_score") or {}).get("level", "LOW")
    # An IP/ASN target is not a domain; label the root honestly so the graph does
    # not claim a domain node for an address.
    try:
        import ipaddress

        _is_ip = ipaddress.ip_address(str(target)) is not None
    except ValueError:
        _is_ip = str(target).upper().startswith("AS") and str(target)[2:].isdigit()
    root_group = "ip" if _is_ip else "domain"
    if str(target).upper().startswith("AS") and str(target)[2:].isdigit():
        root_group = "asn"
        root_id = f"asn:{target}"
    _add_node(root_id, target, root_group, risk_level)

    # IPs & ASNs from bgp_asn, ip_intelligence, or dns_enum
    bgp = scan_data.get("bgp_asn") or {}
    for mapping in bgp.get("mappings", [])[:15]:
        ip = mapping.get("ip")
        if ip:
            ip_id = f"ip:{ip}"
            _add_node(ip_id, ip, "ip")
            _add_edge(root_id, ip_id, "resolves_to")
            asn = mapping.get("asn")
            if asn:
                asn_label = f"{asn} ({mapping.get('as_name', '')[:24]})".strip()
                asn_id = f"asn:{asn}"
                _add_node(asn_id, asn_label, "asn")
                _add_edge(ip_id, asn_id, "announced_by")

    ip_intel = scan_data.get("ip_intelligence") or {}
    if isinstance(ip_intel, dict) and ip_intel.get("ip_address"):
        ip = ip_intel["ip_address"]
        ip_id = f"ip:{ip}"
        _add_node(ip_id, ip, "ip")
        _add_edge(root_id, ip_id, "resolves_to")

    ks = scan_data.get("knowledge_sources") or {}
    if isinstance(ks, dict) and ks.get("ip"):
        ks_ip = ks["ip"]
        ks_ip_id = f"ip:{ks_ip}"
        _add_node(ks_ip_id, ks_ip, "ip")
        if ks_ip_id != root_id:
            _add_edge(root_id, ks_ip_id, "resolves_to")
        ks_asn = ks.get("asn")
        if ks_asn:
            pdb_name = (ks.get("peeringdb") or {}).get("name") or ""
            asn_lbl = f"{ks_asn} ({pdb_name[:24]})".strip() if pdb_name else ks_asn
            asn_id = f"asn:{ks_asn}"
            _add_node(asn_id, asn_lbl, "asn")
            _add_edge(ks_ip_id, asn_id, "announced_by")

    # Subdomains from certificate, dns_enum, or subdomain_takeover
    certs = scan_data.get("certificate") or scan_data.get("certificates") or {}
    subdomains: List[str] = []
    if isinstance(certs, dict):
        subdomains.extend(certs.get("subdomains", []))
        subdomains.extend(certs.get("subdomains_from_certs", []))
    elif isinstance(certs, list):
        for c in certs:
            if isinstance(c, dict):
                subdomains.extend(c.get("subdomains", []))
    dns_enum = scan_data.get("dns_enum") or {}
    if isinstance(dns_enum, dict):
        for s in dns_enum.get("subdomains", []):
            if isinstance(s, dict) and s.get("subdomain"):
                subdomains.append(s["subdomain"])
            elif isinstance(s, str):
                subdomains.append(s)
    domain_intel = scan_data.get("domain_intel") or {}
    if isinstance(domain_intel, dict):
        subdomains.extend((domain_intel.get("ct") or {}).get("subdomains") or [])
    for sub in sorted(set(subdomains))[:20]:
        sub_id = f"sub:{sub}"
        _add_node(sub_id, sub, "subdomain")
        _add_edge(root_id, sub_id, "has_subdomain")

    # Cloud buckets - only attributed buckets are presented as the target's assets.
    cloud = scan_data.get("cloud_buckets") or {}
    for bucket in cloud.get("buckets", [])[:15]:
        b_name = f"{bucket.get('provider')}:{bucket.get('bucket')}"
        b_id = f"bucket:{b_name}"
        attribution = bucket.get("attribution", "unverified")
        if attribution == "confirmed":
            b_risk = "CRITICAL" if bucket.get("status") == "PUBLIC_LISTABLE" else "HIGH"
            relation = "cloud_asset"
        elif attribution == "probable":
            b_risk = "LOW"
            relation = "possible_cloud_asset"
        else:
            b_risk = "INFO"
            relation = "unrelated_bucket_name_match"
        _add_node(b_id, f"{b_name} ({attribution})", "cloud_bucket", b_risk)
        _add_edge(root_id, b_id, relation)

    # GitHub repositories
    gh = scan_data.get("github_osint") or {}
    for repo in gh.get("repositories", [])[:10]:
        r_name = repo.get("full_name", "")
        if r_name:
            r_id = f"repo:{r_name}"
            _add_node(r_id, r_name, "github_repo")
            _add_edge(root_id, r_id, "mentioned_in")

    # JS endpoints
    js_scan = scan_data.get("js_endpoints") or {}
    for ep in js_scan.get("endpoints", [])[:12]:
        ep_id = f"api:{ep}"
        _add_node(ep_id, ep, "api_endpoint")
        _add_edge(root_id, ep_id, "exposes_api")

    # Breached emails
    for breach in (scan_data.get("breaches") or {}).get("results", [])[:15]:
        email = breach.get("email")
        if email:
            e_id = f"email:{email}"
            e_risk = "CRITICAL" if breach.get("is_pwned") else "LOW"
            _add_node(e_id, email, "email", e_risk)
            _add_edge(root_id, e_id, "associated_email")

    return {"nodes": nodes, "edges": edges}


def _collect_findings_rows(scan_data: Dict[str, Any]) -> List[Tuple[str, str, str, str, str]]:
    """Return normalized ``(category, severity, confidence, title, detail)`` rows.

    Prefers the unified ``findings`` list (which carries confidence and
    provenance).  Falls back to scraping individual module payloads so that
    historical scan records still export correctly.
    """
    rows: List[Tuple[str, str, str, str, str]] = []

    findings = scan_data.get("findings") or (scan_data.get("risk_score") or {}).get("findings") or []
    if findings:
        for finding in findings:
            rows.append((
                str(finding.get("category", "Finding")),
                str(finding.get("severity", "INFO")),
                str(finding.get("confidence", "low")),
                str(finding.get("title", "")),
                str(finding.get("detail") or "; ".join(finding.get("evidence") or [])),
            ))
        return rows

    # ── Legacy fallback ──────────────────────────────────────────────────────
    risk = scan_data.get("risk_score") or {}
    for factor in risk.get("factors", []):
        sev = "CRITICAL" if "[CRITICAL]" in factor else "HIGH" if "[WARN]" in factor else "INFO"
        rows.append(("RiskFactor", sev, "medium", factor, ""))

    for gap in (scan_data.get("correlations") or {}).get("security_gaps", []):
        rows.append((gap.get("category", "Gap"), gap.get("severity", "MEDIUM"), "medium",
                     gap.get("finding", ""), ""))

    cloud = scan_data.get("cloud_buckets") or {}
    for bucket in cloud.get("buckets", []):
        attribution = bucket.get("attribution", "unverified")
        if attribution == "confirmed":
            sev = "CRITICAL" if bucket.get("status") == "PUBLIC_LISTABLE" else "HIGH"
        elif attribution == "probable":
            sev = "LOW"
        else:
            sev = "INFO"
        rows.append((
            "CloudBucket", sev, bucket.get("confidence", "low"),
            f"{bucket.get('provider')}://{bucket.get('bucket')}",
            "; ".join(bucket.get("evidence") or [bucket.get("url", "")]),
        ))

    for secret in (scan_data.get("js_endpoints") or {}).get("potential_secrets", []):
        rows.append(("JSSecret", "CRITICAL", "high", secret.get("type", "Secret"), secret.get("source", "")))

    gh = scan_data.get("github_osint") or {}
    for path in gh.get("exposed_git_paths", []):
        rows.append(("GitExposure", "CRITICAL", "high", "Exposed .git artifact", path))

    dns_sec = scan_data.get("dns_security") or {}
    for issue in dns_sec.get("all_issues", []):
        rows.append(("DNSSecurity", "MEDIUM", "high", issue, dns_sec.get("security_grade", "")))

    for hdr in ((scan_data.get("http_headers") or {}).get("security_headers") or {}).get("missing", []):
        rows.append(("HTTPHeaders", "LOW", "high", f"Missing header: {hdr}", ""))

    takeover = scan_data.get("subdomain_takeover") or {}
    for f in takeover.get("findings", []):
        verdict = f.get("verdict")
        sev = "CRITICAL" if verdict == "CONFIRMED" else "HIGH" if verdict == "DANGLING" else "LOW"
        rows.append((f"Takeover/{verdict or 'INFO'}", sev, f.get("confidence", "low"),
                     f"{f.get('subdomain')} -> {f.get('cname_target')}", f.get("risk_reason", "")))

    return rows


def export_json(scan_data: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(scan_data, indent=2, default=str), encoding="utf-8")
    return output_path


def export_markdown(scan_data: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    target = scan_data.get("target", "unknown")
    risk = scan_data.get("risk_score") or {}
    rows = _collect_findings_rows(scan_data)
    graph = build_entity_graph(scan_data)

    lines = [
        f"# IntelCore OSINT Report: `{target}`",
        "",
        f"- **Generated:** {datetime.datetime.now().isoformat(timespec='seconds')}",
        f"- **Scan Type:** {scan_data.get('scan_type', 'full')}",
        f"- **Risk Score:** **{risk.get('score', 0)}/100 ({risk.get('level', 'LOW')})**",
        f"- **Modules Completed:** {scan_data.get('modules_completed', 0)}/{scan_data.get('modules_total', 0)}",
        f"- **Mapped Entities:** {len(graph['nodes'])} nodes, {len(graph['edges'])} relationships",
        "",
        "## Key Findings & Risk Factors",
        "",
        "| Category | Severity | Confidence | Finding | Detail |",
        "|----------|----------|------------|---------|--------|",
    ]
    if rows:
        def _md_cell(val: Any) -> str:
            return str(val or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")

        for cat, sev, conf, title, detail in rows:
            lines.append(f"| {_md_cell(cat)} | {_md_cell(sev)} | {_md_cell(conf)} | {_md_cell(title)} | {_md_cell(detail)} |")
    else:
        lines.append("| Summary | INFO | - | No significant risk factors detected | - |")

    # Autonomous mode adds a plan and ready-to-apply remediation.
    plan = scan_data.get("auto_plan") or {}
    if plan:
        profile = scan_data.get("auto_profile") or {}
        lines += [
            "",
            "## Autonomous Plan",
            "",
            f"- Interpreted as: **{profile.get('kind', 'unknown')}** "
            f"(confidence: {profile.get('confidence', 'low')})",
            f"- Modules executed: **{plan.get('step_count', 0)}**",
            "",
        ]
        for step in plan.get("steps") or []:
            lines.append(f"- `{step.get('id')}` - {step.get('label')}: {step.get('reason')}")
        for skip in plan.get("skipped") or []:
            lines.append(f"- _skipped_ `{skip.get('id')}` - {skip.get('reason')}")

    actions = scan_data.get("actions") or []
    if actions:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        lines += ["", "## Remediation (auto-generated)", ""]
        for idx, action in enumerate(sorted(actions, key=lambda a: order.get(a.get("severity"), 9)), 1):
            lines += [
                f"### {idx}. [{action.get('severity')}] {action.get('title')}",
                "",
                f"**Why:** {action.get('why')}",
                "",
                "```",
                str(action.get("fix", "")),
                "```",
                "",
                f"**Verify:** `{action.get('verify')}`",
                "",
            ]

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def export_csv(scan_data: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = _collect_findings_rows(scan_data)
    # utf-8-sig: Excel on Windows assumes the ANSI code page for plain UTF-8 CSV,
    # which turns an en dash in a finding into mojibake. The BOM fixes that.
    with output_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["target", "category", "severity", "confidence", "finding", "detail"])
        target = scan_data.get("target", "unknown")
        for cat, sev, conf, title, detail in rows:
            writer.writerow([target, cat, sev, conf, title, detail])
    return output_path


def export_sarif(scan_data: Dict[str, Any], output_path: Path) -> Path:
    """Export findings in SARIF v2.1.0 format for CI/CD and SIEM integration."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = _collect_findings_rows(scan_data)
    target = scan_data.get("target", "unknown")

    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note", "LOW": "note"}
    results = []
    for idx, (cat, sev, conf, title, detail) in enumerate(rows, start=1):
        results.append({
            "ruleId": f"INTELCORE-{cat.upper()}-{idx}",
            "level": level_map.get(sev, "note"),
            "message": {"text": f"{title}" + (f" ({detail})" if detail else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": detail or f"https://{target}"}}}],
            "properties": {"severity": sev, "confidence": conf},
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "IntelCore-OSINT",
                    "version": "2.3.0",
                    "informationUri": "https://github.com/Kartavyajoshi/IntelCore-OSINT",
                }
            },
            "results": results,
        }],
    }
    output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return output_path


def export_graph_html(scan_data: Dict[str, Any], output_path: Path) -> Path:
    """Export a self-contained interactive SVG entity relationship graph HTML file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    graph = build_entity_graph(scan_data)
    target = html.escape(str(scan_data.get("target", "unknown")))
    graph_json = json.dumps(graph).replace("</", "<\\/")

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IntelCore Entity Graph - {target}</title>
<style>
  body {{ margin:0; background:#0b0b0b; color:#e6e6e6; font-family:system-ui,sans-serif; overflow:hidden; }}
  header {{ padding:12px 20px; background:#111111; border-bottom:1px solid #1c1c1c; display:flex; justify-content:space-between; align-items:center; }}
  .badge {{ background:#1a1a1a; padding:4px 10px; border-radius:999px; font-size:12px; color:#b8b8b8; }}
  svg {{ width:100vw; height:calc(100vh - 50px); display:block; }}
  .node text {{ fill:#e6e6e6; font-size:11px; pointer-events:none; }}
</style>
</head>
<body>
<header>
  <strong>IntelCore OSINT Entity Graph &mdash; {target}</strong>
  <span class="badge">{len(graph['nodes'])} entities &bull; {len(graph['edges'])} links</span>
</header>
<svg id="graph"></svg>
<script>
const data = {graph_json};
const svg = document.getElementById('graph');
const W = window.innerWidth, H = window.innerHeight - 50;
const colors = {{ domain:'#b8b8b8', ip:'#4a4a4a', asn:'#8a8a8a', subdomain:'#6e6e6e', cloud_bucket:'#8f8f8f', github_repo:'#787878', api_endpoint:'#a8a8a8', email:'#c4c4c4' }};
const pos = {{}};
const cx = W / 2, cy = H / 2;
data.nodes.forEach((n, i) => {{
  if (i === 0) {{ pos[n.id] = {{ x: cx, y: cy }}; }}
  else {{
    const angle = (2 * Math.PI * i) / Math.max(1, data.nodes.length - 1);
    const r = Math.min(W, H) * (n.group === 'asn' ? 0.40 : 0.30);
    pos[n.id] = {{ x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) }};
  }}
}});
data.edges.forEach(e => {{
  const s = pos[e.source], t = pos[e.target];
  if (!s || !t) return;
  const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
  line.setAttribute('x1', s.x); line.setAttribute('y1', s.y);
  line.setAttribute('x2', t.x); line.setAttribute('y2', t.y);
  line.setAttribute('stroke', '#262626'); line.setAttribute('stroke-width', '1.5');
  svg.appendChild(line);
}});
data.nodes.forEach(n => {{
  const p = pos[n.id];
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  g.setAttribute('class', 'node');
  const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  c.setAttribute('cx', p.x); c.setAttribute('cy', p.y);
  c.setAttribute('r', n.group === 'domain' ? 18 : 10);
  c.setAttribute('fill', n.risk === 'CRITICAL' ? '#f2f2f2' : (colors[n.group] || '#6b6b6b'));
  const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  t.setAttribute('x', p.x + 14); t.setAttribute('y', p.y + 4);
  t.textContent = n.label;
  g.appendChild(c); g.appendChild(t);
  svg.appendChild(g);
}});
</script>
</body>
</html>"""
    output_path.write_text(page, encoding="utf-8")
    return output_path
