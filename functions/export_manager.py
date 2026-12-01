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
    _add_node(root_id, target, "domain", risk_level)

    # IPs & ASNs from bgp_asn or ip_intelligence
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

    # Subdomains from certificate / dns
    certs = scan_data.get("certificate") or scan_data.get("certificates") or {}
    subdomains: List[str] = []
    if isinstance(certs, dict):
        subdomains.extend(certs.get("subdomains", []))
    elif isinstance(certs, list):
        for c in certs:
            if isinstance(c, dict):
                subdomains.extend(c.get("subdomains", []))
    for sub in sorted(set(subdomains))[:20]:
        sub_id = f"sub:{sub}"
        _add_node(sub_id, sub, "subdomain")
        _add_edge(root_id, sub_id, "has_subdomain")

    # Cloud buckets
    cloud = scan_data.get("cloud_buckets") or {}
    for bucket in cloud.get("buckets", [])[:15]:
        b_name = f"{bucket.get('provider')}:{bucket.get('bucket')}"
        b_id = f"bucket:{b_name}"
        b_risk = "CRITICAL" if bucket.get("status") == "PUBLIC_LISTABLE" else "INFO"
        _add_node(b_id, b_name, "cloud_bucket", b_risk)
        _add_edge(root_id, b_id, "cloud_asset")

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


def _collect_findings_rows(scan_data: Dict[str, Any]) -> List[Tuple[str, str, str, str]]:
    """Return normalized (category, severity, title, detail) rows across modules."""
    rows: List[Tuple[str, str, str, str]] = []
    risk = scan_data.get("risk_score") or {}
    for factor in risk.get("factors", []):
        sev = "CRITICAL" if "[CRITICAL]" in factor else "HIGH" if "[WARN]" in factor else "INFO"
        rows.append(("RiskFactor", sev, factor, ""))

    for gap in (scan_data.get("correlations") or {}).get("security_gaps", []):
        rows.append((gap.get("category", "Gap"), gap.get("severity", "MEDIUM"), gap.get("finding", ""), ""))

    for bucket in (scan_data.get("cloud_buckets") or {}).get("buckets", []):
        sev = "CRITICAL" if bucket.get("status") == "PUBLIC_LISTABLE" else "INFO"
        rows.append(("CloudBucket", sev, f"{bucket.get('provider')}://{bucket.get('bucket')}", bucket.get("url", "")))

    for secret in (scan_data.get("js_endpoints") or {}).get("potential_secrets", []):
        rows.append(("JSSecret", "CRITICAL", secret.get("type", "Secret"), secret.get("source", "")))

    gh = scan_data.get("github_osint") or {}
    for path in gh.get("exposed_git_paths", []):
        rows.append(("GitExposure", "CRITICAL", "Exposed .git artifact", path))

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
        "| Category | Severity | Finding | Detail |",
        "|----------|----------|---------|--------|",
    ]
    if rows:
        for cat, sev, title, detail in rows:
            lines.append(f"| {cat} | {sev} | {title} | {detail} |")
    else:
        lines.append("| Summary | INFO | No significant risk factors detected | - |")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def export_csv(scan_data: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = _collect_findings_rows(scan_data)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["target", "category", "severity", "finding", "detail"])
        target = scan_data.get("target", "unknown")
        for cat, sev, title, detail in rows:
            writer.writerow([target, cat, sev, title, detail])
    return output_path


def export_sarif(scan_data: Dict[str, Any], output_path: Path) -> Path:
    """Export findings in SARIF v2.1.0 format for CI/CD and SIEM integration."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = _collect_findings_rows(scan_data)
    target = scan_data.get("target", "unknown")

    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note", "LOW": "note"}
    results = []
    for idx, (cat, sev, title, detail) in enumerate(rows, start=1):
        results.append({
            "ruleId": f"INTELCORE-{cat.upper()}-{idx}",
            "level": level_map.get(sev, "note"),
            "message": {"text": f"{title}" + (f" ({detail})" if detail else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": detail or f"https://{target}"}}}],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "IntelCore-OSINT",
                    "version": "2.0.0",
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
    graph_json = json.dumps(graph)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IntelCore Entity Graph - {target}</title>
<style>
  body {{ margin:0; background:#0b1020; color:#e2e8f0; font-family:system-ui,sans-serif; overflow:hidden; }}
  header {{ padding:12px 20px; background:#111827; border-bottom:1px solid #1f2937; display:flex; justify-content:space-between; align-items:center; }}
  .badge {{ background:#1e293b; padding:4px 10px; border-radius:999px; font-size:12px; color:#38bdf8; }}
  svg {{ width:100vw; height:calc(100vh - 50px); display:block; }}
  .node text {{ fill:#e2e8f0; font-size:11px; pointer-events:none; }}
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
const colors = {{ domain:'#38bdf8', ip:'#22c55e', asn:'#a855f7', subdomain:'#60a5fa', cloud_bucket:'#f59e0b', github_repo:'#ec4899', api_endpoint:'#14b8a6', email:'#f43f5e' }};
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
  line.setAttribute('stroke', '#334155'); line.setAttribute('stroke-width', '1.5');
  svg.appendChild(line);
}});
data.nodes.forEach(n => {{
  const p = pos[n.id];
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  g.setAttribute('class', 'node');
  const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  c.setAttribute('cx', p.x); c.setAttribute('cy', p.y);
  c.setAttribute('r', n.group === 'domain' ? 18 : 10);
  c.setAttribute('fill', n.risk === 'CRITICAL' ? '#ef4444' : (colors[n.group] || '#64748b'));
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
