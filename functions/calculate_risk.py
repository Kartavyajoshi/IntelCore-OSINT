"""Composite risk scoring engine for IntelCore-OSINT scan results."""

import datetime
from typing import Any, Dict, List


def calculate_risk_score(data: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate a 0-100 composite risk score and factor breakdown from scan data.

    Args:
        data: Aggregated scan results dictionary from ScanOrchestrator.

    Returns:
        Dictionary with keys ``score`` (int 0-100), ``level`` (LOW/MEDIUM/HIGH/CRITICAL),
        ``factors`` (list of human-readable factor strings), and ``breakdown`` (per-category points).
    """
    score = 0
    factors: List[str] = []
    breakdown: Dict[str, int] = {}

    def _add(category: str, points: int, message: str) -> None:
        nonlocal score
        if points > 0:
            score += points
            breakdown[category] = breakdown.get(category, 0) + points
        factors.append(message)

    try:
        # 1. WAF Detection
        waf_results = (data.get("waf") or {}).get("results", [])
        unprotected = sum(1 for r in waf_results if isinstance(r, dict) and not r.get("has_waf"))
        if unprotected > 0:
            _add("waf", 25, f"[WARN] {unprotected} endpoint(s) without WAF protection")

        # 2. Breaches (LeakCheck)
        breaches = (data.get("breaches") or {}).get("results", [])
        pwned = [b for b in breaches if isinstance(b, dict) and b.get("is_pwned")]
        if pwned:
            critical_count = sum(1 for b in pwned if b.get("risk_level") == "CRITICAL")
            pts = min(max(critical_count * 10, 10), 20)
            _add("breaches", pts, f"[CRITICAL] {len(pwned)} compromised credential(s)")

        # 3. Credential Intelligence
        cred = data.get("credential_intel")
        if isinstance(cred, dict):
            analysis = cred.get("analysis", {})
            if analysis.get("password_leaks_found"):
                _add("credentials", 20, "[WARN] Password leaks confirmed in breach databases")
            elif analysis.get("total_breaches", 0) > 0:
                _add("credentials", 10, f"[INFO] {analysis['total_breaches']} breach(es) in HIBP")

        # 4. Open Directories
        dirs = (data.get("directories") or {}).get("scan_summary", {})
        critical_dirs = dirs.get("critical_directories", 0)
        if critical_dirs > 0:
            _add("directories", min(critical_dirs * 8, 15), f"[WARN] {critical_dirs} critical directories exposed")

        # 5. Dark web findings
        crawler = data.get("crawler")
        if isinstance(crawler, dict):
            dark_findings = crawler.get("dark_web", {}).get("total_findings", 0)
            if dark_findings > 0:
                _add("dark_web", min(dark_findings * 5, 15), f"[WARN] {dark_findings} dark web mention(s)")

        # 6. Gov threat intel (legacy)
        gov = data.get("gov_data")
        if isinstance(gov, dict):
            t_score = gov.get("threat_intel", {}).get("threat_score", 0)
            if t_score > 0:
                _add("gov_threat_intel", min(t_score, 10), f"[INFO] Govt threat intel score: {t_score}")

        # 7. Domain Age
        whois_data = data.get("whois") or {}
        created_date = (whois_data.get("dates") or {}).get("created", "")
        if created_date and created_date != "N/A":
            try:
                created = datetime.datetime.strptime(str(created_date)[:10], "%Y-%m-%d")
                if (datetime.datetime.now() - created).days < 365:
                    _add("domain_age", 5, "[INFO] Domain is less than 1 year old")
            except ValueError:
                pass

        # 8. DNS Security Grade
        dns_sec = data.get("dns_security")
        if isinstance(dns_sec, dict):
            grade = dns_sec.get("security_grade", "")
            critical_issues = dns_sec.get("critical_issues_count", 0)
            if grade in ("F", "D"):
                _add(
                    "dns_security",
                    min(critical_issues * 8, 20),
                    f"[CRITICAL] DNS security grade {grade} - {critical_issues} critical issue(s)",
                )
            elif grade == "C":
                _add("dns_security", 8, "[WARN] DNS security grade C - hardening recommended")
            elif grade == "B":
                _add("dns_security", 0, "[INFO] DNS security grade B - minor gaps detected")

        # 9. Community Threat Intelligence Blocklists
        threat_intel = data.get("threat_intel")
        if isinstance(threat_intel, dict):
            ti_score = threat_intel.get("threat_score", 0)
            blocklist_hits = threat_intel.get("blocklist_hits", 0)
            ti_level = threat_intel.get("threat_level", "CLEAN")
            if ti_level in ("CRITICAL", "HIGH"):
                _add(
                    "threat_intel",
                    min(ti_score // 2, 20),
                    f"[CRITICAL] Threat intel: {blocklist_hits} blocklist hit(s), level={ti_level}",
                )
            elif ti_level == "MEDIUM":
                _add("threat_intel", min(ti_score // 3, 10), f"[WARN] Threat intel: {blocklist_hits} blocklist hit(s)")
            elif blocklist_hits > 0:
                _add("threat_intel", 0, f"[INFO] Threat intel: {blocklist_hits} minor blocklist mention(s)")

        # 10. Subdomain Takeover Vulnerabilities
        takeover = data.get("subdomain_takeover")
        if isinstance(takeover, dict):
            summary = takeover.get("summary", {})
            vuln_count = summary.get("vulnerable", 0)
            dangling_count = summary.get("dangling_cnames", 0)
            if vuln_count > 0:
                _add(
                    "subdomain_takeover",
                    min(vuln_count * 15, 25),
                    f"[CRITICAL] {vuln_count} subdomain(s) confirmed vulnerable to takeover",
                )
            elif dangling_count > 0:
                _add(
                    "subdomain_takeover",
                    min(dangling_count * 8, 15),
                    f"[WARN] {dangling_count} dangling CNAME(s) at risk of takeover",
                )

        # 11. Sensitive Metadata Findings
        metadata = data.get("metadata")
        if isinstance(metadata, dict):
            sensitive = len(metadata.get("sensitive_findings", []))
            gps_found = metadata.get("summary", {}).get("gps_coordinates_found", 0)
            if gps_found > 0:
                _add("metadata", min(gps_found * 5, 10), f"[WARN] GPS coordinates embedded in {gps_found} public file(s)")
            elif sensitive > 0:
                _add("metadata", min(sensitive * 3, 8), f"[INFO] {sensitive} file(s) contain sensitive metadata")

        # 12. Cloud Storage Exposure (New v2)
        cloud = data.get("cloud_buckets")
        if isinstance(cloud, dict):
            public_buckets = cloud.get("public_listable_count", 0)
            if public_buckets > 0:
                _add(
                    "cloud_buckets",
                    min(public_buckets * 15, 25),
                    f"[CRITICAL] {public_buckets} public listable cloud storage bucket(s) discovered",
                )

        # 13. GitHub / Exposed .git Intelligence (New v2)
        github = data.get("github_osint")
        if isinstance(github, dict):
            if github.get("git_exposed"):
                _add("github_osint", 20, "[CRITICAL] Exposed .git directory detected on web server")
            elif github.get("secret_indicators_count", 0) > 0:
                _add(
                    "github_osint",
                    min(github["secret_indicators_count"] * 5, 15),
                    f"[WARN] {github['secret_indicators_count']} potential secret indicator(s) in GitHub recon",
                )

        # 14. JS & API Endpoint Secrets (New v2)
        js_scan = data.get("js_endpoints")
        if isinstance(js_scan, dict):
            secrets_count = len(js_scan.get("potential_secrets", []))
            if secrets_count > 0:
                _add(
                    "js_endpoints",
                    min(secrets_count * 10, 20),
                    f"[CRITICAL] {secrets_count} potential hardcoded secret/token(s) in client JS",
                )

        if not factors:
            factors.append("[OK] No significant risk factors detected")

        capped = min(score, 100)
        risk_level = (
            "CRITICAL" if capped >= 70 else
            "HIGH" if capped >= 50 else
            "MEDIUM" if capped >= 30 else
            "LOW"
        )

        return {
            "score": capped,
            "level": risk_level,
            "factors": factors[:15],
            "breakdown": breakdown,
        }
    except Exception as exc:
        return {
            "score": 0,
            "level": "LOW",
            "factors": [f"Unable to calculate risk score: {exc}"],
            "breakdown": {},
        }
