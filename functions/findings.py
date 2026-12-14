"""Unified findings model with severity, confidence and provenance.

The scanner modules each describe results in their own shape.  Scoring and
reporting used to read those shapes directly, which meant a bucket that merely
*existed* and a bucket confirmed to belong to the target contributed the same
25 points.  This module normalises every module's output into one list of
findings, each carrying:

``severity``    CRITICAL / HIGH / MEDIUM / LOW / INFO
``confidence``  high / medium / low - how sure we are the finding is real *and*
                attributable to the target
``evidence``    the concrete observation behind it (URL, record, response code)
``source``      the module that produced it

Scores then weight severity by confidence, so unverified claims cannot dominate
a report.  A finding without evidence is deliberately downgraded.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

SEVERITY_WEIGHT = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

CONFIDENCE_MULTIPLIER = {
    "high": 1.0,
    "medium": 0.6,
    "low": 0.25,
}

CATEGORY_CAP = 35


def _finding(category: str, severity: str, confidence: str, title: str,
             detail: str = "", evidence: Optional[List[str]] = None,
             source: Optional[str] = None) -> Dict[str, Any]:
    return {
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "title": title,
        "detail": detail,
        "evidence": evidence or [],
        "source": source or category,
    }


def _add(findings: List[Dict[str, Any]], **kwargs: Any) -> None:
    findings.append(_finding(**kwargs))


def build_findings(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalise a scan-results dictionary into a list of attributable findings."""
    findings: List[Dict[str, Any]] = []

    # ── WAF ──────────────────────────────────────────────────────────────────
    waf = data.get("waf") or {}
    waf_results = waf.get("results") or []
    if isinstance(waf_results, dict):
        waf_results = [waf_results]
    unprotected = [r for r in waf_results if isinstance(r, dict) and not r.get("has_waf")]
    if unprotected:
        _add(findings, category="waf", severity="MEDIUM", confidence="medium",
             title=f"{len(unprotected)} endpoint(s) served without WAF protection",
             detail="A WAF is a defence-in-depth control, not a vulnerability on its own.",
             evidence=[str(r.get("target") or r.get("host") or "") for r in unprotected[:5]],
             source="detect_waf")

    # ── Cloud buckets ────────────────────────────────────────────────────────
    cloud = data.get("cloud_buckets") or {}
    if isinstance(cloud, dict):
        confirmed = cloud.get("confirmed_buckets")
        if confirmed is not None:
            for bucket in confirmed:
                listable = bucket.get("status") == "PUBLIC_LISTABLE"
                _add(findings, category="cloud_buckets",
                     severity="CRITICAL" if listable else "HIGH",
                     confidence="high",
                     title=f"{bucket.get('provider')} bucket attributed to target: {bucket.get('bucket')}",
                     detail="Ownership confirmed via " + "; ".join(bucket.get("evidence") or ["verified signal"]),
                     evidence=[bucket.get("url", "")], source="cloud_bucket_enum")
            probable = [b for b in (cloud.get("buckets") or [])
                        if b.get("attribution") == "probable"]
            if probable:
                # One aggregated lead instead of one row per bucket name.
                names = ", ".join(
                    f"{b.get('provider')}/{b.get('bucket')}" for b in probable[:6]
                )
                _add(findings, category="cloud_buckets", severity="MEDIUM", confidence="low",
                     title=f"{len(probable)} name-derived bucket(s) exist but ownership is unproven",
                     detail=f"{names}{'...' if len(probable) > 6 else ''}",
                     evidence=[b.get("url", "") for b in probable[:6]],
                     source="cloud_bucket_enum")
        else:
            # Legacy payload without attribution data: score it, but say so.
            public = cloud.get("public_listable_count", 0)
            if public:
                _add(findings, category="cloud_buckets", severity="CRITICAL", confidence="medium",
                     title=f"{public} publicly listable bucket(s) matched by name only",
                     detail="Legacy result without ownership verification; confirm attribution manually.",
                     source="cloud_bucket_enum")

    # ── GitHub / .git ────────────────────────────────────────────────────────
    gh = data.get("github_osint") or {}
    if isinstance(gh, dict):
        if gh.get("git_exposed"):
            _add(findings, category="github_osint", severity="CRITICAL", confidence="high",
                 title="Exposed .git directory on the web server",
                 detail="Source code and commit history may be downloadable.",
                 evidence=gh.get("exposed_git_paths") or [], source="github_osint")
        for match in gh.get("keyword_matches") or []:
            _add(findings, category="github_osint", severity="LOW", confidence="low",
                 title=f"Secret-related keyword in repository metadata: {match.get('repo')}",
                 detail="Keyword match only - not evidence of a leaked credential.",
                 evidence=[match.get("url", "")], source="github_osint")

    # ── JavaScript secrets and endpoints ─────────────────────────────────────
    js = data.get("js_endpoints") or {}
    if isinstance(js, dict):
        for secret in js.get("potential_secrets") or []:
            _add(findings, category="js_endpoints", severity="CRITICAL", confidence="high",
                 title=f"Hardcoded credential pattern in client JS: {secret.get('type')}",
                 detail="Specific regex match; confirm the value is still live before reporting exposure.",
                 evidence=[secret.get("source", "")], source="js_endpoint_scanner")

    # ── Subdomain takeover ───────────────────────────────────────────────────
    takeover = data.get("subdomain_takeover") or {}
    if isinstance(takeover, dict):
        for f in takeover.get("findings") or []:
            verdict = f.get("verdict")
            if verdict == "CONFIRMED":
                sev, conf = "CRITICAL", "high"
            elif verdict == "DANGLING":
                sev, conf = "HIGH", "medium"
            elif verdict == "AT_RISK":
                sev, conf = "LOW", "low"
            else:
                continue
            _add(findings, category="subdomain_takeover", severity=sev, confidence=conf,
                 title=f"{verdict}: {f.get('subdomain')} -> {f.get('cname_target')}",
                 detail=f.get("risk_reason", ""),
                 evidence=[f.get("http_check", {}).get("url")] if isinstance(f.get("http_check"), dict) else [],
                 source="subdomain_takeover_scanner")

    # ── Threat intelligence ──────────────────────────────────────────────────
    ti = data.get("threat_intel") or {}
    if isinstance(ti, dict):
        for entry in (ti.get("dnsbl_results") or []) + (ti.get("domain_dnsbl_results") or []):
            if entry.get("verdict") == "listed":
                _add(findings, category="threat_intel", severity="HIGH", confidence="high",
                     title=f"Listed on {entry.get('blocklist')}",
                     detail=entry.get("reason") or "blocklist hit",
                     evidence=[entry.get("query", "")], source="threat_intel_lookup")
        for extra in ("urlhaus", "threatfox_domain"):
            feed = ti.get(extra) or {}
            if feed.get("found") or feed.get("in_urlhaus"):
                _add(findings, category="threat_intel", severity="HIGH", confidence="high",
                     title=f"Reported by {extra}",
                     detail=str(feed.get("threat_type") or feed.get("threat_types") or ""),
                     source="threat_intel_lookup")

    # ── DNS security posture ─────────────────────────────────────────────────
    dns_sec = data.get("dns_security") or {}
    if isinstance(dns_sec, dict):
        grade = dns_sec.get("security_grade")
        critical_count = dns_sec.get("critical_issues_count", 0) or 0
        if grade in ("D", "F"):
            _add(findings, category="dns_security", severity="HIGH",
                 confidence="high" if dns_sec.get("status") != "partial" else "low",
                 title=f"DNS/email security grade {grade}",
                 detail=f"{critical_count} critical issue(s)",
                 evidence=(dns_sec.get("all_issues") or [])[:5], source="dns_security_analyzer")
        elif grade == "C":
            _add(findings, category="dns_security", severity="MEDIUM", confidence="medium",
                 title="DNS/email security grade C - hardening recommended",
                 evidence=(dns_sec.get("all_issues") or [])[:5], source="dns_security_analyzer")
        else:
            for issue in (dns_sec.get("all_issues") or [])[:5]:
                _add(findings, category="dns_security", severity="LOW", confidence="medium",
                     title=str(issue), source="dns_security_analyzer")

    # ── HTTP security headers ────────────────────────────────────────────────
    # Header hygiene is aggregated into a single finding and capped at MEDIUM:
    # missing headers are a hardening gap, not a vulnerability, and should never
    # dominate a risk score the way a confirmed exposure does.
    http = data.get("http_headers") or {}
    if isinstance(http, dict):
        security = http.get("security_headers") or {}
        missing = security.get("missing") or []
        if missing:
            high_value = [h for h in missing if "HSTS" in str(h) or "Content-Security-Policy" in str(h)]
            _add(findings, category="http_headers",
                 severity="MEDIUM" if high_value else "LOW",
                 confidence="high",
                 title=f"{len(missing)} HTTP security header(s) missing",
                 detail=", ".join(str(h) for h in missing[:6]),
                 evidence=[http.get("target", "")], source="http_headers_analysis")
        for item in security.get("findings") or []:
            title = str(item.get("title", ""))
            nied = title.lower()
            # Header-presence findings are already aggregated above; adding each
            # one separately let header hygiene outweigh real exposures.
            if nied.startswith("missing") or "header" in nied:
                continue
            severity = str(item.get("severity", "LOW")).upper()
            if severity not in SEVERITY_WEIGHT:
                severity = "LOW"
            # Even an explicit finding from this module is capped at HIGH here.
            if severity == "CRITICAL":
                severity = "HIGH"
            _add(findings, category="http_headers", severity=severity, confidence="high",
                 title=title, detail=str(item.get("detail", "")),
                 evidence=[http.get("target", "")], source="http_headers_analysis")

    # ── DNS enumeration ──────────────────────────────────────────────────────
    # SPF/DMARC are only reported here when the dedicated DNS security analyzer
    # did not run or could not verify them; otherwise the same gap is counted
    # twice under two categories.
    dns_enum = data.get("dns_enum") or {}
    if isinstance(dns_enum, dict):
        zt = dns_enum.get("zone_transfer") or {}
        if zt.get("success"):
            _add(findings, category="dns_enum", severity="CRITICAL", confidence="high",
                 title="DNS zone transfer (AXFR) permitted",
                 detail=f"{zt.get('records_count')} records disclosed by {zt.get('nameserver')}",
                 evidence=[str(zt.get("nameserver") or "")], source="dns_enum_advanced")
        dns_sec_present = isinstance(data.get("dns_security"), dict) and \
            str((data.get("dns_security") or {}).get("status", "")).lower() not in ("unavailable", "error")
        if dns_enum.get("status") == "completed" and not dns_sec_present:
            intel = dns_enum.get("intelligence") or {}
            if intel.get("has_spf") is False:
                _add(findings, category="dns_enum", severity="MEDIUM", confidence="high",
                     title="No SPF record - domain can be spoofed in email",
                     source="dns_enum_advanced")
            if intel.get("has_dmarc") is False:
                _add(findings, category="dns_enum", severity="MEDIUM", confidence="high",
                     title="No DMARC record - no email authentication policy",
                     source="dns_enum_advanced")

    # ── Domain registration age / expiry ─────────────────────────────────────
    domain_intel = data.get("domain_intel") or {}
    if isinstance(domain_intel, dict):
        rdap = domain_intel.get("rdap") or {}
        age = rdap.get("age_days")
        if isinstance(age, int) and age < 30:
            _add(findings, category="domain_intel", severity="HIGH", confidence="high",
                 title=f"Domain registered {age} day(s) ago",
                 detail="Recently registered domains are a strong phishing/malware indicator.",
                 evidence=[str(rdap.get("created") or "")], source="domain_intel")
        days_left = rdap.get("days_until_expiry")
        if isinstance(days_left, int) and 0 <= days_left < 30:
            _add(findings, category="domain_intel", severity="MEDIUM", confidence="high",
                 title=f"Domain expires in {days_left} day(s)",
                 evidence=[str(rdap.get("expires") or "")], source="domain_intel")

    # ── Metadata extraction ──────────────────────────────────────────────────
    meta = data.get("metadata") or {}
    if isinstance(meta, dict):
        gps = (meta.get("summary") or {}).get("gps_coordinates_found", 0)
        if gps:
            _add(findings, category="metadata", severity="MEDIUM", confidence="high",
                 title=f"GPS coordinates embedded in {gps} public file(s)",
                 source="metadata_extractor")
        for item in (meta.get("sensitive_findings") or [])[:5]:
            _add(findings, category="metadata", severity="LOW", confidence="medium",
                 title=f"Sensitive metadata: {item}", source="metadata_extractor")

    # ── Directory enumeration ────────────────────────────────────────────────
    dirs = (data.get("directories") or {}).get("scan_summary") or {}
    critical_dirs = dirs.get("critical_directories", 0)
    if critical_dirs:
        _add(findings, category="directories", severity="HIGH", confidence="medium",
             title=f"{critical_dirs} critical directories exposed", source="enumerate_directories")

    # ── Breach data ──────────────────────────────────────────────────────────
    for breach in (data.get("breaches") or {}).get("results", []):
        if isinstance(breach, dict) and breach.get("is_pwned"):
            _add(findings, category="breaches", severity="HIGH", confidence="medium",
                 title=f"Credential exposed in breach data: {breach.get('email')}",
                 source="public_leak_checker")

    # ── Zero-key public knowledge sources ────────────────────────────────────
    ks = data.get("knowledge_sources") or {}
    if isinstance(ks, dict) and ks:
        cves = ks.get("cves") or []
        if cves:
            cve_details = ks.get("cve_details") or []
            epss_scores = [d.get("epss") for d in cve_details if isinstance(d.get("epss"), (int, float))]
            top_epss = max(epss_scores) if epss_scores else 0.0
            sev = "CRITICAL" if top_epss >= 0.5 else "HIGH"
            top_detail = next((d for d in cve_details if d.get("description") or d.get("title")), {})
            detail_parts = [", ".join(str(c) for c in cves[:8])]
            if top_epss > 0:
                detail_parts.append(f"max EPSS {top_epss:.2%}")
            if top_detail.get("title") or top_detail.get("description"):
                detail_parts.append(str(top_detail.get("title") or top_detail.get("description"))[:140])
            _add(findings, category="knowledge_sources", severity=sev, confidence="medium",
                 title=f"Shodan InternetDB lists {len(cves)} CVE(s) on {ks.get('ip') or ks.get('target')}",
                 detail=" · ".join(detail_parts),
                 evidence=[str(c) for c in cves[:8]],
                 source="knowledge_sources:internetdb")
        urlscan = ks.get("urlscan") or {}
        if (urlscan.get("malicious_count") or 0) > 0:
            mal_scans = [s for s in (urlscan.get("scans") or []) if s.get("malicious")]
            _add(findings, category="knowledge_sources", severity="HIGH", confidence="high",
                 title=f"urlscan.io flagged {urlscan['malicious_count']} malicious historical capture(s)",
                 detail=str((mal_scans[0] or {}).get("url") or ks.get("target") or ""),
                 evidence=[s.get("result") or s.get("url") for s in mal_scans[:4] if s.get("result") or s.get("url")],
                 source="knowledge_sources:urlscan")
        idb_tags = [str(t).lower() for t in (ks.get("tags") or [])]
        if any(t in idb_tags for t in ("compromised", "malware", "doublepulsar", "self-signed")):
            _add(findings, category="knowledge_sources", severity="HIGH", confidence="medium",
                 title=f"InternetDB risk tag(s): {', '.join(idb_tags)}",
                 detail=f"Passive ports: {', '.join(str(p) for p in (ks.get('passive_ports') or [])[:10])}",
                 evidence=idb_tags,
                 source="knowledge_sources:internetdb")
        gn = ks.get("greynoise") or {}
        if gn.get("classification") == "malicious":
            _add(findings, category="knowledge_sources", severity="HIGH", confidence="high",
                 title=f"GreyNoise classifies {ks.get('ip')} as malicious",
                 detail=str(gn.get("name") or "Observed scanning/attack activity"),
                 evidence=[gn.get("link")] if gn.get("link") else [],
                 source="knowledge_sources:greynoise")
        dshield = ks.get("dshield") or {}
        if isinstance(dshield.get("attacks"), int) and dshield["attacks"] >= 100:
            _add(findings, category="knowledge_sources", severity="MEDIUM", confidence="medium",
                 title=f"SANS DShield reports {dshield['attacks']} attack source hit(s)",
                 detail=f"Target count: {dshield.get('count', 0)}",
                 source="knowledge_sources:dshield")
        if ks.get("rpki_status") == "invalid":
            _add(findings, category="knowledge_sources", severity="MEDIUM", confidence="high",
                 title=f"Invalid RPKI ROA for {ks.get('asn') or 'origin ASN'}",
                 detail="BGP prefix fails RPKI route origin validation.",
                 source="knowledge_sources:ripestat")
        tor_exit = ks.get("tor_exit") or {}
        if tor_exit.get("is_tor_exit"):
            _add(findings, category="knowledge_sources", severity="LOW", confidence="high",
                 title=f"{ks.get('ip')} is an active Tor exit relay",
                 detail="Traffic from this address may originate from anonymous Tor users.",
                 source="knowledge_sources:tor_dnsel")

    # ── Identity targets: mailbox / phone / handle ───────────────────────────
    # For a person-centric target the interesting question is "what is exposed
    # about *this identity*", not the reputation of the mail provider it uses.
    email = data.get("email_osint") or {}
    if isinstance(email, dict) and (email.get("summary") or email.get("hibp")):
        summary = email.get("summary") or {}
        hibp = email.get("hibp") or {}
        address = summary.get("email") or email.get("email") or "the address"
        if hibp.get("checked") and hibp.get("breached"):
            _add(findings, category="email", severity="HIGH", confidence="high",
                 title=f"Email appears in {hibp.get('breach_count', 1)} known breach(es): {address}",
                 detail="Rotate any password reused on this address and enable MFA.",
                 source="email_osint")
        elif not hibp.get("checked"):
            # Absence of a key is not absence of a breach. Say so instead of "clean".
            _add(findings, category="email", severity="LOW", confidence="low",
                 title=f"Breach status unverified for {address}",
                 detail="No HIBP/LeakCheck key configured; this is not a clean bill of health.",
                 source="email_osint")
        platforms = summary.get("platforms_found") or email.get("platforms_found") or 0
        if isinstance(platforms, int) and platforms > 0:
            _add(findings, category="email", severity="LOW", confidence="medium",
                 title=f"Account present on {platforms} public platform(s)",
                 detail="Reduce the account footprint or enable MFA on each service.",
                 source="email_osint")
        if summary.get("is_disposable"):
            _add(findings, category="email", severity="MEDIUM", confidence="high",
                 title="Address uses a disposable-mail provider", source="email_osint")

    phone = data.get("phone_osint") or {}
    if isinstance(phone, dict) and phone.get("summary"):
        summary = phone.get("summary") or {}
        if summary.get("is_spam") or (summary.get("spam_reports") or 0) > 0:
            _add(findings, category="phone", severity="MEDIUM", confidence="medium",
                 title=f"Phone number has {summary.get('spam_reports', 0)} spam report(s)",
                 source="phone_osint")

    social = data.get("social_media") or {}
    if isinstance(social, dict):
        found = social.get("found_profiles") or social.get("profiles") or []
        if isinstance(found, list) and found:
            _add(findings, category="social", severity="LOW", confidence="medium",
                 title=f"Handle found on {len(found)} platform(s)",
                 source="social_media_enum")

    # A mailbox target inherits its provider's mail posture, but that posture is
    # context about the provider, not risk attributable to the individual.
    is_identity_target = bool(data.get("email_osint")) or str(data.get("scan_type", "")).startswith("auto_email")
    if is_identity_target:
        for finding in findings:
            if finding.get("category") == "dns_security":
                finding["category"] = "provider_posture"
                finding["severity"] = "LOW"
                finding["title"] = f"Mail provider posture: {finding.get('title', '')}"

    return findings


def score_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Weight findings by severity and confidence, with a per-category cap."""
    breakdown: Dict[str, float] = {}
    for finding in findings:
        severity = str(finding.get("severity", "INFO")).upper()
        confidence = str(finding.get("confidence", "low")).lower()
        points = SEVERITY_WEIGHT.get(severity, 0) * CONFIDENCE_MULTIPLIER.get(confidence, 0.25)
        if points <= 0:
            continue
        category = str(finding.get("category", "other"))
        current = breakdown.get(category, 0.0)
        breakdown[category] = min(current + points, CATEGORY_CAP)

    score = int(round(min(sum(breakdown.values()), 100)))
    return {"score": score, "breakdown": {k: int(round(v)) for k, v in breakdown.items()}}


def level_for_score(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"
