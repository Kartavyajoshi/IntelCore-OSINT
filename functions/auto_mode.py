"""Autonomous investigation mode: detect the target, plan the work, apply the fixes.

The scanner used to require a human to know that ``example.com`` wants the DNS
pipeline while ``1.1.1.1`` wants the IP pipeline, and it stopped at "here are
some findings" with no next step.  This module closes both gaps:

* :func:`classify_target` works out *what* was handed to it (domain, URL, IP,
  ASN, email, phone, username) and how confident that classification is.
* :func:`build_plan` selects the modules that are actually meaningful for that
  kind of target, and says why each one runs.
* :func:`run_auto` executes the plan, scores the findings, and turns them into
  concrete remediation artifacts.

"Auto-apply" is deliberately scoped: this tool never mutates a target it does
not own.  Instead ``apply=True`` writes ready-to-paste configuration (DNS zone
records, web-server header directives, provider CLI commands) plus the exact
commands that verify each fix, into ``remediation/<target>/``.  The analyst
applies them and re-runs the scan to confirm.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from logger import get_logger

logger = get_logger()

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@([a-z0-9.-]+\.[a-z]{2,63})$")
_ASN_RE = re.compile(r"^as(\d{1,10})$", re.IGNORECASE)
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,38}$", re.IGNORECASE)
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{6,20}$")

# Modules that need a key; used to explain gaps in the plan rather than hide them.
KEYED_MODULES = {
    "shodan": "SHODAN_API_KEY",
    "virustotal": "VT_API_KEY",
    "breaches": "HIBP_API_KEY",
}


# ─────────────────────────────────────────────────────────────────────────────
# 1. What did the analyst hand us?
# ─────────────────────────────────────────────────────────────────────────────

def classify_target(raw: str) -> Dict[str, Any]:
    """Classify a free-text target and return a normalised profile."""
    text = (raw or "").strip()
    profile: Dict[str, Any] = {
        "raw": raw,
        "kind": "unknown",
        "value": text,
        "domain": None,
        "confidence": "low",
        "notes": [],
    }
    if not text:
        profile["notes"].append("empty target")
        return profile

    lowered = text.lower()

    # URL -> extract the host, keep the scheme for HTTP-oriented modules.
    if lowered.startswith(("http://", "https://")):
        from urllib.parse import urlparse

        parsed = urlparse(text)
        host = (parsed.hostname or "").lower()
        profile.update({"kind": "url", "value": text, "host": host, "scheme": parsed.scheme,
                        "confidence": "high"})
        try:
            ipaddress.ip_address(host)
            profile.update({"kind": "url", "ip": host, "ip_version": ipaddress.ip_address(host).version})
            profile["notes"].append("URL points directly at an IP address")
        except ValueError:
            profile["domain"] = host
        return profile

    # ASN
    asn = _ASN_RE.match(text.replace(" ", ""))
    if asn:
        profile.update({"kind": "asn", "value": f"AS{asn.group(1)}", "asn": f"AS{asn.group(1)}",
                        "confidence": "high"})
        return profile

    # IP address
    try:
        parsed_ip = ipaddress.ip_address(text)
        profile.update({
            "kind": "ip",
            "value": str(parsed_ip),
            "ip": str(parsed_ip),
            "ip_version": parsed_ip.version,
            "is_private": parsed_ip.is_private,
            "confidence": "high",
        })
        if parsed_ip.is_private:
            profile["notes"].append("private/reserved address: public intel sources will return nothing")
        return profile
    except ValueError:
        pass

    # Email
    email = _EMAIL_RE.match(lowered)
    if email:
        profile.update({
            "kind": "email",
            "value": lowered,
            "domain": email.group(1),
            "local_part": lowered.split("@", 1)[0],
            "confidence": "high",
        })
        return profile

    # Explicit @username
    if text.startswith("@") and _USERNAME_RE.match(text[1:]):
        profile.update({"kind": "username", "value": text[1:], "confidence": "high"})
        return profile

    # Domain
    if _DOMAIN_RE.match(lowered):
        profile.update({"kind": "domain", "value": lowered, "domain": lowered, "confidence": "high"})
        return profile

    # Phone
    digits = re.sub(r"[^0-9]", "", text)
    if _PHONE_RE.match(text) and 7 <= len(digits) <= 15:
        profile.update({"kind": "phone", "value": text, "confidence": "medium"})
        profile["notes"].append("interpreted as a phone number; include a country code for accuracy")
        return profile

    # Bare handle
    if _USERNAME_RE.match(text):
        profile.update({"kind": "username", "value": text, "confidence": "low"})
        profile["notes"].append("single word with no dot: treated as a username handle")
        return profile

    profile["notes"].append("could not classify the target; provide a domain, IP, ASN, email, phone or handle")
    return profile


# ─────────────────────────────────────────────────────────────────────────────
# 2. What should run for it?
# ─────────────────────────────────────────────────────────────────────────────

_DOMAIN_MODULES: List[Dict[str, str]] = [
    {"id": "domain_intel", "label": "RDAP + Certificate Transparency",
     "reason": "Registry dates and passive subdomains without touching the target"},
    {"id": "dns_enum", "label": "DNS enumeration",
     "reason": "Authoritative records, wildcard detection, AXFR exposure"},
    {"id": "dns_security", "label": "SPF / DMARC / DKIM / CAA / MTA-STS",
     "reason": "Email spoofing posture and CA authorisation"},
    {"id": "whois_extended", "label": "WHOIS / RDAP ownership",
     "reason": "Registrar, registrant disclosure, nameservers"},
    {"id": "certificate", "label": "TLS certificate and chain",
     "reason": "Live certificate, SANs, chain validity"},
    {"id": "http_headers", "label": "HTTP headers and cookies",
     "reason": "Transport and browser hardening controls"},
    {"id": "technology", "label": "Technology fingerprint",
     "reason": "Server, framework and CDN identification"},
    {"id": "ip_intelligence", "label": "IP geolocation and ownership",
     "reason": "Where the service is hosted and by whom"},
    {"id": "bgp_asn", "label": "BGP / ASN mapping",
     "reason": "Announced prefixes and RIR allocation"},
    {"id": "threat_intel", "label": "Threat intelligence and DNSBLs",
     "reason": "Confirmed listings, with refused queries reported as such"},
    {"id": "subdomain_takeover", "label": "Subdomain takeover",
     "reason": "Dangling CNAMEs seeded from CT logs"},
    {"id": "cloud_buckets", "label": "Cloud storage attribution",
     "reason": "Buckets matched to the target, not just buckets that exist"},
    {"id": "js_endpoints", "label": "JavaScript endpoints and secrets",
     "reason": "Hidden API routes and credential patterns in client bundles"},
    {"id": "github_osint", "label": "GitHub and .git exposure",
     "reason": "Org attribution, relevant repos, exposed .git"},
    {"id": "wayback", "label": "Wayback Machine history",
     "reason": "Historical snapshots and forgotten URLs"},
    {"id": "google_dorking", "label": "Google dork generation",
     "reason": "Ready-to-run searches for exposed documents"},
    {"id": "knowledge_sources", "label": "Zero-key public knowledge sources",
     "reason": "Passive ports/CVEs (InternetDB), RPKI/abuse (RIPEstat), GreyNoise, DShield & PeeringDB"},
]

_IP_MODULES: List[Dict[str, str]] = [
    {"id": "ip_intel", "label": "IP geolocation and ownership",
     "reason": "ASN, RIR, netname, reverse DNS"},
    {"id": "bgp", "label": "BGP / ASN mapping",
     "reason": "Announced prefix and allocation"},
    {"id": "threat_intel", "label": "Threat intelligence and DNSBLs",
     "reason": "Reputation with per-source verdicts"},
    {"id": "knowledge", "label": "Zero-key public knowledge sources",
     "reason": "InternetDB passive ports/CVEs, GreyNoise noise/RIOT, SANS DShield, RIPEstat RPKI"},
    {"id": "ports", "label": "Top TCP ports",
     "reason": "Exposed services on the address"},
    {"id": "waf", "label": "WAF detection",
     "reason": "Whether the address is fronted by a WAF"},
]


def available_capabilities() -> Dict[str, Any]:
    """Report which keyed feeds are configured, so the plan can explain gaps."""
    import os

    feeds = {}
    for module, env in KEYED_MODULES.items():
        feeds[module] = {"env": env, "configured": bool(os.getenv(env, "").strip())}
    for module, env in (("urlhaus", "ABUSECH_AUTH_KEY"), ("threatfox", "ABUSECH_AUTH_KEY"),
                        ("abuseipdb", "ABUSEIPDB_API_KEY"), ("github", "GITHUB_TOKEN")):
        feeds[module] = {"env": env, "configured": bool(os.getenv(env, "").strip())}
    return feeds


def build_plan(profile: Dict[str, Any], deep: bool = False) -> Dict[str, Any]:
    """Choose the module set for a target profile, with a reason for each choice."""
    kind = profile.get("kind", "unknown")
    capabilities = available_capabilities()
    steps: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    if kind in ("domain", "url") and profile.get("domain"):
        steps = [dict(step, requires_key=None) for step in _DOMAIN_MODULES]
        if deep:
            steps.append({"id": "port_scan", "label": "Top TCP ports",
                          "reason": "Exposed services on the resolved host", "requires_key": None})
            steps.append({"id": "waf_detection", "label": "WAF detection",
                          "reason": "Whether the origin is protected", "requires_key": None})
        else:
            skipped.append({"id": "port_scan", "reason": "disabled by default; pass --deep to include"})
    elif kind == "ip":
        steps = [dict(step, requires_key=None) for step in _IP_MODULES]
        skipped.append({"id": "domain_intel", "reason": "an IP has no registry or CT record of its own"})
        skipped.append({"id": "whois_extended", "reason": "domain registry data does not apply to an IP"})
    elif kind == "asn":
        steps = [
            {"id": "bgp", "label": "ASN and prefix inventory",
             "reason": "ASN metadata and allocated prefixes", "requires_key": None},
            {"id": "knowledge", "label": "RIPEstat & PeeringDB ASN profile",
             "reason": "Abuse contact, peering policy, and network classification", "requires_key": None},
        ]
        skipped.append({"id": "everything-else", "reason": "an ASN carries no host-level surface"})
    elif kind == "email":
        domain = profile.get("domain")
        steps = [
            {"id": "email", "label": "Email OSINT", "reason": "Breach presence and platform accounts",
             "requires_key": None},
            {"id": "leaks", "label": "Public leak checker", "reason": "Paste and leak exposure",
             "requires_key": None},
            {"id": "dns_security", "label": "Mail authentication posture",
             "reason": f"SPF/DMARC/DKIM for {domain}", "requires_key": None, "target": domain},
            {"id": "threat_intel", "label": "Domain threat intelligence",
             "reason": f"Reputation of {domain}", "requires_key": None, "target": domain},
        ]
        skipped.append({"id": "certificate", "reason": "a mailbox is not a TLS endpoint"})
    elif kind == "phone":
        steps = [{"id": "phone", "label": "Phone OSINT",
                  "reason": "Carrier, line type and spam reports", "requires_key": None}]
        skipped.append({"id": "dns_enum", "reason": "a phone number has no DNS surface"})
    elif kind == "username":
        steps = [
            {"id": "username", "label": "Username enumeration",
             "reason": "Account presence across platforms", "requires_key": None},
            {"id": "leaks", "label": "Public leak checker",
             "reason": "Handle appearing in leak data", "requires_key": None},
        ]
        skipped.append({"id": "dns_enum", "reason": "a handle has no DNS surface"})

    return {
        "kind": kind,
        "step_count": len(steps),
        "steps": steps,
        "skipped": skipped,
        "capabilities": capabilities,
        "notes": profile.get("notes", []),
    }


# ─────────────────────────────────────────────────────────────────────────────
# 3. Execution
# ─────────────────────────────────────────────────────────────────────────────

_DOMAIN_FREE_KEYS = {
    "domain_intel", "dns_enum", "dns_security", "whois_extended", "certificate",
    "http_headers", "technology", "ip_intelligence", "bgp_asn", "threat_intel",
    "subdomain_takeover", "cloud_buckets", "js_endpoints", "github_osint",
    "wayback", "google_dorking", "port_scan", "waf_detection", "metadata", "leak_check",
}


def _run_domain(profile: Dict[str, Any], plan: Dict[str, Any], deep: bool,
                from_cache: bool) -> Dict[str, Any]:
    from scan_orchestrator import get_orchestrator

    selected = [s["id"] for s in plan["steps"] if s["id"] in _DOMAIN_FREE_KEYS]
    orch = get_orchestrator()
    # from_cache=False asks for live evidence without destroying other targets'
    # cached results (the previous version cleared the entire cache).
    results = orch.run_free_osint_scan(
        profile["domain"], selected_modules=selected, use_cache=from_cache
    )
    return results


def _run_single(module_id: str, target: str) -> Any:
    """Dispatch one module by its short id, matching the CLI registry."""
    from cli import _run_module

    return _run_module(module_id, target)


# The plan uses short CLI ids, but every downstream consumer (entity graph,
# exports, findings, web UI) keys off the canonical module names. Translate on
# the way in so a non-domain scan produces the same shape as a domain scan.
_CANONICAL_KEYS = {
    "ip_intel": "ip_intelligence",
    "bgp": "bgp_asn",
    "ports": "port_scan",
    "waf": "waf_detection",
    "email": "email_osint",
    "phone": "phone_osint",
    "username": "social_media",
    "leaks": "leak_check",
}


def _run_generic(profile: Dict[str, Any], plan: Dict[str, Any]) -> Dict[str, Any]:
    """Run a non-domain plan concurrently and assemble an orchestrator-shaped result."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    target = profile.get("value")
    results: Dict[str, Any] = {
        "target": target,
        "timestamp": datetime.datetime.now().isoformat(),
        "scan_type": f"auto_{profile['kind']}",
        "scan_status": "running",
        "modules_total": len(plan["steps"]),
        "modules_completed": 0,
        "errors": [],
    }

    def _one(step: Dict[str, Any]) -> tuple:
        module_id = step["id"]
        module_target = step.get("target") or target
        try:
            return module_id, _run_single(module_id, module_target), None
        except Exception as exc:  # a single module must never abort the plan
            return module_id, None, str(exc)

    with ThreadPoolExecutor(max_workers=min(4, len(plan["steps"]) or 1)) as pool:
        futures = [pool.submit(_one, step) for step in plan["steps"]]
        for fut in as_completed(futures):
            module_id, data, error = fut.result()
            if error:
                results["errors"].append({"module": module_id, "error": error})
                continue
            results[_CANONICAL_KEYS.get(module_id, module_id)] = data
            results["modules_completed"] += 1

    results["scan_status"] = "completed" if results["modules_completed"] else "failed"
    return results


# ─────────────────────────────────────────────────────────────────────────────
# 4. Auto-applied remediation
# ─────────────────────────────────────────────────────────────────────────────

def _domain_of(profile: Dict[str, Any]) -> str:
    return profile.get("domain") or ""


def _identity_actions(profile: Dict[str, Any], findings: List[Dict[str, Any]],
                      results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Actions for a person-centric target.

    For a mailbox/handle the analyst cannot change the provider's SPF or headers,
    so domain-level hardening advice would be noise. What they *can* do is reduce
    exposure of the identity itself.
    """
    actions: List[Dict[str, Any]] = []
    kind = profile.get("kind")
    value = profile.get("value")

    def add(action_id: str, severity: str, title: str, why: str, fix: str,
            verify: str, artifact: str = "identity-review.md") -> None:
        actions.append({"id": action_id, "severity": severity, "title": title,
                        "why": why, "fix": fix, "verify": verify, "artifact": artifact})

    email = results.get("email_osint") or {}
    summary = email.get("summary") or {}
    hibp = email.get("hibp") or {}

    if kind == "email":
        if not hibp.get("checked"):
            add("breach-check", "MEDIUM",
                f"Confirm breach exposure for {value}",
                "Breach lookups are unverified without an API key, so a clean result here is not proof of safety.",
                "Open https://haveibeenpwned.com/ and https://dehashed.com/ and search the address.\n"
                "If it appears: change the password everywhere it was reused and enable MFA.",
                f"python cli.py auto {value}   # after setting HIBP_API_KEY the result is verified")
        elif hibp.get("breached"):
            add("rotate", "HIGH", f"Rotate credentials exposed for {value}",
                f"The address appears in {hibp.get('breach_count', 1)} breach(es).",
                "Change the password on every service that used it, then enable MFA.",
                "Re-run the scan and confirm breach_count stops increasing")

        platforms = summary.get("platforms_found") or email.get("platforms_found") or 0
        if isinstance(platforms, int) and platforms > 0:
            add("mfa", "MEDIUM", f"Secure the {platforms} account(s) registered to {value}",
                "Each registered account is a separate way in if the mailbox is compromised.",
                "Enable MFA on every account tied to this address and remove unused ones.\n"
                "Review connected apps/oauth grants for the mailbox.",
                "Re-scan and confirm platforms_found decreases")

        if summary.get("is_disposable"):
            add("disposable", "MEDIUM", "Replace the disposable address",
                "Disposable providers expire, which can lock you out of accounts.",
                "Move critical accounts to a durable mailbox you control.",
                "Confirm critical services no longer send to this address")

    elif kind == "phone":
        add("sim", "MEDIUM", f"Protect the number {value} against SIM swap",
            "A ported SIM defeats SMS-based second factors.",
            "Ask the carrier for a port-out PIN and a SIM-swap lock.\n"
            "Move critical accounts from SMS 2FA to an authenticator app or hardware key.",
            "Confirm with the carrier that a port lock is active")

    elif kind == "username":
        add("footprint", "MEDIUM", f"Review the public footprint of '{value}'",
            "A reused handle links otherwise separate identities.",
            "Enable MFA on each profile found, remove personal details, and use distinct handles "
            "for sensitive accounts.",
            "Re-scan the handle and compare the platform list")

    return actions


def build_actions(profile: Dict[str, Any], findings: List[Dict[str, Any]],
                  results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Turn findings into concrete, copy-pasteable remediation actions."""
    if profile.get("kind") in ("email", "phone", "username"):
        return _identity_actions(profile, findings, results)

    domain = _domain_of(profile)
    actions: List[Dict[str, Any]] = []
    titles = " || ".join(str(f.get("title", "")) for f in findings).lower()

    def add(action_id: str, severity: str, title: str, why: str, fix: str,
            verify: str, artifact: str) -> None:
        actions.append({
            "id": action_id, "severity": severity, "title": title, "why": why,
            "fix": fix, "verify": verify, "artifact": artifact,
        })

    # DNS / mail authentication
    if domain and ("no spf" in titles or "spf" in titles and "no spf" in titles):
        add("spf", "MEDIUM", f"Publish an SPF record for {domain}",
            "Without SPF, anyone can send mail claiming to be this domain.",
            f'{domain}. 300 IN TXT "v=spf1 ip4:<YOUR_SENDING_IP> -all"',
            f"dig +short TXT {domain} | grep spf1", "dns-records.txt")

    if domain and ("no dmarc" in titles or "dmarc" in titles):
        add("dmarc", "HIGH", f"Publish DMARC for {domain}",
            "DMARC tells receivers what to do with unauthenticated mail and gives you reports.",
            f'_dmarc.{domain}. 300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; '
            f'adkim=s; aspf=s; pct=100"',
            f"dig +short TXT _dmarc.{domain}", "dns-records.txt")

    if domain and "caa" in titles:
        add("caa", "MEDIUM", f"Restrict certificate issuance with CAA on {domain}",
            "Any public CA can currently issue a certificate for this domain.",
            f'{domain}. 300 IN CAA 0 issue "letsencrypt.org"\n'
            f'{domain}. 300 IN CAA 0 iodef "mailto:security@{domain}"',
            f"dig +short CAA {domain}", "dns-records.txt")

    if domain and "mta-sts" in titles:
        add("mta-sts", "LOW", f"Publish MTA-STS for {domain}",
            "MTA-STS forces inbound mail delivery over verified TLS.",
            f'_mta-sts.{domain}. 300 IN TXT "v=STSv1; id={datetime.date.today():%Y%m%d}00"\n'
            f"# also serve https://mta-sts.{domain}/.well-known/mta-sts.txt :\n"
            "version: STSv1\nmode: enforce\nmx: <your-mx-host>\nmax_age: 604800",
            f"dig +short TXT _mta-sts.{domain}", "dns-records.txt")

    if domain and ("dkim" in titles):
        add("dkim", "LOW", f"Publish a usable DKIM key for {domain}",
            "Mail cannot be cryptographically signed without a DKIM selector.",
            f'<selector>._domainkey.{domain}. 300 IN TXT "v=DKIM1; k=rsa; p=<PUBLIC_KEY>"',
            f"dig +short TXT <selector>._domainkey.{domain}", "dns-records.txt")

    # Headers
    if "header" in titles:
        add("headers", "MEDIUM", f"Add missing security headers on {domain or 'the host'}",
            "HSTS/CSP/X-Content-Type-Options/X-Frame-Options prevent downgrade, XSS and clickjacking.",
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;\n'
            'add_header X-Frame-Options "DENY" always;\n'
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
            'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;\n'
            "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\" always;",
            "curl -sI https://<host> | grep -Ei 'strict-transport|content-security|x-content-type|x-frame'",
            "http-headers.conf")

    # DNS infrastructure
    if "zone transfer" in titles:
        add("axfr", "CRITICAL", "Restrict DNS zone transfers",
            "AXFR discloses the entire zone to any client that asks.",
            "// BIND named.conf\noptions {\n    allow-transfer { none; };\n};\n"
            "// or, per zone: allow-transfer { 192.0.2.10; };  // secondary only",
            f"dig AXFR {domain or '<domain>'} @<nameserver>", "dns-records.txt")

    # Repo exposure
    if "exposed .git" in titles:
        add("git", "CRITICAL", "Block access to /.git",
            "The repository, including history and secrets, is downloadable.",
            "# nginx\nlocation ^~ /.git { deny all; return 404; }\n\n"
            "# apache\n<DirectoryMatch \"/\\.git\">\n    Require all denied\n</DirectoryMatch>",
            "curl -s -o /dev/null -w '%{http_code}\\n' https://<host>/.git/HEAD   # expect 404",
            "http-headers.conf")

    # Cloud bucket attribution
    cloud = results.get("cloud_buckets") or {}
    for bucket in cloud.get("confirmed_buckets") or []:
        provider, name = bucket.get("provider"), bucket.get("bucket")
        if provider == "aws_s3":
            fix = (f"aws s3api put-public-access-block --bucket {name} "
                   "--public-access-block-configuration "
                   "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
        elif provider == "gcp_storage":
            fix = (f"gcloud storage buckets update gs://{name} "
                   "--uniform-bucket-level-access\n"
                   f"gcloud storage buckets remove-iam-policy-binding gs://{name} "
                   "--member=allUsers --role=roles/storage.objectViewer")
        else:
            fix = (f"az storage container set-permission --name {name} "
                   "--public-access off --account-name <account>")
        add(f"bucket-{name}", "CRITICAL" if bucket.get("status") == "PUBLIC_LISTABLE" else "HIGH",
            f"Close public access on {provider}/{name}",
            "Attribution was verified, so this bucket is part of the target's estate.",
            fix, f"# re-run: python cli.py module cloud {domain or '<domain>'}", "provider-commands.txt")

    if cloud.get("probable_count"):
        add("bucket-verify", "MEDIUM",
            f"Verify ownership of {cloud['probable_count']} name-derived bucket(s)",
            "These buckets exist under target-like names but ownership is unproven.",
            "aws s3api head-bucket --bucket <name>\n"
            "gsutil ls gs://<name>   # then compare the objects with your own assets",
            f"python cli.py module cloud {domain or '<domain>'}   # require attribution 'confirmed'",
            "provider-commands.txt")

    # Takeover
    for finding in findings:
        title = str(finding.get("title", ""))
        if "CONFIRMED:" in title or "DANGLING:" in title:
            host = title.split(":", 1)[-1].split("->")[0].strip()
            add(f"takeover-{host}", "CRITICAL" if "CONFIRMED" in title else "HIGH",
                f"Remove or re-point the dangling CNAME at {host}",
                "An unclaimed third-party target can be registered by anyone.",
                f"dig +short CNAME {host}\n# delete the record, or point it at a host you control",
                f"dig +short CNAME {host}   # expect empty or a record you own",
                "dns-records.txt")

    # Threat intel
    if "listed on" in titles:
        add("delist", "HIGH", "Investigate the blocklist listing and request delisting",
            "A listing degrades mail deliverability and reputation.",
            "# confirm with the listing's own lookup tool, fix the root cause, then request removal",
            f"python cli.py module threat_intel {domain or '<domain>'}", "review.md")

    # Fallback: a weak grade must always produce at least one actionable step,
    # otherwise a report can show a HIGH finding with "nothing to change".
    weak_grade = any(grade in titles for grade in ("grade c", "grade d", "grade f"))
    already_covered = any(a["id"] in ("spf", "dmarc", "caa", "dkim", "mta-sts") for a in actions)
    if domain and weak_grade and not already_covered:
        add("posture", "HIGH", f"Raise the mail/DNS authentication posture for {domain}",
            "A grade below B means receivers may reject or distrust mail from this domain.",
            f'{domain}. 300 IN TXT "v=spf1 <your-sending-ip> -all"\n'
            f'_dmarc.{domain}. 300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"\n'
            f'{domain}. 300 IN CAA 0 issue "letsencrypt.org"\n'
            "# then enable DNSSEC at the registrar",
            f"python cli.py auto {domain} --verbose   # expect grade B or better",
            "dns-records.txt")

    return actions


def write_artifacts(profile: Dict[str, Any], actions: List[Dict[str, Any]],
                    results: Dict[str, Any], out_dir: Optional[Path] = None) -> List[str]:
    """Write the remediation bundle. Returns the paths that were created."""
    target = re.sub(r"[^A-Za-z0-9._-]", "_", profile.get("value") or "target")[:80]
    directory = Path(out_dir) if out_dir else Path("remediation") / target
    directory.mkdir(parents=True, exist_ok=True)
    written: List[str] = []

    by_artifact: Dict[str, List[Dict[str, Any]]] = {}
    for action in actions:
        by_artifact.setdefault(action["artifact"], []).append(action)

    for filename, items in by_artifact.items():
        lines = [f"# {filename} -- generated {datetime.datetime.now().isoformat(timespec='seconds')}",
                 f"# target: {profile.get('value')} ({profile.get('kind')})", ""]
        for item in items:
            lines += [f"# [{item['severity']}] {item['title']}", f"# why: {item['why']}",
                      item["fix"], "", f"# verify: {item['verify']}", ""]
        path = directory / filename
        path.write_text("\n".join(lines), encoding="utf-8")
        written.append(str(path))

    # Always emit a human checklist.
    risk = results.get("risk_score") or {}
    checklist = [
        f"# Remediation plan: {profile.get('value')}",
        "",
        f"- Generated: {datetime.datetime.now().isoformat(timespec='seconds')}",
        f"- Target type: **{profile.get('kind')}** (classification confidence: {profile.get('confidence')})",
        f"- Risk: **{risk.get('score', 0)}/100 ({risk.get('level', 'LOW')})**",
        f"- Actions: **{len(actions)}**",
        "",
        "## Ordered actions",
        "",
    ]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for idx, action in enumerate(sorted(actions, key=lambda a: order.get(a["severity"], 9)), 1):
        checklist += [
            f"### {idx}. [{action['severity']}] {action['title']}",
            "",
            f"**Why:** {action['why']}",
            "",
            "```",
            action["fix"],
            "```",
            "",
            f"**Verify:** `{action['verify']}`",
            "",
        ]
    if not actions:
        checklist += ["No remediation actions were generated; the scan found nothing actionable.", ""]

    checklist_path = directory / "PLAN.md"
    checklist_path.write_text("\n".join(checklist), encoding="utf-8")
    written.append(str(checklist_path))

    manifest = directory / "actions.json"
    manifest.write_text(json.dumps({"target": profile, "actions": actions},
                                   indent=2, default=str), encoding="utf-8")
    written.append(str(manifest))
    return written


# ─────────────────────────────────────────────────────────────────────────────
# 5. One entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_auto(target: str, apply: bool = False, deep: bool = False,
             from_cache: bool = True, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Classify, plan, execute and (optionally) write the remediation bundle."""
    profile = classify_target(target)
    plan = build_plan(profile, deep=deep)
    logger.info(f"[AUTO] {target} -> {profile['kind']} "
                f"(confidence {profile['confidence']}), {plan['step_count']} modules planned")

    if profile["kind"] == "unknown" or plan["step_count"] == 0:
        return {
            "target": target,
            "profile": profile,
            "plan": plan,
            "scan_status": "rejected",
            "error": profile["notes"][-1] if profile["notes"] else "unsupported target",
            "actions": [],
            "artifacts": [],
        }

    if profile["kind"] in ("domain", "url"):
        results = _run_domain(profile, plan, deep, from_cache)
    else:
        results = _run_generic(profile, plan)
        from calculate_risk import calculate_risk_score

        risk = calculate_risk_score(results)
        results["risk_score"] = risk
        results["findings"] = risk.get("findings", [])

    findings = results.get("findings") or (results.get("risk_score") or {}).get("findings") or []
    actions = build_actions(profile, findings, results)
    artifacts = write_artifacts(profile, actions, results, out_dir) if apply else []

    risk = results.get("risk_score") or {}
    return {
        "target": target,
        "profile": profile,
        "plan": plan,
        "scan_status": results.get("scan_status", "completed"),
        "risk_score": risk,
        "findings": findings,
        "actions": actions,
        "artifacts": artifacts,
        "next_step": (
            f"Apply {len(actions)} action(s) from {Path(artifacts[0]).parent} then re-run the scan"
            if artifacts and actions else
            f"Run again with --apply to write the {len(actions)} remediation action(s)"
            if actions else "No remediation needed; re-scan periodically."
        ),
        "results": results,
    }
