"""Threat-intelligence lookups against free, community sources.

Design notes
------------
Earlier versions of this module produced false positives because they treated *any*
answer from a DNSBL as a positive listing.  DNSBLs use the return code to carry
meaning:

* ``127.255.255.0/24``  - the query was **refused** (public resolver / rate limit).
  This is an error, *not* a listing.
* ``127.0.0.1`` on URIBL - the query was **blocked**, again not a listing.
* ``127.0.0.2`` / ``127.0.1.x`` etc. - a genuine listing, with the code naming the
  responsible sub-list.

Every source now reports an explicit ``verdict`` of ``listed``, ``clean``,
``refused``, or ``unavailable`` so that "we could not check" is never silently
rendered as "clean".

Additionally, abuse.ch (URLhaus / ThreatFox) moved behind an ``Auth-Key`` in 2025;
without a key those calls return HTTP 401.  They are therefore reported as
``unavailable`` unless ``ABUSECH_AUTH_KEY`` is set, instead of pretending the
target is clean.  AbuseIPDB's unauthenticated ``Key: public`` trick no longer
works; it requires ``ABUSEIPDB_API_KEY``.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple

import requests

try:  # dnspython is a declared dependency, but never let an import break a scan
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover - dependency guard
    dns = None

from logger import get_logger

logger = get_logger()

TIMEOUT = 6
_DOH_ENDPOINTS = (
    ("https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("https://dns.google/resolve", {}),
)

# ─────────────────────────────────────────────────────────────────────────────
# DNSBL registry
# ─────────────────────────────────────────────────────────────────────────────
# ``kind`` decides which artifact is looked up: an IP or a domain.
# ``codes`` maps the last octet (or the full return address) to a human reason.
# ``blocked_code`` is the return code meaning "we are not allowed to ask".

IP_DNSBLS: Dict[str, Dict[str, Any]] = {
    "zen.spamhaus.org": {
        "name": "Spamhaus ZEN",
        "codes": {
            "127.0.0.2": "SBL (spam source)",
            "127.0.0.3": "SBL CSS (snowshoe)",
            "127.0.0.4": "XBL (exploited machine)",
            "127.0.0.9": "DROP (hijacked netblock)",
            "127.0.0.10": "PBL (ISP-provided, not for mail)",
            "127.0.0.11": "PBL (dynamic/residential)",
        },
    },
    "b.barracudacentral.org": {"name": "Barracuda BRBL", "codes": {"127.0.0.2": "listed"}},
    "bl.spamcop.net": {"name": "SpamCop", "codes": {"127.0.0.2": "reported spam source"}},
    "cbl.abuseat.org": {"name": "Composite BL (CBL)", "codes": {"127.0.0.2": "listed"}},
    "bl.mailspike.net": {"name": "Mailspike", "codes": {"127.0.0.2": "listed"}},
    "spam.sorbs.net": {"name": "SORBS SPAM", "codes": {"127.0.0.2": "listed"}},
}

DOMAIN_DNSBLS: Dict[str, Dict[str, Any]] = {
    "dbl.spamhaus.org": {
        "name": "Spamhaus DBL",
        "codes": {
            "127.0.1.2": "spam domain",
            "127.0.1.4": "phishing domain",
            "127.0.1.5": "malware domain",
            "127.0.1.6": "botnet C&C domain",
            "127.0.1.102": "abused legitimate domain",
        },
    },
    "black.uribl.com": {
        "name": "URIBL Black",
        "blocked_code": "127.0.0.1",
        "codes": {
            "127.0.0.2": "listed in black (spam/phish/malware)",
            "127.0.0.4": "listed in grey",
            "127.0.0.8": "listed in multi",
            "127.0.0.32": "listed in red",
        },
    },
    "multi.surbl.org": {
        "name": "SURBL Multi",
        "codes": {
            "127.0.0.2": "spam (SC)",
            "127.0.0.4": "phishing (PH)",
            "127.0.0.8": "malware (MW)",
            "127.0.0.16": "abuse (AB)",
            "127.0.0.32": "cracked site (CR)",
            "127.0.0.64": "zero-day exploit (ZD)",
        },
    },
}

# Hosting/CDN operators whose IPs are shared by thousands of unrelated tenants.
SHARED_INFRA_ASN_KEYWORDS = (
    "cloudflare", "amazon", "aws", "google", "akamai", "fastly", "microsoft",
    "azure", "digitalocean", "linode", "ovh", "hetzner", "oracle", "alibaba",
)


# ─────────────────────────────────────────────────────────────────────────────
# DNS resolution (system resolver first, DoH as fallback)
# ─────────────────────────────────────────────────────────────────────────────

def _system_resolve(qname: str, rdtype: str, lifetime: float = 4.0) -> Optional[List[str]]:
    """Resolve through the OS-configured resolver. Returns None when unusable."""
    if dns is None:
        return None
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = min(3.0, lifetime)
        resolver.lifetime = lifetime
        answer = resolver.resolve(qname, rdtype)
        return [str(r).strip('"').rstrip(".") for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return None


def _doh_resolve(qname: str, rdtype: str, timeout: float = 4.0) -> Optional[List[str]]:
    """Resolve over DNS-over-HTTPS. Returns None when every endpoint failed."""
    for url, extra_headers in _DOH_ENDPOINTS:
        try:
            headers = {"User-Agent": "IntelCore-OSINT/2.0", **extra_headers}
            resp = requests.get(
                url, params={"name": qname, "type": rdtype}, headers=headers, timeout=timeout
            )
            if resp.status_code != 200:
                continue
            data = resp.json()
            status = data.get("Status")
            if status == 3:            # NXDOMAIN - a definitive "no"
                return []
            if status != 0:
                continue
            return [a.get("data", "").strip('"') for a in data.get("Answer", []) if a.get("data")]
        except (requests.RequestException, ValueError):
            continue
    return None


def _resolve_a(qname: str) -> Optional[List[str]]:
    """Resolve A records, preferring the system resolver.

    Returns a list (possibly empty for NXDOMAIN) when the name was actually
    answered, or ``None`` when no resolver could be reached - the caller must
    not treat ``None`` as "not listed".
    """
    records = _system_resolve(qname, "A")
    if records is None:
        records = _doh_resolve(qname, "A")
    return records


def _txt(qname: str) -> List[str]:
    records = _system_resolve(qname, "TXT")
    if records is None:
        records = _doh_resolve(qname, "TXT")
    return records or []


# ─────────────────────────────────────────────────────────────────────────────
# DNSBL query + verdict interpretation
# ─────────────────────────────────────────────────────────────────────────────

def _reverse_ipv4(ip: str) -> Optional[str]:
    try:
        return ".".join(reversed(str(ipaddress.IPv4Address(ip)).split(".")))
    except ValueError:
        return None


def _classify_dnsbl_response(returned: List[str], spec: Dict[str, Any]) -> Tuple[str, Optional[str], List[str]]:
    """Turn DNSBL answer IPs into ``(verdict, reason, raw_codes)``.

    verdict is one of ``listed``, ``clean``, ``refused``.
    """
    if not returned:
        return "clean", None, []

    codes: List[str] = []
    reasons: List[str] = []
    refused = False
    blocked = False

    for raw in returned:
        code = raw.split()[0].strip()
        codes.append(code)

        # 127.255.255.0/24 is the RFC 5782 "query refused" convention.
        if code.startswith("127.255.255."):
            refused = True
            continue
        if spec.get("blocked_code") and code == spec["blocked_code"]:
            blocked = True
            continue

        reason = (spec.get("codes") or {}).get(code)
        if reason:
            reasons.append(reason)
        elif code.startswith("127.0.0.") and code != "127.0.0.0":
            # Unknown but non-error code: treat as a listing rather than drop it.
            reasons.append(f"listed (code {code})")

    if reasons:
        return "listed", "; ".join(sorted(set(reasons))), codes
    if refused or blocked:
        return "refused", "query refused/blocked by the blocklist operator", codes
    return "clean", None, codes


def _query_dnsbl(host: str, lookup: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    qname = f"{lookup}.{host}"
    entry: Dict[str, Any] = {
        "blocklist": spec["name"],
        "host": host,
        "query": qname,
        "listed": False,
        "verdict": "unavailable",
        "reason": None,
        "response": None,
        "codes": [],
    }
    answers = _resolve_a(qname)
    if answers is None:
        entry["reason"] = "no resolver reachable; listing status unknown"
        return entry
    if answers:
        verdict, reason, codes = _classify_dnsbl_response(answers, spec)
        entry.update({
            "verdict": verdict,
            "listed": verdict == "listed",
            "reason": reason,
            "response": answers[0],
            "codes": codes,
        })
    else:
        # A definitive NXDOMAIN/empty answer from a NXDOMAIN-based list.
        entry.update({"verdict": "clean", "reason": None})
    return entry


def _check_dnsbls(items: List[str], registry: Dict[str, Dict[str, Any]], kind: str) -> List[Dict[str, Any]]:
    """Query several DNSBLs concurrently for every item in ``items``."""
    # Build explicit (target, host, lookup-label, spec) probes up front so the
    # reverse-IP transform can never leak between loop iterations.
    probes: List[Tuple[str, str, str, Dict[str, Any]]] = []
    for item in items:
        if not item:
            continue
        if kind == "ip":
            label = _reverse_ipv4(item)
        else:
            label = str(item).strip(".").lower()
        if not label:
            continue
        for host, spec in registry.items():
            probes.append((item, host, label, spec))

    if not probes:
        return []

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(len(probes), 12)) as pool:
        futures = {
            pool.submit(_query_dnsbl, host, label, spec): (item, host)
            for item, host, label, spec in probes
        }
        for fut in as_completed(futures):
            item, host = futures[fut]
            try:
                entry = fut.result()
            except Exception as exc:  # never let one blocklist kill the scan
                entry = {
                    "blocklist": registry[host]["name"], "host": host, "listed": False,
                    "verdict": "unavailable", "reason": str(exc), "response": None, "codes": [],
                }
            entry["target"] = item
            results.append(entry)
    return sorted(results, key=lambda e: (e["blocklist"], e["target"]))


# ─────────────────────────────────────────────────────────────────────────────
# Infrastructure context
# ─────────────────────────────────────────────────────────────────────────────

def _asn_context(ip: str) -> Dict[str, Any]:
    """Team Cymru ASN lookup so shared-CDN IPs are not mistaken for the target's own."""
    ctx: Dict[str, Any] = {"asn": None, "as_name": None, "shared_infrastructure": None}
    reverse = _reverse_ipv4(ip)
    if not reverse:
        return ctx
    for txt in _txt(f"{reverse}.origin.asn.cymru.com"):
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) >= 2:
            asn = parts[0].split()[0] if parts[0] else None
            if asn and asn.isdigit():
                ctx["asn"] = f"AS{asn}"
                for as_txt in _txt(f"AS{asn}.asn.cymru.com"):
                    as_parts = [p.strip() for p in as_txt.split("|")]
                    if len(as_parts) >= 5:
                        ctx["as_name"] = as_parts[4]
                        break
            break
    name = (ctx.get("as_name") or "").lower()
    if name:
        ctx["shared_infrastructure"] = any(k in name for k in SHARED_INFRA_ASN_KEYWORDS)
    return ctx


# ─────────────────────────────────────────────────────────────────────────────
# Third-party feeds
# ─────────────────────────────────────────────────────────────────────────────

def _check_abuseipdb(ip: Optional[str]) -> Dict[str, Any]:
    """AbuseIPDB requires an API key; report honestly when one is absent."""
    result: Dict[str, Any] = {"checked": False, "verdict": "unavailable", "abuse_score": None,
                              "total_reports": None, "last_reported": None}
    if not ip:
        result["reason"] = "no IP resolved"
        return result
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        result["reason"] = "ABUSEIPDB_API_KEY not configured (the old 'public' key no longer works)"
        return result
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Accept": "application/json", "Key": key},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result.update({
                "checked": True,
                "verdict": "reported" if data.get("abuseConfidenceScore", 0) > 0 else "clean",
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "last_reported": data.get("lastReportedAt"),
                "country_code": data.get("countryCode"),
                "usage_type": data.get("usageType"),
            })
        else:
            result["reason"] = f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        result["reason"] = str(exc)
    return result


def _check_otx(indicator: str, kind: str = "domain") -> Dict[str, Any]:
    """AlienVault OTX indicator lookup (free, no key required)."""
    path = f"domain/{indicator}" if kind == "domain" else f"IPv4/{indicator}"
    result: Dict[str, Any] = {
        "checked": False, "verdict": "unavailable", "pulse_count": 0,
        "reputation": None, "whitelisted": False, "validation": [],
        "malware_families": [], "related_attacks": [],
    }
    try:
        resp = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/{path}/general",
            headers={"User-Agent": "IntelCore-OSINT/2.0"},
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            result["reason"] = f"HTTP {resp.status_code}"
            return result
        data = resp.json()
        pulse_info = data.get("pulse_info") or {}
        validation = data.get("validation") or []

        whitelisted = any(
            "whitelist" in str(v.get("name", "")).lower() or "whitelist" in str(v.get("message", "")).lower()
            for v in validation
        )
        families = set()
        for pulse in (pulse_info.get("pulses") or [])[:50]:
            for tag in pulse.get("tags") or []:
                families.add(str(tag).lower())

        result.update({
            "checked": True,
            "verdict": "whitelisted" if whitelisted else ("reported" if pulse_info.get("count", 0) else "clean"),
            "pulse_count": pulse_info.get("count", 0),
            "reputation": data.get("reputation"),
            "whitelisted": whitelisted,
            "validation": [
                {"name": v.get("name"), "source": v.get("source"), "message": v.get("message")}
                for v in validation[:8]
            ],
            "malware_families": sorted(families)[:15],
            "related_attacks": [p.get("name", "") for p in (pulse_info.get("pulses") or [])[:5]],
        })
    except (requests.RequestException, ValueError) as exc:
        result["reason"] = str(exc)
    return result


def _abusech_call(endpoint: str, payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """POST to abuse.ch with optional Auth-Key. Returns (json, note)."""
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    headers = {"User-Agent": "IntelCore-OSINT/2.0"}
    if key:
        headers["Auth-Key"] = key
    try:
        resp = requests.post(endpoint, json=payload, headers=headers, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return None, str(exc)
    if resp.status_code == 401:
        return None, "abuse.ch requires an Auth-Key (set ABUSECH_AUTH_KEY)"
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}"
    try:
        return resp.json(), ""
    except ValueError:
        return None, "invalid JSON response"


def _check_urlhaus(domain: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"checked": False, "verdict": "unavailable", "in_urlhaus": False,
                              "url_count": 0, "threat_types": [], "sample_urls": []}
    data, note = _abusech_call("https://urlhaus-api.abuse.ch/v1/host/", {"host": domain})
    if data is None:
        result["reason"] = note
        return result
    result["checked"] = True
    if data.get("query_status") == "is_host":
        urls = data.get("urls") or []
        result.update({
            "verdict": "reported",
            "in_urlhaus": True,
            "url_count": len(urls),
            "threat_types": sorted({u.get("threat") for u in urls if u.get("threat")}),
            "sample_urls": [u.get("url", "") for u in urls[:3]],
        })
    else:
        result["verdict"] = "clean"
    return result


def _check_threatfox(ioc: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"checked": False, "verdict": "unavailable", "found": False,
                              "threat_type": None, "malware": None}
    data, note = _abusech_call(
        "https://threatfox-api.abuse.ch/api/v1/", {"query": "search_ioc", "search_term": ioc}
    )
    if data is None:
        result["reason"] = note
        return result
    result["checked"] = True
    if data.get("query_status") == "ok" and data.get("data"):
        entry = data["data"][0]
        result.update({
            "verdict": "reported",
            "found": True,
            "threat_type": entry.get("threat_type"),
            "malware": entry.get("malware"),
            "confidence": entry.get("confidence_level"),
            "first_seen": entry.get("first_seen"),
        })
    else:
        result["verdict"] = "clean"
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Main entry point
# ─────────────────────────────────────────────────────────────────────────────

def threat_intel_lookup(domain: str, ip: Optional[str] = None) -> Dict[str, Any]:
    """Correlate community threat feeds for a domain (and its resolved IP).

    Every source returns a ``verdict`` distinguishing a genuine listing from a
    refused query or an unavailable feed.  The composite ``threat_score`` only
    consumes *verified* listings, and signals derived from shared CDN
    infrastructure are downgraded because they cannot be attributed to the target.
    """
    logger.info(f"[THREAT INTEL] Starting threat intelligence lookup for: {domain}")
    started = time.time()

    if not ip:
        try:
            ip = socket.gethostbyname(domain)
        except (socket.gaierror, UnicodeError):
            ip = None

    results: Dict[str, Any] = {
        "domain": domain,
        "ip": ip,
        "module": "threat_intel_lookup",
        "status": "completed",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "threat_level": "CLEAN",
        "threat_score": 0,
        "blocklist_hits": 0,
        "confidence": "high",
        "warnings": [],
        "dnsbl_results": [],
        "domain_dnsbl_results": [],
        "otx_domain": {},
        "otx_ip": {},
        "urlhaus": {},
        "threatfox_domain": {},
        "abuseipdb": {},
        "infrastructure": {},
        "sources": {},
        "summary": {
            "listed_in_dnsbls": 0,
            "listed_domain_lists": 0,
            "refused_queries": 0,
            "unavailable_sources": 0,
            "otx_pulses": 0,
            "urlhaus_found": False,
            "threatfox_found": False,
            "whitelisted": False,
        },
    }

    # Fan out the independent lookups.
    with ThreadPoolExecutor(max_workers=8) as pool:
        f_ip_dnsbl = pool.submit(_check_dnsbls, [ip], IP_DNSBLS, "ip") if ip else None
        f_dom_dnsbl = pool.submit(_check_dnsbls, [domain], DOMAIN_DNSBLS, "domain")
        f_otx_dom = pool.submit(_check_otx, domain, "domain")
        f_otx_ip = pool.submit(_check_otx, ip, "ip") if ip else None
        f_urlhaus = pool.submit(_check_urlhaus, domain)
        f_tf_dom = pool.submit(_check_threatfox, domain)
        f_abuse = pool.submit(_check_abuseipdb, ip)
        f_infra = pool.submit(_asn_context, ip) if ip else None

        if f_ip_dnsbl:
            results["dnsbl_results"] = f_ip_dnsbl.result()
        results["domain_dnsbl_results"] = f_dom_dnsbl.result()
        results["otx_domain"] = f_otx_dom.result()
        if f_otx_ip:
            results["otx_ip"] = f_otx_ip.result()
        results["urlhaus"] = f_urlhaus.result()
        results["threatfox_domain"] = f_tf_dom.result()
        results["abuseipdb"] = f_abuse.result()
        if f_infra:
            results["infrastructure"] = f_infra.result()

    infra = results["infrastructure"] or {}
    shared_ip = bool(infra.get("shared_infrastructure"))
    score = 0

    # ── IP DNSBLs ────────────────────────────────────────────────────────────
    ip_listed = [r for r in results["dnsbl_results"] if r["verdict"] == "listed"]
    ip_refused = [r for r in results["dnsbl_results"] if r["verdict"] == "refused"]
    ip_unavailable = [r for r in results["dnsbl_results"] if r["verdict"] == "unavailable"]
    results["summary"]["listed_in_dnsbls"] = len(ip_listed)
    results["summary"]["refused_queries"] += len(ip_refused)

    if ip_listed:
        # A CDN edge IP is shared by thousands of tenants; a listing there says
        # nothing reliable about *this* domain, so it is recorded but down-weighted.
        weight = 4 if shared_ip else 12
        score += min(len(ip_listed) * weight, 30 if shared_ip else 40)
        if shared_ip:
            results["warnings"].append(
                f"IP {ip} belongs to shared infrastructure ({infra.get('as_name') or 'CDN'}); "
                "IP blocklist hits are not attributable to this domain."
            )
    if ip_refused:
        results["warnings"].append(
            f"{len(ip_refused)} blocklist quer{'y' if len(ip_refused) == 1 else 'ies'} were refused "
            "(public DNS resolver or rate limit); those sources are inconclusive, not clean."
        )
    if ip_unavailable:
        results["warnings"].append(
            f"{len(ip_unavailable)} IP blocklist quer{'y' if len(ip_unavailable) == 1 else 'ies'} "
            "could not be resolved; those sources are inconclusive, not clean."
        )

    # ── Domain DNSBLs ────────────────────────────────────────────────────────
    dom_listed = [r for r in results["domain_dnsbl_results"] if r["verdict"] == "listed"]
    dom_refused = [r for r in results["domain_dnsbl_results"] if r["verdict"] == "refused"]
    dom_unavailable = [r for r in results["domain_dnsbl_results"] if r["verdict"] == "unavailable"]
    results["summary"]["listed_domain_lists"] = len(dom_listed)
    results["summary"]["refused_queries"] += len(dom_refused)
    results["blocklist_hits"] = len(ip_listed) + len(dom_listed)
    score += min(len(dom_listed) * 20, 40)
    if dom_unavailable:
        results["warnings"].append(
            f"{len(dom_unavailable)} domain blocklist quer{'y' if len(dom_unavailable) == 1 else 'ies'} "
            "could not be resolved; those sources are inconclusive, not clean."
        )

    # ── OTX ──────────────────────────────────────────────────────────────────
    otx = results["otx_domain"]
    results["summary"]["otx_pulses"] = otx.get("pulse_count", 0)
    results["summary"]["whitelisted"] = bool(otx.get("whitelisted"))
    if otx.get("whitelisted"):
        results["warnings"].append("AlienVault OTX lists this domain as whitelisted/popular.")
    elif otx.get("checked"):
        reputation = otx.get("reputation")
        if isinstance(reputation, (int, float)) and reputation < 0:
            score += min(int(abs(reputation)), 20)
        elif otx.get("pulse_count", 0) >= 20:
            # Pulse volume on popular/generic domains is noisy; treat as weak context.
            score += 5
            results["warnings"].append(
                f"OTX reports {otx['pulse_count']} pulses, but pulse count alone is weak evidence; "
                "review the pulse contents before acting."
            )
    else:
        results["summary"]["unavailable_sources"] += 1

    # ── abuse.ch + AbuseIPDB ─────────────────────────────────────────────────
    if results["urlhaus"].get("in_urlhaus"):
        results["summary"]["urlhaus_found"] = True
        score += 25
    if results["threatfox_domain"].get("found"):
        results["summary"]["threatfox_found"] = True
        score += 20
    abuse = results["abuseipdb"]
    if abuse.get("checked") and (abuse.get("abuse_score") or 0) > 0:
        score += min(int(abuse["abuse_score"]) // 5, 15)

    # ── Verdict ──────────────────────────────────────────────────────────────
    total = max(0, min(score, 100))
    results["threat_score"] = total
    results["threat_level"] = (
        "CRITICAL" if total >= 70 else
        "HIGH" if total >= 45 else
        "MEDIUM" if total >= 20 else
        "LOW" if total > 0 else
        "CLEAN"
    )

    # Per-source availability, surfaced in reports so analysts know what was checked.
    results["sources"] = {
        "dnsbl_ip": {"queried": len(results["dnsbl_results"]),
                     "refused": len(ip_refused), "listed": len(ip_listed)},
        "dnsbl_domain": {"queried": len(results["domain_dnsbl_results"]),
                         "refused": len(dom_refused), "listed": len(dom_listed)},
        "otx": results["otx_domain"].get("verdict", "unavailable"),
        "urlhaus": results["urlhaus"].get("verdict", "unavailable"),
        "threatfox": results["threatfox_domain"].get("verdict", "unavailable"),
        "abuseipdb": results["abuseipdb"].get("verdict", "unavailable"),
    }
    unavailable = sum(
        1 for v in (results["otx_domain"], results["urlhaus"], results["threatfox_domain"],
                    results["abuseipdb"])
        if v.get("verdict") == "unavailable"
    )
    results["summary"]["unavailable_sources"] = unavailable
    if unavailable:
        results["confidence"] = "medium" if unavailable < 3 else "low"
        results["warnings"].append(
            f"{unavailable} of 4 third-party feeds were unavailable; absence of a hit is not proof of safety."
        )

    elapsed = round(time.time() - started, 2)
    results["elapsed_seconds"] = elapsed
    results["evidence"] = [
        {
            "source": r["blocklist"],
            "verdict": r["verdict"],
            "detail": r.get("reason") or f"{r['target']} queried as {r.get('query', '')}",
        }
        for r in (results["dnsbl_results"] + results["domain_dnsbl_results"])
        if r["verdict"] in ("listed", "refused")
    ]

    logger.info(
        f"[THREAT INTEL] Done in {elapsed}s. Score: {total}/100 ({results['threat_level']}), "
        f"confirmed listings: {results['blocklist_hits']}, refused queries: {results['summary']['refused_queries']}"
    )
    return results
