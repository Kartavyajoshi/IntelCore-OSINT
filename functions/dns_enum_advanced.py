"""Advanced DNS enumeration: typed records, wildcard-aware brute force, passive CT merge.

Rewritten to delegate parsing and transport to :mod:`dns_client`, which fixes the
bugs that made earlier output untrustworthy:

* MX records were split by hand, so a null MX (``0 .`` - RFC 7505, meaning the
  domain accepts no mail) was rendered as ``"0 "`` with an empty hostname;
* ``rstrip(".")`` was applied to every record type, corrupting SRV targets and
  SOA data and collapsing the root label of a null MX to an empty string;
* a wildcard DNS zone was detected but brute-force hits were still reported;
* "resolver unreachable" and "record absent" were the same code path.
"""

from __future__ import annotations

import socket
import time
from typing import Any, Dict, List, Optional

import dns.query
import dns.zone

import dns_client
from domain_intel import crt_sh_subdomains
from logger import get_logger

logger = get_logger()

COMMON_SUBDOMAINS: List[str] = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "imap", "ns", "ns1", "ns2",
    "admin", "test", "api", "dev", "staging", "stage", "beta", "demo", "blog",
    "shop", "cdn", "gateway", "proxy", "backup", "db", "database", "dns",
    "server", "host", "web", "app", "apps", "auth", "secure", "vpn", "git",
    "jenkins", "docker", "k8s", "elastic", "monitoring", "logs", "grafana",
    "prometheus", "api-v1", "api-v2", "graphql", "rest", "ws", "socket",
    "assets", "static", "media", "uploads", "download", "downloads", "files",
    "images", "video", "docs", "portal", "support", "help", "status",
    "legacy", "old", "new", "temp", "intranet", "internal", "partner",
    "careers", "jobs", "news", "events", "m", "mobile", "id", "sso", "oauth",
]


def _record_set(domain: str) -> Dict[str, Any]:
    """Collect typed DNS records for the apex, in parallel."""
    from concurrent.futures import ThreadPoolExecutor

    queries = {
        "A": lambda: dns_client.a_records(domain),
        "AAAA": lambda: dns_client.aaaa_records(domain),
        "MX": lambda: dns_client.mx_records(domain),
        "TXT": lambda: dns_client.txt_records(domain),
        "NS": lambda: dns_client.ns_records(domain),
        "CNAME": lambda: dns_client.cname_records(domain),
        "SOA": lambda: [dns_client.soa_record(domain)] if dns_client.soa_record(domain) else [],
        "CAA": lambda: dns_client.caa_records(domain),
        "SRV": lambda: dns_client.srv_records(f"_sip._tcp.{domain}"),
    }
    out: Dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=len(queries)) as pool:
        futures = {pool.submit(fn): rtype for rtype, fn in queries.items()}
        for fut in futures:
            rtype = futures[fut]
            try:
                out[rtype] = fut.result()
            except Exception as exc:  # one broken type must not kill the set
                logger.warning(f"[DNS] {rtype} lookup failed for {domain}: {exc}")
                out[rtype] = []
    return out


def _resolve_subdomain(candidate: str, domain: str, wildcard: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Resolve one candidate, rejecting wildcard artefacts.

    A first (one query per name); CNAME is only fetched when A is empty, which
    halves the request volume without losing alias-only hosts.
    """
    full = f"{candidate}.{domain}"
    ips = dns_client.a_records(full)
    cnames = [] if ips else dns_client.cname_records(full)
    if not ips and not cnames:
        return None

    if wildcard.get("wildcard"):
        # A wildcard zone answers for every name; only keep names whose answer
        # differs from the wildcard's own answer.
        if ips and wildcard.get("ips") and set(ips).issubset(set(wildcard["ips"])):
            return None
        if cnames and wildcard.get("cnames") and set(cnames).issubset(set(wildcard["cnames"])):
            return None

    return {
        "subdomain": full,
        "ips": ips,
        "cnames": cnames,
        "found": True,
        "source": "bruteforce",
    }


def _bruteforce_subdomains(domain: str, max_workers: int = 30) -> List[Dict[str, Any]]:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    wildcard = dns_client.is_wildcard(domain)
    if wildcard["wildcard"]:
        logger.info(f"[DNS] Wildcard DNS detected on {domain}; filtering wildcard artefacts")

    found: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_resolve_subdomain, name, domain, wildcard): name
            for name in COMMON_SUBDOMAINS
        }
        for fut in as_completed(futures):
            try:
                result = fut.result()
            except Exception:
                continue
            if result:
                found.append(result)
    return found


def _attempt_zone_transfer(domain: str, nameservers: List[str]) -> Dict[str, Any]:
    """Attempt AXFR against each authoritative NS, bounded by a hard timeout."""
    for ns in nameservers[:2]:
        try:
            ns_ip = socket.gethostbyname(ns)
        except (socket.gaierror, UnicodeError):
            continue
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=3.0, lifetime=5.0))
        except Exception as exc:
            logger.info(f"[DNS] AXFR refused by {ns}: {type(exc).__name__}")
            continue
        records = {}
        for name, node in zone.items():
            records[str(name)] = [
                {"type": str(rdataset.rdtype), "values": [rr.to_text() for rr in rdataset]}
                for rdataset in node
            ]
        return {
            "success": True,
            "nameserver": ns,
            "records_count": len(records),
            "sample_records": sorted(records)[:25],
        }
    return {"success": False, "message": "Zone transfer refused by all authoritative nameservers"}


def _analyze_dns_intel(records: Dict[str, Any], subdomains: List[Dict[str, Any]],
                       zone_transfer: Dict[str, Any], dmarc: List[str]) -> Dict[str, Any]:
    txt = records.get("TXT", [])
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    mx = records.get("MX", [])
    null_mx = bool(mx) and all(m.get("null_mx") for m in mx)

    provider = "Unknown"
    if null_mx:
        provider = "None (null MX - domain does not accept mail)"
    elif mx:
        host = (mx[0].get("host") or "").lower()
        for marker, label in (
            ("google", "Google Workspace"), ("outlook", "Microsoft 365"),
            ("microsoft", "Microsoft 365"), ("protonmail", "ProtonMail"),
            ("zoho", "Zoho"), ("yandex", "Yandex"), ("qq.com", "Tencent"),
            ("mimecast", "Mimecast"), ("proofpoint", "Proofpoint"),
            ("barracuda", "Barracuda"), ("amazonses", "Amazon SES"),
        ):
            if marker in host:
                provider = label
                break
        else:
            provider = "Self-hosted/Other"

    return {
        "mail_provider": provider,
        "null_mx": null_mx,
        "has_spf": bool(spf),
        "spf_record": spf,
        "has_dmarc": bool(dmarc),
        "has_dkim": any("v=dkim1" in t.lower() or "_domainkey" in t.lower() for t in txt),
        "has_caa": bool(records.get("CAA")),
        "name_servers_count": len(records.get("NS", [])),
        "mx_servers_count": len(mx),
        "subdomains_count": len(subdomains),
        "zone_transfer_allowed": bool(zone_transfer.get("success")),
    }


def dns_enum_advanced(target: str, bruteforce: bool = True, zone_transfer: bool = True,
                      passive: bool = True) -> Dict[str, Any]:
    """Enumerate DNS records, subdomains (active + passive) and zone-transfer exposure."""
    logger.info(f"[DNS] Starting enumeration for: {target}")
    started = time.time()
    target = target.strip().lower().replace("http://", "").replace("https://", "").split("/")[0]

    result: Dict[str, Any] = {
        "status": "completed",
        "target": target,
        "dns_records": {},
        "records": {},
        "subdomains": [],
        "zone_transfer": None,
        "nameservers": [],
        "mx_servers": [],
        "wildcard": {},
        "dmarc": [],
        "intelligence": {},
        "warnings": [],
        "confidence": "high",
        "timestamp": time.time(),
    }

    try:
        records = _record_set(target)
        result["records"] = records
        # Flat view kept for downstream consumers that expect simple lists.
        result["dns_records"] = {
            "A": records.get("A", []),
            "AAAA": records.get("AAAA", []),
            "MX": [f"{m['priority']} {m['host'] or '.'}" for m in records.get("MX", [])],
            "TXT": records.get("TXT", []),
            "NS": records.get("NS", []),
            "CNAME": records.get("CNAME", []),
            "SOA": [records["SOA"][0]] if records.get("SOA") else [],
            "CAA": records.get("CAA", []),
            "SRV": records.get("SRV", []),
        }
        result["nameservers"] = records.get("NS", [])
        result["mx_servers"] = records.get("MX", [])
        result["wildcard"] = dns_client.is_wildcard(target)

        dmarc = dns_client.txt_records(f"_dmarc.{target}")
        result["dmarc"] = dmarc
        result["caa"] = records.get("CAA", [])

        if zone_transfer and result["nameservers"]:
            result["zone_transfer"] = _attempt_zone_transfer(target, result["nameservers"])
        else:
            result["zone_transfer"] = {"success": False, "message": "No authoritative nameservers found"}

        collected: Dict[str, Dict[str, Any]] = {}

        if passive:
            ct = crt_sh_subdomains(target)
            if ct["status"] == "unavailable":
                result["warnings"].append(f"Passive CT enumeration unavailable: {ct.get('error')}")
            for host in ct.get("subdomains", []):
                if host == target:
                    continue
                collected.setdefault(host, {
                    "subdomain": host, "ips": dns_client.a_records(host),
                    "cnames": dns_client.cname_records(host), "found": True, "source": "crt.sh",
                })

        if bruteforce:
            for entry in _bruteforce_subdomains(target):
                existing = collected.get(entry["subdomain"])
                if existing:
                    existing["source"] = f"{existing['source']},bruteforce"
                    if not existing["ips"]:
                        existing["ips"] = entry["ips"]
                else:
                    collected[entry["subdomain"]] = entry

        result["subdomains"] = sorted(collected.values(), key=lambda s: s["subdomain"])
        result["intelligence"] = _analyze_dns_intel(
            records, result["subdomains"], result["zone_transfer"] or {}, dmarc
        )

        if not records.get("A") and not records.get("NS"):
            result["warnings"].append("No A or NS records returned; the domain may not resolve.")
            result["confidence"] = "low"
        if result["wildcard"].get("wildcard"):
            result["warnings"].append(
                "Wildcard DNS is enabled; active subdomain results exclude wildcard artefacts."
            )

        result["elapsed_seconds"] = round(time.time() - started, 2)
        logger.info(
            f"[DNS] Done in {result['elapsed_seconds']}s: "
            f"{len(result['subdomains'])} subdomains, {len(result['nameservers'])} NS, "
            f"{len(result['mx_servers'])} MX"
        )
        return result

    except Exception as exc:
        logger.error(f"[DNS] Enumeration failed: {exc}")
        return {
            "status": "error",
            "target": target,
            "message": f"DNS enumeration failed: {exc}",
            "error": str(exc),
            "subdomains": [],
            "dns_records": {},
        }
