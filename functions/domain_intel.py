"""Passive domain intelligence: certificate-transparency subdomains and RDAP registry data.

Both sources are free and keyless, which makes them the backbone of passive recon:
they reveal infrastructure without ever touching the target's own servers.

RDAP matters because it replaces WHOIS parsing with structured JSON - it gives
domain age, registrar, status flags and nameservers without a `whois` dependency.
"""

from __future__ import annotations

import datetime
import re
import threading
import time
from typing import Any, Dict, List, Optional

import requests

from logger import get_logger

logger = get_logger()

_UA = {"User-Agent": "IntelCore-OSINT/2.0"}
_INVALID_HOST = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$")

# crt.sh is slow and rate-limited. Several modules want its output, so results
# are cached (and concurrent callers share a single in-flight request) rather
# than each module hammering the service independently.
_CT_CACHE: Dict[str, Any] = {}
_CT_LOCK = threading.Lock()
_CT_TTL = 600.0


def _clean_host(name: str) -> Optional[str]:
    host = name.strip().lower().strip(".")
    host = host.lstrip("*.")          # wildcard certs: *.example.com
    if not host or " " in host or "@" in host:
        return None
    labels = host.split(".")
    if len(labels) < 2 or not all(_INVALID_HOST.match(label) for label in labels):
        return None
    return host


def crt_sh_subdomains(domain: str, timeout: int = 25) -> Dict[str, Any]:
    """Harvest subdomains from certificate transparency logs.

    crt.sh returns HTTP 502 under load fairly often, so CertSpotter is used as a
    fallback.  The responding source is recorded rather than presented as if both
    were crt.sh.

    Returns ``{"status", "source", "subdomains", "certificate_count", "error"}``.
    ``status`` is ``ok``, ``empty`` or ``unavailable`` - never a silent empty list
    pretending the domain has no subdomains.
    """
    domain = domain.strip().lower()
    with _CT_LOCK:
        cached = _CT_CACHE.get(domain)
        if cached and (time.time() - cached[0]) < _CT_TTL:
            return cached[1]

    result = _crt_sh_fetch(domain, timeout)
    if result["status"] == "unavailable":
        fallback = _certspotter_fetch(domain, timeout)
        if fallback["status"] in ("ok", "empty"):
            fallback["fallback_from"] = f"crt.sh: {result.get('error')}"
            result = fallback

    with _CT_LOCK:
        _CT_CACHE[domain] = (time.time(), result)
    return result


def _certspotter_fetch(domain: str, timeout: int) -> Dict[str, Any]:
    """Certificate-transparency subdomains from the CertSpotter API."""
    result: Dict[str, Any] = {
        "status": "unavailable",
        "source": "certspotter",
        "subdomains": [],
        "certificate_count": 0,
        "error": None,
    }
    try:
        resp = requests.get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            headers=_UA,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        result["error"] = str(exc)
        return result
    if resp.status_code != 200:
        result["error"] = f"HTTP {resp.status_code}"
        return result
    try:
        rows = resp.json()
    except ValueError:
        result["error"] = "invalid CertSpotter JSON"
        return result
    if not isinstance(rows, list):
        result["error"] = "unexpected CertSpotter payload"
        return result

    suffix = f".{domain}"
    found = set()
    for row in rows:
        for candidate in row.get("dns_names") or []:
            host = _clean_host(str(candidate))
            if host and (host == domain or host.endswith(suffix)):
                found.add(host)

    result["certificate_count"] = len(rows)
    result["subdomains"] = sorted(found)
    result["status"] = "ok" if found else "empty"
    return result


def _crt_sh_fetch(domain: str, timeout: int) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": "unavailable",
        "source": "crt.sh",
        "subdomains": [],
        "certificate_count": 0,
        "error": None,
    }
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
            headers=_UA,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        result["error"] = str(exc)
        return result

    if resp.status_code != 200:
        result["error"] = f"HTTP {resp.status_code}"
        return result

    try:
        rows = resp.json()
    except ValueError:
        result["error"] = "crt.sh returned a non-JSON body (usually throttling)"
        return result

    if not isinstance(rows, list):
        result["error"] = "unexpected crt.sh payload"
        return result

    suffix = f".{domain}"
    found: Dict[str, set] = {}
    for row in rows:
        for field in ("name_value", "common_name"):
            for candidate in str(row.get(field) or "").splitlines():
                host = _clean_host(candidate)
                if not host:
                    continue
                if host != domain and not host.endswith(suffix):
                    continue
                issuer = str(row.get("issuer_name") or "")
                found.setdefault(host, set()).add(issuer.split("O=")[-1].split(",")[0][:40] if issuer else "")

    result["certificate_count"] = len(rows)
    result["subdomains"] = sorted(found)
    result["issuers"] = {
        host: sorted(filter(None, issuers)) for host, issuers in found.items()
    }
    result["status"] = "ok" if found else "empty"
    return result


def _rdap_entity_name(entity: Dict[str, Any]) -> Optional[str]:
    vcard = entity.get("vcardArray") or []
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and item[3]:
                return str(item[3])
    return None


def _rdap_event(events: List[Dict[str, Any]], action: str) -> Optional[str]:
    for event in events or []:
        if str(event.get("eventAction", "")).lower() == action:
            return event.get("eventDate")
    return None


def rdap_domain_intel(domain: str, timeout: int = 12) -> Dict[str, Any]:
    """Fetch structured registry data for a domain via RDAP.

    Replaces fragile WHOIS text scraping: gives registrar, creation/expiry dates,
    status flags and nameservers, plus a computed domain age.
    """
    result: Dict[str, Any] = {
        "status": "unavailable",
        "source": "rdap.org",
        "registrar": None,
        "registrant": None,
        "created": None,
        "updated": None,
        "expires": None,
        "age_days": None,
        "statuses": [],
        "nameservers": [],
        "dnssec_signed": None,
        "error": None,
    }
    for url in (f"https://rdap.org/domain/{domain}", f"https://rdap.verisign.com/com/v1/domain/{domain}"):
        try:
            resp = requests.get(url, headers=_UA, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            result["error"] = str(exc)
            continue
        if resp.status_code != 200:
            result["error"] = f"HTTP {resp.status_code}"
            continue
        try:
            data = resp.json()
        except ValueError:
            result["error"] = "invalid RDAP JSON"
            continue

        events = data.get("events") or []
        result.update({
            "status": "ok",
            "handle": data.get("handle"),
            "ldhName": data.get("ldhName"),
            "created": _rdap_event(events, "registration"),
            "updated": _rdap_event(events, "last changed") or _rdap_event(events, "last update"),
            "expires": _rdap_event(events, "expiration"),
            "statuses": data.get("status") or [],
            "nameservers": sorted({
                str(ns.get("ldhName") or "").lower()
                for ns in (data.get("nameservers") or [])
                if ns.get("ldhName")
            }),
            "dnssec_signed": bool(data.get("secureDNS", {}).get("delegationSigned")),
        })
        for entity in data.get("entities") or []:
            roles = [str(r).lower() for r in (entity.get("roles") or [])]
            name = _rdap_entity_name(entity) or entity.get("handle")
            if "registrar" in roles and not result["registrar"]:
                result["registrar"] = name
            elif "registrant" in roles and not result["registrant"]:
                result["registrant"] = name

        if result["created"]:
            try:
                created = datetime.datetime.fromisoformat(
                    str(result["created"]).replace("Z", "+00:00")
                )
                now = datetime.datetime.now(datetime.timezone.utc)
                result["age_days"] = (now - created).days
                result["age_years"] = round(result["age_days"] / 365.25, 1)
            except (ValueError, TypeError):
                pass
        if result["expires"]:
            try:
                expires = datetime.datetime.fromisoformat(
                    str(result["expires"]).replace("Z", "+00:00")
                )
                now = datetime.datetime.now(datetime.timezone.utc)
                result["days_until_expiry"] = (expires - now).days
            except (ValueError, TypeError):
                pass
        break
    return result


def passive_domain_recon(domain: str) -> Dict[str, Any]:
    """Combine RDAP + crt.sh into a single passive-intelligence summary."""
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rdap = pool.submit(rdap_domain_intel, domain)
        f_ct = pool.submit(crt_sh_subdomains, domain)
        rdap = f_rdap.result()
        ct = f_ct.result()

    warnings: List[str] = []
    if rdap["status"] != "ok":
        warnings.append(f"RDAP unavailable ({rdap.get('error')}); registry fields are unknown, not empty.")
    if ct["status"] == "unavailable":
        warnings.append(f"crt.sh unavailable ({ct.get('error')}); passive subdomain list is incomplete.")

    return {
        "status": "ok" if rdap["status"] == "ok" or ct["status"] in ("ok", "empty") else "unavailable",
        "domain": domain,
        "rdap": rdap,
        "ct": ct,
        "subdomains": ct.get("subdomains", []),
        "warnings": warnings,
        "confidence": "high" if not warnings else "medium",
    }
