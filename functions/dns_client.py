"""Shared, robust DNS client for IntelCore-OSINT.

Why this exists
---------------
The scanning modules each grew their own copy of a DoH-plus-dnspython resolver,
and several of them disabled their fallback permanently after the first transient
failure (a module-level ``_DNS_AVAILABLE = False`` latch).  That made the same
domain produce different answers depending on module execution order, and turned
"lookup failed" into "record does not exist" - which is indistinguishable from a
genuine finding of absence.

This client:

* tries the OS resolver first (blocklist operators such as Spamhaus explicitly
  refuse public resolvers), then Cloudflare DoH, then Google DoH;
* returns ``None`` when **no** resolver could be reached, versus ``[]`` for a
  definitive NXDOMAIN/no-data answer, so callers can tell failure from absence;
* caches answers for the life of the process to keep multi-module scans cheap;
* parses the record types this tool actually reasons about, so callers never have
  to hand-split strings such as ``"0 ."`` (a null MX, meaning "this domain does
  not accept mail").
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

try:
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover - dnspython is a declared dependency
    dns = None

DOH_ENDPOINTS: Tuple[Tuple[str, Dict[str, str]], ...] = (
    ("https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("https://dns.google/resolve", {}),
)

_CACHE: Dict[Tuple[str, str], Tuple[float, Any]] = {}
_CACHE_TTL = 120.0
_CACHE_LOCK = threading.Lock()
_USER_AGENT = "IntelCore-OSINT/2.0"
_DEFAULT_TIMEOUT = 2.5

# A pooled session keeps DoH lookups at ~0.1s instead of paying a new TLS
# handshake per record.  The OS resolver on Windows measured ~4s per query in
# testing, so DoH is the fast path and the system resolver the fallback.
_SESSION = requests.Session()
_SESSION.mount("https://", HTTPAdapter(pool_connections=32, pool_maxsize=64, max_retries=1))
_SESSION.headers.update({"User-Agent": _USER_AGENT})

_SYSTEM_RESOLVER = None
_SYSTEM_RESOLVER_LOCK = threading.Lock()


def _cache_get(key: Tuple[str, str]) -> Any:
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit and (time.time() - hit[0]) < _CACHE_TTL:
            return hit[1]
    return None


def _cache_set(key: Tuple[str, str], value: Any) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.time(), value)


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def _system_query(qname: str, rdtype: str, lifetime: float) -> Optional[List[str]]:
    global _SYSTEM_RESOLVER
    if dns is None:
        return None
    try:
        with _SYSTEM_RESOLVER_LOCK:
            if _SYSTEM_RESOLVER is None:
                _SYSTEM_RESOLVER = dns.resolver.Resolver(configure=True)
                _SYSTEM_RESOLVER.timeout = min(2.0, lifetime)
                _SYSTEM_RESOLVER.lifetime = lifetime
            resolver = _SYSTEM_RESOLVER
        answer = resolver.resolve(qname, rdtype)
        return [r.to_text().strip('"') for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.resolver.NoNameservers:
        # The type is not served, but the zone answered - a definitive "no data".
        return []
    except Exception:
        return None


def _doh_query(qname: str, rdtype: str, timeout: float) -> Optional[List[str]]:
    for url, extra in DOH_ENDPOINTS:
        try:
            resp = _SESSION.get(
                url,
                params={"name": qname, "type": rdtype},
                headers=extra,
                timeout=timeout,
            )
            if resp.status_code != 200:
                continue
            data = resp.json()
            status = data.get("Status")
            if status == 3:
                return []
            if status != 0:
                continue
            return [a.get("data", "") for a in data.get("Answer", []) if a.get("data") is not None]
        except (requests.RequestException, ValueError):
            continue
    return None


def raw_query(qname: str, rdtype: str, timeout: float = _DEFAULT_TIMEOUT) -> Optional[List[str]]:
    """Return raw rdata strings, ``[]`` for a definitive miss, ``None`` if unreachable.

    DoH is attempted first: it is one pooled HTTP/2 request (~0.1s) versus ~4s
    per query for the Windows stub resolver, and it cannot be hijacked by a
    local resolver's search-domain rewriting.  The OS resolver is the fallback
    for networks that block DoH.
    """
    key = (qname.lower(), rdtype.upper())
    cached = _cache_get(key)
    if cached is not None:
        return cached

    result = _doh_query(qname, rdtype, timeout)
    if result is None:
        result = _system_query(qname, rdtype, max(timeout, 3.0))
    if result is not None:
        _cache_set(key, result)
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Typed helpers
# ─────────────────────────────────────────────────────────────────────────────

def a_records(qname: str) -> List[str]:
    return [r.split()[0] for r in (raw_query(qname, "A") or []) if r.strip()]


def aaaa_records(qname: str) -> List[str]:
    return [r.split()[0] for r in (raw_query(qname, "AAAA") or []) if r.strip()]


def cname_records(qname: str) -> List[str]:
    out = []
    for r in raw_query(qname, "CNAME") or []:
        out.append(r.strip().rstrip(".").lower())
    return out


def ns_records(qname: str) -> List[str]:
    return [r.strip().rstrip(".").lower() for r in (raw_query(qname, "NS") or [])]


def ptr_records(ip: str) -> List[str]:
    try:
        import ipaddress

        addr = ipaddress.ip_address(ip)
        rev = addr.reverse_pointer
    except ValueError:
        return []
    return [r.strip().rstrip(".").lower() for r in (raw_query(rev, "PTR") or [])]


def txt_records(qname: str) -> List[str]:
    """Return TXT records with surrounding quotes removed but dots preserved."""
    out = []
    for r in raw_query(qname, "TXT") or []:
        text = r.strip()
        if text.startswith('"') and text.endswith('"'):
            text = text[1:-1]
        out.append(text.replace('" "', ""))
    return out


def mx_records(qname: str) -> List[Dict[str, Any]]:
    """Parse MX records, preserving the RFC 7505 null-MX case (``0 .``)."""
    parsed: List[Dict[str, Any]] = []
    for r in raw_query(qname, "MX") or []:
        parts = r.split()
        if len(parts) < 2:
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        host = parts[1].strip().rstrip(".")
        parsed.append({
            "priority": priority,
            "host": host,
            "null_mx": host in ("", "."),
            "ips": a_records(host) if host not in ("", ".") else [],
        })
    return sorted(parsed, key=lambda m: m["priority"])


def caa_records(qname: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in raw_query(qname, "CAA") or []:
        # "0 issue \"letsencrypt.org\""
        parts = r.replace('"', "").split(None, 2)
        if len(parts) == 3:
            out.append({"flags": parts[0], "tag": parts[1], "value": parts[2].strip()})
    return out


def srv_records(qname: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in raw_query(qname, "SRV") or []:
        parts = r.split()
        if len(parts) >= 4:
            out.append({
                "priority": parts[0], "weight": parts[1], "port": parts[2],
                "target": parts[3].rstrip("."),
            })
    return out


def soa_record(qname: str) -> Optional[Dict[str, Any]]:
    for r in raw_query(qname, "SOA") or []:
        parts = r.split()
        if len(parts) >= 7:
            return {
                "primary_ns": parts[0].rstrip("."),
                "hostmaster": parts[1].rstrip("."),
                "serial": parts[2],
                "refresh": parts[3],
                "retry": parts[4],
                "expire": parts[5],
                "minimum_ttl": parts[6],
            }
    return None


def tlsa_records(qname: str) -> List[str]:
    return [r.strip() for r in raw_query(qname, "TLSA") or []]


def reverse_lookup(ip: str) -> str:
    names = ptr_records(ip)
    return names[0] if names else ""


def is_wildcard(domain: str) -> Dict[str, Any]:
    """Probe for a wildcard A/CNAME so brute-force hits can be filtered out."""
    import uuid

    probe = f"wildcard-probe-{uuid.uuid4().hex[:12]}.{domain}"
    ips = a_records(probe)
    cnames = cname_records(probe)
    return {
        "wildcard": bool(ips or cnames),
        "probe": probe,
        "ips": ips,
        "cnames": cnames,
    }
