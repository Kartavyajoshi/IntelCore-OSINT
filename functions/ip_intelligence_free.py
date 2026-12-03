"""
IP Intelligence & Geolocation.

Sources, each independently status-tracked:

* **ip-api.com** - rich geolocation/ASN/ISP/hosting data.  The free tier is
  HTTP-only and rate limited (45 req/min), and ASN data is only returned when
  the ``as``/``asname`` fields are explicitly requested (the previous
  implementation never asked for them, which is why ``asn`` was always null).
* **ipinfo.io** - HTTPS geolocation + owning organisation/ASN.
* **ipapi.co** - HTTPS geolocation fallback.
* **Team Cymru DNS** - authoritative IP-to-ASN/prefix mapping (no key).
* **RDAP** (rdap.org) - authoritative network/abuse allocation (correct RIR).

Private/reserved addresses never leave the machine: external lookups are
skipped and that decision is reported, not disguised as clean data.  When no
reputation or threat feed is available the corresponding fields are ``None``
with an explicit status instead of ``False``/``0`` (which read as "clean").
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

USER_AGENT = "IntelCore-OSINT/2.0 (+ip-intelligence)"
IPAPI_URL = "http://ip-api.com/json/{ip}"
IPAPI_FIELDS = (
    "status,message,query,country,countryCode,regionName,city,zip,lat,lon,timezone,"
    "isp,org,as,asname,reverse,mobile,proxy,hosting"
)
IPINFO_URL = "https://ipinfo.io/{ip}/json"
IPAPI_CO_URL = "https://ipapi.co/{ip}/json/"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"
DOH_URL = "https://dns.google/resolve"

HTTP_TIMEOUT = 10
DOH_TIMEOUT = 5

_AS_FIELD_RE = re.compile(r"^(AS\d+)\s*(.*)$", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _empty_result(target: str) -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "target": target,
        "ip_address": None,
        "ip_version": None,
        "resolved_ips": [],
        "geolocation": None,
        "asn_info": None,
        "reputation": None,
        "threat_intelligence": None,
        "whois_info": None,
        "network": None,
        "intelligence": {},
        "sources": [],
        "field_sources": {},
        "is_private": None,
        "is_global": None,
        "ip_scope": None,
        "hostname": None,
        "confidence": "low",
        "warnings": [],
        "timestamp": time.time(),
    }


def _error_result(target: str, message: str, exc: Optional[BaseException] = None) -> Dict[str, Any]:
    result = _empty_result(target)
    result["status"] = "error"
    result["message"] = message
    result["error"] = str(exc) if exc is not None else message
    result["warnings"] = [message]
    return result


def _normalize_target(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        raise ValueError("empty target")
    candidate = raw
    if "://" in candidate:
        candidate = urlparse(candidate).hostname or ""
    candidate = candidate.split("/", 1)[0].split("?", 1)[0].strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1:
        host, _, port = candidate.partition(":")
        if port.isdigit():
            candidate = host
    candidate = candidate.strip().rstrip(".")
    if not candidate:
        raise ValueError(f"could not extract a host from {raw!r}")
    return candidate


def _parse_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(value.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def _is_valid_ip(target: str) -> bool:
    """True when ``target`` is a syntactically valid IPv4/IPv6 address."""
    return _parse_ip(target) is not None


def _ip_scope(ip: ipaddress._BaseAddress) -> Tuple[str, bool]:
    """Classify an address and say whether external lookups make sense."""
    if ip.is_loopback:
        return "loopback", False
    if ip.is_link_local:
        return "link-local", False
    if ip.is_multicast:
        return "multicast", False
    if ip.is_unspecified:
        return "unspecified", False
    if ip.is_private:
        return "private/reserved (RFC1918 or shared)", False
    if getattr(ip, "is_reserved", False):
        return "reserved", False
    if not ip.is_global:
        return "non-global", False
    return "global", True


def _parse_as_field(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Split ``"AS13335 Cloudflare, Inc."`` into (``AS13335``, ``Cloudflare, Inc.``)."""
    if not isinstance(value, str):
        return None, None
    match = _AS_FIELD_RE.match(value.strip())
    if not match:
        return None, value.strip() or None
    return match.group(1).upper(), match.group(2).strip() or None


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname.rstrip(".").lower() or None
    except (socket.herror, socket.gaierror, OSError):
        return None


def _resolve_host(host: str) -> Tuple[Optional[str], List[str], Optional[str]]:
    """Resolve a domain to all addresses; IPv4 preferred as the primary."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return None, [], f"{type(exc).__name__}: {exc}"
    v4: List[str] = []
    v6: List[str] = []
    for info in infos:
        address = info[4][0]
        bucket = v4 if info[0] == socket.AF_INET else v6
        if address not in bucket:
            bucket.append(address)
    ordered = v4 + v6
    return (ordered[0] if ordered else None), ordered, None


def _empty_geolocation() -> Dict[str, Any]:
    return {
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "postal": None,
        "latitude": None,
        "longitude": None,
        "timezone": None,
        "isp": None,
        "org": None,
        "asn": None,
        "asn_name": None,
        "hostname": None,
        "anycast": None,
        "mobile": None,
        "proxy": None,
        "hosting": None,
        "source": None,
        "status": "unavailable",
        "error": None,
        "transport": None,
    }


# --------------------------------------------------------------------------- #
# Loaders
# --------------------------------------------------------------------------- #
def _ipapi_lookup(ip: str) -> Dict[str, Any]:
    """Single ip-api call requesting *all* fields including ASN."""
    out: Dict[str, Any] = {"source": "ip-api.com", "status": "unavailable", "error": None, "data": None}
    url = IPAPI_URL.format(ip=ip)
    try:
        response = requests.get(url, params={"fields": IPAPI_FIELDS}, timeout=HTTP_TIMEOUT,
                                headers={"User-Agent": USER_AGENT})
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out

    out["rate_limit"] = {
        "remaining": response.headers.get("X-Rl"),
        "ttl_seconds": response.headers.get("X-Ttl"),
    }
    if response.status_code == 429:
        out["status"] = "rate_limited"
        out["error"] = "HTTP 429 from ip-api.com (45 requests/minute free-tier limit)"
        return out
    if response.status_code != 200:
        out["error"] = f"HTTP {response.status_code} from ip-api.com"
        return out
    try:
        data = response.json()
    except ValueError:
        out["error"] = "ip-api.com returned a non-JSON body"
        return out
    if not isinstance(data, dict):
        out["error"] = "unexpected ip-api.com payload"
        return out
    if data.get("status") != "success":
        message = data.get("message") or "unknown failure"
        out["status"] = "failed"
        out["error"] = f"ip-api.com status={data.get('status')!r}: {message}"
        return out
    out["status"] = "ok"
    out["data"] = data
    return out


def _ipinfo_lookup(ip: str) -> Dict[str, Any]:
    """HTTPS fallback; returns geolocation plus the owning org/ASN."""
    out: Dict[str, Any] = {"source": "ipinfo.io", "status": "unavailable", "error": None, "data": None}
    try:
        response = requests.get(IPINFO_URL.format(ip=ip), timeout=HTTP_TIMEOUT,
                                headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    if response.status_code == 429:
        out["status"] = "rate_limited"
        out["error"] = "HTTP 429 from ipinfo.io"
        return out
    if response.status_code != 200:
        out["error"] = f"HTTP {response.status_code} from ipinfo.io"
        return out
    try:
        data = response.json()
    except ValueError:
        out["error"] = "ipinfo.io returned a non-JSON body"
        return out
    if not isinstance(data, dict) or data.get("bogon") or data.get("error"):
        out["status"] = "failed"
        out["error"] = f"ipinfo.io reported {data.get('error') or 'a bogon address'}"
        return out
    out["status"] = "ok"
    out["data"] = data
    out["token_limited"] = "readme" in data
    return out


def _ipapi_co_lookup(ip: str) -> Dict[str, Any]:
    """Second HTTPS geolocation fallback (ipapi.co)."""
    out: Dict[str, Any] = {"source": "ipapi.co", "status": "unavailable", "error": None, "data": None}
    try:
        response = requests.get(IPAPI_CO_URL.format(ip=ip), timeout=HTTP_TIMEOUT,
                                headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    if response.status_code == 429:
        out["status"] = "rate_limited"
        out["error"] = "HTTP 429 from ipapi.co"
        return out
    if response.status_code != 200:
        out["error"] = f"HTTP {response.status_code} from ipapi.co"
        return out
    try:
        data = response.json()
    except ValueError:
        out["error"] = "ipapi.co returned a non-JSON body"
        return out
    if not isinstance(data, dict) or data.get("error"):
        out["status"] = "failed"
        out["error"] = f"ipapi.co reported: {data.get('reason') or 'error'}"
        return out
    out["status"] = "ok"
    out["data"] = data
    return out


def _query_txt(qname: str) -> List[str]:
    """Resolve TXT through DNS-over-HTTPS, then dnspython."""
    try:
        response = requests.get(DOH_URL, params={"name": qname, "type": "TXT"},
                                timeout=DOH_TIMEOUT, headers={"User-Agent": USER_AGENT})
        if response.status_code == 200:
            answers = response.json().get("Answer") or []
            records = [str(item.get("data", "")).strip('"') for item in answers if item.get("data")]
            if records:
                return records
    except (requests.RequestException, ValueError):
        pass
    try:
        import dns.resolver
        return [r.to_text().strip('"') for r in dns.resolver.resolve(qname, "TXT", lifetime=DOH_TIMEOUT)]
    except Exception:  # dnspython missing or the query failed
        return []


def _cymru_asn_lookup(ip: str) -> Dict[str, Any]:
    """Team Cymru DNS IP->ASN mapping (authoritative, free, no key)."""
    out: Dict[str, Any] = {"source": "team-cymru-dns", "status": "unavailable", "error": None}
    parsed = _parse_ip(ip)
    if parsed is None:
        out["error"] = f"not a valid IP address: {ip!r}"
        return out
    if parsed.version == 4:
        query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        hex_digits = parsed.exploded.replace(":", "")
        query = ".".join(reversed(hex_digits)) + ".origin6.asn.cymru.com"

    records = _query_txt(query)
    if not records:
        out["error"] = f"no TXT answer from {query}"
        return out
    parts = [part.strip() for part in records[0].split("|")]
    if len(parts) < 5:
        out["error"] = f"unexpected Team Cymru origin record: {records[0]!r}"
        return out
    asn_number = parts[0].split()[0]
    if not asn_number.isdigit():
        out["error"] = f"Team Cymru returned no ASN mapping: {records[0]!r}"
        return out
    out.update(
        {
            "status": "ok",
            "asn": f"AS{asn_number}",
            "prefix": parts[1],
            "country": parts[2],
            "rir": parts[3],
            "allocated": parts[4],
        }
    )
    for record in _query_txt(f"AS{asn_number}.asn.cymru.com"):
        as_parts = [part.strip() for part in record.split("|")]
        if len(as_parts) >= 5:
            out["asn_name"] = as_parts[4]
            # Cymru formats the name as "ASNAME - Org Name, CC"
            if " - " in as_parts[4]:
                out["asn_org"] = as_parts[4].split(" - ", 1)[1].rsplit(",", 1)[0].strip()
            break
    return out


def _cidr_from_range(start: Any, end: Any) -> Optional[str]:
    """Summarise an RDAP start/end range into real CIDR prefix(es)."""
    if not start or not end:
        return None
    try:
        networks = list(
            ipaddress.summarize_address_range(
                ipaddress.ip_address(str(start)), ipaddress.ip_address(str(end))
            )
        )
    except (ValueError, TypeError):
        return None
    if not networks:
        return None
    text = ", ".join(str(network) for network in networks[:4])
    if len(networks) > 4:
        text += f" (+{len(networks) - 4} more)"
    return text


def _rdap_ip_lookup(ip: str) -> Dict[str, Any]:
    """RDAP network object (correct RIR, netname, abuse contact)."""
    out: Dict[str, Any] = {
        "source": "rdap.org",
        "status": "unavailable",
        "error": None,
        "http_status": None,
        "netname": None,
        "handle": None,
        "start": None,
        "end": None,
        "cidr": None,
        "country": None,
        "type": None,
        "rir": None,
        "organization": None,
        "abuse_email": None,
        "changed": None,
        "statuses": [],
    }
    try:
        response = requests.get(
            RDAP_IP_URL.format(ip=ip),
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    out["http_status"] = response.status_code
    if response.status_code == 404:
        out["status"] = "not_found"
        out["error"] = "RDAP has no network object for this address"
        return out
    if response.status_code != 200:
        out["error"] = f"RDAP returned HTTP {response.status_code}"
        return out
    try:
        data = response.json()
    except ValueError:
        out["error"] = "RDAP returned a non-JSON body"
        return out
    if not isinstance(data, dict):
        out["error"] = "unexpected RDAP payload"
        return out

    out.update(
        {
            "status": "ok",
            "netname": data.get("name"),
            "handle": data.get("handle"),
            "start": data.get("startAddress"),
            "end": data.get("endAddress"),
            "country": data.get("country"),
            "type": data.get("type"),
            "statuses": [str(item) for item in data.get("status") or []],
        }
    )
    if out["start"] and out["end"]:
        out["range"] = f"{out['start']} - {out['end']}"
        out["cidr"] = _cidr_from_range(out["start"], out["end"]) or out["range"]

    for event in data.get("events") or []:
        if str(event.get("eventAction") or "").lower() in ("last changed", "last update"):
            date_value = event.get("eventDate") or ""
            out["changed"] = str(date_value)[:10] or None
            break

    # Prefer the registrant entity, then administrative/technical.
    best_org = None
    best_rank = 99
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles") or []]
        vcard = (entity.get("vcardArray") or [None, []])
        props: Dict[str, List[str]] = {}
        for item in vcard[1] if len(vcard) > 1 else []:
            if isinstance(item, (list, tuple)) and len(item) > 3:
                props.setdefault(str(item[0]).lower(), []).append(str(item[3]))
        for role, rank in (("registrant", 0), ("administrative", 1), ("technical", 2)):
            if role in roles and rank < best_rank and (props.get("org") or props.get("fn")):
                best_rank = rank
                best_org = (props.get("org") or props.get("fn"))[0]
        if "abuse" in roles and not out["abuse_email"]:
            emails = props.get("email") or []
            out["abuse_email"] = emails[0] if emails else None
    out["organization"] = best_org

    rir = None
    for notice in data.get("notices") or []:
        if str(notice.get("title", "")).lower() == "source":
            description = " ".join(str(item) for item in notice.get("description") or [])
            match = re.search(r"came from source\s+([A-Za-z]+)", description)
            if match:
                rir = match.group(1).upper()
                break
    out["rir"] = rir
    return out


def _abuseipdb_lookup(ip: str) -> Dict[str, Any]:
    """AbuseIPDB check - only with an explicit API key (v2 requires auth)."""
    out: Dict[str, Any] = {"source": "abuseipdb.com", "status": "unavailable", "error": None}
    key = (os.getenv("ABUSEIPDB_API_KEY") or "").strip()
    if not key:
        out["error"] = (
            "ABUSEIPDB_API_KEY is not configured; the free unauthenticated endpoint does "
            "not exist, so no abuse data was retrieved"
        )
        return out
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Accept": "application/json", "Key": key, "User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    if response.status_code == 429:
        out["status"] = "rate_limited"
        out["error"] = "HTTP 429 from AbuseIPDB"
        return out
    if response.status_code != 200:
        out["error"] = f"HTTP {response.status_code} from AbuseIPDB"
        return out
    try:
        payload = response.json().get("data") or {}
    except ValueError:
        out["error"] = "AbuseIPDB returned a non-JSON body"
        return out
    out["status"] = "ok"
    out["total_reports"] = payload.get("totalReports")
    out["abuse_confidence_score"] = payload.get("abuseConfidenceScore")
    out["last_reported"] = payload.get("lastReportedAt")
    out["usage_type"] = payload.get("usageType")
    out["is_whitelisted"] = payload.get("isWhitelisted")
    return out


# --------------------------------------------------------------------------- #
# Assemblers
# --------------------------------------------------------------------------- #
def _geolocation_from_ipapi(data: Dict[str, Any]) -> Dict[str, Any]:
    geo = _empty_geolocation()
    asn, asn_name = _parse_as_field(data.get("as"))
    geo.update(
        {
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "postal": data.get("zip"),
            "latitude": data.get("lat"),
            "longitude": data.get("lon"),
            "timezone": data.get("timezone"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": asn,
            "asn_name": asn_name,
            "hostname": data.get("reverse"),
            "anycast": None,
            "mobile": data.get("mobile"),
            "proxy": data.get("proxy"),
            "hosting": data.get("hosting"),
            "source": "ip-api.com",
            "status": "ok",
            "transport": "http (ip-api.com free tier offers no TLS)",
        }
    )
    return geo


def _geolocation_from_ipinfo(data: Dict[str, Any]) -> Dict[str, Any]:
    geo = _empty_geolocation()
    asn, asn_name = _parse_as_field(data.get("org"))
    latitude = longitude = None
    if isinstance(data.get("loc"), str) and "," in data["loc"]:
        lat_text, _, lon_text = data["loc"].partition(",")
        try:
            latitude, longitude = float(lat_text), float(lon_text)
        except ValueError:
            latitude = longitude = None
    geo.update(
        {
            "country": data.get("country_name") or data.get("country"),
            "country_code": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "postal": data.get("postal"),
            "latitude": latitude,
            "longitude": longitude,
            "timezone": data.get("timezone"),
            "isp": None,
            "org": data.get("org"),
            "asn": asn,
            "asn_name": asn_name,
            "hostname": data.get("hostname"),
            "anycast": data.get("anycast"),
            "source": "ipinfo.io",
            "status": "ok",
            "transport": "https",
        }
    )
    return geo


def _geolocation_from_ipapi_co(data: Dict[str, Any]) -> Dict[str, Any]:
    geo = _empty_geolocation()
    asn_value = data.get("asn")
    asn = None
    if asn_value:
        asn = str(asn_value).strip().upper()
        if not asn.startswith("AS"):
            asn = f"AS{asn}"
    geo.update(
        {
            "country": data.get("country_name") or data.get("country"),
            "country_code": data.get("country_code") or data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "postal": data.get("postal"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "timezone": data.get("timezone"),
            "isp": data.get("org"),
            "org": data.get("org"),
            "asn": asn,
            "asn_name": data.get("org"),
            "source": "ipapi.co",
            "status": "ok",
            "transport": "https",
        }
    )
    return geo


def _get_geolocation(ip: str) -> Dict[str, Any]:
    """ip-api first, then ipinfo.io, then ipapi.co; report what was tried."""
    attempts: List[Dict[str, Any]] = []

    ipapi = _ipapi_lookup(ip)
    attempts.append({k: ipapi.get(k) for k in ("source", "status", "error", "rate_limit")})
    if ipapi["status"] == "ok":
        geo = _geolocation_from_ipapi(ipapi["data"])
        geo["attempts"] = attempts
        return geo

    ipinfo = _ipinfo_lookup(ip)
    attempts.append({k: ipinfo.get(k) for k in ("source", "status", "error")})
    if ipinfo["status"] == "ok":
        geo = _geolocation_from_ipinfo(ipinfo["data"])
        geo["attempts"] = attempts
        return geo

    ipapi_co = _ipapi_co_lookup(ip)
    attempts.append({k: ipapi_co.get(k) for k in ("source", "status", "error")})
    if ipapi_co["status"] == "ok":
        geo = _geolocation_from_ipapi_co(ipapi_co["data"])
        geo["attempts"] = attempts
        return geo

    geo = _empty_geolocation()
    geo["attempts"] = attempts
    geo["error"] = "; ".join(
        f"{item['source']}: {item.get('error') or item['status']}" for item in attempts
    )
    return geo


def _get_asn_info(
    ip: str,
    geo: Optional[Dict[str, Any]] = None,
    rdap: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """ASN/prefix from Team Cymru + RDAP, with the geolocation source as backup."""
    asn: Dict[str, Any] = {
        "asn": None,
        "asn_name": None,
        "asn_org": None,
        "prefix": None,
        "country": None,
        "rir": None,
        "allocated": None,
        "network_name": None,
        "handle": None,
        "cidr": None,
        "source": None,
        "sources": [],
        "status": "unavailable",
        "error": None,
        "cross_check": None,
    }

    cymru = _cymru_asn_lookup(ip)
    asn["sources"].append({k: cymru.get(k) for k in ("source", "status", "error")})
    if cymru["status"] == "ok":
        asn.update(
            {
                "asn": cymru.get("asn"),
                "asn_name": cymru.get("asn_name"),
                "asn_org": cymru.get("asn_org"),
                "prefix": cymru.get("prefix"),
                "country": cymru.get("country"),
                "rir": cymru.get("rir"),
                "allocated": cymru.get("allocated"),
                "source": "team-cymru-dns",
                "status": "ok",
            }
        )

    rdap = rdap if rdap is not None else _rdap_ip_lookup(ip)
    asn["sources"].append({k: rdap.get(k) for k in ("source", "status", "error")})
    if rdap.get("status") == "ok":
        asn["network_name"] = rdap.get("netname")
        asn["handle"] = rdap.get("handle")
        asn["cidr"] = rdap.get("cidr")
        if not asn.get("rir"):
            asn["rir"] = rdap.get("rir")
        if not asn.get("country"):
            asn["country"] = rdap.get("country")
        if not asn.get("prefix") and rdap.get("cidr"):
            asn["prefix"] = rdap.get("cidr")
        if asn["status"] != "ok":
            asn["status"] = "partial"
            asn["source"] = "rdap.org"

    if geo:
        geo_asn, geo_name = geo.get("asn"), geo.get("asn_name")
        if geo_asn:
            same = bool(asn.get("asn")) and geo_asn.upper() == str(asn["asn"]).upper()
            if asn.get("asn") and not same:
                asn["cross_check"] = {
                    "conflict": True,
                    "primary_asn": asn["asn"],
                    "geolocation_source_asn": geo_asn,
                    "geolocation_source": geo.get("source"),
                }
            elif not asn.get("asn"):
                asn["asn"] = geo_asn
                asn["asn_name"] = asn.get("asn_name") or geo_name
                if asn["status"] == "unavailable":
                    asn["status"] = "partial"
                    asn["source"] = geo.get("source")
            elif not asn.get("asn_name") and geo_name:
                asn["asn_name"] = geo_name
            if not asn.get("asn_org"):
                asn["asn_org"] = geo_name or asn.get("asn_name")
            if same:
                asn["cross_check"] = {
                    "conflict": False,
                    "geolocation_source_asn": geo_asn,
                    "geolocation_source": geo.get("source"),
                }
            asn["sources"].append({"source": geo.get("source"), "status": "ok", "error": None})

    if asn["status"] == "unavailable":
        asn["error"] = "; ".join(
            f"{item['source']}: {item.get('error') or item['status']}" for item in asn["sources"]
        ) or "no ASN source answered"
    return asn


def _check_ip_reputation(ip: str, geo: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Reputation from ip-api hosting/proxy flags plus optional AbuseIPDB."""
    reputation: Dict[str, Any] = {
        "is_blacklisted": None,
        "is_proxy": None,
        "is_vpn": None,
        "is_datacenter": None,
        "is_tor": None,
        "threat_level": "unknown",
        "abuse_reports": None,
        "abuse_confidence_score": None,
        "sources": [],
        "status": "unavailable",
        "error": None,
        "notes": [],
    }

    if geo and geo.get("status") == "ok":
        if geo.get("proxy") is not None:
            reputation["is_proxy"] = bool(geo["proxy"])
            reputation["sources"].append(geo.get("source") or "geolocation")
            reputation["notes"].append(
                "ip-api 'proxy' combines proxy/VPN/Tor egress, so is_vpn/is_tor stay unknown."
            )
            reputation["status"] = "partial"
        if geo.get("hosting") is not None:
            reputation["is_datacenter"] = bool(geo["hosting"])

    abuse = _abuseipdb_lookup(ip)
    reputation["sources"].append("abuseipdb.com")
    if abuse["status"] == "ok":
        reports = abuse.get("total_reports")
        score = abuse.get("abuse_confidence_score")
        reputation["abuse_reports"] = reports
        reputation["abuse_confidence_score"] = score
        reputation["is_blacklisted"] = bool(score and score > 25)
        if isinstance(score, (int, float)):
            reputation["threat_level"] = (
                "high" if score >= 75 else "medium" if score >= 25 else "low"
            )
        reputation["status"] = "ok"
        reputation["abuseipdb_usage_type"] = abuse.get("usage_type")
        reputation["abuseipdb_last_reported"] = abuse.get("last_reported")
    else:
        reputation["error"] = abuse.get("error")
        reputation["notes"].append(
            "Abuse data unavailable: " + str(abuse.get("error") or abuse["status"])
        )

    if reputation["status"] == "unavailable":
        reputation["threat_level"] = "unknown"
        reputation["notes"].append(
            "No reputation feed answered; is_blacklisted/threat_level are reported as unknown, "
            "not as clean."
        )
    return reputation


def _get_threat_intel(ip: str) -> Dict[str, Any]:
    """No free malware/C2 feed is configured - say so instead of returning False."""
    threat = {
        "malware_detected": None,
        "c2_associated": None,
        "known_botnet": None,
        "ransomware_associated": None,
        "indicators": [],
        "sources": [],
        "status": "unavailable",
        "assessed": False,
        "error": (
            "No free threat-intelligence feed is configured (VirusTotal/AbuseIPDB need API "
            "keys); no malware or C2 conclusion was reached."
        ),
    }
    return threat


def _get_whois_info(ip: str, rdap: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Network registration data from RDAP (correct RIR, not RIPE-only)."""
    rdap = rdap if rdap is not None else _rdap_ip_lookup(ip)
    whois_info: Dict[str, Any] = {
        "asn": None,
        "description": None,
        "organization": None,
        "country": None,
        "changed": None,
        "netname": None,
        "handle": None,
        "cidr": None,
        "range": None,
        "start": None,
        "end": None,
        "rir": None,
        "abuse_email": None,
        "status": [],
        "source": None,
        "status_code": rdap.get("status"),
        "error": rdap.get("error"),
    }
    if rdap.get("status") == "ok":
        whois_info.update(
            {
                "description": rdap.get("netname"),
                "netname": rdap.get("netname"),
                "organization": rdap.get("organization"),
                "country": rdap.get("country"),
                "changed": rdap.get("changed"),
                "handle": rdap.get("handle"),
                "cidr": rdap.get("cidr"),
                "range": rdap.get("range"),
                "start": rdap.get("start"),
                "end": rdap.get("end"),
                "rir": rdap.get("rir"),
                "abuse_email": rdap.get("abuse_email"),
                "status": rdap.get("statuses") or [],
                "source": "rdap.org",
            }
        )
    return whois_info


def _analyze_ip_intel(results: Dict[str, Any]) -> Dict[str, Any]:
    """Risk summary built only from signals that were actually retrieved."""
    geo = results.get("geolocation") or {}
    asn = results.get("asn_info") or {}
    rep = results.get("reputation") or {}
    threat = results.get("threat_intelligence") or {}

    indicators: List[str] = []
    adverse: List[str] = []
    recommendations: List[str] = []
    risk_score = 0
    evidence: List[str] = []

    if rep.get("is_blacklisted"):
        risk_score += 30
        indicators.append("abuse blacklist")
        adverse.append("abuse blacklist")
        recommendations.append("IP appears in an abuse database (AbuseIPDB confidence > 25)")
    if rep.get("abuse_confidence_score"):
        evidence.append(f"AbuseIPDB confidence score {rep['abuse_confidence_score']}")
    if rep.get("abuse_reports"):
        evidence.append(f"{rep['abuse_reports']} abuse report(s) in 90 days")
    if rep.get("is_proxy"):
        risk_score += 10
        indicators.append("proxy/VPN egress")
        adverse.append("proxy/VPN egress")
        recommendations.append("IP is flagged as proxy/VPN/Tor egress by ip-api")
    if rep.get("is_datacenter"):
        # Hosting is context, not evidence of abuse: no risk weight.
        indicators.append("hosting/datacenter")
        recommendations.append(
            "IP belongs to a hosting/datacenter range (expected for servers, not residential users)"
        )
    if threat.get("malware_detected"):
        risk_score += 40
        indicators.append("malware")
        adverse.append("malware")
        recommendations.append("Malware indicators reported")
    if threat.get("c2_associated"):
        risk_score += 50
        indicators.append("C2")
        adverse.append("C2")
        recommendations.append("Command-and-control association reported")

    reputation_known = rep.get("status") in ("ok", "partial")
    threat_known = bool(threat.get("assessed"))

    if risk_score >= 50:
        risk_level = "high"
    elif risk_score >= 20:
        risk_level = "medium"
    elif risk_score > 0:
        risk_level = "low"
    elif reputation_known or threat_known:
        risk_level = "none"
    else:
        risk_level = "unknown"

    if not reputation_known and not threat_known:
        recommendations.append(
            "Risk could not be assessed: no reputation or threat feed returned data. Treat "
            "risk_level 'unknown' as unverified, not as safe."
        )

    if geo.get("status") != "ok":
        recommendations.append("Geolocation unavailable; location is unknown rather than 'none'.")

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "location_known": bool(geo.get("status") == "ok" and geo.get("country")),
        "asn_known": bool(asn.get("asn")),
        "suspicious_indicators": len(adverse),
        "indicator_types": indicators,
        "adverse_indicators": adverse,
        "evidence": evidence,
        "recommendations": recommendations,
        "confidence": None,  # filled by the caller
    }


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def ip_intelligence_free(target: str) -> Dict[str, Any]:
    """Analyse an IP address (or domain) with explicit source attribution.

    Args:
        target: IPv4/IPv6 literal, domain, or URL.

    Returns:
        Dict with geolocation, ASN, network registration, reputation status and
        ``status`` / ``confidence`` / ``warnings``.
    """
    print(f"[*] Starting IP intelligence analysis for: {target}")
    results = _empty_result(target)

    try:
        host = _normalize_target(target)
    except ValueError as exc:
        print(f"[!] Invalid IP intelligence target: {exc}")
        return _error_result(target, f"Invalid target: {exc}", exc)

    sources: List[Dict[str, Any]] = results["sources"]
    warnings: List[str] = results["warnings"]
    field_sources: Dict[str, str] = results["field_sources"]

    # 1. Resolve to an address
    parsed = _parse_ip(host)
    if parsed is not None:
        ip_address = str(parsed)
        results["resolved_ips"] = [ip_address]
    else:
        started = time.time()
        ip_address, resolved, resolve_error = _resolve_host(host)
        sources.append(
            {
                "name": "dns-resolution",
                "status": "ok" if ip_address else "unavailable",
                "detail": resolve_error,
                "latency_ms": int((time.time() - started) * 1000),
            }
        )
        results["resolved_ips"] = resolved
        if not ip_address:
            message = f"Could not resolve {host} to an IP address: {resolve_error}"
            print(f"[!] {message}")
            failed = _error_result(target, message)
            failed["target"] = host
            return failed
        print(f"[*] Resolved {host} to {ip_address}")
        field_sources["ip_address"] = "dns-resolution"

    parsed = _parse_ip(ip_address)
    if parsed is None:  # defensive: getaddrinfo should never return garbage
        return _error_result(target, f"Resolved address is not a valid IP: {ip_address!r}")

    results["ip_address"] = ip_address
    results["ip_version"] = parsed.version
    results["is_private"] = bool(parsed.is_private)
    results["is_global"] = bool(parsed.is_global)

    scope, lookup_external = _ip_scope(parsed)
    results["ip_scope"] = scope

    # 2. Reverse DNS always works, even for private space
    started = time.time()
    reverse = _reverse_dns(ip_address)
    sources.append(
        {
            "name": "reverse-dns",
            "status": "ok" if reverse else "no_answer",
            "detail": None if reverse else "no PTR record",
            "latency_ms": int((time.time() - started) * 1000),
        }
    )
    results["hostname"] = reverse
    if reverse:
        field_sources["hostname"] = "reverse-dns"

    if not lookup_external:
        warnings.append(
            f"{ip_address} is {scope}; external geolocation/ASN/reputation services are not "
            "applicable and were skipped (ip-api reports 'private range' for such addresses)."
        )
        geo = _empty_geolocation()
        geo.update(
            {
                "status": "skipped",
                "error": f"{ip_address} is {scope}",
                "transport": None,
                "attempts": [],
            }
        )
        results["geolocation"] = geo
        asn_info = {
            "asn": None,
            "asn_name": None,
            "prefix": None,
            "country": None,
            "rir": None,
            "allocated": None,
            "network_name": None,
            "handle": None,
            "cidr": None,
            "source": None,
            "sources": [],
            "status": "skipped",
            "error": f"{ip_address} is {scope}; ASN lookups require a globally routable address",
            "cross_check": None,
        }
        results["asn_info"] = asn_info
        results["reputation"] = {
            "is_blacklisted": None,
            "is_proxy": None,
            "is_vpn": None,
            "is_datacenter": None,
            "is_tor": None,
            "threat_level": "unknown",
            "abuse_reports": None,
            "abuse_confidence_score": None,
            "sources": [],
            "status": "skipped",
            "error": f"{ip_address} is {scope}",
            "notes": ["Reputation feeds only index globally routable addresses."],
        }
        results["threat_intelligence"] = _get_threat_intel(ip_address)
        results["whois_info"] = {
            "asn": None,
            "description": None,
            "organization": None,
            "country": None,
            "changed": None,
            "netname": None,
            "handle": None,
            "cidr": None,
            "start": None,
            "end": None,
            "rir": None,
            "abuse_email": None,
            "status": [],
            "source": None,
            "status_code": "skipped",
            "error": f"{ip_address} is {scope}; no public registration record exists",
        }
        results["network"] = None
        intel = _analyze_ip_intel(results)
        intel["confidence"] = "high" if reverse else "medium"
        intel["notes"] = [
            "Address scope was determined locally with the stdlib ipaddress module; no "
            "external claim is made about a non-routable address."
        ]
        results["intelligence"] = intel
        results["confidence"] = intel["confidence"]
        results["status"] = "partial"
        _apply_flat_fields(results)
        print(
            f"[+] IP intelligence complete: status=partial, {ip_address} is {scope} "
            f"(external lookups skipped, reverse DNS={'yes' if reverse else 'no'})"
        )
        return results

    # 3. Geolocation (ip-api -> ipinfo.io -> ipapi.co)
    started = time.time()
    geo = _get_geolocation(ip_address)
    geo_latency = int((time.time() - started) * 1000)
    sources.append(
        {
            "name": geo.get("source") or "geolocation",
            "status": geo.get("status", "unavailable"),
            "detail": geo.get("error"),
            "latency_ms": geo_latency,
            "transport": geo.get("transport"),
            "attempts": geo.get("attempts"),
        }
    )
    results["geolocation"] = geo
    if geo.get("status") == "ok":
        field_sources["geolocation"] = geo.get("source")

    # 4. ASN / prefix (Team Cymru + RDAP + geolocation backup)
    rdap = _rdap_ip_lookup(ip_address)
    sources.append(
        {
            "name": "rdap.org/ip",
            "status": rdap.get("status"),
            "detail": rdap.get("error"),
            "http_status": rdap.get("http_status"),
        }
    )
    started = time.time()
    asn_info = _get_asn_info(ip_address, geo if geo.get("status") == "ok" else None, rdap)
    for entry in asn_info.get("sources") or []:
        entry.setdefault("latency_ms", int((time.time() - started) * 1000))
    results["asn_info"] = asn_info
    if asn_info.get("asn"):
        field_sources["asn_info.asn"] = asn_info.get("source")

    # 5. Reputation + threat
    reputation = _check_ip_reputation(ip_address, geo if geo.get("status") == "ok" else None)
    results["reputation"] = reputation
    results["threat_intelligence"] = _get_threat_intel(ip_address)

    # 6. Network registration (RDAP, correct RIR)
    results["whois_info"] = _get_whois_info(ip_address, rdap)
    results["network"] = {
        "netname": rdap.get("netname"),
        "handle": rdap.get("handle"),
        "cidr": rdap.get("cidr"),
        "range": rdap.get("range"),
        "start": rdap.get("start"),
        "end": rdap.get("end"),
        "country": rdap.get("country"),
        "rir": rdap.get("rir"),
        "abuse_email": rdap.get("abuse_email"),
        "status": rdap.get("status"),
        "source": "rdap.org" if rdap.get("status") == "ok" else None,
    }
    if rdap.get("status") == "ok":
        field_sources["network"] = "rdap.org"

    # 7. Intelligence
    intel = _analyze_ip_intel(results)

    # 8. Warnings / status / confidence
    if geo.get("status") != "ok":
        warnings.append(
            f"Geolocation unavailable ({geo.get('error') or geo.get('status')}); no location "
            "claim is made."
        )
    if geo.get("status") == "ok" and geo.get("transport", "").startswith("http ("):
        warnings.append(
            "ip-api.com free tier is HTTP-only, so those coordinates travelled in plaintext; "
            "cross-check with ipinfo.io before relying on them."
        )
    if asn_info.get("status") == "unavailable":
        warnings.append(f"ASN lookup failed: {asn_info.get('error')}")
    if asn_info.get("cross_check") and asn_info["cross_check"].get("conflict"):
        warnings.append(
            "ASN conflict between sources: Team Cymru says "
            f"{asn_info.get('asn')} while {asn_info['cross_check'].get('geolocation_source')} "
            f"says {asn_info['cross_check'].get('geolocation_source_asn')}"
        )
    if rdap.get("status") != "ok":
        warnings.append(f"RDAP network lookup failed: {rdap.get('error') or rdap.get('status')}")
    if reputation.get("status") in ("unavailable", "skipped"):
        warnings.append(
            "Reputation status unknown: " + str(reputation.get("error") or "no feed answered")
        )
    if not results["threat_intelligence"].get("assessed"):
        warnings.append(
            "Threat intelligence not assessed (no free feed configured); malware/C2 flags are "
            "reported as null, not False."
        )
    if results["resolved_ips"] and len(results["resolved_ips"]) > 1:
        warnings.append(
            f"{len(results['resolved_ips'])} addresses resolved; analysis covers {ip_address} only "
            f"(all: {', '.join(results['resolved_ips'][:6])})"
        )

    geo_ok = geo.get("status") == "ok"
    asn_ok = bool(asn_info.get("asn"))
    if geo_ok and asn_ok:
        results["status"] = "success"
    elif geo_ok or asn_ok or rdap.get("status") == "ok":
        results["status"] = "partial"
    else:
        results["status"] = "unavailable"

    if geo_ok and asn_ok and rdap.get("status") == "ok" and (
        asn_info.get("cross_check") and not asn_info["cross_check"].get("conflict")
    ):
        confidence = "high"
    elif geo_ok and asn_ok:
        confidence = "medium"
    elif geo_ok or asn_ok or rdap.get("status") == "ok":
        confidence = "low"
    else:
        confidence = "low"
    intel["confidence"] = confidence
    results["intelligence"] = intel
    results["confidence"] = confidence

    _apply_flat_fields(results)

    print(
        f"[+] IP intelligence complete: status={results['status']}, asn={asn_info.get('asn')}, "
        f"geo_source={geo.get('source')}, confidence={confidence}"
    )
    return results


def _apply_flat_fields(results: Dict[str, Any]) -> None:
    """Expose the flat keys the HTML report renders (without removing nested ones)."""
    geo = results.get("geolocation") or {}
    asn = results.get("asn_info") or {}
    rep = results.get("reputation") or {}
    net = results.get("network") or {}

    results["ip"] = results.get("ip_address")
    results["hostname"] = geo.get("hostname") or results.get("hostname")
    results["asn"] = asn.get("asn")
    results["isp"] = geo.get("isp")
    results["org"] = geo.get("org") or net.get("netname") or net.get("organization")
    results["country"] = geo.get("country") or net.get("country")
    results["city"] = geo.get("city")
    results["is_proxy"] = rep.get("is_proxy")
    results["is_vpn"] = rep.get("is_vpn")
    results["is_tor"] = rep.get("is_tor")
    results["abuse_score"] = rep.get("abuse_confidence_score")
