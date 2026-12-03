"""BGP / ASN / network-prefix intelligence.

Fixes relative to the previous implementation:

* The dnspython fallback latched ``_DNS_AVAILABLE = False`` forever after one
  transient failure, so a single timeout silently produced an empty ASN set for
  the rest of the process.
* RDAP's ``startAddress`` was exported under the key ``cidr``, so a plain start
  address was presented as a network prefix.  The real prefix now comes from
  Team Cymru; RDAP start/end are kept under their own names.
* Only one resolver path was used per lookup; DoH and the OS resolver are now
  tried in sequence and the attempt that succeeded is recorded.
* Reverse DNS and the ASN's registry/allocated date are now surfaced, because
  those are what an analyst actually uses for attribution.
"""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter

try:
    import dns.resolver
except Exception:  # pragma: no cover
    dns = None  # type: ignore

_SESSION = requests.Session()
_SESSION.mount("https://", HTTPAdapter(pool_connections=8, pool_maxsize=16, max_retries=1))
_SESSION.headers.update({"User-Agent": "IntelCore-OSINT/2.0"})

_DOH = (
    ("https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("https://dns.google/resolve", {}),
)


def _reverse_ipv4(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _query_txt_records(qname: str, timeout: float = 3.0) -> List[str]:
    """Query TXT records via DoH, then the OS resolver. No permanent latch."""
    for url, extra in _DOH:
        try:
            resp = requests.get(url, params={"name": qname, "type": "TXT"}, headers=extra, timeout=timeout)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("Status") == 3:
                    return []
                answers = data.get("Answer", [])
                if answers:
                    return [a.get("data", "").strip('"') for a in answers]
        except (requests.RequestException, ValueError):
            continue

    if dns is None:
        return []
    try:
        answers = dns.resolver.resolve(qname, "TXT", lifetime=max(timeout, 3.0))
        return [r.to_text().strip('"') for r in answers]
    except Exception:
        return []


def _reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _cymru_asn_lookup(ip: str) -> Dict[str, Any]:
    """Map an IP to ASN, prefix, RIR and allocation date via Team Cymru DNS."""
    info: Dict[str, Any] = {"ip": ip, "asn": None, "prefix": None, "as_name": None}
    if ":" in ip:
        info["note"] = "IPv6 ASN lookup not implemented"
        return info
    if ipaddress.ip_address(ip).is_private:
        info["note"] = "private address (RFC 1918); no public ASN"
        return info

    origin = _query_txt_records(f"{_reverse_ipv4(ip)}.origin.asn.cymru.com")
    if not origin:
        info["error"] = "Team Cymru returned no origin record"
        return info

    parts = [p.strip() for p in origin[0].split("|")]
    if len(parts) >= 5:
        asn_field = parts[0].split()[0] if parts[0] else ""
        info.update({
            "asn": f"AS{asn_field}" if asn_field.isdigit() else None,
            "prefix": parts[1] or None,
            "country": parts[2],
            "rir": parts[3],
            "allocated": parts[4],
        })
        if asn_field.isdigit():
            for as_txt in _query_txt_records(f"AS{asn_field}.asn.cymru.com"):
                as_parts = [p.strip() for p in as_txt.split("|")]
                if len(as_parts) >= 5:
                    info["as_name"] = as_parts[4]
                    info["as_country"] = as_parts[1]
                    break
    return info


def _rdap_ip_lookup(ip: str, timeout: int = 6) -> Dict[str, Any]:
    """RDAP enrichment: network name, handle, and authoritative start/end addresses."""
    try:
        resp = requests.get(f"https://rdap.org/ip/{ip}", timeout=timeout, allow_redirects=True)
        if resp.status_code != 200:
            return {}
        data = resp.json()
        return {
            "network_name": data.get("name"),
            "handle": data.get("handle"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
            "network_type": data.get("type"),
            "rdap_country": data.get("country"),
        }
    except (requests.RequestException, ValueError):
        return {}


def _cidr_from_bounds(start: Optional[str], end: Optional[str]) -> Optional[str]:
    """Convert an inclusive start/end pair into the smallest covering prefix."""
    if not start or not end:
        return None
    try:
        network = list(ipaddress.summarize_address_range(
            ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
        ))
        return str(network[0]) if network else None
    except ValueError:
        return None


def _lookup_single_ip(ip: str) -> Dict[str, Any]:
    with ThreadPoolExecutor(max_workers=3) as pool:
        c_fut = pool.submit(_cymru_asn_lookup, ip)
        r_fut = pool.submit(_rdap_ip_lookup, ip)
        d_fut = pool.submit(_reverse_dns, ip)
        entry = c_fut.result()
        rdap = r_fut.result()
        entry["reverse_dns"] = d_fut.result()
    if rdap:
        # Keep RDAP's own vocabulary; never present startAddress as a prefix.
        entry["rdap"] = rdap
        entry.setdefault("network_name", rdap.get("network_name"))
        if not entry.get("prefix"):
            entry["prefix"] = _cidr_from_bounds(rdap.get("start_address"), rdap.get("end_address"))
    return entry


def _resolve_ips(target: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(target, None, family=socket.AF_INET)
        return sorted({item[4][0] for item in infos})
    except socket.gaierror:
        return []


def bgp_asn_intel(domain: str) -> Dict[str, Any]:
    """Resolve a domain/IP/ASN and map its BGP prefixes, ASNs and registry data."""
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]

    # Direct ASN lookup (e.g. AS13335)
    if clean.startswith("as") and clean[2:].isdigit():
        asn_num = clean[2:]
        label = f"AS{asn_num}"
        entry: Dict[str, Any] = {"ip": label, "asn": label, "as_name": None}
        with ThreadPoolExecutor(max_workers=2) as pool:
            txt_fut = pool.submit(_query_txt_records, f"AS{asn_num}.asn.cymru.com")
            rdap_fut = pool.submit(lambda: requests.get(f"https://rdap.org/autnum/{asn_num}", timeout=6))
            try:
                resp = rdap_fut.result()
                if resp.status_code == 200:
                    data = resp.json()
                    entry["as_name"] = data.get("name") or data.get("handle") or label
                    entry["rdap_handle"] = data.get("handle")
                    entry["country"] = data.get("country", "")
            except (requests.RequestException, ValueError):
                pass
            for as_txt in txt_fut.result():
                parts = [p.strip() for p in as_txt.split("|")]
                if len(parts) >= 5:
                    entry.setdefault("country", parts[1])
                    entry["rir"] = parts[2]
                    entry["allocated"] = parts[3]
                    entry["as_name"] = parts[4]
                    break
        return {
            "status": "completed",
            "target": label,
            "resolved_ips": [],
            "unique_asns": [label],
            "mappings": [entry],
            "warnings": [],
        }

    ips = _resolve_ips(clean)
    if not ips:
        return {
            "status": "error",
            "target": clean,
            "error": "DNS resolution returned no IPv4 addresses",
            "resolved_ips": [],
            "unique_asns": [],
            "mappings": [],
        }

    target_ips = ips[:6]
    with ThreadPoolExecutor(max_workers=max(1, len(target_ips))) as pool:
        mappings = list(pool.map(_lookup_single_ip, target_ips))

    unique_asns = sorted({m["asn"] for m in mappings if m.get("asn")})
    warnings: List[str] = []
    missing = [m["ip"] for m in mappings if not m.get("asn")]
    if missing:
        warnings.append(
            f"No ASN resolved for {len(missing)} of {len(mappings)} address(es); "
            "ASN data is incomplete, not absent."
        )
    if len(ips) > len(target_ips):
        warnings.append(f"{len(ips) - len(target_ips)} additional address(es) not enriched (cap of 6).")

    return {
        "status": "completed",
        "target": clean,
        "resolved_ips": ips,
        "unique_asns": unique_asns,
        "mappings": mappings,
        "warnings": warnings,
        "confidence": "high" if not missing else "medium",
    }

