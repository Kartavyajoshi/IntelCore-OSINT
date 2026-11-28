"""BGP, ASN, and network prefix intelligence module for IntelCore-OSINT."""

import socket
from typing import Any, Dict, List
import requests


def _reverse_ipv4(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _query_txt_records(qname: str) -> List[str]:
    """Query TXT records via dnspython, falling back to DNS-over-HTTPS if blocked."""
    try:
        import dns.resolver
        answers = dns.resolver.resolve(qname, "TXT", lifetime=5)
        return [r.to_text().strip('"') for r in answers]
    except Exception:
        pass
    try:
        resp = requests.get("https://dns.google/resolve", params={"name": qname, "type": "TXT"}, timeout=5)
        if resp.status_code == 200:
            return [ans.get("data", "").strip('"') for ans in resp.json().get("Answer", [])]
    except requests.RequestException:
        pass
    return []


def _cymru_asn_lookup(ip: str) -> Dict[str, Any]:
    """Query Team Cymru DNS-based IP-to-ASN mapping (free, no API key required)."""
    info: Dict[str, Any] = {"ip": ip}
    if ":" in ip:
        return info  # IPv4 fast path

    rev = _reverse_ipv4(ip)
    for txt in _query_txt_records(f"{rev}.origin.asn.cymru.com"):
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) >= 5:
            asn = parts[0].split()[0]
            info.update({
                "asn": f"AS{asn}",
                "bgp_prefix": parts[1],
                "country": parts[2],
                "rir": parts[3],
                "allocated": parts[4],
            })
            for as_txt in _query_txt_records(f"AS{asn}.asn.cymru.com"):
                as_parts = [p.strip() for p in as_txt.split("|")]
                if len(as_parts) >= 5:
                    info["as_name"] = as_parts[4]
                    break
            break
    return info


def _rdap_ip_lookup(ip: str, timeout: int = 6) -> Dict[str, Any]:
    """Fallback/enrichment via RDAP (rdap.org)."""
    try:
        resp = requests.get(f"https://rdap.org/ip/{ip}", timeout=timeout)
        if resp.status_code == 200:
            data = resp.json()
            return {
                "network_name": data.get("name"),
                "handle": data.get("handle"),
                "cidr": data.get("startAddress"),
                "end_address": data.get("endAddress"),
            }
    except requests.RequestException:
        pass
    return {}


def bgp_asn_intel(domain: str) -> Dict[str, Any]:
    """Resolve target domain IPs and map BGP prefixes, ASNs, RIRs, and network names.

    Args:
        domain: Target domain name or IP address.

    Returns:
        Dictionary containing resolved IPs, ASN mappings, and unique ASNs.
    """
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(clean, None, family=socket.AF_INET)
        ips = sorted({item[4][0] for item in infos})
    except socket.gaierror as exc:
        return {"status": "error", "target": clean, "error": f"DNS resolution failed: {exc}", "mappings": []}

    mappings: List[Dict[str, Any]] = []
    unique_asns = set()
    for ip in ips[:6]:
        entry = _cymru_asn_lookup(ip)
        rdap = _rdap_ip_lookup(ip)
        if rdap:
            entry.update({k: v for k, v in rdap.items() if v})
        if entry.get("asn"):
            unique_asns.add(entry["asn"])
        mappings.append(entry)

    return {
        "status": "completed",
        "target": clean,
        "resolved_ips": ips,
        "unique_asns": sorted(unique_asns),
        "mappings": mappings,
    }
