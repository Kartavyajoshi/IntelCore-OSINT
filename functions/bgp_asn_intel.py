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
    """Resolve target domain/IP/ASN and map BGP prefixes, ASNs, RIRs, and network names.

    Args:
        domain: Target domain name, IP address, or ASN (e.g. ``AS13335``).

    Returns:
        Dictionary containing resolved IPs, ASN mappings, and unique ASNs.
    """
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]

    # Direct ASN lookup support (e.g. AS13335 or AS20940)
    if clean.startswith("as") and clean[2:].isdigit():
        asn_num = clean[2:]
        asn_label = f"AS{asn_num}"
        entry: Dict[str, Any] = {"ip": asn_label, "asn": asn_label}
        try:
            resp = requests.get(f"https://rdap.org/autnum/{asn_num}", timeout=6)
            if resp.status_code == 200:
                data = resp.json()
                entry["as_name"] = data.get("name") or data.get("handle") or asn_label
                entry["country"] = data.get("country", "")
                entry["handle"] = data.get("handle", asn_label)
        except requests.RequestException:
            pass
        for as_txt in _query_txt_records(f"AS{asn_num}.asn.cymru.com"):
            parts = [p.strip() for p in as_txt.split("|")]
            if len(parts) >= 5:
                entry.setdefault("country", parts[1])
                entry["rir"] = parts[2]
                entry["allocated"] = parts[3]
                entry["as_name"] = parts[4]
                break
        return {
            "status": "completed",
            "target": asn_label,
            "resolved_ips": [],
            "unique_asns": [asn_label],
            "mappings": [entry],
        }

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
