"""Zero-key public OSINT knowledge sources aggregator.

Queries multiple free, unauthenticated public intelligence APIs and DNS feeds
without touching the target's servers directly:

1. Shodan InternetDB  (internetdb.shodan.io)     — passive ports, CPEs, tags, CVEs
2. RIPEstat           (stat.ripe.net)            — BGP prefix, RPKI ROA, abuse contact
3. GreyNoise Community(api.greynoise.io)         — scanner noise vs RIOT benign vs malicious
4. SANS ISC DShield   (isc.sans.edu)             — IP attack reports and target counts
5. PeeringDB          (peeringdb.com)            — ASN network type, peering policy, website
6. Tor Exit List      (dnsel.torproject.org)     — DNS check for active Tor exit relays
"""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import requests

from logger import get_logger

logger = get_logger()

_UA = {"User-Agent": "IntelCore-OSINT/2.3"}
_TIMEOUT = 8


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_asn(value: str) -> bool:
    s = value.strip().upper()
    return s.startswith("AS") and s[2:].isdigit()


def _resolve_target(target: str) -> Dict[str, Optional[str]]:
    clean = str(target or "").strip()
    clean = clean.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0].strip()
    if _is_asn(clean):
        return {"kind": "asn", "target": clean.upper(), "ip": None, "asn": clean.upper().lstrip("AS")}
    if _is_ip(clean):
        return {"kind": "ip", "target": clean, "ip": clean, "asn": None}
    ip: Optional[str] = None
    try:
        ip = socket.gethostbyname(clean)
    except (socket.gaierror, UnicodeError):
        ip = None
    return {"kind": "domain", "target": clean.lower(), "ip": ip, "asn": None}


def fetch_shodan_internetdb(ip: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query Shodan's free keyless InternetDB endpoint for an IPv4/IPv6 address."""
    out: Dict[str, Any] = {
        "source": "Shodan InternetDB",
        "status": "unavailable",
        "ports": [],
        "cpes": [],
        "hostnames": [],
        "tags": [],
        "vulns": [],
        "error": None,
    }
    try:
        resp = requests.get(f"https://internetdb.shodan.io/{ip}", headers=_UA, timeout=timeout)
        if resp.status_code == 404:
            out["status"] = "empty"
            return out
        if resp.status_code == 429:
            out["status"] = "rate_limited"
            out["error"] = "HTTP 429 rate limited"
            return out
        if resp.status_code != 200:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        data = resp.json()
        out["ports"] = list(data.get("ports") or [])
        out["cpes"] = list(data.get("cpes") or [])
        out["hostnames"] = list(data.get("hostnames") or [])
        out["tags"] = list(data.get("tags") or [])
        out["vulns"] = list(data.get("vulns") or [])
        has_any = any(out[k] for k in ("ports", "cpes", "hostnames", "tags", "vulns"))
        out["status"] = "ok" if has_any else "empty"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except ValueError:
        out["error"] = "invalid JSON"
    return out


def fetch_greynoise_community(ip: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query GreyNoise's zero-key Community API for noise / RIOT / classification."""
    out: Dict[str, Any] = {
        "source": "GreyNoise Community",
        "status": "unavailable",
        "noise": False,
        "riot": False,
        "classification": "unknown",
        "name": None,
        "link": None,
        "last_seen": None,
        "error": None,
    }
    try:
        resp = requests.get(f"https://api.greynoise.io/v3/community/{ip}", headers=_UA, timeout=timeout)
        if resp.status_code == 404:
            out["status"] = "empty"
            return out
        if resp.status_code == 429:
            out["status"] = "rate_limited"
            out["error"] = "HTTP 429 rate limited"
            return out
        if resp.status_code != 200:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        data = resp.json()
        out["noise"] = bool(data.get("noise"))
        out["riot"] = bool(data.get("riot"))
        out["classification"] = data.get("classification") or "unknown"
        out["name"] = data.get("name")
        out["link"] = data.get("link")
        out["last_seen"] = data.get("last_seen")
        out["status"] = "ok"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except ValueError:
        out["error"] = "invalid JSON"
    return out


def fetch_sans_dshield(ip: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query SANS Internet Storm Center (DShield) IP summary."""
    out: Dict[str, Any] = {
        "source": "SANS ISC DShield",
        "status": "unavailable",
        "attacks": 0,
        "count": 0,
        "maxdate": None,
        "asname": None,
        "ascountry": None,
        "threatfeeds": [],
        "error": None,
    }
    try:
        resp = requests.get(f"https://isc.sans.edu/api/ip/{ip}?json", headers=_UA, timeout=timeout)
        if resp.status_code == 429:
            out["status"] = "rate_limited"
            out["error"] = "HTTP 429 rate limited"
            return out
        if resp.status_code != 200:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        payload = resp.json()
        ip_info = payload.get("ip") if isinstance(payload, dict) else None
        if not isinstance(ip_info, dict):
            out["status"] = "empty"
            return out
        out["attacks"] = int(ip_info.get("attacks") or 0)
        out["count"] = int(ip_info.get("count") or 0)
        out["maxdate"] = ip_info.get("maxdate")
        out["asname"] = ip_info.get("asname")
        out["ascountry"] = ip_info.get("ascountry")
        feeds = ip_info.get("threatfeeds")
        if isinstance(feeds, dict):
            out["threatfeeds"] = list(feeds.keys())
        elif isinstance(feeds, list):
            out["threatfeeds"] = [str(f) for f in feeds]
        out["status"] = "ok"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except (ValueError, TypeError):
        out["error"] = "invalid JSON"
    return out


def fetch_ripestat(resource: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query RIPEstat for BGP network info, RPKI ROA validity, and abuse contact."""
    out: Dict[str, Any] = {
        "source": "RIPEstat",
        "status": "unavailable",
        "asns": [],
        "prefix": None,
        "rpki_status": None,
        "abuse_contacts": [],
        "error": None,
    }
    try:
        if _is_ip(resource):
            net_resp = requests.get(
                "https://stat.ripe.net/data/network-info/data.json",
                params={"resource": resource},
                headers=_UA,
                timeout=timeout,
            )
            if net_resp.status_code == 200:
                net_data = (net_resp.json() or {}).get("data") or {}
                out["asns"] = [f"AS{a}" for a in (net_data.get("asns") or []) if str(a).isdigit()]
                out["prefix"] = net_data.get("prefix")
                out["status"] = "ok" if (out["asns"] or out["prefix"]) else "empty"

        if out["asns"] and out["prefix"]:
            asn_num = out["asns"][0].lstrip("AS")
            rpki_resp = requests.get(
                "https://stat.ripe.net/data/rpki-validation/data.json",
                params={"resource": asn_num, "prefix": out["prefix"]},
                headers=_UA,
                timeout=timeout,
            )
            if rpki_resp.status_code == 200:
                rpki_data = (rpki_resp.json() or {}).get("data") or {}
                out["rpki_status"] = rpki_data.get("status")

        abuse_res = f"AS{resource.lstrip('AS')}" if _is_asn(resource) else resource
        ab_resp = requests.get(
            "https://stat.ripe.net/data/abuse-contact-finder/data.json",
            params={"resource": abuse_res},
            headers=_UA,
            timeout=timeout,
        )
        if ab_resp.status_code == 200:
            ab_data = (ab_resp.json() or {}).get("data") or {}
            out["abuse_contacts"] = list(ab_data.get("abuse_contacts") or [])
            if out["abuse_contacts"] and out["status"] != "ok":
                out["status"] = "ok"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except ValueError:
        out["error"] = "invalid JSON"
    return out


def fetch_peeringdb_asn(asn_num: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query PeeringDB public API for ASN operational metadata."""
    out: Dict[str, Any] = {
        "source": "PeeringDB",
        "status": "unavailable",
        "asn": f"AS{asn_num}",
        "name": None,
        "info_type": None,
        "info_traffic": None,
        "policy_general": None,
        "website": None,
        "error": None,
    }
    try:
        resp = requests.get(
            "https://www.peeringdb.com/api/net",
            params={"asn": asn_num},
            headers=_UA,
            timeout=timeout,
        )
        if resp.status_code == 429:
            out["status"] = "rate_limited"
            out["error"] = "HTTP 429 rate limited"
            return out
        if resp.status_code != 200:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        rows = (resp.json() or {}).get("data") or []
        if not rows:
            out["status"] = "empty"
            return out
        net = rows[0]
        out["name"] = net.get("name")
        out["info_type"] = net.get("info_type")
        out["info_traffic"] = net.get("info_traffic")
        out["policy_general"] = net.get("policy_general")
        out["website"] = net.get("website")
        out["status"] = "ok"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except ValueError:
        out["error"] = "invalid JSON"
    return out


def check_tor_exit_node(ip: str) -> Dict[str, Any]:
    """Check if an IPv4 address is an active Tor exit relay via Tor Project DNSEL."""
    out: Dict[str, Any] = {
        "source": "Tor Project DNSEL",
        "status": "unavailable",
        "is_tor_exit": False,
        "error": None,
    }
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            out["status"] = "empty"
            return out
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.dnsel.torproject.org"
        resolved = socket.gethostbyname(query)
        out["is_tor_exit"] = resolved == "127.0.0.2"
        out["status"] = "ok"
    except socket.gaierror:
        # NXDOMAIN from Tor DNSEL means the IP is not a listed Tor exit relay
        out["is_tor_exit"] = False
        out["status"] = "ok"
    except Exception as exc:
        out["error"] = str(exc)
    return out


def gather_knowledge_sources(target: str) -> Dict[str, Any]:
    """Collect intelligence across zero-key public OSINT knowledge sources."""
    started = time.monotonic()
    info = _resolve_target(target)
    ip = info["ip"]
    asn_num = info["asn"]
    logger.info(f"[KNOWLEDGE] Querying public knowledge sources for {info['target']}")

    results: Dict[str, Any] = {
        "target": info["target"],
        "kind": info["kind"],
        "ip": ip,
        "asn": f"AS{asn_num}" if asn_num else None,
        "module": "knowledge_sources",
        "status": "completed",
        "internetdb": {},
        "greynoise": {},
        "dshield": {},
        "ripestat": {},
        "peeringdb": {},
        "tor_exit": {},
        "passive_ports": [],
        "cves": [],
        "cpes": [],
        "tags": [],
        "abuse_contacts": [],
        "rpki_status": None,
        "source_statuses": {},
        "elapsed_seconds": 0.0,
    }

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_idb = pool.submit(fetch_shodan_internetdb, ip) if ip else None
        f_gn = pool.submit(fetch_greynoise_community, ip) if ip else None
        f_ds = pool.submit(fetch_sans_dshield, ip) if ip else None
        f_ripe = pool.submit(fetch_ripestat, ip or info["target"]) if (ip or asn_num) else None
        f_tor = pool.submit(check_tor_exit_node, ip) if ip else None
        f_pdb = pool.submit(fetch_peeringdb_asn, asn_num) if asn_num else None

        if f_idb:
            results["internetdb"] = f_idb.result()
        if f_gn:
            results["greynoise"] = f_gn.result()
        if f_ds:
            results["dshield"] = f_ds.result()
        if f_ripe:
            results["ripestat"] = f_ripe.result()
            if not asn_num and results["ripestat"].get("asns"):
                asn_num = results["ripestat"]["asns"][0].lstrip("AS")
                results["asn"] = f"AS{asn_num}"
        if f_tor:
            results["tor_exit"] = f_tor.result()
        if f_pdb:
            results["peeringdb"] = f_pdb.result()
        elif asn_num:
            results["peeringdb"] = fetch_peeringdb_asn(asn_num)

    idb = results["internetdb"]
    results["passive_ports"] = list(idb.get("ports") or [])
    results["cves"] = list(idb.get("vulns") or [])
    results["cpes"] = list(idb.get("cpes") or [])
    results["tags"] = list(idb.get("tags") or [])
    results["abuse_contacts"] = list((results["ripestat"] or {}).get("abuse_contacts") or [])
    results["rpki_status"] = (results["ripestat"] or {}).get("rpki_status")

    source_keys = ("internetdb", "greynoise", "dshield", "ripestat", "peeringdb", "tor_exit")
    results["source_statuses"] = {
        k: (results[k].get("status", "unavailable") if results[k] else "skipped")
        for k in source_keys
    }
    results["elapsed_seconds"] = round(time.monotonic() - started, 2)
    return results
