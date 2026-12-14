"""Zero-key public OSINT knowledge sources aggregator.

Queries multiple free, unauthenticated public intelligence APIs and DNS feeds
without touching the target's servers directly:

1. Shodan InternetDB  (internetdb.shodan.io)     — passive ports, CPEs, tags, CVEs
2. RIPEstat           (stat.ripe.net)            — BGP prefix, RPKI ROA, abuse contact
3. GreyNoise Community(api.greynoise.io)         — scanner noise vs RIOT benign vs malicious
4. SANS ISC DShield   (isc.sans.edu)             — IP attack reports and target counts
5. PeeringDB          (peeringdb.com)            — ASN network type, peering policy, website
7. urlscan.io Search  (urlscan.io)              — historical web scans, titles, verdicts
8. FIRST.org EPSS     (api.first.org)            — exploit probability & percentile for CVEs
9. MITRE CVE v5       (cveawg.mitre.org)         — official vulnerability summaries for top CVEs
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


def fetch_urlscan_public(target: str, kind: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query urlscan.io's unauthenticated public search index for historical scans."""
    out: Dict[str, Any] = {
        "source": "urlscan.io Public Search",
        "status": "unavailable",
        "total": 0,
        "malicious_count": 0,
        "scans": [],
        "error": None,
    }
    q = f"ip:{target}" if kind == "ip" else f"domain:{target}"
    try:
        resp = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": q, "size": 5},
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
        data = resp.json() or {}
        rows = data.get("results") or []
        out["total"] = int(data.get("total") or len(rows))
        scans = []
        mal_cnt = 0
        for r in rows[:5]:
            page = r.get("page") or {}
            task = r.get("task") or {}
            verdicts = (r.get("verdicts") or {}).get("overall") or {}
            is_mal = bool(verdicts.get("malicious"))
            if is_mal:
                mal_cnt += 1
            scans.append({
                "url": page.get("url") or task.get("url"),
                "ip": page.get("ip"),
                "server": page.get("server"),
                "title": page.get("title"),
                "status": page.get("status"),
                "time": task.get("time"),
                "malicious": is_mal,
                "score": verdicts.get("score", 0),
                "result": r.get("result"),
                "screenshot": r.get("screenshot"),
            })
        out["scans"] = scans
        out["malicious_count"] = mal_cnt
        out["status"] = "ok" if scans else "empty"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except (ValueError, TypeError):
        out["error"] = "invalid JSON"
    return out


def fetch_epss_scores(cves: List[str], timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query FIRST.org's zero-key EPSS API for CVE exploitation probabilities."""
    out: Dict[str, Any] = {
        "source": "FIRST.org EPSS",
        "status": "unavailable",
        "scores": {},
        "error": None,
    }
    clean = [str(c).strip().upper() for c in cves[:20] if str(c).strip().upper().startswith("CVE-")]
    if not clean:
        out["status"] = "empty"
        return out
    try:
        resp = requests.get(
            "https://api.first.org/data/v1/epss",
            params={"cve": ",".join(clean)},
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
        scores: Dict[str, Dict[str, float]] = {}
        for row in rows:
            cid = str(row.get("cve") or "").upper()
            if cid:
                scores[cid] = {
                    "epss": round(float(row.get("epss") or 0.0), 4),
                    "percentile": round(float(row.get("percentile") or 0.0), 4),
                }
        out["scores"] = scores
        out["status"] = "ok" if scores else "empty"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except (ValueError, TypeError):
        out["error"] = "invalid JSON"
    return out


def fetch_mitre_cve_summary(cve_id: str, timeout: int = _TIMEOUT) -> Dict[str, Any]:
    """Query MITRE's official CVE v5 JSON API for vulnerability description."""
    out: Dict[str, Any] = {
        "source": "MITRE CVE v5",
        "status": "unavailable",
        "cve": cve_id,
        "title": None,
        "description": None,
        "error": None,
    }
    try:
        resp = requests.get(
            f"https://cveawg.mitre.org/api/cve/{cve_id}",
            headers=_UA,
            timeout=timeout,
        )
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
        cna = ((resp.json() or {}).get("containers") or {}).get("cna") or {}
        out["title"] = cna.get("title")
        descs = cna.get("descriptions") or []
        en = next((d.get("value") for d in descs if isinstance(d, dict) and str(d.get("lang", "")).startswith("en")), None)
        if not en and descs and isinstance(descs[0], dict):
            en = descs[0].get("value")
        out["description"] = (en or "")[:320] or None
        out["status"] = "ok" if (out["title"] or out["description"]) else "empty"
    except requests.RequestException as exc:
        out["error"] = str(exc)
    except (ValueError, TypeError):
        out["error"] = "invalid JSON"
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
        "urlscan": {},
        "epss": {},
        "cve_details": [],
        "passive_ports": [],
        "cves": [],
        "cpes": [],
        "tags": [],
        "abuse_contacts": [],
        "rpki_status": None,
        "source_statuses": {},
        "elapsed_seconds": 0.0,
    }

    with ThreadPoolExecutor(max_workers=7) as pool:
        f_idb = pool.submit(fetch_shodan_internetdb, ip) if ip else None
        f_gn = pool.submit(fetch_greynoise_community, ip) if ip else None
        f_ds = pool.submit(fetch_sans_dshield, ip) if ip else None
        f_ripe = pool.submit(fetch_ripestat, ip or info["target"]) if (ip or asn_num) else None
        f_tor = pool.submit(check_tor_exit_node, ip) if ip else None
        f_pdb = pool.submit(fetch_peeringdb_asn, asn_num) if asn_num else None
        f_us = pool.submit(fetch_urlscan_public, info["target"], info["kind"]) if info["kind"] in ("domain", "ip") else None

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
        if f_us:
            results["urlscan"] = f_us.result()

    idb = results["internetdb"]
    results["passive_ports"] = list(idb.get("ports") or [])
    results["cves"] = list(idb.get("vulns") or [])
    results["cpes"] = list(idb.get("cpes") or [])
    results["tags"] = list(idb.get("tags") or [])
    results["abuse_contacts"] = list((results["ripestat"] or {}).get("abuse_contacts") or [])
    results["rpki_status"] = (results["ripestat"] or {}).get("rpki_status")

    mitre_status = "skipped"
    if results["cves"]:
        epss_res = fetch_epss_scores(results["cves"])
        results["epss"] = epss_res
        score_map = epss_res.get("scores") or {}
        ranked_cves = sorted(
            results["cves"],
            key=lambda c: (score_map.get(c.upper(), {}).get("epss", -1.0), c),
            reverse=True,
        )
        results["cves"] = ranked_cves
        top_cves = ranked_cves[:2]
        mitre_summaries: Dict[str, Dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=2) as mpool:
            futs = {cid: mpool.submit(fetch_mitre_cve_summary, cid) for cid in top_cves}
            for cid, fut in futs.items():
                mitre_summaries[cid] = fut.result()
        if mitre_summaries:
            statuses = [v.get("status") for v in mitre_summaries.values()]
            mitre_status = "ok" if "ok" in statuses else (statuses[0] or "unavailable")
        results["cve_details"] = [
            {
                "cve": cid,
                "epss": score_map.get(cid.upper(), {}).get("epss"),
                "percentile": score_map.get(cid.upper(), {}).get("percentile"),
                "title": (mitre_summaries.get(cid) or {}).get("title"),
                "description": (mitre_summaries.get(cid) or {}).get("description"),
            }
            for cid in ranked_cves[:10]
        ]

    source_keys = ("internetdb", "greynoise", "dshield", "ripestat", "peeringdb", "tor_exit", "urlscan", "epss")
    results["source_statuses"] = {
        k: (results[k].get("status", "unavailable") if results[k] else "skipped")
        for k in source_keys
    }
    results["source_statuses"]["mitre_cve"] = mitre_status
    results["elapsed_seconds"] = round(time.monotonic() - started, 2)
    return results
