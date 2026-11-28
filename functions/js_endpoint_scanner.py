"""JavaScript bundle & API endpoint discovery scanner for IntelCore-OSINT."""

import re
from typing import Any, Dict, List, Set
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

API_ROUTE_PATTERN = re.compile(
    r"""['"]((?:/api/|/v[1-9]/|/graphql|/rest/|/internal/|/admin/|/auth/|/oauth/)[^'"\s<>]{1,120})['"]"""
)

SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    "Slack Webhook": re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"),
    "Stripe Live Key": re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    "Generic Bearer Token": re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
}


def _scan_js_text(source_url: str, content: str, endpoints: Set[str], secrets: List[Dict[str, str]]) -> None:
    for match in API_ROUTE_PATTERN.findall(content):
        endpoints.add(match)

    for label, pattern in SECRET_PATTERNS.items():
        for hit in pattern.findall(content):
            masked = hit[:6] + "..." + hit[-4:] if len(hit) > 12 else "***"
            secrets.append({"type": label, "source": source_url, "preview": masked})


def js_endpoint_scanner(domain: str, max_scripts: int = 12, timeout: int = 8) -> Dict[str, Any]:
    """Scan target web pages and linked JS bundles for API endpoints and hardcoded secrets.

    Args:
        domain: Target domain or URL.
        max_scripts: Maximum external JS files to fetch and analyze.
        timeout: HTTP timeout in seconds.

    Returns:
        Dictionary with discovered endpoints, script URLs, third-party hosts, and potential secrets.
    """
    clean_domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    base_url = f"https://{clean_domain}"
    headers = {"User-Agent": "IntelCore-OSINT/2.0"}

    endpoints: Set[str] = set()
    script_urls: List[str] = []
    third_party_hosts: Set[str] = set()
    secrets: List[Dict[str, str]] = []

    try:
        resp = requests.get(base_url, headers=headers, timeout=timeout)
    except requests.RequestException:
        try:
            base_url = f"http://{clean_domain}"
            resp = requests.get(base_url, headers=headers, timeout=timeout)
        except requests.RequestException as exc:
            return {
                "status": "error",
                "target": clean_domain,
                "error": str(exc),
                "endpoints": [],
                "potential_secrets": [],
            }

    soup = BeautifulSoup(resp.text, "html.parser")

    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            full_url = urljoin(base_url, src)
            script_urls.append(full_url)
            host = urlparse(full_url).netloc.lower()
            if host and clean_domain not in host:
                third_party_hosts.add(host)
        elif tag.string:
            _scan_js_text(base_url, tag.string, endpoints, secrets)

    for js_url in script_urls[:max_scripts]:
        try:
            js_resp = requests.get(js_url, headers=headers, timeout=timeout)
            if js_resp.status_code == 200 and len(js_resp.text) < 2_000_000:
                _scan_js_text(js_url, js_resp.text, endpoints, secrets)
        except requests.RequestException:
            continue

    sorted_endpoints = sorted(endpoints)
    return {
        "status": "completed",
        "target": clean_domain,
        "scripts_discovered": len(script_urls),
        "scripts_scanned": min(len(script_urls), max_scripts),
        "endpoints_count": len(sorted_endpoints),
        "endpoints": sorted_endpoints[:100],
        "third_party_js_hosts": sorted(third_party_hosts),
        "potential_secrets": secrets[:25],
    }
