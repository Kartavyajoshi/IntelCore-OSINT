"""
HTTP Headers, Redirects & Metadata Analysis
Analyzes response headers, redirect chains, robots.txt, sitemap, meta tags
Free analysis of web server fingerprinting and configuration

Design notes:
    * HTTP header names are case-insensitive (RFC 9110). HTTP/2 mandates
      lower-case names, so every lookup in this module goes through
      ``_normalize_headers`` / ``_get_header`` instead of ``key in dict``.
    * The target is fetched exactly once (``allow_redirects=True``); the
      redirect chain is derived from ``response.history``.
    * Cookie flags are audited from ``Set-Cookie`` instead of treating the
      header itself as a "security header".
"""

import re
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

DEFAULT_TIMEOUT = 20
ROBOTS_TIMEOUT = 15
MAX_REDIRECTS = 10

# Split a merged "Set-Cookie" value on commas that actually start a new
# cookie ("name=value"), so "Expires=Wed, 01 Jan 2028 ..." is not split.
_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[^;,=\s]+=)")

# (canonical lower-case name, display label, severity when missing, rationale)
SECURITY_HEADER_SPECS: Tuple[Tuple[str, str, str, str], ...] = (
    (
        "strict-transport-security",
        "HSTS (Force HTTPS)",
        "high",
        "HSTS tells browsers to use HTTPS for future visits, defeating SSL-stripping downgrade attacks.",
    ),
    (
        "content-security-policy",
        "CSP (XSS Protection)",
        "high",
        "CSP restricts script/style/network origins, mitigating XSS and data injection.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options (MIME Sniffing)",
        "medium",
        "nosniff stops browsers from MIME-sniffing uploads into executable content.",
    ),
    (
        "x-frame-options",
        "X-Frame-Options (Clickjacking)",
        "medium",
        "Stops the page from being framed, preventing clickjacking (CSP frame-ancestors also covers this).",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        "low",
        "Controls how much referrer information leaks to third parties.",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        "low",
        "Restricts powerful browser features such as camera, microphone and geolocation.",
    ),
)

# Headers that are obsolete or actively harmful; reported as informational
# findings, never as "missing", because omitting them is the correct choice.
DEPRECATED_HEADERS: Tuple[str, ...] = ("x-xss-protection",)

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

_HEADERS_DISCLOSING_TECH = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-runtime",
)


def http_headers_analysis(target: str) -> Dict[str, Any]:
    """
    Comprehensive HTTP headers, redirects, and metadata analysis.

    Args:
        target: URL or domain to analyze

    Returns:
        Dict with headers, redirects, robots.txt, meta tags analysis and
        a ``security_headers`` section carrying present/missing/details/
        findings/cookies.
    """
    print(f"[*] Starting HTTP headers and metadata analysis for: {target}")

    warnings: List[str] = []
    results: Dict[str, Any] = {
        "status": "success",
        "target": target,
        "headers": {},
        "headers_normalized": {},
        "redirect_chain": [],
        "response_code": None,
        "robots_txt": None,
        "sitemap_xml": None,
        "meta_tags": {},
        "security_headers": {
            "present": [],
            "missing": [],
            "details": {},
            "findings": [],
            "cookies": {},
        },
        "server_fingerprint": {},
        "intelligence": {},
        "confidence": "high",
        "warnings": warnings,
        "timestamp": time.time(),
    }

    try:
        # Normalize target
        target = (target or "").strip()
        if not target:
            raise ValueError("empty target")
        if not target.lower().startswith("http"):
            target = f"https://{target}"
        results["target"] = target

        session = requests.Session()
        session.max_redirects = MAX_REDIRECTS
        try:
            # 1. Single request; redirect chain comes from response.history.
            redirect_chain, final_response = _follow_redirects(target, session=session)
            results["redirect_chain"] = redirect_chain
            results["response_code"] = getattr(final_response, "status_code", None)

            if final_response is None:
                results["status"] = "error"
                results["confidence"] = "low"
                results["message"] = f"No HTTP response received from {target}"
                warnings.append(results["message"])
                results["intelligence"] = _generate_http_intelligence(results)
                return results

            final_url = final_response.url or target
            results["final_url"] = final_url
            results["http_version"] = getattr(getattr(final_response, "raw", None), "version", None)

            # 2. Headers - keep original casing, plus a lower-case mirror so
            #    callers can do reliable case-insensitive lookups.
            results["headers"] = dict(final_response.headers)
            results["headers_normalized"] = _normalize_headers(final_response.headers)

            # 3. Security headers (case-insensitive) + cookie flag audit
            results["security_headers"] = _analyze_security_headers(
                final_response.headers,
                raw_headers=_raw_header_source(final_response),
                final_url=final_url,
            )

            # 4. Server fingerprinting
            results["server_fingerprint"] = _fingerprint_server(final_response.headers)

            # 5. Parse HTML for meta tags (reuses the body already downloaded)
            try:
                soup = BeautifulSoup(final_response.text or "", "html.parser")
                results["meta_tags"] = _extract_meta_tags(soup)
            except Exception as exc:  # noqa: BLE001 - body may be undecodable
                warnings.append(f"HTML parsing failed: {type(exc).__name__}: {exc}")

            if results["response_code"] and results["response_code"] >= 400:
                results["confidence"] = "medium"
                warnings.append(
                    f"Final response was HTTP {results['response_code']}; "
                    "header posture may reflect an error page rather than the real site."
                )
            if final_url.lower().startswith("http://"):
                warnings.append("Site was not reachable over HTTPS; analysis reflects plaintext HTTP.")

            # 6. robots.txt (auxiliary request, not a re-fetch of the target)
            robots_url = urljoin(final_url, "/robots.txt")
            try:
                robots_resp = session.get(robots_url, timeout=ROBOTS_TIMEOUT, allow_redirects=True)
                if robots_resp.status_code == 200 and robots_resp.text.strip():
                    results["robots_txt"] = robots_resp.text
                else:
                    warnings.append(f"robots.txt unavailable (HTTP {robots_resp.status_code})")
            except requests.exceptions.RequestException as exc:
                warnings.append(f"robots.txt request failed: {type(exc).__name__}: {exc}")

            # 7. sitemap.xml
            sitemap_url = urljoin(final_url, "/sitemap.xml")
            try:
                sitemap_resp = session.get(sitemap_url, timeout=ROBOTS_TIMEOUT, allow_redirects=True)
                if sitemap_resp.status_code == 200 and sitemap_resp.text.strip():
                    parsed = _parse_sitemap(sitemap_resp.text)
                    results["sitemap_xml"] = parsed
                    if parsed.get("error"):
                        warnings.append(f"sitemap.xml could not be parsed: {parsed['error']}")
                else:
                    warnings.append(f"sitemap.xml unavailable (HTTP {sitemap_resp.status_code})")
            except requests.exceptions.RequestException as exc:
                warnings.append(f"sitemap.xml request failed: {type(exc).__name__}: {exc}")

            # 8. Generate intelligence
            results["intelligence"] = _generate_http_intelligence(results)

            print(
                f"[+] HTTP analysis complete: {len(results['headers'])} headers analyzed, "
                f"{len(results['security_headers']['present'])} present / "
                f"{len(results['security_headers']['missing'])} missing security headers"
            )
            return results

        finally:
            try:
                session.close()
            except Exception as exc:  # noqa: BLE001 - close() must never mask errors
                print(f"[!] Session close failed: {type(exc).__name__}: {exc}")

    except Exception as exc:
        return {
            "status": "error",
            "target": target,
            "message": f"HTTP headers analysis failed: {exc}",
            "error": str(exc),
            "confidence": "low",
            "warnings": warnings + [f"{type(exc).__name__}: {exc}"],
            "timestamp": time.time(),
        }


def _normalize_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    """Return ``{lowercase-name: original-value}`` for case-insensitive matching."""
    normalized: Dict[str, str] = {}
    if not headers:
        return normalized
    try:
        items = headers.items()
    except AttributeError:
        return normalized
    for key, value in items:
        if key is None:
            continue
        normalized[str(key).strip().lower()] = value
    return normalized


def _get_header(headers: Mapping[str, str], name: str, default: Any = None) -> Any:
    """Case-insensitive single-header lookup that also works on plain dicts."""
    if not headers:
        return default
    try:
        getter = getattr(headers, "get", None)
        if callable(getter):
            value = getter(name, None)  # requests' CaseInsensitiveDict hits here
            if value is not None:
                return value
    except Exception:  # noqa: BLE001 - exotic mapping types must not crash analysis
        pass
    lowered = name.lower()
    try:
        for key, value in headers.items():
            if str(key).strip().lower() == lowered:
                return value
    except AttributeError:
        return default
    return default


def _raw_header_source(response: Any) -> Any:
    """Return the multi-value header store (urllib3 HTTPHeaderDict) if present."""
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and callable(getattr(headers, "getlist", None)):
        return headers
    return None


def _truncate(value: Any, limit: int = 200) -> str:
    """Stringify and clip a header value for the details map."""
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _follow_redirects(
    url: str,
    max_redirects: int = MAX_REDIRECTS,
    session: Optional[requests.Session] = None,
) -> Tuple[List[Dict[str, Any]], Optional[requests.Response]]:
    """
    Fetch ``url`` once (following redirects) and derive the chain.

    Returns ``(redirect_chain, final_response)``; ``final_response`` is None
    when the request could not be completed at all. TLS verification is always
    left enabled.
    """
    redirect_chain: List[Dict[str, Any]] = []
    owns_session = session is None
    sess = session if session is not None else requests.Session()
    sess.max_redirects = max_redirects

    response: Optional[requests.Response] = None
    try:
        response = sess.get(url, timeout=DEFAULT_TIMEOUT, allow_redirects=True, verify=True)
    except requests.exceptions.TooManyRedirects as exc:
        response = getattr(exc, "response", None)
        print(f"[!] Redirect loop detected for {url} (limit {max_redirects})")
    except requests.exceptions.RequestException as exc:
        print(f"[!] Request failed for {url}: {type(exc).__name__}: {exc}")
        return [], None
    except Exception as exc:  # noqa: BLE001 - never let one bad URL crash a scan
        print(f"[!] Unexpected error requesting {url}: {type(exc).__name__}: {exc}")
        return [], None
    finally:
        if owns_session:
            try:
                sess.close()
            except Exception:  # noqa: BLE001 - close() is best effort
                pass

    for hop in getattr(response, "history", None) or []:
        location = _get_header(hop.headers, "Location")
        redirect_chain.append(
            {
                "from": hop.url,
                "to": urljoin(hop.url, location) if location else None,
                "location": location or "N/A",
                "status_code": hop.status_code,
            }
        )

    # Redirect limit hit before any hop was followed: still report the hop.
    if not redirect_chain and response is not None and 300 <= response.status_code < 400:
        location = _get_header(response.headers, "Location")
        redirect_chain.append(
            {
                "from": response.url,
                "to": urljoin(response.url, location) if location else None,
                "location": location or "N/A",
                "status_code": response.status_code,
            }
        )

    return redirect_chain, response


def _analyze_security_headers(
    headers: Mapping[str, str],
    raw_headers: Any = None,
    final_url: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Audit security headers and cookie flags.

    Header matching is case-insensitive: HTTP/2 servers (Cloudflare, nginx,
    Envoy, ...) send lower-case names, so ``header in dict`` produced false
    "missing" findings for headers that were actually present.
    """
    normalized = _normalize_headers(headers)
    is_https = bool(final_url and final_url.lower().startswith("https://"))

    security: Dict[str, Any] = {
        "present": [],
        "missing": [],
        "details": {},
        "findings": [],
        "cookies": {},
    }
    findings: List[Dict[str, str]] = security["findings"]

    if final_url and not is_https:
        findings.append(
            {
                "severity": "high",
                "title": "Site not served over HTTPS",
                "detail": (
                    f"Final URL is {_truncate(final_url, 120)}; traffic, cookies and credentials "
                    "are exposed to interception and downgrade attacks."
                ),
            }
        )

    for name, label, severity, rationale in SECURITY_HEADER_SPECS:
        value = normalized.get(name)
        if value is not None:
            security["present"].append(label)
            security["details"][name] = _truncate(value)
            continue

        if name == "strict-transport-security" and final_url and not is_https:
            # HSTS is meaningless on plaintext HTTP; the missing HTTPS itself
            # is reported below, so do not add a misleading HSTS gap.
            continue

        security["missing"].append(label)
        findings.append(
            {
                "severity": severity,
                "title": f"Missing {label}",
                "detail": f"{rationale} Add the '{name}' response header.",
            }
        )

    # --- Header-value quality checks -------------------------------------
    hsts = normalized.get("strict-transport-security")
    if hsts:
        hsts_lower = str(hsts).lower()
        max_age_match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts_lower)
        max_age = int(max_age_match.group(1)) if max_age_match else None
        if max_age is None:
            findings.append(
                {
                    "severity": "medium",
                    "title": "HSTS has no max-age",
                    "detail": f"'{_truncate(hsts, 80)}' has no max-age directive, so browsers may ignore it.",
                }
            )
        elif max_age == 0:
            findings.append(
                {
                    "severity": "high",
                    "title": "HSTS disabled by max-age=0",
                    "detail": "max-age=0 actively disables HSTS for returning visitors.",
                }
            )
        elif max_age < 15552000:
            findings.append(
                {
                    "severity": "low",
                    "title": "HSTS max-age below 6 months",
                    "detail": f"max-age={max_age}s is below the commonly recommended 15552000s (6 months).",
                }
            )
        if "includesubdomains" not in hsts_lower:
            findings.append(
                {
                    "severity": "low",
                    "title": "HSTS does not include subdomains",
                    "detail": "Without includeSubDomains, HTTP subdomains remain downgradeable.",
                }
            )

    csp = normalized.get("content-security-policy")
    if csp:
        csp_lower = str(csp).lower()
        weak = [token for token in ("'unsafe-inline'", "'unsafe-eval'") if token in csp_lower]
        if weak:
            findings.append(
                {
                    "severity": "low",
                    "title": "CSP allows unsafe sources",
                    "detail": f"Content-Security-Policy contains {', '.join(weak)}, which weakens XSS mitigation.",
                }
            )
        if "default-src" not in csp_lower and "script-src" not in csp_lower:
            findings.append(
                {
                    "severity": "medium",
                    "title": "CSP lacks default-src/script-src",
                    "detail": "Without default-src or script-src, uninstrumented script loads fall back to '*'.",
                }
            )

    for name in DEPRECATED_HEADERS:
        value = normalized.get(name)
        if value is None:
            continue
        security["details"][name] = _truncate(value)
        findings.append(
            {
                "severity": "info",
                "title": "Deprecated X-XSS-Protection header set",
                "detail": (
                    f"X-XSS-Protection: {_truncate(value, 80)} is obsolete (removed from modern browsers) "
                    "and can introduce XSS filter side channels; rely on Content-Security-Policy instead."
                ),
            }
        )

    # --- Cookies: audit attributes rather than header presence -----------
    cookies = _assess_cookies(headers, raw_headers=raw_headers)
    security["cookies"] = cookies
    findings.extend(cookies["issues"])

    findings.sort(key=lambda item: _SEVERITY_ORDER.get(str(item.get("severity", "")).lower(), 99))
    return security


def _set_cookie_values(headers: Mapping[str, str], raw_headers: Any = None) -> List[str]:
    """Return every Set-Cookie value, recovering ones folded into one header."""
    values: List[str] = []
    for source in (raw_headers, headers):
        if source is None:
            continue
        getlist = getattr(source, "getlist", None)
        if callable(getlist):
            try:
                found = getlist("Set-Cookie")
            except Exception:  # noqa: BLE001 - non-urllib3 header objects
                found = None
            if found:
                values.extend(str(item) for item in found)
                break

    if not values:
        combined = _get_header(headers, "Set-Cookie")
        if combined:
            values.extend(part for part in _COOKIE_SPLIT_RE.split(str(combined)) if part.strip())

    seen = set()
    unique: List[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def _assess_cookies(headers: Mapping[str, str], raw_headers: Any = None) -> Dict[str, Any]:
    """Check Secure/HttpOnly/SameSite flags on every Set-Cookie value."""
    analysis: Dict[str, Any] = {
        "count": 0,
        "secure_count": 0,
        "http_only_count": 0,
        "same_site_count": 0,
        "cookies": [],
        "issues": [],
    }
    values = _set_cookie_values(headers, raw_headers=raw_headers)
    if not values:
        return analysis

    insecure: List[str] = []
    no_http_only: List[str] = []
    no_same_site: List[str] = []

    for raw in values:
        raw = raw.strip()
        if not raw:
            continue
        segments = [segment.strip() for segment in raw.split(";") if segment.strip()]
        if not segments:
            continue
        name = segments[0].split("=", 1)[0].strip() or "(unnamed)"
        attributes: Dict[str, Any] = {}
        for segment in segments[1:]:
            if "=" in segment:
                key, value = segment.split("=", 1)
                attributes[key.strip().lower()] = value.strip()
            else:
                attributes[segment.strip().lower()] = True

        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site_raw = attributes.get("samesite")
        same_site = None
        if same_site_raw is True:
            same_site = "present"
        elif same_site_raw is not None:
            same_site = str(same_site_raw)

        analysis["count"] += 1
        analysis["secure_count"] += int(secure)
        analysis["http_only_count"] += int(http_only)
        analysis["same_site_count"] += int(bool(same_site))

        if not secure:
            insecure.append(name)
        if not http_only:
            no_http_only.append(name)
        if not same_site:
            no_same_site.append(name)

        analysis["cookies"].append(
            {
                "name": name,
                "secure": secure,
                "http_only": http_only,
                "same_site": same_site,
            }
        )

    def _names(items: List[str]) -> str:
        shown = ", ".join(items[:5])
        return shown + (f" (+{len(items) - 5} more)" if len(items) > 5 else "")

    if insecure:
        analysis["issues"].append(
            {
                "severity": "medium",
                "title": "Cookie missing Secure attribute",
                "detail": (
                    f"{len(insecure)} of {analysis['count']} cookie(s) lack Secure and can be sent over "
                    f"plaintext HTTP: {_names(insecure)}."
                ),
            }
        )
    if no_http_only:
        analysis["issues"].append(
            {
                "severity": "low",
                "title": "Cookie missing HttpOnly attribute",
                "detail": f"Cookie(s) readable from JavaScript: {_names(no_http_only)}.",
            }
        )
    if no_same_site:
        analysis["issues"].append(
            {
                "severity": "low",
                "title": "Cookie missing SameSite attribute",
                "detail": f"Cookie(s) without SameSite default to Lax but are better set explicitly: {_names(no_same_site)}.",
            }
        )

    return analysis


def _fingerprint_server(headers: Mapping[str, str]) -> Dict[str, Any]:
    """Fingerprint server and software from headers (case-insensitive)."""
    fingerprint: Dict[str, Any] = {
        "server": "Unknown",
        "powered_by": "Unknown",
        "framework": "Unknown",
        "language": "Unknown",
        "cdn": None,
        "analytics": [],
    }

    server = _get_header(headers, "Server")
    if server:
        fingerprint["server"] = str(server)
        server_lower = str(server).lower()
        if "apache" in server_lower:
            fingerprint["framework"] = "Apache"
        elif "nginx" in server_lower:
            fingerprint["framework"] = "nginx"
        elif "iis" in server_lower:
            fingerprint["framework"] = "IIS"
        elif "cloudflare" in server_lower:
            fingerprint["framework"] = "Cloudflare"
        elif "openresty" in server_lower:
            fingerprint["framework"] = "OpenResty"
        elif "gunicorn" in server_lower:
            fingerprint["framework"] = "Gunicorn"
        elif "envoy" in server_lower:
            fingerprint["framework"] = "Envoy"

    powered_by = _get_header(headers, "X-Powered-By")
    if powered_by:
        fingerprint["powered_by"] = str(powered_by)
        powered_lower = str(powered_by).lower()
        if "php" in powered_lower:
            fingerprint["language"] = "PHP"
        elif "asp" in powered_lower:
            fingerprint["language"] = "ASP.NET"
        elif "node" in powered_lower or "express" in powered_lower:
            fingerprint["language"] = "Node.js"

    # CDN detection
    if _get_header(headers, "CF-Ray") or str(fingerprint["server"]).lower() == "cloudflare":
        fingerprint["cdn"] = "Cloudflare"
    elif _get_header(headers, "X-Amz-Cf-Id") or _get_header(headers, "X-Amz-Cf-Pop"):
        fingerprint["cdn"] = "Amazon CloudFront"
    elif _get_header(headers, "X-Akamai-Transformed") or _get_header(headers, "Akamai-Grn"):
        fingerprint["cdn"] = "Akamai"
    elif _get_header(headers, "X-Served-By") or _get_header(headers, "X-Fastly-Request-Id"):
        fingerprint["cdn"] = "Fastly"
    elif _get_header(headers, "X-CDN-Provider"):
        fingerprint["cdn"] = _truncate(_get_header(headers, "X-CDN-Provider"), 100)
    elif _get_header(headers, "X-Vercel-Id"):
        fingerprint["cdn"] = "Vercel"

    return fingerprint


def _extract_meta_tags(soup) -> Dict[str, Any]:
    """Extract important meta tags"""
    meta_info: Dict[str, Any] = {
        "title": None,
        "description": None,
        "robots": None,
        "canonical": None,
        "og_tags": {},
        "custom": [],
    }

    try:
        title = soup.find("title")
        if title:
            meta_info["title"] = title.get_text(strip=True) or None

        desc_meta = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
        if desc_meta:
            meta_info["description"] = desc_meta.get("content")

        robots_meta = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.I)})
        if robots_meta:
            meta_info["robots"] = robots_meta.get("content")

        canonical = soup.find("link", attrs={"rel": re.compile(r"canonical", re.I)})
        if canonical:
            meta_info["canonical"] = canonical.get("href")

        og_tags = soup.find_all("meta", attrs={"property": re.compile(r"^og:", re.I)})
        for og in og_tags[:10]:
            prop = og.get("property", "unknown")
            content = og.get("content", "")
            meta_info["og_tags"][prop] = content

    except Exception as exc:  # noqa: BLE001 - malformed HTML must not crash analysis
        print(f"[!] Error extracting meta tags: {type(exc).__name__}: {exc}")

    return meta_info


def _parse_sitemap(sitemap_xml: str) -> Dict[str, Any]:
    """Parse XML sitemap, falling back to a regex scan without lxml."""
    urls: List[str] = []
    try:
        soup = BeautifulSoup(sitemap_xml, "xml")
        urls = [loc.get_text(strip=True) for loc in soup.find_all("loc") if loc.get_text(strip=True)]
    except Exception:  # noqa: BLE001 - 'xml' parser needs lxml; regex is enough here
        urls = [
            url.strip()
            for url in re.findall(r"<loc>\s*(.*?)\s*</loc>", sitemap_xml, flags=re.I | re.S)
            if url.strip()
        ]

    return {"urls_found": len(urls), "sample_urls": urls[:20]}


def _generate_http_intelligence(results: Dict[str, Any]) -> Dict[str, Any]:
    """Generate intelligence from HTTP analysis"""
    security = results.get("security_headers") or {}
    findings = security.get("findings") or []
    missing = security.get("missing") or []
    present = security.get("present") or []
    cookies = security.get("cookies") or {}
    final_url = results.get("final_url") or results.get("target") or ""

    by_severity = {
        level: sum(1 for finding in findings if str(finding.get("severity", "")).lower() == level)
        for level in ("high", "medium", "low", "info")
    }

    intel: Dict[str, Any] = {
        "redirect_count": len(results.get("redirect_chain") or []),
        "security_headers_present": len(present),
        "security_headers_missing": len(missing),
        "has_security_issues": bool(by_severity["high"]) or len(missing) >= 4,
        "recommendations": [],
        "findings_by_severity": by_severity,
        "information_disclosure": [],
        "cookie_flags": {
            "count": cookies.get("count", 0),
            "secure": cookies.get("secure_count", 0),
            "http_only": cookies.get("http_only_count", 0),
            "same_site": cookies.get("same_site_count", 0),
        },
    }

    header_keys_by_label = {spec[1]: spec[0] for spec in SECURITY_HEADER_SPECS}
    recommendations = intel["recommendations"]
    for label in missing:
        header_key = header_keys_by_label.get(label, label)
        recommendations.append(f"Add the '{header_key}' security header ({label})")

    if cookies.get("count"):
        if cookies.get("secure_count", 0) < cookies["count"]:
            recommendations.append("Set the Secure attribute on every cookie")
        if cookies.get("http_only_count", 0) < cookies["count"]:
            recommendations.append("Set the HttpOnly attribute on session cookies")
        if cookies.get("same_site_count", 0) < cookies["count"]:
            recommendations.append("Set an explicit SameSite attribute on cookies")

    if final_url.lower().startswith("http://"):
        recommendations.append("Serve the site over HTTPS only and redirect HTTP to HTTPS")

    if not results.get("redirect_chain") and final_url.lower().startswith("http://"):
        recommendations.append("Add an HTTP-to-HTTPS redirect")

    if any(str(f.get("title", "")).startswith("Deprecated X-XSS") for f in findings):
        recommendations.append("Remove the deprecated X-XSS-Protection header")

    normalized_headers = results.get("headers_normalized") or results.get("headers") or {}
    for name in _HEADERS_DISCLOSING_TECH:
        value = _get_header(normalized_headers, name)
        if value:
            intel["information_disclosure"].append(f"{name}: {_truncate(value, 120)}")

    server = (results.get("server_fingerprint") or {}).get("server")
    if server and re.search(r"\d", str(server)):
        intel["information_disclosure"].append(f"server: {_truncate(server, 120)}")

    return intel
