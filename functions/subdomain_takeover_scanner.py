# functions/subdomain_takeover_scanner.py
# Subdomain takeover detection via CNAME dangling analysis
# Educational Purpose Only - IntelCore-OSINT Framework
"""
Subdomain takeover scanner.

A takeover needs BOTH of the following:
  * a CNAME whose *terminal* target is an unclaimed-capable third-party service
    (a real subdomain of the provider suffix, e.g. ``app.herokuapp.com``), and
  * evidence that the provider is not serving a claimed resource (a
    provider-specific "unclaimed site" fingerprint, or NXDOMAIN for the chain).

Generic markers such as ``404`` / ``Page Not Found`` are deliberately not used:
they appear on countless legitimate sites and caused false "vulnerable"
verdicts.  Verdicts are therefore classified as:

  CONFIRMED  provider unclaimed-page fingerprint matched      (high confidence)
  DANGLING   CNAME terminates at provider but does not resolve (medium)
  AT_RISK    CNAME terminates at provider and resolves, but no
             confident unclaimed-page fingerprint was seen     (low)
  NONE       no provider CNAME / chain leaves the provider
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
import requests

from logger import get_logger

logger = get_logger()

# ---------------------------------------------------------------------------
# Tuning / resource limits
# ---------------------------------------------------------------------------
USER_AGENT = "Mozilla/5.0 (compatible; IntelCore-OSINT/2.0)"
DOH_ENDPOINT = "https://dns.google/resolve"

# (connect, read) timeouts keep every request bounded.
DOH_TIMEOUT = (3.05, 4.0)
HTTP_TIMEOUT = (3.05, 5.0)

MAX_WORKERS = 6
MAX_CNAME_HOPS = 5
MAX_BODY_CHARS = 512_000
MAX_WARNINGS = 25

# Minimum spacing between outbound requests (seconds).  The global interval
# keeps DoH queries polite; the per-host interval stops a single subdomain from
# being hammered (one DNS lookup + up to two HTTP attempts).
MIN_REQUEST_INTERVAL = 0.10
MIN_HOST_INTERVAL = 0.35

# ---------------------------------------------------------------------------
# Provider fingerprints
# ---------------------------------------------------------------------------
# Only provider-specific "this resource is unclaimed" markers belong here.
# Never add a bare HTTP status code ("404") or a generic phrase
# ("Page Not Found"): those match ordinary error pages on every host.
VULNERABLE_SERVICES: Dict[str, Dict[str, Any]] = {
    'github.io': {
        'name': 'GitHub Pages',
        'fingerprint': [
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        'severity': 'HIGH',
    },
    'herokuapp.com': {
        'name': 'Heroku',
        'fingerprint': [
            "No such app",
            "There is no app configured at that hostname",
            "herokucdn.com/error-pages/no-such-app.html",
        ],
        'severity': 'HIGH',
    },
    'herokudns.com': {
        'name': 'Heroku',
        'fingerprint': [
            "No such app",
            "There is no app configured at that hostname",
            "herokucdn.com/error-pages/no-such-app.html",
        ],
        'severity': 'HIGH',
    },
    'azurewebsites.net': {
        'name': 'Azure Web Apps',
        'fingerprint': [
            "404 Web Site not found",
            "This web app has been stopped",
        ],
        'severity': 'HIGH',
    },
    'cloudapp.azure.com': {
        'name': 'Azure Cloud App',
        'fingerprint': [
            "404 Web Site not found",
        ],
        'severity': 'HIGH',
    },
    's3.amazonaws.com': {
        'name': 'AWS S3',
        'fingerprint': [
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
        'severity': 'CRITICAL',
    },
    'amazonaws.com': {
        'name': 'AWS',
        'fingerprint': [
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
        'severity': 'CRITICAL',
    },
    'fastly.net': {
        'name': 'Fastly CDN',
        'fingerprint': [
            "Fastly error: unknown domain",
            "Please check that this domain has been added to a service",
        ],
        'severity': 'MEDIUM',
    },
    'pantheonsite.io': {
        'name': 'Pantheon',
        'fingerprint': [
            "404 error unknown site!",
            "The gods are wise, but do not know of the site which you seek.",
        ],
        'severity': 'HIGH',
    },
    'shopify.com': {
        'name': 'Shopify',
        'fingerprint': [
            "Sorry, this shop is currently unavailable.",
            "only works with custom domains",
        ],
        'severity': 'MEDIUM',
    },
    'ghost.io': {
        'name': 'Ghost CMS',
        'fingerprint': [
            "The thing you were looking for is no longer here",
        ],
        'severity': 'MEDIUM',
    },
    'netlify.app': {
        'name': 'Netlify',
        'fingerprint': [
            "Not Found - Request ID",
        ],
        'severity': 'HIGH',
    },
    'surge.sh': {
        'name': 'Surge',
        'fingerprint': [
            "project not found",
        ],
        'severity': 'MEDIUM',
    },
    'readme.io': {
        'name': 'Readme.io',
        'fingerprint': [
            "Project doesnt exist... yet!",
        ],
        'severity': 'MEDIUM',
    },
    'tumblr.com': {
        'name': 'Tumblr',
        'fingerprint': [
            "Whatever you were looking for doesn't currently exist at this address",
        ],
        'severity': 'LOW',
    },
    'zendesk.com': {
        'name': 'Zendesk',
        'fingerprint': [
            "Help Center Closed",
        ],
        'severity': 'MEDIUM',
    },
    'bitbucket.io': {
        'name': 'Bitbucket',
        'fingerprint': [
            "The page you have requested does not exist",
        ],
        'severity': 'HIGH',
    },
    'vercel.app': {
        'name': 'Vercel',
        'fingerprint': [
            "The deployment could not be found",
            "DEPLOYMENT_NOT_FOUND",
        ],
        'severity': 'HIGH',
    },
}


# ---------------------------------------------------------------------------
# Shared HTTP session + request pacing
# ---------------------------------------------------------------------------
_SESSION = requests.Session()
_SESSION.headers.update({
    'User-Agent': USER_AGENT,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
})
_SESSION.max_redirects = 5


class _RequestPacer:
    """Space out outbound requests globally and per host.

    ``wait()`` blocks until the global and per-host minimum intervals have
    elapsed, then records the new start time.  A short lock hold time keeps
    worker threads from stampeding the network stack.
    """

    def __init__(self, global_interval: float = MIN_REQUEST_INTERVAL,
                 host_interval: float = MIN_HOST_INTERVAL) -> None:
        self._global_interval = global_interval
        self._host_interval = host_interval
        self._lock = threading.Lock()
        self._last_global = 0.0
        self._last_host: Dict[str, float] = {}

    def wait(self, host: Optional[str] = None) -> None:
        host_key = host.strip().rstrip('.').lower() if host else None
        while True:
            with self._lock:
                now = time.monotonic()
                delay = self._last_global + self._global_interval - now
                if host_key is not None:
                    last_host = self._last_host.get(host_key, 0.0)
                    delay = max(delay, last_host + self._host_interval - now)
                if delay <= 0:
                    self._last_global = now
                    if host_key is not None:
                        self._last_host[host_key] = now
                    return
            time.sleep(min(delay, self._host_interval))


_PACER = _RequestPacer()


# ---------------------------------------------------------------------------
# DNS-over-HTTPS helpers (same endpoint/fallback shape as dns_enum_advanced)
# ---------------------------------------------------------------------------
_DOH_RDATA_TYPE = {'A': 1, 'AAAA': 28, 'CNAME': 5}


def _normalize_host(value: str) -> str:
    return (value or '').strip().strip('.').lower()


def _dnspython_query(qname: str, rtype: str) -> List[str]:
    """dnspython fallback used only when the DoH endpoint is unusable."""
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ['8.8.8.8', '1.1.1.1']
        resolver.timeout = 2.0
        resolver.lifetime = 2.5
        answers = resolver.resolve(qname, rtype)
    except (dns.exception.DNSException, OSError, ValueError):
        return []

    values: List[str] = []
    for rdata in answers:
        try:
            if rtype == 'CNAME':
                values.append(str(rdata.target).rstrip('.').lower())
            elif rtype in ('A', 'AAAA'):
                values.append(str(rdata.address))
            else:
                values.append(str(rdata).rstrip('.'))
        except (AttributeError, TypeError, ValueError):
            continue
    return values


def _doh_query(qname: str, rtype: str) -> List[str]:
    """Resolve ``rtype`` for ``qname`` via Google DoH with dnspython fallback."""
    qname = _normalize_host(qname)
    if not qname:
        return []

    expected_type = _DOH_RDATA_TYPE.get(rtype)
    try:
        # Per-host pacing: repeated lookups for the same name are spaced out.
        _PACER.wait(host=qname)
        resp = _SESSION.get(
            DOH_ENDPOINT,
            params={'name': qname, 'type': rtype},
            timeout=DOH_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json()
            status = data.get('Status')
            if status == 3:  # NXDOMAIN - definitive "does not exist"
                return []
            if status == 0:
                answers = data.get('Answer') or []
                if not isinstance(answers, list):
                    return _dnspython_query(qname, rtype)
                values: List[str] = []
                for answer in answers:
                    if not isinstance(answer, dict):
                        continue
                    if expected_type is not None and answer.get('type') != expected_type:
                        continue
                    value = answer.get('data')
                    if not value:
                        continue
                    values.append(str(value).strip('"').rstrip('.'))
                return values
    except (requests.RequestException, ValueError, TypeError, KeyError):
        pass

    return _dnspython_query(qname, rtype)


def _resolve_cname_chain(subdomain: str) -> List[str]:
    """Follow the CNAME chain hop by hop and return the targets.

    The last element is the terminal target - the host that must belong to the
    third-party provider for a takeover to be possible.
    """
    chain: List[str] = []
    current = _normalize_host(subdomain)
    if not current:
        return chain

    seen = {current}
    for _ in range(MAX_CNAME_HOPS):
        targets = _doh_query(current, 'CNAME')
        target = None
        for candidate in targets:
            candidate = _normalize_host(candidate)
            if candidate and candidate not in seen:
                target = candidate
                break
        if not target:
            break
        chain.append(target)
        seen.add(target)
        current = target
    return chain


def _resolve_cname(subdomain: str) -> List[str]:
    """Backward-compatible wrapper returning the CNAME chain targets."""
    return _resolve_cname_chain(subdomain)


def _check_dns_resolves(hostname: str) -> bool:
    """Check whether a hostname has A/AAAA records, using DoH (no gethostbyname)."""
    hostname = _normalize_host(hostname)
    if not hostname:
        return False
    if _doh_query(hostname, 'A'):
        return True
    return bool(_doh_query(hostname, 'AAAA'))


def _match_provider_suffix(target: str) -> Optional[str]:
    """Return the provider suffix when ``target`` is a real subdomain of it.

    ``target.endswith(suffix)`` is intentionally NOT enough: ``notgithub.io``
    and ``github.io.evil.tld`` must not match.  The target has to be
    ``<label>.github.io`` (a strict subdomain).  The longest suffix wins, so
    ``bucket.s3.amazonaws.com`` selects the S3 entry over ``amazonaws.com``.
    """
    target = _normalize_host(target)
    if not target:
        return None

    best: Optional[str] = None
    for suffix in VULNERABLE_SERVICES:
        suffix_lower = suffix.lower()
        if target.endswith('.' + suffix_lower):
            if best is None or len(suffix_lower) > len(best):
                best = suffix
    return best


# ---------------------------------------------------------------------------
# HTTP fingerprint verification
# ---------------------------------------------------------------------------
def _check_http_fingerprint(subdomain: str, fingerprints: List[str],
                            timeout: Any = HTTP_TIMEOUT) -> Dict[str, Any]:
    """Look for a provider-specific unclaimed-page marker.

    The marker must appear verbatim (case-insensitive) in the response body.
    Status codes and generic phrases are never treated as evidence, so an
    ordinary 404 page full of the string "404" cannot produce a match.
    """
    fingerprints = [fp for fp in (fingerprints or []) if fp]
    result: Dict[str, Any] = {
        'vulnerable': False,
        'matched_fingerprint': None,
        'status_code': None,
        'url': None,
        'final_url': None,
        'error': None,
    }
    if not fingerprints:
        return result

    for scheme in ('https', 'http'):
        url = f"{scheme}://{subdomain}"
        try:
            _PACER.wait(host=subdomain)
            resp = _SESSION.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                headers={'User-Agent': USER_AGENT},
            )
            body = resp.text or ''
            if len(body) > MAX_BODY_CHARS:
                body = body[:MAX_BODY_CHARS]
            body_lower = body.lower()

            result.update({
                'status_code': resp.status_code,
                'url': url,
                'final_url': resp.url,
                'error': None,
            })
            for fingerprint in fingerprints:
                if fingerprint.lower() in body_lower:
                    result.update({
                        'vulnerable': True,
                        'matched_fingerprint': fingerprint,
                    })
                    return result
            return result
        except (requests.RequestException, ValueError, LookupError) as exc:
            result['error'] = f"{type(exc).__name__}: {exc}"
            continue

    return result


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
def _base_result(domain: str) -> Dict[str, Any]:
    return {
        'domain': domain,
        'module': 'subdomain_takeover_scanner',
        'status': 'completed',
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'summary': {
            'total_checked': 0,
            'vulnerable': 0,
            'dangling_cnames': 0,
            'at_risk': 0,
        },
        'findings': [],
        'vulnerable_subdomains': [],
        'dangling_cnames': [],
        'at_risk': [],
        'scanned': [],
        'warnings': [],
    }


def subdomain_takeover_scanner(domain: str, subdomains: List[str] = None) -> Dict[str, Any]:
    """
    Scan a domain and its subdomains for potential subdomain takeover risks.

    Checks:
    1. Resolves the CNAME chain for every candidate subdomain (DoH).
    2. Keeps only chains that *terminate* at a known third-party provider
       (terminal target must be a strict subdomain of the provider suffix).
    3. Verifies whether the provider endpoint serves an unclaimed page.

    Verdicts:
        CONFIRMED - unclaimed-page fingerprint matched (``vulnerable=True``)
        DANGLING  - CNAME to provider but the chain does not resolve
        AT_RISK   - CNAME to provider, resolves, no confident fingerprint
        NONE      - no provider CNAME (reported only under ``scanned``)

    Args:
        domain: Target root domain (e.g. 'example.com')
        subdomains: Optional list of additional subdomains to check

    Returns:
        Dictionary with scan results and vulnerability findings.
    """
    domain = _normalize_host(domain)
    start_time = time.time()
    results = _base_result(domain)
    warnings: List[str] = results['warnings']
    warnings_lock = threading.Lock()

    def _warn(message: str) -> None:
        with warnings_lock:
            if len(warnings) < MAX_WARNINGS:
                warnings.append(message)

    if not domain:
        results['status'] = 'error'
        results['elapsed_seconds'] = 0.0
        _warn('No target domain supplied; scan not performed.')
        return results

    logger.info(f"[TAKEOVER SCAN] Starting subdomain takeover scan for: {domain}")

    # Build the candidate list: common subdomains + caller-provided hostnames.
    common_subs = [
        'www', 'mail', 'smtp', 'ftp', 'vpn', 'blog', 'dev', 'staging', 'api',
        'app', 'cdn', 'static', 'assets', 'media', 'portal', 'admin', 'store',
        'shop', 'support', 'help', 'docs', 'status', 'test', 'demo', 'beta',
    ]
    candidates = [f"{sub}.{domain}" for sub in common_subs]
    if subdomains:
        for item in subdomains:
            if isinstance(item, str) and item.strip():
                candidates.append(_normalize_host(item))
    full_subdomains = list(dict.fromkeys(candidates))
    results['summary']['total_checked'] = len(full_subdomains)

    scanned_cnames: List[str] = []
    scanned_lock = threading.Lock()

    def _scan_one(subdomain: str):
        try:
            chain = _resolve_cname_chain(subdomain)
            if not chain:
                return ('scanned', {
                    'subdomain': subdomain,
                    'has_cname': False,
                    'verdict': 'NONE',
                })

            terminal_target = chain[-1]
            matched_key = _match_provider_suffix(terminal_target)
            if not matched_key:
                # CNAME exists but does not terminate at a takeover-capable
                # provider (or leaves the provider mid-chain): not a finding.
                with scanned_lock:
                    scanned_cnames.append(subdomain)
                return ('scanned', {
                    'subdomain': subdomain,
                    'has_cname': True,
                    'cname': terminal_target,
                    'cname_chain': chain,
                    'vulnerable_service': False,
                    'verdict': 'NONE',
                })

            service = VULNERABLE_SERVICES[matched_key]
            subdomain_resolves = _check_dns_resolves(subdomain)
            cname_resolves = subdomain_resolves or _check_dns_resolves(terminal_target)

            finding: Dict[str, Any] = {
                'subdomain': subdomain,
                'cname_target': terminal_target,
                'cname_chain': chain,
                'service_name': service['name'],
                'service_key': matched_key,
                'severity': service['severity'],
                'cname_resolves': cname_resolves,
                'subdomain_resolves': subdomain_resolves,
                'http_check': None,
                'vulnerable': False,
                'verdict': 'NONE',
                'confidence': 'low',
                'risk_reason': '',
            }

            if not subdomain_resolves or not cname_resolves:
                # Dangling CNAME: the provider host no longer exists.  This is
                # takeover *risk*, not a confirmed takeover.
                finding.update({
                    'verdict': 'DANGLING',
                    'confidence': 'medium',
                    'risk_reason': (
                        f"Dangling CNAME: {subdomain} -> {terminal_target} "
                        f"({service['name']}) does not resolve. "
                        "Unclaimed provider resource may be claimable."
                    ),
                })
            else:
                http_result = _check_http_fingerprint(
                    subdomain, service['fingerprint'], timeout=HTTP_TIMEOUT
                )
                finding['http_check'] = http_result
                if http_result.get('error'):
                    _warn(f"HTTP check failed for {subdomain}: {http_result['error']}")

                truncated = len(chain) >= MAX_CNAME_HOPS
                if truncated:
                    _warn(
                        f"CNAME chain for {subdomain} reached {MAX_CNAME_HOPS} hops; "
                        "terminal target could not be proven."
                    )

                if http_result.get('vulnerable') and not truncated:
                    finding.update({
                        'vulnerable': True,
                        'verdict': 'CONFIRMED',
                        'confidence': 'high',
                        'risk_reason': (
                            f"Unclaimed {service['name']} resource: terminal CNAME "
                            f"{terminal_target} served '{http_result['matched_fingerprint']}'."
                        ),
                    })
                else:
                    finding.update({
                        'verdict': 'AT_RISK',
                        'confidence': 'low',
                        'risk_reason': (
                            f"CNAME terminates at {service['name']} "
                            f"({terminal_target}) but no confident unclaimed-page "
                            "fingerprint was observed."
                        ),
                    })

            return ('done', ([], [finding]))
        except Exception as exc:  # worker boundary: one bad host must not abort the scan
            logger.warning(f"[TAKEOVER SCAN] Error checking {subdomain}: {exc}")
            return ('scanned', {
                'subdomain': subdomain,
                'error': f"{type(exc).__name__}: {exc}",
                'verdict': 'NONE',
            })

    def _add_unique(bucket: str, subdomain: str) -> None:
        if subdomain not in results[bucket]:
            results[bucket].append(subdomain)

    workers = max(1, min(MAX_WORKERS, len(full_subdomains)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for kind, payload in pool.map(_scan_one, full_subdomains):
            if kind == 'scanned':
                results['scanned'].append(payload)
                continue

            scanned_items, findings = payload
            results['scanned'].extend(scanned_items)
            for finding in findings:
                verdict = finding['verdict']
                if verdict == 'CONFIRMED':
                    _add_unique('vulnerable_subdomains', finding['subdomain'])
                elif verdict == 'DANGLING':
                    _add_unique('dangling_cnames', finding['subdomain'])
                elif verdict == 'AT_RISK':
                    _add_unique('at_risk', finding['subdomain'])
                results['findings'].append(finding)

    results['summary']['vulnerable'] = len(results['vulnerable_subdomains'])
    results['summary']['dangling_cnames'] = len(results['dangling_cnames'])
    results['summary']['at_risk'] = len(results['at_risk'])

    if not scanned_cnames and not results['findings']:
        _warn(
            f"No CNAME records found for any of the {len(full_subdomains)} "
            "checked subdomains."
        )

    results['elapsed_seconds'] = round(time.time() - start_time, 2)

    logger.info(
        f"[TAKEOVER SCAN] Done in {results['elapsed_seconds']}s. "
        f"Confirmed: {results['summary']['vulnerable']}, "
        f"Dangling: {results['summary']['dangling_cnames']}, "
        f"At risk: {results['summary']['at_risk']}"
    )
    for subdomain in results['vulnerable_subdomains']:
        logger.warning(f"[TAKEOVER SCAN] CONFIRMED takeover fingerprint: {subdomain}")

    return results
