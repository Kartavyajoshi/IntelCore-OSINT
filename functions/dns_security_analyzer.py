# functions/dns_security_analyzer.py
# Deep DNS security analysis: SPF, DMARC, DKIM, MTA-STS, DNSSEC, CAA
# Educational Purpose Only - IntelCore-OSINT Framework
"""
Lookup semantics
----------------
A resolver lookup returns a list of record strings.  An *empty* list means the
name/type genuinely does not exist (NXDOMAIN or NODATA).  A lookup that could
not be completed for transport/parsing reasons raises ``DNSLookupError``
instead of returning an empty list, so callers can tell "the record is absent"
apart from "we could not find out".  Every analyzer reports that distinction
via its ``lookup_failed``/``error`` fields, and the scoring stage refuses to
deduct points for checks it could not verify.
"""

import re
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

from logger import get_logger

logger = get_logger()


# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────

DOH_ENDPOINT = "https://dns.google/resolve"
DOH_TIMEOUT = 3.0          # seconds per DoH request
DNS_LIFETIME = 4.0         # seconds for one dnspython resolution
MTA_STS_TIMEOUT = 8.0

# RFC 7208 §4.6.4: at most 10 DNS-querying terms per SPF evaluation.
SPF_DNS_LOOKUP_LIMIT = 10

# Per-run circuit breaker.  This is deliberately *not* module state: it is
# created fresh for every dns_security_analyzer() call, so one transient failure
# can never disable DNS lookups for the rest of the process.
MAX_CONSECUTIVE_LOOKUP_FAILURES = 3

# Stop paying DoH's timeout once it looks blocked/rate-limited, for this run only.
MAX_CONSECUTIVE_DOH_FAILURES = 2

# Wall-clock budget for all DNS lookups in one analysis run.  Keeps a broken or
# heavily rate-limited resolver from turning one scan into minutes of timeouts
# while still reporting the unverified checks honestly instead of as "absent".
DNS_BUDGET_SECONDS = 60.0


# ─────────────────────────────────────────────
# DNS lookup infrastructure
# ─────────────────────────────────────────────

class DNSLookupError(RuntimeError):
    """Raised when a DNS answer could not be obtained.

    ``[]`` from ``_Resolver.resolve()`` means "the record does not exist".
    This exception means "the lookup itself failed"; callers must not turn it
    into an "absent record" finding.
    """

    def __init__(self, qname: str, rtype: str, detail: str = "") -> None:
        self.qname = qname
        self.rtype = rtype
        self.detail = detail
        message = f"DNS lookup failed for {qname}/{rtype}"
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)


_QUOTED_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _clean_txt_value(value: str) -> str:
    """Normalise a TXT rdata string (DoH returns unquoted, dnspython quoted)."""
    if not value:
        return ""
    text = value.strip()
    if '"' in text:
        chunks = _QUOTED_CHUNK_RE.findall(text)
        if chunks:
            return "".join(chunks)
    return text.strip('"')


def _doh_lookup(qname: str, rtype: str, timeout: float) -> Tuple[Optional[List[str]], Optional[str]]:
    """Resolve via Google DNS-over-HTTPS.

    Returns ``(records, None)`` on a definitive answer (possibly ``[]`` for
    NXDOMAIN/NODATA) and ``(None, error)`` when DoH gave no usable answer.
    """
    try:
        resp = requests.get(
            DOH_ENDPOINT,
            params={"name": qname, "type": rtype},
            timeout=timeout,
            headers={"Accept": "application/dns-json"},
        )
    except Exception as exc:  # requests.RequestException and transport oddities
        return None, f"DoH transport error ({type(exc).__name__})"

    status_code = getattr(resp, "status_code", None)
    if status_code != 200:
        return None, f"DoH HTTP {status_code}"

    try:
        data = resp.json()
    except ValueError:
        return None, "DoH returned malformed JSON"
    except Exception as exc:
        return None, f"DoH response could not be decoded ({type(exc).__name__})"

    if not isinstance(data, dict):
        return None, "DoH returned an unexpected JSON payload"

    status = data.get("Status")
    if not isinstance(status, int):
        return None, "DoH response missing a valid DNS status"

    if status == 3:          # NXDOMAIN - name really does not exist
        return [], None
    if status != 0:          # SERVFAIL, REFUSED, ... = inconclusive
        return None, f"DoH returned DNS status {status}"

    answers = data.get("Answer")
    if answers is None:      # NODATA (name exists, no record of this type)
        return [], None
    if not isinstance(answers, list):
        return None, "DoH 'Answer' field is not a list"

    records: List[str] = []
    for answer in answers:
        if not isinstance(answer, dict):
            continue
        value = answer.get("data")
        if not isinstance(value, str):
            continue
        if rtype.upper() == "TXT":
            value = _clean_txt_value(value)
        records.append(value.strip())
    return records, None


def _dnspython_lookup(qname: str, rtype: str, lifetime: float) -> Tuple[Optional[List[str]], Optional[str]]:
    """Resolve with a freshly created dnspython resolver (no shared state)."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return None, "dnspython is not installed"

    try:
        resolver = dns.resolver.Resolver()   # per-call instance, system config
        resolver.lifetime = lifetime
        resolver.timeout = min(2.0, lifetime)
    except Exception as exc:
        return None, f"dnspython resolver could not be initialised ({type(exc).__name__})"

    try:
        answer = resolver.resolve(
            qname, rtype, lifetime=lifetime, raise_on_no_answer=False
        )
    except dns.resolver.NXDOMAIN:
        return [], None
    except dns.resolver.NoAnswer:
        return [], None
    except dns.resolver.NoNameservers as exc:
        return None, f"dnspython: no usable nameserver ({exc})"
    except dns.exception.DNSException as exc:
        return None, f"dnspython: {type(exc).__name__} ({exc})"
    except Exception as exc:
        return None, f"dnspython: {type(exc).__name__} ({exc})"

    rdata_list = _answer_rdata(answer)
    if rdata_list is None:
        return [], None

    records: List[str] = []
    for rdata in rdata_list:
        if rtype.upper() == "TXT":
            strings = getattr(rdata, "strings", None)
            if strings:
                records.append(b"".join(strings).decode("utf-8", errors="ignore"))
                continue
            records.append(_clean_txt_value(str(rdata)))
        else:
            records.append(str(rdata))
    return records, None


def _answer_rdata(answer: Any) -> Optional[List[Any]]:
    """Extract rdata objects from a dnspython ``Answer``.

    ``Answer.rdata`` is ``None`` in some dnspython releases even when the answer
    carries records (the data lives on ``Answer.rrset``), so trust the rrset
    first and never turn a present record into an empty answer.
    """
    rrset = getattr(answer, "rrset", None)
    source = rrset if rrset is not None else getattr(answer, "rdata", None)
    if source is None:
        return None
    try:
        return list(source)
    except TypeError:
        return [source]


class _Resolver:
    """Per-run resolver: DoH first, dnspython fallback, scoped failure budget.

    All state lives on the instance, so a transient outage in one analysis run
    can never latch DNS off for the rest of the process.
    """

    def __init__(
        self,
        doh_timeout: float = DOH_TIMEOUT,
        lifetime: float = DNS_LIFETIME,
        max_consecutive_failures: int = MAX_CONSECUTIVE_LOOKUP_FAILURES,
        budget_seconds: Optional[float] = DNS_BUDGET_SECONDS,
        max_doh_failures: int = MAX_CONSECUTIVE_DOH_FAILURES,
    ) -> None:
        self.doh_timeout = doh_timeout
        self.lifetime = lifetime
        self.max_consecutive_failures = max_consecutive_failures
        self.max_doh_failures = max_doh_failures
        self.budget_seconds = budget_seconds
        self.started_at = time.monotonic()
        self.budget_exhausted = False
        self.total_lookups = 0
        self.successful_lookups = 0
        self.doh_successes = 0
        self.doh_failures = 0
        self.doh_disabled = False
        self.dnspython_successes = 0
        self.consecutive_failures = 0
        self.failed_lookups: List[Dict[str, str]] = []

    # -- introspection ---------------------------------------------------
    @property
    def failed_lookup_count(self) -> int:
        return len(self.failed_lookups)

    @property
    def degraded(self) -> bool:
        """True once DNS looks unusable (repeated failures or budget spent)."""
        return (
            self.budget_exhausted
            or self.consecutive_failures >= self.max_consecutive_failures
        )

    def _over_budget(self) -> bool:
        if self.budget_seconds is None:
            return False
        return (time.monotonic() - self.started_at) > self.budget_seconds

    # -- public API ------------------------------------------------------
    def resolve(self, qname: str, rtype: str) -> List[str]:
        """Return record strings, ``[]`` for NXDOMAIN/NODATA.

        Raises:
            DNSLookupError: when the lookup could not be completed.
        """
        qname = (qname or "").strip().rstrip(".")
        rtype = (rtype or "").strip().upper()
        if not qname or not rtype:
            raise DNSLookupError(qname, rtype, "empty query name or type")

        self.total_lookups += 1

        if self._over_budget():
            self.budget_exhausted = True

        if self.degraded:
            if self.budget_exhausted:
                detail = "skipped: DNS time budget for this run is exhausted"
            else:
                detail = "skipped: DNS transport already failing in this run"
            self._record_failure(qname, rtype, detail)
            raise DNSLookupError(qname, rtype, detail)

        errors: List[str] = []

        if not self.doh_disabled:
            records, error = _doh_lookup(qname, rtype, self.doh_timeout)
            if records is not None:
                self.doh_successes += 1
                self.doh_failures = 0
                self._record_success()
                return records
            self.doh_failures += 1
            if self.doh_failures >= self.max_doh_failures:
                # DoH looks blocked/rate-limited: stop paying its timeout for the
                # rest of *this run* (state is per-instance, never module-global).
                self.doh_disabled = True
                logger.debug("[DNS SECURITY] DoH disabled for this run after %d failures",
                             self.doh_failures)
            if error:
                errors.append(error)

        records, error = _dnspython_lookup(qname, rtype, self.lifetime)
        if records is not None:
            self.dnspython_successes += 1
            self._record_success()
            return records
        if error:
            errors.append(error)

        detail = "; ".join(errors) or "no resolver produced an answer"
        self._record_failure(qname, rtype, detail)
        raise DNSLookupError(qname, rtype, detail)

    # -- internals -------------------------------------------------------
    def _record_success(self) -> None:
        self.successful_lookups += 1
        self.consecutive_failures = 0

    def _record_failure(self, qname: str, rtype: str, detail: str) -> None:
        self.consecutive_failures += 1
        self.failed_lookups.append({"qname": qname, "type": rtype, "error": detail})
        logger.debug("[DNS SECURITY] Lookup failed for %s/%s: %s", qname, rtype, detail)


def _lookup(resolver: _Resolver, qname: str, rtype: str) -> Tuple[Optional[List[str]], Optional[str]]:
    """Analyzer-friendly wrapper: ``(records, None)`` or ``(None, error)``."""
    try:
        return resolver.resolve(qname, rtype), None
    except DNSLookupError as exc:
        return None, str(exc)


def _resolve_records(qname: str, rtype: str, timeout: float = DOH_TIMEOUT) -> List[str]:
    """Backwards-compatible one-shot lookup.

    Returns ``[]`` only when the record genuinely does not exist and raises
    :class:`DNSLookupError` when the lookup itself failed.  (Prefer
    ``_Resolver`` so several lookups share one failure budget.)
    """
    return _Resolver(doh_timeout=timeout).resolve(qname, rtype)


# ─────────────────────────────────────────────
# Small parsing helpers
# ─────────────────────────────────────────────

_SPF_LOOKUP_TERMS = ("include", "a", "mx", "ptr", "exists")


def _count_spf_dns_lookups(record: str) -> Tuple[int, List[str]]:
    """Count RFC 7208 DNS-querying terms: include/a/mx/ptr/exists and redirect=."""
    terms: List[str] = []
    for raw_token in record.split():
        token = raw_token.strip().lower()
        if not token or token.startswith("v=spf1"):
            continue
        if token[0] in "+-~?":
            token = token[1:]
        if not token:
            continue
        if token.startswith("redirect="):
            terms.append("redirect")
            continue
        if token.startswith("exp="):     # does not count towards the limit
            continue
        name = re.split(r"[:/]", token, maxsplit=1)[0]
        if name in _SPF_LOOKUP_TERMS:
            terms.append(name)
    return len(terms), terms


# Human-readable policy labels.  The machine value ('-', '~', '?', '+') is kept
# separately in ``all_mechanism``/``policy_mechanism``.  '-all' is the *secure*
# setting, so its label must not read like a security failure.
_SPF_POLICY_LABELS = {
    "-": "FAIL (strict, secure)",
    "~": "SOFTFAIL (weak, not enforced)",
    "?": "NEUTRAL (permissive, no policy)",
    "+": "PASS (insecure, authorizes every sender)",
}

_DKIM_TAG_RE = re.compile(r"^[a-z0-9]+$")
_DKIM_B64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")

_DKIM_SELECTORS = [
    "default", "google", "mail", "dkim", "k1", "k2", "selector1",
    "selector2", "email", "smtp", "mimecast", "proofpoint", "sendgrid",
    "mailchimp", "mandrill", "postmark", "amazonses",
]


def _parse_dkim_tags(record: str) -> Optional[Dict[str, str]]:
    """Parse ``k=v; k=v`` TXT data into a tag dict, or None if not that shape."""
    text = (record or "").strip()
    if not text or "=" not in text:
        return None
    tags: Dict[str, str] = {}
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            return None
        key, _, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not key or not _DKIM_TAG_RE.match(key):
            return None
        tags[key] = value
    return tags or None


def _classify_dkim_record(record: str) -> Tuple[Optional[str], Dict[str, str]]:
    """Classify a TXT record as a DKIM key record.

    Returns ``(status, tags)`` where status is ``'valid'``, ``'revoked'``
    (empty ``p=``), ``'malformed'``, or ``None`` when the TXT record is not a
    DKIM key record at all (e.g. a site-verification token that merely contains
    an ``=`` or the substring ``p=``).
    """
    tags = _parse_dkim_tags(record)
    if not tags:
        return None, {}

    version = (tags.get("v") or "").upper()
    if version and version != "DKIM1":
        return None, tags

    p_value = tags.get("p")
    if p_value is None:
        # Only a 'v=DKIM1' header makes a p-less TXT record DKIM at all.
        return ("malformed", tags) if version == "DKIM1" else (None, tags)

    if p_value == "":
        if version == "DKIM1" or "k" in tags:
            return "revoked", tags
        return None, tags

    if not _DKIM_B64_RE.match(p_value):
        return ("malformed", tags) if version == "DKIM1" else (None, tags)

    # Accept when the record declares itself as DKIM, advertises a key type, or
    # carries a plausibly sized public key.
    if version == "DKIM1" or "k" in tags or len(p_value) >= 32:
        return "valid", tags
    return None, tags


def _parse_caa_record(record: str) -> Optional[Dict[str, Any]]:
    """Parse ``<flags> <tag> "<value>"`` into a dict."""
    match = re.match(r'^\s*(\d{1,3})\s+([A-Za-z][A-Za-z0-9]*)\s+"?([^"]*)"?\s*$', record or "")
    if not match:
        return None
    return {
        "flags": int(match.group(1)),
        "tag": match.group(2).lower(),
        "value": match.group(3).strip(),
        "raw": (record or "").strip(),
    }


# ─────────────────────────────────────────────
# SPF Analysis
# ─────────────────────────────────────────────

def _analyze_spf(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Retrieve and analyze the SPF TXT record."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'exists': False,
        'record': None,
        'policy': None,
        'policy_label': None,
        'policy_mechanism': None,
        'include_count': 0,
        'dns_lookup_count': 0,
        'dns_lookup_limit': SPF_DNS_LOOKUP_LIMIT,
        'dns_lookup_count_exceeded': False,
        'dns_lookup_terms': [],
        'all_mechanism': None,
        'lookup_failed': False,
        'error': None,
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    records, error = _lookup(resolver, domain, 'TXT')
    if records is None:
        result['lookup_failed'] = True
        result['error'] = error
        result['warnings'].append(
            f"SPF status unknown - the DNS lookup for {domain} TXT records failed ({error})"
        )
        return result

    spf_record = None
    for txt in records:
        if re.match(r'^v=spf1(?:\s|$)', txt.strip(), re.IGNORECASE):
            spf_record = txt.strip()
            break

    if spf_record is None:
        result['issues'].append("No SPF record found - domain is unprotected from email spoofing")
        result['recommendations'].append("Add an SPF TXT record: v=spf1 ... -all")
        return result

    result['exists'] = True
    result['record'] = spf_record

    # RFC 7208 DNS lookup budget (include/a/mx/ptr/exists/redirect).
    lookup_count, lookup_terms = _count_spf_dns_lookups(spf_record)
    result['dns_lookup_count'] = lookup_count
    result['dns_lookup_terms'] = lookup_terms
    result['include_count'] = sum(1 for term in lookup_terms if term == 'include')
    result['dns_lookup_count_exceeded'] = lookup_count > SPF_DNS_LOOKUP_LIMIT

    # Parse the "all" mechanism (qualifier optional; bare 'all' means '+all').
    mechanism = None
    for token in spf_record.split():
        token = token.strip().lower()
        if token in ('all', '+all', '-all', '~all', '?all'):
            mechanism = '+' if token == 'all' else token[0]
            break

    result['all_mechanism'] = mechanism
    result['policy_mechanism'] = mechanism

    # RFC 7208 lets a record delegate its policy with `redirect=<domain>`. The
    # terminal record carries the `all` mechanism, so a record that only redirects
    # is NOT "missing all" - flagging it was a false positive (e.g. gmail.com
    # publishes `v=spf1 redirect=_spf.google.com`).
    redirect_target = None
    for token in spf_record.split():
        if token.lower().startswith('redirect='):
            redirect_target = token.split('=', 1)[1].strip()
            break

    if redirect_target:
        result['redirect_target'] = redirect_target
        redirect_records, redirect_error = _lookup(resolver, redirect_target, 'TXT')
        if redirect_records:
            for txt in redirect_records:
                if txt.lower().startswith('v=spf1'):
                    result['redirect_record'] = txt
                    for token in txt.split():
                        token = token.strip().lower()
                        if token in ('all', '+all', '-all', '~all', '?all'):
                            mechanism = '+' if token == 'all' else token[0]
                            break
                    break
            result['redirect_followed'] = result.get('redirect_record') is not None
        elif redirect_error:
            result['warnings'].append(
                f"SPF redirect target {redirect_target} could not be resolved ({redirect_error}); "
                "the effective policy is unknown"
            )

    if mechanism is None:
        result['issues'].append("SPF record has no 'all' mechanism - defaults to neutral")
        result['policy'] = 'MISSING_ALL'
        result['policy_label'] = 'MISSING_ALL'
    else:
        label = _SPF_POLICY_LABELS.get(mechanism, 'UNKNOWN')
        result['policy'] = label
        result['policy_label'] = label
        result['all_mechanism'] = mechanism
        result['policy_mechanism'] = mechanism

    # Flag weak policies.  '-all' is the secure setting and must not be flagged.
    if mechanism in ('+', '?'):
        result['issues'].append(
            f"SPF all-mechanism is '{mechanism}all' - does not reject unauthorized senders"
        )
        result['recommendations'].append(
            "Change SPF all-mechanism to '-all' to enforce strict rejection"
        )
    elif mechanism == '~':
        result['recommendations'].append(
            "SPF softfail (~all) is acceptable but consider upgrading to -all for strict enforcement"
        )

    if lookup_count > SPF_DNS_LOOKUP_LIMIT:
        result['issues'].append(
            f"SPF record requires {lookup_count} DNS lookups "
            f"(RFC 7208 limit is {SPF_DNS_LOOKUP_LIMIT}) - receivers may return "
            "PermError and stop evaluating the policy"
        )
        result['recommendations'].append(
            "Reduce SPF DNS lookups below 10 (flatten include chains, drop unused mechanisms)"
        )
    elif lookup_count >= SPF_DNS_LOOKUP_LIMIT - 2:
        result['warnings'].append(
            f"SPF record uses {lookup_count}/{SPF_DNS_LOOKUP_LIMIT} DNS lookups - "
            "little headroom before the RFC 7208 limit"
        )

    return result


# ─────────────────────────────────────────────
# DMARC Analysis
# ─────────────────────────────────────────────

def _analyze_dmarc(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Retrieve and analyze the DMARC TXT record."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'exists': False,
        'record': None,
        'policy': None,
        'subdomain_policy': None,
        'percentage': 100,
        'rua': [],
        'ruf': [],
        'adkim': None,
        'aspf': None,
        'lookup_failed': False,
        'error': None,
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    dmarc_domain = f"_dmarc.{domain}"
    records, error = _lookup(resolver, dmarc_domain, 'TXT')
    if records is None:
        result['lookup_failed'] = True
        result['error'] = error
        result['warnings'].append(
            f"DMARC status unknown - the DNS lookup for {dmarc_domain} failed ({error})"
        )
        return result

    dmarc_record = None
    for txt in records:
        if re.match(r'^v=DMARC1(?:\s*;|$)', txt.strip(), re.IGNORECASE):
            dmarc_record = txt.strip()
            break

    if dmarc_record is None:
        result['issues'].append("No DMARC record found - domain has no email authentication policy")
        result['recommendations'].append(
            f"Add a DMARC TXT record at _dmarc.{domain}: "
            f"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"
        )
        return result

    result['exists'] = True
    result['record'] = dmarc_record

    # Parse policy
    p_match = re.search(r'\bp=(\w+)', dmarc_record)
    if p_match:
        result['policy'] = p_match.group(1).lower()
        if result['policy'] == 'none':
            result['issues'].append("DMARC policy is 'none' - emails are not rejected or quarantined")
            result['recommendations'].append("Upgrade DMARC policy to 'quarantine' or 'reject'")
        elif result['policy'] == 'quarantine':
            result['recommendations'].append(
                "DMARC quarantine is good; consider upgrading to 'reject' for full enforcement"
            )
        elif result['policy'] != 'reject':
            result['issues'].append(f"DMARC policy '{result['policy']}' is not a valid policy value")
    else:
        result['issues'].append("DMARC record has no p= policy - RFC 7489 requires one")

    # Subdomain policy
    sp_match = re.search(r'\bsp=(\w+)', dmarc_record)
    result['subdomain_policy'] = sp_match.group(1).lower() if sp_match else result.get('policy')

    # Percentage
    pct_match = re.search(r'\bpct=(\d+)', dmarc_record)
    if pct_match:
        result['percentage'] = int(pct_match.group(1))
        if result['percentage'] < 100:
            result['issues'].append(
                f"DMARC pct={result['percentage']} - policy only applies to "
                f"{result['percentage']}% of messages"
            )

    # Reporting
    rua_match = re.findall(r'rua=([^;]+)', dmarc_record)
    result['rua'] = [r.strip() for r in rua_match]
    ruf_match = re.findall(r'ruf=([^;]+)', dmarc_record)
    result['ruf'] = [r.strip() for r in ruf_match]

    if not result['rua']:
        result['recommendations'].append(
            "Add rua= (aggregate reporting URI) to receive DMARC reports"
        )

    # Alignment modes
    adkim_match = re.search(r'\badkim=(\w)', dmarc_record)
    result['adkim'] = adkim_match.group(1).lower() if adkim_match else 'r'  # default relaxed
    aspf_match = re.search(r'\baspf=(\w)', dmarc_record)
    result['aspf'] = aspf_match.group(1).lower() if aspf_match else 'r'

    return result


# ─────────────────────────────────────────────
# DKIM Analysis (checks common selectors)
# ─────────────────────────────────────────────

def _analyze_dkim(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Check for DKIM key records on common selectors."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'selectors_found': [],
        'selectors_checked': [],
        'selectors_failed': [],
        'selectors_revoked': [],
        'selectors_malformed': [],
        'valid_selector_count': 0,
        'wildcard_record': False,
        'lookup_failed': False,
        'lookup_errors': [],
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    for selector in _DKIM_SELECTORS:
        result['selectors_checked'].append(selector)
        records, error = _lookup(resolver, f"{selector}._domainkey.{domain}", 'TXT')
        if records is None:
            result['selectors_failed'].append({'selector': selector, 'error': error})
            result['lookup_errors'].append(f"{selector}: {error}")
            continue
        for txt in records:
            status, tags = _classify_dkim_record(txt)
            if status is None:
                continue          # not a DKIM key record (e.g. a verification token)
            entry = {
                'selector': selector,
                'record': txt[:200],
                'status': status,
                'version': tags.get('v'),
                'key_type': (tags.get('k') or 'rsa'),
                'revoked': status == 'revoked',
            }
            result['selectors_found'].append(entry)
            if status == 'valid':
                result['valid_selector_count'] += 1
            elif status == 'revoked':
                result['selectors_revoked'].append(selector)
            elif status == 'malformed':
                result['selectors_malformed'].append(selector)
            break

    checked = len(result['selectors_checked'])
    failed = len(result['selectors_failed'])

    # Wildcard detection: a zone may publish '*._domainkey' (commonly as
    # 'v=DKIM1; p=' to state that no selector has a key).  One answer reused for
    # every selector is a wildcard, not several independently configured keys.
    if len(result['selectors_found']) >= 3:
        distinct = {entry['record'] for entry in result['selectors_found']}
        if len(distinct) == 1:
            result['wildcard_record'] = True
            result['warnings'].append(
                f"Identical TXT answer returned for {len(result['selectors_found'])} selectors - "
                "the zone publishes a wildcard _domainkey record rather than per-selector keys"
            )

    if result['selectors_malformed']:
        selectors = ", ".join(result['selectors_malformed'])
        result['issues'].append(
            f"Malformed DKIM key record(s) for selector(s) {selectors} - "
            "missing or invalid p= public key"
        )
        result['recommendations'].append(
            "Publish a complete DKIM TXT record: v=DKIM1; k=rsa; p=<public key>"
        )

    if result['selectors_revoked'] and not result['valid_selector_count']:
        if result.get('wildcard_record'):
            result['issues'].append(
                "No usable DKIM key is published - the zone's wildcard _domainkey record "
                "revokes every selector (v=DKIM1; p=), so outbound mail cannot be signed"
            )
        else:
            selectors = ", ".join(result['selectors_revoked'])
            result['issues'].append(
                f"DKIM key(s) for selector(s) {selectors} are revoked (empty p=) - "
                "signatures using them will not verify"
            )
        result['recommendations'].append("Publish a valid DKIM public key or remove the selector")

    if not result['selectors_found']:
        if failed and failed == checked:
            result['lookup_failed'] = True
            result['warnings'].append(
                f"DKIM status unknown - all {checked} selector lookups failed; "
                "absence of a DKIM record could not be established"
            )
        else:
            # A missing selector from a short guess list is an absence of evidence,
            # not evidence that DKIM is unconfigured: selectors are arbitrary and
            # rotate (Google publishes e.g. 20230601). Keep it out of `issues` so it
            # is not reported as a finding, but tell the analyst how to confirm.
            result['recommendations'].append(
                "If outbound mail should be signed, confirm the DKIM selector in a signed "
                "message header (Authentication-Results: dkim=pass header.s=...)"
            )
            result['warnings'].append(
                "No DKIM selector matched the common list; this does not prove DKIM is absent."
            )
            if failed:
                result['warnings'].append(
                    f"DKIM scan incomplete - {failed} of {checked} selector lookups failed, "
                    "so a configured selector may have been missed"
                )

    return result


# ─────────────────────────────────────────────
# MTA-STS Analysis
# ─────────────────────────────────────────────

def _analyze_mta_sts(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Check MTA-STS policy for the domain."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'dns_record_exists': False,
        'policy_file_exists': False,
        'dns_record': None,
        'policy': None,
        'mode': None,
        'max_age': None,
        'mx_hosts': [],
        'dns_lookup_failed': False,
        'policy_fetch_failed': False,
        'error': None,
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    # Check DNS TXT record
    mta_sts_domain = f"_mta-sts.{domain}"
    records, error = _lookup(resolver, mta_sts_domain, 'TXT')
    if records is None:
        result['dns_lookup_failed'] = True
        result['error'] = error
        result['warnings'].append(
            f"MTA-STS status unknown - the DNS lookup for {mta_sts_domain} failed ({error})"
        )
    else:
        for txt in records:
            if re.match(r'^v=STSv1(?:\s*;|$)', txt.strip(), re.IGNORECASE):
                result['dns_record_exists'] = True
                result['dns_record'] = txt.strip()
                break
        if not result['dns_record_exists']:
            result['issues'].append("No MTA-STS DNS record found at _mta-sts." + domain)
            result['recommendations'].append(
                "Add MTA-STS to enforce TLS for incoming mail delivery"
            )

    # Check policy file
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        resp = requests.get(
            url,
            timeout=MTA_STS_TIMEOUT,
            headers={'User-Agent': 'Mozilla/5.0 (compatible; IntelCore-OSINT)'},
        )
    except Exception as exc:  # includes requests.RequestException
        result['policy_fetch_failed'] = True
        result['error'] = f"{type(exc).__name__}: {exc}"
        result['warnings'].append(
            f"MTA-STS policy file could not be fetched ({type(exc).__name__})"
        )
        if result['dns_record_exists']:
            result['issues'].append(
                "MTA-STS is advertised in DNS but the policy file could not be fetched"
            )
    else:
        status_code = getattr(resp, 'status_code', None)
        body = getattr(resp, 'text', '') or ''
        if status_code == 200 and 'version: STSv1' in body:
            result['policy_file_exists'] = True
            result['policy'] = body.strip()

            mode_match = re.search(r'mode:\s*(\w+)', body)
            if mode_match:
                result['mode'] = mode_match.group(1).lower()
                if result['mode'] == 'testing':
                    result['issues'].append("MTA-STS is in 'testing' mode - TLS is not yet enforced")
                    result['recommendations'].append("Change MTA-STS mode to 'enforce' when ready")
                elif result['mode'] == 'none':
                    result['issues'].append("MTA-STS mode is 'none' - policy is effectively disabled")

            max_age_match = re.search(r'max_age:\s*(\d+)', body)
            if max_age_match:
                result['max_age'] = int(max_age_match.group(1))

            mx_matches = re.findall(r'mx:\s*(.+)', body)
            result['mx_hosts'] = [m.strip() for m in mx_matches]
        elif status_code == 200:
            result['policy_fetch_failed'] = True
            if result['dns_record_exists']:
                result['issues'].append(
                    "MTA-STS policy file is malformed (missing 'version: STSv1')"
                )
            else:
                result['warnings'].append(
                    "MTA-STS policy file is malformed and no MTA-STS DNS record is published"
                )
        else:
            result['policy_fetch_failed'] = True
            if result['dns_record_exists']:
                result['issues'].append(
                    f"MTA-STS policy file not reachable (HTTP {status_code})"
                )
            else:
                result['warnings'].append(
                    f"MTA-STS policy file not reachable (HTTP {status_code}); "
                    "no MTA-STS DNS record is published"
                )

    return result


# ─────────────────────────────────────────────
# DNSSEC Analysis
# ─────────────────────────────────────────────

def _analyze_dnssec(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Check DNSSEC signing status for the domain."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'enabled': False,
        'ds_records': [],
        'dnskey_records': [],
        'validated': False,
        'ds_lookup_failed': False,
        'dnskey_lookup_failed': False,
        'lookup_failed': False,
        'errors': [],
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    # Check DS records (delegation signer - in parent zone)
    ds_list, error = _lookup(resolver, domain, 'DS')
    if ds_list is None:
        result['ds_lookup_failed'] = True
        result['errors'].append(f"DS: {error}")
        result['warnings'].append(f"DNSSEC DS status unknown - lookup failed ({error})")
    else:
        result['ds_records'] = ds_list
        if not ds_list:
            result['issues'].append(
                "No DS records found - DNSSEC may not be enabled at the registrar"
            )

    # Check DNSKEY records
    key_list, error = _lookup(resolver, domain, 'DNSKEY')
    if key_list is None:
        result['dnskey_lookup_failed'] = True
        result['errors'].append(f"DNSKEY: {error}")
        result['warnings'].append(f"DNSSEC DNSKEY status unknown - lookup failed ({error})")
    else:
        result['dnskey_records'] = [{'raw': rec[:120]} for rec in key_list]

    result['lookup_failed'] = result['ds_lookup_failed'] and result['dnskey_lookup_failed']
    result['enabled'] = bool(result['ds_records'] or result['dnskey_records'])

    if result['enabled']:
        result['validated'] = True
        result['recommendations'].append(
            "DNSSEC is enabled. Regularly rotate DNSKEY records per best practices."
        )
    elif not result['lookup_failed']:
        # Only emit this if the DS lookup did not already say the same thing;
        # otherwise the report shows the same fact twice.
        already = any("ds records" in issue.lower() for issue in result['issues'])
        if not already:
            result['issues'].append("DNSSEC does not appear to be enabled for this domain")
        result['recommendations'].append(
            "Enable DNSSEC at your domain registrar to protect against DNS cache poisoning"
        )

    return result


# ─────────────────────────────────────────────
# CAA Analysis
# ─────────────────────────────────────────────

def _analyze_caa(domain: str, resolver: Optional[_Resolver] = None) -> Dict[str, Any]:
    """Check CAA (RFC 8659) records that restrict which CAs may issue certs."""
    resolver = resolver or _Resolver()
    result: Dict[str, Any] = {
        'exists': False,
        'records': [],
        'raw_records': [],
        'record_count': 0,
        'issuers': [],
        'issuewild': [],
        'iodef': [],
        'lookup_failed': False,
        'error': None,
        'issues': [],
        'recommendations': [],
        'warnings': [],
    }

    records, error = _lookup(resolver, domain, 'CAA')
    if records is None:
        result['lookup_failed'] = True
        result['error'] = error
        result['warnings'].append(
            f"CAA status unknown - the DNS lookup for {domain} CAA records failed ({error})"
        )
        return result

    result['raw_records'] = records
    result['exists'] = bool(records)

    parsed: List[Dict[str, Any]] = []
    for record in records:
        entry = _parse_caa_record(record)
        if entry is None:
            result['warnings'].append(f"CAA record could not be parsed: {record[:80]}")
            continue
        parsed.append(entry)
    result['records'] = parsed
    result['record_count'] = len(parsed)

    result['issuers'] = [r['value'] for r in parsed if r['tag'] == 'issue']
    result['issuewild'] = [r['value'] for r in parsed if r['tag'] == 'issuewild']
    result['iodef'] = [r['value'] for r in parsed if r['tag'] == 'iodef']

    if not result['exists']:
        result['issues'].append(
            "No CAA records found - any public certificate authority may issue "
            "certificates for this domain"
        )
        result['recommendations'].append(
            'Add CAA records, e.g. 0 issue "letsencrypt.org" and '
            '0 iodef "mailto:security@' + domain + '"'
        )
        return result

    if result['issuers'] and all(v.strip() == ';' for v in result['issuers']):
        result['issues'].append(
            "CAA 'issue' policy is ';' - no certificate authority is authorized "
            "to issue certificates for this domain"
        )
        result['recommendations'].append(
            "Confirm this is intentional; otherwise list your CA(s) in the CAA issue property"
        )

    if not result['iodef']:
        result['recommendations'].append(
            "Add a CAA iodef property to receive certificate mis-issuance reports"
        )

    if not result['issuewild']:
        result['recommendations'].append(
            "Consider an issuewild property to restrict wildcard certificate issuance"
        )

    unknown_critical = [
        r for r in parsed
        if (r['flags'] & 128) and r['tag'] not in ('issue', 'issuewild', 'iodef')
    ]
    if unknown_critical:
        tags = ", ".join(sorted({r['tag'] for r in unknown_critical}))
        result['issues'].append(
            f"CAA record uses unknown critical tag(s): {tags} - CAs must refuse "
            "to issue when a critical tag is not understood"
        )

    return result


# ─────────────────────────────────────────────
# Main entry point
# ─────────────────────────────────────────────

def dns_security_analyzer(domain: str) -> Dict[str, Any]:
    """
    Comprehensive DNS security analysis for a domain.

    Analyzes:
    - SPF record strength, DNS-lookup budget and coverage
    - DMARC policy and reporting configuration
    - DKIM selector presence (with real DKIM key-record validation)
    - MTA-STS (mail TLS enforcement) policy
    - DNSSEC (cryptographic DNS signing) status
    - CAA (certificate authority authorization) records

    Lookup failures are reported as ``status: partial`` plus a ``warnings``
    entry; they never masquerade as missing records and never deduct points.

    Args:
        domain: Target domain name (e.g. 'example.com')

    Returns:
        Structured dictionary with analysis results and risk indicators
    """
    logger.info(f"[DNS SECURITY] Starting DNS security analysis for: {domain}")
    start_time = time.time()

    resolver = _Resolver()

    spf_result = _analyze_spf(domain, resolver)
    dmarc_result = _analyze_dmarc(domain, resolver)
    dkim_result = _analyze_dkim(domain, resolver)
    mta_sts_result = _analyze_mta_sts(domain, resolver)
    dnssec_result = _analyze_dnssec(domain, resolver)
    caa_result = _analyze_caa(domain, resolver)

    # Aggregate issues, recommendations and component-level warnings
    all_issues = (
        spf_result.get('issues', []) +
        dmarc_result.get('issues', []) +
        dkim_result.get('issues', []) +
        mta_sts_result.get('issues', []) +
        dnssec_result.get('issues', []) +
        caa_result.get('issues', [])
    )
    all_recommendations = (
        spf_result.get('recommendations', []) +
        dmarc_result.get('recommendations', []) +
        dkim_result.get('recommendations', []) +
        mta_sts_result.get('recommendations', []) +
        dnssec_result.get('recommendations', []) +
        caa_result.get('recommendations', [])
    )

    warnings: List[str] = []
    for component in (spf_result, dmarc_result, dkim_result,
                      mta_sts_result, dnssec_result, caa_result):
        for warning in component.get('warnings', []):
            if warning not in warnings:
                warnings.append(warning)

    # ── Scoring ──────────────────────────────────────────────────────────
    # Points are only deducted for defects we actually verified.  A check that
    # could not be performed (DNS failure) is neutral: it is recorded in
    # `warnings` / `unverified_checks` and lowers `confidence`, but is never
    # scored as if the record were absent.
    score = 100
    critical_issues = 0
    unverified_checks: List[str] = []

    def _unverified(name: str) -> None:
        if name not in unverified_checks:
            unverified_checks.append(name)

    # SPF
    if spf_result.get('lookup_failed'):
        _unverified('spf')
    elif not spf_result['exists']:
        score -= 25
        critical_issues += 1
    elif spf_result['all_mechanism'] in ('+', '?', None):
        score -= 15

    # DMARC
    if dmarc_result.get('lookup_failed'):
        _unverified('dmarc')
    elif not dmarc_result['exists']:
        score -= 25
        critical_issues += 1
    elif dmarc_result.get('policy') == 'none':
        score -= 15

    # DKIM
    # Selectors are unguessable by design: providers use rotating selectors
    # (Google: 20230601, etc.), so "no selector from our short list" is an absence
    # of evidence, not evidence of absence. It must not lower the grade.
    if dkim_result.get('lookup_failed'):
        _unverified('dkim')
    elif not dkim_result.get('valid_selector_count'):
        dkim_result.setdefault('warnings', []).append(
            "No DKIM selector detected from the common list; this does not mean DKIM is "
            "absent - selectors are arbitrary and rotate. Confirm with a signed message header."
        )

    # MTA-STS
    if mta_sts_result.get('dns_lookup_failed') and not mta_sts_result['policy_file_exists']:
        _unverified('mta_sts')
    elif not mta_sts_result['policy_file_exists']:
        score -= 10
    elif mta_sts_result.get('mode') in ('testing', 'none'):
        score -= 5

    # DNSSEC
    if dnssec_result.get('lookup_failed'):
        _unverified('dnssec')
    elif not dnssec_result['enabled']:
        score -= 15

    # CAA
    if caa_result.get('lookup_failed'):
        _unverified('caa')
    elif not caa_result['exists']:
        score -= 5

    if unverified_checks:
        warnings.insert(
            0,
            "Unverified checks were not scored: " + ", ".join(unverified_checks) +
            " - results reflect only the checks that could be completed",
        )

    score = max(score, 0)
    security_grade = (
        'A' if score >= 90 else
        'B' if score >= 75 else
        'C' if score >= 55 else
        'D' if score >= 35 else
        'F'
    )

    failed_lookups = resolver.failed_lookup_count
    if failed_lookups == 0:
        status = 'completed'
        confidence = 'high'
    else:
        status = 'partial'
        ratio = failed_lookups / max(resolver.total_lookups, 1)
        confidence = 'medium' if ratio <= 0.25 else 'low'

    elapsed = round(time.time() - start_time, 2)
    logger.info(
        f"[DNS SECURITY] Done in {elapsed}s. Score: {score}/100 ({security_grade}) "
        f"status={status} confidence={confidence} "
        f"lookups={resolver.successful_lookups}/{resolver.total_lookups} ok"
    )

    return {
        'domain': domain,
        'module': 'dns_security_analyzer',
        'status': status,
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'elapsed_seconds': elapsed,
        'security_score': score,
        'security_grade': security_grade,
        'critical_issues_count': critical_issues,
        'total_issues': len(all_issues),
        'spf': spf_result,
        'dmarc': dmarc_result,
        'dkim': dkim_result,
        'mta_sts': mta_sts_result,
        'dnssec': dnssec_result,
        'caa': caa_result,
        'all_issues': all_issues,
        'all_recommendations': all_recommendations,
        'warnings': warnings,
        'confidence': confidence,
        'unverified_checks': unverified_checks,
        'lookup_stats': {
            'total': resolver.total_lookups,
            'succeeded': resolver.successful_lookups,
            'failed': failed_lookups,
            'doh_answers': resolver.doh_successes,
            'doh_disabled': resolver.doh_disabled,
            'dnspython_answers': resolver.dnspython_successes,
            'degraded': resolver.degraded,
            'failures': resolver.failed_lookups[:10],
        },
    }
