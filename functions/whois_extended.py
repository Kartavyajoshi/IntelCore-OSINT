"""
Extended WHOIS / RDAP analysis.

Data sources, in order of authority:

1. **RDAP** (``rdap.org`` bootstrap) - registry-authoritative, HTTPS, no key.
2. **Raw WHOIS over TCP/43** - IANA referral chain: registry server, then the
   registrar's own WHOIS server for thick/registrant data.
3. **Optional ``whois`` Python package** - supports both ``python-whois``
   (``whois.whois``) and ``WhoisDomain`` (``whois.query``).

Every field records where it came from.  When a field cannot be retrieved the
module says so (``registrant_status``, ``sources``, ``warnings``, ``status``)
instead of returning an empty dict that looks like an answer.
"""

from __future__ import annotations

import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
USER_AGENT = "IntelCore-OSINT/2.0 (+whois-extended)"
HTTP_TIMEOUT = 15
WHOIS_TIMEOUT = 8.0
MAX_WHOIS_BYTES = 262144
IANA_WHOIS_HOST = "whois.iana.org"

# Values used by registries/registrars to indicate ICANN/GDPR redaction.
_REDACTION_MARKERS = (
    "redacted",
    "data redacted",
    "redacted for privacy",
    "not disclosed",
    "withheld for privacy",
    "statutory masking",
    "privacy service provided",
    "gdpr masked",
    "non-public data",
    "not available",
)

_PRIVACY_SERVICE_MARKERS = (
    "privacy",
    "whoisguard",
    "domains by proxy",
    "withheld for privacy",
    "redacted for privacy",
    "identity protect",
    "perfect privacy",
    "contact privacy",
)

_REPUTABLE_REGISTRARS = (
    "godaddy",
    "namecheap",
    "network solutions",
    "google domains",
    "google llc",
    "markmonitor",
    "cloudflare",
    "gandi",
    "namesilo",
    "dynadot",
    "tucows",
    "enom",
    "register.com",
    "ionos",
    "ovh",
    "aws",
    "amazon registrar",
    "squarespace",
    "name.com",
    "porkbun",
)

_FIELD_ALIASES = {
    "registrar": ("registrar", "registrar name", "sponsoring registrar", "registrar organization"),
    "registrar_iana_id": ("registrar iana id", "iana id", "registrar id"),
    "registrar_url": ("registrar url", "registrar website", "referral url"),
    "registrar_abuse_email": (
        "registrar abuse contact email",
        "registrar abuse email",
        "abuse contact email",
    ),
    "registrar_abuse_phone": (
        "registrar abuse contact phone",
        "registrar abuse phone",
        "abuse contact phone",
    ),
    "registrant_name": ("registrant name", "registrant", "registrant contact name"),
    "registrant_org": (
        "registrant organization",
        "registrant organisation",
        "registrant org",
    ),
    "registrant_email": ("registrant email", "registrant contact email"),
    "registrant_country": ("registrant country", "registrant country/economy"),
    "registrant_state": ("registrant state/province", "registrant state"),
    "registrant_city": ("registrant city",),
    "created": (
        "creation date",
        "created",
        "created on",
        "registered on",
        "registration date",
        "registration time",
        "domain registration date",
    ),
    "expires": (
        "registry expiry date",
        "registrar registration expiration date",
        "expiration date",
        "expiry date",
        "expires",
        "expire date",
        "paid-till",
    ),
    "updated": (
        "updated date",
        "last updated",
        "last modified",
        "last update",
        "modified",
    ),
    "nameserver": ("name server", "nameserver", "nserver", "name servers"),
    "status": ("domain status", "status", "domain statuses"),
    "dnssec": ("dnssec",),
}

_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%Y.%m.%d",
    "%d-%b-%Y",
    "%d.%m.%Y",
    "%m/%d/%Y",
    "%Y/%m/%d",
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _empty_result(target: str) -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "target": target,
        "lookup_domain": None,
        "registrar_info": {},
        "registrant_info": {},
        "registrant_status": "unavailable",
        "nameservers": [],
        "dates": {},
        "domain_status": [],
        "dnssec": None,
        "dns_records": {"A": [], "AAAA": [], "MX": [], "TXT": [], "NS": [], "CNAME": []},
        "dns_status": {},
        "historical_data": {},
        "reputation": {},
        "intelligence": {},
        "sources": [],
        "field_sources": {},
        "raw_whois": None,
        "whois_servers": {},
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
    """Accept URLs, ``host:port``, paths and IDNs; return a bare domain."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("empty target")

    candidate = raw
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or ""
    else:
        candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if candidate.count(":") == 1 and candidate.rsplit(":", 1)[-1].isdigit():
            candidate = candidate.rsplit(":", 1)[0]

    candidate = candidate.strip().strip("[]").rstrip(".").lower()
    if not candidate:
        raise ValueError(f"could not extract a domain from {raw!r}")
    if candidate.count(".") == 0:
        raise ValueError(f"{candidate!r} is not a fully qualified domain name")
    if not re.fullmatch(r"[a-z0-9._-]+", candidate):
        try:
            candidate = candidate.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"invalid internationalised domain {raw!r}: {exc}") from exc
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", candidate):
        raise ValueError(f"invalid domain name: {candidate!r}")
    return candidate


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_date(value: Any) -> Optional[datetime]:
    """Parse the many date spellings used by WHOIS/RDAP without guessing."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (list, tuple)):
        dates = [d for d in (_parse_date(item) for item in value) if d is not None]
        return dates[0] if dates else None
    text = str(value).strip()
    if not text:
        return None
    text = re.sub(r"\s+(UTC|GMT)$", "", text, flags=re.IGNORECASE)
    for fmt in _DATE_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso(value: Any) -> Optional[str]:
    parsed = _parse_date(value)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if parsed else None


def _coalesce_dates(values: List[Any], pick: str) -> Optional[datetime]:
    parsed = [d for d in (_parse_date(item) for item in values) if d is not None]
    if not parsed:
        return None
    return min(parsed) if pick == "min" else max(parsed)


def _first(mapping: Any, *names: str) -> Any:
    """Return the first non-empty attribute/key from a python-whois record."""
    for name in names:
        if isinstance(mapping, dict):
            value = mapping.get(name)
        else:
            value = getattr(mapping, name, None)
        if value not in (None, "", [], ()):
            return value
    return None


def _as_list(value: Any) -> List[Any]:
    if value in (None, "", [], ()):
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item not in (None, "")]
    return [value]


def _is_redacted(text: Any) -> bool:
    if not isinstance(text, str):
        return False
    lowered = text.strip().lower()
    if not lowered:
        return False
    return any(marker == lowered or marker in lowered for marker in _REDACTION_MARKERS)


def _clean_ns(name: Any) -> Optional[str]:
    if not isinstance(name, str):
        return None
    clean = name.strip().strip('"').rstrip(".").lower()
    if not clean or " " in clean:
        return None
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", clean):
        return None
    return clean


# --------------------------------------------------------------------------- #
# RDAP
# --------------------------------------------------------------------------- #
def _vcard_properties(vcard_array: Any) -> Dict[str, List[str]]:
    """Extract typed properties from a jCard vcardArray."""
    props: Dict[str, List[str]] = {}
    if not isinstance(vcard_array, (list, tuple)) or len(vcard_array) < 2:
        return props
    for item in vcard_array[1] or []:
        if not isinstance(item, (list, tuple)) or len(item) < 4:
            continue
        name = str(item[0]).lower()
        value = item[3]
        if isinstance(value, (list, tuple)):
            value = " ".join(str(part) for part in value if part)
        value = str(value).strip()
        if not value:
            continue
        bucket = props.setdefault(name, [])
        if value not in bucket:
            bucket.append(value)
    return props


def _rdap_entity_summary(entity: Dict[str, Any]) -> Dict[str, Any]:
    props = _vcard_properties(entity.get("vcardArray"))
    public_ids = entity.get("publicIds") or []
    iana_id = None
    for item in public_ids:
        if str(item.get("type", "")).lower().startswith("iana"):
            iana_id = item.get("identifier")
            break
    return {
        "roles": [str(role).lower() for role in entity.get("roles") or []],
        "handle": entity.get("handle"),
        "fn": (props.get("fn") or [None])[0],
        "org": (props.get("org") or [None])[0],
        "email": props.get("email", []),
        "tel": props.get("tel", []),
        "adr": props.get("adr", []),
        "iana_id": iana_id,
        "raw_props": props,
    }


def _rdap_lookup(domain: str) -> Dict[str, Any]:
    """Query rdap.org and normalise the response."""
    out: Dict[str, Any] = {
        "source": "rdap",
        "status": "unavailable",
        "http_status": None,
        "url": RDAP_DOMAIN_URL.format(domain=domain),
        "error": None,
        "registrar": {},
        "registrant": {},
        "registrant_status": "unavailable",
        "nameservers": [],
        "dates": {},
        "domain_status": [],
        "dnssec": None,
        "handle": None,
        "abuse_contacts": [],
        "events": {},
        "redaction_detected": False,
    }
    try:
        response = requests.get(
            out["url"],
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out

    out["http_status"] = response.status_code
    if response.status_code == 404:
        out["status"] = "not_found"
        out["error"] = "RDAP: domain not found in the registry"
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
        out["error"] = f"unexpected RDAP payload type {type(data).__name__}"
        return out

    out["status"] = "ok"
    out["handle"] = data.get("handle")
    out["domain_status"] = [str(item) for item in data.get("status") or []]

    secure_dns = data.get("secureDNS") or {}
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        out["dnssec"] = bool(secure_dns.get("delegationSigned"))

    for event in data.get("events") or []:
        action = str(event.get("eventAction") or "").strip().lower()
        date_value = event.get("eventDate")
        if not action or not date_value:
            continue
        out["events"][action] = _iso(date_value)

    for key, action in (("created", "registration"), ("expires", "expiration"), ("updated", "last changed")):
        value = out["events"].get(action)
        if value:
            out["dates"][key] = value

    for server in data.get("nameservers") or []:
        ns = _clean_ns(server.get("ldhName") if isinstance(server, dict) else None)
        if ns and ns not in out["nameservers"]:
            out["nameservers"].append(ns)

    redaction_blob: List[str] = []
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        summary = _rdap_entity_summary(entity)
        redaction_blob.append(str(summary.get("raw_props") or ""))
        roles = summary["roles"]
        if "registrar" in roles and not out["registrar"].get("name"):
            out["registrar"] = {
                "name": summary.get("fn"),
                "handle": summary.get("handle"),
                "iana_id": summary.get("iana_id"),
                "email": summary.get("email") or [],
                "source": "rdap",
            }
        if "abuse" in roles:
            contact = {
                "email": summary.get("email") or [],
                "phone": summary.get("tel") or [],
                "source": "rdap",
            }
            if contact not in out["abuse_contacts"]:
                out["abuse_contacts"].append(contact)
        if "registrant" in roles:
            registrant = {
                "name": summary.get("fn"),
                "organization": summary.get("org"),
                "email": (summary.get("email") or [None])[0],
                "country": None,
                "state": None,
                "city": None,
                "handle": summary.get("handle"),
                "source": "rdap",
            }
            adr = summary.get("adr") or []
            if adr:
                registrant["address"] = adr[0]
            redaction_blob.append(str(summary.get("raw_props") or ""))
            if any(_is_redacted(value) for value in _flatten_values(summary.get("raw_props") or {})):
                registrant["redacted"] = True
            out["registrant"] = registrant

    for remark in data.get("remarks") or []:
        if isinstance(remark, dict):
            title = str(remark.get("title") or "")
            description = " ".join(str(item) for item in remark.get("description") or [])
            redaction_blob.append(f"{title} {description}")

    blob = " ".join(redaction_blob).lower()
    out["redaction_detected"] = any(marker in blob for marker in _REDACTION_MARKERS)

    if out["registrant"]:
        values = _flatten_values(out["registrant"])
        if any(_is_redacted(value) for value in values) or out["registrant"].get("redacted"):
            out["registrant_status"] = "redacted"
        elif any(values):
            out["registrant_status"] = "present"
        else:
            out["registrant_status"] = "not_disclosed"
    else:
        # gTLD RDAP routinely omits the registrant entity entirely (ICANN
        # redaction).  That is "not disclosed", not "missing data" and not a
        # red flag.
        out["registrant_status"] = "not_disclosed"
    return out


def _flatten_values(mapping: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for value in mapping.values():
        for item in _as_list(value):
            if isinstance(item, dict):
                values.extend(_flatten_values(item))
            elif isinstance(item, (str, int, float)):
                values.append(str(item))
    return values


# --------------------------------------------------------------------------- #
# Raw WHOIS over TCP/43
# --------------------------------------------------------------------------- #
def _query_whois(server: str, query: str, timeout: float = WHOIS_TIMEOUT) -> Optional[str]:
    """Send one WHOIS query and return the decoded response (or None on failure)."""
    chunks: List[bytes] = []
    total = 0
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(query.strip().encode("ascii", "ignore") + b"\r\n")
            while total < MAX_WHOIS_BYTES:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except (socket.gaierror, ConnectionRefusedError, TimeoutError, OSError):
        return None
    if not chunks:
        return None
    return b"".join(chunks).decode("utf-8", "replace")


def _parse_whois_text(text: str) -> Dict[str, List[str]]:
    """Parse ``Key: value`` WHOIS lines, honouring indented continuations."""
    fields: Dict[str, List[str]] = {}
    last_key: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            last_key = None
            continue
        stripped = line.strip()
        if stripped.startswith("%") or stripped.startswith("#") or stripped.startswith(">>>"):
            last_key = None
            continue
        if line[:1].isspace() and last_key:
            # continuation of the previous value
            if fields[last_key] and stripped:
                fields[last_key][-1] = f"{fields[last_key][-1]} {stripped}".strip()
            continue
        if ":" not in line:
            last_key = None
            continue
        key, value = line.split(":", 1)
        key = re.sub(r"\s+", " ", key.strip().lower())
        value = value.strip()
        if not key:
            last_key = None
            continue
        bucket = fields.setdefault(key, [])
        if value and value not in bucket:
            bucket.append(value)
        last_key = key
    return fields


def _lookup_field(fields: Dict[str, List[str]], canonical: str) -> List[str]:
    values: List[str] = []
    for alias in _FIELD_ALIASES.get(canonical, (canonical,)):
        for value in fields.get(alias, []):
            if value not in values:
                values.append(value)
    return values


def _iana_referral(server_text: str) -> Optional[str]:
    for line in server_text.splitlines():
        lowered = line.strip().lower()
        if lowered.startswith(("refer:", "whois:")):
            candidate = line.split(":", 1)[1].strip()
            if candidate and "://" in candidate:
                candidate = candidate.split("://", 1)[1]
            candidate = candidate.split("/", 1)[0].strip()
            return candidate or None
    return None


def _raw_whois_lookup(domain: str) -> Dict[str, Any]:
    """IANA -> registry -> registrar referral chain over TCP/43.

    IANA is authoritative for the *TLD*, so the TLD is queried for the referral
    server and the full domain is then asked of that registry.  Querying IANA
    with the full domain is only a fallback (it answers with a thin stub and no
    referral for domains it happens to know).
    """
    out: Dict[str, Any] = {
        "source": "raw-whois",
        "status": "unavailable",
        "error": None,
        "referral_chain": [],
        "fields": {},
        "texts": [],
        "servers": {},
    }

    tld = domain.rsplit(".", 1)[-1]
    iana_text = _query_whois(IANA_WHOIS_HOST, tld)
    registry_server = _iana_referral(iana_text) if iana_text else None

    if not registry_server:
        # Fallback: some TLDs publish no referral line.  Ask IANA about the
        # domain itself - but only trust the answer when IANA echoes *this*
        # domain back (for many ccTLDs IANA simply repeats the TLD record).
        domain_text = _query_whois(IANA_WHOIS_HOST, domain)
        echoed = None
        if domain_text:
            for value in _parse_whois_text(domain_text).get("domain", []):
                echoed = value.strip().lower()
                break
        if domain_text and echoed == domain.lower():
            out["fields"] = _parse_whois_text(domain_text)
            out["texts"].append(domain_text)
            out["servers"]["iana"] = IANA_WHOIS_HOST
            out["referral_chain"].append(IANA_WHOIS_HOST)
            out["status"] = "partial"
            out["error"] = (
                f"IANA published no referral server for .{tld}; only the thin IANA stub "
                "record is available"
            )
            return out
        out["error"] = (
            f"IANA published no referral server for .{tld} "
            f"(its record describes {echoed or 'a different object'}, not {domain}), "
            "so no registry WHOIS server could be derived"
        )
        return out

    registry_text = _query_whois(registry_server, domain)
    if not registry_text:
        out["error"] = f"could not reach registry WHOIS server {registry_server}:43"
        out["servers"]["iana"] = IANA_WHOIS_HOST
        out["servers"]["registry"] = registry_server
        return out

    out["referral_chain"] = [IANA_WHOIS_HOST, registry_server]
    out["servers"] = {"iana": IANA_WHOIS_HOST, "registry": registry_server}
    out["texts"].append(registry_text)
    merged = _parse_whois_text(registry_text)

    lowered = registry_text.lower()
    if "query rate limit exceeded" in lowered or "exceeded the maximum" in lowered:
        out["status"] = "rate_limited"
        out["error"] = f"{registry_server} rate limited the query"
        out["fields"] = merged
        return out

    if any(
        marker in lowered
        for marker in (
            "no match for",
            "not found",
            "no entries found",
            "no data found",
            "domain not found",
            "no object found",
            "nothing found",
            "no matching record",
        )
    ):
        out["status"] = "not_found"
        out["error"] = f"{registry_server} reports no registration for {domain}"
        out["fields"] = merged
        return out

    # Follow the registrar's own WHOIS server once: gTLD registries are "thin"
    # and only the registrar publishes registrant data.
    registrar_server = None
    for value in merged.get("registrar whois server", []) + merged.get("whois server", []):
        candidate = value.strip().split("://")[-1].split("/")[0].strip().rstrip(".")
        if candidate and "." in candidate and candidate.lower() not in out["referral_chain"]:
            registrar_server = candidate
            break

    if registrar_server:
        registrar_text = _query_whois(registrar_server, domain, timeout=WHOIS_TIMEOUT)
        if registrar_text:
            out["referral_chain"].append(registrar_server)
            out["servers"]["registrar"] = registrar_server
            out["texts"].append(registrar_text)
            for key, values in _parse_whois_text(registrar_text).items():
                bucket = merged.setdefault(key, [])
                for value in values:
                    if value not in bucket:
                        bucket.append(value)
        else:
            out["servers"]["registrar_attempted"] = registrar_server

    out["fields"] = merged
    out["status"] = "ok"
    return out


def _whois_fields_to_data(fields: Dict[str, List[str]]) -> Dict[str, Any]:
    """Turn parsed raw-WHOIS fields into our normalised structure."""
    registrar_name = (_lookup_field(fields, "registrar") or [None])[0]
    registrar = {
        "name": registrar_name,
        "iana_id": (_lookup_field(fields, "registrar_iana_id") or [None])[0],
        "url": (_lookup_field(fields, "registrar_url") or [None])[0],
        "abuse_email": (_lookup_field(fields, "registrar_abuse_email") or [None])[0],
        "abuse_phone": (_lookup_field(fields, "registrar_abuse_phone") or [None])[0],
        "source": "raw-whois",
    }
    registrar = {k: v for k, v in registrar.items() if v}

    registrant_values = {
        "name": (_lookup_field(fields, "registrant_name") or [None])[0],
        "organization": (_lookup_field(fields, "registrant_org") or [None])[0],
        "email": (_lookup_field(fields, "registrant_email") or [None])[0],
        "country": (_lookup_field(fields, "registrant_country") or [None])[0],
        "state": (_lookup_field(fields, "registrant_state") or [None])[0],
        "city": (_lookup_field(fields, "registrant_city") or [None])[0],
    }
    present = {k: v for k, v in registrant_values.items() if v}
    redacted = any(_is_redacted(value) for value in registrant_values.values())

    dates = {
        "created": _iso(_coalesce_dates(_lookup_field(fields, "created"), "min")),
        "expires": _iso(_coalesce_dates(_lookup_field(fields, "expires"), "max")),
        "updated": _iso(_coalesce_dates(_lookup_field(fields, "updated"), "max")),
    }
    dates = {k: v for k, v in dates.items() if v}

    nameservers: List[str] = []
    for value in _lookup_field(fields, "nameserver"):
        ns = _clean_ns(value)
        if ns and ns not in nameservers:
            nameservers.append(ns)

    statuses: List[str] = []
    for value in _lookup_field(fields, "status"):
        first_token = value.split()[0] if value.split() else ""
        if first_token and first_token not in statuses:
            statuses.append(first_token)

    dnssec_raw = (_lookup_field(fields, "dnssec") or [None])[0]
    dnssec = None
    if dnssec_raw:
        lowered = dnssec_raw.lower()
        if "signed" in lowered and "unsigned" not in lowered:
            dnssec = True
        elif "unsigned" in lowered or "no" == lowered:
            dnssec = False

    return {
        "registrar": registrar,
        "registrant": present,
        "registrant_redacted": redacted,
        "dates": dates,
        "nameservers": nameservers,
        "domain_status": statuses,
        "dnssec": dnssec,
    }


# --------------------------------------------------------------------------- #
# python-whois / WhoisDomain
# --------------------------------------------------------------------------- #
def _python_whois_lookup(domain: str) -> Dict[str, Any]:
    """Use an optional ``whois`` package, supporting both known APIs."""
    out: Dict[str, Any] = {
        "source": "python-whois",
        "status": "unavailable",
        "error": None,
        "module": None,
        "registrar": {},
        "registrant": {},
        "nameservers": [],
        "dates": {},
        "domain_status": [],
        "dnssec": None,
        "raw": None,
    }
    try:
        import whois as whois_module  # type: ignore
    except ImportError:
        out["error"] = "optional 'whois' package is not installed"
        return out

    record = None
    if callable(getattr(whois_module, "whois", None)):
        out["module"] = "python-whois"
        try:
            record = whois_module.whois(domain)  # type: ignore[attr-defined]
            out["raw"] = getattr(record, "text", None) if record is not None else None
        except Exception as exc:  # library raises a wide variety of errors
            out["error"] = f"python-whois failed: {type(exc).__name__}: {exc}"
            return out
    elif callable(getattr(whois_module, "query", None)):
        # WhoisDomain shells out to the `whois` CLI, which is frequently absent
        # on Windows; the failure is reported rather than swallowed.
        out["module"] = "WhoisDomain"
        try:
            record = whois_module.query(domain)  # type: ignore[attr-defined]
        except Exception as exc:
            out["error"] = (
                f"WhoisDomain query failed (requires the external 'whois' CLI): "
                f"{type(exc).__name__}: {exc}"
            )
            return out
    else:
        installed = getattr(whois_module, "__file__", "unknown")
        out["error"] = (
            "installed 'whois' package exposes neither whois() nor query(); "
            f"cannot parse records ({installed})"
        )
        return out

    if record is None:
        out["error"] = "whois library returned no record"
        return out

    registrar_name = _first(record, "registrar", "registrar_name", "sponsoring_registrar")
    registrar = {
        "name": str(registrar_name) if registrar_name else None,
        "url": _first(record, "registrar_url", "registrar_urls"),
        "abuse_email": _first(record, "registrar_abuse_emails", "abuse_email"),
        "source": out["module"],
    }
    out["registrar"] = {k: v for k, v in registrar.items() if v}

    registrant_values = {
        "name": _first(record, "registrant_name", "name"),
        "organization": _first(record, "registrant_organization", "org", "organization"),
        "email": _first(record, "registrant_email", "emails", "email"),
        "country": _first(record, "registrant_country", "country"),
        "state": _first(record, "registrant_state", "state", "province"),
        "city": _first(record, "registrant_city", "city"),
    }
    registrant: Dict[str, Any] = {}
    for key, value in registrant_values.items():
        if value in (None, "", [], ()):
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else None
        if value is None:
            continue
        registrant[key] = str(value)
    present = {k: v for k, v in registrant.items() if not _is_redacted(v)}
    out["registrant"] = present
    out["registrant_redacted"] = any(_is_redacted(v) for v in registrant.values())

    creation = _coalesce_dates(_as_list(_first(record, "creation_date", "created", "registered")), "min")
    expiry = _coalesce_dates(
        _as_list(_first(record, "expiration_date", "expires", "expiry_date")), "max"
    )
    updated = _coalesce_dates(_as_list(_first(record, "updated_date", "changed", "last_updated")), "max")
    out["dates"] = {
        key: value
        for key, value in (
            ("created", _iso(creation)),
            ("expires", _iso(expiry)),
            ("updated", _iso(updated)),
        )
        if value
    }

    nameservers: List[str] = []
    for value in _as_list(_first(record, "name_servers", "nameservers", "nserver")):
        ns = _clean_ns(str(value))
        if ns and ns not in nameservers:
            nameservers.append(ns)
    out["nameservers"] = nameservers

    statuses = [str(item) for item in _as_list(_first(record, "status", "domain_status"))]
    out["domain_status"] = statuses

    dnssec = _first(record, "dnssec")
    if isinstance(dnssec, (bool, str)):
        text = str(dnssec).lower()
        out["dnssec"] = True if "signed" in text and "unsigned" not in text else (
            False if "unsigned" in text else None
        )

    core = bool(out["registrar"] or out["dates"] or out["nameservers"])
    out["status"] = "ok" if core else "empty"
    if not core:
        out["error"] = "whois library returned a record without registrar/dates/nameservers"
    return out


# --------------------------------------------------------------------------- #
# DNS records
# --------------------------------------------------------------------------- #
def _format_rdata(record_type: str, rdata: Any) -> Optional[str]:
    try:
        if record_type == "MX":
            # "0 ." is the RFC 7505 null MX; do not collapse it to "0 ".
            exchange = str(rdata.exchange).rstrip(".") or "."
            return f"{rdata.preference} {exchange.lower() if exchange != '.' else '.'}"
        if record_type == "TXT":
            chunks = getattr(rdata, "strings", None)
            if chunks:
                return "".join(
                    part.decode("utf-8", "replace") if isinstance(part, bytes) else str(part)
                    for part in chunks
                )
            return str(rdata).strip('"')
        if record_type == "NS":
            target = getattr(rdata, "target", rdata)
            return str(target).rstrip(".").lower()
        if record_type == "CNAME":
            target = getattr(rdata, "target", rdata)
            return str(target).rstrip(".").lower()
        return str(rdata)
    except (AttributeError, UnicodeError, ValueError):
        return None


def _get_dns_records(domain: str) -> Tuple[Dict[str, List[str]], Dict[str, Any]]:
    """Resolve the standard record set, recording per-type status."""
    records: Dict[str, List[str]] = {"A": [], "AAAA": [], "MX": [], "TXT": [], "NS": [], "CNAME": []}
    meta: Dict[str, Any] = {"resolver": None, "status": {}, "errors": {}, "lifetime_seconds": 5}

    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        meta["resolver"] = "socket (dnspython unavailable)"
        meta["errors"]["__all__"] = "dnspython is not installed"
        try:
            infos = socket.getaddrinfo(domain, None)
            records["A"] = sorted({item[4][0] for item in infos if item[0] == socket.AF_INET})
            records["AAAA"] = sorted({item[4][0] for item in infos if item[0] == socket.AF_INET6})
            meta["status"] = {"A": "ok" if records["A"] else "no_answer"}
        except socket.gaierror as exc:
            meta["status"] = {"A": "nxdomain"}
            meta["errors"]["A"] = f"socket.gaierror: {exc}"
        return records, meta

    def _make_resolver(configure: bool):
        resolver = dns.resolver.Resolver(configure=configure)
        resolver.timeout = 2.0
        resolver.lifetime = 5.0
        if not configure:
            resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        return resolver

    try:
        resolver = _make_resolver(True)
        meta["resolver"] = "system"
        meta["nameservers"] = list(resolver.nameservers)
    except Exception as exc:  # unreadable resolv.conf on some Windows setups
        resolver = _make_resolver(False)
        meta["resolver"] = "public (1.1.1.1, 8.8.8.8)"
        meta["nameservers"] = list(resolver.nameservers)
        meta["errors"]["resolver"] = f"{type(exc).__name__}: {exc}"

    for record_type in records:
        try:
            answers = resolver.resolve(domain, record_type)
            values: List[str] = []
            for rdata in answers:
                formatted = _format_rdata(record_type, rdata)
                if formatted and formatted not in values:
                    values.append(formatted)
            records[record_type] = values
            meta["status"][record_type] = "ok" if values else "no_answer"
        except dns.resolver.NXDOMAIN:
            meta["status"][record_type] = "nxdomain"
            meta["errors"][record_type] = "NXDOMAIN"
        except dns.resolver.NoAnswer:
            meta["status"][record_type] = "no_answer"
        except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            meta["status"][record_type] = "timeout"
            meta["errors"][record_type] = f"{type(exc).__name__}: {exc}"
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            meta["status"][record_type] = "error"
            meta["errors"][record_type] = f"{type(exc).__name__}: {exc}"

    return records, meta


# --------------------------------------------------------------------------- #
# History / reputation
# --------------------------------------------------------------------------- #
def _get_registration_history(
    domain: str, dates: Dict[str, str], nameservers: List[str]
) -> Dict[str, Any]:
    """Registration age from authoritative dates; explicitly no IP history feed."""
    now = datetime.now(timezone.utc)
    created = _parse_date(dates.get("created"))
    expires = _parse_date(dates.get("expires"))
    updated = _parse_date(dates.get("updated"))

    age_days = int((now - created).total_seconds() // 86400) if created else None
    history: Dict[str, Any] = {
        "first_seen": dates.get("created"),
        "last_updated": dates.get("updated"),
        "registration_age_days": age_days,
        "registration_age_years": round(age_days / 365.25, 2) if age_days is not None else None,
        "registration_age_basis": "WHOIS/RDAP registration event" if created else None,
        "expires": dates.get("expires"),
        "days_until_expiry": int((expires - now).total_seconds() // 86400) if expires else None,
        "historical_ips": [],
        "historical_ips_status": "unavailable",
        "historical_ips_note": (
            "No free historical-DNS source is queried; 'historical_ips' is intentionally "
            "empty instead of being filled with current resolutions."
        ),
        "current_host_pairs": [],
        "status_changes": [],
        "status_changes_note": "No free domain-status history source is configured.",
        "history_status": "partial" if created else "unavailable",
    }

    # HackerTarget hostsearch returns *current* host->IP pairs, not history, so
    # it is stored separately and labelled as such.
    pairs: List[Dict[str, str]] = []
    try:
        response = requests.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=8,
            headers={"User-Agent": USER_AGENT},
        )
        body = (response.text or "").strip()
        lowered = body.lower()
        if response.status_code == 200 and body and not lowered.startswith("error") and "api count exceeded" not in lowered:
            for line in body.splitlines()[:200]:
                if "," not in line:
                    continue
                host, _, ip = line.partition(",")
                host, ip = host.strip().lower(), ip.strip()
                if host and ip:
                    pairs.append({"host": host, "ip": ip})
            history["current_host_pairs"] = pairs
            history["current_host_pairs_source"] = "api.hackertarget.com/hostsearch"
        else:
            history["current_host_pairs_error"] = (
                f"hostsearch returned HTTP {response.status_code}: {body[:120]!r}"
            )
    except requests.RequestException as exc:
        history["current_host_pairs_error"] = f"{type(exc).__name__}: {exc}"

    return history


def _check_registrar_reputation(registrar_name: str) -> Dict[str, Any]:
    """Static allowlist screen - explicitly *not* a live reputation feed."""
    name = (registrar_name or "").strip()
    lowered = name.lower()
    reputation: Dict[str, Any] = {
        "registrar": name,
        "trust_level": "unknown",
        "complaint_history": [],
        "complaint_history_status": "unavailable",
        "notable_features": [],
        "is_heuristic": True,
        "confidence": "low",
        "source": "static allowlist (no live complaint/reputation feed queried)",
        "matched_allowlist_entry": None,
    }
    if not name:
        reputation["note"] = "No registrar name was available to screen."
        return reputation

    for known in _REPUTABLE_REGISTRARS:
        if known in lowered:
            reputation["trust_level"] = "high"
            reputation["matched_allowlist_entry"] = known
            reputation["notable_features"].append(
                f"Matches curated reputable-registrar allowlist entry {known!r}"
            )
            break

    if any(marker in lowered for marker in ("privacy", "proxy", "whoisguard")):
        reputation["notable_features"].append("Registrar branded as a privacy/proxy service")
    if "offshore" in lowered:
        reputation["trust_level"] = "low"
        reputation["notable_features"].append(
            "Name contains 'offshore' (string heuristic only - not a risk determination)"
        )

    reputation["note"] = (
        "trust_level reflects a static name allowlist; it is not corroborated by a live "
        "complaint or abuse feed and must not be presented as a reputation score."
    )
    return reputation


# --------------------------------------------------------------------------- #
# Intelligence
# --------------------------------------------------------------------------- #
def _analyze_whois_intel(results: Dict[str, Any]) -> Dict[str, Any]:
    """Summarise WHOIS facts.  Every derived value lists its evidence."""
    registrar = results.get("registrar_info") or {}
    registrant_status = results.get("registrant_status")
    dates = results.get("dates") or {}
    nameservers = results.get("nameservers") or []
    domain_status = [str(item).lower() for item in results.get("domain_status") or []]
    field_sources = results.get("field_sources") or {}

    now = datetime.now(timezone.utc)
    created = _parse_date(dates.get("created"))
    expires = _parse_date(dates.get("expires"))
    age_days = int((now - created).total_seconds() // 86400) if created else None
    days_left = int((expires - now).total_seconds() // 86400) if expires else None

    basis: List[str] = []
    score = 50
    basis.append("neutral baseline 50")

    if registrar.get("name"):
        verified_source = field_sources.get("registrar") or registrar.get("source") or "unknown"
        registrar_verified = verified_source in ("rdap", "raw-whois", "python-whois")
        score += 10
        basis.append(f"+10 registrar named via {verified_source}")
    else:
        registrar_verified = False
        basis.append("+0 registrar not identified")

    if age_days is not None:
        if age_days > 730:
            score += 10
            basis.append(f"+10 domain age {age_days} days (>2 years)")
        elif age_days < 365:
            score -= 10
            basis.append(f"-10 domain age {age_days} days (<1 year)")
        else:
            basis.append(f"+0 domain age {age_days} days")
    else:
        basis.append("+0 registration date unknown")

    if expires is not None:
        if days_left is not None and days_left < 0:
            score -= 25
            basis.append(f"-25 registration expired {abs(days_left)} days ago")
        elif days_left is not None and days_left <= 30:
            score -= 10
            basis.append(f"-10 registration expires in {days_left} days")

    if not nameservers:
        score -= 15
        basis.append("-15 no nameservers published")

    if any(token in item for item in domain_status for token in ("hold", "pending delete", "redemption")):
        score -= 15
        basis.append("-15 registry hold/pending-delete status present")

    reputation = results.get("reputation") or {}
    if reputation.get("trust_level") == "low":
        score -= 10
        basis.append("-10 registrar name matched a low-trust heuristic")

    score = max(0, min(100, score))

    red_flags: List[str] = []
    notes: List[str] = []
    has_any_data = bool(registrar.get("name") or dates or nameservers)
    if days_left is not None and days_left < 0:
        red_flags.append("Domain registration has expired")
    elif days_left is not None and 0 <= days_left <= 30:
        red_flags.append(f"Domain registration expires in {days_left} day(s)")
    if has_any_data and not nameservers:
        red_flags.append("No nameservers published for the domain")
    if has_any_data and not registrar.get("name"):
        red_flags.append("Registrar could not be identified from RDAP/WHOIS")
    if age_days is not None and age_days < 30:
        red_flags.append(f"Domain was registered very recently ({age_days} days ago)")
    if any(token in item for item in domain_status for token in ("hold", "pending delete", "redemption")):
        red_flags.append("Registry status indicates hold/pending delete")

    if registrant_status == "redacted":
        notes.append(
            "Registrant details are explicitly redacted by the registry/registrar "
            "(ICANN/GDPR policy); this is expected and is not a missing-data error."
        )
    elif registrant_status == "not_disclosed":
        notes.append(
            "Registrant details are not published for this domain; gTLD RDAP routinely omits "
            "the registrant entity, so absence is not a data-retrieval failure."
        )
    elif registrant_status == "partial":
        notes.append(
            "Registrant identity is withheld while non-identifying fields (e.g. country/state) "
            "are published; this is standard registrar redaction."
        )
    elif registrant_status == "present":
        notes.append("Registrant details are published in the registry/registrar record.")
    else:
        notes.append("Registrant details could not be retrieved from any configured source.")

    if registrant_status == "redacted":
        privacy_enabled: Optional[bool] = True
    elif registrant_status == "present":
        privacy_enabled = False
    else:
        # Nothing published and no redaction marker: whether a privacy service
        # is in use cannot be determined, so say so instead of asserting False.
        privacy_enabled = None
    if privacy_enabled is None and registrar.get("name"):
        if any(marker in str(registrar["name"]).lower() for marker in _PRIVACY_SERVICE_MARKERS):
            privacy_enabled = True

    if not has_any_data:
        # Scoring an empty record would invent a number; report "unknown".
        score_value: Optional[int] = None
        basis = ["insufficient data: no registrar, dates or nameservers were retrieved"]
    else:
        score_value = score

    return {
        "domain_age": (
            f"{round(age_days / 365.25, 2)} years ({age_days} days)" if age_days is not None else None
        ),
        "domain_age_days": age_days,
        "registrar_verified": registrar_verified,
        "registrar_verification_source": field_sources.get("registrar"),
        "privacy_enabled": privacy_enabled,
        "registrant_disclosure": registrant_status,
        "expired": (days_left < 0) if days_left is not None else None,
        "days_until_expiry": days_left,
        "red_flags": red_flags,
        "notes": notes,
        "trust_score": score_value,
        "trust_score_basis": basis,
        "trust_score_confidence": "low",
        "trust_score_note": (
            "trust_score is a transparent arithmetic summary of the observed fields listed in "
            "trust_score_basis; it is not an external reputation score."
        ),
    }


# --------------------------------------------------------------------------- #
# Backwards-compatible accessor (used by older callers)
# --------------------------------------------------------------------------- #
def _get_whois_data(domain: str) -> Dict[str, Any]:
    """Collect and merge WHOIS data.  Kept for backwards compatibility."""
    rdap = _rdap_lookup(domain)
    raw = _raw_whois_lookup(domain)
    raw_data = _whois_fields_to_data(raw.get("fields") or {}) if raw.get("status") in ("ok", "partial", "rate_limited") else {}
    pywhois = _python_whois_lookup(domain)

    registrar = rdap.get("registrar") or raw_data.get("registrar") or pywhois.get("registrar") or {}
    registrant = rdap.get("registrant") or raw_data.get("registrant") or pywhois.get("registrant") or {}
    nameservers = (
        rdap.get("nameservers") or raw_data.get("nameservers") or pywhois.get("nameservers") or []
    )
    dates = {**(pywhois.get("dates") or {}), **(raw_data.get("dates") or {}), **(rdap.get("dates") or {})}
    return {
        "registrar": registrar,
        "registrant": registrant,
        "nameservers": sorted({ns for ns in nameservers if ns}),
        "dates": dates,
    }


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def whois_extended(target: str) -> Dict[str, Any]:
    """Run an extended WHOIS/RDAP analysis with explicit data provenance.

    Args:
        target: Domain (URLs and ``host:port`` are normalised).

    Returns:
        Dict with registrar/registrant data, dates, nameservers, DNS records,
        per-source diagnostics and ``status`` / ``confidence`` / ``warnings``.
    """
    print(f"[*] Starting extended WHOIS analysis for: {target}")
    results = _empty_result(target)

    try:
        domain = _normalize_target(target)
    except ValueError as exc:
        print(f"[!] Invalid WHOIS target: {exc}")
        return _error_result(target, f"Invalid target: {exc}", exc)

    # WHOIS/RDAP identify the registrable name, so a leading "www." label is
    # dropped for lookups (registries answer 400/404 for "www.<domain>").
    lookup_domain = domain[4:] if domain.startswith("www.") and domain.count(".") >= 2 else domain

    results["target"] = domain
    results["lookup_domain"] = lookup_domain
    sources: List[Dict[str, Any]] = results["sources"]
    warnings: List[str] = results["warnings"]
    field_sources: Dict[str, str] = results["field_sources"]

    # 1. RDAP (registry authoritative)
    started = time.time()
    rdap = _rdap_lookup(lookup_domain)
    rdap["latency_ms"] = int((time.time() - started) * 1000)
    sources.append(
        {
            "name": "rdap.org",
            "status": rdap["status"],
            "detail": rdap.get("error"),
            "http_status": rdap.get("http_status"),
            "latency_ms": rdap["latency_ms"],
        }
    )

    # 2. Raw WHOIS over TCP/43 (IANA -> registry -> registrar)
    started = time.time()
    raw = _raw_whois_lookup(lookup_domain)
    raw["latency_ms"] = int((time.time() - started) * 1000)
    sources.append(
        {
            "name": "tcp-whois:43",
            "status": raw["status"],
            "detail": raw.get("error"),
            "servers": raw.get("servers"),
            "latency_ms": raw["latency_ms"],
        }
    )
    raw_data = (
        _whois_fields_to_data(raw.get("fields") or {})
        if raw.get("status") in ("ok", "partial", "rate_limited")
        else {}
    )

    # 3. Optional whois library
    started = time.time()
    pywhois = _python_whois_lookup(lookup_domain)
    pywhois["latency_ms"] = int((time.time() - started) * 1000)
    sources.append(
        {
            "name": pywhois.get("module") or "python-whois",
            "status": pywhois["status"],
            "detail": pywhois.get("error"),
            "latency_ms": pywhois["latency_ms"],
        }
    )

    # ---- merge with provenance (RDAP > raw WHOIS > library) ----
    registrar: Dict[str, Any] = {}
    for candidate, source_name in (
        (rdap.get("registrar") or {}, "rdap"),
        (raw_data.get("registrar") or {}, "raw-whois"),
        (pywhois.get("registrar") or {}, "python-whois"),
    ):
        for key, value in candidate.items():
            if value in (None, "", [], {}):
                continue
            if not registrar.get(key):
                registrar[key] = value
                field_sources[f"registrar.{key}"] = source_name
    if registrar:
        field_sources["registrar"] = field_sources.get("registrar.name", "unknown")
    results["registrar_info"] = registrar

    registrant: Dict[str, Any] = {}
    for candidate, source_name in (
        (rdap.get("registrant") or {}, "rdap"),
        (raw_data.get("registrant") or {}, "raw-whois"),
        (pywhois.get("registrant") or {}, "python-whois"),
    ):
        for key, value in candidate.items():
            if value in (None, "", [], {}):
                continue
            if not registrant.get(key):
                registrant[key] = value
                field_sources[f"registrant.{key}"] = source_name
    results["registrant_info"] = registrant

    registrant_status = rdap.get("registrant_status") or "unavailable"
    identity_fields = ("name", "organization", "email")
    has_identity = any(registrant.get(field) for field in identity_fields)
    if (
        raw_data.get("registrant_redacted")
        or pywhois.get("registrant_redacted")
        or rdap.get("registrant_status") == "redacted"
    ):
        registrant_status = "redacted"
    elif has_identity:
        registrant_status = "present"
    elif registrant:
        # Non-identifying fields (country/state) published, identity withheld.
        registrant_status = "partial"
    elif rdap.get("registrant_status") == "not_disclosed":
        registrant_status = "not_disclosed"
    else:
        registrant_status = "unavailable"
    results["registrant_status"] = registrant_status

    nameservers: List[str] = []
    for candidate in (
        rdap.get("nameservers") or [],
        raw_data.get("nameservers") or [],
        pywhois.get("nameservers") or [],
    ):
        for ns in candidate:
            clean = _clean_ns(ns)
            if clean and clean not in nameservers:
                nameservers.append(clean)
                field_sources.setdefault("nameservers", "rdap" if candidate is rdap.get("nameservers") else "whois")
    results["nameservers"] = sorted(nameservers)

    dates: Dict[str, str] = {}
    for key in ("created", "expires", "updated"):
        for candidate, source_name in (
            (rdap.get("dates") or {}, "rdap"),
            (raw_data.get("dates") or {}, "raw-whois"),
            (pywhois.get("dates") or {}, "python-whois"),
        ):
            value = candidate.get(key)
            if value and not dates.get(key):
                dates[key] = value
                field_sources[f"dates.{key}"] = source_name
    results["dates"] = dates

    if rdap.get("domain_status"):
        results["domain_status"] = rdap["domain_status"]
        field_sources["domain_status"] = "rdap"
    elif raw_data.get("domain_status"):
        results["domain_status"] = raw_data["domain_status"]
        field_sources["domain_status"] = "raw-whois"
    elif pywhois.get("domain_status"):
        results["domain_status"] = pywhois["domain_status"]
        field_sources["domain_status"] = "python-whois"

    for candidate, source_name in (
        (rdap.get("dnssec"), "rdap"),
        (raw_data.get("dnssec"), "raw-whois"),
        (pywhois.get("dnssec"), "python-whois"),
    ):
        if candidate is not None:
            results["dnssec"] = candidate
            field_sources["dnssec"] = source_name
            break

    results["whois_servers"] = raw.get("servers") or {}
    results["raw_whois"] = "\n\n".join(raw.get("texts") or []) or pywhois.get("raw")

    # 4. Registration history / age
    results["historical_data"] = _get_registration_history(lookup_domain, dates, nameservers)
    if results["historical_data"].get("current_host_pairs_error"):
        warnings.append(
            "hostsearch host->IP pairs unavailable: "
            f"{results['historical_data']['current_host_pairs_error']}"
        )

    # 5. Registrar reputation screen
    if registrar.get("name"):
        results["reputation"] = _check_registrar_reputation(str(registrar["name"]))
    else:
        results["reputation"] = _check_registrar_reputation("")

    # 6. DNS records
    records, dns_meta = _get_dns_records(domain)
    results["dns_records"] = records
    results["dns_status"] = dns_meta
    if dns_meta.get("resolver"):
        field_sources["dns_records"] = dns_meta["resolver"]

    # 7. Intelligence
    results["intelligence"] = _analyze_whois_intel(results)

    # ---- warnings, status, confidence ----
    for source in sources:
        if source["status"] in ("unavailable", "error", "not_found", "rate_limited"):
            detail = source.get("detail") or "no detail"
            warnings.append(f"{source['name']}: {source['status']} ({detail})")

    core_sources = [s for s in sources if s["status"] == "ok"]
    has_identity = bool(registrar.get("name"))
    has_dates = bool(dates.get("created"))
    has_ns = bool(results["nameservers"])

    if not core_sources or not (has_identity or has_dates or has_ns):
        results["status"] = "unavailable"
        results["confidence"] = "low"
        if not core_sources:
            warnings.append(
                "No WHOIS/RDAP source returned data; registry information is unknown for this target."
            )
    else:
        authoritative = any(s["name"] == "rdap.org" and s["status"] == "ok" for s in sources)
        if has_identity and has_dates and has_ns:
            results["status"] = "success"
        else:
            results["status"] = "partial"
            missing = [
                label
                for label, present in (
                    ("registrar", has_identity),
                    ("creation date", has_dates),
                    ("nameservers", has_ns),
                )
                if not present
            ]
            warnings.append(f"Registry data incomplete; missing: {', '.join(missing)}")
        if authoritative and has_dates and has_identity:
            results["confidence"] = "high"
        elif authoritative or len(core_sources) >= 1:
            results["confidence"] = "medium"
        else:
            results["confidence"] = "low"

    if registrant_status == "redacted":
        warnings.append(
            "Registrant information is explicitly redacted in the registry record; "
            "this is policy redaction, not a retrieval failure."
        )
    elif registrant_status == "not_disclosed":
        warnings.append(
            "Registrant information is not disclosed in the registry record; "
            "this is policy redaction (ICANN/gTLD), not a retrieval failure."
        )
    elif registrant_status == "partial":
        warnings.append(
            "Registrant identity is withheld in the registry record (only non-identifying "
            "fields are published); this is policy redaction, not a retrieval failure."
        )
    elif registrant_status == "unavailable":
        warnings.append("Registrant information could not be retrieved from any source.")

    if results["dns_status"].get("errors") and "resolver" in results["dns_status"]["errors"]:
        warnings.append(
            f"DNS resolver fallback used: {results['dns_status']['errors']['resolver']}"
        )

    print(
        f"[+] Extended WHOIS analysis complete: status={results['status']}, "
        f"confidence={results['confidence']}, registrar={registrar.get('name') or 'unknown'}, "
        f"registrant={registrant_status}"
    )
    return results
