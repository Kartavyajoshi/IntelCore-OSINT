"""Missing keyless OSINT probes for IntelCore-OSINT.

The framework already ships modules for DNS, WHOIS/RDAP, CT logs, TLS
certificate inventory, HTTP headers, technology detection, BGP/ASN, port
scanning, subdomain takeover, cloud buckets, GitHub, JavaScript endpoints, the
Wayback Machine, dorking and email/phone/username enumeration.  The probes in
this module are the cheap, public-source checks that were still missing.

Every probe in :data:`PROBES` follows the same contract::

    func(target: str, ctx: dict) -> dict
    {
        "status": "ok" | "empty" | "error" | "unavailable",
        "confidence": "high" | "medium" | "low",
        "warnings": [str, ...],
        "data": {...},
        "findings_seed": [...]   # optional, only for solid observations
    }

Design rules
------------
* Absence is never a vulnerability.  A missing record or a 404 becomes at most
  an ``INFO`` note and usually just an entry under ``data``.
* A finding is only emitted when the observation itself is the evidence (the
  file says ``Expires`` in the past, the server reflects the origin *and*
  allows credentials, the ``.map`` URL returns a JSON source map, ...).
* TLS verification is always enabled.  A probe that cannot verify reports
  ``error`` instead of quietly inspecting an unverified certificate.
* No probe raises: every failure path returns ``status="error"`` with a reason
  in ``warnings``.

``ctx`` may carry ``{"url": ..., "domain": ..., "timeout": ..., "port": ...}``
and an optional ``"session"`` (a ``requests.Session``) for callers that want to
reuse an existing connection pool.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

try:
    import requests
    from requests.adapters import HTTPAdapter
except Exception:  # pragma: no cover - requests is a declared dependency
    requests = None  # type: ignore[assignment]
    HTTPAdapter = None  # type: ignore[assignment]

try:
    from bs4 import BeautifulSoup
except Exception:  # pragma: no cover - beautifulsoup4 is a declared dependency
    BeautifulSoup = None  # type: ignore[assignment]

try:
    # The shared resolver returns None when no resolver is reachable and [] for
    # a definitive "no such record", which this module relies on to avoid
    # reporting an outage as an absent control.
    import dns_client
except Exception:  # pragma: no cover - guarded so the module always imports
    dns_client = None  # type: ignore[assignment]


USER_AGENT = "IntelCore-OSINT/2.0"
DEFAULT_TIMEOUT = 8.0
MAX_TEXT = 200_000
MAX_FAVICON = 128 * 1024
MAX_SCRIPTS = 8
MAX_SITEMAPS = 3

STATUS_VALUES = ("ok", "empty", "error", "unavailable")
CONFIDENCE_VALUES = ("high", "medium", "low")
CATEGORY_VALUES = ("web", "dns", "mail", "tls", "intel", "identity")
KIND_VALUES = ("domain", "url", "ip", "email", "username")

# Paths whose presence in robots.txt advertises non-public areas.  A robots.txt
# entry is not a vulnerability by itself; it is a disclosure of what the site
# owner believes is worth hiding.
SENSITIVE_ROBOTS_PATHS = (
    "/admin",
    "/backup",
    "/private",
    "/internal",
    "/.git",
    "/config",
    "/db",
    "/logs",
)

SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")

CORS_TEST_ORIGINS = ("https://evil.example", "null")

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Shared plumbing
# ---------------------------------------------------------------------------

def _new_session() -> Optional[Any]:
    if requests is None:
        return None
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    if HTTPAdapter is not None:
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32, max_retries=0)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
    return session


_SESSION = _new_session()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _result(
    status: str,
    confidence: str,
    data: Optional[Dict[str, Any]] = None,
    warnings: Optional[Iterable[str]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build the uniform probe envelope."""
    if status not in STATUS_VALUES:  # defensive: callers trust this set
        status = "error"
    if confidence not in CONFIDENCE_VALUES:
        confidence = "low"
    envelope: Dict[str, Any] = {
        "status": status,
        "confidence": confidence,
        "warnings": [str(w) for w in (warnings or []) if w],
        "data": dict(data or {}),
    }
    if findings:
        envelope["findings_seed"] = findings
    return envelope


def _finding(
    severity: str,
    confidence: str,
    title: str,
    detail: str,
    evidence: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    return {
        "severity": severity,
        "confidence": confidence,
        "title": title,
        "detail": detail,
        "evidence": [str(item) for item in (evidence or []) if item],
    }


def _timeout(ctx: Optional[Dict[str, Any]] = None) -> float:
    ctx = ctx or {}
    raw = ctx.get("timeout", DEFAULT_TIMEOUT)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if value <= 0 or value > 120:
        return DEFAULT_TIMEOUT
    return value


def _session(ctx: Optional[Dict[str, Any]] = None) -> Optional[Any]:
    ctx = ctx or {}
    supplied = ctx.get("session")
    if supplied is not None:
        return supplied
    return _SESSION


def _headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = {"User-Agent": USER_AGENT}
    if extra:
        headers.update({str(k): str(v) for k, v in extra.items()})
    return headers


def _request(
    url: str,
    ctx: Optional[Dict[str, Any]] = None,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    allow_redirects: bool = True,
    stream: bool = False,
) -> Tuple[Optional[Any], str]:
    """Issue one request, returning ``(response, error_reason)``.

    TLS verification is always enabled.  Redirects are opt-in per call because
    a redirected OPTIONS/TRACE response describes a different endpoint.
    """
    if requests is None:
        return None, "requests is not installed"
    session = _session(ctx)
    if session is None:
        return None, "no HTTP session available"
    timeout = _timeout(ctx)
    try:
        response = session.request(
            method.upper(),
            url,
            timeout=timeout,
            headers=_headers(headers),
            allow_redirects=allow_redirects,
            verify=True,
            stream=stream,
        )
        return response, ""
    except requests.exceptions.Timeout:
        return None, "timeout after %ss" % timeout
    except requests.exceptions.SSLError as exc:
        return None, "TLS verification error: %s" % exc
    except requests.exceptions.RequestException as exc:
        return None, "request failed: %s: %s" % (type(exc).__name__, exc)
    except Exception as exc:  # noqa: BLE001 - a bad URL must not kill a scan
        return None, "unexpected request error: %s: %s" % (type(exc).__name__, exc)


def _status_code(response: Any) -> int:
    try:
        return int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _header_map(headers: Any) -> Dict[str, str]:
    """Lower-cased header map: HTTP/2 and HTTP/3 deliver lower-case names."""
    mapped: Dict[str, str] = {}
    try:
        items = headers.items()
    except (AttributeError, TypeError):
        return mapped
    try:
        for key, value in items:
            mapped[str(key).strip().lower()] = str(value).strip()
    except (TypeError, ValueError):
        return mapped
    return mapped


def _text(response: Any, limit: int = MAX_TEXT) -> str:
    try:
        value = response.text
    except Exception:  # noqa: BLE001 - a broken body is not fatal
        return ""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value[:limit]


def _body_bytes(response: Any, limit: int = MAX_TEXT) -> bytes:
    """Return at most ``limit`` bytes of the body, transparently gunzipping."""
    try:
        content = response.content
    except Exception:  # noqa: BLE001
        content = b""
    if not isinstance(content, (bytes, bytearray)):
        content = b""
    payload = bytes(content[:limit])
    if payload[:2] == b"\x1f\x8b":
        try:
            payload = gzip.decompress(payload)[:limit]
        except (OSError, EOFError, ValueError):
            pass
    return payload


def _read_stream_capped(response: Any, limit: int) -> bytes:
    """Read at most ``limit`` bytes from a streaming response.

    Falls back to ``response.content`` when the object does not implement
    ``iter_content`` (for example, a lightweight test double).
    """
    chunks: List[bytes] = []
    total = 0
    try:
        iterator = response.iter_content(chunk_size=8192)
    except (AttributeError, TypeError):
        iterator = None
    if iterator is not None:
        try:
            for chunk in iterator:
                if not chunk:
                    continue
                if not isinstance(chunk, (bytes, bytearray)):
                    raise TypeError("non-bytes chunk")
                take = bytes(chunk[: max(0, limit - total)])
                if take:
                    chunks.append(take)
                    total += len(take)
                if total >= limit:
                    break
            return b"".join(chunks)[:limit]
        except Exception:  # noqa: BLE001 - re-read from .content instead
            chunks = []
            total = 0
    try:
        content = response.content
    except Exception:  # noqa: BLE001
        content = b""
    if not isinstance(content, (bytes, bytearray)):
        content = b""
    return bytes(content[:limit])


def _close_quietly(response: Any) -> None:
    try:
        response.close()
    except Exception:  # noqa: BLE001 - close() is best effort
        pass


def _dedupe(values: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _json_loads(payload: bytes) -> Any:
    if not payload:
        return None
    try:
        return json.loads(payload)
    except (ValueError, UnicodeDecodeError):
        try:
            return json.loads(payload.decode("utf-8", "replace"))
        except (ValueError, AttributeError):
            return None


# ---------------------------------------------------------------------------
# Target normalisation
# ---------------------------------------------------------------------------

def _split_target(target: Any, ctx: Optional[Dict[str, Any]] = None) -> Tuple[str, str, str, str]:
    ctx = ctx or {}
    raw = ctx.get("url") or target or ""
    if not isinstance(raw, str):
        raw = str(raw)
    raw = raw.strip()
    if not raw:
        return "", "", "", ""
    if not _SCHEME_RE.match(raw):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "", "", "", ""
    scheme = (parts.scheme or "https").lower()
    if scheme not in ("http", "https"):
        scheme = "https"
    netloc = parts.netloc
    if not netloc:
        return "", "", "", ""
    return scheme, netloc, parts.path or "/", parts.query


def _netloc(url: str) -> str:
    try:
        return urlsplit(url).netloc.lower()
    except ValueError:
        return ""


def _origin(target: Any, ctx: Optional[Dict[str, Any]] = None) -> str:
    scheme, netloc, _path, _query = _split_target(target, ctx)
    if not netloc:
        return ""
    return "%s://%s" % (scheme, netloc)


def _target_url(target: Any, ctx: Optional[Dict[str, Any]] = None) -> str:
    scheme, netloc, path, query = _split_target(target, ctx)
    if not netloc:
        return ""
    return urlunsplit((scheme, netloc, path or "/", query, ""))


def _hostname(target: Any, ctx: Optional[Dict[str, Any]] = None) -> str:
    _scheme, netloc, _path, _query = _split_target(target, ctx)
    if not netloc:
        return ""
    host = netloc.rsplit("@", 1)[-1]
    if host.startswith("["):
        end = host.find("]")
        host = host[1:end] if end > 0 else host.lstrip("[")
    else:
        host = host.split(":")[0]
    return host.strip().rstrip(".").lower()


def _domain(target: Any, ctx: Optional[Dict[str, Any]] = None) -> str:
    """Prefer an explicit ``ctx["domain"]``, else the host part of the target."""
    ctx = ctx or {}
    candidate = ctx.get("domain")
    if isinstance(candidate, str) and candidate.strip():
        value = candidate.strip().lower()
        value = value.replace("https://", "").replace("http://", "")
        value = value.split("/")[0]
        if value.startswith("["):
            end = value.find("]")
            return value[1:end] if end > 0 else value
        return value.split(":")[0].rstrip(".")
    return _hostname(target, ctx)


def _port(ctx: Optional[Dict[str, Any]] = None, default: int = 443) -> int:
    ctx = ctx or {}
    try:
        value = int(ctx.get("port", default))
    except (TypeError, ValueError):
        return default
    if 1 <= value <= 65535:
        return value
    return default


# ---------------------------------------------------------------------------
# 1. RFC 9116 security.txt
# ---------------------------------------------------------------------------

def _parse_security_txt(text: str) -> Dict[str, List[str]]:
    """Parse RFC 9116 key/value lines; comments and blank lines are ignored."""
    fields: Dict[str, List[str]] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        fields.setdefault(key, []).append(value)
    return fields


def _parse_timestamp(value: str) -> Optional[datetime]:
    """Parse an RFC 3339 / ISO 8601 timestamp into an aware UTC datetime."""
    if not value:
        return None
    text = str(value).strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed: Optional[datetime] = None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(str(value).strip(), fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def probe_security_txt(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Fetch and validate ``/.well-known/security.txt`` (RFC 9116)."""
    ctx = ctx or {}
    warnings: List[str] = []
    origin = _origin(target, ctx)
    data: Dict[str, Any] = {"target": origin or str(target), "found": False, "checked": []}
    if not origin:
        return _result("error", "low", data, ["no usable host in target"])

    checked: List[Dict[str, Any]] = []
    fields: Dict[str, List[str]] = {}
    found_url = ""
    errors = 0
    for path in SECURITY_TXT_PATHS:
        url = origin + path
        response, error = _request(url, ctx, allow_redirects=True)
        if response is None:
            errors += 1
            warnings.append("%s: %s" % (url, error or "request failed"))
            checked.append({"url": url, "status_code": None, "error": error})
            continue
        code = _status_code(response)
        checked.append({"url": url, "status_code": code})
        if code != 200:
            continue
        parsed = _parse_security_txt(_text(response))
        if parsed:
            fields = parsed
            found_url = url
            break
        warnings.append("%s returned 200 but no RFC 9116 fields could be parsed" % url)

    data["checked"] = checked
    if not fields:
        if errors == len(SECURITY_TXT_PATHS):
            return _result("error", "low", data, warnings)
        status_codes = [entry.get("status_code") for entry in checked]
        both_missing = all(code in (404, 410, 403, 401) for code in status_codes if code)
        confidence = "high" if both_missing else "medium"
        data["found"] = False
        return _result("empty", confidence, data, warnings)

    expires_raw = (fields.get("expires") or [""])[0]
    expires_dt = _parse_timestamp(expires_raw) if expires_raw else None
    now = _now()
    expired: Optional[bool] = None
    days_remaining: Optional[float] = None
    if expires_dt is not None:
        expired = expires_dt <= now
        days_remaining = round((expires_dt - now).total_seconds() / 86400.0, 1)
    elif expires_raw:
        warnings.append("could not parse Expires value: %s" % expires_raw)

    findings: List[Dict[str, Any]] = []
    if expired is True:
        findings.append(
            _finding(
                "MEDIUM",
                "high",
                "Expired security.txt",
                "The published security.txt declares Expires=%s, which is in the "
                "past. Researchers are told the contact details may be stale, so "
                "vulnerability reports can be lost." % expires_raw,
                [found_url, "Expires: %s" % expires_raw],
            )
        )
    elif not expires_raw:
        findings.append(
            _finding(
                "INFO",
                "low",
                "security.txt has no Expires field",
                "RFC 9116 requires an Expires field. Without it a published "
                "security.txt never goes stale and its Contact value is not "
                "verifiable.",
                [found_url, "Expires: <absent>"],
            )
        )

    data.update(
        {
            "found": True,
            "url": found_url,
            "fields": fields,
            "contact": fields.get("contact", []),
            "expires": expires_raw,
            "expires_utc": expires_dt.isoformat() if expires_dt else "",
            "expired": expired,
            "days_remaining": days_remaining,
            "has_expires": bool(expires_raw),
            "encryption": fields.get("encryption", []),
            "preferred_languages": fields.get("preferred-languages", []),
            "canonical": fields.get("canonical", []),
            "policy": fields.get("policy", []),
        }
    )
    return _result("ok", "high", data, warnings, findings)


# ---------------------------------------------------------------------------
# 2. robots.txt + sitemap
# ---------------------------------------------------------------------------

def _parse_robots(text: str) -> Dict[str, List[str]]:
    parsed: Dict[str, List[str]] = {
        "user_agents": [],
        "disallow": [],
        "allow": [],
        "sitemaps": [],
        "crawl_delay": [],
        "other": [],
    }
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        value = value.strip()
        if key == "user-agent":
            parsed["user_agents"].append(value)
        elif key == "disallow":
            parsed["disallow"].append(value)
        elif key == "allow":
            parsed["allow"].append(value)
        elif key == "sitemap":
            parsed["sitemaps"].append(value)
        elif key == "crawl-delay":
            parsed["crawl_delay"].append(value)
        elif value:
            parsed["other"].append("%s: %s" % (key, value))
    for key in parsed:
        parsed[key] = _dedupe(parsed[key])
    return parsed


def _sensitive_disallows(disallowed: Iterable[str]) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for path in disallowed:
        lowered = path.strip().lower()
        if not lowered or lowered in ("/", "*"):
            continue
        for token in SENSITIVE_ROBOTS_PATHS:
            if token in lowered:
                hits.append({"path": path, "matched": token})
                break
    return hits


def _sitemap_summary(url: str, ctx: Optional[Dict[str, Any]], default_probe: bool) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "url": url,
        "default_probe": default_probe,
        "status_code": None,
        "loc_count": 0,
        "sample": [],
    }
    response, error = _request(url, ctx, allow_redirects=True)
    if response is None:
        entry["error"] = error or "request failed"
        return entry
    entry["status_code"] = _status_code(response)
    if entry["status_code"] != 200:
        return entry
    body = _body_bytes(response, MAX_TEXT)
    text = body.decode("utf-8", "replace")
    locations = _dedupe(_LOC_RE.findall(text))
    entry["loc_count"] = len(locations)
    entry["sample"] = locations[:5]
    return entry


def probe_robots_sitemap(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Parse robots.txt and summarise each declared sitemap."""
    ctx = ctx or {}
    warnings: List[str] = []
    origin = _origin(target, ctx)
    data: Dict[str, Any] = {"target": origin or str(target), "robots_found": False, "sitemaps": []}
    if not origin:
        return _result("error", "low", data, ["no usable host in target"])

    robots_url = origin + "/robots.txt"
    response, error = _request(robots_url, ctx, allow_redirects=True)
    if response is None:
        return _result("error", "low", data, ["%s: %s" % (robots_url, error or "request failed")])

    robots_code = _status_code(response)
    data["robots_url"] = robots_url
    data["robots_status_code"] = robots_code
    parsed = {"user_agents": [], "disallow": [], "allow": [], "sitemaps": [], "crawl_delay": [], "other": []}
    if robots_code == 200:
        parsed = _parse_robots(_text(response))
        data["robots_found"] = True
    elif robots_code in (404, 410):
        data["robots_note"] = "no robots.txt published (HTTP %s)" % robots_code
    else:
        warnings.append("robots.txt returned HTTP %s" % robots_code)

    sensitive = _sensitive_disallows(parsed["disallow"])
    data.update(
        {
            "user_agents": parsed["user_agents"],
            "disallow": parsed["disallow"],
            "allow": parsed["allow"],
            "crawl_delay": parsed["crawl_delay"],
            "other_rules": parsed["other"],
            "sensitive_paths": sensitive,
            "sitemap_declarations": parsed["sitemaps"],
        }
    )

    findings: List[Dict[str, Any]] = []
    if sensitive:
        findings.append(
            _finding(
                "LOW",
                "high",
                "robots.txt advertises sensitive paths",
                "robots.txt is public by design, so every Disallow entry is a "
                "hint about paths the operator would rather not have crawled. "
                "The listed paths should be tested for direct exposure.",
                ["%s: Disallow: %s" % (robots_url, hit["path"]) for hit in sensitive[:8]],
            )
        )

    declared = [value for value in parsed["sitemaps"] if value]
    default_probe = False
    if not declared:
        declared = [origin + "/sitemap.xml"]
        default_probe = True
    for sitemap_url in declared[:MAX_SITEMAPS]:
        absolute = urljoin(origin + "/", sitemap_url)
        data["sitemaps"].append(_sitemap_summary(absolute, ctx, default_probe))

    if len(declared) > MAX_SITEMAPS:
        warnings.append(
            "robots.txt declares %d sitemaps; only the first %d were fetched"
            % (len(declared), MAX_SITEMAPS)
        )

    sitemap_ok = any(entry.get("status_code") == 200 for entry in data["sitemaps"])
    if data["robots_found"] or sitemap_ok:
        return _result("ok", "high", data, warnings, findings)
    if robots_code in (404, 410) and not sitemap_ok:
        return _result("empty", "medium", data, warnings)
    return _result("empty", "low", data, warnings)


# ---------------------------------------------------------------------------
# 3. HTTP methods (OPTIONS / TRACE)
# ---------------------------------------------------------------------------

def _split_methods(value: str) -> List[str]:
    methods = [part.strip().upper() for part in (value or "").split(",")]
    return _dedupe([method for method in methods if method])


def probe_http_methods(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Send OPTIONS and TRACE and interpret the advertised method set."""
    ctx = ctx or {}
    warnings: List[str] = []
    url = _target_url(target, ctx)
    data: Dict[str, Any] = {"target": url or str(target), "trace": {}, "options": {}}
    if not url:
        return _result("error", "low", data, ["no usable host in target"])

    options_response, options_error = _request(
        url, ctx, method="OPTIONS", allow_redirects=False
    )
    trace_response, trace_error = _request(url, ctx, method="TRACE", allow_redirects=False)

    if options_response is None and trace_response is None:
        reasons = [reason for reason in (options_error, trace_error) if reason]
        return _result("error", "low", data, reasons or ["OPTIONS and TRACE both failed"])

    allow_header = ""
    allow_methods: List[str] = []
    options_entry: Dict[str, Any] = {}
    if options_response is not None:
        headers = _header_map(options_response.headers)
        allow_header = headers.get("allow", "")
        allow_methods = _split_methods(allow_header)
        options_entry = {
            "url": url,
            "status_code": _status_code(options_response),
            "allow": allow_header,
            "access_control_allow_methods": headers.get("access-control-allow-methods", ""),
            "server": headers.get("server", ""),
        }
        if not allow_header:
            warnings.append("OPTIONS response carried no Allow header")
    else:
        options_entry = {"url": url, "error": options_error}
        warnings.append("OPTIONS failed: %s" % options_error)
    data["options"] = options_entry
    data["allow"] = allow_header
    data["allowed_methods"] = allow_methods

    trace_entry: Dict[str, Any] = {}
    trace_enabled = False
    if trace_response is not None:
        code = _status_code(trace_response)
        body = _text(trace_response, 4096)
        upper_body = body.upper()
        echoed = "TRACE" in upper_body and ("HTTP/" in upper_body or "HOST:" in upper_body)
        advertised = "TRACE" in allow_methods
        trace_enabled = code == 200 and (echoed or advertised)
        trace_entry = {
            "url": url,
            "status_code": code,
            "echoed_request": echoed,
            "advertised_in_allow": advertised,
            "enabled": trace_enabled,
            "body_preview": body[:300],
        }
    else:
        trace_entry = {"url": url, "error": trace_error}
        warnings.append("TRACE failed: %s" % trace_error)
    data["trace"] = trace_entry
    data["trace_enabled"] = trace_enabled

    put_delete = [method for method in ("PUT", "DELETE") if method in allow_methods]
    data["put_or_delete_advertised"] = put_delete

    findings: List[Dict[str, Any]] = []
    if trace_enabled:
        findings.append(
            _finding(
                "MEDIUM",
                "high",
                "HTTP TRACE is enabled (Cross-Site Tracing)",
                "The server answers TRACE with 200 and echoes the request. "
                "Combined with a legacy browser or an XSS foothold this enables "
                "Cross-Site Tracing (XST) to read cookies that are otherwise "
                "protected from script access.",
                [
                    "TRACE %s -> HTTP %s" % (url, trace_entry.get("status_code")),
                    "Allow: %s" % (allow_header or "<absent>"),
                ],
            )
        )
    if put_delete:
        findings.append(
            _finding(
                "LOW",
                "medium",
                "Write methods advertised by the web server",
                "The Allow header advertises %s. If the endpoint is not meant to "
                "accept writes, the method should be rejected, not advertised."
                % ", ".join(put_delete),
                ["Allow: %s" % allow_header],
            )
        )

    return _result("ok", "high", data, warnings, findings)


# ---------------------------------------------------------------------------
# 4. CORS policy
# ---------------------------------------------------------------------------

def probe_cors_policy(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Test whether arbitrary origins can read the response cross-origin."""
    ctx = ctx or {}
    warnings: List[str] = []
    url = _target_url(target, ctx)
    data: Dict[str, Any] = {"target": url or str(target), "tests": []}
    if not url:
        return _result("error", "low", data, ["no usable host in target"])

    results: List[Dict[str, Any]] = []
    errors = 0
    for origin in CORS_TEST_ORIGINS:
        response, error = _request(
            url,
            ctx,
            headers={"Origin": origin, "Accept": "*/*"},
            allow_redirects=True,
        )
        entry: Dict[str, Any] = {"origin": origin}
        if response is None:
            errors += 1
            entry["error"] = error or "request failed"
            results.append(entry)
            continue
        headers = _header_map(response.headers)
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "")
        reflected = bool(acao) and acao.strip().lower() == origin.lower()
        entry.update(
            {
                "status_code": _status_code(response),
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "reflected": reflected,
                "wildcard": acao.strip() == "*",
                "credentials": acac.strip().lower() == "true",
                "vary": headers.get("vary", ""),
            }
        )
        results.append(entry)
    data["tests"] = results

    if errors == len(CORS_TEST_ORIGINS):
        reasons = [entry.get("error", "") for entry in results if entry.get("error")]
        return _result("error", "low", data, reasons or ["CORS probes failed"])

    credentialed = [entry for entry in results if entry.get("reflected") and entry.get("credentials")]
    reflected_only = [
        entry
        for entry in results
        if entry.get("reflected") and not entry.get("credentials")
    ]
    wildcards = [entry for entry in results if entry.get("wildcard")]
    credentialed_wildcards = [entry for entry in wildcards if entry.get("credentials")]

    data["reflected_with_credentials"] = [entry["origin"] for entry in credentialed]
    data["reflected_without_credentials"] = [entry["origin"] for entry in reflected_only]
    data["wildcard"] = bool(wildcards)
    data["wildcard_with_credentials"] = bool(credentialed_wildcards)

    findings: List[Dict[str, Any]] = []
    if credentialed:
        origins = ", ".join(entry["origin"] for entry in credentialed)
        findings.append(
            _finding(
                "HIGH",
                "high",
                "CORS reflects arbitrary origins with credentials",
                "The response echoed the attacker-controlled Origin (%s) in "
                "Access-Control-Allow-Origin while also sending "
                "Access-Control-Allow-Credentials: true. Any site can therefore "
                "read authenticated responses for this URL." % origins,
                [
                    "Origin: %s" % credentialed[0]["origin"],
                    "Access-Control-Allow-Origin: %s" % credentialed[0]["access_control_allow_origin"],
                    "Access-Control-Allow-Credentials: %s" % credentialed[0]["access_control_allow_credentials"],
                ],
            )
        )
    elif reflected_only:
        origins = ", ".join(entry["origin"] for entry in reflected_only)
        findings.append(
            _finding(
                "LOW",
                "medium",
                "CORS reflects arbitrary origins without credentials",
                "Access-Control-Allow-Origin echoes the supplied Origin (%s) but "
                "credentials are not allowed, so an attacker can read anonymous "
                "responses only. This is still an unnecessarily permissive policy."
                % origins,
                [
                    "Origin: %s" % reflected_only[0]["origin"],
                    "Access-Control-Allow-Origin: %s" % reflected_only[0]["access_control_allow_origin"],
                ],
            )
        )
    if credentialed_wildcards:
        warnings.append(
            "Access-Control-Allow-Origin: * was combined with credentials; browsers "
            "reject this combination, so it was not reported as a finding"
        )

    return _result("ok", "high", data, warnings, findings)


# ---------------------------------------------------------------------------
# 5. favicon fingerprint
# ---------------------------------------------------------------------------

def favicon_hash(payload: bytes) -> str:
    """SHA-256 of the favicon bytes, for pivoting against favicon hash indexes."""
    return hashlib.sha256(payload or b"").hexdigest()


def probe_favicon_fingerprint(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Hash ``/favicon.ico`` for asset pivoting. Data only, no findings."""
    ctx = ctx or {}
    warnings: List[str] = []
    origin = _origin(target, ctx)
    data: Dict[str, Any] = {"target": origin or str(target), "found": False}
    if not origin:
        return _result("error", "low", data, ["no usable host in target"])

    url = origin + "/favicon.ico"
    response, error = _request(url, ctx, allow_redirects=True, stream=True)
    if response is None:
        return _result("error", "low", data, ["%s: %s" % (url, error or "request failed")])

    try:
        payload = _read_stream_capped(response, MAX_FAVICON)
    finally:
        _close_quietly(response)

    code = _status_code(response)
    headers = _header_map(response.headers)
    data.update(
        {
            "url": url,
            "status_code": code,
            "content_type": headers.get("content-type", ""),
            "bytes_fetched": len(payload),
            "truncated": len(payload) >= MAX_FAVICON,
        }
    )
    if code != 200 or not payload:
        data["note"] = "no favicon body returned (HTTP %s)" % code
        return _result("empty", "medium", data, warnings)

    digest = favicon_hash(payload)
    data.update(
        {
            "found": True,
            "sha256": digest,
            "sha256_short": digest[:16],
            "byte_length": len(payload),
            "is_ico": payload[:4] == b"\x00\x00\x01\x00",
            # The classic Shodan pivots use an mmh3 hash; without that optional
            # dependency the SHA-256 digest is the stable key to pivot with.
            "pivot": "sha256:%s" % digest,
        }
    )
    return _result("ok", "high", data, warnings)


# ---------------------------------------------------------------------------
# 6. TLS SAN enumeration
# ---------------------------------------------------------------------------

def _cert_name_pairs(sequence: Any) -> Dict[str, List[str]]:
    pairs: Dict[str, List[str]] = {}
    for rdn in sequence or ():
        try:
            items = list(rdn)
        except TypeError:
            continue
        for item in items:
            try:
                key, value = item
            except (TypeError, ValueError):
                continue
            pairs.setdefault(str(key).strip().lower(), []).append(str(value))
    return pairs


def _cert_expiry(cert_time: Any) -> Tuple[Optional[float], Optional[datetime]]:
    """Return ``(days_remaining, expiry_datetime)`` for an X.509 notAfter value."""
    if not cert_time:
        return None, None
    text = str(cert_time).strip()
    expires: Optional[datetime] = None
    try:
        expires = parsedate_to_datetime(text)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        expires = None
    if expires is None:
        try:
            expires = datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            return None, None
    days = round((expires - _now()).total_seconds() / 86400.0, 1)
    return days, expires


def _summarize_cert(cert: Dict[str, Any]) -> Dict[str, Any]:
    cert = cert or {}
    subject = _cert_name_pairs(cert.get("subject"))
    issuer = _cert_name_pairs(cert.get("issuer"))
    dns_names: List[str] = []
    ip_addresses: List[str] = []
    uris: List[str] = []
    for entry in cert.get("subjectAltName") or ():
        try:
            kind, value = entry
        except (TypeError, ValueError):
            continue
        kind = str(kind).upper()
        if kind == "DNS":
            dns_names.append(str(value).lower())
        elif kind in ("IP ADDRESS", "IP"):
            ip_addresses.append(str(value))
        elif kind == "URI":
            uris.append(str(value))
    days, expires = _cert_expiry(cert.get("notAfter"))
    return {
        "subject_cn": (subject.get("commonname") or [""])[0],
        "subject_org": (subject.get("organizationname") or [""])[0],
        "subject": subject,
        "issuer_cn": (issuer.get("commonname") or [""])[0],
        "issuer_org": (issuer.get("organizationname") or [""])[0],
        "issuer": issuer,
        "sans": _dedupe(dns_names),
        "san_dns": _dedupe(dns_names),
        "san_ip": _dedupe(ip_addresses),
        "san_uri": _dedupe(uris),
        "not_before": str(cert.get("notBefore") or ""),
        "not_after": str(cert.get("notAfter") or ""),
        "not_after_utc": expires.isoformat() if expires else "",
        "days_remaining": days,
        "serial_number": str(cert.get("serialNumber") or ""),
        "cert_version": cert.get("version"),
    }


def _expiry_findings(
    days_remaining: Optional[float],
    not_after: str = "",
    host: str = "",
) -> List[Dict[str, Any]]:
    if days_remaining is None:
        return []
    subject = host or "the target"
    if days_remaining < 0:
        return [
            _finding(
                "MEDIUM",
                "high",
                "TLS certificate has expired",
                "The certificate for %s expired %s day(s) ago (notAfter: %s)."
                % (subject, abs(days_remaining), not_after or "unknown"),
                ["notAfter: %s" % (not_after or "unknown")],
            )
        ]
    if days_remaining < 3:
        return [
            _finding(
                "MEDIUM",
                "high",
                "TLS certificate expires within 3 days",
                "The certificate for %s expires in %s day(s) (notAfter: %s)."
                % (subject, days_remaining, not_after or "unknown"),
                ["notAfter: %s" % (not_after or "unknown")],
            )
        ]
    if days_remaining < 14:
        return [
            _finding(
                "LOW",
                "high",
                "TLS certificate expires within 14 days",
                "The certificate for %s expires in %s day(s) (notAfter: %s); "
                "renewal should already be scheduled."
                % (subject, days_remaining, not_after or "unknown"),
                ["notAfter: %s" % (not_after or "unknown")],
            )
        ]
    return []


def probe_tls_san_enum(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Read the peer certificate with verification enabled and list its SANs."""
    ctx = ctx or {}
    warnings: List[str] = []
    host = _domain(target, ctx)
    port = _port(ctx)
    data: Dict[str, Any] = {"target": host or str(target), "port": port}
    if not host:
        return _result("error", "low", data, ["no usable host in target"])
    if ssl is None:  # pragma: no cover - ssl is always present on CPython
        return _result("unavailable", "low", data, ["ssl module unavailable"])

    timeout = _timeout(ctx)
    try:
        context = ssl.create_default_context()
    except Exception as exc:  # noqa: BLE001
        return _result("error", "low", data, ["could not build TLS context: %s" % exc])

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                cert = tls_socket.getpeercert() or {}
                tls_version = tls_socket.version()
                cipher = tls_socket.cipher()
    except ssl.SSLCertVerificationError as exc:
        data["verification_failed"] = True
        data["verification_error"] = str(exc)
        return _result(
            "error",
            "medium",
            data,
            warnings + ["certificate verification failed (verification is intentionally enabled): %s" % exc],
        )
    except ssl.SSLError as exc:
        return _result("error", "low", data, ["TLS handshake failed: %s" % exc])
    except (socket.timeout, TimeoutError):
        return _result("error", "low", data, ["connection to %s:%s timed out" % (host, port)])
    except OSError as exc:
        return _result("error", "low", data, ["connection to %s:%s failed: %s" % (host, port, exc)])
    except Exception as exc:  # noqa: BLE001 - never let a probe raise
        return _result("error", "low", data, ["unexpected TLS error: %s: %s" % (type(exc).__name__, exc)])

    summary = _summarize_cert(cert)
    data.update(summary)
    data["tls_version"] = tls_version
    if cipher:
        try:
            data["cipher"] = cipher[0]
            data["cipher_protocol"] = cipher[1]
        except (TypeError, IndexError):
            data["cipher"] = str(cipher)
    if not summary["sans"] and not summary["san_ip"]:
        warnings.append("certificate has no subjectAltName entries")
    if summary["days_remaining"] is None:
        warnings.append("could not parse certificate notAfter: %s" % (summary["not_after"] or "<absent>"))

    findings = _expiry_findings(summary["days_remaining"], summary["not_after"], host)
    return _result("ok", "high", data, warnings, findings)


# ---------------------------------------------------------------------------
# 7. Extra mail records: BIMI, TLS-RPT, MTA-STS
# ---------------------------------------------------------------------------

def _dns_txt(name: str) -> Optional[List[str]]:
    """TXT lookup preserving the tri-state answer: list, [] or None.

    ``dns_client.txt_records`` collapses "resolver unreachable" into ``[]``, so
    the raw query is preferred; the typed helper is the fallback.
    """
    if dns_client is None:
        return None
    try:
        raw_query = getattr(dns_client, "raw_query", None)
        if callable(raw_query):
            raw = raw_query(name, "TXT")
            if raw is None:
                return None
            return [_clean_txt(record) for record in raw]
        records = dns_client.txt_records(name)
        if records is None:
            return None
        return [_clean_txt(record) for record in records]
    except Exception:  # noqa: BLE001 - DNS failure is an outage, not an answer
        return None


def _clean_txt(record: Any) -> str:
    text = str(record or "").strip()
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        text = text[1:-1]
    return text.replace('" "', "").strip()


def _parse_tag_list(records: Optional[Iterable[str]]) -> Tuple[Dict[str, List[str]], List[str]]:
    tags: Dict[str, List[str]] = {}
    raw: List[str] = []
    for record in records or []:
        text = str(record or "").strip()
        if not text:
            continue
        raw.append(text)
        for part in text.split(";"):
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            key = key.strip().lower()
            value = value.strip().strip('"')
            if key and value:
                tags.setdefault(key, []).append(value)
    return tags, raw


def _parse_mta_sts(text: str) -> Dict[str, Any]:
    policy: Dict[str, Any] = {"version": "", "mode": "", "max_age": "", "mx": [], "other": []}
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "version":
            policy["version"] = value
        elif key == "mode":
            policy["mode"] = value.lower()
        elif key == "max_age":
            policy["max_age"] = value
        elif key == "mx":
            if value:
                policy["mx"].append(value.lower())
        elif value:
            policy["other"].append("%s: %s" % (key, value))
    policy["mx"] = _dedupe(policy["mx"])
    return policy


def probe_mail_extra_records(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """BIMI, SMTP TLS-RPT and MTA-STS policy checks (SPF/DMARC/DKIM/CAA live elsewhere)."""
    ctx = ctx or {}
    warnings: List[str] = []
    domain = _domain(target, ctx)
    data: Dict[str, Any] = {"target": domain or str(target), "positive_notes": []}
    if not domain:
        return _result("error", "low", data, ["no usable domain in target"])
    if "." not in domain and not domain.startswith("localhost"):
        warnings.append("'%s' does not look like a fully qualified domain name" % domain)

    bimi_records = _dns_txt("default._bimi.%s" % domain)
    tlsrpt_records = _dns_txt("_smtp._tls.%s" % domain)
    mta_sts_dns = _dns_txt("_mta-sts.%s" % domain)

    bimi_tags, bimi_raw = _parse_tag_list(bimi_records)
    tlsrpt_tags, tlsrpt_raw = _parse_tag_list(tlsrpt_records)
    mta_dns_tags, mta_dns_raw = _parse_tag_list(mta_sts_dns)

    bimi_version = (bimi_tags.get("v") or [""])[0]
    tlsrpt_version = (tlsrpt_tags.get("v") or [""])[0]
    bimi_present = bool(bimi_raw) and bimi_version.upper().startswith("BIMI")
    tlsrpt_present = bool(tlsrpt_raw) and tlsrpt_version.upper().startswith("TLSRPT")
    mta_dns_present = bool(mta_dns_raw) and (mta_dns_tags.get("v") or [""])[0].upper().startswith("STSV")
    if bimi_raw and not bimi_present:
        warnings.append("default._bimi TXT found but no BIMI1 version tag")
    if tlsrpt_raw and not tlsrpt_present:
        warnings.append("_smtp._tls TXT found but no TLSRPTv1 version tag")

    policy_url = "https://mta-sts.%s/.well-known/mta-sts.txt" % domain
    policy_entry: Dict[str, Any] = {"url": policy_url, "present": False}
    policy_response, policy_error = _request(policy_url, ctx, allow_redirects=True)
    policy: Dict[str, Any] = {}
    if policy_response is None:
        policy_entry["error"] = policy_error or "request failed"
        warnings.append("%s: %s" % (policy_url, policy_error or "request failed"))
    else:
        code = _status_code(policy_response)
        policy_entry["status_code"] = code
        if code == 200:
            policy = _parse_mta_sts(_text(policy_response, 20000))
            policy_entry.update(policy)
            policy_entry["present"] = bool(policy.get("mode") or policy.get("mx"))
            if not policy.get("mode"):
                warnings.append("MTA-STS policy served but no mode field was parsed")
        elif code in (404, 410):
            policy_entry["note"] = "no MTA-STS policy published (HTTP %s)" % code
        else:
            warnings.append("MTA-STS policy fetch returned HTTP %s" % code)

    data.update(
        {
            "bimi": {
                "present": bimi_present,
                "records": bimi_raw,
                "version": bimi_version,
                "logo": (bimi_tags.get("l") or [""])[0],
                "authority": (bimi_tags.get("a") or [""])[0],
            },
            "tls_rpt": {
                "present": tlsrpt_present,
                "records": tlsrpt_raw,
                "version": tlsrpt_version,
                "reporting_uris": tlsrpt_tags.get("rua", []),
            },
            "mta_sts": {
                "policy_url": policy_url,
                "present": policy_entry.get("present", False),
                "mode": policy.get("mode", ""),
                "max_age": policy.get("max_age", ""),
                "mx": policy.get("mx", []),
                "version": policy.get("version", ""),
                "dns_record_present": mta_dns_present,
                "dns_records": mta_dns_raw,
                "dns_id": (mta_dns_tags.get("id") or [""])[0],
                "status_code": policy_entry.get("status_code"),
                "error": policy_entry.get("error", ""),
            },
        }
    )

    findings: List[Dict[str, Any]] = []
    mode = policy.get("mode", "")
    if mode == "testing":
        findings.append(
            _finding(
                "LOW",
                "high",
                "MTA-STS policy is in testing mode",
                "The published MTA-STS policy sets mode: testing, so SMTP TLS "
                "failures are reported but mail is still delivered over "
                "unencrypted or untrusted connections. mode: enforce provides the "
                "actual protection.",
                [policy_url, "mode: testing", "mx: %s" % ", ".join(policy.get("mx", []))],
            )
        )
    elif mode == "enforce":
        data["positive_notes"].append(
            "MTA-STS policy enforces TLS (mode: enforce, max_age: %s)" % (policy.get("max_age") or "unset")
        )
    elif mode == "none":
        data["positive_notes"].append("MTA-STS policy is published but explicitly disabled (mode: none)")

    if tlsrpt_present:
        data["positive_notes"].append(
            "SMTP TLS reporting configured (rua: %s)" % ", ".join(tlsrpt_tags.get("rua", ["<unset>"]))
        )
    elif tlsrpt_records == []:
        findings.append(
            _finding(
                "INFO",
                "medium",
                "No TLS-RPT record published",
                "_smtp._tls.%s has no TLSRPTv1 record, so SMTP TLS delivery "
                "failures are not reported back. This is a visibility gap, not a "
                "vulnerability." % domain,
                ["TXT _smtp._tls.%s: <no record>" % domain],
            )
        )

    if bimi_present:
        data["positive_notes"].append("BIMI record published (logo: %s)" % (data["bimi"]["logo"] or "unset"))

    bimi_absent = bimi_records == []
    tlsrpt_absent = tlsrpt_records == []
    any_present = bimi_present or tlsrpt_present or policy_entry.get("present") or mta_dns_present
    dns_unreachable = bimi_records is None or tlsrpt_records is None or mta_sts_dns is None
    if any_present:
        status = "ok"
        confidence = "high"
    elif bimi_absent and tlsrpt_absent:
        status = "empty"
        confidence = "medium"
    elif dns_unreachable and policy_response is None:
        if dns_client is None:
            status, confidence = "unavailable", "low"
            warnings.append("dns_client could not be imported and the MTA-STS policy was unreachable")
        else:
            status, confidence = "error", "low"
    elif policy_response is not None:
        status, confidence = "empty", "low"
    else:
        status, confidence = "error", "low"

    return _result(status, confidence, data, warnings, findings)


# ---------------------------------------------------------------------------
# 8. Public JavaScript source maps
# ---------------------------------------------------------------------------

def _script_sources(html: str, warnings: List[str]) -> List[str]:
    srcs: List[str] = []
    if BeautifulSoup is not None:
        try:
            soup = BeautifulSoup(html, "html.parser")
            for tag in soup.find_all("script"):
                src = tag.get("src")
                if src:
                    value = str(src).strip()
                    if value:
                        srcs.append(value)
        except Exception as exc:  # noqa: BLE001 - fall back to the regex
            warnings.append(
                "HTML parser failed (%s); falling back to regex" % type(exc).__name__
            )
            srcs = []
    if not srcs:
        for match in _SCRIPT_SRC_RE.finditer(html or ""):
            value = (match.group(1) or match.group(2) or match.group(3) or "").strip()
            if value:
                srcs.append(value)
    return _dedupe(srcs)


def _source_map_url(script_url: str) -> str:
    parts = urlsplit(script_url)
    return urlunsplit((parts.scheme, parts.netloc, (parts.path or "") + ".map", parts.query, ""))


def probe_js_sourcemaps(target: str, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Look for publicly served ``<script>.map`` files next to same-origin scripts."""
    ctx = ctx or {}
    warnings: List[str] = []
    page_url = _target_url(target, ctx)
    data: Dict[str, Any] = {"target": page_url or str(target), "maps": [], "maps_found": 0}
    if not page_url:
        return _result("error", "low", data, ["no usable host in target"])

    response, error = _request(page_url, ctx, allow_redirects=True)
    if response is None:
        return _result("error", "low", data, ["%s: %s" % (page_url, error or "request failed")])
    code = _status_code(response)
    data["page_status_code"] = code
    if code >= 400:
        data["note"] = "page returned HTTP %s" % code
        return _result("empty", "medium", data, warnings)

    html = _text(response)
    scripts = _script_sources(html, warnings)
    page_netloc = _netloc(page_url)
    same_origin: List[str] = []
    cross_origin = 0
    for src in scripts:
        absolute = urljoin(page_url, src)
        parts = urlsplit(absolute)
        if parts.scheme not in ("http", "https"):
            continue
        if parts.netloc.lower() != page_netloc:
            cross_origin += 1
            continue
        if absolute not in same_origin:
            same_origin.append(absolute)

    data["scripts_found"] = len(scripts)
    data["same_origin_scripts"] = len(same_origin)
    data["cross_origin_skipped"] = cross_origin
    data["scripts_checked"] = min(len(same_origin), MAX_SCRIPTS)

    findings: List[Dict[str, Any]] = []
    for script_url in same_origin[:MAX_SCRIPTS]:
        map_url = _source_map_url(script_url)
        entry: Dict[str, Any] = {
            "script": script_url,
            "map_url": map_url,
            "status_code": None,
            "is_source_map": False,
            "sources_count": 0,
            "sample_sources": [],
        }
        map_response, map_error = _request(map_url, ctx, allow_redirects=True)
        if map_response is None:
            entry["error"] = map_error or "request failed"
            data["maps"].append(entry)
            continue
        entry["status_code"] = _status_code(map_response)
        if entry["status_code"] == 200:
            payload = _body_bytes(map_response, MAX_TEXT)
            entry["bytes"] = len(payload)
            document = _json_loads(payload)
            is_map = isinstance(document, dict) and (
                "mappings" in document or isinstance(document.get("sources"), list)
            )
            if is_map:
                sources = document.get("sources") if isinstance(document.get("sources"), list) else []
                entry.update(
                    {
                        "is_source_map": True,
                        "sources_count": len(sources),
                        "sample_sources": [str(item) for item in sources[:5]],
                        "file": str(document.get("file") or ""),
                        "source_root": str(document.get("sourceRoot") or ""),
                    }
                )
                data["maps_found"] += 1
                findings.append(
                    _finding(
                        "HIGH",
                        "high",
                        "Publicly served JavaScript source map",
                        "%s returns a valid source map for %s, exposing original "
                        "module paths and often full application source. This is a "
                        "direct source-code disclosure."
                        % (map_url, script_url),
                        [map_url, "script: %s" % script_url]
                        + (["sources: %d" % len(sources)] if sources else []),
                    )
                )
        data["maps"].append(entry)

    if len(same_origin) > MAX_SCRIPTS:
        warnings.append(
            "page references %d same-origin scripts; only the first %d were probed"
            % (len(same_origin), MAX_SCRIPTS)
        )
    if not scripts:
        data["note"] = "page references no external scripts"

    if findings:
        return _result("ok", "high", data, warnings, findings)
    return _result("empty", "medium", data, warnings)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

PROBES: List[Dict[str, Any]] = [
    {
        "id": "security_txt",
        "label": "security.txt (RFC 9116)",
        "category": "web",
        "kinds": ("domain", "url"),
        "cost": "fast",
        "method": "RFC 9116 security.txt discovery and Expires validation",
        "func": probe_security_txt,
        "needs_network": True,
    },
    {
        "id": "robots_sitemap",
        "label": "robots.txt and sitemap disclosure",
        "category": "web",
        "kinds": ("domain", "url"),
        "cost": "slow",
        "method": "equivalent of whatweb/httpx robots.txt parsing plus sitemap inventory",
        "func": probe_robots_sitemap,
        "needs_network": True,
    },
    {
        "id": "http_methods",
        "label": "HTTP methods and TRACE (XST)",
        "category": "web",
        "kinds": ("url", "domain"),
        "cost": "fast",
        "method": "OPTIONS/TRACE probing for Cross-Site Tracing, as in nmap http-methods and curl -X",
        "func": probe_http_methods,
        "needs_network": True,
    },
    {
        "id": "cors_policy",
        "label": "CORS origin reflection",
        "category": "web",
        "kinds": ("url", "domain"),
        "cost": "fast",
        "method": "equivalent of CORScanner/origin-reflection checks with an attacker Origin header",
        "func": probe_cors_policy,
        "needs_network": True,
    },
    {
        "id": "favicon_fingerprint",
        "label": "Favicon hash fingerprint",
        "category": "web",
        "kinds": ("domain", "url"),
        "cost": "fast",
        "method": "equivalent of Shodan favicon-hash / favicon-hasher pivoting (SHA-256 of /favicon.ico)",
        "func": probe_favicon_fingerprint,
        "needs_network": True,
    },
    {
        "id": "tls_san_enum",
        "label": "TLS SAN and expiry inventory",
        "category": "tls",
        "kinds": ("domain", "ip"),
        "cost": "fast",
        "method": "equivalent of openssl s_client -showcerts / sslyze certificate enumeration",
        "func": probe_tls_san_enum,
        "needs_network": True,
    },
    {
        "id": "mail_extra_records",
        "label": "BIMI, TLS-RPT and MTA-STS",
        "category": "mail",
        "kinds": ("domain",),
        "cost": "fast",
        "method": "BIMI, SMTP TLS-RPT (RFC 8460) and MTA-STS (RFC 8461) discovery beyond SPF/DMARC/DKIM/CAA",
        "func": probe_mail_extra_records,
        "needs_network": True,
    },
    {
        "id": "js_sourcemaps",
        "label": "Public JavaScript source maps",
        "category": "web",
        "kinds": ("domain", "url"),
        "cost": "slow",
        "method": "equivalent of sourcemapper / wayback-sitemap .map probing on same-origin scripts",
        "func": probe_js_sourcemaps,
        "needs_network": True,
    },
]

PROBE_IDS: Tuple[str, ...] = tuple(probe["id"] for probe in PROBES)

__all__ = [
    "PROBES",
    "PROBE_IDS",
    "probe_security_txt",
    "probe_robots_sitemap",
    "probe_http_methods",
    "probe_cors_policy",
    "probe_favicon_fingerprint",
    "probe_tls_san_enum",
    "probe_mail_extra_records",
    "probe_js_sourcemaps",
    "favicon_hash",
]
