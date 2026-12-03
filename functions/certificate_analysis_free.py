"""
SSL/TLS Certificate Analysis & Certificate Transparency Log Searching.

Every value returned by :func:`certificate_analysis_free` is derived from live
observation:

* the TLS handshake (including whether trust/hostname validation actually
  succeeded and, when it did not, the exact OpenSSL verification result),
* the decoded X.509 leaf + chain presented by the server,
* raw Certificate Transparency records as published by crt.sh / CertSpotter.

Nothing is inferred or hardcoded.  When a source fails the failure is surfaced
(``verification``, ``ct_status``, ``warnings``) instead of being reported as an
empty list or a successful analysis.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

CRT_SH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
USER_AGENT = "IntelCore-OSINT/2.0 (+certificate-analysis)"
HTTP_TIMEOUT = 20
CT_ATTEMPTS = 3
MAX_CT_ENTRIES = 100
MAX_SUBDOMAINS = 200

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

# OpenSSL X509_V_ERR_* codes -> human readable reason.  Used so that
# ``verified: false`` is accompanied by the actual reason instead of being a
# meaningless boolean.
_VERIFY_CODE_REASONS = {
    2: "unable to get issuer certificate",
    9: "certificate is not yet valid",
    10: "certificate has expired",
    18: "self-signed certificate",
    19: "self-signed certificate in certificate chain",
    20: "unable to get local issuer certificate (incomplete chain or unknown CA)",
    21: "unable to verify the first certificate",
    23: "certificate revoked",
    27: "certificate not trusted",
    62: "hostname mismatch",
}

# Commercial-name normalisation only: the raw issuer string is always kept, the
# friendly label is *derived* from it (never guessed).
_CA_VENDORS = (
    ("let's encrypt", "Let's Encrypt"),
    ("digicert", "DigiCert"),
    ("sectigo", "Sectigo"),
    ("comodo", "Sectigo (Comodo)"),
    ("globalsign", "GlobalSign"),
    ("google trust services", "Google Trust Services"),
    ("ssl.com", "SSL.com"),
    ("ssl corporation", "SSL.com"),
    ("cloudflare", "Cloudflare"),
    ("amazon", "Amazon"),
    ("godaddy", "GoDaddy"),
    ("starfield", "GoDaddy (Starfield)"),
    ("microsoft", "Microsoft"),
    ("entrust", "Entrust"),
    ("emudhra", "eMudhra"),
    ("zerossl", "ZeroSSL"),
    ("buypass", "Buypass"),
    ("actalis", "Actalis"),
    ("harica", "HARICA"),
    ("certum", "Certum"),
)

_CERT_DECODE_CACHE: Dict[str, Optional[Dict[str, Any]]] = {}


# --------------------------------------------------------------------------- #
# Small utilities
# --------------------------------------------------------------------------- #
def _empty_result(target: str) -> Dict[str, Any]:
    """Full result skeleton so every return path exposes the same top-level keys."""
    return {
        "status": "unavailable",
        "target": target,
        "host": None,
        "port": None,
        "certificate": None,
        "certificate_chain": [],
        "transparency_logs": [],
        "subdomains_from_certs": [],
        "subdomains_from_certs_count": 0,
        "subdomains_truncated": False,
        "issues": [],
        "intelligence": {},
        "verification": {},
        "ct_status": "not_queried",
        "ct_source": None,
        "ct_error": None,
        "ct_diagnostics": {},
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


def _split_target(target: str) -> Tuple[str, int, Optional[str]]:
    """Normalise ``target`` into ``(host, port)``.

    Accepts bare domains, URLs, ``host:port`` and bracketed IPv6 literals.
    Returns a third element with a non-fatal note (e.g. invalid port) or None.
    """
    raw = (target or "").strip()
    if not raw:
        raise ValueError("empty target")

    note = None
    candidate = raw
    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    candidate = candidate.split("/", 1)[0].split("?", 1)[0].strip()

    host = candidate
    port = 443

    if candidate.startswith("["):  # bracketed IPv6 literal
        end = candidate.find("]")
        if end == -1:
            raise ValueError(f"malformed IPv6 target: {raw!r}")
        host = candidate[1:end]
        rest = candidate[end + 1:]
        if rest.startswith(":"):
            port, port_note = _coerce_port(rest[1:])
            note = port_note or note
    elif candidate.count(":") == 1:
        maybe_host, maybe_port = candidate.split(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
            port, port_note = _coerce_port(maybe_port)
            note = port_note or note
        elif maybe_port:
            note = f"ignored non-numeric port suffix {maybe_port!r}"
    elif candidate.count(":") > 1:
        host = candidate  # bare IPv6 literal

    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"could not extract a hostname from {raw!r}")
    if not re.fullmatch(r"[a-z0-9._:\[\]-]+", host):
        raise ValueError(f"hostname contains unsupported characters: {host!r}")
    return host, port, note


def _coerce_port(value: str) -> Tuple[int, Optional[str]]:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return 443, f"invalid port {value!r}; defaulted to 443"
    if not (0 < port < 65536):
        return 443, f"invalid port {port}; defaulted to 443"
    return port, None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _rdn_to_dict(rdn: Any) -> Dict[str, str]:
    """Flatten ssl's nested RDN sequence into a simple dict."""
    out: Dict[str, str] = {}
    for entry in rdn or ():
        for pair in entry or ():
            try:
                key, value = pair
            except (TypeError, ValueError):
                continue
            key, value = str(key), str(value)
            if key in out and value not in out[key]:
                out[key] = f"{out[key]} / {value}"
            else:
                out.setdefault(key, value)
    return out


def _parse_cert_time(value: Any) -> Optional[datetime]:
    """Parse the ``Nov 24 23:48:34 2026 GMT`` style timestamps from ssl/crt.sh."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # ISO 8601 (crt.sh / CertSpotter)
    iso = text.replace(" ", "T", 1)
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_iso(value: Any) -> Optional[str]:
    """Best-effort ISO-8601 normalisation that never invents a timestamp."""
    parsed = _parse_cert_time(value)
    if parsed is not None:
        return _iso(parsed)
    text = str(value).strip() if value is not None else ""
    return text or None


def _normalize_dns_name(name: Any, keep_wildcard: bool = False) -> Optional[str]:
    """Lower-case a CT DNS name, optionally drop the wildcard label, validate it."""
    if not isinstance(name, str):
        return None
    clean = name.strip().strip('"').strip().lower().rstrip(".")
    if not clean:
        return None
    if clean.startswith("*."):
        if not keep_wildcard:
            clean = clean[2:]
        else:
            base = clean[2:]
            return f"*.{base}" if _HOSTNAME_RE.match(base) else None
    if not _HOSTNAME_RE.match(clean):
        return None
    return clean


def _parse_name_value(name_value: Any) -> List[str]:
    """Split crt.sh ``name_value`` (newline separated SANs) into DNS names."""
    if not name_value:
        return []
    if isinstance(name_value, (list, tuple)):
        chunks = [str(item) for item in name_value]
    else:
        chunks = str(name_value).replace("\r", "\n").split("\n")
    names: List[str] = []
    for chunk in chunks:
        clean = _normalize_dns_name(chunk)
        if clean and clean not in names:
            names.append(clean)
    return names


def _in_scope(name: str, domain: str) -> bool:
    """Strict scope check: ``name == domain`` or a *label-aligned* subdomain.

    The previous implementation used a substring test, so ``notexample.com``
    matched ``example.com``.
    """
    return name == domain or name.endswith("." + domain)


# --------------------------------------------------------------------------- #
# X.509 decoding (stdlib only - no ``cryptography`` dependency)
# --------------------------------------------------------------------------- #
def _decode_der(der: bytes) -> Optional[Dict[str, Any]]:
    """Decode a DER certificate into a normalised dict using stdlib SSL."""
    if not der:
        return None
    fingerprint = hashlib.sha256(der).hexdigest()
    if fingerprint in _CERT_DECODE_CACHE:
        cached = _CERT_DECODE_CACHE[fingerprint]
        return dict(cached) if cached else None

    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        _CERT_DECODE_CACHE[fingerprint] = None
        return None

    decoded = None
    path = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem", prefix="intelcore_cert_")
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(pem)
        decoded = decoder(path)
    except (OSError, ValueError, ssl.SSLError):
        decoded = None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass

    if not decoded:
        _CERT_DECODE_CACHE[fingerprint] = None
        return None

    subject_raw = decoded.get("subject") or ()
    issuer_raw = decoded.get("issuer") or ()
    subject = _rdn_to_dict(subject_raw)
    issuer = _rdn_to_dict(issuer_raw)

    san_dns: List[str] = []
    san_ip: List[str] = []
    for kind, value in decoded.get("subjectAltName") or ():
        if kind == "DNS":
            clean = _normalize_dns_name(value, keep_wildcard=True)
            if clean and clean not in san_dns:
                san_dns.append(clean)
        elif kind in ("IP Address", "IP"):
            if value not in san_ip:
                san_ip.append(str(value))

    not_before = _parse_cert_time(decoded.get("notBefore"))
    not_after = _parse_cert_time(decoded.get("notAfter"))
    cn = subject.get("commonName", "")
    org = subject.get("organizationName", "")

    normalized = {
        "subject": cn or subject.get("organizationName") or "",
        "subject_cn": cn,
        "subject_org": org,
        "subject_dn": subject,
        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "",
        "issuer_cn": issuer.get("commonName", ""),
        "issuer_org": issuer.get("organizationName", ""),
        "issuer_dn": issuer,
        "san": san_dns,
        "san_count": len(san_dns),
        "san_ip": san_ip,
        "not_before": _iso(not_before),
        "not_after": _iso(not_after),
        "not_before_dt": not_before,
        "not_after_dt": not_after,
        "not_before_raw": decoded.get("notBefore"),
        "not_after_raw": decoded.get("notAfter"),
        "serial_number": decoded.get("serialNumber"),
        "version": decoded.get("version"),
        "ocsp": list(decoded.get("OCSP") or ()),
        "ca_issuers": list(decoded.get("caIssuers") or ()),
        "crl_distribution_points": list(decoded.get("crlDistributionPoints") or ()),
        "fingerprint_sha256": fingerprint,
        "is_self_signed": bool(subject) and subject == issuer,
        "wildcard": any(name.startswith("*.") for name in san_dns)
        or (cn or "").startswith("*."),
    }
    _CERT_DECODE_CACHE[fingerprint] = normalized
    return dict(normalized)


def _chain_der(ssock: ssl.SSLSocket, verified: bool) -> List[bytes]:
    """Return the presented certificate chain as DER blobs."""
    getter_name = "get_verified_chain" if verified else "get_unverified_chain"
    getter = getattr(ssock, getter_name, None)
    ders: List[bytes] = []
    if getter is not None:
        try:
            chain = getter() or []
        except (ssl.SSLError, OSError, ValueError):
            chain = []
        for item in chain:
            if isinstance(item, (bytes, bytearray)):
                ders.append(bytes(item))
        if ders:
            return ders
    try:
        der = ssock.getpeercert(binary_form=True)
    except (ssl.SSLError, ValueError):
        der = None
    if der:
        ders.append(der)
    return ders


def _probe_tls(host: str, port: int, timeout: float = 10.0) -> Dict[str, Any]:
    """Perform a verified handshake, then (only if it fails) an inspection one.

    Returns the real verification outcome plus the decoded chain.  The
    unverified second connection is used *solely* to inspect a certificate that
    could not be trusted - it never influences ``verified``.
    """
    probe: Dict[str, Any] = {
        "host": host,
        "port": port,
        "connected": False,
        "verified": False,
        "hostname_verified": None,
        "verify_code": None,
        "verify_message": None,
        "verify_error": None,
        "inspection_mode": None,
        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "leaf": None,
        "leaf_der": None,
        "chain": [],
        "chain_der_count": 0,
        "error": None,
    }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher() or (None, None, None)
                probe.update(
                    connected=True,
                    verified=True,
                    hostname_verified=True,
                    inspection_mode="verified",
                    tls_version=ssock.version(),
                    cipher=cipher[0],
                    cipher_bits=cipher[2],
                )
                ders = _chain_der(ssock, verified=True)
                probe["chain_der_count"] = len(ders)
                probe["leaf_der"] = ders[0] if ders else None
                probe["chain"] = [c for c in (_decode_der(d) for d in ders) if c]
                probe["leaf"] = probe["chain"][0] if probe["chain"] else None
                return probe
    except ssl.SSLCertVerificationError as exc:
        probe.update(
            connected=True,
            verified=False,
            verify_code=getattr(exc, "verify_code", None),
            verify_message=getattr(exc, "verify_message", None),
            verify_error=str(exc),
        )
    except (ssl.SSLError, socket.timeout, TimeoutError, OSError) as exc:
        probe["error"] = f"{type(exc).__name__}: {exc}"
        return probe

    # Verification failed: re-connect WITHOUT validation purely to inspect the
    # certificate the server presents.  ``verified`` stays False above.
    try:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with unverified.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher() or (None, None, None)
                probe.update(
                    connected=True,
                    inspection_mode="unverified",
                    tls_version=ssock.version(),
                    cipher=cipher[0],
                    cipher_bits=cipher[2],
                )
                ders = _chain_der(ssock, verified=False)
                probe["chain_der_count"] = len(ders)
                probe["leaf_der"] = ders[0] if ders else None
                probe["chain"] = [c for c in (_decode_der(d) for d in ders) if c]
                probe["leaf"] = probe["chain"][0] if probe["chain"] else None
                # A verification failure caused by the hostname is knowable.
                if probe["verify_code"] == 62:
                    probe["hostname_verified"] = False
    except (ssl.SSLError, socket.timeout, TimeoutError, OSError) as exc:
        probe["error"] = f"{type(exc).__name__}: {exc}"
    return probe


def _verify_reason(probe: Dict[str, Any]) -> Optional[str]:
    code = probe.get("verify_code")
    if code is not None and code in _VERIFY_CODE_REASONS:
        return _VERIFY_CODE_REASONS[code]
    message = probe.get("verify_message") or probe.get("verify_error")
    return str(message) if message else None


def _certificate_authority(issuer_org: str, issuer_cn: str) -> str:
    """Label the issuing CA from the issuer DN.

    The organisation RDN is authoritative (it names the CA that signed the
    leaf); the common name is only consulted when no organisation is present so
    that a reseller/branded intermediate (e.g. ``Cloudflare TLS Issuing ECC CA
    3`` issued by ``SSL Corporation``) is not mistaken for the root CA.
    """
    for candidate in (issuer_org, issuer_cn):
        haystack = (candidate or "").strip().lower()
        if not haystack:
            continue
        for needle, label in _CA_VENDORS:
            if needle in haystack:
                return label
        return candidate
    return "Unknown"


def _certificate_type(san: List[str], wildcard: bool) -> str:
    """Classify from the SAN set: count *distinct* base names, not SAN entries."""
    bases = {name[2:] if name.startswith("*.") else name for name in san}
    if not bases:
        return "unknown"
    if len(bases) > 1:
        return "multi-domain (SAN)"
    if wildcard:
        return "wildcard"
    return "single-domain"


# --------------------------------------------------------------------------- #
# Certificate Transparency
# --------------------------------------------------------------------------- #
def _ct_request(url: str, params: Dict[str, str]) -> requests.Response:
    return requests.get(
        url,
        params=params,
        timeout=HTTP_TIMEOUT,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )


def _fetch_crtsh(domain: str) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    """Query crt.sh, retrying transient 502/429 responses.

    Returns ``(rows, diagnostics)``; ``rows is None`` means the query failed.
    """
    diagnostics: Dict[str, Any] = {
        "source": "crt.sh",
        "query": f"%.{domain}",
        "url": CRT_SH_URL,
        "attempts": 0,
        "status": "unavailable",
        "http_status": None,
        "error": None,
        "entries_returned": 0,
    }
    last_error = None
    for attempt in range(CT_ATTEMPTS):
        diagnostics["attempts"] = attempt + 1
        try:
            response = _ct_request(CRT_SH_URL, {"q": f"%.{domain}", "output": "json"})
        except requests.RequestException as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt + 1 < CT_ATTEMPTS:
                time.sleep(1 + attempt)
            continue

        diagnostics["http_status"] = response.status_code
        diagnostics["url"] = response.url

        if response.status_code == 404:
            diagnostics.update(status="empty", error=None)
            return [], diagnostics
        if response.status_code != 200:
            last_error = f"HTTP {response.status_code} from crt.sh"
            if response.status_code in (429, 500, 502, 503, 504) and attempt + 1 < CT_ATTEMPTS:
                time.sleep(1 + attempt)
                continue
            break

        body = (response.text or "").strip()
        if not body:
            diagnostics.update(status="empty", error=None)
            return [], diagnostics

        content_type = (response.headers.get("Content-Type") or "").lower()
        try:
            payload = response.json()
        except ValueError:
            last_error = (
                "crt.sh returned a non-JSON body "
                f"(content-type={content_type or 'unknown'}): {body[:80]!r}"
            )
            if attempt + 1 < CT_ATTEMPTS:
                time.sleep(1 + attempt)
                continue
            break

        if isinstance(payload, dict):  # crt.sh error object
            last_error = f"crt.sh returned an error object: {str(payload)[:120]}"
            break
        if not isinstance(payload, list):
            last_error = f"unexpected crt.sh payload type {type(payload).__name__}"
            break

        diagnostics.update(status="ok", error=None, entries_returned=len(payload))
        return payload, diagnostics

    diagnostics["error"] = last_error or "unknown crt.sh failure"
    return None, diagnostics


def _map_crtsh_row(row: Dict[str, Any], domain: str) -> Dict[str, Any]:
    """Map crt.sh's native schema onto our normalised CT entry.

    crt.sh emits ``id, issuer_ca_id, issuer_name, common_name, name_value,
    not_before, not_after, serial_number [, entry_timestamp, result_count]``.
    There is no ``logged_at`` field - the previous implementation read one that
    does not exist, which is why every ``logged_at`` was an empty string.
    """
    not_before = _as_iso(row.get("not_before"))
    not_after = _as_iso(row.get("not_after"))
    entry_timestamp = _as_iso(row.get("entry_timestamp"))
    if entry_timestamp:
        logged_at, logged_at_source = entry_timestamp, "entry_timestamp"
    elif not_before:
        # crt.sh (in this deployment) omits entry_timestamp; a certificate can
        # never be logged before its own notBefore, so this is an upper bound
        # on log time and is labelled as such rather than silently presented
        # as a log timestamp.
        logged_at, logged_at_source = not_before, "not_before_proxy"
    else:
        logged_at, logged_at_source = None, "unavailable"

    dns_names = _parse_name_value(row.get("name_value"))
    common_name = _normalize_dns_name(row.get("common_name")) or row.get("common_name")

    return {
        "id": row.get("id"),
        "logged_at": logged_at,
        "logged_at_source": logged_at_source,
        "not_before": not_before,
        "not_after": not_after,
        "common_name": common_name,
        "name_value": row.get("name_value"),
        "dns_names": dns_names,
        "issuer": (row.get("issuer_name") or "")[:200] or None,
        "issuer_ca_id": row.get("issuer_ca_id"),
        "serial_number": row.get("serial_number"),
        "result_count": row.get("result_count"),
        "revoked": None,
        "source": "crt.sh",
    }


def _fetch_certspotter(domain: str) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    """Fallback CT source.  CertSpotter exposes no log timestamp."""
    diagnostics: Dict[str, Any] = {
        "source": "certspotter",
        "url": CERTSPOTTER_URL,
        "attempts": 1,
        "status": "unavailable",
        "http_status": None,
        "error": None,
        "entries_returned": 0,
    }
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    try:
        response = requests.get(
            CERTSPOTTER_URL,
            params=params,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
    except requests.RequestException as exc:
        diagnostics["error"] = f"{type(exc).__name__}: {exc}"
        return None, diagnostics

    diagnostics["http_status"] = response.status_code
    if response.status_code == 429:
        diagnostics["error"] = (
            "HTTP 429 rate limited by CertSpotter"
            f" (retry-after={response.headers.get('Retry-After', 'unknown')})"
        )
        return None, diagnostics
    if response.status_code != 200:
        diagnostics["error"] = f"HTTP {response.status_code} from CertSpotter"
        return None, diagnostics

    try:
        payload = response.json()
    except ValueError:
        diagnostics["error"] = "CertSpotter returned a non-JSON body"
        return None, diagnostics
    if not isinstance(payload, list):
        diagnostics["error"] = f"unexpected CertSpotter payload {type(payload).__name__}"
        return None, diagnostics

    diagnostics["status"] = "ok"
    diagnostics["entries_returned"] = len(payload)
    return payload, diagnostics


def _map_certspotter_row(row: Dict[str, Any], domain: str) -> Dict[str, Any]:
    raw_names = [str(item) for item in (row.get("dns_names") or [])]
    dns_names: List[str] = []
    for item in raw_names:
        clean = _normalize_dns_name(item)
        if clean and clean not in dns_names:
            dns_names.append(clean)
    return {
        "id": row.get("id"),
        # CertSpotter does not publish CT log timestamps; do not substitute the
        # certificate validity window for one.
        "logged_at": None,
        "logged_at_source": "unavailable",
        "not_before": _as_iso(row.get("not_before")),
        "not_after": _as_iso(row.get("not_after")),
        "common_name": dns_names[0] if dns_names else domain,
        "name_value": "\n".join(raw_names),
        "dns_names": dns_names,
        "issuer": None,  # requires expand=issuer, which conflicts with dns_names
        "issuer_ca_id": None,
        "serial_number": None,  # CertSpotter exposes hashes, not serials
        "cert_sha256": row.get("cert_sha256"),
        "revoked": row.get("revoked"),
        "source": "certspotter",
    }


def _search_certificate_transparency(target: str) -> Dict[str, Any]:
    """Collect CT records with explicit provenance and failure reporting."""
    result: Dict[str, Any] = {
        "certificates": [],
        "unique_subdomains": [],
        "status": "unavailable",
        "source": None,
        "error": None,
        "diagnostics": {},
        "fallback_used": False,
        "entries_received": 0,
        "entries_truncated": False,
        "subdomains_total": 0,
    }

    if _is_ip(target):
        result["status"] = "not_applicable"
        result["error"] = "Certificate Transparency indexes DNS names, not IP addresses"
        return result

    rows, diagnostics = _fetch_crtsh(target)
    result["diagnostics"]["crt.sh"] = diagnostics
    source = "crt.sh"
    mapper = _map_crtsh_row

    if rows is None:
        result["fallback_used"] = True
        rows, cs_diag = _fetch_certspotter(target)
        result["diagnostics"]["certspotter"] = cs_diag
        source = "certspotter"
        mapper = _map_certspotter_row
        if rows is None:
            errors = [
                f"crt.sh: {diagnostics.get('error')}",
                f"CertSpotter: {cs_diag.get('error')}",
            ]
            result["status"] = "unavailable"
            result["error"] = "; ".join(errors)
            return result

    result["status"] = diagnostics.get("status") if source == "crt.sh" else result["diagnostics"]["certspotter"].get("status", "ok")
    result["source"] = source
    result["entries_received"] = len(rows)

    entries: List[Dict[str, Any]] = []
    seen = set()
    subdomains: List[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        entry = mapper(row, target)
        # crt.sh returns the same certificate once per log it was submitted to.
        key = (
            entry.get("serial_number") or entry.get("cert_sha256") or entry.get("id"),
            entry.get("issuer"),
            entry.get("not_before"),
        )
        if key in seen:
            continue
        seen.add(key)
        entries.append(entry)
        for name in entry.get("dns_names") or []:
            if _in_scope(name, target) and name not in subdomains:
                subdomains.append(name)

    if len(entries) > MAX_CT_ENTRIES:
        result["entries_truncated"] = True
        entries = entries[:MAX_CT_ENTRIES]

    result["certificates"] = entries
    result["subdomains_total"] = len(subdomains)
    result["unique_subdomains"] = sorted(subdomains)[:MAX_SUBDOMAINS]
    if not entries and result["status"] == "ok":
        result["status"] = "empty"
    return result


# --------------------------------------------------------------------------- #
# Intelligence / issue detection
# --------------------------------------------------------------------------- #
def _analyze_certificate_intel(cert_info: Dict[str, Any]) -> Dict[str, Any]:
    """Derive intelligence strictly from the decoded certificate."""
    if not cert_info:
        return {
            "certificate_authority": "Unknown",
            "certificate_type": "unknown",
            "is_expired": None,
            "validity_period": None,
            "has_san": False,
            "self_signed": None,
            "wildcard": None,
            "san_count": 0,
            "days_until_expiry": None,
            "source": "unavailable",
        }

    san = cert_info.get("san") or []
    not_before = cert_info.get("valid_from")
    not_after = cert_info.get("valid_until")
    days_left = cert_info.get("days_until_expiry")
    validity_days = cert_info.get("validity_days")
    wildcard = bool(cert_info.get("wildcard"))

    return {
        "certificate_authority": _certificate_authority(
            cert_info.get("issuer_org", ""), cert_info.get("issuer_cn", "")
        ),
        "certificate_type": _certificate_type(san, wildcard),
        "is_expired": cert_info.get("expired"),
        "validity_period": f"{not_before} to {not_after}" if not_before and not_after else None,
        "validity_days": validity_days,
        "has_san": bool(san),
        "san_count": len(san),
        "self_signed": cert_info.get("is_self_signed"),
        "wildcard": wildcard,
        "days_until_expiry": days_left,
        "issuer_cn": cert_info.get("issuer_cn"),
        "issuer_org": cert_info.get("issuer_org"),
        "source": "tls-handshake",
    }


def _check_certificate_issues(results: Dict[str, Any]) -> List[str]:
    """Report only issues that are actually evidenced by the probe."""
    issues: List[str] = []
    verification = results.get("verification") or {}
    intel = results.get("intelligence") or {}
    cert_info = (results.get("certificate") or {}).get("info") or {}

    if verification.get("verified") is False:
        reason = verification.get("verify_reason") or "unspecified verification failure"
        code = verification.get("verify_code")
        code_note = f" (verify code {code})" if code is not None else ""
        issues.append(f"TLS certificate verification failed: {reason}{code_note}")

    if cert_info.get("expired") is True:
        issues.append(f"Certificate expired on {cert_info.get('valid_until')}")
    elif cert_info.get("not_yet_valid") is True:
        issues.append(f"Certificate is not valid before {cert_info.get('valid_from')}")

    days_left = cert_info.get("days_until_expiry")
    if isinstance(days_left, int) and 0 <= days_left <= 30:
        issues.append(f"Certificate expires in {days_left} day(s)")

    if intel.get("self_signed") is True:
        issues.append("Certificate is self-signed (untrusted for public TLS)")

    if verification.get("hostname_verified") is False:
        issues.append(
            f"Certificate hostname does not match the requested host {verification.get('host')!r}"
        )

    tls_version = verification.get("tls_version")
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        issues.append(f"Obsolete TLS protocol negotiated: {tls_version}")

    chain_length = verification.get("chain_length")
    if results.get("certificate") and isinstance(chain_length, int) and chain_length < 2:
        issues.append(
            f"Server presented only {chain_length} certificate(s); chain is incomplete "
            "and clients must build it from their trust store"
        )

    if results.get("ct_status") == "unavailable":
        issues.append("Certificate Transparency lookup failed - CT history is unknown")

    return issues


def _assess_confidence(results: Dict[str, Any]) -> str:
    verification = results.get("verification") or {}
    cert_info = (results.get("certificate") or {}).get("info") or {}
    ct_status = results.get("ct_status")
    if verification.get("verified") and cert_info and ct_status in ("ok", "empty"):
        return "high"
    if verification.get("verified") or (cert_info and results.get("certificate_chain")):
        return "medium"
    if cert_info:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def certificate_analysis_free(target: str) -> Dict[str, Any]:
    """Analyse the TLS certificate of ``target`` and its CT log footprint.

    Args:
        target: Domain, URL, ``host:port`` or IP literal to analyse.

    Returns:
        Dict with certificate details, verification outcome, CT records and
        explicit ``status`` / ``confidence`` / ``warnings`` fields.
    """
    print(f"[*] Starting certificate analysis for: {target}")
    results = _empty_result(target)

    try:
        host, port, note = _split_target(target)
    except ValueError as exc:
        print(f"[!] Invalid certificate analysis target: {exc}")
        return _error_result(target, f"Invalid target: {exc}", exc)

    results["target"] = host
    results["host"] = host
    results["port"] = port
    if note:
        results["warnings"].append(note)

    # 1. TLS handshake, trust verification and real chain decoding
    probe = _probe_tls(host, port)
    leaf = probe.get("leaf")
    chain = probe.get("chain") or []

    verification: Dict[str, Any] = {
        "verified": bool(probe.get("verified")),
        "hostname_verified": probe.get("hostname_verified"),
        "verify_code": probe.get("verify_code"),
        "verify_reason": _verify_reason(probe),
        "verify_message": probe.get("verify_message"),
        "verify_error": probe.get("verify_error"),
        "inspection_mode": probe.get("inspection_mode"),
        "tls_version": probe.get("tls_version"),
        "tls_cipher": probe.get("cipher"),
        "tls_cipher_bits": probe.get("cipher_bits"),
        "chain_length": len(chain),
        "chain_verified": bool(chain) and len(chain) > 1,
        "connect_error": probe.get("error"),
        "host": host,
        "port": port,
        "checked_at": _iso(datetime.now(timezone.utc)),
    }
    results["verification"] = verification

    if probe.get("error") and not probe.get("connected"):
        results["warnings"].append(f"TLS connection to {host}:{port} failed: {probe['error']}")
    if probe.get("verify_error"):
        results["warnings"].append(
            f"TLS verification failed: {verification['verify_reason']} "
            f"(code {verification['verify_code']})"
        )
    if probe.get("inspection_mode") == "unverified":
        results["warnings"].append(
            "Certificate was inspected over an unvalidated (CERT_NONE) connection; "
            "its contents are informational only and must not be treated as trusted."
        )
    if leaf is None and probe.get("connected"):
        results["warnings"].append(
            "The server's certificate could not be decoded with the stdlib X.509 decoder."
        )

    # 2. Certificate payload (kept in the historical {"pem", "info"} shape)
    now = datetime.now(timezone.utc)
    if leaf:
        not_before_dt = leaf.get("not_before_dt")
        not_after_dt = leaf.get("not_after_dt")
        days_left = (
            int((not_after_dt - now).total_seconds() // 86400) if not_after_dt else None
        )
        validity_days = (
            int((not_after_dt - not_before_dt).total_seconds() // 86400)
            if not_before_dt and not_after_dt
            else None
        )
        info: Dict[str, Any] = {
            # historical keys
            "verified": verification["verified"],
            "subject": leaf.get("subject"),
            "issuer": leaf.get("issuer"),
            "valid_from": leaf.get("not_before"),
            "valid_until": leaf.get("not_after"),
            "serial_number": leaf.get("serial_number"),
            "san": leaf.get("san") or [],
            # additional, evidence-backed keys
            "subject_cn": leaf.get("subject_cn"),
            "subject_org": leaf.get("subject_org"),
            "subject_dn": leaf.get("subject_dn"),
            "issuer_cn": leaf.get("issuer_cn"),
            "issuer_org": leaf.get("issuer_org"),
            "issuer_dn": leaf.get("issuer_dn"),
            "not_before_raw": leaf.get("not_before_raw"),
            "not_after_raw": leaf.get("not_after_raw"),
            "san_count": leaf.get("san_count"),
            "san_ip": leaf.get("san_ip"),
            "version": leaf.get("version"),
            "fingerprint_sha256": leaf.get("fingerprint_sha256"),
            "ocsp": leaf.get("ocsp"),
            "crl_distribution_points": leaf.get("crl_distribution_points"),
            "ca_issuers": leaf.get("ca_issuers"),
            "is_self_signed": leaf.get("is_self_signed"),
            "wildcard": leaf.get("wildcard"),
            "expired": (not_after_dt <= now) if not_after_dt else None,
            "not_yet_valid": (not_before_dt > now) if not_before_dt else None,
            "days_until_expiry": days_left,
            "validity_days": validity_days,
            "verify_code": verification["verify_code"],
            "verify_reason": verification["verify_reason"],
            "inspection_mode": verification["inspection_mode"],
            "chain_length": len(chain),
            "tls_version": verification["tls_version"],
            "tls_cipher": verification["tls_cipher"],
            "tls_cipher_bits": verification["tls_cipher_bits"],
        }
        pem_preview = ""
        if probe.get("leaf_der"):
            try:
                pem = ssl.DER_cert_to_PEM_cert(probe["leaf_der"])
                pem_preview = pem[:200] + "... (truncated)" if len(pem) > 200 else pem
            except (ValueError, ssl.SSLError):
                pem_preview = ""
        results["certificate"] = {
            "pem": pem_preview,
            "info": info,
            "source": "tls-handshake",
            "inspection_mode": verification["inspection_mode"],
        }

    # 3. Chain (real subjects, no invented placeholders)
    chain_out: List[Dict[str, Any]] = []
    for position, cert in enumerate(chain):
        chain_out.append(
            {
                "position": position,
                "subject": cert.get("subject"),
                "subject_cn": cert.get("subject_cn"),
                "issuer": cert.get("issuer"),
                "issuer_cn": cert.get("issuer_cn"),
                "valid_from": cert.get("not_before"),
                "valid_until": cert.get("not_after"),
                "serial_number": cert.get("serial_number"),
                "fingerprint_sha256": cert.get("fingerprint_sha256"),
                "is_leaf": position == 0,
                "is_self_signed": cert.get("is_self_signed"),
            }
        )
    results["certificate_chain"] = chain_out

    # 4. Certificate Transparency
    ct = _search_certificate_transparency(host)
    results["transparency_logs"] = ct["certificates"]
    results["subdomains_from_certs"] = ct["unique_subdomains"]
    results["subdomains_from_certs_count"] = ct.get("subdomains_total", 0)
    results["subdomains_truncated"] = ct.get("subdomains_total", 0) > len(
        ct["unique_subdomains"]
    )
    results["ct_status"] = ct["status"]
    results["ct_source"] = ct["source"]
    results["ct_error"] = ct["error"]
    results["ct_diagnostics"] = ct["diagnostics"]

    if ct["status"] == "unavailable":
        results["warnings"].append(f"Certificate Transparency lookup failed: {ct['error']}")
    elif ct["status"] == "not_applicable":
        results["warnings"].append(f"Certificate Transparency skipped: {ct['error']}")
    elif ct["status"] == "empty":
        results["warnings"].append(
            "Certificate Transparency query succeeded but returned no certificates for "
            f"{host}; absence of CT records is reported as-is, not as a clean history."
        )
    elif ct.get("fallback_used"):
        results["warnings"].append(
            "crt.sh was unavailable; CT records came from the CertSpotter fallback "
            f"({ct['diagnostics'].get('certspotter', {}).get('http_status')})"
        )
    if ct["status"] in ("ok", "empty") and ct.get("source") == "certspotter":
        results["warnings"].append(
            "CertSpotter does not expose CT log timestamps: 'logged_at' is null and "
            "'logged_at_source' is 'unavailable' for these entries."
        )
    if ct.get("entries_truncated"):
        results["warnings"].append(
            f"CT entries truncated to the first {MAX_CT_ENTRIES} unique certificates."
        )
    if ct["certificates"] and all(
        entry.get("logged_at_source") == "not_before_proxy" for entry in ct["certificates"]
    ):
        results["warnings"].append(
            "crt.sh did not return entry_timestamp; 'logged_at' falls back to the "
            "certificate's notBefore (logged_at_source='not_before_proxy')."
        )

    # 5. Intelligence + issues
    results["intelligence"] = _analyze_certificate_intel(
        (results["certificate"] or {}).get("info") or {}
    )
    results["issues"] = _check_certificate_issues(results)
    results["confidence"] = _assess_confidence(results)

    # Flat, honestly-derived keys for report renderers (nested data is unchanged).
    info = (results["certificate"] or {}).get("info") or {}
    results["issuer"] = info.get("issuer")
    results["subject"] = info.get("subject")
    results["valid_from"] = info.get("valid_from")
    results["valid_until"] = info.get("valid_until")
    results["valid_to"] = info.get("valid_until")  # legacy report key
    results["serial_number"] = info.get("serial_number")
    results["is_valid"] = (
        True
        if verification["verified"] and info.get("expired") is False and info.get("not_yet_valid") is False
        else (False if info else None)
    )
    results["expired"] = info.get("expired")
    results["days_left"] = info.get("days_until_expiry")
    results["signature_algorithm"] = None  # requires the `cryptography` package
    results["key_size"] = None
    results["warnings"].append(
        "Certificate key size and signature algorithm are not exposed by the stdlib X.509 "
        "decoder, so they are reported as null instead of being guessed."
    )

    cert_ok = bool(results["certificate"])
    ct_ok = results["ct_status"] in ("ok", "empty", "not_applicable")
    if cert_ok and ct_ok and verification["verified"]:
        results["status"] = "success"
    elif cert_ok and ct_ok:
        results["status"] = "partial"  # data collected, trust not established
    elif cert_ok or results["transparency_logs"]:
        results["status"] = "partial"
    else:
        results["status"] = "unavailable"

    print(
        f"[+] Certificate analysis complete: status={results['status']}, "
        f"verified={verification['verified']}, ct_status={results['ct_status']} "
        f"({len(results['transparency_logs'])} CT entries from "
        f"{results['ct_source'] or 'no source'})"
    )
    return results


# --------------------------------------------------------------------------- #
# Backwards-compatible helpers (previously public within the module)
# --------------------------------------------------------------------------- #
def _get_ssl_certificate(target: str) -> Optional[Dict[str, Any]]:
    """Retrieve the leaf certificate. Kept for backwards compatibility."""
    try:
        host, port, _ = _split_target(target)
    except ValueError:
        return None
    probe = _probe_tls(host, port)
    leaf = probe.get("leaf")
    if not leaf:
        if probe.get("error"):
            print(f"[!] Error fetching SSL certificate: {probe['error']}")
        return None
    pem_preview = ""
    if probe.get("leaf_der"):
        try:
            pem = ssl.DER_cert_to_PEM_cert(probe["leaf_der"])
            pem_preview = pem[:200] + "... (truncated)" if len(pem) > 200 else pem
        except (ValueError, ssl.SSLError):
            pem_preview = ""
    return {
        "pem": pem_preview,
        "info": {
            **{k: v for k, v in leaf.items() if not k.endswith("_dt")},
            "verified": bool(probe.get("verified")),
            "inspection_mode": probe.get("inspection_mode"),
        },
        "source": "tls-handshake",
    }


def _get_certificate_chain(target: str) -> List[Dict[str, Any]]:
    """Retrieve the presented chain. Kept for backwards compatibility."""
    try:
        host, port, _ = _split_target(target)
    except ValueError:
        return []
    probe = _probe_tls(host, port)
    return [
        {
            "position": position,
            "subject": cert.get("subject"),
            "issuer": cert.get("issuer"),
            "valid_from": cert.get("not_before"),
            "valid_until": cert.get("not_after"),
            "serial_number": cert.get("serial_number"),
            "is_leaf": position == 0,
        }
        for position, cert in enumerate(probe.get("chain") or [])
    ]
