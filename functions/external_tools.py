"""External-tool parity layer: run the real binary when installed, otherwise the native method.

Why this exists
---------------
Most well-known OSINT tools (subfinder, httpx, nuclei, ...) are Go/Rust binaries that
are simply not installed on a typical analyst workstation.  A scan that reports
"tool missing" is a scan that silently loses a whole methodology.  This module keeps
the methodology available: every tool spec carries the same method implemented with
the repository's own modules, so the finding still gets produced - just with lower
confidence and an explicit ``mode`` of ``native``.

Design rules
------------
* One spec per tool (``TOOL_SPECS``) with an exact, documented shape.
* ``run_tool`` never raises; it always returns the result envelope described below.
* Commands are built as ``list[str]`` and executed with ``subprocess.run`` without a
  shell.  Targets are validated against a strict allowlist before they reach argv,
  so shell metacharacters, whitespace and leading dashes (argument injection) are
  rejected up front.
* Only read-only actions are wired up: no exploit, brute-force or file-writing flags.
  nmap uses a TCP connect scan on the top 100 ports with XML on stdout.
* Binary output is capped before it is returned (2000 chars of raw excerpt, 500 list
  entries) and truncation is reported in ``warnings``.
* Nothing is invented: a spec without an honest native equivalent reports
  ``status="unavailable"`` plus the concrete reason.

Native fallbacks are built on the repo's existing modules (``dns_client``,
``domain_intel``, ``network_scanner_free``, ``technology_detection``, ``whois_extended``,
``certificate_analysis_free``, ``wayback_machine_analyzer``, ...).  Every optional
import is guarded so one missing sibling module degrades a single tool, not the
module.

Result envelope (``run_tool``)
------------------------------
``status`` is one of ``ok``, ``unavailable``, ``error``, ``timeout``, ``blocked``;
``mode`` is ``binary``, ``native`` or ``None``.  ``data`` is whatever the parser (or
native collector) produced; ``raw_excerpt`` is capped evidence text.
"""

from __future__ import annotations

import html as html_lib
import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

try:
    from logger import get_logger

    logger = get_logger()
except Exception:  # pragma: no cover - logging must never block the module
    import logging

    logger = logging.getLogger("external_tools")

# Sibling modules.  Each one is optional: a broken or missing sibling must only
# disable its own tool, never break the import of this module.
try:
    import dns_client
except Exception:  # pragma: no cover - dependency probe
    dns_client = None

try:
    import domain_intel
except Exception:  # pragma: no cover - dependency probe
    domain_intel = None

try:
    import network_scanner_free
except Exception:  # pragma: no cover - dependency probe
    network_scanner_free = None

try:
    import technology_detection
except Exception:  # pragma: no cover - dependency probe
    technology_detection = None

try:
    import detect_waf
except Exception:  # pragma: no cover - dependency probe
    detect_waf = None

try:
    import certificate_analysis_free
except Exception:  # pragma: no cover - dependency probe
    certificate_analysis_free = None

try:
    import whois_extended
except Exception:  # pragma: no cover - dependency probe
    whois_extended = None

try:
    import wayback_machine_analyzer
except Exception:  # pragma: no cover - dependency probe
    wayback_machine_analyzer = None

try:
    import js_endpoint_scanner
except Exception:  # pragma: no cover - dependency probe
    js_endpoint_scanner = None

try:
    import web_crawler
except Exception:  # pragma: no cover - dependency probe
    web_crawler = None

try:
    import subdomain_takeover_scanner
except Exception:  # pragma: no cover - dependency probe
    subdomain_takeover_scanner = None

try:
    import dns_enum_advanced
except Exception:  # pragma: no cover - dependency probe
    dns_enum_advanced = None

try:
    import enumerate_directories_optimized
except Exception:  # pragma: no cover - dependency probe
    enumerate_directories_optimized = None

try:
    import extract_forensic_details
except Exception:  # pragma: no cover - dependency probe
    extract_forensic_details = None

try:
    import google_dorking_osint
except Exception:  # pragma: no cover - dependency probe
    google_dorking_osint = None

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_TARGET_CHARS = 253
MAX_LIST_ITEMS = 500
RAW_EXCERPT_CHARS = 2000

# Read-only, unprivileged nmap top-100 TCP port list (the same set nmap's
# --top-ports 100 uses).  Shared by nmap and naabu so both modes scan the same
# surface.
TOP_100_PORTS: Tuple[int, ...] = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
    5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
    8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
    49153, 49154, 49155, 49156, 49157,
)

_TARGET_ALLOWED = re.compile(r"\A[A-Za-z0-9._:/@-]+\Z")
_HOST_LABEL = re.compile(r"\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
_VERSION_TOKEN = re.compile(r"\d+\.\d+")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HTTP_URL_RE = re.compile(r"\Ahttps?://", re.IGNORECASE)

DNS_RECORD_TYPES: Tuple[str, ...] = (
    "A", "AAAA", "CNAME", "NS", "TXT", "MX", "CAA", "SOA", "SRV", "PTR",
)

_UA = {"User-Agent": "IntelCore-OSINT/2.0 (external_tools)"}
_DOH_BUDGET = 25
_VERSION_CACHE: Dict[str, Optional[str]] = {}
_IDENTITY_CACHE: Dict[str, bool] = {}

# Lines that carry a dotted number but are not a version banner.  nslookup, for
# example, answers "--version" with its resolver address ("Address: 192.168.1.1"),
# which must not be reported as a version string.
_VERSION_LINE_DENY = (
    "address", "server:", "default server", "name:", "non-authoritative",
    "usage", "error", "syntax", "option",
)


# ---------------------------------------------------------------------------
# Generic helpers: validation, normalisation, capping, subprocess
# ---------------------------------------------------------------------------

def validate_target(target: Any) -> Tuple[bool, str]:
    """Validate a target before it can become argv.

    Returns ``(True, "")`` when usable, otherwise ``(False, reason)``.

    Rejects: non-strings, empty strings, anything over 253 characters, any
    whitespace, any character outside ``[A-Za-z0-9._:/@-]`` (which covers shell
    metacharacters such as ``; | & $ ` > < ( )`` and quotes) and any value that
    starts with ``-`` (argument injection into the tool's option parser).
    """
    if not isinstance(target, str):
        return False, "target must be a string"
    value = target.strip()
    if not value:
        return False, "target is empty"
    if len(value) > MAX_TARGET_CHARS:
        return False, "target is longer than %d characters" % MAX_TARGET_CHARS
    if value.startswith("-"):
        return False, "target must not start with '-' (argument injection)"
    if not _TARGET_ALLOWED.match(value):
        return False, "target contains a character outside [A-Za-z0-9._:/@-]"
    return True, ""


def _strip_scheme(value: str) -> str:
    text = value.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    text = text.split("?", 1)[0]
    text = text.split("#", 1)[0]
    return text


def _host_of(target: str) -> str:
    """Return a bare host (no scheme/path/port) for argv placement."""
    host = _strip_scheme(target)
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    host = host.strip().strip("[]").rstrip(".").lower()
    if host.count(":") == 1:
        head, _, tail = host.rpartition(":")
        if tail.isdigit():
            host = head
    return host


def _domain_of(target: str) -> str:
    """Alias kept explicit: a domain target is the bare host."""
    return _host_of(target)


def _endpoint_of(target: str, default_port: int = 443) -> Tuple[str, int]:
    """Return (host, port) for TLS tools that accept ``host:port``."""
    raw = _strip_scheme(target)
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    return _split_host_port(raw, default_port)


def _url_of(target: str) -> str:
    """Return an absolute http(s) URL for URL-accepting tools."""
    text = target.strip()
    if "://" in text:
        return text
    return "https://" + text.lstrip("/")


def _split_host_port(host: str, default_port: int = 443) -> Tuple[str, int]:
    """Split ``host:port`` while leaving bare IPv6 literals alone."""
    value = host.strip()
    if value.startswith("["):
        end = value.find("]")
        if end != -1:
            inner = value[1:end]
            rest = value[end + 1:]
            if rest.startswith(":"):
                port_text = rest[1:]
                if port_text.isdigit():
                    return inner, int(port_text)
            return inner, default_port
    if value.count(":") == 1:
        head, _, tail = value.rpartition(":")
        if tail.isdigit():
            return head, int(tail)
    return value, default_port


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _same_host(url: str, host: str) -> bool:
    try:
        netloc = urlparse(url).netloc.lower()
    except ValueError:
        return False
    netloc = netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc
    return netloc == host or netloc.endswith("." + host)


def _excerpt(text: Any, limit: int = RAW_EXCERPT_CHARS) -> str:
    """Cap arbitrary evidence text at exactly ``limit`` characters."""
    if text is None:
        return ""
    if not isinstance(text, str):
        try:
            text = str(text)
        except Exception:
            return ""
    if len(text) <= limit:
        return text
    marker = "...[truncated]"
    head = max(0, limit - len(marker))
    return text[:head] + marker


def _to_json_text(value: Any) -> str:
    try:
        return json.dumps(value, default=str, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        return ""


def _cap_lists(value: Any, counter: List[int], limit: int = MAX_LIST_ITEMS,
               depth: int = 0) -> Any:
    """Recursively cap list lengths, counting how many entries were dropped."""
    if depth > 8:
        return value
    if isinstance(value, dict):
        return {
            key: _cap_lists(item, counter, limit, depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        kept = list(value[:limit])
        counter[0] += max(0, len(value) - limit)
        return [_cap_lists(item, counter, limit, depth + 1) for item in kept]
    return value


def _cap_data(value: Any) -> Tuple[Any, int]:
    counter = [0]
    capped = _cap_lists(value, counter)
    return capped, counter[0]


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _which(binary: Optional[str]) -> Optional[str]:
    if not binary or not isinstance(binary, str):
        return None
    try:
        return shutil.which(binary)
    except (OSError, ValueError):
        return None


def _exec(command: List[str], timeout: int,
          stdin_data: Optional[str] = None) -> Dict[str, Any]:
    """Run ``command`` (a list) without a shell and capture its output.

    ``subprocess.run`` is only ever called with a list, ``shell=False`` and an
    explicit timeout.  stdin is closed unless ``stdin_data`` is supplied (used by
    tools such as waybackurls that read targets from stdin).
    """
    outcome: Dict[str, Any] = {
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "error": None,
    }
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
        "shell": False,
    }
    if stdin_data is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = stdin_data
    try:
        proc = subprocess.run(command, **kwargs)
    except subprocess.TimeoutExpired as exc:
        outcome["timed_out"] = True
        outcome["stdout"] = _as_text(exc.stdout)
        outcome["stderr"] = _as_text(exc.stderr)
        outcome["error"] = "timed out after %ss" % timeout
        return outcome
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        outcome["error"] = str(exc)
        return outcome
    outcome["exit_code"] = proc.returncode
    outcome["stdout"] = proc.stdout or ""
    outcome["stderr"] = proc.stderr or ""
    return outcome


def _tool_version(path: Optional[str]) -> Optional[str]:
    """Best-effort version string for an installed binary, or None."""
    if not path:
        return None
    cached = _VERSION_CACHE.get(path)
    if path in _VERSION_CACHE:
        return cached
    version: Optional[str] = None
    for flag in ("--version", "-version"):
        outcome = _exec([path, flag], 8)
        if outcome["timed_out"] or outcome["error"]:
            continue
        text = "%s\n%s" % (outcome["stdout"], outcome["stderr"])
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            lowered = line.lower()
            if lowered.startswith(_VERSION_LINE_DENY):
                continue
            if _VERSION_TOKEN.search(line):
                version = line[:160]
                break
        if version:
            break
    _VERSION_CACHE[path] = version
    return version


def _identity_ok(spec: Dict[str, Any], path: str) -> bool:
    """Check that ``path`` really is the expected tool, not a same-named program.

    Optional ``binary_hints`` on a spec list substrings that the tool's own version
    banner must contain.  This exists because generic names collide in practice:
    a pip-installed Python ``httpx`` client shadows projectdiscovery's ``httpx``,
    and running the wrong program would silently change the methodology.
    """
    hints = tuple(str(hint) for hint in (spec.get("binary_hints") or ()))
    if not hints:
        return True
    cached = _IDENTITY_CACHE.get(path)
    if cached is not None:
        return cached
    text = ""
    for flag in ("--version", "-version"):
        outcome = _exec([path, flag], 8)
        if outcome["timed_out"] or outcome["error"]:
            continue
        text += _as_text(outcome["stdout"]) + _as_text(outcome["stderr"])
    lowered = text.lower()
    matches = any(hint.lower() in lowered for hint in hints)
    _IDENTITY_CACHE[path] = matches
    return matches


def _binary_state(spec: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return (path, version) only when the expected binary is present and identified."""
    path = _which(spec.get("binary"))
    if path is None:
        return None, None
    if not _identity_ok(spec, path):
        return None, None
    return path, _tool_version(path)


def _native_ok(data: Any, warnings: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"status": "ok", "data": data, "warnings": list(warnings or []), "error": None}


def _native_fail(message: str, warnings: Optional[List[str]] = None,
                 status: str = "error") -> Dict[str, Any]:
    items = list(warnings or [])
    items.append(message)
    return {"status": status, "data": None, "warnings": items, "error": message}


# ---------------------------------------------------------------------------
# Pure parsers (unit-tested against fixtures, independent of any binary)
# ---------------------------------------------------------------------------

def parse_subfinder(text: str) -> List[str]:
    """Parse subfinder/amass plain hostname output into sorted unique hostnames."""
    seen = set()
    for line in (text or "").splitlines():
        host = line.strip().lower().rstrip(".")
        if not host or " " in host or "/" in host or "@" in host:
            continue
        if host.startswith("*."):
            host = host[2:]
        labels = host.split(".")
        if len(labels) < 2:
            continue
        if all(_HOST_LABEL.match(label) for label in labels):
            seen.add(host)
        if len(seen) >= MAX_LIST_ITEMS:
            break
    return sorted(seen)


def parse_httpx_jsonl(text: str) -> List[Dict[str, Any]]:
    """Parse projectdiscovery httpx ``-json`` output (one JSON object per line)."""
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("input") or ""
        url = str(url).strip()
        if not url:
            continue

        tech = item.get("tech")
        if isinstance(tech, str):
            tech_list = [part.strip() for part in tech.split(",") if part.strip()]
        elif isinstance(tech, (list, tuple)):
            tech_list = [str(part) for part in tech if str(part).strip()]
        else:
            tech_list = []

        raw_status = item.get("status_code", item.get("status"))
        try:
            status = int(raw_status) if raw_status is not None else None
        except (TypeError, ValueError):
            status = None

        raw_length = item.get("content_length", item.get("content-length"))
        try:
            content_length = int(raw_length) if raw_length is not None else None
        except (TypeError, ValueError):
            content_length = None

        title = item.get("title")
        title = str(title) if title not in (None, "") else None
        server = item.get("webserver") or item.get("server") or None
        if server is not None:
            server = str(server)

        results.append({
            "url": url,
            "status": status,
            "title": title,
            "tech": tech_list,
            "server": server,
            "content_length": content_length,
        })
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_nmap_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parse nmap ``-oX -`` XML into port records.

    Returns one dict per ``<port>`` element:
    ``{port, protocol, state, service, version}``.  Raises ``ValueError`` when the
    document is not parsable XML (callers turn that into a warning, never a
    silent empty result).
    """
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError("invalid nmap XML: %s" % exc)

    ports: List[Dict[str, Any]] = []
    for host in root.iter("host"):
        for port_el in host.findall("./ports/port"):
            raw_port = port_el.get("portid")
            try:
                port_number = int(raw_port) if raw_port is not None else None
            except (TypeError, ValueError):
                continue
            if port_number is None:
                continue
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            state = (state_el.get("state") if state_el is not None else None) or "unknown"
            service = (service_el.get("name") if service_el is not None else None) or ""
            product = (service_el.get("product") if service_el is not None else None) or ""
            version = (service_el.get("version") if service_el is not None else None) or ""
            version_text = " ".join(part for part in (product, version) if part)
            ports.append({
                "port": port_number,
                "protocol": port_el.get("protocol") or "tcp",
                "state": state,
                "service": service,
                "version": version_text,
            })
            if len(ports) >= MAX_LIST_ITEMS:
                return ports
    return ports


def parse_nuclei_jsonl(text: str) -> List[Dict[str, Any]]:
    """Parse nuclei ``-jsonl`` findings into flat records."""
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        info = item.get("info")
        if not isinstance(info, dict):
            info = {}
        template = (item.get("template-id") or item.get("templateID")
                    or item.get("template") or "")
        matched = (item.get("matched-at") or item.get("matched")
                   or item.get("matched_at") or "")
        results.append({
            "template": str(template),
            "severity": str(info.get("severity") or "").lower(),
            "name": str(info.get("name") or ""),
            "matched_at": str(matched),
            "host": str(item.get("host") or ""),
        })
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_url_lines(text: str) -> List[str]:
    """Parse gau/waybackurls/katana URL-per-line output into sorted unique URLs."""
    seen = set()
    for line in (text or "").splitlines():
        url = line.strip()
        if not url or not _HTTP_URL_RE.match(url):
            continue
        if any(char.isspace() for char in url):
            continue
        scheme, rest = url.split("://", 1)
        lowered = scheme.lower() + "://" + rest
        seen.add(lowered)
        if len(seen) >= MAX_LIST_ITEMS:
            break
    return sorted(seen)


def parse_wafw00f(text: str) -> Dict[str, Any]:
    """Interpret wafw00f's console output.

    Returns ``{"detected": bool, "waf": str|None}``.  When wafw00f only says a
    WAF exists without naming it, ``waf`` stays ``None`` rather than being guessed.
    """
    body = text or ""
    lowered = body.lower()

    if "is behind a waf" in lowered or "is behind *some* waf" in lowered:
        return {"detected": True, "waf": None}

    # wafw00f prints "The site <url> is behind <Name> (<vendor>) WAF." - take the
    # sentence fragment and clean it rather than stopping at the first " WAF".
    behind = re.search(r"is behind\s+([^\r\n.]+)", body, re.IGNORECASE)
    if behind:
        candidate = _clean_waf_name(behind.group(1))
        if candidate:
            return {"detected": True, "waf": candidate}

    if "no waf detected" in lowered or "waf not detected" in lowered:
        return {"detected": False, "waf": None}

    return {"detected": False, "waf": None}


def _clean_waf_name(raw: str) -> Optional[str]:
    name = re.sub(r"\s+WAF$", "", str(raw or "").strip(), flags=re.IGNORECASE)
    name = name.strip().strip(".").strip()
    if "(" in name:
        head = name.split("(", 1)[0].strip()
        if head:
            name = head
    name = re.sub(r"\s+", " ", name).strip()
    if not name or name.lower() in ("a", "an", "the"):
        return None
    return name[:120]


def parse_dnsx_records(text: str) -> List[Dict[str, Any]]:
    """Parse dnsx output lines such as ``example.com [A] [93.184.216.34]``."""
    pattern = re.compile(r"\A(\S+)\s+\[([A-Za-z0-9]+)\]\s+\[?(.*?)\]?\s*$")
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        match = pattern.match(line)
        if not match:
            continue
        results.append({
            "host": match.group(1).strip().lower().rstrip("."),
            "type": match.group(2).upper(),
            "value": match.group(3).strip(),
        })
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_dig_answer(text: str) -> List[Dict[str, Any]]:
    """Parse ``dig +noall +answer`` output into name/ttl/type/value records."""
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        if len(parts) >= 5 and parts[3].upper() in DNS_RECORD_TYPES:
            results.append({
                "name": parts[0].rstrip("."),
                "ttl": parts[1],
                "type": parts[3].upper(),
                "value": " ".join(parts[4:]),
            })
        else:
            results.append({"name": "", "ttl": "", "type": "", "value": line})
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_nslookup(text: str) -> Dict[str, List[str]]:
    """Parse nslookup output into ``{"names": [...], "addresses": [...]}``.

    The stub resolver's own address from the ``Server:``/``Address:`` preamble is
    skipped so it is not reported as a target address.
    """
    names: List[str] = []
    addresses: List[str] = []
    in_server_block = False
    in_addresses = False
    for raw_line in (text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            in_server_block = False
            in_addresses = False
            continue
        lowered = stripped.lower()
        if lowered.startswith("server:"):
            in_server_block = True
            in_addresses = False
            continue
        name_match = re.match(r"Name:\s*(\S+)", stripped, re.IGNORECASE)
        if name_match:
            host = name_match.group(1).rstrip(".").lower()
            if host and host not in names:
                names.append(host)
            in_addresses = False
            in_server_block = False
            continue
        address_match = re.match(r"Address(?:es)?:\s*(.+)$", stripped, re.IGNORECASE)
        if address_match:
            if in_server_block:
                continue
            values = address_match.group(1).split()
            for value in values:
                if value and value not in addresses:
                    addresses.append(value)
            in_addresses = True
            continue
        if in_addresses and re.match(r"\A[0-9A-Fa-f:.]{2,45}\Z", stripped):
            if stripped not in addresses:
                addresses.append(stripped)
            continue
        in_addresses = False
    return {"names": names, "addresses": addresses}


def parse_host_port_lines(text: str) -> List[Dict[str, Any]]:
    """Parse naabu's ``host:port`` lines into ``{host, port}`` records."""
    results: List[Dict[str, Any]] = []
    seen = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        host, separator, port_text = line.rpartition(":")
        if not separator:
            continue
        port_text = port_text.strip()
        if not port_text.isdigit():
            continue
        host = host.strip().strip("[]").lower()
        key = (host, port_text)
        if not host or key in seen:
            continue
        seen.add(key)
        results.append({"host": host, "port": int(port_text)})
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_whatweb(text: str) -> List[Dict[str, Any]]:
    """Parse whatweb's ``url [status] Plugin[value], ...`` lines."""
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        url, _, rest = line.partition(" ")
        status = None
        status_match = re.match(r"\[([^\]]+)\]", rest.strip())
        if status_match and any(char.isdigit() for char in status_match.group(1)):
            status = status_match.group(1)
        tags = dict(re.findall(r"([A-Za-z0-9_-]+)\[([^\]]*)\]", rest))
        results.append({"url": url, "status": status, "tech": tags})
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_sslscan(text: str) -> Dict[str, Any]:
    """Summarise sslscan console output (protocols, cipher count, certificate)."""
    enabled: List[str] = []
    disabled: List[str] = []
    cipher_count = 0
    heartbleed: Optional[bool] = None
    subject: Optional[str] = None
    issuer: Optional[str] = None
    for line in (text or "").splitlines():
        stripped = line.strip()
        version_match = re.match(
            r"(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1\.2|TLSv1\.3)\s+(enabled|disabled)$",
            stripped, re.IGNORECASE,
        )
        if version_match:
            label = version_match.group(1)
            if version_match.group(2).lower() == "enabled":
                enabled.append(label)
            else:
                disabled.append(label)
            continue
        if stripped.lower().startswith("accepted "):
            cipher_count += 1
            continue
        if "heartbleed" in stripped.lower():
            lowered = stripped.lower()
            if "not vulnerable" in lowered:
                heartbleed = False
            elif "vulnerable" in lowered:
                heartbleed = True
            continue
        subject_match = re.match(r"Subject:\s*(.+)$", stripped, re.IGNORECASE)
        if subject_match:
            subject = subject_match.group(1).strip()
            continue
        issuer_match = re.match(r"Issuer:\s*(.+)$", stripped, re.IGNORECASE)
        if issuer_match:
            issuer = issuer_match.group(1).strip()
    return {
        "enabled_protocols": enabled,
        "disabled_protocols": disabled,
        "cipher_count": cipher_count,
        "heartbleed": heartbleed,
        "subject": subject,
        "issuer": issuer,
    }


def parse_openssl_s_client(text: str) -> Dict[str, Any]:
    """Extract the s_client fields an analyst cares about from openssl output."""
    data: Dict[str, Any] = {
        "subject": None,
        "issuer": None,
        "protocol": None,
        "cipher": None,
        "verify_return_code": None,
        "verify_error": None,
    }
    for line in (text or "").splitlines():
        stripped = line.strip()
        subject_match = re.match(r"subject\s*=\s*(.+)$", stripped, re.IGNORECASE)
        if subject_match:
            data["subject"] = subject_match.group(1).strip()
            continue
        issuer_match = re.match(r"issuer\s*=\s*(.+)$", stripped, re.IGNORECASE)
        if issuer_match:
            data["issuer"] = issuer_match.group(1).strip()
            continue
        protocol_match = re.match(r"(?:Protocol|Protocol version)\s*:\s*(.+)$",
                                 stripped, re.IGNORECASE)
        if protocol_match:
            data["protocol"] = protocol_match.group(1).strip()
            continue
        cipher_match = re.match(r"Cipher(?: is)?\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if cipher_match:
            data["cipher"] = cipher_match.group(1).strip()
            continue
        verify_match = re.match(r"Verify return code\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if verify_match:
            data["verify_return_code"] = verify_match.group(1).strip()
            continue
        error_match = re.match(r"Verification error\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if error_match:
            data["verify_error"] = error_match.group(1).strip()
    return data


def parse_whois_text(text: str) -> Dict[str, Any]:
    """Flatten raw WHOIS text into ``{lowercase_field: first_value}``."""
    fields: Dict[str, Any] = {}
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("%") or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        fields.setdefault(key, value)
        if len(fields) >= 200:
            break
    return fields


def parse_emails(text: str) -> List[str]:
    """Extract sorted unique email addresses from arbitrary text."""
    found = set()
    for match in _EMAIL_RE.finditer(text or ""):
        email = match.group(0).strip(".").strip().lower()
        if email:
            found.add(email)
        if len(found) >= MAX_LIST_ITEMS:
            break
    return sorted(found)


def parse_subzy(text: str) -> List[Dict[str, Any]]:
    """Parse subzy-style takeover verdicts (``[VULNERABLE] sub.example.com``)."""
    results: List[Dict[str, Any]] = []
    labelled = re.compile(
        r"\A\[(VULNERABLE|NOT VULNERABLE|POSSIBLE|ERROR|TIMEOUT)\]\s+(\S+)",
        re.IGNORECASE,
    )
    hostname = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)"
                          r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+")
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = labelled.match(stripped)
        if match:
            status = match.group(1).upper()
            results.append({
                "subdomain": match.group(2).strip().lower().rstrip("."),
                "status": status,
                "vulnerable": status == "VULNERABLE",
            })
            continue
        lowered = stripped.lower()
        if "vulnerable" in lowered or "takeover" in lowered:
            host_match = hostname.search(stripped)
            if host_match:
                subdomain = host_match.group(0).lower()
                negative = "not vulnerable" in lowered or "no takeover" in lowered
                positive = ("vulnerable" in lowered or "takeover" in lowered) and not negative
                results.append({
                    "subdomain": subdomain,
                    "status": "VULNERABLE" if positive else "NOT VULNERABLE",
                    "vulnerable": positive,
                })
        if len(results) >= MAX_LIST_ITEMS:
            break
    return results


def parse_dnsrecon(text: str) -> List[Dict[str, Any]]:
    """Parse dnsrecon standard-scan record lines into ``{type, name, value}``."""
    results: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped.startswith(("[*]", "[+]", "[-]")):
            continue
        body = stripped[3:].strip()
        parts = body.split()
        if len(parts) >= 3 and parts[0].upper() in DNS_RECORD_TYPES:
            results.append({
                "type": parts[0].upper(),
                "name": parts[1].rstrip("."),
                "value": " ".join(parts[2:]),
            })
            if len(results) >= MAX_LIST_ITEMS:
                break
    return results


# ---------------------------------------------------------------------------
# Native fallbacks
# ---------------------------------------------------------------------------

def _collect_dns_records(host: str) -> Tuple[Dict[str, Any], List[str]]:
    """Collect typed DNS records through ``dns_client``; returns (records, warnings)."""
    records: Dict[str, Any] = {}
    warnings: List[str] = []
    getters = (
        ("A", "a_records"),
        ("AAAA", "aaaa_records"),
        ("CNAME", "cname_records"),
        ("NS", "ns_records"),
        ("TXT", "txt_records"),
        ("MX", "mx_records"),
        ("CAA", "caa_records"),
    )
    for record_type, attribute in getters:
        getter = getattr(dns_client, attribute, None)
        if not callable(getter):
            continue
        try:
            records[record_type] = getter(host)
        except Exception as exc:
            records[record_type] = []
            warnings.append("dns_client.%s failed: %s" % (attribute, exc))
    soa_getter = getattr(dns_client, "soa_record", None)
    if callable(soa_getter):
        try:
            soa = soa_getter(host)
            records["SOA"] = [soa] if soa else []
        except Exception as exc:
            records["SOA"] = []
            warnings.append("dns_client.soa_record failed: %s" % exc)
    return records, warnings


def _native_subfinder(target: str, timeout: int) -> Dict[str, Any]:
    if domain_intel is None:
        return _native_fail("domain_intel module unavailable; passive subdomains cannot be collected",
                            status="unavailable")
    domain = _domain_of(target)
    warnings: List[str] = []
    budget = max(5, min(int(timeout), _DOH_BUDGET))
    subdomains = set()
    source = None
    try:
        ct = domain_intel.crt_sh_subdomains(domain, timeout=budget)
    except Exception as exc:
        ct = {"status": "unavailable", "error": str(exc), "subdomains": []}
    if ct.get("status") == "unavailable":
        warnings.append("certificate transparency unavailable (%s); subdomain list may be incomplete"
                        % ct.get("error"))
    source = ct.get("source")
    subdomains.update(ct.get("subdomains") or [])

    resolved: List[Dict[str, Any]] = []
    if dns_client is not None:
        for host in sorted(subdomains)[:40]:
            try:
                ips = dns_client.a_records(host)
            except Exception as exc:
                ips = []
                warnings.append("A lookup failed for %s: %s" % (host, exc))
            resolved.append({"host": host, "a": list(ips)[:4]})
    else:
        warnings.append("dns_client module unavailable; resolution skipped")

    data = {
        "domain": domain,
        "subdomains": sorted(subdomains)[:MAX_LIST_ITEMS],
        "subdomain_count": len(subdomains),
        "resolved": resolved,
        "source": source,
    }
    if not subdomains:
        warnings.append("no subdomains returned by passive sources for %s" % domain)
    return _native_ok(data, warnings)


def _native_amass(target: str, timeout: int) -> Dict[str, Any]:
    domain = _domain_of(target)
    warnings: List[str] = []
    subdomains = set()
    nameservers: List[str] = []
    soa: Optional[Dict[str, Any]] = None
    budget = max(5, min(int(timeout), _DOH_BUDGET))

    if domain_intel is not None:
        try:
            ct = domain_intel.crt_sh_subdomains(domain, timeout=budget)
        except Exception as exc:
            ct = {"status": "unavailable", "error": str(exc), "subdomains": []}
        if ct.get("status") == "unavailable":
            warnings.append("certificate transparency unavailable (%s)" % ct.get("error"))
        subdomains.update(ct.get("subdomains") or [])
    else:
        warnings.append("domain_intel module unavailable; CT subdomains skipped")

    if dns_client is not None:
        try:
            nameservers = list(dns_client.ns_records(domain))
        except Exception as exc:
            warnings.append("NS lookup failed: %s" % exc)
        try:
            soa = dns_client.soa_record(domain)
        except Exception as exc:
            warnings.append("SOA lookup failed: %s" % exc)
    else:
        warnings.append("dns_client module unavailable; NS/SOA skipped")

    if not subdomains and not nameservers:
        return _native_fail(
            "passive sources returned no subdomains or nameservers for %s" % domain,
            warnings=warnings, status="unavailable",
        )

    data = {
        "domain": domain,
        "subdomains": sorted(subdomains)[:MAX_LIST_ITEMS],
        "subdomain_count": len(subdomains),
        "nameservers": nameservers[:50],
        "soa": soa,
    }
    return _native_ok(data, warnings)


def _native_dnsx(target: str, timeout: int) -> Dict[str, Any]:
    if dns_client is None:
        return _native_fail("dns_client module unavailable; typed DNS records cannot be resolved",
                            status="unavailable")
    host = _domain_of(target)
    records, warnings = _collect_dns_records(host)
    data = {
        "target": host,
        "records": records,
        "record_types": sorted(records.keys()),
        "answer_count": sum(len(value) for value in records.values() if isinstance(value, list)),
    }
    if not data["answer_count"]:
        warnings.append("every record type came back empty: NXDOMAIN, no data, or unresolvable target")
    return _native_ok(data, warnings)


def _native_dig(target: str, timeout: int) -> Dict[str, Any]:
    if dns_client is None:
        return _native_fail("dns_client module unavailable; DNS records cannot be resolved",
                            status="unavailable")
    host = _domain_of(target)
    records, warnings = _collect_dns_records(host)
    reverse: List[str] = []
    if _is_ip(host):
        try:
            reverse = list(dns_client.ptr_records(host))
        except Exception as exc:
            warnings.append("PTR lookup failed: %s" % exc)
    data = {
        "target": host,
        "records": records,
        "reverse": reverse,
        "answer_count": sum(len(value) for value in records.values() if isinstance(value, list)),
    }
    if not data["answer_count"] and not reverse:
        warnings.append("every record type came back empty: NXDOMAIN, no data, or unresolvable target")
    return _native_ok(data, warnings)


def _native_nslookup(target: str, timeout: int) -> Dict[str, Any]:
    if dns_client is None:
        return _native_fail("dns_client module unavailable; name resolution is not possible",
                            status="unavailable")
    host = _domain_of(target)
    warnings: List[str] = []
    a_values: List[str] = []
    ptr_values: List[str] = []
    try:
        a_values = list(dns_client.a_records(host))
    except Exception as exc:
        warnings.append("A lookup failed: %s" % exc)
    if _is_ip(host):
        try:
            ptr_values = list(dns_client.ptr_records(host))
        except Exception as exc:
            warnings.append("PTR lookup failed: %s" % exc)
    data = {
        "target": host,
        "name": host,
        "a": a_values,
        "ptr": ptr_values,
        "forward_confirmed": bool(a_values),
    }
    if not a_values and not ptr_values:
        warnings.append("no A or PTR answer: the name may not exist or resolvers were unreachable")
    return _native_ok(data, warnings)


def _top_port_scan(target: str, timeout: int) -> Tuple[Optional[List[Dict[str, Any]]], List[str]]:
    """TCP connect scan of TOP_100_PORTS through ``network_scanner_free``."""
    if network_scanner_free is None:
        return None, ["network_scanner_free module unavailable; ports cannot be scanned natively"]
    host = _host_of(target)
    warnings: List[str] = []
    port_list = ",".join(str(port) for port in TOP_100_PORTS)
    try:
        result = network_scanner_free.network_scanner_free(host, port_range=port_list, timeout=2)
    except Exception as exc:
        return None, ["native port scan failed: %s" % exc]
    if not isinstance(result, dict) or result.get("status") != "success":
        message = ""
        if isinstance(result, dict):
            message = result.get("message") or result.get("error") or ""
        return None, ["native port scan failed: %s" % (message or "unknown error")]

    services = result.get("services") or {}
    ports: List[Dict[str, Any]] = []
    for port in result.get("open_ports") or []:
        try:
            port_number = int(port)
        except (TypeError, ValueError):
            continue
        info = services.get(port) or {}
        ports.append({
            "port": port_number,
            "protocol": "tcp",
            "state": "open",
            "service": str(info.get("detected_service") or ""),
            "version": "",
        })
    ports.sort(key=lambda item: item["port"])
    warnings.append("native scan is a TCP connect scan of a fixed top-100 TCP port list")
    details = result.get("scan_details") or {}
    if details.get("ports_scanned") is not None:
        warnings.append("ports scanned: %s" % details.get("ports_scanned"))
    return ports, warnings


def _native_nmap(target: str, timeout: int) -> Dict[str, Any]:
    ports, warnings = _top_port_scan(target, timeout)
    if ports is None:
        return _native_fail(warnings[0] if warnings else "native port scan failed",
                            warnings=warnings[1:], status="error")
    return _native_ok(ports, warnings)


def _native_naabu(target: str, timeout: int) -> Dict[str, Any]:
    host = _host_of(target)
    ports, warnings = _top_port_scan(target, timeout)
    if ports is None:
        return _native_fail(warnings[0] if warnings else "native port scan failed",
                            warnings=warnings[1:], status="error")
    data = [{"host": host, "port": item["port"]} for item in ports]
    warnings.append("naabu reports ports only; service detection is done by nmap or the native scanner")
    return _native_ok(data, warnings)


def _html_title(body: str) -> Optional[str]:
    if not body:
        return None
    match = _TITLE_RE.search(body)
    if not match:
        return None
    title = html_lib.unescape(match.group(1))
    title = re.sub(r"\s+", " ", title).strip()
    return title[:200] or None


def _native_httpx(target: str, timeout: int) -> Dict[str, Any]:
    url = _url_of(target)
    budget = max(3, min(int(timeout), 20))
    try:
        response = requests.get(url, headers=_UA, timeout=budget, allow_redirects=True)
    except requests.RequestException as exc:
        return _native_fail("native HTTP probe failed for %s: %s" % (url, exc))
    body = response.text or ""
    data = {
        "url": url,
        "final_url": response.url,
        "status": response.status_code,
        "title": _html_title(body),
        "server": response.headers.get("Server"),
        "content_type": response.headers.get("Content-Type"),
        "content_length": len(response.content or b""),
        "redirects": len(response.history or []),
        "tech": [],
    }
    warnings: List[str] = []
    if not data["title"]:
        warnings.append("no HTML title found in the response body")
    return _native_ok(data, warnings)


def _native_whatweb(target: str, timeout: int) -> Dict[str, Any]:
    if technology_detection is None:
        return _native_fail("technology_detection module unavailable", status="unavailable")
    try:
        result = technology_detection.technology_detection(target)
    except Exception as exc:
        return _native_fail("technology detection failed: %s" % exc)
    if not isinstance(result, dict) or result.get("status") == "error":
        message = ""
        if isinstance(result, dict):
            message = result.get("message") or result.get("error") or ""
        return _native_fail("technology detection failed: %s" % (message or "unknown error"))
    data = {
        "target": result.get("target") or target,
        "technologies": result.get("technologies") or {},
        "technologies_count": result.get("technologies_count"),
        "headers": result.get("headers") or {},
    }
    warnings: List[str] = []
    if not data["technologies_count"]:
        warnings.append("no technology fingerprint matched; absence is not proof the stack is minimal")
    return _native_ok(data, warnings)


def _native_wafw00f(target: str, timeout: int) -> Dict[str, Any]:
    if detect_waf is None:
        return _native_fail("detect_waf module unavailable", status="unavailable")
    host = _domain_of(target)
    try:
        result = detect_waf.detect_waf(host, [])
    except Exception as exc:
        return _native_fail("WAF detection failed: %s" % exc)
    if not isinstance(result, dict) or result.get("status") != "success":
        return _native_fail("WAF detection returned no usable result")
    rows = result.get("results") or []
    first = rows[0] if rows else {}
    waf_name = first.get("waf_name")
    if waf_name in (None, "", "None Detected"):
        waf_name = None
    data = {
        "target": host,
        "detected": bool(first.get("has_waf")),
        "waf": waf_name,
        "results": rows,
    }
    warnings = [
        "native detector combines passive header fingerprints with a single harmless "
        "provocation request; the binary performs a wider signature sweep"
    ]
    return _native_ok(data, warnings)


def _certificate_native(target: str, timeout: int) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    if certificate_analysis_free is None:
        return None, ["certificate_analysis_free module unavailable"]
    try:
        result = certificate_analysis_free.certificate_analysis_free(target)
    except Exception as exc:
        return None, ["certificate analysis failed: %s" % exc]
    if not isinstance(result, dict):
        return None, ["certificate analysis returned no result"]
    warnings = list(result.get("warnings") or [])
    if result.get("status") not in ("ok", "completed", "success"):
        error = result.get("error") or result.get("message") or "no certificate retrieved"
        return None, warnings + ["certificate analysis: %s" % error]
    return result, warnings


def _native_sslscan(target: str, timeout: int) -> Dict[str, Any]:
    result, warnings = _certificate_native(target, timeout)
    if result is None:
        return _native_fail(warnings[-1] if warnings else "certificate analysis unavailable",
                            warnings=warnings[:-1] if warnings else [], status="error")
    verification = result.get("verification") or {}
    cert = result.get("certificate") or {}
    data = {
        "target": result.get("host") or _host_of(target),
        "port": result.get("port"),
        "tls_version": verification.get("tls_version"),
        "tls_cipher": verification.get("tls_cipher"),
        "cipher_bits": verification.get("tls_cipher_bits"),
        "verified": verification.get("verified"),
        "verify_reason": verification.get("verify_reason"),
        "chain_length": verification.get("chain_length"),
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "not_before": cert.get("valid_from") or cert.get("not_before"),
        "not_after": cert.get("valid_until") or cert.get("not_after"),
        "san": list(cert.get("san") or [])[:100],
        "issues": list(result.get("issues") or [])[:50],
    }
    warnings.append("native path reports the negotiated protocol and cipher of one handshake, "
                    "not the full cipher matrix sslscan enumerates")
    return _native_ok(data, warnings)


def _native_openssl(target: str, timeout: int) -> Dict[str, Any]:
    result, warnings = _certificate_native(target, timeout)
    if result is None:
        return _native_fail(warnings[-1] if warnings else "certificate analysis unavailable",
                            warnings=warnings[:-1] if warnings else [], status="error")
    verification = result.get("verification") or {}
    cert = result.get("certificate") or {}
    data = {
        "target": result.get("host") or _host_of(target),
        "port": result.get("port"),
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "protocol": verification.get("tls_version"),
        "cipher": verification.get("tls_cipher"),
        "cipher_bits": verification.get("tls_cipher_bits"),
        "verified": verification.get("verified"),
        "verify_return_code": verification.get("verify_code"),
        "verify_error": verification.get("verify_error"),
        "chain_length": verification.get("chain_length"),
        "san": list(cert.get("san") or [])[:100],
    }
    warnings.append("native path mirrors the s_client summary fields from a plain TLS handshake")
    return _native_ok(data, warnings)


def _native_whois(target: str, timeout: int) -> Dict[str, Any]:
    if whois_extended is None:
        return _native_fail("whois_extended module unavailable", status="unavailable")
    try:
        result = whois_extended.whois_extended(target)
    except Exception as exc:
        return _native_fail("WHOIS/RDAP lookup failed: %s" % exc)
    if not isinstance(result, dict):
        return _native_fail("WHOIS/RDAP lookup returned no result")
    if result.get("status") not in ("ok", "completed", "success"):
        error = result.get("error") or result.get("message") or "no registry data returned"
        return _native_fail("WHOIS/RDAP lookup: %s" % error,
                            warnings=list(result.get("warnings") or []), status="error")
    data = {
        "target": result.get("target") or target,
        "lookup_domain": result.get("lookup_domain"),
        "registrar_info": result.get("registrar_info") or {},
        "registrant_info": result.get("registrant_info") or {},
        "dates": result.get("dates") or {},
        "nameservers": list(result.get("nameservers") or [])[:50],
        "domain_status": list(result.get("domain_status") or [])[:50],
        "dnssec": result.get("dnssec"),
        "sources": list(result.get("sources") or [])[:20],
    }
    warnings = list(result.get("warnings") or [])
    return _native_ok(data, warnings)


def _native_gau(target: str, timeout: int) -> Dict[str, Any]:
    if wayback_machine_analyzer is None:
        return _native_fail("wayback_machine_analyzer module unavailable", status="unavailable")
    try:
        result = wayback_machine_analyzer.wayback_machine_analyzer(target)
    except Exception as exc:
        return _native_fail("Wayback Machine analysis failed: %s" % exc)
    if not isinstance(result, dict) or result.get("status") == "error":
        message = ""
        if isinstance(result, dict):
            message = result.get("message") or result.get("error") or ""
        return _native_fail("Wayback Machine analysis failed: %s" % (message or "unknown error"))
    discovered = result.get("discovered_urls") or {}
    urls = parse_url_lines("\n".join(str(url) for url in (discovered.get("sample_urls") or [])))
    data = {
        "target": target,
        "urls": urls,
        "url_count": len(urls),
        "archived_total": discovered.get("total_archived"),
        "snapshot_count": len(result.get("snapshots") or []),
    }
    warnings = ["native gau path reads the Wayback CDX sample, not the full known-URL index"]
    if not urls:
        warnings.append("no archived URLs returned for %s" % target)
    return _native_ok(data, warnings)


def _native_waybackurls(target: str, timeout: int) -> Dict[str, Any]:
    if wayback_machine_analyzer is None:
        return _native_fail("wayback_machine_analyzer module unavailable", status="unavailable")
    try:
        result = wayback_machine_analyzer.wayback_machine_analyzer(target)
    except Exception as exc:
        return _native_fail("Wayback Machine analysis failed: %s" % exc)
    if not isinstance(result, dict) or result.get("status") == "error":
        message = ""
        if isinstance(result, dict):
            message = result.get("message") or result.get("error") or ""
        return _native_fail("Wayback Machine analysis failed: %s" % (message or "unknown error"))
    snapshots = result.get("snapshots") or []
    urls = parse_url_lines("\n".join(str(item.get("url") or "") for item in snapshots))
    data = {
        "target": target,
        "urls": urls,
        "url_count": len(urls),
        "snapshot_count": len(snapshots),
        "first_capture": (result.get("intelligence") or {}).get("first_capture"),
        "latest_capture": (result.get("intelligence") or {}).get("latest_capture"),
    }
    warnings = ["native path lists URLs seen in archived snapshots; the binary streams the raw CDX index"]
    if not urls:
        warnings.append("no archived snapshot URLs returned for %s" % target)
    return _native_ok(data, warnings)


def _native_katana(target: str, timeout: int) -> Dict[str, Any]:
    host = _domain_of(target)
    base = _url_of(target)
    urls = set()
    endpoints: List[str] = []
    scripts_scanned = 0
    warnings: List[str] = []

    if web_crawler is not None:
        try:
            page = web_crawler.fetch_page(base)
            if page:
                for link in web_crawler.extract_links(base, page):
                    if _same_host(link, host):
                        urls.add(link)
            else:
                warnings.append("web_crawler could not fetch the seed page")
        except Exception as exc:
            warnings.append("web_crawler failed: %s" % exc)
    else:
        warnings.append("web_crawler module unavailable")

    if js_endpoint_scanner is not None:
        try:
            js_result = js_endpoint_scanner.js_endpoint_scanner(
                host, max_scripts=6, timeout=max(3, min(8, int(timeout))),
            )
            endpoints = [str(item) for item in (js_result.get("endpoints") or [])]
            scripts_scanned = int(js_result.get("scripts_scanned") or 0)
            for endpoint in endpoints:
                if endpoint.startswith("/"):
                    urls.add(urljoin(base.rstrip("/") + "/", endpoint.lstrip("/")))
        except Exception as exc:
            warnings.append("js_endpoint_scanner failed: %s" % exc)
    else:
        warnings.append("js_endpoint_scanner module unavailable")

    data = {
        "target": host,
        "urls": sorted(urls)[:MAX_LIST_ITEMS],
        "url_count": len(urls),
        "js_endpoints": endpoints[:200],
        "scripts_scanned": scripts_scanned,
    }
    warnings.append("native crawl fetches the seed page and its JS bundles only; katana crawls deeper")
    return _native_ok(data, warnings)


def _native_harvester(target: str, timeout: int) -> Dict[str, Any]:
    domain = _domain_of(target)
    warnings: List[str] = []
    emails = set()
    dorks: Dict[str, Any] = {}
    metadata: Dict[str, Any] = {}

    if extract_forensic_details is not None:
        try:
            forensic = extract_forensic_details.extract_forensic_details(domain, [])
            for row in (forensic.get("results") or []):
                for email in (row.get("emails") or []):
                    cleaned = str(email).strip().lower()
                    if cleaned:
                        emails.add(cleaned)
                metadata.update(row.get("metadata") or {})
        except Exception as exc:
            warnings.append("forensic scraping failed: %s" % exc)
    else:
        warnings.append("extract_forensic_details module unavailable; email harvesting skipped")

    if google_dorking_osint is not None:
        try:
            dork_result = google_dorking_osint.google_dorking_osint(domain)
            dorks = dork_result.get("dorks") or {}
        except Exception as exc:
            warnings.append("dork generation failed: %s" % exc)
    else:
        warnings.append("google_dorking_osint module unavailable; dorks skipped")

    data = {
        "domain": domain,
        "emails": sorted(emails)[:MAX_LIST_ITEMS],
        "email_count": len(emails),
        "dorks": dorks,
        "metadata": metadata,
    }
    if not emails:
        warnings.append("no emails found on the public page; passive sources were not queried")
    warnings.append("dork queries are generated but not executed: the native path does not scrape "
                    "search engines")
    return _native_ok(data, warnings)


def _native_subzy(target: str, timeout: int) -> Dict[str, Any]:
    if subdomain_takeover_scanner is None:
        return _native_fail("subdomain_takeover_scanner module unavailable", status="unavailable")
    domain = _domain_of(target)
    try:
        result = subdomain_takeover_scanner.subdomain_takeover_scanner(domain)
    except Exception as exc:
        return _native_fail("subdomain takeover scan failed: %s" % exc)
    if not isinstance(result, dict):
        return _native_fail("subdomain takeover scan returned no result")
    data = {
        "domain": result.get("domain") or domain,
        "summary": result.get("summary") or {},
        "findings": list(result.get("findings") or [])[:MAX_LIST_ITEMS],
        "vulnerable_subdomains": list(result.get("vulnerable_subdomains") or [])[:100],
        "dangling_cnames": list(result.get("dangling_cnames") or [])[:100],
        "at_risk": list(result.get("at_risk") or [])[:100],
    }
    warnings = list(result.get("warnings") or [])
    warnings.append("native check inspects the root domain and CNAME fingerprints; supply candidate "
                    "subdomains for wider coverage")
    return _native_ok(data, warnings)


def _native_dnsrecon(target: str, timeout: int) -> Dict[str, Any]:
    if dns_enum_advanced is None:
        return _native_fail("dns_enum_advanced module unavailable", status="unavailable")
    domain = _domain_of(target)
    try:
        result = dns_enum_advanced.dns_enum_advanced(
            domain, bruteforce=False, zone_transfer=False, passive=True,
        )
    except Exception as exc:
        return _native_fail("DNS enumeration failed: %s" % exc)
    if not isinstance(result, dict):
        return _native_fail("DNS enumeration returned no result")
    data = {
        "domain": result.get("target") or domain,
        "records": result.get("records") or {},
        "dns_records": result.get("dns_records") or {},
        "subdomains": list(result.get("subdomains") or [])[:MAX_LIST_ITEMS],
        "nameservers": list(result.get("nameservers") or [])[:50],
        "wildcard": result.get("wildcard") or {},
        "intelligence": result.get("intelligence") or {},
    }
    warnings = list(result.get("warnings") or [])
    warnings.append("active brute force and zone transfer are disabled in the native path; "
                    "only typed records and passive enumeration are collected")
    return _native_ok(data, warnings)


def _native_gobuster(target: str, timeout: int) -> Dict[str, Any]:
    if enumerate_directories_optimized is None:
        return _native_fail("enumerate_directories_optimized module unavailable", status="unavailable")
    domain = _domain_of(target)
    try:
        result = enumerate_directories_optimized.enumerate_directories_optimized(
            domain, subdomains=[], max_threads=10,
        )
    except Exception as exc:
        return _native_fail("directory enumeration failed: %s" % exc)
    if not isinstance(result, dict):
        return _native_fail("directory enumeration returned no result")
    data = {
        "domain": domain,
        "scan_summary": result.get("scan_summary") or {},
        "results": list(result.get("results") or [])[:10],
    }
    warnings = [
        "native content discovery uses a curated small directory list (no wordlist parameter); "
        "cost is high and coverage is far below a full gobuster run"
    ]
    return _native_ok(data, warnings)


# ---------------------------------------------------------------------------
# Command builders (read-only, single target, argv lists only)
# ---------------------------------------------------------------------------

def _cmd_subfinder(target: str) -> List[str]:
    return ["subfinder", "-d", _domain_of(target), "-silent"]


def _cmd_amass(target: str) -> List[str]:
    return ["amass", "enum", "-passive", "-d", _domain_of(target), "-silent"]


def _cmd_dnsx(target: str) -> List[str]:
    return [
        "dnsx", "-d", _domain_of(target), "-silent",
        "-a", "-aaaa", "-mx", "-txt", "-ns", "-cname", "-caa",
    ]


def _cmd_dig(target: str) -> List[str]:
    return ["dig", "+noall", "+answer", _domain_of(target), "ANY"]


def _cmd_nslookup(target: str) -> List[str]:
    return ["nslookup", _domain_of(target)]


def _cmd_nmap(target: str) -> List[str]:
    return [
        "nmap", "-sT", "-Pn", "--top-ports", "100", "--open", "-oX", "-",
        _host_of(target),
    ]


def _cmd_naabu(target: str) -> List[str]:
    return ["naabu", "-host", _host_of(target), "-top-ports", "100", "-silent", "-no-color"]


def _cmd_httpx(target: str) -> List[str]:
    return ["httpx", "-u", _url_of(target), "-json", "-silent", "-no-color", "-timeout", "10"]


def _cmd_whatweb(target: str) -> List[str]:
    return ["whatweb", "--color=never", "--no-errors", _url_of(target)]


def _cmd_wafw00f(target: str) -> List[str]:
    return ["wafw00f", _url_of(target)]


def _cmd_sslscan(target: str) -> List[str]:
    host, port = _endpoint_of(target, 443)
    return ["sslscan", "--no-colour", "%s:%d" % (host, port)]


def _cmd_openssl(target: str) -> List[str]:
    host, port = _endpoint_of(target, 443)
    command = ["openssl", "s_client", "-connect", "%s:%d" % (host, port)]
    if not _is_ip(host):
        command.extend(["-servername", host])
    command.append("-brief")
    return command


def _cmd_whois(target: str) -> List[str]:
    return ["whois", _domain_of(target)]


def _cmd_gau(target: str) -> List[str]:
    return ["gau", _domain_of(target)]


def _cmd_waybackurls(target: str) -> List[str]:
    return ["waybackurls"]


def _cmd_katana(target: str) -> List[str]:
    return ["katana", "-u", _url_of(target), "-silent", "-no-color", "-d", "2"]


def _cmd_harvester(target: str) -> List[str]:
    return ["theHarvester", "-d", _domain_of(target), "-b", "duckduckgo", "-l", "100"]


def _cmd_subzy(target: str) -> List[str]:
    return ["subzy", "run", "--target", _domain_of(target), "--hide_fails"]


def _cmd_dnsrecon(target: str) -> List[str]:
    return ["dnsrecon", "-d", _domain_of(target), "-t", "std"]


def _cmd_nuclei(target: str) -> List[str]:
    return [
        "nuclei", "-u", _url_of(target), "-jsonl", "-silent", "-no-color",
        "-severity", "low,medium,high,critical", "-no-interactsh", "-duc",
    ]


def _stdin_waybackurls(target: str) -> str:
    return _domain_of(target) + "\n"


# ---------------------------------------------------------------------------
# Tool specs
# ---------------------------------------------------------------------------

TOOL_SPECS: Dict[str, Dict[str, Any]] = {
    "subfinder": {
        "id": "subfinder",
        "name": "Subfinder",
        "category": "passive_dns",
        "binary": "subfinder",
        "homepage": "https://github.com/projectdiscovery/subfinder",
        "method": "Passively harvest subdomains from certificate transparency and public sources.",
        "kinds": ("domain",),
        "native_fallback": _native_subfinder,
        "command_builder": _cmd_subfinder,
        "parser": parse_subfinder,
        "timeout": 90,
        "cost": "moderate",
        "read_only": True,
    },
    "amass": {
        "id": "amass",
        "name": "Amass (passive)",
        "category": "passive_dns",
        "binary": "amass",
        "homepage": "https://github.com/owasp-amass/amass",
        "method": "Map an attack surface: passive subdomains plus authoritative NS and SOA data.",
        "kinds": ("domain",),
        "native_fallback": _native_amass,
        "command_builder": _cmd_amass,
        "parser": parse_subfinder,
        "timeout": 120,
        "cost": "moderate",
        "read_only": True,
    },
    "dnsx": {
        "id": "dnsx",
        "name": "dnsx",
        "category": "dns",
        "binary": "dnsx",
        "homepage": "https://github.com/projectdiscovery/dnsx",
        "method": "Resolve every relevant typed DNS record (A, AAAA, MX, TXT, NS, CNAME, CAA, SOA).",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_dnsx,
        "command_builder": _cmd_dnsx,
        "parser": parse_dnsx_records,
        "timeout": 60,
        "cost": "fast",
        "read_only": True,
    },
    "dig": {
        "id": "dig",
        "name": "dig",
        "category": "dns",
        "binary": "dig",
        "homepage": "https://www.isc.org/bind/",
        "method": "Dump DNS answers for a name or the PTR record for an address.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_dig,
        "command_builder": _cmd_dig,
        "parser": parse_dig_answer,
        "timeout": 45,
        "cost": "fast",
        "read_only": True,
    },
    "nslookup": {
        "id": "nslookup",
        "name": "nslookup",
        "category": "dns",
        "binary": "nslookup",
        "homepage": "https://learn.microsoft.com/windows-server/administration/windows-commands/nslookup",
        "method": "Forward-resolve A records and reverse-resolve PTR records with the OS resolver.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_nslookup,
        "command_builder": _cmd_nslookup,
        "parser": parse_nslookup,
        "timeout": 30,
        "cost": "fast",
        "read_only": True,
    },
    "nmap": {
        "id": "nmap",
        "name": "Nmap",
        "category": "port_scanning",
        "binary": "nmap",
        "homepage": "https://nmap.org/",
        "method": "Discover open TCP services with an unprivileged connect scan of the top 100 ports.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_nmap,
        "command_builder": _cmd_nmap,
        "parser": parse_nmap_xml,
        "timeout": 180,
        "cost": "moderate",
        "read_only": True,
    },
    "naabu": {
        "id": "naabu",
        "name": "Naabu",
        "category": "port_scanning",
        "binary": "naabu",
        "homepage": "https://github.com/projectdiscovery/naabu",
        "method": "Fast TCP port discovery over the top 100 ports, without service probing.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_naabu,
        "command_builder": _cmd_naabu,
        "parser": parse_host_port_lines,
        "timeout": 120,
        "cost": "moderate",
        "read_only": True,
    },
    "httpx": {
        "id": "httpx",
        "name": "httpx",
        "category": "http_fingerprint",
        "binary": "httpx",
        "homepage": "https://github.com/projectdiscovery/httpx",
        "method": "Probe live HTTP endpoints: status, final URL, title, server and content type.",
        "kinds": ("domain", "url", "ip"),
        "native_fallback": _native_httpx,
        "command_builder": _cmd_httpx,
        "parser": parse_httpx_jsonl,
        "timeout": 45,
        "cost": "fast",
        "read_only": True,
        "binary_hints": ("httpx version", "current version", "projectdiscovery"),
        "notes": "the generic name 'httpx' can be shadowed by the Python httpx HTTP client; "
                 "the binary is only used when its version banner identifies projectdiscovery httpx",
    },
    "whatweb": {
        "id": "whatweb",
        "name": "WhatWeb",
        "category": "http_fingerprint",
        "binary": "whatweb",
        "homepage": "https://github.com/urbanadventurer/WhatWeb",
        "method": "Fingerprint the web stack from headers, HTML and JavaScript artefacts.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_whatweb,
        "command_builder": _cmd_whatweb,
        "parser": parse_whatweb,
        "timeout": 60,
        "cost": "moderate",
        "read_only": True,
    },
    "wafw00f": {
        "id": "wafw00f",
        "name": "wafw00f",
        "category": "waf",
        "binary": "wafw00f",
        "homepage": "https://github.com/EnableSecurity/wafw00f",
        "method": "Identify the web application firewall in front of a site.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_wafw00f,
        "command_builder": _cmd_wafw00f,
        "parser": parse_wafw00f,
        "timeout": 60,
        "cost": "moderate",
        "read_only": True,
    },
    "sslscan": {
        "id": "sslscan",
        "name": "sslscan",
        "category": "tls",
        "binary": "sslscan",
        "homepage": "https://github.com/rbsec/sslscan",
        "method": "Enumerate TLS protocol versions, negotiated ciphers and certificate metadata.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_sslscan,
        "command_builder": _cmd_sslscan,
        "parser": parse_sslscan,
        "timeout": 60,
        "cost": "moderate",
        "read_only": True,
    },
    "openssl": {
        "id": "openssl",
        "name": "OpenSSL s_client",
        "category": "tls",
        "binary": "openssl",
        "homepage": "https://www.openssl.org/",
        "method": "Inspect the served certificate chain, protocol and cipher of a TLS endpoint.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_openssl,
        "command_builder": _cmd_openssl,
        "parser": parse_openssl_s_client,
        "timeout": 45,
        "cost": "fast",
        "read_only": True,
    },
    "whois": {
        "id": "whois",
        "name": "whois",
        "category": "registration",
        "binary": "whois",
        "homepage": "https://www.rfc-editor.org/rfc/rfc3912",
        "method": "Retrieve registry registration data: registrar, dates, status and nameservers.",
        "kinds": ("domain", "ip"),
        "native_fallback": _native_whois,
        "command_builder": _cmd_whois,
        "parser": parse_whois_text,
        "timeout": 60,
        "cost": "moderate",
        "read_only": True,
    },
    "gau": {
        "id": "gau",
        "name": "gau (get all URLs)",
        "category": "archive",
        "binary": "gau",
        "homepage": "https://github.com/lc/gau",
        "method": "Collect known URLs for a host from public web archives.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_gau,
        "command_builder": _cmd_gau,
        "parser": parse_url_lines,
        "timeout": 90,
        "cost": "moderate",
        "read_only": True,
    },
    "waybackurls": {
        "id": "waybackurls",
        "name": "waybackurls",
        "category": "archive",
        "binary": "waybackurls",
        "homepage": "https://github.com/tomnomnom/waybackurls",
        "method": "Read archived URLs out of the Wayback Machine CDX index.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_waybackurls,
        "command_builder": _cmd_waybackurls,
        "parser": parse_url_lines,
        "timeout": 90,
        "cost": "moderate",
        "read_only": True,
        "stdin_builder": _stdin_waybackurls,
        "notes": "waybackurls only reads targets from stdin; the domain is piped in-process, never through a shell.",
    },
    "katana": {
        "id": "katana",
        "name": "Katana",
        "category": "crawling",
        "binary": "katana",
        "homepage": "https://github.com/projectdiscovery/katana",
        "method": "Crawl a site and collect linked URLs and JavaScript-referenced endpoints.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_katana,
        "command_builder": _cmd_katana,
        "parser": parse_url_lines,
        "timeout": 90,
        "cost": "slow",
        "read_only": True,
    },
    "theHarvester": {
        "id": "theHarvester",
        "name": "theHarvester",
        "category": "osint_harvesting",
        "binary": "theHarvester",
        "homepage": "https://github.com/laramies/theHarvester",
        "method": "Harvest public emails, hosts and documents plus search-engine dorks for a domain.",
        "kinds": ("domain", "email"),
        "native_fallback": _native_harvester,
        "command_builder": _cmd_harvester,
        "parser": parse_emails,
        "timeout": 120,
        "cost": "slow",
        "read_only": True,
    },
    "subzy": {
        "id": "subzy",
        "name": "Subzy",
        "category": "takeover",
        "binary": "subzy",
        "homepage": "https://github.com/LukaSikic/subzy",
        "method": "Detect subdomain takeover candidates from dangling CNAME records.",
        "kinds": ("domain",),
        "native_fallback": _native_subzy,
        "command_builder": _cmd_subzy,
        "parser": parse_subzy,
        "timeout": 90,
        "cost": "moderate",
        "read_only": True,
    },
    "dnsrecon": {
        "id": "dnsrecon",
        "name": "DNSRecon",
        "category": "dns",
        "binary": "dnsrecon",
        "homepage": "https://github.com/darkoperator/dnsrecon",
        "method": "Enumerate DNS records, nameservers and passive subdomains for a zone.",
        "kinds": ("domain",),
        "native_fallback": _native_dnsrecon,
        "command_builder": _cmd_dnsrecon,
        "parser": parse_dnsrecon,
        "timeout": 90,
        "cost": "moderate",
        "read_only": True,
    },
    "gobuster": {
        "id": "gobuster",
        "name": "Gobuster",
        "category": "content_discovery",
        "binary": "gobuster",
        "homepage": "https://github.com/OJ/gobuster",
        "method": "Discover exposed directories and files with a wordlist-driven HTTP sweep.",
        "kinds": ("domain", "url"),
        "native_fallback": _native_gobuster,
        "command_builder": None,
        "parser": None,
        "timeout": 180,
        "cost": "slow",
        "read_only": True,
        "notes": "the binary needs a wordlist file that this layer does not bundle, so the curated "
                 "native list is always used",
    },
    "nuclei": {
        "id": "nuclei",
        "name": "Nuclei",
        "category": "vuln_scanning",
        "binary": "nuclei",
        "homepage": "https://github.com/projectdiscovery/nuclei",
        "method": "Match known-vulnerability templates against a live HTTP service.",
        "kinds": ("domain", "url"),
        "native_fallback": None,
        "command_builder": _cmd_nuclei,
        "parser": parse_nuclei_jsonl,
        "timeout": 180,
        "cost": "slow",
        "read_only": True,
        "unavailable_reason": "nuclei's value is its template corpus and per-template request logic; "
                              "there is no honest native equivalent, so only an installed binary is used",
    },
    "massdns": {
        "id": "massdns",
        "name": "massdns",
        "category": "dns",
        "binary": "massdns",
        "homepage": "https://github.com/blechschmidt/massdns",
        "method": "Resolve millions of names against a custom resolver pool.",
        "kinds": ("domain",),
        "native_fallback": None,
        "command_builder": None,
        "parser": None,
        "timeout": 180,
        "cost": "slow",
        "read_only": True,
        "unavailable_reason": "massdns requires a target-list file and a resolver list to be useful; "
                              "single-target resolution is covered by the native dnsx/dig methods",
    },
    "shuffledns": {
        "id": "shuffledns",
        "name": "shuffledns",
        "category": "passive_dns",
        "binary": "shuffledns",
        "homepage": "https://github.com/projectdiscovery/shuffledns",
        "method": "Mass-resolve candidate subdomains against wildcard-filtered resolver output.",
        "kinds": ("domain",),
        "native_fallback": None,
        "command_builder": None,
        "parser": None,
        "timeout": 120,
        "cost": "slow",
        "read_only": True,
        "unavailable_reason": "shuffledns needs a wordlist plus a resolver list and emits to stdout only "
                              "with its own massdns wrapper; the native subfinder/amass methods cover "
                              "single-domain discovery",
    },
    "shodan": {
        "id": "shodan",
        "name": "Shodan CLI",
        "category": "threat_intel",
        "binary": "shodan",
        "homepage": "https://cli.shodan.io/",
        "method": "Query internet-wide scan data for hosts, ports and banners.",
        "kinds": ("domain", "ip"),
        "native_fallback": None,
        "command_builder": None,
        "parser": None,
        "timeout": 60,
        "cost": "fast",
        "read_only": True,
        "unavailable_reason": "the shodan CLI needs an API key configured on this machine; the repo's "
                              "check_shodan_enhanced module covers this path when a key exists",
    },
    "spiderfoot": {
        "id": "spiderfoot",
        "name": "SpiderFoot",
        "category": "orchestration",
        "binary": "spiderfoot",
        "homepage": "https://github.com/smicallef/spiderfoot",
        "method": "Correlate many OSINT modules into one automated investigation.",
        "kinds": ("domain", "ip", "email", "username"),
        "native_fallback": None,
        "command_builder": None,
        "parser": None,
        "timeout": 180,
        "cost": "slow",
        "read_only": True,
        "unavailable_reason": "SpiderFoot is a multi-module orchestration platform (web UI plus module "
                              "manager), not a single-target CLI probe; scan_orchestrator provides the "
                              "framework's own orchestration instead",
    },
    "recon-ng": {
        "id": "recon-ng",
        "name": "recon-ng",
        "category": "orchestration",
        "binary": "recon-ng",
        "homepage": "https://github.com/lanmaster53/recon-ng",
        "method": "Run modular reconnaissance inside an interactive workspace.",
        "kinds": ("domain", "ip", "email", "username"),
        "native_fallback": None,
        "command_builder": None,
        "parser": None,
        "timeout": 180,
        "cost": "slow",
        "read_only": True,
        "unavailable_reason": "recon-ng is an interactive framework whose modules need API keys and a "
                              "workspace database; the individual methods are already native here",
    },
}


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def detect_tools() -> List[Dict[str, Any]]:
    """Return one inventory record per tool spec.

    Each record is ``{id, name, binary, installed, path, version, category, kinds,
    method}``.  ``installed`` is true only when the binary is actually on PATH; the
    presence of a native fallback is visible through ``available_tool_ids()``.
    """
    inventory: List[Dict[str, Any]] = []
    for tool_id, spec in TOOL_SPECS.items():
        path, version = _binary_state(spec)
        installed = path is not None
        inventory.append({
            "id": tool_id,
            "name": spec.get("name") or tool_id,
            "binary": spec.get("binary"),
            "installed": installed,
            "path": path,
            "version": version,
            "category": spec.get("category") or "unknown",
            "kinds": tuple(spec.get("kinds") or ()),
            "method": spec.get("method") or "",
        })
    return inventory


def installed_tool_ids() -> List[str]:
    """Ids whose real binary is on PATH (no native fallbacks counted)."""
    return [tool_id for tool_id, spec in TOOL_SPECS.items() if _binary_state(spec)[0]]


def available_tool_ids() -> List[str]:
    """Ids for which the method is available: installed binary or native fallback."""
    available: List[str] = []
    for tool_id, spec in TOOL_SPECS.items():
        if callable(spec.get("native_fallback")) or _binary_state(spec)[0]:
            available.append(tool_id)
    return available


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _result(tool_id: str, name: str, started: float, status: str,
            mode: Optional[str] = None, command: Optional[List[str]] = None,
            exit_code: Optional[int] = None, data: Any = None,
            raw_excerpt: str = "", error: Optional[str] = None,
            warnings: Optional[List[str]] = None,
            confidence: str = "low") -> Dict[str, Any]:
    return {
        "status": status,
        "tool": tool_id,
        "name": name,
        "mode": mode,
        "command": list(command) if command else None,
        "exit_code": exit_code,
        "duration": round(max(0.0, time.perf_counter() - started), 3),
        "data": data,
        "raw_excerpt": _excerpt(raw_excerpt),
        "error": error,
        "warnings": list(warnings or []),
        "confidence": confidence,
    }


def run_tool(tool_id: str, target: str, timeout: int = 120) -> Dict[str, Any]:
    """Run ``tool_id`` against ``target``, preferring the binary over the native method.

    Never raises.  ``status`` is ``ok`` when either path produced evidence,
    ``blocked`` when the target failed validation, ``unavailable`` when neither a
    binary nor an honest native method exists, ``timeout`` when the binary timed out
    and no native fallback covered it, and ``error`` for everything else.

    Args:
        tool_id: Key in ``TOOL_SPECS``.
        target: Domain, URL, IP or email; must match ``[A-Za-z0-9._:/@-]`` and be
            at most 253 characters.
        timeout: Upper bound in seconds, further capped by the spec's own timeout.

    Returns:
        The result envelope described in the module docstring.
    """
    started = time.perf_counter()
    spec = TOOL_SPECS.get(tool_id) if isinstance(tool_id, str) else None
    if spec is None:
        message = "unknown tool id: %r" % (tool_id,)
        return _result(str(tool_id), "unknown", started, "error",
                       error=message, warnings=[message], confidence="low")

    name = spec.get("name") or tool_id
    warnings: List[str] = []
    logger.debug("run_tool tool=%s target=%r timeout=%r", tool_id, target, timeout)

    ok, reason = validate_target(target)
    if not ok:
        message = "target rejected: %s" % reason
        return _result(tool_id, name, started, "blocked", error=message,
                       warnings=[message], confidence="low")

    try:
        requested = int(timeout)
    except (TypeError, ValueError):
        requested = 120
    spec_timeout = int(spec.get("timeout") or 120)
    effective = max(1, min(requested, spec_timeout)) if requested > 0 else spec_timeout

    binary = spec.get("binary")
    builder = spec.get("command_builder")
    path = _binary_state(spec)[0] if binary else None
    command: Optional[List[str]] = None
    exit_code: Optional[int] = None
    binary_attempted = False
    binary_timed_out = False
    binary_failure: Optional[str] = None
    binary_stdout = ""
    binary_stderr = ""

    # --- 1. Prefer the real binary when it is installed and safely invocable. ---
    if path and callable(builder):
        binary_attempted = True
        try:
            built = builder(target)
            command = [str(part) for part in built]
        except Exception as exc:
            command = None
            binary_failure = "command builder failed: %s" % exc
            warnings.append(binary_failure)
        if command:
            command[0] = path
            stdin_data = None
            stdin_builder = spec.get("stdin_builder")
            if callable(stdin_builder):
                try:
                    stdin_data = str(stdin_builder(target))
                except Exception as exc:
                    warnings.append("stdin builder failed: %s" % exc)
                    stdin_data = None
            outcome = _exec(command, effective, stdin_data=stdin_data)
            exit_code = outcome["exit_code"]
            binary_stdout = outcome["stdout"]
            binary_stderr = outcome["stderr"]
            binary_timed_out = bool(outcome["timed_out"])
            if binary_timed_out:
                binary_failure = "%s binary timed out after %ss" % (name, effective)
                warnings.append(binary_failure + "; trying the native equivalent")
            elif outcome["error"]:
                binary_failure = "%s binary failed to start: %s" % (name, outcome["error"])
                warnings.append(binary_failure + "; trying the native equivalent")
            elif exit_code != 0:
                binary_failure = "%s binary exited with code %s" % (name, exit_code)
                warnings.append(binary_failure + "; trying the native equivalent")
            elif not (binary_stdout or "").strip():
                binary_failure = "%s binary produced no output" % name
                warnings.append(binary_failure + "; trying the native equivalent")
            else:
                parser = spec.get("parser")
                data: Any = None
                parse_error: Optional[str] = None
                if callable(parser):
                    try:
                        data = parser(binary_stdout)
                    except Exception as exc:
                        parse_error = str(exc)
                if parse_error:
                    warnings.append("could not parse %s output: %s" % (name, parse_error))
                capped, dropped = _cap_data(data)
                if dropped:
                    warnings.append("parsed output truncated: %d entries over the %d entry cap"
                                    % (dropped, MAX_LIST_ITEMS))
                evidence = binary_stdout
                if binary_stderr.strip():
                    evidence = binary_stdout + "\n[stderr]\n" + binary_stderr
                confidence = "high" if data is not None else "low"
                if not callable(parser):
                    warnings.append("%s has no parser; stdout is reported verbatim in raw_excerpt" % name)
                return _result(tool_id, name, started, "ok", mode="binary",
                               command=command, exit_code=exit_code, data=capped,
                               raw_excerpt=evidence, warnings=warnings,
                               confidence=confidence)

    # --- 2. Native fallback (binary missing, unusable, failed or timed out). ---
    native = spec.get("native_fallback")
    if callable(native):
        if path is None:
            warnings.append("%s binary not found; using the native equivalent" % name)
        elif not callable(builder):
            warnings.append("%s binary found at %s but has no safe single-target command here; "
                            "using the native equivalent" % (name, path))
        try:
            native_out = native(target, effective)
        except Exception as exc:
            message = "native fallback raised: %s" % exc
            warnings.append(message)
            return _result(tool_id, name, started, "error", mode="native",
                           command=command, exit_code=exit_code, data=None,
                           raw_excerpt=binary_stdout + binary_stderr,
                           error=message, warnings=warnings, confidence="low")
        if not isinstance(native_out, dict):
            message = "native fallback returned an unsupported payload"
            warnings.append(message)
            return _result(tool_id, name, started, "error", mode="native",
                           command=command, exit_code=exit_code, data=None,
                           raw_excerpt=binary_stdout + binary_stderr,
                           error=message, warnings=warnings, confidence="low")

        data = native_out.get("data")
        native_warnings = native_out.get("warnings") or []
        if isinstance(native_warnings, (list, tuple)):
            warnings.extend(str(item) for item in native_warnings)
        elif native_warnings:
            warnings.append(str(native_warnings))
        native_status = native_out.get("status") or "ok"
        if native_status not in ("ok", "error", "unavailable"):
            native_status = "error"
        error = native_out.get("error")
        capped, dropped = _cap_data(data)
        if dropped:
            warnings.append("native result truncated: %d entries over the %d entry cap"
                            % (dropped, MAX_LIST_ITEMS))
        if native_status == "ok" and capped is None:
            native_status = "error"
            error = error or "native fallback produced no data"
        confidence = "medium" if native_status == "ok" and capped is not None else "low"
        excerpt = _to_json_text(capped) if capped is not None else ""
        if binary_stdout or binary_stderr:
            excerpt = (binary_stdout + binary_stderr) + "\n[native]\n" + excerpt

        duration_so_far = time.perf_counter() - started
        if duration_so_far > effective:
            warnings.append("native fallback took %.1fs, beyond the requested %ss budget"
                            % (duration_so_far, effective))

        return _result(tool_id, name, started, native_status, mode="native",
                       command=command, exit_code=exit_code, data=capped,
                       raw_excerpt=excerpt, error=error, warnings=warnings,
                       confidence=confidence)

    # --- 3. No native method: report honestly, never fabricate output. ---
    unavailable_reason = (spec.get("unavailable_reason")
                          or "no native equivalent is implemented for this tool")
    if path and not callable(builder):
        warnings.append("%s binary is installed at %s but this layer has no safe single-target "
                        "command for it" % (name, path))
    if binary_attempted:
        status = "timeout" if binary_timed_out else "error"
        message = binary_failure or "%s binary did not produce usable output" % name
        if unavailable_reason:
            warnings.append(unavailable_reason)
        return _result(tool_id, name, started, status, mode="binary",
                       command=command, exit_code=exit_code, data=None,
                       raw_excerpt=(binary_stdout + binary_stderr),
                       error=message, warnings=warnings, confidence="low")

    warnings.append(unavailable_reason)
    message = "%s is not installed and has no native fallback: %s" % (name, unavailable_reason)
    return _result(tool_id, name, started, "unavailable", error=message,
                   warnings=warnings, confidence="low")


__all__ = [
    "TOOL_SPECS",
    "TOP_100_PORTS",
    "DNS_RECORD_TYPES",
    "MAX_LIST_ITEMS",
    "MAX_TARGET_CHARS",
    "RAW_EXCERPT_CHARS",
    "available_tool_ids",
    "detect_tools",
    "installed_tool_ids",
    "parse_dig_answer",
    "parse_dnsrecon",
    "parse_dnsx_records",
    "parse_emails",
    "parse_host_port_lines",
    "parse_httpx_jsonl",
    "parse_nmap_xml",
    "parse_nslookup",
    "parse_nuclei_jsonl",
    "parse_openssl_s_client",
    "parse_sslscan",
    "parse_subfinder",
    "parse_subzy",
    "parse_url_lines",
    "parse_wafw00f",
    "parse_whatweb",
    "parse_whois_text",
    "run_tool",
    "validate_target",
]
