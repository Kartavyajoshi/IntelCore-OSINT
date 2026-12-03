"""Deterministic tests for the extra OSINT probes (functions/probes_extra.py).

Every network call is mocked through ``probes_extra._SESSION.request`` so the
suite never depends on the Internet.  One gated live smoke test runs against
example.com only when the network is actually reachable.
"""

import json
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

import probes_extra  # noqa: E402

BASE = "https://example.com"
STATUS_VALUES = {"ok", "empty", "error", "unavailable"}
CONFIDENCE_VALUES = {"high", "medium", "low"}
CATEGORY_VALUES = {"web", "dns", "mail", "tls", "intel", "identity"}
KIND_VALUES = {"domain", "url", "ip", "email", "username"}


# ---------------------------------------------------------------------------
# Mock plumbing
# ---------------------------------------------------------------------------

class FakeResponse:
    """Minimal requests.Response stand-in."""

    def __init__(self, status_code=200, text="", headers=None, content=None, url=""):
        self.status_code = status_code
        self.text = text
        self.content = content if content is not None else text.encode("utf-8")
        self.headers = dict(headers or {})
        self.url = url
        self.history = []
        self.closed = False

    def json(self):
        return json.loads(self.text)

    def iter_content(self, chunk_size=8192, decode_unicode=False):
        payload = self.content or b""
        for start in range(0, len(payload), chunk_size):
            yield payload[start:start + chunk_size]

    def close(self):
        self.closed = True


def _handler(routes):
    """Build a ``Session.request`` replacement keyed by (METHOD, url) or url."""

    def handle(method, url, **kwargs):
        entry = routes.get((method.upper(), url), routes.get(url))
        if entry is None:
            raise requests.ConnectionError("no mock route for %s %s" % (method, url))
        if callable(entry):
            return entry(method, url, **kwargs)
        return entry

    return handle


@contextmanager
def mock_session(routes):
    with patch.object(probes_extra._SESSION, "request", side_effect=_handler(routes)):
        yield


def _txt_records(mapping):
    def fake(name):
        return mapping.get(name, [])

    return fake


def _severities(result):
    return [finding["severity"] for finding in result.get("findings_seed", [])]


# ---------------------------------------------------------------------------
# Registry contract
# ---------------------------------------------------------------------------

def test_probes_registry_contract():
    assert len(probes_extra.PROBES) >= 8
    ids = [probe["id"] for probe in probes_extra.PROBES]
    assert len(ids) == len(set(ids))
    for probe in probes_extra.PROBES:
        assert set(probe) >= {
            "id", "label", "category", "kinds", "cost", "method", "func", "needs_network",
        }
        assert isinstance(probe["id"], str) and probe["id"]
        assert probe["id"] == probe["id"].lower()
        assert " " not in probe["id"] and "-" not in probe["id"]
        assert probe["category"] in CATEGORY_VALUES
        assert isinstance(probe["kinds"], tuple)
        assert probe["kinds"]
        assert set(probe["kinds"]) <= KIND_VALUES
        assert probe["cost"] in {"fast", "slow"}
        assert isinstance(probe["method"], str) and probe["method"]
        assert callable(probe["func"])
        assert isinstance(probe["needs_network"], bool)


def test_required_probe_ids_present():
    assert {
        "security_txt",
        "robots_sitemap",
        "http_methods",
        "cors_policy",
        "favicon_fingerprint",
        "tls_san_enum",
        "mail_extra_records",
        "js_sourcemaps",
    } <= set(probes_extra.PROBE_IDS)


def test_source_is_ascii_only():
    payload = (ROOT / "functions" / "probes_extra.py").read_bytes()
    payload.decode("ascii")  # raises UnicodeDecodeError on smart quotes/em dashes


# ---------------------------------------------------------------------------
# 1. security.txt
# ---------------------------------------------------------------------------

SECURITY_TXT_EXPIRED = (
    "Contact: mailto:security@example.com\n"
    "Expires: 2020-01-01T00:00:00Z\n"
    "Preferred-Languages: en\n"
    "Policy: https://example.com/security-policy\n"
)

SECURITY_TXT_VALID = (
    "Contact: mailto:security@example.com\n"
    "Contact: https://example.com/report\n"
    "Expires: 2999-01-01T00:00:00Z\n"
)


def test_expired_security_txt_is_medium():
    routes = {("GET", BASE + "/.well-known/security.txt"): FakeResponse(200, SECURITY_TXT_EXPIRED)}
    with mock_session(routes):
        out = probes_extra.probe_security_txt("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["expired"] is True
    assert out["data"]["days_remaining"] < 0
    assert out["data"]["contact"] == ["mailto:security@example.com"]
    assert "MEDIUM" in _severities(out)


def test_valid_future_expires_has_no_finding():
    routes = {("GET", BASE + "/.well-known/security.txt"): FakeResponse(200, SECURITY_TXT_VALID)}
    with mock_session(routes):
        out = probes_extra.probe_security_txt("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["expired"] is False
    assert out["data"]["days_remaining"] > 0
    assert out["data"]["contact"] == ["mailto:security@example.com", "https://example.com/report"]
    assert _severities(out) == []


def test_security_txt_falls_back_to_root_path():
    routes = {("GET", BASE + "/security.txt"): FakeResponse(200, SECURITY_TXT_VALID)}
    with mock_session(routes):
        out = probes_extra.probe_security_txt("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["url"] == BASE + "/security.txt"


def test_security_txt_missing_expires_is_info_low():
    body = "Contact: mailto:security@example.com\n"
    routes = {("GET", BASE + "/.well-known/security.txt"): FakeResponse(200, body)}
    with mock_session(routes):
        out = probes_extra.probe_security_txt("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["has_expires"] is False
    findings = out["findings_seed"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "INFO"
    assert findings[0]["confidence"] == "low"


def test_security_txt_unreachable_is_error_not_a_finding():
    handler = _handler({})
    with patch.object(probes_extra._SESSION, "request", side_effect=handler):
        out = probes_extra.probe_security_txt("example.com", {})
    # No route -> ConnectionError -> no response at all -> error, not a finding.
    assert out["status"] == "error"
    assert _severities(out) == []


def test_ctx_url_is_respected():
    seen = []

    def handle(method, url, **kwargs):
        seen.append(url)
        return FakeResponse(404, "")

    with patch.object(probes_extra._SESSION, "request", side_effect=handle):
        out = probes_extra.probe_security_txt("ignored.example", {"url": "http://example.com/app/page"})
    assert out["status"] == "empty"
    assert "http://example.com/.well-known/security.txt" in seen
    assert "http://example.com/security.txt" in seen


# ---------------------------------------------------------------------------
# 2. robots.txt + sitemap
# ---------------------------------------------------------------------------

ROBOTS_WITH_ADMIN = (
    "User-agent: *\n"
    "Disallow: /admin\n"
    "Disallow: /public/assets\n"
    "Allow: /public\n"
    "Sitemap: https://example.com/sitemap.xml\n"
)

SITEMAP_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<urlset><url><loc>https://example.com/</loc></url>"
    "<url><loc>https://example.com/about</loc></url></urlset>"
)


def test_robots_sensitive_disallow_is_low():
    routes = {
        ("GET", BASE + "/robots.txt"): FakeResponse(200, ROBOTS_WITH_ADMIN),
        ("GET", BASE + "/sitemap.xml"): FakeResponse(200, SITEMAP_XML),
    }
    with mock_session(routes):
        out = probes_extra.probe_robots_sitemap("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["robots_found"] is True
    assert [hit["path"] for hit in out["data"]["sensitive_paths"]] == ["/admin"]
    lows = [f for f in out.get("findings_seed", []) if f["severity"] == "LOW"]
    assert len(lows) == 1
    assert "/admin" in " ".join(lows[0]["evidence"])
    assert out["data"]["sitemaps"][0]["loc_count"] == 2
    assert out["data"]["sitemaps"][0]["sample"][0] == "https://example.com/"


def test_robots_without_sitemap_probes_default_once():
    routes = {
        ("GET", BASE + "/robots.txt"): FakeResponse(200, "User-agent: *\nDisallow: /search\n"),
        ("GET", BASE + "/sitemap.xml"): FakeResponse(404, ""),
    }
    with mock_session(routes):
        out = probes_extra.probe_robots_sitemap("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["sitemaps"][0]["url"] == BASE + "/sitemap.xml"
    assert out["data"]["sitemaps"][0]["default_probe"] is True
    assert out["data"]["sensitive_paths"] == []
    assert _severities(out) == []


def test_robots_absent_and_no_sitemap_is_empty():
    with mock_session({}):
        out = probes_extra.probe_robots_sitemap("example.com", {})
    assert out["status"] == "error"  # no route -> connection error

    routes = {
        ("GET", BASE + "/robots.txt"): FakeResponse(404, ""),
        ("GET", BASE + "/sitemap.xml"): FakeResponse(404, ""),
    }
    with mock_session(routes):
        out = probes_extra.probe_robots_sitemap("example.com", {})
    assert out["status"] == "empty"
    assert _severities(out) == []


# ---------------------------------------------------------------------------
# 3. HTTP methods
# ---------------------------------------------------------------------------

def test_trace_enabled_is_medium():
    routes = {
        ("OPTIONS", BASE + "/"): FakeResponse(200, "", headers={"Allow": "GET, HEAD, OPTIONS, TRACE"}),
        ("TRACE", BASE + "/"): FakeResponse(200, "TRACE / HTTP/1.1\r\nHost: example.com\r\n"),
    }
    with mock_session(routes):
        out = probes_extra.probe_http_methods("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["trace"]["enabled"] is True
    assert out["data"]["trace"]["echoed_request"] is True
    assert "MEDIUM" in _severities(out)
    assert out["data"]["put_or_delete_advertised"] == []


def test_trace_rejected_and_write_methods_advertised():
    routes = {
        ("OPTIONS", BASE + "/"): FakeResponse(200, "", headers={"Allow": "GET, POST, PUT, DELETE"}),
        ("TRACE", BASE + "/"): FakeResponse(405, "Method Not Allowed"),
    }
    with mock_session(routes):
        out = probes_extra.probe_http_methods("example.com", {})
    assert out["data"]["trace_enabled"] is False
    assert "MEDIUM" not in _severities(out)
    assert out["data"]["put_or_delete_advertised"] == ["PUT", "DELETE"]
    assert _severities(out) == ["LOW"]


# ---------------------------------------------------------------------------
# 4. CORS
# ---------------------------------------------------------------------------

def test_cors_reflected_origin_with_credentials_is_high():
    def handle(method, url, **kwargs):
        origin = kwargs["headers"]["Origin"]
        return FakeResponse(
            200,
            "",
            headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            },
        )

    with patch.object(probes_extra._SESSION, "request", side_effect=handle):
        out = probes_extra.probe_cors_policy("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["reflected_with_credentials"] == ["https://evil.example", "null"]
    assert "HIGH" in _severities(out)
    assert "LOW" not in _severities(out)
    assert any("Access-Control-Allow-Credentials: true" in item for item in out["findings_seed"][0]["evidence"])


def test_cors_reflected_origin_without_credentials_is_not_high():
    def handle(method, url, **kwargs):
        origin = kwargs["headers"]["Origin"]
        return FakeResponse(200, "", headers={"Access-Control-Allow-Origin": origin})

    with patch.object(probes_extra._SESSION, "request", side_effect=handle):
        out = probes_extra.probe_cors_policy("example.com", {})
    assert out["status"] == "ok"
    assert "HIGH" not in _severities(out)
    assert _severities(out) == ["LOW"]
    assert out["data"]["reflected_with_credentials"] == []


def test_cors_wildcard_is_data_only():
    def handle(method, url, **kwargs):
        return FakeResponse(200, "", headers={"Access-Control-Allow-Origin": "*"})

    with patch.object(probes_extra._SESSION, "request", side_effect=handle):
        out = probes_extra.probe_cors_policy("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["wildcard"] is True
    assert out["data"]["reflected_with_credentials"] == []
    assert out.get("findings_seed", []) == []


# ---------------------------------------------------------------------------
# 5. favicon
# ---------------------------------------------------------------------------

ICON_BYTES = b"\x00\x00\x01\x00" + b"fake-icon-payload" * 8


def test_favicon_hash_is_stable_for_same_bytes():
    routes = {
        ("GET", BASE + "/favicon.ico"): FakeResponse(
            200, content=ICON_BYTES, headers={"Content-Type": "image/x-icon"}
        )
    }
    with mock_session(routes):
        first = probes_extra.probe_favicon_fingerprint("example.com", {})
    with mock_session(routes):
        second = probes_extra.probe_favicon_fingerprint("example.com", {})
    assert first["status"] == "ok"
    assert first["data"]["sha256"] == second["data"]["sha256"]
    assert len(first["data"]["sha256"]) == 64
    assert first["data"]["byte_length"] == len(ICON_BYTES)
    assert first["data"]["is_ico"] is True
    assert first.get("findings_seed", []) == []


def test_favicon_hash_helper_matches_hashlib():
    import hashlib

    assert probes_extra.favicon_hash(ICON_BYTES) == hashlib.sha256(ICON_BYTES).hexdigest()


def test_favicon_missing_is_empty():
    routes = {("GET", BASE + "/favicon.ico"): FakeResponse(404, "")}
    with mock_session(routes):
        out = probes_extra.probe_favicon_fingerprint("example.com", {})
    assert out["status"] == "empty"
    assert "sha256" not in out["data"]


# ---------------------------------------------------------------------------
# 6. TLS
# ---------------------------------------------------------------------------

def _certificate(days_valid=400):
    expires = datetime.now(timezone.utc) + timedelta(days=days_valid)
    issued = expires - timedelta(days=365)
    return {
        "subject": ((("commonName", "example.com"),), (("organizationName", "Example Org"),)),
        "issuer": ((("commonName", "Example CA"),), (("organizationName", "Example CA Inc"),)),
        "subjectAltName": (
            ("DNS", "example.com"),
            ("DNS", "www.example.com"),
            ("DNS", "example.com"),
            ("IP Address", "192.0.2.10"),
        ),
        "notBefore": issued.strftime("%b %d %H:%M:%S %Y GMT"),
        "notAfter": expires.strftime("%b %d %H:%M:%S %Y GMT"),
        "serialNumber": "0A1B2C3D",
        "version": 3,
    }


class _FakeSurface:
    def __init__(self, cert):
        self._cert = cert
        self.closed = False

    def getpeercert(self):
        return self._cert

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.closed = True
        return False


class _FakeContext:
    def __init__(self, tls_socket):
        self._tls_socket = tls_socket
        self.server_hostnames = []

    def wrap_socket(self, raw_socket, server_hostname=None):
        self.server_hostnames.append(server_hostname)
        return self._tls_socket


def _run_tls(cert, port=443):
    tls_socket = _FakeSurface(cert)
    context = _FakeContext(tls_socket)
    connections = []

    def fake_create_connection(address, timeout=None):
        connections.append((address, timeout))
        return _FakeSurface(None)  # plain socket placeholder, context wrapped

    with patch.object(probes_extra.ssl, "create_default_context", return_value=context), \
            patch.object(probes_extra.socket, "create_connection", side_effect=fake_create_connection):
        out = probes_extra.probe_tls_san_enum("example.com", {"port": port})
    return out, context, connections


def test_tls_san_enum_extracts_names_and_verifies():
    out, context, connections = _run_tls(_certificate())
    assert out["status"] == "ok"
    assert out["data"]["subject_cn"] == "example.com"
    assert out["data"]["issuer_cn"] == "Example CA"
    assert out["data"]["sans"] == ["example.com", "www.example.com"]
    assert out["data"]["san_ip"] == ["192.0.2.10"]
    assert out["data"]["tls_version"] == "TLSv1.3"
    assert out["data"]["days_remaining"] > 300
    assert _severities(out) == []
    assert connections[0][0] == ("example.com", 443)
    # SNI is always set; verification is never disabled by the probe.
    assert context.server_hostnames == ["example.com"]


def test_tls_expiry_thresholds():
    assert [f["severity"] for f in probes_extra._expiry_findings(2.0, "Jan 01 00:00:00 2027 GMT", "example.com")] == ["MEDIUM"]
    assert [f["severity"] for f in probes_extra._expiry_findings(10.0, "Jan 01 00:00:00 2027 GMT", "example.com")] == ["LOW"]
    assert probes_extra._expiry_findings(30.0, "Jan 01 00:00:00 2027 GMT", "example.com") == []
    assert probes_extra._expiry_findings(None) == []
    assert [f["severity"] for f in probes_extra._expiry_findings(-1.0, "Jan 01 00:00:00 2020 GMT", "example.com")] == ["MEDIUM"]


def test_tls_expiring_soon_emits_medium():
    out, _context, _connections = _run_tls(_certificate(days_valid=2))
    assert out["status"] == "ok"
    assert "MEDIUM" in _severities(out)
    assert out["data"]["days_remaining"] < 3


def test_tls_verification_failure_is_an_error_not_a_finding():
    def fail_handshake(raw_socket, server_hostname=None):
        raise probes_extra.ssl.SSLCertVerificationError("certificate verify failed")

    context = _FakeContext(_FakeSurface(_certificate()))
    context.wrap_socket = fail_handshake
    with patch.object(probes_extra.ssl, "create_default_context", return_value=context), \
            patch.object(probes_extra.socket, "create_connection", return_value=_FakeSurface(None)):
        out = probes_extra.probe_tls_san_enum("example.com", {})
    assert out["status"] == "error"
    assert out["data"]["verification_failed"] is True
    assert _severities(out) == []


# ---------------------------------------------------------------------------
# 7. mail extras
# ---------------------------------------------------------------------------

MTA_STS_TESTING = (
    "version: STSv1\n"
    "mode: testing\n"
    "mx: mail.example.com\n"
    "max_age: 86400\n"
)

MTA_STS_ENFORCE = (
    "version: STSv1\n"
    "mode: enforce\n"
    "mx: mail.example.com\n"
    "max_age: 604800\n"
)


def _mail_probe(records, policy_body):
    def handle(method, url, **kwargs):
        return FakeResponse(200, policy_body)

    with patch.object(probes_extra, "_dns_txt", side_effect=_txt_records(records)), \
            patch.object(probes_extra._SESSION, "request", side_effect=handle):
        return probes_extra.probe_mail_extra_records("example.com", {})


def test_mail_testing_mode_is_low_and_missing_tlsrpt_is_info():
    records = {
        "default._bimi.example.com": ["v=BIMI1; l=https://example.com/logo.svg"],
        "_smtp._tls.example.com": [],
        "_mta-sts.example.com": ["v=STSv1; id=20240101T000000"],
    }
    out = _mail_probe(records, MTA_STS_TESTING)
    assert out["status"] == "ok"
    assert out["data"]["bimi"]["present"] is True
    assert out["data"]["mta_sts"]["mode"] == "testing"
    assert out["data"]["mta_sts"]["dns_record_present"] is True
    assert out["data"]["tls_rpt"]["present"] is False
    severities = _severities(out)
    assert "LOW" in severities
    assert "INFO" in severities
    assert all(severity in ("LOW", "INFO") for severity in severities)


def test_mail_enforce_mode_is_a_positive_note():
    records = {
        "default._bimi.example.com": [],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
        "_mta-sts.example.com": ["v=STSv1; id=20240101T000000"],
    }
    out = _mail_probe(records, MTA_STS_ENFORCE)
    assert out["status"] == "ok"
    assert out["data"]["mta_sts"]["mode"] == "enforce"
    assert out["data"]["mta_sts"]["mx"] == ["mail.example.com"]
    assert out["data"]["positive_notes"]
    assert _severities(out) == []


def test_mail_nothing_published_is_empty():
    with patch.object(probes_extra, "_dns_txt", side_effect=_txt_records({})):
        routes = {("GET", "https://mta-sts.example.com/.well-known/mta-sts.txt"): FakeResponse(404, "")}
        with mock_session(routes):
            out = probes_extra.probe_mail_extra_records("example.com", {})
    assert out["status"] == "empty"
    assert out["data"]["bimi"]["present"] is False
    assert _severities(out) == ["INFO"]


# ---------------------------------------------------------------------------
# 8. JS source maps
# ---------------------------------------------------------------------------

PAGE_WITH_SCRIPT = (
    "<html><head><script src=\"/static/app.js\"></script>"
    "<script src=\"https://cdn.other.test/vendor.js\"></script></head></html>"
)

SOURCE_MAP = json.dumps(
    {
        "version": 3,
        "file": "app.js",
        "sources": ["webpack:///./src/index.ts", "webpack:///./src/api.ts"],
        "mappings": "AAAA,SAAS",
    }
)


def test_public_source_map_is_high():
    routes = {
        ("GET", BASE + "/"): FakeResponse(200, PAGE_WITH_SCRIPT),
        ("GET", BASE + "/static/app.js.map"): FakeResponse(200, SOURCE_MAP),
    }
    with mock_session(routes):
        out = probes_extra.probe_js_sourcemaps("example.com", {})
    assert out["status"] == "ok"
    assert out["data"]["maps_found"] == 1
    assert out["data"]["cross_origin_skipped"] == 1
    assert out["data"]["same_origin_scripts"] == 1
    assert _severities(out) == ["HIGH"]
    evidence = " ".join(out["findings_seed"][0]["evidence"])
    assert BASE + "/static/app.js.map" in evidence


def test_html_catchall_is_not_a_source_map():
    routes = {
        ("GET", BASE + "/"): FakeResponse(200, PAGE_WITH_SCRIPT),
        ("GET", BASE + "/static/app.js.map"): FakeResponse(200, "<html>not found really</html>"),
    }
    with mock_session(routes):
        out = probes_extra.probe_js_sourcemaps("example.com", {})
    assert out["status"] == "empty"
    assert out["data"]["maps_found"] == 0
    assert _severities(out) == []


def test_page_without_scripts_is_empty():
    routes = {("GET", BASE + "/"): FakeResponse(200, "<html><body>hello</body></html>")}
    with mock_session(routes):
        out = probes_extra.probe_js_sourcemaps("example.com", {})
    assert out["status"] == "empty"
    assert out["data"]["scripts_found"] == 0


# ---------------------------------------------------------------------------
# Cross-cutting contract guarantees
# ---------------------------------------------------------------------------

def test_all_probes_degrade_without_network():
    with patch.object(
        probes_extra._SESSION, "request", side_effect=requests.ConnectionError("offline")
    ), patch.object(
        probes_extra.socket, "create_connection", side_effect=OSError("offline")
    ), patch.object(
        probes_extra, "_dns_txt", return_value=None
    ):
        for probe in probes_extra.PROBES:
            out = probe["func"]("example.com", {})
            assert isinstance(out, dict), probe["id"]
            assert out["status"] in STATUS_VALUES, probe["id"]
            assert out["confidence"] in CONFIDENCE_VALUES, probe["id"]
            assert isinstance(out["warnings"], list), probe["id"]
            assert isinstance(out["data"], dict), probe["id"]
            # "unavailable" only happens when dns_client is not importable.
            assert out["status"] in {"error", "unavailable"}, probe["id"]
            for finding in out.get("findings_seed", []):
                assert finding["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
                assert finding["confidence"] in CONFIDENCE_VALUES
                assert isinstance(finding["evidence"], list)


def test_all_probes_tolerate_empty_targets():
    for probe in probes_extra.PROBES:
        out = probe["func"]("", {})
        assert isinstance(out, dict), probe["id"]
        assert out["status"] in STATUS_VALUES, probe["id"]


def test_all_probes_return_contract_on_plain_404s():
    def handle(method, url, **kwargs):
        return FakeResponse(404, "not found")

    with patch.object(probes_extra._SESSION, "request", side_effect=handle), patch.object(
        probes_extra.socket, "create_connection", side_effect=OSError("no tls in test")
    ), patch.object(probes_extra, "_dns_txt", side_effect=_txt_records({})):
        for probe in probes_extra.PROBES:
            out = probe["func"]("example.com", {"timeout": 4})
            assert out["status"] in STATUS_VALUES, probe["id"]
            assert out["confidence"] in CONFIDENCE_VALUES, probe["id"]
            assert isinstance(out["data"], dict), probe["id"]
            assert isinstance(out["warnings"], list), probe["id"]


def _network_available():
    try:
        requests.get("https://example.com", timeout=6, verify=True)
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _network_available(), reason="no outbound network for live smoke test")
def test_live_smoke_example_com():
    for probe in probes_extra.PROBES:
        out = probe["func"]("example.com", {"timeout": 8})
        assert out["status"] in STATUS_VALUES, probe["id"]
        assert out["confidence"] in CONFIDENCE_VALUES, probe["id"]
        assert isinstance(out["data"], dict), probe["id"]
