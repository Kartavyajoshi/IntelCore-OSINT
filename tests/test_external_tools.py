"""Tests for the external-tool parity layer (``functions/external_tools.py``).

The binaries are not installed on the test machine, so the important part is the
native path plus the parsers: every fixture below is realistic tool output and the
assertions pin the exact parsed shape.  No test performs network I/O; binary runs
are simulated by patching the module's subprocess helper.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

import external_tools as et


# ---------------------------------------------------------------------------
# Fixtures: realistic tool output
# ---------------------------------------------------------------------------

SUBFINDER_TEXT = """www.example.com
api.example.com
*.dev.example.com
WWW.Example.COM
example.com
not a host
http://bad.example.com
-bad.example.com
mail.example.com.
mail.example.com
"""

HTTPX_JSONL = """{"url":"https://example.com","status_code":200,"title":"Example Domain","tech":["nginx","Cloudflare"],"webserver":"cloudflare","content_length":1256}
{"url":"https://api.example.com","status_code":401,"title":"","tech":"Express,Node.js","webserver":"nginx","content_length":0}
this is not json
{"input":"https://www.example.com","status":301,"title":"Redirect","tech":null,"server":"nginx","content-length":"169"}
"""

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn --top-ports 100 --open -oX - 127.0.0.1" start="1700000000" version="7.94" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="100" services="80,443,8080"/>
<host starttime="1700000001" endtime="1700000002">
<status state="up" reason="user-set"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost" type="PTR"/></hostnames>
<ports>
<extraports state="closed" count="97"><extrareasons reason="conn-refused" count="97" proto="tcp" ports="80"/></extraports>
<port protocol="tcp" portid="8080"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http-proxy" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.25.3" extrainfo="Ubuntu"/></port>
<port protocol="tcp" portid="22"><state state="closed" reason="conn-refused"/><service name="ssh" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished time="1700000002" elapsed="0.11" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""

NUCLEI_JSONL = """{"template-id":"CVE-2024-1234","info":{"name":"Example RCE","severity":"critical"},"matched-at":"https://example.com/vuln","host":"example.com"}
{"template-id":"tech-detect","info":{"name":"Nginx Detection","severity":"Info"},"matched-at":"https://example.com","host":"example.com"}
garbage line
{"template-id":"xss-reflected","info":{"name":"Reflected XSS","severity":"medium"},"matched":"https://api.example.com/search?q=1","host":"api.example.com"}
"""

URL_LINES = """https://example.com/a
http://example.com/b?x=1
HTTPS://Example.com/C
https://example.com/a
ftp://example.com/file
not a url

https://example.com/path with space
"""

WAFW00F_CLOUDFLARE = """[*] Checking https://example.com
[+] The site https://example.com is behind Cloudflare (Cloudflare Inc.) WAF.
[~] Number of requests: 8
"""

WAFW00F_AWS = """[*] Checking https://example.com
[+] The site https://example.com is behind AWS WAF (Amazon) WAF.
"""

WAFW00F_UNKNOWN = """[*] Checking https://example.com
[+] The site https://example.com is behind a WAF or some sort of security solution but we don't know which.
[~] Number of requests: 12
"""

WAFW00F_NONE = """[*] Checking https://example.com
[-] No WAF detected by the generic detection
[~] Number of requests: 8
"""

DNSX_TEXT = """example.com [A] [93.184.216.34]
example.com [AAAA] [2606:2800:220:1:248:1893:25c8:1946]
example.com [MX] [0 .]
example.com [NS] [a.iana-servers.net]
"""

NSLOOKUP_TEXT = """Server:  UnKnown
Address:  192.168.1.1

Name:    example.com
Addresses:  93.184.215.14
          2606:2800:21f:cb07:6820:80da:af6b:8b2c

Name:    www.example.com
Address:  93.184.215.15
"""

NAABU_TEXT = """[INF] Starting scan on 1 host
example.com:80
example.com:443
example.com:80
[INF] Found 2 ports
"""

WHATWEB_TEXT = """https://example.com [200 OK] Country[RESERVED][ZZ], HTTPServer[cloudflare], IP[104.20.23.154], Title[Example Domain]
https://api.example.com [401 Unauthorized] HTTPServer[nginx], X-Powered-By[Express]
"""

SSLSCAN_TEXT = """Version: 2.1.5
Connected to 93.184.215.14:443

Testing SSL server example.com on port 443 using SNI name example.com

  SSL/TLS Protocols:
SSLv2     disabled
SSLv3     disabled
TLSv1.0   disabled
TLSv1.1   disabled
TLSv1.2   enabled
TLSv1.3   enabled

  TLS Fallback SCSV:
Server supports TLS Fallback SCSV

  Heartbleed:
TLSv1.3 not vulnerable to heartbleed
TLSv1.2 not vulnerable to heartbleed

  Certificate:
Subject:  CN=example.com
Issuer:   DigiCert TLS RSA SHA256 2020 CA1

  SSL Ciphers Supported in s_server binary
Accepted  TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384
Accepted  TLSv1.3  256 bits  TLS_AES_256_GCM_SHA384
"""

OPENSSL_TEXT = """CONNECTED(00000003)
---
subject=CN=example.com
issuer=C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1
---
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Verify return code: 0 (ok)
"""

WHOIS_TEXT = """% IANA WHOIS server
Domain Name: EXAMPLE.COM
Registrar: RESERVED-Internet Assigned Numbers Authority
Updated Date: 2023-08-14T07:01:38Z
Domain Name: EXAMPLE.COM
"""

SUBZY_TEXT = """[VULNERABLE] blog.example.com
[NOT VULNERABLE] api.example.com
[+] shop.example.com => possible takeover
[+] www.example.com is not vulnerable
"""

DNSRECON_TEXT = """[*] Performing General Enumeration of Domain: example.com
[-] DNSSEC is not configured for example.com
[*]      SOA ns.icann.org 199.4.137.1
[*]      NS a.iana-servers.net 199.4.137.2
[*]      NS b.iana-servers.net 199.4.137.3
[*]      A example.com 93.184.215.14
[*]      MX example.com 10 mail.example.com
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _clear_caches():
    et._VERSION_CACHE.clear()
    et._IDENTITY_CACHE.clear()
    yield
    et._VERSION_CACHE.clear()
    et._IDENTITY_CACHE.clear()


def _exec_result(stdout="", stderr="", exit_code=0, timed_out=False, error=None):
    return {
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "error": error,
    }


def _native(spec_id, target="example.com", timeout=30):
    return et.TOOL_SPECS[spec_id]["native_fallback"](target, timeout)


# ---------------------------------------------------------------------------
# Spec integrity
# ---------------------------------------------------------------------------

REQUIRED_IDS = {
    "subfinder", "amass", "dnsx", "dig", "nslookup", "nmap", "naabu", "httpx",
    "whatweb", "wafw00f", "sslscan", "openssl", "whois", "gau", "waybackurls",
    "katana", "theHarvester", "subzy", "dnsrecon", "gobuster",
}

SPEC_KEYS = {
    "id", "name", "category", "binary", "homepage", "method", "kinds",
    "native_fallback", "command_builder", "parser", "timeout",
}


def test_specs_cover_every_required_tool():
    assert len(et.TOOL_SPECS) >= 18
    assert REQUIRED_IDS.issubset(set(et.TOOL_SPECS))
    assert REQUIRED_IDS - set(et.TOOL_SPECS) == set()


def test_every_spec_has_the_documented_shape():
    for tool_id, spec in et.TOOL_SPECS.items():
        assert SPEC_KEYS.issubset(spec), tool_id
        assert spec["id"] == tool_id
        assert isinstance(spec["name"], str) and spec["name"]
        assert isinstance(spec["category"], str) and spec["category"]
        assert spec["binary"] is None or isinstance(spec["binary"], str)
        assert isinstance(spec["homepage"], str) and spec["homepage"].startswith("http")
        assert isinstance(spec["method"], str) and spec["method"]
        assert isinstance(spec["kinds"], tuple) and spec["kinds"]
        assert set(spec["kinds"]) <= {"domain", "url", "ip", "email", "username"}
        assert spec["native_fallback"] is None or callable(spec["native_fallback"])
        assert spec["command_builder"] is None or callable(spec["command_builder"])
        assert spec["parser"] is None or callable(spec["parser"])
        assert isinstance(spec["timeout"], int) and spec["timeout"] > 0
        assert spec["method"].isascii()
        assert spec["name"].isascii()


def test_required_tools_all_have_a_native_fallback():
    for tool_id in REQUIRED_IDS:
        assert callable(et.TOOL_SPECS[tool_id]["native_fallback"]), tool_id


def test_parsers_cover_every_binary_with_a_builder():
    for tool_id, spec in et.TOOL_SPECS.items():
        if callable(spec["command_builder"]):
            assert callable(spec["parser"]), "%s has a command but no parser" % tool_id


def test_unavailable_tools_are_honest():
    for tool_id in ("nuclei", "massdns", "shuffledns", "shodan", "spiderfoot", "recon-ng"):
        spec = et.TOOL_SPECS[tool_id]
        assert spec["native_fallback"] is None
        assert isinstance(spec["unavailable_reason"], str) and spec["unavailable_reason"]


def test_command_builders_are_safe_argv_lists():
    for tool_id, spec in et.TOOL_SPECS.items():
        builder = spec["command_builder"]
        if not callable(builder):
            continue
        command = builder("example.com")
        assert isinstance(command, list) and command, tool_id
        assert all(isinstance(part, str) and part for part in command), tool_id
        for part in command:
            for char in (";", "|", "&", ">", "<", "`", "$", "(", ")"):
                assert char not in part, "%s command contains %r" % (tool_id, part)


def test_nmap_command_is_read_only_and_uses_stdout():
    command = et.TOOL_SPECS["nmap"]["command_builder"]("127.0.0.1")
    assert command[:5] == ["nmap", "-sT", "-Pn", "--top-ports", "100"]
    assert command[-2:] == ["-", "127.0.0.1"]
    assert "-sS" not in command
    assert "-A" not in command
    assert "--script" not in command
    assert "-oN" not in command
    assert "-oX" in command


def test_top_100_ports_is_a_sane_unique_list():
    assert len(et.TOP_100_PORTS) == 100
    assert len(set(et.TOP_100_PORTS)) == 100
    assert all(1 <= port <= 65535 for port in et.TOP_100_PORTS)
    assert et.TOP_100_PORTS == tuple(sorted(et.TOP_100_PORTS))


def test_module_source_has_no_unsafe_patterns():
    source = (ROOT / "functions" / "external_tools.py").read_text(encoding="utf-8")
    assert source.isascii(), "module source must stay ASCII"
    assert "shell=True" not in source
    assert "verify=False" not in source
    assert "except:" not in source


# ---------------------------------------------------------------------------
# Target validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    "example.com",
    "www.example.com",
    "https://example.com/path",
    "127.0.0.1",
    "user@example.com",
    "example.com:8443",
])
def test_validate_target_accepts_documented_shapes(target):
    ok, reason = et.validate_target(target)
    assert ok, "%s rejected: %s" % (target, reason)


@pytest.mark.parametrize("target", [
    "example.com; whoami",
    "example.com && id",
    "example.com|cat",
    "`id`",
    "$(id)",
    "a b",
    "example.com\nrm -rf /",
    "-oN",
    "",
    "   ",
    "exa<mple.com",
    "example.com'quote",
])
def test_validate_target_rejects_metacharacters(target):
    ok, reason = et.validate_target(target)
    assert not ok
    assert reason


def test_validate_target_rejects_overlong_targets():
    ok, reason = et.validate_target("a" * 254)
    assert not ok
    assert "253" in reason


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def test_parse_subfinder_sorted_unique_hostnames():
    assert et.parse_subfinder(SUBFINDER_TEXT) == [
        "api.example.com",
        "dev.example.com",
        "example.com",
        "mail.example.com",
        "www.example.com",
    ]


def test_parse_subfinder_ignores_empty_input():
    assert et.parse_subfinder("") == []
    assert et.parse_subfinder(None) == []


def test_parse_httpx_jsonl_exact_records():
    assert et.parse_httpx_jsonl(HTTPX_JSONL) == [
        {
            "url": "https://example.com",
            "status": 200,
            "title": "Example Domain",
            "tech": ["nginx", "Cloudflare"],
            "server": "cloudflare",
            "content_length": 1256,
        },
        {
            "url": "https://api.example.com",
            "status": 401,
            "title": None,
            "tech": ["Express", "Node.js"],
            "server": "nginx",
            "content_length": 0,
        },
        {
            "url": "https://www.example.com",
            "status": 301,
            "title": "Redirect",
            "tech": [],
            "server": "nginx",
            "content_length": 169,
        },
    ]


def test_parse_nmap_xml_exact_ports():
    assert et.parse_nmap_xml(NMAP_XML) == [
        {"port": 8080, "protocol": "tcp", "state": "open",
         "service": "http-proxy", "version": ""},
        {"port": 443, "protocol": "tcp", "state": "open",
         "service": "https", "version": "nginx 1.25.3"},
        {"port": 22, "protocol": "tcp", "state": "closed",
         "service": "ssh", "version": ""},
    ]


def test_parse_nmap_xml_rejects_invalid_document():
    with pytest.raises(ValueError):
        et.parse_nmap_xml("<nmaprun><host></nmaprun>")
    assert et.parse_nmap_xml("") == []


def test_parse_nuclei_jsonl_exact_findings():
    assert et.parse_nuclei_jsonl(NUCLEI_JSONL) == [
        {
            "template": "CVE-2024-1234",
            "severity": "critical",
            "name": "Example RCE",
            "matched_at": "https://example.com/vuln",
            "host": "example.com",
        },
        {
            "template": "tech-detect",
            "severity": "info",
            "name": "Nginx Detection",
            "matched_at": "https://example.com",
            "host": "example.com",
        },
        {
            "template": "xss-reflected",
            "severity": "medium",
            "name": "Reflected XSS",
            "matched_at": "https://api.example.com/search?q=1",
            "host": "api.example.com",
        },
    ]


def test_parse_url_lines_sorted_unique_http_urls():
    assert et.parse_url_lines(URL_LINES) == [
        "http://example.com/b?x=1",
        "https://Example.com/C",
        "https://example.com/a",
    ]


def test_parse_wafw00f_cloudflare():
    assert et.parse_wafw00f(WAFW00F_CLOUDFLARE) == {"detected": True, "waf": "Cloudflare"}


def test_parse_wafw00f_aws():
    assert et.parse_wafw00f(WAFW00F_AWS) == {"detected": True, "waf": "AWS WAF"}


def test_parse_wafw00f_unknown_waf_is_not_guessed():
    assert et.parse_wafw00f(WAFW00F_UNKNOWN) == {"detected": True, "waf": None}


def test_parse_wafw00f_no_waf():
    assert et.parse_wafw00f(WAFW00F_NONE) == {"detected": False, "waf": None}


def test_parse_dnsx_records():
    assert et.parse_dnsx_records(DNSX_TEXT) == [
        {"host": "example.com", "type": "A", "value": "93.184.216.34"},
        {"host": "example.com", "type": "AAAA", "value": "2606:2800:220:1:248:1893:25c8:1946"},
        {"host": "example.com", "type": "MX", "value": "0 ."},
        {"host": "example.com", "type": "NS", "value": "a.iana-servers.net"},
    ]


def test_parse_dig_answer():
    line = "example.com.\t300\tIN\tA\t93.184.215.14"
    assert et.parse_dig_answer(line) == [
        {"name": "example.com", "ttl": "300", "type": "A", "value": "93.184.215.14"},
    ]
    assert et.parse_dig_answer('"v=spf1 -all"') == [
        {"name": "", "ttl": "", "type": "", "value": '"v=spf1 -all"'},
    ]


def test_parse_nslookup_skips_resolver_address():
    assert et.parse_nslookup(NSLOOKUP_TEXT) == {
        "names": ["example.com", "www.example.com"],
        "addresses": [
            "93.184.215.14",
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
            "93.184.215.15",
        ],
    }


def test_parse_host_port_lines():
    assert et.parse_host_port_lines(NAABU_TEXT) == [
        {"host": "example.com", "port": 80},
        {"host": "example.com", "port": 443},
    ]


def test_parse_whatweb():
    assert et.parse_whatweb(WHATWEB_TEXT) == [
        {
            "url": "https://example.com",
            "status": "200 OK",
            "tech": {
                "Country": "RESERVED",
                "HTTPServer": "cloudflare",
                "IP": "104.20.23.154",
                "Title": "Example Domain",
            },
        },
        {
            "url": "https://api.example.com",
            "status": "401 Unauthorized",
            "tech": {"HTTPServer": "nginx", "X-Powered-By": "Express"},
        },
    ]


def test_parse_sslscan_summary():
    assert et.parse_sslscan(SSLSCAN_TEXT) == {
        "enabled_protocols": ["TLSv1.2", "TLSv1.3"],
        "disabled_protocols": ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"],
        "cipher_count": 2,
        "heartbleed": False,
        "subject": "CN=example.com",
        "issuer": "DigiCert TLS RSA SHA256 2020 CA1",
    }


def test_parse_openssl_s_client():
    assert et.parse_openssl_s_client(OPENSSL_TEXT) == {
        "subject": "CN=example.com",
        "issuer": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1",
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "verify_return_code": "0 (ok)",
        "verify_error": None,
    }


def test_parse_whois_text_keeps_first_value():
    assert et.parse_whois_text(WHOIS_TEXT) == {
        "domain name": "EXAMPLE.COM",
        "registrar": "RESERVED-Internet Assigned Numbers Authority",
        "updated date": "2023-08-14T07:01:38Z",
    }


def test_parse_emails_sorted_unique():
    assert et.parse_emails(
        "Contact: Security@Example.com or sales@example.co.uk. Ignore not-an-email@ here."
    ) == ["sales@example.co.uk", "security@example.com"]


def test_parse_subzy_verdicts():
    assert et.parse_subzy(SUBZY_TEXT) == [
        {"subdomain": "blog.example.com", "status": "VULNERABLE", "vulnerable": True},
        {"subdomain": "api.example.com", "status": "NOT VULNERABLE", "vulnerable": False},
        {"subdomain": "shop.example.com", "status": "VULNERABLE", "vulnerable": True},
        {"subdomain": "www.example.com", "status": "NOT VULNERABLE", "vulnerable": False},
    ]


def test_parse_dnsrecon_records():
    assert et.parse_dnsrecon(DNSRECON_TEXT) == [
        {"type": "SOA", "name": "ns.icann.org", "value": "199.4.137.1"},
        {"type": "NS", "name": "a.iana-servers.net", "value": "199.4.137.2"},
        {"type": "NS", "name": "b.iana-servers.net", "value": "199.4.137.3"},
        {"type": "A", "name": "example.com", "value": "93.184.215.14"},
        {"type": "MX", "name": "example.com", "value": "10 mail.example.com"},
    ]


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

DETECT_KEYS = {"id", "name", "binary", "installed", "path", "version",
               "category", "kinds", "method"}


def test_detect_tools_shape_without_binaries(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    inventory = et.detect_tools()
    assert len(inventory) == len(et.TOOL_SPECS)
    for entry in inventory:
        assert set(entry) == DETECT_KEYS
        assert entry["installed"] is False
        assert entry["path"] is None
        assert entry["version"] is None
    assert et.installed_tool_ids() == []


def test_detect_tools_reports_a_real_binary(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nmap.exe" if binary == "nmap" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: "Nmap version 7.99")
    entry = {item["id"]: item for item in et.detect_tools()}["nmap"]
    assert entry["installed"] is True
    assert entry["path"] == r"C:\fake\nmap.exe"
    assert entry["version"] == "Nmap version 7.99"
    assert et.installed_tool_ids() == ["nmap"]


def test_available_ids_include_native_only_tools(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    available = et.available_tool_ids()
    native_ids = {tid for tid, spec in et.TOOL_SPECS.items()
                  if callable(spec["native_fallback"])}
    assert set(available) == native_ids
    assert "dig" in available
    assert "nmap" in available
    assert "nuclei" not in available
    assert "massdns" not in available


def test_available_ids_include_installed_binary_without_native(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nuclei.exe" if binary == "nuclei" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: "nuclei version 3.1.0")
    available = et.available_tool_ids()
    assert "nuclei" in available
    assert et.installed_tool_ids() == ["nuclei"]


def test_binary_identity_rejects_shadowing_program(monkeypatch):
    """The pip-installed 'httpx' HTTP client must not be mistaken for projectdiscovery httpx."""
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\Scripts\httpx.exe" if binary == "httpx" else None)
    monkeypatch.setattr(et, "_exec", lambda *args, **kwargs: _exec_result(
        stderr="Usage: httpx [OPTIONS] URL\nError: No such option '--version'.",
        exit_code=2,
    ))
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    entry = {item["id"]: item for item in et.detect_tools()}["httpx"]
    assert entry["installed"] is False
    assert entry["path"] is None


def test_binary_identity_accepts_projectdiscovery_httpx(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\httpx.exe" if binary == "httpx" else None)
    monkeypatch.setattr(et, "_exec", lambda *args, **kwargs: _exec_result(
        stdout="[INF] Current Version: v1.6.9\n"))
    monkeypatch.setattr(et, "_tool_version", lambda path: "httpx version 1.6.9")
    entry = {item["id"]: item for item in et.detect_tools()}["httpx"]
    assert entry["installed"] is True
    assert entry["version"] == "httpx version 1.6.9"


# ---------------------------------------------------------------------------
# Subprocess helper
# ---------------------------------------------------------------------------

def test_exec_runs_list_without_shell():
    outcome = et._exec([sys.executable, "-c", "print('child-ok')"], 30)
    assert outcome["exit_code"] == 0
    assert "child-ok" in outcome["stdout"]
    assert outcome["timed_out"] is False


def test_exec_reports_timeout():
    outcome = et._exec([sys.executable, "-c", "import time; time.sleep(30)"], 1)
    assert outcome["timed_out"] is True


def test_exec_reports_missing_binary_without_raising():
    outcome = et._exec([str(ROOT / "does-not-exist-binary")], 5)
    assert outcome["error"]
    assert outcome["exit_code"] is None


def test_tool_version_ignores_resolver_address_lines(monkeypatch):
    """nslookup answers '--version' with its resolver address; that is not a version."""
    monkeypatch.setattr(et, "_exec", lambda *args, **kwargs: _exec_result(
        stdout="Default Server:  UnKnown\nAddress:  192.168.1.1\n"))
    assert et._tool_version(r"C:\Windows\System32\nslookup.exe") is None


def test_tool_version_reads_a_real_banner(monkeypatch):
    monkeypatch.setattr(et, "_exec", lambda *args, **kwargs: _exec_result(
        stdout="Nmap version 7.99 ( https://nmap.org )\nPlatform: x86_64\n"))
    assert et._tool_version(r"C:\fake\nmap.exe") == "Nmap version 7.99 ( https://nmap.org )"


# ---------------------------------------------------------------------------
# run_tool
# ---------------------------------------------------------------------------

def test_run_tool_unknown_id_returns_error():
    result = et.run_tool("no-such-tool", "example.com")
    assert result["status"] == "error"
    assert result["mode"] is None
    assert result["data"] is None
    assert result["warnings"]
    assert result["confidence"] == "low"


@pytest.mark.parametrize("bad_target", [
    "example.com; whoami",
    "example.com && id",
    "`id`",
    "a b",
    "",
    "-oN",
    "$(id)",
    "example.com|cat",
])
def test_run_tool_blocks_unsafe_target_without_executing(monkeypatch, bad_target):
    executed = []

    def fail_exec(*args, **kwargs):
        executed.append(args)
        raise AssertionError("no command may run for a rejected target")

    monkeypatch.setattr(et, "_exec", fail_exec)
    result = et.run_tool("dig", bad_target)
    assert result["status"] == "blocked"
    assert result["mode"] is None
    assert result["command"] is None
    assert result["data"] is None
    assert result["error"]
    assert result["warnings"]
    assert result["confidence"] == "low"
    assert executed == []


def test_run_tool_prefers_the_binary(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nmap.exe" if binary == "nmap" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: "Nmap version 7.99")
    monkeypatch.setattr(et, "_exec",
                        lambda *args, **kwargs: _exec_result(stdout=NMAP_XML))
    result = et.run_tool("nmap", "127.0.0.1", timeout=60)
    assert result["status"] == "ok"
    assert result["mode"] == "binary"
    assert result["exit_code"] == 0
    assert result["confidence"] == "high"
    assert result["command"][0] == r"C:\fake\nmap.exe"
    assert "-sT" in result["command"]
    assert result["data"] == et.parse_nmap_xml(NMAP_XML)


def test_run_tool_binary_output_is_parsed_for_nuclei(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nuclei.exe" if binary == "nuclei" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    monkeypatch.setattr(et, "_exec",
                        lambda *args, **kwargs: _exec_result(stdout=NUCLEI_JSONL))
    result = et.run_tool("nuclei", "https://example.com", timeout=60)
    assert result["status"] == "ok"
    assert result["mode"] == "binary"
    assert result["data"] == et.parse_nuclei_jsonl(NUCLEI_JSONL)


def test_run_tool_uses_native_when_binary_missing(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)

    def fake_native(target, timeout):
        return {
            "status": "ok",
            "data": {"target": target, "records": {"A": ["1.2.3.4"]}},
            "warnings": ["native warning"],
            "error": None,
        }

    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback", fake_native)
    result = et.run_tool("dig", "example.com", timeout=30)
    assert result["status"] == "ok"
    assert result["mode"] == "native"
    assert result["command"] is None
    assert result["exit_code"] is None
    assert result["confidence"] == "medium"
    assert "native warning" in result["warnings"]
    assert any("binary not found" in warning for warning in result["warnings"])
    assert result["data"]["records"]["A"] == ["1.2.3.4"]


def test_run_tool_falls_back_to_native_when_binary_exits_nonzero(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nmap.exe" if binary == "nmap" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    monkeypatch.setattr(et, "_exec",
                        lambda *args, **kwargs: _exec_result(stderr="boom", exit_code=1))
    monkeypatch.setitem(et.TOOL_SPECS["nmap"], "native_fallback",
                        lambda target, timeout: et._native_ok(
                            [{"port": 80, "protocol": "tcp", "state": "open",
                              "service": "http", "version": ""}]))
    result = et.run_tool("nmap", "127.0.0.1", timeout=30)
    assert result["status"] == "ok"
    assert result["mode"] == "native"
    assert result["exit_code"] == 1
    assert any("exited with code 1" in warning for warning in result["warnings"])
    assert result["data"][0]["port"] == 80


def test_run_tool_falls_back_to_native_when_binary_times_out(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nmap.exe" if binary == "nmap" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    monkeypatch.setattr(et, "_exec",
                        lambda *args, **kwargs: _exec_result(timed_out=True))
    monkeypatch.setitem(et.TOOL_SPECS["nmap"], "native_fallback",
                        lambda target, timeout: et._native_ok([]))
    result = et.run_tool("nmap", "127.0.0.1", timeout=30)
    assert result["status"] == "ok"
    assert result["mode"] == "native"
    assert any("timed out" in warning for warning in result["warnings"])


def test_run_tool_reports_timeout_when_no_native_exists(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\nuclei.exe" if binary == "nuclei" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    monkeypatch.setattr(et, "_exec",
                        lambda *args, **kwargs: _exec_result(timed_out=True))
    result = et.run_tool("nuclei", "https://example.com", timeout=30)
    assert result["status"] == "timeout"
    assert result["mode"] == "binary"
    assert result["data"] is None
    assert result["confidence"] == "low"


def test_run_tool_reports_unavailable_when_nothing_exists(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    result = et.run_tool("nuclei", "https://example.com")
    assert result["status"] == "unavailable"
    assert result["mode"] is None
    assert result["data"] is None
    assert result["error"]
    assert result["warnings"]
    assert result["confidence"] == "low"


def test_run_tool_reports_unavailable_when_binary_has_no_safe_command(monkeypatch):
    monkeypatch.setattr(et, "_which",
                        lambda binary: r"C:\fake\massdns.exe" if binary == "massdns" else None)
    monkeypatch.setattr(et, "_tool_version", lambda path: None)
    result = et.run_tool("massdns", "example.com")
    assert result["status"] == "unavailable"
    assert result["mode"] is None
    assert any("installed at" in warning for warning in result["warnings"])


def test_run_tool_native_exception_becomes_error_not_a_raise(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)

    def explode(target, timeout):
        raise RuntimeError("native boom")

    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback", explode)
    result = et.run_tool("dig", "example.com")
    assert result["status"] == "error"
    assert result["mode"] == "native"
    assert "native boom" in result["error"]
    assert result["confidence"] == "low"


def test_run_tool_native_unavailable_status_is_propagated(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback",
                        lambda target, timeout: et._native_fail(
                            "dns_client module unavailable", status="unavailable"))
    result = et.run_tool("dig", "example.com")
    assert result["status"] == "unavailable"
    assert result["mode"] == "native"
    assert "dns_client" in result["error"]


def test_run_tool_caps_raw_excerpt(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback",
                        lambda target, timeout: et._native_ok({"blob": "x" * 5000}))
    result = et.run_tool("dig", "example.com")
    assert len(result["raw_excerpt"]) == et.RAW_EXCERPT_CHARS
    assert result["raw_excerpt"].endswith("...[truncated]")


def test_run_tool_caps_large_lists_and_warns(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback",
                        lambda target, timeout: et._native_ok(
                            {"urls": ["https://example.com/%d" % i for i in range(900)]}))
    result = et.run_tool("dig", "example.com")
    assert len(result["data"]["urls"]) == et.MAX_LIST_ITEMS
    assert any("truncated" in warning for warning in result["warnings"])


def test_run_tool_result_envelope_shape(monkeypatch):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback",
                        lambda target, timeout: et._native_ok({"ok": True}))
    result = et.run_tool("dig", "example.com")
    assert set(result) == {
        "status", "tool", "name", "mode", "command", "exit_code", "duration",
        "data", "raw_excerpt", "error", "warnings", "confidence",
    }
    assert result["tool"] == "dig"
    assert isinstance(result["duration"], float)
    assert isinstance(result["warnings"], list)
    assert result["confidence"] in ("high", "medium", "low")


@pytest.mark.parametrize("tool_id", sorted(et.TOOL_SPECS))
def test_every_spec_returns_a_valid_envelope(monkeypatch, tool_id):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    spec = et.TOOL_SPECS[tool_id]
    if callable(spec.get("native_fallback")):
        monkeypatch.setitem(spec, "native_fallback",
                            lambda target, timeout: et._native_ok({"target": target}))
        expected_status = "ok"
        expected_mode = "native"
    else:
        expected_status = "unavailable"
        expected_mode = None
    result = et.run_tool(tool_id, "example.com")
    assert result["status"] == expected_status, tool_id
    assert result["mode"] == expected_mode, tool_id
    assert result["tool"] == tool_id
    assert result["confidence"] in ("high", "medium", "low")
    assert isinstance(result["warnings"], list)
    assert isinstance(result["duration"], float)


@pytest.mark.parametrize("tool_id,target,timeout", [
    (None, None, 120),
    ("dig", 12345, 60),
    ("dig", "example.com", "not-a-number"),
    ("dig", "example.com", -5),
    ("", "example.com", 30),
])
def test_run_tool_never_raises_on_bad_arguments(monkeypatch, tool_id, target, timeout):
    monkeypatch.setattr(et, "_which", lambda binary: None)
    monkeypatch.setitem(et.TOOL_SPECS["dig"], "native_fallback",
                        lambda target, timeout: et._native_ok({"ok": True}))
    result = et.run_tool(tool_id, target, timeout=timeout)
    assert isinstance(result, dict)
    assert result["status"] in {"ok", "unavailable", "error", "timeout", "blocked"}
    assert set(result) == {
        "status", "tool", "name", "mode", "command", "exit_code", "duration",
        "data", "raw_excerpt", "error", "warnings", "confidence",
    }


# ---------------------------------------------------------------------------
# Native fallbacks wired to the repo's own modules
# ---------------------------------------------------------------------------

def test_native_subfinder_uses_ct_and_dns(monkeypatch):
    monkeypatch.setattr(et, "domain_intel", SimpleNamespace(
        crt_sh_subdomains=lambda domain, timeout=25: {
            "status": "ok",
            "source": "crt.sh",
            "subdomains": ["www.example.com", "api.example.com"],
            "certificate_count": 3,
            "error": None,
        }))
    monkeypatch.setattr(et, "dns_client", SimpleNamespace(
        a_records=lambda host: ["1.2.3.4"] if host == "api.example.com" else []))
    outcome = _native("subfinder")
    assert outcome["status"] == "ok"
    assert outcome["data"]["subdomains"] == ["api.example.com", "www.example.com"]
    assert outcome["data"]["resolved"] == [
        {"host": "api.example.com", "a": ["1.2.3.4"]},
        {"host": "www.example.com", "a": []},
    ]


def test_native_dig_collects_typed_records(monkeypatch):
    fake_dns = SimpleNamespace(
        a_records=lambda host: ["93.184.215.14"],
        aaaa_records=lambda host: ["2606:2800:220:1:248:1893:25c8:1946"],
        cname_records=lambda host: [],
        ns_records=lambda host: ["a.iana-servers.net"],
        txt_records=lambda host: ["v=spf1 -all"],
        mx_records=lambda host: [{"priority": 0, "host": "", "null_mx": True, "ips": []}],
        caa_records=lambda host: [],
        soa_record=lambda host: {"primary_ns": "ns.icann.org"},
        ptr_records=lambda host: [],
    )
    monkeypatch.setattr(et, "dns_client", fake_dns)
    outcome = _native("dig")
    assert outcome["status"] == "ok"
    assert outcome["data"]["records"]["A"] == ["93.184.215.14"]
    assert outcome["data"]["records"]["NS"] == ["a.iana-servers.net"]
    assert outcome["data"]["records"]["SOA"] == [{"primary_ns": "ns.icann.org"}]
    assert outcome["data"]["answer_count"] == 6


def test_native_dig_reverse_lookup_for_ip(monkeypatch):
    monkeypatch.setattr(et, "dns_client", SimpleNamespace(
        a_records=lambda host: [],
        aaaa_records=lambda host: [],
        cname_records=lambda host: [],
        ns_records=lambda host: [],
        txt_records=lambda host: [],
        mx_records=lambda host: [],
        caa_records=lambda host: [],
        soa_record=lambda host: None,
        ptr_records=lambda host: ["dns.google"],
    ))
    outcome = _native("dig", target="8.8.8.8")
    assert outcome["status"] == "ok"
    assert outcome["data"]["reverse"] == ["dns.google"]


def test_native_dnsx_reports_every_record_type(monkeypatch):
    monkeypatch.setattr(et, "dns_client", SimpleNamespace(
        a_records=lambda host: ["1.2.3.4"],
        aaaa_records=lambda host: [],
        cname_records=lambda host: [],
        ns_records=lambda host: [],
        txt_records=lambda host: [],
        mx_records=lambda host: [],
        caa_records=lambda host: [],
        soa_record=lambda host: None,
    ))
    outcome = _native("dnsx")
    assert outcome["status"] == "ok"
    assert set(outcome["data"]["records"]) == {"A", "AAAA", "CNAME", "NS", "TXT", "MX", "CAA", "SOA"}
    assert outcome["data"]["answer_count"] == 1


def test_native_dig_unavailable_without_dns_client(monkeypatch):
    monkeypatch.setattr(et, "dns_client", None)
    outcome = _native("dig")
    assert outcome["status"] == "unavailable"
    assert outcome["data"] is None


def test_native_httpx_probes_with_requests(monkeypatch):
    class FakeResponse:
        status_code = 200
        url = "https://example.com/"
        headers = {"Server": "cloudflare", "Content-Type": "text/html; charset=utf-8"}
        text = "<html><head><title>  Example   Domain </title></head></html>"
        content = text.encode("utf-8")
        history = []

    monkeypatch.setattr(et.requests, "get",
                        lambda url, **kwargs: FakeResponse())
    outcome = _native("httpx")
    assert outcome["status"] == "ok"
    assert outcome["data"]["status"] == 200
    assert outcome["data"]["final_url"] == "https://example.com/"
    assert outcome["data"]["title"] == "Example Domain"
    assert outcome["data"]["server"] == "cloudflare"
    assert outcome["data"]["content_type"] == "text/html; charset=utf-8"
    assert outcome["data"]["content_length"] == len(FakeResponse.content)


def test_native_httpx_handles_request_failure(monkeypatch):
    def explode(url, **kwargs):
        raise et.requests.RequestException("connection refused")

    monkeypatch.setattr(et.requests, "get", explode)
    outcome = _native("httpx")
    assert outcome["status"] == "error"
    assert outcome["data"] is None
    assert "connection refused" in outcome["error"]


def test_native_nmap_uses_network_scanner(monkeypatch):
    calls = {}

    def fake_scan(target, port_range="1-1000", timeout=5):
        calls["target"] = target
        calls["port_range"] = port_range
        return {
            "status": "success",
            "open_ports": [445, 135],
            "services": {
                135: {"detected_service": "msrpc"},
                445: {"detected_service": "microsoft-ds"},
            },
            "scan_details": {"ports_scanned": len(port_range.split(","))},
        }

    monkeypatch.setattr(et, "network_scanner_free",
                        SimpleNamespace(network_scanner_free=fake_scan))
    outcome = _native("nmap", target="127.0.0.1")
    assert outcome["status"] == "ok"
    assert calls["target"] == "127.0.0.1"
    assert len(calls["port_range"].split(",")) == 100
    assert outcome["data"] == [
        {"port": 135, "protocol": "tcp", "state": "open", "service": "msrpc", "version": ""},
        {"port": 445, "protocol": "tcp", "state": "open",
         "service": "microsoft-ds", "version": ""},
    ]


def test_native_naabu_returns_host_port_pairs(monkeypatch):
    monkeypatch.setattr(et, "network_scanner_free", SimpleNamespace(
        network_scanner_free=lambda target, port_range="", timeout=5: {
            "status": "success",
            "open_ports": [80, 443],
            "services": {},
            "scan_details": {"ports_scanned": 100},
        }))
    outcome = _native("naabu")
    assert outcome["data"] == [
        {"host": "example.com", "port": 80},
        {"host": "example.com", "port": 443},
    ]


def test_native_whois_uses_whois_extended(monkeypatch):
    monkeypatch.setattr(et, "whois_extended", SimpleNamespace(
        whois_extended=lambda target: {
            "status": "ok",
            "target": target,
            "lookup_domain": target,
            "registrar_info": {"name": "Example Registrar"},
            "registrant_info": {},
            "dates": {"created": "1995-08-14T04:00:00Z"},
            "nameservers": ["a.iana-servers.net"],
            "domain_status": ["clientTransferProhibited"],
            "dnssec": False,
            "sources": ["rdap"],
            "warnings": [],
        }))
    outcome = _native("whois")
    assert outcome["status"] == "ok"
    assert outcome["data"]["registrar_info"]["name"] == "Example Registrar"
    assert outcome["data"]["dates"]["created"] == "1995-08-14T04:00:00Z"
    assert outcome["data"]["dnssec"] is False


def test_native_wafw00f_uses_detect_waf(monkeypatch):
    monkeypatch.setattr(et, "detect_waf", SimpleNamespace(
        detect_waf=lambda domain, subdomains: {
            "status": "success",
            "results": [{
                "target": domain,
                "has_waf": True,
                "waf_name": "Cloudflare",
                "detection_method": "Header Detection",
            }],
        }))
    outcome = _native("wafw00f")
    assert outcome["status"] == "ok"
    assert outcome["data"]["detected"] is True
    assert outcome["data"]["waf"] == "Cloudflare"


def test_native_sslscan_maps_certificate_fields(monkeypatch):
    monkeypatch.setattr(et, "certificate_analysis_free", SimpleNamespace(
        certificate_analysis_free=lambda target: {
            "status": "completed",
            "host": target,
            "port": 443,
            "certificate": {
                "subject": "CN=example.com",
                "issuer": "DigiCert",
                "san": ["example.com", "www.example.com"],
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2026-01-01T00:00:00Z",
            },
            "verification": {
                "tls_version": "TLSv1.3",
                "tls_cipher": "TLS_AES_256_GCM_SHA384",
                "tls_cipher_bits": 256,
                "verified": True,
                "chain_length": 2,
            },
            "issues": [],
            "warnings": [],
        }))
    outcome = _native("sslscan")
    assert outcome["status"] == "ok"
    assert outcome["data"]["tls_version"] == "TLSv1.3"
    assert outcome["data"]["tls_cipher"] == "TLS_AES_256_GCM_SHA384"
    assert outcome["data"]["subject"] == "CN=example.com"
    assert outcome["data"]["verified"] is True


def test_native_sslscan_reports_failure(monkeypatch):
    monkeypatch.setattr(et, "certificate_analysis_free", SimpleNamespace(
        certificate_analysis_free=lambda target: {
            "status": "error",
            "error": "connection refused",
            "warnings": [],
        }))
    outcome = _native("sslscan")
    assert outcome["status"] == "error"
    assert outcome["data"] is None


def test_native_katana_combines_crawler_and_js_scanner(monkeypatch):
    monkeypatch.setattr(et, "web_crawler", SimpleNamespace(
        fetch_page=lambda url: "<html><a href='/about'>about</a></html>",
        extract_links=lambda base, page: [
            "https://example.com/about",
            "https://other.example.net/out",
        ],
    ))
    monkeypatch.setattr(et, "js_endpoint_scanner", SimpleNamespace(
        js_endpoint_scanner=lambda domain, max_scripts=6, timeout=8: {
            "status": "completed",
            "endpoints": ["/api/v1/users"],
            "scripts_scanned": 3,
        }))
    outcome = _native("katana")
    assert outcome["status"] == "ok"
    assert "https://example.com/about" in outcome["data"]["urls"]
    assert "https://example.com/api/v1/users" in outcome["data"]["urls"]
    assert outcome["data"]["js_endpoints"] == ["/api/v1/users"]
    assert outcome["data"]["scripts_scanned"] == 3


def test_native_harvester_collects_emails_and_dorks(monkeypatch):
    monkeypatch.setattr(et, "extract_forensic_details", SimpleNamespace(
        extract_forensic_details=lambda domain, subdomains, default_country_code="+91": {
            "status": "success",
            "results": [{
                "emails": ["Security@Example.com", "sales@example.com"],
                "metadata": {"server": "nginx"},
            }],
        }))
    monkeypatch.setattr(et, "google_dorking_osint", SimpleNamespace(
        google_dorking_osint=lambda target, dork_types="all": {
            "status": "success",
            "dorks": {"exposed_files": ["site:example.com filetype:pdf"]},
        }))
    outcome = _native("theHarvester")
    assert outcome["status"] == "ok"
    assert outcome["data"]["emails"] == ["sales@example.com", "security@example.com"]
    assert outcome["data"]["dorks"]["exposed_files"] == ["site:example.com filetype:pdf"]
    assert outcome["data"]["metadata"] == {"server": "nginx"}


def test_native_subzy_uses_takeover_scanner(monkeypatch):
    monkeypatch.setattr(et, "subdomain_takeover_scanner", SimpleNamespace(
        subdomain_takeover_scanner=lambda domain: {
            "status": "completed",
            "domain": domain,
            "summary": {"total_checked": 1, "vulnerable": 1},
            "findings": [{"subdomain": "blog.example.com", "verdict": "CONFIRMED"}],
            "vulnerable_subdomains": ["blog.example.com"],
            "dangling_cnames": [],
            "at_risk": [],
            "warnings": [],
        }))
    outcome = _native("subzy")
    assert outcome["status"] == "ok"
    assert outcome["data"]["summary"]["vulnerable"] == 1
    assert outcome["data"]["vulnerable_subdomains"] == ["blog.example.com"]


def test_native_dnsrecon_uses_dns_enum_advanced(monkeypatch):
    calls = {}

    def fake_enum(target, bruteforce=True, zone_transfer=True, passive=True):
        calls["args"] = (target, bruteforce, zone_transfer, passive)
        return {
            "status": "completed",
            "target": target,
            "records": {"A": ["93.184.215.14"]},
            "dns_records": {"A": ["93.184.215.14"]},
            "subdomains": [],
            "nameservers": ["a.iana-servers.net"],
            "wildcard": {"wildcard": False},
            "intelligence": {},
            "warnings": [],
        }

    monkeypatch.setattr(et, "dns_enum_advanced", SimpleNamespace(
        dns_enum_advanced=fake_enum))
    outcome = _native("dnsrecon")
    assert outcome["status"] == "ok"
    assert calls["args"] == ("example.com", False, False, True)
    assert outcome["data"]["records"]["A"] == ["93.184.215.14"]


def test_native_gobuster_uses_directory_enumeration(monkeypatch):
    monkeypatch.setattr(et, "enumerate_directories_optimized", SimpleNamespace(
        enumerate_directories_optimized=lambda domain, subdomains=None, max_threads=10: {
            "status": "success",
            "scan_summary": {"total_directories_found": 2},
            "results": [{"target": domain, "unique_directories": ["/admin"]}],
        }))
    outcome = _native("gobuster")
    assert outcome["status"] == "ok"
    assert outcome["data"]["scan_summary"]["total_directories_found"] == 2
    assert any("curated small directory list" in warning for warning in outcome["warnings"])


def test_native_waybackurls_uses_archived_snapshots(monkeypatch):
    monkeypatch.setattr(et, "wayback_machine_analyzer", SimpleNamespace(
        wayback_machine_analyzer=lambda target: {
            "status": "success",
            "target": target,
            "snapshots": [
                {"url": "https://example.com/old", "timestamp": "20040101000000"},
                {"url": "https://example.com/new", "timestamp": "20200101000000"},
            ],
            "discovered_urls": {"sample_urls": ["https://example.com/old"], "total_archived": 4},
            "intelligence": {"first_capture": "2004", "latest_capture": "2020"},
        }))
    outcome = _native("waybackurls")
    assert outcome["status"] == "ok"
    assert outcome["data"]["urls"] == ["https://example.com/new", "https://example.com/old"]
    assert outcome["data"]["snapshot_count"] == 2
