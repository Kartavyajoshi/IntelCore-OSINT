"""Regression tests for the full-stack audit & polish fixes."""

import json
import socket
import sqlite3
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

import cache_manager
from api_utils import ValidationUtils
from config import APIConfig, Config, ScanConfig
from database import DatabaseManager
from enhanced_executor import EnhancedExecutor, ModuleStatus
from export_manager import export_graph_html, export_markdown
from findings import build_findings
from knowledge_sources import gather_knowledge_sources
from web_app import _safe_slug, app


def test_config_load_from_file_instantiates_nested_dataclasses(tmp_path: Path):
    cfg = Config(
        api=APIConfig(timeout=45),
        scan=ScanConfig(max_threads=8),
        cache=Config.load_from_file("__nonexistent__").cache,
        logging=Config.load_from_file("__nonexistent__").logging,
        database=Config.load_from_file("__nonexistent__").database,
        report=Config.load_from_file("__nonexistent__").report,
        crawler=Config.load_from_file("__nonexistent__").crawler,
        credential=Config.load_from_file("__nonexistent__").credential,
        gov_data=Config.load_from_file("__nonexistent__").gov_data,
    )
    cfg_path = tmp_path / "config.json"
    cfg.save_to_file(str(cfg_path))
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw["api"]["unknown_extra_key"] = "ignored"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")

    loaded = Config.load_from_file(str(cfg_path))
    assert isinstance(loaded.api, APIConfig)
    assert isinstance(loaded.scan, ScanConfig)
    assert loaded.api.timeout == 45
    assert loaded.scan.max_threads == 8


def test_cache_manager_filtered_clear_and_atomic_roundtrip(tmp_path: Path):
    mgr = cache_manager.CacheManager.__new__(cache_manager.CacheManager)
    mgr.config = Config.load_from_file("__nonexistent__").cache
    mgr.config.cache_dir = str(tmp_path)
    mgr.cache_dir = tmp_path
    mgr.enabled = True
    mgr.fingerprint = "testfp"
    import threading
    mgr._lock = threading.RLock()
    mgr._index_file = tmp_path / "_index.json"

    mgr.set("dns_enum", "example.com", {"status": "completed", "records": ["1.1.1.1"]})
    mgr.set("whois_ext", "example.com", {"status": "completed", "registrar": "Test"})
    mgr.set("dns_enum", "other.org", {"status": "completed", "records": ["8.8.8.8"]})

    assert mgr.get("dns_enum", "example.com")["records"] == ["1.1.1.1"]

    removed = mgr.clear(module="dns_enum", target="example.com")
    assert removed == 1
    assert mgr.get("dns_enum", "example.com") is None
    assert mgr.get("whois_ext", "example.com") is not None
    assert mgr.get("dns_enum", "other.org") is not None


def test_database_clear_old_scans_and_delete_clean_children(tmp_path: Path):
    db_file = tmp_path / "audit_db.sqlite"
    db = DatabaseManager.__new__(DatabaseManager)
    db.db_path = str(db_file)
    db.enabled = True
    db._initialize_db()

    scan_id = db.save_scan({
        "target": "old.example.com",
        "timestamp": "2020-01-01T00:00:00",
        "scan_status": "completed",
        "risk_score": {"score": 42, "level": "MEDIUM"},
        "modules_completed": 1,
        "modules_total": 1,
        "duration": 3.25,
        "dns": {"a": ["93.184.216.34"]},
    })
    assert scan_id is not None
    fetched = db.get_scan_by_id(scan_id)
    assert fetched is not None
    assert fetched["duration"] == pytest.approx(3.25)

    removed = db.clear_old_scans(days=30)
    assert removed == 1

    conn = sqlite3.connect(str(db_file))
    try:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0] == 0
    finally:
        conn.close()

    scan_id2 = db.save_scan({
        "target": "fresh.example.com",
        "timestamp": "2099-01-01T00:00:00",
        "scan_status": "completed",
        "risk_score": {"score": 10, "level": "LOW"},
        "modules_completed": 1,
        "modules_total": 1,
        "dns": {"a": ["1.1.1.1"]},
    })
    assert db.delete_scan(scan_id2) is True
    assert db.delete_scan(scan_id2) is False
    assert db.get_scan_by_id(scan_id2) is None


def test_enhanced_executor_cancel_check_and_zero_retry():
    ex = EnhancedExecutor(max_workers=2, timeout_per_module=5)
    res_zero = ex.execute_modules({"m1": lambda: {"ok": True}}, retry_count=0)
    assert res_zero["m1"].status == ModuleStatus.COMPLETED
    assert res_zero["m1"].data == {"ok": True}

    res_cancel = ex.execute_modules(
        {"m1": lambda: {"ok": True}, "m2": lambda: {"ok": True}},
        retry_count=1,
        cancel_check=lambda: True,
    )
    assert all(r.status == ModuleStatus.SKIPPED for r in res_cancel.values())


def test_web_app_safe_slug_and_new_endpoints(tmp_path: Path):
    assert _safe_slug("../../etc/passwd") == "etc_passwd"
    assert _safe_slug("https://example.com/foo:8443") == "https_example.com_foo_8443"
    assert _safe_slug("...") == "scan"

    db_file = tmp_path / "web_test.sqlite"
    db = DatabaseManager.__new__(DatabaseManager)
    db.db_path = str(db_file)
    db.enabled = True
    db._initialize_db()
    scan_id = db.save_scan({
        "target": "example.com",
        "timestamp": "2026-12-01T12:00:00",
        "scan_status": "completed",
        "risk_score": {"score": 15, "level": "LOW"},
        "modules_completed": 1,
        "modules_total": 1,
        "dns_enum": {"dns_records": {"A": ["93.184.216.34"]}},
    })

    client = app.test_client()
    stats_resp = client.get("/api/stats")
    assert stats_resp.status_code == 200
    stats_data = stats_resp.get_json()
    assert "database" in stats_data and "cache" in stats_data

    with patch("web_app.get_database", return_value=db):
        exp_resp = client.get(f"/api/history/{scan_id}/export/md")
        assert exp_resp.status_code == 200
        assert b"example.com" in exp_resp.data

        del_resp = client.delete(f"/api/history/{scan_id}")
        assert del_resp.status_code == 200
        assert del_resp.get_json()["status"] == "deleted"

        assert client.delete(f"/api/history/{scan_id}").status_code == 404


def test_knowledge_sources_mocked_and_findings():
    def fake_get(url, **kwargs):
        class Resp:
            def __init__(self, code, payload):
                self.status_code = code
                self._payload = payload

            def json(self):
                return self._payload

        if "internetdb.shodan.io" in url:
            return Resp(200, {
                "ports": [80, 443],
                "cpes": ["cpe:/a:nginx:nginx"],
                "hostnames": ["example.com"],
                "tags": ["cloud"],
                "vulns": ["CVE-2024-0001"],
            })
        if "greynoise.io" in url:
            return Resp(200, {"noise": True, "riot": False, "classification": "malicious", "name": "Scanner"})
        if "isc.sans.edu" in url:
            return Resp(200, {"ip": {"attacks": 150, "count": 12, "asname": "TESTNET"}})
        if "stat.ripe.net/data/network-info" in url:
            return Resp(200, {"data": {"asns": ["13335"], "prefix": "1.1.1.0/24"}})
        if "stat.ripe.net/data/rpki-validation" in url:
            return Resp(200, {"data": {"status": "invalid"}})
        if "stat.ripe.net/data/abuse-contact-finder" in url:
            return Resp(200, {"data": {"abuse_contacts": ["abuse@example.net"]}})
        if "peeringdb.com" in url:
            return Resp(200, {"data": [{"name": "TestNet", "info_type": "Content", "policy_general": "Open"}]})
        if "urlscan.io" in url:
            return Resp(200, {
                "total": 1,
                "results": [{
                    "page": {"url": "https://example.com/", "server": "nginx", "status": "200"},
                    "task": {"url": "https://example.com/", "time": "2026-12-01T00:00:00Z"},
                    "verdicts": {"overall": {"malicious": True, "score": 100}},
                    "result": "https://urlscan.io/result/123/",
                }],
            })
        if "api.first.org/data/v1/epss" in url:
            return Resp(200, {"data": [{"cve": "CVE-2024-0001", "epss": "0.85", "percentile": "0.99"}]})
        if "cveawg.mitre.org" in url:
            return Resp(200, {
                "containers": {
                    "cna": {
                        "title": "Remote Code Execution in Sample",
                        "descriptions": [{"lang": "en", "value": "Critical flaw allowing RCE."}],
                    }
                }
            })
        return Resp(404, {})

    with patch("knowledge_sources.socket.gethostbyname", side_effect=["1.1.1.1", socket.gaierror("nxdomain")]), \
         patch("knowledge_sources.requests.get", side_effect=fake_get):
        ks = gather_knowledge_sources("example.com")

    assert ks["status"] == "completed"
    assert ks["passive_ports"] == [80, 443]
    assert ks["cves"] == ["CVE-2024-0001"]
    assert ks["rpki_status"] == "invalid"
    assert ks["peeringdb"]["name"] == "TestNet"
    assert ks["urlscan"]["malicious_count"] == 1
    assert ks["cve_details"][0]["epss"] == pytest.approx(0.85)
    assert ks["cve_details"][0]["title"] == "Remote Code Execution in Sample"

    findings = build_findings({"knowledge_sources": ks})
    titles = [f["title"] for f in findings]
    cve_finding = next(f for f in findings if "CVE" in f["title"])
    assert cve_finding["severity"] == "CRITICAL"
    assert "85.00%" in cve_finding["detail"]
    assert any("urlscan.io" in t for t in titles)
    assert any("GreyNoise" in t for t in titles)
    assert any("RPKI" in t for t in titles)
    assert any("DShield" in t for t in titles)

    client = app.test_client()
    src = client.get("/api/sources").get_json()
    assert len(src["sources"]) == 10
    assert len(src["knowledge_sources"]) >= 9


def test_validation_port_and_export_escaping(tmp_path: Path):
    ok, norm = ValidationUtils.validate_domain("https://example.com:8443/login")
    assert ok is True
    assert norm == "example.com"

    sample = {
        "target": "example.com",
        "findings": [{
            "category": "test",
            "severity": "LOW",
            "confidence": "high",
            "title": "Header | Pipe",
            "detail": "Line1\nLine2 | </script><script>alert(1)</script>",
        }],
        "js_endpoints": {"endpoints": ["</script><img src=x>"]},
    }
    md_path = export_markdown(sample, tmp_path / "escaped.md")
    md_text = md_path.read_text(encoding="utf-8")
    assert "Header \\| Pipe" in md_text

    html_path = export_graph_html(sample, tmp_path / "escaped.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "<\\/script>" in html_text
    assert "</script><img" not in html_text
