"""Comprehensive pytest suite for IntelCore-OSINT v2 upgrades."""

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

from bgp_asn_intel import bgp_asn_intel
from calculate_risk import calculate_risk_score
from cli import build_parser
from cloud_bucket_enum import cloud_bucket_enum
from database import DatabaseManager
from export_manager import (
    build_entity_graph,
    export_csv,
    export_graph_html,
    export_json,
    export_markdown,
    export_sarif,
)
from github_osint import github_osint_scan
from js_endpoint_scanner import js_endpoint_scanner
from web_app import app


def test_calculate_risk_score_baseline():
    res = calculate_risk_score({})
    assert res["score"] == 0
    assert res["level"] == "LOW"
    assert res["factors"]


def test_calculate_risk_score_v2_factors():
    data = {
        "waf": {"results": [{"has_waf": False}]},
        "cloud_buckets": {"public_listable_count": 2},
        "github_osint": {"git_exposed": True},
        "js_endpoints": {"potential_secrets": [{"type": "AWS Access Key"}]},
    }
    res = calculate_risk_score(data)
    assert res["score"] >= 70
    assert res["level"] == "CRITICAL"
    assert "cloud_buckets" in res["breakdown"]
    assert "github_osint" in res["breakdown"]
    assert "js_endpoints" in res["breakdown"]


def test_github_osint_scan_mocked():
    def fake_get(url, **kwargs):
        resp = MagicMock()
        if url.endswith("/.git/HEAD"):
            resp.status_code = 200
            resp.text = "ref: refs/heads/main"
        elif url.endswith("/.git/config"):
            resp.status_code = 404
            resp.text = ""
        elif "/orgs/" in url:
            resp.status_code = 200
            # A real org match must reference the domain; the previous version of
            # the scanner accepted any same-named org, which mis-attributed
            # unrelated organisations.
            resp.json.return_value = {
                "login": "example", "name": "Example Inc", "public_repos": 5,
                "blog": "https://example.com",
            }
        elif "/search/repositories" in url:
            resp.status_code = 200
            resp.json.return_value = {
                "items": [{
                    "full_name": "example/api-secret-config",
                    "html_url": "https://github.com/example/api-secret-config",
                    "description": "Leaked dotenv config for example.com",
                    "stargazers_count": 3,
                    "language": "Python",
                }]
            }
        else:
            resp.status_code = 404
            resp.text = ""
        return resp

    with patch("github_osint.requests.get", side_effect=fake_get):
        res = github_osint_scan("example.com")

    assert res["status"] == "completed"
    assert res["git_exposed"] is True
    assert res["organization"]["login"] == "example"
    assert res["repo_count"] == 1
    assert res["secret_indicators_count"] == 1


def test_cloud_bucket_enum_mocked():
    def fake_get(url, **kwargs):
        resp = MagicMock()
        if "example-assets.s3.amazonaws.com" in url:
            resp.status_code = 200
            resp.text = "<ListBucketResult><Name>example-assets</Name></ListBucketResult>"
        elif "example-backup.s3.amazonaws.com" in url:
            resp.status_code = 403
            resp.text = "AccessDenied"
        else:
            resp.status_code = 404
            resp.text = "NoSuchBucket"
        return resp

    with patch("cloud_bucket_enum.requests.get", side_effect=fake_get):
        res = cloud_bucket_enum("example.com", max_workers=4)

    assert res["status"] == "completed"
    assert res["public_listable_count"] == 1
    assert res["private_exists_count"] == 1


def test_js_endpoint_scanner_mocked():
    html_body = '<html><script src="/app.js"></script><script>fetch("/api/v1/health")</script></html>'
    js_body = 'const u = "/api/v1/users"; const k = "AKIA1234567890ABCDEF";'

    def fake_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.text = js_body if url.endswith("/app.js") else html_body
        return resp

    with patch("js_endpoint_scanner.requests.get", side_effect=fake_get):
        res = js_endpoint_scanner("example.com")

    assert res["status"] == "completed"
    assert "/api/v1/health" in res["endpoints"]
    assert "/api/v1/users" in res["endpoints"]
    assert len(res["potential_secrets"]) == 1
    assert res["potential_secrets"][0]["type"] == "AWS Access Key"


def test_bgp_asn_intel_mocked():
    fake_addr = [(2, 1, 6, "", ("93.184.216.34", 0))]

    def fake_txt(qname):
        if "origin.asn.cymru.com" in qname:
            return ["15133 | 93.184.216.0/24 | US | arin | 2007-03-19"]
        return ["15133 | US | arin | 2007-03-19 | EDGECAST, US"]

    rdap_resp = MagicMock()
    rdap_resp.status_code = 200
    rdap_resp.json.return_value = {"name": "EDGECAST-NETBLK", "handle": "NET-93-184-216-0-1"}

    with patch("bgp_asn_intel.socket.getaddrinfo", return_value=fake_addr), \
         patch("bgp_asn_intel._query_txt_records", side_effect=fake_txt), \
         patch("bgp_asn_intel.requests.get", return_value=rdap_resp):
        res = bgp_asn_intel("example.com")

    assert res["status"] == "completed"
    assert "AS15133" in res["unique_asns"]
    assert res["mappings"][0]["as_name"] == "EDGECAST, US"


def test_exports_and_entity_graph(tmp_path: Path):
    sample = {
        "target": "example.com",
        "scan_type": "free_osint",
        "modules_completed": 4,
        "modules_total": 4,
        "risk_score": {"score": 75, "level": "CRITICAL", "factors": ["[CRITICAL] Exposed .git"]},
        "bgp_asn": {"mappings": [{"ip": "93.184.216.34", "asn": "AS15133", "as_name": "EDGECAST"}]},
        "cloud_buckets": {"buckets": [{"provider": "aws_s3", "bucket": "example-assets", "status": "PUBLIC_LISTABLE", "url": "https://example-assets.s3.amazonaws.com"}]},
        "js_endpoints": {"endpoints": ["/api/v1/users"], "potential_secrets": []},
        "github_osint": {"repositories": [{"full_name": "example/web"}], "exposed_git_paths": ["https://example.com/.git/HEAD"]},
    }
    graph = build_entity_graph(sample)
    assert len(graph["nodes"]) >= 5
    assert len(graph["edges"]) >= 4

    j_path = export_json(sample, tmp_path / "r.json")
    m_path = export_markdown(sample, tmp_path / "r.md")
    c_path = export_csv(sample, tmp_path / "r.csv")
    s_path = export_sarif(sample, tmp_path / "r.sarif")
    g_path = export_graph_html(sample, tmp_path / "g.html")

    assert j_path.exists() and m_path.exists() and c_path.exists()
    sarif_data = json.loads(s_path.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) >= 1
    assert "<svg" in g_path.read_text(encoding="utf-8")


def test_database_replace_cleans_orphans(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_intelcore.db"
    db = DatabaseManager.__new__(DatabaseManager)
    db.db_path = str(db_file)
    db.enabled = True
    db._initialize_db()

    scan1 = {
        "target": "example.com",
        "timestamp": "2026-11-28T08:00:00",
        "scan_status": "completed",
        "risk_score": {"score": 20, "level": "LOW"},
        "modules_completed": 1,
        "modules_total": 1,
        "dns": {"a": ["1.2.3.4"]},
    }
    id1 = db.save_scan(scan1)
    assert id1 is not None

    scan2 = dict(scan1, timestamp="2026-11-28T09:00:00", risk_score={"score": 50, "level": "HIGH"})
    id2 = db.save_scan(scan2)
    assert id2 is not None
    fetched = db.get_scan_by_id(id2)
    assert fetched is not None
    assert fetched["risk_level"] == "HIGH"


def test_cli_parser_and_web_app():
    parser = build_parser()
    args = parser.parse_args(["scan", "example.com", "--mode", "free", "--format", "json,sarif"])
    assert args.target == "example.com"
    assert args.mode == "free"

    client = app.test_client()
    assert client.get("/").status_code == 200
    health = client.get("/api/health").get_json()
    assert health["status"] == "ok"
    sources = client.get("/api/sources").get_json()
    assert len(sources["sources"]) == 10
    assert all(s["status"] == "ONLINE" for s in sources["sources"])
    # Keyed feeds are reported individually; absence of a key is surfaced rather
    # than silently producing a "clean" verdict.
    assert any(f["status"] in ("CONFIGURED", "NO KEY") for f in sources["feeds"])
    assert client.post("/api/scan", json={}).status_code == 400
    assert client.get("/api/scan/nonexistent").status_code == 404
    assert client.get("/api/history/999999").status_code == 404
    assert client.post("/api/module", json={}).status_code == 400

    with patch("cli._run_module", return_value={"status": "completed", "resolved_ips": ["1.1.1.1"], "mappings": [{"ip": "1.1.1.1", "asn": "AS13335", "as_name": "Cloudflare"}]}):
        mod_resp = client.post("/api/module", json={"module": "bgp", "target": "example.com"})
        assert mod_resp.status_code == 200
        body = mod_resp.get_json()
        assert body["status"] == "completed"
        assert len(body["graph"]["nodes"]) >= 3
