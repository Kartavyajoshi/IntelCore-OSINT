"""Tests for the all-in-one wrapper (catalog, execution, report rendering)."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

import wrapper


@pytest.fixture(autouse=True)
def _no_optional_layers(monkeypatch):
    """Keep these tests hermetic: no external binaries, no live probes."""
    monkeypatch.setattr(wrapper, "_load_extra_probes", lambda: [])
    monkeypatch.setattr(wrapper, "_load_external_tools", lambda: [])


def test_catalog_contains_every_builtin_module():
    catalog = wrapper.build_catalog()
    ids = {entry["id"] for entry in catalog}
    for entry in wrapper.BUILTIN_MODULES:
        assert entry["id"] in ids
    assert all(entry["layer"] == "builtin" for entry in catalog)


def test_every_catalog_entry_is_well_formed():
    valid_categories = set(wrapper.CATEGORY_ORDER) | {"recon", "dns", "web", "tls", "mail",
                                                      "cloud", "intel", "identity"}
    for entry in wrapper.build_catalog():
        assert entry["category"] in valid_categories, entry
        assert isinstance(entry["kinds"], tuple) and entry["kinds"]
        assert entry.get("label") and entry.get("method")


def test_builtin_entries_have_a_canonical_key():
    for entry in wrapper.BUILTIN_MODULES:
        assert entry.get("key"), entry["id"]


def test_entity_extraction_pivots_across_results():
    results = {
        "dns_enum": {
            "subdomains": [{"subdomain": "www.acme.com"}, {"subdomain": "api.acme.com"}],
            "dns_records": {"A": ["1.2.3.4"]},
        },
        "bgp_asn": {"mappings": [{"ip": "1.2.3.5", "asn": "AS64500"}]},
        "certificate": {"subdomains_from_certs": ["mail.acme.com"]},
        "cloud_buckets": {"buckets": [{"provider": "aws_s3", "bucket": "acme-assets"}]},
        "email_osint": {"summary": {"email": "sec@acme.com"}},
        "js_endpoints": {"endpoints": ["/api/v1/users"]},
    }
    entities = wrapper._extract_entities(results, {})
    assert "www.acme.com" in entities["subdomains"]
    assert "mail.acme.com" in entities["subdomains"]
    assert "1.2.3.4" in entities["ips"] and "1.2.3.5" in entities["ips"]
    assert "AS64500" in entities["asns"]
    assert "aws_s3:acme-assets" in entities["buckets"]
    assert "sec@acme.com" in entities["emails"]
    assert "/api/v1/users" in entities["urls"]


def test_run_wrapper_aggregates_layers(monkeypatch):
    """Built-ins, probes and tools must land in one report with counts."""
    def fake_probe(target, ctx):
        return {"status": "ok", "confidence": "high", "warnings": [],
                "data": {"note": "probe ran"},
                "findings_seed": [{"severity": "HIGH", "confidence": "high",
                                   "title": "Probe found something", "detail": "x",
                                   "evidence": ["https://x"]}]}

    monkeypatch.setattr(wrapper, "_load_extra_probes", lambda: [{
        "id": "fake_probe", "label": "Fake probe", "category": "web",
        "kinds": ("domain",), "cost": "fast", "method": "test", "layer": "probe",
        "func": fake_probe, "needs_network": False,
    }])

    def fake_builtin(module_id, target):
        return ({"status": "ok", "duration": 0.0, "warnings": [], "confidence": "high",
                 "error": None, "mode": "native"},
                {"status": "success"})

    monkeypatch.setattr(wrapper, "_run_builtin", fake_builtin)

    report = wrapper.run_wrapper("acme.com", profile="quick")

    assert report["classification"]["kind"] == "domain"
    assert report["summary"]["probes_run"] >= 2
    assert report["summary"]["ok"] >= 2
    titles = [f["title"] for f in report["findings"]]
    assert "Probe found something" in titles
    probe_finding = next(f for f in report["findings"] if f["title"] == "Probe found something")
    assert probe_finding["source"] == "probe:fake_probe"


def test_run_wrapper_skips_tools_without_method(monkeypatch):
    monkeypatch.setattr(wrapper, "_load_external_tools", lambda: [{
        "id": "ghosttool", "label": "Ghost", "category": "external",
        "kinds": ("domain",), "cost": "slow", "method": "none", "layer": "tool",
        "installed": False, "native_fallback": False, "func": None,
    }])
    monkeypatch.setattr(wrapper, "_run_builtin",
                        lambda mid, tgt: ({"status": "ok", "duration": 0.0, "warnings": [],
                                           "confidence": "high", "error": None}, None))
    report = wrapper.run_wrapper("acme.com", profile="full")
    reasons = {item["id"]: item["reason"] for item in report["skipped"]}
    assert "ghosttool" in reasons
    assert "native" in reasons["ghosttool"]


def test_run_wrapper_rejects_non_applicable_kinds():
    report = wrapper.run_wrapper("1.1.1.1", profile="quick")
    skipped = {item["id"] for item in report["skipped"]}
    # A WHOIS lookup is not meaningful for an IP address target.
    assert "whois" in skipped


def test_render_markdown_has_all_sections():
    report = {
        "target": "acme.com", "raw_target": "acme.com", "profile": "full",
        "classification": {"kind": "domain", "confidence": "high", "notes": []},
        "generated": "2026-01-01T00:00:00", "duration": 1.5,
        "summary": {"probes_selected": 2, "probes_run": 2, "ok": 2, "empty": 0, "error": 0,
                    "timeout": 0, "unavailable": 0, "external_installed": 0,
                    "external_native": 0, "risk_score": 10, "risk_level": "LOW", "findings": 1},
        "findings": [{"severity": "HIGH", "confidence": "high", "category": "web",
                      "title": "Example finding", "detail": "", "evidence": [],
                      "source": "probe:test"}],
        "risk": {"score": 10, "level": "LOW", "breakdown": {}},
        "sections": {"web": [{"id": "p1", "label": "Probe one", "layer": "probe",
                              "status": "ok", "mode": None, "duration": 0.1}]},
        "entities": {"subdomains": ["www.acme.com"]},
        "skipped": [{"id": "x", "reason": "not applicable"}],
        "warnings": ["something to know"],
        "results": {},
        "tool_inventory": [{"name": "nmap", "binary": "nmap", "installed": True,
                            "version": "7.9", "method": "port scan"}],
    }
    md = wrapper.render_markdown(report)
    assert "# IntelCore Wrapper Report" in md
    assert "## Tool Inventory" in md
    assert "## Findings" in md
    assert "Example finding" in md
    assert "## Entities" in md
    assert "## Skipped" in md
    assert "## Warnings" in md


def test_save_report_writes_both_formats(tmp_path):
    report = {
        "target": "acme.com", "raw_target": "acme.com", "profile": "full",
        "classification": {"kind": "domain", "confidence": "high", "notes": []},
        "generated": "2026-01-01T00:00:00", "duration": 1.0,
        "summary": {"probes_selected": 0, "probes_run": 0, "ok": 0, "empty": 0, "error": 0,
                    "timeout": 0, "unavailable": 0, "external_installed": 0,
                    "external_native": 0, "risk_score": 0, "risk_level": "LOW", "findings": 0},
        "findings": [], "risk": {"score": 0, "level": "LOW", "breakdown": {}},
        "sections": {}, "entities": {}, "skipped": [], "warnings": [], "results": {},
    }
    paths = wrapper.save_report(report, tmp_path)
    assert Path(paths["json"]).exists() and Path(paths["markdown"]).exists()
    loaded = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert loaded["target"] == "acme.com"


def test_cli_has_all_command():
    from cli import build_parser

    args = build_parser().parse_args(["all", "acme.com", "--profile", "quick"])
    assert args.target == "acme.com"
    assert args.profile == "quick"
    assert args.command == "all"
