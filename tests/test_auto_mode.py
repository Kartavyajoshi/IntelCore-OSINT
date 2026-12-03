"""Tests for the autonomous investigation layer (target detection, planning, fixes)."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

from auto_mode import (
    build_actions,
    build_plan,
    classify_target,
    run_auto,
    write_artifacts,
)


# ── Target classification ───────────────────────────────────────────────────

@pytest.mark.parametrize("raw,kind,value", [
    ("example.com", "domain", "example.com"),
    ("WWW.Example.COM", "domain", "www.example.com"),
    ("https://example.com/login?x=1", "url", "https://example.com/login?x=1"),
    ("1.1.1.1", "ip", "1.1.1.1"),
    ("2606:4700:4700::1111", "ip", "2606:4700:4700::1111"),
    ("AS13335", "asn", "AS13335"),
    ("as15169", "asn", "AS15169"),
    ("analyst@example.com", "email", "analyst@example.com"),
    ("@johndoe", "username", "johndoe"),
])
def test_classification(raw, kind, value):
    profile = classify_target(raw)
    assert profile["kind"] == kind
    assert profile["value"] == value


def test_url_derives_domain_for_http_modules():
    profile = classify_target("https://www.example.com/path")
    assert profile["kind"] == "url"
    assert profile["domain"] == "www.example.com"


def test_ip_flags_private_range():
    profile = classify_target("192.168.1.10")
    assert profile["kind"] == "ip"
    assert profile["is_private"] is True
    assert any("private" in note for note in profile["notes"])


def test_phone_is_recognised_but_flagged_low_precision():
    profile = classify_target("+91 98765 43210")
    assert profile["kind"] == "phone"
    assert profile["confidence"] == "medium"


def test_garbage_is_rejected_not_guessed():
    profile = classify_target("this is not a target !!")
    assert profile["kind"] == "unknown"
    assert profile["notes"]


def test_empty_target():
    assert classify_target("")["kind"] == "unknown"


# ── Planning ────────────────────────────────────────────────────────────────

def test_domain_plan_is_the_full_passive_surface():
    plan = build_plan(classify_target("example.com"))
    ids = {step["id"] for step in plan["steps"]}
    assert {"domain_intel", "dns_enum", "dns_security", "certificate", "cloud_buckets",
            "threat_intel", "subdomain_takeover"} <= ids
    # Port scanning is opt-in because it is slow and noisy.
    assert "port_scan" not in ids
    assert any(skip["id"] == "port_scan" for skip in plan["skipped"])


def test_domain_deep_adds_ports_and_waf():
    plan = build_plan(classify_target("example.com"), deep=True)
    ids = {step["id"] for step in plan["steps"]}
    assert "port_scan" in ids and "waf_detection" in ids


def test_ip_plan_skips_domain_registry_work():
    plan = build_plan(classify_target("1.1.1.1"))
    ids = {step["id"] for step in plan["steps"]}
    assert {"ip_intel", "bgp", "threat_intel"} <= ids
    assert "whois_extended" not in ids
    assert "dns_enum" not in ids


def test_email_plan_uses_mailbox_modules_and_domain_posture():
    profile = classify_target("analyst@example.com")
    plan = build_plan(profile)
    ids = {step["id"] for step in plan["steps"]}
    assert {"email", "leaks"} <= ids
    # The domain auth checks still apply, but target the domain not the mailbox.
    dns_step = next(s for s in plan["steps"] if s["id"] == "dns_security")
    assert dns_step["target"] == "example.com"


def test_asn_plan_is_minimal():
    plan = build_plan(classify_target("AS13335"))
    assert [s["id"] for s in plan["steps"]] == ["bgp"]


def test_unknown_target_plans_nothing():
    plan = build_plan(classify_target("??"))
    assert plan["steps"] == []


# ── Remediation generation ──────────────────────────────────────────────────

def _findings(*titles):
    return [{"severity": "MEDIUM", "confidence": "high", "category": "dns_security",
             "title": title, "detail": "", "evidence": [], "source": "test"} for title in titles]


def test_actions_cover_dns_mail_gaps():
    profile = classify_target("example.com")
    findings = _findings(
        "No SPF record - domain can be spoofed in email",
        "No DMARC record - no email authentication policy",
        "No CAA records found",
        "No MTA-STS DNS record found",
    )
    actions = {a["id"]: a for a in build_actions(profile, findings, {})}
    assert {"spf", "dmarc", "caa", "mta-sts"} <= set(actions)
    assert actions["dmarc"]["fix"].startswith("_dmarc.example.com.")
    assert actions["dmarc"]["artifact"] == "dns-records.txt"
    assert all(a["verify"] for a in actions.values())


def test_actions_generate_web_server_hardening():
    profile = classify_target("example.com")
    findings = _findings("6 HTTP security header(s) missing")
    actions = {a["id"]: a for a in build_actions(profile, findings, {})}
    assert "headers" in actions
    assert "Strict-Transport-Security" in actions["headers"]["fix"]
    assert actions["headers"]["artifact"] == "http-headers.conf"


def test_actions_block_git_and_axfr():
    profile = classify_target("example.com")
    findings = _findings("Exposed .git directory on the web server",
                         "DNS zone transfer (AXFR) permitted")
    actions = {a["id"]: a for a in build_actions(profile, findings, {})}
    assert "deny all" in actions["git"]["fix"]
    assert "allow-transfer" in actions["axfr"]["fix"]


def test_actions_only_fix_attributed_buckets():
    """An unverified bucket must not produce 'delete this bucket' instructions."""
    profile = classify_target("example.com")
    results = {
        "cloud_buckets": {
            "confirmed_count": 0,
            "confirmed_buckets": [],
            "probable_count": 7,
            "buckets": [],
        }
    }
    actions = {a["id"]: a for a in build_actions(profile, [], results)}
    assert "bucket-verify" in actions          # verify first
    assert "bucket-verify" in actions and "put-public-access-block" not in actions["bucket-verify"]["fix"]
    assert not any(a.startswith("bucket-") and a != "bucket-verify" for a in actions)


def test_actions_target_confirmed_bucket_with_provider_command():
    profile = classify_target("example.com")
    results = {
        "cloud_buckets": {
            "confirmed_count": 1,
            "confirmed_buckets": [{"provider": "aws_s3", "bucket": "acme-assets",
                                   "status": "PUBLIC_LISTABLE"}],
            "probable_count": 0,
            "buckets": [],
        }
    }
    actions = {a["id"]: a for a in build_actions(profile, [], results)}
    assert "bucket-acme-assets" in actions
    assert "put-public-access-block" in actions["bucket-acme-assets"]["fix"]


def test_no_actions_for_clean_scan():
    profile = classify_target("example.com")
    assert build_actions(profile, [], {}) == []


# ── Artifact writing ────────────────────────────────────────────────────────

def test_write_artifacts_produces_bundle(tmp_path):
    profile = classify_target("example.com")
    findings = _findings("No DMARC record", "6 HTTP security header(s) missing")
    actions = build_actions(profile, findings, {})
    written = write_artifacts(profile, actions, {"risk_score": {"score": 30, "level": "MEDIUM"}}, tmp_path)

    names = {Path(p).name for p in written}
    assert {"PLAN.md", "actions.json", "dns-records.txt", "http-headers.conf"} <= names
    plan = (tmp_path / "PLAN.md").read_text(encoding="utf-8")
    assert "Remediation plan: example.com" in plan
    assert "DMARC" in plan and "Strict-Transport-Security" in plan
    import json
    manifest = json.loads((tmp_path / "actions.json").read_text(encoding="utf-8"))
    assert manifest["target"]["kind"] == "domain"
    assert manifest["actions"]


def test_unknown_target_is_rejected_without_running(tmp_path):
    outcome = run_auto("???", apply=True, out_dir=tmp_path)
    assert outcome["scan_status"] == "rejected"
    assert outcome["error"]
    assert not list(tmp_path.glob("PLAN.md"))
