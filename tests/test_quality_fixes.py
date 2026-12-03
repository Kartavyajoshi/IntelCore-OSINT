"""Regression tests for the OSINT credibility fixes.

Each test pins a specific bug that previously produced a confidently wrong
finding, so the behaviour cannot silently regress.
"""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "functions"))

import cache_manager
import cloud_bucket_enum
import dns_client
from calculate_risk import calculate_risk_score
from github_osint import _classify_repo
from http_headers_analysis import _analyze_security_headers
from threat_intel_lookup import DOMAIN_DNSBLS, IP_DNSBLS, _classify_dnsbl_response


# ── DNSBL return-code interpretation ────────────────────────────────────────

def test_dnsbl_refused_is_not_a_listing():
    """Spamhaus answers 127.255.255.x to refuse public resolvers — not a listing."""
    verdict, _, _ = _classify_dnsbl_response(["127.255.255.254"], IP_DNSBLS["zen.spamhaus.org"])
    assert verdict == "refused"


def test_uribl_blocked_query_is_not_a_listing():
    """URIBL returns 127.0.0.1 when it blocks the resolver, not when the domain is listed."""
    verdict, _, _ = _classify_dnsbl_response(["127.0.0.1"], DOMAIN_DNSBLS["black.uribl.com"])
    assert verdict == "refused"


def test_dnsbl_genuine_listings_are_detected():
    assert _classify_dnsbl_response(["127.0.0.2"], IP_DNSBLS["zen.spamhaus.org"])[0] == "listed"
    assert _classify_dnsbl_response(["127.0.1.4"], DOMAIN_DNSBLS["dbl.spamhaus.org"])[0] == "listed"


def test_dnsbl_no_answer_is_clean():
    assert _classify_dnsbl_response([], IP_DNSBLS["zen.spamhaus.org"])[0] == "clean"


def test_surbl_bitmask_decodes_multiple_reasons():
    verdict, reason, _ = _classify_dnsbl_response(["127.0.0.2", "127.0.0.4"], DOMAIN_DNSBLS["multi.surbl.org"])
    assert verdict == "listed"
    assert "spam" in reason and "phishing" in reason


# ── DNS record parsing ──────────────────────────────────────────────────────

def test_null_mx_is_parsed_not_mangled():
    """RFC 7505 null MX ('0 .') means the domain accepts no mail."""
    with patch.object(dns_client, "raw_query", return_value=["0 ."]):
        records = dns_client.mx_records("example.com")
    assert records == [{"priority": 0, "host": "", "null_mx": True, "ips": []}]


def test_normal_mx_keeps_hostname():
    with patch.object(dns_client, "raw_query", return_value=["10 mail.example.com."]):
        records = dns_client.mx_records("example.com")
    assert records[0]["host"] == "mail.example.com"
    assert records[0]["null_mx"] is False


def test_txt_quotes_removed_but_dots_preserved():
    with patch.object(dns_client, "raw_query", return_value=['"v=spf1 -all"']):
        assert dns_client.txt_records("example.com") == ["v=spf1 -all"]


# ── HTTP header casing ──────────────────────────────────────────────────────

def test_lowercase_headers_are_detected():
    """HTTP/2 delivers lowercase header names; exact-case matching reported them missing."""
    headers = {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
    }
    result = _analyze_security_headers(headers)
    assert result["missing"] == []
    assert len(result["present"]) == 6


def test_missing_headers_are_still_reported():
    result = _analyze_security_headers({"server": "nginx"})
    assert result["missing"]


# ── GitHub attribution ──────────────────────────────────────────────────────

def test_github_domain_in_name_is_high_confidence():
    item = {"full_name": "acme/acme.com", "description": "", "homepage": ""}
    assert _classify_repo(item, "acme.com")["confidence"] == "high"


def test_github_domain_in_homepage_is_high_confidence():
    item = {"full_name": "someone/infra", "description": "", "homepage": "https://example.com"}
    assert _classify_repo(item, "example.com")["confidence"] == "high"


def test_github_tokenised_noise_is_excluded():
    """'example' matching in 'c-examples' is not evidence about example.com."""
    item = {
        "full_name": "mycplus/c-examples",
        "description": "C source code examples and projects",
        "homepage": "",
    }
    assert _classify_repo(item, "example.com") is None


# ── Cloud bucket attribution ────────────────────────────────────────────────

def _probe_side_effect(hit_bucket, hit_provider=None):
    """Return a probe that only 'finds' one bucket (optionally on one provider)."""
    not_found = {
        "provider": "x", "provider_label": "x", "bucket": "nope",
        "url": "https://nope", "status": "NOT_FOUND", "http_code": 404, "listable": False,
    }

    def _probe(provider, bucket, timeout):
        match = bucket == hit_bucket and (hit_provider is None or provider == hit_provider)
        if match:
            return {
                "provider": provider, "provider_label": provider, "bucket": bucket,
                "url": f"https://{bucket}.example", "status": "PUBLIC_LISTABLE",
                "http_code": 200, "listable": True,
            }
        return dict(not_found, bucket=bucket, provider=provider)

    return _probe


def test_unattributed_bucket_is_not_counted_as_confirmed():
    with patch.object(cloud_bucket_enum, "_probe",
                      side_effect=_probe_side_effect("example-assets", "gcp_storage")), \
         patch.object(cloud_bucket_enum, "_dns_attribution", return_value=None), \
         patch.object(cloud_bucket_enum, "_content_attribution", return_value=None):
        result = cloud_bucket_enum.cloud_bucket_enum("example.com")
    assert result["public_listable_count"] == 1     # factually public
    assert result["confirmed_count"] == 0           # but not the target's
    assert result["unverified_count"] == 1


def test_bucket_with_dns_cname_is_confirmed():
    with patch.object(cloud_bucket_enum, "_probe",
                      side_effect=_probe_side_effect("acme-assets", "aws_s3")), \
         patch.object(cloud_bucket_enum, "_dns_attribution", return_value="assets.acme.com"), \
         patch.object(cloud_bucket_enum, "_content_attribution", return_value=None):
        result = cloud_bucket_enum.cloud_bucket_enum("acme.com")
    assert result["confirmed_count"] == 1
    assert result["buckets"][0]["confidence"] == "high"


# ── Risk scoring trusts verification, not raw counts ────────────────────────

def test_unverified_public_buckets_do_not_raise_risk():
    data = {
        "cloud_buckets": {
            "confirmed_count": 0,
            "confirmed_buckets": [],
            "public_listable_count": 4,
            "buckets": [{"provider": "gcp_storage", "bucket": "example-assets",
                         "status": "PUBLIC_LISTABLE", "attribution": "unverified"}],
        }
    }
    assert calculate_risk_score(data)["score"] == 0


def test_confirmed_public_bucket_does_raise_risk():
    data = {
        "cloud_buckets": {
            "confirmed_count": 1,
            "confirmed_buckets": [{
                "provider": "aws_s3", "bucket": "acme-assets", "status": "PUBLIC_LISTABLE",
                "evidence": ["CNAME: assets.acme.com -> acme-assets"],
            }],
            "buckets": [],
        }
    }
    result = calculate_risk_score(data)
    assert result["score"] >= 20
    assert result["breakdown"].get("cloud_buckets")


def test_confidence_changes_score_for_same_severity():
    """A low-confidence CRITICAL must outweigh nothing, but far less than a verified one."""
    verified = calculate_risk_score({"findings": []})
    assert verified["score"] == 0

    low = calculate_risk_score({
        "cloud_buckets": {
            "confirmed_count": 1,
            "confirmed_buckets": [],
            "buckets": [{"provider": "x", "bucket": "b", "attribution": "probable"}],
        }
    })
    high = calculate_risk_score({
        "cloud_buckets": {
            "confirmed_count": 1,
            "confirmed_buckets": [{"provider": "aws_s3", "bucket": "b",
                                   "status": "PUBLIC_LISTABLE", "evidence": ["cname"]}],
            "buckets": [],
        }
    })
    assert low["score"] < high["score"]


# ── Cache correctness ───────────────────────────────────────────────────────

def test_failed_lookups_are_not_cached():
    assert cache_manager.CacheManager._should_cache({"status": "error"}) is False
    assert cache_manager.CacheManager._should_cache({"status": "unavailable"}) is False
    assert cache_manager.CacheManager._should_cache({"status": "completed"}) is True


def test_cache_key_includes_code_fingerprint():
    manager = cache_manager.CacheManager()
    first = manager._get_cache_key("dns_enum", "example.com")
    with patch.object(manager, "fingerprint", "differentfingerprint"):
        second = manager._get_cache_key("dns_enum", "example.com")
    assert first != second, "a code change must invalidate cached intelligence"
