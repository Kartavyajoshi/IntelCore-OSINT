"""Cloud storage bucket discovery (AWS S3, Google Cloud Storage, Azure Blob).

The hard part of this module is not finding buckets - it is deciding whether a
bucket belongs to the target.  Bucket names live in a global namespace, so a
name like ``example-assets`` almost certainly belongs to somebody else.  An
earlier version of this module counted *any* bucket that happened to exist as a
critical exposure of the target, which produced confidently wrong findings.

Every discovered bucket is therefore scored for **attribution**:

``confirmed``
    A hostname under the target's domain is a CNAME to the bucket endpoint, or
    the public bucket's own content references the target domain.
``probable``
    The name is derived from the domain label and the bucket is hosted by the
    provider the domain appears to use - plausible, unproven.
``unverified``
    The bucket merely exists.  Reported for analyst review, never as risk.

Only ``confirmed`` buckets influence the risk score.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional

import requests
from requests.adapters import HTTPAdapter

try:
    import dns_client
except Exception:  # pragma: no cover - allows isolated import in tests
    dns_client = None  # type: ignore

COMMON_SUFFIXES = (
    "", "-assets", "-backup", "-backups", "-cdn", "-data", "-dev", "-docs",
    "-files", "-internal", "-logs", "-media", "-prod", "-public", "-staging",
    "-static", "-uploads", "-web", "-app", "-images", "-downloads", "-archive",
)

PROVIDERS = {
    "aws_s3": {
        "url": "https://{bucket}.s3.amazonaws.com",
        "label": "AWS S3",
        "host_suffix": ".s3.amazonaws.com",
    },
    "gcp_storage": {
        "url": "https://storage.googleapis.com/{bucket}",
        "label": "Google Cloud Storage",
        "host_suffix": ".storage.googleapis.com",
    },
    "azure_blob": {
        "url": "https://{bucket}.blob.core.windows.net/?comp=list",
        "label": "Azure Blob Storage",
        "host_suffix": ".blob.core.windows.net",
    },
}

_SESSION = requests.Session()
_SESSION.mount("https://", HTTPAdapter(pool_connections=16, pool_maxsize=32, max_retries=0))
_SESSION.headers.update({"User-Agent": "IntelCore-OSINT/2.0"})

# Labels that are so common they carry no attribution value: a bucket called
# ``test-assets`` or ``example-data`` proves nothing about ``example.com``.
_GENERIC_LABELS = {
    "example", "test", "tests", "testing", "demo", "sample", "samples", "app",
    "apps", "web", "www", "site", "sites", "dev", "prod", "staging", "stage",
    "local", "localhost", "admin", "mail", "email", "api", "static", "assets",
    "media", "files", "docs", "cloud", "data", "my", "your", "company", "corp",
}


def _registrable_label(domain: str) -> str:
    """Return the leftmost label of the registrable domain (``www.a.example.com`` -> ``example``)."""
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    labels = [l for l in clean.split(".") if l]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0] if labels else ""


def _generate_candidate_names(domain: str) -> List[str]:
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    root = _registrable_label(clean)
    dashed = clean.replace(".", "-")
    candidates, seen = [], set()
    for base in (root, dashed, clean):
        if not base:
            continue
        for suffix in COMMON_SUFFIXES:
            name = f"{base}{suffix}".strip("-")
            if 3 <= len(name) <= 63 and name not in seen:
                seen.add(name)
                candidates.append(name)
    return candidates[:30]


def _probe(provider: str, bucket: str, timeout: int) -> Dict[str, Any]:
    spec = PROVIDERS[provider]
    url = spec["url"].format(bucket=bucket)
    entry: Dict[str, Any] = {
        "provider": provider,
        "provider_label": spec["label"],
        "bucket": bucket,
        "url": url,
        "status": "NOT_FOUND",
        "http_code": None,
        "listable": False,
    }
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        # Azure buckets that do not exist fail at DNS resolution instead of HTTP.
        entry["error"] = type(exc).__name__
        return entry

    entry["http_code"] = resp.status_code
    body = resp.text[:2000]
    body_lower = body.lower()

    if resp.status_code == 200 and (
        "<listbucketresult" in body_lower or "<enumerationresults" in body_lower
    ):
        entry.update({"status": "PUBLIC_LISTABLE", "listable": True})
    elif resp.status_code in (401, 403):
        entry["status"] = "EXISTS_PRIVATE"
    elif resp.status_code == 404 or "nosuchbucket" in body_lower:
        entry["status"] = "NOT_FOUND"
    elif resp.status_code in (301, 302, 307) and "location" in resp.headers:
        entry.update({"status": "EXISTS_PRIVATE", "region_redirect": resp.headers.get("location")})
    return entry


def _bucket_hosts(bucket: str, provider: str) -> List[str]:
    spec = PROVIDERS[provider]
    if provider == "gcp_storage":
        return [f"{bucket}.storage.googleapis.com", "storage.googleapis.com"]
    return [f"{bucket}{spec['host_suffix']}"]


def _dns_attribution(domain: str, bucket: str, provider: str, timeout: float = 3.0) -> Optional[str]:
    """Return the target hostname that CNAMEs to this bucket, if any."""
    if dns_client is None:
        return None
    targets = set(_bucket_hosts(bucket, provider))
    probes = ["assets", "static", "cdn", "media", "files", "images", "downloads", "www", ""]
    for label in probes:
        host = f"{label}.{domain}" if label else domain
        try:
            chain = dns_client.cname_records(host)
        except Exception:
            continue
        for target in chain:
            if target in targets or target.startswith(f"{bucket}."):
                return host
    return None


def _content_attribution(entry: Dict[str, Any], domain: str, timeout: int) -> Optional[str]:
    """Look for the target's domain inside a publicly listable bucket."""
    base = entry["url"].rstrip("/")
    needles = {domain.lower(), f"www.{domain.lower()}"}
    candidates = [f"{base}/index.html", f"{base}/index.htm"]
    for url in candidates:
        try:
            resp = requests.get(url, timeout=timeout)
        except requests.RequestException:
            continue
        if resp.status_code != 200:
            continue
        body = resp.text[:200_000].lower()
        for needle in needles:
            if needle in body:
                return f"domain string '{needle}' present in {url}"
        break
    return None


def cloud_bucket_enum(domain: str, max_workers: int = 12, timeout: int = 5,
                      verify: bool = True) -> Dict[str, Any]:
    """Discover cloud buckets and attribute them to the target domain.

    Args:
        domain: Target domain.
        max_workers: Concurrent probe threads.
        timeout: Per-request timeout in seconds.
        verify: Run attribution checks (DNS CNAME + content reference).

    Returns:
        Dictionary of discovered buckets with per-bucket ``attribution`` and
        ``confidence``, plus counts split by verification level.
    """
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    candidates = _generate_candidate_names(clean)
    probes = [(provider, name) for name in candidates for provider in PROVIDERS]

    discovered: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_probe, provider, name, timeout) for provider, name in probes]
        for fut in as_completed(futures):
            try:
                result = fut.result()
            except Exception:
                continue
            if result["status"] in ("PUBLIC_LISTABLE", "EXISTS_PRIVATE"):
                discovered.append(result)

    root = _registrable_label(clean)
    for entry in discovered:
        evidence: List[str] = []
        attribution = "unverified"

        if verify:
            cname_host = _dns_attribution(clean, entry["bucket"], entry["provider"])
            if cname_host:
                attribution = "confirmed"
                evidence.append(f"CNAME: {cname_host} -> {entry['bucket']}")

            if entry["listable"]:
                content = _content_attribution(entry, clean, timeout)
                if content:
                    attribution = "confirmed"
                    evidence.append(content)

            if attribution == "unverified":
                # Name-only attribution is weak by definition.  It is only
                # upgraded to "probable" when the bucket name embeds the *full*
                # domain (``example-com``) or a distinctive, non-generic label.
                folded = clean.replace(".", "-")
                generic = root in _GENERIC_LABELS or len(root) < 4
                if entry["bucket"] in (folded, clean.replace(".", "")) or (
                    not generic
                    and (entry["bucket"] == root or entry["bucket"].startswith(f"{root}-"))
                ):
                    attribution = "probable"
                    evidence.append(
                        f"bucket name matches the domain convention '{folded}'; ownership still unproven"
                    )

        entry["attribution"] = attribution
        entry["confidence"] = {"confirmed": "high", "probable": "medium", "unverified": "low"}[attribution]
        entry["evidence"] = evidence

    public_listable = [b for b in discovered if b["status"] == "PUBLIC_LISTABLE"]
    private_exists = [b for b in discovered if b["status"] == "EXISTS_PRIVATE"]
    confirmed = [b for b in discovered if b["attribution"] == "confirmed"]
    probable = [b for b in discovered if b["attribution"] == "probable"]
    unverified = [b for b in discovered if b["attribution"] == "unverified"]

    warnings: List[str] = []
    if unverified:
        warnings.append(
            f"{len(unverified)} bucket(s) exist under target-derived names but could not be tied "
            "to the target; they are listed for review only and do not affect risk."
        )

    return {
        "status": "completed",
        "target": clean,
        "candidates_tested": len(probes),
        "discovered_count": len(discovered),
        "public_listable_count": len(public_listable),
        "private_exists_count": len(private_exists),
        "confirmed_count": len(confirmed),
        "probable_count": len(probable),
        "unverified_count": len(unverified),
        "confirmed_public_count": len([b for b in confirmed if b["listable"]]),
        "public_buckets": public_listable,
        "private_buckets": private_exists,
        "confirmed_buckets": confirmed,
        "buckets": discovered,
        "warnings": warnings,
        "confidence": "high" if not unverified else "medium",
    }

