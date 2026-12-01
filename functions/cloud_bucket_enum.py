"""Cloud storage bucket enumeration (AWS S3, Azure Blob, GCP Storage) for IntelCore-OSINT."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List
import requests

COMMON_SUFFIXES = (
    "", "-assets", "-backup", "-backups", "-cdn", "-data", "-dev",
    "-docs", "-files", "-internal", "-logs", "-media", "-prod",
    "-public", "-staging", "-static", "-uploads", "-web",
)


def _generate_candidate_names(domain: str) -> List[str]:
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    root = clean.split(".")[0]
    dashed = clean.replace(".", "-")
    candidates = []
    seen = set()
    for base in (root, dashed, clean):
        for suffix in COMMON_SUFFIXES:
            name = f"{base}{suffix}".strip("-")
            if 3 <= len(name) <= 63 and name not in seen:
                seen.add(name)
                candidates.append(name)
    return candidates[:35]


def _probe_bucket(provider: str, bucket: str, timeout: int = 5) -> Dict[str, Any]:
    if provider == "aws_s3":
        url = f"https://{bucket}.s3.amazonaws.com"
    elif provider == "azure_blob":
        url = f"https://{bucket}.blob.core.windows.net/?comp=list"
    else:
        url = f"https://storage.googleapis.com/{bucket}"

    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
        code = resp.status_code
        body_lower = resp.text[:500].lower()
        if code == 200 and ("<listbucketresult" in body_lower or "<enumerationresults" in body_lower):
            status = "PUBLIC_LISTABLE"
        elif code in (401, 403):
            status = "EXISTS_PRIVATE"
        else:
            return {"provider": provider, "bucket": bucket, "url": url, "status": "NOT_FOUND", "http_code": code}
        return {"provider": provider, "bucket": bucket, "url": url, "status": status, "http_code": code}
    except requests.RequestException:
        return {"provider": provider, "bucket": bucket, "url": url, "status": "ERROR", "http_code": None}


def cloud_bucket_enum(domain: str, max_workers: int = 10, timeout: int = 5) -> Dict[str, Any]:
    """Enumerate potential AWS S3, Azure Blob, and GCP Storage buckets for a domain.

    Args:
        domain: Target domain name.
        max_workers: Concurrent probe threads.
        timeout: Per-request timeout in seconds.

    Returns:
        Dictionary summarizing discovered public/private buckets and counts.
    """
    candidates = _generate_candidate_names(domain)
    providers = ("aws_s3", "gcp_storage", "azure_blob")
    probes = [(provider, name) for name in candidates for provider in providers]

    discovered: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_probe_bucket, prov, name, timeout) for prov, name in probes]
        for fut in as_completed(futures):
            res = fut.result()
            if res["status"] in ("PUBLIC_LISTABLE", "EXISTS_PRIVATE"):
                discovered.append(res)

    public_listable = [b for b in discovered if b["status"] == "PUBLIC_LISTABLE"]
    private_exists = [b for b in discovered if b["status"] == "EXISTS_PRIVATE"]

    return {
        "status": "completed",
        "target": domain,
        "candidates_tested": len(probes),
        "discovered_count": len(discovered),
        "public_listable_count": len(public_listable),
        "private_exists_count": len(private_exists),
        "public_buckets": public_listable,
        "private_buckets": private_exists,
        "buckets": discovered,
    }
