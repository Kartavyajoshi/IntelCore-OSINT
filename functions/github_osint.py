"""GitHub and exposed-``.git`` reconnaissance.

Two credibility problems drove this rewrite:

1. **Repository search is not attribution.** GitHub's code/repo search tokenises
   ``example.com`` into ``example`` and ``com``, so a query for the target
   returned repos like ``c-examples`` and ``com.example.checkinreminder`` - none
   of them related to the target.  Every hit is now classified by *where* the
   domain actually appears, and non-matches are dropped.
2. **A keyword in a description is not a leaked secret.** The old
   ``secret_indicators`` list flagged any repo whose description contained
   "secret"/"token".  That is a keyword hit, not evidence, and is now reported as
   ``keyword_matches`` with ``low`` confidence and excluded from scoring.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter

_GIT_HEAD_RE = re.compile(r"^(ref:\s*refs/[^\s]+|[0-9a-f]{40})\s*$")
_SECRET_KEYWORDS = ("secret", "password", "token", "credential", "apikey", "api_key", ".env")

_SESSION = requests.Session()
_SESSION.mount("https://", HTTPAdapter(pool_connections=8, pool_maxsize=16, max_retries=0))


def _headers(github_token: Optional[str] = None) -> Dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "IntelCore-OSINT/2.0"}
    token = github_token or os.getenv("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _check_exposed_git(domain: str, timeout: int = 6) -> Dict[str, Any]:
    """Detect a genuinely exposed ``.git`` directory, not just a reflected path.

    A response only counts when the body actually looks like a git HEAD/config
    file; a 200 HTML error page containing the word "ref:" does not.
    """
    exposed: List[Dict[str, str]] = []
    for scheme in ("https", "http"):
        base = f"{scheme}://{domain}"
        try:
            head = requests.get(f"{base}/.git/HEAD", timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            continue
        if head.status_code == 200:
            text = head.text.strip()
            if _GIT_HEAD_RE.match(text):
                exposed.append({"url": f"{base}/.git/HEAD", "evidence": text[:120]})
        try:
            cfg = requests.get(f"{base}/.git/config", timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            cfg = None
        if cfg is not None and cfg.status_code == 200 and "[core]" in cfg.text and "repositoryformatversion" in cfg.text:
            exposed.append({
                "url": f"{base}/.git/config",
                "evidence": "[core] repositoryformatversion present",
            })
        if exposed:
            break
    return {
        "git_exposed": bool(exposed),
        "exposed_paths": [e["url"] for e in exposed],
        "exposed_artifacts": exposed,
    }


def _org_candidates(domain: str) -> List[str]:
    """Generate plausible GitHub organization names from a domain."""
    clean = domain.lower().lstrip("www.") if domain.lower().startswith("www.") else domain.lower()
    labels = [l for l in clean.split(".") if l]
    candidates = []
    if labels:
        candidates.append(labels[-2] if len(labels) >= 2 else labels[0])
    candidates.extend([clean.replace(".", "-"), clean.replace(".", ""), "".join(labels[:-1])])
    seen, out = set(), []
    for c in candidates:
        c = c.strip("-")
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _verify_org(org: Dict[str, Any], domain: str) -> bool:
    """An org only counts as the target's when its own metadata names the domain."""
    haystack = " ".join(str(org.get(k) or "") for k in ("blog", "name", "html_url", "description", "company"))
    return domain.lower() in haystack.lower()


def _classify_repo(item: Dict[str, Any], domain: str) -> Optional[Dict[str, Any]]:
    """Score how the target domain actually appears in a repository's metadata."""
    name = (item.get("full_name") or "").lower()
    desc = (item.get("description") or "").lower()
    homepage = (item.get("homepage") or "").lower()
    topics = " ".join(item.get("topics") or []).lower()
    domain_l = domain.lower()

    if domain_l in name or domain_l in homepage:
        return {"match": "name_or_homepage", "confidence": "high"}
    if domain_l in desc or domain_l in topics:
        return {"match": "description_or_topics", "confidence": "medium"}

    # Tokenised search noise: the domain's first label appears, but the domain
    # itself does not. Treat as irrelevant rather than reporting it.
    return None


def github_osint_scan(domain: str, github_token: Optional[str] = None, timeout: int = 10) -> Dict[str, Any]:
    """Discover the target's GitHub presence, relevant repositories and exposed git data."""
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    headers = _headers(github_token)

    result: Dict[str, Any] = {
        "status": "completed",
        "target": clean,
        "organization": None,
        "organization_candidates": [],
        "repositories": [],
        "repo_count": 0,
        "excluded_noise_count": 0,
        "git_exposed": False,
        "exposed_git_paths": [],
        "exposed_git_artifacts": [],
        "secret_indicators_count": 0,
        "secret_indicators": [],
        "keyword_matches": [],
        "warnings": [],
        "confidence": "high",
    }

    git_check = _check_exposed_git(clean, timeout=min(timeout, 6))
    result.update(git_check)

    # 1. Organization resolution - must be verified against the domain.
    for candidate in _org_candidates(clean):
        try:
            resp = requests.get(f"https://api.github.com/orgs/{candidate}", headers=headers, timeout=timeout)
        except requests.RequestException as exc:
            result["warnings"].append(f"Org lookup failed: {exc}")
            break
        if resp.status_code == 404:
            continue
        if resp.status_code == 403:
            result["warnings"].append("GitHub API rate limit reached; set GITHUB_TOKEN for higher limits.")
            break
        if resp.status_code != 200:
            continue
        data = resp.json()
        entry = {
            "login": data.get("login"),
            "name": data.get("name"),
            "blog": data.get("blog"),
            "public_repos": data.get("public_repos", 0),
            "followers": data.get("followers", 0),
            "html_url": data.get("html_url"),
            "verified_by": None,
        }
        if _verify_org(entry, clean):
            entry["verified_by"] = "organization profile references the target domain"
            result["organization"] = entry
            break
        entry["verified_by"] = None
        result["organization_candidates"].append(entry)

    if result["organization_candidates"] and not result["organization"]:
        result["warnings"].append(
            f"{len(result['organization_candidates'])} same-named GitHub org(s) found but none references "
            f"{clean}; they are listed as candidates only."
        )

    # 2. Repository search, filtered by where the domain genuinely appears.
    query = f'"{clean}" in:name,description,readme'
    try:
        search = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": query, "sort": "updated", "per_page": 30},
            headers=headers,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        result["warnings"].append(f"Repository search failed: {exc}")
        result["confidence"] = "low"
        return result

    if search.status_code == 403:
        result["warnings"].append("GitHub API rate limit reached; repository results are incomplete.")
        result["confidence"] = "low"
        return result
    if search.status_code != 200:
        result["warnings"].append(f"GitHub search returned HTTP {search.status_code}.")
        result["confidence"] = "low"
        return result

    items = search.json().get("items", [])
    repos: List[Dict[str, Any]] = []
    keywords: List[Dict[str, Any]] = []
    for item in items:
        match = _classify_repo(item, clean)
        if not match:
            result["excluded_noise_count"] += 1
            continue
        full_name = item.get("full_name", "")
        repos.append({
            "full_name": full_name,
            "html_url": item.get("html_url"),
            "description": (item.get("description") or "")[:200],
            "homepage": item.get("homepage"),
            "stars": item.get("stargazers_count", 0),
            "language": item.get("language"),
            "updated_at": item.get("updated_at"),
            "match": match["match"],
            "confidence": match["confidence"],
        })
        combined = f"{full_name} {item.get('description') or ''}".lower()
        hits = [kw for kw in _SECRET_KEYWORDS if kw in combined]
        if hits:
            keywords.append({
                "repo": full_name,
                "url": item.get("html_url"),
                "matched_keywords": hits,
                "note": "Keyword appears in repository metadata only; this is not evidence of a leaked secret.",
            })

    result["repositories"] = repos
    result["repo_count"] = len(repos)
    result["keyword_matches"] = keywords
    # Kept for backwards compatibility with existing reports/consumers. The value
    # counts keyword matches in repository metadata; it is NOT a count of
    # confirmed secrets, and the risk engine does not treat it as one.
    result["secret_indicators"] = keywords
    result["secret_indicators_count"] = len(keywords)
    if keywords:
        result["warnings"].append(
            f"{len(keywords)} repository description(s) contain secret-related keywords; "
            "this is a lead for manual review, not a confirmed exposure."
        )
    return result

