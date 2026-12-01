"""GitHub & Git exposure OSINT module for IntelCore-OSINT."""

import os
from typing import Any, Dict, List, Optional
import requests


def _build_headers(github_token: Optional[str] = None) -> Dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "IntelCore-OSINT/2.0",
    }
    token = github_token or os.getenv("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _check_exposed_git(domain: str, timeout: int = 6) -> Dict[str, Any]:
    """Check if /.git/HEAD or /.git/config is publicly accessible on the target."""
    exposed_paths: List[str] = []
    for scheme in ("https", "http"):
        base = f"{scheme}://{domain}"
        try:
            resp = requests.get(f"{base}/.git/HEAD", timeout=timeout, allow_redirects=False)
            if resp.status_code == 200 and ("ref:" in resp.text or len(resp.text.strip()) == 40):
                exposed_paths.append(f"{base}/.git/HEAD")
            cfg = requests.get(f"{base}/.git/config", timeout=timeout, allow_redirects=False)
            if cfg.status_code == 200 and "[core]" in cfg.text:
                exposed_paths.append(f"{base}/.git/config")
            if exposed_paths:
                break
        except requests.RequestException:
            continue
    return {
        "git_exposed": len(exposed_paths) > 0,
        "exposed_paths": exposed_paths,
    }


def github_osint_scan(domain: str, github_token: Optional[str] = None, timeout: int = 10) -> Dict[str, Any]:
    """Discover GitHub organizations, repositories, and exposed .git artifacts for a domain.

    Args:
        domain: Target domain name (e.g., ``example.com``).
        github_token: Optional GitHub personal access token for higher rate limits.
        timeout: HTTP request timeout in seconds.

    Returns:
        Dictionary containing organization info, matching repositories, exposed git paths,
        and secret indicator counts.
    """
    clean_domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    org_guess = clean_domain.split(".")[0]
    headers = _build_headers(github_token)

    result: Dict[str, Any] = {
        "status": "completed",
        "target": clean_domain,
        "organization": None,
        "repositories": [],
        "repo_count": 0,
        "git_exposed": False,
        "exposed_git_paths": [],
        "secret_indicators_count": 0,
        "secret_indicators": [],
    }

    # 1. Check live web server for /.git exposure
    git_check = _check_exposed_git(clean_domain, timeout=min(timeout, 6))
    result["git_exposed"] = git_check["git_exposed"]
    result["exposed_git_paths"] = git_check["exposed_paths"]

    # 2. Query GitHub org profile
    try:
        org_resp = requests.get(f"https://api.github.com/orgs/{org_guess}", headers=headers, timeout=timeout)
        if org_resp.status_code == 200:
            org_data = org_resp.json()
            result["organization"] = {
                "login": org_data.get("login"),
                "name": org_data.get("name"),
                "blog": org_data.get("blog"),
                "public_repos": org_data.get("public_repos", 0),
                "followers": org_data.get("followers", 0),
                "html_url": org_data.get("html_url"),
                "verified": org_data.get("is_verified", False),
            }
    except requests.RequestException as exc:
        result.setdefault("warnings", []).append(f"Org lookup failed: {exc}")

    # 3. Search public repositories mentioning the domain
    try:
        search_resp = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": clean_domain, "sort": "updated", "per_page": 15},
            headers=headers,
            timeout=timeout,
        )
        if search_resp.status_code == 200:
            items = search_resp.json().get("items", [])
            repos = []
            indicators = []
            sensitive_keywords = ("secret", "password", "token", "credential", "apikey", "api_key", "dotenv", ".env")
            for item in items:
                full_name = item.get("full_name", "")
                desc = item.get("description") or ""
                repo_entry = {
                    "full_name": full_name,
                    "html_url": item.get("html_url"),
                    "description": desc[:200],
                    "stars": item.get("stargazers_count", 0),
                    "language": item.get("language"),
                    "updated_at": item.get("updated_at"),
                }
                repos.append(repo_entry)

                combined = f"{full_name} {desc}".lower()
                matched_kw = [kw for kw in sensitive_keywords if kw in combined]
                if matched_kw:
                    indicators.append({
                        "repo": full_name,
                        "url": item.get("html_url"),
                        "matched_keywords": matched_kw,
                    })

            result["repositories"] = repos
            result["repo_count"] = len(repos)
            result["secret_indicators"] = indicators
            result["secret_indicators_count"] = len(indicators)
        elif search_resp.status_code == 403:
            result.setdefault("warnings", []).append("GitHub API rate limit reached; set GITHUB_TOKEN for higher limits.")
    except requests.RequestException as exc:
        result.setdefault("warnings", []).append(f"Repository search failed: {exc}")

    return result
