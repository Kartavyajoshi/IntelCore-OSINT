"""Composite risk scoring for IntelCore-OSINT.

The score is derived from normalised findings (see :mod:`findings`), so each
contribution carries its own severity *and* confidence.  That matters because a
bucket confirmed to belong to the target and a bucket that merely shares its
name used to be worth the same 25 points; now only the confirmed one is scored.

Backwards compatibility: callers that pass a payload without a ``findings`` key
still get a sensible score, because :func:`build_findings` understands both the
legacy module shapes and the current ones.
"""

from __future__ import annotations

from typing import Any, Dict, List

from findings import build_findings, level_for_score, score_findings

_SEVERITY_TAG = {
    "CRITICAL": "[CRITICAL]",
    "HIGH": "[WARN]",
    "MEDIUM": "[WARN]",
    "LOW": "[INFO]",
    "INFO": "[INFO]",
}


def _format_factor(finding: Dict[str, Any]) -> str:
    tag = _SEVERITY_TAG.get(str(finding.get("severity", "INFO")).upper(), "[INFO]")
    title = finding.get("title", "")
    detail = finding.get("detail") or ""
    confidence = finding.get("confidence", "low")
    suffix = f" (confidence: {confidence})" if confidence != "high" else ""
    return f"{tag} {title}" + (f" - {detail}" if detail else "") + suffix


def calculate_risk_score(data: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate a 0-100 risk score from normalised findings.

    Args:
        data: Aggregated scan results (any mix of legacy and current module shapes).

    Returns:
        Dictionary with ``score``, ``level``, ``factors``, ``breakdown`` and the
        normalised ``findings`` used to produce them.
    """
    try:
        findings: List[Dict[str, Any]] = build_findings(data)
        scored = score_findings(findings)
        score = scored["score"]
        level = level_for_score(score)

        ordered = sorted(
            findings,
            key=lambda f: (
                {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(
                    str(f.get("severity", "INFO")).upper(), 5
                ),
                str(f.get("title", "")),
            ),
        )
        factors = [_format_factor(f) for f in ordered]
        if not factors:
            factors = ["[OK] No significant risk factors detected"]

        return {
            "score": score,
            "level": level,
            "factors": factors[:15],
            "breakdown": scored["breakdown"],
            "findings": ordered,
            "verified_findings": [f for f in ordered if f.get("confidence") == "high"],
            "unverified_findings": [f for f in ordered if f.get("confidence") != "high"],
        }
    except Exception as exc:  # scoring must never take the scan down
        return {
            "score": 0,
            "level": "LOW",
            "factors": [f"[INFO] Unable to calculate risk score: {exc}"],
            "breakdown": {},
            "findings": [],
        }
