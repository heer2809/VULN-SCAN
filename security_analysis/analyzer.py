"""Vulnerability analyzer normalizing raw scanner observations into verified findings."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from security_analysis.remediation import get_remediation
from security_analysis.risk_engine import (
    SEVERITY_LEVELS,
    calculate_cvss_v31_base,
    severity_from_cvss,
)

VALID_CONFIDENCE = {"Confirmed", "Potential", "Informational"}


@dataclass
class RawObservation:
    """Evidence-backed observation emitted by a scanner module."""

    rule_id: str
    title: str
    category: str
    scanner_source: str
    confidence: str
    affected_asset: str
    evidence: str
    severity_override: str | None = None
    owasp_override: str | None = None
    cvss_vector_override: str | None = None
    description_override: str | None = None
    recommended_fix_override: str | None = None
    references_override: list[str] = field(default_factory=list)


def analyze_observations(
    scan_id: str, observations: list[RawObservation]
) -> list[dict[str, Any]]:
    """Validate, deduplicate, score, and enrich raw observations with remediation data.

    Observations lacking concrete evidence are excluded to prevent fabricated claims.
    """
    deduped: dict[tuple[str, str, str], RawObservation] = {}
    for obs in observations:
        evidence = (obs.evidence or "").strip()
        if not evidence:
            # Never claim a finding without observed evidence
            continue
        key = (obs.rule_id, obs.affected_asset.strip(), obs.title.strip())
        if key not in deduped:
            deduped[key] = obs

    findings: list[dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).isoformat()

    for obs in deduped.values():
        remediation = get_remediation(obs.rule_id)
        cvss_vector = obs.cvss_vector_override or remediation.get("cvss_vector")
        cvss_score = calculate_cvss_v31_base(cvss_vector)

        if obs.severity_override and obs.severity_override in SEVERITY_LEVELS:
            severity = obs.severity_override
        elif cvss_score is not None and cvss_score > 0.0:
            severity = severity_from_cvss(cvss_score)
        else:
            severity = remediation.get("default_severity", "Informational")

        confidence = (
            obs.confidence if obs.confidence in VALID_CONFIDENCE else "Potential"
        )
        # Informational findings should not be marked as high-confidence vulnerabilities
        if severity == "Informational" and confidence == "Confirmed":
            confidence = "Informational"

        references = (
            obs.references_override
            if obs.references_override
            else remediation.get("references", [])
        )

        findings.append(
            {
                "id": str(uuid.uuid4()),
                "scan_id": scan_id,
                "rule_id": obs.rule_id,
                "title": obs.title,
                "category": obs.category,
                "owasp_category": obs.owasp_override
                or remediation.get("owasp_category", "A05:2021 - Security Misconfiguration"),
                "scanner_source": obs.scanner_source,
                "confidence": confidence,
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "affected_asset": obs.affected_asset,
                "evidence": obs.evidence.strip(),
                "description": obs.description_override or remediation["description"],
                "why_it_matters": remediation["why_it_matters"],
                "possible_impact": remediation["possible_impact"],
                "recommended_fix": obs.recommended_fix_override
                or remediation["recommended_fix"],
                "references": references,
                "discovered_at": now_iso,
            }
        )

    severity_rank = {
        "Critical": 5,
        "High": 4,
        "Medium": 3,
        "Low": 2,
        "Informational": 1,
    }
    findings.sort(
        key=lambda f: (
            -severity_rank.get(f["severity"], 0),
            -(f["cvss_score"] or 0.0),
            f["title"],
        )
    )
    return findings
