"""Risk assessment and CVSS v3.1 base score calculation engine."""

from __future__ import annotations

import math
from typing import Literal

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]

SEVERITY_LEVELS: tuple[SeverityLevel, ...] = (
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
)

# Official FIRST CVSS v3.1 metric weights
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}


def _roundup_1(value: float) -> float:
    """CVSS v3.1 Roundup function (smallest number with 1 decimal >= value)."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def calculate_cvss_v31_base(vector: str | None) -> float | None:
    """Calculate the CVSS v3.1 base score from a valid CVSS:3.1/... vector string.

    Returns None when no reliable vector is provided.
    """
    if not vector:
        return None

    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:3."):
        return None

    metrics: dict[str, str] = {}
    for segment in parts[1:]:
        if ":" not in segment:
            return None
        key, val = segment.split(":", 1)
        metrics[key] = val

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        return None

    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw_score = min(impact + exploitability, 10.0)
    else:
        raw_score = min(1.08 * (impact + exploitability), 10.0)

    return _roundup_1(raw_score)


def severity_from_cvss(score: float | None) -> SeverityLevel:
    """Map a numeric CVSS v3.1 score to standard severity rating."""
    if score is None or score <= 0.0:
        return "Informational"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def compute_scan_risk_summary(findings: list[dict]) -> dict:
    """Aggregate severity counts and overall posture score for a completed scan."""
    counts: dict[str, int] = {level: 0 for level in SEVERITY_LEVELS}
    confirmed_count = 0
    potential_count = 0
    cvss_scores: list[float] = []

    for item in findings:
        sev = item.get("severity", "Informational")
        if sev in counts:
            counts[sev] += 1
        conf = item.get("confidence", "Informational")
        if conf == "Confirmed":
            confirmed_count += 1
        elif conf == "Potential":
            potential_count += 1
        if isinstance(item.get("cvss_score"), (int, float)) and item["cvss_score"] > 0:
            cvss_scores.append(float(item["cvss_score"]))

    max_cvss = max(cvss_scores) if cvss_scores else 0.0
    avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0.0

    # Weighted posture risk index (0-100) for high-level dashboard tracking
    weighted = (
        counts["Critical"] * 25
        + counts["High"] * 15
        + counts["Medium"] * 7
        + counts["Low"] * 2
    )
    risk_index = min(100, weighted)

    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "confirmed_count": confirmed_count,
        "potential_count": potential_count,
        "max_cvss": max_cvss,
        "avg_cvss": avg_cvss,
        "risk_index": risk_index,
    }
