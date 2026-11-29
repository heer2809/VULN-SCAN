"""Downloadable PDF security assessment report generator using ReportLab."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

DEFAULT_REPORTS_DIR = Path(__file__).resolve().parent / "generated"

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#2563eb"),
    "Informational": colors.HexColor("#64748b"),
}


def _safe_filename(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_") or "target"


def generate_scan_pdf_report(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a structured PDF report for a scan and return file metadata."""
    target_dir = Path(
        output_dir or os.environ.get("VULN_SCAN_REPORTS_DIR") or DEFAULT_REPORTS_DIR
    )
    target_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_host = _safe_filename(scan.get("hostname", "target"))
    short_id = str(scan["id"])[:8]
    filename = f"VULN-SCAN_{safe_host}_{short_id}_{timestamp}.pdf"
    file_path = target_dir / filename

    doc = SimpleDocTemplate(
        str(file_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"VULN-SCAN Security Report - {scan.get('target', '')}",
        author="VULN-SCAN Automated Assessment Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VulnTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "VulnSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "VulnH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "VulnBody",
        parent=styles["Normal"],
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    mono_style = ParagraphStyle(
        "VulnMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8.3,
        leading=11.5,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
    )

    story: list[Any] = []

    # Header
    story.append(Paragraph("VULN-SCAN Security Assessment Report", title_style))
    story.append(
        Paragraph(
            "Automated Vulnerability Assessment &amp; Posture Report (Authorized Non-Destructive Scan)",
            subtitle_style,
        )
    )

    # Target & Scan Metadata
    story.append(Paragraph("1. Target &amp; Scan Overview", h2_style))
    meta_rows = [
        ["Target Input", escape(str(scan.get("target", "")))],
        ["Normalized URL", escape(str(scan.get("normalized_url", "")))],
        ["Hostname / Port", f"{escape(str(scan.get('hostname', '')))}:{scan.get('port', '')}"],
        ["Scan ID", escape(str(scan.get("id", "")))],
        ["Scan Profile", escape(str(scan.get("scan_profile", "standard")).upper())],
        ["Status", escape(str(scan.get("status", "")).upper())],
        ["Started At (UTC)", escape(str(scan.get("started_at") or scan.get("created_at") or "N/A"))],
        ["Completed At (UTC)", escape(str(scan.get("completed_at") or "N/A"))],
        [
            "Authorization Attested",
            "Yes (Explicitly Confirmed)" if scan.get("authorized_confirmed") else "No",
        ],
    ]
    meta_table = Table(meta_rows, colWidths=[48 * mm, 130 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 8))

    # Executive Summary
    story.append(Paragraph("2. Executive Risk Summary", h2_style))
    summary = scan.get("summary_stats") or {}
    sev_counts = summary.get("severity_counts") or {}
    summary_rows = [
        ["Severity", "Count", "Metric", "Value"],
        ["Critical", str(sev_counts.get("Critical", 0)), "Total Findings", str(summary.get("total_findings", len(findings)))],
        ["High", str(sev_counts.get("High", 0)), "Confirmed Findings", str(summary.get("confirmed_count", 0))],
        ["Medium", str(sev_counts.get("Medium", 0)), "Potential Findings", str(summary.get("potential_count", 0))],
        ["Low", str(sev_counts.get("Low", 0)), "Highest CVSS v3.1", str(summary.get("max_cvss", 0.0))],
        ["Informational", str(sev_counts.get("Informational", 0)), "Risk Index (0-100)", str(summary.get("risk_index", 0))],
    ]
    sum_table = Table(summary_rows, colWidths=[42 * mm, 32 * mm, 56 * mm, 48 * mm])
    sum_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ALIGN", (1, 1), (1, -1), "CENTER"),
                ("ALIGN", (3, 1), (3, -1), "CENTER"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sum_table)
    story.append(Spacer(1, 8))

    # Module execution statuses
    story.append(Paragraph("3. Scanner Module Execution Status", h2_style))
    mod_statuses = scan.get("module_statuses") or {}
    mod_rows = [["Module", "Execution Status", "Notes"]]
    for mod_name, mod_info in mod_statuses.items():
        if isinstance(mod_info, dict):
            st = str(mod_info.get("status", "unknown")).upper()
            note = mod_info.get("note") or mod_info.get("error") or "Completed normally"
        else:
            st = str(mod_info).upper()
            note = "-"
        mod_rows.append(
            [
                escape(str(mod_name).upper()),
                escape(st),
                Paragraph(escape(str(note)), body_style),
            ]
        )
    if len(mod_rows) == 1:
        mod_rows.append(["-", "-", "No module execution records available."])

    mod_table = Table(mod_rows, colWidths=[34 * mm, 36 * mm, 108 * mm])
    mod_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.6),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(mod_table)
    story.append(Spacer(1, 10))

    # Detailed Findings
    story.append(Paragraph("4. Detected Findings &amp; Remediation Recommendations", h2_style))
    if not findings:
        story.append(
            Paragraph(
                "No vulnerabilities or misconfigurations were detected by the executed modules.",
                body_style,
            )
        )
    else:
        for idx, f in enumerate(findings, start=1):
            sev = str(f.get("severity", "Informational"))
            sev_color = SEVERITY_COLORS.get(sev, colors.HexColor("#64748b"))
            cvss = f.get("cvss_score")
            cvss_text = f"CVSS v3.1: {cvss} ({f.get('cvss_vector')})" if cvss else "CVSS: N/A"

            banner_data = [
                [
                    Paragraph(
                        f"<b>#{idx}. {escape(str(f.get('title', 'Finding')))}</b>",
                        ParagraphStyle("FTitle", parent=body_style, textColor=colors.white, fontSize=9.6),
                    ),
                    Paragraph(
                        f"<b>{escape(sev.upper())}</b> | {escape(str(f.get('confidence', 'Potential')))}",
                        ParagraphStyle("FSev", parent=body_style, textColor=colors.white, fontSize=8.5, alignment=2),
                    ),
                ]
            ]
            banner = Table(banner_data, colWidths=[126 * mm, 52 * mm])
            banner.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#0f172a")),
                        ("BACKGROUND", (1, 0), (1, 0), sev_color),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("PADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            story.append(banner)

            refs = f.get("references") or []
            refs_html = "<br/>".join(escape(str(r)) for r in refs) if refs else "None"

            detail_rows = [
                ["Affected Asset", Paragraph(escape(str(f.get("affected_asset", ""))), body_style)],
                ["Scanner / OWASP", Paragraph(f"{escape(str(f.get('scanner_source', '')))} | {escape(str(f.get('owasp_category', '')))}", body_style)],
                ["Risk Score", Paragraph(escape(cvss_text), body_style)],
                ["Observed Evidence", Paragraph(escape(str(f.get("evidence", ""))), mono_style)],
                ["Description", Paragraph(escape(str(f.get("description", ""))), body_style)],
                ["Why It Matters", Paragraph(escape(str(f.get("why_it_matters", ""))), body_style)],
                ["Possible Impact", Paragraph(escape(str(f.get("possible_impact", ""))), body_style)],
                ["Recommended Fix", Paragraph(escape(str(f.get("recommended_fix", ""))).replace("\n", "<br/>"), body_style)],
                ["References", Paragraph(refs_html, body_style)],
            ]
            detail_table = Table(detail_rows, colWidths=[36 * mm, 142 * mm])
            detail_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (0, -1), 8.3),
                        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#334155")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(detail_table)
            story.append(Spacer(1, 10))

    doc.build(story)
    file_size = file_path.stat().st_size if file_path.exists() else 0
    return {
        "filename": filename,
        "file_path": str(file_path),
        "file_size_bytes": file_size,
        "format": "pdf",
    }
