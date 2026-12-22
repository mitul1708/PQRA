
from datetime import datetime
from pathlib import Path
from src.utils.app_paths import get_reports_dir
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


def safe(value):
    if value is None:
        return ""
    return escape(str(value))


def make_table(rows, widths, font_size=7):
    table = Table(rows, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def generate_pdf_report(report, output_path=None):
    output_path = (
        Path(output_path)
        if output_path is not None
        else get_reports_dir() / "PQRA_Security_Report.pdf"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "PQRA_Title",
        parent=styles["Title"],
        fontSize=21,
        textColor=colors.HexColor("#17365D"),
        alignment=TA_CENTER,
        spaceAfter=12,
    )

    heading_style = ParagraphStyle(
        "PQRA_Heading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#17365D"),
        spaceBefore=13,
        spaceAfter=7,
    )

    small_style = ParagraphStyle(
        "PQRA_Small",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
    )

    story = []
    summary = report.get("summary", {})
    risk = report.get("risk_analysis", {})
    osv = report.get("vulnerability_intelligence", {})

    story.append(Spacer(1, 25 * mm))
    story.append(Paragraph("POST-QUANTUM READINESS AUDITOR", title_style))
    story.append(Paragraph(
        "Cryptographic Security Assessment Report",
        styles["Heading2"]
    ))
    story.append(Spacer(1, 12 * mm))
    story.append(Paragraph(
        "Report Date: " + datetime.now().strftime("%d %B %Y"),
        styles["Normal"]
    ))
    story.append(Paragraph(
        "Scan Scope: " + safe(report.get("scan_target", "Not recorded")),
        small_style
    ))
    story.append(Paragraph(
        "Report Version: " + safe(report.get("report_version", "1.0")),
        small_style
    ))
    story.append(PageBreak())

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", heading_style))

    summary_rows = [
        ["Metric", "Result"],
        ["Files scanned", str(summary.get("files_scanned", 0))],
        ["Files skipped", str(summary.get("files_skipped", 0))],
        ["Algorithm findings", str(summary.get("total_algorithms_detected", 0))],
        ["High-risk algorithms", str(summary.get("high_risk_count", 0))],
        ["Post-quantum algorithms", str(summary.get("post_quantum_count", 0))],
        ["Crypto API findings", str(summary.get("api_findings", 0))],
        ["Dependency findings", str(summary.get("dependency_findings", 0))],
        ["Configuration findings", str(summary.get("config_findings", 0))],
        ["Weakness findings", str(summary.get("weakness_findings", 0))],
        ["Certificate/key findings", str(summary.get("artifact_findings", 0))],
        ["Archive findings", str(summary.get("archive_findings", 0))],
        ["Binary findings", str(summary.get("binary_findings", 0))],
        ["Overall risk score", str(risk.get("risk_score", "N/A")) + " / 100"],
        ["Overall risk level", safe(risk.get("risk_level", "NOT ASSESSED"))],
    ]

    story.append(make_table(summary_rows, [100 * mm, 65 * mm], 8))

    # 2. Algorithm Findings
    story.append(Paragraph("2. Algorithm Findings", heading_style))

    algorithm_rows = [[
        "Algorithm", "Classification", "Risk", "File", "Line"
    ]]

    algorithm_findings = report.get(
        "all_algorithm_findings",
        report.get("algorithm_findings", report.get("findings", []))
    )

    for item in algorithm_findings[:300]:
        algorithm_rows.append([
            safe(item.get("algorithm", "")),
            safe(item.get("classification", "")),
            safe(item.get("risk", "")),
            safe(item.get("file", ""))[:100],
            str(item.get("line", "")),
        ])

    if len(algorithm_rows) == 1:
        algorithm_rows.append(["No findings", "", "", "", ""])

    story.append(make_table(
        algorithm_rows,
        [25 * mm, 43 * mm, 20 * mm, 65 * mm, 12 * mm]
    ))

    # 3–9. Detailed Findings
    sections = [
        ("3. Cryptographic API Findings", "api_findings",
         ["Language", "Operation", "File", "Line"]),
        ("4. Dependency Findings", "dependency_findings",
         ["Dependency", "Version", "Risk", "File"]),
        ("5. Configuration Findings", "config_findings",
         ["Issue", "Risk", "File", "Line"]),
        ("6. Cryptographic Weakness Findings", "weakness_findings",
         ["Issue", "Risk", "File", "Line"]),
        ("7. Certificate and Key Findings", "artifact_findings",
         ["Type", "Algorithm", "Risk", "File"]),
        ("8. Archive Findings", "archive_findings",
         ["Archive", "Details", "Type", "Status"]),
        ("9. Binary Findings", "binary_findings",
         ["File", "Indicator", "Details", "Risk"]),
    ]

    for heading, key, columns in sections:
        story.append(Paragraph(heading, heading_style))
        rows = [columns]

        for item in report.get(key, [])[:200]:
            if key == "api_findings":
                values = [
                    item.get("language", ""),
                    item.get("operation", item.get("api", "")),
                    item.get("file", ""),
                    item.get("line", ""),
                ]
            elif key == "dependency_findings":
                values = [
                    item.get("dependency", ""),
                    item.get("version", ""),
                    item.get("risk", ""),
                    item.get("file", ""),
                ]
            elif key == "config_findings":
                values = [
                    item.get("issue", ""),
                    item.get("risk", ""),
                    item.get("file", ""),
                    item.get("line", ""),
                ]
            elif key == "weakness_findings":
                values = [
                    item.get("issue", item.get("algorithm", "")),
                    item.get("risk", ""),
                    item.get("file", ""),
                    item.get("line", ""),
                ]
            elif key == "artifact_findings":
                values = [
                    item.get("type", ""),
                    item.get("algorithm", item.get("key_type", "")),
                    item.get("risk", ""),
                    item.get("file", ""),
                ]
            elif key == "archive_findings":
                values = [
                    item.get("file", ""),
                    item.get("details", item.get("member_count", "")),
                    item.get("type", ""),
                    item.get("status", ""),
                ]
            else:
                values = [
                    item.get("file", ""),
                    item.get("indicator", item.get("algorithm", "")),
                    item.get("details", ""),
                    item.get("risk", ""),
                ]

            rows.append([safe(value)[:250] for value in values])

        if len(rows) == 1:
            rows.append(["No findings"] + [""] * (len(columns) - 1))

        width = 165 * mm / len(columns)
        story.append(make_table(rows, [width] * len(columns), 6))

    # 10. Online Vulnerability Intelligence
    story.append(Paragraph(
        "10. Online Dependency Vulnerability Intelligence",
        heading_style
    ))

    story.append(Paragraph(
        "Provider: " + safe(osv.get("provider", "Not used")),
        styles["Normal"]
    ))
    story.append(Paragraph(
        "Status: " + safe(osv.get("status", "NOT REQUESTED")),
        styles["Normal"]
    ))
    story.append(Paragraph(
        "Checked: " + str(osv.get("checked", 0))
        + " | Vulnerable: " + str(osv.get("vulnerable", 0))
        + " | Not checked: " + str(osv.get("not_checked", 0)),
        styles["Normal"]
    ))

    vuln_rows = [["Package", "Version", "Status", "Vulnerability IDs"]]

    for item in osv.get("findings", [])[:200]:
        ids = [
            vuln.get("id", "")
            for vuln in item.get("vulnerabilities", [])
        ]
        vuln_rows.append([
            safe(item.get("package", "")),
            safe(item.get("version", "")),
            safe(item.get("status", "")),
            safe(", ".join(ids)),
        ])

    if len(vuln_rows) == 1:
        vuln_rows.append(["No online results", "", "", ""])

    story.append(make_table(
        vuln_rows,
        [40 * mm, 25 * mm, 35 * mm, 65 * mm],
        6
    ))

    # 11. Risk Analysis
    story.append(Paragraph("11. Risk Analysis", heading_style))
    story.append(Paragraph(
        safe(risk.get("message", "Risk analysis unavailable.")),
        styles["BodyText"]
    ))
    story.append(Paragraph(
        safe(risk.get("scoring_note", "")),
        small_style
    ))

    # 12. Dynamic Migration Recommendations
    story.append(Paragraph("12. Migration Recommendations", heading_style))

    recommendations = [
        "Prioritize confirmed RSA, ECC, ECDSA, ECDH and DH usage for post-quantum migration planning.",
        "Evaluate NIST-standardized ML-KEM for key establishment and ML-DSA or SLH-DSA for digital signatures where appropriate.",
        "Investigate weak cryptographic configurations and insecure certificate verification.",
        "Review dependency vulnerability findings and upgrade to fixed versions where available.",
        "Test cryptographic changes for interoperability, performance and key-management impacts.",
        "Validate heuristic findings with source review and runtime testing before making production changes.",
    ]

    dynamic_recommendations = report.get("migration_recommendations", [])

    if dynamic_recommendations:
        story.append(Paragraph(
            "<b>Recommendations based on detected algorithms:</b>",
            styles["BodyText"]
        ))

        for item in dynamic_recommendations:
            recommendation = (
                f"{item.get('algorithm', 'GENERAL')} "
                f"({item.get('priority', 'REVIEW')}): "
                f"{item.get('recommendation', '')}"
            )
            story.append(Paragraph(
                "- " + safe(recommendation),
                styles["BodyText"]
            ))
            story.append(Spacer(1, 4))

    story.append(Paragraph(
        "<b>General migration guidance:</b>",
        styles["BodyText"]
    ))

    for item in recommendations:
        story.append(Paragraph("- " + safe(item), styles["BodyText"]))
        story.append(Spacer(1, 4))

    # 13. Migration Implementation Roadmap
    story.append(Paragraph("13. Migration Implementation Roadmap", heading_style))
    roadmap = report.get("migration_roadmap", {})
    story.append(Paragraph(
        "<b>Estimated complexity:</b> " + safe(roadmap.get("estimated_complexity", "Not assessed")),
        styles["BodyText"]
    ))
    story.append(Paragraph(
        "<b>Unique algorithm findings:</b> " + str(roadmap.get("total_unique_findings", 0)),
        styles["BodyText"]
    ))
    for item in roadmap.get("detected_algorithms", []):
        story.append(Paragraph(
            "- " + safe(item.get("algorithm", "Unknown")) + ": " +
            str(item.get("finding_count", 0)) + " findings",
            styles["BodyText"]
        ))
    for phase in roadmap.get("phases", []):
        story.append(Paragraph("<b>" + safe(phase.get("phase", "")) + "</b>", styles["BodyText"]))
        for task in phase.get("tasks", []):
            story.append(Paragraph("- " + safe(task), small_style))
        story.append(Spacer(1, 5))
    story.append(Paragraph(safe(roadmap.get("estimation_note", "")), small_style))

    # 14. Professional Migration Planner
    story.append(Paragraph("14. Professional Migration Planner", heading_style))
    migration_plan = report.get("migration_plan", {})
    story.append(Paragraph(
        "<b>Migration progress:</b> " +
        str(migration_plan.get("progress_percent", 0)) + "%",
        styles["BodyText"]
    ))
    story.append(Paragraph(
        "<b>Completed plans:</b> " +
        str(migration_plan.get("completed", 0)) + " / " +
        str(migration_plan.get("total_plans", 0)),
        styles["BodyText"]
    ))
    for plan in migration_plan.get("plans", []):
        story.append(Paragraph(
            "<b>" + safe(plan.get("algorithm", "")) +
            " - " + safe(plan.get("priority", "")) + "</b>",
            styles["BodyText"]
        ))
        details = [
            "Usage: " + plan.get("usage", ""),
            "Findings: " + str(plan.get("finding_count", 0)),
            "Replacement: " + plan.get("replacement", ""),
            "Status: " + plan.get("status", "Not Started"),
            "Action: " + plan.get("action", ""),
        ]
        for detail in details:
            story.append(Paragraph("- " + safe(detail), small_style))
        story.append(Spacer(1, 5))

    # 15. Scope and Limitations
    story.append(Paragraph("15. Scope and Limitations", heading_style))

    for item in report.get("limitations", []):
        story.append(Paragraph("- " + safe(item), small_style))
        story.append(Spacer(1, 3))

    story.append(Paragraph(
        "This report is an automated assessment aid. It is not a "
        "certification, penetration test, or guarantee of security.",
        styles["BodyText"]
    ))

    doc.build(story)
    return output_path
