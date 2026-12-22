
import json
from pathlib import Path
from datetime import datetime, timezone
from src.analyzer.migration_advisor import generate_migration_advice
from src.analyzer.migration_planner import generate_migration_plan
from src.analyzer.migration_roadmap import generate_migration_roadmap
from src.utils.app_paths import get_reports_dir


def generate_report(scan_results):
    if isinstance(scan_results, list):
        scan_results = {"findings": scan_results}

    scan_results = scan_results or {}

    findings = scan_results.get("findings", [])
    api = scan_results.get("api_findings", [])
    dependencies = scan_results.get("dependency_findings", [])
    configs = scan_results.get("config_findings", [])
    weaknesses = scan_results.get("weakness_findings", [])
    artifacts = scan_results.get("artifact_findings", [])
    archives = scan_results.get("archive_findings", [])
    binaries = scan_results.get("binary_findings", [])

    scanned = scan_results.get(
        "scanned_files",
        scan_results.get("files_scanned", 0)
    )
    skipped = scan_results.get(
        "skipped_files",
        scan_results.get("files_skipped", 0)
    )

    high_risk = sum(
        1 for item in findings
        if str(item.get("risk", "")).upper() == "HIGH"
        and item.get("confidence") != "LOW"
    )

    summary = {
        # New field names
        "scanned_files": scanned,
        "skipped_files": skipped,

        # Backward-compatible launcher field names
        "files_scanned": scanned,
        "files_skipped": skipped,

        "total_algorithms_detected": len(findings),
        "high_risk_count": high_risk,
        "api_findings": len(api),
        "dependency_findings": len(dependencies),
        "config_findings": len(configs),
        "weakness_findings": len(weaknesses),
        "artifact_findings": len(artifacts),
        "archive_findings": len(archives),
        "binary_findings": len(binaries),
        "scan_errors": len(scan_results.get("scan_errors", [])),
    }

    return {
        "project": "Post-Quantum Readiness Auditor",
        "report_version": "3.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_target": scan_results.get("folder", ""),
        "summary": summary,
        "algorithm_findings": findings,
        "findings": findings,
        "api_findings": api,
        "dependency_findings": dependencies,
        "config_findings": configs,
        "weakness_findings": weaknesses,
        "artifact_findings": artifacts,
        "archive_findings": archives,
        "binary_findings": binaries,
        "scan_errors": scan_results.get("scan_errors", []),
        "vulnerability_intelligence": scan_results.get(
            "vulnerability_intelligence", {}
        ),
"migration_recommendations": generate_migration_advice({
    "algorithm_findings": findings
}),
        "migration_roadmap": generate_migration_roadmap(findings),
        "migration_plan": generate_migration_plan(findings),
        "risk_analysis": {},
        "limitations": [
            "Text matches are indicators, not proof of active cryptographic use.",
            "API detections use language-specific static analysis and heuristics.",
            "A detected algorithm does not prove runtime execution.",
            "Dependency vulnerability checks depend on package identity and version accuracy.",
            "No known vulnerability match does not prove a dependency is secure.",
            "Binary inspection is heuristic and does not replace reverse engineering.",
            "Archive inspection may not analyze every nested file.",
            "Encrypted keys may require a password for complete inspection.",
            "Certificate chain and revocation validation are not guaranteed.",
            "No findings does not prove post-quantum readiness.",
            "The risk score is an internal heuristic, not a standardized rating.",
        ],
    }


def save_json_report(report, output_path=None):
    path = (
        Path(output_path)
        if output_path is not None
        else get_reports_dir() / "pqra_report.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
            default=str,
        )

    return str(path)
