import argparse
from pathlib import Path

from src.scanner.crypto_scanner import scan_folder
from src.analyzer.report_generator import generate_report, save_json_report
from src.analyzer.risk_analyzer import calculate_risk
from src.analyzer.pdf_generator import generate_pdf_report
from src.scanner.vulnerability_intel import check_dependencies_online


def main():
    parser = argparse.ArgumentParser(
        description="Post-Quantum Readiness Auditor"
    )
    parser.add_argument(
        "folder",
        nargs="?",
        default=".",
        help="Folder to scan. Defaults to the current project folder."
    )
    parser.add_argument(
        "--online-vuln",
        action="store_true",
        help="Check detected dependency versions against OSV.dev."
    )
    args = parser.parse_args()

    target = Path(args.folder).resolve()

    if not target.exists() or not target.is_dir():
        print("ERROR: Folder does not exist:", target)
        return

    print("=" * 60)
    print("POST-QUANTUM READINESS AUDITOR")
    print("=" * 60)
    print("TARGET:", target)
    print("ONLINE VULNERABILITY CHECK:", "ENABLED" if args.online_vuln else "DISABLED")
    print("\nScanning folder. Please wait...\n")

    scan_results = scan_folder(str(target))
    report = generate_report(scan_results)

    if args.online_vuln:
        print("Checking dependency vulnerabilities with OSV.dev...")
        report["vulnerability_intelligence"] = check_dependencies_online(
            report["dependency_findings"]
        )
    else:
        report["vulnerability_intelligence"] = {
            "status": "NOT_REQUESTED",
            "message": "Run with --online-vuln to check exact dependency versions.",
            "checked": 0,
            "vulnerable": 0,
            "not_checked": 0,
            "findings": [],
        }

    report["risk_analysis"] = calculate_risk(report)

    json_path = save_json_report(report)
    pdf_path = generate_pdf_report(report)

    summary = report["summary"]
    risk = report["risk_analysis"]
    online = report["vulnerability_intelligence"]

    print("\n" + "=" * 60)
    print("SCAN RESULTS")
    print("=" * 60)
    print("FILES SCANNED:", summary["files_scanned"])
    print("FILES SKIPPED:", summary["files_skipped"])
    print("ALGORITHM FINDINGS:", summary["total_algorithms_detected"])
    print("CRYPTO API FINDINGS:", summary["api_findings"])
    print("DEPENDENCY FINDINGS:", summary["dependency_findings"])
    print("CONFIGURATION FINDINGS:", summary["config_findings"])
    print("WEAKNESS FINDINGS:", summary["weakness_findings"])
    print("CERTIFICATE / KEY FINDINGS:", summary["artifact_findings"])
    print("ARCHIVE FINDINGS:", summary["archive_findings"])
    print("BINARY FINDINGS:", summary["binary_findings"])

    print("\nOVERALL RISK SCORE:", risk["risk_score"], "/ 100")
    print("OVERALL RISK LEVEL:", risk["risk_level"])
    print("RISK DETAILS:", risk["message"])

    print("\nOSV CHECK STATUS:", online["status"])
    print("DEPENDENCIES CHECKED:", online["checked"])
    print("VULNERABLE DEPENDENCIES:", online["vulnerable"])
    print("DEPENDENCIES NOT CHECKED:", online["not_checked"])

    print("\nJSON REPORT:", json_path)
    print("PDF REPORT:", pdf_path)
    print("\nSCAN COMPLETED")
    print("=" * 60)


if __name__ == "__main__":
    main()