
def calculate_risk(report):
    summary = report.get("summary", {})

    high_algorithms = summary.get("high_risk_count", 0)
    api_count = summary.get("api_findings", 0)
    dependency_count = summary.get("dependency_findings", 0)
    config_count = summary.get("config_findings", 0)
    weakness_count = summary.get("weakness_findings", 0)
    artifact_count = summary.get("artifact_findings", 0)
    binary_count = summary.get("binary_findings", 0)

    intelligence = report.get("vulnerability_intelligence", {})
    vulnerable = intelligence.get("vulnerable", 0)

    # Text mentions are low-confidence evidence.
    # Do not automatically treat them as confirmed vulnerabilities.
    score = (
        min(high_algorithms * 5, 25)
        + min(api_count * 3, 20)
        + min(dependency_count * 2, 10)
        + min(config_count * 3, 15)
        + min(weakness_count * 5, 20)
        + min(vulnerable * 10, 30)
        + min(artifact_count * 2, 5)
        + min(binary_count, 5)
    )

    score = min(score, 100)

    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    total_findings = sum([
        summary.get("total_algorithms_detected", 0),
        api_count,
        dependency_count,
        config_count,
        weakness_count,
        artifact_count,
        summary.get("archive_findings", 0),
        binary_count,
    ])

    return {
        "risk_score": score,
        "risk_level": level,
        "message": (
            f"{total_findings} findings require review. "
            f"{vulnerable} dependencies have known OSV vulnerabilities."
        ),
        "scoring_note": (
            "Internal heuristic score, not a standardized security rating. "
            "Results require manual validation."
        ),
    }
