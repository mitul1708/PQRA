import re

def classify_algorithm(item):
    if not isinstance(item, dict):
        return None
    name = re.sub(r"[^A-Z0-9]+", " ", str(item.get("algorithm", "")).upper()).strip()
    for pattern, result in [
        (r"\bECDSA\b", "ECDSA"),
        (r"\bECDH\b", "ECDH"),
        (r"\bRSA\b", "RSA"),
        (r"\bECC\b", "ECC"),
        (r"\bDH\b", "DH"),
    ]:
        if re.search(pattern, name):
            return result
    return None

def generate_migration_roadmap(findings):
    counts = {}
    for item in findings if isinstance(findings, list) else []:
        algorithm = classify_algorithm(item)
        if algorithm:
            counts[algorithm] = counts.get(algorithm, 0) + 1

    detected = [{"algorithm": k, "finding_count": v} for k, v in sorted(counts.items())]
    total = sum(counts.values())

    if total:
        complexity = "High" if total >= 100 else "Medium" if total >= 25 else "Low"
        phases = [
            {"phase": "Phase 1 - Inventory and validation", "tasks": [
                "Confirm actual cryptographic usage and review scan coverage.",
                "Identify affected applications, protocols, keys and certificates.",
                "Prioritize production systems and long-lived sensitive data."
            ]},
            {"phase": "Phase 2 - Select replacements", "tasks": [
                "Evaluate ML-KEM (FIPS 203) for key establishment.",
                "Evaluate ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.",
                "Check library, platform and protocol compatibility."
            ]},
            {"phase": "Phase 3 - Pilot and test", "tasks": [
                "Test hybrid or post-quantum implementations.",
                "Validate interoperability, performance and key management.",
                "Test certificate and signature verification workflows."
            ]},
            {"phase": "Phase 4 - Controlled migration", "tasks": [
                "Deploy approved changes in stages.",
                "Rotate affected keys and certificates where required.",
                "Monitor systems and maintain rollback procedures."
            ]}
        ]
    else:
        complexity = "Not assessed"
        phases = [{"phase": "Phase 1 - Validate inventory", "tasks": [
            "Review scan coverage and excluded files.",
            "Inspect dependencies and runtime cryptographic usage.",
            "Confirm whether cryptographic algorithms are actively used."
        ]}]

    return {
        "total_unique_findings": total,
        "estimated_complexity": complexity,
        "detected_algorithms": detected,
        "phases": phases,
        "estimation_note": "Complexity is a heuristic based on unique detected algorithm findings, not measured project duration or effort."
    }
