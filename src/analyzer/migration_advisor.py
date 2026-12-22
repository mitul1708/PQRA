
import re


MIGRATION_RULES = {
    "RSA": {
        "priority": "HIGH",
        "impact": "RSA public-key encryption and signatures are vulnerable to sufficiently capable quantum attacks.",
        "standard": "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) for signatures.",
        "actions": [
            "Identify whether RSA is used for encryption, key establishment or signatures.",
            "Inventory affected certificates, keys and dependent systems.",
            "Evaluate the appropriate post-quantum replacement.",
            "Test interoperability and plan a controlled migration."
        ],
    },
    "ECC": {
        "priority": "HIGH",
        "impact": "Elliptic-curve cryptography is vulnerable to sufficiently capable quantum attacks.",
        "standard": "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.",
        "actions": [
            "Identify the exact ECC operation and curve.",
            "Separate key-exchange usage from digital-signature usage.",
            "Select a replacement based on the operation.",
            "Test compatibility and cryptographic performance."
        ],
    },
    "ECDSA": {
        "priority": "HIGH",
        "impact": "ECDSA digital signatures are vulnerable to sufficiently capable quantum attacks.",
        "standard": "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        "actions": [
            "Inventory ECDSA signing keys and certificates.",
            "Evaluate ML-DSA or SLH-DSA for the required signature workflow.",
            "Test signature verification and interoperability.",
            "Plan key and certificate transition."
        ],
    },
    "ECDH": {
        "priority": "HIGH",
        "impact": "ECDH key establishment is vulnerable to sufficiently capable quantum attacks.",
        "standard": "ML-KEM (FIPS 203).",
        "actions": [
            "Identify affected key-exchange protocols.",
            "Evaluate ML-KEM and hybrid key establishment.",
            "Test both communicating endpoints.",
            "Plan secure key rotation and protocol migration."
        ],
    },
    "DH": {
        "priority": "HIGH",
        "impact": "Finite-field Diffie-Hellman key establishment is vulnerable to sufficiently capable quantum attacks.",
        "standard": "ML-KEM (FIPS 203).",
        "actions": [
            "Identify affected DH groups and protocols.",
            "Evaluate ML-KEM and hybrid key establishment.",
            "Test protocol compatibility.",
            "Plan migration and key rotation."
        ],
    },
}


def normalize_algorithm(value):
    return re.sub(r"[^A-Z0-9]+", " ", str(value).upper()).strip()


def identify_algorithms(findings):
    detected = set()

    for item in findings:
        if not isinstance(item, dict):
            continue

        name = normalize_algorithm(item.get("algorithm", ""))

        if re.search(r"\bRSA\b", name):
            detected.add("RSA")

        if re.search(r"\bECDSA\b", name):
            detected.add("ECDSA")

        if re.search(r"\bECDH\b", name):
            detected.add("ECDH")

        if re.search(r"\bDH\b", name) and "ECDH" not in name:
            detected.add("DH")

        if (
            re.search(r"\bECC\b", name)
            and not re.search(r"\bECDSA\b|\bECDH\b", name)
        ):
            detected.add("ECC")

    return detected


def generate_migration_advice(report):
    findings = report.get(
        "algorithm_findings",
        report.get("findings", [])
    )

    if not isinstance(findings, list):
        findings = []

    detected = identify_algorithms(findings)
    advice = []

    for algorithm in MIGRATION_RULES:
        if algorithm not in detected:
            continue

        rule = MIGRATION_RULES[algorithm]

        actions = list(rule["actions"])

        recommendation = (
            f"Impact: {rule['impact']} "
            f"Replacement standards: {rule['standard']} "
            f"Remediation: {' '.join(actions)}"
        )

        advice.append({
            "algorithm": algorithm,
            "priority": rule["priority"],
            "impact": rule["impact"],
            "replacement_standard": rule["standard"],
            "remediation_steps": actions,
            "recommendation": recommendation,
            "finding_count": sum(
                1 for item in findings
                if isinstance(item, dict)
                and algorithm in identify_algorithms([item])
            ),
        })

    if not advice:
        advice.append({
            "algorithm": "GENERAL",
            "priority": "REVIEW",
            "impact": "No supported quantum-vulnerable algorithm was identified by this advisor.",
            "replacement_standard": "Validate cryptographic inventory and applicable NIST standards.",
            "remediation_steps": [
                "Review scan coverage and excluded files.",
                "Inspect cryptographic dependencies and runtime usage.",
                "Maintain a cryptographic inventory.",
                "Validate post-quantum readiness before making a security claim."
            ],
            "recommendation": (
                "No listed vulnerable algorithm was identified. "
                "Validate scan coverage before declaring readiness."
            ),
            "finding_count": 0,
        })

    return advice
