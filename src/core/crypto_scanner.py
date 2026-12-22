
"""
PQRA - Post-Quantum Readiness Auditor
Module: Cryptographic Scanner
"""

import re
from pathlib import Path


CRYPTO_PATTERNS = {
    "RSA": r"\bRSA\b",
    "ECC": r"\bECC\b",
    "ECDSA": r"\bECDSA\b",
    "ECDH": r"\bECDH\b",
    "AES": r"\bAES(?:-?(?:128|192|256))?\b",
    "SHA-256": r"\bSHA-?256\b",
    "ML-KEM": r"\bML-KEM\b",
    "ML-DSA": r"\bML-DSA\b",
    "SLH-DSA": r"\bSLH-DSA\b",
}


def scan_file(file_path):
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    content = path.read_text(encoding="utf-8", errors="ignore")

    findings = []

    for algorithm, pattern in CRYPTO_PATTERNS.items():
        matches = re.finditer(pattern, content, re.IGNORECASE)

        for match in matches:
            findings.append({
                "algorithm": algorithm,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings
