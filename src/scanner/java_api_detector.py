import re
from pathlib import Path


JAVA_CRYPTO_PATTERNS = {
    "ENCRYPTION": r"\bCipher\s*\.\s*getInstance\s*\(",
    "HASHING": r"\bMessageDigest\s*\.\s*getInstance\s*\(",
    "KEY_GENERATION": r"\bKeyPairGenerator\s*\.\s*getInstance\s*\(",
    "SIGNATURE": r"\bSignature\s*\.\s*getInstance\s*\(",
    "KEY_AGREEMENT": r"\bKeyAgreement\s*\.\s*getInstance\s*\(",
    "KEY_FACTORY": r"\bKeyFactory\s*\.\s*getInstance\s*\(",
    "CERTIFICATE": r"\bCertificateFactory\s*\.\s*getInstance\s*\(",
    "TLS_SSL": r"\bSSLContext\s*\.\s*getInstance\s*\(",
}


def detect_java_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() != ".java":
        return []

    try:
        content = content if content is not None else path.read_text(
            encoding="utf-8",
            errors="ignore"
        )
    except OSError:
        return []

    findings = []

    for api_type, pattern in JAVA_CRYPTO_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "Java",
                "type": "CRYPTO_API_USAGE",
                "operation": api_type,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings