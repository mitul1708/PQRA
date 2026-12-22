
import re
from pathlib import Path

CSHARP_PATTERNS = {
    "RSA_KEY_GENERATION": r"\bRSA\.Create\s*\(",
    "ECC_KEY_GENERATION": r"\bECDsa\.Create\s*\(",
    "ECDH_KEY_GENERATION": r"\bECDiffieHellman\.Create\s*\(",
    "AES_ENCRYPTION": r"\bAes\.Create\s*\(",
    "HASHING_SHA256": r"\bSHA256\.Create\s*\(",
    "HASHING_SHA384": r"\bSHA384\.Create\s*\(",
    "HASHING_SHA512": r"\bSHA512\.Create\s*\(",
    "HMAC": r"\bHMAC(?:SHA256|SHA384|SHA512)\.Create\s*\(",
    "RANDOM_GENERATION": r"\bRandomNumberGenerator\.Create\s*\(",
    "SIGNATURE": r"\b(?:SignData|SignHash)\s*\(",
    "SIGNATURE_VERIFICATION": r"\b(?:VerifyData|VerifyHash)\s*\(",
    "KEY_IMPORT": r"\b(?:ImportRSAPrivateKey|ImportSubjectPublicKeyInfo)\s*\(",
    "TLS_USAGE": r"\bSslStream\b",
    "CERTIFICATE": r"\bX509Certificate2?\s*\(",
}

def detect_csharp_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() != ".cs":
        return []

    try:
        content = content if content is not None else path.read_text(
            encoding="utf-8",
            errors="ignore"
        )
    except OSError:
        return []

    findings = []

    for operation, pattern in CSHARP_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "C#",
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings

