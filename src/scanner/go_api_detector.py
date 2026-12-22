import re
from pathlib import Path

GO_PATTERNS = {
    "RSA": r"\brsa\.(GenerateKey|EncryptOAEP|DecryptOAEP|SignPSS|VerifyPSS)\s*\(",
    "ECC": r"\becdsa\.(GenerateKey|Sign|Verify)\s*\(",
    "ECDH": r"\becdh\.(P256|P384|P521|X25519)\s*\(",
    "AES": r"\baes\.NewCipher\s*\(",
    "HASHING": r"\b(sha1|sha256|sha512|md5)\.New\s*\(",
    "HMAC": r"\bhmac\.New\s*\(",
    "TLS": r"\btls\.(Dial|Listen|Client|Server)\s*\(",
    "CERTIFICATE": r"\bx509\.(CreateCertificate|ParseCertificate)\s*\(",
    "RANDOM": r"\brand\.Read\s*\(",
}

def detect_go_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() != ".go":
        return []

    try:
        content = content if content is not None else path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    findings = []

    for operation, pattern in GO_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "Go",
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings