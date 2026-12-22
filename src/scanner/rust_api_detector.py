import re
from pathlib import Path

RUST_PATTERNS = {
    "RSA": r"\bRsaPrivateKey::new\s*\(",
    "ECC": r"\b(EcdsaKeyPair|SigningKey|VerifyingKey)::",
    "ECDH": r"\b(EphemeralSecret|diffie_hellman)\b",
    "AES": r"\b(Aes128|Aes192|Aes256)::",
    "HASHING": r"\b(Sha1|Sha256|Sha384|Sha512|Md5)::",
    "HMAC": r"\bHmac::<",
    "SIGNATURE": r"\b(sign|sign_with_rng)\s*\(",
    "TLS": r"\b(ClientConfig|ServerConfig|ClientConnection|ServerConnection)::",
    "CERTIFICATE": r"\b(Certificate|RootCertStore)\b",
    "RANDOM": r"\b(OsRng|thread_rng)\b",
}

def detect_rust_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() != ".rs":
        return []

    try:
        content = content if content is not None else path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    findings = []

    for operation, pattern in RUST_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "Rust",
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings