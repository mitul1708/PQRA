
import re
from pathlib import Path

JS_PATTERNS = {
    "HASHING": r"\bcrypto\.createHash\s*\(",
    "ENCRYPTION": r"\bcrypto\.createCipheriv\s*\(",
    "DECRYPTION": r"\bcrypto\.createDecipheriv\s*\(",
    "SIGNATURE": r"\bcrypto\.createSign\s*\(",
    "SIGNATURE_VERIFICATION": r"\bcrypto\.createVerify\s*\(",
    "KEY_GENERATION": r"\bcrypto\.generateKeyPair(?:Sync)?\s*\(",
    "PRIVATE_KEY_LOADING": r"\bcrypto\.createPrivateKey\s*\(",
    "PUBLIC_KEY_LOADING": r"\bcrypto\.createPublicKey\s*\(",
    "TLS_SERVER": r"\btls\.createServer\s*\(",
    "TLS_CONNECTION": r"\btls\.connect\s*\(",
    "WEBCRYPTO_ENCRYPTION": r"\bsubtle\.encrypt\s*\(",
    "WEBCRYPTO_DECRYPTION": r"\bsubtle\.decrypt\s*\(",
    "WEBCRYPTO_SIGN": r"\bsubtle\.sign\s*\(",
    "WEBCRYPTO_VERIFY": r"\bsubtle\.verify\s*\(",
    "WEBCRYPTO_KEY_GENERATION": r"\bsubtle\.generateKey\s*\(",
    "WEBCRYPTO_DERIVATION": r"\bsubtle\.deriveKey\s*\(",
}

SUPPORTED_EXTENSIONS = {
    ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"
}


def detect_javascript_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return []

    try:
        content = content if content is not None else path.read_text(
            encoding="utf-8",
            errors="ignore"
        )
    except OSError:
        return []

    findings = []

    for operation, pattern in JS_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "JavaScript/TypeScript",
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings
