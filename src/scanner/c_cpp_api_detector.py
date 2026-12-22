
import re
from pathlib import Path

CPP_PATTERNS = {
    "RSA_KEY_GENERATION": r"\bRSA_generate_key_ex\s*\(",
    "RSA_KEY_CREATION": r"\bRSA_new\s*\(",
    "ECC_KEY_CREATION": r"\bEC_KEY_new_by_curve_name\s*\(",
    "KEY_GENERATION": r"\bEVP_PKEY_keygen_init\s*\(",
    "AES_ENCRYPTION": r"\bEVP_EncryptInit(?:_ex)?\s*\(",
    "AES_DECRYPTION": r"\bEVP_DecryptInit(?:_ex)?\s*\(",
    "HASHING": r"\bEVP_DigestInit(?:_ex)?\s*\(",
    "SIGNATURE": r"\bEVP_DigestSignInit\s*\(",
    "SIGNATURE_VERIFICATION": r"\bEVP_DigestVerifyInit\s*\(",
    "TLS_CONTEXT": r"\bSSL_CTX_new\s*\(",
    "TLS_CONNECTION": r"\bSSL_new\s*\(",
    "CERTIFICATE": r"\bX509_(?:new|load_cert_file)\s*\(",
}

SUPPORTED_EXTENSIONS = {
    ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh"
}


def detect_cpp_crypto_apis(file_path, content=None):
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

    for operation, pattern in CPP_PATTERNS.items():
        for match in re.finditer(pattern, content):
            findings.append({
                "file": str(path),
                "language": "C/C++",
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group(),
            })

    return findings
