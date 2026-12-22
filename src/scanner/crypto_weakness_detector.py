
import re
from pathlib import Path

from src.scanner.source_cleaner import strip_comments


LANGUAGES = {
    ".py": "python",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".js": "javascript",
    ".ts": "typescript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".php": "php",
    ".rb": "ruby",
    ".go": "go",
    ".rs": "rust",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".dart": "dart",
    ".scala": "scala",
    ".pl": "perl",
    ".pm": "perl",
    ".lua": "lua",
    ".ps1": "powershell",
}


RULES = [
    {
        "issue": "WEAK_HASH",
        "risk": "HIGH",
        "patterns": [
            r"\bhashlib\.(?:md5|sha1)\s*\(",
            r"\bhashlib\.new\s*\(\s*['\"](?:md5|sha1)['\"]",
            r"\bMessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]",
            r"\bcrypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
            r"\bEVP_(?:md5|sha1)\s*\(",
        ],
        "details": "MD5 or SHA-1 usage detected. Review migration to a stronger hash.",
    },
    {
        "issue": "WEAK_CIPHER",
        "risk": "HIGH",
        "patterns": [
            r"\bCipher\.getInstance\s*\(\s*['\"](?:DES|DESede|3DES|RC4)",
            r"\bcreateCipheriv\s*\(\s*['\"](?:des|des-ede|rc4)",
            r"\bEVP_(?:des|des_ede|rc4)_[A-Za-z0-9_]*\s*\(",
        ],
        "details": "A weak or obsolete cipher appears in a cryptographic API call.",
    },
    {
        "issue": "AES_ECB_MODE",
        "risk": "HIGH",
        "patterns": [
            r"\bCipher\.getInstance\s*\(\s*['\"]AES/ECB",
            r"\bMODE_ECB\b",
            r"\bAES-ECB\b",
            r"\baes-\d+-ecb\b",
        ],
        "details": "AES ECB mode detected. Review use of authenticated encryption.",
    },
    {
        "issue": "OLD_TLS_VERSION",
        "risk": "HIGH",
        "patterns": [
            r"\bTLSv?1\.0\b",
            r"\bTLSv?1\.1\b",
            r"\bSSLv3\b",
            r"\bSSLv2\b",
        ],
        "details": "An obsolete TLS/SSL protocol version was detected.",
    },
    {
        "issue": "WEAK_RSA_KEY_SIZE",
        "risk": "HIGH",
        "patterns": [
            r"\bgenerate_private_key\s*\([\s\S]{0,500}?\bkey_size\s*=\s*1024\b",
            r"\bRSA\.generate\s*\(\s*1024\b",
            r"\bRSA_generate_key_ex\s*\([^;\n]*\b1024\b",
        ],
        "details": "A 1024-bit RSA key configuration was detected. Review key strength.",
    },
]


def detect_crypto_weaknesses(file_path, content=None):
    path = Path(file_path)
    language = LANGUAGES.get(path.suffix.lower())

    if language is None:
        return []

    try:
        content = content if content is not None else path.read_text(
            encoding="utf-8",
            errors="ignore"
        )
        content = strip_comments(content, language)
    except OSError:
        return []

    findings = []
    seen = set()

    for rule in RULES:
        for pattern in rule["patterns"]:
            for match in re.finditer(
                pattern,
                content,
                re.IGNORECASE
            ):
                line = content.count("\n", 0, match.start()) + 1

                identity = (rule["issue"], line)

                if identity in seen:
                    continue

                seen.add(identity)

                findings.append({
                    "file": str(path),
                    "language": language,
                    "type": "CRYPTOGRAPHIC_WEAKNESS",
                    "issue": rule["issue"],
                    "risk": rule["risk"],
                    "line": line,
                    "matched_text": match.group()[:150],
                    "details": rule["details"],
                })

    return findings
