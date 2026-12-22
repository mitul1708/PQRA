
import re
from pathlib import Path

from src.scanner.source_cleaner import strip_comments


LANGUAGE_PATTERNS = {
    ".php": ("PHP", {
        "OPENSSL_ENCRYPTION": r"\bopenssl_(encrypt|decrypt)\s*\(",
        "OPENSSL_KEY_GENERATION": r"\bopenssl_pkey_new\s*\(",
        "OPENSSL_SIGNATURE": r"\bopenssl_(sign|verify)\s*\(",
        "SODIUM_CRYPTO": r"\bsodium_crypto_[a-zA-Z0-9_]+\s*\(",
        "HASHING": r"\bhash(_hmac)?\s*\(",
    }),
    ".rb": ("Ruby", {
        "OPENSSL_CIPHER": r"\bOpenSSL::Cipher\.new\s*\(",
        "OPENSSL_KEY": r"\bOpenSSL::PKey::(RSA|EC|DSA)\b",
        "OPENSSL_SIGNATURE": r"\b(OpenSSL::PKey|sign|verify)\b",
        "HASHING": r"\bDigest::(MD5|SHA1|SHA256|SHA384|SHA512)\b",
        "HMAC": r"\bOpenSSL::HMAC\b",
    }),
    ".swift": ("Swift", {
        "CRYPTOKIT": r"\b(import\s+CryptoKit|AES\.GCM|ChaChaPoly)\b",
        "ECC": r"\bCurve25519\.(Signing|KeyAgreement)\b",
        "HASHING": r"\b(SHA256|SHA384|SHA512)\b",
        "SECURITY_KEY": r"\bSecKey(Create|Generate|Encrypt|Decrypt|Sign|Verify)[A-Za-z0-9_]*\s*\(",
        "COMMONCRYPTO": r"\b(CCCrypt|CC_SHA(1|256|384|512)|CCHmac)\s*\(",
        "RANDOM": r"\bSecRandomCopyBytes\s*\(",
    }),
    ".kt": ("Kotlin", {
        "CIPHER": r"\bCipher\.getInstance\s*\(",
        "KEY_GENERATION": r"\b(KeyPairGenerator|KeyGenerator)\.getInstance\s*\(",
        "HASHING": r"\bMessageDigest\.getInstance\s*\(",
        "SIGNATURE": r"\bSignature\.getInstance\s*\(",
        "KEY_AGREEMENT": r"\bKeyAgreement\.getInstance\s*\(",
        "TLS": r"\bSSLContext\.getInstance\s*\(",
        "RANDOM": r"\bSecureRandom\s*\(",
    }),
    ".kts": ("Kotlin", {
        "CIPHER": r"\bCipher\.getInstance\s*\(",
        "KEY_GENERATION": r"\b(KeyPairGenerator|KeyGenerator)\.getInstance\s*\(",
        "HASHING": r"\bMessageDigest\.getInstance\s*\(",
        "SIGNATURE": r"\bSignature\.getInstance\s*\(",
        "KEY_AGREEMENT": r"\bKeyAgreement\.getInstance\s*\(",
        "TLS": r"\bSSLContext\.getInstance\s*\(",
        "RANDOM": r"\bSecureRandom\s*\(",
    }),
    ".dart": ("Dart", {
        "CRYPTO_PACKAGE": r"\b(package:cryptography|package:pointycastle|package:encrypt)\b",
        "HASHING": r"\b(Sha256|Sha384|Sha512|SHA256|SHA512)\b",
        "AES": r"\b(AesEngine|AES|GCMBlockCipher)\b",
        "RSA": r"\b(RSA|RSAPrivateKey|RSAPublicKey)\b",
        "ECDSA": r"\b(ECDSA|Ecdsa)\b",
        "RANDOM": r"\b(FortunaRandom|SecureRandom)\b",
        "SIGNATURE": r"\b(Ed25519|PSSSigner|Signer)\b",
    }),
    ".scala": ("Scala", {
        "CIPHER": r"\bCipher\.getInstance\s*\(",
        "KEY_GENERATION": r"\b(KeyPairGenerator|KeyGenerator)\.getInstance\s*\(",
        "HASHING": r"\bMessageDigest\.getInstance\s*\(",
        "SIGNATURE": r"\bSignature\.getInstance\s*\(",
        "KEY_AGREEMENT": r"\bKeyAgreement\.getInstance\s*\(",
        "TLS": r"\bSSLContext\.getInstance\s*\(",
        "RANDOM": r"\bSecureRandom\s*\(",
    }),
    ".m": ("Objective-C", {
        "COMMONCRYPTO_ENCRYPTION": r"\bCCCrypt\s*\(",
        "HASHING": r"\bCC_SHA(1|256|384|512)\s*\(",
        "HMAC": r"\bCCHmac\s*\(",
        "SECURITY_KEY": r"\bSecKey(Create|Generate|Encrypt|Decrypt|Sign|Verify)[A-Za-z0-9_]*\s*\(",
        "RANDOM": r"\bSecRandomCopyBytes\s*\(",
        "TLS": r"\bSSLCreateContext\s*\(",
    }),
    ".mm": ("Objective-C++", {
        "COMMONCRYPTO_ENCRYPTION": r"\bCCCrypt\s*\(",
        "HASHING": r"\bCC_SHA(1|256|384|512)\s*\(",
        "HMAC": r"\bCCHmac\s*\(",
        "SECURITY_KEY": r"\bSecKey(Create|Generate|Encrypt|Decrypt|Sign|Verify)[A-Za-z0-9_]*\s*\(",
        "RANDOM": r"\bSecRandomCopyBytes\s*\(",
        "TLS": r"\bSSLCreateContext\s*\(",
    }),
    ".pl": ("Perl", {
        "CRYPTO_MODULE": r"\bCrypt::[A-Za-z0-9_:]+",
        "HASHING": r"\bDigest::(MD5|SHA|SHA1|SHA256|SHA512)",
        "HMAC": r"\bDigest::HMAC",
        "OPENSSL": r"\bNet::SSLeay\b",
    }),
    ".pm": ("Perl", {
        "CRYPTO_MODULE": r"\bCrypt::[A-Za-z0-9_:]+",
        "HASHING": r"\bDigest::(MD5|SHA|SHA1|SHA256|SHA512)",
        "HMAC": r"\bDigest::HMAC",
        "OPENSSL": r"\bNet::SSLeay\b",
    }),
    ".lua": ("Lua", {
        "OPENSSL": r"\bopenssl\.[A-Za-z0-9_.]+",
        "HASHING": r"\b(digest|sha256|sha512|md5)\.[A-Za-z0-9_]+",
        "CRYPTO_API": r"\bcrypto\.[A-Za-z0-9_]+",
        "HMAC": r"\bhmac\.[A-Za-z0-9_]+",
    }),
    ".ps1": ("PowerShell", {
        "DOTNET_CRYPTO": r"\[System\.Security\.Cryptography\.[A-Za-z0-9_.]+\]",
        "CIPHER": r"\b(Aes|AesManaged|AesGcm|AesCng)::",
        "HASHING": r"\b(SHA1|SHA256|SHA384|SHA512|MD5)::",
        "RSA": r"\bRSA::Create\s*\(",
        "ECDSA": r"\bECDsa::Create\s*\(",
        "RANDOM": r"\bRandomNumberGenerator::Create\s*\(",
        "X509_CERTIFICATE": r"\bX509Certificate2\b",
    }),
}


SUPPORTED_MULTI_LANGUAGE_EXTENSIONS = set(LANGUAGE_PATTERNS)


def detect_multi_language_crypto_apis(file_path, content=None):
    path = Path(file_path)
    extension = path.suffix.lower()

    if extension not in LANGUAGE_PATTERNS:
        return []

    language, patterns = LANGUAGE_PATTERNS[extension]

    try:
        content = content if content is not None else path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    content = strip_comments(content, language)

    findings = []

    for operation, pattern in patterns.items():
        for match in re.finditer(pattern, content, re.IGNORECASE):
            findings.append({
                "file": str(path),
                "language": language,
                "type": "CRYPTO_API_USAGE",
                "operation": operation,
                "line": content.count("\n", 0, match.start()) + 1,
                "matched_text": match.group()[:150],
            })

    return findings
