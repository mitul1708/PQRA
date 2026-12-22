
import ast
from pathlib import Path

CRYPTO_LIBRARIES = {
    "cryptography", "Crypto", "Cryptodome", "ssl",
    "hashlib", "secrets", "OpenSSL", "nacl",
    "bcrypt", "jose", "jwt"
}

CRYPTO_FUNCTIONS = {
    "generate_private_key", "generate_public_key",
    "encrypt", "decrypt", "sign", "verify",
    "AESGCM", "ChaCha20Poly1305", "PBKDF2HMAC",
    "scrypt", "sha256", "sha384", "sha512",
    "new", "RSA", "ECDSA", "ECDH"
}


def detect_python_crypto_apis(file_path, content=None):
    path = Path(file_path)

    if path.suffix.lower() != ".py":
        return []

    try:
        source = content if content is not None else path.read_text(encoding="utf-8")
        tree = ast.parse(source)
    except (OSError, UnicodeError, SyntaxError):
        return []

    findings = []

    for node in ast.walk(tree):

        if isinstance(node, ast.Import):
            for alias in node.names:
                library = alias.name.split(".")[0]

                if library in CRYPTO_LIBRARIES:
                    findings.append({
                        "file": str(path),
                        "language": "Python",
                        "type": "CRYPTO_LIBRARY_IMPORT",
                        "library": library,
                        "line": node.lineno
                    })

        elif isinstance(node, ast.ImportFrom):
            library = (node.module or "").split(".")[0]

            if library in CRYPTO_LIBRARIES:
                findings.append({
                    "file": str(path),
                    "language": "Python",
                    "type": "CRYPTO_LIBRARY_IMPORT",
                    "library": library,
                    "line": node.lineno
                })

        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                function = node.func.attr
            elif isinstance(node.func, ast.Name):
                function = node.func.id
            else:
                continue

            if function in CRYPTO_FUNCTIONS:
                findings.append({
                    "file": str(path),
                    "language": "Python",
                    "type": "CRYPTO_API_CALL",
                    "function": function,
                    "line": node.lineno
                })

    return findings
