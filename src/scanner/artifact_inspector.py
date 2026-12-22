
import re
import zipfile
import tarfile
from pathlib import Path
from datetime import timezone, datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    rsa, ec, dsa, ed25519, ed448
)
from cryptography.hazmat.primitives.serialization import pkcs12


MAX_ARTIFACT_SIZE = 20 * 1024 * 1024
MAX_BINARY_SIZE = 25 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 1000
MAX_MEMBER_SIZE = 5 * 1024 * 1024
MAX_ARCHIVE_TOTAL = 50 * 1024 * 1024

KEY_EXTENSIONS = {".pem", ".der", ".key", ".pub"}
CERT_EXTENSIONS = {".pem", ".der", ".crt", ".cer", ".cert"}


def key_information(key):
    result = {
        "algorithm": type(key).__name__,
        "key_size": getattr(key, "key_size", None),
        "risk": "REVIEW",
    }

    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        result["algorithm"] = "RSA"
        result["risk"] = (
            "HIGH_REVIEW" if key.key_size < 2048
            else "QUANTUM_VULNERABLE"
        )

    elif isinstance(key, (ec.EllipticCurvePrivateKey,
                          ec.EllipticCurvePublicKey)):
        result["algorithm"] = "ECC"
        result["curve"] = key.curve.name
        result["risk"] = "QUANTUM_VULNERABLE"

    elif isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        result["algorithm"] = "DSA"
        result["risk"] = "QUANTUM_VULNERABLE"

    elif isinstance(key, (ed25519.Ed25519PrivateKey,
                          ed25519.Ed25519PublicKey)):
        result["algorithm"] = "Ed25519"
        result["risk"] = "QUANTUM_VULNERABLE"

    elif isinstance(key, (ed448.Ed448PrivateKey,
                          ed448.Ed448PublicKey)):
        result["algorithm"] = "Ed448"
        result["risk"] = "QUANTUM_VULNERABLE"

    return result


def inspect_key_bytes(data, filename):
    loaders = [
        serialization.load_pem_private_key,
        serialization.load_der_private_key,
    ]

    for loader in loaders:
        try:
            key = loader(data, password=None)
            return [{
                "type": "CRYPTO_KEY",
                "file": str(filename),
                **key_information(key),
                "details": (
                    "Private key detected. "
                    "Key material is not displayed."
                ),
            }]
        except (ValueError, TypeError):
            pass

    public_loaders = [
        serialization.load_pem_public_key,
        serialization.load_der_public_key,
    ]

    for loader in public_loaders:
        try:
            key = loader(data)
            return [{
                "type": "CRYPTO_PUBLIC_KEY",
                "file": str(filename),
                **key_information(key),
            }]
        except (ValueError, TypeError):
            pass

    if b"ENCRYPTED" in data[:500]:
        return [{
            "type": "UNINSPECTED_KEY",
            "file": str(filename),
            "risk": "REVIEW",
            "details": (
                "Encrypted key could not be inspected "
                "without its password."
            ),
        }]

    return []


def inspect_certificate_bytes(data, filename):
    loaders = [
        x509.load_pem_x509_certificate,
        x509.load_der_x509_certificate,
    ]

    for loader in loaders:
        try:
            cert = loader(data)
            public_key = cert.public_key()
            info = key_information(public_key)

            expiry = cert.not_valid_after_utc
            now = datetime.now(timezone.utc)

            status = "EXPIRED" if expiry < now else "VALID"

            return [{
                "type": "CERTIFICATE",
                "file": str(filename),
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "expires": expiry.isoformat(),
                "status": status,
                "serial_number": str(cert.serial_number),
                "public_key": info,
                "risk": (
                    "HIGH_REVIEW" if status == "EXPIRED"
                    else info["risk"]
                ),
                "details": (
                    "Certificate inspected. Trust chain "
                    "and revocation were not verified."
                ),
            }]

        except (ValueError, TypeError, AttributeError):
            pass

    return []


def inspect_crypto_artifact(file_path):
    path = Path(file_path)

    try:
        if path.stat().st_size > MAX_ARTIFACT_SIZE:
            return []

        data = path.read_bytes()

    except OSError:
        return []

    results = []
    extension = path.suffix.lower()

    if extension in CERT_EXTENSIONS:
        results.extend(inspect_certificate_bytes(data, path))

    if extension in KEY_EXTENSIONS:
        results.extend(inspect_key_bytes(data, path))

    if extension in {".p12", ".pfx"}:
        try:
            key, cert, additional = (
                pkcs12.load_key_and_certificates(
                    data, password=None
                )
            )

            if key:
                results.append({
                    "type": "CRYPTO_KEY",
                    "file": str(path),
                    **key_information(key),
                    "details": (
                        "PKCS12 private key detected. "
                        "Key material is not displayed."
                    ),
                })

            certificates = (
                ([cert] if cert else [])
                + list(additional or [])
            )

            for item in certificates:
                info = key_information(item.public_key())

                results.append({
                    "type": "CERTIFICATE",
                    "file": str(path),
                    "subject": item.subject.rfc4514_string(),
                    "issuer": item.issuer.rfc4514_string(),
                    "public_key": info,
                    "risk": info["risk"],
                    "details": (
                        "PKCS12 certificate inspected. "
                        "Trust chain not verified."
                    ),
                })

        except (ValueError, TypeError):
            results.append({
                "type": "UNINSPECTED_KEYSTORE",
                "file": str(path),
                "risk": "REVIEW",
                "details": (
                    "Could not inspect PKCS12 file. "
                    "It may require a password."
                ),
            })

    return results


def extract_crypto_indicators(data):
    patterns = (
        b"RSA", b"ECDSA", b"ECDH", b"AES",
        b"DES", b"3DES", b"RC4", b"SHA1",
        b"SHA256", b"MD5", b"OpenSSL",
        b"BouncyCastle", b"libcrypto",
        b"TLS", b"SSL", b"ML-KEM", b"ML-DSA",
    )

    upper_data = data.upper()
    upper_utf16 = data.upper()

    found = set()

    for pattern in patterns:
        if pattern.upper() in upper_data:
            found.add(pattern.decode("ascii"))
            continue

        # Preserve UTF-16 little-endian indicator detection.
        utf16_pattern = b"".join(
            bytes((character, 0))
            for character in pattern.upper()
        )

        if utf16_pattern in upper_utf16:
            found.add(pattern.decode("ascii"))

    return sorted(found)

def inspect_binary(file_path):
    path = Path(file_path)

    try:
        if path.stat().st_size > MAX_BINARY_SIZE:
            return []

        data = path.read_bytes()

    except OSError:
        return []

    indicators = extract_crypto_indicators(data)

    if not indicators:
        return []

    return [{
        "type": "BINARY_CRYPTO_INDICATORS",
        "file": str(path),
        "indicators": indicators,
        "risk": "REVIEW",
        "details": (
            "Readable cryptographic indicators found. "
            "This is heuristic detection, not proof of active usage."
        ),
    }]


def inspect_archive(file_path):
    path = Path(file_path)
    members = []
    total_size = 0

    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                for item in archive.infolist()[:MAX_ARCHIVE_MEMBERS]:
                    if item.is_dir():
                        continue

                    if item.file_size > MAX_MEMBER_SIZE:
                        continue

                    total_size += item.file_size

                    if total_size > MAX_ARCHIVE_TOTAL:
                        break

                    members.append(item.filename)

        elif tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as archive:
                for item in archive.getmembers()[:MAX_ARCHIVE_MEMBERS]:
                    if not item.isfile():
                        continue

                    if item.size > MAX_MEMBER_SIZE:
                        continue

                    total_size += item.size

                    if total_size > MAX_ARCHIVE_TOTAL:
                        break

                    members.append(item.name)

        else:
            return []

    except (OSError, zipfile.BadZipFile, tarfile.TarError):
        return []

    keywords = (
        ".pem", ".crt", ".cer", ".key",
        ".p12", ".pfx", "crypto", "ssl", "tls",
    )

    crypto_names = [
        name for name in members
        if any(word in name.lower() for word in keywords)
    ]

    return [{
        "type": "ARCHIVE_INVENTORY",
        "file": str(path),
        "total_members": len(members),
        "crypto_related_names": crypto_names,
        "risk": "REVIEW" if crypto_names else "INFO",
        "details": (
            "Archive member names inventoried. "
            "Contents have not yet been scanned."
        ),
    }]
