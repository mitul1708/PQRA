
import zipfile
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.scanner.artifact_inspector import (
    inspect_crypto_artifact,
    inspect_archive,
    inspect_binary,
)


def create_test_certificate():
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "PQRA Test Certificate"
        )
    ])

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )

    return certificate


def test_pem_certificate_inspection(tmp_path):
    certificate = create_test_certificate()
    path = tmp_path / "test.crt"

    path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )

    results = inspect_crypto_artifact(path)

    assert any(x["type"] == "CERTIFICATE" for x in results)
    assert any(
        x.get("public_key", {}).get("algorithm") == "RSA"
        for x in results
    )


def test_rsa_private_key_inspection(tmp_path):
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=1024
    )

    path = tmp_path / "test.key"

    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

    results = inspect_crypto_artifact(path)

    assert any(x["type"] == "CRYPTO_KEY" for x in results)
    assert any(
        x.get("key_size") == 1024
        and x.get("risk") == "HIGH_REVIEW"
        for x in results
    )


def test_encrypted_key_is_not_exposed(tmp_path):
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    path = tmp_path / "encrypted.key"

    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                b"test-password"
            )
        )
    )

    results = inspect_crypto_artifact(path)

    assert any(
        x["type"] == "UNINSPECTED_KEY"
        for x in results
    )


def test_zip_archive_inspection(tmp_path):
    path = tmp_path / "test.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("src/main.py", "print('hello')")
        archive.writestr("certs/server.pem", "test certificate")
        archive.writestr("config/settings.json", "{}")

    results = inspect_archive(path)

    assert len(results) == 1
    assert results[0]["type"] == "ARCHIVE_INVENTORY"
    assert results[0]["total_members"] == 3
    assert "certs/server.pem" in results[0]["crypto_related_names"]


def test_binary_crypto_indicator_detection(tmp_path):
    path = tmp_path / "sample.exe"

    path.write_bytes(
        b"\x00\x01BINARY_DATA\x00RSA\x00AES\x00OpenSSL\x00"
    )

    results = inspect_binary(path)

    assert len(results) == 1
    assert results[0]["type"] == "BINARY_CRYPTO_INDICATORS"
    assert "RSA" in results[0]["indicators"]
    assert "AES" in results[0]["indicators"]
