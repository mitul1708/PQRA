
from src.core.crypto_engine import classify_algorithm


def test_rsa():
    result = classify_algorithm("RSA")
    assert result["classification"] == "QUANTUM_VULNERABLE"


def test_ecc():
    result = classify_algorithm("ECC")
    assert result["classification"] == "QUANTUM_VULNERABLE"


def test_ml_kem():
    result = classify_algorithm("ML-KEM")
    assert result["classification"] == "POST_QUANTUM_STANDARD"


def test_aes():
    result = classify_algorithm("AES-256")
    assert result["classification"] == "SYMMETRIC_OR_HASH"


def test_sha256():
    result = classify_algorithm("SHA-256")
    assert result["classification"] == "SYMMETRIC_OR_HASH"


def test_unknown():
    result = classify_algorithm("UNKNOWN")
    assert result["classification"] == "UNKNOWN"
