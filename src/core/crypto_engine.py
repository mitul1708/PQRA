
"""
PQRA - Post-Quantum Readiness Auditor
Module: Cryptographic Inventory Engine
"""

from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PQC_ALGORITHMS = {
    "ML-KEM": "NIST FIPS 203 - Key Encapsulation",
    "ML-DSA": "NIST FIPS 204 - Digital Signature",
    "SLH-DSA": "NIST FIPS 205 - Digital Signature",
}

QUANTUM_VULNERABLE = {
    "RSA",
    "ECC",
    "ECDSA",
    "ECDH",
    "DH",
}


def classify_algorithm(algorithm: str) -> dict:

    name = algorithm.upper()

    if name in PQC_ALGORITHMS:
        return {
            "algorithm": name,
            "classification": "POST_QUANTUM_STANDARD",
            "risk": "LOW",
            "details": PQC_ALGORITHMS[name],
        }

    if name in QUANTUM_VULNERABLE:
        return {
            "algorithm": name,
            "classification": "QUANTUM_VULNERABLE",
            "risk": "HIGH",
            "details": "Vulnerable to sufficiently capable "
                       "quantum computers.",
        }

    if name in {"AES-256", "SHA-256"}:
        return {
            "algorithm": name,
            "classification": "SYMMETRIC_OR_HASH",
            "risk": "LOWER_QUANTUM_IMPACT",
            "details": "Not broken by Shor's algorithm. "
                       "Security depends on parameters and usage.",
        }

    return {
        "algorithm": name,
        "classification": "UNKNOWN",
        "risk": "UNASSESSED",
        "details": "Further analysis required.",
    }


def generate_crypto_inventory():

    inventory = []

    # Generate RSA key
    rsa_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    inventory.append({
        "algorithm": "RSA",
        "key_size": rsa_key.key_size,
        **classify_algorithm("RSA"),
    })

    # Generate ECC key
    ec_key = ec.generate_private_key(ec.SECP256R1())

    inventory.append({
        "algorithm": "ECC",
        "curve": ec_key.curve.name,
        **classify_algorithm("ECC"),
    })

    # Generate AES-256 key
    aes_key = AESGCM.generate_key(bit_length=256)

    inventory.append({
        "algorithm": "AES-256",
        "key_size": len(aes_key) * 8,
        **classify_algorithm("AES-256"),
    })

    # SHA-256 classification
    inventory.append({
        "algorithm": "SHA-256",
        **classify_algorithm("SHA-256"),
    })

    return inventory


if __name__ == "__main__":

    print("=" * 55)
    print("POST-QUANTUM READINESS AUDITOR")
    print("=" * 55)

    results = generate_crypto_inventory()

    for item in results:

        print("\nAlgorithm:", item["algorithm"])
        print("Classification:", item["classification"])
        print("Risk:", item["risk"])
        print("Details:", item["details"])

        if "key_size" in item:
            print("Key Size:", item["key_size"])

        if "curve" in item:
            print("Curve:", item["curve"])

    print("\nCRYPTOGRAPHIC INVENTORY COMPLETED")
