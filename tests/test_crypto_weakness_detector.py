
from src.scanner.crypto_weakness_detector import (
    detect_crypto_weaknesses
)


def write_test_file(tmp_path, filename, content):
    path = tmp_path / filename
    path.write_text(content, encoding="utf-8")
    return path


def test_python_md5_detection(tmp_path):
    path = write_test_file(
        tmp_path,
        "test.py",
        "import hashlib\nhashlib.md5(b'test')\n"
    )

    results = detect_crypto_weaknesses(path)

    assert any(x["issue"] == "WEAK_HASH" for x in results)


def test_python_weak_rsa_detection(tmp_path):
    path = write_test_file(
        tmp_path,
        "test.py",
        "key = generate_private_key(\n"
        "    public_exponent=65537,\n"
        "    key_size=1024\n"
        ")\n"
    )

    results = detect_crypto_weaknesses(path)

    assert any(
        x["issue"] == "WEAK_RSA_KEY_SIZE"
        for x in results
    )


def test_java_des_detection(tmp_path):
    path = write_test_file(
        tmp_path,
        "Test.java",
        'Cipher.getInstance("DES/ECB/PKCS5Padding");\n'
    )

    results = detect_crypto_weaknesses(path)

    assert any(x["issue"] == "WEAK_CIPHER" for x in results)


def test_javascript_md5_detection(tmp_path):
    path = write_test_file(
        tmp_path,
        "test.js",
        "crypto.createHash('md5');\n"
    )

    results = detect_crypto_weaknesses(path)

    assert any(x["issue"] == "WEAK_HASH" for x in results)


def test_comments_are_ignored(tmp_path):
    path = write_test_file(
        tmp_path,
        "test.py",
        "# hashlib.md5(b'test')\n"
        "print('safe code')\n"
    )

    results = detect_crypto_weaknesses(path)

    assert len(results) == 0


def test_safe_sha256_not_flagged(tmp_path):
    path = write_test_file(
        tmp_path,
        "test.py",
        "hashlib.sha256(b'test')\n"
    )

    results = detect_crypto_weaknesses(path)

    assert len(results) == 0
