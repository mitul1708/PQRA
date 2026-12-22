
import json
import re
import tomllib
from pathlib import Path
import xml.etree.ElementTree as ET

CRYPTO_DEPENDENCIES = {
    "cryptography", "pycryptodome", "pycrypto", "pyopenssl",
    "bcrypt", "pynacl", "paramiko", "jsonwebtoken", "jose",
    "node-forge", "crypto-js", "bouncycastle", "bcprov",
    "openssl", "libressl", "nacl", "libsodium",
    "jose4j", "jjwt", "nimbus-jose-jwt", "spring-security-rsa",
    "conscrypt", "tink", "google-tink", "boringssl",
    "ring", "rustls", "openssl-sys", "native-tls",
    "webpki", "ed25519-dalek", "rsa", "aes", "sha2",
    "sha3", "hmac", "digest", "secp256k1",
    "phpseclib", "firebase/php-jwt", "lcobucci/jwt",
    "defuse/php-encryption", "ruby-jwt", "rbnacl",
    "bcrypt-ruby", "sodium", "cryptokit",
    "system.security.cryptography",
}

DEPRECATED_LIBRARIES = {
    "pycrypto": "Deprecated library. Review migration to PyCryptodome."
}

WEAK_PATTERNS = {
    "SSLv3": r"\bSSLv3\b",
    "TLS 1.0": r"\bTLSv?1(?:\.0)?\b",
    "TLS 1.1": r"\bTLSv?1\.1\b",
    "DES": r"\bDES\b",
    "3DES": r"\b3DES\b|\bDESede\b",
    "RC4": r"\bRC4\b",
    "MD5": r"\bMD5\b",
    "SHA-1": r"\bSHA-?1\b",
    "AES ECB": r"\bAES\b.{0,30}\bECB\b|\bECB\b.{0,30}\bAES\b",
}

INSECURE_PATTERNS = {
    "CERTIFICATE_VERIFICATION_DISABLED":
        r"\bverify\s*=\s*False\b|\bCERT_NONE\b",
    "HOSTNAME_VERIFICATION_DISABLED":
        r"\bcheck_hostname\s*=\s*False\b",
}

DEPENDENCY_FILENAMES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "composer.lock", "pipfile.lock", "pom.xml",
    "cargo.toml", "cargo.lock", "pyproject.toml",
    "poetry.lock", "go.mod", "gemfile.lock", "yarn.lock",
    "build.gradle", "build.gradle.kts",
}

def normalize_name(name):
    return str(name).lower().replace("_", "-").strip()

def add_dependency(findings, path, name, version=None):
    if not name:
        return

    normalized = normalize_name(name)

    if normalized not in CRYPTO_DEPENDENCIES:
        return

    findings.append({
        "file": str(path),
        "type": "CRYPTO_DEPENDENCY",
        "dependency": str(name),
        "version": str(version) if version is not None else None,
        "risk": "REVIEW",
    })

    if normalized in DEPRECATED_LIBRARIES:
        findings.append({
            "file": str(path),
            "type": "DEPRECATED_CRYPTO_LIBRARY",
            "dependency": str(name),
            "version": str(version) if version is not None else None,
            "risk": "HIGH_REVIEW",
            "details": DEPRECATED_LIBRARIES[normalized],
        })

def parse_requirements(path, content, findings):
    for line in content.splitlines():
        line = line.strip()

        if not line or line.startswith(("#", "-")):
            continue

        match = re.match(
            r"^([A-Za-z0-9_.-]+)\s*(?:\[[^]]+\])?\s*"
            r"(?:===|==|~=|!=|<=|>=|<|>)?\s*"
            r"([A-Za-z0-9.*+!_-]+)?",
            line
        )

        if match:
            add_dependency(findings, path, match.group(1), match.group(2))

def parse_json_dependencies(path, data, findings):
    if not isinstance(data, dict):
        return

    for section in (
        "dependencies", "devDependencies",
        "optionalDependencies", "peerDependencies"
    ):
        packages = data.get(section, {})
        if isinstance(packages, dict):
            for name, version in packages.items():
                add_dependency(findings, path, name, version)

    packages = data.get("packages", {})
    if isinstance(packages, dict):
        for package_path, details in packages.items():
            if not isinstance(details, dict):
                continue

            name = details.get("name")
            if not name and "node_modules/" in package_path:
                name = package_path.rsplit("node_modules/", 1)[-1]

            add_dependency(findings, path, name, details.get("version"))

    dependencies = data.get("dependencies", {})
    if isinstance(dependencies, dict):
        for name, details in dependencies.items():
            if isinstance(details, dict):
                add_dependency(findings, path, name, details.get("version"))

    for section in ("packages", "packages-dev"):
        packages = data.get(section, [])
        if isinstance(packages, list):
            for package in packages:
                if isinstance(package, dict):
                    add_dependency(
                        findings, path,
                        package.get("name"), package.get("version")
                    )

    for section in ("default", "develop"):
        packages = data.get(section, {})
        if isinstance(packages, dict):
            for name, details in packages.items():
                version = details.get("version") if isinstance(details, dict) else details
                add_dependency(findings, path, name, version)

def parse_xml_dependencies(path, content, findings):
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return

    for element in root.iter():
        tag_name = element.tag.split("}")[-1].lower()

        if tag_name == "dependency":
            name = version = None

            for child in element:
                tag = child.tag.split("}")[-1].lower()
                if tag in {"artifactid", "include"}:
                    name = child.text
                elif tag == "version":
                    version = child.text

            if name:
                add_dependency(findings, path, name, version)

        elif tag_name == "packagereference":
            add_dependency(
                findings, path,
                element.attrib.get("Include") or element.attrib.get("Update"),
                element.attrib.get("Version")
            )

def parse_toml_dependencies(path, content, findings):
    try:
        data = tomllib.loads(content)
    except (ValueError, TypeError):
        return

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        packages = data.get(section, {})
        if isinstance(packages, dict):
            for name, details in packages.items():
                version = details.get("version") if isinstance(details, dict) else details
                add_dependency(findings, path, name, version)

    for package in data.get("package", []):
        if isinstance(package, dict):
            add_dependency(
                findings, path, package.get("name"), package.get("version")
            )

    project = data.get("project", {})
    if isinstance(project, dict):
        for dependency in project.get("dependencies", []):
            if isinstance(dependency, str):
                match = re.match(r"^([A-Za-z0-9_.-]+)", dependency)
                if match:
                    add_dependency(findings, path, match.group(1), dependency)

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for packages in optional.values():
                if isinstance(packages, list):
                    for dependency in packages:
                        if isinstance(dependency, str):
                            match = re.match(r"^([A-Za-z0-9_.-]+)", dependency)
                            if match:
                                add_dependency(findings, path, match.group(1), dependency)

def parse_go_mod(path, content, findings):
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("//") or line in {"require (", ")"}:
            continue

        match = re.match(r"^([A-Za-z0-9._~/-]+)\s+(v[0-9][^\s]*)", line)
        if match:
            name = match.group(1).rsplit("/", 1)[-1]
            add_dependency(findings, path, name, match.group(2))

def parse_gemfile_lock(path, content, findings):
    for line in content.splitlines():
        match = re.match(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)", line)
        if match:
            add_dependency(findings, path, match.group(1), match.group(2))

def parse_yarn_lock(path, content, findings):
    current_package = None

    for line in content.splitlines():
        header = re.match(r'^"?([^#\s][^:]*)"?\s*:$', line.strip())

        if header:
            names = re.findall(
                r"(?:^|,\s*)@?([^@,\s]+(?:/[^@,\s]+)?)@",
                header.group(1)
            )
            current_package = names[0] if names else None

        version_match = re.match(r'^\s+version\s+"?([^"\s]+)', line)
        if version_match and current_package:
            add_dependency(findings, path, current_package, version_match.group(1))

def parse_gradle(path, content, findings):
    pattern = (
        r"(?:implementation|api|compileOnly|runtimeOnly|"
        r"testImplementation)\s*"
        r"[\('\"]*([A-Za-z0-9_.-]+):"
        r"([A-Za-z0-9_.-]+):([^'\")\s]+)"
    )

    for match in re.finditer(pattern, content):
        add_dependency(findings, path, match.group(2), match.group(3))

def detect_dependencies(path, content):
    findings = []
    filename = path.name.lower()
    suffix = path.suffix.lower()

    if filename.startswith("requirements") and suffix == ".txt":
        parse_requirements(path, content, findings)
    elif filename in {
        "package.json", "package-lock.json",
        "npm-shrinkwrap.json", "composer.lock", "pipfile.lock"
    }:
        try:
            parse_json_dependencies(path, json.loads(content), findings)
        except (ValueError, TypeError):
            pass
    elif filename == "pom.xml" or suffix == ".csproj":
        parse_xml_dependencies(path, content, findings)
    elif filename in {
        "cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock"
    }:
        parse_toml_dependencies(path, content, findings)
    elif filename == "go.mod":
        parse_go_mod(path, content, findings)
    elif filename == "gemfile.lock":
        parse_gemfile_lock(path, content, findings)
    elif filename == "yarn.lock":
        parse_yarn_lock(path, content, findings)
    elif filename in {"build.gradle", "build.gradle.kts"}:
        parse_gradle(path, content, findings)

    return findings

def detect_security_configurations(path, content):
    findings = []

    for line_number, line in enumerate(content.splitlines(), start=1):
        for issue, pattern in WEAK_PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file": str(path),
                    "type": "WEAK_CRYPTO_CONFIGURATION",
                    "issue": issue,
                    "line": line_number,
                    "risk": "REVIEW",
                    "matched_text": line.strip()[:150],
                })

        for issue, pattern in INSECURE_PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file": str(path),
                    "type": "INSECURE_SECURITY_CONFIGURATION",
                    "issue": issue,
                    "line": line_number,
                    "risk": "HIGH_REVIEW",
                    "matched_text": line.strip()[:150],
                })

    return findings

def analyze_dependency_and_config(file_path, content=None):
    path = Path(file_path)
    filename = path.name.lower()
    is_dependency_file = (
        filename in DEPENDENCY_FILENAMES
        or (filename.startswith("requirements") and path.suffix.lower() == ".txt")
        or path.suffix.lower() in {".yaml", ".yml", ".ini", ".conf", ".cfg", ".properties", ".config", ".env"}
    )

    if not is_dependency_file:
        return {"dependency_findings": [], "config_findings": []}

    try:
        content = content if content is not None else path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {"dependency_findings": [], "config_findings": []}

    return {
        "dependency_findings": detect_dependencies(path, content),
        "config_findings": detect_security_configurations(path, content),
    }
