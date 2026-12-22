
import os
import re
from pathlib import Path

from src.core.crypto_engine import classify_algorithm

from src.scanner.api_detector import detect_python_crypto_apis
from src.scanner.java_api_detector import detect_java_crypto_apis
from src.scanner.c_cpp_api_detector import detect_cpp_crypto_apis
from src.scanner.javascript_api_detector import detect_javascript_crypto_apis
from src.scanner.csharp_api_detector import detect_csharp_crypto_apis
from src.scanner.go_api_detector import detect_go_crypto_apis
from src.scanner.rust_api_detector import detect_rust_crypto_apis
from src.scanner.multi_language_api_detector import (
    detect_multi_language_crypto_apis,
    SUPPORTED_MULTI_LANGUAGE_EXTENSIONS,
)

from src.scanner.dependency_config_detector import analyze_dependency_and_config
from src.scanner.crypto_weakness_detector import detect_crypto_weaknesses
from src.scanner.artifact_inspector import (
    inspect_crypto_artifact,
    inspect_archive,
    inspect_binary,
)

TEXT_EXTENSIONS = {
    ".py", ".java", ".c", ".h", ".cpp", ".hpp", ".cc",
    ".js", ".jsx", ".ts", ".tsx", ".cs", ".go", ".rs",
    ".php", ".rb", ".swift", ".kt", ".scala", ".dart",
    ".m", ".mm", ".pl", ".lua", ".ps1", ".txt", ".md",
    ".json", ".yaml", ".yml", ".xml", ".toml", ".ini",
    ".conf", ".cfg", ".properties", ".config", ".env",
    ".html", ".css", ".sql", ".sh", ".bat", ".tf",
    ".gradle", ".lock", ".mod", ".sum", ".csproj",
    ".sln", ".pom",
}

ARTIFACT_EXTENSIONS = {
    ".pem", ".crt", ".cer", ".cert", ".der",
    ".key", ".pub", ".p12", ".pfx",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".war", ".apk", ".whl",
    ".tar", ".tgz", ".gz",
}

BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin",
    ".class", ".o", ".a", ".wasm",
}

SKIP_DIRECTORIES = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".idea", ".vscode", "reports",
    "build", "dist", "coverage", "site-packages",
}

MAX_FILE_SIZE = 20 * 1024 * 1024

CRYPTO_PATTERNS = {
    "RSA": r"\bRSA\b",
    "ECC": r"\bECC\b",
    "ECDSA": r"\bECDSA\b",
    "ECDH": r"\bECDH\b",
    "DH": r"\bDiffie[-_ ]Hellman\b",
    "AES-128": r"\bAES[-_ ]?128\b",
    "AES-192": r"\bAES[-_ ]?192\b",
    "AES-256": r"\bAES[-_ ]?256\b",
    "SHA-1": r"\bSHA[-_ ]?1\b",
    "SHA-256": r"\bSHA[-_ ]?256\b",
    "SHA-384": r"\bSHA[-_ ]?384\b",
    "SHA-512": r"\bSHA[-_ ]?512\b",
    "ML-KEM": r"\bML[-_ ]?KEM\b",
    "ML-DSA": r"\bML[-_ ]?DSA\b",
    "SLH-DSA": r"\bSLH[-_ ]?DSA\b",
    "Kyber": r"\bKyber\b",
    "Dilithium": r"\bDilithium\b",
    "Falcon": r"\bFalcon\b",
}



COMPILED_PATTERNS = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in CRYPTO_PATTERNS.items()
}

# One combined expression searches for all algorithms in a single pass.
_ALGORITHM_NAMES = list(CRYPTO_PATTERNS)
_GROUP_TO_ALGORITHM = {
    f"A{i}": name
    for i, name in enumerate(_ALGORITHM_NAMES)
}

_COMBINED_PATTERN = re.compile(
    "|".join(
        f"(?P<A{i}>{pattern})"
        for i, pattern in enumerate(CRYPTO_PATTERNS.values())
    ),
    re.IGNORECASE,
)

from functools import lru_cache


@lru_cache(maxsize=32)
def _cached_classification(algorithm):
    return classify_algorithm(algorithm)



def _empty_results(folder):
    return {
        "folder": str(folder),
        "scanned_files": 0,
        "skipped_files": 0,
        "scan_errors": [],
        "findings": [],
        "api_findings": [],
        "dependency_findings": [],
        "config_findings": [],
        "weakness_findings": [],
        "artifact_findings": [],
        "archive_findings": [],
        "binary_findings": [],
        "total_algorithms": 0,
        "total_api_findings": 0,
        "total_dependency_findings": 0,
        "total_config_findings": 0,
        "total_weakness_findings": 0,
        "total_artifact_findings": 0,
        "total_archive_findings": 0,
        "total_binary_findings": 0,
        "cancelled": False,
    }


def _extend_result(results, key, values):
    if values:
        results[key].extend(values)


def _read_text_file(path):
    try:
        return path.read_text(
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, UnicodeError, ValueError):
        return None




def scan_file(file_path, content=None):
    findings = []
    path = Path(file_path)

    if content is None:
        content = _read_text_file(path)

    if content is None:
        return findings

    found = {
        algorithm: []
        for algorithm in _ALGORITHM_NAMES
    }

    # Each line is examined once using the combined expression.
    for line_number, line in enumerate(content.split("\\n"), start=1):
        for match in _COMBINED_PATTERN.finditer(line):
            group = match.lastgroup
            if group is None:
                continue

            algorithm = _GROUP_TO_ALGORITHM[group]
            lines = found[algorithm]

            # Preserve the original one-occurrence-per-line behavior.
            if not lines or lines[-1] != line_number:
                lines.append(line_number)

    for algorithm in _ALGORITHM_NAMES:
        seen_lines = found[algorithm]

        if not seen_lines:
            continue

        classification = _cached_classification(algorithm)

        findings.append({
            "file": str(path),
            "algorithm": algorithm,
            "line": seen_lines[0],
            "lines": seen_lines,
            "occurrences": len(seen_lines),
            "classification": classification.get(
                "classification", "UNKNOWN"
            ),
            "risk": classification.get("risk", "UNKNOWN"),
            "details": classification.get("details", ""),
            "evidence_type": "text_pattern",
            "confidence": "LOW",
            "review_required": True,
        })

    return findings



def _update_totals(results):
    results["total_algorithms"] = len(results["findings"])

    for key in (
        "api_findings",
        "dependency_findings",
        "config_findings",
        "weakness_findings",
        "artifact_findings",
        "archive_findings",
        "binary_findings",
    ):
        results[f"total_{key}"] = len(results[key])


def _is_cancelled(cancel_event):
    return (
        cancel_event is not None
        and cancel_event.is_set()
    )


def _report_progress(progress_callback, results, current_file):
    if progress_callback is None:
        return

    total_findings = sum(
        results[f"total_{key}"]
        for key in (
            "algorithms",
            "api_findings",
            "dependency_findings",
            "config_findings",
            "weakness_findings",
            "artifact_findings",
            "archive_findings",
            "binary_findings",
        )
    )

    try:
        progress_callback({
            "file": str(current_file),
            "scanned_files": results["scanned_files"],
            "skipped_files": results["skipped_files"],
            "total_findings": total_findings,
        })
    except Exception:
        pass


def _scan_text_file(path, extension, results, content):
    _extend_result(
        results,
        "findings",
        scan_file(path, content),
    )

    api_findings = []

    if extension == ".py":
        api_findings = detect_python_crypto_apis(path, content)
    elif extension == ".java":
        api_findings = detect_java_crypto_apis(path, content)
    elif extension in {".c", ".h", ".cpp", ".hpp", ".cc"}:
        api_findings = detect_cpp_crypto_apis(path, content)
    elif extension in {".js", ".jsx", ".ts", ".tsx"}:
        api_findings = detect_javascript_crypto_apis(path, content)
    elif extension == ".cs":
        api_findings = detect_csharp_crypto_apis(path, content)
    elif extension == ".go":
        api_findings = detect_go_crypto_apis(path, content)
    elif extension == ".rs":
        api_findings = detect_rust_crypto_apis(path, content)
    elif extension in SUPPORTED_MULTI_LANGUAGE_EXTENSIONS:
        api_findings = (
            detect_multi_language_crypto_apis(path, content) or []
        )

    _extend_result(results, "api_findings", api_findings)

    dependency_results = (
        analyze_dependency_and_config(path, content) or {}
    )

    _extend_result(
        results,
        "dependency_findings",
        dependency_results.get("dependency_findings", []),
    )
    _extend_result(
        results,
        "config_findings",
        dependency_results.get("config_findings", []),
    )
    _extend_result(
        results,
        "weakness_findings",
        detect_crypto_weaknesses(path, content) or [],
    )




def _scan_one_file_worker(task):
    """Scan one file in an isolated worker process."""
    file_name, extension = task
    file_path = Path(file_name)
    results = _empty_results(file_path)

    try:
        size = file_path.stat().st_size

        if size > MAX_FILE_SIZE:
            results["skipped_files"] = 1
            return results

        if extension in TEXT_EXTENSIONS:
            content = _read_text_file(file_path)

            if content is None:
                results["skipped_files"] = 1
                return results

            results["scanned_files"] = 1
            _scan_text_file(file_path, extension, results, content)

        elif extension in ARTIFACT_EXTENSIONS:
            results["scanned_files"] = 1
            _extend_result(
                results, "artifact_findings",
                inspect_crypto_artifact(file_path) or []
            )

        elif extension in ARCHIVE_EXTENSIONS:
            results["scanned_files"] = 1
            _extend_result(
                results, "archive_findings",
                inspect_archive(file_path) or []
            )

        elif extension in BINARY_EXTENSIONS:
            results["scanned_files"] = 1
            _extend_result(
                results, "binary_findings",
                inspect_binary(file_path) or []
            )

    except (
        OSError, UnicodeError, ValueError, TypeError
    ) as error:
        results["skipped_files"] = 1
        results["scan_errors"].append({
            "file": str(file_path),
            "error": str(error),
        })

    return results




def scan_folder(
    folder_path,
    progress_callback=None,
    cancel_event=None,
    exclude_directories=None,
):
    from concurrent.futures import ProcessPoolExecutor

    root = Path(folder_path).resolve()

    if not root.exists() or not root.is_dir():
        raise ValueError(f"Invalid scan directory: {root}")

    results = _empty_results(root)

    excluded = {name.lower() for name in SKIP_DIRECTORIES}

    if exclude_directories:
        excluded.update(str(name).lower() for name in exclude_directories)

    supported = (
        TEXT_EXTENSIONS
        | ARTIFACT_EXTENSIONS
        | ARCHIVE_EXTENSIONS
        | BINARY_EXTENSIONS
    )

    worker_count = min(8, os.cpu_count() or 1)
    batch_size = worker_count * 32
    batch = []
    processed = 0

    def merge_worker_result(item, current_file):
        nonlocal processed

        results["scanned_files"] += item["scanned_files"]
        results["skipped_files"] += item["skipped_files"]
        results["scan_errors"].extend(item["scan_errors"])

        for key in (
            "findings",
            "api_findings",
            "dependency_findings",
            "config_findings",
            "weakness_findings",
            "artifact_findings",
            "archive_findings",
            "binary_findings",
        ):
            results[key].extend(item[key])

        processed += item["scanned_files"] + item["skipped_files"]

        if processed and processed % 100 < batch_size:
            _update_totals(results)
            _report_progress(progress_callback, results, current_file)

    def walk_errors(error):
        results["skipped_files"] += 1
        results["scan_errors"].append({
            "file": getattr(error, "filename", str(root)),
            "error": str(error),
        })

    with ProcessPoolExecutor(max_workers=worker_count) as executor:

        def submit_batch():
            if not batch:
                return

            tasks = list(batch)
            batch.clear()

            for item in executor.map(
                _scan_one_file_worker, tasks, chunksize=8
            ):
                if _is_cancelled(cancel_event):
                    break
                merge_worker_result(item, item["folder"])

        for current_root, directories, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
            onerror=walk_errors,
        ):
            if _is_cancelled(cancel_event):
                break

            directories[:] = [
                directory for directory in directories
                if directory.lower() not in excluded
            ]

            for filename in filenames:
                if _is_cancelled(cancel_event):
                    break

                file_path = Path(current_root) / filename
                extension = file_path.suffix.lower()

                if extension not in supported:
                    continue

                batch.append((str(file_path), extension))

                if len(batch) >= batch_size:
                    submit_batch()

            if _is_cancelled(cancel_event):
                break

        if batch and not _is_cancelled(cancel_event):
            submit_batch()

    _update_totals(results)
    results["cancelled"] = _is_cancelled(cancel_event)

    if progress_callback is not None:
        _report_progress(progress_callback, results, root)

    return results

