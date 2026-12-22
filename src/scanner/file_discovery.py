from pathlib import Path


SKIP_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
    "reports",
    "build",
    "dist",
    "coverage",
    "site-packages",
}


SKIP_FILENAMES = {
    "pqra_report.json",
    "pqra_security_report.pdf",
}


def discover_files(folder_path):
    root = Path(folder_path).resolve()

    if not root.exists() or not root.is_dir():
        raise NotADirectoryError(f"Invalid folder: {root}")

    discovered_files = []
    skipped_files = 0

    for path in root.rglob("*"):
        if not path.is_file():
            continue

        try:
            relative = path.relative_to(root)
        except ValueError:
            skipped_files += 1
            continue

        if any(
            part.lower() in SKIP_DIRECTORIES
            for part in relative.parts
        ):
            skipped_files += 1
            continue

        if path.name.lower() in SKIP_FILENAMES:
            skipped_files += 1
            continue

        discovered_files.append(path)

    return {
        "folder": str(root),
        "total_files": len(discovered_files),
        "skipped_files": skipped_files,
        "files": discovered_files,
    }