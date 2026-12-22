import json
import re
from src.utils.app_paths import get_reports_dir

RULES = {
    "RSA": ("Public-key encryption / signatures", "ML-KEM for key establishment; ML-DSA for signatures"),
    "ECC": ("Elliptic-curve cryptography", "Select ML-KEM for key establishment or ML-DSA / SLH-DSA for signatures"),
    "ECDH": ("Key establishment", "ML-KEM (FIPS 203)"),
    "DH": ("Key establishment", "ML-KEM (FIPS 203)"),
    "ECDSA": ("Digital signatures", "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"),
}

def classify(item):
    if not isinstance(item, dict):
        return None
    name = re.sub(r"[^A-Z0-9]+", " ", str(item.get("algorithm", "")).upper()).strip()
    for pattern, result in [
        (r"\bECDSA\b", "ECDSA"),
        (r"\bECDH\b", "ECDH"),
        (r"\bRSA\b", "RSA"),
        (r"\bECC\b", "ECC"),
        (r"\bDH\b", "DH"),
    ]:
        if re.search(pattern, name):
            return result
    return None

def load_statuses():
    status_file = get_reports_dir() / "migration_plan_status.json"
    try:
        return json.loads(status_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}

def save_status(plan_id, status):
    if status not in ("Not Started", "In Progress", "Completed"):
        raise ValueError("Invalid migration status")
    status_file = get_reports_dir() / "migration_plan_status.json"
    statuses = load_statuses()
    statuses[plan_id] = status
    status_file.parent.mkdir(parents=True, exist_ok=True)
    status_file.write_text(json.dumps(statuses, indent=4), encoding="utf-8")

def generate_migration_plan(findings):
    counts = {}
    for item in findings if isinstance(findings, list) else []:
        algorithm = classify(item)
        if algorithm:
            counts[algorithm] = counts.get(algorithm, 0) + 1

    statuses = load_statuses()
    plans = []

    for algorithm, count in sorted(counts.items()):
        usage, replacement = RULES[algorithm]
        plans.append({
            "id": algorithm,
            "algorithm": algorithm,
            "usage": usage,
            "finding_count": count,
            "priority": "HIGH",
            "replacement": replacement,
            "action": "Validate actual usage, test replacement, plan controlled migration.",
            "status": statuses.get(algorithm, "Not Started"),
        })

    completed = sum(1 for p in plans if p["status"] == "Completed")
    progress = round(completed / len(plans) * 100) if plans else 0

    return {
        "plans": plans,
        "total_plans": len(plans),
        "completed": completed,
        "progress_percent": progress,
        "status_file": str(get_reports_dir() / "migration_plan_status.json"),
    }
