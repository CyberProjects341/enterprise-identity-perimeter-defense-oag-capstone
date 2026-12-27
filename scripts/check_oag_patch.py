import json
import sys


def parse_version(ver: str) -> tuple[int, ...]:
    return tuple(int(part) for part in ver.strip().split("."))


def audit_inventory(appliances: list[dict], min_patched: str = "2026.10.2") -> dict:
    min_tuple = parse_version(min_patched)
    results = []
    vulnerable_count = 0

    for item in appliances:
        is_patched = parse_version(item["version"]) >= min_tuple
        if not is_patched:
            vulnerable_count += 1
        results.append({
            "hostname": item["hostname"],
            "version": item["version"],
            "console_publicly_exposed": item.get("console_publicly_exposed", False),
            "status": "PATCHED" if is_patched else "VULNERABLE",
            "action": "None" if is_patched else f"Upgrade immediately to {min_patched}+ and restrict Admin Console access",
        })

    return {
        "cve": "CVE-2026-115547",
        "minimum_patched_version": min_patched,
        "total_appliances": len(appliances),
        "vulnerable_appliances": vulnerable_count,
        "results": results,
    }


if __name__ == "__main__":
    sample_inventory = [
        {"hostname": "oag-prod-01.corp.local", "version": "2026.9.1", "console_publicly_exposed": False},
        {"hostname": "oag-edge-02.corp.local", "version": "2026.10.1", "console_publicly_exposed": True},
        {"hostname": "oag-dr-01.corp.local", "version": "2026.10.2", "console_publicly_exposed": False},
    ]
    report = audit_inventory(sample_inventory)
    print(json.dumps(report, indent=2))
    sys.exit(1 if report["vulnerable_appliances"] > 0 else 0)