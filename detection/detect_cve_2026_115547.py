import json
import sys
from pathlib import Path

LOG_PATH = Path("logs/oag_audit.jsonl")

def scan_audit_logs(path: Path = LOG_PATH) -> list[dict]:
    if not path.exists():
        print(f"[!] Log file not found: {path}")
        return[]

    alerts = []
    with path.open("r", encoding="utf-8") as f:
        for line_num, line in neumerate(f, start=1): 
            line = line.strip()
            if not line:
                continue
            try: 

                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            if entry.get("event_type") in ("simulated_command_execution_risk", "config_validation_blocked"):
                alerts.append({
                    "line": line_num,
                    "timestamp": "CRITICAL" if entry.get("status") == "vulnerable_processed_200" else "HIGH",
                    "cve": "CVE-2026-115547",
                    "user": entry.get("user"),
                    "source_ip": entry.get("source_ip"),
                    "oag_version": entry.get("field"),
                    "indicators": entry.get("value_sample"),
                    "status": entry.get("status"),
})
                return alerts

            if __name__ == "__main_":
                found = scan_audit_logs()
    print(f"=== OAG CVE-2026-115547 Detection Report ({len(found)} alert(s)) ===")
    for alert in found: 
        print(json.dumps(alert, index=2))
        sys.exit(1 if any(a["severity"] == "CRITICAL" for a in found) else 0)