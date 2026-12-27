import json
import re
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)
LOG_FILE = Path("logs/oag_audit.jsonl")
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

# Strict allowlist for safe configuration values (e.g., upstream hostnames/headers)
SAFE_CONFIG_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
# Patterns indicative of CWE-94 / CWE-20 command injection attempts
SUSPICIOUS_CHARS_PATTERN = re.compile(r"[;&|`$><\n\r]|\$\(|`.*`")


def parse_version(ver: str) -> tuple[int, ...]:
    parts = []
    for chunk in ver.strip().split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            break
    return tuple(parts)


def log_audit_event(event: dict) -> None:
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")


@app.route("/health", methods=["GET"])
def health():
    version = request.args.get("version", "2026.10.2")
    return jsonify({"service": "Okta Access Gateway Simulator", "version": version})


@app.route("/admin/config", methods=["POST"])
def update_config():
    """
    Simulates an authenticated Admin Console configuration update.
    Header X-OAG-Role must be 'admin' (CVE-2026-115547 requires admin privileges).
    """
    role = request.headers.get("X-OAG-Role", "user")
    admin_user = request.headers.get("X-OAG-User", "unknown")
    version = request.headers.get("X-OAG-Version", "2026.9.1")
    source_ip = request.remote_addr or "127.0.0.1"

    if role != "admin":
        log_audit_event({
            "event_type": "unauthorized_config_attempt",
            "user": admin_user,
            "source_ip": source_ip,
            "oag_version": version,
            "status": "denied_403",
        })
        return jsonify({"error": "Forbidden: Admin privileges required"}), 403

    payload = request.get_json(silent=True) or {}
    field = payload.get("field", "")
    value = str(payload.get("value", ""))

    # Patched behavior (2026.10.2+)
    if parse_version(version) >= (2026, 10, 2):
        if not SAFE_CONFIG_PATTERN.match(value):
            log_audit_event({
                "event_type": "config_validation_blocked",
                "user": admin_user,
                "source_ip": source_ip,
                "oag_version": version,
                "field": field,
                "value_sample": value[:80],
                "status": "blocked_400",
            })
            return jsonify({"error": "Invalid configuration value rejected by 2026.10.2 validator"}), 400

        log_audit_event({
            "event_type": "config_updated",
            "user": admin_user,
            "source_ip": source_ip,
            "oag_version": version,
            "field": field,
            "value_sample": value,
            "status": "accepted_200",
        })
        return jsonify({"message": "Configuration updated safely", "field": field, "value": value}), 200

    # Legacy vulnerable behavior (< 2026.10.2) — simulated safely (NO shell execution)
    suspicious = bool(SUSPICIOUS_CHARS_PATTERN.search(value))
    event = {
        "event_type": "simulated_command_execution_risk" if suspicious else "config_updated",
        "user": admin_user,
        "source_ip": source_ip,
        "oag_version": version,
        "field": field,
        "value_sample": value[:80],
        "cwe": ["CWE-20", "CWE-94"] if suspicious else [],
        "cve": "CVE-2026-115547" if suspicious else None,
        "status": "vulnerable_processed_200",
    }
    log_audit_event(event)

    if suspicious:
        return jsonify({
            "warning": "CVE-2026-115547 simulation: crafted input reached config processor",
            "simulated_execution_context": "oag-service-account",
            "remediation": "Upgrade to Okta Access Gateway 2026.10.2 or later",
        }), 200

    return jsonify({"message": "Configuration updated", "field": field, "value": value}), 200


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    if not LOG_FILE.exists():
        return jsonify({"count": 0, "alerts": []})

    events = []
    with LOG_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    events.reverse()
    return jsonify({"count": len(events), "alerts": events[:50]})


@app.route("/api/audit", methods=["GET"])
def api_audit():
    min_patched = "2026.10.2"
    min_tuple = parse_version(min_patched)
    inventory = [
        {"hostname": "oag-prod-01.corp.local", "version": "2026.9.1", "console_publicly_exposed": False},
        {"hostname": "oag-edge-02.corp.local", "version": "2026.10.1", "console_publicly_exposed": True},
        {"hostname": "oag-dr-01.corp.local", "version": "2026.10.2", "console_publicly_exposed": False},
    ]
    results = []
    vulnerable_count = 0
    for item in inventory:
        is_patched = parse_version(item["version"]) >= min_tuple
        if not is_patched:
            vulnerable_count += 1
        results.append({
            "hostname": item["hostname"],
            "version": item["version"],
            "console_publicly_exposed": item["console_publicly_exposed"],
            "status": "PATCHED" if is_patched else "VULNERABLE",
            "action": "None" if is_patched else f"Upgrade to {min_patched}+ and restrict Admin Console",
        })
    return jsonify({
        "cve": "CVE-2026-115547",
        "minimum_patched_version": min_patched,
        "total_appliances": len(inventory),
        "vulnerable_appliances": vulnerable_count,
        "results": results,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)