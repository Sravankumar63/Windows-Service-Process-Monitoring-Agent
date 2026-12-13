import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

INVENTORY_FILE = PROJECT_ROOT / "logs" / "process_inventory.json"
RULES_FILE = PROJECT_ROOT / "config" / "rules.json"
ALERT_FILE = PROJECT_ROOT / "logs" / "unauthorized_process_alerts.json"


def load_json(file_path):
    """Load JSON data from a file."""

    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def detect_unauthorized_processes(processes, rules):
    """Detect processes matching configured unauthorized-process rules."""

    detection_rules = rules.get("unauthorized_process_rules", {})

    blocked_names = {
        name.lower()
        for name in detection_rules.get("blocked_process_names", [])
    }

    suspicious_path_keywords = [
        keyword.lower()
        for keyword in detection_rules.get("suspicious_path_keywords", [])
    ]

    alerts = []

    for process in processes:

        process_name = (process.get("process_name") or "").lower()
        executable_path = (process.get("executable_path") or "").lower()

        detection_reasons = []

        if process_name in blocked_names:
            detection_reasons.append(
                "Process name matches configured blocklist"
            )

        for keyword in suspicious_path_keywords:

            if keyword.lower() in executable_path:

                detection_reasons.append(
                    f"Executable path contains suspicious location indicator: {keyword}"
                )

        if detection_reasons:

            alert = {
                "timestamp": datetime.now().astimezone().isoformat(
                    timespec="seconds"
                ),
                "alert_type": "UNAUTHORIZED_PROCESS",
                "severity": "MEDIUM",
                "process_name": process.get("process_name"),
                "pid": process.get("pid"),
                "executable_path": process.get("executable_path"),
                "username": process.get("username"),
                "detection_reasons": detection_reasons,
                "evidence": "; ".join(detection_reasons)
            }

            alerts.append(alert)

    return alerts


def save_alerts(alerts):
    """Save unauthorized-process detection results."""

    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(ALERT_FILE, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print(f"\nDetection results saved to: {ALERT_FILE}")


def display_alerts(alerts):
    """Display unauthorized-process detection results."""

    print("\n========== UNAUTHORIZED PROCESS DETECTION ==========")

    print("Total alerts:", len(alerts))

    if not alerts:
        print(
            "No processes matched the configured "
            "unauthorized-process detection rules."
        )
        return

    for alert in alerts:

        print("\n----------------------------------------")
        print("Process Name :", alert["process_name"])
        print("PID          :", alert["pid"])
        print("Executable   :", alert["executable_path"])
        print("Username     :", alert["username"])
        print("Severity     :", alert["severity"])
        print("Evidence     :", alert["evidence"])
        print("Timestamp    :", alert["timestamp"])


if __name__ == "__main__":

    processes = load_json(INVENTORY_FILE)
    rules = load_json(RULES_FILE)

    alerts = detect_unauthorized_processes(processes, rules)

    display_alerts(alerts)
    save_alerts(alerts)
