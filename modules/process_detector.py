
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

INVENTORY_FILE = PROJECT_ROOT / "logs" / "process_inventory.json"
RULES_FILE = PROJECT_ROOT / "config" / "rules.json"
ALERT_FILE = PROJECT_ROOT / "logs" / "parent_child_alerts.json"


def load_json(file_path):
    """Load and return data from a JSON file."""

    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def detect_suspicious_relationships(processes, rules):
    """
    Match process parent-child relationships against detection rules.
    """

    process_map = {
        process["pid"]: process
        for process in processes
        if process.get("pid") is not None
    }

    alerts = []

    detection_rules = rules.get("suspicious_parent_child", [])

    for child in processes:

        child_pid = child.get("pid")
        parent_pid = child.get("ppid")

        if child_pid is None or parent_pid is None:
            continue

        parent = process_map.get(parent_pid)

        if parent is None:
            continue

        parent_name = (parent.get("process_name") or "").lower()
        child_name = (child.get("process_name") or "").lower()

        for rule in detection_rules:

            expected_parent = rule["parent"].lower()
            expected_child = rule["child"].lower()

            if (
                parent_name == expected_parent
                and child_name == expected_child
            ):

                alert = {
                    "timestamp": datetime.now().astimezone().isoformat(
                        timespec="seconds"
                    ),
                    "alert_type": "SUSPICIOUS_PARENT_CHILD",
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "parent_process": parent_name,
                    "parent_pid": parent_pid,
                    "child_process": child_name,
                    "child_pid": child_pid,
                    "evidence": (
                        f"{parent_name} (PID: {parent_pid}) "
                        f"launched {child_name} (PID: {child_pid})"
                    )
                }

                alerts.append(alert)

    return alerts


def save_alerts(alerts):
    """Save detection results to a JSON file."""

    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(ALERT_FILE, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print(f"\nDetection results saved to: {ALERT_FILE}")


def display_alerts(alerts):
    """Display detected suspicious relationships."""

    print("\n========== PARENT-CHILD DETECTION ==========")

    print("Total alerts:", len(alerts))

    if not alerts:
        print("No configured suspicious parent-child relationships found.")
        return

    for alert in alerts:

        print("\n----------------------------------------")
        print("Severity       :", alert["severity"])
        print("Description    :", alert["description"])
        print("Parent Process :", alert["parent_process"])
        print("Parent PID     :", alert["parent_pid"])
        print("Child Process  :", alert["child_process"])
        print("Child PID      :", alert["child_pid"])
        print("Evidence       :", alert["evidence"])
        print("Timestamp      :", alert["timestamp"])


if __name__ == "__main__":

    processes = load_json(INVENTORY_FILE)
    rules = load_json(RULES_FILE)

    alerts = detect_suspicious_relationships(processes, rules)

    display_alerts(alerts)
    save_alerts(alerts)
