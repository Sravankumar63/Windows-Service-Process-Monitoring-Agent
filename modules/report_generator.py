
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOGS_DIR = PROJECT_ROOT / "logs"

REPORT_FILE = LOGS_DIR / "final_security_report.json"


INPUT_FILES = {
    "process_inventory": "process_inventory.json",
    "parent_child_alerts": "parent_child_alerts.json",
    "unauthorized_process_alerts": "unauthorized_process_alerts.json",
    "executable_security_checks": "executable_security_checks.json",
    "service_inventory": "service_inventory.json",
    "suspicious_service_analysis": "suspicious_service_analysis.json",
    "service_security_analysis": "service_security_analysis.json",
    "startup_inventory": "startup_inventory.json",
    "startup_analysis": "startup_analysis.json",
    "consolidated_alerts": "consolidated_alerts.json",
    "baseline_comparison": "baseline_comparison.json",
}


def load_json(file_path):
    if not file_path.exists():
        return None

    try:

        with open(file_path, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError) as error:

        print(f"Unable to read {file_path.name}: {error}")

        return None


def get_input_data():
    data = {}

    for key, filename in INPUT_FILES.items():

        data[key] = load_json(LOGS_DIR / filename)

    return data


def list_count(data):
    return len(data) if isinstance(data, list) else 0


def nested_list_count(data, key):
    if isinstance(data, dict):
        return list_count(data.get(key))

    return list_count(data)


def count_findings(data):
    if not isinstance(data, list):
        return 0

    return sum(
        len(record.get("findings", []))
        for record in data
        if isinstance(record, dict)
        and isinstance(record.get("findings"), list)
    )


def build_report(data):
    consolidated_alerts = data.get("consolidated_alerts")

    if not isinstance(consolidated_alerts, list):
        consolidated_alerts = []

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }

    for alert in consolidated_alerts:

        severity = str(
            alert.get("severity", "UNKNOWN")
        ).upper()

        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts["UNKNOWN"] += 1

    service_inventory = data.get("service_inventory")
    startup_inventory = data.get("startup_inventory")

    report = {
        "report_generated_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "inventory_summary": {
            "processes": list_count(
                data.get("process_inventory")
            ),
            "services": nested_list_count(
                service_inventory,
                "services",
            ),
            "registry_startup_entries": nested_list_count(
                startup_inventory,
                "registry_entries",
            ),
            "startup_folder_entries": nested_list_count(
                startup_inventory,
                "startup_folder_entries",
            ),
        },
        "detection_summary": {
            "parent_child_alerts": list_count(
                data.get("parent_child_alerts")
            ),
            "unauthorized_process_alerts": list_count(
                data.get("unauthorized_process_alerts")
            ),
            "executable_security_findings": count_findings(
                data.get("executable_security_checks")
            ),
            "suspicious_service_findings": count_findings(
                data.get("suspicious_service_analysis")
            ),
            "service_security_findings": count_findings(
                data.get("service_security_analysis")
            ),
            "startup_findings": count_findings(
                data.get("startup_analysis")
            ),
        },
        "alert_summary": {
            "total_consolidated_alerts": len(
                consolidated_alerts
            ),
            "severity_counts": severity_counts,
        },
        "baseline_comparison": (
            data.get("baseline_comparison")
            if data.get("baseline_comparison") is not None
            else "No baseline comparison available"
        ),
    }

    return report


def save_report(report):
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nFinal security report saved to:", REPORT_FILE)


def display_report(report):
    print("\n========== CONSOLIDATED SECURITY REPORT ==========")

    print("\nInventory Summary")

    for key, value in report["inventory_summary"].items():
        print(f"{key}: {value}")

    print("\nDetection Summary")

    for key, value in report["detection_summary"].items():
        print(f"{key}: {value}")

    print("\nAlert Summary")

    print(
        "Total consolidated alerts:",
        report["alert_summary"]["total_consolidated_alerts"],
    )

    for severity, count in report["alert_summary"]["severity_counts"].items():
        print(f"{severity}: {count}")


def main():
    data = get_input_data()

    report = build_report(data)

    display_report(report)

    save_report(report)


if __name__ == "__main__":
    main()
