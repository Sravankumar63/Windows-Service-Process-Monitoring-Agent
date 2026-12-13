
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOGS_DIR = PROJECT_ROOT / "logs"

ALERT_OUTPUT_FILE = LOGS_DIR / "consolidated_alerts.json"


ALERT_SOURCES = [
    {
        "file": "parent_child_alerts.json",
        "source": "Parent-Child Detection",
        "type": "direct",
    },
    {
        "file": "unauthorized_process_alerts.json",
        "source": "Unauthorized Process Detection",
        "type": "direct",
    },
    {
        "file": "executable_security_checks.json",
        "source": "Executable Security Checks",
        "type": "findings",
    },
    {
        "file": "suspicious_service_analysis.json",
        "source": "Suspicious Service Analysis",
        "type": "findings",
    },
    {
        "file": "service_security_analysis.json",
        "source": "Service Security Analysis",
        "type": "findings",
    },
    {
        "file": "startup_analysis.json",
        "source": "Startup Analysis",
        "type": "findings",
    },
]


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_alert_source(file_path):
    if not file_path.exists():
        return []

    try:
        data = load_json(file_path)

        if isinstance(data, list):
            return data

        if isinstance(data, dict):
            return [data]

        return []

    except (json.JSONDecodeError, OSError) as error:

        print(f"Unable to read {file_path.name}: {error}")

        return []


def normalize_alert(record, source_name, finding=None):

    if finding is None:

        finding = (
            record.get("evidence")
            or record.get("description")
            or record.get("alert_description")
            or "Detection alert"
        )

    alert = {
        "timestamp": (
            record.get("timestamp")
            or datetime.now().astimezone().isoformat(
                timespec="seconds"
            )
        ),
        "source": source_name,
        "alert_type": (
            record.get("alert_type")
            or source_name.upper().replace(" ", "_")
        ),
        "severity": record.get("severity", "MEDIUM"),
        "process_name": (
            record.get("process_name")
            or record.get("child_process")
        ),
        "pid": (
            record.get("pid")
            or record.get("child_pid")
        ),
        "parent_process": record.get("parent_process"),
        "parent_pid": record.get("parent_pid"),
        "executable_path": (
            record.get("executable_path")
            or record.get("service_path")
            or record.get("startup_command")
        ),
        "service_name": record.get("service_name"),
        "startup_name": record.get("startup_name"),
        "username": record.get("username"),
        "evidence": finding,
    }

    return alert


def collect_alerts():

    consolidated_alerts = []

    for source in ALERT_SOURCES:

        source_file = LOGS_DIR / source["file"]

        records = load_alert_source(source_file)

        for record in records:

            if not isinstance(record, dict):
                continue

            if source["type"] == "direct":

                consolidated_alerts.append(
                    normalize_alert(
                        record,
                        source["source"],
                    )
                )

                continue

            findings = record.get("findings", [])

            if not isinstance(findings, list):
                continue

            for finding in findings:

                consolidated_alerts.append(
                    normalize_alert(
                        record,
                        source["source"],
                        finding,
                    )
                )

    return consolidated_alerts


def save_alerts(alerts):

    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    with open(ALERT_OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print("\nConsolidated alerts saved to:", ALERT_OUTPUT_FILE)


def display_alert_summary(alerts):

    print("\n========== ALERT MANAGEMENT ==========")

    print("Total consolidated alerts:", len(alerts))

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }

    for alert in alerts:

        severity = str(
            alert.get("severity", "UNKNOWN")
        ).upper()

        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts["UNKNOWN"] += 1

    print("High severity  :", severity_counts["HIGH"])
    print("Medium severity:", severity_counts["MEDIUM"])
    print("Low severity   :", severity_counts["LOW"])
    print("Unknown        :", severity_counts["UNKNOWN"])

    for alert in alerts:

        print("\n----------------------------------------")
        print("Source       :", alert["source"])
        print("Alert Type   :", alert["alert_type"])
        print("Severity     :", alert["severity"])
        print("Process      :", alert["process_name"])
        print("PID          :", alert["pid"])
        print("Service      :", alert["service_name"])
        print("Startup      :", alert["startup_name"])
        print("Evidence     :", alert["evidence"])


if __name__ == "__main__":

    alerts = collect_alerts()

    display_alert_summary(alerts)

    save_alerts(alerts)
