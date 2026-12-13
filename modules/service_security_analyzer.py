import json
import re
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SERVICE_INVENTORY_FILE = PROJECT_ROOT / "logs" / "service_inventory.json"
RESULT_FILE = PROJECT_ROOT / "logs" / "service_security_analysis.json"


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def analyze_service_security(service):
    findings = []

    service_name = service.get("service_name", "Unknown")
    service_path = service.get("executable_path")
    service_status = service.get("state")
    start_type = service.get("startup_type")
    service_account = service.get("service_account")

    result = {
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "service_name": service_name,
        "service_status": service_status,
        "start_type": start_type,
        "service_account": service_account,
        "service_path": service_path,
        "automatic_start": None,
        "findings": [],
    }

    if not service_path:
        findings.append(
            "Service executable configuration path is unavailable"
        )
    else:
        path_string = service_path.strip()
        if (
            not path_string.startswith('"')
            and re.search(r"(?i)\.exe\s", path_string)
            and " " in path_string
        ):
            findings.append(
                "Service executable command may contain an unquoted path with spaces"
            )

    if start_type:
        normalized_start_type = str(start_type).strip().lower()
        result["automatic_start"] = normalized_start_type in [
            "auto",
            "automatic",
            "automatic start",
            "2",
        ]
    else:
        findings.append(
            "Service startup configuration is unavailable"
        )

    if not service_account:
        findings.append(
            "Service account information is unavailable"
        )

    if not service_status:
        findings.append(
            "Service status information is unavailable"
        )

    result["findings"] = findings
    return result


def analyze_services(services):
    return [
        analyze_service_security(service)
        for service in services
    ]


def save_results(results):
    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)
    print("\nService security analysis saved to:", RESULT_FILE)


def display_results(results):
    print("\n========== SERVICE SECURITY ANALYSIS ==========")
    flagged_services = [
        result for result in results
        if result["findings"]
    ]
    print("Total services analyzed:", len(results))
    print("Services with findings:", len(flagged_services))
    for result in flagged_services:
        print("\n----------------------------------------")
        print("Service Name :", result["service_name"])
        print("Status       :", result["service_status"])
        print("Start Type   :", result["start_type"])
        print("Account      :", result["service_account"])
        print("Service Path :", result["service_path"])
        for finding in result["findings"]:
            print("Finding      :", finding)


if __name__ == "__main__":
    inventory = load_json(SERVICE_INVENTORY_FILE)
    services = inventory.get("services", [])
    results = analyze_services(services)
    display_results(results)
    save_results(results)
