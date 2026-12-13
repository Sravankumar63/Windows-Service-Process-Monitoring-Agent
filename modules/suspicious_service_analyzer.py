import json
import re
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SERVICE_INVENTORY_FILE = PROJECT_ROOT / "logs" / "service_inventory.json"
RESULT_FILE = PROJECT_ROOT / "logs" / "suspicious_service_analysis.json"


SUSPICIOUS_PATH_KEYWORDS = [
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\users\\public\\",
    "\\temp\\",
]


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def extract_service_path(service):
    return service.get("executable_path") or service.get("path")


def analyze_service(service):
    findings = []

    service_name = service.get("service_name", "Unknown")
    service_path = extract_service_path(service)

    result = {
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "service_name": service_name,
        "display_name": service.get("display_name", service_name),
        "service_status": service.get("state"),
        "start_type": service.get("startup_type"),
        "service_path": service_path,
        "findings": [],
    }

    if not service_path:
        findings.append("Service executable path is unavailable")
    else:
        normalized_path = service_path.lower()
        for keyword in SUSPICIOUS_PATH_KEYWORDS:
            if keyword in normalized_path:
                findings.append(
                    f"Service path contains a suspicious location indicator: {keyword}"
                )

        if re.search(
            r"(?i)\b(powershell|pwsh|wscript|cscript|mshta)\b",
            service_path,
        ):
            findings.append(
                "Service command contains a scripting or execution utility"
            )

        if re.search(r"(?i)\bcmd\.exe\b", service_path):
            findings.append(
                "Service command references Command Prompt"
            )

    result["findings"] = findings
    return result


def analyze_services(services):
    return [analyze_service(service) for service in services]


def save_results(results):
    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)
    print("\nSuspicious service analysis saved to:", RESULT_FILE)


def display_results(results):
    print("\n========== SUSPICIOUS SERVICE ANALYSIS ==========")
    flagged_services = [
        result for result in results
        if result["findings"]
    ]
    print("Total services analyzed:", len(results))
    print("Services with findings:", len(flagged_services))
    for result in flagged_services:
        print("\n----------------------------------------")
        print("Service Name :", result["service_name"])
        print("Display Name :", result["display_name"])
        print("Status       :", result["service_status"])
        print("Start Type   :", result["start_type"])
        print("Service Path :", result["service_path"])
        for finding in result["findings"]:
            print("Finding      :", finding)


if __name__ == "__main__":
    inventory = load_json(SERVICE_INVENTORY_FILE)
    services = inventory.get("services", [])
    results = analyze_services(services)
    display_results(results)
    save_results(results)
