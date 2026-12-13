
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

STARTUP_INVENTORY_FILE = PROJECT_ROOT / "logs" / "startup_inventory.json"
RESULT_FILE = PROJECT_ROOT / "logs" / "startup_analysis.json"


SUSPICIOUS_PATH_KEYWORDS = [
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\users\\public\\",
    "\\temp\\",
]


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def get_startup_command(entry):
    return entry.get("command") or entry.get("path")


def get_startup_name(entry):
    return entry.get("entry_name") or "Unknown"


def analyze_startup_entry(entry):
    findings = []

    startup_name = get_startup_name(entry)
    startup_command = get_startup_command(entry)

    result = {
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "startup_name": startup_name,
        "startup_command": startup_command,
        "startup_source": entry.get("startup_location", "Unknown"),
        "findings": [],
    }

    if not startup_command:

        findings.append(
            "Startup command or executable path is unavailable"
        )

    else:

        normalized_command = startup_command.lower()

        for keyword in SUSPICIOUS_PATH_KEYWORDS:

            if keyword in normalized_command:

                findings.append(
                    f"Startup command contains a suspicious location indicator: {keyword}"
                )

        if any(
            utility in normalized_command
            for utility in [
                "powershell",
                "pwsh",
                "wscript",
                "cscript",
                "mshta",
            ]
        ):

            findings.append(
                "Startup command references a scripting or execution utility"
            )

        if "cmd.exe" in normalized_command:

            findings.append(
                "Startup command references Command Prompt"
            )

    result["findings"] = findings

    return result


def analyze_startup_entries(entries):
    return [
        analyze_startup_entry(entry)
        for entry in entries
    ]


def save_results(results):
    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\\nStartup analysis results saved to:", RESULT_FILE)


def display_results(results):
    print("\\n========== STARTUP ANALYSIS ==========")

    flagged_entries = [
        result for result in results
        if result["findings"]
    ]

    print("Total startup entries analyzed:", len(results))
    print("Startup entries with findings:", len(flagged_entries))

    for result in flagged_entries:

        print("\\n----------------------------------------")
        print("Startup Name    :", result["startup_name"])
        print("Startup Source  :", result["startup_source"])
        print("Startup Command :", result["startup_command"])

        for finding in result["findings"]:
            print("Finding         :", finding)


if __name__ == "__main__":

    inventory = load_json(STARTUP_INVENTORY_FILE)

    entries = (
        inventory.get("registry_entries", [])
        + inventory.get("startup_folder_entries", [])
    )

    results = analyze_startup_entries(entries)

    display_results(results)

    save_results(results)
