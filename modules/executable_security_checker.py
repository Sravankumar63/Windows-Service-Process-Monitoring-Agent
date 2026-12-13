
import json
import os
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

INVENTORY_FILE = PROJECT_ROOT / "logs" / "process_inventory.json"
RESULT_FILE = PROJECT_ROOT / "logs" / "executable_security_checks.json"


SUSPICIOUS_PATH_KEYWORDS = [
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\users\\public\\",
]


def load_json(file_path):
    """Load JSON data from a file."""

    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def inspect_executable(process):
    """Inspect an executable path and collect security indicators."""

    executable_path = process.get("executable_path")
    findings = []

    result = {
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "pid": process.get("pid"),
        "process_name": process.get("process_name"),
        "username": process.get("username"),
        "executable_path": executable_path,
        "file_exists": None,
        "file_size_bytes": None,
        "last_modified": None,
        "findings": [],
    }

    if not executable_path:

        findings.append("Executable path is unavailable")

        result["file_exists"] = False
        result["findings"] = findings

        return result

    normalized_path = executable_path.lower()

    for keyword in SUSPICIOUS_PATH_KEYWORDS:

        if keyword in normalized_path:

            findings.append(
                f"Executable path contains a suspicious location indicator: {keyword}"
            )

    try:

        if not os.path.isfile(executable_path):

            result["file_exists"] = False

            findings.append(
                "Executable file does not exist at the recorded path"
            )

        else:

            result["file_exists"] = True

            file_stat = os.stat(executable_path)

            result["file_size_bytes"] = file_stat.st_size

            result["last_modified"] = datetime.fromtimestamp(
                file_stat.st_mtime
            ).astimezone().isoformat(timespec="seconds")

    except (OSError, PermissionError) as error:

        result["file_exists"] = None

        findings.append(
            f"Executable file metadata could not be accessed: {error}"
        )

    result["findings"] = findings

    return result


def inspect_processes(processes):
    """Inspect executable security indicators for all processes."""

    results = []

    for process in processes:

        results.append(inspect_executable(process))

    return results


def save_results(results):
    """Save executable security inspection results."""

    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(RESULT_FILE, "w", encoding="utf-8") as file:

        json.dump(results, file, indent=4)

    print(
        "\nExecutable security inspection results saved to:",
        RESULT_FILE
    )


def display_results(results):
    """Display executable inspection findings."""

    print("\n========== EXECUTABLE SECURITY CHECKS ==========")

    total_processes = len(results)

    processes_with_findings = sum(
        1 for result in results if result["findings"]
    )

    print("Total processes inspected:", total_processes)
    print("Processes with findings:", processes_with_findings)

    for result in results:

        if not result["findings"]:
            continue

        print("\n----------------------------------------")

        print("Process Name :", result["process_name"])
        print("PID          :", result["pid"])
        print("Executable   :", result["executable_path"])
        print("File Exists  :", result["file_exists"])

        for finding in result["findings"]:

            print("Finding      :", finding)


if __name__ == "__main__":

    processes = load_json(INVENTORY_FILE)

    results = inspect_processes(processes)

    display_results(results)

    save_results(results)
