
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOGS_DIR = PROJECT_ROOT / "logs"

PROCESS_INVENTORY_FILE = LOGS_DIR / "process_inventory.json"
SERVICE_INVENTORY_FILE = LOGS_DIR / "service_inventory.json"
STARTUP_INVENTORY_FILE = LOGS_DIR / "startup_inventory.json"

BASELINE_FILE = LOGS_DIR / "baseline.json"
COMPARISON_FILE = LOGS_DIR / "baseline_comparison.json"


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_inventory(file_path):
    if not file_path.exists():
        return []

    return load_json(file_path)


def extract_processes(data):
    return data if isinstance(data, list) else []


def extract_services(data):
    if isinstance(data, dict):
        return data.get("services", [])

    return data if isinstance(data, list) else []


def extract_startup_entries(data):
    if isinstance(data, dict):

        return (
            data.get("registry_entries", [])
            + data.get("startup_folder_entries", [])
        )

    return data if isinstance(data, list) else []


def process_identity(process):
    return (
        str(process.get("pid", "")),
        str(process.get("process_name", "")).lower(),
        str(process.get("executable_path", "")).lower(),
    )


def service_identity(service):
    return str(
        service.get("service_name", "")
    ).lower()


def startup_identity(entry):
    name = entry.get("entry_name", "")

    command = (
        entry.get("command")
        or entry.get("path")
        or ""
    )

    source = entry.get("startup_location", "")

    return (
        str(name).lower(),
        str(command).lower(),
        str(source).lower(),
    )


def create_baseline():
    processes = extract_processes(
        load_inventory(PROCESS_INVENTORY_FILE)
    )

    services = extract_services(
        load_inventory(SERVICE_INVENTORY_FILE)
    )

    startup_entries = extract_startup_entries(
        load_inventory(STARTUP_INVENTORY_FILE)
    )

    baseline = {
        "created_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "processes": processes,
        "services": services,
        "startup_entries": startup_entries,
    }

    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    print("\nBaseline created successfully.")
    print("Baseline file:", BASELINE_FILE)
    print("Processes:", len(processes))
    print("Services:", len(services))
    print("Startup entries:", len(startup_entries))

    return baseline


def compare_inventory(baseline_items, current_items, identity_function):
    baseline_map = {
        identity_function(item): item
        for item in baseline_items
    }

    current_map = {
        identity_function(item): item
        for item in current_items
    }

    baseline_keys = set(baseline_map)
    current_keys = set(current_map)

    added_keys = current_keys - baseline_keys
    removed_keys = baseline_keys - current_keys

    return {
        "added": [
            current_map[key]
            for key in added_keys
        ],
        "removed": [
            baseline_map[key]
            for key in removed_keys
        ],
    }


def compare_baseline():
    if not BASELINE_FILE.exists():

        print(
            "\nBaseline file not found. "
            "Create a baseline before running comparison."
        )

        return None

    baseline = load_json(BASELINE_FILE)

    current_processes = extract_processes(
        load_inventory(PROCESS_INVENTORY_FILE)
    )

    current_services = extract_services(
        load_inventory(SERVICE_INVENTORY_FILE)
    )

    current_startup_entries = extract_startup_entries(
        load_inventory(STARTUP_INVENTORY_FILE)
    )

    comparison = {
        "comparison_timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "baseline_created_at": baseline.get("created_at"),
        "process_comparison": compare_inventory(
            baseline.get("processes", []),
            current_processes,
            process_identity,
        ),
        "service_comparison": compare_inventory(
            baseline.get("services", []),
            current_services,
            service_identity,
        ),
        "startup_comparison": compare_inventory(
            baseline.get("startup_entries", []),
            current_startup_entries,
            startup_identity,
        ),
    }

    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    with open(COMPARISON_FILE, "w", encoding="utf-8") as file:
        json.dump(comparison, file, indent=4)

    display_comparison(comparison)

    print("\nComparison saved to:", COMPARISON_FILE)

    return comparison


def display_section(title, results):
    print(f"\n========== {title} ==========")

    added = results.get("added", [])
    removed = results.get("removed", [])

    print("Added:", len(added))
    print("Removed:", len(removed))

    if added:

        print("\nAdded records:")

        for item in added:
            print(item)

    if removed:

        print("\nRemoved records:")

        for item in removed:
            print(item)


def display_comparison(comparison):
    display_section(
        "PROCESS COMPARISON",
        comparison["process_comparison"],
    )

    display_section(
        "SERVICE COMPARISON",
        comparison["service_comparison"],
    )

    display_section(
        "STARTUP COMPARISON",
        comparison["startup_comparison"],
    )


def main():
    print("\n========== BASELINE MANAGEMENT ==========")
    print("1. Create baseline")
    print("2. Compare with baseline")

    choice = input("\nSelect an option (1 or 2): ").strip()

    if choice == "1":
        create_baseline()

    elif choice == "2":
        compare_baseline()

    else:
        print("Invalid selection.")


if __name__ == "__main__":
    main()
