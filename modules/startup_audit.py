import json
import winreg
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

OUTPUT_FILE = PROJECT_ROOT / "logs" / "startup_inventory.json"


REGISTRY_LOCATIONS = [
    {
        "hive": winreg.HKEY_CURRENT_USER,
        "hive_name": "HKEY_CURRENT_USER",
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "location": "Current User Run"
    },
    {
        "hive": winreg.HKEY_CURRENT_USER,
        "hive_name": "HKEY_CURRENT_USER",
        "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "location": "Current User RunOnce"
    },
    {
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "hive_name": "HKEY_LOCAL_MACHINE",
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "location": "Local Machine Run"
    },
    {
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "hive_name": "HKEY_LOCAL_MACHINE",
        "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "location": "Local Machine RunOnce"
    }
]


def collect_registry_startup_entries():

    entries = []

    for location in REGISTRY_LOCATIONS:

        try:
            with winreg.OpenKey(
                location["hive"],
                location["path"],
                0,
                winreg.KEY_READ
            ) as key:

                index = 0

                while True:
                    try:
                        name, value, value_type = winreg.EnumValue(
                            key,
                            index
                        )

                        entries.append({
                            "entry_name": name,
                            "command": value,
                            "value_type": value_type,
                            "registry_hive": location["hive_name"],
                            "registry_path": location["path"],
                            "startup_location": location["location"],
                            "collection_status": "Collected"
                        })

                        index += 1

                    except OSError:
                        break

        except FileNotFoundError:
            continue

        except PermissionError:
            entries.append({
                "startup_location": location["location"],
                "collection_status": "Access Denied"
            })

    return entries


def collect_startup_folder_entries():

    entries = []

    folders = {
        "Current User Startup": (
            Path.home() /
            "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
        ),
        "All Users Startup": (
            Path(
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
            )
        )
    }

    for folder_name, folder_path in folders.items():

        if not folder_path.exists():
            continue

        try:
            for item in folder_path.iterdir():

                entries.append({
                    "entry_name": item.name,
                    "path": str(item),
                    "startup_location": folder_name,
                    "item_type": (
                        "Directory" if item.is_dir() else "File"
                    ),
                    "collection_status": "Collected"
                })

        except PermissionError:
            entries.append({
                "startup_location": folder_name,
                "collection_status": "Access Denied"
            })

    return entries


def save_startup_inventory(registry_entries, folder_entries):

    inventory = {
        "collection_timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "registry_entry_count": len(registry_entries),
        "startup_folder_entry_count": len(folder_entries),
        "registry_entries": registry_entries,
        "startup_folder_entries": folder_entries
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(inventory, file, indent=4)

    print("\nStartup inventory saved to:", OUTPUT_FILE)


def display_summary(registry_entries, folder_entries):

    print("\n========== WINDOWS STARTUP AUDIT ==========")

    print("Registry entries:", len(registry_entries))
    print("Startup folder entries:", len(folder_entries))

    print("\nRegistry startup entries:")

    for entry in registry_entries:
        print(
            entry.get("entry_name", "Unknown"),
            "|",
            entry.get("startup_location", "Unknown"),
            "|",
            entry.get("collection_status", "Unknown")
        )

    print("\nStartup folder entries:")

    for entry in folder_entries:
        print(
            entry.get("entry_name", "Unknown"),
            "|",
            entry.get("startup_location", "Unknown")
        )


if __name__ == "__main__":

    registry_entries = collect_registry_startup_entries()

    folder_entries = collect_startup_folder_entries()

    display_summary(registry_entries, folder_entries)

    save_startup_inventory(registry_entries, folder_entries)
