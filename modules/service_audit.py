
import json
import win32service
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

OUTPUT_FILE = PROJECT_ROOT / "logs" / "service_inventory.json"


def get_startup_type(start_type):

    startup_types = {
        win32service.SERVICE_AUTO_START: "Automatic",
        win32service.SERVICE_DEMAND_START: "Manual",
        win32service.SERVICE_DISABLED: "Disabled",
        win32service.SERVICE_BOOT_START: "Boot",
        win32service.SERVICE_SYSTEM_START: "System"
    }

    return startup_types.get(start_type, "Unknown")


def get_service_state(state):

    service_states = {
        win32service.SERVICE_RUNNING: "Running",
        win32service.SERVICE_STOPPED: "Stopped",
        win32service.SERVICE_START_PENDING: "Start Pending",
        win32service.SERVICE_STOP_PENDING: "Stop Pending",
        win32service.SERVICE_CONTINUE_PENDING: "Continue Pending",
        win32service.SERVICE_PAUSE_PENDING: "Pause Pending",
        win32service.SERVICE_PAUSED: "Paused"
    }

    return service_states.get(state, "Unknown")


def collect_services():

    service_records = []

    manager = win32service.OpenSCManager(
        None,
        None,
        win32service.SC_MANAGER_ENUMERATE_SERVICE
    )

    try:

        services = win32service.EnumServicesStatus(
            manager,
            win32service.SERVICE_WIN32,
            win32service.SERVICE_STATE_ALL
        )

        for service_name, display_name, status in services:

            service_data = {
                "service_name": service_name,
                "display_name": display_name,
                "state": get_service_state(status[1]),
                "service_type": status[0],
                "startup_type": "Unknown",
                "executable_path": None,
                "service_account": None,
                "audit_status": "Pending",
                "collection_error": None
            }

            service_handle = None

            try:

                service_handle = win32service.OpenService(
                    manager,
                    service_name,
                    win32service.SERVICE_QUERY_CONFIG
                )

                config = win32service.QueryServiceConfig(
                    service_handle
                )

                service_data["startup_type"] = get_startup_type(
                    config[1]
                )

                service_data["executable_path"] = config[3]

                service_data["service_account"] = config[7]

                service_data["audit_status"] = "Collected"

            except win32service.error as error:

                service_data["audit_status"] = "Partial"
                service_data["collection_error"] = str(error)

            finally:

                if service_handle is not None:
                    win32service.CloseServiceHandle(
                        service_handle
                    )

            service_records.append(service_data)

    finally:

        win32service.CloseServiceHandle(manager)

    return service_records


def save_services(service_records):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output = {
        "collection_timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "total_services": len(service_records),
        "services": service_records
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

        json.dump(output, file, indent=4)

    print("\nService inventory saved to:", OUTPUT_FILE)


def display_services(service_records):

    print("\n========== WINDOWS SERVICE AUDIT ==========")

    print("Total services collected:", len(service_records))

    for service in service_records:

        print("\n----------------------------------------")

        print("Service Name   :", service["service_name"])
        print("Display Name   :", service["display_name"])
        print("State          :", service["state"])
        print("Startup Type   :", service["startup_type"])
        print("Executable Path:", service["executable_path"])
        print("Service Account:", service["service_account"])
        print("Audit Status   :", service["audit_status"])

        if service["collection_error"]:
            print("Collection Error:", service["collection_error"])


if __name__ == "__main__":

    services = collect_services()

    display_services(services)

    save_services(services)
