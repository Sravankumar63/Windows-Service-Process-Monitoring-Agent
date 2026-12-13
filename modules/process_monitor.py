
import psutil
import json
from datetime import datetime


def collect_processes():

    process_list = []

    for process in psutil.process_iter(
        attrs=[
            "pid",
            "ppid",
            "name",
            "exe",
            "username",
            "status",
            "create_time"
        ]
    ):
        try:
            info = process.info

            process_data = {
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "process_name": info.get("name"),
                "executable_path": info.get("exe"),
                "username": info.get("username"),
                "status": info.get("status"),
                "creation_time": (
                    datetime.fromtimestamp(
                        info["create_time"]
                    ).isoformat(timespec="seconds")
                    if info.get("create_time")
                    else None
                ),
                "signature_status": "not_checked"
            }

            process_list.append(process_data)

        except (psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess):
            continue

    return process_list

def save_processes_to_json(process_list):

    output_file = "logs/process_inventory.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(
            process_list,
            file,
            indent=4
        )

    print(f"\nProcess inventory saved to: {output_file}")

def display_processes(process_list):
    """
    Display collected process information.
    """

    print("\n========== WINDOWS PROCESS MONITOR ==========")

    print(f"Total processes collected: {len(process_list)}")

    for process in process_list:
        print("\n---------------------------------------------")
        print(f"PID              : {process['pid']}")
        print(f"PPID             : {process['ppid']}")
        print(f"Process Name     : {process['process_name']}")
        print(f"Executable Path  : {process['executable_path']}")
        print(f"Username         : {process['username']}")
        print(f"Status           : {process['status']}")
        print(f"Creation Time    : {process['creation_time']}")
        print(f"Signature Status : {process['signature_status']}")


if __name__ == "__main__":

    processes = collect_processes()

    display_processes(processes)

    save_processes_to_json(processes)
