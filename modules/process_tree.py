
import json
from collections import defaultdict


def load_processes():

    with open(
        "logs/process_inventory.json",
        "r",
        encoding="utf-8"
    ) as file:
        return json.load(file)


def build_process_tree(processes):

    process_map = {
        process["pid"]: process
        for process in processes
    }

    children = defaultdict(list)

    for process in processes:
        pid = process.get("pid")
        ppid = process.get("ppid")

        if pid is None or ppid is None:
            continue

        if pid == ppid:
            continue

        children[ppid].append(process)

    return process_map, children

def validate_process_tree(processes):
    """Check parent references and process-tree consistency."""

    process_ids = {
        process["pid"]
        for process in processes
        if process.get("pid") is not None
    }

    missing_parents = []
    self_parented = []

    for process in processes:
        pid = process.get("pid")
        ppid = process.get("ppid")

        if pid is None or ppid is None:
            continue

        if pid == ppid:
            self_parented.append(pid)

        elif ppid not in process_ids:
            missing_parents.append({
                "pid": pid,
                "process_name": process.get("process_name"),
                "ppid": ppid
            })

    print("\n========== TREE VALIDATION ==========")
    print("Total process records:", len(processes))
    print("Unique process IDs:", len(process_ids))
    print("Self-parented processes:", len(self_parented))
    print("Processes with missing parents:", len(missing_parents))

    if self_parented:
        print("\nSelf-parented PIDs:", self_parented)

    if missing_parents:
        print("\nProcesses with missing parents:")

        for item in missing_parents:
            print(item)


def display_process_tree(processes, children):

    print("\n========== WINDOWS PROCESS TREE ==========")

    roots = [
        process
        for process in processes
        if process.get("ppid") not in {
            item.get("pid") for item in processes
        }
    ]

    def display_node(process, level=0, visited=None):
        if visited is None:
            visited = set()

        pid = process.get("pid")

        if pid in visited:
            return

        visited.add(pid)

        indent = "    " * level

        print(
            f"{indent}|-- {process.get('process_name')} "
            f"(PID: {pid})"
        )

        for child in children.get(pid, []):
            display_node(child, level + 1, visited)

    for root in roots:
        display_node(root)


if __name__ == "__main__":

    processes = load_processes()

    process_map, children = build_process_tree(processes)

    display_process_tree(processes, children)

    validate_process_tree(processes)

    print("\nTotal processes:", len(process_map))
