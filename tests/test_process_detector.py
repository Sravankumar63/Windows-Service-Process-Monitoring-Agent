
from modules.process_detector import detect_suspicious_relationships


# Simulated detection rules for testing only.
# These do not modify config/rules.json.

TEST_RULES = {
    "suspicious_parent_child": [
        {
            "parent": "winword.exe",
            "child": "powershell.exe",
            "severity": "HIGH",
            "description": "Word launching PowerShell"
        }
    ]
}


def make_process(pid, ppid, name):
    """Create simulated process records."""

    return {
        "pid": pid,
        "ppid": ppid,
        "process_name": name
    }


def test_suspicious_relationship_generates_alert():

    processes = [
        make_process(1000, 500, "winword.exe"),
        make_process(2000, 1000, "powershell.exe")
    ]

    alerts = detect_suspicious_relationships(
        processes,
        TEST_RULES
    )

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["parent_pid"] == 1000
    assert alerts[0]["child_pid"] == 2000


def test_normal_relationship_generates_no_alert():

    processes = [
        make_process(1000, 500, "explorer.exe"),
        make_process(2000, 1000, "notepad.exe")
    ]

    alerts = detect_suspicious_relationships(
        processes,
        TEST_RULES
    )

    assert len(alerts) == 0


def test_missing_parent_generates_no_alert():

    processes = [
        make_process(2000, 9999, "powershell.exe")
    ]

    alerts = detect_suspicious_relationships(
        processes,
        TEST_RULES
    )

    assert len(alerts) == 0


def test_unmatched_child_generates_no_alert():

    processes = [
        make_process(1000, 500, "winword.exe"),
        make_process(2000, 1000, "notepad.exe")
    ]

    alerts = detect_suspicious_relationships(
        processes,
        TEST_RULES
    )

    assert len(alerts) == 0


def test_multiple_matching_relationships():

    processes = [
        make_process(1000, 500, "winword.exe"),
        make_process(2000, 1000, "powershell.exe"),
        make_process(3000, 600, "winword.exe"),
        make_process(4000, 3000, "powershell.exe")
    ]

    alerts = detect_suspicious_relationships(
        processes,
        TEST_RULES
    )

    assert len(alerts) == 2
