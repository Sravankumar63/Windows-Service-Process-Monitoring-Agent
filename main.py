
import subprocess
import sys
from pathlib import Path

from modules.project_logger import get_logger


PROJECT_ROOT = Path(__file__).resolve().parent

MODULES_DIR = PROJECT_ROOT / "modules"

logger = get_logger("DetectionEngine")


WORKFLOW = [
    ("Process Monitoring", MODULES_DIR / "process_monitor.py"),
    ("Parent-Child Detection", MODULES_DIR / "process_detector.py"),
    ("Unauthorized Process Detection", MODULES_DIR / "unauthorized_process_detector.py"),
    ("Executable Security Checks", MODULES_DIR / "executable_security_checker.py"),
    ("Service Inventory Collection", MODULES_DIR / "service_audit.py"),
    ("Suspicious Service Analysis", MODULES_DIR / "suspicious_service_analyzer.py"),
    ("Service Security Analysis", MODULES_DIR / "service_security_analyzer.py"),
    ("Startup Inventory Collection", MODULES_DIR / "startup_audit.py"),
    ("Startup Analysis", MODULES_DIR / "startup_analyzer.py"),
    ("Alert Management", MODULES_DIR / "alert_manager.py"),
    ("Consolidated Reporting", MODULES_DIR / "report_generator.py"),
]


def execute_module(name, script):

    logger.info("STARTED: %s", name)

    if not script.exists():

        logger.error("Script not found: %s", script)

        return False

    try:

        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.stdout:
            print(result.stdout)

        if result.stderr:
            print(result.stderr)

        if result.returncode == 0:

            logger.info("COMPLETED: %s", name)

            return True

        logger.error(
            "FAILED: %s | Exit code: %s",
            name,
            result.returncode,
        )

        return False

    except subprocess.TimeoutExpired:

        logger.error("TIMEOUT: %s", name)

        return False

    except Exception:

        logger.exception("ERROR while executing: %s", name)

        return False


def run_detection_engine():

    logger.info("========== DETECTION ENGINE STARTED ==========")

    results = []

    failed = False

    for name, script in WORKFLOW:

        if failed:

            results.append({
                "module": name,
                "status": "SKIPPED",
            })

            logger.warning(
                "SKIPPED: %s because an earlier module failed",
                name,
            )

            continue

        success = execute_module(name, script)

        results.append({
            "module": name,
            "status": "SUCCESS" if success else "FAILED",
        })

        if not success:
            failed = True

    successful_modules = sum(
        1 for result in results
        if result["status"] == "SUCCESS"
    )

    failed_modules = sum(
        1 for result in results
        if result["status"] == "FAILED"
    )

    skipped_modules = sum(
        1 for result in results
        if result["status"] == "SKIPPED"
    )

    print("\n========== ENGINE EXECUTION SUMMARY ==========")

    print("Total modules :", len(results))
    print("Successful    :", successful_modules)
    print("Failed        :", failed_modules)
    print("Skipped       :", skipped_modules)

    for result in results:

        print(
            f'{result["module"]} -> {result["status"]}'
        )

    logger.info(
        "ENGINE FINISHED | Successful: %s | Failed: %s | Skipped: %s",
        successful_modules,
        failed_modules,
        skipped_modules,
    )

    return results


if __name__ == "__main__":

    run_detection_engine()
