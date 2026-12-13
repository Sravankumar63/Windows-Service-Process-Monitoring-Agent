<div align="center">

# Windows Service & Process Monitoring Agent

**A modular Python-based Windows endpoint monitoring and security analysis tool.**

![Platform](https://img.shields.io/badge/platform-Windows%2011-0078D4?logo=windows)
![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![Dashboard](https://img.shields.io/badge/dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Data](https://img.shields.io/badge/output-JSON-222222?logo=json&logoColor=white)

</div>

---

## Overview

The **Windows Service & Process Monitoring Agent** is a local Windows monitoring application developed in Python. It collects information about running processes, Windows services and startup entries, then applies configured rules to identify system activity and configurations that may require security investigation.

The application is organized into independent modules. Each module performs a defined collection or analysis task and saves its results as structured JSON data. The main controller runs the monitoring workflow, records each module's execution status, consolidates alerts and generates a final security report.

A Streamlit dashboard is included to review the generated report through a browser. The Windows monitoring agent itself runs on the Windows endpoint; the dashboard displays the report produced by that local execution.

## What the project does

| Area | Functionality |
|---|---|
| Process monitoring | Collects PID, parent PID, process name, executable path, username, status and creation time where available. |
| Process relationships | Builds a process tree and checks parent-child relationships against configured rules. |
| Unauthorized process detection | Checks process names and executable paths against configured indicators. |
| Executable security checks | Inspects executable paths, file existence and available file metadata. |
| Windows service inventory | Collects service names, display names, state, startup type, executable path and service account where accessible. |
| Service analysis | Examines service paths and selected configuration indicators. |
| Startup auditing | Collects startup entries from selected registry Run locations and Windows Startup folders. |
| Startup analysis | Checks startup commands and paths for configured indicators. |
| Baseline management | Creates a reference inventory and compares process, service and startup records to identify additions and removals. |
| Alert management | Normalizes and consolidates findings from the detection modules. |
| Reporting and logging | Records execution activity and generates a consolidated JSON report. |

> **Interpretation note:** The application uses configured, rule-based checks. A finding is an indicator for review—not proof that a process, service or endpoint is compromised. Baseline changes also require investigation; a change alone does not establish malicious activity.

## Execution workflow

The main controller, \`main.py\`, runs the following 11 stages in sequence. If a stage fails, subsequent stages are marked as skipped.

\`\`\`mermaid
flowchart TD
    A["Start main.py"] --> B["Process Monitoring"]
    B --> C["Parent-Child Detection"]
    C --> D["Unauthorized Process Detection"]
    D --> E["Executable Security Checks"]
    E --> F["Service Inventory Collection"]
    F --> G["Suspicious Service Analysis"]
    G --> H["Service Security Analysis"]
    H --> I["Startup Inventory Collection"]
    I --> J["Startup Analysis"]
    J --> K["Alert Management"]
    K --> L["Consolidated Reporting"]
    L --> M["Execution Summary"]
\`\`\`

### Main execution stages and generated files

| # | Stage | Module | Main output |
|---:|---|---|---|
| 1 | Process Monitoring | \`process_monitor.py\` | \`logs/process_inventory.json\` |
| 2 | Parent-Child Detection | \`process_detector.py\` | \`logs/parent_child_alerts.json\` |
| 3 | Unauthorized Process Detection | \`unauthorized_process_detector.py\` | \`logs/unauthorized_process_alerts.json\` |
| 4 | Executable Security Checks | \`executable_security_checker.py\` | \`logs/executable_security_checks.json\` |
| 5 | Service Inventory Collection | \`service_audit.py\` | \`logs/service_inventory.json\` |
| 6 | Suspicious Service Analysis | \`suspicious_service_analyzer.py\` | \`logs/suspicious_service_analysis.json\` |
| 7 | Service Security Analysis | \`service_security_analyzer.py\` | \`logs/service_security_analysis.json\` |
| 8 | Startup Inventory Collection | \`startup_audit.py\` | \`logs/startup_inventory.json\` |
| 9 | Startup Analysis | \`startup_analyzer.py\` | \`logs/startup_analysis.json\` |
| 10 | Alert Management | \`alert_manager.py\` | \`logs/consolidated_alerts.json\` |
| 11 | Consolidated Reporting | \`report_generator.py\` | \`logs/final_security_report.json\` |

The project also includes two utilities that are run separately from the 11-stage controller:

- \`process_tree.py\` — displays and validates the collected process tree.
- \`baseline_manager.py\` — interactively creates a baseline or compares current inventories with a saved baseline.

The logger writes timestamped execution information to \`logs/project.log\`.

## Repository structure

\`\`\`text
Windows-Service-Process-Monitoring-Agent/
│
├── config/
│   └── rules.json
│
├── logs/
│   └── .gitkeep
│
├── modules/
│   ├── alert_manager.py
│   ├── baseline_manager.py
│   ├── executable_security_checker.py
│   ├── process_detector.py
│   ├── process_monitor.py
│   ├── process_tree.py
│   ├── project_logger.py
│   ├── report_generator.py
│   ├── service_audit.py
│   ├── service_security_analyzer.py
│   ├── startup_analyzer.py
│   ├── startup_audit.py
│   ├── suspicious_service_analyzer.py
│   └── unauthorized_process_detector.py
│
├── sample_data/
│   └── final_security_report.json
│
├── tests/
│   └── test_process_detector.py
│
├── .gitignore
├── main.py
├── requirements-windows.txt
├── requirements.txt
└── streamlit_app.py
\`\`\`

Generated inventories, alerts, reports, logs, virtual environments and local cache files are runtime or development data. They are not committed as the endpoint's live scan history. The repository keeps the \`logs/\` directory through \`.gitkeep\`.

## Technology stack

| Technology | Use in this project |
|---|---|
| Python 3.13 | Main programming language |
| Windows 11 | Development and monitored endpoint |
| psutil | Process enumeration and metadata collection |
| pywin32 | Windows Service Control Manager and service configuration access |
| Python \`winreg\` | Windows registry startup-entry collection |
| JSON | Structured inventory, findings, alerts and report storage |
| PowerShell | Windows environment and project command execution |
| pytest | Process relationship detection tests |
| Streamlit | Browser-based report dashboard |
| pandas | Dashboard chart data handling |

## Setup and installation

### 1. Requirements

- Windows 11
- Python 3.13 (the project was developed with Python 3.13.14)
- PowerShell
- Git (for cloning the repository)
- Internet access for installing Python packages

The monitoring modules use Windows-specific interfaces. Run the agent on Windows rather than on the Linux-hosted Streamlit dashboard.

### 2. Clone the repository

\`\`\`powershell
git clone https://github.com/Sravankumar63/Windows-Service-Process-Monitoring-Agent.git
cd Windows-Service-Process-Monitoring-Agent
\`\`\`

### 3. Create and activate a virtual environment

\`\`\`powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
\`\`\`

If PowerShell blocks activation for the current session, run:

\`\`\`powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\\.venv\\Scripts\\Activate.ps1
\`\`\`

### 4. Install the Windows agent dependencies

\`\`\`powershell
python -m pip install --upgrade pip
python -m pip install -r requirements-windows.txt
\`\`\`

The Windows requirements file contains the packages used by the monitoring agent and its tests: \`psutil\`, \`pywin32\` and \`pytest\`.

## Running the monitoring agent

From the repository root, run:

\`\`\`powershell
python main.py
\`\`\`

The main controller starts each of the 11 stages in order, prints module output, records execution events and displays a final execution summary. A successful run reports each stage as \`SUCCESS\`; a failed stage is reported as \`FAILED\`, and later stages are skipped.

### Run individual utilities

Display and validate the collected process tree:

\`\`\`powershell
python modules/process_tree.py
\`\`\`

Create or compare a baseline:

\`\`\`powershell
python modules/baseline_manager.py
\`\`\`

The baseline manager presents an interactive choice:

1. Create a baseline.
2. Compare current inventories with the saved baseline.

The baseline and comparison files are written to:

- \`logs/baseline.json\`
- \`logs/baseline_comparison.json\`

Run the pytest test file:

\`\`\`powershell
python -m pytest tests/test_process_detector.py -v
\`\`\`

The recorded process-detector test run completed with **5 passed tests**.

## Generated report and results

The main report is:

\`\`\`text
logs/final_security_report.json
\`\`\`

It contains four top-level areas:

| Report section | Information |
|---|---|
| \`report_generated_at\` | Report generation timestamp |
| \`inventory_summary\` | Process, service and startup inventory totals |
| \`detection_summary\` | Finding counts produced by the analysis modules |
| \`alert_summary\` | Consolidated alert count and severity totals |
| \`baseline_comparison\` | Baseline comparison information when available |

### Recorded final integrated run

The following values are from the project's recorded final integrated execution. Counts can differ on another Windows machine or on a later run.

| Measure | Recorded result |
|---|---:|
| Processes collected | 304 |
| Windows services collected | 297 |
| Registry startup entries | 9 |
| Startup-folder entries | 3 |
| Integrated stages successful | 11 |
| Integrated stages failed | 0 |
| Integrated stages skipped | 0 |
| Consolidated alerts | 7 |
| High / Medium / Low / Unknown | 0 / 7 / 0 / 0 |

The 7 consolidated alerts were classified as Medium severity in that run. These are configured rule-based indicators that should be reviewed in context.

## Streamlit report dashboard

The Streamlit dashboard is a companion interface for viewing the JSON report generated by the Windows agent. It displays:

- Process, service and startup inventory totals.
- Detection counts by analysis module.
- Consolidated alert totals by severity.
- Baseline comparison additions and removals when those sections are present.
- The complete uploaded JSON report for inspection.

### Run the dashboard locally

Install the dashboard dependencies:

\`\`\`powershell
python -m pip install -r requirements.txt
\`\`\`

Start Streamlit:

\`\`\`powershell
streamlit run streamlit_app.py
\`\`\`

### Load a report into the dashboard

1. Run the Windows monitoring agent with \`python main.py\`.
2. Open the repository's \`logs\` directory in File Explorer.
3. Locate \`final_security_report.json\`.
4. Open the Streamlit dashboard.
5. Use the **Upload final_security_report.json** file uploader.
6. Select the report from the \`logs\` directory.
7. The dashboard will display the uploaded report instead of the bundled demonstration data.

The repository contains \`sample_data/final_security_report.json\` so the dashboard can show an example before a user uploads a report. The interface labels this as demonstration data; it is not a live scan of the dashboard host.

**Windows/Linux separation:** the monitoring agent requires Windows-specific APIs and must run on the Windows endpoint. A hosted Streamlit dashboard runs separately and only visualizes the JSON report supplied to it. It does not remotely inspect a visitor's computer, execute the Windows agent, or perform remediation.

## Configuration

Detection indicators are maintained in:

\`\`\`text
config/rules.json
\`\`\`

The configuration includes:

- Parent-child process combinations to check, with a severity and description for each configured rule.
- Process names configured for blocking/allow-list review.
- Suspicious executable path keywords used by the unauthorized-process detector.

Review and test any rule changes on a controlled Windows system before relying on the resulting findings.

## Limitations and interpretation

- The agent monitors the Windows endpoint on which it is executed; it is not a centralized enterprise endpoint-management platform.
- Some process or service metadata may be unavailable because of Windows permissions, protected processes or system state.
- Executable signature verification is not performed by the current process inventory collector; the inventory records \`signature_status\` as \`not_checked\`.
- Rule-based matches can produce false positives and require analyst review.
- Baseline additions or removals identify changes, not necessarily malicious activity.
- The project does not automatically terminate processes, disable services, delete files, remove malware or apply remediation.
- The Streamlit dashboard is a report viewer and does not perform live Windows endpoint collection.

## Project context

This project was developed as part of a cybersecurity internship with **Unified Mentor**.

---

<div align="center">

**Windows Service & Process Monitoring Agent**

*Collect · Analyze · Compare · Consolidate · Report*

</div>
