# Windows Service & Process Monitoring Agent

A Python-based Windows endpoint monitoring project that collects system inventory, performs rule-based security checks, consolidates findings, and produces structured JSON reports. A Streamlit dashboard is included to review the generated report in a browser.

## Project Overview

Windows endpoints run many processes, services, and startup entries. Reviewing these components manually can be time-consuming. This project provides a modular approach to collecting that information and identifying configured indicators that may require further investigation.

The monitoring logic is designed to run on a Windows machine. The Streamlit component is a report viewer: it visualizes report data produced by the Windows agent and does not independently inspect the computer hosting the browser.

## Capabilities

The Windows monitoring agent is designed to:

- Enumerate running processes and collect available process metadata.
- Build process trees and examine parent-child relationships.
- Identify unauthorized or potentially suspicious processes using configured rules.
- Perform executable-path security checks.
- Collect and audit Windows service information.
- Collect startup entries from relevant registry locations and startup folders.
- Create and compare process, service, and startup baselines.
- Consolidate detection results into structured alerts.
- Record execution information and generate a consolidated JSON report.

Detection results are rule-based indicators. They require investigation and should not be interpreted as proof of compromise.

## Architecture

1. **Windows endpoint collection** — process, service, and startup inventory is collected on Windows.
2. **Analysis and detection** — dedicated modules examine process relationships, executable paths, service configurations, and startup entries.
3. **Baseline comparison** — saved inventories are compared to identify changes.
4. **Alert management and reporting** — findings are consolidated and written to structured output files.
5. **Streamlit dashboard** — the generated JSON report is presented as inventory metrics, detection summaries, alert severity totals, and baseline information.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Monitoring and analysis logic |
| Windows 11 | Target endpoint and development environment |
| psutil | Process information collection |
| pywin32 | Windows service and system interface access |
| PowerShell | Windows command execution and inspection |
| JSON | Inventory, alert, and report data |
| pytest | Automated testing |
| Streamlit | Security report dashboard |
| pandas | Dashboard data handling |

## Windows Agent Execution

Run the monitoring agent from its project directory on the Windows endpoint. The integrated execution command is:

```powershell
python main.py
```

The agent generates its report under:

```text
logs/final_security_report.json
```

The standalone report generator can also be run with:

```powershell
python .\modules\report_generator.py
```

The Windows agent relies on Windows-specific functionality. It is not intended to run as a Windows scanner inside a Linux-hosted dashboard environment.

## Streamlit Report Dashboard

The dashboard displays information from a `final_security_report.json` file, including:

- Process, service, and startup inventory totals.
- Detection counts by module.
- Consolidated alerts by severity.
- Baseline comparison information, when included in the report.
- The complete JSON report for inspection.

### Run the dashboard locally

Use Python 3.10 or later in the dashboard environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run streamlit_app.py
```

### Upload a report to the dashboard

1. Run the Windows monitoring agent on the Windows endpoint using `python main.py`.
2. Open the project folder in File Explorer.
3. Open the `logs` folder.
4. Locate `final_security_report.json`.
5. Open the Streamlit dashboard in your browser.
6. Under **Upload final_security_report.json**, click **Upload**.
7. Select the `final_security_report.json` file from the `logs` folder.
8. The dashboard refreshes and displays the uploaded report instead of the bundled demonstration data.

Upload the final JSON report only. Do not upload the entire project folder, `.venv`, or unrelated log files. Review the report before uploading it to a hosted dashboard because security reports may contain machine-specific details such as usernames, process names, and file paths.

### Demonstration data

The repository includes `sample_data/final_security_report.json` for demonstrating the dashboard layout. The dashboard labels this as sample data. It is not a live scan and should not be presented as a newly collected endpoint result.

## Repository Contents

```text
.
├── README.md
├── requirements.txt
├── streamlit_app.py
└── sample_data/
    └── final_security_report.json
```

**Repository status:** The current repository contains the Streamlit report dashboard and demonstration report. The full Windows agent source modules (`main.py` and the `modules/` directory) still need to be added to this repository for a complete, independently cloneable source-code project.

## Limitations

- The Windows agent must run on a Windows endpoint to access Windows process, service, and startup information.
- The Streamlit dashboard displays uploaded report data; it does not remotely execute the agent.
- The dashboard does not provide automatic remediation or malware removal.
- Rule-based findings may require manual validation and do not establish that a system is compromised.
- A baseline difference indicates a system change, not necessarily malicious activity.
