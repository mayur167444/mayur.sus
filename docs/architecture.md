# 🏗️ mayur.sus — SOC Architecture

## 1. Project Overview

mayur.sus is an educational, modular Security Operations Center (SOC) lab designed for security monitoring, threat detection, log analysis, endpoint visibility, network monitoring and controlled adversary emulation.

The project aims to combine open-source security tools into a centralized monitoring and investigation environment.

**Note:** This document describes the implemented application architecture and its current deployment limitations. Automated tests cover the implemented integrations; live operation depends on each tool being installed, configured, and running.

## 2. Security Components

| Component | Role |
|---|---|
| Wazuh | SIEM and security event monitoring |
| Suricata | Network intrusion detection |
| YARA | Pattern-based file detection |
| ClamAV | Antivirus scanning |
| osquery | On-demand, read-only endpoint inventory |
| Cowrie | SSH honeypot |
| MITRE CALDERA | Controlled adversary emulation |
| React + Vite | SOC dashboard interface |

## 3. Planned Architecture

```text
                    MAYUR.SUS SOC LAB
                           |
          +----------------+----------------+
          |                |                |
       Network          Endpoint         Honeypot
          |                |                |
      Suricata          osquery           Cowrie
          |                |                |
      Network           System            SSH
      Alerts            Events            Events
          |                |                |
          +----------------+----------------+
                           |
                      Wazuh SIEM
                           |
                    Event Processing
                           |
                  Backend / REST API
                           |
                    SOC Dashboard
                           |
                 Security Investigation
                           |
                    Reports & Analysis


              ADDITIONAL DETECTION TOOLS

                 YARA          ClamAV
                   |              |
              File Pattern    Antivirus
               Detection       Scanning


                 MITRE CALDERA
               Controlled Simulation
```

*The diagram is a conceptual overview. Actual ingestion paths differ by integration: some are API-triggered, while Cowrie can be ingested automatically when configured.*

## 4. Data Collection

The planned lab will collect security information from:

- Network traffic and Suricata alerts.
- Endpoint processes and system information through osquery.
- SSH connection activity through Cowrie.
- File pattern detection results through YARA.
- Antivirus scan results through ClamAV.
- Security events and agent information through Wazuh.

Collection is implemented through integration-specific readers, API-triggered ingestion, and configured background ingestion services. Availability depends on the relevant tool and log path.

## 5. Planned Detection Workflow

1. Generate controlled and authorized test activity.
2. Collect relevant security events.
3. Process and normalize event data.
4. Identify suspicious patterns.
5. Review alerts through the SIEM and dashboard.
6. Investigate relevant events.
7. Document findings and prepare reports.

## 6. Backend and Dashboard

The FastAPI backend acts as the integration layer between supported security tools, SQLite event storage, and the React dashboard.

Expected responsibilities:

- Retrieve supported security events.
- Normalize event formats.
- Provide dashboard API endpoints.
- Display security metrics and alert information.
- Support investigation and reporting workflows.

The React + Vite dashboard connects to the FastAPI APIs and displays metrics, events, alerts, incidents, endpoint inventory, honeypot activity, and reports. Data visibility depends on configured integrations.

## 7. Deployment Strategy

Components will be deployed according to their operating-system compatibility and hardware requirements.

The project includes platform-specific environment checkers and installation-script drafts.

Deployment will prioritize:

- Isolated lab environments.
- Restricted management interfaces.
- Local-only honeypot access during initial testing.
- Supported operating systems and architectures.
- Sufficient memory and storage for SIEM components.

## 8. Security Boundaries

This project focuses on monitoring, detection and investigation.

It does not currently implement automated firewall blocking, IP banning or active response. Active response is outside the scope of this SOC project.

All adversary emulation and testing must be conducted in an isolated, authorized environment.

## 9. Implementation Status

| Area | Status |
|---|---|
| Project structure | Implemented |
| Configuration templates | Available |
| Detection rules | Implemented and tested |
| Installation scripts | Available; platform-dependent |
| Environment checkers | Locally tested on macOS |
| FastAPI backend | Implemented |
| SQLite event storage | Implemented |
| React SOC dashboard | Implemented |
| Snort event ingestion | Implemented; API-triggered |
| Suricata event ingestion | Implemented; API-triggered |
| Cowrie event ingestion | Implemented; automatic when configured |
| YARA scanning and custom rules | Implemented |
| Alert and incident management | Implemented |
| Wazuh adapter and ingestion components | Implemented; live deployment pending |
| ClamAV scanning integration | Implemented |
| osquery inventory integration | Implemented; on-demand and read-only |
| Database backup and restore helper | Implemented and tested |
| Rule-based event correlation | Implemented |
| Reports and CSV export | Implemented |
| Backend automated tests | Implemented; final regression count to be verified |
| Authentication and authorization | Not implemented |
| Further end-to-end validation | Remaining |

**Important:** Cowrie automatic ingestion requires `COWRIE_LOG_PATH`. Snort and Suricata ingestion requires configured log paths and explicit API calls. Wazuh ingestion components require a configured Wazuh alert log; live Wazuh deployment has not been validated on this machine. osquery inventory is collected on demand using read-only queries. Incident correlation is rule-based, not machine learning.

---

**mayur.sus — Stay Sus. Detect Threats.**
