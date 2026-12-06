# MAYUR.SUS — SOC Dashboard

## 1. Overview

MAYUR.SUS is a React-based SOC dashboard connected to a FastAPI backend, providing security-event visibility, incident management, YARA scanning and reporting.

It is built using React, Vite, Tailwind CSS and Lucide React.

**Current status:** The dashboard is connected to the local FastAPI backend and displays recorded security events.

## 2. Technologies

- React — User interface
- Vite — Development server and build tool
- Tailwind CSS — Styling
- Lucide React — Icons

## 3. Dashboard Interface

The current interface includes:

- Security overview and summary cards
- Network monitoring section
- Endpoint monitoring section
- Honeypot monitoring section
- Detection tool status indicators
- Recent security events section
- Sidebar navigation layout

These are currently frontend interface elements. The dashboard integrates with the local backend and displays recorded security events.

## 4. Implemented Features

- Security alert summaries
- Network event monitoring
- Endpoint activity monitoring
- Honeypot event monitoring
- Detection tool health status
- Recent security event listing
- Event investigation and analysis

## 5. Security Event Sources

| Component | Implemented capability |
|---|---|
| Wazuh | Security alerts and endpoint events |
| Suricata | Network detection alerts |
| osquery | On-demand, read-only endpoint inventory |
| Cowrie | SSH honeypot events |
| YARA | File detection results |
| ClamAV | Antivirus scan results |

## 6. Backend Integration

The implemented backend API provides:

- Collect events from supported security tools.
- Normalize incoming event formats.
- Provide structured data to the dashboard.
- Support alert filtering and investigation.
- Supply metrics for dashboard summaries.

The backend provides event ingestion, metrics, YARA scanning and incident-management APIs.

## 7. Development Setup

From the project root, run:

```bash
cd dashboard
npm install
npm run dev
```

The Vite development server is configured to use:

```text
http://127.0.0.1:5173
```

To create a production build:

```bash
npm run build
```

## 8. Current Validation Status

- React dashboard: Completed
- Tailwind CSS integration: Completed
- Dependencies installation: Completed
- Production build: Successfully verified locally
- Functional navigation: Implemented
- Backend API: Implemented
- Recorded security event display: Implemented
- Authentication: Pending
- End-to-end validation: Pending

## 9. Security Considerations

- Keep future backend services restricted to the lab environment.
- Do not expose management interfaces publicly.
- Authentication and authorization must be implemented before wider deployment.
- Never display credentials, API keys or other secrets in the dashboard.

---

**Project status:** React dashboard and FastAPI backend integration implemented for the educational local SOC lab.

## Implemented Modules

- Alerts and security event review
- Incident correlation and status management
- YARA file scanning and custom rule management
- Network and honeypot event views
- Endpoint discovery from recorded event IPs and on-demand osquery inventory
- Security reports and CSV export
- Lab Settings and system diagnostics

## Implementation Notes

- Incident correlation is rule-based, not machine-learning-based.
- Cowrie automatic ingestion requires the COWRIE_LOG_PATH environment variable.
- Snort and Suricata log ingestion use configured paths and explicit API calls.
- Wazuh adapter, reader and ingestion components are implemented; live Wazuh deployment remains unvalidated on this machine.
- osquery provides on-demand, read-only endpoint inventory.
- ClamAV scanning integration is implemented; availability depends on the local ClamAV installation and virus definitions.
- Authentication is not confirmed as implemented.
