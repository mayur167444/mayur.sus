# Project Status — mayur.sus

## 1. Project Overview

mayur.sus is an educational Security Operations Center (SOC) monitoring,
detection, and investigation lab.

**Tagline:** Stay Sus. Detect Threats.

The project focuses on collecting, normalizing, monitoring, and investigating
security events in an isolated and authorized lab environment.

## 2. Backend and Integrations

- [x] Finalize backend architecture
- [x] Implement FastAPI backend
- [x] Implement SQLite database initialization and event storage
- [x] Implement normalized security event ingestion and listing APIs
- [x] Implement severity filtering and dashboard metrics API
- [x] Implement database health check
- [x] Implement and test SQLite database backup and restore helper
- [x] Connect React dashboard to backend APIs
- [x] Implement API security middleware
- [x] Implement Snort event normalization and ingestion
- [x] Implement Suricata EVE JSON normalization, log reader, and ingestion
- [x] Implement Cowrie event normalization and ingestion
- [x] Implement conditional automatic Cowrie log ingestion
- [x] Implement Wazuh alert normalization and ingestion components
- [x] Implement ClamAV scanning and detection event integration
- [x] Implement on-demand, read-only osquery query service, normalization, and ingestion
- [x] Implement YARA file scanning and custom rule management
- [x] Implement rule-based alert correlation
- [x] Implement incident management APIs and dashboard interface
- [x] Implement integration health-check API
- [x] Implement automated backend and security tests

## 3. Dashboard

- [x] Implement React-based SOC dashboard
- [x] Implement dashboard metrics and event views
- [x] Implement alert search and filtering
- [x] Implement incident management interface
- [x] Implement network and endpoint views
- [x] Implement honeypot monitoring view
- [x] Implement YARA rule management interface
- [x] Implement ClamAV scan interface
- [x] Implement osquery endpoint inventory interface
- [x] Implement reports and CSV export
- [x] Implement lab settings and diagnostics

## 4. Integration Notes and Limitations

- **Snort:** Event ingestion is triggered through configured API endpoints.
- **Suricata:** EVE JSON ingestion is triggered through configured API endpoints.
- **Cowrie:** Automatic log ingestion requires `COWRIE_LOG_PATH`.
- **Wazuh:** Alert reader, adapter, and ingestion components are implemented.
  A configured Wazuh alert log path is required for ingestion. Live Wazuh deployment has not been validated on the current machine.
- **ClamAV:** File scanning integration is implemented and requires the
  ClamAV executable and virus definitions.
- **osquery:** Read-only query and endpoint inventory integration is implemented
  and requires the osquery executable.
- **YARA:** File scanning and custom rule management are implemented and
  require the Python YARA module.

Implementation availability does not necessarily mean an integration is
configured, running, or verified end-to-end on every machine.

Authentication and authorization are not currently implemented.

## 5. Security Scope

- Monitoring, detection, and investigation only.
- Designed for isolated, authorized educational lab use.
- No automated IP banning, firewall blocking, or active response.
- Use harmless test files and controlled lab-generated events.

## 6. Remaining Work

- [ ] Complete end-to-end validation of all integrations
- [ ] Verify live event ingestion for each configured source
- [ ] Improve integration status visibility in the dashboard
- [ ] Review authentication and authorization requirements
- [ ] Perform final documentation and security review
