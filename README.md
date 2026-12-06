# 🕵️ mayur.sus

### Stay Sus. Detect Threats. 🔥

A modular, hands-on Security Operations Center (SOC) lab built around open-source cybersecurity tools.

## 📌 About

**mayur.sus** is an educational cybersecurity project focused on security monitoring, threat detection, endpoint visibility, network analysis, honeypot monitoring and controlled adversary simulation.

The goal is to bring multiple security tools together into a practical mini SOC environment with centralized security visibility and investigation capabilities.

The project includes a FastAPI backend, SQLite event storage, and a React-based SOC dashboard with security event ingestion and investigation capabilities.

## 🎯 Objectives

- Monitor network traffic using Suricata.
- Detect suspicious network activity.
- Monitor endpoint processes and connections.
- Perform file pattern detection using YARA.
- Scan files using ClamAV.
- Capture SSH activity using Cowrie.
- Centralize security events using Wazuh.
- Display security information through a SOC dashboard.
- Document security investigations and detection results.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Wazuh | SIEM and security monitoring |
| Suricata | Network intrusion detection |
| YARA | Pattern-based file detection |
| ClamAV | Antivirus scanning |
| osquery | Endpoint monitoring |
| Cowrie | SSH honeypot |
| React + Vite | SOC dashboard interface |
| GitHub Actions | Automated script validation |

## 🏗️ Architecture

```text
Network Traffic ──> Suricata ──┐
                               |
Endpoint Activity -> osquery ──┤
                               |
SSH Activity ─────> Cowrie ────┤
                               |
File Scanning ────> YARA ──────┤
                               |
Antivirus Scan ───> ClamAV ────┤
                               |
                               v
                         Ingestion & Normalization
                               |
                               v
                    Backend / Event Processing
                               |
                               v
                       SOC Dashboard

                 Controlled Simulation
```

*Architecture overview: security tools feed normalized events into the backend and dashboard.*

## 📊 Dashboard

The project includes a React + Vite dashboard connected to the FastAPI backend.

Current dashboard features:
- SOC dashboard interface.
- Dark-themed interface.

**Current capability:** The dashboard presents backend metrics, security events, alerts, incidents, endpoint and honeypot views, and reports.

### 📸 Dashboard Screenshots

| SOC Dashboard | Security Alerts |
|---|---|
| ![Dashboard](screenshots/dashboard.jpg) | ![Alerts](screenshots/alerts.jpg) |

| Incident Management | Network Monitoring |
|---|---|
| ![Incidents](screenshots/incidents.jpg) | ![Network](screenshots/network.jpg) |

| Endpoint Monitoring | Cowrie Honeypot |
|---|---|
| ![Endpoints](screenshots/endpoints.jpg) | ![Honeypot](screenshots/honeypot.jpg) |

## 📂 **Project Structure**

```text
mayur.sus/
├── .github/
│   └── workflows/
├── attacks/
├── backend/
│   ├── app/
│   │   ├── adapters/
│   │   ├── api/
│   │   ├── core/
│   │   ├── db/
│   │   ├── rules/
│   │   │   └── yara/
│   │   ├── schemas/
│   │   └── services/
│   └── tests/
├── configs/
│   ├── cowrie/
│   ├── osquery/
│   ├── suricata/
│   └── wazuh/
├── dashboard/
│   └── src/
├── docs/
├── installers/
│   ├── linux/
│   ├── macos/
│   └── windows/
├── rules/
│   ├── snort/
│   ├── suricata/
│   └── yara/
├── scripts/
├── screenshots/
├── .gitignore
├── LICENSE
└── README.md
```

## 🧪 Lab Demonstrations

1. ICMP traffic detection.
2. HTTP traffic monitoring.
3. SSH connection monitoring.
4. Harmless YARA marker detection.
5. Endpoint process monitoring.
6. Antivirus scanning.
7. Security event investigation.

Demonstrations should be performed in an isolated, authorized lab environment.

## ⚙️ Setup and Documentation

- [Installation Guide](docs/installation.md)
- [Architecture](docs/architecture.md)
- [Platform Compatibility](docs/platform_compatibility.md)
- [Detection Examples](docs/detection_examples.md)
- [Dashboard Documentation](docs/dashboard.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Project Status](docs/project_status.md)

## 🔐 Safety

This project is intended for educational purposes and authorized security testing only.

- Use isolated lab environments.
- Restrict honeypot access to the lab.
- Never expose management interfaces publicly.
- Use harmless test samples.
- Do not scan or attack unauthorized systems.
- Keep management services restricted to trusted lab networks.
- Do not use real malware for demonstration purposes.

## 📊 Development Status

**Current phase:** Implemented educational SOC lab prototype.

Implemented capabilities:

- FastAPI backend with SQLite event storage.
- React, Vite and Tailwind CSS SOC dashboard.
- Security event ingestion components for Snort, Suricata, Cowrie and Wazuh.
- Conditional automatic Cowrie log ingestion.
- YARA file scanning, custom rule management and ClamAV scanning.
- Security alerts and rule-based incident correlation.
- Incident investigation and status management.
- Network, endpoint and honeypot event views.
- Security reports with CSV export.
- osquery endpoint inventory, Lab Settings and system diagnostics.
- Backend test suite: 221 tests passed.
- Dashboard production build verified.

Integration notes:

- Cowrie automatic ingestion requires `COWRIE_LOG_PATH`.
- Snort and Suricata ingestion is triggered through configured API endpoints.
- Endpoint inventory is collected through osquery.
- Incident correlation uses rule-based logic, not machine learning.

Remaining work:

- Complete end-to-end validation of configured integrations.
- Further end-to-end validation.
- Deployment hardening before any wider use.
- Final demonstration and documentation evidence.

The project is designed for an isolated educational lab. A configured component should only be considered operational after successful testing.

## 👨‍💻 Author

**Mayur**

## 📄 License

This project is licensed under the MIT License.

See [LICENSE](LICENSE).

---

**Stay Sus. Detect Threats. 🕵️**
