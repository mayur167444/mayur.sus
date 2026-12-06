# ⚙️ mayur.sus — Installation Guide

## 1. Overview

This guide describes local development setup and deployment considerations for the mayur.sus educational SOC lab.

The FastAPI backend, SQLite storage, and React dashboard are implemented. Installation scripts are provided as starting points and require validation in the target deployment environment.

**Do not treat a successful script syntax check as proof of successful installation.**

## 2. Recommended Deployment Environment

Ubuntu Linux is the primary deployment target for the central SOC environment.

Recommended components:

- Ubuntu Linux server or virtual machine.
- Git.
- Python 3.
- Node.js and npm for dashboard development.
- Internet connection for package installation.
- Administrative privileges for system package installation.
- Sufficient CPU, memory and storage.

### Hardware considerations

Wazuh all-in-one deployment requires significant resources.

Before installation, consult the official [Wazuh Quickstart Guide](https://documentation.wazuh.com/current/quickstart.html).

Do not assume that a development laptop has sufficient resources to run the complete SOC stack.

## 3. Project Setup

Clone or copy the mayur.sus project into the selected development environment.

```bash
git clone <YOUR_REPOSITORY_URL>
cd mayur.sus
```

Replace `<YOUR_REPOSITORY_URL>` with the actual Git repository URL.

## 4. Available Installation Scripts

The current installation scripts are maintained in the `scripts/` directory.

| Script | Purpose | Intended OS |
|---|---|---|
| install_wazuh.sh | Wazuh all-in-one installation | Ubuntu |
| install_suricata.sh | Suricata installation | Ubuntu |
| install_yara_clamav.sh | YARA and ClamAV | Ubuntu/Debian |
| install_osquery.sh | osquery package installation | Ubuntu/Debian |
| install_cowrie.sh | Cowrie setup | Ubuntu/Debian |
| install_caldera.sh | MITRE CALDERA setup | Ubuntu/Debian |

**Important limitations:**

- These scripts are not universal Windows or macOS installers.
- The osquery installer expects the package to be available in configured repositories.
- Cowrie configuration and runtime compatibility require further validation.
- The Wazuh script downloads and invokes the official installation script.
- The Wazuh installer must only be used after checking hardware and deployment requirements.

## 5. Dashboard Setup

The dashboard is built using React and Vite.

From the project root:

```bash
cd dashboard
npm install
npm run build
```

To start the local development server:

```bash
npm run dev
```

The development server is configured to listen on `127.0.0.1:5173`.

**Current capability:** The dashboard connects to the FastAPI backend and displays metrics, events, alerts, incidents, endpoint and honeypot views, reports, and integration-related controls. Actual event visibility depends on the relevant tools being installed, configured, and running.

## 6. Configuration Files

Project configuration templates are maintained in:

```text
configs/
├── cowrie/
├── osquery/
├── suricata/
└── wazuh/
```

These are project templates, not necessarily complete standalone configurations.

Before deployment:

- Review each template against the installed software version.
- Back up existing configuration files.
- Merge settings carefully into official configurations.
- Validate configurations using the relevant tool.
- Do not overwrite production or system configurations blindly.

## 7. Detection Rules

Project detection rules are stored in:

```text
rules/
├── suricata/
└── yara/
```

The repository includes:

- Local Suricata detection-rule drafts.
- A harmless YARA test-marker rule.

Rules must be validated against the installed tool versions before operational use.

## 8. Environment Checkers

Read-only environment checkers are available:

```text
installers/
├── windows/
│   └── check_environment.ps1
├── macos/
│   └── check_environment.sh
└── linux/
    └── check_environment.sh
```

These scripts inspect system information and available development/security tools.

They do not install or configure security software.

## 9. Installation and Validation Status

| Component | Current Status |
|---|---|
| Project structure | Created |
| Dashboard dependencies | Installed locally |
| Backend API implementation | Implemented; final regression pending |
| Dashboard production build | Previously verified; final build check pending |
| Bash syntax checks | Passed locally |
| Environment checkers | Partially validated |
| Security-tool installation | Pending |
| Wazuh live deployment | Pending |
| Integration code and automated tests | Implemented for supported integrations; live validation is environment-dependent |
| Full end-to-end validation across all integrations | Pending |

## 10. Safety Requirements

- Use an isolated lab environment.
- Keep honeypot services restricted to the lab.
- Never expose management interfaces publicly.
- Use harmless test files for detection demonstrations.
- Only perform authorized security testing.
- Never commit passwords, API keys or private keys.
- Review installation scripts before executing them.
- Back up existing configurations before making changes.

## 11. Final Validation

A component should only be marked operational after completing the relevant checks:

1. Installation verification.
2. Configuration validation.
3. Service health checks.
4. Event collection verification.
5. Detection-rule testing.
6. Dashboard integration testing.

A script passing `bash -n` confirms Bash syntax only. It does not verify installation, configuration correctness or runtime functionality.

---

**Project status:** Installation and operational validation are pending.
