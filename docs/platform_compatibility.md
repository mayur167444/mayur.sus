# Platform Compatibility — mayur.sus

## 1. Project Goal

mayur.sus aims to provide a modular Security Operations Center (SOC) lab using Windows, macOS and Linux endpoints wherever supported.

The project distinguishes between:

- **Platform support:** The software officially supports or provides an installation method for that operating system.
- **Project validation:** The component has actually been installed and tested as part of mayur.sus.

Platform support does not automatically mean project validation.

## 2. Supported Platforms

| Platform | Intended Role |
|---|---|
| Windows 10/11 | Endpoint monitoring and supported security tools |
| macOS Intel | Endpoint monitoring and supported tools |
| macOS Apple Silicon | Endpoint monitoring and supported tools |
| Ubuntu Linux | Primary SOC server and deployment target |
| Debian Linux | Supported Linux components |
| Other Linux distributions | Compatibility evaluated individually |

Exact operating-system versions and CPU architectures must be checked against the selected software release.

## 3. Component Compatibility

| Component | Windows | macOS | Linux |
|---|---|---|---|
| React Dashboard | Yes | Yes | Yes |
| FastAPI Backend | Yes | Yes | Yes |
| Wazuh Server | No native support | No native support | Yes |
| Wazuh Agent | Yes | Yes | Yes |
| Suricata | Available | Available | Yes |
| YARA | Yes | Yes | Yes |
| ClamAV | Available | Available | Yes |
| osquery | Yes | Yes | Yes |
| Cowrie | Not primary target | Conditional | Primary target |
| MITRE CALDERA Server | Not documented as supported | Yes | Yes |

**Important:**
- Wazuh server and Wazuh agent are separate components.
- Suricata and ClamAV availability does not guarantee identical features across platforms.
- Cowrie and CALDERA should initially be deployed in a supported Linux environment.
- The React dashboard is connected to the implemented FastAPI backend; local integration is implemented, while full cross-platform deployment validation remains pending.
- The table describes software platform availability, not successful installation or integration in this project.

## 4. Installation Architecture

Platform-specific environment checkers are maintained separately:

- Windows: PowerShell (`.ps1`)
- macOS: Bash (`.sh`)
- Linux: Bash (`.sh`)

Current environment-checker locations:

```text
installers/
├── windows/
│   └── check_environment.ps1
├── macos/
│   └── check_environment.sh
└── linux/
    └── check_environment.sh
```

The current security-tool installation scripts are maintained separately under:

```text
scripts/
```

**Current installer limitation:**

The existing installation scripts primarily target Ubuntu or Debian Linux, with some scripts restricted to Ubuntu. They are not universal Windows or macOS installers.

## 5. Deployment Architecture

The intended deployment uses a central Linux-based monitoring environment.

- Dashboard: React and Tailwind CSS.
- Backend: FastAPI API with SQLite event storage.
- SIEM: Wazuh server and indexer.
- Endpoint visibility: Wazuh agents where deployed, plus on-demand read-only osquery inventory.
- Network monitoring: Suricata.
- File detection: YARA and ClamAV.
- Honeypot: Cowrie.
- Adversary emulation: MITRE CALDERA.

Windows and macOS systems can act as monitored endpoints when supported agents and tools are available.

The central monitoring server may run on a dedicated Linux machine or a supported virtual machine.

## 6. Hardware Considerations

Central SIEM components require significantly more resources than lightweight endpoint agents.

Before deployment, verify:

- CPU architecture compatibility.
- Available memory.
- Available storage.
- Operating-system version.
- Network connectivity between agents and the server.

Refer to the official [Wazuh Quickstart Requirements](https://documentation.wazuh.com/current/quickstart.html) before deploying an all-in-one Wazuh environment.

## 7. Testing Policy

Each supported platform will be validated separately.

Testing will include:

- Environment checks.
- Installation verification.
- Configuration validation.
- Service health checks.
- Detection-rule validation.
- Event collection.
- Dashboard and API integration.

Features that have not been tested will remain marked as planned or unverified.

## 8. Security

- Do not expose management interfaces publicly.
- Keep honeypots isolated from production networks.
- Use harmless test files for detection testing.
- Never run unauthorized attacks.
- Do not commit passwords, API keys or private keys.
- Restrict security services to trusted lab networks.

## 9. Official References

- [Wazuh Server and Agent Documentation](https://documentation.wazuh.com/current/installation-guide/index.html)
- [Suricata Downloads](https://suricata.io/download/)
- [YARA Documentation](https://yara.readthedocs.io/)
- [ClamAV Documentation](https://docs.clamav.net/)
- [osquery Documentation](https://osquery.readthedocs.io/)
- [Cowrie Installation Guide](https://docs.cowrie.org/en/stable/INSTALL.html)
- [MITRE CALDERA Installation Guide](https://caldera.readthedocs.io/en/stable/Installing-CALDERA.html)

---

**Project status:** Compatibility documentation is a planning reference. Actual support must be confirmed against the specific software release and validated in the lab.
