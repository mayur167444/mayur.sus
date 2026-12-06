# mayur.sus — Platform Environment Checkers

## 1. Overview

This directory contains read-only environment checkers for Windows, macOS and Linux.

These scripts collect basic system information and identify available development and security tools.

**Important:** Environment checkers do not install, configure or modify software.

## 2. Supported Platforms

- Windows 10/11 — Environment checker
- macOS — Environment checker (Intel and Apple Silicon)
- Linux — Environment checker

Actual SOC tool support depends on the operating system, architecture, software version and vendor availability.

## 3. Directory Structure

```text
installers/
├── windows/
│   └── check_environment.ps1
├── macos/
│   └── check_environment.sh
├── linux/
│   └── check_environment.sh
└── README.md
```

## 4. Running Environment Checkers

### Windows

Open PowerShell from the project root:

```powershell
.\installers\windows\check_environment.ps1
```

### macOS

Run from the project root:

```bash
bash installers/macos/check_environment.sh
```

### Linux

Run from the project root:

```bash
bash installers/linux/check_environment.sh
```

## 5. Installation Scripts

Actual security-tool installation scripts are maintained separately in the `scripts/` directory.

| Script | Intended platform |
|---|---|
| install_wazuh.sh | Ubuntu |
| install_suricata.sh | Ubuntu |
| install_yara_clamav.sh | Ubuntu/Debian |
| install_osquery.sh | Ubuntu/Debian |
| install_cowrie.sh | Ubuntu/Debian |
| install_caldera.sh | Ubuntu/Debian |

These scripts are installation drafts and have not yet undergone operational deployment testing.

Windows and macOS security-tool installers are not currently provided.

## 6. Important Notes

- Environment checkers are diagnostic tools, not installers.
- Linux installation scripts have distribution-specific requirements.
- Software availability depends on OS version, architecture and vendor support.
- Not every SOC component supports every platform.
- Review official documentation before installing security tools.
- Validate configurations before starting services.

## 7. Validation Status

| Component | Current status |
|---|---|
| Windows environment checker | Hosted validation pending |
| macOS environment checker | Executed successfully |
| Linux environment checker | Bash syntax checked |
| Linux installation scripts | Bash syntax checked; runtime testing pending |
| Windows installers | Not implemented |
| macOS installers | Not implemented |

## 8. Security

- Only install and test security tools on systems you own or are authorized to administer.
- Keep honeypots and management interfaces isolated from public networks.
- Do not execute unauthorized attack simulations.
- Do not install or execute real malware for testing.

---

**Project status:** Cross-platform environment checkers are implemented. Linux installation scripts are prepared, but operational validation remains pending.