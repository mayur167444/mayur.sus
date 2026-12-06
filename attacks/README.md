# 🧪 mayur.sus — Safe Lab Test Scripts

## 1. Overview

This directory contains harmless, controlled test scripts for the mayur.sus SOC lab.

The scripts help verify local connectivity and prepare a harmless YARA test sample.

They do not perform real attacks or use malware.

## 2. Available Scripts

| Script | Purpose |
|---|---|
| network_simulation.sh | Checks localhost connectivity and a local HTTP service |
| ssh_test.sh | Checks whether the local Cowrie test port is reachable |
| malware_test.sh | Creates a harmless text marker and attempts YARA detection |

## 3. Usage

Run these commands from the project root:

```bash
bash attacks/network_simulation.sh
bash attacks/ssh_test.sh
bash attacks/malware_test.sh
```

## 4. Test Details

### Network Connectivity

- Checks ICMP connectivity to `127.0.0.1`.
- Checks for an HTTP response on localhost port `8080`.
- Does not scan external hosts.

### SSH Honeypot Connectivity

- Checks localhost port `2222`.
- Does not attempt authentication.
- Does not generate malicious SSH activity.

### Harmless YARA Test

- Creates `test_samples/safe_test.txt`.
- Writes the marker `MAYUR_SUS_TEST_MARKER`.
- Attempts to match the project YARA rule.
- Does not download or execute malware.

## 5. Safety Restrictions

- Tests use localhost only.
- No real malware is used.
- No external targets are scanned.
- No unauthorized access is attempted.
- Honeypot and management services must remain isolated.
- Run tests only on systems you own or are authorized to administer.

## 6. Validation Limitations

These scripts are basic test utilities, not complete attack simulations.

A successful localhost connectivity check does not prove that Suricata, Wazuh or Cowrie has detected and recorded an event.

Actual detection validation requires:

1. The relevant security tool to be installed and configured.
2. The test service or monitoring component to be running.
3. Logs or alerts to be generated.
4. The resulting event to be inspected.

Operational detection testing is pending.

---

**Project status:** Safe test scripts are prepared. End-to-end SOC detection validation remains pending.