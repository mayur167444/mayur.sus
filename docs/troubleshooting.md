# 🛠️ mayur.sus — Troubleshooting Guide

## 1. General Troubleshooting

Before investigating a component-specific issue:

- Confirm that you are in the correct project directory.
- Verify that the required software is installed.
- Check the operating-system and architecture requirements.
- Review configuration file paths.
- Check file and directory permissions.
- Inspect application and service logs.
- Verify available memory and disk space.

Useful commands:

```bash
uname -a
df -h
free -h
```

**Note:** The `free` command is generally available on Linux. On macOS, use:

```bash
sysctl -n hw.memsize
df -h /
```

## 2. Suricata

### Possible issues

- Invalid YAML configuration.
- Incorrect rule file path.
- Unsupported network interface.
- Missing or invalid detection rules.
- No traffic visible on the monitored interface.
- EVE logging not configured.

### Recommended checks

Check the installed version:

```bash
suricata --version
```

Validate the configuration using the appropriate configuration file:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

Check available network interfaces:

```bash
ip link
```

Review Suricata logs:

```bash
sudo journalctl -u suricata --no-pager -n 50
```

**Note:** The commands and configuration paths may differ across operating systems and installations. Configuration validation does not guarantee that traffic monitoring is working.

## 3. Wazuh

### Possible issues

- Manager service not running.
- Agent connectivity failure.
- Incorrect configuration.
- Insufficient system resources.
- Indexer or dashboard connectivity problems.

### Recommended checks

Check service status:

```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard
```

Review manager logs:

```bash
sudo tail -n 50 /var/ossec/logs/ossec.log
```

Check available resources:

```bash
free -h
df -h
```

**Note:** Service names and log paths depend on the installed deployment. These checks are intended for a Linux-based Wazuh installation.

## 4. YARA

### Possible issues

- Invalid rule syntax.
- Incorrect sample file path.
- Missing test marker.
- YARA executable unavailable.

### Recommended checks

Check the installed version:

```bash
yara --version
```

Run the project test:

```bash
yara rules/yara/suspicious_file.yar test_samples/safe_test.txt
```

Check whether the sample exists:

```bash
ls -l test_samples/
```

Expected rule name:

```text
Mayur_SUS_Test_Detection
```

**Note:** The test uses a harmless text marker, not malware.

## 5. ClamAV

### Possible issues

- Outdated virus database.
- Scanner unavailable.
- Permission errors.
- Database update failures.

### Recommended checks

Check the scanner version:

```bash
clamscan --version
```

Check the database updater:

```bash
freshclam --version
```

Scan a harmless test file:

```bash
clamscan test_samples/safe_test.txt
```

Review ClamAV service status where applicable:

```bash
sudo systemctl status clamav-daemon
```

**Note:** Database updates and daemon configuration must be reviewed separately. Do not assume that a successful scan means the daemon is running.

## 6. osquery

### Possible issues

- Invalid JSON configuration.
- SQL query syntax errors.
- Logging directory permission problems.
- Scheduled queries not executing.

### Recommended checks

Validate the project configuration:

```bash
python3 -m json.tool configs/osquery/osquery.conf
```

Check the installed version:

```bash
osqueryi --version
```

Start the interactive shell:

```bash
osqueryi
```

Example query:

```sql
SELECT pid, name FROM processes LIMIT 10;
```

The mayur.sus osquery integration runs allowlisted, read-only queries on demand. Check the backend response and application logs if inventory collection fails.

## 7. Cowrie

### Possible issues

- Port already in use.
- Invalid configuration.
- Missing Python dependencies.
- Virtual environment not activated.
- Honeypot service not running.

### Recommended checks

Check whether the configured port is listening:

```bash
lsof -nP -iTCP:2222 -sTCP:LISTEN
```

Check Cowrie installation environment:

```bash
cd cowrie-lab && source cowrie-env/bin/activate
python --version
```

Review Cowrie logs:

```bash
ls -lah cowrie-lab/var/log/cowrie/
```

**Safety:** Keep the honeypot restricted to localhost or an isolated lab network. Never expose it publicly during initial testing.

## 8. MITRE CALDERA

### Possible issues

- Missing Python dependencies.
- Plugin initialization errors.
- Port conflicts.
- Insufficient system resources.
- Incorrect installation directory.

### Recommended checks

Check the virtual environment:

```bash
source ~/mayur-sus-tools/caldera/.calderavenv/bin/activate
python --version
```

Verify the repository directory:

```bash
ls -la ~/mayur-sus-tools/caldera/
```

Review application logs and startup output according to the installed CALDERA version.

**Safety:** Keep the CALDERA server and its management interface restricted to the isolated lab environment.

## 9. Dashboard

### Possible issues

- npm dependencies missing.
- Vite development server fails to start.
- Production build errors.
- Incorrect project directory.

### Recommended checks

Enter the dashboard directory:

```bash
cd dashboard
```

Install dependencies:

```bash
npm install
```

Run the production build:

```bash
npm run build
```

Start the development server:

```bash
npm run dev
```

The development server is configured to listen on:

```text
http://127.0.0.1:5173
```

**Note:** The React dashboard connects to the FastAPI backend and displays stored events, metrics, alerts, incidents, and reports. If data is missing, verify that the backend is running and the relevant integration is configured.

## 10. GitHub Actions

### Possible issues

- Bash syntax validation failure.
- PowerShell parsing errors.
- Environment checker failure.
- YAML formatting issues.

### Recommended checks

Validate Bash scripts locally:

```bash
for directory in scripts installers/linux installers/macos attacks; do
    for file in "$directory"/*.sh; do
        [[ -f "$file" ]] || continue
        bash -n "$file" || exit 1
    done
done
```

Check the workflow YAML formatting:

```bash
ruby -e 'require "yaml"; YAML.load_file(".github/workflows/validate.yml"); puts "Workflow YAML syntax OK"'
```

**Note:** A generic YAML parser does not fully validate GitHub Actions workflow semantics. Hosted CI execution is required for actual workflow validation.

## 11. Resource and Performance Issues

If services fail because of insufficient resources:

- Check available memory.
- Check available disk space.
- Avoid running every SOC component simultaneously on limited hardware.
- Use a dedicated Linux VM or server when necessary.
- Review official hardware requirements before deployment.

## 12. Security Precautions

- Never expose management interfaces publicly.
- Keep honeypots isolated from production networks.
- Do not run unauthorized attack simulations.
- Do not download or execute real malware for testing.
- Avoid sharing logs containing credentials or sensitive information.
- Back up configurations before making changes.

## 13. Reporting New Issues

When documenting a new issue, record:

1. Component name and version.
2. Operating system and architecture.
3. Exact error message.
4. Relevant configuration.
5. Diagnostic commands executed.
6. Steps taken to reproduce the issue.
7. Verified solution, if available.

Do not mark an issue as resolved until the proposed solution has been tested successfully.

---

**Project status:** This guide contains general diagnostic procedures. Commands may require adjustment for the installed operating system and tool version; deployment-specific procedures remain subject to validation.
