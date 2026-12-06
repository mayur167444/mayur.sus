# 🔍 mayur.sus — Detection Examples

This document describes implemented detection capabilities and planned demonstrations for the mayur.sus SOC lab.

These examples are intended for controlled, authorized testing in an isolated lab environment.

**Important:** Implementation, automated tests, and live demonstration are separate validation stages. A feature being implemented does not mean every deployment scenario has been validated.

## 1. ICMP Traffic Detection

**Tool:** Suricata

**Purpose:** Detect ICMP traffic, such as ping requests, in monitored network traffic.

**Rule message:**

```text
MAYUR.SUS ICMP Ping Detected
```

**Expected evidence:**

- Suricata alert containing the ICMP detection-rule message.
- Corresponding event details in the Suricata EVE JSON log, if configured.

**Note:** ICMP traffic is not inherently malicious.

## 2. HTTP Traffic Monitoring

**Tool:** Suricata

**Purpose:** Identify HTTP traffic in monitored network activity.

**Rule message:**

```text
MAYUR.SUS HTTP Traffic Detected
```

**Expected evidence:**

- HTTP-related Suricata alert.
- Relevant network event details.

**Note:** Normal HTTP traffic can trigger this rule.

## 3. SSH Connection Monitoring

**Tools:** Suricata and Cowrie

**Purpose:** Monitor SSH connection attempts in an isolated lab.

**Expected evidence:**

- Suricata alert for an SSH connection attempt targeting the configured port.
- Cowrie connection log, if the honeypot is running and receives the connection.

**Note:** Suricata network alerts and Cowrie application logs are separate sources. Their event formats remain separate, but both sources have ingestion paths into the mayur.sus backend.

## 4. DNS Query Detection

**Tool:** Suricata

**Purpose:** Identify DNS queries in monitored network traffic.

**Rule message:**

```text
MAYUR.SUS DNS Query Detected
```

**Expected evidence:**

- DNS-related Suricata alert.
- DNS event details, if EVE logging is configured.

**Note:** DNS queries are normal network activity and are not automatically suspicious.

## 5. YARA File Detection

**Tool:** YARA

**Test marker:**

```text
MAYUR_SUS_TEST_MARKER
```

**Rule name:**

```text
Mayur_SUS_Test_Detection
```

**Purpose:** Detect a harmless test string inside a sample file.

**Expected evidence:**

- YARA reports the matching rule name.
- The matching sample file is identified.

**Safety:** This test uses a harmless text marker, not malware.

## 6. Endpoint Monitoring

**Tool:** osquery

**Purpose:** Collect endpoint information on demand using allowlisted, read-only osquery queries.

Planned monitoring areas:

- Running processes.
- Listening network ports.
- Logged-in users.
- System information.

**Expected evidence:**

- Query results.
- Stored osquery inventory events available through the backend API and dashboard.

## 7. Antivirus Scanning

**Tool:** ClamAV

**Purpose:** Scan harmless test files and record antivirus scan results.

**Expected evidence:**

- Scan summary.
- Number of files scanned.
- Detection count, if any.

**Safety:** No real malware is required for this demonstration. A clean test file can be used to verify basic scanning functionality.

## 8. SOC Investigation

**Tool:** Wazuh

**Purpose:** Review collected security events and investigate relevant alerts.

Planned investigation workflow:

1. Identify an event.
2. Review the event timestamp and source.
3. Examine relevant event details.
4. Determine whether the activity is expected or suspicious.
5. Document the investigation findings.

**Expected evidence:**

- Wazuh security events.
- Relevant alert details.
- Investigation notes and screenshots.

## 9. Detection and Integration Status

| Demonstration | Status |
|---|---|
| ICMP detection | Rule drafted; testing pending |
| HTTP monitoring | Rule drafted; testing pending |
| SSH monitoring | Rule drafted; testing pending |
| DNS detection | Rule drafted; testing pending |
| YARA marker detection | Implemented and tested with a harmless marker |
| Endpoint inventory | Implemented; on-demand read-only queries tested |
| ClamAV clean-file scanning | Implemented; clean scan verified; detection demo pending |
| SOC investigation | Incident management and rule-based correlation implemented; full Wazuh deployment validation pending |

Additional screenshots, logs and repeatable end-to-end demonstration evidence will be added as deployment validation progresses.

---

**Important:** A network alert indicates matching traffic, not necessarily an attack. Security investigations must consider context before classifying activity as malicious.