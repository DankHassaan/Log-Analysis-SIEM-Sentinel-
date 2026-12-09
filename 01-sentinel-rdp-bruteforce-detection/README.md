# Project 1: End-to-End RDP Brute-Force Detection & Incident Response (Microsoft Sentinel + Defender XDR)

## 1. Problem Investigated
Public-facing Windows servers with exposed Remote Desktop Protocol (RDP, port 3389) are frequent targets for credential stuffing and brute-force attacks. The objective of this project was to ingest live Windows Security telemetry into **Microsoft Sentinel**, build a custom correlation rule to detect brute-force attempts followed by a successful compromise, triage the resulting incident in the **Microsoft Defender XDR** unified portal, and build a monitoring dashboard.

## 2. Tools & Technologies Used
* **SIEM / XDR:** Microsoft Sentinel & Microsoft Defender Portal
* **Log Collection:** Azure Monitor Agent (AMA) & Data Collection Rules (DCR)
* **Query Language:** Kusto Query Language (KQL)
* **Target Environment:** Azure Windows Server 2022 VM (`vm-win-victim01`)
* **Frameworks:** MITRE ATT&CK (`T1110` Brute Force, `T1078` Valid Accounts)

## 3. Lab Architecture & Log Ingestion
1. Deployed a Windows Server 2022 virtual machine in Azure (`Australia East`) with RDP enabled.
2. Configured a Data Collection Rule (`dcr-win-sec-events`) using the **Windows Security Events via AMA** connector to forward all Security Event IDs (`4624`, `4625`, `4688`) to the Log Analytics workspace.
3. Simulated a credential brute-force attack consisting of 10 failed RDP authentication attempts (`Event ID 4625`) followed by a successful authentication (`Event ID 4624`) and post-compromise enumeration commands (`whoami /all`, `net user`, `ipconfig /all`).

![Data Collection Rule Status](images/01-dcr-setup.png)

## 4. Threat Hunting & Detection Engineering (KQL)

### Initial Log Triage Query
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4624, 4625)
| project TimeGenerated, EventID, Activity, Account, Computer, IpAddress, LogonType
| sort by TimeGenerated desc
```
![Raw Authentication Logs](images/02-raw-kql-logs.png)

### Custom Scheduled Analytics Rule (`RDP Brute Force Followed by Successful Login`)
To eliminate noise from isolated failed logins, I engineered a correlation rule that triggers only when **5 or more failed logons (`4625`)** are followed by a **successful logon (`4624`)** on the same host, mapped to **Account**, **Host**, and **IP** entities:

```kql
let FailedLogons = SecurityEvent
| where TimeGenerated > ago(15m)
| where EventID == 4625
| summarize FailedAttempts = count(), FirstFailure = min(TimeGenerated), LastFailure = max(TimeGenerated) by Computer;
let SuccessLogons = SecurityEvent
| where TimeGenerated > ago(15m)
| where EventID == 4624
| where LogonType in (2, 3, 10)
| project SuccessTime = TimeGenerated, IpAddress, TargetAccount = Account, Computer;
FailedLogons
| where FailedAttempts >= 5
| join kind=inner (SuccessLogons) on Computer
| where SuccessTime >= FirstFailure
| project FirstFailure, LastFailure, SuccessTime, Computer, TargetAccount, IpAddress, FailedAttempts
```
![Analytics Rule Configuration](images/03-analytics-rule.png)

## 5. Incident Triage & SIEM Dashboard
* **Incident Queue & Attack Story:** Triaged the triggered High-severity incident in the unified Defender portal, validating the compromise path across the external IP, target account (`socadmin`), and host (`vm-win-victim01`).
* **SIEM Monitoring Workbook:** Built a custom Sentinel Workbook visualizing failed vs. successful logon trends over time alongside top targeted accounts.

![Incident Queue](images/04-defender-incidents.png)
![Attack Story Graph](images/05-investigation-graph.png)
![Sentinel Workbook Dashboard](images/06-sentinel-workbook.png)

## 6. Key Takeaways & Detection Tuning Lessons
* **Handling NLA Telemetry Gaps:** Windows Network Level Authentication (NLA) often omits the source `IpAddress` field on `Event ID 4625` records while populating it on `Event ID 4624`. Correlating on `Computer` with time-window ordering (`SuccessTime >= FirstFailure`) prevented false negatives caused by null IP fields.
* **Preventing Alert Fatigue:** During testing, running a 4-hour lookback window on a 5-minute schedule generated 36 duplicate incidents for the same attack cluster. Aligning the schedule (`15m` frequency / `15m` lookback) and enabling alert grouping resolved duplicate alerting.

---

# Formal SOC Incident Report

| Field | Details |
| :--- | :--- |
| **Incident ID** | INC-001 (Simulated Exercise) |
| **Incident Title** | RDP Brute Force Followed by Successful Login |
| **Severity** | High |
| **Status** | Closed — True Positive (Authorized Simulation) |
| **Affected Asset** | `vm-win-victim01` (Windows Server 2022) |
| **Compromised Account** | `socadmin` |
| **Source IP Address** | `[Insert Your Public IP]` |
| **MITRE ATT&CK Mapping** | TA0006 Credential Access (`T1110`), TA0001 Initial Access (`T1078`) |

### Executive Summary
On `[Insert Date]`, Microsoft Sentinel triggered a High-severity alert indicating a successful RDP logon to `vm-win-victim01` immediately following a burst of failed authentication attempts. Investigation confirmed a brute-force password guessing sequence followed by interactive access and local reconnaissance commands.

### Investigation Timeline (UTC)
* **`[HH:MM:SS]`** — Initial failed RDP logon (`Event ID 4625`) detected against `vm-win-victim01`.
* **`[HH:MM:SS]`** — Burst of 10 consecutive failed logon attempts (`Event ID 4625`) recorded within `< 2 minutes`.
* **`[HH:MM:SS]`** — Successful interactive/network logon (`Event ID 4624`) authenticated as `socadmin` from `[Your Public IP]`.
* **`[HH:MM:SS]`** — Post-authentication reconnaissance executed (`whoami /all`, `net user`, `ipconfig /all`).
* **`[HH:MM:SS]`** — Custom Sentinel analytics rule triggered High-severity incident; analyst triaged entities and confirmed compromise path.

### Findings & Root Cause
1. **Exposed Management Port:** TCP port `3389` (RDP) was exposed directly to the public internet without Network Security Group (NSG) IP restrictions or a VPN/Bastion jump host.
2. **Lack of Account Lockout Policy:** Repeated failed password attempts were not blocked by a strict account lockout threshold, allowing the attacker to continue guessing until finding valid credentials.

### Recommended Remediation Actions
1. **Immediate Containment:** Reset credentials for `socadmin`, revoke active RDP sessions, and isolate `vm-win-victim01` if unauthorized activity is suspected.
2. **Network Hardening:** Remove public internet access (`0.0.0.0/0`) to TCP `3389` via Azure Network Security Groups; require **Azure Bastion** or a corporate VPN for administrative access.
3. **Identity Hardening:** Enforce Multi-Factor Authentication (MFA), configure Windows Account Lockout policies (e.g., lock account for 15 minutes after 5 failed attempts), and disable default administrator account names.

