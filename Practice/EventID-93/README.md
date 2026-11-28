# EventID:93 – SOC146 – Phishing Mail Detected – Excel 4.0 Macros

## LetsDefend SOC Investigation Write-up

| Attribute | Details |
|---|---|
| Platform | LetsDefend |
| Alert ID | 93 |
| Rule Name | SOC146 - Phishing Mail Detected - Excel 4.0 Macros |
| Severity | High |
| Category | Email Security / Malware Analysis |
| MITRE ATT&CK | T1566 - Phishing |
| Investigation Result | True Positive |
| Case Status | Closed |

---

## 1. Alert Overview

The SOC received a high-severity alert indicating that a suspicious email containing an Excel 4.0 macro-enabled attachment had been detected.

### Alert Details

| Field | Value |
|---|---|
| Event ID | 93 |
| Event Time | 2021-06-13 14:13:28 (+03:00) |
| Sender | trenton@tritowncomputers.com |
| Recipient | lars@letsdefend.io |
| Sender IP | 24.213.228.54 |
| Email Subject | RE: Meeting Notes |
| Device Action | Allowed |
| Detection Rule | SOC146 - Phishing Mail Detected - Excel 4.0 Macros |
| Severity | High |

### Initial Assessment

The alert indicated a potentially malicious phishing email containing an Excel 4.0 macro attachment.

Excel 4.0 macros (XLM) are an older Excel macro technology that attackers can abuse to execute commands, download additional payloads and facilitate malware execution.

The investigation aimed to determine whether the email was malicious, whether the recipient opened the attachment, whether the endpoint communicated with malicious infrastructure, and whether containment was required.

---

## 2. Alert Ownership and Case Creation

**Steps:**

1. Navigate to the Monitoring module.
2. Locate alert ID `93`.
3. Click the Man+ icon to take ownership of the alert.
4. Verify that the alert moves from Main Channel to Investigate Channel.
5. Select Create Ticket.
6. Navigate to Case Management.
7. Open the newly created case.
8. Click Start Playbook.

The alert was successfully converted into a case, and the investigation playbook was initiated.

---

## 3. Email Investigation – Parse Email

**Module:** Email Security

The first playbook question asked:

**Are there attachments or URLs in the email?**

### Investigation Steps

Navigate to Email Security and apply the following filters:

| Filter | Value |
|---|---|
| Sender | trenton@tritowncomputers.com |
| Recipient | lars@letsdefend.io |
| Sender IP Address | 24.213.228.54 |

The following email was identified:

| Field | Value |
|---|---|
| Date | 2021-06-13 16:41:18 |
| Sender | trenton@tritowncomputers.com |
| Recipient | lars@letsdefend.io |
| Subject | RE: Meeting Notes |
| Action | Allowed |

### Email Content

> Hello! Please inspect your docs as one document that you can find through the attachment.

### Attachment Identified

```text
11f44531fb088d31307d87b01e8eabff
```

The email contained an attachment.

**Playbook Decision:** YES

---

## 4. Malware Analysis – Analyze URL/Attachment

**Module:** VirusTotal

The downloaded malware ZIP archive contained three files:

```text
research-1646684671.xls
iroto.dll
iroto1.dll
```

The Excel spreadsheet was uploaded to VirusTotal for analysis.

### VirusTotal Detection Results

| Attribute | Result |
|---|---|
| Detection Ratio | 40/61 |
| Threat Categories | Trojan, Downloader |
| Family Labels | X97M, Dloadr, Tioibesj |

The high detection ratio and malware classifications strongly indicated that the Excel attachment was malicious.

### File Hashes

**MD5**
```text
b775cd8be83696ca37b2fe00bcb40574
```

**SHA-1**
```text
60c8a9fdf2b24f8fb4913d4745a8557df5ff8e07
```

**SHA-256**
```text
1df68d55968bb9d2db4d0d18155188a03a442850ff543c8595166ac6987df820
```

### VirusTotal Behavior Analysis

The Behavior tab provided additional evidence, including suspicious process activity and HTTP requests.

These findings were reserved for correlation with the endpoint and network logs.

**Playbook Decision:** MALICIOUS

---

## 5. Email Delivery Verification

**Module:** Email Security

The playbook asked whether the email had been delivered to the recipient.

The alert details showed:

```text
Device Action: Allowed
```

The email was also checked in Email Security.

The relevant action was recorded as Allowed in the delivery investigation.

**Playbook Decision:** DELIVERED

**Note:** The opened email details also displayed an Action value of Deleted at one point. This discrepancy was retained as an observation rather than treating the two action fields as interchangeable.

---

## 6. Email Containment – Delete Malicious Email

**Module:** Email Security

Since the email was identified as malicious and had been allowed through the email security system, the next step was to remove it from the recipient's mailbox.

### Steps

1. Navigate to Email Security.
2. Locate the suspicious email.
3. Open the email details.
4. Click the Delete button in the upper-right corner.
5. Confirm the deletion by clicking Delete in the confirmation popup.
6. Return to Case Management.
7. Continue the playbook.

**Result:** The malicious email deletion action was completed.

---

## 7. Endpoint Investigation – Check If Someone Opened the Malicious File/URL

**Modules:** Endpoint Security and Log Management

The next objective was to determine whether the recipient had executed the malicious attachment or accessed the suspicious URLs.

### 7.1 Identify the Affected Endpoint

Navigate to Endpoint Security and search for the hostname associated with the recipient.

The following endpoint was identified:

| Attribute | Value |
|---|---|
| Hostname | LarsPRD |
| Domain | letsdefend.local |
| IP Address | 172.16.17.57 |
| Architecture | 64-bit |
| Operating System | Windows 10 |
| Primary User | Lars |
| Client/Server | Server |
| Last Login | 2021-06-13 17:17:53 |

### 7.2 Process Investigation

The endpoint process information was compared with the VirusTotal Behavior report.

A suspicious process was identified:

| Attribute | Value |
|---|---|
| Process | regsvr32.exe |
| Path | C:\Windows\System32\regsvr32.exe |
| MD5 | b0c2fa35d14a9fad919e99d9d75e1b9e |
| Size | 96 KB |
| Parent Process | excel.exe |

VirusTotal also reported the following process:

```text
C:\Windows\System32\regsvr32.exe
```

The parent process was Excel, which provided supporting evidence connecting the suspicious process activity to the malicious spreadsheet.

**Why is this suspicious?**

`regsvr32.exe` is a legitimate Windows utility used to register DLL components.

However, attackers can abuse it as a Living Off the Land Binary (LOLBin) to execute malicious code while using a legitimate Windows executable.

Relevant MITRE ATT&CK technique:

- T1218.010 – System Binary Proxy Execution: Regsvr32

### 7.3 Terminal History Investigation

The endpoint terminal history contained the following commands:

```cmd
10.06.2021 09:21  whoami
10.06.2021 09:22  ipconfig /all
10.06.2021 09:23  dir

13.06.2021 14:20  regsvr32.exe -s ../iroto.dll
13.06.2021 14:21  regsvr32.exe -s ../iroto1.dll
```

The two `regsvr32.exe` commands were particularly suspicious.

They attempted to register the DLL files extracted from the malware archive.

The `-s` parameter instructs regsvr32 to run silently without displaying dialog boxes.

The commands from June 10 were considered separate historical activity and were not automatically attributed to the June 13 incident.

**Important:** The `whoami` command only displays the current user identity. It does not independently establish administrator or SYSTEM privileges.

### 7.4 Network Investigation – Log Management

Navigate to Log Management and apply the following filter:

```text
Source Address = 172.16.17.57
```

Two suspicious proxy events were discovered.

**Network Event 1**

| Field | Value |
|---|---|
| Timestamp | 2021-06-13 16:50:10 |
| Source | 172.16.17.57:43633 |
| Destination | 188.213.19.81:443 |
| Process | excel.exe |
| Request Method | GET |
| Device Action | Allowed |

Request URL:

```text
https://nws.visionconsulting.ro/N1G1KCXA/dot.html
```

**Network Event 2**

| Field | Value |
|---|---|
| Timestamp | 2021-06-13 16:50:38 |
| Source | 172.16.17.57:45235 |
| Destination | 192.232.219.67:443 |
| Process | excel.exe |
| Request Method | GET |
| Device Action | Allowed |

Request URL:

```text
https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html
```

### 7.5 Correlation with VirusTotal

The VirusTotal Behavior tab contained the following HTTP requests:

```http
GET https://nws.visionconsulting.ro:443/N1G1KCXA/dot.html 200

GET https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html 200
```

The same URLs were observed in the endpoint proxy logs.

This correlation provided strong evidence that the affected endpoint communicated with infrastructure also contacted by the malicious sample during sandbox analysis.

Both endpoint requests were allowed.

**Playbook Decision:** OPENED

---

## 8. Endpoint Containment

**Module:** Endpoint Security

Since the endpoint showed evidence of suspicious execution and outbound communication, containment was required.

### Steps

1. Navigate to Endpoint Security.
2. Search for the affected endpoint `LarsPRD`.
3. Open its endpoint details.
4. Locate the Containment toggle under Action.
5. Enable Containment.
6. Confirm the action by selecting Change.
7. Return to Case Management.
8. Continue the playbook.

**Result:** The containment action was enabled for the affected endpoint.

Endpoint containment is intended to isolate a compromised machine from normal network communication and limit further malicious activity.

Note that containment does not remove malware or establish that the endpoint has been fully remediated.

---

## 9. Add Artifacts – IOC Collection

The next playbook stage required collecting the indicators associated with the incident.

The following artifacts were added:

| Value | Comment | Type |
|---|---|---|
| trenton@tritowncomputers.com | Attacker Email | E-mail Sender |
| b775cd8be83696ca37b2fe00bcb40574 | Malicious File | MD5 Hash |
| https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html | Possibly malicious payload download | URL Address |
| https://nws.visionconsulting.ro/N1G1KCXA/dot.html | Possibly malicious payload download | URL Address |

### Additional Indicators Identified

| Indicator | Value |
|---|---|
| Sender IP | 24.213.228.54 |
| Destination IP 1 | 188.213.19.81 |
| Destination IP 2 | 192.232.219.67 |
| SHA-1 | 60c8a9fdf2b24f8fb4913d4745a8557df5ff8e07 |
| SHA-256 | 1df68d55968bb9d2db4d0d18155188a03a442850ff543c8595166ac6987df820 |
| Affected Host | LarsPRD |
| Affected IP | 172.16.17.57 |

The additional indicators were documented for future threat hunting and correlation.

---

## 10. Analyst Note and Case Closure

After completing the investigation and response actions:

1. Proceed to the Analyst Note card.
2. Enter the investigation findings.
3. Continue to Review & Submit.
4. Select True Positive.
5. Click Confirm & Close.

### Final Verdict

**TRUE POSITIVE**

The investigation confirmed that the email contained a malicious Excel attachment, the affected endpoint showed suspicious DLL registration activity through `regsvr32.exe`, and the endpoint accessed URLs matching the malicious sample's VirusTotal behavior.

The malicious email was deleted, endpoint containment was enabled, and relevant indicators were collected.

The case was successfully closed as True Positive.

---

## 11. MITRE ATT&CK Mapping

| Technique ID | Technique Name | Evidence |
|---|---|---|
| T1566 | Phishing | Malicious email delivered to the recipient |
| T1566.001 | Spearphishing Attachment | Malicious Excel attachment |
| T1218.010 | System Binary Proxy Execution: Regsvr32 | Suspicious regsvr32.exe activity |
| T1204.002 | User Execution: Malicious File | Evidence consistent with execution of the malicious spreadsheet |

These mappings describe the observed and suspected attack behaviors; they do not independently establish every stage of the attack.

---

## 12. Final Incident Assessment

### Attack Summary

The incident involved a phishing email disguised as a meeting-related message. The email contained a malicious Excel spreadsheet detected by multiple antivirus engines.

The attachment was associated with suspicious Excel macro activity and DLL registration commands through the legitimate Windows utility `regsvr32.exe`.

Endpoint proxy logs revealed two outbound HTTPS requests matching URLs observed in VirusTotal's behavior analysis.

The affected endpoint was identified as `LarsPRD`, and containment was enabled through Endpoint Security.

### Response Actions

- Identified and investigated the phishing email.
- Analyzed the Excel attachment using VirusTotal.
- Identified suspicious process execution.
- Correlated endpoint network traffic with sandbox behavior.
- Deleted the malicious email.
- Enabled endpoint containment.
- Collected relevant indicators of compromise.
- Classified the incident as True Positive.
- Closed the case.

### Further Recommended Actions

For a complete real-world incident response, additional investigation should include:

- Static and dynamic analysis of the Excel attachment and both DLL files.
- Identification of any additional downloaded payloads.
- Investigation of registry modifications and persistence mechanisms.
- Examination of related endpoint process and network telemetry.
- Scope assessment across other organizational endpoints.
- Malware removal and endpoint remediation.
- Verification before restoring network connectivity.

---

## Conclusion

This investigation demonstrated a complete phishing incident triage workflow using LetsDefend.

The most important investigative skills practiced were email analysis, malware identification, Windows process investigation, LOLBin detection, network traffic correlation, IOC collection and endpoint containment.

**Final Result: TRUE POSITIVE**

**Platform: LetsDefend SOC Simulator**

**Alert: SOC146 – Phishing Mail Detected – Excel 4.0 Macros**