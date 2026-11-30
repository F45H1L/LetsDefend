# MSHTML – CVE-2021-40444 | LetsDefend Challenge

## Overview

This challenge investigates malicious Microsoft Office documents associated with the **2021 MSHTML Zero-Day vulnerability (CVE-2021-40444)**.

The objective was to examine four suspicious Office documents, identify malicious external references, extract Indicators of Compromise (IOCs), and determine the vulnerability exploited.

**Platform:** LetsDefend  
**Category:** Malware Analysis / Digital Forensics  
**Vulnerability:** CVE-2021-40444  
**Focus:** Office Document Analysis, OLE Relationships, IOC Extraction, XML Decoding

---

## Objectives

- Analyze suspicious Microsoft Word documents.
- Examine external relationships in OOXML documents.
- Identify malicious IP addresses and domains.
- Decode obfuscated XML attributes.
- Understand the exploitation technique associated with CVE-2021-40444.

## Lab Environment

**Operating System:** Kali Linux / LetsDefend Remote Machine

### Tools Used

| Tool | Purpose |
|---|---|
| `oledump.py` | Analyze OLE structures and streams |
| `oletools` | Inspect Office documents and embedded objects |
| `zipdump.py` | Examine ZIP-based Office containers |
| `unzip` | Extract Office document contents |
| `file` | Identify file formats |
| `Python 3` | Parse XML and decode encoded relationships |
| `grep` | Search for suspicious strings |

---

## Investigation

### 1. Identify Document Formats

Started by navigating to the challenge directory and identifying the file formats.

```bash
cd /root/Desktop/ChallengeFiles
ls -lah
file *
```

The output identified three Microsoft OOXML documents and one document with a `.doc` extension that was also an OOXML container.

This distinction was important because the file extension alone did not accurately represent the actual document format.

### 2. Analyze Employees_Contact_Audit_Oct_2021.docx

Extracted the document's relationship file:

```bash
unzip -p Employees_Contact_Audit_Oct_2021.docx \
word/_rels/document.xml.rels
```

Identified a suspicious external OLE relationship:

```xml
<Relationship
Id="rId5"
Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject"
Target="mhtml:http://175.24.190.249/note.html!x-usc:http://175.24.190.249/note.html"
TargetMode="External"/>
```

**Finding:**

- Relationship ID: `rId5`
- Relationship Type: `oleObject`
- External IP: `175.24.190.249`
- Resource: `/note.html`

**Malicious IP:** `175.24.190.249`

### 3. Analyze Employee_W2_Form.docx

Extracted the document relationships:

```bash
unzip -p Employee_W2_Form.docx \
word/_rels/document.xml.rels
```

Found the following suspicious relationship:

```xml
<Relationship
Id="rId6"
Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject"
Target="mhtml:arsenal.30cm.tw:1212/word.html!x-usc:arsenal.30cm.tw:1212/word.html"
TargetMode="External"/>
```

**Finding:**

- Relationship ID: `rId6`
- Relationship Type: `oleObject`
- External Domain: `arsenal.30cm.tw`
- Port: `1212`
- Resource: `/word.html`

**Malicious Domain:** `arsenal.30cm.tw`

### 4. Analyze Work_From_Home_Survey.doc

Initially attempted to analyze the document using `oledump.py`:

```bash
python3 ~/Desktop/Tools/oledump.py Work_From_Home_Survey.doc
```

The tool returned:

```text
Warning: no OLE file was found inside this ZIP container (OPC)
```

This indicated that the file was actually an OOXML/OPC container despite its `.doc` extension.

Extracted its relationship file:

```bash
unzip -p Work_From_Home_Survey.doc \
word/_rels/document.xml.rels
```

The suspicious relationship was obfuscated using HTML decimal character references.

Example:

```xml
&#109;&#104;&#116;&#109;&#108;&#58;
```

These encoded characters represent:

```text
mhtml:
```

#### Decode the XML Relationships

Used Python's built-in XML parser to automatically decode the character references.

```python
import zipfile
import xml.etree.ElementTree as ET

f = "Work_From_Home_Survey.doc"

with zipfile.ZipFile(f) as z:
    data = z.read("word/_rels/document.xml.rels")

root = ET.fromstring(data)

for rel in root:
    target = rel.attrib.get("Target", "")
    if "mhtml:" in target:
        print("[+] Relationship:", rel.attrib["Id"])
        print("[+] Decoded Target:", target)
```

Output:

```text
[+] Relationship: rId15
[+] Decoded Target: mhtml:http://trendparlye.com/wiki0509.html!x-usc:http://trendparlye.com/wiki0509.html
```

**Finding:**

- Relationship ID: `rId15`
- External Domain: `trendparlye.com`
- Resource: `/wiki0509.html`

**Malicious Domain:** `trendparlye.com`

### 5. Analyze income_tax_and_benefit_return_2021.docx

Extracted the relationship file:

```bash
unzip -p income_tax_and_benefit_return_2021.docx \
word/_rels/document.xml.rels
```

Identified the suspicious external relationship:

```xml
<Relationship
Id="rId6"
Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject"
Target="mhtml:http://hidusi.com/e8c76295a5f9acb7/side.html!x-usc:http://hidusi.com/e8c76295a5f9acb7/side.html"
TargetMode="External"/>
```

**Finding:**

- Relationship ID: `rId6`
- Relationship Type: `oleObject`
- External Domain: `hidusi.com`
- Resource: `/e8c76295a5f9acb7/side.html`

**Malicious Domain:** `hidusi.com`

---

## Indicators of Compromise (IOCs)

| File | Malicious Indicator | Type |
|---|---|---|
| Employees_Contact_Audit_Oct_2021.docx | `175.24.190.249` | IP Address |
| Employee_W2_Form.docx | `arsenal.30cm.tw` | Domain |
| Work_From_Home_Survey.doc | `trendparlye.com` | Domain |
| income_tax_and_benefit_return_2021.docx | `hidusi.com` | Domain |

### Common URL Pattern

The malicious relationships followed this general pattern:

```text
mhtml:http://domain/path.html!x-usc:http://domain/path.html
```

This pattern is associated with the MSHTML exploitation technique used in CVE-2021-40444.

---

## Vulnerability Analysis

### CVE-2021-40444 – Microsoft MSHTML Remote Code Execution

CVE-2021-40444 is a remote code execution vulnerability affecting Microsoft's MSHTML engine.

Attackers could craft malicious Office documents containing external references that triggered MSHTML to process attacker-controlled content.

The exploitation chain could involve:

1. A victim opens a malicious Office document.
2. The document triggers MSHTML to process an external MHTML reference.
3. Malicious content is retrieved from an attacker-controlled server.
4. A malicious ActiveX control is loaded.
5. The vulnerability can lead to remote code execution.

**Security Impact:** Remote Code Execution (RCE)

**MITRE ATT&CK Mapping:**
- Initial Access – T1566.001 (Spearphishing Attachment)
- Execution – T1203 (Exploitation for Client Execution)

---

## Key Takeaways

- Learned to inspect OOXML-based Office documents using ZIP utilities.
- Identified suspicious external OLE relationships in document XML.
- Extracted malicious IP addresses and domains from external references.
- Understood how HTML decimal character references can obfuscate malicious URLs.
- Used Python XML parsing to decode and extract hidden indicators.
- Learned about the exploitation technique associated with CVE-2021-40444.

## Conclusion

Successfully investigated four suspicious Microsoft Office documents and extracted their malicious external indicators.

The investigation demonstrated how Office document relationships can reveal suspicious external resources and how XML parsing can help uncover obfuscated indicators during malware analysis.

**Challenge:** LetsDefend – MSHTML  
**Result:** All five investigation questions answered.