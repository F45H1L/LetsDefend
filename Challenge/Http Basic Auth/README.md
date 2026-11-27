# HTTP Basic Auth.

## 📌 Challenge Overview

**Platform:** LetsDefend
**Link:** https://app.letsdefend.io/challenge/http-basic-auth
**Challenge:** HTTP Basic Auth.
**Category:** Network Forensics / Packet Analysis
**Tool:** Wireshark / Tshark
**File:** `webserver.em0.pcap`

### Objective

Analyze the provided PCAP (Packet Capture) file to investigate a suspected attack, identify server information, inspect HTTP requests, and recover credentials transmitted through HTTP Basic Authentication.

---

## 🛠️ Tools Required

- Wireshark
- Tshark (optional)
- Linux terminal
- Base64 decoder

---

## 🔍 Investigation Steps

### 1. Open the PCAP File

Open the provided capture file in Wireshark:

```bash
wireshark webserver.em0.pcap
```

Alternatively, use the terminal to inspect the capture:

```bash
tshark -r webserver.em0.pcap
```

### 2. Count HTTP GET Requests

Apply the following Wireshark display filter:

```wireshark
http.request.method == "GET"
```

Count the matching packets to determine the total number of HTTP GET requests.

**Finding:** 5 HTTP GET requests.

### 3. Identify the Server Operating System

Apply the following filter:

```wireshark
http.response
```

Select an HTTP response packet and inspect the response headers.

Look for the `Server` header.

Example:

```http
Server: Apache/2.2.15 (FreeBSD) DAV/2 mod_ssl/2.2.15 OpenSSL/0.9.8n
```

**Finding:** FreeBSD.

### 4. Identify the Web Server Software and Version

Inspect the same HTTP Server response header.

**Finding:**

- Web Server: Apache
- Version: 2.2.15

### 5. Identify the OpenSSL Version

The OpenSSL version is also disclosed in the Server response header.

**Finding:** OpenSSL 0.9.8n.

### 6. Identify the Client User-Agent

Inspect the HTTP request headers and locate the `User-Agent` field.

Example:

```http
User-Agent: Lynx/2.8.7rel.1 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/0.9.8n
```

**Finding:**

```text
Lynx/2.8.7rel.1 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/0.9.8n
```

### 7. Recover Basic Authentication Credentials

Apply the following display filter:

```wireshark
http.authorization
```

Inspect the HTTP request and locate the Authorization header.

Example:

```http
Authorization: Basic d2ViYWRtaW46VzNiNERtMW4=
```

The value following `Basic` is Base64 encoded.

Copy the encoded value and decode it using the Linux terminal:

```bash
echo 'd2ViYWRtaW46VzNiNERtMW4=' | base64 -d
```

Decoded output:

```text
webadmin:W3b4Dm1n
```

The output follows this format:

```text
username:password
```

**Finding:**

- Username: `webadmin`
- Password: `W3b4Dm1n`

---

## ✅ Challenge Answers

| Question                      | Answer                                                     |
| ----------------------------- | ---------------------------------------------------------- |
| Number of HTTP GET requests   | 5                                                          |
| Server Operating System       | FreeBSD                                                    |
| Web Server Software           | Apache                                                     |
| Web Server Version            | 2.2.15                                                     |
| OpenSSL Version               | 0.9.8n                                                     |
| Client User-Agent             | Lynx/2.8.7rel.1 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/0.9.8n |
| Basic Authentication Username | webadmin                                                   |
| Basic Authentication Password | W3b4Dm1n                                                   |

---

## 🚨 Security Observations

1. **Cleartext Credential Exposure:** HTTP Basic Authentication encodes credentials using Base64, which does not provide encryption.
2. **Information Disclosure:** Server response headers expose software versions and operating system details.
3. **Outdated Software:** Apache 2.2.15 and OpenSSL 0.9.8n are obsolete software versions.
4. **Credential Interception:** An attacker with access to network traffic could capture and decode Basic Authentication credentials transmitted over unencrypted HTTP.

## 🔐 Recommendations

- Use HTTPS with modern TLS configurations.
- Avoid transmitting authentication credentials over plain HTTP.
- Upgrade outdated web server and OpenSSL versions.
- Minimize unnecessary server information disclosed through HTTP headers.
- Implement secure authentication mechanisms and strong credential management.

---

## 📚 Key Learnings

- Analyzing HTTP traffic using Wireshark.
- Applying display filters to identify HTTP requests.
- Extracting server information from HTTP response headers.
- Identifying client applications through User-Agent headers.
- Understanding HTTP Basic Authentication.
- Decoding Base64-encoded authentication credentials.
- Recognizing security risks associated with unencrypted HTTP traffic.

---

**Challenge Status:** Completed ✅

**Category:** Network Forensics | HTTP Traffic Analysis | Credential Exposure