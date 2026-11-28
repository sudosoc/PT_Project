# 4. Format for Documenting Discovered Services

## 4.1 Principle
Every discovered service is recorded in the **same structure**, so results can be compared, filtered, exported to any format, and prioritized.

## 4.2 Service Record Fields

| Field | Description | Example |
|---|---|---|
| `finding_id` | Unique ID, format `SVC-NNN` | SVC-004 |
| `host` | IP address | 192.168.223.132 |
| `hostname` | Name if resolved | metasploitable |
| `port` | Port number | 21 |
| `protocol` | tcp or udp | tcp |
| `state` | open, closed, filtered, open\|filtered | open |
| `service` | Service name from Nmap | ftp |
| `product` | Product name | vsftpd |
| `version` | Version string | 2.3.4 |
| `banner` | Raw banner (truncated to 200 characters) | 220 (vsFTPd 2.3.4) |
| `banner_source` | nmap, netcat, python-socket | python-socket |
| `os_guess` | OS detected for the host | Linux 2.6.X |
| `cvss_score` | Highest CVSS v3.1 base score of matched CVEs (empty if none) | 9.8 |
| `cve_ids` | Matched CVE identifiers | CVE-2011-2523 |
| `cve_source` | online, offline or both | both |
| `risk` | CVSS v3.1 severity: Critical, High, Medium, Low, None | Critical |
| `exposure_flags` | Cleartext protocol, legacy/trust-based, unnecessary exposure, end-of-life | Cleartext protocol |
| `risk_reason` | Why this rating was given | CVE-2011-2523 (backdoor in this release) |
| `recommendation` | Suggested action | Disable or upgrade the service |
| `evidence` | File proving the finding | evidence/04_services.xml |
| `scan_time` | UTC timestamp | 2026-11-23T10:15:00Z |

## 4.3 Host Record Fields

| Field | Description |
|---|---|
| `host` | IP address |
| `mac` | MAC address and vendor |
| `status` | up / down |
| `os_guess` | OS fingerprint and accuracy |
| `open_tcp` | Count of open TCP ports |
| `open_udp` | Count of open UDP ports |
| `highest_risk` | Highest severity among its services |

## 4.4 Report Table (human readable)

| ID | Host | Port/Proto | Service | Product and Version | CVSS | Severity | CVEs | Exposure flags |
|---|---|---|---|---|---|---|---|---|
| SVC-001 | 192.168.223.132 | 21/tcp | ftp | vsftpd 2.3.4 | 9.8 | Critical | CVE-2011-2523 | Cleartext protocol |
| SVC-002 | 192.168.223.132 | 23/tcp | telnet | Linux telnetd | n/a | None | none matched | Cleartext protocol |

## 4.5 Machine-readable format (JSON)

```json
{
  "finding_id": "SVC-001",
  "host": "192.168.223.132",
  "port": 21,
  "protocol": "tcp",
  "state": "open",
  "service": "ftp",
  "product": "vsftpd",
  "version": "2.3.4",
  "banner": "220 (vsFTPd 2.3.4)",
  "banner_source": "python-socket",
  "cvss_score": 9.8,
  "cve_ids": ["CVE-2011-2523"],
  "cve_source": "both",
  "risk": "Critical",
  "exposure_flags": ["Cleartext protocol"],
  "risk_reason": "CVE-2011-2523, backdoor in this release",
  "recommendation": "Remove or upgrade; block port 21 if not needed",
  "evidence": "evidence/04_services.xml",
  "scan_time": "2026-11-23T10:15:00Z"
}
```

## 4.6 Output Formats Supported by the Tool

| Format | Purpose |
|---|---|
| JSON | Raw structured data, input to other tools |
| CSV | Quick filtering and import |
| XLSX | Sheets: Summary, Hosts, Services, Risks, Recommendations |
| HTML | Styled, self-contained report for the browser |
| PDF | Final printable report |
| Markdown | Version control and documentation |

The user picks one or several formats per run (for example `--format html,pdf,xlsx` or `--format all`).

## 4.7 Evidence Naming Convention
`evidence/<NN>_<stage>.<ext>`, for example `evidence/02_tcp_full.xml`, and screenshots as `evidence/screenshots/<NN>_<description>.png`.
