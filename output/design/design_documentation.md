# Network Reconnaissance and Attack Surface Assessment - Design Documentation

*Authorized laboratory only: Kali Linux and Metasploitable 2.*


---

# 1. Laboratory Topology and Target Inventory

## 1.1 Purpose
This document describes the laboratory used for the reconnaissance project and lists every asset that belongs to it. All testing is performed **only** inside this network.

## 1.2 Laboratory Topology

```
                      Internet
                         |
              +----------+-----------+
              | VMware NAT gateway   |
              | 192.168.223.2        |
              +----------+-----------+
                         |
        VMnet8 (NAT) - 192.168.223.0/24 - DHCP enabled
        |                |                      |
 +------+-------+  +-----+---------------+  +---+---------------------+
 | Windows Host |  | Kali Linux          |  | Metasploitable 2        |
 | VMnet8 adapt.|  | Scanner             |  | Target                  |
 | 192.168.223.1|  | 192.168.223.129     |  | 192.168.223.132         |
 | (excluded)   |  | (source of scans)   |  | (authorized target)     |
 +--------------+  +---------------------+  +-------------------------+
```

| Element | Value | Source |
|---|---|---|
| Hypervisor | VMware | Confirmed by team |
| Virtual network | VMnet8, **NAT** | Confirmed by team |
| Subnet | 192.168.223.0/24 (mask 255.255.255.0) | `ifconfig` on both VMs |
| Gateway and DNS | 192.168.223.2 | `ip route` and `resolv.conf` on Kali |
| Address assignment | **DHCP**, lease time 1800 s (30 min), server 192.168.223.254 | `nmcli` on Kali |
| Internet access | Available through NAT (accepted by the team, see section 5) | Confirmed by team |
| Number of VMs | 2 | Confirmed by team |

## 1.3 Target Inventory

Addresses below were observed on the day of writing. Because DHCP is used, **the MAC address is the stable identifier**; the tool re-resolves the current IP from the MAC.

| Asset ID | Hostname | Role | OS | IP Address (observed) | MAC Address | In Scope |
|---|---|---|---|---|---|---|
| A-01 | kali | Scanner (tester machine) | Kali Linux | 192.168.223.129 | 00:0c:29:ca:7a:de | No (source only) |
| A-02 | metasploitable | Target | Ubuntu 8.04 (Metasploitable 2) | 192.168.223.132 | 00:0c:29:fa:dd:2a | **Yes** |
| A-03 | host-pc | VMware VMnet8 adapter on the Windows host | Windows 11 | 192.168.223.1 | TBD | No (excluded) |
| A-04 | vmware-gateway | VMware NAT gateway/DNS | VMware virtual device | 192.168.223.2 | TBD | No (excluded) |
| A-05 | vmware-dhcp | VMware DHCP service | VMware virtual device | 192.168.223.254 | TBD | No (excluded) |

## 1.4 Virtual Machine Specification

| Property | Kali Linux | Metasploitable 2 |
|---|---|---|
| RAM | TBD | TBD |
| CPU | TBD | TBD |
| Network adapters | 1 x NAT (VMnet8) | 1 x NAT (VMnet8) |
| Credentials | Not recorded in this document | Not recorded in this document |
| Snapshot before first scan | Recommended | Recommended |

## 1.5 Build Checklist
1. Both VMs attached to VMnet8 (NAT) and using DHCP.
2. Record the current IP and MAC of each VM in the inventory (`ip a` / `ifconfig`).
3. Verify connectivity from Kali: `ping 192.168.223.132`.
4. Take a snapshot of both VMs before the first scan so the target can be restored.


---

# 2. IP Addressing Plan and Reconnaissance Scope

## 2.1 IP Addressing Plan

| Address | Assigned To | Type | Notes |
|---|---|---|---|
| 192.168.223.0 | Network address | Reserved | Not used |
| 192.168.223.1 | Windows host (VMnet8 adapter) | Fixed by VMware | **Excluded from all scans** |
| 192.168.223.2 | VMware NAT gateway and DNS | Fixed by VMware | **Excluded from all scans** |
| 192.168.223.129 | Kali Linux | DHCP (observed) | Scanner, detected automatically at run time |
| 192.168.223.132 | Metasploitable 2 | DHCP (observed) | Authorized target, tracked by MAC |
| 192.168.223.254 | VMware DHCP service | Fixed by VMware | **Excluded from all scans** (confirmed with `nmcli`) |
| 192.168.223.255 | Broadcast | Reserved | Not used |

### DHCP handling
Addresses are assigned by DHCP (lease time 30 minutes) and can change after a reboot or lease expiry. The design therefore **does not depend on a fixed IP**:
1. Targets are identified by **MAC address**.
2. Before every run, the tool performs an ARP discovery of the subnet and resolves the current IP of each authorized MAC.
3. The tool detects its own (Kali) IP and MAC automatically and never scans itself.
4. If a target MAC is not found, the run stops with a clear message instead of scanning another address.
5. The IP seen at scan time is written into every report.

## 2.2 Reconnaissance Scope

### In scope
| Item | Value |
|---|---|
| Network for host discovery | 192.168.223.0/24 |
| Authorized target for deep scanning | Metasploitable 2, MAC 00:0c:29:fa:dd:2a (observed IP 192.168.223.132) |
| Techniques | Host discovery, TCP and UDP port scanning, service and version detection, OS detection, banner grabbing, DNS queries, CVE lookup |

### Out of scope
| Item | Reason |
|---|---|
| 192.168.223.1 (Windows host) | The team's real machine |
| 192.168.223.2 (NAT gateway/DNS) | VMware infrastructure |
| 192.168.223.254 (VMware DHCP server) | VMware infrastructure |
| Kali Linux itself | Source of the scans |
| Any address outside 192.168.223.0/24 | Not authorized |
| Exploitation, brute forcing, password attacks, denial of service | Project covers reconnaissance only |

### Unknown host rule
A live host in the subnet whose MAC is not in the inventory is recorded as *"unknown device"*, **not scanned further**, and reported to the team.

## 2.3 Scan Parameters (proposed defaults, adjustable)
These are defaults proposed for the tool; the team can change any of them.

| Parameter | Default |
|---|---|
| TCP ports | 1-65535 |
| UDP ports | Top 100 |
| Timing | Nmap `-T3` (`-T4` for the full TCP scan) |
| NSE categories | `default`, `safe`, `discovery`, `version`, and `vulners` for CVE lookup |
| Python banner timeout | 3 seconds |
| Python threads | 50 |

## 2.4 Rules of Engagement
1. Scans run only from Kali.
2. The scope file `config/scope.yaml` is the single source of truth; the tool refuses any target outside it.
3. Date, time, commands and tool versions are logged for every run.
4. Raw output and screenshots are kept unmodified in `evidence/`.
5. Authorization statement for the testing: to be provided by the team/instructor.

## 2.5 Scope File Format (used by the tool)

```yaml
authorized_networks:
  - 192.168.223.0/24
authorized_targets:
  - name: metasploitable
    address: 192.168.223.132        # IP, CIDR or hostname
    mac: "00:0c:29:fa:dd:2a"        # optional; follows DHCP changes
excluded:
  - 192.168.223.1     # Windows host
  - 192.168.223.2     # VMware NAT gateway / DNS
  - 192.168.223.254   # VMware DHCP server
engagement:
  name: "Penetration Testing course - Project 1"
```

The tool is generic: `python recon.py init` detects the network of whoever runs it and writes this file, so other team members use their own addresses.


---

# 3. Scanning Strategy and Selected Tools

## 3.1 Approach
Scanning moves from **light to deep**. Each stage uses the results of the previous one so that only needed traffic is generated.

| Stage | Goal | Tool | Output |
|---|---|---|---|
| 1. Host discovery | Find live hosts | Nmap (`-sn`), arp-scan | Live host list |
| 2. TCP port scan | Find all open TCP ports | Nmap (`-sS -p-`) | Open TCP ports |
| 3. UDP port scan | Find key open UDP ports | Nmap (`-sU`) | Open UDP ports |
| 4. Service and version detection | Identify service, product, version, OS | Nmap (`-sV -sC -O`) | Service table |
| 5. Banner grabbing | Confirm versions from the service itself | Netcat, Python sockets | Raw banners |
| 6. DNS and network info | Collect name and network information | dig, nslookup, host | DNS records |
| 7. CVE matching and consolidation | Match CVEs (online and offline), rate with CVSS, build reports | Nmap vulners, Python (ReconKit) | JSON, CSV, XLSX, HTML, PDF, MD |

## 3.2 Command Reference

| Stage | Command (run from Kali) | Notes |
|---|---|---|
| 1 | `nmap -sn 192.168.223.0/24 --exclude 192.168.223.1,192.168.223.2,192.168.223.254 -oA evidence/01_discovery` | ARP ping on the local segment |
| 1 | `sudo arp-scan --interface=eth0 192.168.223.0/24` | Cross-check |
| 2 | `sudo nmap -sS -p- -T4 192.168.223.132 -oA evidence/02_tcp_full` | All 65535 TCP ports |
| 3 | `sudo nmap -sU --top-ports 100 -T4 192.168.223.132 -oA evidence/03_udp` | UDP is slow, limited to top ports |
| 4 | `sudo nmap -sV -sC -O -p <open ports> 192.168.223.132 -oA evidence/04_services` | Ports taken from stage 2 |
| 4 | `sudo nmap -sV --script vulners -p <open ports> 192.168.223.132 -oA evidence/04b_vulners` | CVE lookup (needs internet) |
| 5 | `nc -nv 192.168.223.132 21` | Manual banner check |
| 5 | `echo "" \| nc -nv -w 3 192.168.223.132 25` | Banner of SMTP |
| 6 | `dig @192.168.223.132 version.bind chaos txt` | BIND version query |
| 6 | `dig @192.168.223.132 -x 192.168.223.132` | Reverse lookup |
| 6 | `nslookup 192.168.223.132 192.168.223.132` | Name lookup |

All Nmap runs use `-oA` so XML, normal and grepable output are saved; the Python tool reads the XML.

## 3.3 Tool Selection

| Tool | Why it is used |
|---|---|
| **Nmap** | Industry standard: discovery, port scan, version detection, OS fingerprinting, scripting engine |
| **Netcat (nc)** | Simple manual banner grabbing and port testing, shows what a raw TCP client sees |
| **Nmap `vulners` script** | Maps detected versions to CVEs and CVSS scores |
| **Python `socket`** | Custom automated banner collection, full control over timeouts and output |
| **arp-scan / netdiscover** | Layer 2 discovery to verify Nmap results |
| **dig / nslookup** | DNS information gathering |
| **Wireshark** (optional) | Evidence of what the scans send on the wire |

## 3.4 Scan Timing and Safety Settings (proposed defaults, adjustable by the team)
| Setting | Value | Reason |
|---|---|---|
| Timing template | `-T3` default, `-T4` for the full port scan | Metasploitable 2 is old and weak, avoid `-T5` |
| Retries | `--max-retries 2` | Avoid long scans |
| Host timeout | `--host-timeout 30m` | Stops hanging scans |
| NSE categories | `default`, `safe`, `discovery`, `version`, `vulners` | No `intrusive`, `exploit`, `dos`, `brute` |
| Python socket timeout | 3 seconds | Avoid stuck connections |
| Python threads | 50 maximum | Avoid overloading the target |

## 3.5 Attack Surface Prioritization Model (CVSS v3.1)

Risk is rated with **CVSS v3.1**, the industry standard also used by the NVD (National Vulnerability Database).

**Method**
1. For every service, the product and version found by Nmap are matched to known CVEs.
2. The **highest CVSS v3.1 base score** among the matched CVEs is the service's score.
3. The score is converted to the standard NVD severity rating.
4. Services with no matched CVE get severity **None**, but may still carry an **exposure flag** (see below).

| Severity | CVSS v3.1 base score |
|---|---|
| Critical | 9.0 - 10.0 |
| High | 7.0 - 8.9 |
| Medium | 4.0 - 6.9 |
| Low | 0.1 - 3.9 |
| None | 0.0 |

**CVE data sources**

| Mode (`--cve-mode`) | Source | When |
|---|---|---|
| `auto` (default) | Local cache first, then the NVD API for anything missing | Normal use |
| `online` | NVD REST API, refreshes the cache | Fresh data wanted |
| `offline` | Cache shipped with the tool (common lab software) | No internet |

The optional Nmap `vulners` script (profile `full` or `--vulners`) adds CVE IDs and exploit references; when both sources know a CVE the NVD score is used. Where NVD has no CVSS v3 score (common for old CVEs) the CVSS v2 score is used and labelled, with the NVD v2 ranges (no Critical level). A match for a service whose exact version is unknown is marked *possible*. CVE IDs and scores are always listed so every rating can be verified.

**Exposure flags** (reported next to the CVSS rating, not mixed into it)

| Flag | Meaning |
|---|---|
| Cleartext protocol | Credentials or data sent unencrypted (Telnet, FTP, r-services) |
| Legacy/trust-based service | Relies on host trust or has no authentication (rsh, rlogin, bindshell) |
| Unnecessary exposure | Service that normally should not be reachable on a network |
| End-of-life software | Product version no longer supported |

Ordering in the report: CVSS score first, then exposure flags.

## 3.6 Expected Baseline for Metasploitable 2
Used only to *compare* with real results. Real findings always come from the scan.

| Port | Service | Expected product |
|---|---|---|
| 21 | FTP | vsftpd 2.3.4 |
| 22 | SSH | OpenSSH 4.7p1 |
| 23 | Telnet | Linux telnetd |
| 25 | SMTP | Postfix |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | HTTP | Apache 2.2.8 (PHP 5.2.4) |
| 111 | RPC | rpcbind |
| 139/445 | SMB | Samba 3.0.20 |
| 512/513/514 | r-services | rexecd, rlogin, rsh |
| 1099 | Java RMI | GNU Classpath rmiregistry |
| 1524 | Bind shell | ingreslock |
| 2049 | NFS | NFS v2-4 |
| 2121 | FTP | ProFTPD 1.3.1 |
| 3306 | MySQL | MySQL 5.0.51a |
| 3632 | distcc | distccd |
| 5432 | PostgreSQL | PostgreSQL 8.3 |
| 5900 | VNC | VNC protocol 3.3 |
| 6000 | X11 | X11 |
| 6667 | IRC | UnrealIRCd |
| 8009 | AJP | Apache Jserv |
| 8180 | HTTP | Apache Tomcat 5.5 |


---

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


---

# 5. Security Considerations Associated with Scanning

## 5.1 Legal and Ethical
| Consideration | Control |
|---|---|
| Unauthorized scanning is illegal in most jurisdictions | Scan only the authorized lab range written in the scope file |
| Accidental scanning of real systems | The tool rejects any target outside `config/scope.yaml` |
| Written permission | Authorization statement for the testing: to be provided by the team/instructor |
| Confidentiality of results | Reports and evidence stay inside the team and course |

## 5.2 Risks of Scanning and Mitigations
| Risk | Description | Mitigation |
|---|---|---|
| Service disruption | Old services (Metasploitable 2) may crash from aggressive scans | Use `-T3/-T4` (never `-T5`), limit threads, take VM snapshots |
| Network noise | Full scans generate many packets | The lab is a private virtual network; scan windows are agreed by the team |
| Detection by IDS/firewall | Scans are visible in logs | Expected and documented; in real engagements the SOC is informed |
| False positives/negatives | Filtered ports, rate limits, fingerprint errors | Cross-check with Netcat and Python banner grabbing |
| Incomplete UDP results | UDP gives `open\|filtered` | Limit to top ports, retry, confirm with service-specific probes |
| Scanner exposure | Kali holds sensitive results | Disk encryption, no sharing outside the team |

## 5.3 Isolation and Network Exposure
The lab uses VMware **NAT (VMnet8)**, which was chosen by the team. Consequences:

| Point | Effect | Control |
|---|---|---|
| Hosts are not reachable from the internet | NAT hides the VMs from outside | Default NAT behaviour |
| VMs can reach the internet | Metasploitable 2 (intentionally vulnerable) has an outbound route | **Accepted risk** by the team; no sensitive data is stored on it |
| Kali needs internet | Required for the `vulners` CVE lookup and updates | Kept enabled |
| The Windows host shares VMnet8 (192.168.223.1) | Host is on the same subnet | Host is excluded from every scan |
| Other VMware networks (for example VMnet1, 192.168.21.0/24) | Not part of the project | Out of scope; the tool only accepts 192.168.223.0/24 |

Recommendation (not enforced): switch Metasploitable 2 to Host-only if it is left running for long periods, and disable VMware shared folders and clipboard sharing on it.

## 5.4 Safe Scanning Practices
- Start with discovery, then target only live hosts.
- Save all raw output with `-oA`.
- Never run `exploit`, `brute`, `dos` or `intrusive` NSE scripts.
- Record date, time, tool versions and exact commands used.
- Stop immediately if the target becomes unresponsive and restore the snapshot (if one was taken).

## 5.5 Data Handling
| Data | Sensitivity | Handling |
|---|---|---|
| Raw scan output | Medium | Stored in `evidence/`, not edited |
| Service banners | Medium | May contain version and host information |
| Reports | Medium | Shared only with the team and instructor |
| Default credentials of the lab | Low (lab only) | Not written in the report body |

## 5.6 Assumptions and Limitations
- The lab is not a real production environment, so real-world IDS/IPS and firewalls are absent.
- Results describe the state at the scan time only.
- Metasploitable 2 is intentionally vulnerable; findings do not represent a normal organization, but the method does.
- The project covers reconnaissance only; exploitation is out of scope.


---

# 6. ReconKit - Tool Design and Implementation

## 6.1 Goal
A general-purpose command-line tool that automates the reconnaissance workflow on **any** authorized network, not only this laboratory. The lab addresses in the other documents are an example configuration; the tool detects the local network, and the team's scope file decides what may be scanned. Reports are produced in the format the user chooses.

## 6.2 Modules (package `reconkit/`)

| Module | Responsibility |
|---|---|
| `scope.py` | Loads the scope file, resolves targets (IP, CIDR, hostname, MAC), enforces the scope guard |
| `netinfo.py` | Detects interface, IP, network, gateway, DHCP server, ARP table of the local machine |
| `discover.py` | Host discovery (Nmap `-sn` or Python ping sweep), role classification |
| `portscan.py` | Nmap orchestration for TCP, UDP and service/OS detection; Python engine; banner stage |
| `pyscan.py` | Pure-Python TCP connect scanner and ping sweep (no Nmap needed) |
| `nmapxml.py` | Parses Nmap XML into host and service records |
| `banner.py` | Banner grabbing with Python sockets (TLS aware), optional Netcat cross-check |
| `fingerprint.py` | Product/version recognition from banners |
| `dnsinfo.py` | Reverse lookups and CHAOS `version.bind` queries over raw UDP |
| `nvd.py` | CVE lookup from the NVD API with a local cache (offline capable) |
| `risk.py` | CVSS severity, exposure flags, recommendations, priority score |
| `analysis.py` | Combines banners, versions, CVEs and flags into rated findings |
| `session.py` | One run = one folder with `session.json`, evidence and screenshots |
| `reportdata.py`, `reports.py` | Report model and writers: HTML, PDF, XLSX, Markdown, JSON, CSV |
| `runner.py` | Safe subprocess runner (no shell), command log, dry-run |
| `cli.py` | Command-line interface |

## 6.3 Commands

| Command | Description |
|---|---|
| `python recon.py` (or `auto`) | Detects the network, lists hosts, user picks and confirms, then scans and reports |
| `python recon.py init` | Optional: detects the network and writes a scope file |
| `python recon.py doctor` | Checks tools, modules, privileges, network and scope |
| `python recon.py discover` | Finds live hosts in the authorized range |
| `python recon.py scan [--target X]` | TCP/UDP scan, service detection, banners, CVE rating |
| `python recon.py banners` | Banner grabbing only |
| `python recon.py dns` | DNS information gathering |
| `python recon.py analyze` | Re-run CVE matching and rating |
| `python recon.py import file.xml` | Import existing Nmap XML |
| `python recon.py report --format html,pdf,xlsx` | Build reports in the chosen formats |
| `python recon.py full` | Whole workflow |

Common options: `--dry-run`, `--profile quick|standard|full`, `--engine auto|nmap|python`, `--cve-mode auto|online|offline|none`, `--ports`, `--udp`, `--no-os`, `--netcat`, `-y`, `-v`.

## 6.4 Data Flow
```
scope file --> scope guard --> discover --> scan (Nmap or Python) --> banners --> DNS
                                                                         |
   NVD cache / NVD API --> CVE match --> CVSS severity + exposure flags --> priority
                                                                         |
                                                  session.json --> report (chosen formats)
```

## 6.5 Built-in Safety Features
1. **Scope guard:** every address is checked against the scope file (authorized networks and targets, exclusions, scanner's own address, multicast/broadcast) before any packet is sent; a second check runs right before scanning.
2. **Authorization prompt:** the tool lists what it is about to probe and asks for confirmation (`-y` skips it).
3. **Reconnaissance-only scripts:** Nmap script categories `intrusive`, `exploit`, `dos`, `brute`, `vuln`, `fuzzer` and similar are refused.
4. **Safe defaults:** moderate timing, retry and host timeouts, limited threads, banner timeouts.
5. **Dry run:** shows exactly what would be executed.
6. **Run log:** every command, time and duration is stored in the session and in the report.
7. **No shell execution:** commands are run as argument lists.

## 6.6 Data Sources and Rating
* Services come from Nmap XML (or the Python engine), banners from Python sockets and Netcat.
* CVEs and CVSS scores come from the NVD. A cache of common lab software ships with the tool, so offline mode works; online mode refreshes from the NVD API.
* Where NVD has no CVSS v3 score (common for old CVEs) the CVSS v2 score is used and labelled as such.
* Matches for services whose exact version is unknown are labelled *possible*.

## 6.7 Testing Plan for the Team
| Test | Expected result |
|---|---|
| `doctor` | All checks OK, or WARN with an explanation |
| `init` | Correct network detected, scope file written |
| `discover` | Live hosts found; excluded addresses and the scanner not probed |
| Scan of an out-of-scope IP (for example 8.8.8.8) | Tool refuses and exits |
| `scan` on the lab target | Open ports match the expected baseline; versions, CVEs and severities shown |
| Banner grabbing on FTP | `vsFTPd 2.3.4` captured (lab target) |
| Report in each format | File opens correctly, same findings in all formats |
| `--dry-run` | Commands printed, nothing sent |
| DHCP address change (target identified by MAC) | Tool finds the new IP and scans it |
| `--cve-mode offline` with no internet | CVEs still returned from the cache |
| `python -m unittest discover -s tests` | All tests pass |

## 6.8 Implementation Status
| Phase | Work | Status |
|---|---|---|
| A | Scope guard, discovery, Nmap wrappers, XML parser | Implemented |
| B | Python banner grabber, DNS queries, Python engine | Implemented |
| C | CVE matching (NVD), CVSS rating, report exporters | Implemented |
| D | Run on the real lab (Kali + Metasploitable 2), screenshots, final report | **To do (needs the lab)** |


---

# 7. Recommendations for Reducing Unnecessary Service Exposure

General hardening guidance for the kinds of services this assessment looks for. The **findings-specific** recommendations, with the affected host and port, are generated by ReconKit in every report. This document does not report scan results.

## 7.1 Principles
1. **Disable what is not needed.** A service that is not running cannot be attacked.
2. **Restrict what is needed.** Allow access only from the hosts and networks that require it.
3. **Replace insecure protocols** with encrypted and authenticated alternatives.
4. **Patch or retire** end-of-life software.
5. **Verify** by re-scanning after every change.

## 7.2 By Service Type

| Service (ports) | Main concern | Recommended action |
|---|---|---|
| Telnet (23) | Credentials in cleartext | Disable; use SSH |
| FTP (21, 2121) | Cleartext, old daemons | Use SFTP/FTPS, upgrade or remove |
| r-services (512-514) | Host-based trust, cleartext | Disable completely |
| Unauthenticated shell (for example 1524) | Full access without login | Treat the host as compromised; remove and rebuild |
| SSH (22) | Old versions, password guessing | Update, key authentication, no root login, restrict sources |
| SMTP (25) | Version disclosure, relaying | Restrict relaying, hide banners, update |
| DNS (53) | Recursion, zone transfer, version disclosure | Restrict recursion and transfers, hide version, update |
| HTTP/HTTPS (80, 8180, 443) | Outdated server and applications | Patch, remove default pages and consoles, use HTTPS |
| RPC and NFS (111, 2049) | Exposed file shares | Limit exports to named hosts, block from untrusted networks |
| SMB (139, 445) | File sharing and known CVEs | Block from untrusted networks, update, disable guest access and SMBv1 |
| Databases (3306, 5432) | Direct data access | Bind to localhost or a management network, strong accounts |
| VNC and X11 (5900, 6000) | Weak or no encryption | Block directly; tunnel through SSH or VPN |
| Java RMI, distcc, AJP (1099, 3632, 8009) | Remote execution risk | Remove if unused; otherwise bind to trusted hosts only |
| IRC (6667) | Unnecessary service | Remove |

## 7.3 Network-level Controls
| Control | Purpose |
|---|---|
| Host firewall with default deny for inbound traffic | Only intended ports are reachable |
| Network segmentation | Separate management, server and user networks |
| VPN or jump host for administration | Administrative ports are not exposed broadly |
| Logging and alerting on port scans | Detect reconnaissance |
| Periodic re-assessment | Find newly exposed services |

## 7.4 Suggested Order of Work
| Order | Action |
|---|---|
| 1 | Findings with priority **P1** (backdoors, critical CVEs) |
| 2 | **P2**: cleartext and trust-based remote administration, high severity CVEs |
| 3 | **P3**: unnecessary exposure and end-of-life software |
| 4 | **P4**: confirm need, document, monitor |

## 7.5 Verification
After remediation run the tool again and compare the two sessions: the closed ports should be absent and the number of P1/P2 findings should drop.
