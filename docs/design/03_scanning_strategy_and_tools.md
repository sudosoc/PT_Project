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
