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
