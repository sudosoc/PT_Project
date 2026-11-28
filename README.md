# ReconKit

Network reconnaissance and attack surface assessment tool. It finds live hosts, scans TCP/UDP ports,
detects services and versions, grabs banners, collects DNS information, matches the versions to known
CVEs (NVD, CVSS) and writes a prioritized report in the format you choose.

**Reconnaissance only.** It never exploits, brute-forces or crashes anything. Use it **only on systems you
own or have written permission to test.** Every address is checked against your scope file before any
packet is sent.

## Install

```bash
git clone https://github.com/sudosoc/PT_Project.git
cd PT_Project
```

| System | Command |
|---|---|
| Kali / Debian / Ubuntu | `chmod +x setup.sh && ./setup.sh` |
| Windows | `powershell -ExecutionPolicy Bypass -File .\setup.ps1` |
| Manual | `python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt` |

The setup script installs Nmap, Netcat, dig and arp-scan (Linux), creates `.venv`, installs the Python
packages and runs `doctor`. Requirements: Python 3.9+, internet only for the first CVE lookups
(a seed cache for common lab software is included, so it also works offline).

Check your environment at any time: `python recon.py doctor`

## Quick start

```bash
./reconkit.sh              # Windows: .
econkit.ps1
```

That is all. The tool:

1. detects your network (and asks for sudo on Linux, needed for ARP discovery, SYN/UDP scans, OS detection),
2. finds the live hosts and shows them in a numbered table (your own machine, the gateway and the
   DHCP server are never listed or probed),
3. you choose the host(s) to test (`1`, `1,3`, `2-4`, `all`) and type `yes` to confirm you are authorized,
4. scans (ports, services, versions, OS, banners, DNS), rates the findings with CVEs/CVSS,
5. asks which report format(s) you want (html, pdf, xlsx, md, json, csv or all).

No configuration file is needed. Teams that want a fixed, reviewed scope can still use `init` and
`config/scope.yaml` (see below). Skip the questions with options, for example:
`./reconkit.sh --target 192.168.1.20 --format pdf,xlsx -y`.

Without root the tool still works (TCP connect scans) and tells you what was skipped.
Without Nmap it falls back to its built-in Python engine.

## Commands

| Command | What it does |
|---|---|
| *(no command)* / `auto` | Detect network, list hosts, you pick, confirm, scan, report |
| `init` | Optional: writes a scope file; detects your interface, network, gateway, DHCP server |
| `doctor` | Checks Python modules, Nmap/Netcat/dig, root, network and scope file |
| `discover` | Host discovery (Nmap `-sn`, or Python ping sweep) |
| `scan` | TCP/UDP port scan, service/version/OS detection, banners, CVE rating |
| `banners` | Banner grabbing with Python sockets (`--netcat` cross-checks silent ports) |
| `dns` | Reverse lookups and `version.bind` CHAOS queries (raw Python UDP, plus `dig` if present) |
| `analyze` | Re-run CVE matching and rating on a session (for example after going online) |
| `import` | Import Nmap XML you already have (`import scan.xml`), no packets sent |
| `report` | Build reports. Choose formats: `--format html,pdf,xlsx` (asks if omitted) |
| `full` | Whole workflow from the scope file (or the interactive flow when none is configured) |
| `sessions` | List previous runs |

Useful options: `--dry-run` (print commands, send nothing), `--profile quick|standard|full`,
`--target IP|CIDR|host`, `--discovered` (also scan live hosts that are in the authorized network),
`--ports 1-1024,3306`, `--udp 50`, `--no-os`, `--engine nmap|python`, `--cve-mode auto|online|offline|none`,
`--network CIDR` (use another network), `--no-sudo`, `-y` (skip the authorization prompt), `-v` (show every command).

### Profiles

| Profile | Scan |
|---|---|
| `quick` | Top 1000 TCP ports, versions |
| `standard` (default) | All 65535 TCP ports, top 100 UDP, versions, default+safe scripts, OS detection |
| `full` | Standard + `vulners` script, top 200 UDP, extra discovery scripts, slower timing |

Only reconnaissance-safe Nmap script categories are accepted (`intrusive`, `exploit`, `dos`, `brute`,
`vuln`, ... are refused).

## Output formats

`--format` takes any mix of: `html`, `pdf`, `xlsx`, `md`, `json`, `csv` or `all`.
Reports are written to `output/sessions/<session>/reports/`. Everything the tool did is kept in the
session folder: `session.json` (all data), `evidence/` (raw Nmap output), `screenshots/` (put your
screenshots here and re-run `report`: they are embedded in HTML, PDF and Markdown).

The Excel file has sheets: Summary, Hosts, Services, Priorities, Recommendations, CVEs, DNS, Scan log.

## How findings are rated

* **CVE matching:** the detected product and version are matched to CVEs in the NVD
  (`--cve-mode auto`: local cache first, then the NVD API for anything missing; `offline`: cache only;
  `online`: always refresh). A set of CVEs for common lab software ships in
  `reconkit/data/nvd_cache.json`. Set the environment variable `NVD_API_KEY` for faster online lookups.
* **Severity:** CVSS v3.x score when NVD has one (Critical 9.0+, High 7.0+, Medium 4.0+, Low 0.1+),
  otherwise CVSS v2 (High 7.0+, Medium 4.0+, Low). Old CVEs often only have v2 scores, so the report
  always shows which CVSS version was used. A match for a service whose exact version is unknown is
  marked as *possible*.
* **Exposure flags** (reported next to CVSS): cleartext protocol, legacy/trust-based service,
  unnecessary exposure, end-of-life software, backdoor / unauthenticated shell.
* **Priority P1-P4** combines severity, CVSS score, flags, public exploit references (vulners) and
  the CISA Known Exploited Vulnerabilities flag. Weights are in `reconkit/constants.py`.

## DHCP networks

Addresses can change. In the scope file a target can be identified by its **MAC address**; before each run
the tool finds the current IP of that MAC (ARP) and follows the change. The scanner's own address is
detected automatically and never scanned.

## Scope file (optional)

`config/scope.yaml` (see `config/scope.example.yaml`). Hosts in `excluded` and the scanner itself are
never probed; addresses outside `authorized_networks` / `authorized_targets` are refused. Live hosts found
in the network but not listed as targets are only reported, not scanned, unless you pass `--discovered`.

## Try it without a lab

```bash
python tools/fake_lab.py &                      # fake services on 127.0.0.1 (old banners)
python recon.py init --network 127.0.0.0/8 --target 127.0.0.1 --non-interactive --force
python recon.py full --allow-self --engine python --ports 2121,2222,2323,8081,3307,6668 -y --format all
```

or import the included sample: `python recon.py import tests/data/sample_metasploitable.xml`.

## Test checklist for teammates

| Test | Expected result |
|---|---|
| `doctor` | Everything OK or an explained WARN |
| `init` on your network | Correct interface, IP, network; scope file written |
| `discover` | Live hosts listed; gateway/excluded hosts not probed |
| `scan --target <out-of-scope IP>` (for example `8.8.8.8`) | **Refused**, nothing sent |
| `scan` on your lab target | Open ports match what you expect; CVEs and severities shown |
| `scan --dry-run` | Commands printed, nothing sent |
| Change the target's IP (DHCP renew) and re-run with a MAC in the scope | New IP found automatically |
| `report --format all` | Six file types created, same findings in each |
| `python -m unittest discover -s tests` | All tests pass |

## Project layout

```
recon.py              launcher             reconkit/        the package
setup.sh / setup.ps1  installers           config/          scope file(s)
requirements.txt      Python packages      tests/           unit tests and sample data
tools/fake_lab.py     lab simulator        docs/design/     design documentation
tools/build_nvd_seed.py   rebuild the CVE seed cache
```

## Limits

* CVE matching is version based: it shows what is *known for that version*, not whether the system is
  actually exploitable. Backported patches (for example Debian) can make a match a false positive.
* UDP results are often `open|filtered`; such ports are listed but not rated.
* The Python engine is TCP only and guesses service names from port numbers.
* Results describe the moment of the scan.

## Documentation

Design documents are in [`docs/design/`](docs/design) (also exported to [`output/design/`](output/design);
rebuild with `pip install markdown openpyxl` and `python tools/export_design.py --format all`, PDF needs Edge or Chrome).
Course deliverables and the screenshot checklist: [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md).
