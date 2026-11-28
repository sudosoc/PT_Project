# Phase 1 Deliverables - Where to Find Them

| Deliverable | Where | Status |
|---|---|---|
| Laboratory topology and target inventory | [design/01](design/01_topology_and_inventory.md) | Done |
| IP addressing plan and reconnaissance scope | [design/02](design/02_ip_plan_and_scope.md) | Done |
| Scanning strategy and selected tools | [design/03](design/03_scanning_strategy_and_tools.md) | Done |
| Format for documenting discovered services | [design/04](design/04_service_documentation_format.md) | Done |
| Security considerations associated with scanning | [design/05](design/05_security_considerations.md) | Done |
| Python tool to collect and organize service information | [`reconkit/`](../reconkit), [design/06](design/06_tool_architecture.md) | Done |
| Recommendations for reducing unnecessary exposure | [design/07](design/07_attack_surface_reduction.md) and every generated report | Done |
| Configured Kali Linux reconnaissance environment | [`setup.sh`](../setup.sh) | Run on Kali, evidence needed (screenshot 1) |
| Discovery of active hosts | Tool output | Evidence needed (screenshot 2) |
| Port scanning and service enumeration results | Session `evidence/` and report | Evidence needed (screenshots 3-4) |
| Screenshots and structured reconnaissance report | `report` command | To be produced from the lab run |

All design documents are also available as PDF, Excel, HTML and a single Markdown file in [`output/design/`](../output/design).

## Screenshot Checklist

Save the images in `output/sessions/<session>/screenshots/` using these names, then run
`./reconkit.sh report --format pdf,html`: they are embedded in the report.

| # | File name | What to capture |
|---|---|---|
| 1 | `01_environment.png` | `./reconkit.sh doctor` output |
| 2 | `02_discovery.png` | Table of hosts found on the network |
| 3 | `03_scan_progress.png` | A scan stage running, with the authorization confirmation |
| 4 | `04_services.png` | Table of discovered services |
| 5 | `05_banner_netcat.png` | Manual check, for example `nc -nv <target> 21` |
| 6 | `06_dns.png` | DNS / network information table |
| 7 | `07_report.png` | The generated report opened |
| 8 | `08_scope_refused.png` | `./reconkit.sh scan --target 8.8.8.8 -y` being refused |

## Before Submission
- [ ] Authorization statement from the instructor or team
- [ ] Lab run completed on Kali against Metasploitable 2
- [ ] Report reviewed manually: items marked *possible* verified or noted
- [ ] Screenshots embedded
