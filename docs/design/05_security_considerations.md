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
