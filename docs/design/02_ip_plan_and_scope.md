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
