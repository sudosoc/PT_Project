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
