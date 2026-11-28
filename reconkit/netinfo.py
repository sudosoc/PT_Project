"""Local network detection (works without any configuration)."""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import uuid
from typing import Dict, List, Optional

MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _run(argv: List[str], timeout: int = 8) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _primary_ip() -> Optional[str]:
    """Local IP used for the default route (no packet is actually sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return None


def local_info() -> Dict:
    """Detect interface, IP, prefix, network, MAC, gateway of this machine."""
    info: Dict = {"interface": "", "ip": "", "prefix": 24, "network": "", "mac": "",
                  "gateway": "", "all_ips": [], "assumed": False}
    primary = _primary_ip()
    all_ips = {"127.0.0.1"}
    try:
        all_ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass

    if sys.platform.startswith("linux") and shutil.which("ip"):
        try:
            gw = json.loads(_run(["ip", "-j", "route", "show", "default"]) or "[]")
            dev = gw[0].get("dev") if gw else ""
            info["gateway"] = gw[0].get("gateway", "") if gw else ""
            addrs = json.loads(_run(["ip", "-j", "-4", "addr"]) or "[]")
            for iface in addrs:
                for a in iface.get("addr_info", []):
                    all_ips.add(a.get("local"))
                    if (dev and iface.get("ifname") == dev) or (not dev and a.get("local") == primary):
                        if not info["ip"]:
                            info.update(interface=iface.get("ifname", ""), ip=a["local"],
                                        prefix=a.get("prefixlen", 24), mac=iface.get("address", ""))
        except (ValueError, KeyError, IndexError):
            pass

    if not info["ip"] and primary:
        info.update(ip=primary, assumed=True)
        info["mac"] = ":".join(f"{(uuid.getnode() >> s) & 0xff:02x}" for s in range(40, -8, -8))
    if info["ip"]:
        try:
            info["network"] = str(ipaddress.ip_network(f"{info['ip']}/{info['prefix']}", strict=False))
        except ValueError:
            pass
    info["all_ips"] = sorted(ip for ip in all_ips if ip)
    return info


def dhcp_server(interface: str) -> str:
    """Best-effort DHCP server address (Linux + NetworkManager)."""
    if not interface or not shutil.which("nmcli"):
        return ""
    out = _run(["nmcli", "-t", "-f", "DHCP4", "device", "show", interface])
    m = re.search(r"dhcp_server_identifier\s*=\s*(\S+)", out)
    return m.group(1) if m else ""


def mac_table() -> Dict[str, str]:
    """mac -> ip from the OS neighbour (ARP) table."""
    table: Dict[str, str] = {}
    if sys.platform.startswith("linux") and shutil.which("ip"):
        for line in _run(["ip", "-4", "neigh", "show"]).splitlines():
            ip = IP_RE.search(line)
            mac = re.search(r"lladdr\s+(\S+)", line)
            if ip and mac and "FAILED" not in line:
                table[mac.group(1).lower()] = ip.group(1)
        return table
    for line in _run(["arp", "-a"]).splitlines():
        ip, mac = IP_RE.search(line), MAC_RE.search(line)
        if ip and mac:
            table[mac.group(1).lower().replace("-", ":")] = ip.group(1)
    return table
