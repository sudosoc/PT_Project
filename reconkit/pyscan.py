"""Pure-Python engines: TCP connect scanner and ping-sweep discovery.

Used when Nmap is not installed (or with --engine python). Slower and less
accurate than Nmap, but it needs no extra software and no root privileges.
"""
from __future__ import annotations

import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

from .constants import SERVICE_NAMES, TOP_TCP_PORTS
from .models import Host, Service, utcnow

PROBE_PORTS = (22, 80, 443, 445, 139, 3389, 21, 23, 8080)


def parse_ports(spec: str) -> List[int]:
    """'22,80,1-1024', 'top', 'all' -> sorted list of ports."""
    spec = (spec or "top").strip().lower()
    if spec in ("top", "common"):
        return sorted(set(TOP_TCP_PORTS))
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                ports.update(range(a, b + 1))
            else:
                ports.add(int(part))
        except ValueError as exc:
            raise ValueError(f"Bad port specification: {part!r}") from exc
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad or not ports:
        raise ValueError("Ports must be between 1 and 65535.")
    return sorted(ports)


def _service_name(port: int) -> str:
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _is_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_scan(hosts: List[str], ports: List[int], timeout: float = 1.0, threads: int = 100,
             progress: Optional[Callable[[], None]] = None) -> List[Service]:
    jobs = [(h, p) for h in hosts for p in ports]
    now = utcnow()
    found: List[Service] = []

    def work(job):
        h, p = job
        return job, _is_open(h, p, timeout)

    with ThreadPoolExecutor(max_workers=max(1, min(threads, 500))) as pool:
        for (h, p), ok in pool.map(work, jobs):
            if ok:
                found.append(Service(host=h, port=p, protocol="tcp", state="open",
                                     service=_service_name(p), scan_time=now,
                                     detected_by="python-connect"))
            if progress:
                progress()
    return found


def ping(ip: str, timeout: float = 1.0) -> bool:
    if sys.platform == "win32":
        argv = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        argv = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        return subprocess.run(argv, capture_output=True, timeout=timeout + 3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def sweep(ips: List[str], threads: int = 64, timeout: float = 1.0,
          macs: Optional[Dict[str, str]] = None, progress=None) -> List[Host]:
    """Ping sweep with a TCP fallback for hosts that drop ICMP."""
    def probe(ip: str) -> bool:
        if ping(ip, timeout):
            return True
        return any(_is_open(ip, p, 0.4) for p in PROBE_PORTS)

    ip_to_mac = {v: k for k, v in (macs or {}).items()}
    live: List[Host] = []
    now = utcnow()
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 256))) as pool:
        for ip, up in zip(ips, pool.map(probe, ips)):
            if up:
                live.append(Host(ip=ip, mac=ip_to_mac.get(ip, ""), status="up",
                                 discovered_by="python-sweep", scan_time=now))
            if progress:
                progress()
    return live
