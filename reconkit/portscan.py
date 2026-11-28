"""Port scanning and service detection (Nmap orchestration + Python engine)."""
from __future__ import annotations

import re
import time
from typing import Dict, List, Optional

from . import banner as banner_mod
from . import nmapxml, pyscan
from .constants import PROFILES
from .models import Service
from .runner import Runner, is_root, tool

DENIED_SCRIPT_TOKENS = {"intrusive", "exploit", "dos", "brute", "fuzzer", "vuln", "malware",
                        "external"}


def validate_scripts(spec: str) -> str:
    tokens = [t.strip() for t in (spec or "").split(",") if t.strip()]
    bad = [t for t in tokens if t.lower() in DENIED_SCRIPT_TOKENS or "brute" in t.lower()
           or "exploit" in t.lower()]
    if bad:
        raise ValueError(f"Script categories not allowed (reconnaissance only): {', '.join(bad)}")
    return ",".join(tokens)


_PCT = re.compile(r"About ([\d.]+)% done;? ?(?:ETC: (\S+))?")


def run_nmap(runner: Runner, argv: List[str], label: str, console=None, hint: str = ""):
    """Run Nmap showing live progress (percent, ETC, elapsed) so it never looks frozen."""
    argv = argv[:1] + ["--stats-every", "5s"] + argv[1:]
    if runner.dry_run or console is None:
        return runner.run(argv, label)
    start = time.time()
    with console.status(f"{label} ...") as status:
        def on_line(line: str):
            m = _PCT.search(line)
            elapsed = int(time.time() - start)
            extra = f" - {m.group(1)}% done" + (f", ETC {m.group(2)}" if m.group(2) else "") if m else ""
            status.update(f"{label}{extra} ({elapsed // 60}m{elapsed % 60:02d}s elapsed){hint}")
        res = runner.run(argv, label, on_line=on_line)
    took = int(time.time() - start)
    console.print(f"[green]done[/green] {label} ({took // 60}m{took % 60:02d}s)")
    return res


def _port_args(ports: Optional[str]) -> List[str]:
    if not ports or ports == "top":
        return ["--top-ports", "1000"]
    if ports == "all":
        return ["-p", "1-65535"]
    return ["-p", ports]


def scan_nmap(ips: List[str], runner: Runner, session, profile_name: str = "standard",
              ports: Optional[str] = None, udp: Optional[int] = None,
              os_detect: Optional[bool] = None, scripts: Optional[str] = None,
              vulners: Optional[bool] = None, timing: Optional[str] = None,
              host_timeout: str = "30m", console=None) -> List[Service]:
    nmap = tool("nmap")
    if not nmap:
        raise RuntimeError("Nmap not found. Install it (see setup) or use --engine python.")
    prof = PROFILES[profile_name]
    ports = ports if ports is not None else prof["tcp_ports"]
    udp_top = prof["udp_top"] if udp is None else udp
    want_os = prof["os_detect"] if os_detect is None else os_detect
    want_vulners = prof["vulners"] if vulners is None else vulners
    timing = timing or prof["timing"]
    script_list = validate_scripts(scripts if scripts is not None else prof["scripts"])
    if want_vulners and "vulners" not in script_list.split(","):
        script_list = (script_list + ",vulners").strip(",")

    root = is_root()
    tcp_flag = "-sS" if root else "-sT"
    if not root:
        session.warn("Not running as root: using TCP connect scan (-sT); UDP scan and OS "
                     "detection are skipped. Run with sudo for the full workflow.")
    all_services: List[Service] = []

    for ip in ips:
        say = console.print if console else print
        say(f"[bold]Target {ip}[/bold]" if console else f"Target {ip}")
        base = ["-Pn", "-n", timing, "--max-retries", "2", "--host-timeout", host_timeout]

        # Stage 2 - TCP port scan
        pfx = f"02_tcp_{ip}"
        res = run_nmap(runner, [nmap, tcp_flag, "--open", *base, *_port_args(ports),
                                "-oA", str(session.evidence_path(pfx)), ip],
                       f"[1/3] TCP port scan {ip}", console)
        tcp_ports: List[int] = []
        if not res.dry_run:
            if res.returncode not in (0,):
                session.warn(f"TCP scan of {ip} failed: {(res.stderr or res.stdout).strip()[-200:]}")
                continue
            _, svcs, _ = nmapxml.parse_xml(session.evidence_path(pfx + ".xml"),
                                           evidence=f"evidence/{pfx}.xml")
            tcp_ports = sorted(s.port for s in svcs if s.protocol == "tcp")
            all_services += svcs

        # Stage 3 - UDP scan
        udp_ports: List[int] = []
        if udp_top and root:
            pfx = f"03_udp_{ip}"
            if console:
                console.print("UDP scanning is slow by design (closed ports answer at 1/second). "
                              "Skip it with --no-udp.")
            res = run_nmap(runner, [nmap, "-sU", "--open", "-Pn", "-n", timing, "--max-retries", "1",
                                    "--host-timeout", host_timeout, "--top-ports", str(udp_top),
                                    "-oA", str(session.evidence_path(pfx)), ip],
                           f"[2/3] UDP port scan {ip}", console)
            if not res.dry_run and res.returncode == 0:
                _, svcs, _ = nmapxml.parse_xml(session.evidence_path(pfx + ".xml"),
                                               evidence=f"evidence/{pfx}.xml")
                udp_ports = sorted(s.port for s in svcs)[:30]
                all_services += svcs
        elif udp_top and not root:
            session.warn(f"UDP scan of {ip} skipped (needs root).")

        # Stage 4 - service/version detection (+ OS + scripts)
        if not (tcp_ports or udp_ports) and not runner.dry_run:
            continue
        spec = []
        if tcp_ports:
            spec.append("T:" + ",".join(map(str, tcp_ports)))
        if udp_ports:
            spec.append("U:" + ",".join(map(str, udp_ports)))
        argv = [nmap, tcp_flag]
        if udp_ports:
            argv.append("-sU")
        argv += ["-sV", "--version-intensity", "7", *base]
        if script_list:
            argv += ["--script", script_list]
        if want_os and root:
            argv.append("-O")
        argv += ["-p", ",".join(spec) or "T:1", "-oA",
                 str(session.evidence_path(f"04_services_{ip}")), ip]
        res = run_nmap(runner, argv, f"[3/3] Service/version/OS detection {ip}", console)
        if not res.dry_run:
            if res.returncode != 0:
                session.warn(f"Service detection of {ip} failed: {(res.stderr or res.stdout).strip()[-200:]}")
                continue
            pfx = f"04_services_{ip}"
            hosts, svcs, _ = nmapxml.parse_xml(session.evidence_path(pfx + ".xml"),
                                               evidence=f"evidence/{pfx}.xml")
            for h in hosts:
                h.discovered_by = "nmap"
                session.add_host(h)
            all_services += svcs
    return all_services


def scan_python(ips: List[str], ports_spec: Optional[str], timeout: float, threads: int,
                session, console=None) -> List[Service]:
    ports = pyscan.parse_ports(ports_spec or "top")
    session.warn("Ports were scanned with the Python connect engine (Nmap not used): "
                 "TCP only, service names are guessed from port numbers.")
    total = len(ips) * len(ports)
    if console:
        with console.status(f"Python TCP scan: {len(ips)} host(s) x {len(ports)} ports ..."):
            return pyscan.tcp_scan(ips, ports, timeout=timeout, threads=threads)
    return pyscan.tcp_scan(ips, ports, timeout=timeout, threads=threads)


def add_banners(services: List[Service], timeout: float, threads: int, runner: Runner,
                use_netcat: bool = False, console=None) -> int:
    nc = tool("nc") or tool("ncat") if use_netcat else None
    if console:
        with console.status("Grabbing banners with Python sockets ..."):
            got = banner_mod.grab_many(services, timeout=timeout, threads=threads)
    else:
        got = banner_mod.grab_many(services, timeout=timeout, threads=threads)
    if use_netcat and nc and not runner.dry_run:
        for s in services:
            if s.protocol == "tcp" and s.state == "open" and not s.banner:
                text = banner_mod.netcat_grab(runner, nc, s)
                if text:
                    s.banner, s.banner_source = text, "netcat"
                    banner_mod._enrich(s)
                    got += 1
    return got
