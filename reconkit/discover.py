"""Host discovery."""
from __future__ import annotations

import ipaddress
from typing import Dict, List, Tuple

from . import netinfo, nmapxml, pyscan
from .models import Host
from .runner import Runner, is_root, tool
from .scope import Scope, ScopeError

MAX_SWEEP = 4096


def discover(scope: Scope, runner: Runner, session, engine: str = "auto",
             console=None) -> List[Host]:
    """Find live hosts in the authorized networks (excluded addresses are never probed)."""
    nmap = tool("nmap") if engine in ("auto", "nmap") else None
    if engine == "nmap" and not nmap:
        raise RuntimeError("Nmap not found. Install it (see setup) or use --engine python.")

    ranges = scope.discovery_ranges()
    if not ranges:  # scope lists targets only
        ranges = sorted({ip for t in scope.targets for ip in _plain_ips(t)})
    if not ranges:
        raise ScopeError("Nothing to discover: scope has no authorized network and no target IPs.")

    hosts: List[Host] = []
    if nmap:
        argv = [nmap, "-sn", "-n", *ranges]
        excl = scope.exclude_list()
        if excl:
            argv += ["--exclude", ",".join(excl)]
        argv += ["-oA", str(session.evidence_path("01_discovery"))]
        if not is_root():
            session.warn("Discovery ran without root: Nmap cannot use ARP, results may miss hosts. "
                         "Run with sudo for accurate discovery.")
        res = runner.run(argv, "host discovery (nmap -sn)")
        if not res.dry_run:
            if res.returncode != 0:
                raise RuntimeError(f"nmap failed: {res.stderr.strip()[:300]}")
            hosts, _, _ = nmapxml.parse_xml(session.evidence_path("01_discovery.xml"),
                                            evidence="evidence/01_discovery.xml")
            for h in hosts:
                h.discovered_by = "nmap"
    else:
        ips: List[str] = []
        for r in ranges:
            net = ipaddress.ip_network(r, strict=False)
            ips += [str(x) for x in (net.hosts() if net.num_addresses > 2 else net)]
        ips = [ip for ip in ips if scope.check(ip)[0]]
        if len(ips) > MAX_SWEEP:
            raise ScopeError(f"Too many addresses for the Python engine ({len(ips)}). "
                             "Use Nmap or a smaller range.")
        session.warn("Discovery used the Python ping sweep (Nmap not available).")
        if runner.dry_run:
            runner._say(f"[dry-run] python ping sweep of {len(ips)} addresses")
            return []
        hosts = pyscan.sweep(ips, macs=netinfo.mac_table())

    # attach MACs from the OS neighbour table when the scanner did not return them
    table = netinfo.mac_table()
    ip_to_mac = {ip: mac for mac, ip in table.items()}
    for h in hosts:
        if not h.mac and h.ip in ip_to_mac:
            h.mac = ip_to_mac[h.ip]
    return hosts


def _plain_ips(target: Dict) -> List[str]:
    a = target.get("address")
    if not a:
        return []
    try:
        ipaddress.ip_network(a, strict=False)
        return [a]
    except ValueError:
        return []


def build_mac_map(hosts: List[Host]) -> Dict[str, str]:
    table = dict(netinfo.mac_table())
    table.update({h.mac: h.ip for h in hosts if h.mac})
    return table


def classify(scope: Scope, hosts: List[Host], resolved_targets: List[Dict]) -> None:
    target_ips = {ip for t in resolved_targets for ip in t["ips"]}
    names = {ip: t["name"] for t in resolved_targets for ip in t["ips"]}
    for h in hosts:
        if h.ip in target_ips:
            h.role = "target"
            if not h.hostname:
                h.hostname = names.get(h.ip, "")
        elif scope.is_excluded(h.ip):
            h.role = "excluded"
        elif h.ip in scope.self_ips:
            h.role = "self"
        elif scope.check(h.ip)[0]:
            h.role = "discovered"
        else:
            h.role = "out-of-scope"


def select_scan_targets(scope: Scope, session, runner: Runner, engine: str = "auto",
                        console=None, use_discovered: bool = False) -> Tuple[List[str], List[str]]:
    """Targets from the scope file, resolved by MAC when needed.

    Returns (ips, messages). With use_discovered=True the live hosts that are
    authorized but not listed as targets are scanned too.
    """
    messages: List[str] = []
    macs: Dict[str, str] = {}
    needs_mac = any(t.get("mac") for t in scope.targets)
    live = session.hosts
    if (needs_mac or use_discovered) and not any(h.role for h in live):
        hosts = discover(scope, runner, session, engine, console)
        for h in hosts:
            session.add_host(h)
        live = hosts
    if needs_mac:
        macs = build_mac_map(live)
    resolved, msgs = scope.resolve_targets(macs)
    messages += msgs
    classify(scope, live, resolved)
    for h in live:
        session.add_host(h)
    ips = [ip for t in resolved for ip in t["ips"]]
    if use_discovered:
        ips += [h.ip for h in live if h.role == "discovered"]
    return sorted(set(ips), key=lambda x: tuple(int(p) for p in x.split("."))), messages
