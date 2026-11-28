"""Command-line interface."""
from __future__ import annotations

import argparse
import ipaddress
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

import yaml
from rich.console import Console
from rich.table import Table

from . import __version__, analysis, discover as discover_mod, dnsinfo, netinfo, portscan, reports
from .constants import PROFILES, SEVERITY_COLORS
from .nvd import NvdClient
from .reportdata import build as build_report
from .runner import Runner, is_root, tool
from .scope import DEFAULT_SCOPE_PATH, Scope, ScopeError
from .session import DEFAULT_OUTPUT, Session

BANNER = f"ReconKit {__version__} - authorized security testing only"
console = Console()


# ----------------------------------------------------------------- helpers
class Ctx:
    """Everything a command needs."""

    def __init__(self, args):
        self.args = args
        self.local = netinfo.local_info()
        self.scope: Optional[Scope] = None
        self.session: Optional[Session] = None
        self.client: Optional[NvdClient] = None

    def load_scope(self):
        if self.scope is not None:
            return self.scope
        a = self.args
        allow_self = getattr(a, "allow_self", False)
        nets = getattr(a, "network", None)
        path = Path(a.scope)
        if path.exists() and not nets:
            self.scope = Scope.load(path, self_ips=self.local["all_ips"], allow_self=allow_self)
        else:
            dhcp = netinfo.dhcp_server(self.local["interface"])
            nets = [n.strip() for x in (nets or []) for n in x.split(",") if n.strip()] or None
            self.scope = Scope.implicit(self.local, dhcp, nets, allow_self)
            skipped = ", ".join(self.scope.exclude_list()) or "nothing"
            console.print(f"Network: [bold]{', '.join(self.scope.discovery_ranges())}[/bold] "
                          f"(detected; never probed: {skipped} and this machine)")
        for w in self.scope.warnings:
            console.print(f"[yellow]Warning:[/yellow] {w}")
        return self.scope

    def runner(self) -> Runner:
        return Runner(self.session, dry_run=self.args.dry_run, console=console,
                      verbose=self.args.verbose)

    def nvd(self) -> NvdClient:
        if self.client is None:
            self.client = NvdClient(mode=self.args.cve_mode,
                                    log=lambda m: self.session and self.session.warn(m))
        return self.client

    def output_root(self) -> Path:
        return Path(self.args.output)

    def new_session(self, label: str = "") -> Session:
        root = self.output_root()
        if self.args.dry_run:
            root = Path(tempfile.mkdtemp(prefix="reconkit_dry_"))
        self.session = Session.create(root, self.scope.summary() if self.scope else {},
                                      self.local, label)
        console.print(f"Session: [bold]{self.session.dir}[/bold]")
        return self.session

    def open_session(self, create_if_missing: bool = False) -> Session:
        if self.args.session:
            p = Path(self.args.session)
            if not (p / "session.json").exists():
                p = self.output_root() / self.args.session
            self.session = Session.open(p)
        else:
            try:
                self.session = Session.latest(self.output_root())
            except FileNotFoundError:
                if not create_if_missing:
                    raise
                return self.new_session()
        console.print(f"Session: [bold]{self.session.dir}[/bold]")
        return self.session


def confirm_authorization(ctx: Ctx, ips: List[str]) -> None:
    sc = ctx.scope
    console.print("\n[bold red]AUTHORIZED USE ONLY[/bold red] - you are about to actively probe:")
    for ip in ips[:15]:
        console.print(f"  - {ip}")
    if len(ips) > 15:
        console.print(f"  ... and {len(ips) - 15} more")
    eng = sc.engagement.get("name") or sc.engagement.get("reference")
    if eng:
        console.print(f"Engagement: {eng}")
    if ctx.args.yes or ctx.args.dry_run:
        return
    if not sys.stdin.isatty():
        raise ScopeError("Not interactive: pass --yes to confirm you are authorized to test these hosts.")
    if input("Type 'yes' to confirm you are authorized to test these systems: ").strip().lower() != "yes":
        raise ScopeError("Cancelled: authorization not confirmed.")


def choose_formats(arg: Optional[str]) -> List[str]:
    options = reports.FORMATS
    if arg:
        raw = arg
    elif sys.stdin.isatty():
        console.print("\nReport format(s):")
        for i, f in enumerate(options, 1):
            console.print(f"  {i}) {f}")
        console.print(f"  {len(options) + 1}) all")
        raw = input("Choose numbers or names separated by commas [1]: ").strip() or "1"
    else:
        raw = "html"
    chosen: List[str] = []
    for part in [p.strip().lower() for p in raw.split(",") if p.strip()]:
        if part == "all" or part == str(len(options) + 1):
            return list(options)
        if part.isdigit() and 1 <= int(part) <= len(options):
            part = options[int(part) - 1]
        if part not in options:
            raise SystemExit(f"Unknown format {part!r}. Choose from: {', '.join(options)}, all")
        if part not in chosen:
            chosen.append(part)
    return chosen or ["html"]


def show_services(session: Session):
    svcs = sorted(session.services, key=lambda s: (-s.priority_score, s.host, s.port))
    if not svcs:
        console.print("[yellow]No open services recorded.[/yellow]")
        return
    t = Table(title="Discovered services", show_lines=False)
    for c in ("ID", "Host", "Port", "Service", "Product / Version", "CVSS", "Severity", "Pri"):
        t.add_column(c, no_wrap=c in ("ID", "Host", "Port", "CVSS", "Severity", "Pri"))
    for s in svcs:
        col = SEVERITY_COLORS.get(s.severity, "607D8B")
        t.add_row(s.finding_id or "-", s.host, f"{s.port}/{s.protocol}", s.service or "?",
                  s.product_version or "-",
                  f"{s.cvss_score}" if s.cvss_score is not None else "-",
                  f"[#{col}]{s.severity}[/#{col}]", s.priority)
    console.print(t)


# ---------------------------------------------------------------- commands
def cmd_init(ctx: Ctx):
    a = ctx.args
    path = Path(a.scope)
    if path.exists() and not a.force:
        if a.non_interactive or not sys.stdin.isatty():
            raise SystemExit(f"{path} exists. Use --force to overwrite.")
        if input(f"{path} exists. Overwrite? [y/N] ").strip().lower() != "y":
            return
    loc = ctx.local
    console.print(f"[bold]{BANNER}[/bold]")
    if loc["ip"]:
        console.print(f"Detected: interface [bold]{loc['interface'] or '?'}[/bold], "
                      f"IP [bold]{loc['ip']}[/bold], network [bold]{loc['network']}[/bold], "
                      f"gateway {loc['gateway'] or '?'}"
                      + (" (prefix assumed /24)" if loc.get("assumed") else ""))
    interactive = not a.non_interactive and sys.stdin.isatty()

    def ask(prompt, default=""):
        if not interactive:
            return default
        v = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
        return v or default

    nets = a.network or [ask("Authorized network (CIDR)", loc["network"])]
    nets = [n.strip() for x in nets for n in x.split(",") if n.strip()]
    targets_in = a.target or ([ask("Targets: IPs/hostnames, comma separated (empty = every host "
                                   "discovered in the network)", "")] if interactive else [])
    targets = []
    for x in [t.strip() for raw in targets_in for t in raw.split(",") if t.strip()]:
        entry = {"name": x, "address": x}
        targets.append(entry)
    if targets and interactive:
        console.print("DHCP networks can change addresses. Optionally enter each target's MAC so "
                      "the tool finds it again after an IP change (Enter to skip).")
        for t in targets:
            mac = ask(f"MAC for {t['address']}", "")
            if mac and netinfo.MAC_RE.fullmatch(mac):
                t["mac"] = mac.lower().replace("-", ":")
            elif mac:
                console.print(f"[yellow]{mac!r} is not a MAC address (like aa:bb:cc:dd:ee:ff): ignored[/yellow]")
    for mac in a.mac or []:
        targets.append({"name": mac, "mac": mac.lower().replace("-", ":")})

    excl = list(a.exclude or [])
    proposals = []
    if loc["gateway"]:
        proposals.append(loc["gateway"])
    dhcp = netinfo.dhcp_server(loc["interface"])
    if dhcp:
        proposals.append(dhcp)
    if proposals and interactive:
        if ask(f"Exclude infrastructure {', '.join(proposals)} from scans? (y/n)", "y").lower() == "y":
            excl += proposals
        more = ask("Other addresses to exclude (comma separated, e.g. your own PC)", "")
        excl += [m.strip() for m in more.split(",") if m.strip()]
    elif not interactive and not a.exclude:
        excl += proposals
    engagement = {"name": a.engagement or ask("Engagement name / authorization reference", "")}

    data = {"authorized_networks": nets}
    if targets:
        data["authorized_targets"] = targets
    data["excluded"] = sorted(set(excl))
    if engagement["name"]:
        data["engagement"] = engagement
    try:
        sc = Scope(data, self_ips=loc["all_ips"])
    except ScopeError as exc:
        raise SystemExit(f"Invalid scope: {exc}")
    out = sc.save(path)
    console.print(f"[green]Scope written to {out}[/green]")
    console.print(yaml.safe_dump(data, sort_keys=False))
    console.print("Review the file. Only systems you are authorized to test may be listed.")


def cmd_doctor(ctx: Ctx):
    t = Table(title=BANNER)
    for c in ("Check", "Status", "Detail"):
        t.add_column(c)
    ok, bad, warn = "[green]OK[/green]", "[red]MISSING[/red]", "[yellow]WARN[/yellow]"
    t.add_row("Python", ok if sys.version_info >= (3, 9) else bad, platform.python_version())
    for mod in ("yaml", "rich", "openpyxl", "reportlab"):
        try:
            __import__(mod)
            t.add_row(f"Python module {mod}", ok, "")
        except ImportError:
            t.add_row(f"Python module {mod}", bad, "pip install -r requirements.txt")
    nmap = tool("nmap")
    detail = ""
    if nmap:
        r = Runner().run([nmap, "--version"], "nmap version", timeout=10)
        detail = (r.stdout.splitlines() or [""])[0]
    t.add_row("nmap", ok if nmap else warn, detail or "not found - Python engine will be used")
    for name, why in (("nc", "banner cross-check"), ("dig", "DNS evidence"),
                      ("arp-scan", "optional")):
        found = tool(name) or (tool("ncat") if name == "nc" else None)
        t.add_row(name, ok if found else warn, found or f"not found ({why})")
    t.add_row("root / admin", ok if is_root() else warn,
              "full features" if is_root() else "no root: no SYN/UDP/OS scans (run with sudo)")
    loc = ctx.local
    t.add_row("Network", ok if loc["ip"] else bad,
              f"{loc['interface']} {loc['ip']} {loc['network']} gw {loc['gateway'] or '?'}")
    sp = Path(ctx.args.scope)
    if sp.exists():
        try:
            Scope.load(sp, self_ips=loc["all_ips"])
            t.add_row("Scope file", ok, str(sp))
        except ScopeError as exc:
            t.add_row("Scope file", bad, str(exc).splitlines()[0])
    else:
        t.add_row("Scope file", warn, f"{sp} not found (optional): the detected network is used")
    from .nvd import SEED_PATH, user_cache_path
    t.add_row("CVE seed cache", ok if SEED_PATH.exists() else warn,
              f"{SEED_PATH.stat().st_size // 1024} KB" if SEED_PATH.exists() else "missing")
    console.print(t)


def cmd_sessions(ctx: Ctx):
    rows = Session.list_sessions(ctx.output_root())
    if not rows:
        console.print("No sessions yet.")
        return
    t = Table(title="Sessions")
    for c in ("ID", "Created", "Hosts", "Services", "Stages"):
        t.add_column(c)
    for r in rows:
        t.add_row(r["id"], r["created"], str(r["hosts"]), str(r["services"]), r["stages"])
    console.print(t)


def cmd_discover(ctx: Ctx):
    sc = ctx.load_scope()
    ctx.new_session("discovery")
    run_discovery(ctx, sc)
    ctx.session.save()


def run_discovery(ctx: Ctx, sc: Scope, show: bool = True) -> List:
    engine = ctx.args.engine
    with console.status("Discovering hosts ..."):
        hosts = discover_mod.discover(sc, ctx.runner(), ctx.session, engine, console)
    macs = discover_mod.build_mac_map(hosts)
    resolved, msgs = sc.resolve_targets(macs)
    discover_mod.classify(sc, hosts, resolved)
    for h in hosts:
        ctx.session.add_host(h)
    ctx.session.data["discovery"] = [h.to_dict() for h in hosts]
    for m in msgs:
        console.print(f"[yellow]{m}[/yellow]")
        ctx.session.warn(m)
    ctx.session.stage_done("discovery")
    if ctx.args.dry_run or not show:
        return hosts
    t = Table(title="Live hosts")
    for c in ("IP", "MAC", "Vendor", "Hostname", "Role"):
        t.add_column(c)
    for h in sorted(hosts, key=lambda x: tuple(int(p) for p in x.ip.split("."))):
        t.add_row(h.ip, h.mac or "-", h.vendor or "-", h.hostname or "-", h.role)
    console.print(t)
    unknown = [h.ip for h in hosts if h.role == "discovered"]
    if unknown:
        console.print(f"[yellow]{len(unknown)} live host(s) are in the authorized network but not "
                      f"listed as targets (not scanned unless --discovered): {', '.join(unknown)}"
                      "[/yellow]")
    return hosts


def resolve_scan_ips(ctx: Ctx, sc: Scope) -> List[str]:
    a = ctx.args
    msgs: List[str] = []
    if a.target:
        ips: List[str] = []
        for spec in [x.strip() for raw in a.target for x in raw.split(",") if x.strip()]:
            allowed, refused = sc.resolve_spec(spec)
            ips += allowed
            for r in refused:
                msgs.append(f"skipped {r}")
        ips = sorted(set(ips), key=lambda x: tuple(int(p) for p in x.split(".")))
    else:
        ips, m2 = discover_mod.select_scan_targets(sc, ctx.session, ctx.runner(), a.engine,
                                                   console, use_discovered=a.discovered)
        msgs += m2
    for m in msgs:
        console.print(f"[yellow]{m}[/yellow]")
        ctx.session.warn(m)
    if not ips and not ctx.args.dry_run:
        raise ScopeError("No scan targets. List targets in the scope file, use --target, or use "
                         "--discovered after running 'discover'.")
    return ips


def run_scan(ctx: Ctx, sc: Scope, ips: List[str]):
    a = ctx.args
    runner = ctx.runner()
    nmap_ok = bool(tool("nmap"))
    engine = a.engine
    if engine == "auto":
        engine = "nmap" if nmap_ok else "python"
        if engine == "python":
            console.print("[yellow]Nmap not found: using the Python engine (install Nmap for "
                          "accurate service detection).[/yellow]")
    if engine == "nmap" and not nmap_ok:
        raise SystemExit("Nmap not found. Install it (run setup) or use --engine python.")
    for ip in ips:
        sc.require(ip)  # final guard right before packets are sent
    if engine == "nmap":
        udp = 0 if a.no_udp else a.udp
        services = portscan.scan_nmap(
            ips, runner, ctx.session, a.profile, ports=a.ports, udp=udp,
            os_detect=False if a.no_os else None, scripts=a.scripts,
            vulners=True if a.vulners else None, timing=a.timing, host_timeout=a.host_timeout,
            console=console)
    else:
        services = portscan.scan_python(ips, a.ports, a.timeout, a.threads, ctx.session, console)
        for ip in ips:
            from .models import Host
            ctx.session.add_host(Host(ip=ip, status="up", discovered_by="python"))
    if a.dry_run:
        return
    ctx.session.set_services(services)
    if not a.no_banners:
        svcs = ctx.session.services
        got = portscan.add_banners(svcs, a.timeout, a.threads, runner, a.netcat, console)
        ctx.session.replace_services(svcs)
        console.print(f"Banners collected: {got}")
    ctx.session.stage_done("scan")
    run_analysis(ctx, show=not getattr(ctx, "in_full", False))


def run_analysis(ctx: Ctx, show: bool = True):
    if ctx.args.dry_run:
        return
    client = None if ctx.args.cve_mode == "none" else ctx.nvd()
    with console.status("Matching CVEs and rating findings (first online lookups can take a few "
                        "seconds each) ..."):
        analysis.analyze_session(ctx.session, client)
    if client:
        client.save()
    ctx.session.save()
    if show:
        show_services(ctx.session)


def _nothing_selected(ctx: Ctx) -> bool:
    a = ctx.args
    sc = ctx.load_scope()
    return not (sc.targets or a.target or a.discovered)


def cmd_scan(ctx: Ctx):
    if _nothing_selected(ctx):
        return cmd_auto(ctx)
    sc = ctx.load_scope()
    ctx.open_session(create_if_missing=True)
    ips = resolve_scan_ips(ctx, sc)
    confirm_authorization(ctx, ips)
    run_scan(ctx, sc, ips)
    ctx.session.save()


def cmd_banners(ctx: Ctx):
    sc = ctx.load_scope()
    ctx.open_session(create_if_missing=False)
    svcs = ctx.session.services
    if ctx.args.target or not svcs:
        ips = resolve_scan_ips(ctx, sc)
        confirm_authorization(ctx, ips)
        svcs = [s for s in svcs if s.host in ips] or portscan.scan_python(
            ips, ctx.args.ports, ctx.args.timeout, ctx.args.threads, ctx.session, console)
    else:
        for s in svcs:
            sc.require(s.host)
    got = portscan.add_banners(svcs, ctx.args.timeout, ctx.args.threads, ctx.runner(),
                               ctx.args.netcat, console)
    ctx.session.set_services(svcs)
    ctx.session.stage_done("banners")
    console.print(f"Banners collected: {got}")
    run_analysis(ctx)


def cmd_dns(ctx: Ctx):
    sc = ctx.load_scope()
    ctx.open_session(create_if_missing=False)
    run_dns(ctx, sc)


def run_dns(ctx: Ctx, sc: Scope):
    svcs = ctx.session.services
    ips = sorted({s.host for s in svcs} | {h.ip for h in ctx.session.hosts if h.role == "target"})
    for ip in ips:
        sc.require(ip)
    recs = dnsinfo.gather(ips, svcs, ctx.runner(), ctx.session, timeout=ctx.args.timeout)
    ctx.session.data["dns"] = recs
    if recs:
        ctx.session.set_services(svcs)
    ctx.session.stage_done("dns")
    ctx.session.save()
    t = Table(title="DNS / network information")
    for c in ("Host", "Query", "Answer", "Source"):
        t.add_column(c)
    for r in recs:
        t.add_row(r["host"], r["query"], str(r["answer"]), r["source"])
    if recs:
        console.print(t)


def cmd_import(ctx: Ctx):
    """Import Nmap XML files you ran yourself (no packets are sent)."""
    from . import nmapxml
    ctx.new_session("import")
    for f in ctx.args.xml:
        hosts, svcs, info = nmapxml.parse_xml(Path(f), evidence=Path(f).name)
        for h in hosts:
            h.discovered_by = "nmap-import"
            ctx.session.add_host(h)
        ctx.session.set_services(svcs)
        shutil.copy(f, ctx.session.evidence_dir / Path(f).name)
        console.print(f"Imported {Path(f).name}: {len(hosts)} host(s), {len(svcs)} service(s)")
        ctx.session.data["commands"].append({"label": "imported nmap XML", "command": info.get("args", ""),
                                             "time": info.get("start", ""), "duration_s": 0,
                                             "returncode": 0, "dry_run": False})
    ctx.session.stage_done("import")
    if not ctx.args.no_banners_check:
        pass
    run_analysis(ctx)
    ctx.session.save()


def cmd_analyze(ctx: Ctx):
    ctx.open_session()
    run_analysis(ctx)


def cmd_report(ctx: Ctx):
    ctx.open_session()
    formats = choose_formats(ctx.args.format)
    write_reports(ctx, formats)


def write_reports(ctx: Ctx, formats: List[str]):
    s = ctx.session
    if "analysis" not in s.data.get("stages", []) and s.data.get("services"):
        run_analysis(ctx)
    data = build_report(s)
    out = Path(ctx.args.report_dir) if ctx.args.report_dir else s.dir / "reports"
    paths = reports.write_all(data, formats, out, ctx.args.name or "recon_report")
    console.print("\n[bold green]Reports written:[/bold green]")
    for p in paths:
        console.print(f"  {p}")
    if s.screenshots_dir.exists() and not data["screenshots"]:
        console.print(f"[dim]Tip: put screenshots in {s.screenshots_dir} and re-run 'report' "
                      "to embed them.[/dim]")


def maybe_reexec_sudo(ctx: Ctx):
    """Linux: ARP discovery, SYN/UDP scans and OS detection need root. Re-run with sudo."""
    a = ctx.args
    if (sys.platform.startswith("linux") and not is_root() and not a.no_sudo and not a.dry_run
            and sys.stdin.isatty() and shutil.which("sudo") and tool("nmap")
            and not os.environ.get("RECONKIT_NO_SUDO")):
        console.print("[yellow]Root is needed for ARP discovery and SYN/UDP/OS scans. "
                      "Re-running with sudo (use --no-sudo to stay unprivileged) ...[/yellow]")
        script = str(Path(__file__).resolve().parent.parent / "recon.py")
        os.environ["RECONKIT_NO_SUDO"] = "1"
        os.execvp("sudo", ["sudo", "--preserve-env=RECONKIT_NO_SUDO,NVD_API_KEY", sys.executable,
                           script, *sys.argv[1:]])


def choose_hosts(cands: List) -> List:
    cands = sorted(cands, key=lambda h: tuple(int(p) for p in h.ip.split(".")))
    t = Table(title="Hosts found on your network")
    for c in ("#", "IP", "MAC", "Vendor", "Hostname"):
        t.add_column(c, no_wrap=True)
    for i, h in enumerate(cands, 1):
        t.add_row(str(i), h.ip, h.mac or "-", h.vendor or "-", h.hostname or "-")
    console.print(t)
    if not sys.stdin.isatty():
        raise ScopeError("Not interactive: pass --target IP to choose the host to test.")
    default = "1" if len(cands) == 1 else ""
    while True:
        raw = input("Which host(s) do you want to test? numbers like 1 or 1,3 or 2-4, or 'all'"
                    + (" [1]" if default else "") + ": ").strip().lower() or default
        picked, ok = [], bool(raw)
        for part in [p.strip() for p in raw.split(",") if p.strip()]:
            if part == "all":
                picked = list(cands)
            elif part.isdigit() and 1 <= int(part) <= len(cands):
                picked.append(cands[int(part) - 1])
            elif "-" in part and all(x.isdigit() for x in part.split("-", 1)):
                lo, hi = (int(x) for x in part.split("-", 1))
                if 1 <= lo <= hi <= len(cands):
                    picked += cands[lo - 1:hi]
                else:
                    ok = False
            elif any(h.ip == part for h in cands):
                picked.append(next(h for h in cands if h.ip == part))
            else:
                ok = False
        if ok and picked:
            seen, out = set(), []
            for h in picked:
                if h.ip not in seen:
                    seen.add(h.ip)
                    out.append(h)
            return out
        console.print("[red]Please enter valid numbers from the table.[/red]")


def cmd_auto(ctx: Ctx):
    """Detect the network, list live hosts, let the user pick, confirm, scan, report."""
    a = ctx.args
    maybe_reexec_sudo(ctx)
    console.print(f"[bold]{BANNER}[/bold]")
    sc = ctx.load_scope()
    ctx.new_session("auto")
    ctx.in_full = True
    if a.target:
        ips = resolve_scan_ips(ctx, sc)
    else:
        hosts = run_discovery(ctx, sc, show=False)
        if a.dry_run:
            return
        cands = [h for h in hosts if h.role in ("discovered", "target")]
        if not cands:
            raise RuntimeError("No other live hosts were found in the network. Check that the "
                               "target VM is running and on the same network.")
        chosen = choose_hosts(cands)
        for h in chosen:
            sc.add_target(h.ip, h.mac, h.hostname)
        ctx.session.data["scope"] = sc.summary()
        ips = [h.ip for h in chosen]
    confirm_authorization(ctx, ips)
    run_scan(ctx, sc, ips)
    if a.dry_run:
        return
    run_dns(ctx, sc)
    run_analysis(ctx)
    write_reports(ctx, choose_formats(a.format))
    ctx.session.save()


def cmd_full(ctx: Ctx):
    if _nothing_selected(ctx):
        return cmd_auto(ctx)
    sc = ctx.load_scope()
    a = ctx.args
    ctx.new_session("full")
    ctx.in_full = True
    console.print(f"[bold]{BANNER}[/bold]\n")
    needs_discovery = any(t.get("mac") for t in sc.targets) or not sc.targets or a.discovered
    if not a.no_discovery and needs_discovery:
        run_discovery(ctx, sc)
    ips = resolve_scan_ips(ctx, sc)
    confirm_authorization(ctx, ips)
    run_scan(ctx, sc, ips)
    if not a.dry_run:
        run_dns(ctx, sc)
        run_analysis(ctx)
        write_reports(ctx, choose_formats(a.format))
    ctx.session.save()


# --------------------------------------------------------------- arg parser
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--scope", default=str(DEFAULT_SCOPE_PATH), help="scope file (default config/scope.yaml)")
    common.add_argument("--output", default=str(DEFAULT_OUTPUT), help="sessions folder")
    common.add_argument("--session", help="session id or path (default: latest)")
    common.add_argument("--dry-run", action="store_true", help="print commands, send nothing")
    common.add_argument("-y", "--yes", action="store_true", help="skip the authorization prompt")
    common.add_argument("-v", "--verbose", action="store_true", help="show every command")
    common.add_argument("--cve-mode", choices=["auto", "online", "offline", "none"], default="auto",
                        help="auto: cache then NVD API; online: refresh from NVD; offline: cache only")
    common.add_argument("--network", action="append",
                        help="network to use instead of the detected one (CIDR)")
    common.add_argument("--no-sudo", action="store_true", help="do not re-run with sudo on Linux")
    common.add_argument("--allow-self", action="store_true", help=argparse.SUPPRESS)

    scanargs = argparse.ArgumentParser(add_help=False)
    scanargs.add_argument("--target", action="append", help="IP, CIDR or hostname (must be in scope)")
    scanargs.add_argument("--discovered", action="store_true",
                          help="also scan live hosts found in the authorized network")
    scanargs.add_argument("--engine", choices=["auto", "nmap", "python"], default="auto")
    scanargs.add_argument("--profile", choices=list(PROFILES), default="standard",
                          help="; ".join(f"{k}: {v['description']}" for k, v in PROFILES.items()))
    scanargs.add_argument("--ports", help="e.g. 1-1024,3306 | top | all (Python engine: top/all/list)")
    scanargs.add_argument("--udp", type=int, default=None, metavar="N", help="UDP top-N ports")
    scanargs.add_argument("--no-udp", action="store_true")
    scanargs.add_argument("--no-os", action="store_true", help="skip OS detection")
    scanargs.add_argument("--scripts", help="Nmap script categories (reconnaissance-safe only)")
    scanargs.add_argument("--vulners", action="store_true", help="add the vulners NSE script")
    scanargs.add_argument("--timing", choices=["-T2", "-T3", "-T4"], default=None)
    scanargs.add_argument("--host-timeout", default="30m")
    scanargs.add_argument("--threads", type=int, default=50)
    scanargs.add_argument("--timeout", type=float, default=3.0, help="socket timeout seconds")
    scanargs.add_argument("--no-banners", action="store_true")
    scanargs.add_argument("--netcat", action="store_true", help="cross-check silent ports with Netcat")

    repargs = argparse.ArgumentParser(add_help=False)
    repargs.add_argument("--format", help="html,pdf,xlsx,md,json,csv or all (asks if omitted)")
    repargs.add_argument("--report-dir", help="where to write reports (default <session>/reports)")
    repargs.add_argument("--name", help="report file name (without extension)")

    p = argparse.ArgumentParser(prog="recon.py", description=BANNER,
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Just run:  python recon.py   (detects your network and guides you)")
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    i = sub.add_parser("init", parents=[common], help="create the scope file (detects your network)")
    i.add_argument("--target", action="append")
    i.add_argument("--mac", action="append", help="target identified by MAC (DHCP networks)")
    i.add_argument("--exclude", action="append")
    i.add_argument("--engagement")
    i.add_argument("--force", action="store_true")
    i.add_argument("--non-interactive", action="store_true")
    i.set_defaults(func=cmd_init)

    au = sub.add_parser("auto", parents=[common, scanargs, repargs],
                        help="(default) detect network, pick hosts, scan, report")
    au.set_defaults(func=cmd_auto)
    sub.add_parser("doctor", parents=[common], help="check tools and environment").set_defaults(func=cmd_doctor)
    sub.add_parser("sessions", parents=[common], help="list previous sessions").set_defaults(func=cmd_sessions)

    d = sub.add_parser("discover", parents=[common], help="find live hosts")
    d.add_argument("--engine", choices=["auto", "nmap", "python"], default="auto")
    d.set_defaults(func=cmd_discover)

    sub.add_parser("scan", parents=[common, scanargs], help="port scan + service detection + banners + CVEs").set_defaults(func=cmd_scan)
    sub.add_parser("banners", parents=[common, scanargs], help="banner grabbing for known/open services").set_defaults(func=cmd_banners)
    sub.add_parser("dns", parents=[common, scanargs], help="DNS information gathering").set_defaults(func=cmd_dns)
    im = sub.add_parser("import", parents=[common], help="import Nmap XML files and rate them")
    im.add_argument("xml", nargs="+", help="Nmap -oX / -oA .xml file(s)")
    im.set_defaults(func=cmd_import, no_banners_check=True)
    sub.add_parser("analyze", parents=[common], help="re-run CVE matching and rating").set_defaults(func=cmd_analyze)
    sub.add_parser("report", parents=[common, repargs], help="build reports in the format(s) you choose").set_defaults(func=cmd_report)
    f = sub.add_parser("full", parents=[common, scanargs, repargs],
                       help="whole workflow using the scope file (or the interactive flow)")
    f.add_argument("--no-discovery", action="store_true")
    f.set_defaults(func=cmd_full)
    return p


def _fix_ownership(path: Path):
    """After a run under sudo, give the files back to the user who started sudo."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid and hasattr(os, "chown") and path.exists()):
        return
    for p in [path, *path.rglob("*")]:
        try:
            os.chown(p, int(uid), int(gid))
        except OSError:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "auto")
    args = build_parser().parse_args(argv)
    ctx = Ctx(args)
    try:
        return _run(ctx, args)
    finally:
        _fix_ownership(Path(args.output).parent)


def _run(ctx: Ctx, args) -> int:
    try:
        args.func(ctx)
        return 0
    except ScopeError as exc:
        console.print(f"[bold red]{exc}[/bold red]")
        return 2
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    except KeyboardInterrupt:
        if ctx.session:
            ctx.session.save()
        console.print("\n[yellow]Interrupted. Partial results were saved.[/yellow]")
        return 130
