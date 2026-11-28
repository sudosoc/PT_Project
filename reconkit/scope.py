"""Scope handling and the scope guard.

The scope file is the single source of truth. Every address is checked here
before any packet is sent to it.
"""
from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import yaml

DEFAULT_SCOPE_PATH = Path("config") / "scope.yaml"
MAX_EXPAND = 1024


class ScopeError(Exception):
    """Raised when a target is outside the authorized scope or the scope is invalid."""


def norm_mac(mac: str) -> str:
    mac = (mac or "").strip().lower().replace("-", ":")
    return mac


def _net(value: str):
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as exc:
        raise ScopeError(f"Invalid network/address in scope: {value!r}") from exc


class Scope:
    def __init__(self, data: Dict, self_ips: Optional[Iterable[str]] = None,
                 path: Optional[Path] = None, allow_self: bool = False):
        self.path = path
        self.raw = data or {}
        self.allow_self = allow_self
        self.self_ips = set(self_ips or [])
        self.networks = [_net(n) for n in _as_list(self.raw.get("authorized_networks"))]
        self.excluded = [_net(e) for e in _as_list(self.raw.get("excluded"))]
        self.targets: List[Dict] = []
        for item in _as_list(self.raw.get("authorized_targets")):
            self.targets.append(self._norm_target(item))
        self.engagement = self.raw.get("engagement", {}) or {}
        self.warnings: List[str] = []
        self._validate()

    @classmethod
    def implicit(cls, local: Dict, dhcp: str = "", networks=None,
                 allow_self: bool = False) -> "Scope":
        """Scope built from the detected network: no file needed.

        The gateway and DHCP server are excluded and the machine itself is never scanned.
        """
        nets = list(networks or ([local.get("network")] if local.get("network") else []))
        if not nets:
            raise ScopeError("Could not detect your network. Pass it with --network 192.168.1.0/24")
        excluded = [x for x in (local.get("gateway"), dhcp) if x]
        return cls({"authorized_networks": nets, "excluded": excluded},
                   self_ips=local.get("all_ips", []), allow_self=allow_self)

    def add_target(self, address: str, mac: str = "", name: str = "") -> None:
        """Authorize one more target (used after the user picks hosts interactively)."""
        t = self._norm_target({"name": name or address, "address": address, "mac": mac})
        self.targets.append(t)
        self.raw.setdefault("authorized_targets", []).append({k: v for k, v in t.items() if v})

    # ---------------------------------------------------------------- loading
    @classmethod
    def load(cls, path: Path, self_ips: Optional[Iterable[str]] = None,
             allow_self: bool = False) -> "Scope":
        path = Path(path)
        if not path.exists():
            raise ScopeError(
                f"Scope file not found: {path}\n"
                "Create it with:  python recon.py init")
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ScopeError(f"Scope file is not valid YAML: {exc}") from exc
        return cls(data, self_ips=self_ips, path=path, allow_self=allow_self)

    def save(self, path: Optional[Path] = None) -> Path:
        path = Path(path or self.path or DEFAULT_SCOPE_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        header = ("# ReconKit scope file - the single source of truth for what may be scanned.\n"
                  "# Only systems you are authorized to test may be listed here.\n")
        path.write_text(header + yaml.safe_dump(self.raw, sort_keys=False), encoding="utf-8")
        self.path = path
        return path

    # ------------------------------------------------------------- validation
    def _norm_target(self, item) -> Dict:
        if isinstance(item, str):
            item = {"address": item}
        t = dict(item)
        if "ip" in t and "address" not in t:
            t["address"] = t["ip"]
        if "last_known_ip" in t and "address" not in t:
            t["address"] = t["last_known_ip"]
        t["mac"] = norm_mac(t.get("mac", ""))
        t.setdefault("name", t.get("address") or t.get("mac") or "target")
        if not t.get("address") and not t["mac"] and not t.get("host"):
            raise ScopeError(f"Target entry has no address, host or mac: {item!r}")
        return t

    def _validate(self):
        if not self.networks and not self.targets:
            raise ScopeError("Scope is empty: add authorized_networks or authorized_targets.")
        for net in self.networks:
            if not net.is_private and not net.is_loopback:
                self.warnings.append(
                    f"Authorized network {net} is a PUBLIC range. Make sure you own it or "
                    "have written permission to test it.")
            if net.num_addresses > 65536:
                self.warnings.append(f"Authorized network {net} is very large.")

    # ---------------------------------------------------------------- checks
    def is_excluded(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.excluded)

    def is_self(self, ip: str) -> bool:
        return ip in self.self_ips and not self.allow_self

    def explicit_target_ips(self) -> set:
        out = set()
        for t in self.targets:
            a = t.get("address")
            if a:
                try:
                    out.add(str(ipaddress.ip_address(a)))
                except ValueError:
                    pass
        return out

    def check(self, ip: str) -> Tuple[bool, str]:
        """Return (allowed, reason)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, f"{ip!r} is not a valid IP address"
        if addr.version != 4:
            return False, "only IPv4 is supported"
        if addr.is_multicast or str(addr) == "255.255.255.255":
            return False, "multicast/broadcast addresses are never scanned"
        if self.is_excluded(ip):
            return False, "address is in the excluded list"
        if self.is_self(ip):
            return False, "address belongs to this machine (scanner)"
        if any(addr in net for net in self.networks):
            return True, "inside an authorized network"
        if ip in self.explicit_target_ips():
            return True, "listed as an authorized target"
        return False, "address is outside the authorized scope"

    def require(self, ip: str) -> str:
        ok, reason = self.check(ip)
        if not ok:
            raise ScopeError(f"REFUSED {ip}: {reason}. Edit the scope file only if you are "
                             "authorized to test it.")
        return ip

    # -------------------------------------------------------------- resolving
    def resolve_spec(self, spec: str) -> Tuple[List[str], List[str]]:
        """Turn an IP, CIDR or hostname into allowed IPs.

        Returns (allowed_ips, refused_messages). Raises ScopeError if nothing is allowed.
        """
        ips: List[str] = []
        spec = spec.strip()
        try:
            net = ipaddress.ip_network(spec, strict=False)
            hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
            if len(hosts) > MAX_EXPAND:
                raise ScopeError(f"{spec} expands to {len(hosts)} hosts (limit {MAX_EXPAND}). "
                                 "Use a smaller range.")
            ips = hosts
        except ValueError:
            try:
                ips = sorted({ai[4][0] for ai in socket.getaddrinfo(spec, None, socket.AF_INET)})
            except socket.gaierror as exc:
                raise ScopeError(f"Cannot resolve host {spec!r}: {exc}") from exc
        allowed, refused = [], []
        for ip in ips:
            ok, reason = self.check(ip)
            (allowed if ok else refused).append(ip if ok else f"{ip} ({reason})")
        if not allowed:
            raise ScopeError(f"REFUSED {spec}: " + "; ".join(refused[:3]) +
                             (" ..." if len(refused) > 3 else ""))
        return allowed, refused

    def resolve_targets(self, mac_table: Optional[Dict[str, str]] = None
                        ) -> Tuple[List[Dict], List[str]]:
        """Resolve the targets listed in the scope file to current IPs.

        Targets that have a MAC are looked up in `mac_table` (mac -> ip) so a
        changed DHCP address is followed. Returns (resolved_targets, messages).
        """
        mac_table = mac_table or {}
        resolved, messages = [], []
        for t in self.targets:
            entry = dict(t)
            mac = t.get("mac")
            ips: List[str] = []
            if mac:
                found = mac_table.get(mac)
                if found:
                    ips = [found]
                    old = t.get("address")
                    if old and old != found:
                        messages.append(f"{t['name']}: IP changed {old} -> {found} (matched by MAC)")
                else:
                    messages.append(f"{t['name']}: MAC {mac} not found on the network - skipped")
                    continue
            elif t.get("host"):
                try:
                    ips, _ = self.resolve_spec(t["host"])
                except ScopeError as exc:
                    messages.append(f"{t['name']}: {exc}")
                    continue
            else:
                try:
                    ips, _ = self.resolve_spec(t["address"])
                except ScopeError as exc:
                    messages.append(f"{t['name']}: {exc}")
                    continue
            ok_ips = []
            for ip in ips:
                ok, reason = self.check(ip)
                if ok:
                    ok_ips.append(ip)
                else:
                    messages.append(f"{t['name']}: {ip} refused ({reason})")
            if ok_ips:
                entry["ips"] = ok_ips
                resolved.append(entry)
        return resolved, messages

    def discovery_ranges(self) -> List[str]:
        return [str(n) for n in self.networks]

    def exclude_list(self) -> List[str]:
        out = [str(n.network_address) if n.num_addresses == 1 else str(n) for n in self.excluded]
        if not self.allow_self:  # loopback addresses are not part of the network
            out += sorted(ip for ip in self.self_ips if not ip.startswith("127.") and ip not in out)
        return out

    def summary(self) -> Dict:
        return {
            "authorized_networks": [str(n) for n in self.networks],
            "authorized_targets": [
                {k: v for k, v in t.items() if k in ("name", "address", "mac", "host")}
                for t in self.targets],
            "excluded": [str(n) for n in self.excluded],
            "self_ips": sorted(self.self_ips),
        }


def _as_list(value) -> List:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]
