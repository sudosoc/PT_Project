"""Turn raw scan data into rated findings."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .fingerprint import parse_banner
from .models import Service
from .nvd import NvdClient
from . import risk

_VULNERS = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b[\s\t]+(\d+(?:\.\d+)?)")
_SAMBA = re.compile(r"Samba\s+([\d.]+)", re.I)
_PHP = re.compile(r"PHP/([\d.]+)", re.I)


def _components(s: Service) -> List[Tuple[str, str, List[str]]]:
    """(product, version, cpes) pairs that can be looked up."""
    comps = []
    if s.product and s.version:
        comps.append((s.product, s.version, s.cpe))
    elif s.product and ("distcc" in s.product.lower() or "unreal" in s.product.lower()):
        comps.append((s.product, "", s.cpe))
    elif s.service in ("distccd",):
        comps.append(("distccd", "", []))
    text = f"{s.extrainfo} {s.banner}"
    m = _PHP.search(text)
    if m:
        comps.append(("PHP", m.group(1), []))
    smb = s.scripts.get("smb-os-discovery", "")
    m = _SAMBA.search(smb)
    if m:
        exact = ("samba" in (s.product or "").lower()
                 and re.match(r"^\d+\.\d+\.\d+", s.version or ""))
        if not exact:  # Nmap only gave a range such as "3.X - 4.X": use the exact SMB-reported one
            s.product, s.version = "Samba smbd", m.group(1)
            comps = [c for c in comps if "samba" not in c[0].lower()]
            comps.append(("Samba smbd", m.group(1), []))
    return comps


def _vulners(s: Service) -> Tuple[List[Dict], int]:
    out, exploits = [], 0
    text = s.scripts.get("vulners", "")
    for line in text.splitlines():
        if "*EXPLOIT*" in line:
            exploits += 1
        m = _VULNERS.search(line)
        if m:
            out.append({"id": m.group(1), "vul": float(m.group(2)), "v3": None, "v2": None,
                        "src": "vulners"})
    return out, exploits


def analyze_service(s: Service, client: Optional[NvdClient]) -> None:
    # 1. identify product/version from the banner when missing
    if s.banner and not (s.product and s.version):
        found = parse_banner(s.banner, s.service)
        s.product = s.product or found["product"]
        s.version = s.version or found["version"]
        s.service = found["service"] if s.service in ("", "unknown") and found["service"] else s.service
        if found["extrainfo"] and found["extrainfo"] not in s.extrainfo:
            s.extrainfo = (s.extrainfo + " " + found["extrainfo"]).strip()

    s.cves, s.exposure_flags = [], []
    s.cvss_score, s.cvss_version, s.cve_source, s.severity = None, "", "", "None"
    s.exploit_refs, s.risk_reason = 0, ""

    if s.state != "open":
        s.risk_reason = "Port state is open|filtered: not confirmed open, not rated."
        s.recommendation = "Re-test with a targeted probe to confirm the state."
        s.priority, s.priority_score = "P4", 0.0
        return

    s.exposure_flags = risk.exposure_flags(s)

    # 2. CVEs: NVD (cache/online) + vulners script output
    sources, seen = set(), {}
    if client is not None:
        for product, version, cpes in _components(s):
            cves, src = client.lookup(product, version, cpes)
            if src == "unavailable":
                s.risk_reason = "CVE data unavailable (offline and not in cache)."
            if cves:
                sources.add("nvd-cache" if src == "cache" else "nvd" if src == "nvd"
                            else "nvd-id")
            for c in cves:
                seen.setdefault(c["id"], dict(c, src="nvd"))
    vul, exploits = _vulners(s)
    s.exploit_refs = exploits
    for c in vul:
        if c["id"] in seen:
            seen[c["id"]]["src"] = "nvd+vulners"
        else:
            seen[c["id"]] = c
            sources.add("vulners")
    s.cves = sorted(seen.values(), key=lambda c: (-(risk.rate_cve(c)[0] or 0), c["id"]))
    s.cve_source = "+".join(sorted(sources))

    # 3. rating
    head = risk.headline(s.cves)
    if head:
        s.cvss_score, s.cvss_version, s.severity = head["_score"], head["_ver"], head["_sev"]
        how = "possible match" if head.get("possible") else "matched"
        extra = f" (+{len(s.cves) - 1} more)" if len(s.cves) > 1 else ""
        s.risk_reason = (f"{head['id']} CVSS {head['_ver']} {head['_score']} {how} for "
                         f"{s.product_version or s.service}{extra}")
        if head.get("possible"):
            s.risk_reason += "; version not confirmed - verify manually"
        if head.get("kev"):
            s.risk_reason += "; listed in CISA Known Exploited Vulnerabilities"
    elif not s.risk_reason:
        s.risk_reason = ("No known CVE matched." if (s.product and s.version)
                         else "Version not identified: CVE matching not possible.")
    if s.exposure_flags:
        s.risk_reason += ("; " if s.risk_reason else "") + "flags: " + ", ".join(s.exposure_flags)

    s.recommendation = risk.recommendation(s, s.exposure_flags, bool(s.cves))
    risk.prioritize(s)


def analyze_session(session, client: Optional[NvdClient]) -> List[Service]:
    services = session.services
    for svc in services:
        analyze_service(svc, client)
    # stable finding ids ordered by host/protocol/port
    for i, svc in enumerate(sorted(services, key=lambda x: (_ipkey(x.host), x.protocol, x.port)), 1):
        svc.finding_id = f"SVC-{i:03d}"
    session.replace_services(services)
    session.stage_done("analysis")
    return services


def _ipkey(ip: str):
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (999,)
