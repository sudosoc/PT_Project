"""Build the format-independent report model from a session."""
from __future__ import annotations

from collections import Counter, OrderedDict
from pathlib import Path
from typing import Dict, List

from . import __version__
from .constants import PRIORITY_LABELS, SEVERITIES, SEVERITY_RANK
from .models import Service

TITLE = "Network Reconnaissance and Attack Surface Assessment"
DISCLAIMER = ("This report was produced with ReconKit for an authorized security assessment. "
              "Only systems listed in the scope were tested. Results describe the state of the "
              "network at scan time and must not be used against systems you do not own or "
              "have written permission to test.")

METHODOLOGY = [
    ("Host discovery", "Live hosts in the authorized network are found with Nmap ping/ARP "
                       "discovery. Excluded addresses and the scanner itself are never probed."),
    ("TCP/UDP port scanning", "All TCP ports (profile dependent) and the most common UDP ports "
                              "are scanned to list exposed services."),
    ("Service and version detection", "Nmap probes identify the product, version and operating "
                                      "system behind each open port."),
    ("Banner grabbing", "Python sockets (and Netcat when requested) read the service greeting "
                        "to confirm what Nmap reported."),
    ("DNS and network information", "Reverse lookups and CHAOS queries (version.bind) collect "
                                    "naming information."),
    ("CVE matching and rating", "Detected versions are matched to CVEs in the NVD. Severity "
                                "follows CVSS (v3.x when available, otherwise v2), shown with the "
                                "NVD qualitative ranges. Exposure flags (cleartext, legacy, "
                                "unnecessary exposure, end-of-life, backdoor) are reported "
                                "separately and raise the priority."),
]

SERVICE_COLUMNS = [
    ("ID", "finding_id"), ("Host", "host"), ("Port", "port_proto"), ("Service", "service"),
    ("Product / Version", "product_version"), ("CVSS", "cvss"), ("Severity", "severity"),
    ("Priority", "priority"), ("CVEs", "cves_text"), ("Exposure flags", "flags_text"),
    ("Banner", "banner"),
]
HOST_COLUMNS = [
    ("IP", "ip"), ("MAC", "mac"), ("Vendor", "vendor"), ("Hostname", "hostname"),
    ("Role", "role"), ("OS guess", "os_guess"), ("Open TCP", "open_tcp"), ("Open UDP", "open_udp"),
    ("Highest severity", "highest"),
]


def _service_row(s: Service) -> Dict:
    top = [c["id"] + ("?" if c.get("possible") else "") for c in s.cves[:3]]
    more = f" (+{len(s.cves) - 3})" if len(s.cves) > 3 else ""
    return {
        "finding_id": s.finding_id, "host": s.host, "port": s.port, "protocol": s.protocol,
        "state": s.state, "port_proto": f"{s.port}/{s.protocol}", "service": s.service,
        "product": s.product, "version": s.version, "product_version": s.product_version,
        "extrainfo": s.extrainfo,
        "cvss": f"{s.cvss_score} (v{s.cvss_version})" if s.cvss_score is not None else "n/a",
        "cvss_score": s.cvss_score, "cvss_version": s.cvss_version, "severity": s.severity,
        "priority": s.priority, "priority_score": s.priority_score,
        "cves_text": (", ".join(top) + more) if top else "none matched",
        "cve_count": len(s.cves), "cve_ids": [c["id"] for c in s.cves],
        "cve_source": s.cve_source, "flags_text": ", ".join(s.exposure_flags) or "-",
        "exposure_flags": s.exposure_flags, "exploit_refs": s.exploit_refs,
        "banner": s.banner, "banner_source": s.banner_source, "risk_reason": s.risk_reason,
        "recommendation": s.recommendation, "evidence": s.evidence, "scan_time": s.scan_time,
        "detected_by": s.detected_by,
        "cve_detail": [{"id": c["id"], "v3": c.get("v3"), "v2": c.get("v2"), "kev": c.get("kev", 0),
                        "possible": bool(c.get("possible"))} for c in s.cves],
    }


def build(session) -> Dict:
    d = session.data
    services = sorted(session.services, key=lambda s: (-s.priority_score, s.host, s.port))
    rows = [_service_row(s) for s in services]
    hosts = []
    for h in session.hosts:
        mine = [s for s in services if s.host == h.ip]
        sev = max((s.severity for s in mine), key=lambda x: SEVERITY_RANK[x], default="None")
        hosts.append({**h.to_dict(),
                      "open_tcp": sum(1 for s in mine if s.protocol == "tcp" and s.state == "open"),
                      "open_udp": sum(1 for s in mine if s.protocol == "udp"),
                      "highest": sev if mine else "-"})
    hosts.sort(key=lambda h: tuple(int(p) for p in h["ip"].split(".")))

    sev_count = Counter(r["severity"] for r in rows if r["state"] == "open")
    pri_count = Counter(r["priority"] for r in rows)
    flag_count = Counter(f for r in rows for f in r["exposure_flags"])
    scanned = [h for h in hosts if h["open_tcp"] or h["open_udp"]]

    # recommendations grouped by text
    grouped: "OrderedDict[str, List[str]]" = OrderedDict()
    for r in rows:
        if r["recommendation"] and r["state"] == "open":
            grouped.setdefault(r["recommendation"], []).append(
                f"{r['host']}:{r['port_proto']} ({r['service'] or '?'})")
    recs = [{"recommendation": k, "affected": v} for k, v in grouped.items()]

    top = [r for r in rows if r["priority"] in ("P1", "P2")]
    summary_text = (
        f"{len(hosts)} host(s) were discovered and {len(scanned)} scanned; "
        f"{sum(1 for r in rows if r['state'] == 'open')} open service(s) were found. "
        f"Severity: " + ", ".join(f"{sev_count.get(s, 0)} {s}" for s in SEVERITIES) + ". "
        + (f"{len(top)} service(s) need attention first (priority P1/P2)." if top
           else "No service reached priority P1/P2."))

    shots = []
    if session.screenshots_dir.exists():
        shots = sorted(p for p in session.screenshots_dir.iterdir()
                       if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif"))

    return {
        "title": TITLE, "tool_version": __version__, "disclaimer": DISCLAIMER,
        "meta": d.get("meta", {}), "scope": d.get("scope", {}), "local": d.get("local", {}),
        "summary": {"text": summary_text, "hosts": len(hosts), "scanned_hosts": len(scanned),
                    "open_services": sum(1 for r in rows if r["state"] == "open"),
                    "severity": {s: sev_count.get(s, 0) for s in SEVERITIES},
                    "priority": {p: pri_count.get(p, 0) for p in PRIORITY_LABELS},
                    "flags": dict(flag_count)},
        "hosts": hosts, "services": rows, "priorities": top, "recommendations": recs,
        "dns": d.get("dns", []), "commands": d.get("commands", []),
        "warnings": d.get("warnings", []), "stages": d.get("stages", []),
        "methodology": METHODOLOGY, "screenshots": [str(p) for p in shots],
        "priority_labels": PRIORITY_LABELS,
    }
