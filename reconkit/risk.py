"""CVSS-based severity rating, exposure flags and prioritization."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .constants import (EXPLOIT_BONUS, FLAG_WEIGHTS, PRIORITY_THRESHOLDS, SCORE_WEIGHT,
                        SEVERITY_RANK, SEVERITY_WEIGHT)
from .models import Service

KEV_BONUS = 100  # listed in CISA's Known Exploited Vulnerabilities catalog


def severity_v3(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def severity_v2(score: float) -> str:
    """NVD qualitative ranges for CVSS v2 (there is no Critical)."""
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def rate_cve(cve: Dict) -> Tuple[Optional[float], str, str]:
    """(score, cvss_version, severity) preferring CVSS v3, then v2, then a vulners score."""
    if cve.get("v3") is not None:
        return cve["v3"], cve.get("v3ver") or "3.x", severity_v3(cve["v3"])
    if cve.get("v2") is not None:
        return cve["v2"], "2.0", severity_v2(cve["v2"])
    if cve.get("vul") is not None:
        return cve["vul"], "vulners", severity_v3(cve["vul"])
    return None, "", "None"


def headline(cves: List[Dict]) -> Optional[Dict]:
    """The CVE that defines the service rating (confirmed matches win over 'possible')."""
    pool = [c for c in cves if not c.get("possible")] or cves
    best, best_key = None, None
    for c in pool:
        score, ver, sev = rate_cve(c)
        if score is None:
            continue
        key = (SEVERITY_RANK[sev], score, c.get("kev", 0))
        if best_key is None or key > best_key:
            best, best_key = {**c, "_score": score, "_ver": ver, "_sev": sev}, key
    return best


# ------------------------------------------------------------- exposure flags
_CLEARTEXT = "Cleartext protocol"
_LEGACY = "Legacy/trust-based service"
_UNNEEDED = "Unnecessary exposure"
_BACKDOOR = "Backdoor / unauthenticated shell"
_EOL = "End-of-life software"

# service name -> flags
_BY_SERVICE = {
    "telnet": [_CLEARTEXT, _UNNEEDED],
    "ftp": [_CLEARTEXT],
    "tftp": [_CLEARTEXT, _UNNEEDED],
    "exec": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "login": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "shell": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "rexec": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "rlogin": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "rsh": [_LEGACY, _CLEARTEXT, _UNNEEDED],
    "vnc": [_CLEARTEXT, _UNNEEDED],
    "x11": [_UNNEEDED],
    "nfs": [_UNNEEDED],
    "rpcbind": [_UNNEEDED],
    "netbios-ssn": [_UNNEEDED],
    "microsoft-ds": [_UNNEEDED],
    "mysql": [_UNNEEDED], "postgresql": [_UNNEEDED], "ms-sql-s": [_UNNEEDED],
    "oracle": [_UNNEEDED], "mongodb": [_UNNEEDED], "redis": [_UNNEEDED],
    "java-rmi": [_UNNEEDED], "distccd": [_UNNEEDED], "irc": [_UNNEEDED], "ajp13": [_UNNEEDED],
    "ingreslock": [_BACKDOOR], "bindshell": [_BACKDOOR],
    "snmp": [_CLEARTEXT],
}
_BY_PORT = {23: "telnet", 21: "ftp", 512: "exec", 513: "login", 514: "shell", 1524: "ingreslock",
            6000: "x11", 5900: "vnc", 2049: "nfs", 111: "rpcbind", 139: "netbios-ssn",
            445: "microsoft-ds", 3306: "mysql", 5432: "postgresql", 1099: "java-rmi",
            3632: "distccd", 8009: "ajp13", 6667: "irc", 69: "tftp", 161: "snmp",
            1433: "ms-sql-s", 1521: "oracle", 27017: "mongodb", 6379: "redis"}

# (product regex fragment, max version tuple exclusive) - software no longer supported
_EOL_RULES = [
    ("apache httpd", (2, 4)), ("php", (7, 4)), ("mysql", (5, 7)), ("mariadb", (10, 4)),
    ("postgresql", (10,)), ("isc bind", (9, 11)), ("bind", (9, 11)), ("samba", (4, 10)),
    ("openssh", (7, 4)), ("proftpd", (1, 3, 5)), ("tomcat", (8, 5)), ("vsftpd", (2, 3, 5)),
]


def _vtuple(version: str) -> Tuple[int, ...]:
    import re
    parts = re.findall(r"\d+", version or "")
    return tuple(int(p) for p in parts[:4])


def exposure_flags(s: Service) -> List[str]:
    name = (s.service or "").lower()
    if name.startswith("http") or name in ("ssl/http", "https"):
        key = ""
    else:
        key = name if name in _BY_SERVICE else _BY_PORT.get(s.port, "")
    flags = list(_BY_SERVICE.get(key, []))
    if s.tunnel == "ssl" and _CLEARTEXT in flags:
        flags.remove(_CLEARTEXT)
    prod = (s.product or "").lower()
    ver = _vtuple(s.version)
    if ver:
        for frag, limit in _EOL_RULES:
            if frag in prod and ver < limit:
                if _EOL not in flags:
                    flags.append(_EOL)
                break
    return flags


# ----------------------------------------------------------- recommendations
_REC = {
    "telnet": "Disable Telnet and use SSH instead; if unavoidable, restrict by firewall to admin hosts.",
    "ftp": "Replace FTP with SFTP/FTPS, upgrade or remove the daemon, and restrict access by firewall.",
    "exec": "Disable the r-services (rexec/rlogin/rsh); use SSH with key authentication.",
    "login": "Disable the r-services (rexec/rlogin/rsh); use SSH with key authentication.",
    "shell": "Disable the r-services (rexec/rlogin/rsh); use SSH with key authentication.",
    "ingreslock": "A shell is listening here. Treat the host as compromised: find and remove the service, then rebuild.",
    "vnc": "Do not expose VNC directly; tunnel it through SSH/VPN and enforce strong authentication.",
    "x11": "Block TCP 6000+ at the firewall; use SSH X11 forwarding if remote display is needed.",
    "nfs": "Restrict exports to specific hosts, avoid no_root_squash, and block NFS from untrusted networks.",
    "rpcbind": "Block rpcbind (111) from untrusted networks and remove it if NFS/NIS are not needed.",
    "netbios-ssn": "Block SMB/NetBIOS from untrusted networks; update Samba and disable SMBv1 and guest access.",
    "microsoft-ds": "Block SMB from untrusted networks; update Samba and disable SMBv1 and guest access.",
    "mysql": "Bind the database to localhost or a management network, update it, and remove anonymous/remote root.",
    "postgresql": "Bind the database to localhost or a management network and restrict pg_hba.conf.",
    "java-rmi": "Do not expose the RMI registry; restrict by firewall or remove the service.",
    "distccd": "Remove distccd or restrict it with --allow to trusted build hosts only.",
    "irc": "Remove the IRC daemon if unused; if needed, update to a vetted release and restrict access.",
    "ajp13": "Disable the AJP connector or bind it to localhost and set a secret.",
    "ssh": "Keep OpenSSH updated, disable password and root login, and restrict by firewall.",
    "smtp": "Hide version banners, restrict relaying, and update the mail server.",
    "domain": "Restrict recursion and zone transfers, hide the version, and update the DNS server.",
    "http": "Update the web server and applications, remove default pages and unused modules, enable HTTPS.",
    "tftp": "Disable TFTP unless required; restrict to a management network.",
}


def recommendation(s: Service, flags: List[str], has_cves: bool) -> str:
    key = (s.service or "").lower()
    key = key if key in _REC else _BY_PORT.get(s.port, key)
    if key.startswith("http"):
        key = "http"
    parts = []
    if key in _REC:
        parts.append(_REC[key])
    if has_cves:
        parts.append("Update to a supported, patched version.")
    if _EOL in flags:
        parts.append("The software is end-of-life: migrate to a supported release.")
    if not parts:
        parts.append("Confirm the service is needed; if not, disable it and close the port.")
    out = []
    for p in parts:
        if p not in out:
            out.append(p)
    return " ".join(out)


def prioritize(s: Service) -> None:
    sev = s.severity
    score = SEVERITY_RANK.get(sev, 0) * SEVERITY_WEIGHT + (s.cvss_score or 0) * SCORE_WEIGHT
    score += sum(FLAG_WEIGHTS.get(f, 0) for f in s.exposure_flags)
    if s.exploit_refs:
        score += EXPLOIT_BONUS
    if any(c.get("kev") for c in s.cves if not c.get("possible")):
        score += KEV_BONUS
    s.priority_score = round(score, 1)
    for label, floor in PRIORITY_THRESHOLDS:
        if score >= floor:
            s.priority = label
            break
