"""Shared constants: severities, profiles, port lists, service tables."""
from __future__ import annotations

SEVERITIES = ["Critical", "High", "Medium", "Low", "None"]
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0}
SEVERITY_COLORS = {  # hex without '#'
    "Critical": "B71C1C",
    "High": "E65100",
    "Medium": "F9A825",
    "Low": "2E7D32",
    "None": "607D8B",
}

PRIORITY_LABELS = {
    "P1": "Investigate immediately",
    "P2": "Investigate soon",
    "P3": "Review",
    "P4": "Low attention",
}

# Weight of each exposure flag in the priority score (CVSS severity is separate).
FLAG_WEIGHTS = {
    "Backdoor / unauthenticated shell": 500,
    "Legacy/trust-based service": 120,
    "Cleartext protocol": 60,
    "Unnecessary exposure": 60,
    "End-of-life software": 50,
}
SEVERITY_WEIGHT = 100  # per severity rank step
SCORE_WEIGHT = 5       # per CVSS point
EXPLOIT_BONUS = 25     # a public exploit is referenced for the service
PRIORITY_THRESHOLDS = [("P1", 450), ("P2", 120), ("P3", 50), ("P4", 0)]

# Scan profiles.
PROFILES = {
    "quick": {
        "description": "Top 1000 TCP ports, version detection. Fast overview.",
        "tcp_ports": None,          # None = nmap default top 1000
        "udp_top": 0,
        "timing": "-T4",
        "scripts": "default",
        "os_detect": False,
        "vulners": False,
    },
    "standard": {
        "description": "All 65535 TCP ports, top 100 UDP, versions, default scripts, OS detection.",
        "tcp_ports": "1-65535",
        "udp_top": 100,
        "timing": "-T4",
        "scripts": "default,safe",
        "os_detect": True,
        "vulners": False,
    },
    "full": {
        "description": "Standard plus CVE lookup (vulners) and wider UDP coverage. Slowest.",
        "tcp_ports": "1-65535",
        "udp_top": 200,
        "timing": "-T3",
        "scripts": "default,safe,discovery",
        "os_detect": True,
        "vulners": True,
    },
}

# Common TCP ports used by the Python engine ("top" list).
TOP_TCP_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1099, 1110, 1433, 1521, 1524, 1720, 1723,
    1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3632, 3986, 4899, 5000, 5009,
    5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379, 6646, 6667, 7070,
    8000, 8008, 8009, 8080, 8081, 8180, 8443, 8888, 9100, 9999, 10000, 27017, 32768, 49152, 49153,
    49154, 49155, 49156, 49157,
]

# Fallback service names for the Python engine (port -> name).
SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 512: "exec", 513: "login", 514: "shell", 993: "imaps", 995: "pop3s",
    1099: "java-rmi", 1433: "ms-sql-s", 1521: "oracle", 1524: "ingreslock", 2049: "nfs",
    2121: "ftp", 3306: "mysql", 3389: "ms-wbt-server", 3632: "distccd", 5432: "postgresql",
    5900: "vnc", 6000: "X11", 6379: "redis", 6667: "irc", 8009: "ajp13", 8080: "http-proxy",
    8180: "http", 8443: "https-alt", 27017: "mongodb",
}

# Ports where TLS is spoken immediately after connect.
TLS_PORTS = {443, 465, 636, 993, 995, 8443, 9443}

# Ports/services that speak HTTP.
HTTP_PORTS = {80, 81, 8000, 8008, 8080, 8081, 8180, 8443, 8888, 443, 9443}
