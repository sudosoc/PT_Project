"""Identify product/version from a banner string."""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

# (regex, service, product) - first group is the version when present.
_RULES: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"SSH-\d\.\d+-OpenSSH[_-]([\w.]+)", re.I), "ssh", "OpenSSH"),
    (re.compile(r"SSH-\d\.\d+-dropbear[_-]?([\w.]*)", re.I), "ssh", "Dropbear"),
    (re.compile(r"\(vsFTPd ([\d.]+)\)", re.I), "ftp", "vsftpd"),
    (re.compile(r"ProFTPD ([\d.]+[a-z\d]*)", re.I), "ftp", "ProFTPD"),
    (re.compile(r"Pure-FTPd", re.I), "ftp", "Pure-FTPd"),
    (re.compile(r"FileZilla Server(?: version)? ([\d.]+)", re.I), "ftp", "FileZilla Server"),
    (re.compile(r"\bPostfix\b", re.I), "smtp", "Postfix"),
    (re.compile(r"\bExim ([\d.]+)", re.I), "smtp", "Exim"),
    (re.compile(r"\bSendmail ([\d./]+)", re.I), "smtp", "Sendmail"),
    (re.compile(r"Dovecot", re.I), "imap", "Dovecot"),
    (re.compile(r"Apache-Coyote/([\d.]+)", re.I), "http", "Apache Tomcat/Coyote JSP engine"),
    (re.compile(r"Apache/([\d.]+)", re.I), "http", "Apache httpd"),
    (re.compile(r"nginx/([\d.]+)", re.I), "http", "nginx"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "http", "Microsoft IIS httpd"),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "http", "lighttpd"),
    (re.compile(r"\bRFB (\d{3}\.\d{3})"), "vnc", "VNC protocol"),
    (re.compile(r"UnrealIRCd[- ]?([\d.]+[\w.]*)", re.I), "irc", "UnrealIRCd"),
    (re.compile(r"NOTICE AUTH|^:\S+ (?:NOTICE|00\d) ", re.I), "irc", ""),
    (re.compile(r"login:\s*$", re.I), "telnet", ""),
    (re.compile(r"^220[ -].*ftp|^220 .*FTP server", re.I), "ftp", ""),
    (re.compile(r"^220[ -].*SMTP", re.I), "smtp", ""),
    (re.compile(r"^\+OK .*(POP3|Dovecot)", re.I), "pop3", ""),
    (re.compile(r"^\* OK .*IMAP", re.I), "imap", ""),
]
_PHP = re.compile(r"PHP/([\d.]+[\w.\-]*)", re.I)
_MYSQL = re.compile(r"(?<![\d.])(\d+\.\d+\.\d+[\w.+~\-]*)")


def parse_banner(banner: str, service: str = "") -> Dict[str, str]:
    """Return {service, product, version, extrainfo} found in the banner (may be empty)."""
    out = {"service": "", "product": "", "version": "", "extrainfo": ""}
    if not banner:
        return out
    for rx, svc, product in _RULES:
        m = rx.search(banner)
        if m:
            out.update(service=svc, product=product,
                       version=(m.group(1) if m.groups() else "") or "")
            break
    else:
        if service == "mysql" or "mysql_native_password" in banner:
            m = _MYSQL.search(banner)
            if m:
                out.update(service="mysql", product="MySQL", version=m.group(1))
    php = _PHP.search(banner)
    if php:
        out["extrainfo"] = f"PHP/{php.group(1)}"
    return out
