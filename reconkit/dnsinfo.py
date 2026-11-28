"""DNS information gathering with raw UDP queries (no external tools needed)."""
from __future__ import annotations

import random
import re
import socket
import struct
from typing import Dict, List, Optional, Tuple

from .models import Service, utcnow
from .runner import Runner, tool

TXT, PTR = 16, 12
IN, CH = 1, 3


def _build(name: str, qtype: int, qclass: int) -> bytes:
    header = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, qclass)


def _read_name(data: bytes, off: int) -> Tuple[str, int]:
    labels, jumped, end = [], False, off
    for _ in range(128):
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("latin-1"))
        off += 1 + ln
    return ".".join(labels), (end if jumped else off)


def _parse(data: bytes) -> Tuple[int, List[str]]:
    if len(data) < 12:
        return -1, []
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0xF
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    answers = []
    for _ in range(an):
        _, off = _read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        if rtype == TXT:
            parts, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                parts.append(rdata[i + 1:i + 1 + n].decode("latin-1"))
                i += 1 + n
            answers.append("".join(parts))
        elif rtype == PTR:
            answers.append(_read_name(data, off)[0])
        off += rdlen
    return rcode, answers


def query(server: str, name: str, qtype: int, qclass: int, timeout: float = 3.0
          ) -> Tuple[int, List[str]]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(_build(name, qtype, qclass), (server, 53))
        data, _ = s.recvfrom(4096)
        return _parse(data)
    except (socket.timeout, OSError):
        return -1, []
    finally:
        s.close()


def _rev(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def gather(ips: List[str], services: List[Service], runner: Runner, session,
           timeout: float = 3.0) -> List[Dict]:
    """Reverse lookups for every host; BIND-style CHAOS queries where port 53 is open."""
    records: List[Dict] = []
    now = utcnow()
    dns_hosts = {s.host for s in services if s.port == 53 and s.state in ("open", "open|filtered")}
    for ip in ips:
        if runner.dry_run:
            runner._say(f"[dry-run] DNS queries for {ip}")
            continue
        # Reverse lookup through the system resolver.
        try:
            name = socket.gethostbyaddr(ip)[0]
            records.append({"host": ip, "query": f"PTR {ip}", "answer": name,
                            "source": "system resolver", "time": now})
            for h in session.hosts:
                if h.ip == ip and not h.hostname:
                    h.hostname = name
                    session.add_host(h)
        except (socket.herror, socket.gaierror, OSError):
            records.append({"host": ip, "query": f"PTR {ip}", "answer": "(no record)",
                            "source": "system resolver", "time": now})
        if ip not in dns_hosts:
            continue
        # Ask the host itself (it runs a DNS server).
        rcode, ans = query(ip, _rev(ip), PTR, IN, timeout)
        records.append({"host": ip, "query": f"PTR {ip} @{ip}",
                        "answer": "; ".join(ans) or f"(no answer, rcode {rcode})",
                        "source": "python-dns", "time": now})
        for qname in ("version.bind", "hostname.bind", "id.server"):
            rcode, ans = query(ip, qname, TXT, CH, timeout)
            text = "; ".join(ans) if ans else f"(no answer, rcode {rcode})"
            records.append({"host": ip, "query": f"CHAOS TXT {qname} @{ip}", "answer": text,
                            "source": "python-dns", "time": now})
            if qname == "version.bind" and ans:
                _apply_version(services, ip, ans[0])
        dig = tool("dig")
        if dig:
            res = runner.run([dig, f"@{ip}", "version.bind", "chaos", "txt", "+short"],
                             f"dig version.bind {ip}", timeout=15)
            if res.stdout.strip():
                records.append({"host": ip, "query": f"dig @{ip} version.bind chaos txt",
                                "answer": res.stdout.strip().replace("\n", "; "),
                                "source": "dig", "time": now})
    return records


def _apply_version(services: List[Service], ip: str, text: str):
    text = text.strip().strip('"')
    for s in services:
        if s.host != ip or s.port != 53 or s.state != "open":
            continue
        if not s.banner:
            s.banner, s.banner_source = f"version.bind: {text}"[:200], "python-dns"
        m = re.match(r"^(?:BIND\s*)?(\d+\.\d+[\w.\-]*)", text, re.I)
        if m and not s.version:
            s.product, s.version = s.product or "ISC BIND", m.group(1)
        m = re.match(r"dnsmasq-([\d.]+)", text, re.I)
        if m and not s.version:
            s.product, s.version = "dnsmasq", m.group(1)
