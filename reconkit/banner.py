"""Banner grabbing with plain Python sockets (plus optional Netcat cross-check)."""
from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

from .constants import HTTP_PORTS, TLS_PORTS
from .fingerprint import parse_banner
from .models import Service

MAX_BANNER = 200
_IAC = re.compile(rb"\xff[\xfb-\xfe].|\xff.")


def _clean(data: bytes) -> str:
    data = _IAC.sub(b"", data)
    text = "".join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else "." for b in data)
    text = re.sub(r"[\r\n\t]+", " | ", text).strip(" |")
    text = re.sub(r"\.{3,}", "..", text)
    return text[:MAX_BANNER]


def _protocol_hint(data: bytes, port: int) -> Dict[str, str]:
    """Recognize binary greetings (MySQL, Telnet negotiation) from raw bytes."""
    if len(data) > 8 and data[4] == 0x0A and 0x30 <= data[5] <= 0x39:
        end = data.find(b"\x00", 5)
        ver = data[5:end].decode("latin-1", "replace") if end > 5 else ""
        m = re.match(r"(\d+\.\d+\.\d+[\w.+~\-]*)", ver)
        if m:
            return {"service": "mysql", "product": "MySQL", "version": m.group(1)}
    if data[:1] == bytes([255]) and len(data) >= 3 and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return {"service": "telnet"}
    return {}


def _http_summary(raw: bytes) -> str:
    text = raw.decode("latin-1", "replace")
    lines = [l.strip() for l in text.split("\r\n") if l.strip()]
    keep = [lines[0]] if lines else []
    for l in lines[1:]:
        if l.lower().startswith(("server:", "x-powered-by:", "www-authenticate:")):
            keep.append(l)
    return _clean(" | ".join(keep).encode("latin-1", "replace"))


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")   # old servers (lab targets) use weak ciphers
    except ssl.SSLError:
        pass
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (AttributeError, ValueError):
        pass
    return ctx


def grab(host: str, port: int, timeout: float = 3.0, service: str = "",
         tunnel: str = "") -> Dict[str, str]:
    """Connect, read the greeting, probe if silent. Returns {banner, tls, error}."""
    result = {"banner": "", "tls": "", "error": "", "hint": {}}
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if port in TLS_PORTS or tunnel == "ssl":
            try:
                sock = _tls_context().wrap_socket(sock, server_hostname=None)
                cipher = sock.cipher()
                result["tls"] = f"{sock.version()} {cipher[0] if cipher else ''}".strip()
            except (ssl.SSLError, OSError) as exc:
                result["error"] = f"TLS handshake failed: {exc}"
                return result
        sock.settimeout(min(timeout, 1.5))
        data = b""
        try:
            data = sock.recv(1024)
        except (socket.timeout, OSError):
            data = b""
        is_http = port in HTTP_PORTS or service.startswith("http")
        if not data or is_http:
            sock.settimeout(timeout)
            probe = (f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ReconKit\r\n\r\n"
                     if is_http else "\r\n")
            try:
                sock.sendall(probe.encode())
                reply = b""
                while len(reply) < 4096:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    reply += chunk
                    if b"\r\n\r\n" in reply:
                        break
                data = reply or data
            except (socket.timeout, OSError):
                pass
        result["hint"] = _protocol_hint(data, port)
        if is_http and data.startswith(b"HTTP"):
            result["banner"] = _http_summary(data)
        else:
            result["banner"] = _clean(data)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
    except OSError as exc:
        result["error"] = str(exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return result


def grab_many(services: List[Service], timeout: float = 3.0, threads: int = 50,
              progress=None) -> int:
    """Grab banners for every open TCP service. Updates the records in place."""
    targets = [s for s in services if s.protocol == "tcp" and s.state == "open"]
    if not targets:
        return 0

    def work(s: Service):
        return s, grab(s.host, s.port, timeout, s.service, s.tunnel)

    got = 0
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 200))) as pool:
        for s, res in pool.map(work, targets):
            if res["tls"]:
                s.scripts["tls"] = res["tls"]
            if res["banner"]:
                s.banner, s.banner_source = res["banner"], "python-socket"
                got += 1
                _apply_hint(s, res.get("hint", {}))
                _enrich(s)
            if progress:
                progress()
    return got


def _apply_hint(s: Service, hint: Dict[str, str]):
    if not hint:
        return
    if hint.get("service") and s.service in ("", "unknown"):
        s.service = hint["service"]
    if hint.get("product") and not s.product:
        s.product = hint["product"]
    if hint.get("version") and not s.version:
        s.version = hint["version"]


def _enrich(s: Service):
    """Fill product/version from the banner when the scanner could not."""
    found = parse_banner(s.banner, s.service)
    if s.service in ("", "unknown") and found["service"]:
        s.service = found["service"]
    if not s.product and found["product"]:
        s.product = found["product"]
    if not s.version and found["version"]:
        s.version = found["version"]
    if found["extrainfo"] and found["extrainfo"] not in s.extrainfo:
        s.extrainfo = (s.extrainfo + " " + found["extrainfo"]).strip()


def netcat_grab(runner, nc_path: str, s: Service, timeout: int = 3) -> str:
    """Cross-check a banner with Netcat. Returns the cleaned banner (may be empty)."""
    res = runner.run([nc_path, "-n", "-w", str(timeout), s.host, str(s.port)],
                     label=f"netcat {s.host}:{s.port}", timeout=timeout + 5, input_text="\r\n")
    return _clean((res.stdout or "").encode("latin-1", "replace"))
