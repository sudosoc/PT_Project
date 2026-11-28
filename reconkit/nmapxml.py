"""Parse Nmap XML (-oX / -oA) into Host and Service records."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple, Union

from .models import Host, Service, utcnow


def parse_xml(source: Union[str, Path], evidence: str = "") -> Tuple[List[Host], List[Service], Dict]:
    """`source` is a file path, or raw XML text."""
    text = str(source)
    if not text.lstrip().startswith("<"):
        text = Path(source).read_text(encoding="utf-8", errors="replace")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc

    info = {"nmap_version": root.get("version", ""), "args": root.get("args", ""),
            "start": root.get("startstr", "")}
    now = utcnow()
    hosts: List[Host] = []
    services: List[Service] = []

    for h in root.findall("host"):
        status = h.find("status")
        state = status.get("state") if status is not None else "up"
        ip, mac, vendor = "", "", ""
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", "").lower(), a.get("vendor", "")
        if not ip:
            continue
        hostname = ""
        hn = h.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")
        os_guess, os_acc = "", ""
        best = h.find("os/osmatch")
        if best is not None:
            os_guess, os_acc = best.get("name", ""), best.get("accuracy", "")
        hosts.append(Host(ip=ip, mac=mac, vendor=vendor, hostname=hostname, status=state,
                          os_guess=os_guess, os_accuracy=os_acc, scan_time=now))

        for p in h.findall("ports/port"):
            st = p.find("state")
            pstate = st.get("state", "") if st is not None else ""
            if pstate not in ("open", "open|filtered"):
                continue
            sv = p.find("service")
            svc = Service(host=ip, port=int(p.get("portid", "0")),
                          protocol=p.get("protocol", "tcp"), state=pstate,
                          evidence=evidence, scan_time=now, detected_by="nmap")
            if sv is not None:
                svc.service = sv.get("name", "")
                svc.product = sv.get("product", "")
                svc.version = sv.get("version", "")
                svc.extrainfo = sv.get("extrainfo", "")
                svc.tunnel = sv.get("tunnel", "")
                svc.cpe = [c.text for c in sv.findall("cpe") if c.text]
            for sc in p.findall("script"):
                svc.scripts[sc.get("id", "script")] = (sc.get("output", "") or "").strip()
            if svc.scripts.get("banner") and not svc.banner:
                svc.banner, svc.banner_source = svc.scripts["banner"][:200], "nmap"
            services.append(svc)
    return hosts, services, info
