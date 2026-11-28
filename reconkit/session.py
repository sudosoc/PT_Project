"""A session = one reconnaissance run: its folder, evidence and collected data."""
from __future__ import annotations

import json
import os
import platform
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .models import Host, Service, utcnow

DEFAULT_OUTPUT = Path("output") / "sessions"
LATEST_FILE = ".latest"


class Session:
    def __init__(self, directory: Path, data: Optional[Dict] = None):
        self.dir = Path(directory)
        self.data: Dict = data or {}
        self.evidence_dir = self.dir / "evidence"
        self.screenshots_dir = self.dir / "screenshots"

    # ------------------------------------------------------------ lifecycle
    @classmethod
    def create(cls, output_root: Path, scope_summary: Dict, local: Dict, label: str = "") -> "Session":
        output_root = Path(output_root)
        sid = datetime.now().strftime("%Y%m%d_%H%M%S")
        directory = output_root / sid
        n = 1
        while directory.exists():
            n += 1
            directory = output_root / f"{sid}_{n}"
        s = cls(directory)
        s.evidence_dir.mkdir(parents=True, exist_ok=True)
        s.screenshots_dir.mkdir(parents=True, exist_ok=True)
        s.data = {
            "meta": {"id": directory.name, "label": label, "created": utcnow(),
                     "tool": "ReconKit", "tool_version": __version__,
                     "platform": f"{platform.system()} {platform.release()}",
                     "python": platform.python_version()},
            "scope": scope_summary, "local": local,
            "hosts": {}, "services": [], "discovery": [], "dns": [], "commands": [],
            "warnings": [], "stages": [],
        }
        s.save()
        (output_root / LATEST_FILE).write_text(directory.name, encoding="utf-8")
        return s

    @classmethod
    def open(cls, path: Path) -> "Session":
        path = Path(path)
        f = path / "session.json"
        if not f.exists():
            raise FileNotFoundError(f"No session.json in {path}")
        s = cls(path, json.loads(f.read_text(encoding="utf-8")))
        s.evidence_dir.mkdir(exist_ok=True)
        s.screenshots_dir.mkdir(exist_ok=True)
        return s

    @classmethod
    def latest(cls, output_root: Path) -> "Session":
        output_root = Path(output_root)
        marker = output_root / LATEST_FILE
        if marker.exists():
            cand = output_root / marker.read_text(encoding="utf-8").strip()
            if (cand / "session.json").exists():
                return cls.open(cand)
        dirs = sorted(p for p in output_root.glob("*") if (p / "session.json").exists()) \
            if output_root.exists() else []
        if not dirs:
            raise FileNotFoundError(f"No sessions found in {output_root}. Run a scan first.")
        return cls.open(dirs[-1])

    @classmethod
    def list_sessions(cls, output_root: Path) -> List[Dict]:
        out = []
        for p in sorted(Path(output_root).glob("*")) if Path(output_root).exists() else []:
            f = p / "session.json"
            if f.exists():
                try:
                    d = json.loads(f.read_text(encoding="utf-8"))
                    out.append({"id": p.name, "created": d["meta"].get("created", ""),
                                "hosts": len(d.get("hosts", {})),
                                "services": len(d.get("services", [])),
                                "stages": ",".join(d.get("stages", []))})
                except (ValueError, KeyError):
                    continue
        return out

    def save(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / "session.json.tmp"
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.dir / "session.json")

    # ----------------------------------------------------------------- data
    @property
    def hosts(self) -> List[Host]:
        return [Host.from_dict(h) for h in self.data.get("hosts", {}).values()]

    @property
    def services(self) -> List[Service]:
        return [Service.from_dict(s) for s in self.data.get("services", [])]

    def add_host(self, host: Host):
        cur = self.data["hosts"].get(host.ip, {})
        new = host.to_dict()
        for k, v in new.items():
            if v or k not in cur:
                cur[k] = v
        self.data["hosts"][host.ip] = cur

    def set_services(self, services: List[Service]):
        """Merge services by (host, protocol, port); new non-empty values win."""
        index = {(s["host"], s["protocol"], s["port"]): s for s in self.data["services"]}
        for svc in services:
            d = svc.to_dict()
            cur = index.get((svc.host, svc.protocol, svc.port))
            if cur is None:
                self.data["services"].append(d)
                index[(svc.host, svc.protocol, svc.port)] = d
                continue
            for k, v in d.items():
                if k == "scripts":
                    cur["scripts"].update(v)
                elif v not in ("", None, [], {}, 0, "None", "P4") or k not in cur:
                    cur[k] = v
        self.data["services"].sort(key=lambda s: (_ipkey(s["host"]), s["protocol"], s["port"]))

    def replace_services(self, services: List[Service]):
        self.data["services"] = [s.to_dict() for s in services]

    def warn(self, message: str):
        if message not in self.data["warnings"]:
            self.data["warnings"].append(message)

    def stage_done(self, name: str):
        if name not in self.data["stages"]:
            self.data["stages"].append(name)

    def evidence_path(self, name: str) -> Path:
        return self.evidence_dir / name


def _ipkey(ip: str):
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (999, 0, 0, 0)
