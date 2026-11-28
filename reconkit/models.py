"""Data records shared by every stage."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional


def utcnow() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Record:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})


@dataclass
class Service(_Record):
    host: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    cpe: List[str] = field(default_factory=list)
    banner: str = ""
    banner_source: str = ""
    scripts: Dict[str, str] = field(default_factory=dict)
    # Filled by the analysis step.
    cves: List[Dict[str, Any]] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_version: str = ""
    cve_source: str = ""
    severity: str = "None"
    exposure_flags: List[str] = field(default_factory=list)
    exploit_refs: int = 0
    risk_reason: str = ""
    recommendation: str = ""
    priority_score: float = 0.0
    priority: str = "P4"
    finding_id: str = ""
    evidence: str = ""
    scan_time: str = ""
    detected_by: str = ""

    @property
    def key(self):
        return (self.host, self.protocol, self.port)

    @property
    def cve_ids(self) -> List[str]:
        return [c["id"] for c in self.cves]

    @property
    def product_version(self) -> str:
        return " ".join(x for x in (self.product, self.version) if x).strip()


@dataclass
class Host(_Record):
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    status: str = "up"
    os_guess: str = ""
    os_accuracy: str = ""
    role: str = ""            # target | unknown | excluded | self
    discovered_by: str = ""
    scan_time: str = ""
