"""CVE lookup from the NVD (National Vulnerability Database) with a local cache.

* online  : query the NVD REST API 2.0 (public, no key needed; set NVD_API_KEY for speed)
* offline : use only the cache (a seed cache for common lab services ships with the tool)
* auto    : cache first, then the API for anything missing (default)
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEED_PATH = Path(__file__).parent / "data" / "nvd_cache.json"
CACHE_TTL_DAYS = 30

# product name (as printed by Nmap / banners) -> NVD CPE product token
PRODUCT_TOKENS = {
    "openssh": "openssh", "vsftpd": "vsftpd", "proftpd": "proftpd", "pure-ftpd": "pure-ftpd",
    "apache httpd": "http_server", "apache": "http_server", "nginx": "nginx",
    "microsoft iis httpd": "internet_information_services", "lighttpd": "lighttpd",
    "mysql": "mysql", "mariadb": "mariadb", "postgresql": "postgresql",
    "postgresql db": "postgresql", "isc bind": "bind", "bind": "bind", "samba": "samba",
    "samba smbd": "samba", "php": "php", "postfix": "postfix", "postfix smtpd": "postfix",
    "exim": "exim", "exim smtpd": "exim", "dovecot": "dovecot", "unrealircd": "unrealircd",
    "apache tomcat": "tomcat", "apache tomcat/coyote jsp engine": "tomcat",
    "dnsmasq": "dnsmasq", "openssl": "openssl", "dropbear": "dropbear_ssh",
    "vnc": None, "linux telnetd": None,
}

# Services whose product has no usable version but which have a well known CVE.
# Reported as "possible" (needs manual confirmation).
UNVERSIONED = {
    "distccd": ["CVE-2004-2687"],
    "distcc": ["CVE-2004-2687"],
    "unrealircd": ["CVE-2010-2075"],
}

_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*(?:[a-z]\d*)?)", re.I)
_last_call = 0.0


def user_cache_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") if sys.platform == "win32" else None
    root = Path(base) if base else Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return root / "reconkit" / "nvd_cache.json"


def _load_json(path: Path) -> Dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


class NvdClient:
    def __init__(self, mode: str = "auto", api_key: Optional[str] = None, log=None):
        if mode not in ("auto", "online", "offline"):
            raise ValueError("cve mode must be auto, online or offline")
        self.mode = mode
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.log = log or (lambda m: None)
        self.cache: Dict[str, Dict] = {}
        self.cache.update(_load_json(SEED_PATH))
        self.cache.update(_load_json(user_cache_path()))
        self.dirty = False
        self.offline_failed = False

    def _no_network(self) -> bool:
        return self.mode == "offline" or (self.mode == "auto" and self.offline_failed)

    # ------------------------------------------------------------------ keys
    @staticmethod
    def normalize_version(version: str) -> Tuple[str, bool]:
        """Return (clean_version, approximate)."""
        v = (version or "").strip()
        if not v or "x" in v.lower().split(" ")[0].split(".") or v.lower().startswith("v"):
            return "", False
        approx = " - " in v
        m = _VERSION_RE.match(v)
        return (m.group(1), approx) if m else ("", False)

    @staticmethod
    def token_for(product: str, cpes: List[str]) -> Optional[str]:
        for c in cpes:
            parts = c.split(":")
            if len(parts) >= 4 and parts[1] == "/a":
                return parts[3]
        p = (product or "").lower().strip()
        if p in PRODUCT_TOKENS:
            return PRODUCT_TOKENS[p]
        for name, token in PRODUCT_TOKENS.items():
            if token and p.startswith(name):
                return token
        return None

    # ----------------------------------------------------------------- cache
    def _fresh(self, entry: Dict) -> bool:
        try:
            when = datetime.fromisoformat(entry["fetched"])
        except (KeyError, ValueError):
            return False
        return datetime.now(timezone.utc) - when < timedelta(days=CACHE_TTL_DAYS)

    def save(self):
        if not self.dirty:
            return
        path = user_cache_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            seed_keys = _load_json(SEED_PATH)
            data = {k: v for k, v in self.cache.items() if seed_keys.get(k) != v}
            path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------------- API
    def _get(self, params: Dict[str, str]) -> Optional[Dict]:
        global _last_call
        url = API + "?" + urllib.parse.urlencode(params)
        headers = {"User-Agent": "ReconKit"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        gap = 0.7 if self.api_key else 6.5
        for attempt in range(4):
            wait = gap - (time.time() - _last_call)
            if wait > 0:
                time.sleep(wait)
            _last_call = time.time()
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=60) as r:
                    return json.load(r)
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 429, 503):
                    time.sleep(8 * (attempt + 1))
                    continue
                self.log(f"NVD error {exc.code}")
                return None
            except (urllib.error.URLError, OSError, ValueError) as exc:
                self.log(f"NVD unreachable: {exc}")
                self.offline_failed = True
                return None
        return None

    @staticmethod
    def _parse_cve(cve: Dict) -> Dict:
        m = cve.get("metrics", {})
        v3 = None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if m.get(key):
                best = max(m[key], key=lambda x: x["cvssData"]["baseScore"])
                v3 = (best["cvssData"]["baseScore"], best["cvssData"].get("vectorString", ""),
                      "3.1" if key.endswith("31") else "3.0")
                break
        v2 = None
        if m.get("cvssMetricV2"):
            v2 = max(x["cvssData"]["baseScore"] for x in m["cvssMetricV2"])
        return {"id": cve["id"], "v3": v3[0] if v3 else None, "v3vec": v3[1] if v3 else "",
                "v3ver": v3[2] if v3 else "", "v2": v2,
                "kev": 1 if cve.get("cisaExploitAdd") else 0,
                "pub": (cve.get("published") or "")[:10]}

    def _query_match(self, token: str, version: str) -> Optional[List[Dict]]:
        data = self._get({"virtualMatchString": f"cpe:2.3:a:*:{token}:{version}:*:*:*:*:*:*:*",
                          "resultsPerPage": "2000"})
        if data is None:
            return None
        return [self._parse_cve(v["cve"]) for v in data.get("vulnerabilities", [])]

    def _query_ids(self, ids: List[str]) -> Optional[List[Dict]]:
        out = []
        for cid in ids:
            key = f"id:{cid}"
            ent = self.cache.get(key)
            if ent and self._fresh(ent):
                out += ent["cves"]
                continue
            if self._no_network():
                continue
            data = self._get({"cveId": cid})
            if data is None:
                return out or None
            cves = [self._parse_cve(v["cve"]) for v in data.get("vulnerabilities", [])]
            self.cache[key] = {"fetched": datetime.now(timezone.utc).isoformat(), "cves": cves}
            self.dirty = True
            out += cves
        return out

    # ---------------------------------------------------------------- lookup
    def lookup(self, product: str, version: str, cpes: Optional[List[str]] = None
               ) -> Tuple[List[Dict], str]:
        """Return (cves, source). source: cache | nvd | possible | none | unavailable."""
        cpes = cpes or []
        p_low = (product or "").lower()
        for name, ids in UNVERSIONED.items():
            if name in p_low:
                cves = self._query_ids(ids) or []
                for c in cves:
                    c["possible"] = True
                return cves, ("possible" if cves else "unavailable")
        token = self.token_for(product, cpes)
        ver, approx = self.normalize_version(version)
        if not token or not ver:
            return [], "none"
        key = f"{token}:{ver}".lower()
        ent = self.cache.get(key)
        if ent and (self._fresh(ent) or self._no_network()):
            return _tag(ent["cves"], approx), "cache"
        if self._no_network():
            return [], "unavailable"
        cves = self._query_match(token, ver)
        if cves is None:
            return (_tag(ent["cves"], approx), "cache") if ent else ([], "unavailable")
        self.cache[key] = {"fetched": datetime.now(timezone.utc).isoformat(), "cves": cves}
        self.dirty = True
        return _tag(cves, approx), "nvd"


def _tag(cves: List[Dict], approx: bool) -> List[Dict]:
    out = []
    for c in cves:
        d = dict(c)
        if approx:
            d["possible"] = True
        out.append(d)
    return out
