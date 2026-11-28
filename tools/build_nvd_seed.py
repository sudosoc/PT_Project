#!/usr/bin/env python3
"""Build/refresh the seed CVE cache shipped with ReconKit (reconkit/data/nvd_cache.json).

The seed lets the tool give CVE/CVSS results offline for common lab services
(Metasploitable 2 and similar). Data comes straight from the NVD API.

    python tools/build_nvd_seed.py            # rebuild everything (about 2 minutes)
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reconkit import nvd  # noqa: E402

# (cpe product token, version) pairs typical for the lab targets.
ENTRIES = [
    ("vsftpd", "2.3.4"), ("openssh", "4.7p1"), ("http_server", "2.2.8"), ("php", "5.2.4"),
    ("mysql", "5.0.51a"), ("postgresql", "8.3.0"), ("samba", "3.0.20"), ("bind", "9.4.2"),
    ("proftpd", "1.3.1"), ("tomcat", "5.5"), ("openssl", "0.9.8g"),
]
IDS = ["CVE-2004-2687", "CVE-2010-2075"]


def main():
    out = nvd.SEED_PATH
    client = nvd.NvdClient(mode="online", log=lambda m: print("  !", m))
    client.cache = {}
    for token, ver in ENTRIES:
        cves = client._query_match(token, ver)
        print(f"{token}:{ver}: {None if cves is None else len(cves)} CVEs")
        if cves is not None:
            client.cache[f"{token}:{ver}".lower()] = {
                "fetched": datetime.now(timezone.utc).isoformat(), "cves": cves}
    client._query_ids(IDS)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(client.cache, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB, {len(client.cache)} entries)")


if __name__ == "__main__":
    main()
