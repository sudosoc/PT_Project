"""Unit tests. Run:  python -m unittest discover -s tests -v"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reconkit import analysis, banner, fingerprint, nmapxml, pyscan, reports, risk  # noqa: E402
from reconkit.models import Service  # noqa: E402
from reconkit.nvd import NvdClient  # noqa: E402
from reconkit.portscan import validate_scripts  # noqa: E402
from reconkit.reportdata import build  # noqa: E402
from reconkit.scope import Scope, ScopeError  # noqa: E402
from reconkit.session import Session  # noqa: E402

SAMPLE = ROOT / "tests" / "data" / "sample_metasploitable.xml"


def make_scope(**kw):
    data = {"authorized_networks": ["192.168.56.0/24"],
            "authorized_targets": [{"name": "t", "address": "192.168.56.101",
                                    "mac": "08:00:27:AA:BB:CC"}],
            "excluded": ["192.168.56.1", "192.168.56.254"]}
    data.update(kw)
    return Scope(data, self_ips=["192.168.56.102"])


class ScopeGuard(unittest.TestCase):
    def test_in_scope(self):
        self.assertTrue(make_scope().check("192.168.56.101")[0])

    def test_out_of_scope_refused(self):
        sc = make_scope()
        for ip in ("8.8.8.8", "192.168.57.5", "10.0.0.1"):
            self.assertFalse(sc.check(ip)[0], ip)
        with self.assertRaises(ScopeError):
            sc.require("8.8.8.8")

    def test_excluded_and_self(self):
        sc = make_scope()
        self.assertFalse(sc.check("192.168.56.1")[0])
        self.assertFalse(sc.check("192.168.56.102")[0])   # scanner itself
        self.assertFalse(sc.check("224.0.0.1")[0])

    def test_cidr_expansion_filters(self):
        sc = make_scope()
        ips, refused = sc.resolve_spec("192.168.56.0/30")
        self.assertNotIn("192.168.56.1", ips)
        self.assertTrue(refused)
        with self.assertRaises(ScopeError):
            sc.resolve_spec("8.8.8.0/24")

    def test_mac_follows_dhcp_change(self):
        sc = make_scope()
        resolved, msgs = sc.resolve_targets({"08:00:27:aa:bb:cc": "192.168.56.150"})
        self.assertEqual(resolved[0]["ips"], ["192.168.56.150"])
        self.assertTrue(any("IP changed" in m for m in msgs))

    def test_mac_not_found_is_skipped(self):
        resolved, msgs = make_scope().resolve_targets({})
        self.assertEqual(resolved, [])
        self.assertTrue(any("not found" in m for m in msgs))

    def test_mac_resolving_outside_scope_refused(self):
        resolved, msgs = make_scope().resolve_targets({"08:00:27:aa:bb:cc": "8.8.8.8"})
        self.assertEqual(resolved, [])

    def test_empty_scope_invalid(self):
        with self.assertRaises(ScopeError):
            Scope({})


class AutoFlow(unittest.TestCase):
    LOCAL = {"network": "192.168.223.0/24", "gateway": "192.168.223.2",
             "all_ips": ["127.0.0.1", "192.168.223.129"]}

    def test_implicit_scope_needs_no_file(self):
        sc = Scope.implicit(self.LOCAL, dhcp="192.168.223.254")
        self.assertTrue(sc.check("192.168.223.132")[0])
        for ip in ("192.168.223.2", "192.168.223.254", "192.168.223.129", "8.8.8.8"):
            self.assertFalse(sc.check(ip)[0], ip)

    def test_implicit_scope_without_network_fails(self):
        with self.assertRaises(ScopeError):
            Scope.implicit({"all_ips": []})

    def test_add_target(self):
        sc = Scope.implicit(self.LOCAL)
        sc.add_target("192.168.223.132", "00:0C:29:FA:DD:2A", "meta")
        self.assertEqual(sc.targets[0]["mac"], "00:0c:29:fa:dd:2a")
        self.assertIn("192.168.223.132", sc.explicit_target_ips())

    def test_choose_hosts_parsing(self):
        import builtins
        from reconkit import cli
        from reconkit.models import Host
        hosts = [Host(ip=f"10.0.0.{i}") for i in (5, 6, 7)]
        old_in, old_tty = builtins.input, sys.stdin.isatty
        try:
            sys.stdin.isatty = lambda: True
            for answer, expect in (("1", ["10.0.0.5"]), ("2-3", ["10.0.0.6", "10.0.0.7"]),
                                   ("all", ["10.0.0.5", "10.0.0.6", "10.0.0.7"]),
                                   ("10.0.0.7,1", ["10.0.0.7", "10.0.0.5"])):
                builtins.input = lambda prompt="", a=answer: a
                self.assertEqual([h.ip for h in cli.choose_hosts(hosts)], expect, answer)
            replies = iter(["9", "x", "2"])         # invalid answers are asked again
            builtins.input = lambda prompt="": next(replies)
            self.assertEqual([h.ip for h in cli.choose_hosts(hosts)], ["10.0.0.6"])
        finally:
            builtins.input, sys.stdin.isatty = old_in, old_tty


class Parsing(unittest.TestCase):
    def test_nmap_xml(self):
        hosts, svcs, info = nmapxml.parse_xml(SAMPLE)
        self.assertEqual(hosts[0].ip, "192.168.56.101")
        self.assertEqual(hosts[0].mac, "08:00:27:aa:bb:cc")
        self.assertIn("Linux", hosts[0].os_guess)
        ports = {(s.protocol, s.port) for s in svcs}
        self.assertIn(("tcp", 21), ports)
        self.assertIn(("udp", 53), ports)
        ftp = next(s for s in svcs if s.port == 21)
        self.assertEqual((ftp.product, ftp.version), ("vsftpd", "2.3.4"))
        self.assertEqual(ftp.banner, "220 (vsFTPd 2.3.4)")

    def test_bad_xml(self):
        with self.assertRaises(ValueError):
            nmapxml.parse_xml("<nmaprun><host></nmaprun>")

    def test_ports_spec(self):
        self.assertEqual(pyscan.parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])
        with self.assertRaises(ValueError):
            pyscan.parse_ports("99999")
        with self.assertRaises(ValueError):
            pyscan.parse_ports("abc")

    def test_fingerprint(self):
        f = fingerprint.parse_banner("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1")
        self.assertEqual((f["product"], f["version"]), ("OpenSSH", "4.7p1"))
        f = fingerprint.parse_banner("HTTP/1.1 200 OK | Server: Apache/2.2.8 (Ubuntu) | X-Powered-By: PHP/5.2.4-2")
        self.assertEqual((f["product"], f["version"]), ("Apache httpd", "2.2.8"))
        self.assertEqual(f["extrainfo"], "PHP/5.2.4-2")
        self.assertEqual(fingerprint.parse_banner("220 (vsFTPd 2.3.4)")["product"], "vsftpd")

    def test_banner_sanitize_and_hints(self):
        self.assertEqual(banner._clean(bytes([255, 253, 24]) + b"login: "), "login:")
        mysql = b"\x4a\x00\x00\x00\x0a5.0.51a-3ubuntu5\x00" + b"\x00" * 20
        self.assertEqual(banner._protocol_hint(mysql, 3306)["version"], "5.0.51a-3ubuntu5")

    def test_scripts_are_reconnaissance_only(self):
        self.assertEqual(validate_scripts("default,safe"), "default,safe")
        for bad in ("exploit", "brute", "default,intrusive", "dos"):
            with self.assertRaises(ValueError):
                validate_scripts(bad)


class Risk(unittest.TestCase):
    def test_v3_bands(self):
        self.assertEqual([risk.severity_v3(x) for x in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)],
                         ["None", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"])

    def test_v2_has_no_critical(self):
        self.assertEqual(risk.severity_v2(10.0), "High")
        self.assertEqual(risk.severity_v2(5.0), "Medium")

    def test_prefers_v3_over_v2(self):
        self.assertEqual(risk.rate_cve({"v3": 9.8, "v2": 5.0, "v3ver": "3.1"}), (9.8, "3.1", "Critical"))
        self.assertEqual(risk.rate_cve({"v3": None, "v2": 5.0})[2], "Medium")

    def test_possible_does_not_beat_confirmed(self):
        head = risk.headline([{"id": "A", "v3": 9.8, "possible": True},
                              {"id": "B", "v3": 5.0}])
        self.assertEqual(head["id"], "B")

    def test_version_normalization(self):
        n = NvdClient.normalize_version
        self.assertEqual(n("5.0.51a-3ubuntu5"), ("5.0.51a", False))
        self.assertEqual(n("4.7p1 Debian 8ubuntu1"), ("4.7p1", False))
        self.assertEqual(n("3.X - 4.X"), ("", False))
        self.assertEqual(n("8.3.0 - 8.3.7"), ("8.3.0", True))
        self.assertEqual(n(""), ("", False))


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.session = Session.create(Path(cls.tmp.name), {"authorized_networks": ["192.168.56.0/24"]},
                                     {"ip": "192.168.56.102"})
        hosts, svcs, _ = nmapxml.parse_xml(SAMPLE)
        for h in hosts:
            cls.session.add_host(h)
        cls.session.set_services(svcs)
        cls.client = NvdClient(mode="offline")          # seed cache only: no network needed
        analysis.analyze_session(cls.session, cls.client)
        cls.by_port = {(s.protocol, s.port): s for s in cls.session.services}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_vsftpd_backdoor_critical(self):
        s = self.by_port[("tcp", 21)]
        self.assertEqual(s.severity, "Critical")
        self.assertIn("CVE-2011-2523", s.cve_ids)
        self.assertEqual(s.cvss_score, 9.8)
        self.assertEqual(s.priority, "P1")

    def test_telnet_flags_without_cve(self):
        s = self.by_port[("tcp", 23)]
        self.assertEqual(s.severity, "None")
        self.assertIn("Cleartext protocol", s.exposure_flags)
        self.assertIn(s.priority, ("P2", "P3"))

    def test_bindshell_is_p1(self):
        s = self.by_port[("tcp", 1524)]
        self.assertIn("Backdoor / unauthenticated shell", s.exposure_flags)
        self.assertEqual(s.priority, "P1")

    def test_samba_version_from_smb_discovery(self):
        s = self.by_port[("tcp", 445)]
        self.assertEqual(s.version, "3.0.20-Debian"[:6])
        self.assertIn("CVE-2007-2447", s.cve_ids)

    def test_unversioned_known_cves_are_possible(self):
        for key in (("tcp", 3632), ("tcp", 6667)):
            s = self.by_port[key]
            self.assertTrue(s.cves and all(c.get("possible") for c in s.cves), key)

    def test_udp_open_filtered_not_rated(self):
        s = self.by_port[("udp", 53)]
        self.assertEqual(s.severity, "None")
        self.assertIn("not confirmed", s.risk_reason)

    def test_finding_ids_unique(self):
        ids = [s.finding_id for s in self.session.services]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(i.startswith("SVC-") for i in ids))

    def test_all_report_formats(self):
        data = build(self.session)
        self.assertTrue(data["priorities"])
        out = Path(self.tmp.name) / "reports"
        paths = reports.write_all(data, reports.FORMATS, out, "t")
        names = {p.name for p in paths}
        for expect in ("t.html", "t.pdf", "t.xlsx", "t.md", "t.json", "t_services.csv", "t_hosts.csv"):
            self.assertIn(expect, names)
        for p in paths:
            self.assertGreater(p.stat().st_size, 200, p.name)
        self.assertEqual(json.loads((out / "t.json").read_text(encoding="utf-8"))["title"], data["title"])
        self.assertIn("CVE-2011-2523", (out / "t.html").read_text(encoding="utf-8"))
        self.assertTrue((out / "t.pdf").read_bytes().startswith(b"%PDF"))
        from openpyxl import load_workbook
        wb = load_workbook(out / "t.xlsx")
        self.assertIn("Services", wb.sheetnames)
        self.assertGreater(wb["Services"].max_row, 5)

    def test_session_roundtrip(self):
        self.session.save()
        again = Session.open(self.session.dir)
        self.assertEqual(len(again.services), len(self.session.services))


if __name__ == "__main__":
    unittest.main()
