"""C1: el vigía de vulnerabilidades, capa 1. Las versiones se comparan como dpkg y rpm (los casos, contrastados con
`dpkg --compare-versions` en Debian 13 y `rpm.labelCompare` en Rocky 9); OSV entra a un índice SQLite; lo que la
distribución da por sin importancia no cuenta; un arreglo publicado no es «instalable» hasta que está en tus
repositorios; y lo explotado y expuesto se avisa, con la actualización como acción de nivel 2."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
import zipfile  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import pkgver, vulns  # noqa: E402

# (a, b, lo que dijo dpkg --compare-versions en Debian 13)
DPKG = [("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.0~rc1", "1.0", -1), ("1.0", "1.0+b1", -1), ("1:1.0", "2.0", 1),
        ("2.0-1", "2.0-1ubuntu1", -1), ("3.0.13-1~deb12u1", "3.0.13-1", -1), ("3.0.15-1~deb13u1", "3.0.15-1", -1),
        ("1.2.3-4", "1.2.3-10", -1), ("1.2a", "1.2", 1), ("1.2", "1.2.0", -1), ("9.6p1-3", "9.6p1-3+deb13u1", -1),
        ("0.0.9", "0.0.10", -1), ("1.0~~", "1.0~", -1), ("1.0-1", "1.0", 1),
        ("2.4.62-1~deb12u2", "2.4.62-1~deb12u1", 1), ("1:9.2p1-2", "9.6p1-1", 1)]
# (a, b, lo que dijo rpm.labelCompare en Rocky 9)
RPM = [("1.0-1", "1.0-1", 0), ("1.0-1", "1.0-2", -1), ("1.0~rc1-1", "1.0-1", -1), ("1.0^git1-1", "1.0-1", 1),
       ("1.0^git1-1", "1.0.1-1", -1), ("3.0.7-27.el9", "3.0.7-28.el9", -1), ("1:3.0.7-27.el9", "3.0.7-30.el9", 1),
       ("8.7p1-38.el9", "8.7p1-38.el9_4.1", -1), ("2.4.57-5.el9", "2.4.57-11.el9_4", -1), ("1.0a-1", "1.0-1", 1),
       ("1.0-1.el9", "1.0-1.el9_4", -1), ("5.14.0-427.el9", "5.14.0-70.el9", 1), ("1.2.3-1.fc40", "1.2.3-1.fc40.1", -1)]


def sign(x):
    return (x > 0) - (x < 0)


class Versions(unittest.TestCase):
    def test_like_dpkg(self):
        for a, b, want in DPKG:
            self.assertEqual(sign(pkgver.dpkg_cmp(a, b)), want, (a, b))
            self.assertEqual(sign(pkgver.dpkg_cmp(b, a)), -want, (b, a))

    def test_like_rpm(self):
        for a, b, want in RPM:
            self.assertEqual(sign(pkgver.rpm_cmp(a, b)), want, (a, b))
            self.assertEqual(sign(pkgver.rpm_cmp(b, a)), -want, (b, a))


class Parsing(unittest.TestCase):
    def test_cvss3_base_scores(self):
        self.assertEqual(vulns.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(vulns.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"), 6.5)
        self.assertEqual(vulns.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertIsNone(vulns.cvss3("CVSS:3.1/AV:N"))

    def test_which_osv_ecosystem(self):
        d = vulns.ecosystem({"ID": "debian", "VERSION_ID": "13"})
        self.assertEqual((d["eco"], d["dir"], d["source"]), ("Debian:13", "Debian", "osv"))   # el zip de raíz: al día
        u = vulns.ecosystem({"ID": "ubuntu", "VERSION_ID": "24.04", "VERSION_CODENAME": "noble"})
        self.assertEqual((u["eco"], u["source"], u["by"]), ("Ubuntu:24.04:LTS", "oval", "binary"))
        self.assertTrue(u["url"].endswith("/com.ubuntu.noble.usn.oval.xml.bz2"))
        self.assertIsNone(vulns.ecosystem({"ID": "ubuntu", "VERSION_ID": "24.04", "VERSION_CODENAME": "../x"}))
        r = vulns.ecosystem({"ID": "rocky", "VERSION_ID": "9.5"})
        self.assertEqual((r["dir"], r["top"], r["eco"], r["kind"]), ("Rocky Linux", "Rocky Linux", "Rocky Linux:9",
                                                                     "rpm"))
        self.assertIsNone(vulns.ecosystem({"ID": "arch"}))


def entry(vid, pkg="openssl", eco="Debian:13", events=None, urgency=None, aliases=(), severity=None):
    aff = {"package": {"name": pkg, "ecosystem": eco},
           "ranges": [{"type": "ECOSYSTEM", "events": events or [{"introduced": "0"}, {"fixed": "3.0.15-1~deb13u1"}]}]}
    if urgency:
        aff["ecosystem_specific"] = {"urgency": urgency}
    e = {"id": vid, "aliases": list(aliases), "affected": [aff], "modified": "2026-12-01T00:00:00Z",
         "summary": "s"}
    if severity:
        e["severity"] = [{"type": "CVSS_V3", "score": severity}]
    return e


class Index(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.db = os.path.join(self.d, "osv.sqlite")

    def build(self, entries):
        z = os.path.join(self.d, "all.zip")
        with zipfile.ZipFile(z, "w") as f:
            for e in entries:
                f.writestr(f"{e['id']}.json", json.dumps(e))
        return vulns.build_index(z, self.db, "Debian:13")

    def test_only_this_release_and_never_what_debian_calls_unimportant(self):
        self.build([entry("DEBIAN-CVE-2026-1", aliases=["CVE-2026-1234"], severity="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                    entry("DEBIAN-CVE-2007-2768", pkg="openssh", events=[{"introduced": "0"}], urgency="unimportant"),
                    entry("DEBIAN-CVE-2026-2", eco="Debian:12"),
                    entry("DEBIAN-CVE-2026-3", pkg="sudo", events=[{"introduced": "0"}, {"last_affected": "1.9.16p2-3"}])])
        got = vulns.match(self.db, [("openssl", "3.0.13-1", "libssl3"), ("openssh", "1:10.0p1-7", "openssh-server"),
                                    ("sudo", "1.9.16p2-3", "sudo")], "dpkg")
        self.assertEqual(sorted((v["id"], v["fixed"]) for v in got),
                         [("DEBIAN-CVE-2026-1", "3.0.15-1~deb13u1"), ("DEBIAN-CVE-2026-3", None)])
        one = next(v for v in got if v["id"] == "DEBIAN-CVE-2026-1")
        self.assertEqual((one["cves"], one["cvss"], one["binary"]), (["CVE-2026-1234"], 9.8, "libssl3"))
        self.assertEqual(vulns.match(self.db, [("openssl", "3.0.15-1~deb13u1", "libssl3")], "dpkg"), [])

    def test_ubuntu_negligible_and_the_cve_inside_the_id(self):
        e = entry("UBUNTU-CVE-2024-9", eco="Debian:13")
        e["severity"] = [{"type": "Ubuntu", "score": "negligible"}]
        self.build([e, entry("UBUNTU-CVE-2024-10234")])
        got = vulns.match(self.db, [("openssl", "3.0.13-1", "libssl3")], "dpkg")
        self.assertEqual([(v["id"], v["cves"]) for v in got], [("UBUNTU-CVE-2024-10234", ["CVE-2024-10234"])])

    def test_what_changed_comes_one_by_one(self):
        self.build([entry("DEBIAN-CVE-2026-1")])
        csv_txt = "2026-12-09T10:00:00Z,DEBIAN-CVE-2026-1\n2026-12-08T00:00:00Z,OLD\n"
        fixed_later = entry("DEBIAN-CVE-2026-1", events=[{"introduced": "0"}, {"fixed": "3.0.13-2"}])
        n = vulns.apply_modified(self.db, csv_txt, "2026-12-08T12:00:00Z", "Debian:13", "x",
                                 fetch=lambda url: fixed_later)
        self.assertEqual(n, 1)
        self.assertEqual([v["fixed"] for v in vulns.match(self.db, [("openssl", "3.0.13-1", "l")], "dpkg")],
                         ["3.0.13-2"])
        many = "".join(f"2026-12-09T10:00:00Z,X{i}\n" for i in range(vulns.INCREMENTAL_MAX + 1))
        self.assertIsNone(vulns.apply_modified(self.db, many, "2026-01-01", "Debian:13", "x", fetch=lambda u: {}))


P = SimpleNamespace


class RpmVersions(unittest.TestCase):
    def test_the_main_binary_with_its_epoch_and_never_a_subpackage_version(self):
        """Lab C1, Rocky 9: openssl «3.5.9» (sin el epoch del .src.rpm) contra «1:3.0.1» salía vulnerable; perl-Foo 0.02
        se comparaba con los arreglos de perl 5.32."""
        entries = [P(name="openssl-libs", version="1:3.5.9-1.el9_9", source="openssl", source_version="3.5.9-1.el9_9"),
                   P(name="openssl", version="1:3.5.9-1.el9_9", source="openssl", source_version="3.5.9-1.el9_9"),
                   P(name="perl-Foo", version="0.02-484.el9_8", source="perl", source_version="5.32.1-484.el9_8"),
                   P(name="perl-libs", version="4:5.32.1-484.el9_8", source="perl", source_version="5.32.1-484.el9_8")]
        self.assertEqual(vulns.to_compare(entries, "rpm"), [("openssl", "1:3.5.9-1.el9_9", "openssl"),
                                                            ("perl", "4:5.32.1-484.el9_8", "perl-libs")])
        self.assertLess(pkgver.rpm_cmp("1:3.0.1-43.el9_0", "1:3.5.9-1.el9_9"), 0)


class Candidates(unittest.TestCase):
    def test_apt_cache_policy(self):
        out = ("libssl3:\n  Installed: 3.0.13-1\n  Candidate: 3.0.15-1~deb13u1\n  Version table:\n"
               "nginx:\n  Installed: 1.26.3-3\n  Candidate: (none)\n")
        self.assertEqual(vulns.candidates("dpkg", ["libssl3", "nginx", "bad;rm -rf"], run=lambda argv: out),
                         {"libssl3": "3.0.15-1~deb13u1"})

    def test_dnf_repoquery_keeps_the_newest(self):
        out = "kernel 0:5.14.0-741.29.1.el9_9\nkernel 0:5.14.0-741.32.1.el9_9\nglib2 0:2.68.4-29.el9_9.1\n"
        self.assertEqual(vulns.candidates("rpm", ["kernel", "glib2"], run=lambda argv: out),
                         {"kernel": "0:5.14.0-741.32.1.el9_9", "glib2": "0:2.68.4-29.el9_9.1"})


class Alerts(unittest.TestCase):
    def setUp(self):
        self.addCleanup(vulns._seen_report.__setitem__, 0, None)
        vulns._seen_report[0] = None

    def rep(self, *items):
        return {"ok": True, "at": 1.0, "items": list(items)}

    def item(self, **kw):
        return {"id": "DSA-1", "cves": ["CVE-2026-1"], "pkg": "openssl", "binary": "libssl3", "installed": "3.0.13-1",
                "fixed": "3.0.15-1", "installable": False, "kev": None, "epss": 0.0, "exposed": [], **kw}

    def test_exploited_and_exposed_is_critical_and_fixable_is_an_action(self):
        out = vulns.findings(self.rep(self.item(kev="CVE-2026-1", exposed=["nginx:443"], installable=True),
                                      self.item(id="DSA-2", kev="CVE-2026-2"),
                                      self.item(id="DSA-3", epss=0.7, exposed=["sshd:22"]),
                                      self.item(id="DSA-4", epss=0.9)))
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "vuln_fixable"), ("high", "vuln_known"),
                                                                ("high", "vuln_known")])
        self.assertIn("explotada", out[0]["detail"])
        self.assertIn("instalable ya", out[0]["detail"])
        self.assertIn("aún no está en tus repositorios", out[1]["detail"])
        self.assertEqual(vulns.findings(self.rep()), [])                 # el mismo informe: una vez

    def test_score(self):
        self.assertGreater(vulns.score({"kev": "x", "exposed": ["a"], "epss": 0.9, "cvss": 9.8, "fixed": "1"}), 90)
        self.assertEqual(vulns.score({"kev": "x", "exposed": [], "epss": 0, "cvss": 0, "fixed": None}), 22)


class Upgrade(unittest.TestCase):
    T = {"pkg": "nginx", "binary": "nginx", "installable": True, "exposed": ["nginx:443"]}

    def test_only_what_is_installable_and_never_the_kernel(self):
        self.assertIn("nada que hacer", vulns.upgrade({**self.T, "installable": False})[0])
        self.assertIn("reiniciar", vulns.upgrade({**self.T, "pkg": "linux", "binary": "linux-image-amd64"})[0])

    def test_updates_checks_and_goes_back_when_the_service_stops(self):
        from arx.modules import pkgdb
        calls = []
        ok = SimpleNamespace(returncode=0, stderr="")
        with mock.patch.object(vulns, "_binaries_of", lambda src: ["nginx", "nginx-common"]), \
                mock.patch.object(vulns, "ecosystem", lambda: {"kind": "dpkg"}), \
                mock.patch.object(pkgdb, "lookup", lambda n: SimpleNamespace(version="1.26.3-3")), \
                mock.patch.object(pkgdb, "clear", lambda: None):
            with mock.patch.object(vulns, "_listening", lambda exp: True):
                status, revert = vulns.upgrade(self.T, run=lambda argv: calls.append(argv) or ok, wait_s=0)
            self.assertIn("sigue respondiendo", status)
            self.assertEqual(revert["tool"], "pkg_rollback")
            self.assertEqual(calls[0][-2:], ["nginx", "nginx-common"])
            calls.clear()
            with mock.patch.object(vulns, "_listening", lambda exp: False):
                status, revert = vulns.upgrade(self.T, run=lambda argv: calls.append(argv) or ok, wait_s=0)
            self.assertIn("dejó de responder", status)
            self.assertIsNone(revert)
            self.assertIn("nginx=1.26.3-3", calls[-1])                   # la vuelta atrás, a la versión de antes


class Report(unittest.TestCase):
    def test_the_cli_lists_by_score(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}):
            from arx import config
            config.write_json(vulns._dir() / "report.json", {
                "ok": True, "at": 0, "eco": "Debian:13", "n": 1, "kev": 1, "exposed": 1, "installable": 1,
                "items": [{"id": "DSA-1", "cves": ["CVE-2026-1"], "pkg": "openssl", "installed": "3.0.13-1",
                           "fixed": "3.0.15-1", "installable": True, "kev": "CVE-2026-1", "epss": 0.9,
                           "exposed": ["nginx:443"], "score": 95}]})
            out = __import__("io").StringIO()
            with mock.patch("sys.stdout", out):
                self.assertEqual(vulns.run_cli(SimpleNamespace(vulns_cmd=None)), 0)
        self.assertIn("openssl 3.0.13-1", out.getvalue())
        self.assertIn("KEV", out.getvalue())
        _ = sqlite3


if __name__ == "__main__":
    unittest.main()


class Waiting(unittest.TestCase):
    def test_a_package_manager_that_does_not_answer_is_never_nothing_pending(self):
        """Revisión de sudopath (S3): sin red o con un proxy que no llega, «no se pudo comprobar», no «nada»."""
        def silent(argv):
            raise vulns.NoAnswer("Could not resolve host")
        self.assertIsNone(vulns.pending_security("dpkg", run=silent))
        self.assertIsNone(vulns.pending_security("rpm", run=silent))
        self.assertIsNone(vulns.candidates("rpm", ["glib2"], run=silent))
        import subprocess
        failed = subprocess.CompletedProcess(["dnf"], 1, "", "Curl error (7): Failed to connect\n")
        with mock.patch.object(vulns.runcmd, "run", lambda argv, **kw: failed):
            self.assertIsNone(vulns.pending_security("rpm"))
            self.assertIsNone(vulns.candidates("rpm", ["glib2"]))
        ok = subprocess.CompletedProcess(["apt"], 0, "Listing...\n", "")
        seen = []
        with mock.patch.object(vulns.runcmd, "run", lambda argv, **kw: seen.append(kw["env"]) or ok):
            self.assertEqual(vulns.pending_security("dpkg"), [])                 # contestó: de verdad nada
        self.assertEqual(seen[0]["LC_ALL"], "C")

    def test_what_the_package_manager_already_has_in_the_security_pocket(self):
        apt = ("Listing...\n"
               "libexpat1/noble-updates,noble-security 2.6.1-2ubuntu0.9 amd64 [upgradable from: 2.6.1-2ubuntu0.8]\n"
               "snapd/noble-updates 2.70 amd64 [upgradable from: 2.69]\n")
        self.assertEqual(vulns.pending_security("dpkg", run=lambda a: apt),
                         [{"pkg": "libexpat1", "to": "2.6.1-2ubuntu0.9", "from": "2.6.1-2ubuntu0.8"}])
        dnf = "RLSA-2026:109517 Moderate/Sec. glib2-2.68.4-29.el9_9.2.x86_64\nnot an advisory\n"
        self.assertEqual(vulns.pending_security("rpm", run=lambda a: dnf),
                         [{"advisory": "RLSA-2026:109517", "pkg": "glib2-2.68.4-29.el9_9.2.x86_64"}])
