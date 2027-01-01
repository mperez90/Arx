"""v0.1.0 · W6 · SGID y capacidades de fichero.

`setcap cap_setuid+ep /usr/bin/python3` da root a quien ejecute python3 sin dejar bit SUID: no se vigilaba. Tampoco el
SGID. Los dos se sellan con la base, lo nuevo sale (capacidad peligrosa → crit) y quitarlo pide tu palabra.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard, recon, response  # noqa: E402


def _cap(*bits, v=0x02000000):
    lo = sum(1 << b for b in bits if b < 32)
    hi = sum(1 << (b - 32) for b in bits if b >= 32)
    return struct.pack("<IIIII", v | 1, lo, 0, hi, 0)


class Decode(unittest.TestCase):
    def test_names(self):
        self.assertEqual(recon.decode_caps(_cap(13)), ["cap_net_raw"])
        self.assertEqual(recon.decode_caps(_cap(7, 21)), ["cap_setuid", "cap_sys_admin"])
        self.assertEqual(recon.decode_caps(_cap(39)), ["cap_bpf"])
        self.assertEqual(recon.decode_caps(b"\x00"), [])


class FindOutput(unittest.TestCase):
    def setUp(self):
        recon._suid_cache[:] = []
        self.addCleanup(recon._suid_cache.clear)
        p = mock.patch.object(recon, "suid_scope", lambda: ["/"])
        p.start()
        self.addCleanup(p.stop)

    def test_one_pass_gives_both_suid_and_sgid(self):
        out = "4755\t/usr/bin/passwd\x002755\t/usr/bin/crontab\x006755\t/opt/both\x00"
        with mock.patch.object(recon, "_run", lambda args, timeout=0: out if "-printf" in args else None):
            scope, suid = recon.suid_scan()
        self.assertEqual(suid, ["/opt/both", "/usr/bin/passwd"])
        self.assertEqual(recon.last_sgid(), ["/opt/both", "/usr/bin/crontab"])

    def test_without_gnu_find_suid_still_works_and_sgid_is_unknown(self):
        def run(args, timeout=0):
            return None if "-printf" in args else "/usr/bin/passwd"
        with mock.patch.object(recon, "_run", run):
            self.assertEqual(recon.suid_scan()[1], ["/usr/bin/passwd"])
        self.assertIsNone(recon.last_sgid())


class Compare(unittest.TestCase):
    def run_(self, sets, sgid, caps):
        with mock.patch.object(recon, "suid_scan", lambda: (["/"], [])), \
                mock.patch.object(recon, "last_sgid", lambda: sgid), \
                mock.patch.object(recon, "file_caps", lambda: caps), \
                mock.patch.object(baseline, "adopt_items") as adopt:
            return guard._new_privileged(sets), adopt

    def test_new_ones_and_how_bad(self):
        sets = {"sgid_binaries": {"/usr/bin/crontab": 1}, "file_caps": {"/usr/bin/ping|cap_net_raw": 1}}
        out, _ = self.run_(sets, ["/usr/bin/crontab", "/tmp/.x"],
                           {"/usr/bin/ping": "cap_net_raw", "/usr/bin/python3.12": "cap_setuid",
                            "/usr/bin/tcpdump": "cap_net_admin,cap_net_raw"})
        got = {(f["kind"], f["sev"], f["target"]["path"]) for f in out}
        self.assertEqual(got, {("sgid_new", "high", "/tmp/.x"), ("file_caps_new", "crit", "/usr/bin/python3.12"),
                               ("file_caps_new", "high", "/usr/bin/tcpdump")})

    def test_capabilities_that_change_on_a_known_file_are_new(self):
        out, _ = self.run_({"sgid_binaries": {}, "file_caps": {"/usr/bin/ping|cap_net_raw": 1}}, [],
                           {"/usr/bin/ping": "cap_net_raw,cap_setuid"})
        self.assertEqual([f["sev"] for f in out], ["crit"])

    def test_an_old_baseline_adopts_once_with_a_notice(self):
        out, adopt = self.run_({}, ["/usr/bin/crontab"], {"/usr/bin/ping": "cap_net_raw"})
        self.assertEqual(sorted(c.args[0] for c in adopt.call_args_list), ["file_caps", "sgid_binaries"])
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("info", "privileged_files")])
        self.assertEqual(response.classify(out[0])["tier"], 0)

    def test_unknown_means_no_judgement(self):
        out, adopt = self.run_({"sgid_binaries": {}}, None, None)
        self.assertEqual(out, [])
        adopt.assert_not_called()


class FromAPackage(unittest.TestCase):
    """Lo que un paquete firmado instala con permisos especiales se dice una vez, en bajo, y pasa a conocido."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = self.file("crontab")
        self.kind, self.owner, self.whole, self.backend, self.later = "install", "cron", True, "dpkg", 600.0
        self.updated = mock.Mock()
        real, self.transaction = time.time, guard.pkgtx.transaction
        for target, name, value in (
                (guard.pkgtx, "verified_owner", lambda p: self.owner),
                (guard.pkgtx, "transaction", lambda pkg, ts, pids=None: self.kind and {"kind": self.kind}),
                (guard.provenance, "intact", lambda p, pkg: self.whole),
                (guard.pkgdb, "backend", lambda: self.backend),
                (guard.time, "time", lambda: real() + self.later),
                (baseline, "update_items", self.updated)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def file(self, name):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.write(b"x")
        return path

    def scan(self, sgid=(), caps=None, sets=None):
        sets = sets if sets is not None else {"sgid_binaries": {}, "file_caps": {}}
        with mock.patch.object(recon, "suid_scan", lambda: (["/"], [])), \
                mock.patch.object(recon, "last_sgid", lambda: list(sgid)), \
                mock.patch.object(recon, "file_caps", lambda: caps or {}):
            return guard._new_privileged(sets)

    def test_a_new_install_is_said_low_once_and_becomes_known(self):
        sets = {"sgid_binaries": {}, "file_caps": {}}
        other = self.file("dumpcap")
        out = self.scan([self.path], {other: "cap_net_raw"}, sets)
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("low", "privileged_files")])
        self.assertIn(self.path, out[0]["detail"])
        self.assertIn(other, out[0]["detail"])
        self.assertEqual([c.args[0] for c in self.updated.call_args_list], ["sgid_binaries", "file_caps"])
        self.assertEqual(self.scan([self.path], {other: "cap_net_raw"}, sets), [])

    def test_what_was_just_put_there_waits_for_the_next_pass(self):
        self.later = 5.0
        self.assertEqual(self.scan([self.path]), [])
        self.updated.assert_not_called()
        self.later = 600.0
        self.assertEqual([f["sev"] for f in self.scan([self.path])], ["low"])

    def test_anything_else_is_told_as_before(self):
        for change in ({"owner": None}, {"whole": False}, {"whole": None}, {"kind": None}, {"kind": "upgrade"},
                       {"kind": "reinstall"}, {"later": -600.0}):
            with self.subTest(change):
                with mock.patch.multiple(self, **change):
                    self.assertEqual([f["kind"] for f in self.scan([self.path])], ["sgid_new"])
        self.updated.assert_not_called()

    def test_what_its_first_configuration_sets_counts_as_installed(self):
        """Muchos permisos los pone el postinst, que corre en el `configure`; esa línea no dice si es la primera vez."""
        def log(*rows):
            return [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(born + t)) + " " + text for t, text in rows]
        born = int(os.lstat(self.path).st_ctime)
        setup = ((-2, "configure cron:arm64 2 <none>"), (-2, "status half-configured cron:arm64 2"),
                 (3, "status installed cron:arm64 2"))
        new = ((-20, "install cron:arm64 <none> 2"), (-19, "status unpacked cron:arm64 2"))
        update = ((-20, "upgrade cron:arm64 1 2"), (-19, "status unpacked cron:arm64 2"))
        older = ((-900, "install cron:arm64 <none> 1"), (-899, "status unpacked cron:arm64 1"))
        for rows, want in ((new + setup, "privileged_files"), (older + update + setup, "sgid_new"), (setup, "sgid_new"),
                           (older + setup, "sgid_new")):
            with self.subTest(rows), mock.patch.object(guard.pkgtx, "transaction", self.transaction), \
                    mock.patch.object(guard.pkgtx, "windows", lambda rows=rows: guard.pkgtx._parse(log(*rows))):
                self.assertEqual(guard.pkgtx.transaction("cron", born)["kind"], "configure")
                self.assertEqual([f["kind"] for f in self.scan([self.path])], [want])

    def test_a_program_that_runs_anything_is_always_told(self):
        for name in ("bash", "dash", "python3.13", "perl", "find", "vim.basic", "busybox", "env", "gawk", "systemctl"):
            path = self.file(name)
            with self.subTest(name):
                self.assertEqual([f["kind"] for f in self.scan([path])], ["sgid_new"])
        for name in ("sudo", "su", "passwd", "crontab", "ssh-keysign", "ssh-agent", "pkexec", "mount", "ping", "at"):
            self.assertIsNone(guard._RUNS_ANYTHING.match(name), name)

    def test_with_rpm_the_signed_header_says_the_mode(self):
        self.backend, self.kind = "rpm", "upgrade"
        for shipped, want in ((True, ["privileged_files"]), (False, ["sgid_new"]), (None, ["sgid_new"])):
            with self.subTest(shipped), mock.patch("arx.modules.rpmtrust.mode_shipped", lambda *a: shipped):
                self.assertEqual([f["kind"] for f in self.scan([self.path])], want)
        self.assertEqual([f["kind"] for f in self.scan(caps={self.path: "cap_setuid"})], ["file_caps_new"])


class TheModeOfTheSignedHeader(unittest.TestCase):
    def test_it_is_compared_with_the_file(self):
        from arx.modules import rpmdb, rpmtrust
        with tempfile.NamedTemporaryFile() as f:
            os.chmod(f.name, 0o4755)

            def ask(mode, verified="key", path=f.name):
                header = mock.Mock()
                header.files.return_value = [rpmdb.FileEntry(path, 0o100000 | mode, 1, 0, "d1", "")]
                with mock.patch.object(rpmtrust, "_headers", lambda pkg: [header]), \
                        mock.patch.object(rpmtrust, "header_verified", lambda h: verified):
                    return rpmtrust.mode_shipped(f.name, "at")
            self.assertIs(ask(0o4755), True)
            self.assertIs(ask(0o755), False)
            self.assertIs(ask(0o2755), False)
            self.assertIsNone(ask(0o4755, verified=None))
            self.assertIsNone(ask(0o4755, path="/usr/bin/other"))
        self.assertIsNone(rpmtrust.mode_shipped("/nonexistent/zz", "at"))


class Respond(unittest.TestCase):
    def test_both_need_your_word_and_are_state(self):
        for kind in ("sgid_new", "file_caps_new"):
            self.assertEqual(response.classify({"kind": kind, "sev": "high"})["tier"], 2)
            self.assertEqual(response.state_scope({"kind": kind}), "suid")


if __name__ == "__main__":
    unittest.main()
