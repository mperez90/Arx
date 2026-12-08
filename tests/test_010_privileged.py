"""v0.1.0 · W6 · SGID y capacidades de fichero.

`setcap cap_setuid+ep /usr/bin/python3` da root a quien ejecute python3 sin dejar bit SUID: no se vigilaba. Tampoco el
SGID. Los dos se sellan con la base, lo nuevo sale (capacidad peligrosa → crit) y quitarlo pide tu palabra.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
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


class Respond(unittest.TestCase):
    def test_both_need_your_word_and_are_state(self):
        for kind in ("sgid_new", "file_caps_new"):
            self.assertEqual(response.classify({"kind": kind, "sev": "high"})["tier"], 2)
            self.assertEqual(response.state_scope({"kind": kind}), "suid")


if __name__ == "__main__":
    unittest.main()
