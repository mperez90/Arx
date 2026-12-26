"""0.1.2 · el sello de los paquetes va al disco cuando su línea del registro quedó sellada: si el gate no sella en ese
momento, vale el de antes y la pasada vuelve. Al arrancar, el fichero es siempre el de su línea.
Corre con:  python3 scripts/run_tests.py
"""
import os
import sys

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts, config  # noqa: E402
from arx.modules import gatesign, logchain, pkgseal  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, make_deb  # noqa: E402
from test_0112_pkgseal_tofu import _Base  # noqa: E402


class TheSealWaitsForItsLine(_Base):
    def setUp(self):
        super().setUp()
        pkgseal._unsaid[:] = [0.0, 0]
        self.addCleanup(pkgseal._aside.update, store=None)
        self.addCleanup(pkgseal._unsaid.__setitem__, slice(None), [0.0, 0])

    def restart(self):
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        return pkgseal.bound()

    def another(self, version):
        deb = make_deb("tool", version, "amd64", SSHD)
        self.r.publish(deb, "tool", version, "amd64")
        self.r.install(deb, "tool", version, "amd64")

    def without_seal(self, answer):
        """Una pasada en la que la línea no sale sellada (`answer`: en la cola, o escrita sin sellar)."""
        with mock.patch.object(logchain, "record", lambda path, entry, **k: dict(answer)):
            self.passes()

    def test_the_file_is_the_one_of_its_line_after_a_restart(self):
        self.sshd()
        self.passes()
        root = pkgseal.load()["root"]
        for answer in ({"queued": True}, {}):
            with self.subTest(answer=answer):
                self.another("1.0" if answer else "2.0")
                self.without_seal(answer)
                self.assertEqual(pkgseal.load()["root"], root)
                self.assertEqual((pkgseal.bound(), self.restart()), ("ok", "ok"))

    def test_the_pass_comes_back_later_each_time_and_then_seals(self):
        self.sshd()
        self.passes()
        root = pkgseal.load()["root"]
        self.another("1.0")
        waits = []
        for _ in range(3):
            with mock.patch.object(pkgseal.time, "monotonic", lambda: 1000.0):
                self.without_seal({"queued": True})
            waits.append(pkgseal._unsaid[0] - 1000.0)
        self.assertEqual(waits, [pkgseal.RETRY_UNSAID_S * n for n in (1, 2, 4)])
        self.passes()
        self.assertNotEqual(pkgseal.load()["root"], root)
        self.assertEqual((pkgseal._unsaid[1], self.restart()), (0, "ok"))

    def no_gate(self):
        return mock.patch.object(logchain, "append", side_effect=gatesign.Unavailable("sin gate"))

    def test_a_line_that_was_not_sealed_does_not_wait_in_the_queue(self):
        self.sshd()
        self.addCleanup(logchain._queue.clear)
        with mock.patch.object(config, "in_service", lambda: True), self.no_gate():
            self.passes()
        self.assertNotIn("pkg_manifest_sealed", [i["entry"]["kind"] for i in logchain._queue])
        self.assertEqual((pkgseal.load(), self.restart()), ({}, "fresh"))
        self.passes()
        self.assertEqual((self.restart(), self.findings()), ("ok", []))

    def test_what_the_pass_found_is_said_before_its_line_is_sealed(self):
        self.sshd()
        self.passes(2)
        self.assertEqual(self.findings(), [])
        self.r.publish(make_deb("tool", "1.0", "amd64", SSHD), "tool", "1.0", "amd64")
        self.r.install(make_deb("tool", "1.0", "amd64", {k: b"otro" for k in SSHD}), "tool", "1.0", "amd64")
        for answer in ({"queued": True}, {}):
            self.without_seal(answer)
            self.assertIn("manifest_mismatch", str(self.findings()), answer)
        self.passes()
        self.assertIn("manifest_mismatch", str(self.findings()))
        self.assertIsNone(pkgseal._aside["store"])

    def test_a_gate_that_does_not_seal_it_for_long_is_said(self):
        self.addCleanup(accounts._UNTAKEN.clear)
        self.sshd()
        now = [1000.0]
        with mock.patch.object(accounts, "_untaken_clock", lambda: now[0]):
            for at in (1000.0, 1000.0 + accounts.UNTAKEN_ALARM_S):
                now[0] = at
                with self.no_gate():
                    self.passes()
            self.assertIn("pkgseal", accounts.untaken_findings()[0]["detail"])
            self.passes()
            self.assertEqual(accounts.untaken_findings(), [])

    def test_a_first_seal_without_its_line_is_still_the_first(self):
        self.sshd()
        self.without_seal({"queued": True})
        self.assertEqual(self.restart(), "fresh")


if __name__ == "__main__":
    unittest.main()
