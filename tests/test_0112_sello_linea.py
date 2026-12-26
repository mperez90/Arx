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

from arx.modules import logchain, pkgseal, response  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, make_deb  # noqa: E402
from test_0112_pkgseal_tofu import _Base  # noqa: E402


class TheSealWaitsForItsLine(_Base):
    def setUp(self):
        super().setUp()
        pkgseal._unsaid[:] = [0.0, 0]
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
        with mock.patch.object(logchain, "record", lambda path, entry: dict(answer)):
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

    def test_a_line_sealed_later_from_the_queue_also_names_the_file(self):
        self.sshd()
        self.passes()
        self.another("1.0")
        waiting = []
        with mock.patch.object(logchain, "record", lambda path, entry: waiting.append(entry) or {"queued": True}):
            self.passes()
        for entry in waiting:
            response.record(entry)
        self.assertEqual(self.restart(), "ok")

    def test_a_first_seal_without_its_line_is_still_the_first(self):
        self.sshd()
        self.without_seal({"queued": True})
        self.assertEqual(self.restart(), "fresh")


if __name__ == "__main__":
    unittest.main()
