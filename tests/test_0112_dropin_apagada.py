"""0.1.2 · los drop-ins de la autoprotección, con ella apagada por una cuenta: el guardián quita los que dejara puestos una instalación.
Corre con:  python3 scripts/run_tests.py
"""
import os
import sys
import tempfile

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import selfprotect  # noqa: E402

OFF = {"protect": {"enabled": False}}


class _Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "50-arx-protect.conf")
        self.did = []
        for name, value in (("dropins", lambda: {self.path: "x\n"}),
                            ("write_dropin", lambda: self.did.append("write") or True),
                            ("remove_dropin", lambda: self.did.append("remove") or True),
                            ("gate_trusted", lambda st: st.get("trusted", True))):
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)

    def put(self):
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write("x\n")


class LeftOver(_Case):
    OFF_ST, ON_ST = {"off_vouched": True}, {"off_vouched": False}

    def sweep(self, *answers, cfg=None):
        left = list(answers)
        cfg = {"protect": {"enabled": True}} if cfg is None else cfg
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: left.pop(0)), \
                mock.patch.object(selfprotect.config, "load_config", lambda: cfg):
            selfprotect._drop_left_over()
        self.assertEqual(left, [])
        return self.did

    def test_nothing_there_nothing_asked(self):
        self.assertEqual(self.sweep(), [])

    def test_turned_off_by_an_account_it_goes(self):
        self.put()
        self.assertEqual(self.sweep(self.OFF_ST, self.OFF_ST), ["remove"])

    def test_turned_on_meanwhile_it_stays(self):
        self.put()
        self.assertEqual(self.sweep(self.ON_ST), [])
        self.assertEqual(self.sweep(self.OFF_ST, self.ON_ST), ["remove", "write"])

    def test_still_off_in_the_configuration_nothing_is_put_back(self):
        self.put()
        self.assertEqual(self.sweep(self.OFF_ST, self.ON_ST, cfg=OFF), ["remove"])

    def test_without_an_answer_or_from_another_gate_it_stays(self):
        self.put()
        self.assertEqual(self.sweep(None), [])
        self.assertEqual(self.sweep({"off_vouched": True, "trusted": False}), [])

    def test_the_sweep_of_the_guard_does_it(self):
        self.put()
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: dict(self.OFF_ST)):
            out = selfprotect.keep_dropin(OFF)
        self.assertEqual(self.did, ["remove"])
        self.assertNotIn("dropin", " ".join(str(f.get("fp_key")) for f in out))


class AfterInstalling(_Case):
    def install(self, *answers):
        left, slept = list(answers), []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: left.pop(0) if left else None), \
                mock.patch.object(selfprotect.time, "sleep", slept.append), \
                mock.patch.object(selfprotect.config, "load_config", lambda: OFF):
            selfprotect.dropin_after_install()
        self.assertEqual(left, [])
        return self.did, len([s for s in slept if s])

    def test_nothing_there_nothing_waited(self):
        self.assertEqual(self.install(), ([], 0))

    def test_a_gate_that_never_answers_holds_the_installation_only_so_long(self):
        self.put()
        clock, asked = [0.0], []

        def ask(req, timeout=3.0):
            asked.append(timeout)
            clock[0] += timeout
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            selfprotect.dropin_after_install()
        self.assertLessEqual(clock[0], selfprotect.SETTLE_TOTAL_S + selfprotect.SETTLE_S)
        self.assertGreater(len(asked), 1)
        self.assertEqual(self.did, [])

    def test_it_waits_for_a_gate_that_still_does_not_know(self):
        self.put()
        off = {"off_vouched": True}
        self.assertEqual(self.install(None, {"off_vouched": None}, off, off, off), (["remove"], 2))

    def test_with_the_protection_on_it_stays_and_waits_nothing(self):
        self.put()
        on = {"off_vouched": False}
        self.assertEqual(self.install(on, on), ([], 0))

    def test_without_a_gate_it_stays_and_the_wait_ends(self):
        self.put()
        self.assertEqual(self.install(), ([], selfprotect.SETTLE_TRIES - 1))


if __name__ == "__main__":
    unittest.main()
