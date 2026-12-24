"""0.1.2 · gate-vuelve: cómo vuelve el gate y qué dice.

  · lo que PID 1 intenta con los cgroups de Arx durante un apagado (también uno que se cancela) es el apagado: se dice
    como información, no como un ataque; fuera de un apagado, crítico como siempre.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, selfprotect  # noqa: E402


class WhatSystemdDoesInAShutdown(unittest.TestCase):
    def poll(self, keeper, sender=1, sig=None):
        sig = bpflsm.CG_MARK if sig is None else sig
        keeper.sg = SimpleNamespace(attempts=lambda: [{"sender": sender, "sig": sig, "n": 8, "target": 9, "uid": 0,
                                                       "comm": "systemd"}], tpm_strict=True, lost=0, seen={})
        keeper.sec = None
        with mock.patch.object(selfprotect, "_tries_full", lambda sg: []), \
                mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/lib/systemd/systemd"):
            return [e for e in keeper.poll() if e["action"] == "self_denied"]

    def test_in_a_shutdown_or_just_after_one_that_was_cancelled_it_is_information(self):
        k = selfprotect.Keeper({})
        k.shutdown = True
        (ev,) = self.poll(k)
        self.assertTrue(ev["shutdown"])
        (f,) = selfprotect.findings([ev])
        self.assertEqual(f["sev"], "info")
        self.assertNotIn("target", f)
        k.shutdown = False
        k.shutdown_last = time.monotonic() - 30                      # cancelado hace 30 s
        self.assertTrue(self.poll(k)[0].get("shutdown"))

    def test_otherwise_it_is_critical(self):
        k = selfprotect.Keeper({})
        k.shutdown, k.shutdown_last = False, time.monotonic() - 3600
        (ev,) = self.poll(k)
        self.assertNotIn("shutdown", ev)
        self.assertEqual(selfprotect.findings([ev])[0]["sev"], "crit")
        k.shutdown = True
        (ev,) = self.poll(k, sender=4242)                              # otro que no es PID 1, en pleno apagado
        self.assertEqual(selfprotect.findings([ev])[0]["sev"], "crit")
        (ev,) = self.poll(k, sig=9)                                    # PID 1 con una señal: lo de siempre
        self.assertNotIn("shutdown", ev)

    def test_the_end_of_a_shutdown_is_remembered(self):
        k = selfprotect.Keeper({})
        k.shutdown = True
        with mock.patch.object(k, "_allow_systemd", lambda: None), mock.patch.object(k, "_rest", lambda on: None), \
                mock.patch.object(k, "_unmark", lambda: None):
            k._shutdown_ends()
        self.assertTrue(k._in_shutdown())


class AStopWithTheWindowLastsAsLongAsTheWindow(unittest.TestCase):
    def setUp(self):
        import tempfile, shutil
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.clock = [1000.0]
        from arx.modules import opwrites
        for obj, name, fn in ((opwrites, "boot_now", lambda: self.clock[0]),
                              (selfprotect, "_boot_id", lambda: "b1")):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def keeper(self):
        return SimpleNamespace(windows=[{"account": "ana", "until": time.time() + 180, "b_until": 1180.0}],
                               unlocked_until=time.time() + 180)

    def test_said_when_it_stops_and_when_it_comes_back(self):
        ev = selfprotect.window_stop_event(self.keeper())
        self.assertEqual((ev["action"], ev["account"]), ("self_gate_window_stop", "ana"))
        self.assertIn("vuelve cuando se cierre", selfprotect.findings([ev])[0]["detail"])
        self.assertFalse(selfprotect.window_stop_due())
        self.clock[0] = 1181.0
        self.assertTrue(selfprotect.window_stop_due())
        back = selfprotect.window_return_event()
        self.assertEqual((back["action"], back["closed"]), ("self_gate_window_back", True))
        self.assertIn("volvió al cerrarse la ventana de ana", selfprotect.findings([back])[0]["detail"])
        self.assertIsNone(selfprotect.window_stop())                # la marca ya no vale

    def test_started_again_inside_the_window_is_said_too(self):
        selfprotect.window_stop_event(self.keeper())
        back = selfprotect.window_return_event()
        self.assertFalse(back["closed"])
        self.assertIn("antes de que se cerrara", selfprotect.findings([back])[0]["detail"])

    def test_a_mark_of_another_boot_is_not_this_ones(self):
        selfprotect.window_stop_event(self.keeper())
        with mock.patch.object(selfprotect, "_boot_id", lambda: "b2"):
            self.assertIsNone(selfprotect.window_stop())

    def test_the_guard_and_revive_bring_it_back_when_it_closes(self):
        from arx.modules import service
        selfprotect.window_stop_event(self.keeper())
        started = []
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "inactive"}):
            self.assertFalse(selfprotect.window_return(start=started.append))
            self.assertEqual(service.revive_due(run=lambda argv: 1), 1)
            self.clock[0] = 1200.0
            self.assertTrue(selfprotect.window_return(start=lambda u: started.append(u) or True))
            self.assertEqual(service.revive_due(run=lambda argv: 1), 0)
        self.assertEqual(started, ["arx-gate.service"])
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            self.assertFalse(selfprotect.window_return(start=lambda u: self.fail("ya está")))
        self.assertEqual(service.revive_due(run=lambda argv: 0), 0)       # en fallo, como siempre


if __name__ == "__main__":
    unittest.main()
