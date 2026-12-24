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


if __name__ == "__main__":
    unittest.main()
