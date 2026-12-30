"""Arx 0.1.2: the window an account opens belongs to the gate that opened it: restarting the gate closes it (the gate
that starts does not inherit it, for safety). Said when the window opens, and in the journal of the gate that starts.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, selfprotect  # noqa: E402


class TheWindowIsOfTheGateThatOpenedIt(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.object(gate, "WINDOW_LOST", os.path.join(self.d, "gate-window-lost"))
        p.start()
        self.addCleanup(p.stop)

    def test_the_gate_that_starts_says_it_once(self):
        with open(gate.WINDOW_LOST, "w") as f:
            f.write("1\n")
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            gate._say_window_lost()
            gate._say_window_lost()
        self.assertEqual(out.getvalue().count("arx protect unlock"), 1)
        self.assertIn("se cerró con este reinicio", out.getvalue())
        self.assertFalse(os.path.exists(gate.WINDOW_LOST))

    def test_without_a_window_nothing_is_said(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            gate._say_window_lost()
        self.assertEqual(out.getvalue(), "")

    def test_leaving_inside_the_window_leaves_the_note(self):
        g = mock.Mock()
        g.stop = mock.Mock(at=None)
        k = mock.Mock(cfg={})
        got = {}
        with mock.patch.object(selfprotect, "GateStopPolicy",
                               lambda keeper, cfg, record=None, on_leave=None: got.setdefault("leave", on_leave)
                               or mock.Mock()):
            gate._stop_policy(g, k)
        got["leave"]("unlocked")
        self.assertTrue(os.path.exists(gate.WINDOW_LOST))
        os.unlink(gate.WINDOW_LOST)
        got["leave"]("shutdown")
        self.assertFalse(os.path.exists(gate.WINDOW_LOST))
        self.assertEqual(k.wait_followed.call_count, 1, "en un apagado no se espera al guardián")

    def test_leaving_waits_for_the_guard_before_the_stop_begins(self):
        g = mock.Mock(stop_signal=None)
        g.stop = mock.Mock(at=None)
        k, got, seen = mock.Mock(cfg={}), {}, []
        k.wait_followed.side_effect = lambda: seen.append((g.stop.at, g.stop_signal))
        with mock.patch.object(selfprotect, "GateStopPolicy",
                               lambda keeper, cfg, record=None, on_leave=None: got.setdefault("leave", on_leave)
                               or mock.Mock()):
            gate._stop_policy(g, k)
        got["leave"]("off")
        self.assertEqual([(at is not None, sig) for at, sig in seen], [(True, None)],
                         "el plazo ya cuenta; la parada empieza después")
        self.assertEqual(g.stop_signal, gate.signal.SIGTERM)

    def test_the_loop_does_not_sleep_a_whole_round_after_the_decision(self):
        import select
        g, k, got = mock.Mock(stop_signal=None), mock.Mock(cfg={}), {}
        g.stop = mock.Mock(at=None)
        pair = os.pipe()
        for fd in pair:
            os.set_blocking(fd, False)
        with mock.patch.object(gate, "_wake", [pair]), \
                mock.patch.object(selfprotect, "GateStopPolicy",
                                  lambda keeper, cfg, record=None, on_leave=None: got.setdefault("leave", on_leave)
                                  or mock.Mock()):
            gate._stop_policy(g, k)
            seen = []
            k.wait_followed.side_effect = lambda: seen.append(select.select([pair[0]], [], [], 0)[0])
            got["leave"]("package")
            self.assertEqual(seen, [[]], "antes de decidir, no")
            self.assertEqual(select.select([pair[0]], [], [], 0)[0], [pair[0]], "la decisión despierta al bucle")
            self.assertEqual(g.stop_signal, gate.signal.SIGTERM)
            gate._drop_wake()
            got["leave"]("package")      # con el servicio acabado no hay a quién despertar, ni falla

    def test_opening_it_says_that_a_restart_of_the_gate_closes_it(self):
        import contextlib
        import io
        import types

        from arx import accounts
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: types.SimpleNamespace(gate={})), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True}), \
                mock.patch.object(selfprotect, "ask_relaying", lambda req, **k: {"ok": True}), \
                mock.patch.object(selfprotect, "gate_without_accounts", lambda: False), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: True), \
                mock.patch.object(selfprotect, "gate_tainted", lambda: False), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: {}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(selfprotect.run(types.SimpleNamespace(protect_cmd="unlock", minutes=5)), 0)
        self.assertIn("Reiniciar el gate (systemctl restart arx-gate) la cierra", out.getvalue())


if __name__ == "__main__":
    unittest.main()
