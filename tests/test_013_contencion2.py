"""0.1.3 · contención: una decisión a la vista de las demás, terminar y congelar hasta que no queda nadie, y las
intenciones cuando no hay sitio en ningún fichero.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules.response import actuators, blocking, decide, intents, policy, tier1  # noqa: E402

LINUX = sys.platform == "linux"


class Own(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        dirs = {k: os.path.join(self.d, v) for k, v in
                (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "cfg"), ("ARX_RUN_DIR", "run"))}
        for d in dirs.values():
            os.makedirs(d, mode=0o700)
        self.patch(mock.patch.dict(os.environ, dirs))

    def patch(self, p):
        got = p.start()
        self.addCleanup(p.stop)
        return got


class OneDecisionAtATime(Own):
    """Lo que se está haciendo lleva su marca mientras el cerrojo está suelto."""

    def setUp(self):
        super().setUp()
        self.f = {"kind": "unexpected_exec", "sev": "crit", "detail": "algo", "harm": ["miner"],
                  "target": {"pid": 4242, "start": 900, "exe": "/usr/bin/nuevo"}}
        self.fp = policy.fingerprint(self.f)
        self.patch(mock.patch.object(policy, "classify", lambda f, **k: {
            "tier": 1, "action": "contener", "reversible": True}))
        self.patch(mock.patch.object(policy, "protected_reason", lambda f, cfg: None))
        self.patch(mock.patch.object(actuators, "stopped_unheld", lambda f: False))

    def test_a_second_decision_sees_the_first_and_does_not_repeat_it(self):
        inside, go, calls, got = threading.Event(), threading.Event(), [], []

        def act(finding, cfg):
            calls.append(threading.get_ident())
            inside.set()
            go.wait(20)
            return "hecho", None
        self.patch(mock.patch.object(tier1, "_execute_tier1", act))
        self.patch(mock.patch.object(decide, "ACT_WAIT_S", 0.05))
        first = threading.Thread(target=lambda: got.append(decide.handle(dict(self.f), enforce=True)))
        first.start()
        self.assertTrue(inside.wait(20))
        second = decide.handle(dict(self.f), enforce=True)   # la espera de la franja vence: la marca lo dice
        go.set()
        first.join(20)
        self.assertEqual(len(calls), 1)
        self.assertEqual(second["under_way"], os.getpid())
        self.assertFalse(second["new"])
        self.assertTrue(got[0]["new"])
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_the_mark_is_there_while_acting_and_gone_when_the_result_is_written(self):
        seen = []
        self.patch(mock.patch.object(tier1, "_execute_tier1", lambda f, c: (
            seen.append((os.readlink(decide._doing_path(self.fp)), config.holds("state"))), ("hecho", None))[1]))
        out = decide.handle(dict(self.f), enforce=True)
        self.assertEqual(seen, [(decide._doing_mine(), False)])
        self.assertLess(len(seen[0][0]), 60)   # cabe en su inodo: no pide sitio
        self.assertNotIn("under_way", out)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_the_mark_goes_away_when_the_action_raises(self):
        self.patch(mock.patch.object(tier1, "_execute_tier1", mock.Mock(side_effect=RuntimeError)))
        with self.assertRaises(RuntimeError):
            decide.handle(dict(self.f), enforce=True)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))
        self.assertEqual(decide._doing, {})

    def mark(self, pid, birth="", boot=""):
        path = decide._doing_path(self.fp)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(f"{pid}:{birth}:{boot}", path)

    def test_a_mark_whose_owner_no_longer_exists_does_not_count(self):
        p = subprocess.Popen([sys.executable, "-c", ""])
        p.wait()
        self.mark(p.pid)
        self.assertIsNone(decide._doing_by(self.fp))
        self.mark_replaced()

    def mark_replaced(self):
        self.assertTrue(decide._doing_set(self.fp))
        self.assertEqual(os.readlink(decide._doing_path(self.fp)), decide._doing_mine())
        decide._doing_clear(self.fp)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_a_mark_from_another_boot_does_not_count(self):
        self.mark(os.getppid(), boot="otro-arranque")
        self.assertIsNone(decide._doing_by(self.fp))

    def other(self, state, applied):
        self.mark(777777, birth=5)
        self.patch(mock.patch.object(intents.procsig, "birth_of", lambda pid: 5 if pid == 777777 else None))
        self.patch(mock.patch.object(config, "_proc_state", lambda pid: {"state": state, "comm": "arx", "start": "5"}))
        self.patch(mock.patch.object(intents, "_load_intents", lambda: [{"fp": self.fp, "intent_pid": 777777}]))
        self.patch(mock.patch.object(intents, "_intent_applied", lambda b, view=None: (applied, {})))
        return decide._doing_by(self.fp)

    def test_another_process_at_work_counts(self):
        self.assertEqual(self.other("S", None), 777777)

    def test_a_stopped_one_does_not_count_unless_what_it_did_is_in_place(self):
        self.assertIsNone(self.other("T", False))

    def test_a_stopped_one_counts_when_what_it_did_is_in_place(self):
        self.assertEqual(self.other("T", True), 777777)

    def test_clearing_leaves_the_mark_of_another(self):
        decide._doing_set(self.fp)
        os.unlink(decide._doing_path(self.fp))
        self.mark(777777)
        decide._doing_clear(self.fp)
        self.assertTrue(os.path.lexists(decide._doing_path(self.fp)))


if __name__ == "__main__":
    unittest.main()
