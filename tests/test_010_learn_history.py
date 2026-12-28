"""v0.1.0 · W0 · M01: el aprendizaje no sella como normales los accesos SSH anteriores a empezar a aprender.

En un servidor de pruebas, `arx learn` aprendió `test@127.0.0.1` y `root@<Mac>` del montaje porque leía 30 días del
journal. Lo anterior al aprendizaje puede ser la puesta en marcha o alguien que ya estaba dentro antes de instalar Arx:
ahora solo se aprende desde el inicio del aprendizaje, `learn --status` dice qué quedó fuera, y
`arx learn --include-history` lo incluye cuando el dueño lo pide (automatizaciones que corren de tarde en tarde).
Corre con:  python -m unittest discover -s tests
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, sensors  # noqa: E402

CREATED = "2026-12-06T18:15:10+00:00"
EPOCH = int(datetime(2026, 12, 6, 18, 15, 10, tzinfo=timezone.utc).timestamp())


class _Dirs(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")

    def base(self, **meta):
        b = baseline.new_baseline()
        b["meta"]["created"] = CREATED
        b["meta"].update(meta)
        return b


class Since(_Dirs):
    def test_logins_are_learned_from_the_start_of_learning(self):
        self.assertEqual(baseline._logins_since(self.base()), f"@{EPOCH}")

    def test_include_history_widens_it_to_thirty_days(self):
        self.assertEqual(baseline._logins_since(self.base(learn_history=True)), "-30d")

    def test_a_baseline_without_a_readable_start_falls_back_to_thirty_days(self):
        self.assertEqual(baseline._logins_since(self.base(created="?")), "-30d")


class Sampling(_Dirs):
    def _run(self, base, **kw):
        calls = []

        def accepted(since="-30d"):
            calls.append(since)
            return {"ansible@10.0.0.5"} if since == "-30d" else set()
        snap = {"sets": {"login_users": ["admin@10.0.0.9"], "executables": [], "listen_ports": [], "services": []},
                "gauges": {}}
        with mock.patch.object(baseline, "load", lambda: base), mock.patch.object(baseline, "snapshot", lambda: snap), \
                mock.patch.object(baseline, "save", lambda b: None), \
                mock.patch.object(baseline, "_watched_now", lambda fresh: {}), \
                mock.patch.object(baseline, "fold", lambda b, s, **k: b["sets"].update(
                    {"login_users": {u: 1 for u in s["sets"]["login_users"]}})), \
                mock.patch.object(sensors, "accepted_logins", accepted), redirect_stdout(io.StringIO()):
            baseline.run(samples=1, **kw)
        return calls, base

    def test_a_sample_asks_the_journal_only_since_learning_started(self):
        calls, base = self._run(self.base())
        self.assertEqual(calls, [f"@{EPOCH}"])
        self.assertEqual(set(base["sets"]["login_users"]), {"admin@10.0.0.9"})

    def test_include_history_is_remembered_and_learns_the_earlier_accesses(self):
        calls, base = self._run(self.base(), include_history=True)
        self.assertEqual(calls, ["-30d"])
        self.assertTrue(base["meta"]["learn_history"])
        self.assertIn("ansible@10.0.0.5", base["sets"]["login_users"])


class Status(_Dirs):
    def test_earlier_accesses_are_listed_but_not_learned(self):
        b = self.base()
        b["sets"]["login_users"] = {"admin@10.0.0.9": 1}
        with mock.patch.object(sensors, "accepted_logins", lambda since="-30d": {"admin@10.0.0.9", "test@127.0.0.1"}):
            self.assertEqual(baseline.earlier_logins(b), {"test@127.0.0.1"})
            out = io.StringIO()
            with mock.patch.object(baseline, "auto_state", lambda: {}), redirect_stdout(out):
                baseline.summary(b, show_history=True)
        self.assertIn("1 acceso(s) anterior(es) sin aprender", out.getvalue())
        self.assertIn("test@127.0.0.1", out.getvalue())
        self.assertIn("--include-history", out.getvalue())

    def test_with_history_included_there_is_nothing_to_list(self):
        with mock.patch.object(sensors, "accepted_logins", lambda since="-30d": {"x@1.2.3.4"}):
            self.assertEqual(baseline.earlier_logins(self.base(learn_history=True)), set())


if __name__ == "__main__":
    unittest.main()
