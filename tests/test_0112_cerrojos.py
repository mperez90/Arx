"""0.1.2 · lo que escriben varios procesos, bajo un mismo cerrojo y releído dentro, con procesos de verdad:
el aislamiento desde el proveedor y deshacerlo, la búsqueda hacia atrás de intrusiones frente a `arx unlock`, y el
estado del gate frente a `arx gate prevent`.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import fcntl  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src")
sys.path.insert(0, SRC)

from arx import config  # noqa: E402
from arx.modules import gate, intrusion, isolate  # noqa: E402


class FileProvider:
    """Un proveedor de nube de mentira en un fichero, el mismo para varios procesos: qué cortafuegos tiene el servidor
    y, tras cada cambio, cuántos le quedan."""

    def __init__(self, path: str, delay: float = 0.0):
        self.path, self.delay = path, delay

    def _do(self, change):
        with open(self.path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            st = json.loads(Path(self.path).read_text())
            out = change(st)
            st["log"].append(len(st["applied"]))
            Path(self.path).write_text(json.dumps(st))
        time.sleep(self.delay)
        return out

    def firewalls_of(self, sid):
        return self._do(lambda st: sorted(st["applied"]))

    def create_firewall(self, name, rules):
        def make(st):
            st["next"] += 1
            return st["next"]
        return self._do(make)

    def apply(self, fid, sid):
        self._do(lambda st: st["applied"].append(fid) if fid not in st["applied"] else None)

    def remove(self, fid, sid):
        self._do(lambda st: st["applied"].remove(fid) if fid in st["applied"] else None)

    def delete_firewall(self, fid):
        self._do(lambda st: None)

    def snapshot(self, sid, desc):
        return self._do(lambda st: 7)


def _child(code: str, env: dict) -> subprocess.Popen:
    pre = f"import sys; sys.path[:0] = [{SRC!r}, {HERE!r}]\n"
    return subprocess.Popen([sys.executable, "-c", pre + code], env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        (self.d / "state").mkdir()
        (self.d / "cfg").mkdir()
        self.env = {**os.environ, "ARX_STATE_DIR": str(self.d / "state"), "ARX_CONFIG_DIR": str(self.d / "cfg"),
                    "ARX_LANG": "es"}
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.env["ARX_STATE_DIR"],
                                         "ARX_CONFIG_DIR": self.env["ARX_CONFIG_DIR"]})
        p.start()
        self.addCleanup(p.stop)

    def wait(self, p, timeout=60):
        out, _ = p.communicate(timeout=timeout)
        self.assertEqual(p.returncode, 0, out)
        return out


class IsolateAndUndo(_Base):
    def setUp(self):
        super().setUp()
        self.base = self.d / "w"
        self.base.mkdir()
        self.prov = str(self.d / "provider.json")
        Path(self.prov).write_text(json.dumps({"applied": [11, 12], "next": 90, "log": []}))
        isolate.configure(self.base, "srv", 4242, ["192.0.2.0/24"], ["198.51.100.7"], 8445, False)

    def start_isolating(self, delay=0.4, wait_mid=True):
        p = _child(f"""
from pathlib import Path
from arx.modules import isolate
from test_0112_cerrojos import FileProvider
isolate.isolate(Path({str(self.base)!r}), 'srv', 'h', 'r', api=FileProvider({self.prov!r}, {delay}))
print('aislado')""", self.env)
        for _ in range(300 if wait_mid else 0):     # hasta que ese proceso va por la mitad
            if (isolate.load(self.base).get("srv") or {}).get("in_progress"):
                break
            time.sleep(0.02)
        return p

    def provider(self):
        return json.loads(Path(self.prov).read_text())

    def test_an_undo_during_an_isolation_waits_and_the_server_never_runs_without_a_firewall(self):
        p = self.start_isolating()
        q = _child(f"""
from pathlib import Path
from arx.modules import isolate
from test_0112_cerrojos import FileProvider
isolate.undo(Path({str(self.base)!r}), 'srv', api=FileProvider({self.prov!r}), wait=30)
print('deshecho')""", self.env)
        self.assertIn("aislado", self.wait(p))
        self.assertIn("deshecho", self.wait(q))
        st = self.provider()
        self.assertEqual(sorted(st["applied"]), [11, 12])
        self.assertGreaterEqual(min(st["log"]), 1, st["log"])
        e = isolate.load(self.base)["srv"]
        self.assertFalse(e.get("isolated") or e.get("in_progress") or e.get("undoing"))

    def test_an_undo_that_cannot_wait_says_so_and_changes_nothing(self):
        p = self.start_isolating(delay=0.6)
        q = _child(f"""
from pathlib import Path
from arx.modules import isolate
from test_0112_cerrojos import FileProvider
try:
    isolate.undo(Path({str(self.base)!r}), 'srv', api=FileProvider({self.prov!r}), wait=0.3)
except isolate.IsolateError as e:
    print('dicho:', e)""", self.env)
        self.assertIn("dicho:", self.wait(q))
        self.assertIn("aislado", self.wait(p))
        st = self.provider()
        self.assertEqual(st["applied"], [91])          # aislado del todo: deshacer no tocó nada
        self.assertGreaterEqual(min(st["log"]), 1, st["log"])

    def test_two_isolations_at_once_put_a_single_firewall(self):
        p = self.start_isolating(wait_mid=False)
        q = self.start_isolating(delay=0.0, wait_mid=False)
        self.wait(p)
        self.wait(q)
        st = self.provider()
        self.assertEqual((st["applied"], st["next"]), ([91], 91))


class RetroHuntAndUnlock(_Base):
    def setUp(self):
        super().setUp()
        d = intrusion.load()
        d["actors"]["ana"] = {"signals": [{"fp": "f1", "cls": "access"}], "ips": ["203.0.113.9"]}
        config.write_json(intrusion._path(), d)

    HUNT = """
import time
from arx.modules import intrusion
hit = {'ana': {'signals': [{'fp': 'f1', 'cls': 'access'}], 'ips': ['203.0.113.9']}}
intrusion.history_intrusions = lambda *a, **k: hit
intrusion.announce = lambda *a, **k: None
def contain(user, actor, cfg, enforce):
    print('conteniendo', flush=True)
    time.sleep(%s)
    return {'user': user, 'done': []}
intrusion.contain = contain
intrusion.retro_hunt({}, enforce=True, force=True)
print('hecho')"""

    def test_a_person_unlocking_during_a_slow_containment_does_not_wait_and_has_the_last_word(self):
        p = _child(self.HUNT % "2.0", self.env)
        self.assertIn("conteniendo", p.stdout.readline())
        t0 = time.monotonic()
        q = _child("from arx.modules import intrusion; intrusion.human_cleared('ana'); print('desbloqueada')",
                   self.env)
        self.assertIn("desbloqueada", self.wait(q))
        self.assertLess(time.monotonic() - t0, 1.8)    # no esperó a la contención
        self.assertIn("hecho", self.wait(p))
        a = intrusion.load()["actors"]["ana"]
        self.assertNotIn("contained_at", a)
        self.assertEqual(a.get("history") or [], [])
        self.assertIn("f1", a.get("cleared") or {})

    def test_an_account_unlocked_before_its_turn_is_not_locked_even_for_a_moment(self):
        """Dos cuentas: mientras se contiene la primera, la persona desbloquea la segunda: esa ya no se contiene."""
        d = intrusion.load()
        d["actors"]["luis"] = {"signals": [{"fp": "f2", "cls": "access"}], "ips": ["203.0.113.10"]}
        config.write_json(intrusion._path(), d)
        p = _child("""
import time
from arx.modules import intrusion
hit = {'ana': {'signals': [{'fp': 'f1', 'cls': 'access'}], 'ips': ['203.0.113.9']},
       'luis': {'signals': [{'fp': 'f2', 'cls': 'access'}], 'ips': ['203.0.113.10']}}
intrusion.history_intrusions = lambda *a, **k: hit
intrusion.announce = lambda *a, **k: None
def contain(user, actor, cfg, enforce):
    print('conteniendo', user, flush=True)
    time.sleep(1.5)
    return {'user': user, 'done': []}
intrusion.contain = contain
intrusion.retro_hunt({}, enforce=True, force=True)
print('hecho')""", self.env)
        self.assertIn("conteniendo ana", p.stdout.readline())
        self.wait(_child("from arx.modules import intrusion; intrusion.human_cleared('luis')", self.env))
        out = self.wait(p)
        self.assertNotIn("conteniendo luis", out)
        self.assertNotIn("contained_at", intrusion.load()["actors"]["luis"])
        self.assertIn("contained_at", intrusion.load()["actors"]["ana"])

    def test_without_anyone_in_between_it_is_recorded_as_contained(self):
        self.assertIn("hecho", self.wait(_child(self.HUNT % "0", self.env)))
        self.assertIn("contained_at", intrusion.load()["actors"]["ana"])


class GateState(_Base):
    def test_what_the_command_writes_is_not_lost_under_the_gates_slower_write(self):
        config.write_json(gate._state_path(), {"avalanche": {"at": 1}})
        p = _child("""
import time
from arx.modules import gate
def slow(st):
    print('escribiendo', flush=True)
    time.sleep(1.5)
    st['mode'] = 'observe'
gate._update_state(slow)""", self.env)
        self.assertIn("escribiendo", p.stdout.readline())
        q = _child("""
from arx import config
from arx.modules import gate
def cleared(st):
    st.pop('avalanche', None)
    st['avalanche_cleared'] = 5
gate._update_state(cleared, wait=config.LOCK_WAIT_S)""", self.env)
        self.wait(p)
        self.wait(q)
        st = config.read_json(gate._state_path(), {})
        self.assertEqual((st.get("mode"), st.get("avalanche_cleared"), "avalanche" in st), ("observe", 5, False))

    def test_arx_gate_prevent_does_not_say_done_without_its_state(self):
        from types import SimpleNamespace
        from arx.modules import gate_cli, guard
        with mock.patch.object(gate, "_update_state", lambda *a, **k: False), \
                mock.patch.object(guard, "mode_seen", lambda: True), \
                mock.patch.object(gate_cli, "_observed_habits", lambda *a, **k: {}), \
                mock.patch.object(gate, "settings", lambda *a, **k: {"mode": "observe", "files": True, "allow": [],
                                                                      "backend": "fanotify"}), \
                mock.patch.object(gate_cli, "_set", lambda **k: None), \
                mock.patch.object(gate_cli, "_restart_gate", lambda: self.fail("no debe reiniciar")), \
                mock.patch.object(gate_cli, "_word", lambda *a, **k: True), \
                mock.patch("builtins.print") as out:
            rc = gate_cli.run(SimpleNamespace(gate_cmd="prevent", force=True, pattern=None, days=None))
        said = " ".join(str(c.args[0]) for c in out.call_args_list if c.args)
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", said)

    def test_the_gate_does_not_wait_for_it(self):
        p = _child("""
import time
from arx.modules import gate
gate._update_state(lambda st: (print('dentro', flush=True), time.sleep(2.0)))""", self.env)
        self.assertIn("dentro", p.stdout.readline())
        t0 = time.monotonic()
        self.assertFalse(gate._update_state(lambda st: st.__setitem__("x", 1), wait=0.2))
        self.assertLess(time.monotonic() - t0, 1.0)
        self.wait(p)
        self.assertNotIn("x", config.read_json(gate._state_path(), {}))


if __name__ == "__main__":
    unittest.main()
