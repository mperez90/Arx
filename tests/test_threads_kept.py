"""Ningún hilo de Arx deja de hacer lo suyo sin que se cuente, y los que dan vueltas siguen dándolas tras un error."""
import ast
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
SRC = Path(__file__).resolve().parent.parent / "src" / "arx"

from arx.modules import cgnames, execfanwatch, ransomware, vitals  # noqa: E402

# lo que no puede fallar de una manera que acabe con un hilo (o no lo hace con lo que se le da)
CALM = frozenset("sleep monotonic time wait is_set clear set len min max round int float bool str type isinstance getpid get append "
                 "pop popleft discard add update random any sum list dict sorted items values tuple zip swallowed counted mark failed fileno "
                 "getattr suppress release".split())
SENSORS = {"modules/execwatch.py": "execwatch", "modules/dnswatch.py": "dnswatch", "modules/portwatch.py": "portwatch",
           "modules/netnew.py": "netnew", "modules/tablewatch.py": "tablewatch"}   # `vitals.check_sensors` los relanza
# otro los vuelve a abrir: (fichero, función del hilo) → el texto que lo hace, y dónde está
AGAIN = {("modules/filewatch.py", "_listen"): ("modules/guard.py", "_quietly(filewatch.refresh, None)"),
         ("modules/filewatch.py", "_watchdog"): ("modules/guard.py", "_quietly(filewatch.refresh, None)"),
         ("modules/execfanwatch.py", "_listen"): ("modules/guard.py", "_quietly(execfanwatch.refresh, None)"),
         ("modules/execfanwatch.py", "_watchdog"): ("modules/guard.py", "_quietly(execfanwatch.refresh, None)"),
         ("modules/guard.py", "_work"): ("modules/guard.py", "if self._thread is None or not self._thread.is_alive():"),
         ("modules/intel.py", "_work"): ("modules/intel.py", "_worker[0].is_alive()"),
         ("modules/profile.py", "_investigate_work"): ("modules/profile.py", "_investigate_worker[0].is_alive()"),
         ("modules/trust.py", "_work"): ("modules/trust.py", "_worker[0].is_alive()"),
         # sin él, el gate no da su latido y systemd lo arranca otra vez
         ("modules/gate.py", "threads_vigil"): ("modules/gate.py", "not _giving_up[\"done\"] and _vigil_ok()"),
         # un repaso que falla suelta la marca: el aviso siguiente empieza otro, y el barrido mira igual cada poco
         ("modules/selfprotect.py", "series"): ("modules/selfprotect.py", 'if _cgpend["busy"]:'),
         # se abre uno para cada comprobación; si falla, esa va por la vía de solo lectura
         ("modules/peerid.py", "_taking"): ("modules/peerid.py", "with _Taker(pidfd, who) as take:"),
         ("modules/gaterounds.py", "_run"): ("modules/gate.py", "g.rounds.check()"),   # otro sigue con sus repasos
         ("modules/guard.py", "loop"): ("modules/guard.py", "_memory_restart(cfg, act)")}   # la última vuelta: reinicia el guardián


def broad(node: ast.Try) -> bool:
    for h in node.handlers:
        names = [None] if h.type is None else h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
        if any(n is None or isinstance(n, ast.Name) and n.id in ("Exception", "BaseException") for n in names):
            return True
    return False


def inside(node):
    """Los nodos de una función, sin entrar en las de dentro, cada uno con los que lo contienen."""
    todo = [(c, ()) for c in ast.iter_child_nodes(node)]
    while todo:
        n, up = todo.pop()
        yield n, up
        if not isinstance(n, (ast.FunctionDef, ast.Lambda, ast.ClassDef)):
            todo += [(c, (*up, n)) for c in ast.iter_child_nodes(n)]


def suppressed(node: ast.With) -> set[str]:
    """Lo que coge un `with contextlib.suppress(…)`."""
    return {getattr(a, "id", "") for i in node.items if isinstance(i.context_expr, ast.Call)
            and getattr(i.context_expr.func, "attr", "") == "suppress" for a in i.context_expr.args}


def loose(loop: ast.While) -> list[str]:
    """Lo que llama un bucle fuera de un `try` que lo coja todo."""
    out = []

    def walk(n, safe):
        if isinstance(n, (ast.FunctionDef, ast.Lambda)):
            return
        if isinstance(n, ast.Try) and broad(n):
            for x in n.body:
                walk(x, True)
            for x in (*n.handlers, *n.orelse, *n.finalbody):
                walk(x, safe)
            return
        if isinstance(n, ast.With) and (held := suppressed(n)):
            only_close = all(getattr(c.func, "attr", "") == "close" for x in n.body for c in ast.walk(x) if isinstance(c, ast.Call))
            for x in n.body:
                walk(x, safe or "Exception" in held or "OSError" in held and only_close)
            return
        if isinstance(n, ast.Call) and not safe and (name := getattr(n.func, "attr", getattr(n.func, "id", ""))) not in CALM:
            out.append(f"{name}:{n.lineno}")
        for x in ast.iter_child_nodes(n):
            walk(x, safe)
    walk(loop, False)
    return out


def threads(tree) -> list[ast.FunctionDef]:
    """Las funciones que corren en un hilo a pelo: las de `vitals.keep` no están. Un nombre es el de la función más cercana que lo
    lleva; un atributo, cualquiera que se llame así."""
    out, everywhere = [], [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]

    def walk(node, scopes):
        for c in ast.iter_child_nodes(node):
            if isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", "")) == "Thread":
                t = next((k.value for k in c.keywords if k.arg == "target"), None)
                if isinstance(t, ast.Name):
                    near = ([f for f in ast.walk(s) if isinstance(f, ast.FunctionDef) and f.name == t.id] for s in reversed(scopes))
                    out.extend(next((got for got in near if got), []))
                elif isinstance(t, ast.Attribute) and t.attr != "keep":
                    out.extend(f for f in everywhere if f.name == t.attr)
            walk(c, [*scopes, c] if isinstance(c, ast.FunctionDef) else scopes)
    walk(tree, [tree])
    return out


def bare_loops(text: str) -> dict[str, list[str]]:
    """{función de un hilo: lo que sus bucles llaman sin un `try` DENTRO de la vuelta}: con uno por fuera, el primer fallo es el
    último."""
    out = {}
    for fn in dict.fromkeys(threads(ast.parse(text))):
        for n, up in inside(fn):
            if isinstance(n, ast.While) and not any(isinstance(u, ast.While) for u in up):
                if bad := loose(n):
                    out.setdefault(fn.name, []).extend(bad)
    return out


class EveryLoop(unittest.TestCase):
    def test_a_thread_that_loops_catches_what_fails_or_has_who_starts_it_again(self):
        guard = (SRC / "modules/guard.py").read_text(encoding="utf-8")
        seen = set()
        for path in sorted(SRC.rglob("*.py")):
            rel = path.relative_to(SRC).as_posix()
            for fn, calls in bare_loops(path.read_text(encoding="utf-8")).items():
                seen.add((rel, fn))
                if rel in SENSORS:
                    self.assertRegex(guard, rf"register_sensor\([^\n]*{SENSORS[rel]}\.health", rel)
                    continue
                self.assertIn((rel, fn), AGAIN, f"{rel} {fn}: {calls[:6]} fuera de un try: que lo lleve `vitals.keep`")
                where, text = AGAIN[rel, fn]
                self.assertIn(text, (SRC / where).read_text(encoding="utf-8"), (rel, fn))
        self.assertEqual(set(AGAIN) - seen, set(), "ya no hace falta que estén en la lista")

    def test_the_check_sees_what_it_has_to_see(self):
        base = "import threading\ndef f():\n    while True:\n{}\nthreading.Thread(target=f).start()\n"
        for body, want in (("        work()", ["work:4"]), ("        try:\n            work()\n        except Exception:\n            pass", []),
                           ("        try:\n            work()\n        except OSError:\n            pass", ["work:5"]),
                           ("        try:\n            work()\n        except (ValueError, Exception):\n            after()", ["after:7"]),
                           ("        with contextlib.suppress(Exception):\n            work()", []),
                           ("        with contextlib.suppress(OSError):\n            work()", ["work:5"]),
                           ("        with contextlib.suppress(OSError):\n            c.close()", []),
                           ("        with contextlib.suppress(ValueError):\n            c.close()", ["close:5"]),
                           ("        time.sleep(1)", [])):
            self.assertEqual(bare_loops(base.format(body)).get("f", []), want, body)
        self.assertEqual(bare_loops("def f():\n    while True:\n        work()\nThread(target=vitals.keep, args=(f,))\n"), {})
        two = "def a():\n    def f():\n        while True:\n            {}\n    Thread(target={})\n"                          # la suya, no la de otra
        self.assertEqual(bare_loops(two.format("work()", "keep, args=(f,)") + two.format("pass", "f").replace("def a", "def b")), {})
        self.assertEqual(bare_loops(two.format("pass", "f") + two.format("work()", "f").replace("def a", "def b")), {"f": ["work:9"]})
        self.assertEqual(bare_loops("def f():\n    try:\n        while True:\n            work()\n    except Exception:\n        pass\nThread(target=f)\n"),
                         {"f": ["work:4"]})


class Handed(unittest.TestCase):
    def test_what_is_kept_is_given_and_not_already_done(self):
        """`vitals.keep` recibe la función: con unos paréntesis de más, ya habría corrido (y sin quien la cuide)."""
        n = 0
        for path in sorted(SRC.rglob("*.py")):
            for c in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(c, ast.Call) and any(k.arg == "target" and getattr(k.value, "attr", "") == "keep" for k in c.keywords):
                    args = next(k.value for k in c.keywords if k.arg == "args")
                    self.assertIsInstance(args.elts[0], (ast.Name, ast.Attribute), f"{path.name}:{c.lineno}")
                    n += 1
        self.assertGreater(n, 1)


class Kept(unittest.TestCase):
    def setUp(self):
        self.waits, self.now = [], 0.0
        for p in (mock.patch.dict(vitals._silenced, {}, clear=True), mock.patch.object(vitals.time, "sleep", self.waits.append),
                  mock.patch.object(vitals.time, "monotonic", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)

    def test_it_starts_again_slower_each_time_and_every_failure_is_counted(self):
        fails = [ValueError("x"), OSError(9, "y"), KeyError("z"), ValueError(), ValueError(), None]

        def work(a, b=0):
            self.assertEqual((a, b), (1, 2))
            if (err := fails.pop(0)) is not None:
                raise err
        t = threading.Thread(target=vitals.keep, args=(work, 1), kwargs={"b": 2}, name="arx-prueba")
        t.start()
        t.join(5)
        self.assertEqual((fails, self.waits), ([], [0.5, 5.0, 30.0, 60.0, 60.0]))
        self.assertEqual(vitals.silenced_status()["where"]["thread:arx-prueba"]["n"], 5)            # el del sistema, también

    def test_after_a_long_time_working_it_is_the_first_failure_again(self):
        turns = [1, 1, vitals.KEEP_HEALTHY_S, 1]

        def work():
            if not turns:
                return
            self.now += turns.pop(0)
            raise ValueError
        vitals.keep(work)
        self.assertEqual(self.waits, [0.5, 5.0, 0.5, 5.0])

    def test_a_thread_that_ends_with_an_error_is_counted_by_its_name(self):
        from arx import cli
        told = []
        with mock.patch.object(threading, "__excepthook__", lambda a: told.append(a.exc_type)), \
                mock.patch.object(threading, "excepthook", cli._thread_died):
            for err in (OSError(5, "x"), TypeError("y"), SystemExit(0)):
                def work(err=err):
                    raise err
                t = threading.Thread(target=work, name="arx-otra")
                t.start()
                t.join(5)
        self.assertEqual(told, [OSError, TypeError, SystemExit])                                   # y su traza sigue saliendo
        self.assertEqual(vitals.silenced_status()["where"]["thread:arx-otra"]["n"], 2)

    def test_the_program_has_it_from_the_start(self):
        from arx import cli
        with mock.patch.object(threading, "excepthook", threading.excepthook), mock.patch.object(cli, "build_parser", side_effect=SystemExit(3)):
            with self.assertRaises(SystemExit):
                cli.main(["status"])
            self.assertIs(threading.excepthook, cli._thread_died)


class Rounds(unittest.TestCase):
    def test_one_bad_round_does_not_end_the_watch_of_writes(self):
        w = ransomware.Watch.__new__(ransomware.Watch)
        w.fd, w.del_fd = 90, -1
        rounds = [ValueError("raro"), None, None]

        def turn(libc, poll):
            err = rounds.pop(0)
            if not rounds:
                ransomware._stop.set()
            if err:
                raise err
        state = {**ransomware._state, "mode": "on", "marks": ["/srv"], "errors": 0}
        with mock.patch.multiple(w, create=True, mark=lambda libc: None, _canaries_moved=lambda: False, _disks_moved=lambda libc: False,
                                 _round=turn), \
                mock.patch.object(ransomware, "_state", state), mock.patch.object(ransomware.select, "poll", mock.Mock(), create=True), \
                mock.patch.object(ransomware.time, "sleep", lambda s: None), mock.patch.dict(vitals._silenced, {}, clear=True):
            self.addCleanup(ransomware._stop.clear)
            ransomware._stop.clear()
            w.run(None)
            self.assertEqual((rounds, state["errors"], state["mode"]), ([], 1, "off"))
            self.assertIn("ransomware.run", vitals.silenced_status()["where"])
            w.mark = mock.Mock(side_effect=TypeError)                                              # no llega a empezar: lo dice
            state["mode"] = "on"
            ransomware._stop.clear()
            with self.assertRaises(TypeError):
                w.run(None)
            self.assertEqual(state["mode"], "failed")

    def test_one_notice_it_cannot_read_does_not_end_the_watch_of_names(self):
        w, waits, r = mock.Mock(fd=os.pipe()[0]), [], [OSError(5, "x"), ValueError("y"), None, None]

        def handle(data):
            err = r.pop(0)
            if not r:
                cgnames._stop.set()
            if err:
                raise err
        w.handle.side_effect = handle
        stop = mock.Mock(is_set=lambda: not r, set=lambda: None, wait=waits.append)
        with mock.patch.object(cgnames, "_stop", stop), mock.patch.object(cgnames.os, "read", lambda fd, n: b"x"), \
                mock.patch.object(cgnames.select, "poll", mock.Mock(return_value=mock.Mock(poll=lambda ms: [1])), create=True), \
                mock.patch.dict(cgnames._state, thread=1), mock.patch.dict(vitals._silenced, {}, clear=True):
            cgnames._loop(w)
            self.assertEqual((r, waits, w.arm.call_count), ([], [cgnames.AGAIN_S] * 2, 2))            # y se mira otra vez lo que hay
            self.assertIsNone(cgnames._state["thread"])
            self.assertEqual(vitals.silenced_status()["where"]["cgnames._loop"]["n"], 2)               # el del sistema, también

    def test_a_capture_that_closed_itself_is_opened_again_now_and_then(self):
        started = []
        for mode, running, root, ago, want in (("degraded", False, "/", 61, ["/"]), ("degraded", False, "/", 5, []),
                                               ("degraded", True, "/", 61, []), ("full", False, "/", 61, []), ("unavailable", False, "/", 61, []),
                                               ("degraded", False, None, 61, [])):
            started.clear()
            with mock.patch.dict(execfanwatch._state, mode=mode, running=running), \
                    mock.patch.object(execfanwatch, "_last", [root, execfanwatch.time.monotonic() - ago]), \
                    mock.patch.object(execfanwatch, "start", started.append):
                execfanwatch.refresh()
            self.assertEqual(started, want, (mode, running, root, ago))


if __name__ == "__main__":
    unittest.main()
