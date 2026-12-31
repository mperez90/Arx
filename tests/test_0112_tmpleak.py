"""El temporal de la suite: lo que llega tarde (un hilo que sobrevive a su prueba, lo que el guardián guarda al salir)
no vuelve a crear el temporal de una prueba que ya lo borró.

La CI dejó «tmpkjesgfum» (3.10) y otra entrada en test-el (al2023). Rastreado con un gancho en la suite (Debian 13 y
macOS), quién escribe en el temporal de una prueba que no es la suya:
  · el escritor del gate (arx-gate-writer) esperaba hasta 60 s a despertar tras parar run_service y escribía
    gate_state.json en el directorio de estado de la prueba que corriera entonces: carrera con su rmtree (solo Linux;
    se arregla en gate.run_service, que lo despierta y lo espera; prueba en test_0112_gatefix);
  · las comprobaciones de doctor que una prueba retiene seguían, soltadas al acabar, en la prueba siguiente
    (test_doctor.DeadlineTests las espera);
  · y lo que llega tarde, cuando el temporal ya no está: `config.state_dir()` hacía mkdir(parents=True) y lo resucitaba
    entero. Así lo hace el guardado de lo observado al salir (guard → atexit → obstime.save_now) en cada proceso que
    corre el guardián sin restaurar el entorno (el de _statefile_audit, por ejemplo). Esto es lo que se prueba aquí."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

import _event_files  # noqa: E402
from arx import config  # noqa: E402


class _Env(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):
            if k in os.environ:
                self.addCleanup(os.environ.__setitem__, k, os.environ[k])
            else:
                self.addCleanup(os.environ.pop, k, None)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")


class ARemovedTreeStaysRemoved(_Env):
    def test_the_whole_tree_removed_is_not_created_again(self):
        self.assertTrue(config.state_dir().is_dir())
        self.assertTrue(config.config_dir().is_dir())
        shutil.rmtree(self.d)
        with self.assertRaises(FileNotFoundError):
            config.state_dir()
        with self.assertRaises(FileNotFoundError):
            config.config_dir()
        self.assertFalse(os.path.exists(self.d))

    def test_emptying_the_cache_does_not_bring_it_back(self):
        config.state_dir()
        shutil.rmtree(self.d)
        config._dirs.clear()
        with self.assertRaises(FileNotFoundError):
            config.state_dir()
        self.assertFalse(os.path.exists(self.d))

    def test_the_directory_alone_removed_is_made_again(self):
        """Lo de siempre: si se borra /var/lib/arx (y /var/lib sigue), Arx lo rehace y sigue."""
        first = config.state_dir()
        shutil.rmtree(first)
        self.assertEqual(config.state_dir(), first)
        self.assertTrue(first.is_dir())

    def test_a_new_place_is_still_made_with_its_parents(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "a", "b", "state")
        self.assertTrue(config.state_dir().is_dir())

    def test_what_is_saved_on_exit_after_the_tree_is_gone_leaves_nothing(self):
        from arx import obstime
        config.state_dir()
        obstime._cache.clear()
        shutil.rmtree(self.d)
        obstime.save_now()
        self.assertFalse(os.path.exists(self.d))

    def test_a_late_thread_does_not_create_it_again(self):
        config.state_dir()
        shutil.rmtree(self.d)
        errors = []

        def late():
            try:
                config.write_json(config.state_dir() / "x.json", {"a": 1}, soft=True)
            except OSError as e:
                errors.append(type(e).__name__)
        t = threading.Thread(target=late)
        t.start()
        t.join(10)
        self.assertEqual(errors, ["FileNotFoundError"])
        self.assertFalse(os.path.exists(self.d))


class TheGuardSavesOnExit(unittest.TestCase):
    def test_a_process_that_ran_the_guard_leaves_no_temporary_behind(self):
        """Como en el proceso de _statefile_audit: el guardián registra lo que guarda al salir, la prueba borra su
        temporal y no restaura el entorno; al salir, nada vuelve a aparecer."""
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        code = (
            "import atexit, os, shutil, sys, tempfile\n"
            "sys.path.insert(0, %r)\n"
            "from arx import obstime\n"
            "def quietly():\n"
            "    try:\n"
            "        obstime.save_now()\n"
            "    except Exception:\n"
            "        pass\n"
            "atexit.register(quietly)\n"
            "d = tempfile.mkdtemp()\n"
            "os.environ['ARX_STATE_DIR'] = os.path.join(d, 'state')\n"
            "obstime.now()\n"
            "shutil.rmtree(d)\n") % os.path.join(HERE, "..", "src")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "TMPDIR": base, "ARX_LANG": "es"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.listdir(base), [])


# ── revisión de tmpleak (T1-T4, P4): el escritor del gate y lo que falla sin sitio o sin directorio de estado ─────────
# Con dobles de todo lo del núcleo (ni fanotify, ni BPF, ni seccomp, ni un proceso): run_service corre en este proceso
# en cualquier plataforma. Los módulos que importa dentro, importados ya aquí: nada se importa con la plataforma fingida.
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import signal  # noqa: E402
import time  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts, totp  # noqa: E402
from arx.modules import (execwatch, fanfd, gate, guard, opwrites, provenance, ransomcanary,  # noqa: E402,F401
                         selfprofile, selfprotect, sensors, vitals)


class _Exit(BaseException):
    """os._exit, fingido: lo que haya escrito en ese instante es lo que queda (el proceso muere con sus hilos)."""

    def __init__(self, code, seen):
        super().__init__(code)
        self.code, self.seen = code, seen


def _serve(loop_once, *, release_hook=None, writes=None, status=None, mode=None, patches=(), after=None, warm=True):
    """gate.run_service con dobles. Devuelve {"err", "calls", "released", "back", "out"}: la excepción con la que
    salió (o None), lo que llamó, cuándo soltó los grupos y cuándo volvió (monotónico) y lo que dijo."""
    r = {"calls": [], "released": None, "err": None, "out": io.StringIO()}
    calls = r["calls"]

    class Keeper:
        def __init__(self, *a, **k):
            self.extra_fds = None

        def serve(self, *a, **k):
            return None

        start_follow = sync = close = loose = check_runs = serve

        def poll(self, *a, **k):
            return []

        def accept_ok(self):
            return False

        def guard_said(self):
            return {}

        def config_in_force(self, current):   # como el de verdad sin cuentas: lee la configuración (y puede fallar)
            return config.load_config() or current

    class Tracker:
        def __init__(self, *a, **k):
            pass

        def sync(self, *a, **k):
            return None

        lookup = due = sync

    def nothing(*a, **k):
        return 0

    def release(g):
        calls.append("release")
        if r["released"] is None:
            r["released"] = time.monotonic()
        g.release_begun.set()
        g.released.set()
        if release_hook:
            release_hook(g)

    def notify(m):
        calls.append(m)

    def warm_up(g):
        """La primera vuelta: hasta que el hilo de los repasos termina el primero (y el gate se da por listo)."""
        if warm and not getattr(g, "warm", False):
            g.warm = True
            if g.rounds.thread.is_alive():
                g.rounds.first.wait(5)
            return
        loop_once(g)

    ps = [mock.patch.object(gate, "_libc", lambda: None),
          mock.patch.object(gate, "_watch_stop", lambda g, exit_=None: True),   # el de verdad sale con os._exit
          # los hilos esenciales, solo los de este gate: uno ya acabado de otra prueba lo sacaba con os._exit (threads_vigil)
          mock.patch.dict(gate.turns._turns, {}, clear=True),
          mock.patch.object(gate, "_leave_if_final", lambda g: False),
          mock.patch.object(gate.Gate, "open", nothing),
          mock.patch.object(gate.Gate, "release", release),
          mock.patch.object(gate.Gate, "mark_files", nothing),
          mock.patch.object(gate.Gate, "mark_canaries", nothing),
          mock.patch.object(gate.Gate, "mark_zones", nothing),
          mock.patch.object(gate.Gate, "mark_data", nothing),
          mock.patch.object(gate.Gate, "bpf_sync", nothing),
          mock.patch.object(gate.Gate, "brake_sync", nothing),
          mock.patch.object(gate.Gate, "brake_poll", nothing),
          mock.patch.object(gate.Gate, "bpf_poll", nothing),
          mock.patch.object(gate.Gate, "loop_once", warm_up),
          mock.patch.object(selfprotect, "Keeper", Keeper),
          mock.patch.object(selfprotect, "start_unit_cache", nothing),
          mock.patch.object(selfprotect, "lock_memory", nothing),
          mock.patch.object(selfprotect, "prepare_gate", nothing),
          # la pista del apagado los llama al empezar run_service; aquí aún no existen (create)
          mock.patch.object(selfprotect, "gate_places", nothing, create=True),
          mock.patch.object(selfprotect, "wait_places", lambda: True, create=True),
          # un gate de verdad en esta máquina no cuenta: run_service esperaría en reposo a que se fuera
          mock.patch.object(selfprotect, "other_gate", lambda *x, **k: None),
          mock.patch.object(opwrites, "Tracker", Tracker),
          mock.patch.object(provenance, "system_root", lambda: ""),
          mock.patch.object(gate, "_sd_notify", notify),
          mock.patch.object(gate, "_stop_on_signals", nothing),
          mock.patch.object(gate, "_no_core_dumps", nothing),
          mock.patch.object(gate, "_forbid_processes", nothing),
          mock.patch.object(gate, "_seccomp_no_processes", lambda netlink=None: True),
          mock.patch.object(gate, "effective_mode", mode or (lambda *a: "observe")),
          mock.patch.object(gate.sys, "setswitchinterval", nothing),
          mock.patch.object(gate.sys, "platform", "linux"),   # run_service se niega fuera de Linux; con dobles, igual
          *patches]
    if status is not None:
        ps.append(mock.patch.object(gate, "_save_status", status))
    if writes is not None:
        ps.append(mock.patch.object(gate, "_append_events", writes))
    old_io = signal.getsignal(signal.SIGIO) if hasattr(signal, "SIGIO") else None
    for p in ps:
        p.start()
    try:
        with contextlib.redirect_stdout(r["out"]):
            try:
                gate.run_service({"gate": {"mode": "observe"}})
            except KeyboardInterrupt:   # quien pasa las pruebas las corta
                raise
            except BaseException as e:   # noqa: BLE001
                r["err"] = e
            r["back"] = time.monotonic()
            if after:
                after()
            for t in threading.enumerate():   # ningún escritor sigue cuando se quitan los dobles
                if t.name == "arx-gate-writer":
                    t.join(10)
    finally:
        for p in reversed(ps):
            p.stop()
        if old_io is not None:
            signal.signal(signal.SIGIO, old_io)
        _event_files.close()
    r["out"] = r["out"].getvalue()
    return r


def _recorder():
    """Un _append_events que apunta (id, 'files'|'events') de lo que escribe, en orden."""
    got = []

    def writes(items, path=None):
        for e in items or []:
            got.append((e.get("id"), "files" if path is not None else "events"))
    return got, writes


def _died():
    """Los hilos que mueren por excepción mientras dura la prueba (threading.excepthook)."""
    died = []
    old = threading.excepthook
    threading.excepthook = lambda a: died.append((a.thread.name, type(a.exc_value).__name__))
    return died, lambda: setattr(threading, "excepthook", old)


class TheWriterStopsInTime(_Env):
    """T1: WRITER_STOP_S era 5 s, todo el TimeoutStopSec=5s de la unidad: un escritor ocupado acababa en SIGKILL."""

    def test_with_the_writer_stuck_the_groups_go_first(self):
        """La espera va después de soltar los grupos: con el escritor bloqueado hasta que se sueltan, soltarlos no
        espera a nadie y run_service vuelve al momento."""
        in_write, let_go, marks = threading.Event(), threading.Event(), {}
        got, rec = _recorder()

        def writes(items, path=None):
            if items and threading.current_thread().name == "arx-gate-writer" and not let_go.is_set():
                in_write.set()
                let_go.wait(5)
            rec(items, path)

        def loop_once(g):
            g.queue.append({"id": "e1"})
            g.written.set()
            in_write.wait(5)
            marks["stop"] = time.monotonic()
            g.stop.set()

        waits = []
        real_budget = gate._Writer.stop_budget

        def budget(w):
            waits.append(time.monotonic())
            return real_budget(w)
        r = _serve(loop_once, writes=writes, status=lambda g: None, release_hook=lambda g: let_go.set(),
                   patches=[mock.patch.object(gate._Writer, "stop_budget", budget)], after=let_go.set)
        self.assertIsNone(r["err"])
        self.assertTrue(waits)
        self.assertLess(r["released"], waits[0])                 # soltar, y después esperar
        self.assertLess(r["released"] - marks["stop"], 0.5)      # soltar no esperó al escritor
        self.assertLess(r["back"] - marks["stop"], 0.9)          # ni volver: el escritor acabó al soltarse
        self.assertEqual(got, [("e1", "events")])

    def test_a_stuck_writer_costs_at_most_the_cap(self):
        """Una escritura que no vuelve (un fsync colgado): run_service vuelve dentro del tope y lo de la cola que no
        tenía el escritor lo escribe igual el hilo principal."""
        in_write, let_go = threading.Event(), threading.Event()
        got, rec = _recorder()

        def writes(items, path=None):
            if items and threading.current_thread().name == "arx-gate-writer":
                in_write.set()
                let_go.wait(5)
                return
            rec(items, path)

        def loop_once(g):
            g.queue.append({"id": "e1"})
            g.written.set()
            in_write.wait(5)
            g.queue.append({"id": "e2"})
            g.stop.set()
        r = _serve(loop_once, writes=writes, status=lambda g: None, after=let_go.set)
        self.assertIsNone(r["err"])
        took = r["back"] - r["released"]
        self.assertGreater(took, gate.WRITER_STOP_S - 0.2)       # sí lo espera…
        self.assertLess(took, gate.WRITER_STOP_S + 0.6)          # …y no más que el tope
        self.assertEqual(got, [("e2", "events")])

    def test_the_wait_never_exceeds_the_cap(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="observe")
        w = gate._Writer(g)
        g.stop.set()
        self.assertAlmostEqual(w.stop_budget(), gate.WRITER_STOP_S, places=2)
        for ago in (0.0, 0.5, 2.4, 2.5, 3.0, 3.4, 3.5, 3.9, 4.0, 30.0):
            g.stop.at = time.monotonic() - ago
            b = w.stop_budget()
            self.assertGreaterEqual(b, 0.0, ago)
            self.assertLessEqual(b, gate.WRITER_STOP_S, ago)
            self.assertLessEqual(b, max(0.0, gate.STOP_TOTAL_S - gate.FINAL_WRITES_S - ago) + 0.01, ago)

    def test_the_whole_stop_fits_in_what_the_unit_promises(self):
        import re
        unit = gate.unit_text("/usr/bin/arx")
        timeout = float(re.search(r"^TimeoutStopSec=(\d+)s$", unit, re.M).group(1))
        promised = float(re.search(r"gone within (\d+) s", unit).group(1))
        self.assertEqual(gate.STOP_TOTAL_S, promised)
        self.assertLess(gate.STOP_TOTAL_S, timeout)
        self.assertLessEqual(gate.STOP_BUDGET_S + gate.RELEASE_BUDGET_S, gate.STOP_TOTAL_S)
        self.assertLessEqual(gate.WRITER_STOP_S, 1.0)
        self.assertLessEqual(gate.WRITER_STOP_S + gate.FINAL_WRITES_S, gate.STOP_TOTAL_S)


class TheWriterSurvivesTheDisk(_Env):
    """P4 y T2: el escritor moría con el primer fallo al guardar el estado (sin sitio, o sin directorio de estado) y
    nadie volvía a anotar nada; con el árbol quitado, el gate entero salía con error."""

    def test_no_room_for_a_moment(self):
        full = {"on": False}
        real_fsync, seen = os.fsync, {}

        def fsync(fd):
            if full["on"]:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            return real_fsync(fd)

        def lines():
            try:
                with open(gate.events_path(), encoding="utf-8") as f:
                    return [json.loads(x).get("id") for x in f]
            except OSError:
                return []

        def state():
            return config.read_json(gate._state_path(), {}) or {}

        def until(cond, limit=5.0):
            end = time.monotonic() + limit
            while not cond() and time.monotonic() < end:
                time.sleep(0.02)
            return cond()

        def loop_once(g):
            full["on"] = True                                   # sin sitio, un momento
            g.counts["allowed"] += 1                            # el estado cambió: hay que guardarlo
            g.queue.append({"id": "e1"})
            g.written.set()
            until(lambda: "no pudo escribir lo que ve" in sys.stdout.getvalue())
            seen["alive"] = any(t.name == "arx-gate-writer" and t.is_alive() for t in threading.enumerate())
            full["on"] = False                                  # vuelve a haber sitio
            g.queue.append({"id": "e2"})
            g.written.set()
            seen["e2"] = until(lambda: "e2" in lines())

            def saved():
                g.written.set()                                 # una vuelta más (el reintento, tras WRITER_RETRY_S)
                return state().get("counts", {}).get("allowed") == 1
            seen["state"] = until(saved)
            g.stop.set()
        died, restore = _died()
        try:
            r = _serve(loop_once, patches=[mock.patch.object(gate.os, "fsync", fsync),
                                           mock.patch.object(gate, "WRITER_RETRY_S", 0.05)])
        finally:
            restore()
        self.assertIsNone(r["err"])
        self.assertEqual(died, [])
        self.assertTrue(seen["alive"])
        self.assertTrue(seen["e2"], lines())                    # con el gate en marcha, no al parar
        self.assertTrue(seen["state"], state())                 # el estado que no cupo, reintentado
        self.assertEqual(r["out"].count("no pudo escribir lo que ve"), 1)
        self.assertIn("lo que ve vuelve a escribirse", r["out"])

    def test_the_state_tree_removed_while_running(self):
        """ARX_STATE_DIR y ARX_CONFIG_DIR quitados con su carpeta de encima, con el gate en marcha: sigue, lo dice, y
        sale sin error y sin volver a crear el árbol."""
        n = itertools.count()

        def loop_once(g):
            i = next(n)
            if i == 0:
                shutil.rmtree(self.d)
                g.queue.append({"id": "e1", "action": "denied"})
                g.files.append({"id": "f1"})
                g.written.set()
            time.sleep(0.2)
            if i >= 3:
                g.stop.set()
        died, restore = _died()
        try:
            r = _serve(loop_once, patches=[mock.patch.object(gate, "REMARK_EVERY_S", 0)])
        finally:
            restore()
        self.assertIsNone(r["err"])
        self.assertEqual(died, [])
        self.assertFalse(os.path.exists(self.d))
        self.assertIn("no pudo escribir lo que ve (", r["out"])
        self.assertIn("no pudo volver a leer su configuración", r["out"])

    def test_no_room_at_start(self):
        """P4a: sin sitio antes de READY el gate arranca igual, lo dice, y el escritor guarda el estado cuando cabe."""
        full, saved = {"on": True}, []

        def status(g):
            if full["on"]:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            saved.append(threading.current_thread().name)

        def loop_once(g):
            self.assertIn("READY=1", r_calls)
            full["on"] = False
            g.written.set()
            end = time.monotonic() + 5
            while not saved and time.monotonic() < end:
                time.sleep(0.02)
            g.stop.set()
        r_calls = []
        r = _serve(loop_once, status=status, writes=lambda *a, **k: None,
                   patches=[mock.patch.object(gate, "_sd_notify", r_calls.append)])
        self.assertIsNone(r["err"])
        self.assertIn("READY=1", r_calls)
        self.assertEqual(saved[:1], ["arx-gate-writer"])
        self.assertIn("no pudo escribir lo que ve", r["out"])

    def test_the_state_is_taken_as_saved_only_once_written(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="observe")
        with mock.patch.object(config, "write_json", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(OSError):
                gate._save_status(g)
        self.assertIsNone(getattr(g, "_saved_sig", None))
        gate._save_status(g)
        self.assertIsNotNone(g._saved_sig)
        self.assertTrue(os.path.exists(gate._state_path()))

    def test_writing_events_without_the_tree_raises_nothing(self):
        config.state_dir()
        config.config_dir()
        shutil.rmtree(self.d)
        gate._write_events([{"id": "x"}])
        gate._write_events([{"id": "y"}], None)
        self.assertEqual(gate._cfg_sig(), (None, None, None, None))
        self.assertFalse(os.path.exists(self.d))

    def test_the_run_dir_without_the_tree_is_none(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        os.environ.pop("ARX_RUN_DIR", None)
        config.state_dir()
        shutil.rmtree(self.d)
        self.assertIsNone(config.run_dir())
        self.assertFalse(os.path.exists(self.d))


class TheWriterIsWatched(_Env):
    def test_a_writer_that_dies_is_started_again_and_said(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="observe")
        w = gate._Writer(g)
        boom = {"n": 1}
        got, rec = _recorder()
        real = gate._kernel_paths

        def kernel_paths(items):
            if boom["n"]:
                boom["n"] -= 1
                raise ValueError("boom")
            return real(items)

        def until(cond):
            end = time.monotonic() + 5
            while not cond() and time.monotonic() < end:
                time.sleep(0.02)
            return cond()
        out = io.StringIO()
        with mock.patch.object(gate, "_kernel_paths", kernel_paths), mock.patch.object(gate, "_append_events", rec), \
                mock.patch.object(gate, "_save_status", lambda g: None), contextlib.redirect_stdout(out):
            try:
                self.assertTrue(w.start())
                g.written.set()
                w.thread.join(5)
                self.assertFalse(w.thread.is_alive())
                self.assertTrue(w.check())                    # la primera vez, ya
                self.assertTrue(w.thread.is_alive())
                g.queue.append({"id": "x"})
                g.written.set()
                self.assertTrue(until(lambda: ("x", "events") in got))
                boom["n"] = 1                                 # y otra vez: ahora con espera
                g.written.set()
                w.thread.join(5)
                self.assertFalse(w.check())
                self.assertIsNone(w.thread)
                self.assertFalse(w.check())
                self.assertTrue(w.check(now=time.monotonic() + gate.WRITER_RESTART_S[1] + 1))
            finally:
                g.stop.set()
                g.written.set()
                if w.thread is not None:
                    w.thread.join(5)
        self.assertEqual(out.getvalue().count("el hilo que escribe lo que ve murió (ValueError: boom)"), 2)

    def test_the_watchdog_starts_it_again_while_the_gate_runs(self):
        boom, died, seen = {"n": 1}, threading.Event(), {}
        got, rec = _recorder()
        real = gate._kernel_paths

        def kernel_paths(items):
            if boom["n"] and items:
                boom["n"] -= 1
                died.set()
                raise ValueError("boom")
            return real(items)

        def loop_once(g):
            g.queue.append({"id": "e1"})
            g.written.set()
            died.wait(5)
            time.sleep(0.05)
            g.queue.append({"id": "e2"})
            g.written.set()
            end = time.monotonic() + 5
            while ("e2", "events") not in got and time.monotonic() < end:
                time.sleep(0.02)
            seen["e2"] = ("e2", "events") in got
            g.stop.set()
        r = _serve(loop_once, writes=rec, status=lambda g: None,
                   patches=[mock.patch.object(gate, "_kernel_paths", kernel_paths)])
        self.assertIsNone(r["err"])
        self.assertTrue(seen["e2"])                           # con el gate en marcha: lo arrancó el vigía
        self.assertIn("el hilo que escribe lo que ve murió (ValueError: boom)", r["out"])

    def test_a_writer_that_cannot_start_hides_nothing(self):
        """T4: el hilo se guardaba antes de start(); si no arrancaba (TasksMax), el join del final tapaba el error. Ahora
        se dice, el gate sigue y lo de la cola lo escribe igual al salir."""
        got, rec = _recorder()
        real_start = threading.Thread.start

        def start(t):
            if t.name == "arx-gate-writer":
                raise RuntimeError("can't start new thread")
            return real_start(t)

        def loop_once(g):
            g.queue.append({"id": "e1"})
            g.stop.set()
        r = _serve(loop_once, writes=rec, status=lambda g: None,
                   patches=[mock.patch.object(threading.Thread, "start", start)])
        self.assertIsNone(r["err"])
        self.assertIn("READY=1", r["calls"])
        self.assertIn("el hilo que escribe lo que ve no pudo arrancar (RuntimeError: can't start new thread)",
                      r["out"])
        self.assertEqual(got, [("e1", "events")])


class NothingIsLostOnTheWayOut(_Env):
    """T3: lo que entraba en g.files mientras el escritor terminaba su vuelta no lo escribía nadie; la salida por
    RESTART_EXIT ni esperaba al escritor (lo que tenía en mano, perdido) ni sacaba nada de las colas."""

    def test_a_stop_during_the_last_round(self):
        in_status, go = threading.Event(), threading.Event()
        got, rec = _recorder()

        def status(g):
            if threading.current_thread().name == "arx-gate-writer":
                in_status.set()              # ya pasado su vaciado de g.files, guardando el estado
                go.wait(5)

        def loop_once(g):
            g.queue.append({"id": "e1"})
            g.written.set()
            in_status.wait(5)
            g.files.append({"id": "f1"})     # una apertura sensible, anotada ahora
            g.queue.append({"id": "e2"})
            g.written.set()
            g.stop.set()
        r = _serve(loop_once, writes=rec, status=status, release_hook=lambda g: go.set(), after=go.set)
        self.assertIsNone(r["err"])
        self.assertEqual(sorted(got), [("e1", "events"), ("e2", "events"), ("f1", "files")])

    def test_the_restart_exit_waits_for_the_writer(self):
        in_write, let_go, mode = threading.Event(), threading.Event(), {"v": "observe"}
        got, rec = _recorder()

        def writes(items, path=None):
            if items and threading.current_thread().name == "arx-gate-writer" and not let_go.is_set():
                in_write.set()
                let_go.wait(5)               # el escritor, con e1 en mano
            rec(items, path)

        def exit_(code):
            raise _Exit(code, sorted(got))

        n = itertools.count()

        def loop_once(g):
            if next(n):
                return
            g.queue.append({"id": "e1"})
            g.written.set()
            in_write.wait(5)
            g.files.append({"id": "f1"})
            g.queue.append({"id": "e2"})
            mode["v"] = "off"                # apagado el bloqueo previo: salir para volver a empezar
        sig = itertools.count()
        r = _serve(loop_once, writes=writes, status=lambda g: None, release_hook=lambda g: let_go.set(),
                   mode=lambda *a: mode["v"], after=let_go.set,
                   patches=[mock.patch.object(gate, "REMARK_EVERY_S", 0),
                            mock.patch.object(gate, "_cfg_sig", lambda: next(sig)),
                            mock.patch.object(gate.os, "_exit", exit_)])
        self.assertIsInstance(r["err"], _Exit)
        self.assertEqual(r["err"].code, gate.RESTART_EXIT)
        self.assertEqual(r["err"].seen, [("e1", "events"), ("e2", "events"), ("f1", "files")])


class TheGuardWaitsWithoutItsState(_Env):
    def test_the_wait_between_sweeps_raises_nothing(self):
        """T2: _wait va fuera del try del barrido y llegaba a state_dir(): sin el árbol, el guardián caía. Ahora el
        fallo cuenta como el de un detector y se espera igual."""
        config.state_dir()
        shutil.rmtree(self.d)
        guard._woken.clear()
        guard._deferred.clear()
        seen = []
        with mock.patch.object(vitals, "detector_result", lambda label, name, e: seen.append(type(e).__name__)), \
                contextlib.redirect_stdout(io.StringIO()):
            t0 = time.monotonic()
            got = guard._wait(0.2, time.monotonic() - 60)
        self.assertEqual(got, [])
        self.assertGreater(time.monotonic() - t0, 0.15)
        self.assertIn("FileNotFoundError", seen)
        self.assertFalse(os.path.exists(self.d))


# ── segunda revisión de tmpleak (Q2, Q3, R1, P5) ──────────────────────────────────────────────────────────────────
def _gate_only():
    with mock.patch.object(gate, "_libc", lambda: None):
        return gate.Gate({}, mode="observe")


def _until(cond, limit=5.0):
    end = time.monotonic() + limit
    while not cond() and time.monotonic() < end:
        time.sleep(0.02)
    return cond()


class NeverTwoWriters(_Env):
    """Q3: el vigía arrancaba un escritor si llegaba antes que run_service a start(): podía haber dos a la vez."""

    def test_the_watchdog_starts_nothing_before_run_service_does(self):
        g = _gate_only()
        w = gate._Writer(g)
        before = set(threading.enumerate())
        with mock.patch.object(gate, "_save_status", lambda g: None), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.assertFalse(w.check())
                self.assertIsNone(w.thread)
                self.assertTrue(w.start())
                self.assertFalse(w.start())                   # ya hay uno vivo: no arranca otro
                self.assertFalse(w.check())
                alive = [t for t in threading.enumerate()
                         if t.name == "arx-gate-writer" and t.is_alive() and t not in before]
                self.assertEqual(alive, [w.thread])
            finally:
                g.stop.set()
                g.written.set()
                if w.thread is not None:
                    w.thread.join(5)

    def test_run_service_starts_the_writer_before_the_watchdog(self):
        order, real_start = [], threading.Thread.start

        def start(t):
            if t.name in ("arx-gate-writer", "arx-gate-watchdog"):
                order.append(t.name)
            return real_start(t)
        r = _serve(lambda g: g.stop.set(), writes=lambda *a, **k: None, status=lambda g: None,
                   patches=[mock.patch.object(threading.Thread, "start", start)])
        self.assertIsNone(r["err"])
        self.assertEqual(order[:2], ["arx-gate-writer", "arx-gate-watchdog"])


class AStuckWriterIsSaid(_Env):
    """Q2: el vigía solo veía un escritor muerto; uno colgado (un fsync que no vuelve) callaba para siempre, y la cola
    descartaba lo más viejo sin contarlo."""

    def test_a_writer_with_work_and_no_round_done_is_stuck(self):
        g = _gate_only()
        w = gate._Writer(g)
        stuck, let_go = threading.Event(), threading.Event()

        def hang(items, path=None):
            if items:
                stuck.set()
                let_go.wait(10)
        out = io.StringIO()
        with mock.patch.object(gate, "_append_events", hang), mock.patch.object(gate, "_save_status", lambda g: None), \
                contextlib.redirect_stdout(out):
            try:
                self.assertTrue(w.start())
                g.queue.append({"id": "e1"})
                g.written.set()
                self.assertTrue(stuck.wait(5))
                g.queue.append({"id": "e2"})
                now = time.monotonic()
                w.check(now=now + 1)
                self.assertNotIn("stuck_since", w.health())  # aún no: una vuelta puede tardar
                w.check(now=now + gate.WRITER_STUCK_S + 1)
                w.check(now=now + gate.WRITER_STUCK_S + 60)
                h = w.health()
                self.assertIsNotNone(h.get("stuck_since"))
                self.assertEqual(h.get("queued"), 1)
                self.assertEqual(out.getvalue().count("lleva 120 s sin terminar una vuelta con 1 en espera"), 1)
                let_go.set()
                self.assertTrue(_until(lambda: w.done_at != w.stuck["done"]))
                w.check()
                self.assertNotIn("stuck_since", w.health())
                self.assertIn("vuelve a avanzar", out.getvalue())
            finally:
                let_go.set()
                g.stop.set()
                g.written.set()
                if w.thread is not None:
                    w.thread.join(5)

    def test_an_idle_writer_with_nothing_queued_is_not_stuck(self):
        g = _gate_only()
        w = gate._Writer(g)
        with mock.patch.object(gate, "_save_status", lambda g: None), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.assertTrue(w.start())
                w.check(now=time.monotonic() + 10 * gate.WRITER_STUCK_S)
                self.assertEqual(w.health(), {})
            finally:
                g.stop.set()
                g.written.set()
                w.thread.join(5)

    def test_what_a_full_queue_drops_is_counted_and_said(self):
        q = gate._Queue(maxlen=3)
        for i in range(5):
            q.append(i)
        q.extend([5, 6])
        self.assertEqual((list(q), q.dropped), ([4, 5, 6], 4))
        g = _gate_only()
        self.assertIsInstance(g.queue, gate._Queue)
        self.assertIsInstance(g.files, gate._Queue)
        self.assertEqual(g.queue.maxlen, gate.QUEUE_MAX)
        g.queue, g.files = gate._Queue(maxlen=2), gate._Queue(maxlen=2)
        w = gate._Writer(g)                              # sin hilo: solo la cuenta (check la hace igual)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for i in range(5):
                g.queue.append({"id": i})
            g.files.extend([{"id": "f1"}, {"id": "f2"}, {"id": "f3"}])
            w._count_drops()
            g.queue.append({"id": 9})
            w._count_drops()
        self.assertEqual(w.health()["dropped"]["n"], 5)
        self.assertEqual(out.getvalue().count("su cola estaba llena"), 1)   # una vez por episodio

    def test_the_guard_hears_it_through_the_socket(self):
        f = selfprotect.gate_health_findings({"writer": {"stuck_since": 1_800_000_000.0, "queued": 7,
                                                         "dropped": {"n": 12, "since": 1_800_000_100.0}}})
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("gate_writer_stuck", "high"),
                                                               ("gate_events_dropped", "med")])
        self.assertEqual(f[0]["fp_key"], selfprotect.gate_health_findings(
            {"writer": {"stuck_since": 1_800_000_000.0, "queued": 99}})[0]["fp_key"])   # una vez por episodio
        for junk in (None, {}, {"writer": "x"}, {"writer": {"dropped": {"n": 0}}}):
            self.assertEqual(selfprotect.gate_health_findings(junk), [])
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"writer": {"stuck_since": 1.0, "queued": 1}}), \
                mock.patch.object(selfprotect, "gate_restart_findings", lambda st: []), \
                mock.patch.object(selfprotect, "self_identity_findings", lambda: []), \
                mock.patch.object(selfprotect, "_keep_dropin", lambda cfg, *a, **k: []):
            self.assertEqual([x["kind"] for x in selfprotect.keep_dropin(None)], ["gate_writer_stuck"])

    def test_the_gate_hands_its_writer_to_the_keeper(self):
        seen = {}

        def loop_once(g):
            seen["health"] = getattr(keepers[0], "writer_health", None)
            g.stop.set()
        keepers = []

        class K:
            def __init__(self, *a, **k):
                self.extra_fds = None
                keepers.append(self)

            def serve(self, *a, **k):
                return None

            start_follow = sync = close = loose = check_runs = serve

            def poll(self, *a, **k):
                return []

            def accept_ok(self):
                return False
        r = _serve(loop_once, writes=lambda *a, **k: None, status=lambda g: None,
                   patches=[mock.patch.object(selfprotect, "Keeper", K)])
        self.assertIsNone(r["err"])
        self.assertIsInstance(getattr(seen["health"], "__self__", None), gate._Writer)


class TheReloadSaysWhatFailed(_Env):
    """R1: la recarga iba entera bajo el try; un error de un repaso se decía como «no se pudo releer la configuración»."""

    def _run(self, patches):
        n = itertools.count()

        def loop_once(g):
            if next(n) >= 2:
                g.stop.set()
        sig = itertools.count()
        return _serve(loop_once, writes=lambda *a, **k: None, status=lambda g: None,
                      patches=[mock.patch.object(gate, "REMARK_EVERY_S", 0),
                               mock.patch.object(gate, "_cfg_sig", lambda: next(sig)), *patches])

    def test_a_config_that_cannot_be_read_is_said_as_such(self):
        r = self._run([mock.patch.object(config, "load_config", side_effect=OSError(errno.EIO, "io"))])
        self.assertIsNone(r["err"])
        self.assertEqual(r["out"].count("no pudo volver a leer su configuración"), 1)

    def test_a_failing_pass_is_not_said_as_the_config(self):
        r = self._run([mock.patch.object(gate.Gate, "mark_zones", side_effect=OSError(errno.EIO, "zones"))])
        self.assertNotIn("no pudo volver a leer su configuración", r["out"])
        self.assertIsNone(r["err"])                     # y no para al gate: se cuenta, y se intenta en el siguiente
        self.assertIn("gaterounds.Rounds._do", json.dumps(vitals.silenced_status(50)))


sys.path.insert(0, HERE)
from _cuentas_fake import KEY as _KEY, TestKey as TestKeyHw, _Gate as _AccountsGate, code_at as _code_at  # noqa: E402,E501


class CountersThatCannotBeSaved(_AccountsGate):
    """P5: _persist_auth que no podía guardar los contadores de códigos usados y los fallos no lo decía a nadie; un
    reinicio del gate antes de guardarlos dejaba reutilizar un código ya gastado dentro de su ventana."""

    def setUp(self):
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):   # _Gate las cambia: se devuelven como estaban
            self.addCleanup(lambda k=k, v=os.environ.get(k): os.environ.pop(k, None) if v is None
                            else os.environ.__setitem__(k, v))
        super().setUp()

    def full(self):
        real = config.write_json

        def write(path, data, *a, **k):
            if os.path.basename(str(path)) == accounts.GATE_STATE:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            return real(path, data, *a, **k)
        return mock.patch.object(config, "write_json", write)

    def marks(self):
        return [p for p in selfprotect._unsaved_paths() if p is not None and os.path.exists(p)]

    def test_it_is_said_once_marked_and_cleared_when_saved(self):
        self.start()
        out = io.StringIO()
        with self.full(), contextlib.redirect_stdout(out):
            self.assertFalse(self.k._persist_auth())
            self.assertFalse(self.k._persist_auth())
        self.assertEqual(out.getvalue().count("no pudo guardar los contadores de códigos usados"), 1)
        self.assertEqual(self.k.auth_unsaved["why"], "ENOSPC")
        self.assertEqual(len(self.marks()), 2)                 # en /run (aquí, bajo el estado) y junto al estado
        st = self.ask({"op": "status"})
        f = selfprotect.gate_health_findings(st)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("self_state_unsaved", "high")])
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.k._persist_auth())
        self.assertIsNone(self.k.auth_unsaved)
        self.assertEqual(self.marks(), [])
        self.assertIn("vuelven a guardarse", out.getvalue())
        self.assertEqual(selfprotect.gate_health_findings(self.ask({"op": "status"})), [])

    def test_what_only_waits_for_the_tpm_is_said_after_a_while(self):
        from arx import tpmseal
        self.start()
        with contextlib.redirect_stdout(io.StringIO()):
            self.k._auth_unsaved(tpmseal.SealUnavailable("the TPM is not answering now"))
        self.assertEqual(selfprotect.gate_health_findings(self.ask({"op": "status"})), [])
        self.assertEqual(len(self.marks()), 2)                 # la marca, desde el primer momento
        self.k._unsaved_mono -= selfprotect.TPM_START_S
        f = selfprotect.gate_health_findings(self.ask({"op": "status"}))
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("self_state_unsaved", "high")])
        self.assertIn("arx doctor", f[0]["why"])
        # un gate que no dice cuánto lleva, y otra causa: como siempre
        u = {"since": 1.0, "why": "SealUnavailable"}
        self.assertEqual(len(selfprotect.gate_health_findings({"auth_unsaved": u})), 1)
        self.assertEqual(len(selfprotect.gate_health_findings({"auth_unsaved": {**u, "why": "EPERM", "held": 1}})), 1)

    def test_in_the_rest_of_a_shutdown_it_is_not_an_episode(self):
        self.start()
        with mock.patch.object(config, "disk_resting", lambda: True), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        self.assertIsNone(getattr(self.k, "auth_unsaved", None))
        self.assertEqual(self.marks(), [])

    def run_mark(self):
        return selfprotect._unsaved_paths()[0]

    def unsaved_restart(self, keep_run=True):
        """Un código gastado (y lo que haya en memoria) sin poder guardarse; después, systemctl restart arx-gate: con la
        marca de /run (el mismo arranque del sistema) o sin ella (un reinicio del sistema)."""
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        if not keep_run:
            os.unlink(self.run_mark())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.start()
        return out.getvalue()

    def test_a_gate_restarted_in_the_same_boot_recovers_everything_from_run(self):
        """tmpleak4 (a): la marca de /run lleva lo que no cupo, sellado; de cada contador se toma el mayor."""
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        today = self.day()
        disk = self.k.auth["counters"]["mperez"]
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.login("mperez", _KEY), "mperez")     # gastado con el disco lleno: solo en memoria
        used = self.k.auth["counters"]["mperez"]
        self.assertGreater(used, disk)
        self.k.auth.setdefault("sk_counters", {})[kid] = 10
        self.k.auth.setdefault("fails", {}).setdefault("mperez", {})["telegram"] = {
            "e": self.k._seen_now()[0], "streak": 7, "until": 0, "days": {today: 7}}
        out = self.unsaved_restart()
        self.assertEqual(self.k.auth["counters"]["mperez"], used)          # exacto: el que se gastó
        self.assertEqual(self.k.auth["sk_counters"][kid], 10)              # el del disco se quedó atrás
        self.assertEqual(self.k.auth["fails"]["mperez"]["telegram"]["streak"], 7)
        self.assertEqual(self.k.auth["fails"]["mperez"]["telegram"]["days"], {today: 7})
        self.assertIsNone(self.k.auth.get("prudent"))                      # nada que el respaldo tenga que cubrir
        self.assertFalse(self.k.auth.get("sk_relearn"))
        self.assertIsNone(getattr(self.k, "auth_closed", None))
        self.assertIn("los tomó de donde los dejó en /run", out)
        self.assertEqual(self.marks(), [])
        secret = self.secrets["mperez"]
        self.assertNotEqual(self.login("mperez", _KEY, code=_code_at(secret, self.now)), "mperez")   # gastado
        self.now += totp.STEP_S
        self.assertEqual(self.login("mperez", _KEY, code=_code_at(secret, self.now)), "mperez")

    def test_its_clock_goes_on_from_the_mark(self):
        """Lo que contó de más que el estado del disco (el que dejó el arranque anterior) tampoco se pierde."""
        self.start()
        self.k._own.base += 5000
        epoch, seen = self.k._seen_now()
        self.unsaved_restart()
        self.assertEqual(self.k._seen_now()[0], epoch)
        self.assertGreaterEqual(self.k._seen_now()[1], seen)

    def rewrite_mark(self, change):
        import json as _json
        with open(self.run_mark(), encoding="utf-8") as f:
            info = _json.load(f)
        change(info)
        with open(self.run_mark(), "w", encoding="utf-8") as f:
            _json.dump(info, f)

    def restart_with_mark(self, change):
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        self.k.auth.setdefault("sk_counters", {})[kid] = 3
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        self.rewrite_mark(change)
        with contextlib.redirect_stdout(io.StringIO()):
            self.start()
        return kid

    def test_a_forged_mark_is_not_mixed_and_the_backup_goes(self):
        """R2/R3 de rev-tmpleak4: el sello no casa: no se toma nada de ella, y el respaldo."""
        kid = self.restart_with_mark(lambda i: i["state"]["sk_counters"].update({"x": 1}))
        self.assertNotIn(kid, self.k.auth.get("sk_counters") or {})          # lo de la marca no se mezcla
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")
        self.assertIn(kid, self.k.auth["sk_relearn"])
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))

    def test_an_unsealed_mark_is_not_believed(self):
        """R2 de rev-tmpleak4: root la cambiaba por una sin sello con los valores del disco y el gate se saltaba el
        respaldo."""
        kid = self.restart_with_mark(lambda i: i["state"].pop("tpm"))
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")
        self.assertIn(kid, self.k.auth["sk_relearn"])

    def test_a_mark_with_nothing_to_check_its_seal_is_not_believed(self):
        """R2 de rev-tmpleak4: sin la llave del estado, state_open da «plain» sin haber comprobado nada."""
        from arx import tpmseal
        tpmseal._keys.pop(selfprotect.GATE_SEAL, None)     # la caché del módulo: la llave, la de esta prueba
        self.addCleanup(tpmseal._keys.pop, selfprotect.GATE_SEAL, None)
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        os.unlink(tpmseal._key_path(selfprotect.GATE_SEAL))
        tpmseal._keys.pop(selfprotect.GATE_SEAL, None)
        with contextlib.redirect_stdout(io.StringIO()):
            self.start()
        self.assertIn(kid, self.k.auth["sk_relearn"])
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")

    def test_a_mark_that_could_not_be_sealed_says_so_and_is_not_believed(self):
        from arx import tpmseal
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        with self.full(), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(tpmseal, "state_seal", side_effect=tpmseal.SealUnavailable("busy")):
            self.assertFalse(self.k._persist_auth())
        import json as _json
        with open(self.run_mark(), encoding="utf-8") as f:
            self.assertIs(_json.load(f)["state"]["sealed"], False)
        with contextlib.redirect_stdout(io.StringIO()):
            self.start()
        self.assertIn(kid, self.k.auth["sk_relearn"])

    def test_what_is_mixed_has_a_ceiling(self):
        """R3 de rev-tmpleak4: «solo sube» no puede dejar fuera al titular."""
        from arx import throttle
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        today, (epoch, seen) = self.day(), self.k._seen_now()
        self.k.auth["counters"]["mperez"] = 10 ** 12
        self.k.auth.setdefault("sk_counters", {})[kid] = 2 ** 62
        self.k.auth.setdefault("fails", {}).setdefault("mperez", {})["telegram"] = {
            "e": epoch, "streak": 10 ** 6, "until": seen + 10 ** 9, "days": {str(int(today) + 9999): 500, today: 500}}
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        self.k.auth["counters"]["mperez"] = 0                               # que no se cuele lo de esta memoria
        with contextlib.redirect_stdout(io.StringIO()):
            self.start()
        self.assertLessEqual(self.k.auth["counters"]["mperez"], int(self.now // totp.STEP_S) + 1)
        self.assertLessEqual(self.k.auth["sk_counters"][kid], selfprotect.SK_MARGIN)
        e = self.k.auth["fails"]["mperez"]["telegram"]
        self.assertLessEqual(e["until"], self.k._seen_now()[1] + throttle.CAP_S)   # el tiempo que ve el gate
        self.assertLessEqual(e["streak"], selfprotect.STREAK_MAX)
        self.assertEqual(e["days"], {today: throttle.WINDOW_MAX})

    def test_the_gate_keeps_its_mark_while_it_cannot_save(self):
        """R2 de rev-tmpleak4: la marca de /run la escribe solo el gate; cambiada o quitada, se dice y vuelve."""
        self.start()
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.k._persist_auth())
        good = selfprotect._file_sha(self.run_mark())
        for spoil in (lambda: self.rewrite_mark(lambda i: i["state"].pop("tpm")), lambda: os.unlink(self.run_mark())):
            spoil()
            self.k.events.clear()
            with self.full():
                self.k.watch_auth_file()
            self.assertTrue([e for e in self.k.events if e["action"] == "self_state_tampered"
                             and selfprotect.AUTH_UNSAVED in (e.get("what") or [])])
            self.assertEqual(selfprotect._file_sha(self.run_mark()), self.k._mark_sig)
            self.assertIsNotNone(self.k._mark_sig)
        self.assertTrue(good)
        self.k.events.clear()
        with self.full():
            self.k.watch_auth_file()                                       # sin tocarla: nada
        self.assertFalse([e for e in self.k.events if e["action"] == "self_state_tampered"])

    def test_after_a_reboot_the_backup_closes_codes_channels_and_keys(self):
        """tmpleak4: sin la marca de /run (reinicio del sistema), el respaldo: ni la ventana en curso, R6 para lo remoto
        y cada llave por reaprender."""
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        self.assertEqual(self.login("mperez", _KEY), "mperez")
        out = self.unsaved_restart(keep_run=False)
        step = int(self.now // totp.STEP_S)
        self.assertEqual(self.k.auth["counters"]["mperez"], step + 1)   # tampoco el paso de más que acepta la ventana
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        self.assertIn(kid, self.k.auth["sk_relearn"])
        self.assertIn("pide a cada llave de seguridad el código de la cuenta", out)
        f = selfprotect.gate_health_findings(self.ask({"op": "status"}))
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("self_state_unsaved", "high")])
        self.assertIn("cada llave de seguridad pide el código", f[0]["detail"])
        self.assertEqual(self.marks(), [])                     # ya guardado: la marca se quita
        self.assertIn(kid, (config.read_json(config.state_dir() / accounts.GATE_STATE, {}) or {}).get("sk_relearn", {}))

    def key_request(self, hw, channel, code=None):
        b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "maintain", "action": "protect unlock",
                      "channel": channel})
        req = {"op": "authorize", "account": "mperez", "key": _KEY, "perm": "maintain", "action": "protect unlock",
               "channel": channel, "sig": hw.sign(b["challenge"]["text"]), "nonce": b["challenge"]["nonce"]}
        if code is not None:
            req["code"] = code
        return b, self.ask(req)

    def test_a_key_to_relearn_needs_the_code_from_afar_once(self):
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        self.k.auth["sk_relearn"] = {kid: 1.0}
        self.k.auth.pop("prudent", None)
        secret, remote = self.secrets["mperez"], "remote:0a1b2c3d"
        b, r = self.key_request(hw, remote)
        self.assertTrue(b.get("code_too"))                               # el gate lo pide de antemano
        self.assertEqual((r["ok"], r["why"]), (False, "key_code"))         # sin el código, no (y no cuenta como fallo)
        self.now += totp.STEP_S
        _b, r = self.key_request(hw, remote, code="000000" if _code_at(secret, self.now) != "000000" else "111111")
        self.assertFalse(r["ok"])                                          # un código malo, tampoco
        self.now += totp.STEP_S
        _b, r = self.key_request(hw, remote, code=_code_at(secret, self.now))
        self.assertTrue(r["ok"], r)
        self.assertNotIn(kid, self.k.auth.get("sk_relearn") or {})        # reaprendida: su contador, el suelo nuevo
        self.assertEqual(self.k.auth["sk_counters"][kid], hw.counter)
        b, r = self.key_request(hw, remote)
        self.assertFalse(b.get("code_too"))
        self.assertTrue(r["ok"], r)                                        # ya sin código

    def test_a_key_to_relearn_needs_the_code_also_from_the_local_channel(self):
        """R1 de rev-tmpleak4: «local» lo dice la petición y el socket es de root: cualquier root (también por SSH) lo
        diría. El código, por todos los canales."""
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        self.k.auth["sk_relearn"] = {kid: 1.0}
        for channel in ("local", None):
            b, r = self.key_request(hw, channel)
            self.assertTrue(b.get("code_too"), channel)
            self.assertEqual((r["ok"], r["why"]), (False, "key_code"), channel)
        self.now += totp.STEP_S
        _b, r = self.key_request(hw, "local", code=_code_at(self.secrets["mperez"], self.now))
        self.assertTrue(r["ok"], r)
        self.assertNotIn(kid, self.k.auth.get("sk_relearn") or {})

    def test_the_clients_send_the_code_with_the_signature_when_the_gate_asks(self):
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        secret, remote = self.secrets["mperez"], "remote:0a1b2c3d"
        for client in ("session_auth", "_gate_auth"):
            self.k.auth["sk_relearn"] = {kid: 1.0}
            self.k.auth.pop("prudent", None)
            asked = []

            def ask(prompt):
                low = prompt.lower()
                if "código" in low:
                    asked.append("code")
                    self.now += totp.STEP_S
                    return _code_at(secret, self.now)
                if not hasattr(ask, "lines"):
                    text = self.out.getvalue().rsplit("printf %s '", 1)[1].split("'", 1)[0]
                    ask.lines = hw.sign(text).split("\n")
                return ask.lines.pop(0) if ask.lines else ""
            with contextlib.redirect_stdout(self.out):
                if client == "session_auth":
                    why, _grant = accounts.session_auth("mperez", "maintain", "protect unlock",
                                                        lambda: ask("código"), lambda: _KEY, ask, channel=remote)
                else:
                    why, _r = accounts._gate_auth("mperez", "maintain", "protect unlock", ask, lambda p: _KEY,
                                                  channel=remote)
            self.assertIsNone(why, (client, why, self.out.getvalue()[-400:]))
            self.assertEqual(asked, ["code"], client)
            self.assertNotIn(kid, self.k.auth.get("sk_relearn") or {})

    def test_a_copy_with_a_middle_counter_does_not_get_in_from_afar(self):
        """El PoC del revisor (R1): con el contador perdido, una copia con uno intermedio entraba sin detectarse. Ahora,
        sin el código de la cuenta, no entra; y la legítima sigue."""
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()
        kid = accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]
        self.k.auth["sk_relearn"] = {kid: 1.0}
        self.k.auth.setdefault("sk_counters", {})[kid] = 5        # lo del disco; la legítima va por 10
        copy = TestKeyHw("fido", hardware=True)
        copy.counter = 7
        _b, r = self.key_request(copy, "remote:0a1b2c3d")
        self.assertEqual((r["ok"], r["why"]), (False, "key_code"))
        self.assertEqual(self.k.auth["sk_counters"][kid], 5)       # ni fija el suelo


    def test_a_clean_restart_keeps_the_window_in_progress(self):
        self.start()
        self.start()
        self.assertEqual(self.k.auth["counters"]["mperez"], int(self.now // totp.STEP_S) - 1)
        self.assertIsNone(getattr(self.k, "auth_closed", None))
        self.assertEqual(self.login("mperez", _KEY, code=_code_at(self.secrets["mperez"], self.now)), "mperez")

    def test_after_a_reboot_no_code_from_before_the_boot(self):
        """Tras reiniciar el sistema la marca de /run ya no está: como la CLI (B1), ningún código de antes del arranque."""
        step = int(self.now // totp.STEP_S)
        with mock.patch.object(accounts, "_boot_counter", lambda now=None: step):
            self.start()
        self.assertGreaterEqual(self.k.auth["counters"]["mperez"], step)


class AnEventsPidThatIsAnotherProcess(unittest.TestCase):
    """Lo que se lee de /proc/<pid> por un evento (en el barrido, segundos después) solo vale si el pid sigue siendo ese
    proceso: el inicio en ticks antes y después de leer, como hizo flakeexec con el entorno de un comando de claves."""

    def ev(self, **over):
        return {"pid": 4194500, "start": 100, "exe": "/usr/bin/bash", "argv": ["bash", "x.sh"], "ppid": None,
                "unit": "system.slice/app.service", "parent_title": "", **over}

    def births(self, *starts):
        it = iter(starts)
        return mock.patch.object(execwatch, "_stat", lambda pid: (1, next(it, starts[-1])))

    def test_a_relative_script_is_read_only_from_the_same_process(self):
        links = {"/proc/4194500/cwd": "/tmp"}
        with mock.patch.object(execwatch.os, "readlink", lambda p: links[p]), \
                mock.patch.object(execwatch, "script_root", lambda pid, start=None: "host"):
            with self.births(100):
                self.assertEqual(execwatch.writable_script(self.ev()), "/tmp/x.sh")
            with self.births(200):                       # su pid ya es de otro: su directorio no dice nada
                self.assertIsNone(execwatch.writable_script(self.ev()))
            with self.births(100, 200):                  # y si pasa a serlo mientras se lee, tampoco
                self.assertIsNone(execwatch.writable_script(self.ev()))
            with mock.patch.object(execwatch, "_stat", lambda pid: None):   # ya no está: lo de /proc falla solo
                self.assertEqual(execwatch.writable_script(self.ev()), "/tmp/x.sh")
            ev = self.ev()
            ev.pop("start")                              # sin inicio no se puede comprobar: como antes
            self.assertEqual(execwatch.writable_script(ev), "/tmp/x.sh")

    def test_where_its_script_lives_only_from_the_same_process(self):
        read = []

        def readlink(p):
            read.append(p)
            return "mnt:[1]"
        from arx.modules import fsworker
        root = os.stat("/")
        with mock.patch.object(execwatch.os, "readlink", readlink), \
                mock.patch.object(fsworker, "stat", lambda p: {"dev": root.st_dev, "ino": root.st_ino}):
            with self.births(200):
                self.assertEqual(execwatch.script_root(4194500, 100), "unknown")
            self.assertEqual(read, [])                   # ni lo mira
            with self.births(100):
                self.assertEqual(execwatch.script_root(4194500, 100), "host")
            with self.births(100, 200):                  # reutilizado mientras se miraba
                self.assertEqual(execwatch.script_root(4194500, 100), "unknown")

    def test_with_another_mount_namespace_its_root_is_not_asked(self):
        from arx.modules import fsworker
        asked = []
        with mock.patch.object(execwatch.os, "readlink", lambda p: "mnt:[2]" if "4194500" in p else "mnt:[1]"), \
                mock.patch.object(fsworker, "stat", lambda p: asked.append(p)):
            with self.births(100):
                self.assertEqual(execwatch.script_root(4194500, 100), "own")
            with self.births(100, 200):
                self.assertEqual(execwatch.script_root(4194500, 100), "unknown")
        self.assertEqual(asked, [])
        with mock.patch.object(execwatch.os, "readlink", lambda p: "mnt:[1]"), self.births(100):
            with mock.patch.object(fsworker, "stat", lambda p: None):          # el mismo, y su raíz no se sabe
                self.assertEqual(execwatch.script_root(4194500, 100), "unknown")
            with mock.patch.object(fsworker, "stat", lambda p: {"dev": 1, "ino": 1}):       # un chroot
                self.assertEqual(execwatch.script_root(4194500, 100), "own")

    def test_its_input_only_from_the_same_process(self):
        ev = self.ev(argv=["bash"], parent_title="sh -c curl x | bash")
        with mock.patch.object(execwatch.os, "readlink", lambda p: "/dev/null"):
            with self.births(100):
                self.assertIsNone(execwatch._piped(ev))  # el mismo, y su entrada no es una tubería: no
            with self.births(200):                       # otro: como si no se pudiera ver (manda el título)
                self.assertEqual(execwatch._piped(ev), "| sh -c curl x | bash")
            with self.births(100, 200):                  # y si pasa a serlo mientras se lee, igual
                self.assertEqual(execwatch._piped(ev), "| sh -c curl x | bash")

    def test_the_unit_of_an_audited_pid_only_if_it_is_still_that_process(self):
        with mock.patch.object(sensors, "_unit_of_pid", lambda pid: "app.service"):
            with mock.patch.object(sensors, "_start_ticks", lambda pid: 10), \
                    mock.patch.object(sensors, "_started_epoch", lambda t: 900.0):
                self.assertEqual(sensors._unit_of_event(4194500, 1000.0), "app.service")
            with mock.patch.object(sensors, "_start_ticks", lambda pid: 10), \
                    mock.patch.object(sensors, "_started_epoch", lambda t: 2000.0):
                self.assertIsNone(sensors._unit_of_event(4194500, 1000.0))   # empezó después del evento: es otro
            ticks = iter([10, 11])
            with mock.patch.object(sensors, "_start_ticks", lambda pid: next(ticks)), \
                    mock.patch.object(sensors, "_started_epoch", lambda t: 900.0):
                self.assertIsNone(sensors._unit_of_event(4194500, 1000.0))   # reutilizado mientras se leía
            with mock.patch.object(sensors, "_start_ticks", lambda pid: None):
                self.assertEqual(sensors._unit_of_event(4194500, 1000.0), "app.service")   # sin /proc: como antes

    def test_the_audit_time_reaches_the_check(self):
        seen = []
        lines = ['type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=257 success=no exit=-13 '
                 'pid=4194500 auid=4294967295 uid=33 exe="/usr/bin/cat"',
                 'type=PATH msg=audit(1700000000.123:42): item=0 name="/etc/shadow"']
        with mock.patch.object(sensors, "_unit_of_event", lambda pid, at: seen.append((pid, at))):
            sensors.read_denied_opens(lines)
        self.assertEqual(seen, [("4194500", 1700000000.123)])


class AnEventsParentAndAFindingsProcess(unittest.TestCase):
    """El mismo criterio para el padre de un evento (¿un gestor de paquetes?) y para el proceso de un hallazgo (¿de qué
    cuenta es?): un pid reutilizado no habla por el de antes."""

    def test_a_parent_born_after_its_child_is_another_process(self):
        from arx.modules import procring
        ev = {"pid": 4194500, "start": 100, "ppid": 4194501}
        asked = []

        def manager(pid):
            asked.append(pid)
            return True
        with mock.patch.object(procring, "package_manager", manager):
            with mock.patch.object(execwatch, "_stat", lambda pid: (1, 50)):
                self.assertTrue(execwatch._parent_is_manager(ev))
            asked.clear()
            with mock.patch.object(execwatch, "_stat", lambda pid: (1, 150)):
                self.assertFalse(execwatch._parent_is_manager(ev))       # nació después que su hijo: otro
            self.assertEqual(asked, [])
            births = iter([(1, 50), (1, 60)])
            with mock.patch.object(execwatch, "_stat", lambda pid: next(births)):
                self.assertFalse(execwatch._parent_is_manager(ev))       # reutilizado mientras se miraba
            with mock.patch.object(execwatch, "_stat", lambda pid: None):
                self.assertTrue(execwatch._parent_is_manager(ev))        # sin /proc: como antes
            self.assertTrue(execwatch._parent_is_manager({"pid": 1, "ppid": 4194501}))   # sin inicio: como antes
        self.assertFalse(execwatch._parent_is_manager({"pid": 1, "start": 5}))

    def test_the_account_of_a_findings_process_comes_from_that_process(self):
        from arx.modules import intrusion, procsig
        f = {"kind": "cryptominer", "target": {"pid": 4194502, "start": 10}}
        with mock.patch.object(intrusion, "_owner_of_pid", lambda pid: "ana"):
            for births, want in (([10, 10], "ana"), ([11], None), ([None, None], "ana"), ([10, 11], None)):
                it = iter(births)
                with mock.patch.object(procsig, "birth_of", lambda pid: next(it)):
                    self.assertEqual(intrusion.actor_of(f)[0], want, births)
            with mock.patch.object(procsig, "birth_of", lambda pid: 99):
                self.assertEqual(intrusion.actor_of({"kind": "cryptominer", "target": {"pid": 4194502}})[0], "ana")


class TheFakeProcIsolation(unittest.TestCase):
    """tests/_fakeproc: un pid inventado no tiene /proc; este proceso, sus hilos, sus hijos y el 1 sí (los de verdad)."""

    def test_only_what_belongs_to_the_test_is_real(self):
        import _fakeproc
        self.assertTrue(_fakeproc._gone("/proc/4194300/environ"))   # por encima de PID_MAX_LIMIT: nunca de nadie
        self.assertFalse(_fakeproc._gone(f"/proc/{os.getpid()}/stat"))
        self.assertFalse(_fakeproc._gone("/proc/1/comm"))
        self.assertFalse(_fakeproc._gone("/proc/self/stat"))
        self.assertFalse(_fakeproc._gone("/etc/hostname"))

    @unittest.skipUnless(os.path.isdir("/proc/self"), "sin /proc")
    def test_a_child_of_the_test_is_real(self):
        import _fakeproc
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertFalse(_fakeproc._gone(f"/proc/{child.pid}/stat"))

    def test_a_test_whose_made_up_pid_is_this_process_runs_in_another(self):
        """Con el pid inventado igual al de este proceso: lo que cuenta es lo que da en otro (pasa, falla o se salta)."""
        import importlib
        import tempfile
        import _fakeproc
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        name = f"prueba_en_otro_{os.getpid()}"
        with open(os.path.join(d.name, name + ".py"), "w", encoding="utf-8") as f:
            f.write(f"""import os, unittest
import _fakeproc
ran = []

@_fakeproc.isolated
class T(unittest.TestCase):
    def setUp(self):
        ran.append(self._testMethodName)
    def test_pasa(self):
        self.assertNotEqual(os.getpid(), {os.getpid()})
    def test_falla(self):
        self.assertEqual({os.getpid()}, "aquí no")
    def test_se_salta(self):
        self.assertTrue({os.getpid()})
        self.skipTest("su motivo")
    def test_sin_pids(self):
        pass

class Hija(T):
    def setUp(self):
        super().setUp()
        self.primero = ran[-1]               # lo que puso el de su base
    def test_hereda(self):
        self.assertNotEqual(os.getpid(), {os.getpid()})

class Pid(T):
    def setUp(self):
        self.pid = {os.getpid()}             # el inventado, en el setUp y no en la prueba
        super().setUp()
    def test_del_setup(self):
        self.assertNotEqual(os.getpid(), self.pid)
""")
        sys.path.insert(0, d.name)
        self.addCleanup(sys.path.remove, d.name)
        mod = importlib.import_module(name)
        self.addCleanup(sys.modules.pop, name, None)
        got = {}
        for t in ("test_pasa", "test_falla", "test_se_salta", "test_sin_pids"):
            r = unittest.TestResult()
            mod.T(t).run(r)
            got[t] = (len(r.failures), len(r.errors), [w for _t, w in r.skipped])
            if r.failures:
                self.assertIn("aquí no", r.failures[0][1])
        self.assertEqual(got, {"test_pasa": (0, 0, []), "test_falla": (1, 0, []), "test_se_salta": (0, 0, ["su motivo"]),
                               "test_sin_pids": (0, 0, [])})
        self.assertEqual(mod.ran, ["test_sin_pids"])         # de las otras, aquí no corrió ni su setUp
        for t in (mod.Hija("test_hereda"), mod.Pid("test_del_setup")):       # ni el de una clase que hereda
            r = unittest.TestResult()
            t.run(r)
            self.assertEqual((r.errors, r.failures, r.testsRun), ([], [], 1))
        self.assertEqual(mod.ran, ["test_sin_pids"])
        with mock.patch.dict(os.environ, {_fakeproc.ELSEWHERE: str(_fakeproc.ELSEWHERE_MAX)}):
            r = unittest.TestResult()
            mod.T("test_pasa").run(r)
        self.assertEqual(len(r.failures), 1)                 # no pasa de un proceso a otro sin fin

    def test_inside_an_isolated_test_a_made_up_pid_has_no_proc(self):
        import _fakeproc
        _fakeproc.isolate(self)
        for path in ("/proc/4194300/environ", "/proc/4194300"):
            with self.assertRaises(FileNotFoundError):
                open(path, "rb")
            with self.assertRaises(FileNotFoundError):
                os.stat(path)
        self.assertFalse(os.path.exists("/proc/4194300/exe"))
        self.assertFalse(os.access("/proc/4194300/exe", os.R_OK))
        with mock.patch("builtins.open", mock.mock_open(read_data="x")):   # los dobles de la prueba, por encima
            with open("/proc/4194300/comm") as f:
                self.assertEqual(f.read(), "x")
        self.assertIsInstance(os.listdir(), list)        # sin ruta (el directorio actual), como siempre
        with os.scandir() as it:
            list(it)
        with self.assertRaises(FileNotFoundError):       # la ruta por nombre, también
            open(file="/proc/4194300/stat")
        with self.assertRaises(FileNotFoundError):
            os.stat(path="/proc/4194300")


class TheRunnerSaysWhatIsInside(unittest.TestCase):
    def test_a_leftover_comes_with_the_test_it_appeared_in(self):
        import run_tests
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        self.addCleanup(run_tests._APPEARED.clear)

        class T(unittest.TestCase):
            def test_a_clean(self):
                pass

            def test_b_leaves(self):
                os.makedirs(os.path.join(base, "tmpleft0001", "s"))

            def test_c_clean(self):
                pass

        class R(run_tests._EnvResult):
            pass
        R.base = base
        suite = unittest.TestSuite(T(n) for n in ("test_a_clean", "test_b_leaves", "test_c_clean"))
        unittest.TextTestRunner(stream=io.StringIO(), resultclass=R).run(suite)
        os.makedirs(os.path.join(base, "tmplate0002"))    # lo que llega después de la última
        with contextlib.redirect_stderr(io.StringIO()) as err:
            lines = run_tests._say_leftovers(base)
        by = {line.split(": ", 1)[0].rsplit(" ", 1)[-1]: line for line in lines}
        self.assertEqual(sorted(by), ["tmplate0002", "tmpleft0001"])
        self.assertIn("T.test_b_leaves", by["tmpleft0001"])
        self.assertIn("apareció durante ninguna prueba", by["tmplate0002"])
        self.assertIn("tmpleft0001", err.getvalue())

    def test_a_leftover_comes_with_what_it_holds(self):
        import run_tests
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        os.makedirs(os.path.join(base, "tmpabcdefgh", "state"))
        open(os.path.join(base, "tmpabcdefgh", "state", "obstime.json"), "w").close()
        os.makedirs(os.path.join(base, run_tests.DEFAULT))
        open(os.path.join(base, "tmpsolo1234"), "w").close()
        self.assertEqual(run_tests._left(base, (run_tests.DEFAULT,)),
                         ["tmpabcdefgh (state/, state/obstime.json)", "tmpsolo1234"])

    LATE = '''import os, shutil, tempfile, threading, unittest
go, done = threading.Event(), threading.Event()
where = []

def late():
    go.wait(20)
    os.makedirs(os.path.join(where[0], "state"))
    done.set()

class T(unittest.TestCase):
    def test_a_leaves_a_thread(self):
        threading.Thread(target=late, name="late-one", daemon=True).start()

    def test_b_is_clean(self):
        where.append(tempfile.mkdtemp())
        shutil.rmtree(where[0])
        go.set()
        self.assertTrue(done.wait(20))

    def test_c_forgets_its_own(self):
        tempfile.mkdtemp(prefix="olvidado-")
'''

    def test_a_late_thread_is_named_with_the_test_that_left_it(self):
        """El resto aparece durante test_b, que lo borró todo: quien lo volvió a crear es un hilo que dejó test_a."""
        import run_tests
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "t"))
        os.makedirs(os.path.join(d, "tmp"))
        with open(os.path.join(d, "t", "test_tardio.py"), "w", encoding="utf-8") as f:
            f.write(self.LATE)
        tmp = os.path.join(d, "tmp")
        r = subprocess.run([sys.executable, run_tests.__file__, "--inner", "--start", os.path.join(d, "t")],
                           env={**os.environ, "TMPDIR": tmp, "TEMP": tmp, "TMP": tmp}, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [line for line in r.stderr.splitlines() if line.startswith("▸ en el temporal queda ")]
        self.assertEqual(len(lines), 2, r.stderr)
        mine, late = sorted(lines, key=lambda line: "olvidado-" not in line)
        self.assertIn("lo último creado: ella misma, por el hilo principal, en: test_tardio.T.test_c_forgets", mine)
        self.assertIn("apareció durante test_tardio.T.test_b_is_clean", late)
        self.assertIn("lo último creado: state, por el hilo late-one (nacido en: "
                      "test_tardio.T.test_a_leaves_a_thread)", late)
        self.assertIn("test_tardio.py:7 late", late)


if __name__ == "__main__":
    unittest.main()
