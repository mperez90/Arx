"""0.1.2 · robustez · el estado en disco: corrupto ≠ ausente (04-M8), disco lleno (04-A1) y el cerrojo (04-M2/03-H7).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.tmp = d
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        self.state = str(config.state_dir())
        config.take_corrupt_events()
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)   # como la CLI, salvo donde la prueba lo pida
        self.addCleanup(config.degrade_when_unwritable, False)

    def p(self, name):
        return config.state_dir() / name


class Corrupt(Base):
    def test_missing_is_the_default_and_says_nothing(self):
        self.assertEqual(config.read_json(self.p("active_blocks.json"), []), [])
        self.assertEqual(config.take_corrupt_events(), [])

    def test_corrupt_comes_back_from_its_bak_and_is_said(self):
        """Tras un corte de luz, active_blocks.json ilegible era «ningún bloqueo»: Arx olvidaba lo que tenía puesto en
        el kernel. Ahora vuelve la copia de la escritura anterior, se guarda lo dañado y se avisa."""
        f = self.p("active_blocks.json")
        config.write_json(f, [{"ip": "203.0.113.5"}])
        config.write_json(f, [{"ip": "203.0.113.5"}, {"ip": "198.51.100.7"}])
        self.assertEqual(json.loads(f.with_name("active_blocks.json.bak").read_text()), [{"ip": "203.0.113.5"}])
        f.write_bytes(b'[{"ip": "203.0.11')          # el corte
        got = config.read_json(f, [])
        self.assertEqual(got, [{"ip": "203.0.113.5"}])
        self.assertEqual(json.loads(f.read_text()), [{"ip": "203.0.113.5"}])   # y vuelve a su sitio
        aside = [n for n in os.listdir(self.state) if n.startswith("active_blocks.json.corrupt-")]
        self.assertEqual(len(aside), 1)
        self.assertEqual((config.state_dir() / aside[0]).read_bytes(), b'[{"ip": "203.0.11')
        ev = config.take_corrupt_events()
        self.assertEqual(len(ev), 1)
        self.assertTrue(ev[0]["restored"])
        self.assertEqual(ev[0]["path"], str(f))

    def test_corrupt_without_a_copy_is_empty_but_said_and_kept_aside(self):
        f = self.p("watch.json")
        f.write_bytes(b"\x00\x00\x00")
        self.assertEqual(config.read_json(f, {}), {})
        self.assertFalse(f.exists())
        ev = config.take_corrupt_events()
        self.assertEqual(len(ev), 1)
        self.assertFalse(ev[0]["restored"])

    def test_an_empty_file_is_the_typical_cut_and_counts_as_corrupt(self):
        f = self.p("findings.json")
        f.write_bytes(b"")
        self.assertEqual(config.read_json(f, {}), {})
        self.assertEqual(len(config.take_corrupt_events()), 1)

    def test_a_file_outside_arx_is_never_moved(self):
        other = os.path.join(self.tmp, "answers.json")
        with open(other, "w") as fh:
            fh.write("{roto")
        self.assertEqual(config.read_json(other, {}), {})
        self.assertTrue(os.path.exists(other))
        self.assertEqual(config.take_corrupt_events(), [])

    def test_corrupt_copies_are_bounded(self):
        f = self.p("findings.json")
        for i in range(6):
            f.write_bytes(b"{")
            with mock.patch.object(config.time, "strftime", return_value=f"2026121{i}T000000Z"):
                config.read_json(f, {})
        aside = sorted(n for n in os.listdir(self.state) if n.startswith("findings.json.corrupt-"))
        self.assertEqual(len(aside), config.CORRUPT_KEEP)
        self.assertTrue(aside[-1].endswith("20261215T000000Z"))

    def test_secrets_never_get_a_bak(self):
        """Tras rotar una clave, una copia guardaría la vieja en disco hasta la escritura siguiente."""
        config.save_secrets({"anthropic": "sk-viejo"})
        config.save_secrets({"anthropic": "sk-nuevo"})
        self.assertFalse(os.path.exists(str(config.secrets_path()) + ".bak"))
        config.save_config({"a": 1})
        config.save_config({"a": 2})
        self.assertTrue(os.path.exists(str(config.config_path()) + ".bak"))
        self.assertEqual(stat.S_IMODE(os.stat(str(config.config_path()) + ".bak").st_mode), 0o600)

    def test_the_directory_is_synced_after_the_rename(self):
        """Sin el fsync del directorio, un corte tras el rename podía devolver el fichero anterior aunque los datos ya
        estuvieran en disco."""
        synced = []
        real = os.fsync

        def watch(fd):
            synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            return real(fd)
        with mock.patch.object(os, "fsync", watch):
            config.write_json(self.p("x.json"), {"a": 1})
        self.assertEqual(synced, [False, True])          # primero el fichero, luego su directorio
        synced.clear()
        with mock.patch.object(os, "fsync", watch):
            config.write_json(self.p("x.json"), {"a": 1})   # lo mismo otra vez: deduplicado, sin tocar el disco
        self.assertEqual(synced, [])


class DiskFull(Base):
    def test_the_cli_still_fails_loudly(self):
        with FullDisk(self.state, free=0):
            with self.assertRaises(OSError):
                config.write_json(self.p("a.json"), {"x": 1})
        self.assertIsNotNone(config.unwritable()["since"])

    def test_the_service_degrades_only_what_says_it_can_wait(self):
        """04-A1 + revisión R1/R2: en el servicio, una escritura `soft` sin sitio devuelve False y queda en memoria; las
        demás LANZAN (antes, todas devolvían False y el contador del TOTP o el offset de Telegram no se guardaban
        mientras el llamador seguía como si nada)."""
        config.degrade_when_unwritable(True)
        with FullDisk(self.state, free=0):
            self.assertFalse(config.write_json(self.p("a.json"), {"x": 1}, soft=True))
            with self.assertRaises(OSError):
                config.write_json(self.p("b.json"), {"x": 1})            # estricta por defecto, también aquí
        u = config.unwritable()
        self.assertEqual(u["fails"], 2)
        self.assertEqual(u["errno"], 28)
        self.assertEqual(set(u["paths"]), {str(self.p("a.json")), str(self.p("b.json"))})
        self.assertFalse([n for n in os.listdir(self.state) if n.endswith(".tmp")])   # sin temporales a medias
        self.assertTrue(config.write_json(self.p("a.json"), {"x": 1}))
        self.assertIsNotNone(config.unwritable()["since"])                 # b.json sigue sin poder escribirse
        self.assertTrue(config.write_json(self.p("b.json"), {"x": 1}))
        self.assertIsNone(config.unwritable()["since"])
        self.assertIsNotNone(config.unwritable()["recovered"])

    def test_what_did_not_fit_is_read_back_from_memory(self):
        """Con el disco lleno, lo ya visto no se repite: quien relee lo que escribió (soft) ve su versión."""
        config.degrade_when_unwritable(True)
        f = self.p("findings.json")
        config.write_json(f, {"viejo": 1})
        with FullDisk(self.state, free=0):
            self.assertFalse(config.write_json(f, {"viejo": 1, "nuevo": 2}, soft=True))
            self.assertEqual(config.read_json(f, {}), {"viejo": 1, "nuevo": 2})
            self.assertTrue(config.has_overlay(f))
        self.assertTrue(config.write_json(f, {"viejo": 1, "nuevo": 2, "otro": 3}, soft=True))
        self.assertFalse(config.has_overlay(f))
        self.assertEqual(json.loads(f.read_text()), {"viejo": 1, "nuevo": 2, "otro": 3})

    def test_if_someone_else_writes_the_file_the_disk_wins(self):
        config.degrade_when_unwritable(True)
        f = self.p("x.json")
        config.write_json(f, {"a": 1})
        with FullDisk(self.state, free=0):
            config.write_json(f, {"a": 2}, soft=True)
        time.sleep(0.01)
        f.write_text('{"a": 3}')                       # la CLI lo cambió
        self.assertEqual(config.read_json(f, {}), {"a": 3})

    def test_soft_outside_the_service_still_raises(self):
        with FullDisk(self.state, free=0):
            with self.assertRaises(OSError):
                config.write_json(self.p("a.json"), {"x": 1}, soft=True)

    def test_other_errors_still_raise_in_the_service(self):
        config.degrade_when_unwritable(True)
        with mock.patch.object(os, "replace", side_effect=PermissionError(13, "no")):
            with self.assertRaises(PermissionError):
                config.write_json(self.p("a.json"), {"x": 1})


def _in_thread(fn, timeout=10.0):
    out = {}

    def run():
        try:
            out["v"] = fn()
        except BaseException as e:  # noqa: BLE001
            out["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    return t.is_alive(), out


@unittest.skipIf(config.fcntl is None, "sin flock")
class Lock(Base):
    def test_nested_in_the_same_thread_does_not_hang(self):
        """Antes, una llamada anidada se esperaba a sí misma para siempre (flock va por descripción abierta)."""
        def nested():
            with config.locked():
                with config.locked():
                    self.assertTrue(config.holds())
                    return "dentro"
        hung, out = _in_thread(nested, timeout=5)
        self.assertFalse(hung)
        self.assertEqual(out.get("v"), "dentro")
        self.assertFalse(config.holds())

    def test_threads_still_exclude_each_other(self):
        order = []
        inside = threading.Event()

        def first():
            with config.locked():
                inside.set()
                time.sleep(0.3)
                order.append("a")

        def second():
            inside.wait(5)
            with config.locked():
                order.append("b")
        ts = [threading.Thread(target=first), threading.Thread(target=second)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(order, ["a", "b"])

    def test_it_never_waits_forever_and_says_who_holds_it(self):
        """Un `arx` de la CLI parado con Ctrl+Z con el cerrojo tomado dejaba al guardián colgado hasta el watchdog."""
        code = ("import os, sys, time; sys.path.insert(0, %r); from arx import config\n"
                "with config.locked():\n    print('ok', flush=True); time.sleep(30)\n") % SRC
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=os.environ)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline().strip(), "ok")
        t = time.monotonic()
        with self.assertRaises(config.LockTimeout) as cm:
            with config.locked(timeout=0.4):
                self.fail("no debía entrar")
        self.assertLess(time.monotonic() - t, 3)
        self.assertIsInstance(cm.exception, OSError)
        if os.path.exists("/proc/locks"):
            self.assertIn(str(proc.pid), str(cm.exception))
        proc.kill()
        proc.wait()
        with config.locked(timeout=5):        # muerto el que lo tenía, se toma
            pass

    def test_an_exception_inside_releases_it(self):
        with self.assertRaises(ValueError):
            with config.locked():
                with config.locked():
                    raise ValueError("x")
        def other():
            with config.locked(timeout=1):
                return "ok"
        hung, out = _in_thread(other, timeout=5)
        self.assertFalse(hung)
        self.assertEqual(out.get("v"), "ok")


if __name__ == "__main__":
    unittest.main()
