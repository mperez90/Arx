"""Lo que Arx guarda queda entero en el disco o no cambia. Cada escritor, con cada paso que el núcleo puede negar (escribir, asegurar en
el disco, poner en su sitio) y por falta de sitio o por un error del disco: lo de antes sigue tal cual, el fallo sale, no queda nada
a medias, y en cuanto se puede, la misma escritura sale bien.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, state_migrate  # noqa: E402
from arx.modules import recovery, safepath, vitals  # noqa: E402
from arx.modules.response import intents, quarantine, vault  # noqa: E402

BEFORE, AFTER = b'{"v": 1}', b'{"v": 2}'
NEWER = [("os.write", 1), ("os.write", 2), ("os.fsync", 1), ("os.replace", 1)]   # (la llamada, cuál de ellas falla)
CREATES = [("os.write", 1), ("os.write", 2), ("os.fsync", 1)]
ERRORS = (errno.ENOSPC, errno.EIO)


class Isolated(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        for name in ("state", "config", "run", "w"):
            os.makedirs(os.path.join(self.dir, name))
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.dir, "state"), "ARX_RUN_DIR": os.path.join(self.dir, "run"),
                                         "ARX_CONFIG_DIR": os.path.join(self.dir, "config")})
        p.start()
        self.addCleanup(p.stop)
        self.w = os.path.join(self.dir, "w")
        self.path = os.path.join(self.w, "f.json")
        self.addCleanup(config._note_written)

    def put(self, data=BEFORE, path=None):
        with open(path or self.path, "wb") as f:
            f.write(data)

    def get(self, path=None):
        with open(path or self.path, "rb") as f:
            return f.read()

    @contextlib.contextmanager
    def failing(self, call, nth, err):
        """La vez `nth` que se hace `call` (y las siguientes) falla con `err`. «os.replace» vale por todo lo que pone un nombre, y
        «os.write», también por os.pwrite: la que no falla se queda corta (un disco que se llena)."""
        name, seen = call.split(".")[1], [0]
        names = {"replace": ("replace", "rename", "link"), "write": ("write", "pwrite")}.get(name, (name,))
        real = {n: getattr(os, n) for n in names}

        def make(n):
            def fake(*a, **kw):
                seen[0] += 1
                if seen[0] >= nth:
                    raise OSError(err, os.strerror(err))
                if name == "write":
                    return real[n](a[0], bytes(a[1])[:3], *a[2:])
                return real[n](*a, **kw)
            return fake
        with contextlib.ExitStack() as stack:
            for n in names:
                stack.enter_context(mock.patch.object(os, n, make(n)))
            yield seen


class Writers(Isolated):
    def replacing(self):
        """{quién: cómo escribe AFTER en self.path}"""
        def stream():
            with config.writing(self.path) as f:
                for i in range(0, len(AFTER), 3):
                    f.write(AFTER[i:i + 3])
                    f.flush()
        return {"write_json": lambda: config.write_json(Path(self.path), json.loads(AFTER)),
                "write_file": lambda: config.write_file(self.path, AFTER),
                "writing": stream,
                "put": lambda: safepath.put(self.path, AFTER, 0o600)}

    def test_a_replacement_is_whole_or_does_not_happen(self):
        for who, act in self.replacing().items():
            for call, nth in NEWER:
                if who == "writing" and call == "os.write":
                    continue   # escribe por el fichero que da: ver la prueba siguiente
                for err in ERRORS:
                    with self.subTest(who=who, call=call, nth=nth, err=errno.errorcode[err]):
                        config._last_written.clear()
                        self.put()
                        with self.failing(call, nth, err) as seen, self.assertRaises(OSError) as e:
                            act()
                        self.assertGreaterEqual(seen[0], nth)
                        self.assertEqual(e.exception.errno, err)
                        self.assertEqual(self.get(), BEFORE)
                        self.assertEqual(os.listdir(self.w), ["f.json"])
                        act()
                        self.assertEqual(self.get(), AFTER)
                        self.assertEqual(os.listdir(self.w), ["f.json"])

    def test_a_download_that_breaks_changes_nothing(self):
        self.put()
        with self.assertRaises(OSError), config.writing(self.path) as f:
            f.write(b"x" * 10)
            f.flush()
            raise OSError(errno.ENOSPC, "")
        self.assertEqual((self.get(), os.listdir(self.w)), (BEFORE, ["f.json"]))

    def test_a_name_that_did_not_reach_the_disk_is_not_called_saved(self):
        """Tras el rename, lo nuevo ya está en su sitio, pero un corte podría devolver lo de antes: se dice, y se vuelve a escribir."""
        for who, act in self.replacing().items():
            with self.subTest(who=who):
                config._last_written.clear()
                self.put()
                with self.failing("os.fsync", 3 if who == "writing" else 2, errno.EIO), self.assertRaises(config.NotDurable) as e:
                    act()
                self.assertEqual((e.exception.errno, e.exception.filename), (errno.EIO, self.path))
                self.assertEqual(self.get(), AFTER)
                self.assertIn(self.path, config._write_failures)       # lo dice el guardián
                with self.failing("os.write", 1, errno.EIO), self.assertRaises(OSError):
                    if who == "writing":
                        raise OSError(errno.EIO, "")   # no pasa por os.write
                    act()                              # lo mismo otra vez: no se da por hecho
                act()
                self.assertEqual(self.get(), AFTER)
                self.assertNotIn(self.path, config._write_failures)
        os.unlink(self.path)
        with self.failing("os.fsync", 2, errno.EIO), self.assertRaises(config.NotDurable):
            config.create_once(self.path, AFTER)
        self.assertEqual((self.get(), config.create_once(self.path, BEFORE)), (AFTER, False))

    def test_a_filesystem_that_cannot_sync_a_directory_is_not_a_failure(self):
        for act in self.replacing().values():
            config._last_written.clear()
            with self.failing("os.fsync", 99, errno.EINVAL):
                real = config.os.fsync

                def fsync(fd):
                    if os.path.isdir(f"/dev/fd/{fd}") or os.fstat(fd).st_mode & 0o170000 == 0o040000:
                        raise OSError(errno.EINVAL, "")
                    return real(fd)
                with mock.patch.object(os, "fsync", fsync):
                    act()
            self.assertEqual(self.get(), AFTER)

    def test_what_waits_in_memory_is_what_the_service_reads(self):
        with mock.patch.object(config, "_degrade", [True]), mock.patch("sys.stdout"):
            for call, nth in [*NEWER, ("os.fsync", 2)]:
                for err in ERRORS:
                    with self.subTest(call=call, nth=nth, err=errno.errorcode[err]):
                        config._last_written.clear()
                        self.put()
                        with self.failing(call, nth, err):
                            self.assertFalse(config.write_json(Path(self.path), {"v": 2}, soft=True))
                            self.assertEqual(config.read_json(Path(self.path)), {"v": 2})
                        self.assertEqual(config.flush_overlays(), 1)   # la vuelta siguiente del guardián, sin que nadie lo pida
                        self.assertEqual((json.loads(self.get()), config.has_overlay(self.path)), ({"v": 2}, False))
                        self.assertTrue(config.write_json(Path(self.path), {"v": 2}, soft=True))

    def test_what_is_created_is_whole_or_is_not_there(self):
        acts = {"create_once": lambda: config.create_once(self.path, AFTER), "create": lambda: safepath.create(self.path, AFTER, 0o600),
                "secret_once": lambda: config.secret_once(self.path)}
        for who, act in acts.items():
            for call, nth in [*CREATES, ("os.fsync", 2)]:
                if (who, call, nth) in (("create_once", "os.fsync", 2), ("secret_once", "os.fsync", 2)):
                    continue   # el nombre ya está y no se quita: puede tenerlo otro proceso
                for err in ERRORS:
                    with self.subTest(who=who, call=call, nth=nth, err=errno.errorcode[err]):
                        with self.failing(call, nth, err), self.assertRaises(OSError) as e:
                            act()
                        self.assertEqual((e.exception.errno, os.listdir(self.w)), (err, []))
                        act()
                        self.assertEqual(os.listdir(self.w), ["f.json"])
                        os.unlink(self.path)

    def test_nothing_is_created_over_what_is_there(self):
        self.put()
        self.assertFalse(config.create_once(self.path, AFTER))
        with self.assertRaises(FileExistsError):
            safepath.create(self.path, AFTER, 0o600)
        self.assertEqual((self.get(), os.listdir(self.w)), (BEFORE, ["f.json"]))

    def test_without_hard_links_the_first_one_stays_too(self):
        real, others, got = os.replace, [], []

        def replace(a, b):
            if not others:             # otro proceso lo crea a la vez, entre mirar y poner
                others.append(threading.Thread(target=lambda: got.append(config.create_once(self.path, BEFORE))))
                others[0].start()
                others[0].join(0.3)
            return real(a, b)
        with mock.patch.object(os, "link", side_effect=OSError(errno.EPERM, "")), mock.patch.object(os, "replace", replace):
            self.assertTrue(config.create_once(self.path, AFTER))
            others[0].join(20)
            self.assertFalse(config.create_once(self.path, BEFORE))
        self.assertEqual((got, self.get(), os.listdir(self.w)), ([False], AFTER, ["f.json"]))

    def test_a_line_is_added_whole_or_not_at_all(self):
        for call, nth in CREATES:
            for err in ERRORS:
                with self.subTest(call=call, nth=nth, err=errno.errorcode[err]):
                    self.put(b"una\n")
                    with self.failing(call, nth, err), self.assertRaises(OSError):
                        config.append_line(self.path, "dos y media", sync=True)
                    self.assertEqual(self.get(), b"una\n")
                    config.append_line(self.path, "dos", sync=True)
                    config.append_line(self.path, "tres\n")
                    self.assertEqual(self.get(), b"una\ndos\ntres\n")

    def test_what_someone_else_added_is_not_taken_away(self):
        self.put(b"una\n")
        real = os.write

        def write(fd, data):
            if not getattr(write, "done", False):
                write.done = True
                n = real(fd, bytes(data)[:3])
                self.put(self.get() + b"otra\n")
                return n
            raise OSError(errno.ENOSPC, "")
        with mock.patch.object(os, "write", write), self.assertRaises(OSError):
            config.append_line(self.path, "dos y media")
        self.assertIn(b"otra\n", self.get())


class Secrets(Isolated):
    def test_the_same_secret_every_time(self):
        for text in (True, False):
            p = os.path.join(self.w, f"s{text}")
            first = config.secret_once(p, text=text)
            self.assertEqual((len(first), config.secret_once(p, text=text)), (32, first))
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_half_a_secret_is_set_aside_and_told(self):
        for text, half in ((True, b"ab12\n"), (True, b""), (True, b"zz" * 32), (False, b"x" * 31), (False, b"")):
            with self.subTest(text=text, half=half), mock.patch.object(config, "_note_corrupt") as told:
                p = os.path.join(self.w, "s")
                self.put(half, p)
                got = config.secret_once(p, text=text)
                self.assertEqual((len(got), config.secret_once(p, text=text)), (32, got))
                self.assertEqual([c.args[0]["path"] for c in told.call_args_list], [p])
                for n in os.listdir(self.w):
                    os.unlink(os.path.join(self.w, n))

    def test_the_secret_another_process_left_first_is_the_one(self):
        p, theirs, real = os.path.join(self.w, "s"), os.urandom(32), os.link

        def link(a, b, **kw):
            self.put(theirs.hex().encode() + b"\n", p)
            return real(a, b, **kw)
        with mock.patch.object(os, "link", link):
            self.assertEqual(config.secret_once(p), theirs)
        self.assertEqual(os.listdir(self.w), ["s"])


class Told(Isolated):
    def test_what_cannot_be_returned_is_told(self):
        with mock.patch("builtins.print") as out:
            config.say_unwritten(self.path, OSError(errno.EIO, ""))
        self.assertIn("f.json", out.call_args.args[0])
        self.assertIn(self.path, config._write_failures)
        config.write_file(self.path, AFTER)          # se escribió: deja de contarse
        self.assertNotIn(self.path, config._write_failures)
        config.say_unwritten(self.path, OSError(errno.ENOSPC, ""))
        self.assertIn(self.path, config._unwritable_paths)
        config.write_file(self.path, BEFORE)
        self.assertNotIn(self.path, config._unwritable_paths)

    def test_the_copy_of_the_previous_version_is_told_when_it_does_not_fit(self):
        self.put()
        with self.failing("os.write", 1, errno.ENOSPC):
            config._copy_backup(Path(self.path))
        self.assertIn(self.path + ".bak", config._unwritable_paths)
        config._copy_backup(Path(self.path))
        self.assertEqual(self.get(self.path + ".bak"), BEFORE)


class Copies(Isolated):
    """Lo que copia por trozos: la cuarentena, el respaldo de lo crítico, las versiones y el paso de formato."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(vitals, "swallowed")
        p.start()
        self.addCleanup(p.stop)

    def test_the_original_stays_until_its_copy_is_on_the_disk(self):
        for call, nth in [("os.write", 1), ("os.fsync", 1), ("os.fsync", 2)]:
            for err in ERRORS:
                with self.subTest(call=call, nth=nth, err=errno.errorcode[err]):
                    self.put(b"<?php")
                    with self.failing(call, nth, err), contextlib.suppress(OSError):
                        quarantine.quarantine_file(self.path)
                    self.assertEqual(self.get(), b"<?php")
                    self.assertEqual([n for n in os.listdir(vault._vault_dir()) if n.startswith("q-")], [])

    def test_what_comes_back_from_quarantine_leaves_it_only_when_it_is_on_the_disk(self):
        self.put(b"mio")
        q = quarantine.quarantine_file(self.path)
        for call, nth in [("os.write", 1), ("os.fsync", 1), ("os.fsync", 2)]:
            with self.subTest(call=call, nth=nth):
                with self.failing(call, nth, errno.ENOSPC):
                    said = quarantine.restore_quarantined(os.path.basename(q))
                self.assertIn(os.strerror(errno.ENOSPC), said)
                self.assertEqual((os.path.exists(q), os.listdir(self.w)), (True, []))
        quarantine.restore_quarantined(os.path.basename(q))
        self.assertEqual((self.get(), os.path.exists(q)), (b"mio", False))

    def test_the_backup_of_the_critical_keeps_the_one_before(self):
        self.put(b"uno")
        with mock.patch.object(vault, "_vault_source", lambda path: (os.open(path, os.O_RDONLY), os.stat(path), None, None)):
            vault.backup_critical({"passwd": [self.path]})
            meta = config.read_json(vault._vault_manifest_path(), {})[self.path]
            copy = [n for n in os.listdir(vault._vault_dir()) if n.endswith(".bak")]
            self.put(b"dos")
            for call, nth in [("os.write", 1), ("os.fsync", 1), ("os.replace", 1)]:
                for err in ERRORS:
                    with self.subTest(call=call, err=errno.errorcode[err]), mock.patch("sys.stdout"):
                        with self.failing(call, nth, err), mock.patch.object(config, "write_json"):
                            vault.backup_critical({"passwd": [self.path]})
                        self.assertEqual([n for n in os.listdir(vault._vault_dir()) if ".bak" in n], copy)
                        self.assertEqual(self.get(os.path.join(vault._vault_dir(), copy[0])), b"uno")
                        self.assertEqual(config.read_json(vault._vault_manifest_path(), {})[self.path], meta)
            vault.backup_critical({"passwd": [self.path]})
            self.assertEqual(self.get(os.path.join(vault._vault_dir(), copy[0])), b"dos")

    def test_an_intent_is_on_the_disk_or_is_not_there(self):
        d = Path(self.w) / "i"
        for call, nth in [("os.write", 1), ("os.write", 2), ("os.fsync", 1), ("os.fsync", 2)]:
            for err in ERRORS:
                with self.subTest(call=call, nth=nth, err=errno.errorcode[err]):
                    with self.failing(call, nth, err):
                        self.assertFalse(intents._write_excl(d, "x.json", AFTER, True))
                    self.assertEqual(os.listdir(d), [])
                    self.assertTrue(intents._write_excl(d, "x.json", AFTER, True))
                    os.unlink(d / "x.json")

    def test_a_restored_version_replaces_the_file_whole(self):
        src = os.path.join(self.dir, "v")
        self.put(b"bueno", src)
        for call, nth in [("os.fsync", 1), ("os.replace", 1)]:
            for err in ERRORS:
                with self.subTest(call=call, err=errno.errorcode[err]):
                    self.put(b"cifrado")
                    with self.failing(call, nth, err):
                        self.assertFalse(recovery._restore_one(src, None, self.path))
                    self.assertEqual((self.get(), os.listdir(self.w)), (b"cifrado", ["f.json"]))
                    self.assertTrue(recovery._restore_one(src, None, self.path))
                    self.assertEqual(self.get(), b"bueno")

    def test_changing_the_form_of_a_file_keeps_the_old_one_if_it_fails(self):
        path = config.config_path()
        for call, nth in [("os.fsync", 1), ("os.replace", 2)]:   # el primer nombre es la copia aparte
            for err in ERRORS:
                with self.subTest(call=call, err=errno.errorcode[err]):
                    self.put(b'{"a": 1, "a": 1}', path)
                    with self.failing(call, nth, err):
                        got = state_migrate.migrate_one(path)
                    self.assertFalse(got["done"], got)
                    self.assertEqual(self.get(path), b'{"a": 1, "a": 1}')
                    self.assertFalse([n for n in os.listdir(path.parent) if n.endswith(".tmp")])
                    self.assertEqual(os.listdir(path.parent / ".arx-tmp"), [])   # ni donde nacen los temporales
                    for n in os.listdir(path.parent):
                        if n != ".arx-tmp":
                            os.unlink(path.parent / n)


if __name__ == "__main__":
    unittest.main()
