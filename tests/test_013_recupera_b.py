"""0.1.3 · la primera ráfaga (rushguard): quien reescribe o borra muchos ficheros seguidos espera a que Arx los haya mirado y
guardado. Y las versiones de ZFS y LVM, abiertas por Arx (snapkeep.Held)."""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import collections  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import fcntl  # noqa: E402
import gzip  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
import zlib  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (  # noqa: E402
    bpflsm, firstcopy, gate, kbrake, keepguard, ransomware, recovery, response, rushguard as r, rushjob, selfprotect, snapkeep,
)

PDF = b"%PDF-1.4\n" + b"una linea del contrato\n" * 400
TEXT = "una línea cualquiera del cuaderno, con sus acentos\n".encode() * 100


def junk(n):
    """Como lo cifrado; sin que el azar le ponga el principio de ningún formato."""
    return b"\xa5" + os.urandom(n - 1)


class WhatAFileLooksLike(unittest.TestCase):
    def test_normal_ones(self):
        for path, data in (("/d/a.pdf", PDF), ("/d/a.txt", TEXT), ("/d/a.csv", b"1;2;3\n" * 300), ("/d/corto.md", b"hola\n"),
                           ("/d/a.txt", TEXT[:-3] + "é".encode()[:1])):
            self.assertIs(r.healthy(path, data, []), True, path)

    def test_a_document_without_its_start(self):
        self.assertIs(r.healthy("/d/a.pdf", junk(4096), []), False)

    def test_what_cannot_be_told(self):
        noise = junk(4096)
        for path, data, places in (("/d/a.txt", noise, []), ("/d/a.txt", b"", []), ("/d/a.txt", TEXT, [noise]),
                                   ("/d/a.txt", base64.b64encode(noise), []), ("/d/a.bin", b"\0\xff" * 20, [])):
            self.assertIsNone(r.healthy(path, data, places), path)

    def test_text_before_and_noise_after(self):
        self.assertTrue(r.readable(TEXT) and r.readable("año".encode("latin-1") * 300))
        self.assertFalse(r.readable(junk(4096)) or r.readable(b"corto") or r.readable(b"\0\1\2\3" * 500))
        self.assertTrue(r.noise(junk(4096)))
        self.assertFalse(r.noise(gzip.compress(junk(4096))) or r.noise(TEXT))


    def test_other_formats_that_look_like_noise(self):
        for start in (b"PAR1", b"ARROW1\0\0", b"Obj\x01", b"ORC", b"\x89HDF\r\n\x1a\n"):
            self.assertFalse(r.noise(start + junk(4096)), start)
        for level, wbits in ((1, 15), (6, 15), (9, 15), (6, 13), (0, 15)):
            z = zlib.compressobj(level, wbits=wbits)
            data = z.compress(junk(200000)) + z.flush()
            self.assertFalse(r.noise(data[:r.SAMPLE]) or r.noise(data), (level, wbits))
        for start in (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x58\x85"):         # la cabecera sola la pone también el azar
            self.assertTrue(r.noise(start + b"\xff" + os.urandom(4096)), start)
        for start in (b"\x78\x9d", b"\x78\x00", b"\x88\x1c", b"\x79\x9c", b"\x78\xbb", b"ORK", b"PAR2"):       # casi
            self.assertTrue(r.noise(start + junk(4096)), start)


class TheRecord(unittest.TestCase):
    def raw(self, names=b"a.pdf\0sub\0", what=r.OPEN | r.ASKS, parent=7):
        return r.HEAD.pack(r.KIND_BURST, what, 5, 100, parent, 9, 44, 8, len(names), 2, 8, b"") + names.ljust(r.NAMES + r.NAME_MAX, b"\0")

    def test_the_path_from_the_folder(self):
        rec = r.parse(self.raw())
        self.assertEqual((rec["rel"], rec["what"], rec["asks"], rec["pid"], rec["kin"]), (b"sub/a.pdf", r.OPEN, True, 100, False))
        self.assertTrue(r.parse(self.raw(parent=7 | r.KIDS))["kin"])

    def test_the_folder_was_not_reached(self):
        self.assertFalse(r.parse(self.raw(b""))["rel"])


class _First:
    def __init__(self):
        self.marked, self.gone, self.saved, self.known, self.ends = [], [], {}, [], {}
        self.jobs = types.SimpleNamespace(qsize=lambda: 0)

    def on(self):
        return True

    def kept(self, path, at):
        return self.ends.get(path)

    def burst(self, pid, start, path):
        self.marked.append(path)
        return {}

    def destroyer(self, pid, start, path):
        self.known.append(path)

    def going(self, fd, path, pid, s):
        self.gone.append(path)
        os.close(fd)
        return True

    def was(self, path):
        return self.saved.get(path)


class _Gate(unittest.TestCase):
    """BurstGate sin núcleo: se le dan los registros que dejarían los programas."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.answers, self.found, self.n = [], [], 0
        burst = types.SimpleNamespace(ring=None, answer=lambda at, v: self.answers.append(v), turn=lambda on: None,
                                      set_roots=lambda keys: None, late=lambda: 0)
        with mock.patch.object(r.bpfring, "Dispatcher"):
            self.g = r.BurstGate(burst, _First(), known=lambda pid: False, clock=lambda: 0.0,
                                 found=lambda *a: self.found.append(a))
        self.g.keys = {struct.pack("<QQ", 1, 1): str(self.d)}
        for p in (mock.patch.object(gate, "_start_of", return_value=0), mock.patch.object(r, "open_cached",
                                                                                          lambda p: os.open(p, os.O_RDONLY))):
            p.start()
            self.addCleanup(p.stop)

    def step(self, name, asks=False, what=r.OPEN, pid=50, parent=None, ino=None, at=None, runs=b""):
        """Lo que se va a hacer con `name`, dicho por el núcleo. → la respuesta, si espera."""
        p = self.d / name
        rec = r.HEAD.pack(r.KIND_BURST, what | (r.ASKS if asks else 0), time.monotonic_ns() - 10**8 if at is None else at, pid,
                          parent | r.KIDS if parent else 1, 0, ino or (p.stat().st_ino if p.exists() else 0), 0,
                          len(name) + 1, 1, 1, runs)
        self.g.record(rec + os.fsencode(name).ljust(r.NAMES + r.NAME_MAX, b"\0"))
        return self.answers[-1] if asks else None

    def write(self, name, data):
        (self.d / name).write_bytes(data)


class WhatTheGateSays(_Gate):
    def test_everything_before_is_well_and_it_goes_on(self):
        for n in "ab":
            self.write(f"{n}.pdf", PDF)
            self.step(f"{n}.pdf")
        self.write("c.pdf", PDF)
        self.assertEqual((self.step("c.pdf", asks=True), self.g.first.marked), (r.CLEAR, []))

    def test_one_destroyed_and_what_comes_is_kept(self):
        for n, data in (("a", PDF), ("b", junk(5000)), ("c", PDF)):
            self.write(f"{n}.pdf", data)
            answer = self.step(f"{n}.pdf", asks=n == "c")
        self.assertEqual((answer, self.g.first.marked, self.g.first.known),
                         (r.WATCH_LOSS, [str(self.d / "c.pdf")], [str(self.d / "b.pdf")]))
        self.assertEqual(self.found, [])                       # uno solo no prueba nada

    def test_what_was_not_done_is_told_and_changes_nothing_else(self):
        for n in "abc":
            self.write(f"{n}.pdf", PDF)
            self.step(f"{n}.pdf", asks=n == "c")
        before = (dict(self.g.counts), len(self.answers), [len(f) for f in self.g.files.values()])
        ino = (self.d / "c.pdf").stat().st_ino
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for _ in range(3):
                self.g.record(r.HEAD.pack(r.KIND_BURST, r.UNLINK | r.REFUSES, 9, 50, 0, 0, ino, 0, 0, 0, 0, b"").ljust(r.RECORD, b"\0"))
        self.assertEqual((dict(self.g.counts), len(self.answers), [len(f) for f in self.g.files.values()]),
                         ({**before[0], "refused": 3}, *before[1:]))
        self.assertEqual(out.getvalue().count("\n"), 1)                                 # una vez por rato
        self.assertIn(str(self.d / "c.pdf"), out.getvalue())
        self.assertIn("io_uring", out.getvalue())

    def test_two_destroyed_are_told_once(self):
        for n in "abcd":
            self.write(f"{n}.pdf", junk(5000))
            self.step(f"{n}.pdf", asks=n in "cd")
        self.assertEqual([(pid, len(paths), text) for pid, paths, text in self.found], [(50, 2, False)])

    def test_texts_are_compared_with_what_was_kept(self):
        kept = self.d / "kept"
        kept.write_bytes(TEXT)
        for i in range(r.GONE_MIN + 1):
            self.write(f"{i}.txt", junk(5000))
            self.g.first.saved[str(self.d / f"{i}.txt")] = str(kept)
            self.step(f"{i}.txt", asks=i == r.GONE_MIN)
        self.assertEqual([(pid, len(paths), text) for pid, paths, text in self.found], [(50, r.GONE_MIN, True)])

    def test_the_first_ones_are_in_the_list_too(self):
        """De los primeros no hay copia, que aún no se sabía nada; con algo ilegible en su sitio son del mismo caso."""
        kept = self.d / "kept"
        kept.write_bytes(TEXT)
        for i in range(r.GONE_MIN + 4):
            self.write(f"{i}.txt", TEXT)
            if i > 1:
                self.g.first.saved[str(self.d / f"{i}.txt")] = str(kept)
            self.step(f"{i}.txt", asks=i > 1, what=r.UNLINK)
            (self.d / f"{i}.txt").unlink()
            (self.d / f"{i}.txt.new").write_bytes(junk(5000))
        self.g._look([self.g.scans.get() for _ in range(self.g.scans.qsize())])
        ((_pid, lost, text),) = self.found
        self.assertEqual(([os.path.basename(p) for p, _k in lost[:3]], text), (["0.txt", "1.txt", "2.txt"], True))
        self.assertEqual([(f["tried"], bool(f["near"])) for f in lost.files[:3]], [(False, True), (False, True), (True, True)])
        self.assertAlmostEqual(lost.since, time.time(), delta=30)
        self.assertEqual(self.g._rest(), [])

    def test_one_that_could_not_be_kept_counts(self):
        """Se quiso guardar y no se pudo: de un trabajo ya dicho basta uno; de otro, los de siempre."""
        for n, ends, told in ((3, None, 0), (r.GONE_MIN, None, 1), (r.GONE_MIN, "x", 0)):
            with self.subTest(n=n, ends=ends):
                self.found.clear()
                self.g.files.clear()
                self.g.gone.clear()
                self.g.said.clear()
                self.g.later.clear()
                self.quick(n + 1, kept=False)
                for i in range(n + 1):
                    self.g.first.ends[str(self.d / f"{i}.txt")] = ends and True
                    if ends is None:
                        self.g.first.ends[str(self.d / f"{i}.txt")] = False
                self.g._look([f for f in self.g.files[(50, 0)]])
                self.assertEqual(len(self.found), told)
        self.g.said[(50, 0)] = self.g.clock() - 5
        self.g.first.ends = {str(self.d / "0.txt"): False}
        self.write("0.txt", junk(5000))
        f = {**self.g.files[(50, 0)][-1], "path": str(self.d / "0.txt"), "gone": False, "loss": False, "told": False, "fail": False}
        self.g._look([f])
        self.assertEqual((f["fail"], len(self.found)), (True, 1))

    def test_texts_that_still_are_or_were_not(self):
        kept = self.d / "kept"
        for was, now in ((TEXT, TEXT), (junk(5000), junk(5000)), (TEXT, gzip.compress(junk(5000)))):
            kept.write_bytes(was)
            self.g.files.clear()
            for i in range(r.GONE_MIN + 1):
                self.write(f"{i}.txt", now)
                self.g.first.saved[str(self.d / f"{i}.txt")] = str(kept)
                self.step(f"{i}.txt", asks=i == r.GONE_MIN)
        self.assertEqual(self.found, [])

    def replaced(self, ext, left, name="{0}{1}", exe=None):
        """Borra unos cuantos y deja `left` en su lugar, con otro nombre. → lo último contestado."""
        kept = self.d / "kept"
        kept.write_bytes(TEXT)
        os.utime(kept, (0, 0))
        self.g.files.clear()
        self.g.gone.clear()
        self.g.said.clear()
        self.g.bad.clear()
        self.found.clear()
        with mock.patch.object(r, "_exe", return_value=exe):
            for i in range(r.GONE_MIN + 2):
                p = self.d / f"{i}{ext}"
                p.write_bytes(TEXT)
                self.g.first.saved[str(p)] = str(kept)
                got = self.step(p.name, asks=i >= r.GONE_MIN, what=r.UNLINK)
                p.unlink()
                (self.d / name.format(i, ext)).write_bytes(left)
                while not self.g.scans.empty():                # lo que haría su hilo
                    f = self.g.scans.get()
                    f["ok"] = self.g._gone(f, r.Beside(str(self.d), 10**9))
        for p in self.d.iterdir():
            p.unlink()
        return got

    def test_texts_replaced_by_something_with_their_name(self):
        self.assertEqual(self.replaced(".txt", junk(5000), "{0}{1}.new"), r.WATCH_LOSS)
        self.assertEqual([(pid, len(paths), text) for pid, paths, text in self.found], [(50, r.GONE_MIN, True)])

    def test_texts_replaced_by_something_with_another_name(self):
        """No se sabe de quién es lo nuevo: no se cuenta contra nadie, y lo que se borre se sigue guardando."""
        self.assertEqual((self.replaced(".txt", junk(5000), "z{0}"), self.found), (r.WATCH_LOSS, []))

    def test_and_for_a_while_nobody_of_theirs_is_taken_for_good(self):
        """Aunque lo que se vea justo antes esté entero."""
        for left, then in ((TEXT, r.CLEAR), (junk(5000), r.WATCH_KIN)):
            self.replaced(".txt", left, "{0}{1}.new")
            self.g.files.clear()
            for i in range(3):
                self.write(f"n{i}.txt", TEXT)
                got = self.step(f"n{i}.txt", asks=i == 2)
            self.assertEqual(got, then)

    def test_texts_replaced_by_something_that_can_be_read_back(self):
        for ext, answer in ((".md", r.CLEAR), (".txt", r.WATCH)):      # a nadie se para; de un documento se guarda lo de antes
            self.assertEqual((self.replaced(ext, gzip.compress(junk(5000)), "{0}{1}.gz"), self.found), (answer, []))
        for package, other, told in ((True, False, 0), (False, False, 1), (True, True, 1)):    # other: esa ruta es, para él, otro fichero
            self.g.known = r.Known(package=lambda pid, exe, package=package: package)
            self.g.known.package_of(sys.executable)
            for t in threading.enumerate():
                if t.name == "arx-gate-burst-pkg":
                    t.join()
            with mock.patch.object(r.Known, "__call__", return_value=False), mock.patch.object(r.exeid, "another", return_value=other), \
                    mock.patch.dict(r.SQUEEZERS, {os.path.basename(sys.executable): (".br",)}):
                self.replaced(".txt", junk(5000), "{0}{1}.br", exe=sys.executable)
                self.assertEqual(len(self.found), told)

    def dropped(self, folder, ext, left=None, name="{0}{1}.new", whole=False):
        """Borra unos cuantos dentro de `folder`, y nada más (o deja `left` a su lado). → lo contestado a cada pregunta."""
        self.g.files.clear()
        self.g.said.clear()
        self.found.clear()
        kept, got = self.d / "kept", []
        kept.write_bytes(TEXT)
        os.utime(kept, (0, 0))
        for i in range(r.GONE_MIN + 6):
            p = self.d / folder / f"{i}{ext}"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(TEXT)
            self.g.first.saved[str(p)] = str(kept)
            got.append(self.step(f"{folder}/{i}{ext}", asks=True, what=r.UNLINK))
            p.unlink()
            if left is not None:
                (p.parent / name.format(i, ext)).write_bytes(left)
            if whole:
                shutil.rmtree(p.parent)
            batch = []
            while not self.g.scans.empty():
                batch.append(self.g.scans.get())
            self.g._look(batch)
        shutil.rmtree(self.d / folder, True)
        return got

    def test_documents_only_deleted(self):
        for ext in (".txt", ".csv", ".rtf", ".eml", ".TXT", ".pdf"):
            self.assertIn(ext.lower(), r.DOCS)
            self.assertEqual((set(self.dropped("notes", ext)), self.found), ({r.WATCH}, []), ext)

    def test_texts_of_a_tree_that_is_made_again(self):
        """No son una pérdida, esté la carpeta todavía o ya no; los documentos que no trae a montones, sí."""
        for folder in ("p/node_modules/x", "env/lib/site-packages/x", "a-1.0.dist-info", "a.egg-info", "vendor", "p/target/x", "build",
                       "dist", ".git/x", ".venv/x", "venv/x", "__pycache__", ".tox/x", ".cache/x"):
            for ext in (".txt", ".csv"):
                for whole in (False, True):
                    got = self.dropped(folder, ext, whole=whole)
                    self.assertEqual((set(got[2:]), self.found), ({r.CLEAR}, []), (folder, ext, whole))
        for folder in ("build", "vendor/x", "a.dist-info"):
            for ext in (".rtf", ".eml", ".pdf"):
                self.assertEqual(set(self.dropped(folder, ext)), {r.WATCH}, (folder, ext))
        for folder in ("builds", "my vendor", "dist-info", "distribution"):
            self.assertEqual(set(self.dropped(folder, ".txt")), {r.WATCH}, folder)

    def test_texts_of_that_tree_with_something_unreadable_in_their_place(self):
        """Cuenta igual, esté donde esté."""
        for folder in ("notes", "build", "p/node_modules/x"):
            got = self.dropped(folder, ".txt", junk(5000))
            self.assertEqual((got[-1], [(pid, len(paths), text) for pid, paths, text in self.found]),
                             (r.WATCH_LOSS, [(50, r.GONE_MIN, True)]), folder)

    def test_the_name_of_the_data_folder_itself_does_not_matter(self):
        self.d = self.d / "build"
        self.d.mkdir()
        self.g.keys = {struct.pack("<QQ", 1, 1): str(self.d)}
        self.assertEqual(set(self.dropped("notes", ".txt")), {r.WATCH})

    def test_deleting_in_that_tree_says_nothing_good_of_who_does_it(self):
        self.dropped("build", ".txt")
        (self.d / "notes").mkdir()
        self.write("notes/a.txt", TEXT)
        self.assertEqual(self.step("notes/a.txt", asks=True, what=r.UNLINK), r.WATCH)

    def quick(self, n=40, kept=True, parent=None):
        """Borra `n` textos y deja otra cosa en su lugar antes de que se lea la carpeta. → lo que queda por mirar."""
        self.g.scans.queue.clear()
        for old in self.d.glob("*.new"):
            old.unlink()
        (self.d / "kept").write_bytes(TEXT)
        os.utime(self.d / "kept", (0, 0))
        for i in range(n):
            p = self.d / f"{i}.txt"
            p.write_bytes(TEXT)
            if kept:
                self.g.first.saved[str(p)] = str(self.d / "kept")
            self.step(p.name, asks=True, what=r.UNLINK, pid=50 + i if parent else 50, parent=parent)
            p.unlink()
            (self.d / f"{i}.txt.new").write_bytes(junk(5000))
        self.assertEqual(self.found, [])
        return [self.g.scans.get() for _ in range(self.g.scans.qsize())]

    def test_what_is_known_late_counts_without_another_question(self):
        """Mientras se lee la carpeta lleva ya muchos más, o ha acabado."""
        for ended in (False, True):
            self.found.clear()
            self.g.said.clear()
            self.g.files.clear()
            self.g.bad.clear()
            batch = self.quick()
            with mock.patch.object(gate, "_ended", return_value=ended):
                self.g._look(batch)
                self.assertEqual([(pid, len(paths), text) for pid, paths, text in self.found], [(50, 39, True)])
                self.g._tell(batch)                            # y una sola vez
            self.assertEqual(len(self.found), 1)
            self.write("n.txt", TEXT)
            self.assertEqual(self.step("n.txt", asks=True, pid=50), r.WATCH_LOSS if not ended else mock.ANY)

    def test_a_name_that_is_not_at_hand_is_looked_for_in_the_other_thread(self):
        """Lo recién borrado muchas veces ya no lo recuerda el núcleo: sin esperar no se sabe si está o no."""
        with mock.patch.object(r, "open_cached", side_effect=BlockingIOError):
            batch = self.quick()
            self.assertEqual(len(batch), 39)
            self.g._look(batch)
            self.assertEqual([(pid, len(paths), text) for pid, paths, text in self.found], [(50, 39, True)])
            self.write("a.pdf", PDF)
            for what, change, want in ((r.UNLINK, None, None), (r.OPEN, None, None), (r.OPEN, junk(5000), False),
                                       (r.OPEN, PDF, True)):
                self.g.scans.queue.clear()
                os.utime(self.d / "a.pdf", (0, 0))
                self.step("a.pdf", what=what, pid=60)
                f = self.g.files[next(o for o in self.g.files if o[0] == 60)][-1]
                if change:
                    self.write("a.pdf", change)
                self.g._now(f)
                self.g._look([self.g.scans.get_nowait()])
                self.assertEqual((f["ok"], f["asked"]), (want, want is not None))      # si aún no hizo nada, se mira otra vez

    def test_one_process_is_told_once_in_a_while(self):
        now = [100.0]
        self.g.clock = lambda: now[0]
        for exe in (None, "/opt/x"):
            self.found.clear()
            for i, (pid, after, told) in enumerate(((50, 0.0, 1), (50, r.SAID_S / 2, 1), (50, r.SAID_S, 2), (51, 0.0, 3))):
                now[0] += after
                files = [{"path": f"/d/{i}-{n}", "gone": True, "ok": None, "told": False, "pid": pid, "exe": exe, "at": 1,
                          "fail": False, "kept": None, "bare": False}
                         for n in range(r.GONE_MIN)]
                self.g._count({"pid": pid, "start": 7, "parent": 40}, files, exe, 1)
                self.assertEqual(len(self.found), told)
            self.assertEqual([len(paths) for _pid, paths, _text in self.found], [12, 24, 12])
            self.g.said.clear()

    def test_what_was_still_being_kept_is_compared_when_it_is(self):
        batch = self.quick(kept=False)
        self.g._look(batch)
        self.assertEqual((self.found, len(self.g.later)), ([], 39))
        self.g.first.saved = {f["path"]: str(self.d / "kept") for f in batch}
        self.g._look([])
        self.assertEqual(([(pid, len(paths), text) for pid, paths, text in self.found], self.g.later), ([(50, 39, True)], []))
        self.g.later = batch[:1]
        self.g.first.saved = {}
        batch[0]["at"] -= 10**10
        self.g._look([])
        self.assertEqual(self.g.later, [])                     # lo que no se guardó no se espera siempre

    def test_children_that_ended_are_told_with_the_next_one_or_by_themselves(self):
        now = [100.0]
        self.g.clock = lambda: now[0]
        with mock.patch.object(r, "_exe", return_value="/opt/x"), mock.patch.object(gate, "_ended", return_value=True):
            for another in (True, False):
                self.found.clear()
                self.g.said.clear()
                self.g.files.clear()
                self.g._look(self.quick(parent=40))
                self.assertEqual((self.found, len(self.g.due)), ([], 1))
                if another:
                    self.write("n.txt", TEXT)
                    self.step("n.txt", asks=True, what=r.UNLINK, pid=99, parent=40)
                else:
                    now[0] += r.KIN_S - 1
                    self.g._overdue()
                    self.assertEqual(self.found, [])
                    now[0] += 1
                    self.g._overdue()
                self.assertEqual([(pid, text) for pid, _paths, text in self.found], [(99 if another else 88, True)])
                self.assertEqual(self.g.due, {})

    def test_one_child_for_each_file_counts_together(self):
        with mock.patch.object(r, "_exe", return_value="/opt/x"):
            for i, n in enumerate("abc"):
                self.write(f"{n}.pdf", junk(5000))
                self.step(f"{n}.pdf", asks=n == "c", pid=60 + i, parent=40)
            self.assertEqual([(pid, len(p)) for pid, p, _t in self.found], [(62, 2)])
            self.write("d.pdf", PDF)
            self.step("d.pdf", asks=True, pid=70, parent=40)       # lo ya dicho no cuenta contra el siguiente
        self.assertEqual(len(self.found), 1)

    def test_a_child_that_ended_is_known_by_its_program(self):
        """Uno por fichero: al leer su registro ya no hay a quién preguntar qué corría."""
        one, two = b"1" * 24, b"2" * 24
        self.g.first.saved = {}
        exe = {70: "/opt/x", 71: "/opt/y"}
        with mock.patch.object(r, "_exe", side_effect=exe.get):
            for pid, runs in ((70, one), (71, two)):
                self.step(f"n{pid}.pdf", asks=True, pid=pid, parent=40, runs=runs)
            for i in range(r.GONE_MIN + 3):
                n = f"{i:02}.txt"
                self.g.first.saved[str(self.d / n)] = str(self.d / "antes")
                self.write(n, junk(5000))
                self.step(n, pid=100 + i, parent=40, runs=one if i > 2 else two)
                self.g._now(self.g.files[("kids", 40)][-1])
            self.write("antes", TEXT)
            for f in self.g.files[("kids", 40)]:
                self.g._now(f)
            self.write("z.txt", TEXT)
            self.step("z.txt", asks=True, pid=70, parent=40, runs=one)
        self.assertEqual([(pid, sorted(int(os.path.basename(p)[:2]) for p, _k in got), text) for pid, got, text in self.found],
                         [(70, list(range(3, r.GONE_MIN + 3)), True)])

    def test_one_that_is_still_being_kept_waits_without_another_question(self):
        """Escritos en su sitio: la copia puede acabar de guardarse después de la última pregunta."""
        self.write("antes", TEXT)
        paths = []
        for i in range(r.GONE_MIN):
            self.write(f"{i:02}.txt", junk(5000))
            self.step(f"{i:02}.txt", pid=88)
            paths.append(str(self.d / f"{i:02}.txt"))
        for f in self.g.files[(88, 0)]:
            self.assertIsNone(self.g._now(f))
            self.assertIsNone(self.g._now(f))
        batch = [self.g.scans.get_nowait() for _ in paths]
        self.assertTrue(self.g.scans.empty())
        self.g._look(batch)
        self.assertEqual((self.found, len(self.g.later)), ([], len(paths)))
        self.g.first.saved = dict.fromkeys(paths, str(self.d / "antes"))
        self.g._look([])
        self.assertEqual([(pid, len(got), text) for pid, got, text in self.found], [(88, len(paths), True)])
        self.assertEqual(self.g.later, [])

    def test_another_program_of_the_same_parent_is_not_blamed(self):
        with mock.patch.object(r, "_exe", side_effect=lambda pid: f"/opt/{pid}"):
            for i, n in enumerate("abc"):
                self.write(f"{n}.pdf", junk(5000))
                self.step(f"{n}.pdf", asks=n == "c", pid=60 + i, parent=40)
        self.assertEqual(self.found, [])

    def test_someone_who_works_like_that(self):
        self.g.known = lambda pid: True
        self.write("a.pdf", PDF)
        self.assertEqual((self.step("a.pdf", asks=True), self.g.first.marked), (r.KNOWN, []))

    def test_what_leaves_its_folder_is_kept_first(self):
        for n in "abc":
            self.write(f"{n}.pdf", PDF)
            ino = (self.d / f"{n}.pdf").stat().st_ino
            answer = self.step(f"{n}.pdf", asks=n == "c", what=r.UNLINK)
            if n != "c":
                (self.d / f"{n}.pdf").unlink()
        self.assertTrue(ino)
        self.assertEqual((answer, self.g.first.gone), (r.WATCH, [str(self.d / "c.pdf")]))

    def test_an_error_lets_it_go_on(self):
        self.g.known = mock.Mock(side_effect=ValueError)
        self.write("a.pdf", PDF)
        with self.assertRaises(ValueError):                    # el despachador lo cuenta
            self.step("a.pdf", asks=True)
        self.assertEqual(self.answers, [r.CLEAR])

    def test_a_late_answer_does_not_touch_the_pause(self):
        """Cuándo vuelve a haber preguntas lo lleva el núcleo: si el gate lo pusiera a cero al contestar tarde, un equipo lento
        haría esperar a todos."""
        self.g.burst.turn = mock.Mock()
        self.write("a.pdf", PDF)
        for ago in (0, 2 * r.WAIT_MS * 10**6):
            self.step("a.pdf", asks=True, at=time.monotonic_ns() - ago)
        self.g.burst.turn.assert_not_called()

    def test_only_deleting_is_not_told_to_the_siblings(self):
        """Lo borrado, que aún no se sabe, es cosa de quien borra; lo cambiado, también de los que lanza su mismo padre."""
        with mock.patch.object(r, "_exe", return_value="/opt/x"):
            for what, data, answer in ((r.UNLINK, PDF, r.WATCH), (r.OPEN, junk(5000), r.WATCH_LOSS)):
                self.g.files.clear()
                self.g.bad.clear()
                for i, n in enumerate("abc"):
                    self.write(f"{n}.pdf", data)
                    got = self.step(f"{n}.pdf", asks=n == "c", what=what, pid=60 + i, parent=40, ino=7 if what == r.UNLINK else None)
                    if what == r.UNLINK and n != "c":
                        (self.d / f"{n}.pdf").unlink()
                self.assertEqual(got, answer, what)

    def test_a_sibling_that_deletes_says_nothing_of_who_writes(self):
        with mock.patch.object(r, "_exe", return_value="/opt/x"):
            for n in "ab":
                self.write(f"{n}.pdf", PDF)
                self.step(f"{n}.pdf", what=r.UNLINK, pid=60, parent=40, ino=7)
                (self.d / f"{n}.pdf").unlink()
            self.write("c.pdf", PDF)
            self.assertEqual(self.step("c.pdf", asks=True, pid=61, parent=40), r.CLEAR)

    def test_who_no_longer_waits_is_kept_only_in_time(self):
        for ago, kept in ((0, ["c.pdf"]), (r.LATE_NS * 4, [])):
            self.g.files.clear()
            self.g.first.gone.clear()
            for n in "ab":
                self.write(f"{n}.pdf", PDF)
                self.step(f"{n}.pdf", what=r.UNLINK)
                (self.d / f"{n}.pdf").unlink()
            self.write("c.pdf", PDF)
            self.step("c.pdf", what=r.UNLINK | r.KEEPS, at=time.monotonic_ns() - ago)
            self.assertEqual([os.path.basename(p) for p in self.g.first.gone], kept)
        self.assertEqual(self.answers, [])                     # nadie espera la respuesta

    def late(self, *names, pid=50):
        """Borrados que se leen tarde: ya no están."""
        for n in names:
            self.step(n, what=r.UNLINK | r.KEEPS, at=time.monotonic_ns() - r.LATE_NS * 4, pid=pid)

    def test_what_went_without_a_copy_is_counted(self):
        self.late("a.pdf", "b.pdf", "a.pdf")
        self.step("a.pdf", what=r.CUT | r.KEEPS, at=time.monotonic_ns() - r.LATE_NS * 4)       # el mismo, otra vez
        self.step("c.pdf", what=r.OPEN | r.KEEPS, at=time.monotonic_ns() - r.LATE_NS * 4)      # abrirlo no lo quita
        self.assertEqual(self.g.counts["bare"], 2)
        self.g.known = lambda pid: pid == 51
        self.late("d.pdf", "e.pdf", pid=51)                    # lo hace por oficio
        self.assertEqual(self.g.counts["bare"], 2)
        self.g.known = lambda pid: False                       # ya acabó: por lo que se supo de él
        self.late("f.pdf", pid=51)
        self.assertEqual(self.g.counts["bare"], 2)
        self.g.first.on = lambda: False                        # sin copias que hacer no falta ninguna
        self.late("g.pdf")
        self.assertEqual(self.g.counts["bare"], 2)

    def test_what_went_without_a_copy_is_told_with_its_job(self):
        for n in "ab":
            self.write(f"{n}.pdf", junk(5000))
            self.step(f"{n}.pdf")
        self.late("x.pdf", "y.pdf")
        self.write("c.pdf", PDF)
        self.step("c.pdf", asks=True)
        ((_pid, lost, _text),) = self.found
        self.assertEqual((len(lost), lost.uncopied, lost.bare, lost.rest), (2, 2, 2, False))
        self.g._overdue()
        self.assertEqual(len(self.found), 1)                   # nada nuevo
        self.late("z.pdf")
        with mock.patch.object(r, "REST_S", 60.0), mock.patch.object(r, "SAID_S", 60.0):
            self.g._overdue()
            self.assertEqual(len(self.found), 1)               # aún sigue: se dice de una vez
        with mock.patch.object(r, "REST_S", 0.0):
            for _ in range(3):
                self.g._overdue()
        self.assertEqual(len(self.found), 2)
        _pid, lost, _text = self.found[1]
        self.assertEqual((list(lost), lost.bare, lost.rest, lost.job), ([], 3, True, self.found[0][1].job))

    def test_everything_is_read_before_it_starts(self):
        order = []
        self.g.burst.turn = lambda on: order.append(("turn", on))
        self.g.disp = types.SimpleNamespace(start=lambda name: order.append(("thread", name)))
        with mock.patch.object(gate, "who", side_effect=lambda pid: order.append(("who", pid))), \
                mock.patch.object(r.threading, "Thread"):
            self.g.start()
        self.assertEqual(order, [("who", os.getpid()), ("thread", "arx-gate-burst"), ("turn", True)])


class WhoWorksLikeThat(unittest.TestCase):
    def ask(self, exe, cmdline="", cgroup="0::/user.slice\n", package=True, clean=True):
        k = r.Known(package=lambda pid, exe: package)
        texts = {"/proc/9/cgroup": cgroup, "/proc/9/cmdline": cmdline}
        with mock.patch.object(r.os, "readlink", return_value=exe), mock.patch.object(gate, "_arx_proc", return_value=None), \
                mock.patch.object(r, "open", create=True, side_effect=lambda p, *a, **kw: mock.mock_open(read_data=texts[p])()), \
                mock.patch.object(r.fusefence, "stat_proc_exe", return_value=os.stat(__file__)), mock.patch.object(r, "clean", return_value=clean):
            k(9)
            for t in threading.enumerate():
                if t.name == "arx-gate-burst-pkg":
                    t.join(5)
            return k(9)

    def test_git_but_not_when_it_clears(self):
        self.assertTrue(self.ask("/usr/bin/git", "git\0checkout\0otra"))
        self.assertFalse(self.ask("/usr/bin/git", "git\0clean\0-fdx"))
        self.assertFalse(self.ask("/home/a/git", "git\0checkout\0otra", package=False))
        self.assertFalse(self.ask("/usr/bin/git", "git\0checkout\0otra", clean=False))

    def test_a_database_of_a_package_as_a_service(self):
        exe = "/usr/lib/postgresql/16/bin/" + r.DATABASES[0] if isinstance(r.DATABASES, (tuple, list)) else \
            "/usr/bin/" + sorted(r.DATABASES)[0]
        self.assertTrue(self.ask(exe, cgroup="0::/system.slice/bd.service\n"))
        self.assertFalse(self.ask(exe, cgroup="0::/user.slice/user-1000.slice\n"))

    def test_git_is_known_before_it_runs(self):
        k = r.Known(package=lambda pid, exe: True)
        k.prepare((sys.executable, "/no/existe"))
        self.assertEqual(list(k.cache.values()), [True])


class WhatIsSetApart(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.d / "st")})
        p.start()
        self.addCleanup(p.stop)
        self.f = firstcopy.First({}, types.SimpleNamespace(fanotify_mark=lambda *a: 0), 9, lambda *a: None)
        os.makedirs(firstcopy.top(), exist_ok=True)
        self.p = self.d / "a.pdf"
        self.p.write_bytes(PDF)

    def suspect(self, start=5):
        return self.f.burst(os.getpid(), start, None)

    def saved(self):
        end = time.monotonic() + 10
        while time.monotonic() < end and not firstcopy.rows():
            time.sleep(0.01)
        return [Path(m["src"]).read_bytes() for m in firstcopy.rows().get(str(self.p), [])]

    def test_open_it_does_not_matter_that_it_goes(self):
        s = self.suspect()
        self.assertTrue(self.f.going(os.open(self.p, os.O_RDONLY), str(self.p), os.getpid(), s))
        self.p.unlink()
        self.assertEqual(self.saved(), [PDF])
        self.assertIsNotNone(self.f.was(str(self.p)))

    @unittest.skipUnless(hasattr(os, "O_TMPFILE"), "O_TMPFILE: Linux")
    def test_what_is_about_to_be_cut(self):
        s = self.suspect()
        fd = os.open(self.p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertTrue(self.f.cut(fd, str(self.p), os.getpid(), s, time.monotonic() + 5))
        os.truncate(self.p, 0)
        self.assertEqual(self.saved(), [PDF])

    @unittest.skipUnless(hasattr(os, "O_TMPFILE"), "O_TMPFILE: Linux")
    def test_no_time_left_nothing_is_half_kept(self):
        s = self.suspect()
        fd = os.open(self.p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertFalse(self.f.cut(fd, str(self.p), os.getpid(), s, 0.0))
        self.assertEqual((self.f.held, firstcopy.rows()), (0, {}))

    @unittest.skipUnless(hasattr(os, "O_TMPFILE"), "O_TMPFILE: Linux")
    def test_without_a_thread_nothing_is_lost_or_counted_twice(self):
        s = self.suspect()
        fd = os.open(self.p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.f.thread = None
        with mock.patch.object(firstcopy.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            self.assertFalse(self.f.cut(fd, str(self.p), os.getpid(), s, time.monotonic() + 5))
            self.assertFalse(self.f.going(fd, str(self.p), os.getpid(), s))
        os.fstat(fd)                                           # sigue siendo de quien llama
        self.assertEqual((self.f.held, self.f.counts["error"], self.f.jobs.qsize()), (0, 2, 0))
        self.assertTrue(self.f.cut(fd, str(self.p), os.getpid(), s, time.monotonic() + 5))
        self.assertEqual(self.saved(), [PDF])


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "con el núcleo: administrador")
class WithTheKernel(unittest.TestCase):
    """Los programas cargados, y un proceso que reescribe documentos que ya estaban."""

    @classmethod
    def setUpClass(cls):
        ok, why = r.available()
        if not ok:
            raise unittest.SkipTest(why)
        cls.d = Path(tempfile.mkdtemp(dir="/var/lib"))
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        cls.burst = r.Burst(gate=1)                            # el gate es otro: también se mira lo de esta prueba
        cls.addClassCleanup(cls.burst.close)

    def setUp(self):
        self.seen, self.asks, self.runs = [], [], set()

    def begin(self, answer, n=8, slow=0.0, end=False):
        self.burst.turn(False)
        for i in range(n):                                     # sin mirar quién los creó: son de antes
            (self.d / f"{i}.pdf").write_bytes(PDF)
        for name, key, size in (("made", 16, 16), ("seen", 4, r.SEEN.size)):       # ni lo que ya esperaran los hijos de este proceso
            for k in list(r.b.map_items(self.burst.fds[name], key, size, 8192)):
                r.b.map_delete(self.burst.fds[name], k)
        self.asks.clear()
        self.keeps = []
        g = r.BurstGate(self.burst, _First(), known=lambda pid: False)
        g.set_roots([str(self.d)])

        def record(raw):
            rec = r.parse(raw)
            self.seen.append(rec["rel"])
            self.runs.add(rec["runs"])
            if rec["keeps"]:
                self.keeps.append(rec["rel"])
            if rec["asks"]:
                self.asks.append(rec["rel"])
                if end:
                    os.kill(rec["pid"], signal.SIGKILL)
                time.sleep(slow)
                if answer:
                    self.burst.answer(rec["at"], answer)
        g.disp.on(r.KIND_BURST, record)
        g.disp.start("arx-test-burst")
        self.addCleanup(g.disp.stop)
        self.burst.turn(True)
        return g

    def child(self, code):
        q = subprocess.run([sys.executable, "-c", "import os,sys,time\nd=sys.argv[1]\n" + code, str(self.d)],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(q.returncode, 0, q.stderr)
        time.sleep(0.2)
        return q.stdout

    def test_the_third_one_asks(self):
        self.begin(r.CLEAR)
        self.child("for i in range(8): open(f'{d}/{i}.pdf','wb').write(b'%PDF')")
        self.assertEqual(self.asks, [b"2.pdf"])

    def test_what_program_it_is_comes_with_it(self):
        self.begin(r.CLEAR)
        self.child("for i in range(8): open(f'{d}/{i}.pdf','wb').write(b'%PDF')")
        self.assertEqual(self.runs, {r.kshield.exe_key_of(sys.executable)})

    def test_someone_known_does_not_ask_again(self):
        self.begin(r.KNOWN)
        self.child("for k in range(20):\n for i in range(8): open(f'{d}/{i}.pdf','ab').write(b'x')")
        self.assertEqual(self.asks, [b"2.pdf"])

    def test_what_nobody_asks_for(self):
        self.begin(r.CLEAR)
        self.child("for i in range(8): open(f'{d}/{i}.pdf','rb').read()\n"
                   "for i in range(20): open(f'{d}/n{i}.pdf','wb').write(b'x')\n"
                   "for i in range(20): open(f'{d}/n{i}.pdf','wb').write(b'y')\n"
                   "for i in range(20): os.unlink(f'{d}/n{i}.pdf')\n"
                   "for i in range(9): open(f'{d}/0.pdf','ab').write(b'y')")
        self.assertEqual(self.asks, [])

    def test_the_ones_that_go_away_ask_too(self):
        for code in ("os.unlink(f'{d}/{i}.pdf')", "(open(f'{d}/t{i}','wb').write(b'x'), os.rename(f'{d}/t{i}', f'{d}/{i}.pdf'))",
                     "os.truncate(f'{d}/{i}.pdf', 0)"):
            g = self.begin(r.CLEAR)
            self.child(f"for i in range(8): {code}")
            g.disp.stop()
            self.assertEqual(self.asks, [b"2.pdf"], code)

    def test_without_an_answer_it_goes_on_by_itself(self):
        g, late = self.begin(None), self.burst.late()
        out = self.child("t=time.monotonic()\nfor k in range(30):\n for i in range(8): open(f'{d}/{i}.pdf','ab').write(b'x')\n"
                         "print(time.monotonic()-t)")
        self.assertLess(float(out), 2.0)
        self.assertLessEqual(len(self.asks), r.MISSES + 1)
        self.assertGreaterEqual(self.burst.late() - late, r.MISSES)
        g.disp.stop()                                          # y sin nadie detrás, ni eso
        self.burst.turn(False)
        late, took = self.burst.late(), []
        for _ in range(3):                                     # el reloj de una máquina cargada: la mejor de tres
            took.append(float(self.child(
                "t=time.monotonic()\nfor i in range(8): open(f'{d}/{i}.pdf','wb').write(b'x')\nprint(time.monotonic()-t)")))
        self.assertEqual(self.burst.late(), late)              # ningún plazo agotado
        self.assertLess(min(took), r.WAIT_MS / 1000)

    def test_who_is_ended_does_not_wait_it_out(self):
        """Ni gasta un plazo ni llega a abrir. Con la máquina cargada el final puede llegar tarde: vale una de tres."""
        late = []
        for _ in range(r.MISSES):
            g, before = self.begin(None, end=True), self.burst.late()
            q = subprocess.run([sys.executable, "-c", "import sys\nfor i in range(8): open(f'{sys.argv[1]}/{i}.pdf','wb')", str(self.d)],
                               capture_output=True, timeout=30)
            g.disp.stop()
            self.assertEqual(q.returncode, -signal.SIGKILL, q.stderr)
            self.assertEqual(self.asks, [b"2.pdf"])
            self.assertEqual((self.d / "3.pdf").read_bytes(), PDF)
            late.append(self.burst.late() - before)
            if not late[-1]:
                self.assertEqual((self.d / "2.pdf").read_bytes(), PDF)
                return
        self.fail(f"plazos agotados: {late}")

    def test_what_one_waits_in_a_while_has_a_top(self):
        """Pasado el tope sigue sin esperar, y lo suyo se sigue diciendo."""
        n = 240
        for code in (f"for i in range({n}): os.unlink(f'{{d}}/{{i}}.pdf')",
                     f"for i in range({n}): open(f'{{d}}/{{i}}.t','wb').write(b'x'); os.rename(f'{{d}}/{{i}}.t', f'{{d}}/{{i}}.pdf')"):
            g = self.begin(r.WATCH, n, slow=0.015)
            out = self.child("t=time.monotonic()\n" + code + "\nprint(time.monotonic()-t)")
            g.disp.stop()
            self.assertLess(float(out), r.SPENT_MS / 1000 + 0.6, code)
            self.assertLess(len(self.asks), n // 2, code)
            self.assertGreater(len(self.keeps), n // 4, code)

    def test_the_top_is_not_for_who_already_lost_something(self):
        n = 130
        g = self.begin(r.WATCH_LOSS, n, slow=0.015)
        self.child(f"for i in range({n}): os.unlink(f'{{d}}/{{i}}.pdf')")
        g.disp.stop()
        self.assertGreater(len(self.asks), n * 3 // 4)

    def test_what_the_children_of_one_wait_together_has_a_top(self):
        n = 120
        g = self.begin(r.WATCH, n, slow=0.02)
        out = self.child(f"t=time.monotonic()\nfor i in range({n}):\n p=os.fork()\n if not p:\n  os.unlink(f'{{d}}/{{i}}.pdf'); os._exit(0)\n"
                         " os.waitpid(p,0)\nprint(time.monotonic()-t)")
        g.disp.stop()
        self.assertLess(float(out), r.SPENT_MS / 1000 + 1.0)
        self.assertLess(len(self.asks), n * 3 // 4)


class WhatThisKernelHas(unittest.TestCase):
    """El programa se escribe con lo que el núcleo tiene; si aun así pide otra forma, la segunda dice cuál es."""

    def loaded(self, cedes, refused=()):
        tried = []

        def load(insns, target, name, **kw):
            whole = insns == b"whole"
            tried.append((whole, kw["variant"]))
            if whole in refused:
                raise r.b.BpfError(22, "no")
            return 50, ""

        off = {"cedes": cedes, "hooks": dict.fromkeys(r.HOOKS, 7)}
        with mock.patch.object(r.b, "kernel_btf"), \
                mock.patch.object(r, "offsets", return_value=off), mock.patch.object(r.b, "map_create", return_value=40), \
                mock.patch.object(r.b, "map_update"), mock.patch.object(r.bpfring, "Ring", return_value=mock.Mock(fd=41, lost_fd=42)), \
                mock.patch.object(r, "program", lambda h, o, f, c, **_: b"whole" if c else b"less"), \
                mock.patch.object(r.b, "prog_load", load), mock.patch.object(r.b, "attach", return_value=60), \
                mock.patch.object(r.Burst, "close"):
            r.Burst(gate=1)
        return tried

    def test_without_the_helper_it_is_not_asked_for(self):
        self.assertEqual(set(self.loaded(False)), {(False, b"nocede")})

    def test_with_it_and_when_it_is_refused(self):
        self.assertEqual({v for _, v in self.loaded(True)}, {b""})
        tried = self.loaded(True, refused=(True,))
        self.assertEqual((tried[0], set(tried[1:])), ((True, b""), {(False, b"nocede")}))


class WhatTheGateDoes(unittest.TestCase):
    """Quien dejó ilegibles varios ficheros, visto por rushguard: qué se dice de él y si se le para."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        g = self.g = gate.Gate.__new__(gate.Gate)
        g.stopped_pids, g.destroyed, g.queue, g.written = set(), {}, collections.deque(), threading.Event()
        g.counts = collections.Counter()
        g._halt, g._stop_spawner = mock.Mock(return_value=True), mock.Mock(return_value=None)
        self.w = {"kind": "session", "unit": None, "cgroup": "/user.slice/x"}
        self.start = 5
        for by in (ransomware._touched, ransomware._touched_by, ransomware._touched_near):
            self.addCleanup(by.clear)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.d / "estado")}),
                  mock.patch.object(gate, "who", lambda pid: self.w), mock.patch.object(gate, "_arx_proc", return_value=None),
                  mock.patch.object(gate, "_start_of", lambda pid, *a: self.start), mock.patch.object(gate, "_ended", return_value=False),
                  mock.patch.object(gate, "_protected", return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.files = [str(self.d / f"{i}.txt") for i in range(3)]
        for f in self.files:
            Path(f).write_bytes(b"x")

    def found(self, text=False):
        self.g._rush_found(4000000, [(f, 4000000) for f in self.files], text)

    def test_who_already_ended_is_told_and_nobody_is_stopped(self):
        self.start = None
        self.found()
        (e,) = self.g.queue
        self.assertEqual((e["gone"], e["stopped"], e["paths"], e["owner"]), (True, False, self.files, os.getuid()))
        self.g._halt.assert_not_called()
        self.g._stop_spawner.assert_not_called()
        f = gate._bait_finding(e)
        self.assertEqual((f["kind"], f["sev"], f["harm"]), ("data_destruction", "high", False))
        self.assertNotIn("pid", f["target"])
        self.assertIn("3 ", f["detail"])

    def lost(self, job="a", rest=False, files=None, **more):
        now = time.time_ns()
        return r.Lost([{"path": f, "pid": 4000000 + i, "at": now + i, "exe": "/usr/bin/rm"} for i, f in enumerate(files or self.files)],
                      (40, job), rest, **more)

    def asked(self, how, lost=None, by=None):
        """Con un trabajo del que quizá esté todo guardado, y lo que se averigua de él. → lo último que se dijo."""
        jobs = types.SimpleNamespace(doubt=lambda files, pid: True, settled=mock.Mock(return_value=(how, "/usr/bin/gpg")))
        self.g.burst = types.SimpleNamespace(jobs=jobs)
        self.g.written.clear()
        with mock.patch.object(gate, "_launcher", return_value=by):
            self.g._rush_found(4000000, lost or self.lost(), True)
            self.assertTrue(self.g.written.wait(5))
        return self.g.queue[-1]

    def test_a_job_that_is_all_kept_is_told_once_and_goes_on(self):
        e = self.asked("saved")
        f = gate._bait_finding(e)
        self.g._halt.assert_not_called()
        self.assertEqual((f["kind"], f["sev"], f["harm"], f["target"]["since"]), ("data_destruction", "med", False, e["since"]))
        self.assertIn("/usr/bin/gpg", f["detail"])
        more = [str(self.d / f"n{i}.txt") for i in range(3)]
        for lost in (self.lost(files=more[:2]), self.lost(files=more[1:], rest=True)):
            self.assertIsNone(gate._bait_finding(self.asked("saved", lost)))      # el mismo trabajo: solo crece su lista
        self.assertEqual(ransomware.touched(f["target"]["touched"])["paths"], self.files + more)
        self.assertIsNotNone(gate._bait_finding(self.asked("saved", self.lost("b"))))
        self.g._halt.assert_not_called()

    def test_how_many_went_without_a_copy(self):
        e = self.asked("saved", self.lost(uncopied=1, bare=7))
        f = gate._bait_finding(e)
        self.assertIn("una copia de 2 de ellos", f["detail"])
        self.assertIn("2 de ellos justo antes; de los otros 1", f["why"])
        self.assertIn("Y 7 más se fueron sin copia", f["why"])
        ref = f["target"]["touched"]
        self.assertEqual(ransomware.touched(ref)["bare"], 7)
        ransomware._touched[ref]["grew"] -= 60
        self.g._rush_found(4000000, r.Lost([], (40, "a"), True, 0, 9), True)
        e = self.g.queue[-1]
        self.assertEqual((e["paths"], e["bare"], gate._bait_finding(e)), ([], 9, None))      # el mismo aviso, puesto al día
        got = ransomware.touched(ref)
        self.assertEqual((got["bare"], got["paths"]), (9, self.files))
        self.assertLess(time.time() - got["grew"], 30)
        for n, says in ((0, "la versión que tenía cada uno"), (3, "no hay copia de justo antes")):
            why = gate._bait_finding(self.asked("saved", self.lost(f"n{n}", uncopied=n)))["why"]
            self.assertIn(says, why)
            self.assertNotIn("más se fueron", why)

    def test_what_is_not_known_is_not_said_to_have_ended(self):
        f = gate._bait_finding(self.asked("unknown", self.lost("b")))
        self.start = None
        self.found()
        ended = gate._bait_finding(self.g.queue[-1])
        self.assertNotIn("averiguar", ended["why"])
        self.assertIn("qué programa los escribe", f["why"])
        self.assertNotEqual(ended["detail"], f["detail"])

    def test_a_job_that_is_not_all_kept_is_stopped(self):
        self.start = None                                      # quien borró este ya acabó: queda quien los lanza
        by = {"pid": 40, "start": 3, "uids": [str(os.getuid())] * 4}
        self.g._stop_spawner.return_value = {"pid": 40, "start": 3, "exe": "/opt/x"}
        e = self.asked("stop", by=by)
        self.assertEqual((e["pid"], e["stopped"], e.get("gone"), self.g._stop_spawner.call_args.kwargs), (40, True, None, {"by": by}))
        f = gate._bait_finding(e)
        self.assertEqual((f["kind"], f["target"]["pid"], f["target"]["since"]), ("ransomware", 40, e["since"]))
        self.assertEqual(ransomware.touched(f["target"]["touched"])["paths"], self.files)
        self.g._stop_spawner.reset_mock()
        self.assertTrue(self.asked("unknown", self.lost("b"), by)["gone"])        # guardado, y no queda nadie escribiendo
        e = self.asked("unknown", self.lost("b"), by)                             # y se dice una vez
        self.assertEqual((e.get("gone"), gate._bait_finding(e)), (None, None))
        self.g._stop_spawner.assert_not_called()

    def test_who_launched_one_that_already_ended(self):
        """Lo dice lo que apuntó el núcleo, si quien tiene ahora ese número ya corría entonces."""
        lost = self.lost()
        for f in lost.files:
            f.update(parent=40, kin=1, boot=1000.0)
        real_open, real_stat = open, os.stat

        def opened(p, *a, **k):
            if str(p).startswith("/proc/4000002/"):
                raise FileNotFoundError(p)
            return real_open(p, *a, **k)
        with mock.patch.object(gate, "open", create=True, side_effect=opened), \
                mock.patch.object(gate.os, "stat", side_effect=lambda p, *a, **k: real_stat("/" if p == "/proc/40" else p, *a, **k)):
            self.start = 900 * os.sysconf("SC_CLK_TCK")
            self.assertEqual(gate._launcher(4000002, lost), {"pid": 40, "start": self.start, "uids": ["0"]})
            self.start = 1100 * os.sysconf("SC_CLK_TCK")       # otro, que llegó después
            self.assertIsNone(gate._launcher(4000002, lost))
            self.assertIsNone(gate._launcher(4000002))

    def test_without_an_owner_it_is_told_and_nobody_is_stopped(self):
        for f in self.files:
            os.unlink(f)
        self.files = [f"{f}/no/esta" for f in self.files]
        real_open, real_link = open, os.readlink
        with mock.patch.object(gate, "open", create=True, side_effect=lambda p, *a, **k: real_open(p, *a, **k) if not str(p).startswith(
                    "/proc/4000000/") else mock.mock_open(read_data="Uid:\t0\t0\t0\t0\n")()), \
                mock.patch.object(gate.os, "readlink", side_effect=lambda p, *a, **k: "/usr/bin/x" if str(p).startswith("/proc/4000000/")
                                  else real_link(p, *a, **k)):
            self.found()
        (e,) = self.g.queue
        self.assertEqual((e["gone"], e["owner"], e["stopped"], e["unsure"]), (True, None, False, "owner"))
        self.assertIn("de quién eran", gate._bait_finding(e)["why"])
        self.g._halt.assert_not_called()

    def test_the_list_is_the_one_of_the_watcher(self):
        """El vigía ya lo había visto, por el proceso o por su sesión: una lista, y sigue siendo la suya."""
        now = time.time()
        for keys, who in (({"pid:4000000"}, {"unit": "x.service", "cgroup": "/system.slice/x.service"}),
                          ({"cg:/u/session-3.scope"}, {"unit": "session-3.scope", "cgroup": "/u/session-3.scope"})):
            ref = ransomware.start_touched(keys, now - 3, ["/srv/visto"])
            e = {"at": now, "intent": "destroy", "gone": True, "pid": 4000000, "path": self.files[0], "paths": self.files, "who": who,
                 "since": now - 1, "job": "rush:1"}
            t = gate._bait_finding(e)["target"]
            self.assertEqual((t["touched"], ransomware.touched(ref)["paths"]), (ref, ["/srv/visto", *self.files]))
            for by in (ransomware._touched, ransomware._touched_by, ransomware._touched_near):
                by.clear()

    def test_a_session_does_not_fill_the_list(self):
        """Primero lo vio el gate: lo demás que escriba esa sesión no es del caso, hasta que lo diga el vigía."""
        now, cg = time.time(), "/u/session-3.scope"
        e = {"at": now, "intent": "destroy", "gone": True, "pid": 7, "path": self.files[0], "paths": self.files, "who": {"cgroup": cg},
             "since": now - 1, "job": "rush:1"}
        ref = gate._bait_finding(e)["target"]["touched"]
        ransomware.note_touched(f"cg:{cg}", "/srv/otra")
        self.assertEqual(ransomware.touched(ref)["paths"], self.files)
        self.assertEqual(ransomware.start_touched({f"cg:{cg}"}, now, ["/srv/mas"]), ref)
        ransomware.note_touched(f"cg:{cg}", "/srv/otra")
        ransomware.flush_touched()
        self.assertEqual(ransomware.touched(ref)["paths"], [*self.files, "/srv/mas", "/srv/otra"])

    def test_the_owner_comes_from_the_folder_if_they_have_another_name(self):
        self.start = None
        for f in self.files:
            os.unlink(f)
        self.found()
        self.assertEqual(self.g.queue[0]["owner"], os.getuid())

    def test_an_order_typed_in_a_session_is_not_stopped(self):
        real_open, real_link = open, os.readlink
        with mock.patch.object(gate, "by_hand", return_value=True), \
                mock.patch.object(gate, "open", create=True, side_effect=lambda p, *a, **k: real_open(p, *a, **k) if not str(p).startswith(
                    "/proc/4000000/") else mock.mock_open(read_data="Uid:\t{0}\t{0}\t{0}\t{0}\n".format(os.getuid()))()), \
                mock.patch.object(gate.os, "readlink", side_effect=lambda p, *a, **k: "/usr/bin/x" if str(p).startswith("/proc/4000000/")
                                  else real_link(p, *a, **k)):
            self.found(text=True)
            self.assertTrue(self.g.written.wait(5))
        (e,) = self.g.queue
        self.assertEqual((e.get("own"), e["stopped"]), (True, False))
        self.g._halt.assert_not_called()
        f = gate._bait_finding(e)
        self.assertEqual((f["kind"], f["sev"], f["harm"]), ("data_destruction", "med", False))

    def test_a_known_writer_goes_on_with_who_launched_it(self):
        """Se paró a los dos: se sueltan los dos, cada uno si sigue siendo el mismo."""
        child, parent = {"pid": 501, "exe": "/opt/x", "start": 7}, {"pid": 500, "exe": "/opt/run", "start": 5}
        e = {"action": "bait", "intent": "destroy", "path": self.files[0], "paths": self.files, "stopped": True, "who": self.w, **child}
        self.addCleanup(ransomware._baited.clear)
        for rec, births, freed in (({**e, "parent": parent}, {501: 7, 500: 5}, {501: 7, 500: 5}),
                                   ({**e, "parent": parent}, {501: 8, 500: 5}, {500: 5}),
                                   ({**e, "parent": parent}, {501: 7, 500: 6}, {501: 7}),
                                   ({**e, "parent": parent}, {501: 7}, {501: 7}),
                                   ({**e, "parent": parent}, {}, {}), (e, {501: 7}, {501: 7}), (e, {501: 8}, {})):
            order = []
            with mock.patch.object(gate, "_start_of", births.get), mock.patch.object(response, "_learned_exception", return_value=True), \
                    mock.patch.object(kbrake, "request_thaw", lambda pids, starts: order.append((set(pids), starts))), \
                    mock.patch.object(gate, "_sigcont", lambda pid, birth: order.append((pid, birth))):
                self.assertIsNone(gate._bait_finding(rec))
            self.assertEqual(order[:1], [(set(freed), {str(p): s for p, s in freed.items()})] if freed else [])
            self.assertEqual(sorted(order[1:]), sorted(freed.items()))

    def test_the_burst_guard_is_tried_again(self):
        now = [100.0]
        g = self.g
        g.cfg, g.root, g.burst, g.first = {}, None, None, types.SimpleNamespace(on=lambda: True, roots=[])
        tries = []

        def later(*a, **k):
            tries.append(now[0])
            return types.SimpleNamespace(start=mock.Mock(side_effect=RuntimeError("can't start new thread")))
        with mock.patch.object(gate.threading, "Thread", later), mock.patch.object(gate, "ransomware_on", return_value=True), \
                mock.patch.object(gate.time, "monotonic", lambda: now[0]), mock.patch("builtins.print") as said:
            g.burst_sync()
            g.burst_sync()
            now[0] += gate.BURST_AGAIN_S
            g.burst_sync()
            now[0] += gate.BURST_AGAIN_S
            g.burst_sync()
            now[0] += gate.BURST_AGAIN_S
            g.burst_sync()
        self.assertEqual(tries, [100.0, 100.0 + gate.BURST_AGAIN_S, 100.0 + 3 * gate.BURST_AGAIN_S])
        self.assertEqual(said.call_count, 1)
        self.assertIn("RuntimeError", g.burst_why)


class WhoseJobItIs(unittest.TestCase):
    """rushjob: si de lo que cambió hay copia, y si lo escribe un programa de un paquete."""

    GPG = {"pid": 60, "exe": "/usr/bin/gpg", "key": None, "sys": True, "code": False}
    RM = {"pid": 61, "exe": "/usr/bin/rm", "key": None, "sys": True, "code": False}

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.first = _First()
        self.packed = lambda exe: exe.startswith("/usr/")
        self.j = rushjob.Jobs(self.first, lambda: [str(self.d)], lambda pid, exe: self.packed(exe))
        self.procs = {60: self.GPG, 61: self.RM}
        nobody = {"exe": None, "key": None, "sys": False, "code": False}
        for p in (mock.patch.object(self.j, "who", lambda pid: self.procs.get(pid, {**nobody, "pid": pid})),
                  mock.patch.object(rushjob, "COPY_S", 0.1), mock.patch.object(rushjob, "LAUNCH_S", 0.3),
                  mock.patch.object(rushjob.fusefence, "safe_stat", lambda p: os.stat(p if p.startswith(str(self.d)) else __file__))):
            p.start()
            self.addCleanup(p.stop)

    def job(self, n=3, pid=60, kept=True, **more):
        """`n` ficheros sustituidos por lo que escribió `pid`, guardados antes."""
        files = []
        for i in range(n):
            p = self.d / f"{i}.csv.gpg"
            p.write_bytes(junk(5000))
            if pid is not None:
                with open(p, "rb") as g:
                    self.j.wrote(g.fileno(), str(p), pid)
            path = str(self.d / f"{i}.csv")
            self.first.ends[path] = kept
            files.append({"path": path, "near": str(p), "tried": True, "kept": None, "fail": False, "pid": 61, "exe": None, "runs": None,
                          "at": i, **more})
        return files

    def test_all_kept_and_from_a_package(self):
        files = self.job()
        files[0].update(tried=False, near=None)                # el primero no se llegó a guardar: no es motivo para parar
        self.assertTrue(self.j.doubt(files, 61))
        self.assertEqual(self.j.settled(files, [61]), ("saved", "/usr/bin/gpg"))

    def test_one_that_was_not_kept(self):
        files = self.job()
        self.first.ends[files[1]["path"]] = False
        self.assertFalse(self.j.doubt(files, 61))              # no hace falta preguntar nada
        self.assertEqual(self.j.settled(files, [61])[0], "stop")
        self.first.ends[files[1]["path"]] = None               # sin saberse aún, se espera un poco
        self.assertTrue(self.j.doubt(files, 61))
        self.assertEqual(self.j.settled(files, [61])[0], "stop")

    def test_a_program_that_is_not_as_installed(self):
        for change in ({"exe": "/home/a/gpg", "sys": False}, {"sys": False}, {"exe": "/usr/bin/python3.12", "code": True}):
            self.procs[60] = {**self.GPG, **change}
            files = self.job()
            self.assertFalse(self.j.doubt(files, 61), change)
            self.assertEqual(self.j.settled(files, [61])[0], "stop", change)
        self.procs[60] = self.GPG
        for exe in ("/usr/bin/gpg", "/usr/bin/rm"):            # el que escribe, o el que borra
            self.j.sealed.clear()
            self.packed = lambda e, bad=exe: e != bad
            self.assertEqual(self.j.settled(self.job(), [61])[0], "stop", exe)

    def test_what_a_child_was_running_is_said_by_the_kernel(self):
        """La ruta sola no basta: en otro espacio de montajes lleva a otro fichero."""
        with mock.patch.object(rushjob.kshield, "exe_key_of", lambda exe: b"rm"):
            for runs, how in ((b"rm", "saved"), (b"otro", "stop"), (None, "stop")):
                self.assertEqual(self.j.settled(self.job(exe="/usr/bin/rm", runs=runs), [61])[0], how, runs)

    def test_a_program_that_changes_while_it_is_looked_at(self):
        p = self.d / "gpg"
        p.write_bytes(b"1")
        os.utime(p, (0, 0))     # la hora de los ficheros avanza a saltos de unos ms
        for package, good in ((lambda pid, exe: p.write_bytes(b"123"), False), (lambda pid, exe: True, True)):
            self.j.package = package
            self.assertEqual(self.j._sealed(60, str(p)), good)

    def test_who_wrote_it_had_ended(self):
        """Lo abrió la shell para él (`openssl … > x.enc`): se mira a los que lanza."""
        files = self.job(pid=None)
        self.assertTrue(self.j.doubt(files, 61))
        self.assertEqual(self.j.settled(files, [61])[0], "unknown")               # y ya no queda nadie
        kids = iter(range(70, 10000))

        def launched(parents, at=[0]):
            pid = next(kids)
            self.procs[pid] = {**self.GPG, "pid": pid, "exe": exe, "sys": exe.startswith("/usr/")}
            p = self.d / f"{pid}.csv.enc"
            p.write_bytes(junk(5000))
            with self.j.lock:
                self.j.closed.append((time.monotonic(), str(p), {"pid": pid, "exe": None, "key": None, "sys": False, "code": False}))
            return [pid]
        for exe, how in (("/usr/bin/openssl", "saved"), ("/opt/x", "stop")):
            with mock.patch.object(self.j, "_kids", launched):
                self.assertEqual(self.j.settled(files, [61])[0], how)

    def test_few_are_left_or_each_one_takes_long(self):
        """Al acabar el plazo se decide con lo que se vio."""
        ends = {"exe": None, "key": None, "sys": False, "code": False}

        def end(pid, who):
            p = self.d / f"{pid}.csv.enc"
            p.write_bytes(junk(5000))
            with self.j.lock:
                self.j.closed.append((time.monotonic(), str(p), {**ends, "pid": pid, **who}))
        good, bad = {"exe": "/usr/bin/openssl", "sys": True}, {"exe": "/opt/x"}
        shell = {"exe": "/usr/bin/bash", "sys": True, "code": True}
        for name, known, seen, writes, how in (
                ("queda uno", 0, good, {}, "saved"), ("queda uno, de otro", 0, bad, {}, "stop"),
                ("queda uno, que no se vio", 0, None, {}, "unknown"), ("queda uno, lo escribe un guion", 0, None, shell, "stop"),
                ("de once se supo, y queda uno", 11, None, {}, "saved")):
            with self.subTest(name):
                self.j.closed.clear()
                files = self.job(known + 1 if known else 3, pid=None)
                files[:known] = self.job(known)                # de estos se vio quién los escribió
                left = iter([80])

                def kids(parents, left=left, seen=seen, writes=writes):
                    for pid in left:
                        if seen:
                            self.procs[pid] = {**self.GPG, "pid": pid, **seen}
                        end(pid, writes)
                        return [pid]
                    return []
                self.procs.pop(80, None)
                with mock.patch.object(self.j, "_kids", kids):
                    self.assertEqual(self.j.settled(files, [61])[0], how)

    def test_one_every_second(self):
        """Tarda más en cada fichero que lo que se espera: uno basta si es de un paquete."""
        files, began, sent = self.job(pid=None), time.monotonic(), []

        def kids(parents):
            if not sent and time.monotonic() - began > 0.15:
                sent.append(81)
                self.procs[81] = {**self.GPG, "pid": 81, "exe": "/usr/bin/openssl"}
                p = self.d / "81.csv.enc"
                p.write_bytes(junk(5000))
                with self.j.lock:
                    self.j.closed.append((time.monotonic(), str(p), {"pid": 81, "exe": None, "key": None, "sys": False, "code": False}))
            return sent
        with mock.patch.object(self.j, "_kids", kids):
            self.assertEqual(self.j.settled(files, [61]), ("saved", "/usr/bin/openssl"))

    def test_another_file_in_the_same_inode(self):
        """El de antes lo escribió un guion y se borró: lo que hay ahora en su inodo no es de él."""
        self.procs[60] = {**self.GPG, "exe": "/usr/bin/python3.12", "code": True}
        files = self.job()
        self.assertFalse(self.j.doubt(files, 61))
        for f in files:
            now = time.time_ns() + 10**9
            os.utime(f["near"], ns=(now, now))
            self.assertIsNone(self.j._writer(f))
        self.assertTrue(self.j.doubt(files, 61))

    def test_who_removed_it_had_ended(self):
        files = self.job()
        for f in files:
            f["pid"] = 99                                      # ya no está, y no se sabe qué era
        self.assertTrue(self.j.doubt(files, 99))
        files[1]["exe"] = "/opt/x"                             # de este sí: lo apuntó el núcleo
        self.assertFalse(self.j.doubt(files, 99))

    def test_one_that_ends_while_it_is_looked_at(self):
        """A medio mirar ya no se puede decir que no sea de un paquete: no se sabe."""
        real, left = os.readlink, []

        def link(p, *a, **k):
            if p != "/proc/60/exe":
                return real(p, *a, **k)
            if not left:
                raise FileNotFoundError(p)
            left.pop()
            return "/usr/bin/openssl"
        j = rushjob.Jobs(self.first, lambda: [str(self.d)], lambda pid, exe: True)
        with mock.patch.object(rushjob.os, "readlink", link), mock.patch.object(rushjob.fusefence, "stat_proc_exe", return_value=None):
            left[:] = [1]
            self.assertEqual((j.who(60)["exe"], len(j.seen)), (None, 0))
            left[:] = [1, 1]                                   # y si sigue ahí, sí
            who = j.who(60)
            self.assertEqual((who["exe"], who["sys"], len(j.seen)), ("/usr/bin/openssl", False, 1))

    def test_only_what_is_in_the_folders(self):
        with open(__file__, "rb") as g:
            self.j.wrote(g.fileno(), __file__, 60)
        self.assertEqual((len(self.j.writers), len(self.j.closed)), (0, 0))


class WhoGaveTheOrder(unittest.TestCase):
    """gate.by_hand, con un /proc de mentira: [(programa, orden, entrada)] de quien se mira hacia arriba."""

    package = staticmethod(lambda pid, exe: "paquete" if exe.startswith("/usr/") else None)

    def ask(self, *chain, away=False, clean=True):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for i, (exe, argv, tty) in enumerate(chain, 10):
            q = d / str(i)
            (q / "fd").mkdir(parents=True)
            (q / "cgroup").write_text("0::/sesion\n" if not (away and i > 10) else "0::/otra\n")
            (q / "cmdline").write_text("\0".join(argv) + "\0")
            (q / "stat").write_text(f"{i} (x y) S {i + 1 if i - 9 < len(chain) else 1} 0")
            os.symlink(exe, q / "exe")
            os.symlink(tty, q / "fd/0")
        with mock.patch.object(r, "clean", return_value=clean):
            return gate.by_hand(10, str(d), self.package)

    def test_only_what_is_typed_in_a_shell(self):
        gpg, shell = ("/usr/bin/gpg", ["gpg", "-c", "a.txt"], "/dev/pts/0"), ("/usr/bin/bash", ["-bash"], "/dev/pts/0")
        self.assertTrue(self.ask(gpg, shell))
        self.assertTrue(self.ask(gpg, ("/usr/bin/find", ["find", ".", "-exec", "gpg"], "/dev/pts/0"), shell))
        for chain in ((gpg,), (gpg, ("/usr/bin/bash", ["bash", "/tmp/x.sh"], "/dev/pts/0"), shell),
                      (gpg, ("/usr/bin/bash", ["bash", "-c", "gpg"], "/dev/pts/0"), shell),
                      (gpg, ("/usr/bin/bash", ["bash"], "/tmp/x.sh")), (("/home/a/gpg", ["gpg"], "/dev/pts/0"), shell),
                      (gpg, ("/tmp/lanza", ["lanza"], "/dev/pts/0"), shell),
                      (("/usr/bin/python3.12", ["python3", "-c", "x"], "/dev/pts/0"), shell),
                      (("/usr/bin/python3.12", ["python3", "/tmp/x.py"], "/dev/pts/0"), shell)):
            self.assertFalse(self.ask(*chain), chain)
        self.assertFalse(self.ask(gpg, shell, away=True))
        self.assertFalse(self.ask(gpg, shell, clean=False))

    def test_no_answer_is_not_a_no(self):
        from arx.modules import provenance
        self.package = mock.Mock(side_effect=provenance.NoAnswer)
        with self.assertRaises(provenance.NoAnswer):
            self.ask(("/usr/bin/gpg", ["gpg"], "/dev/pts/0"), ("/usr/bin/bash", ["-bash"], "/dev/pts/0"))

    def test_the_package_manager_is_asked_only_if_the_rest_says_yes(self):
        self.package = mock.Mock(return_value="paquete")
        gpg, shell = ("/usr/bin/gpg", ["gpg"], "/dev/pts/0"), ("/usr/bin/bash", ["-bash"], "/dev/pts/0")
        for chain in ((("/usr/bin/python3.12", ["python3", "-c", "x"], "/dev/pts/0"), shell), (gpg,),
                      (gpg, ("/usr/bin/bash", ["bash", "/tmp/x.sh"], "/dev/pts/0"), shell)):
            self.assertFalse(self.ask(*chain))
        self.assertFalse(self.ask(gpg, shell, clean=False))
        self.package.assert_not_called()
        self.assertTrue(self.ask(gpg, shell))
        self.assertEqual([exe for (_pid, exe), _k in self.package.call_args_list], [gpg[0], shell[0]])


V1, V2 = "arx-20260101T000000", "arx-20260102T000000"
VG_ID, LV_ID = "abcdefghijklmnopqrstuvwxyz012345", "ZYXWVUTSRQPONMLKJIHGFEDCBA543210"


def _spec(n: str = "7", name: str = V1) -> dict:
    return {"name": snapkeep.dm_name("vg", name), "uuid": "LVM-" + VG_ID + LV_ID[:-1] + n, "pool": "LVM-p-tpool", "id": int(n),
            "size": 8192}


class _DM:
    """Un device-mapper de mentira: {uuid: {dev, name, table, flags}}."""

    def __init__(self):
        self.all, self.n, self.calls = {"LVM-p-tpool": {"dev": os.makedev(253, 1), "name": "vg-p", "table": None, "flags": 0}}, 10, []

    def _one(self, name, uuid, dev):
        for u, d in self.all.items():
            if (uuid and u == uuid) or (name and d["name"] == name) or (dev and d["dev"] == dev):
                return u, d
        raise OSError(errno.ENXIO, "no such device")

    def __call__(self, nr, name="", uuid="", dev=0, flags=0, event=0, count=0, data=b""):
        self.calls.append((nr, flags, event))
        if nr == snapkeep.DM_CREATE:
            self.n += 1
            self.all[uuid] = {"dev": os.makedev(253, self.n), "name": name, "table": None, "flags": 0}
        u, d = self._one(name, uuid, dev)
        if nr == snapkeep.DM_REMOVE:
            del self.all[u]
        elif nr == snapkeep.DM_LOAD:
            d["next"] = bytes(data[40:]).split(b"\0")[0].decode()
        elif nr == snapkeep.DM_TABLE:
            return self._table(d)
        elif nr == snapkeep.DM_SUSPEND and flags & snapkeep.DM_SUSPENDED:
            d["flags"] |= snapkeep.DM_SUSPENDED
        elif nr == snapkeep.DM_SUSPEND:
            d["table"], d["flags"] = d.pop("next", d["table"]), snapkeep.DM_ACTIVE
        b = bytearray(512)
        struct.pack_into("<I", b, 16, 312)
        struct.pack_into("<II", b, 20, 1 if d["table"] else 0, 0)
        struct.pack_into("<I", b, 28, d["flags"])
        struct.pack_into("<Q", b, 40, d["dev"])
        return b

    @staticmethod
    def _table(d):
        """Un tramo por línea; `next` cuenta desde el primero, como en el núcleo."""
        rows = [(d.get("type", "thin"), t) for t in (d["table"] or "").split("\n") if t]
        b, at = bytearray(4096), 312
        struct.pack_into("<I", b, 16, 312)
        struct.pack_into("<I", b, 20, len(rows))
        for kind, said in rows:
            end = at + 40 + len(said) // 8 * 8 + 8
            struct.pack_into("<I", b, at + 20, end - 312)
            struct.pack_into("16s", b, at + 24, kind.encode())
            b[at + 40:at + 40 + len(said)] = said.encode()
            at = end
        return b


class TheOnesArxHasOpen(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.dm, self.h, self.content = _DM(), snapkeep.Held(), False
        real_open, real_dir, real_stat = os.open, os.path.isdir, os.fstat
        self.rdev = {}

        def opened(path, *a, **k):
            if not str(path).startswith("/dev/dm-"):
                return real_open(path, *a, **k)
            fd = real_open(os.devnull, os.O_RDONLY)
            self.rdev[fd] = os.makedev(253, int(path[8:]))
            return fd
        for p in (mock.patch.object(snapkeep, "_dm", self.dm), mock.patch.object(snapkeep.os, "open", opened),
                  mock.patch.object(snapkeep.os, "fstat", lambda fd: types.SimpleNamespace(st_rdev=self.rdev[fd])
                                    if fd in self.rdev else real_stat(fd)),
                  mock.patch.object(snapkeep.os.path, "isdir", lambda x: str(x).startswith("/sys/module/") or real_dir(x)),
                  mock.patch.object(snapkeep, "_by_content", lambda dev: self.content),
                  mock.patch.object(snapkeep, "_left", [False]), mock.patch.object(snapkeep, "_patient", [True]),
                  mock.patch.object(snapkeep, "LVM_LOCKS", os.path.join(self.d, "locks")),
                  mock.patch.object(snapkeep, "WAIT_S", 0.0)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: [self.h._close(k) for k in list(self.h.have)])

    def roots(self, *names, **more):
        return {"/srv": {"back": {"kind": "lvm-thin", "vg": "vg"},
                         "versions": [{"name": n, "id": str(i), "dm": _spec(str(i), n)} for i, n in enumerate(names, 7)], **more}}

    def test_what_has_to_be_open(self):
        z = {"/z": {"back": {"kind": "zfs", "dataset": "p/d", "mount": "/z"}, "versions": [{"name": V1, "id": "3"}, {"name": V2}]},
             "/b": {"back": {"kind": "btrfs"}, "versions": [{"name": V1, "id": "3"}]}}
        got = snapkeep.to_hold({**self.roots(V1, V2, dropping=[V2]), **z})
        self.assertEqual(sorted(k[0] for k in got), ["lvm", "zfs"])
        self.assertEqual(got["zfs", "p/d@" + V1, "3"]["dir"], "/z/.zfs/snapshot")
        self.assertEqual(got["lvm", _spec()["uuid"]]["version"], V1)

    def test_open_and_let_go(self):
        self.assertEqual(self.h.sync(snapkeep.to_hold(self.roots(V1, V2))), [])
        self.assertEqual((len(self.h.have), self.h.missing, len(self.h.devices())), (2, {}, 2))
        self.h.sync(snapkeep.to_hold(self.roots(V1, V2, dropping=[V1])))
        self.assertEqual([k[1] for k in self.h.have], [_spec("8")["uuid"]])
        self.h.free({"kind": "lvm-thin", "vg": "vg"}, V2)
        self.assertEqual(self.h.have, {})
        self.h.sync(snapkeep.to_hold(self.roots(V1)))
        self.h.let_go()
        self.assertEqual(self.h.have, {})
        self.assertNotIn(_spec()["uuid"], self.dm.all)

    def test_letting_go_says_whether_it_could(self):
        self.h.sync(snapkeep.to_hold(self.roots(V1)))
        inside, end = threading.Event(), threading.Event()

        def busy():
            with self.h.lock:
                inside.set()
                end.wait(10)
        t = threading.Thread(target=busy)
        t.start()
        inside.wait(5)
        self.assertFalse(self.h.let_go(0.05))
        self.assertEqual(len(self.h.have), 1)
        with mock.patch.object(snapkeep, "held", self.h), mock.patch.object(snapkeep, "_holding", set()):
            self.assertFalse(snapkeep.let_go(None, 0.1))
            threading.Timer(0.2, end.set).start()              # acaba lo que hacía: aún queda plazo
            self.assertTrue(snapkeep.let_go(None, 5.0))
        t.join(5)
        self.assertNotIn(_spec()["uuid"], self.dm.all)

    def test_an_lvm_command_at_work_is_left_alone(self):
        want = snapkeep.to_hold(self.roots(V1))
        self.h.sync(want)
        one = self.dm.all[_spec()["uuid"]]
        one["flags"] |= snapkeep.DM_SUSPENDED
        os.mkdir(snapkeep.LVM_LOCKS)
        with open(os.path.join(snapkeep.LVM_LOCKS, "V_vg"), "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            with mock.patch.object(snapkeep.time, "sleep"), \
                    mock.patch.object(snapkeep.time, "monotonic", iter(range(0, 9000, 9)).__next__):
                self.assertEqual(self.h.sync(want), [])
                self.assertEqual((one["flags"] & snapkeep.DM_SUSPENDED, len(self.h.have)), (snapkeep.DM_SUSPENDED, 1))
                fcntl.flock(f, fcntl.LOCK_UN)                  # la orden acabó, y la dejó así
                self.h.sync(want)
        self.assertEqual(one["flags"], snapkeep.DM_ACTIVE)

    def test_another_pool_or_another_device_is_told_the_second_time(self):
        self.h.sync(snapkeep.to_hold(self.roots(V1)))
        pool, above = self.dm.all["LVM-p-tpool"], []
        pool.update(table="253:2 253:3 128 0 0", type="thin-pool")
        now = [1000.0]
        with mock.patch.object(snapkeep, "_who_is", lambda n: "LVM-" + n), mock.patch.object(snapkeep, "_above", lambda dev: list(above)), \
                mock.patch.object(snapkeep.time, "monotonic", lambda: now[0]):
            def turn():
                now[0] += self.h.EVERY_S
                return [(d["what"], d["root"]) for d in self.h.look_around()]
            above.append((self.h.devices()[0], "la de Arx"))
            pool["table"] = "253:2 253:3 256 0 0"               # creció
            self.assertEqual([turn(), turn()], [[], []])
            twin = self.dm.all["otra"] = {"dev": os.makedev(253, 90), "name": "otra", "table": "253:1 7", "flags": 0}
            above.append((twin["dev"], "otra"))
            self.assertEqual([turn(), turn(), turn()], [[], [("volume", "/srv")], []])
            pool["table"] = "253:2 253:8 256 0 0"
            self.assertEqual([turn(), turn(), turn()], [[], [("pool", "/srv")], []])
            pool["table"] = "253:2 253:3 256 0 0"               # una sola vuelta no se dice
            above.pop()
            turn()
            pool["table"] = "253:2 253:8 256 0 0"
            self.assertEqual(turn(), [])

    def test_whether_there_is_one_of_zfs(self):
        self.assertFalse(self.h.zfs())
        self.h.have[("zfs", "p/d@x", "3")] = (os.open(os.devnull, os.O_RDONLY), None)
        self.assertTrue(self.h.zfs())

    def test_its_table_is_given_back(self):
        want = snapkeep.to_hold(self.roots(V1))
        self.h.sync(want)
        one = self.dm.all[_spec()["uuid"]]
        self.assertEqual(one["table"], "253:1 7")
        one["table"] = "253:1 9"
        self.assertEqual([s["version"] for s in self.h.sync(want)], [V1])
        self.assertEqual(one["table"], "253:1 7")
        self.assertEqual(self.h.sync(want), [])

    def test_a_new_device_for_the_same_one(self):
        want = snapkeep.to_hold(self.roots(V1))
        self.h.sync(want)
        before = self.h.devices()
        del self.dm.all[_spec()["uuid"]]
        self.h.sync(want)
        self.assertNotEqual(self.h.devices(), before)
        self.assertEqual(len(self.h.have), 1)

    def test_what_cannot_be_opened_is_told_and_tried_again(self):
        want = snapkeep.to_hold(self.roots(V1))
        pool = self.dm.all.pop("LVM-p-tpool")
        self.h.sync(want)
        self.assertEqual([s["why"] for s in self.h.missing.values()], ["thin pool"])
        self.dm.all["LVM-p-tpool"] = pool
        self.h.sync(want)
        self.assertEqual((len(self.h.have), self.h.missing), (1, {}))

    def test_one_left_halfway_goes_on(self):
        spec = _spec()
        snapkeep.dm_on(spec)
        one = self.dm.all[spec["uuid"]]
        one["flags"] |= snapkeep.DM_SUSPENDED
        with mock.patch.object(snapkeep.time, "sleep"), mock.patch.object(snapkeep.time, "monotonic", iter(range(9)).__next__):
            self.assertEqual(snapkeep.dm_on(spec), (one["dev"], False))
        self.assertEqual(one["flags"], snapkeep.DM_ACTIVE)

    def test_the_links_of_the_original_are_not_for_it(self):
        spec = _spec()
        snapkeep.dm_on(spec)
        self.dm.calls.clear()
        snapkeep.dm_on(spec)
        self.assertNotIn(snapkeep.DM_SUSPEND, [c[0] for c in self.dm.calls])
        self.content = True
        snapkeep.dm_on(spec)
        self.assertEqual([c for c in self.dm.calls if c[0] == snapkeep.DM_SUSPEND],
                         [(snapkeep.DM_SUSPEND, snapkeep.DM_SUSPENDED, 0), (snapkeep.DM_SUSPEND, snapkeep.DM_READONLY, snapkeep.DM_QUIET)])
        self.assertEqual(self.dm.all[spec["uuid"]]["flags"], snapkeep.DM_ACTIVE)

    def test_when_to_look(self):
        p = os.path.join(self.d, "recovery.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"roots": self.roots(V1)}, f)
        self.assertTrue(self.h.due(p))
        self.assertFalse(self.h.due(p), "ya hay quien lo mira")
        self.h.renew(p)
        self.assertEqual(len(self.h.have), 1)
        self.assertFalse(self.h.due(p))
        self.h.at -= self.h.EVERY_S
        self.assertTrue(self.h.due(p), "la tabla se repasa")
        with open(p, "w", encoding="utf-8") as f:
            f.write("{")
        self.h.renew(p)
        self.assertEqual(len(self.h.have), 1, "sin poder leerlo, lo que hay se queda")

    def test_the_order_waits_for_the_other_one(self):
        said = [(5, "in use"), (5, "in use"), (0, "")]
        with mock.patch.object(snapkeep, "WAIT_S", 60.0), mock.patch.object(snapkeep.time, "sleep"):
            self.assertTrue(snapkeep.remove(lambda argv: said.pop(0), ["x"], "in use"))
            self.assertFalse(snapkeep.remove(lambda argv: (5, "not found"), ["x"], "in use"))
        self.assertFalse(snapkeep.remove(lambda argv: (5, "in use"), ["x"], "in use"))
        self.assertEqual(snapkeep._patient, [False])

    def test_what_lvs_says_of_each_one(self):
        out = (f"  pool|v-g|po-ol||8192|\n  {V1}|v-g|a-b|7|4096|pool\n  otro|v-g|c-d||4096|\n")
        got = snapkeep.dm_specs(lambda argv, t=0: (0, out), "my-vg")
        self.assertEqual(got, {V1: {"name": "my--vg-arx--20260101T000000", "uuid": "LVM-vgab", "pool": "LVM-vgpool-tpool", "id": 7,
                                    "size": 4096}})
        self.assertEqual(snapkeep.dm_specs(lambda argv, t=0: (5, ""), "vg"), {})


class TheirPlaceInTheMap(unittest.TestCase):
    def test_the_volume_and_the_device(self):
        roots = {"/srv": {"versions": [{"name": V1, "dm": _spec()}, {"name": V2}, {"name": V2, "dm": {"uuid": "LVM-corto"}}]}, "/x": None}
        keys = keepguard.dm_keys(roots, (os.makedev(253, 4),))
        self.assertEqual(len(keys), 2)
        self.assertEqual({k[1] for k in keys}, {keepguard.DM_DEV})
        self.assertEqual(struct.pack("<Q", keys[1][0]) + struct.pack("<I", keys[1][2]), _spec()["uuid"][36:48].encode())
        self.assertEqual(keepguard.dm_keys(None, ()), [])

    def test_they_go_in_before_the_folders(self):
        most = bpflsm.SEC_MAP_SPECS["keep"][2]
        found = {(i, 5, 0): {"path": "/x", "fsid": "f"} for i in range(1, most + 5)}
        found.update({k: {"path": None, "fsid": None} for k in keepguard.dm_keys(None, range(1, 101))})
        fit = keepguard.Roots()._fit(found)
        self.assertEqual(sum(k[1] == keepguard.DM_DEV for k in fit), 100)
        self.assertLessEqual(len(fit) + 2, most)

    def test_what_is_said_when_a_table_came_back(self):
        f = selfprotect.findings([{"action": "self_keep_back", "root": "/srv", "name": V1, "at": 1.0}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "recovery")])
        self.assertIn(V1, f[0]["detail"])

    def test_what_is_said_of_something_odd(self):
        f = selfprotect.findings([{"action": "self_keep_odd", "root": "/srv", "name": V1, "at": 1.0, "what": "volume", "other": "otra"},
                                  {"action": "self_keep_odd", "root": "/srv", "name": "a, b", "at": 1.0, "what": "pool"}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "recovery")] * 2)
        self.assertIn("otra", f[0]["detail"])
        self.assertNotEqual(f[0]["fp_key"], f[1]["fp_key"])


class WhatIsUnderThem(unittest.TestCase):
    def test_the_disks_in_use_with_the_volume_not_mounted(self):
        """Lo de debajo de una versión abierta, sí; ella, el original y lo que cuelgue del pool, no."""
        from arx.modules import kguard
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for num, slaves, holders in (("253:11", ("253:1",), ()), ("253:1", ("253:2",), ("253:11", "253:20")), ("253:2", ("8:16",), ("253:1",)),
                                     ("8:16", (), ("253:2",)), ("253:20", ("253:1",), ())):
            for rel, ones in (("slaves", slaves), ("holders", holders)):
                (d / "dev/block" / num / rel).mkdir(parents=True)
                for x in ones:
                    (d / "dev/block" / num / rel / x).mkdir()
                    (d / "dev/block" / num / rel / x / "dev").write_text(x + "\n")

        def devs(**more):
            return kguard.mounted_devs("", sys_root=str(d), swaps="Filename\n", zfs_devices=[], **more)
        self.assertEqual(devs(), set())
        got = devs(held=(os.makedev(253, 11),))
        self.assertTrue({kguard.kernel_dev(*x) | kguard.DEV_BLK << 32 for x in ((253, 1), (253, 2), (8, 16))} <= got)
        self.assertNotIn(kguard.kernel_dev(253, 20) | kguard.DEV_BLK << 32, got)


class TheirNames(unittest.TestCase):
    LVM = {"kind": "lvm-thin", "vg": "vg", "root": "/srv"}

    def run_as(self, answers):
        self.ran = []

        def run(argv, timeout=0):
            self.ran.append(argv)
            return answers.get(argv[0] if argv[0] != "zfs" else argv[1], (0, ""))
        p = mock.patch.object(recovery, "_run", run)
        p.start()
        self.addCleanup(p.stop)

    def test_a_volume_gets_its_name_back(self):
        self.run_as({})
        r1 = {"versions": [{"name": V1, "dm": _spec()}]}
        cache = {"vg": {"otro": _spec()}}
        self.assertEqual(recovery._renamed(r1, self.LVM, {}, cache), [V1])
        self.assertEqual(self.ran, [["lvrename", "-q", "vg", "otro", V1]])
        self.assertEqual(recovery._renamed({**r1, "tried": [V1]}, self.LVM, {}, {"vg": {"otro": _spec()}}), [])
        self.assertEqual(recovery._renamed(r1, self.LVM, {}, {"vg": {"otro": _spec("8")}}), [])

    def test_a_snapshot_of_zfs_only_if_it_was_made_then(self):
        b = {"kind": "zfs", "dataset": "p/d", "mount": "/z"}
        r1 = {"versions": [{"name": V1, "id": "3"}]}
        with mock.patch.object(snapkeep, "listed", lambda p: {"otro": "3", "mas": "4"}):
            self.run_as({"get": (0, str(int(recovery._at(V1)) + 5) + "\n")})
            self.assertEqual(recovery._renamed(r1, b, {}, {}), [V1])
            self.assertEqual(self.ran[-1], ["zfs", "rename", "p/d@otro", "p/d@" + V1])
            self.run_as({"get": (0, "12\n")})
            self.assertEqual(recovery._renamed(r1, b, {}, {}), [])

    def test_the_data_of_a_group_once(self):
        r1, asked = {"versions": [{"name": V1}]}, []
        with mock.patch.object(snapkeep, "dm_specs", lambda run, vg: asked.append(vg) or {V1: _spec()}):
            cache = {}
            self.assertEqual(recovery._specs(self.LVM, r1, cache), {V1: _spec()})
            recovery._specs(self.LVM, r1, cache)
            self.assertEqual(asked, ["vg"])
            self.assertEqual(recovery._specs(self.LVM, {"versions": [{"name": V1, "dm": _spec()}]}, {}), {})
            self.assertTrue(recovery._specs({**self.LVM, "vg": "nuevo"}, {"versions": [{"name": V1, "dm": _spec()}]}, {}))

    def test_one_that_did_not_go_is_kept_again(self):
        r1 = {"versions": [{"name": V1}, {"name": V2}], "dropping": [V1, "arx-otra"]}
        recovery._not_dropped(r1)
        self.assertEqual((r1["dropping"], r1["tried"]), (["arx-otra"], [V1]))
        self.assertEqual(recovery._still_there(r1, self.LVM, {V2: "8"}), [])

    def test_one_that_could_not_be_opened_is_told(self):
        d = {"roots": {"/srv": {}, "/fuera": {"away": 1}}}
        missing = {("lvm", str(i)): {"root": root, "version": V1, "why": "thin pool"} for i, root in enumerate(d["roots"])}
        with mock.patch.object(snapkeep.held, "missing", missing), mock.patch.object(recovery.os.path, "isdir", lambda p: True):
            got = recovery._not_open(d, ["/srv", "/fuera"], "2026-01-01")
        self.assertEqual([f["target"]["root"] for f in got], ["/srv"])

    def test_every_root_says_it_before_the_first_one_goes(self):
        back = {**self.LVM, "lv": "datos", "mount": "/srv"}
        d = {"roots": {o: {"back": {**back, "root": o}, "versions": [{"name": V1, "id": "7"}]} for o in ("/srv/a", "/srv/b")}}
        saved, seen = [], []
        with mock.patch.object(recovery, "_load", lambda: d), mock.patch.object(recovery, "_store_of", lambda b: b and "uno"), \
                mock.patch.object(recovery, "_save", lambda x: saved.append([x["roots"][o].get("dropping") for o in x["roots"]])), \
                mock.patch.object(recovery, "drop", lambda b, n: seen.append(list(saved)) or True):
            recovery._drop_asked([{"root": "/srv/a", "name": V1}])
        self.assertEqual(seen, [[[[V1], [V1]]]])
        self.assertEqual([x["versions"] for x in d["roots"].values()], [[], []])


if __name__ == "__main__":
    unittest.main()
