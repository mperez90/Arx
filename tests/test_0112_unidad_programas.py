"""0.1.2 · lo que ha ejecutado cada servicio, juzgado (unitprogs), y quien espera a que se juzgue (unithome.let_go).

Con los mapas del núcleo en la memoria de la prueba; nada de esto toca el núcleo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import bpflsm as b, containers, knownunits, unitchain as uc, unithome, unitprogs as up  # noqa: E402

UNIT, OTHER, BOX, NODE = 70, 71, 90, 10 ** 12
SHA = "a" * 64


def fid(ino, at=5):
    return {"ino": ino, "dev": 1, "gen": 0, "ct": (1, 0), "at": at}


class Homes:
    """unithome.Homes con los mapas en diccionarios."""
    chain = pinned = True

    def __init__(self):
        self.procs, self.unodes, self.usettled, self.uprogs, self.uopens = {}, {}, {}, {}, {}
        self.ruled, self.waiting, self.done, self.umarks, self.free, self.useen = {}, {}, [], {}, set(), {}
        self.times, self.until, self.drop = (0, 0), None, False

    def of(self, pid):
        return self.procs.get(pid)

    def all(self):
        return dict(self.procs)

    def node(self, n):
        return self.unodes.get(n)

    def nodes(self):
        return sorted(self.unodes)

    def settled(self, n):
        return self.usettled.get(n)

    def settle(self, n, ok, code=0, path="", script=None):
        skey, sver = script or (b"\0" * 16, 0)
        self.usettled[n] = {"ok": ok, "code": code, "path": path, "skey": skey, "sver": sver}
        self.unodes.pop(n, None)

    def forget_nodes(self, idents, settled=False):
        for i in idents:
            (self.usettled if settled else self.unodes).pop(i, None)

    def settled_ids(self):
        return set(self.usettled)

    def prog(self, key):
        return self.uprogs.get(key)

    def watch(self, key, ct, ver):
        self.uprogs[key] = (0, ver)

    def trust(self, key, ct, ver, flags, path=""):
        if self.drop:
            return False
        self.uprogs[key] = (uc.P_OK | flags, ver)
        return True

    def distrust(self, key):
        self.uprogs.pop(key, None)

    def progs(self):
        return {k: struct.pack("<IIQQ", f, 0, 0, v) + b"/x\0" + b"\0" * 9 for k, (f, v) in self.uprogs.items()}

    def opened(self, node, ino, dev):
        return self.uopens.get((node, ino))

    def seen(self, key):
        return self.useen.get(key)

    def taint(self):
        return self.times

    def untaint(self, at):
        self.times = (self.times[0], at)

    def rule(self, pid, mine, seconds, taint=0):
        self.ruled[pid] = seconds

    def unrule(self, every=True):
        if every:
            self.ruled.clear()

    def mark(self, pid, birth):
        self.umarks[pid] = birth

    def unmark(self, pid):
        self.umarks.pop(pid, None)

    def marks(self):
        return dict(self.umarks)

    def nowait(self, ids):
        self.free = ids

    def asks(self):
        return dict(self.waiting)

    def answered(self, tid):
        self.waiting.pop(tid, None)
        self.done.append(tid)

    def alive(self, seconds):
        self.until = seconds

    def skipped(self):
        return 0


class _Case(unittest.TestCase):
    def setUp(self):
        self.h, self.told = Homes(), []
        self.standing = {UNIT: True}
        self.units = types.SimpleNamespace(names={UNIT: "falco.service"},
                                           standing=lambda home, launch, ask=True: self.standing.get(home, False))
        self.p = up.Programs(self.h, self.units, lambda kind, **kw: self.told.append((kind, kw)))
        self.p.ring = types.SimpleNamespace(drain=lambda: [], lost=lambda: 0, close=lambda: None)
        self.p.heard = True
        self.files = {}                       # ruta → File
        self.resumed = []
        for patch in (mock.patch.object(unithome, "resume", self.resumed.append),
                      mock.patch.object(up.Programs, "_inside", staticmethod(lambda pid, home: True)),
                      mock.patch.object(self.p, "_cwd", lambda rec: "/")):
            patch.start()
            self.addCleanup(patch.stop)

    def by_name(self):
        """Los ficheros, por su nombre: comprobados salvo lo que diga `self.files`."""
        patch = mock.patch.object(self.p, "_file", lambda rec, path, fid_, box: self.files.get(path, up.File(True, "", path)))
        patch.start()
        self.addCleanup(patch.stop)

    def proc(self, pid, node=0, home=UNIT, flags=0, box=0, skey=b"\0" * 16, sver=0):
        self.h.procs[pid] = {"birth": pid * 10, "home": home, "launch": 1, "node": node, "cur": node, "box": box, "skey": skey,
                             "sver": sver, "exe": b"", "flags": flags}
        return self.h.procs[pid]

    def node(self, n, name, argv=(), flags=0, parent=0, launcher=0, tgid=7, box=0, env=(), interp="", script=None):
        self.h.unodes[n] = {"parent": parent, "launcher": launcher, "tgid": tgid, "flags": flags, "birth": tgid * 10, "file": fid(1),
                            "script": script, "box": box, "home": UNIT, "name": name, "interp": interp, "argv": [name, *argv],
                            "env": list(env), "env_cut": False, "cut": False, "at": n}
        return n


class Judged(_Case):
    """Cada nudo, y la cadena que acaba en él."""

    def setUp(self):
        super().setUp()
        self.by_name()

    def code(self, name, argv=(), **kw):
        got = self.p.judge(self.node(NODE, name, argv, **kw))
        self.p.final.clear()
        self.h.usettled.clear()
        return got and (got.code or "ok")

    def test_a_program_of_a_package(self):
        self.assertEqual(self.code("/usr/bin/falco", ["-c", "/etc/falco.yaml"], flags=uc.F_FIRST), "ok")
        self.files["/opt/agent"] = up.File(False, "unpackaged", "/opt/agent", f"/opt/agent sha256:{SHA}")
        got = self.p.judge(self.node(NODE, "/opt/agent", flags=uc.F_FIRST))
        self.assertEqual((got.ok, got.code, got.item), (False, "unpackaged", f"/opt/agent sha256:{SHA}"))
        self.assertEqual(self.h.usettled[NODE]["code"], up.CODES.index("unpackaged"))
        self.assertNotIn(NODE, self.h.unodes)

    def test_the_ones_that_watch_or_patch_the_kernel(self):
        """Netdata, de su paquete, por lo que es; y el servicio de parches en vivo, que llega en un snap, cuando se acepta."""
        for name in ("/usr/sbin/netdata", "/usr/libexec/netdata/plugins.d/ebpf.plugin", "/usr/bin/tetragon", "/usr/bin/snap"):
            self.assertEqual(self.code(name, flags=uc.F_FIRST), "ok", name)
        path = "/snap/canonical-livepatch/286/canonical-livepatchd"
        self.files[path] = up.File(False, "unpackaged", path, f"{path} sha256:{SHA}")
        got = self.p.judge(self.node(NODE, path, flags=uc.F_FIRST))
        self.assertEqual((got.code, got.item), ("unpackaged", f"{path} sha256:{SHA}"))      # lo que se da a arx accept
        self.p.final.clear()
        self.h.usettled.clear()
        self.files[path] = up.File(True, "", path)
        self.assertEqual(self.code(path, flags=uc.F_FIRST), "ok")

    def test_who_writes_the_arguments(self):
        first, scripted = uc.F_FIRST, uc.F_SCRIPTED
        for name, argv, flags, want in (
                ("/usr/bin/dd", ["if=/dev/mem"], first, "ok"), ("/usr/bin/dd", ["if=/dev/mem"], scripted, "ok"),
                ("/usr/bin/dd", ["if=/dev/mem"], 0, "args"),
                ("/usr/bin/bash", ["-c", "id"], first, "ok"), ("/usr/bin/bash", ["-c", "id"], scripted, "inline"),
                ("/usr/bin/bash", ["-c", "id"], 0, "inline"), ("/usr/bin/bash", [], scripted, "stdin"),
                ("/usr/bin/bpftrace", ["-e", "kprobe:x {}"], first, "ok"),
                ("/usr/bin/bpftrace", ["-e", "kprobe:x {}"], 0, "inline"), ("/usr/bin/bpftrace", ["-"], 0, "stdin"),
                ("/usr/sbin/bpftool", ["prog", "list"], 0, "ok")):
            with self.subTest(name=name, argv=argv, flags=flags):
                self.assertEqual(self.code(name, argv, flags=flags), want)

    def test_a_runner_passes_on_who_wrote_them(self):
        """`timeout dd …` en la unidad: los argumentos de dd los escribe la unidad; los que da un programa, no."""
        for flags, want in ((uc.F_FIRST, "ok"), (0, "args")):
            self.node(NODE, "/usr/bin/timeout", ["9", "dd"], flags=flags)
            self.p.judge(NODE)
            got = self.p.judge(self.node(NODE + 1, "/usr/bin/dd", ["if=/dev/mem"], parent=NODE, launcher=NODE))
            self.assertEqual(got.code or "ok", want)
            self.p.final.clear()
            self.h.usettled.clear()

    def test_what_comes_from_one_that_does_not_count(self):
        self.files["/opt/agent"] = up.File(False, "changed", "/opt/agent")
        self.node(NODE, "/opt/agent", flags=uc.F_FIRST)
        self.node(NODE + 1, "/usr/bin/falco", parent=NODE, launcher=NODE)
        got = self.p.judge(NODE + 1)
        self.assertEqual((got.ok, got.code, got.path), (False, "changed", "/opt/agent"))
        self.assertEqual(set(self.h.usettled), {NODE, NODE + 1})
        self.assertEqual(self.p.judge(self.node(NODE + 2, "/usr/bin/falco", parent=uc.LOST)).code, "lost")
        self.assertEqual(self.p.judge(self.node(NODE + 4, "/usr/bin/falco", parent=NODE + 3)).code, "lost")    # ya no está

    def test_the_script_is_the_file_its_interpreter_opened(self):
        with tempfile.TemporaryDirectory() as d:
            script = os.path.join(d, "a.py")
            with open(script, "w", newline="\n") as f:
                f.write("x\n")
            ino = os.stat(script).st_ino
            with mock.patch.object(up, "_dev_of", lambda p: None):
                self.assertEqual(self.code("/usr/bin/python3", [script]), "swapped")
                self.h.uopens[(NODE, ino)] = fid(ino)
                self.assertEqual(self.code("/usr/bin/python3", [script]), "ok")
                self.files[script] = up.File(False, "unpackaged", script, f"{script} sha256:{SHA}")
                self.assertEqual(self.code("/usr/bin/python3", [script]), "unpackaged")
                self.assertEqual(self.code("/usr/bin/python3", ["/no/hay.py"]), "unknown")

    def test_an_interpreter_that_is_starting_is_not_answered_yet(self):
        with tempfile.NamedTemporaryFile(suffix=".py") as f, mock.patch.object(up, "_dev_of", lambda p: None):
            self.proc(7, NODE)
            n = time.monotonic_ns()
            self.node(n, "/usr/bin/python3", [f.name])
            self.assertIsNone(self.p.judge(n))
            self.assertIn(n, self.h.unodes)
            self.p.asking[7] = (7, 0.0)               # si es él quien pregunta, ya pasó de ahí
            self.assertEqual(self.p.judge(n).code, "swapped")

    def test_a_script_with_its_first_line(self):
        script = fid(5)
        kw = {"flags": uc.F_SHEBANG, "interp": "/usr/bin/python3", "script": script}
        self.assertEqual(self.code("/usr/sbin/x.py", **kw), "swapped")
        self.h.uopens[(NODE, 5)] = script
        self.assertEqual(self.code("/usr/sbin/x.py", **kw), "ok")
        self.assertEqual(self.code("/usr/sbin/x.py", **{**kw, "flags": uc.F_SHEBANG | uc.F_CHAIN}), "unknown")
        self.h.uopens.clear()
        self.assertEqual(self.code("/usr/sbin/x.py", **{**kw, "interp": "/usr/bin/env"}), "ok")
        self.h.uopens[(NODE, 5)] = script             # una herramienta de bcc: mira lo que le digan
        self.assertEqual(self.code("/usr/sbin/trace-bpfcc", **kw), "args")
        self.assertEqual(self.code("/usr/sbin/trace-bpfcc", **{**kw, "flags": uc.F_SHEBANG | uc.F_FIRST}), "ok")

    def test_the_environment_the_unit_does_not_set(self):
        shown = {"falco.service": {"Environment": ["LD_PRELOAD=/usr/lib/a.so"], "EnvironmentFiles": []}}
        with mock.patch("arx.sdbus.show_raw", lambda units, names, iface: shown):
            self.assertEqual(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so", "LANG=C"]), "ok")
            self.assertEqual(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/tmp/b.so"]), "env")
            self.assertEqual(self.code("/usr/bin/falco", env=["LD_PRELOAD=/tmp/b.so"]), "ok")      # no es lo primero: cuenta /tmp/b.so

    def test_without_an_answer_from_systemd_it_waits(self):
        """No es un no: se vuelve a mirar. Y en la misma vuelta no se le pregunta otra vez."""
        asked = []
        with mock.patch("arx.sdbus.show_raw", lambda units, names, iface: asked.append(units)):
            for _ in range(3):
                self.assertIsNone(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so"]))
            self.assertEqual(len(asked), 1)
            self.assertEqual(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LANG=C"]), "ok")      # no hay nada que preguntar
        self.p.next_alive = self.p.next_round = time.monotonic() + 60
        self.p.queue.clear()
        self.p.turn()
        shown = {"falco.service": {"Environment": ["LD_PRELOAD=/usr/lib/a.so"], "EnvironmentFiles": []}}
        with mock.patch("arx.sdbus.show_raw", lambda units, names, iface: shown):
            self.assertEqual(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so"]), "ok")

    def test_a_pattern_for_the_files_with_the_environment(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a", "b"):
                with open(f"{d}/{name}.env", "w", encoding="utf-8", newline="\n") as f:
                    f.write("LD_PRELOAD=/usr/lib/a.so\n" if name == "b" else "X=1\n")
            shown = {"falco.service": {"Environment": [], "EnvironmentFiles": [(f"{d}/*.env", False)]}}
            with mock.patch("arx.sdbus.show_raw", lambda units, names, iface: shown), \
                    mock.patch.object(knownunits, "packages", lambda paths, fresh=False: {p: (False, "unpackaged") for p in paths}):
                got = self.p.judge(self.node(NODE, "/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so"]))
            self.assertEqual((got.code, got.item.rpartition(" sha256:")[0]), ("env", f"{d}/b.env"))

    def test_the_file_with_the_environment(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env") as f:
            f.write("LD_PRELOAD=/usr/lib/a.so\n")
            f.flush()
            shown = {"falco.service": {"Environment": [], "EnvironmentFiles": [(f"-{f.name}", True)]}}
            with mock.patch("arx.sdbus.show_raw", lambda units, names, iface: shown), \
                    mock.patch.object(knownunits, "packages", lambda paths, fresh=False: {p: (False, "unpackaged") for p in paths}):
                got = self.p.judge(self.node(NODE, "/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so"]))
                self.assertEqual(got.code, "env")
                path, _, sha = got.item.rpartition(" sha256:")
                self.assertEqual((path, len(sha)), (f.name, 64))
                self.p.accepted = {path: {sha}}
                self.p.final.clear()
                self.h.usettled.clear()
                self.assertEqual(self.code("/usr/bin/falco", flags=uc.F_FIRST, env=["LD_PRELOAD=/usr/lib/a.so"]), "ok")


class OneFile(_Case):
    """Un fichero de verdad: el que se usó, y lo que tiene que ser."""

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(os.path.realpath(d.name), "agente")
        with open(self.path, "w", newline="\n") as f:
            f.write("uno\n")
        self.package = (False, "unpackaged")
        self.being_written = False
        for patch in (mock.patch.object(b, "kernel_dev_of", lambda fd, dev=None: 1),
                      mock.patch.object(b, "file_generation_or_none", lambda fd: 0),
                      mock.patch.object(up, "_written", lambda fd: self.being_written),
                      mock.patch.object(knownunits, "packages", lambda paths, fresh=False: {p: self.package for p in paths})):
            patch.start()
            self.addCleanup(patch.stop)

    def look(self, at=None, **kw):
        st = os.stat(self.path)
        used = {"ino": st.st_ino, "dev": 1, "gen": 0, "ct": divmod(st.st_ctime_ns, 10 ** 9), "at": at or time.monotonic_ns(), **kw}
        self.used = used
        return self.p._file({"tgid": 7, "birth": 70, "flags": 0, "file": used, "at": used["at"], "box": 0}, self.path, used, None)

    def test_of_a_package_or_accepted(self):
        got = self.look()
        self.assertEqual((got.ok, got.code), (False, "unpackaged"))
        self.assertEqual(self.h.uprogs, {})                    # lo que no vale no se queda apuntado
        path, _, sha = got.item.rpartition(" sha256:")
        self.p.accepted = {path: {sha}}
        self.assertTrue(self.look().ok)
        self.assertEqual([f & uc.P_OK for f, _v in self.h.uprogs.values()], [uc.P_OK])
        self.p.accepted = {}
        self.assertTrue(self.look().ok)                        # ya comprobado: no se vuelve a leer
        self.h.uprogs.clear()                                  # alguien lo abrió para escribir: el núcleo lo quitó
        self.assertFalse(self.look().ok)
        self.package = (True, "")
        self.assertTrue(self.look().ok)

    def test_what_is_not_known_yet(self):
        self.package = (None, "")                              # dpkg a medias
        self.assertIsNone(self.look())
        self.assertEqual(self.p.wanted(), [self.path])
        self.p.coming = {self.path: up._digests(os.open(self.path, os.O_RDONLY))[1]}
        self.assertTrue(self.look().ok)
        self.h.uprogs.clear()
        self.p.coming, self.package, self.p.heard = {}, (False, "unpackaged"), False
        self.assertIsNone(self.look())                         # el guardián aún no ha dicho qué hay aceptado

    def test_what_is_not_known_yet_is_read_once_for_all_who_use_it(self):
        reads, clock = [], [1000.0]
        self.package, self.p.heard, self.p.accepted = (None, ""), True, {self.path: {SHA}}

        def digests(fd):
            reads.append(1)
            return SHA[::-1].replace("a", "b"), "m"
        with mock.patch.object(up, "_digests", digests), mock.patch.object(up.time, "monotonic", lambda: clock[0]):
            for _ in range(50):                                # cincuenta programas que usan el mismo
                self.assertIsNone(self.look())
            self.assertEqual(len(reads), 1)
            for _ in range(200):
                clock[0] += 1.0
                self.look()
            self.assertLessEqual(len(reads), 18)               # cada vez más espaciado, hasta cada 30 s
            n = len(reads)
            self.p.asking[7] = (7, clock[0])                   # alguien espera: como mucho, un segundo
            clock[0] += up.ASKED_S
            self.look()
            self.assertEqual(len(reads), n + 1)
            self.p.told({self.path: [SHA]}, None, None)        # lo mismo que ya se sabía: nada que volver a mirar
            self.p.queue[NODE] = (clock[0] + 25.0, 12)
            with mock.patch.object(self.p, "_look", lambda *a: None), mock.patch.object(self.p, "_answers", lambda: None), \
                    mock.patch.object(self.p, "_round", lambda *a: None):
                self.p.turn()
            self.assertEqual(self.p.queue.get(NODE), (clock[0] + 25.0, 12))
            self.assertIsNone(self.look())
            self.assertEqual(len(reads), n + 1)
            self.p.accepted = {self.path: {digests(0)[0]}}     # y si dice algo nuevo, al momento
            self.assertTrue(self.look().ok)

    def test_nothing_is_read_if_nobody_said_anything_of_it(self):
        self.package = (None, "")
        with mock.patch.object(up, "_digests", side_effect=AssertionError("read")):
            self.assertIsNone(self.look())
            self.p.accepted, self.p.coming = {"/otro": {SHA}}, {"/otro": "m"}
            self.assertIsNone(self.look())

    def test_it_is_judged_again_if_the_file_changes(self):
        self.package = (None, "")
        self.assertIsNone(self.look())
        self.package = (True, "")
        self.assertIsNone(self.look())                         # todavía no toca
        with open(self.path, "w", newline="\n") as f:
            f.write("dos\n")
        os.utime(self.path, ns=(1, 1))
        self.assertTrue(self.look().ok)

    def test_what_was_asked_for_lasts_a_round(self):
        clock = [1000.0]
        self.package = (None, "")
        with mock.patch.object(up.time, "monotonic", lambda: clock[0]):
            self.look()
            self.p._round()
            self.assertEqual(self.p.wanted(), [self.path])
            clock[0] += up.ROUND_S
            self.p._round()
            self.assertEqual((self.p.wanted(), self.p.later), ([], {}))

    def test_another_file_or_one_that_changed(self):
        self.package = (True, "")
        self.assertEqual(self.look(ino=1).code, "replaced")
        self.assertEqual(self.look(ct=(1, 0)).code, "swapped")
        self.being_written = True
        self.assertEqual(self.look().code, "changed")
        self.being_written, self.h.drop = False, True          # se cayó mientras se leía: otra vez
        self.assertIsNone(self.look())


class Asking(_Case):
    """Quien espera: se le suelta siempre, con lo que se sepa."""

    def setUp(self):
        super().setUp()
        self.by_name()

    def ask(self, pid, ago=0.0):
        self.h.waiting[pid] = (pid, pid * 10)
        self.p.asking[pid] = (pid, time.monotonic() - ago)
        self.p._answers()
        return pid in self.resumed

    def test_a_yes_is_not_written_and_a_no_is(self):
        self.node(NODE, "/usr/bin/falco", flags=uc.F_FIRST)
        self.proc(7, NODE)
        self.assertTrue(self.ask(7))
        self.assertEqual((self.h.ruled, self.h.waiting), ({}, {}))
        self.files["/opt/agent"] = up.File(False, "unpackaged", "/opt/agent", f"/opt/agent sha256:{SHA}")
        self.proc(8, self.node(NODE + 1, "/opt/agent", flags=uc.F_FIRST, tgid=8))
        self.assertTrue(self.ask(8))
        self.assertEqual(self.h.ruled, {8: up.NO_S})
        self.assertEqual((self.p.reason(8).code, self.p.reason(7).ok), ("unpackaged", True))
        self.assertIsNone(self.p.reason(9))

    def test_nobody_waits_past_the_limit(self):
        self.files["/opt/agent"] = None                        # no se sabe
        self.proc(7, self.node(NODE, "/opt/agent", flags=uc.F_FIRST))
        self.assertFalse(self.ask(7))
        self.assertTrue(self.ask(7, ago=up.ANSWER_S + 0.1))
        self.assertEqual((self.p.reason(7).code, self.h.ruled), ("pending", {7: up.LATE_S}))
        self.assertTrue(self.ask(99))                          # terminó mientras esperaba

    def test_what_the_process_itself_is(self):
        self.h.uprogs[b"k" * 16] = (uc.P_OK, 0)
        for want, kw in (("touched", {"flags": uc.H_TOUCHED}), ("edited", {"flags": uc.H_EDITED}), ("unit", {"home": OTHER}),
                         ("unit", {"home": uc.STRAY}), ("swapped", {"skey": b"k" * 16}), ("lost", {"box": BOX}), ("", {})):
            with self.subTest(want=want, kw=kw):
                self.assertEqual(self.p.chain(7, self.proc(7, **kw)).code, want)
        self.standing[UNIT] = None
        self.assertIsNone(self.p.chain(7, self.proc(7), 0.0))
        self.assertEqual(self.p.chain(7, self.proc(7), up.UNIT_S).code, "unit")
        self.standing[UNIT] = True
        with mock.patch.object(self.p, "_inside", lambda pid, home: False):
            self.assertEqual(self.p.chain(7, self.proc(7)).code, "moved")

    def test_its_script_changed_after_it_was_checked(self):
        key = b"k" * 16
        self.h.uprogs[key] = (uc.P_OK, 5)
        self.assertTrue(self.p.chain(7, self.proc(7, skey=key, sver=5, flags=uc.H_READ)).ok)
        self.h.uprogs[key] = (uc.P_OK, 6)
        self.assertEqual(self.p.chain(7, self.proc(7, skey=key, sver=5, flags=uc.H_READ)).code, "edited")

    def test_what_is_known_without_asking(self):
        self.assertTrue(self.p.standing(7, self.proc(7)).ok)
        self.assertIsNone(self.p.standing(7, self.proc(7, self.node(NODE, "/usr/bin/falco"))))
        self.assertIn(NODE, self.h.unodes)                     # ni se juzga
        self.h.settle(NODE, False, up.CODES.index("args"), "/usr/bin/dd")
        self.assertEqual(self.p.standing(7, self.proc(7, NODE))[:3], (False, "args", "/usr/bin/dd"))
        self.h.settle(NODE, True, up.UNIT, "/usr/bin/dd")
        self.assertTrue(self.p.standing(7, self.proc(7, NODE)).ok)
        for want, kw in (("touched", {"flags": uc.H_TOUCHED}), ("edited", {"flags": uc.H_EDITED}), ("lost", {"box": BOX})):
            self.assertEqual(self.p.standing(7, self.proc(7, **kw)).code, want)
        self.h.settle(NODE, False, 999, "/x")                  # de un gate más nuevo
        self.assertEqual(self.p.standing(7, self.proc(7, NODE)).code, "unknown")

    def test_who_had_loaded_what_was_written(self):
        key = b.file_key(1, 44)
        self.proc(7)
        self.proc(8)
        self.h.times = (5, 0)
        self.p.written = {key}
        with mock.patch.object(up, "_mapped", lambda pid, ino, dev=None: ["/usr/lib/a.so"] if (pid, ino) == (7, 44) else []):
            self.p._spread()
        self.assertEqual((self.h.umarks, self.h.times), ({7: 70}, (5, 5)))
        got = self.p.chain(7, self.h.procs[7])
        self.assertEqual((got.code, got.path), ("edited", "/usr/lib/a.so"))
        self.assertTrue(self.p.chain(8, self.h.procs[8]).ok)
        del self.h.procs[7]                                    # terminó: su marca, fuera
        self.p._mark()
        self.assertEqual(self.h.umarks, {})

    def test_what_the_guardian_says_is_judged_again(self):
        self.h.ruled = {7: 60.0}
        self.p.told({"/a": [SHA], "/mal": "x"}, {"docker.io/library/a": ["sha256:1"]}, {"/b": "m"})
        self.p.told(None, None, None)
        self.p.turn()
        self.assertEqual((self.p.accepted, self.p.images, self.p.coming, self.h.ruled),
                         ({"/a": {SHA}}, {"docker.io/library/a": {"sha256:1"}}, {"/b": "m"}, {}))

    def test_the_units_the_gate_needs_never_wait(self):
        self.units.names.update({71: "dbus.service", 72: "systemd-journald.service", 73: "arx-guard.service", 74: "x.service"})
        self.p._free()
        self.assertEqual(self.h.free, {71, 72, 73})


class Boxed(_Case):
    """Un contenedor: el que arrancó su motor, de una imagen aceptada y con sus ficheros."""

    def setUp(self):
        super().setUp()
        self.by_name()
        self.ref = {"repo": "docker.io/falcosecurity/falco", "digest": "sha256:1", "pulled": True}
        for patch in (mock.patch.object(containers, "of_process", lambda pid: {"id": "c" * 64, "runtime": "docker"}),
                      mock.patch.object(containers, "layers", lambda pid, box: ("/upper", "k")),
                      mock.patch.object(containers, "registry_ref", lambda box, key="": self.ref),
                      mock.patch("arx.modules.fusefence.proc_stat", lambda p: os.stat("/")),
                      mock.patch.object(up, "_exists", lambda pid: True)):
            patch.start()
            self.addCleanup(patch.stop)

    def code(self, flags=uc.F_INIT):
        self.proc(7, NODE, box=BOX)
        self.p.final.clear()
        self.p.boxes.clear()
        self.h.usettled.clear()
        got = self.p.judge(self.node(NODE, "/usr/bin/falco", box=BOX, flags=flags))
        return got and (got.code or "ok", got.item)

    def test_the_image(self):
        item = "docker.io/falcosecurity/falco sha256:1"
        self.assertEqual(self.code(), ("image", item))
        self.p.images = {self.ref["repo"]: {"sha256:1"}}
        self.assertEqual(self.code(), ("ok", ""))
        self.assertEqual(self.code(0), ("entered", ""))        # entró después (docker exec, nsenter)
        self.ref = {**self.ref, "digest": "sha256:2"}          # el mismo repositorio, otra versión: vale, y se dice una vez
        self.assertEqual([self.code(), self.code()], [("ok", "")] * 2)
        self.assertEqual(self.told, [("self_image_new", {"image": self.ref["repo"], "digest": "sha256:2"})])
        self.ref = {**self.ref, "digest": "sha256:3", "pulled": False}     # hecha aquí con ese nombre
        self.assertEqual(self.code()[0], "image")
        self.ref = None
        self.assertEqual(self.code(), ("image", ""))
        self.ref, self.p.images, self.p.heard = {"repo": "x", "digest": "1", "pulled": True}, {}, False
        self.assertIsNone(self.code())

    def test_one_that_was_running_already(self):
        self.p.images = {self.ref["repo"]: {"sha256:1"}}
        self.proc(7, BOX, box=BOX)
        self.assertTrue(self.p.judge(BOX, 7).ok)
        self.assertIn(BOX, self.h.usettled)

    def test_what_is_not_of_the_image(self):
        for drift, want in ((False, "ok"), (True, "drift"), (None, "drift")):
            with mock.patch.object(containers, "drifted", lambda path, upper, drift=drift: drift):
                got = self.p._content(-1, "/usr/bin/x", {"upper": "/upper"})
                self.assertEqual(got.code or "ok", want)


class TheThread(_Case):
    def run_it(self, **patches):
        self.p.rfd, self.p.wfd = os.pipe()
        for fd in (self.p.rfd, self.p.wfd):
            os.set_blocking(fd, False)
        ring_r, ring_w = os.pipe()
        self.addCleanup(os.close, ring_r)
        self.addCleanup(os.close, ring_w)
        self.p.ring.fileno = lambda: ring_r
        with mock.patch.multiple(self.p, **patches):
            t = threading.Thread(target=self.p._run, daemon=True)
            self.p.thread = t
            t.start()
            yield
            self.p.stop(5)
        self.assertFalse(t.is_alive())

    def test_it_starts_again_after_a_failure(self):
        """Si falla al empezar (un mapa que no contesta), vuelve a hacerlo entero antes de seguir."""
        calls, turned = [], threading.Event()

        def begin():
            calls.append(1)
            if len(calls) == 1:
                raise OSError("no")
        with mock.patch.object(self.p.stop_ev, "wait", lambda s: None):
            for _ in self.run_it(_begin=begin, turn=turned.set):
                self.assertTrue(turned.wait(5))
        self.assertEqual(len(calls), 2)

    def test_at_the_end_nobody_waits(self):
        self.h.waiting = {8: (7, 70)}
        turned = threading.Event()
        for _ in self.run_it(_begin=lambda: None, turn=turned.set):
            turned.wait(5)
        self.assertEqual((self.resumed, self.h.until), ([7], 0))


class Behind(_Case):
    """Lo que sale de un programa sin decidir espera a que se decida ese, y no lo pregunta cada uno."""

    def setUp(self):
        super().setUp()
        self.known, self.looked = set(), []

        def own(n, rec, pid):
            self.looked.append(n)
            return up.Verdict(True) if n in self.known else None
        patch = mock.patch.object(self.p, "_own", own)
        patch.start()
        self.addCleanup(patch.stop)
        self.first = self.node(NODE, "/opt/a")
        self.kids = [self.node(NODE + i, "/usr/bin/b", parent=NODE) for i in range(1, 6)]
        self.p._sweep()

    def look(self):
        """Una vuelta entera, toque ya o no."""
        self.looked.clear()
        for n in sorted(self.p.queue):
            self.p._look(n)
        return list(self.looked)

    def test_they_ask_once_and_then_only_the_first_one_does(self):
        self.look()
        self.assertEqual((set(self.p.queue), self.p.behind), ({NODE}, {NODE: set(self.kids)}))
        for _ in range(3):
            self.assertEqual(self.look(), [NODE])

    def test_the_wait_of_the_first_one_still_grows(self):
        self.look()
        for _ in range(up.TRIES_MAX + 1):
            self.look()
        left = self.p.queue[NODE][0] - time.monotonic()
        self.assertGreater(left, up.AGAIN_S / 2)
        late = self.node(NODE + 9, "/usr/bin/c", parent=NODE)
        self.p.queue[late] = (0.0, 0)
        self.p._look(late)                        # uno nuevo no la acorta
        self.assertGreater(self.p.queue[NODE][0] - time.monotonic(), up.AGAIN_S / 2)
        self.assertIn(late, self.p.behind[NODE])

    def test_when_it_is_decided_the_others_are_at_once(self):
        self.look()
        self.known = {NODE, *self.kids}
        self.look()
        self.assertEqual((set(self.p.queue), self.p.behind), (set(self.kids), {}))
        self.assertLessEqual(max(at for at, _n in self.p.queue.values()), time.monotonic())
        self.assertEqual(self.look(), self.kids)
        self.assertEqual((self.p.queue, set(self.h.usettled)), ({}, {NODE, *self.kids}))

    def test_a_middle_one_becomes_the_one_waited_for(self):
        leaf = self.node(NODE + 7, "/usr/bin/c", parent=self.kids[0])
        self.p.queue[leaf] = (0.0, 0)
        self.look()
        self.assertIn(leaf, self.p.behind[NODE])
        self.known = {NODE}
        self.look()
        self.look()
        self.assertEqual((self.p.behind, set(self.p.queue)), ({self.kids[0]: {leaf}}, set(self.kids)))

    def test_who_asks_does_not_wait_for_the_turn(self):
        self.look()
        self.known = {NODE, *self.kids}
        self.assertTrue(self.p.judge(self.kids[0]).ok)
        self.assertEqual((self.p.behind, set(self.p.queue)), ({}, set(self.kids[1:])))

    def test_news_from_the_guardian_wake_them_all(self):
        self.look()
        self.p._again()
        self.assertEqual((set(self.p.queue), self.p.behind), ({NODE, *self.kids}, {}))

    def test_those_that_ended_are_forgotten(self):
        self.look()
        self.proc(7, self.kids[1])
        for since, want in ((10 ** 9, set(self.kids)), (10 ** 15, {self.kids[1]})):
            with mock.patch.object(up.time, "monotonic_ns", lambda: NODE + since):
                self.p._round()
            self.assertEqual((self.p.behind, set(self.p.queue)), ({NODE: want}, {NODE}))
        self.h.procs.clear()
        with mock.patch.object(up.time, "monotonic_ns", lambda: NODE + 10 ** 15):
            self.p._round()
        self.assertEqual((self.p.behind, self.p.queue, self.h.unodes), ({}, {}, {}))

    def test_a_container_that_was_running_is_asked_only_while_someone_waits(self):
        with mock.patch.object(self.p, "_box", lambda rec, pid=None: None):
            one = self.node(NODE + 8, "/usr/bin/c", parent=BOX)
            self.p.queue = {one: (0.0, 0)}
            self.look()
            self.assertEqual((set(self.p.queue), self.p.behind), ({BOX}, {BOX: {one}}))
            self.assertEqual(self.look(), [])
            self.assertEqual(set(self.p.queue), {BOX})
            self.h.unodes.pop(one)
            self.p._round()
        self.assertEqual((self.p.queue, self.p.behind), ({}, {}))


class LetGo(unittest.TestCase):
    """Sin gate: quien esperaba sigue."""

    def setUp(self):
        self.maps = {}
        self.resumed = []
        for patch in (mock.patch("arx.modules.kshield._map_spec_ok", lambda *a: True),
                      mock.patch.object(b, "map_items", lambda fd, *a, **kw: dict(self.maps[os.fstat(fd).st_ino])),
                      mock.patch.object(b, "map_update", lambda fd, k, v, flags=0: self.maps[os.fstat(fd).st_ino].__setitem__(k, v)),
                      mock.patch.object(unithome, "resume", self.resumed.append)):
            patch.start()
            self.addCleanup(patch.stop)

    def go(self, till, late):
        self.resumed.clear()
        fds = {}
        for name, held in (("uh_state", {struct.pack("<I", uc.ALIVE): struct.pack("<Q", till)}),
                           ("uh_asks", {struct.pack("<I", 8): struct.pack("<QII", 70, 7, 0)})):
            f = tempfile.TemporaryFile()
            self.addCleanup(f.close)
            fds[name] = os.dup(f.fileno())
            self.maps[os.fstat(f.fileno()).st_ino] = held
            self.state = held if name == "uh_state" else self.state
        n = unithome.let_go(types.SimpleNamespace(get=fds.get), late=late)
        return n, struct.unpack("<Q", self.state[struct.pack("<I", uc.ALIVE)])[0]

    def test_when(self):
        now = time.monotonic_ns()
        self.assertEqual(self.go(now + 10 ** 10, late=False), (1, 0))
        self.assertEqual(self.resumed, [7])
        n, till = self.go(now + 10 ** 10, late=True)           # el gate contesta: no se toca
        self.assertEqual((n, till > now, self.resumed), (0, True, []))
        self.assertEqual(self.go(max(1, now - 10 ** 9), late=True), (1, 0))
        self.assertEqual(self.go(0, late=True), (0, 0))        # nunca hubo quien contestara: nadie espera
        self.assertEqual(self.resumed, [])

    def test_without_the_pinned_maps(self):
        self.assertEqual(unithome.let_go(types.SimpleNamespace(get=lambda n: None)), 0)


if __name__ == "__main__":
    unittest.main()
