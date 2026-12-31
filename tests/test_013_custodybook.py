"""0.1.3 · custodia: el libro que lleva el gate (custodybook) y sus programas del núcleo. Aquí, el ensamblado de cada
programa y lo que hace la clase con un núcleo de mentira; con uno de verdad, la prueba de laboratorio.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import re  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm as b, coreguard, custodybook as cb, fanfd, gate, procguard, selfprotect  # noqa: E402
from test_0112_bpf_alcance import cfg_problems  # noqa: E402

GiB = 1 << 30
OFF = {k: 8 * (i + 1) for i, k in enumerate((
    "f_inode", "f_mode", "i_mode", "i_ino", "i_gen", "i_sb", "i_private", "kn_name", "s_dev", "s_magic", "d_inode", "d_parent",
    "d_sb", "p_dentry", "nsproxy", "mnt_ns", "mntns_inum", "t_flags", "group_leader", "f_flags", "cgroups", "dfl_cgrp", "cg_kn",
    "kn_id", "sk_cgrp", "sock_sk", "kn_parent", "f_dentry"))}
FDS = {name: 40 + i for i, name in enumerate(cb.MAPS)}


class Kernel:
    """Los objetos del núcleo que usa Book: mapas, programas y enlaces por un número, y lo fijado en ficheros de verdad."""

    def __init__(self):
        self.next = GiB
        self.maps: dict[int, dict] = {}        # objeto → lo que guarda
        self.shape: dict[int, tuple] = {}
        self.fd: dict[int, int] = {}           # descriptor → objeto
        self.progs = self.links = 0
        self.fail: dict[str, OSError] = {}

    def new(self, obj=None) -> int:
        self.next += 1
        self.fd[self.next] = self.next if obj is None else obj
        return self.next

    def _may(self, what):
        if what in self.fail:
            raise self.fail[what]

    def map_create(self, ks, vs, n, name, kind=1, flags=0):
        self._may("map")
        fd = self.new()
        self.maps[fd] = {b"\0" * 4: b"\0" * vs} if kind == b.BPF_MAP_TYPE_ARRAY else {}
        self.shape[fd] = (kind, ks, vs, n)
        return fd

    def storage(self, name, kind=None):
        return self.map_create(4, 8, 0, name, kind)

    def map_update(self, fd, k, v, flags=0):
        self._may("update")
        self.maps[self.fd[fd]][k] = v

    def map_delete(self, fd, k):
        self.maps[self.fd[fd]].pop(k, None)

    def map_items(self, fd, ks, vs, limit=0, whole=False):
        return dict(self.maps[self.fd[fd]])

    def map_info(self, fd):
        return {"id": self.fd[fd]}

    def prog_load(self, code, btf_id, name=b"", *a, **kw):
        self._may("load")
        self.progs += 1
        return self.new(), ""

    def attach(self, fd):
        self._may("attach")
        self.links += 1
        return self.new()

    def close_fds(self, fds, links=(), **kw):
        for fd in (*links, *fds):
            del self.fd[fd]                    # KeyError: cerrado dos veces

    def replace_pin(self, fd, path):
        self._may("pin")
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write(str(self.fd[fd]))

    def obj_get(self, path, flags=0):
        with open(path, encoding="ascii", newline="\n") as f:
            return self.new(int(f.read()))

    def spec_ok(self, fd, *want):
        return self.shape[self.fd[fd]] == want[:4]


class Sec:
    def __init__(self, path):
        self.path, self.ids = path, {}

    def guard_ids(self, ids):
        self.ids.update(ids)

    def forget_ids(self, names):
        for n in names:
            self.ids.pop(n, None)


class WithKernel(unittest.TestCase):
    def setUp(self):
        self.k = k = Kernel()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.vacant: set = set()
        self.closed: dict = {}                 # ruta → lo que dice _check
        self.gone: set = set()
        self.needed: dict = {}                 # ruta → lo que dice _reason
        self.disk: dict = {}                   # número de disco → su UUID, si no es el de siempre
        self.key: dict = {}                    # ruta → el disco de lo que hay en ella, si no es el pedido
        self.beside: list = []
        self.swallowed: list = []
        for name in ("map_create", "map_update", "map_delete", "map_items", "map_info", "prog_load", "attach", "close_fds",
                     "replace_pin", "obj_get"):
            self.patch(b, name, getattr(k, name))
        if not hasattr(cb.time, "CLOCK_BOOTTIME"):
            clock = mock.patch.object(cb.time, "CLOCK_BOOTTIME", cb.time.CLOCK_MONOTONIC, create=True)
            clock.start()
            self.addCleanup(clock.stop)
        self.patch(b, "inode_storage_create", k.storage)
        self.patch(b, "seed_tries", lambda fd: True)
        self.patch(b, "available", lambda: (True, ""))
        self.patch(b, "secret_sets", lambda: [os.path.join(self.dir, n) for n in sorted(os.listdir(self.dir))])
        self.patch(b, "discard_set", self._discard)
        self.creating = cb.Book._creating
        self.patch(cb.Book, "_creating", staticmethod(contextlib.nullcontext))
        self.patch(cb.Book, "_offsets", staticmethod(lambda: {"hooks": dict.fromkeys((*cb.HOOKS, cb.ENTER_HOOK, *cb.DISK_HOOKS), 1)}))
        self.patch(cb.Book, "_sign", lambda s: None)
        self.patch(cb.Book, "_set_ns", lambda s: s._set_state(ns=1, init=2))
        self.patch(cb.Book, "_resolve", staticmethod(self._resolve))
        self.patch(cb.Book, "_check", lambda s, fd, r: self.closed.get(r.path))
        self.patch(cb, "_reason", lambda path: self.needed.get(path))
        self.patch(cb, "_disk_id", lambda dev: self.disk.get(dev, f"disco-{dev}"))
        self.unmounted: set = set()            # los UUID de los discos que no están montados
        self.patch(cb, "_disk_gone", lambda r: r.fs in self.unmounted)
        self.patch(cb, "_beside", lambda r: list(self.beside))
        self.patch(cb, "_search", lambda r, stop, _sub=None: None)
        self.patch(cb.Book, "_dup", staticmethod(lambda fd: k.new(k.fd[fd])))
        # lo que en marcha hace el hilo del libro, aquí en el momento; con el hilo de verdad, TheThread
        self.work_soon = cb.Book._work_soon
        self.patch(cb.Book, "_work_soon", lambda s: (s._sweep(), s._retry()))
        self.patch(cb, "program", lambda hook, off, m: b"\0" * 8)
        self.patch(cb, "_cgroot", lambda: "/cg")
        self.patch(cb.vitals, "swallowed", lambda where, e=None: self.swallowed.append((where, e)))
        from arx.modules import kshield
        self.patch(kshield, "_map_spec_ok", k.spec_ok)
        self.patch(selfprotect, "_set_occupied", lambda p: p not in self.vacant)
        self.drained: list = []
        self.patch(b, "drain_tries", lambda fd, seen: (self.drained, None))

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _discard(self, path):
        for n in os.listdir(path):
            os.unlink(os.path.join(path, n))
        os.rmdir(path)

    def _resolve(self, r):
        if r.path in self.gone:
            raise cb.Refused("no está", 2)
        r = r._replace(dev=self.key.get(r.path, r.dev))
        return self.k.new(), cb.ROOT_KEY.pack(r.ino, r.dev, 7), r

    def set(self, name):
        path = os.path.join(self.dir, name)
        os.mkdir(path)
        return path

    def keeper(self, path):
        return types.SimpleNamespace(sec=Sec(path), sec_state="kernel")

    def pins(self, path):
        return sorted(n for n in os.listdir(path) if n.startswith("cu_"))


ONE, TWO = cb.Root(1, 5, 100, "/srv/a", True, "disco-5"), cb.Root(2, 5, 101, "/srv/b")
ALL_PINS = sorted([cb.PIN + h for h in cb.HOOKS] + [cb.PIN_MAP + n for n in cb.MAPS])


class NothingInCustody(WithKernel):
    def test_nothing_is_created_loaded_or_pinned(self):
        path = self.set("one")
        book = cb.Book(self.keeper(path))
        book.set_roots([])
        book.set_readers({})
        book.set_readers({9: {1}})
        for _ in range(3):
            self.assertEqual(book.poll(), [])
        self.assertFalse(book.active())
        self.assertEqual((book.own_fds(), book.rooms(), book.closing(), book.absent(), book.since()), ([], {}, [], {}, None))
        with self.assertRaises(cb.Refused):
            book.open_room(9, 1)
        book.close_room(9)
        book.handover()
        book.release()
        self.assertEqual((self.k.fd, self.k.progs, self.k.links, os.listdir(path)), ({}, 0, 0, []))
        self.assertEqual(self.swallowed, [])

    def test_without_a_pinned_set_neither(self):
        book = cb.Book(None)
        book.set_roots([])
        self.assertEqual((book.poll(), self.k.fd), ([], {}))

    def test_asking_if_it_could_leaves_nothing_loaded(self):
        path = self.set("one")
        book = cb.Book(self.keeper(path))
        self.assertIsNone(book.ready())
        self.assertEqual((self.k.progs, self.k.links, self.k.fd, os.listdir(path)), (len(cb.HOOKS) + 1, 0, {}, []))
        self.assertIsNone(book.ready())
        self.assertEqual(self.k.progs, len(cb.HOOKS) + 1)      # se recuerda


class WhyItCannot(WithKernel):
    def test_the_self_protection_must_decide_in_the_kernel(self):
        keeper = self.keeper(self.set("one"))
        keeper.sec_state = "off"
        self.assertIn("autoprotección", cb.Book(keeper).ready())
        self.assertIn("autoprotección", cb.Book(self.keeper(None)).ready())
        self.assertEqual(self.k.fd, {})

    def test_a_missing_hook_is_named(self):
        def missing():
            raise cb.Refused("falta inode_setattr")
        self.patch(cb.Book, "_offsets", staticmethod(missing))
        self.assertEqual(cb.Book(self.keeper(self.set("one"))).ready(), "falta inode_setattr")

    def test_the_kernels_no_is_told_and_asked_again_later(self):
        book = cb.Book(self.keeper(self.set("one")))
        self.k.fail["load"] = PermissionError(1, "Operation not permitted")
        self.assertIn("no acepta", book.ready())
        del self.k.fail["load"]
        self.assertIn("no acepta", book.ready())
        book._bad = (book._bad[0], 0.0)
        self.assertIsNone(book.ready())


class TheFolders(WithKernel):
    def setUp(self):
        super().setUp()
        self.path = self.set("one")
        self.book = cb.Book(self.keeper(self.path))

    def test_they_are_pinned_and_only_the_registered_gate_writes_their_maps(self):
        self.book.set_roots([ONE, TWO])
        self.assertEqual(self.pins(self.path), ALL_PINS)
        self.assertEqual(sorted(self.book.keeper.sec.ids), sorted(cb.PIN_MAP + n for n in cb.MAPS))
        self.assertEqual(sorted(self.book._real_keys().values()), [1, 2])
        self.assertTrue(self.book.active())
        self.assertGreater(self.book.since() or 1, 0)
        state = self.book._state()
        self.assertEqual(state[1], 1 << (100 & 63) | 1 << (101 & 63))
        self.assertEqual(state[0], 0)

    def test_one_goes_and_the_other_stays(self):
        self.book.set_roots([ONE, TWO])
        progs = self.k.progs
        self.book.set_roots([TWO])
        self.assertEqual(list(self.book._real_keys().values()), [2])
        self.assertEqual(self.book._state()[1], 1 << (101 & 63))
        self.assertEqual(self.k.progs, progs)                   # los programas ya estaban

    def test_an_empty_list_is_not_a_release(self):
        self.book.set_roots([ONE])
        with self.assertRaises(ValueError):
            self.book.set_roots([])
        self.assertEqual(list(self.book._real_keys().values()), [1])

    def test_bad_ids_change_nothing(self):
        for bad in ([ONE, ONE], [ONE._replace(id=0)], [ONE._replace(id=cb.TMP_BIT)], [ONE, ONE._replace(id=2)]):
            with self.assertRaises(ValueError):
                self.book.set_roots(bad)
        self.assertEqual(self.k.fd, {})

    def test_one_that_is_not_there_is_told_and_looked_for_again(self):
        self.gone.add("/srv/b")
        self.book.set_roots([ONE, TWO])
        self.assertEqual(list(self.book.absent()), [2])
        self.assertEqual(list(self.book._real_keys().values()), [1])
        self.gone.clear()
        self.book.poll()
        self.assertEqual(list(self.book.absent()), [2])         # aún no toca
        self.book._retry_at = 0.0
        self.book.poll()
        self.assertEqual(self.book.absent(), {})
        self.assertEqual(sorted(self.book._real_keys().values()), [1, 2])

    def test_one_that_goes_away_keeps_its_keys(self):
        self.book.set_roots([ONE, TWO])
        self.gone.add("/srv/b")
        self.book.set_roots([ONE, TWO])
        self.assertEqual(sorted(self.book._real_keys().values()), [1, 2])
        self.assertEqual(list(self.book.absent()), [2])

    def test_one_the_kernel_did_not_close_is_told(self):
        self.closed["/srv/a"] = "no está cerrada"
        self.book.set_roots([ONE])
        self.assertEqual(self.book.absent(), {1: "no está cerrada"})

    def test_a_failure_the_first_time_leaves_nothing(self):
        for what in ("map", "update", "load", "attach", "pin"):
            with self.subTest(what):
                self.k.fail = {what: PermissionError(1, what)}
                with self.assertRaises(OSError):
                    self.book.set_roots([ONE])
                self.assertEqual((self.k.fd, self.pins(self.path), self.book.active(), self.book.keeper.sec.ids),
                                 ({}, [], False, {}))
        self.k.fail = {}
        self.book.set_roots([ONE])
        self.assertTrue(self.book.active())

    def test_a_failure_later_keeps_what_there_was(self):
        self.book.set_roots([ONE])
        self.k.fail = {"update": PermissionError(1, "x")}
        with self.assertRaises(OSError):
            self.book.set_roots([ONE, TWO])
        self.assertTrue(self.book.active())
        self.assertEqual(self.pins(self.path), ALL_PINS)
        self.assertEqual(list(self.book.roots), [1])

    def test_released_nothing_is_left(self):
        self.book.set_roots([ONE, TWO])
        self.book.release()
        self.assertEqual((self.k.fd, self.pins(self.path), self.book.keeper.sec.ids, self.book.roots), ({}, [], {}, {}))
        self.book.set_roots([])

    def test_released_it_can_be_used_again(self):
        self.book.set_roots([ONE])
        self.book.release()
        self.book.set_roots([TWO])
        self.assertEqual((self.pins(self.path), list(self.book.roots), self.book.active()), (ALL_PINS, [2], True))
        self.assertEqual(len(self.book.own_fds()), len(set(self.book.own_fds())))


class TheReaders(WithKernel):
    def setUp(self):
        super().setUp()
        self.path = self.set("one")
        self.book = cb.Book(self.keeper(self.path))

    def test_the_entry_program_is_there_only_while_they_are(self):
        self.book.set_roots([ONE])
        self.assertNotIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))
        self.book.set_readers({77: {1}})
        self.assertIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))
        keys = {cb.READER_KEY.unpack(k)[:2] for k in self.k.map_items(self.book.maps["readers"], 0, 0)}
        self.assertEqual(keys, {(77, 0), (77, 1)})
        self.book.set_readers({78: {1}})
        keys = {cb.READER_KEY.unpack(k)[:2] for k in self.k.map_items(self.book.maps["readers"], 0, 0)}
        self.assertEqual(keys, {(78, 0), (78, 1)})
        self.book.set_readers({})
        self.assertNotIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))
        self.assertEqual(self.book._state()[3], 0)

    def test_declared_before_the_first_folder(self):
        self.book.set_readers({77: {1}})
        self.assertEqual(self.k.fd, {})
        self.book.set_roots([ONE])
        self.assertEqual(self.book._state()[3], 1)
        self.assertIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))

    def test_without_a_cgroup_of_its_own_for_systemd_there_are_none(self):
        self.patch(cb.Book, "_set_ns", lambda s: s._set_state(ns=1, init=0))
        self.book.set_roots([ONE])
        with self.assertRaises(cb.Refused):
            self.book.set_readers({77: {1}})
        self.assertEqual(self.k.map_items(self.book.maps["readers"], 0, 0), {})


class TheDescriptors(WithKernel):
    """El guardián de los mapas pide own_fds mientras otro hilo carga lo de custodia."""

    def setUp(self):
        super().setUp()
        k = self.kp = self.keeper(self.set("one"))
        k.lock, k._guardian_objects, self.shown = threading.Lock(), [], []
        k.mg = types.SimpleNamespace(hold=lambda: None, release=lambda: None, hold_attempts=lambda: [],
                                     protect_ids=lambda fds, **kw: self.shown.append(set(fds())))
        k._arx_fds = lambda: k.custody.own_fds()
        k.creating = types.MethodType(selfprotect.Keeper.creating, k)
        self.patch(selfprotect, "_shared_fds", lambda k: [])
        self.patch(cb.Book, "_creating", self.creating)
        self.book = k.custody = cb.Book(k)

    def test_two_that_create_at_once_do_not_wait_for_each_other(self):
        loading, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)
        real = b.prog_load

        def slow(*a, **kw):
            loading.set()
            go.wait(20)
            return real(*a, **kw)
        self.patch(b, "prog_load", slow)

        def other():
            with self.kp.creating():
                loading.wait(20)
        both = [threading.Thread(target=f, daemon=True) for f in (other, lambda: self.book.set_roots([ONE]))]
        for t in both:
            t.start()
        both[0].join(10)                                        # acaba aunque el otro siga cargando, con el cerrojo del libro
        self.assertFalse(both[0].is_alive())
        go.set()
        both[1].join(10)
        self.assertFalse(both[1].is_alive())
        self.assertEqual(list(self.book._real_keys().values()), [1])

    def test_what_is_being_created_is_already_in_the_list(self):
        made: list[int] = []
        for name in ("map_create", "inode_storage_create", "attach"):
            self.patch(b, name, lambda *a, real=getattr(b, name): made.append(real(*a)) or made[-1])
        real = b.prog_load
        self.patch(b, "prog_load", lambda *a: made.append((got := real(*a))[0]) or got)
        self.book.set_roots([ONE])
        self.assertTrue(made)
        self.assertLessEqual(set(made), set().union(*self.shown))
        self.assertLessEqual(set(self.book.links.values()), self.shown[-1])
        self.assertEqual(self.book._new, ())

    def test_the_trial_leaves_none_open_when_the_list_is_made(self):
        self.assertIsNone(self.book.ready())
        self.assertEqual(self.shown, [set()])
        self.assertEqual(self.k.fd, {})


class TheRooms(WithKernel):
    def setUp(self):
        super().setUp()
        self.path = self.set("one")
        self.book = cb.Book(self.keeper(self.path))
        self.book.set_roots([ONE, TWO])
        self.procs = {77: [4001], 78: [4002]}
        self.patch(cb, "_cgroup_dir", lambda cg: f"/cg/{cg}" if cg in self.procs else None)
        self.patch(cb, "_ints", lambda p: self.procs.get(int(p.split("/")[2]), []))
        self.patch(cb, "_own_tmp", lambda pid: [self.k.new()])
        self.patch(cb, "_key", lambda fd: cb.ROOT_KEY.pack(5000 + fd % 50, 9, 1))
        self.patch(cb, "_pids", lambda: [])
        self.emptied: list = []
        self.patch(cb, "_empty_dir", self.emptied.append)
        self.marked: list = []
        self.patch(cb.Book, "_mark", lambda s, at, cg: self.marked.append((at, cg)))

    def test_opened_closed_and_forgotten(self):
        before = dict(self.book._real_keys())
        self.book.open_room(77, 1)
        self.assertEqual((self.book.rooms(), self.marked), ({77: 1}, [("/cg/77", 77)]))
        self.assertEqual(self.book._state()[0], 1)
        self.assertIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))
        self.assertEqual([v for v in self.book._real_keys().values() if v & cb.TMP_BIT], [cb.TMP_BIT + 1])
        self.book.close_room(77)                                # con procesos: cerrada, y aún sin olvidar
        self.assertEqual((self.book.rooms(), self.book.closing(), self.emptied), ({}, [77], []))
        del self.procs[77]
        self.book.poll()
        self.assertEqual((self.book.closing(), len(self.emptied), self.book._state()[0]), ([], 1, 0))
        self.assertEqual(self.book._real_keys(), before)
        self.assertNotIn(cb.PIN + cb.ENTER_HOOK, self.pins(self.path))

    def test_a_release_does_not_wait_for_the_folders_to_be_emptied(self):
        self.book.open_room(77, 1)
        self.book.open_room(78, 1)
        inside, go, emptied = threading.Event(), threading.Event(), []
        self.addCleanup(go.set)

        def empty(fd):
            inside.set()
            go.wait(20)
            emptied.append(fd in self.k.fd)
        self.patch(cb, "_empty_dir", empty)
        del self.procs[77]                                      # la otra tiene procesos: la suya es de systemd
        done = threading.Thread(target=self.book.release, daemon=True)
        done.start()
        done.join(10)
        self.assertFalse(done.is_alive())
        self.assertTrue(inside.wait(20))
        self.assertEqual((self.book.active(), self.pins(self.path)), (False, []))
        go.set()
        last = [t for t in threading.enumerate() if t.name == "arx-custody-end"]
        for t in last:
            t.join(20)
        self.assertEqual((emptied, self.k.fd), ([True], {}))

    def test_each_with_its_own_temporary_folder(self):
        self.book.open_room(77, 1)
        self.book.open_room(78, 1)
        self.assertEqual(len({t for _r, t in self.book._rooms().values()}), 2)

    def test_a_number_still_in_use_is_not_given_to_another(self):
        held = self.book._tmp[cb.TMP_BIT + 1] = [self.k.new()]
        self.book.open_room(77, 1)
        self.assertEqual(self.book._rooms()[77], (1, cb.TMP_BIT + 2))
        self.assertIs(self.book._tmp[cb.TMP_BIT + 1], held)

    def test_what_is_refused(self):
        self.book.open_room(77, 1)
        for cg, root in ((77, 1), (78, 9), (79, 1)):            # ya abierta; sin esa carpeta; sin procesos
            with self.subTest(cg=cg, root=root), self.assertRaises(cb.Refused):
                self.book.open_room(cg, root)
        self.assertEqual(self.book.rooms(), {77: 1})

    def test_a_folder_that_is_not_protected_now_has_no_rooms(self):
        self.closed["/srv/a"] = "no está cerrada"
        self.book.set_roots([ONE, TWO])
        with self.assertRaises(cb.Refused) as e:
            self.book.open_room(77, 1)
        self.assertEqual(str(e.exception), "no está cerrada")

    def test_one_that_could_not_be_marked_has_no_access(self):
        def no(_s, at, cg):
            raise cb.Refused("hilos")
        self.patch(cb.Book, "_mark", no)
        with self.assertRaises(cb.Refused):
            self.book.open_room(77, 1)
        self.assertEqual((self.book.rooms(), self.book.closing()), ({}, [77]))

    def test_what_was_denied_is_told_with_its_folder(self):
        self.book.open_room(77, 2)
        tmp = self.book._rooms()[77][1]
        self.drained = [{"sender": 50, "n": 3, "sig": cb.READ_MARK, "target": 1, "uid": 0, "comm": "cat"},
                        {"sender": 51, "n": 1, "sig": cb.NAMES_MARK, "target": tmp, "uid": 1000, "comm": "ls"},
                        {"sender": os.getpid(), "n": 1, "sig": cb.NAMES_MARK, "target": 1, "uid": 0, "comm": "arx"}]
        got = self.book.poll()
        self.assertEqual([(d["root"], d["uid"], d["comm"], d["op"], d["n"]) for d in got],
                         [(1, 0, "cat", "read", 3), (2, 1000, "ls", "names", 1)])

    def test_one_that_fails_half_open_closes_everything_once(self):
        """Falle donde falle: ningún descriptor cerrado dos veces ni suelto, y ninguna sala con acceso."""
        real, base = self.k.map_update, len(self.k.fd)
        for nth in range(1, 9):
            calls = [0]

            def update(fd, k, v, flags=0, nth=nth, calls=calls):
                calls[0] += 1
                if calls[0] == nth:
                    raise OSError(12, "x")
                real(fd, k, v, flags)
            with self.subTest(nth=nth), mock.patch.object(b, "map_update", update):
                try:
                    self.book.open_room(77, 1)
                except KeyError as e:
                    self.fail(f"cerrado dos veces: {e}")
                except OSError:
                    self.assertEqual(self.book.rooms(), {})
            self.book.close_room(77)
            with mock.patch.object(cb.Book, "_alive", staticmethod(lambda cg: False)):
                self.book.poll()
            self.assertEqual((self.book._rooms(), self.book._tmp, self.book._state()[0]), ({}, {}, 0))
            self.assertEqual(len(self.k.fd), base)
            self.assertFalse(any(v & cb.TMP_BIT for v in self.book._real_keys().values()))

    def test_undoing_one_goes_on_after_a_failure(self):
        self.book._tmp[cb.TMP_BIT + 1] = [self.k.new()]
        self.book._set_state(rooms=1)
        base = len(self.k.fd)
        self.patch(cb.Book, "_put_keys", mock.Mock(side_effect=OSError(12, "x")))
        self.book._undo_room(77, cb.TMP_BIT + 1, 0)
        self.assertEqual((self.book._tmp, len(self.k.fd), self.book._state()[0]), ({}, base - 1, 0))

    def _closed(self):
        self.book.open_room(77, 1)
        self.book.close_room(77)
        del self.procs[77]

    def test_one_of_its_folders_already_gone_does_not_stop_the_others(self):
        self.patch(cb, "_own_tmp", lambda pid: [self.k.new(), self.k.new(), self.k.new()])
        self._closed()

        def empty(fd):
            self.emptied.append(fd)
            if len(self.emptied) == 1:
                raise FileNotFoundError(2, "x")
        self.patch(cb, "_empty_dir", empty)
        self.book.poll()
        self.assertEqual((len(self.emptied), self.book.closing()), (3, []))

    def test_one_that_cannot_be_emptied_stays_closed_and_the_rest_is(self):
        self.patch(cb, "_own_tmp", lambda pid: [self.k.new(), self.k.new()])
        self._closed()
        self.patch(cb, "_empty_dir", mock.Mock(side_effect=[OSError(16, "x"), None, None, None]))
        self.book.poll()
        self.assertEqual((cb._empty_dir.call_count, self.book.closing()), (2, [77]))
        self.book.poll()
        self.assertEqual(self.book.closing(), [])

    def test_a_process_that_goes_while_it_is_looked_at_means_looking_again(self):
        """El que se fue pudo dejar otro: solo se olvida la sala tras una vuelta en que se vieron todos."""
        self._closed()
        rounds = [[10, 11], [10, 12], [10, 12], [10, 12]]
        self.patch(cb, "_pids", lambda: rounds.pop(0) if len(rounds) > 1 else rounds[0])

        def pidfd(pid):
            if pid == 11:
                raise ProcessLookupError(3, "x")
            return os.open(os.devnull, os.O_RDONLY) if pid != 12 else os.open(os.sep, os.O_RDONLY)
        import stat
        self.patch(cb.os, "pidfd_open", pidfd) if hasattr(os, "pidfd_open") else self._pidfd(pidfd)
        self.patch(cb.Book, "_marked", lambda s, fd, marks=None: 77 if stat.S_ISDIR(os.fstat(fd).st_mode) else 0)
        self.assertEqual(self.book._deserted({77}, 0), set())
        rounds[:] = [[10], [10, 11], [10, 12]]                  # y el que se fue, en la vuelta que ya iba a acabar
        self.assertEqual(self.book._deserted({77}, 0), set())
        rounds[:] = [[10]]
        self.assertEqual(self.book._deserted({77}, 0), {77})

    def _pidfd(self, fake):
        p = mock.patch.object(cb.os, "pidfd_open", fake, create=True)
        p.start()
        self.addCleanup(p.stop)

    def test_the_lock_is_free_while_it_is_emptied(self):
        inside, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def empty(fd):
            inside.set()
            go.wait(20)
        self.patch(cb, "_empty_dir", empty)
        self.book.open_room(77, 1)
        self.book.open_room(78, 1)
        self.patch(cb.Book, "_work_soon", self.work_soon)       # el hilo de verdad
        del self.procs[77]
        self.book.close_room(77)
        self.assertTrue(inside.wait(20))
        self.assertTrue(self.book._lock.acquire(timeout=5))
        self.book._lock.release()
        self.assertEqual((self.book.poll(), self.book.rooms(), self.book.closing()), ([], {78: 1}, [77]))
        worker = self.book._worker
        go.set()
        worker.join(20)
        self.assertFalse(worker.is_alive())
        self.assertEqual((self.book.closing(), self.book.rooms(), self.book._worker), ([], {78: 1}, None))

    def test_asking_what_was_denied_waits_for_nobody(self):
        got = []
        with self.book._lock:
            t = threading.Thread(target=lambda: got.append(self.book.poll()))
            t.start()
            t.join(5)
        self.assertEqual(got, [[]])


class WhileMapsAreMade(WithKernel):
    def test_the_gate_says_that_it_makes_them(self):
        """_make_maps, dentro de `creating` del gate, que es quien los crea."""
        on = []

        @contextlib.contextmanager
        def creating():
            on.append(1)
            yield
            on.pop()
        self.patch(cb.Book, "_creating", self.creating)
        keeper = self.keeper(self.set("one"))
        keeper.creating = creating
        during = []
        real = self.k.map_create
        self.patch(b, "map_create", lambda *a, **kw: (during.append(len(on)), real(*a, **kw))[1])
        cb.Book(keeper).set_roots([ONE])
        self.assertTrue(during)
        self.assertEqual((set(during), on), ({1}, []))


class FromOneGateToTheNext(WithKernel):
    def setUp(self):
        super().setUp()
        self.path = self.set("one")
        self.book = cb.Book(self.keeper(self.path))
        self.book.set_roots([ONE])

    def test_the_next_one_takes_what_is_pinned(self):
        self.book.handover()
        self.assertEqual((self.k.fd, self.pins(self.path)), ({}, ALL_PINS))
        progs = self.k.progs
        nxt = cb.Book(self.keeper(self.path))
        self.assertTrue(nxt.active())
        self.assertEqual(self.k.progs, progs)                   # recoger no carga nada
        self.assertEqual(list(nxt._real_keys().values()), [1])
        nxt.set_roots([ONE])
        self.assertEqual(self.k.progs, progs + len(cb.HOOKS))
        nxt.release()
        self.assertEqual((self.k.fd, self.pins(self.path)), ({}, []))

    def test_what_another_version_left_goes_on_until_replaced(self):
        self.book.handover()
        with open(os.path.join(self.path, cb.PIN_MAP + "roots"), encoding="ascii", newline="\n") as f:
            self.k.shape[int(f.read())] = (1, 8, 4, 9)
        nxt = cb.Book(self.keeper(self.path))
        self.assertTrue(nxt.active())
        self.assertEqual((nxt.maps, len(nxt._stale)), ({}, len(cb.HOOKS)))
        self.k.fail = {"load": PermissionError(1, "x")}
        with self.assertRaises(OSError):
            nxt.set_roots([ONE])
        self.assertTrue(nxt.active())
        self.assertEqual([n for n in ALL_PINS if n not in self.pins(self.path)], [])
        self.k.fail = {}
        nxt.set_roots([ONE])
        self.assertEqual((nxt._stale, self.pins(self.path)), ({}, ALL_PINS))
        self.assertEqual(list(nxt._real_keys().values()), [1])

    def test_a_vacant_set_is_collected_by_the_next_gate(self):
        self.book.handover()
        self.vacant.add(self.path)
        two = self.set("two")
        nxt = cb.Book(self.keeper(two))
        self.assertTrue(nxt.active())
        self.assertEqual((self.pins(two), os.path.exists(self.path)), (ALL_PINS, False))

    def test_release_with_the_protection_off_reaches_the_vacant_set(self):
        self.book.handover()
        nxt = cb.Book(self.keeper(None))
        nxt.release()
        self.assertEqual(self.pins(self.path), ALL_PINS)        # the one that has somebody in it, no
        self.vacant.add(self.path)
        nxt.release()
        self.assertFalse(os.path.exists(self.path))

    def test_one_with_another_gate_in_it_is_not_touched(self):
        self.book.handover()
        nxt = cb.Book(self.keeper(self.set("two")))
        self.assertFalse(nxt.active())
        self.assertEqual(self.pins(self.path), ALL_PINS)

    def test_the_gates_set_changes_while_it_runs(self):
        two = self.set("two")
        self.book.keeper.sec = Sec(two)
        self.book.poll()
        self.assertEqual((self.pins(two), self.pins(self.path)), (ALL_PINS, []))
        self.assertEqual(len(self.book.keeper.sec.ids), len(cb.MAPS))
        self.assertTrue(self.book.active())

    def test_a_set_that_comes_late_is_looked_at(self):
        self.book.handover()
        nxt = cb.Book(self.keeper(None))
        self.assertFalse(nxt.active())
        nxt.keeper.sec = Sec(self.path)
        nxt.poll()
        self.assertTrue(nxt.active())

    def test_its_own_is_collected_though_the_others_cannot_be_read(self):
        self.book.handover()
        self.patch(b, "secret_sets", mock.Mock(side_effect=PermissionError(1, "x")))
        nxt = cb.Book(self.keeper(self.path))
        self.assertTrue(nxt.active())
        self.assertEqual((list(nxt._real_keys().values()), self.pins(self.path)), ([1], ALL_PINS))
        self.assertEqual([w for w, _e in self.swallowed], ["custodybook.gather"])

    def _next(self, broken):
        """El siguiente gate con un conjunto libre que no se deja trasladar, y qué hay fijado antes."""
        self.book.handover()
        other = self.set("two")
        with open(os.path.join(other, cb.PIN + "file_open"), "w", encoding="ascii", newline="\n") as f:
            f.write("1")
        self.vacant.add(other)
        self.patch(cb, "carry", broken)
        return cb.Book(self.keeper(self.path)), other

    def test_another_set_that_cannot_be_moved_does_not_stop_its_own(self):
        moved = mock.Mock(side_effect=PermissionError(1, "x"))
        nxt, other = self._next(moved)
        self.assertEqual((nxt.active(), len(nxt.links), list(nxt._real_keys().values())), (True, len(cb.HOOKS), [1]))
        nxt.poll()
        self.assertEqual(moved.call_count, 1)
        nxt._again = 0.0                                        # y se vuelve a intentar
        nxt.poll()
        self.assertEqual([c.args for c in moved.call_args_list], [(other, self.path)] * 2)

    def test_what_another_set_keeps_pending_does_not_delay_its_own(self):
        nxt, _other = self._next(mock.Mock(side_effect=PermissionError(1, "x")))
        settle = mock.Mock(side_effect=[PermissionError(1, "x"), None])
        self.assertIsNotNone(nxt._again)
        with mock.patch.object(nxt, "_settle", settle):
            nxt.poll()
            nxt.poll()                                          # falló: no antes de su plazo
            self.assertEqual(settle.call_count, 1)
            nxt._settle_at = 0.0
            nxt.poll()
        self.assertEqual(settle.call_count, 2)

    def test_what_is_pinned_and_not_collected_survives_a_failed_load(self):
        self.book.handover()
        self.patch(b, "obj_get", mock.Mock(side_effect=PermissionError(1, "x")))
        real, n = os.listdir, [0]

        def listdir(path="."):
            n[0] += path == self.path
            if path == self.path and n[0] == 1:
                raise PermissionError(1, "x")
            return real(path)
        with mock.patch.object(cb.os, "listdir", listdir):
            nxt = cb.Book(self.keeper(self.path))
        self.assertFalse(nxt.maps or nxt._stale)
        self.k.fail["load"] = PermissionError(1, "x")
        with self.assertRaises(OSError):
            nxt.set_roots([ONE])
        self.assertEqual((self.pins(self.path), self.k.fd, nxt.maps), (ALL_PINS, {}, {}))

    def test_a_failure_after_collecting_leaves_a_book_that_holds_it(self):
        self.book.handover()
        keeper = self.keeper(self.path)
        real = keeper.sec.guard_ids
        keeper.sec.guard_ids = mock.Mock(side_effect=OSError(7, "x"))
        nxt = cb.Book(keeper)                                   # no lanza
        self.assertEqual((nxt.active(), len(self.k.fd)), (True, len(cb.MAPS) + len(cb.HOOKS)))
        self.assertEqual(sorted(self.k.fd), sorted([*nxt.maps.values(), *nxt.links.values()]))
        keeper.sec.guard_ids = real
        nxt._again = 0.0
        nxt.poll()
        self.assertEqual(len(keeper.sec.ids), len(cb.MAPS))
        nxt.release()
        self.assertEqual((self.k.fd, self.pins(self.path)), ({}, []))

    def test_what_was_collected_decides_already(self):
        self.book.handover()
        nxt = cb.Book(self.keeper(self.path))
        progs, self.k.fail["load"] = self.k.progs, PermissionError(1, "x")
        self.assertIsNone(nxt.ready())
        self.assertEqual(self.k.progs, progs)

    def test_the_sets_that_nobody_holds_any_more(self):
        self.assertEqual(self.book.orphaned(), [])
        two = self.set("two")
        nxt = cb.Book(self.keeper(two))
        lives = [True]
        self.patch(cb, "_owner_lives", lambda p: lives[0])
        self.assertEqual(nxt.orphaned(), [])                    # vive
        lives[0] = False
        self.assertEqual((nxt.orphaned(), self.book.orphaned(), cb.orphaned_sets()), ([self.path], [], [self.path]))
        self.vacant.add(self.path)
        self.assertEqual(cb.orphaned_sets(), [])                # ese lo recoge el siguiente
        self.vacant.clear()
        self.patch(cb, "_owner_lives", mock.Mock(side_effect=PermissionError(1, "x")))
        self.assertEqual((cb.orphaned_sets(), [w for w, _e in self.swallowed]), ([], ["custodybook.orphaned_sets"]))

    def test_a_folder_already_released_is_not_kept_by_a_later_failure(self):
        self.patch(b, "secret_sets", mock.Mock(side_effect=PermissionError(1, "x")))
        with contextlib.suppress(OSError):
            self.book.release()
        self.assertEqual((self.book.roots, self.k.fd, self.pins(self.path)), ({}, {}, []))


class ThePutFolders(WithKernel):
    """Lo que ya está en custodia se protege siempre, esté donde esté."""

    def setUp(self):
        super().setUp()
        self.book = cb.Book(self.keeper(self.set("one")))

    def _set(self, roots):
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.book.set_roots(roots)
        return out.getvalue()

    def test_one_the_server_needs_now_is_protected_and_told_once(self):
        self.needed["/srv/a"] = "la casa de alguien"
        self.assertIn("la casa de alguien", self._set([ONE]))
        self.assertEqual((list(self.book._real_keys().values()), self.book.absent()), ([1], {}))
        self.assertIn("la casa de alguien", self.book.notes()[1])
        self.assertEqual(self._set([ONE]), "")

    def test_one_with_another_name_is_protected_there(self):
        self.gone.add("/srv/a")
        self.beside = ["/datos/a"]
        self.assertIn("/datos/a", self._set([ONE]))
        self.assertEqual((list(self.book._real_keys().values()), self.book.absent(), self.book.moved()),
                         ([1], {}, {1: "/datos/a"}))
        self.assertEqual(self.book.roots[1].path, "/srv/a")
        self.beside = []
        self._set([ONE])                                        # se recuerda dónde
        self.assertEqual((self.book.absent(), self.book.moved()), ({}, {1: "/datos/a"}))

    def test_a_place_the_server_needs_is_only_for_the_same_one(self):
        self.gone.add("/srv/a")
        self.beside, self.needed["/usr/a"] = ["/usr/a"], "la necesita"
        self._set([ONE])
        self.assertIn("la necesita", self.book.absent()[1])     # tras un arranque no es seguro que sea ella
        self.gone.clear()
        self._set([ONE])
        self.gone.add("/srv/a")
        self._set([ONE])                                        # el núcleo ya la conoce: es ella
        self.assertEqual((self.book.absent(), self.book.moved()), ({}, {1: "/usr/a"}))

    def test_the_whole_disk_is_searched_and_what_is_not_found_is_told(self):
        self.gone.add("/srv/a")
        self._set([ONE, TWO])
        self.assertIn(1, self.book.absent())
        self.book._hunt()
        self.assertIn("en ningún otro", self.book.absent()[1])
        self.book._retry_at = 0.0
        self.book._retry()
        self.assertIn("en ningún otro", self.book.absent()[1])
        looked = mock.Mock(return_value="/otra/a")
        self.patch(cb, "_search", looked)
        self.book._hunt()
        self.assertEqual(looked.call_count, 0)                  # aún no toca
        self.book._lost = {1: (1e-9, 60.0)}
        with contextlib.redirect_stdout(None):
            self.book._hunt()
        self.assertEqual((self.book.absent(), self.book.moved()), ({}, {1: "/otra/a"}))
        self.assertEqual(sorted(self.book._real_keys().values()), [1, 2])


    def test_one_that_leaves_its_place_and_is_not_found_is_still_closed(self):
        self._set([ONE, TWO])
        self.gone.add("/srv/a")
        self._turn()
        self.assertIn("se está buscando", self.book.absent()[1])
        self.assertIn("sigue cerrada", self.book.absent()[1])
        self.book._hunt()
        for _ in range(2):
            self.assertIn("sigue cerrada y no se ha encontrado", self.book.absent()[1])
            self._turn()
        self.assertEqual(sorted(self.book._real_keys().values()), [1, 2])

    def test_without_its_disk_it_is_not_searched_until_it_is_mounted(self):
        looked = mock.Mock(return_value="/otra/a")
        self.patch(cb, "_search", looked)
        self.gone.add("/srv/a")
        self.unmounted.add(ONE.fs)
        self._set([ONE])
        with contextlib.redirect_stdout(None):
            self.book._hunt()
        self.assertIn("no está montado", self.book.absent()[1])
        self.assertEqual(looked.call_count, 0)
        self.unmounted.clear()
        with contextlib.redirect_stdout(None):
            self.book._hunt()
        self.assertEqual((self.book.absent(), self.book.moved()), ({}, {1: "/otra/a"}))

    def test_what_is_mounted_is_looked_at_soon_and_not_more_than_every_ten_seconds(self):
        self._set([ONE])
        start, clock, turns = cb.time.monotonic(), [0.0], []
        mounted: set = set()
        self.patch(cb.time, "monotonic", lambda: start + clock[0])
        self.patch(cb.Book, "_mounted_now", lambda s: clock[0] in mounted)
        self.patch(cb.Book, "_shifted", lambda *_a: turns.append(clock[0]) or False)

        def run(first, last):
            turns.clear()
            for n in range(first, last):
                clock[0] = float(n)
                self.book.poll()
            return list(turns)
        self.assertEqual(run(1, 60), [30.0])
        mounted.update(map(float, range(60, 85)))
        self.assertEqual(run(60, 120), [60.0, 70.0, 80.0, 90.0])      # the last one is seen as well
        mounted.add(135.0)
        self.assertEqual(run(120, 150), [120.0, 135.0])

    def _turn(self):
        self.book._retry_at = 0.0
        with contextlib.redirect_stdout(None):
            self.book.poll()

    def test_one_that_goes_back_to_its_place_is_seen(self):
        self.gone.add("/srv/a")
        self.beside = ["/datos/a"]
        self._set([ONE])
        self.gone, self.beside = {"/datos/a"}, []
        self.book.poll()
        self.assertEqual(self.book.moved(), {1: "/datos/a"})    # aún no toca
        self._turn()
        self.assertEqual((self.book.moved(), self.book.notes(), self.book.absent()), ({}, {}, {}))

    def test_one_that_is_moved_while_it_is_in_custody_is_seen(self):
        self._set([ONE, TWO])
        self.gone.add("/srv/a")
        self.beside = ["/datos/a"]
        self._turn()
        self.assertEqual((self.book.moved(), self.book.absent()), ({1: "/datos/a"}, {}))

    def test_while_nothing_moves_a_turn_only_opens_where_they_are(self):
        self._set([ONE, TWO])
        self.gone.add("/srv/a")
        self.beside = ["/datos/a"]
        self._turn()
        opened = []
        self.patch(cb.Book, "_resolve", staticmethod(lambda r: opened.append(r.path) or self._resolve(r)))
        self.patch(cb.Book, "_apply", mock.Mock(side_effect=AssertionError("nada ha cambiado")))
        self._turn()
        self.assertEqual(opened, ["/srv/a", "/datos/a", "/srv/b"])

    def test_a_turn_looks_for_moves_without_the_lock(self):
        self._set([ONE])
        inside, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def slow(r):
            inside.set()
            go.wait(20)
            return self._resolve(r)
        self.patch(cb.Book, "_resolve", staticmethod(slow))
        self.book._retry_at = 0.0
        turn = threading.Thread(target=self.book._retry, daemon=True)
        turn.start()
        self.assertTrue(inside.wait(20))
        self.assertTrue(self.book._lock.acquire(blocking=False))
        self.book._lock.release()
        go.set()
        turn.join(20)
        self.assertFalse(turn.is_alive())

    def test_what_is_put_in_its_place_does_not_let_it_go(self):
        self._set([ONE])
        first = set(self.book._real_keys())
        self.key["/srv/a"] = 6                                  # otro disco montado encima
        self._turn()
        self.assertEqual(len(self.book._real_keys()), 2)
        self.assertLess(first, set(self.book._real_keys()))
        self.assertIn("otro disco", self.book.notes()[1])

    def test_the_same_number_on_another_disk_is_not_it(self):
        self.gone.add("/srv/a")
        self.beside, self.key["/otro/a"] = ["/otro/a"], 6
        self._set([ONE])
        self.assertEqual((list(self.book.absent()), self.book.maps), ([1], {}))
        self.disk[6] = "disco-5"                                # el suyo, con otro número en este arranque
        self._set([ONE])
        self.assertEqual((self.book.absent(), self.book.moved()), ({}, {1: "/otro/a"}))

    def test_without_knowing_its_disk_it_is_told_and_not_taken(self):
        self.gone.add("/srv/a")
        self.beside = ["/otro/a"]
        for root, disk in ((ONE._replace(fs=""), "disco-5"), (ONE, "")):
            with self.subTest(root.fs):
                self.disk[5] = disk
                self._set([root])
                self.assertIn("/otro/a", self.book.absent()[1])
                self.assertIn("mismo disco", self.book.absent()[1])
                self.assertEqual(self.book.maps, {})        # nada que proteger: nada cargado

    def test_the_disk_of_each_is_told_to_be_kept(self):
        self.disk[5] = ""
        self._set([ONE, TWO])
        self.assertEqual(self.book.disks(), {1: "disco-5"})
        self.disk[5] = "otro"
        self._set([ONE, TWO])
        self.assertEqual(self.book.disks(), {1: "disco-5", 2: "otro"})      # lo que ya se sabía no cambia

    def test_the_search_gives_way_to_what_is_due(self):
        self.gone |= {"/srv/a", "/srv/b"}
        self._set([ONE, TWO])
        turns = []

        def search(r, stop, _sub=None):
            if r.id == 1:
                self.gone.discard("/srv/b")                     # la otra vuelve mientras se busca esta
                self.book._retry_at = 0.0
                turns.append((stop(), list(self.book.absent())))
                self.gone.discard("/srv/a")
                self.book._retry_at = 0.0
                turns.append((stop(), list(self.book.absent())))
        self.patch(cb, "_search", search)
        swept = mock.Mock(return_value=False)
        self.patch(cb.Book, "_sweep", swept)
        self.patch(cb.Book, "WAIT_S", 0.0)
        self.book._hunt()
        self.assertEqual(turns, [(False, [1]), (True, [])])
        self.assertEqual(swept.call_count, 2)

    def test_what_is_told_is_all_of_the_same_moment(self):
        self.gone.add("/srv/a")
        self._set([ONE])
        self.gone, seen = {"/srv/a"}, []
        self.beside = ["/datos/a"]
        real = cb.Book._check
        self.patch(cb.Book, "_check", lambda s, fd, r: seen.append(s.look()) or real(s, fd, r))
        say = cb.Book._say
        self.patch(cb.Book, "_say", lambda s, *a: (say(s, *a), seen.append(s.look()))[0])
        self._turn()
        for absent, moved, notes in [*seen, self.book.look()]:
            self.assertEqual((1 in absent, 1 in moved, 1 in notes) in ((True, False, False), (False, True, True)), True)
        self.assertEqual(self.book.look()[1], {1: "/datos/a"})

    def test_the_reason_reads_as_one_sentence(self):
        self.needed["/srv/a"] = "el servidor necesita /srv/a"
        said = self._set([ONE])
        self.assertNotIn("no puede ir a custodia", said)
        self.assertIn("/srv/a sigue en custodia, pero el servidor ahora la necesita: el servidor necesita /srv/a", said)


class WhereItIsNow(unittest.TestCase):
    """Buscarla, con ficheros de verdad."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.top = os.path.realpath(d.name)
        self.path = os.path.join(self.top, "srv", "x", "caja")
        os.makedirs(self.path)
        st = os.stat(self.path)
        self.root = cb.Root(1, st.st_dev, st.st_ino, self.path)
        dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
        p = mock.patch.object(cb, "_mounts", lambda who: [(self.top, dev, "/", "ext4")])
        p.start()
        self.addCleanup(p.stop)

    def test_a_folder_above_or_itself_with_another_name(self):
        self.assertEqual(cb._beside(self.root), [])
        for old, new in (("srv", "datos"), ("datos/x", "datos/y"), ("datos/y/caja", "datos/y/otra")):
            os.rename(os.path.join(self.top, old), os.path.join(self.top, new))
            if new == "datos":
                self.assertEqual(cb._beside(self.root), [os.path.join(self.top, "datos/x/caja")])
        os.rename(os.path.join(self.top, "datos"), os.path.join(self.top, "srv"))
        os.rename(os.path.join(self.top, "srv/y"), os.path.join(self.top, "srv/x"))
        self.assertEqual(cb._beside(self.root), [os.path.join(self.top, "srv/x/otra")])

    def test_another_folder_in_its_place_is_not_it(self):
        os.rename(self.path, os.path.join(self.top, "caja"))
        os.makedirs(os.path.join(self.top, "srv2", "x", "caja"))
        self.assertEqual(cb._beside(self.root), [])
        self.assertEqual(cb._search(self.root, lambda: False), os.path.join(self.top, "caja"))
        os.rename(os.path.join(self.top, "caja"), os.path.join(self.top, "srv2", "sin"))
        self.assertIsNone(cb._search(self.root, lambda: False))

    def test_the_search_does_not_enter_another_mount(self):
        far = os.path.join(self.top, "far")
        os.mkdir(far)
        os.rename(self.path, os.path.join(far, "caja"))
        rows = cb._mounts("self")
        with mock.patch.object(cb, "_mounts", lambda who: [*rows, (far, "9:9", "/", "nfs4")]):
            self.assertIsNone(cb._search(self.root, lambda: False))
        self.assertEqual(cb._search(self.root, lambda: False), os.path.join(far, "caja"))

    @unittest.skipUnless(hasattr(os, "O_PATH"), "solo Linux")
    def test_to_rearm_it_does_not_matter_whether_the_server_needs_it(self):
        with mock.patch.object(cb, "_reason", lambda p: "una casa"), mock.patch.object(cb, "_key", lambda fd: b"k"):
            fd, _key, now = cb.Book._resolve(self.root)
        os.close(fd)
        self.assertEqual(now, self.root)


    def test_the_search_starts_in_its_disk_whatever_its_number_is_now(self):
        root = self.root._replace(dev=os.makedev(9, 9), fs="el suyo")
        rows = [("/x", "9:9", "/", "ext4"), ("/y", "9:8", "/", "xfs"), ("/z", "9:7", "/", "nfs4")]
        with mock.patch.object(cb, "_mounts", lambda who: rows):
            for ids, want in (({"9:8": "el suyo", "9:7": "el suyo"}, ["/y"]), ({}, ["/x"])):
                with mock.patch.object(cb, "_disk_id", lambda dev, i=ids: i.get(f"{os.major(dev)}:{os.minor(dev)}", "")):
                    self.assertEqual(cb._disks(root)[0], want)

    def test_whether_its_disk_is_mounted(self):
        root = self.root._replace(fs="el suyo")
        rows = [("/x", "9:9", "/", "ext4"), ("/y", "9:8", "/", "xfs"), ("/t", "0:7", "/", "tmpfs"), ("/z", "9:7", "/", "nfs4")]
        for ids, want in (({"9:9": "otro", "9:8": "otro más"}, True), ({"9:9": "otro", "9:8": "el suyo"}, False),
                          ({"9:9": "otro"}, False), ({}, False)):
            with self.subTest(ids), mock.patch.object(cb, "_mounts", lambda who: rows), \
                    mock.patch.object(cb, "_disk_id", lambda dev, i=ids: i.get(f"{os.major(dev)}:{os.minor(dev)}", "")):
                self.assertEqual(cb._disk_gone(root), want)
                self.assertFalse(cb._disk_gone(root._replace(fs="")))
        rows += [("/w", "9:6", "/", "btrfs"), ("/w", "9:9", "/", "ext4")]                         # tapado: no puede decir el suyo
        with mock.patch.object(cb, "_mounts", lambda who: rows), \
                mock.patch.object(cb, "_disk_id", lambda dev: {9: "otro", 8: "otro más"}.get(os.minor(dev), "")):
            self.assertTrue(cb._disk_gone(root))
            rows.append(("/v", "9:6", "/", "btrfs"))                                              # a la vista en otro sitio
            self.assertFalse(cb._disk_gone(root))
        for rows in ([], OSError):
            with mock.patch.object(cb, "_mounts", side_effect=[rows] if rows == [] else rows):
                self.assertFalse(cb._disk_gone(root))

    def test_the_identity_of_a_disk(self):
        data = "S:disk/by-uuid/ab\nE:ID_FS_UUID=ab-12\nE:ID_FS_UUID_ENC=ab\\x2d12\n"
        with mock.patch("builtins.open", mock.mock_open(read_data=data)) as got:
            self.assertEqual(cb._disk_id(os.makedev(8, 1)), "ab-12")
        self.assertEqual(got.call_args[0][0], "/run/udev/data/b8:1")
        with mock.patch("builtins.open", side_effect=FileNotFoundError):
            self.assertEqual(cb._disk_id(1), "")


class IsItClosed(unittest.TestCase):
    """La comprobación lee de verdad; un sistema de solo lectura no la da por buena."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "caja")
        os.makedirs(os.path.join(self.path, "sub"))
        self.root = cb.Root(1, 1, 1, self.path)
        self.book = cb.Book(None)
        self.at = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, self.at)
        self.real = os.open

    def _ask(self, answer, files=1, links=cb.HOOKS, keys=(1,)):
        def opened(path, flags, *a, **kw):
            if str(path).startswith("/proc/self/fd/"):
                if isinstance(answer, OSError):
                    raise answer
                return self.real(os.devnull, os.O_RDONLY)
            return self.real(path, flags, *a, **kw)

        def inside(fd):
            for _ in range(files):
                yield self.real(os.devnull, os.O_RDONLY)
        self.book.links = dict.fromkeys(links, 0)
        with mock.patch.object(cb.os, "open", opened), mock.patch.object(cb, "_files_in", inside), \
                mock.patch.object(cb.Book, "_keys", lambda s: dict(enumerate(keys))):
            return self.book._check(self.at, self.root)

    def test_only_a_denied_read_says_it_is(self):
        self.assertIsNone(self._ask(PermissionError(1, "x")))
        self.assertIn("leerla", self._ask(None))
        for code in (30, 13, 5):                                # EROFS, EACCES, EIO
            self.assertIn("comprobar", self._ask(OSError(code, "x")), code)

    def test_an_empty_one_needs_its_key_and_every_program(self):
        self.assertIsNone(self._ask(None, files=0))
        self.assertIn("comprobar", self._ask(None, files=0, keys=(2,)))
        self.assertIn("comprobar", self._ask(None, files=0, links=cb.HOOKS[1:]))

    def test_nobody_waits_for_a_read_that_does_not_come_back(self):
        go = threading.Event()
        self.addCleanup(go.set)
        with mock.patch.object(cb.Book, "PROBE_S", 0.05), mock.patch.object(cb.Book, "_read_it", lambda s, fd, r: go.wait(5)):
            self.assertIn("comprobar", self.book._check(self.at, self.root))

    @unittest.skipUnless(hasattr(os, "O_PATH"), "solo Linux")
    def test_the_files_it_tries(self):
        for n in ("sub/f", "g"):
            with open(os.path.join(self.path, n), "w", encoding="ascii"):
                pass
        os.symlink("/etc/passwd", os.path.join(self.path, "link"))
        os.mkfifo(os.path.join(self.path, "fifo"))
        got = []
        for fd in cb._files_in(self.at):
            got.append(os.path.relpath(os.readlink(f"/proc/self/fd/{fd}"), os.path.realpath(self.path)))
            os.close(fd)
        self.assertEqual(got, ["g", "sub/f"])


class ThePrograms(unittest.TestCase):
    def _each(self):
        for event in (False, True):
            for dentry in (0, 1):
                off = {**OFF, "event_in_mode": event, "setattr_dentry": dentry}
                for hook in (*cb.HOOKS, cb.ENTER_HOOK, *cb.DISK_HOOKS):
                    for mode in ("lsm", "fmodret"):
                        from arx.modules import hookmode
                        with mock.patch.object(hookmode, "mode", lambda m=mode: m):
                            yield (event, dentry, hook, mode), cb.program(hook, off, FDS)

    def test_every_instruction_is_reached_and_none_falls_off(self):
        n = 0
        for who, code in self._each():
            n += 1
            with self.subTest(who):
                self.assertEqual(cfg_problems(code), [])
                self.assertLess(len(code) // 8, 4096)
        self.assertEqual(n, 2 * 2 * 2 * 22)

    def test_the_stack_fits(self):
        """Ningún acceso con r10 pasa de los 512 bytes de la pila."""
        for who, code in self._each():
            for i in range(0, len(code), 8):
                op, regs, off = struct.unpack_from("<BBh", code, i)
                if op & 7 in (2, 3) and regs & 0xF == 10 or op & 7 == 1 and regs >> 4 == 10:
                    self.assertTrue(-512 <= off < 0, (who, i // 8, off))

    def test_the_marks_are_their_own(self):
        mine = {n: v for n, v in vars(cb).items() if n.endswith("_MARK")}
        self.assertEqual(len(set(mine.values())), len(mine))
        self.assertEqual(set(mine.values()), set(cb.OPS))
        others = {v for m in (b, procguard, coreguard) for n, v in vars(m).items() if n.endswith("_MARK") and isinstance(v, int)}
        self.assertEqual(others & set(mine.values()), set())
        for v in mine.values():
            self.assertTrue(64 < v <= 255)
        with open(cb.__file__, encoding="utf-8") as f:
            args = re.findall(r"mov_imm\(7, (\w+)\)", f.read())
        self.assertTrue(args)
        self.assertEqual([a for a in args if a not in mine], [])

    def test_the_program_that_an_event_needs(self):
        """El bit del aviso de fanotify, en f_flags siempre y en f_mode desde 6.14."""
        for rel, want in (("5.15.0-1", False), ("6.8.0-155-generic", False), ("6.12.122+deb13", False), ("6.14.0", True),
                          ("7.0.1", True)):
            with mock.patch.object(cb.os, "uname", lambda r=rel: types.SimpleNamespace(release=r)):
                self.assertEqual(cb._event_in_mode(), want, rel)


class WhatTheServerNeeds(unittest.TestCase):
    def test_the_folders_the_server_needs_are_refused(self):
        for path in ("/", "/usr", "/etc", "/etc/ssh", "/usr/bin", "/dev", "/tmp", "/var/tmp", os.path.expanduser("~")):
            if os.path.exists(path):
                with self.subTest(path), mock.patch.object(cb, "_homes", lambda: [os.path.expanduser("~")]):
                    self.assertTrue(cb.refused(path))

    def test_what_anyone_can_write_admits_none_inside(self):
        for top in ("/tmp", "/var/tmp"):
            with self.subTest(top), tempfile.TemporaryDirectory(dir=top) as d, mock.patch.object(cb, "_own_dirs", lambda: []), \
                    mock.patch.object(cb, "_homes", lambda: []):
                self.assertTrue(cb.refused(d))

    def test_what_holds_arx_or_is_inside_it(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "x", "state", "in"))
            with mock.patch.object(cb, "_own_dirs", lambda: [os.path.join(d, "x", "state")]), \
                    mock.patch.object(cb, "NEEDED", ()), mock.patch.object(cb, "WHOLE", ()), \
                    mock.patch.object(cb, "_homes", lambda: []):
                for bad in (d, os.path.join(d, "x"), os.path.join(d, "x", "state"), os.path.join(d, "x", "state", "in")):
                    self.assertTrue(cb.refused(bad), bad)
                os.mkdir(os.path.join(d, "y"))
                self.assertIsNone(cb.refused(os.path.join(d, "y")))
                self.assertTrue(cb.refused(os.path.join(d, "none")))


class TheTemporaryFolderIsEmptied(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.top, self.other = os.path.join(d.name, "tmp"), os.path.join(d.name, "other")
        os.makedirs(os.path.join(self.top, "a", "b", "c"))
        os.makedirs(os.path.join(self.top, "a", "empty"))
        os.mkdir(self.other)
        for at in (os.path.join(self.top, "f"), os.path.join(self.top, "a", "b", "c", "g"), os.path.join(self.other, "stays")):
            open(at, "w", encoding="ascii", newline="\n").close()
        os.symlink(self.other, os.path.join(self.top, "a", "link"))
        self.fd = os.open(self.top, os.O_RDONLY)
        self.addCleanup(os.close, self.fd)

    def test_all_of_it_and_nothing_a_link_points_to(self):
        cb._empty_dir(self.fd)
        self.assertEqual(os.listdir(self.top), [])
        self.assertEqual(os.listdir(self.other), ["stays"])

    def test_another_mount_inside_is_left_and_said(self):
        inside = os.stat(os.path.join(self.top, "a", "b")).st_ino
        with mock.patch.object(cb.textio, "fd_mnt_id", lambda fd: 2 if os.fstat(fd).st_ino == inside else 1):
            with self.assertRaises(OSError):
                cb._empty_dir(self.fd)
        self.assertTrue(os.path.exists(os.path.join(self.top, "a", "b", "c", "g")))

    def test_deeper_than_a_path_can_say(self):
        at = os.dup(self.fd)
        for _ in range(30):
            os.mkdir("d" * 200, dir_fd=at)
            at, old = os.open("d" * 200, os.O_RDONLY, dir_fd=at), at
            os.close(old)
        os.close(at)
        cb._empty_dir(self.fd)
        self.assertEqual(os.listdir(self.top), [])


class TheSetThatIsDiscarded(unittest.TestCase):
    def _names(self, names):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "set")
        os.mkdir(path)
        for n in names:
            open(os.path.join(path, n), "w", encoding="ascii", newline="\n").close()
        return path

    def test_what_is_in_custody_stays_with_the_note_that_it_is_vacant(self):
        path = self._names(["occupied", "reg", "k_m_x", "cu_file_open", "cu_m_roots"])
        b.discard_set(path)
        self.assertEqual(sorted(os.listdir(path)), ["cu_file_open", "cu_m_roots", "occupied"])

    def test_without_it_nothing_stays(self):
        path = self._names(["occupied", "reg", "k_m_x"])
        b.discard_set(path)
        self.assertFalse(os.path.exists(path))

    def test_the_sysctl_program_goes_with_its_set(self):
        path = self._names(["occupied", "reg", b.SEC_SYSCTL])
        b.discard_set(path)
        self.assertFalse(os.path.exists(path))
        path = self._names(["occupied", b.SEC_SYSCTL, "cu_file_open"])
        b.discard_set(path)
        self.assertEqual(sorted(os.listdir(path)), ["cu_file_open", "occupied"])

    def test_no_other_pin_of_a_set_looks_like_one_of_custody(self):
        others = [*b.SEC_MAPS, *b.SEC_OPTIONAL, *b.KEPT_IDS, *b.GATE_PINS, *b.GATE_DENIED, b.KEPT_MAPS, b.SEC_SYSCTL,
                  *(link for _hook, link, _build, _name in b.SEC_PROGRAMS)]
        self.assertEqual([n for n in others if n.startswith(b.CUSTODY_PIN)], [])
        self.assertTrue(b.CUSTODY_MAPS.startswith(b.CUSTODY_PIN))

    def test_its_maps_are_kept_among_the_gates_own(self):
        self.assertTrue(b._kept_id("cu_m_roots"))
        path = self._names(["cu_m_roots", "cu_m_state", "cu_file_open"])
        noted = {}
        sec = types.SimpleNamespace(path=path, ids={"cu_m_state": 5}, guard_ids=noted.update)
        with mock.patch.object(b, "obj_get", lambda p, flags=0: os.open(p, os.O_RDONLY)), \
                mock.patch.object(b, "map_info", lambda fd: {"id": 9}):
            b.SecretGuard._note_custody(sec)
        self.assertEqual(noted, {"cu_m_roots": 9})
        b.SecretGuard._note_custody(types.SimpleNamespace(path=None, ids={}))


class TheGate(unittest.TestCase):
    def test_it_opens_the_book_and_hands_it_over_before_the_rest(self):
        done = []
        book = types.SimpleNamespace(handover=lambda: done.append("custody"), own_fds=lambda: [7, 8])
        keeper = types.SimpleNamespace(kept=None)
        self.assertEqual(gate._custody_fds(keeper), [])
        self.assertEqual(gate._custody_fds(None), [])
        with mock.patch.object(cb, "Book", lambda k: book):
            gate._open_custody(keeper)
        self.assertIs(keeper.custody, book)
        self.assertEqual(gate._custody_fds(keeper), [7, 8])
        keeper.desk = types.SimpleNamespace(leave=done.append)
        gate._leave_kept(keeper, "remove")
        gate._leave_kept(keeper, None)
        self.assertEqual(done, [True, "custody", False, "custody"])     # the desk decides before the book is handed over

    def test_a_failure_of_the_book_does_not_stop_it(self):
        keeper = types.SimpleNamespace(kept=None)
        with mock.patch.object(cb, "Book", mock.Mock(side_effect=RuntimeError("x"))), \
                mock.patch.object(gate.vitals, "swallowed") as said:
            gate._open_custody(keeper)
            keeper.custody = types.SimpleNamespace(handover=mock.Mock(side_effect=RuntimeError("y")))
            gate._leave_kept(keeper, None)
        self.assertEqual([c.args[0] for c in said.call_args_list], ["gate._open_custody", "gate._leave_kept"])

    def test_an_event_of_a_file_that_cannot_be_opened_does_not_end_the_reader(self):
        with mock.patch.object(fanfd.os, "read", mock.Mock(side_effect=PermissionError(1, "x"))):
            before = dict(fanfd._free)
            data, _empty = fanfd.read(3)
            self.assertEqual((data, fanfd._free["taking"]), (b"", before["taking"]))
        with mock.patch.object(fanfd.os, "read", mock.Mock(side_effect=BlockingIOError(11, "x"))), \
                self.assertRaises(BlockingIOError):
            fanfd.read(3)


if __name__ == "__main__":
    unittest.main()
