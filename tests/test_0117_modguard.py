"""rc10 · el guardián de módulos: solo módulos firmados (sig_enforce en caliente), ningún código en el kernel desde una
sesión sin tu palabra (BPF-LSM en kernel_read_file y kernel_load_data) y nadie fuera de Arx pide sus programas por id.
Lo del núcleo se probó en Debian 13 y Rocky 9 (y Docker con «solo firmados»); aquí, la lógica.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import lzma  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import kshield, modguard, selfprotect  # noqa: E402

OFF = {"hooks": {"read": 1, "load": 2, "bpf": 3}, "arg": {"read": 1, "load": 0, "bpf": 0, "attr": 1},
       "group_leader": 16, "start": 24}


class Programs(unittest.TestCase):
    def test_they_assemble(self):
        for hook in ("read", "load"):
            code = modguard.load_program(hook, OFF, 3, 4)
            self.assertEqual(len(code) % 8, 0)
            self.assertGreater(len(code), 40 * 8)
        self.assertEqual(len(modguard.bpf_program(OFF, 5, 6, 7)) % 8, 0)


class MapDelete(unittest.TestCase):
    def test_a_delete_leaves_everything_after_the_key_at_zero(self):
        """CHECK_ATTR: con el puntero de valor puesto, el núcleo devolvía EINVAL y nunca se borraba nada."""
        from arx.modules import bpflsm
        seen = {}
        with mock.patch.object(bpflsm, "_sys", side_effect=lambda cmd, attr: seen.update(cmd=cmd, attr=attr) or 0):
            bpflsm.map_delete(5, b"\x07\x00\x00\x00")
        self.assertEqual(seen["cmd"], bpflsm.BPF_MAP_DELETE_ELEM)
        self.assertEqual(seen["attr"][16:], b"\0" * (len(seen["attr"]) - 16))
        with mock.patch.object(bpflsm, "_sys", side_effect=lambda cmd, attr: seen.update(attr=attr) or 0):
            bpflsm.map_update(5, b"\x07\x00\x00\x00", b"\x01" * 8)
        self.assertNotEqual(seen["attr"][16:24], b"\0" * 8)          # una actualización sí lleva el valor


class Signed(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.param = self.d / "sig_enforce"
        self.param.write_text("N\n")

    def test_auto_switches_on_when_nothing_needs_unsigned(self):
        st = modguard.apply_signed({}, str(self.param), check=lambda: [])
        self.assertEqual(st["state"], "on")
        self.assertTrue(st["changed"])
        self.assertEqual(self.param.read_text(), "1")

    def test_auto_does_not_when_something_would_break(self):
        st = modguard.apply_signed({}, str(self.param), check=lambda: ["zfs.ko sin firma"])
        self.assertEqual(st["state"], "off")
        self.assertIn("zfs", st["why"])
        self.assertEqual(self.param.read_text(), "N\n")
        self.assertEqual(modguard.signed_findings({}, st)[0]["sev"], "low")

    def test_on_forces_and_off_leaves(self):
        self.assertEqual(modguard.apply_signed({"modules": {"signed_only": "off"}}, str(self.param))["state"], "off")
        st = modguard.apply_signed({"modules": {"signed_only": "on"}}, str(self.param), check=lambda: ["x"])
        self.assertEqual(st["state"], "on")

    def test_unavailable_kernel(self):
        self.assertEqual(modguard.apply_signed({}, str(self.d / "nope"))["state"], "unavailable")

    def test_signature_trailer(self):
        signed = self.d / "a.ko"
        signed.write_bytes(b"\x7fELF" + b"\0" * 100 + modguard.SIG_MAGIC)
        plain = self.d / "b.ko"
        plain.write_bytes(b"\x7fELF" + b"\0" * 100)
        xz = self.d / "c.ko.xz"
        xz.write_bytes(lzma.compress(b"\x7fELF" + b"\0" * 100 + modguard.SIG_MAGIC))
        self.assertTrue(modguard._signed(str(signed)))
        self.assertFalse(modguard._signed(str(plain)))
        self.assertTrue(modguard._signed(str(xz)))

    def test_blockers(self):
        root = self.d / "root"
        (root / "sys/module/zfs").mkdir(parents=True)
        (root / "sys/module/zfs/taint").write_text("OE\n")
        (root / "sys/module/ext4").mkdir(parents=True)
        (root / "sys/module/ext4/taint").write_text("\n")
        upd = root / "lib/modules/6.1.0/updates/dkms"
        upd.mkdir(parents=True)
        (upd / "evil.ko").write_bytes(b"\x7fELF" + b"\0" * 64)
        with mock.patch.object(modguard, "_signer", return_value=None):
            got = modguard.blockers("6.1.0", str(root))
        self.assertTrue(any("zfs" in g for g in got))
        self.assertTrue(any("evil.ko" in g for g in got))
        self.assertFalse(any("ext4" in g for g in got))


class Findings(unittest.TestCase):
    def ev(self, **kw):
        return {"action": "kernel_code", "pid": 42, "uid": 0, "comm": "insmod", "kind": "module", **kw}

    def test_each_decision(self):
        got = {f["kind"] + ":" + f["sev"] for f in modguard.findings(
            [self.ev(decision="denied"), self.ev(decision="observed", comm="modprobe"),
             self.ev(decision="window", comm="m2"), self.ev(decision="allowed", comm="dockerd"),
             self.ev(kind="arx_bpf", decision="denied", comm=None)])}
        self.assertEqual(got, {"kernel_code_denied:crit", "kernel_code_load:high", "kernel_code_load:info",
                               "self_tamper:crit"})

    def test_kernel_says_it_rejected_one(self):
        got = modguard.kernel_rejections(["foo", "Loading of unsigned module is rejected",
                                          "Loading of module with unavailable key is rejected"])
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["sev"], "crit")


class Story(unittest.TestCase):
    def test_a_refused_load_adds_to_the_session_owners_story(self):
        from arx.modules import intrusion
        f = modguard.findings([{"action": "kernel_code", "pid": 7, "uid": 0, "comm": "insmod", "kind": "module",
                                "decision": "denied", "user": "ana"}])[0]
        self.assertEqual(intrusion.actor_of(f)[0], "ana")
        self.assertEqual(intrusion.signal_of(f), (intrusion.EVASION, 4))

    def test_session_uid_from_the_slice(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "user.slice" / "user-1001.slice").mkdir(parents=True)
        ino = os.stat(d / "user.slice" / "user-1001.slice").st_ino
        self.assertEqual(modguard.session_uid(ino, str(d)), 1001)
        self.assertIsNone(modguard.session_uid(0, str(d)))


class Loosening(unittest.TestCase):
    def setUp(self):
        # su propio estado: lo que otra prueba dejó sellado en el directorio común no es de este gate
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name, "ARX_CONFIG_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def test_editing_the_configuration_does_not_open_the_kernel(self):
        k = selfprotect.Keeper({"modules": {"guard": "enforce"}})
        with mock.patch("arx.modules.bpflsm.available", return_value=(False, "no bpf")):
            k._sync_modules()
            k.cfg = {"modules": {"guard": "off"}}
            k._sync_modules()
            self.assertEqual(k.mg_mode, "enforce")
            self.assertEqual([e["action"] for e in k.events], ["self_modules_config_refused"])
            k.mod_unlocked_until = time.time() + 60                 # con la ventana de tu palabra, sí
            k._sync_modules()
            self.assertEqual(k.mg_mode, "off")
        f = selfprotect.findings([{"action": "self_modules_config_refused", "want": "off", "at": 1}])
        self.assertEqual(f[0]["sev"], "high")


class OnlyOne(unittest.TestCase):
    """El repaso y quien contesta al guardián lo piden a la vez: se crea uno, y el que se sustituye se cierra siempre."""

    def setUp(self):
        self.made, self.fails, case = [], False, self

        class Guard:
            def __init__(self, maps=None, provisional=None, homes=None):
                self.homes, self.maps, self.open, self.ids = homes, maps, True, set()
                self.prog_ids, self.frozen = {len(case.made) + 1}, provisional is not None
                case.made.append(self)
                time.sleep(0.02)

            def protect_ids(self, _fds, extra=(), shared=()):
                if case.fails and self is case.made[-1]:
                    raise OSError(12, "")

            def own_fds(self):
                return []

            def close(self):
                self.open = False

            protect = set = known_tools = hold = forget_extra = lambda self, *_a, **_k: None
            attempts = hold_attempts = lambda self: []

        self.k = selfprotect.Keeper({"modules": {"guard": "enforce"}})
        self.k.mg = None
        for p in (mock.patch.object(modguard, "ModGuard", Guard), mock.patch("arx.modules.bpflsm.available", return_value=(True, "")),
                  mock.patch.multiple(selfprotect, _publish_ids=mock.DEFAULT, _modguard_loaded_text=lambda _m: ""),
                  mock.patch.multiple(self.k, _sync_memlock=mock.DEFAULT, _core_window=mock.DEFAULT, _sync_kdump=mock.DEFAULT,
                                      _sync_lineage=mock.DEFAULT, _session_maps=mock.DEFAULT, _announce=mock.DEFAULT)):
            p.start()
            self.addCleanup(p.stop)

    def left(self):
        return [m for m in self.made if m.open]

    def both(self):
        ts = [threading.Thread(target=self.k._sync_modules, args=(set(),)) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)

    def test_when_there_is_none(self):
        self.both()
        self.assertEqual(self.left(), [self.k.mg])

    def test_when_it_is_made_again_with_the_lineage(self):
        self.k._sync_modules(set())
        first = self.k.mg
        self.k.lin = mock.Mock(own_fds=lambda: [])
        self.both()
        self.assertIsNot(self.k.mg, first)
        self.assertEqual(self.left(), [self.k.mg])

    def test_when_the_new_one_does_not_take_its_place(self):
        self.k._sync_modules(set())
        first = self.k.mg
        self.k.lin, self.fails = mock.Mock(own_fds=lambda: []), True
        self.k._sync_modules(set())
        self.assertEqual((self.k.mg, self.left()), (first, [first]))

    def test_a_round_that_failed_is_forgotten_by_a_good_one(self):
        said = []
        for self.fails in (False, True, False):      # con algo en mg_why, el gate no entra en calma (gatecalm.pending)
            self.k._sync_modules(set())
            said.append(bool(self.k.mg_why))
        self.assertEqual(said, [False, True, False])

    def test_what_does_not_fit_in_the_list_is_said(self):
        self.k._sync_modules(set())
        self.k.mg.ids_left_out = 3
        self.k._sync_modules(set())
        self.assertIn("3", self.k.mg_why)


class ProtectIdsCost(unittest.TestCase):
    """rc12 (CPU en reposo): cada 2 s el gate leía el fdinfo de sus 31 descriptores BPF para saber sus ids (1,8 ms; el
    guardián de módulos entero, 4,2 ms: el 65 % de la CPU del gate). El id de un objeto no cambia mientras su
    descriptor sigue abierto: se vuelve a leer si cambian los descriptores, si Arx creó otro objeto BPF (un número
    reutilizado) o cada IDS_REFRESH_S."""
    def setUp(self):
        from arx.modules import bpflsm
        self.b = bpflsm
        self.reads = []
        p = mock.patch.object(modguard, "obj_id", lambda fd: self.reads.append(fd) or (modguard.OBJ_PROG, 100 + fd))
        p.start()
        self.addCleanup(p.stop)
        for name in ("map_update", "map_delete"):
            q = mock.patch.object(bpflsm, name, lambda *a: None)
            q.start()
            self.addCleanup(q.stop)
        self.mg = modguard.ModGuard.__new__(modguard.ModGuard)
        self.mg.ids, self.mg.ids_fd = set(), 9

    def test_unchanged_descriptors_are_not_read_again(self):
        self.mg.protect_ids([3, 4, 5], now=1000.0)
        self.assertEqual(len(self.reads), 3)
        for t in range(1, 20):
            self.mg.protect_ids([5, 4, 3], now=1000.0 + 2 * t)
        self.assertEqual(len(self.reads), 3)
        self.assertEqual(self.mg.prog_ids, {103, 104, 105})

    def test_the_ids_are_told_before_they_are_kept(self):
        seen = []
        self.mg.tell = lambda ids: seen.append(("told", sorted(ids)))
        with mock.patch.object(self.b, "map_update", lambda *a: seen.append("kept")):
            self.mg.protect_ids([3, 4], now=1000.0)
        self.assertEqual(seen, [("told", [103, 104]), "kept", "kept"])

    def marks(self):
        table = {}
        p = mock.patch.object(self.b, "map_update", lambda _fd, k, v: table.__setitem__(k, v))
        q = mock.patch.object(self.b, "map_delete", lambda _fd, k: table.pop(k, None))
        r = mock.patch.object(modguard, "_with_progs", lambda fds: {modguard.obj_id(fd) for fd in fds})
        for x in (p, q, r):
            x.start()
            self.addCleanup(x.stop)
        return lambda: {modguard.struct.unpack("<II", k)[1] - 100: modguard.struct.unpack("<I", v)[0] for k, v in table.items()}

    def test_the_mark_of_the_set_follows_the_last_list(self):
        marks = self.marks()
        self.mg.protect_ids([3, 4, 5], now=1000.0, shared=[4])          # taken while the set was being made
        self.mg.protect_ids([3, 4, 5], now=1002.0, shared=[4, 5])
        self.assertEqual(marks(), {3: 1, 4: modguard.ID_OF_SET, 5: modguard.ID_OF_SET})
        self.mg.protect_ids([3, 4, 5], now=1004.0, shared=[5])
        self.assertEqual(marks(), {3: 1, 4: 1, 5: modguard.ID_OF_SET})

    def test_two_threads_at_once_end_with_every_mark(self):
        """One takes its list while the set is being made and writes between the other's last write and its end."""
        marks, half, go, done = self.marks(), threading.Event(), threading.Event(), threading.Event()
        full, wrote, put = [3, 4, 5, 6], [], self.b.map_update

        def slow(fd, k, v):
            who = threading.current_thread()
            if who is a and not half.is_set():
                half.set()
                go.wait(0.3)
            put(fd, k, v)
            if who is c:
                wrote.append(k)
                if len(wrote) == len(full):
                    go.set()
                    done.wait(0.3)

        def early():
            self.mg.protect_ids(full, now=1000.0, shared=[4])
            done.set()
        a = threading.Thread(target=early)
        c = threading.Thread(target=lambda: self.mg.protect_ids(full, now=1000.0, shared=full))
        with mock.patch.object(self.b, "map_update", slow):
            a.start()
            self.assertTrue(half.wait(5))
            c.start()
            a.join(5)
            c.join(5)
            self.mg.protect_ids(full, now=1002.0, shared=full)
        self.assertEqual(marks(), dict.fromkeys(full, modguard.ID_OF_SET))

    def test_another_descriptor_reads_them_again(self):
        self.mg.protect_ids([3, 4], now=1000.0)
        self.mg.protect_ids([3, 4, 6], now=1002.0)
        self.assertEqual(self.mg.prog_ids, {103, 104, 106})

    def test_a_new_bpf_object_reads_them_again_even_with_the_same_numbers(self):
        self.mg.protect_ids([3, 4], now=1000.0)
        n = len(self.reads)
        with mock.patch.object(self.b, "_libc", mock.Mock(syscall=lambda *a: 7)), \
                mock.patch("arx.modules.ftguard.loadable", lambda attr: None), \
                mock.patch.dict(self.b.SYS_BPF, {self.b.platform.machine(): 321}):
            self.b._sys(self.b.BPF_PROG_LOAD, b"\0" * 8)      # un programa nuevo (otro objeto tras el mismo número)
        self.mg.protect_ids([3, 4], now=1002.0)
        self.assertGreater(len(self.reads), n)

    def test_and_at_most_a_minute_without_reading(self):
        self.mg.protect_ids([3], now=1000.0)
        n = len(self.reads)
        self.mg.protect_ids([3], now=1000.0 + modguard.IDS_REFRESH_S + 1)
        self.assertGreater(len(self.reads), n)

    def test_a_list_left_half_done_is_finished_and_cleaned(self):
        table, room = set(), [2]

        def put(_fd, k, _v):
            if k not in table and len(table) >= room[0]:
                raise self.b.BpfError(7, "")
            table.add(k)
        names = lambda: {modguard.struct.unpack("<II", k)[1] for k in table}
        with mock.patch.object(self.b, "map_update", put), \
                mock.patch.object(self.b, "map_delete", lambda _fd, k: table.discard(k)):
            with self.assertRaises(self.b.BpfError):
                self.mg.protect_ids([3, 4, 5], now=1000.0)
            self.assertEqual({i for _c, i in self.mg.ids}, names())
            self.mg.protect_ids([6, 7], now=1002.0)      # lo que quedó a medias no ocupa el sitio de lo de ahora
            self.assertEqual(names(), {106, 107})
            room[0] = 9
            self.mg.protect_ids([3, 4, 5], now=1004.0)
            self.assertEqual((names(), self.mg.prog_ids), ({103, 104, 105}, {103, 104, 105}))

    def test_there_is_room_for_everything_arx_has_and_the_rest_is_counted(self):
        theirs = {(modguard.OBJ_MAP, 10000 + i) for i in range(1500)}
        self.mg.protect_ids(list(range(3, 1503)), now=1000.0, extra=lambda: theirs)
        self.assertEqual((len(self.mg.ids), self.mg.ids_left_out), (3000, 0))
        with mock.patch.object(modguard, "MAX_IDS", 100):
            self.mg.protect_ids(list(range(3, 53)), now=1100.0, extra=lambda: theirs)
        self.assertEqual(len(self.mg.ids), 100 - modguard.IDS_KEPT_FREE)
        self.assertEqual(self.mg.ids_left_out, 1550 - len(self.mg.ids))
        self.assertTrue({(modguard.OBJ_PROG, 100 + fd) for fd in range(3, 53)} <= self.mg.ids)     # primero lo suyo

    def test_arx_processes_are_listed_once_per_sync(self):
        # como root, sync() carga de verdad: nada se fija en el bpffs del sistema, y lo cargado se suelta al acabar
        pins = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, pins, True)
        for p in (mock.patch.object(self.b, "PIN_ROOT", pins),
                  mock.patch.object(kshield.PinStore, "_bpffs", staticmethod(lambda *a: False))):
            p.start()
            self.addCleanup(p.stop)
        k = selfprotect.Keeper({"modules": {"guard": "enforce"}, "protect": {"enabled": True}})
        self.addCleanup(k.close)
        k.mg = mock.Mock(own_fds=lambda: [], prog_ids=set(), hold_attempts=lambda: [])
        k.sg = mock.Mock(fds=[])
        k.mg_mode = "enforce"
        calls = []
        with mock.patch.object(selfprotect, "arx_procs", lambda: calls.append(1) or {1: 1}), \
                mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {}), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None), \
                mock.patch.object(modguard, "user_slice_id", lambda: 1), \
                mock.patch("arx.modules.bindtrace.settings", return_value={"enabled": False}), \
                mock.patch.object(selfprotect, "settings", return_value={"enabled": True}):
            k.sync()
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
