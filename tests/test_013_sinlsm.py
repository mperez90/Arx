"""Dónde van en el núcleo los programas que deciden (hookmode): un solo sitio lo dice, y lo mismo se decide en los dos."""
import contextlib
import errno
import os
import struct
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _bpfvm  # noqa: E402
import test_0112_copia_sellada as copia  # noqa: E402
import test_0112_vtrees as trees  # noqa: E402
from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import doctor, hardening, hookmode, kshield, ownprogs, pkgdb, resumeguard, rushguard, sealedcopy, selfprotect, unitchain  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

BOTH = (hookmode.LSM, hookmode.FMODRET)
WITHOUT = ["lockdown", "capability", "yama", "apparmor"]


def where(mode):
    return mock.patch.object(hookmode, "mode", lambda: mode)


def kernel_btf():
    """Un BTF con dos ganchos: exec, que decide, y el fin de un proceso, que no devuelve nada."""
    bt = BTFBuilder()
    num = bt.add("int", 1, 0, 4, struct.pack("<I", 32))
    says, silent = bt.add("", 13, 0, num), bt.add("", 13, 0, 0)
    ids = {n: bt.add(n, 12, 0, says if "bprm" in n or "kill" in n else silent)
           for n in ("bpf_lsm_bprm_check_security", "bpf_lsm_task_free", "security_bprm_check", "security_task_free",
                     "security_task_kill")}
    return bt.blob(), ids


class TheMode(unittest.TestCase):
    """Una vez por proceso, y solo después de verlo funcionar."""

    def setUp(self):
        d = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(os.unlink, d.name)
        d.close()
        self.lsms, self.probes, self.gates = list(WITHOUT), [], []
        self.ran, self.pinned, self.root = True, False, 0

        def probe(_b):
            self.probes.append(1)
            if isinstance(self.ran, Exception):
                raise self.ran
            return self.ran
        for p in (mock.patch.dict(hookmode._decided, clear=True), mock.patch.object(b, "BTF_PATH", d.name),
                  mock.patch.object(b, "lsm_list", lambda *_a: list(self.lsms)), mock.patch.object(hookmode, "_probe", probe),
                  mock.patch.object(hookmode, "_set_pinned", lambda _b: self.pinned),
                  mock.patch.object(hookmode.platform, "machine", lambda: "x86_64"),
                  mock.patch.object(os, "geteuid", lambda: self.root),
                  mock.patch.object(pkgdb, "NO_PROCESSES", False),
                  mock.patch.object(selfprotect, "gate_ids", lambda *_a, **_k: self.gates),
                  mock.patch.dict(os.environ)):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop(hookmode.ENV, None)

    def test_the_list_goes_first(self):
        self.lsms.append("bpf")
        self.assertEqual((hookmode.mode(), hookmode.why(), self.probes), ("lsm", "", []))
        self.assertTrue(hookmode.sleepable() and hookmode.inode_storage())

    def test_without_it_a_program_has_to_run(self):
        self.assertIsNone(hookmode.known())
        self.assertEqual((hookmode.mode(), hookmode.why()), ("fmodret", ""))
        self.lsms.append("bpf")                                 # lo decidido vale para todo el proceso
        self.assertEqual((hookmode.mode(), hookmode.known(), len(self.probes)), ("fmodret", "fmodret", 1))
        self.assertFalse(hookmode.sleepable() or hookmode.inode_storage())
        self.assertEqual(b.available(), (True, ",".join(self.lsms) + " (fmod_ret)"))

    def test_loaded_is_not_enough(self):
        self.ran = False
        self.assertEqual(hookmode.mode(), "none")
        self.assertIn(hookmode.PROBE_FUNC, hookmode.why())
        ok, why = b.available()                                 # y qué hacer
        self.assertEqual((ok, why.split(" \u00b7 ")[0], len(self.probes)), (False, hookmode.why(), 1))
        self.assertIn("lsm=" + b.recommended_lsm(self.lsms), why)
        self.assertFalse(hookmode.decides())

    def test_the_reason_is_the_one_of_the_kernel(self):
        self.ran = OSError(errno.EINVAL, "no se puede")
        self.assertEqual(hookmode.mode(), "none")
        self.assertIn("no se puede", hookmode.why())
        self.assertEqual(len(self.probes), 1)

    def test_what_passes_is_looked_at_again(self):
        self.ran = OSError(errno.ENOMEM, "sin memoria")
        self.assertEqual((hookmode.mode(), hookmode.known()), ("none", None))
        self.ran, self.root = True, 1000
        self.assertEqual((hookmode.mode(), hookmode.unasked(), hookmode.known()), ("none", True, None))
        self.root = 0
        self.assertEqual((hookmode.mode(), hookmode.unasked()), ("fmodret", False))

    def test_not_being_let_says_nothing_of_the_kernel(self):
        for no in (errno.EPERM, errno.EACCES):
            hookmode._decided.clear()
            self.probes.clear()
            self.ran = OSError(no, "no")
            for _ in range(3):
                self.assertEqual((hookmode.mode(), hookmode.known()), ("none", None))
            self.assertEqual(len(self.probes), 1)               # ni cuesta una prueba cada vez que se pregunta
            self.ran, hookmode._decided["until"] = True, time.monotonic()
            self.assertEqual((hookmode.mode(), hookmode.known()), ("fmodret", "fmodret"))

    def test_without_the_list_it_is_tried_too(self):
        self.lsms, self.ran = [], OSError(errno.EINVAL, "no se puede")
        self.assertEqual((hookmode.mode(), hookmode.known()), ("none", None))
        self.assertIn(b.LSM_LIST, hookmode.why())
        self.ran, hookmode._decided["until"] = True, time.monotonic()
        self.assertEqual((hookmode.mode(), hookmode.known()), ("fmodret", "fmodret"))

    def test_nobody_waits_for_the_one_that_tries(self):
        def probe(_b):
            free = hookmode._lock.acquire(blocking=False)
            if free:
                hookmode._lock.release()
            self.probes.append(free)
            return True
        with mock.patch.object(hookmode, "_probe", probe):
            self.assertEqual((hookmode.mode(), self.probes), ("fmodret", [True]))

    def test_a_set_already_in_place_says_it(self):
        self.pinned = True
        self.assertEqual((hookmode.mode(), self.probes), ("fmodret", []))

    def test_the_environment_only_without_a_gate(self):
        self.lsms.append("bpf")
        os.environ[hookmode.ENV] = "none"
        self.assertEqual((hookmode.mode(), hookmode.known()), ("none", None))
        os.environ[hookmode.ENV] = "otra cosa"
        self.assertIsNone(hookmode._forced())
        os.environ[hookmode.ENV] = "fmodret"
        self.gates = [(1, 2)]
        self.assertEqual(hookmode.mode(), "lsm")
        hookmode._decided.clear()
        self.gates = []
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):    # el propio gate
            self.assertIsNone(hookmode._forced())
        self.assertEqual(hookmode.mode(), "fmodret")



class TheProbe(unittest.TestCase):
    """Soltar el enlace tarda más que todo lo demás de la prueba, y lo que se carga detrás lo espera."""

    def probe(self, attach):
        real, mine = os.close, []

        def fd(*_a, **_k):
            r, w = os.pipe()
            real(w)
            mine.append(r)
            return r
        closed = []
        for p in (mock.patch.object(b, "BTF_PATH", os.devnull), mock.patch.object(hookmode, "func_id", lambda *_a: 1),
                  mock.patch.object(b, "map_create", fd), mock.patch.object(b, "_prog_load", lambda *_a: (fd(), "")),
                  mock.patch.object(b, "_sys", attach or fd), mock.patch.object(b, "_elem", lambda *_a: struct.pack("<Q", 3)),
                  mock.patch.object(hookmode, "PROBE_KEEP_S", 0.3),
                  mock.patch.object(hookmode, "_close", lambda fds: (closed.append(list(fds)), [real(x) for x in fds])),
                  mock.patch.object(ownprogs, "loading", lambda: contextlib.nullcontext(lambda _fd: None)),
                  mock.patch.object(selfprotect, "creating_bpf", contextlib.nullcontext)):
            p.start()
            self.addCleanup(p.stop)
        return mine, closed

    def test_what_ran_is_let_go_later(self):
        mine, closed = self.probe(None)
        self.assertTrue(hookmode._probe(b))
        self.assertEqual((len(mine), closed), (3, []))
        end = time.monotonic() + 10
        while not closed and time.monotonic() < end:
            time.sleep(0.05)
        self.assertEqual(closed, [mine])

    def test_what_did_not_attach_at_once(self):
        def no(*_a):
            raise OSError(errno.EINVAL, "no")
        mine, closed = self.probe(no)
        with self.assertRaises(OSError):
            hookmode._probe(b)
        self.assertEqual((len(mine), closed), (2, [mine]))


class TheTranslation(unittest.TestCase):
    def setUp(self):
        self.data, self.ids = kernel_btf()

    def test_names(self):
        for hook, func in (("bpf_lsm_file_open", "security_file_open"), ("bpf_lsm_cred_prepare", "security_prepare_creds"),
                           ("bprm_check_security", "security_bprm_check"), ("sk_free_security", "security_sk_free")):
            self.assertEqual(hookmode.target(hook), func)

    def test_one_function_of_the_btf(self):
        for name, tid in self.ids.items():
            self.assertEqual(hookmode.func_id(self.data, name), tid)
        self.assertIsNone(hookmode.func_id(self.data, "security_bprm"))
        self.assertIsNone(hookmode.func_id(self.data, "int"))
        for bad in (b"", bytes(24)):
            self.assertRaises(ValueError, hookmode.func_id, bad, "x")

    def test_each_hook_in_its_place(self):
        # los números que otra prueba pidió antes de saber el modo, con su propio BTF, no son los de este
        early = mock.patch.object(hookmode, "_early", set())
        early.start()
        self.addCleanup(early.stop)
        btf = b.BTF(self.data)
        asked = ("bpf_lsm_bprm_check_security", "bpf_lsm_task_free")
        with where("lsm"):
            got = [btf.find(btf.KIND_FUNC, n) for n in asked]
            self.assertEqual(got, [self.ids[n] for n in asked])
            self.assertEqual(hookmode.shape(got[0], None, None, b"v"), (None, None, b"v"))
            self.assertEqual(hookmode.hook_shape(got[1]), (b.BPF_PROG_TYPE_LSM, b.BPF_LSM_MAC))
        with where("fmodret"), mock.patch.object(hookmode, "_voids", set()):
            got = [btf.find(btf.KIND_FUNC, n) for n in asked]
            self.assertEqual(got, [self.ids["security_bprm_check"], self.ids["security_task_free"]])
            self.assertIsNone(btf.find(btf.KIND_FUNC, "bpf_lsm_file_open"))
            self.assertEqual(hookmode.shape(got[0], None, None, b"v"),
                             (b.BPF_PROG_TYPE_TRACING, b.BPF_MODIFY_RETURN, b"v+fmodret"))
            self.assertEqual(hookmode.hook_shape(got[1]), (b.BPF_PROG_TYPE_TRACING, b.BPF_TRACE_FENTRY))
            # uno que dice de qué tipo es va como lo pide
            self.assertEqual(hookmode.shape(got[0], 5, 0, b"v"), (5, 0, b"v"))

    def test_one_asked_for_before_knowing_is_not_of_the_other_shape(self):
        btf = b.BTF(self.data)
        with mock.patch.object(hookmode, "_early", set()):
            with where("none"):
                early = btf.find(btf.KIND_FUNC, "bpf_lsm_bprm_check_security")
                self.assertEqual(hookmode.shape(early, None, None, b"v"), (None, None, b"v"))
            with where("fmodret"):
                with self.assertRaises(b.BpfError) as e:
                    hookmode.shape(early, None, None, b"v")
                self.assertIn(e.exception.errno, b.SHAPE_TRANSIENT)
                now = btf.find(btf.KIND_FUNC, "bpf_lsm_bprm_check_security")
                self.assertEqual(hookmode.shape(now, None, None, b"v")[1], b.BPF_MODIFY_RETURN)

    def test_a_link_is_of_its_mode_and_of_its_hook(self):
        for mode, kind in (("lsm", b.BPF_LSM_MAC), ("fmodret", b.BPF_MODIFY_RETURN)):
            for attach, target in ((b.BPF_LSM_MAC, 9), (b.BPF_MODIFY_RETURN, 9), (kind, 8), (b.BPF_TRACE_FENTRY, 9)):
                linfo = bytearray(64)
                struct.pack_into("<I", linfo, 16, attach)
                struct.pack_into("<I", linfo, 24, target)
                with where(mode), mock.patch.object(hookmode, "_early", set()), \
                        mock.patch.object(hookmode, "_voids", set()), \
                        mock.patch.object(b, "prog_attach_btf_id", lambda _p: 9):
                    self.assertEqual(b.link_hook_ok(bytes(linfo), b"", 9, 9), (attach, target) == (kind, 9), (mode, attach, target))

    def test_what_decides_is_not_a_tracepoint(self):
        with mock.patch.object(b, "_attached", {"arx_ks_exec": b.BPF_PROG_TYPE_LSM, "otro": 5}):
            self.assertEqual(b.attached_besides_lsm(), ["otro"])


class WhatDiffers(unittest.TestCase):
    """Lo que la función recibe de otra manera que el gancho se decide igual."""
    OFF = {"personality": 0x40, "hm_mnt": 0x10, "hm_mnt_flags": 0x20, "hm_mnt_sb": 0x28, "hm_iflags": 0x50}
    FILE, MNT, SB = 0x30000, 0x31000, 0x32000

    def executable(self, prot, personality=0, file=True, mnt=0, sb=0, off=None):
        code = b.assemble([b.mov_reg(6, 1), *hookmode.map_exec(self.OFF if off is None else off, 6, 8, 0, "no"),
                           b.mov_imm(0, 1), b.exit_(), "no", b.mov_imm(0, 0), b.exit_()])
        vm = _bpfvm.VM({})
        vm.put(_bpfvm.CTX, struct.pack("<QQQ", self.FILE if file else 0, prot, 2))
        vm.put(_bpfvm.TASK + 0x40, struct.pack("<I", personality))
        vm.put(self.FILE + 0x10, struct.pack("<Q", self.MNT))
        vm.put(self.MNT + 0x20, struct.pack("<I", mnt))
        vm.put(self.MNT + 0x28, struct.pack("<Q", self.SB))
        vm.put(self.SB + 0x50, struct.pack("<Q", sb))
        return bool(vm.run(code))

    def test_the_protection_that_the_mapping_will_have(self):
        rie = hookmode.READ_IMPLIES_EXEC
        with where("fmodret"):
            for want, kw in ((True, {"prot": 5}), (True, {"prot": 4}), (False, {"prot": 1}), (False, {"prot": 3}),
                             (True, {"prot": 1, "personality": rie}), (False, {"prot": 2, "personality": rie}),
                             (True, {"prot": 3, "personality": rie, "file": False}),
                             (False, {"prot": 1, "personality": rie, "mnt": hookmode.MNT_NOEXEC}),
                             (False, {"prot": 1, "personality": rie, "sb": hookmode.SB_I_NOEXEC}),
                             (False, {"prot": 1, "personality": rie, "off": {}}), (True, {"prot": 5, "off": {}})):
                self.assertEqual(self.executable(**kw), want, kw)
        with where("lsm"):                                      # al gancho ya le llega la que quedará
            self.assertEqual([self.executable(1, personality=rie), self.executable(5)], [False, True])

    def tree(self, mode, budget=100):
        fs = trees.Fs(budget=budget)
        with where(mode):
            fs.code |= {n: kshield.valuable_program(trees.OFF, trees.FDS, kind, arg)
                        for n, (_f, kind, arg) in kshield.valuable_hooks().items()}
        return fs

    def test_a_shared_mapping(self):
        for prot, flags in ((2, 1), (3, 1), (1, 1), (3, 2)):
            got = []
            for mode in BOTH:
                fs = self.tree(mode, budget=1)
                rcs = []
                for _ in range(3):
                    asked = (prot,) if mode == "lsm" else ()
                    rcs.append(fs.call("vt_mmap", fs.file(fs.dentry(fs.tree), 0x3), *asked, prot, flags))
                got.append((rcs, fs.spent()))
            self.assertEqual(got[0], got[1], (prot, flags))
            self.assertEqual(got[0][0][2] < 0, (prot, flags) in ((2, 1), (3, 1)))

    def test_two_names_exchanged(self):
        """El núcleo llama al gancho una vez por sentido; a la función, una con la bandera."""
        got = []
        for mode in BOTH:
            fs = self.tree(mode, budget=1)
            rcs = []
            for _ in range(3):
                mine, other = fs.dentry(fs.tree), fs.dentry(fs.outside)
                if mode == "lsm":
                    rc = fs.call("vt_rename", 0, other, 0, mine, 0) or fs.call("vt_rename", 0, mine, 0, other, 0)
                else:
                    flags = hookmode.RENAME_EXCHANGE
                    rc = fs.call("vt_rename", 0, other, 0, mine, flags) or fs.call("vt_swap", 0, other, 0, mine, flags)
                rcs.append(rc)
            got.append((rcs, fs.spent()))
        self.assertEqual(got[0], got[1])
        self.assertLess(got[0][0][2], 0)
        self.assertNotIn("vt_swap", kshield.VALUABLE_HOOKS)
        fs = self.tree("fmodret", budget=0)
        self.assertEqual(fs.call("vt_swap", 0, fs.dentry(fs.tree), 0, fs.dentry(fs.outside), 0), 0)      # sin intercambio
        self.assertEqual(fs.spent(), 0)

    def test_the_pinned_names_from_both_sides(self):
        off = {"i_sb": 0x8, "s_magic": 0x8, "i_ino": 0x10, "d_name": 0x20, "qstr_name": 0x8}

        def seen(flags, *names):
            """¿Llega a mirar quién lo pide? `names`: el nombre viejo y el nuevo, en un bpffs."""
            vm = _bpfvm.VM({})
            args = []
            for i, name in enumerate(names):
                at = 0x40000 + 0x4000 * i
                vm.put(at + 0x8, struct.pack("<QQ", at + 0x1000, 70 + i))
                vm.put(at + 0x1008, struct.pack("<Q", b.BPF_FS_MAGIC))
                vm.put(at + 0x2028, struct.pack("<Q", at + 0x3000))
                vm.put(at + 0x3000, name.encode().ljust(8, b"\0"))
                args += [at, at + 0x2000]
            vm.put(_bpfvm.CTX, struct.pack("<5Q", *args, flags))
            return vm.run(b.sec_renin_program(off, {}))
        ours, swap = b.PIN_PREFIX + "7", hookmode.RENAME_EXCHANGE
        with where("fmodret"), mock.patch.object(b, "_sec_name", lambda _o, _m, named: b.assemble(
                [b.mov_reg(6, 1), *named, b.mov_reg(0, 8), b.exit_(), "allow", b.mov_imm(0, 0), b.exit_()])):
            self.assertEqual([seen(0, "otro", ours), seen(swap, "otro", ours), seen(swap, ours, "otro"),
                              seen(0, ours, "otro"), seen(swap, "uno", "otro")], [71, 71, 70, 0, 0])


class TheSealedCopy(unittest.TestCase):
    """Sin almacén en el inodo, lo contestado va por su número, caduca, y el fichero que vale sigue abierto mientras."""
    KEY = struct.pack("<QQ", 555, 9)

    def test_the_same_wait(self):
        vm = copia.machine()
        vm.maps[copia.COPIES] = notes = _bpfvm.HashMap(16, 16)
        with where("fmodret"):
            code = copia.memexec()
        for _ in range(3):
            self.assertEqual(vm.run(code), copia.RESTART)
        self.assertEqual((len(vm.asked), list(notes.items)), (1, [self.KEY]))
        for said, want in ((kshield.COPY_OK, 0), (kshield.COPY_NO, copia.POLICY)):
            b_until = vm.now + copia.S
            notes.items[self.KEY] = struct.pack("<QQ", said, b_until)
            vm.live.clear()
            self.assertEqual(vm.run(code), want)
            vm.now = b_until + 1                                # pasada su hora se vuelve a preguntar
            vm.maps[copia.BEAT].items[bytes(4)] = struct.pack("<Q", vm.now)
            vm.live.clear()
            asked = len(vm.asked)
            self.assertEqual((vm.run(code), len(vm.asked)), (copia.RESTART, asked + 1))

    def test_what_is_kept_open(self):
        table: dict = {}
        a = copia.answers()
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        keep = int(sealedcopy.KEEP_S * 1e9)
        with mock.patch.object(b, "map_update", lambda _fd, k, v: table.__setitem__(k, v)), \
                mock.patch.object(b, "map_delete", lambda _fd, k: table.pop(k, None)):
            a._note(b"no", kshield.COPY_NO, r, 0)
            self.assertEqual((a._kept, struct.unpack("<QQ", table[b"no"])), ({}, (kshield.COPY_NO, keep)))
            a._note(b"si", kshield.COPY_OK, r, 0)
            fd = a._kept[b"si"][0]
            self.assertEqual(os.fstat(fd).st_ino, os.fstat(r).st_ino)
            a._expire(keep)
            self.assertIn(b"si", a._kept)
            a._expire(keep + 1)
            self.assertNotIn(b"si", table)
            self.assertRaises(OSError, os.fstat, fd)
            for i in range(sealedcopy.KEEP_MAX + 5):            # los de ahora mismo aún no se han usado
                a._note(b"%d" % i, kshield.COPY_OK, r, 0)
            self.assertEqual((len(a._kept), b"0" in table), (sealedcopy.KEEP_MAX + 5, True))
            a._note(b"otro", kshield.COPY_OK, r, int(sealedcopy.FRESH_S * 1e9))
            self.assertEqual((len(a._kept), b"5" in table, b"6" in table), (sealedcopy.KEEP_MAX, False, True))
            with mock.patch.object(sealedcopy, "KEEP_TOP", sealedcopy.KEEP_MAX + 3):
                for i in range(sealedcopy.KEEP_TOP * 2):
                    a._note(b"n%d" % i, kshield.COPY_OK, r, keep)
                self.assertEqual(len(a._kept), sealedcopy.KEEP_TOP)
            a._let_go()
            self.assertEqual((a._kept, list(table)), ({}, [b"no"]))


class TheRepeatedCall(unittest.TestCase):
    """rushguard: donde el programa no puede dormir, la llamada se repite hasta la respuesta o el plazo."""
    OFF = {"mm": 0x10, "t_flags": 0x18, "traced": 0x1C, "t_ring": 0x20, "pending": 0x28, "sig": 8, "signal": 0x38,
           "blocked": 0x40, "sighand": 0x48, "on_cont": 0x100, "shared": 0, "stopping": 0x18, "s_flags": 0x1C,
           "regs": (0x118, 0, 0x110)}              # como en arm64
    ANSWERS, ROOM, WAITS = 50, 51, 52
    MINE, ALL = _bpfvm.TASK + 0x30, 0x98008       # las señales pendientes del hilo y las del proceso
    STOPS = sum(1 << n - 1 for n in (19, 20, 21, 22))

    def spin(self, answer=None, wait_ms=20, flags=0, ring=0, sig=0, shared=0, stopping=0, stopped=0, comes=None, fails=0,
             traced=0, blocked=0, handler=0, sighand=0x97000, call=None, x86=False, again=0, what=rushguard.UNLINK, key=None, before=None,
             mm=0x99000, regs=True, read_ns=0):
        """`call`: (su número, ¿sigue en curso?), o None si no se pueden leer sus registros; `again`: ya se repitió; `before`:
        hace cuánto se repitió por el otro sentido del intercambio; `regs`: ¿el núcleo deja leer los registros?; `read_ns`: lo que tarda
        en poner a cero ROOM bytes.
        `comes`: (tras la señal n.º, qué hace otro entonces); `fails`: cuántas veces no se puede mandar SIGCONT; `answer`:
        la respuesta, o (a los tantos ns, la respuesta)."""
        late = answer if isinstance(answer, tuple) else None
        answer = None if late else answer
        test, left, key = self, [fails], key or what

        class Vm(copia.Vm):
            def queue(self, at, n):
                self.put(at, struct.pack("<Q", struct.unpack("<Q", self.get(at, 8))[0] | 1 << n - 1))

            def resume(self):
                for at in (test.MINE, test.ALL):
                    self.put(at, struct.pack("<Q", struct.unpack("<Q", self.get(at, 8))[0] & ~test.STOPS))
                self.put(0x98018, bytes(8))

            def _call(self, fn, r):
                if fn in (kshield.HELPER_SEND_SIGNAL_THREAD, kshield.HELPER_SEND_SIGNAL):
                    if r[1] == kshield.SIGCONT and left[0]:
                        left[0] -= 1
                        return -16
                    self.signals.append(r[1])
                    if r[1] == kshield.SIGCONT:
                        self.resume()
                    else:
                        self.queue(test.MINE if fn == kshield.HELPER_SEND_SIGNAL_THREAD else test.ALL, r[1])
                    if comes and comes[0] == len(self.signals):
                        comes[1](self)
                    return 0
                if fn == b.HELPER_PROBE_READ_KERNEL and r[2] == 8 and r[1] == r[3]:
                    self.now += read_ns
                    self.spent = getattr(self, "spent", 0) + read_ns
                if fn == 5 and not read_ns:
                    self.now += 500_000              # lo que tarda su vuelta de espera, no su instrucción
                    self.spent = getattr(self, "spent", 0) + 500_000
                    if late and self.spent > late[0]:
                        self.maps[test.ANSWERS].items[struct.pack("<Q", 7)] = struct.pack("<Q", late[1])
                return super()._call(fn, r)
        at = 7 if before is None else 10**10
        out = {"answered": 1, "late": 2, "dying": 3, "allow": 4}
        with mock.patch.object(rushguard, "ROOM", 8):       # poner a cero ROOM bytes solo es tiempo, y aquí lo pone el reloj
            off = {**self.OFF, **({"regs": (0x78, 0x50, None)} if x86 else {}), **({} if regs else {"regs": None})}
            spin = rushguard._spin(off, {"answers": self.ANSWERS, "room": self.ROOM, "waits": self.WAITS}, what, key)
        code = b.assemble([
            # la pila entera, que se copia sobre sí misma antes de las vueltas: en el programa la escribe lo de antes
            *[b.st_dw(10, slot, 0) for slot in range(rushguard.CALL, 0, 8)],
            b.mov_reg(6, 1), b.ld_imm64(1, at), b.stx_dw(10, 1, rushguard.NOW), b.st_dw(10, rushguard.INO, 900), b.st_w(10, rushguard.DEV, 5),
            b.st_dw(10, rushguard.AGAIN, again),
            b.call(b.HELPER_KTIME), b.mov_reg(8, 0), b.add_imm(8, wait_ms * 10**6), b.mov_imm(9, 0),
            *rushguard._ringed(off, what), *rushguard._call(what), *spin,
            *[x for n, v in out.items() for x in (n, b.mov_imm(0, v), b.exit_())]])
        vm = Vm({self.ANSWERS: _bpfvm.HashMap(8, 8, {} if answer is None else {struct.pack("<Q", 7): struct.pack("<Q", answer)}),
                 self.ROOM: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}), self.WAITS: _bpfvm.HashMap(8, rushguard.WAITS.size)},
                pid=77)
        if before is not None:
            vm.maps[self.WAITS].items[struct.pack("<Q", 77 << 32 | 2)] = rushguard.WAITS.pack(at - before * 10**6, 900, 5, 2, 0)
        if call:
            vm.regs, (number, going) = 0x96000, call
            vm.put(0x96000, bytes(0x120))
            if x86:
                vm.put(0x96050, struct.pack("<q", -38 if going else 0))
                vm.put(0x96078, struct.pack("<Q", number))
            else:
                vm.put(0x96000, struct.pack("<Q", 9 if going else 0))
                vm.put(0x96110, struct.pack("<QI", 9, number))
        vm.put(_bpfvm.TASK + 0x10, struct.pack("<QIIQQQQQQ", mm, flags, traced, ring, 0, sig, 0x98000, blocked, sighand))
        vm.put(0x97100, struct.pack("<Q", handler))
        vm.put(0x98000, struct.pack("<QQQII", 0, shared, 0, stopping, stopped))
        return vm.run(code, _bpfvm.TASK, limit=200000), vm

    def test_what_a_ring_opens_is_found_from_another_of_its_threads(self):
        """Lo empieza la propia tarea y lo acaba un hilo del anillo: la pregunta es del proceso y del fichero. Una llamada, del hilo."""
        def key(tid, flags, ino, tgid=70):
            code = b.assemble([b.mov_reg(6, 1), b.st_dw(10, rushguard.INO, ino), *rushguard._ringed(self.OFF, rushguard.OPEN), *rushguard._call(rushguard.OPEN),
                               *rushguard._waits_key(rushguard.OPEN), b.ldx_dw(0, 10, rushguard.SCRATCH), b.exit_()])

            class Vm(copia.Vm):
                def _call(self, fn, r):
                    return tgid << 32 | tid if fn == b.HELPER_PID_TGID else super()._call(fn, r)
            vm = Vm({}, pid=tid)
            vm.regs = 0x96000                       # dentro de io_uring_enter
            vm.put(0x96000, struct.pack("<Q", 9).ljust(0x110, b"\0") + struct.pack("<QQ", 9, 426))
            vm.put(_bpfvm.TASK + 0x10, struct.pack("<QIIQQQQQQ", 0x99000, flags, 0, 0x95000 if flags or tid == 70 else 0, *[0] * 5))
            return vm.run(code, _bpfvm.TASK) & (1 << 64) - 1
        worker = rushguard.IO_WORKER | 0x4000
        mine = key(70, 0, 900)
        self.assertEqual(mine, key(71, worker, 900))
        self.assertEqual(len({mine, key(71, worker, 901), key(71, worker, 900, tgid=80), key(71, 0, 900), key(72, 0, 900)}), 5)
        self.assertEqual(key(71, 0, 900), 71 << 32 | rushguard.OPEN)

    def test_it_goes_on_with_its_answer(self):
        rc, vm = self.spin(answer=1)
        self.assertEqual((rc, vm.signals, vm.maps[self.ANSWERS].items), (1, [], {}))

    def test_it_is_repeated_and_nobody_stays_stopped(self):
        rc, vm = self.spin()
        self.assertEqual((rc, vm.signals), (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT]))
        (waits,) = vm.maps[self.WAITS].items.values()
        self.assertEqual(rushguard.WAITS.unpack(waits), (7, 900, 5, rushguard.UNLINK, 0))

    def left(self, vm):
        """Lo que queda pendiente: del hilo y del proceso."""
        return tuple(struct.unpack("<Q", vm.get(at, 8))[0] for at in (self.MINE, self.ALL))

    def test_the_stop_someone_else_sent_stays(self):
        again, stop, cont = -kshield.ERESTARTNOINTR, kshield.SIGSTOP, kshield.SIGCONT
        bit = kshield.STOP_BIT
        for kw, sent, left in (({"sig": bit}, [], (bit, 0)),                       # a este hilo
                               ({"shared": bit}, [stop], (bit, bit)),              # al proceso, sin que nadie la haya recogido
                               ({"stopping": 2}, [stop], (bit, 0)),                # otro hilo ya lo está parando
                               ({"comes": (1, lambda vm: vm.queue(self.ALL, stop))}, [stop], (bit, bit)),
                               # quien lo paró lo reanuda en medio: nadie se queda parado
                               ({"shared": bit, "comes": (1, lambda vm: vm.resume())}, [stop, cont], (0, 0))):
            rc, vm = self.spin(**kw)
            self.assertEqual((rc, vm.signals, self.left(vm)), (again, sent, left), kw)

    def test_the_stops_that_can_be_blocked_or_handled_are_still_pending(self):
        for n in kshield.SOFT_STOPS:
            for kw, left in (({"sig": 1 << n - 1}, (1 << n - 1, 0)), ({"shared": 1 << n - 1}, (0, 1 << n - 1))):
                rc, vm = self.spin(**kw)
                self.assertEqual((rc, vm.signals, self.left(vm)),
                                 (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT, n], left), kw)

    HOLD = rushguard.HOLD_NS
    TO_SOMEONE = ({"traced": 1}, {"blocked": rushguard.CONT_BIT}, {"handler": 0x401000})    # a quién le llega el SIGCONT

    def test_who_would_get_the_signal_gets_none_while_the_gate_is_quick(self):
        for kw in self.TO_SOMEONE:
            rc, vm = self.spin(answer=(self.HOLD - 10**6, 1), wait_ms=40, **kw)
            self.assertEqual((rc, vm.signals), (1, []), kw)
        self.assertEqual(self.spin(answer=(self.HOLD - 10**6, 1), wait_ms=40)[0], -kshield.ERESTARTNOINTR)

    def test_and_after_that_its_call_is_repeated_as_everyone_elses(self):
        for kw in self.TO_SOMEONE:
            rc, vm = self.spin(wait_ms=40, **kw)
            self.assertEqual((rc, vm.signals), (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT]), kw)
            self.assertTrue(self.HOLD <= vm.spent <= self.HOLD + 10**6, (kw, vm.spent))

    def test_the_others_do_not_wait_for_that(self):
        for kw in ({}, {"handler": 1}, {"blocked": kshield.STOP_BIT | 1 << 19}, {"sighand": 0}):      # 1: SIG_IGN
            rc, vm = self.spin(wait_ms=40, **kw)
            self.assertEqual((rc, vm.signals), (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT]), kw)
            self.assertLessEqual(vm.spent, 2 * 10**6, kw)

    def test_the_wait_ends_with_the_time_there_is(self):
        for kw in self.TO_SOMEONE:
            self.assertEqual(self.spin(wait_ms=3, **kw)[0], 2, kw)

    def test_one_already_stopped_that_a_debugger_moves_is_not_resumed(self):
        kw = {"traced": 1, "stopped": kshield.SIGNAL_STOP_STOPPED, "wait_ms": 40}
        rc, vm = self.spin(answer=(self.HOLD - 10**6, 1), **kw)
        self.assertEqual((rc, vm.signals), (1, []))
        rc, vm = self.spin(**kw)
        self.assertEqual((rc, vm.signals, self.left(vm)), (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP], (kshield.STOP_BIT, 0)))

    def test_its_own_stop_is_taken_back_even_if_not_at_once(self):
        rc, vm = self.spin(fails=2)
        self.assertEqual((rc, vm.signals, self.left(vm)),
                         (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT], (0, 0)))

    def test_what_cannot_be_repeated_waits_there(self):
        for kw in ({"flags": 0x200000}, {"flags": 0x4000}, {"flags": 0x4}, {"mm": 0}):
            rc, vm = self.spin(wait_ms=1, ring=0x5000, call=(35, True), **kw)
            self.assertEqual((rc, vm.signals, vm.maps[self.WAITS].items, self.ringed(vm)), (2, [], {}, 0), kw)

    @staticmethod
    def ringed(vm):
        return struct.unpack("<Q", vm.get(_bpfvm.STACK + rushguard.RINGED, 8))[0]

    RESTART = (-kshield.ERESTARTNOINTR, [kshield.SIGSTOP, kshield.SIGCONT])

    def test_an_ordinary_call_is_repeated_also_with_a_ring(self):
        for x86 in (False, True):
            for number in rushguard.OPENS_X86 if x86 else rushguard.OPENS_ARM:
                rc, vm = self.spin(ring=0x5000, call=(number, True), x86=x86, wait_ms=40, what=rushguard.OPEN)
                self.assertEqual(((rc, vm.signals), self.ringed(vm)), (self.RESTART, 0), (x86, number))
            for what in (rushguard.UNLINK, rushguard.RENAME, rushguard.CUT):        # eso solo lo hacen los hilos del anillo
                for kw in ({"call": (35, True)}, {"call": (35, False)}, {"call": (426, True)}, {}, {"regs": False}):
                    rc, vm = self.spin(ring=0x5000, x86=x86, wait_ms=40, what=what, **kw)
                    self.assertEqual(((rc, vm.signals), self.ringed(vm)), (self.RESTART, 0), (x86, what, kw))

    def test_where_it_cannot_be_known_it_waits_and_goes_on(self):
        """Ni se repite, que puede ser del anillo, ni se deja sin hacer, que puede ser una llamada corriente."""
        for kw in ({"regs": False}, {},                             # el núcleo no los da; la tarea no los tiene
                   *({"call": call, "x86": x86} for x86, call in (  # otra que no es de abrir ni del anillo, sin acabar o que lo parece
                       (False, (89, True)), (False, (63, True)),
                       (True, (163, True)), (True, (0, True)), (True, (56, True))))):
            kw = {"ring": 0x5000, "what": rushguard.OPEN, "wait_ms": 40, **kw}
            rc, vm = self.spin(**kw)
            self.assertEqual((rc, vm.signals, vm.maps[self.WAITS].items, self.ringed(vm)), (2, [], {}, rushguard.UNSURE), kw)
            self.assertGreaterEqual(vm.spent, 38 * 10**6, kw)
            self.assertEqual(self.spin(answer=(20 * 10**6, 1), **kw)[0], 1, kw)

    def test_two_that_open_the_same_with_a_ring_read_the_same_answer(self):
        rc, vm = self.spin(answer=1, flags=0x10, what=rushguard.OPEN)
        self.assertEqual((rc, len(vm.maps[self.ANSWERS].items)), (1, 1))
        for kw in ({"what": rushguard.OPEN}, {"flags": 0x10}):       # las demás son de una sola
            rc, vm = self.spin(answer=1, **kw)
            self.assertEqual((rc, vm.maps[self.ANSWERS].items), (1, {}), kw)

    def test_the_wait_ends_by_the_clock_also_where_memory_is_quick(self):
        for what, wait in ((rushguard.OPEN, rushguard.RING_WAIT_MS), (rushguard.CUT, rushguard.CUT_WAIT_MS)):
            for read_ns in (14_000, 41_000, 400_000):
                rc, vm = self.spin(wait_ms=wait, flags=0x4000, what=what, read_ns=read_ns)
                self.assertEqual(rc, 2)
                self.assertTrue(wait * 10**6 <= vm.spent <= (wait + 5) * 10**6, (what, read_ns, vm.spent))

    #: lo que se pide por el anillo: un hilo suyo; y al abrir, la tarea en las llamadas del anillo o al salir de otra que ya se
    #: ve acabada (si su resultado vale lo que había antes, como read(0) que devuelve 0, no se distingue de una sin acabar)
    BY_RING = ({"flags": 0x10}, {"flags": 0x4010}, {"flags": 0x10, "what": rushguard.OPEN},
               *({"ring": 0x5000, "what": rushguard.OPEN, "call": call, "x86": x86} for x86, call in (
                   (False, (426, True)), (False, (425, True)), (False, (56, False)),
                   (True, (426, True)), (True, (257, False)))))

    def test_what_a_ring_does_looks_for_its_path_again_once(self):
        for kw in self.BY_RING:
            rc, vm = self.spin(wait_ms=40, **kw)
            self.assertEqual((rc, vm.signals, len(vm.maps[self.WAITS].items)), (-rushguard.ESTALE, [], 1), kw)
            self.assertTrue(self.HOLD <= vm.spent <= self.HOLD + 10**6, (kw, vm.spent))
            rc, vm = self.spin(wait_ms=40, again=1, **kw)                                   # a la vuelta, hasta el final
            self.assertEqual((rc, vm.signals, self.ringed(vm)), (2, [], 1), kw)
            self.assertGreaterEqual(vm.spent, 38 * 10**6, kw)
            for again in (0, 1):
                self.assertEqual(self.spin(answer=(10**6, 1), wait_ms=40, again=again, **kw)[0], 1, kw)

    def test_both_ways_of_a_swap_give_way_once(self):
        swap = {"flags": 0x10, "key": rushguard.UNLINK | rushguard.SWAP, "wait_ms": 40}
        self.assertEqual(self.spin(**swap)[0], -rushguard.ESTALE)
        self.assertEqual(self.spin(before=5, **swap)[0], 2)
        self.assertEqual(self.spin(before=5000, **swap)[0], -rushguard.ESTALE)

    def test_one_that_dies_does_not_wait(self):
        self.assertEqual(self.spin(sig=rushguard.SIGKILL_BIT)[0], 3)


class ThePath(unittest.TestCase):
    def test_from_its_end_to_the_root(self):
        raw = bytearray(unitchain.NODE_VALUE)
        text = b"libx.so\0lib\0opt\0"
        struct.pack_into("<I", raw, unitchain.N_ENVC, len(text))
        raw[unitchain.N_ENV:unitchain.N_ENV + len(text)] = text
        struct.pack_into("<I", raw, unitchain.N_FLAGS, unitchain.F_LIB)
        got = unitchain.node(bytes(raw))
        self.assertEqual((got["name"], got["env"], got["env_cut"]), ("/opt/lib/libx.so", [], False))
        struct.pack_into("<I", raw, unitchain.N_FLAGS, 0)       # un programa: eso es su entorno
        self.assertEqual(unitchain.node(bytes(raw))["env"], ["libx.so", "lib", "opt"])


class WhatIsSaid(unittest.TestCase):
    def check(self, mode, preempts=False, lsms=WITHOUT):
        with where(mode), mock.patch.object(hookmode, "unasked", lambda: False), \
                mock.patch.object(hookmode, "why", lambda: "la razón"), mock.patch.object(b, "lsm_list", lambda *_a: list(lsms)), \
                mock.patch.object(hookmode, "preempts", lambda: preempts):
            return doctor.check_kernel_hooks({}), hardening._decides(lsms or [""])

    def test_a_suggestion_only_when_it_adds_something(self):
        got, decides = self.check("fmodret")
        self.assertEqual((got["status"], decides), (doctor.OK, True))
        self.assertNotIn("lsm=lockdown", got["detail"] + got.get("fix", ""))
        got, _d = self.check("fmodret", preempts=True)
        self.assertEqual(got["status"], doctor.OK)
        self.assertIn("lsm=lockdown", got["detail"])
        got, decides = self.check("none")
        self.assertEqual((got["status"], decides), (doctor.WARN, False))
        self.assertIn("la razón", got["detail"])
        self.assertIn("lsm=lockdown", got["fix"])
        got, decides = self.check("lsm", lsms=[*WITHOUT, "bpf"])
        self.assertEqual((got["status"], got.get("fix") or "", decides), (doctor.OK, "", True))

    def test_the_gate_knows_where_its_own_decide(self):
        with mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: {"hooks": "fmodret"}):
            for lsms in (WITHOUT, []):
                got, _d = self.check("none", preempts=not lsms, lsms=lsms)
                self.assertEqual((got["status"], got.get("fix") or ""), (doctor.OK, ""))
                self.assertIn(hookmode.text("fmodret"), got["detail"])
                self.assertNotIn("lsm=lockdown", got["detail"])

    def test_the_gate_writes_down_how_it_keeps_stopped(self):
        from types import SimpleNamespace as NS

        from arx.modules import gate
        for mode in ("lsm", "fmodret"):
            with where(mode):
                got = gate._still_now(NS(still=NS(still=NS(missing=("x",), told=0)), still_why=None))
            self.assertEqual((got["on"], got["how"], got["missing"]), (True, mode, ["x"]))
        self.assertEqual(gate._still_now(NS())["how"], None)

    def test_when_the_kernel_changes_task_halfway(self):
        with tempfile.TemporaryDirectory() as d:
            for text, want in (("none (voluntary) full lazy\n", False), ("none voluntary (full)\n", True), ("full (lazy)\n", True)):
                with open(f"{d}/p", "w", newline="\n") as f:
                    f.write(text)
                with mock.patch.object(hookmode, "PREEMPT", f"{d}/p"):
                    self.assertEqual(hookmode.preempts(), want)
            for said, version, want in (("quiet preempt=full", "#1 SMP PREEMPT_DYNAMIC", True), ("quiet", "#1 SMP PREEMPT_DYNAMIC x", False),
                                        ("quiet", "#1 SMP PREEMPT x", True), ("preempt=none", "#1 SMP PREEMPT x", False)):
                with open(f"{d}/c", "w", newline="\n") as f:
                    f.write(said + "\n")
                with mock.patch.object(hookmode, "PREEMPT", f"{d}/no"), mock.patch.object(hookmode, "CMDLINE", f"{d}/c"), \
                        mock.patch.object(hookmode.platform, "version", lambda version=version: version):
                    self.assertEqual(hookmode.preempts(), want, (said, version))

    def test_without_a_place_nothing_is_loaded(self):
        with tempfile.NamedTemporaryFile() as f, where("none"), mock.patch.object(hookmode, "why", lambda: "la razón"), \
                mock.patch.object(b, "BTF", lambda _d: types.SimpleNamespace()), mock.patch.object(resumeguard, "offsets", lambda _b: {}):
            with self.assertRaises(b.BpfError) as e:
                resumeguard.Still(btf_path=f.name)
        self.assertIn("la razón", str(e.exception))


if __name__ == "__main__":
    unittest.main()
