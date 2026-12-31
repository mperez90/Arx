"""Los programas BPF de Arx se reconocen por su identidad (id, instante de carga y arranque) entre todos sus procesos."""
import errno
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx import config, obstime
from arx.modules import bpflsm, bpfring, gate, hookmode, ownprogs, pkgdb, rootcheck, rushguard, selfprotect

GET = ownprogs.BPF_PROG_GET_FD_BY_ID


class Programs(unittest.TestCase):
    """Un núcleo de mentira: {id: instante de carga}. El «descriptor» que da es uno de verdad, para poder cerrarlo."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.kernel, self.denied, self.asked, self.open, self.boot = {}, set(), [], {}, "a"
        self.next = 100
        self.gate = False
        for obj, name, new in (
                (config, "state_dir", lambda: Path(d.name)), (bpflsm, "loaded", set()), (ownprogs, "_checked", set()), (ownprogs, "_waited", set()),
                (selfprotect, "_published", {"ids": None, "at": 0.0, "loading": -1e9, "last": None}),
                (bpflsm, "_sys", self.sys), (bpflsm, "obj_info", self.info), (bpflsm, "_prog_load", self.load),
                (hookmode, "mode", lambda: hookmode.LSM),
                (obstime, "_readings", lambda: (0.0, 0.0, self.boot)), (pkgdb, "NO_PROCESSES", False)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: selfprotect._published["last"] and selfprotect._published["last"].cancel())

    def fd(self, prog):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.open[fd] = prog
        return fd

    def sys(self, cmd, attr):
        self.assertEqual(cmd, GET)
        prog = struct.unpack_from("<I", attr)[0]
        self.asked.append(prog)
        if prog in self.denied:
            raise OSError(errno.EPERM, "")
        if prog not in self.kernel:
            raise OSError(errno.ENOENT, "")
        return self.fd(prog)

    def info(self, fd, *_a):
        prog = self.open[fd]
        return struct.pack("<II32xQ", 24, prog, self.kernel[prog]) + bytes(40)

    def load(self, *_a):
        self.next += 1
        self.kernel[self.next] = self.next * 1000
        return self.fd(self.next), ""

    def arx(self, n=1):
        for _ in range(n):
            os.close(bpflsm.prog_load(b"", 0, b"arx_cg2_watch")[0])
        return self.next

    def other(self):
        """Lo que ve otro proceso de Arx: nada en su memoria."""
        with mock.patch.object(bpflsm, "loaded", set()), mock.patch.object(ownprogs, "_checked", set()):
            return selfprotect.arx_bpf_ids()

    def test_the_list_of_an_earlier_gate_counts_while_it_renews_it(self):
        f = config.state_dir() / selfprotect.IDS_FILE
        f.write_text("[7, 8]")
        self.assertEqual(self.other(), {7, 8})
        old = time.time() - 3 * selfprotect.PUBLISH_EVERY_S
        os.utime(f, (old, old))
        self.assertEqual(self.other(), set())

    def test_another_process_knows_them_after_the_one_that_loaded_them_is_gone(self):
        self.arx(2)
        self.assertEqual(self.other(), {101, 102})

    def test_the_name_does_not_count(self):
        self.arx()
        self.kernel[500] = 7                                # otro programa, llámese como se llame
        self.assertEqual(self.other(), {101})

    def test_the_same_id_with_another_program(self):
        self.arx()
        self.kernel[101] += 1
        self.assertEqual(self.other(), set())

    def test_the_ones_that_left_the_kernel(self):
        self.arx(2)
        del self.kernel[101]
        self.assertEqual(self.other(), {102})
        self.arx()
        d = config.read_json(config.state_dir() / ownprogs.FILE)
        self.assertEqual(sorted(d["programs"]), ["102", "103"])

    def test_the_ones_of_another_boot(self):
        self.arx()
        selfprotect._published.update(ids=None, at=0.0)
        selfprotect._publish_ids({7}, now=1.0)
        self.assertEqual(self.other(), {7, 101})
        self.boot = "b"
        self.assertEqual(self.other(), set())

    def test_the_kernel_does_not_let_them_be_asked_for(self):
        """Con el gate en marcha el núcleo no da los de Arx a quien no es el servicio: siguen siendo suyos."""
        self.arx()
        self.denied.add(101)
        self.assertEqual(self.other(), {101})

    def test_the_ones_the_gate_publishes_are_not_asked_for(self):
        """El núcleo contesta «no existe» a quien no es el servicio, y apunta la petición."""
        self.arx(2)
        selfprotect._published.update(ids=None, at=0.0)
        selfprotect._publish_ids({101}, now=1.0)
        self.asked.clear()
        loose = dict(self.kernel)
        del loose[101]
        with mock.patch.object(self, "kernel", loose):
            self.assertEqual(self.other(), {101, 102})
            self.arx()                                      # y quien carga otro no los quita de la lista
        self.assertNotIn(101, self.asked)
        d = config.read_json(config.state_dir() / ownprogs.FILE)
        self.assertEqual(sorted(d["programs"]), ["101", "102", "103"])

    def test_each_one_is_checked_once_per_process(self):
        self.arx(3)
        self.asked.clear()
        for _ in range(4):
            ownprogs.known()
        self.assertEqual(sorted(self.asked), [101, 102, 103])

    def test_zero_is_not_a_program(self):
        with mock.patch.object(ownprogs, "identity", lambda fd: (0, 0)), ownprogs.loading() as seen:
            seen(3)
        self.assertEqual(bpflsm.loaded, set())
        self.assertFalse((config.state_dir() / ownprogs.FILE).exists())

    def test_the_gate_publishes_its_own(self):
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx()
        self.assertEqual(bpflsm.loaded, {101})
        self.assertFalse((config.state_dir() / ownprogs.FILE).exists())
        self.assertEqual(self.other(), {101})               # ya publicado, sin haber acabado de cargar

    def test_what_it_loaded_stays_in_the_list_it_settles_on(self):
        """La lista definitiva se hace con lo que cada parte dice tener: lo que cargó este proceso va siempre."""
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx(3)
        selfprotect._publish_ids({101, 900})
        self.assertEqual(self.other(), {101, 102, 103, 900})

    def test_the_ones_of_the_gate_before_stay_a_while(self):
        """El guardián puede haberlos mirado justo antes del relevo."""
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx(2)
        selfprotect._publish_ids({101, 102}, now=10.0)
        with mock.patch.dict(selfprotect._published, {"ids": None, "at": 0.0, "before": None}), \
                mock.patch.object(bpflsm, "loaded", set()):
            t = 1000.0
            selfprotect._publish_ids({201}, now=t)
            self.assertEqual(self.other(), {101, 102, 201})
            selfprotect._publish_ids({201, 202}, now=t + selfprotect.PUBLISH_BEFORE_S - 1)
            self.assertEqual(self.other(), {101, 102, 201, 202})
            selfprotect._publish_ids({201, 202}, now=t + selfprotect.PUBLISH_BEFORE_S)
            self.assertEqual(self.other(), {201, 202})

    def test_the_ones_of_a_gate_of_another_boot_do_not_stay(self):
        selfprotect._publish_ids({101}, now=10.0)
        self.boot = "b"
        with mock.patch.dict(selfprotect._published, {"ids": None, "at": 0.0, "before": None}):
            selfprotect._publish_ids({201}, now=1000.0)
            self.assertEqual(self.other(), {201})

    def test_the_gate_writes_now_and_then_while_it_loads(self):
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(config, "write_json", wraps=config.write_json) as w:
            self.arx(50)
        self.assertLess(w.call_count, 50)

    def test_who_looks_while_the_gate_loads(self):
        """Lo que el gate acaba de cargar y aún no publicó: se le espera un momento, una vez por programa."""
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx()
        slept, clock = [], [1000.0]

        def later(s):
            slept.append(s)
            clock[0] += s
            selfprotect._publish_ids({101, 102, 103}, now=1.0)

        with mock.patch.object(bpflsm, "loaded", set()), mock.patch.object(ownprogs.time, "sleep", later), \
                mock.patch.object(ownprogs.time, "monotonic", lambda: clock[0]):
            self.assertEqual(ownprogs.settled({102, 103}), {102, 103})
            self.assertEqual(len(slept), 1)
            old = time.time() - 60                         # un gate que no está cargando: solo lo que tarda en apuntarse uno
            os.utime(config.state_dir() / selfprotect.IDS_FILE, (old, old))
            self.assertEqual(ownprogs.settled({103, 900}), {103})
            self.assertLessEqual(sum(slept[1:]), ownprogs.NOTED_S + 0.2)
            done = len(slept)
            self.assertEqual(ownprogs.settled({900}), set())
            self.assertEqual(len(slept), done)             # ya se esperó por él: se mira, sin esperar
            selfprotect._publish_ids({101, 900}, now=1.0)
            self.assertEqual(ownprogs.settled({900}), {900})
            self.assertEqual(len(slept), done)

    def test_the_last_ones_the_gate_loads_are_published_too(self):
        """Lo que hace el gate después de cargar puede ser largo: la lista entera no espera a que acabe."""
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(selfprotect, "PUBLISH_LOADING_S", 0.05):
            self.arx(20)
            last = selfprotect._published["last"]
            if last is not None:
                last.join(10)
        self.assertEqual(self.other(), set(range(101, 121)))
        self.assertIsNone(selfprotect._published["last"])

    def test_the_list_says_when_more_are_coming(self):
        self.assertFalse(selfprotect.gate_loading())
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx()
        self.assertTrue(selfprotect.gate_loading())
        now = time.monotonic()
        selfprotect._publish_ids({101}, now=now)           # ya los tiene todos: los mismos, y la lista deja de decirlo
        self.assertFalse(selfprotect.gate_loading())
        selfprotect._publish_ids({101}, now=now, more=True)
        old = time.time() - selfprotect.GATE_LOAD_MAX_S - 1    # un gate que se quedó a medias no aplaza nada
        os.utime(config.state_dir() / selfprotect.IDS_FILE, (old, old))
        self.assertFalse(selfprotect.gate_loading())
        selfprotect._publish_ids({101, 102}, more=True)
        self.boot = "b"
        self.assertFalse(selfprotect.gate_loading())

    def test_what_the_gate_loads_as_it_leaves_is_listed_at_once(self):
        with mock.patch.object(pkgdb, "NO_PROCESSES", True):
            self.arx(3)                                    # las últimas, aplazadas
        self.assertIsNotNone(selfprotect._published["last"])
        selfprotect.publish_all_loaded()
        self.assertEqual(self.other(), {101, 102, 103})
        self.assertFalse(selfprotect.gate_loading())       # y la lista está entera
        self.assertIsNone(selfprotect._published["last"])

    def test_the_guard_left_for_the_next_gate_is_listed(self):
        from arx import tpmseal
        from arx.modules import tpmlock
        done = []
        with mock.patch.dict(tpmseal._half, {"auth": b"a" * 32}), \
                mock.patch.object(tpmseal, "_auth_value", lambda create=True: b"d" * 32), \
                mock.patch.object(tpmseal, "half_wrap", lambda disk, auth: (b"n", b"c")), \
                mock.patch.object(tpmlock, "sysctl_guard", lambda: done.append("sysctl")), \
                mock.patch.object(tpmlock, "leave", lambda *a: done.append("leave")), \
                mock.patch.object(selfprotect, "publish_all_loaded", lambda: done.append("listed")):
            selfprotect.Keeper._half_to_next(mock.Mock())
        self.assertEqual(done, ["sysctl", "leave", "listed"])

    def test_a_program_is_judged_once_the_gate_has_listed_them_all(self):
        """Con la lista a medias, uno que no está en ella se mira en la pasada siguiente; con la lista entera, ya."""
        info = {"type": "lsm", "name": "x", "calls": [1], "uid": 0}

        def look():
            with mock.patch.object(bpflsm, "loaded", set()):
                return [f["target"]["id"] for f in rootcheck.check_bpf(held=False)]

        with mock.patch.multiple(rootcheck, bpf_prog_ids=lambda: [102, 900], bpf_prog_info=lambda i: {"id": i, **info},
                                 kallsyms=lambda _w: {"a": 1}, helper_names=lambda *_a: ["bpf_send_signal"]), \
                mock.patch.dict(rootcheck._state, {"bpf_seen": {}, "bpf_told": set()}), \
                mock.patch.object(ownprogs, "SETTLE_S", 0.0):
            selfprotect._publish_ids({101}, more=True)
            self.assertEqual(look(), [])
            selfprotect._publish_ids({101, 102})
            self.assertEqual(look(), [900])
            self.assertEqual(look(), [])

    def test_the_list_of_another_gate_says_nothing_of_the_new_one(self):
        """El que arranca carga los suyos antes de poder escribir su lista: hasta entonces, la que hay es del anterior."""
        gate, up = {"arx-gate.service": 50}, {"age": 5.0}
        with mock.patch.multiple(selfprotect, _systemd_main=gate.get, _age=lambda _p: up["age"],
                                 _stat=lambda p: ("S", {50: 700, 60: 900, os.getpid(): 5}[p])):
            self.assertTrue(selfprotect.gate_loading())            # recién instalado: aún no hay ninguna
            selfprotect._publish_ids({101})
            self.assertEqual(config.read_json(config.state_dir() / selfprotect.IDS_FILE)["gate"], [os.getpid(), 5])
            self.assertTrue(selfprotect.gate_loading())            # la de otro proceso
            gate["arx-gate.service"] = os.getpid()
            self.assertFalse(selfprotect.gate_loading())           # la suya
            gate[selfprotect.RELAY_UNIT] = 60                      # y el que lo releva
            self.assertTrue(selfprotect.gate_loading())
            up["age"] = selfprotect.GATE_UNLISTED_MAX_S + 1        # uno que no llega a escribirla no aplaza nada
            self.assertFalse(selfprotect.gate_loading())
            up["age"] = 5.0
            gate.clear()
            self.assertFalse(selfprotect.gate_loading())           # sin gate no hay nada que esperar

    def test_a_file_that_is_not_what_arx_writes(self):
        for d in ([], [1, 2], {"boot": "a"}, {"boot": "a", "programs": [1]}, {"boot": "a", "programs": {"x": 1}},
                  {"boot": "a", "programs": {"1": None}}):
            config.write_json(config.state_dir() / ownprogs.FILE, d)
            config.write_json(config.state_dir() / selfprotect.IDS_FILE, ["x"] if isinstance(d, list) else d)
            self.assertEqual(self.other(), set(), d)

    def test_a_program_that_was_not_loaded_is_not_noted(self):
        with mock.patch.object(bpflsm, "_prog_load", side_effect=bpflsm.BpfError(22, "no")), \
                self.assertRaises(bpflsm.BpfError):
            bpflsm.prog_load(b"", 0)
        self.assertEqual(self.other(), set())

    def test_who_asks_waits_for_the_one_being_loaded(self):
        """Ya está en el núcleo y aún no apuntado: quien pregunta espera al que carga."""
        inside, go, got = threading.Event(), threading.Event(), []

        def slow(*a):
            fd = self.load(*a)
            inside.set()
            go.wait(5)
            return fd

        with mock.patch.object(bpflsm, "_prog_load", slow):
            loads = threading.Thread(target=self.arx)
            loads.start()
            self.assertTrue(inside.wait(5))
            asks = threading.Thread(target=lambda: got.append(ownprogs.known()))
            asks.start()
            asks.join(0.2)
            self.assertEqual(got, [])
            go.set()
            asks.join(5)
            loads.join(5)
        self.assertEqual(got, [{101}])

    def test_a_lock_that_nobody_lets_go_stops_nothing(self):
        with mock.patch.object(config, "locked", side_effect=config.LockTimeout("x")):
            self.arx()
            self.assertEqual(self.other(), {101})


class WhatTheGateHolds(unittest.TestCase):
    """Los objetos BPF que el gate da por suyos salen de cada parte que los tiene."""

    def burst(self):
        b = object.__new__(rushguard.Burst)
        b.fds, b.ring = {"conf": 11, "roots": 12}, mock.Mock(fd=13, lost_fd=14)
        b.progs, b.links = [15, 16], [17, 18]
        return b

    def held(self, **parts):
        g = SimpleNamespace(**{"brake": None, "still": None, "bpf": None, **parts})
        with mock.patch.dict(bpfring._urgent, {"ring": None}):
            return gate._gate_bpf_fds(g)

    def test_every_part(self):
        bpf = SimpleNamespace(protect_fd=1, denied_fd=2, zones_fd=-1, prog_fd=None, link_fd=5, hb_fd=6)
        brake = SimpleNamespace(fds=[21, 22], links={"kill": 23})
        still = SimpleNamespace(still=SimpleNamespace(fds=[31], links={"x": 32}))
        self.assertEqual(sorted(self.held(brake=brake, still=still, bpf=bpf, burst_own=self.burst())),
                         [1, 2, 5, 6, *range(11, 19), 21, 22, 23, 31, 32])

    def test_nothing_yet(self):
        self.assertEqual(self.held(), [])

    def test_the_ring_of_the_process(self):
        with mock.patch.dict(bpfring._urgent, {"ring": mock.Mock(fd=41, lost_fd=42)}):
            self.assertEqual(gate._gate_bpf_fds(SimpleNamespace(brake=None, still=None, bpf=None)), [41, 42])
        with mock.patch.dict(bpfring._urgent, {"ring": mock.Mock(fd=-1, lost_fd=-1)}):
            self.assertEqual(bpfring.own_fds(), [])

    def test_none_of_the_burst_guard_while_it_closes(self):
        b, seen = self.burst(), []
        ring = b.ring
        ring.close = lambda: seen.append(b.own_fds())
        with mock.patch.object(bpflsm, "close_fds", lambda progs, links: seen.append((progs, links, b.own_fds()))), \
                mock.patch.object(rushguard.os, "close", lambda fd: seen.append(fd)):
            b.close()
        self.assertEqual(seen, [([15, 16], [17, 18], []), [], 11, 12])
        self.assertEqual(b.own_fds(), [])



@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "geteuid") and os.geteuid() == 0, "root en Linux")
class ARealKernel(unittest.TestCase):
    def test_a_program_of_another_process(self):
        """Otro proceso carga dos y acaba; uno se conserva abierto aquí: se reconoce ese y solo ese."""
        code = ("import os, sys, struct\nfrom arx.modules import bpflsm as b\n"
                "insns = struct.pack('<BBhi', 0xb7, 0, 0, 0) + struct.pack('<BBhi', 0x95, 0, 0, 0)\n"
                "load = lambda: b.prog_load(insns, 0, b'arx_cg2_watch', prog_type=1)[0]\n"
                "try:\n    a, c = load(), load()\nexcept OSError as e:\n    print('no', e); sys.exit()\n"
                "print(*(struct.unpack_from('<I', b.obj_info(f), 4)[0] for f in (a, c)), flush=True)\nsys.stdin.read()\n")
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d,
                   "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")}
            p = subprocess.Popen([sys.executable, "-c", code], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            first = p.stdout.readline().split()
            if first[:1] == ["no"]:
                p.communicate("")
                self.skipTest("este equipo no deja cargar programas: " + " ".join(first))
            one, two = map(int, first)
            fd = bpflsm._sys(GET, bpflsm._attr([(0, "I", one)]))
            self.addCleanup(os.close, fd)
            with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}), \
                    mock.patch.object(bpflsm, "loaded", set()), mock.patch.object(ownprogs, "_checked", set()):
                self.assertEqual(selfprotect.arx_bpf_ids(), {one, two})
                p.communicate("")
                ownprogs._checked.clear()
                for _ in range(100):
                    if selfprotect.arx_bpf_ids() == {one}:
                        break
                    ownprogs._checked.clear()
                    threading.Event().wait(0.05)
                self.assertEqual(selfprotect.arx_bpf_ids(), {one})


if __name__ == "__main__":
    unittest.main()
