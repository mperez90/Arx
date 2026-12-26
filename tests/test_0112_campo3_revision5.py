"""0.1.2 · campo rc3: la quinta revisión de detección (revisiones/rev-deteccion5.md): la sonda de Samba dentro de smbd.

  · T1: solo cuenta smbd. En el núcleo, un hilo con uid real 0 llamado «smbd…»; aquí, un proceso vivo tiene que ser un
    smbd de verdad con un socket a esa IP, y uno que ya salió, de una IP que completó una conexión a Samba;
  · T2: los desplazamientos se dan por buenos en las versiones conocidas; en otra, tras casar con sockets de verdad; si
    no casan, por proceso;
  · T3: por proceso, con multicanal, se avisa sin bloquear; por dirección, el canal ya cerrado de otro cliente cuenta
    para su IP y no para la del proceso;
  · T4: biblioteca nueva, sonda nueva en el barrido siguiente; T5/T6: solo el smbd de root de este sistema, con
    bibliotecas de root; T7: el porqué traducido, en doctor y en `arx status`; T8: nada que pueda parar a smbd.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

import ipaddress  # noqa: E402

from arx.modules import response, smbprobe, smbwatch  # noqa: E402

A, B, C = "198.51.100.10", "198.51.100.14", "203.0.113.77"
MAP, PEER, IPS = 101, 102, 103


def _key(tgid: int, ip: str) -> bytes:
    return struct.pack("<II", tgid, 0) + ipaddress.IPv6Address(f"::ffff:{ip}").packed


def _calls(prog: bytes) -> list[int]:
    return [struct.unpack_from("<i", prog, i + 4)[0] for i in range(0, len(prog), 8) if prog[i] == 0x85]


class _Live(unittest.TestCase):
    """Una sonda «puesta» con mapas falsos: lo que el núcleo habría contado, y el /proc que se quiera."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved), smbprobe._last.clear(),
                                 smbprobe._layout.update(ok=0, bad=0)))
        smbprobe._live.update(map=MAP, peer=PEER, ips=IPS, perf=7, prog=8, eperf=9, eprog=10, known=True, lineage=True,
                              mode="address", lib="/usr/lib/x/libauth-private-samba.so.0", ino=1, version="4.22")
        smbprobe._layout.update(ok=0, bad=0)
        smbprobe._last.clear()
        self.maps = {MAP: {}, PEER: {}, IPS: {}}
        self.alive, self.real, self.socks, self.closed, self.kid_why = set(), set(), {}, [], {}
        for name, fn in (("map_items", lambda fd, ks, vs, limit=0: dict(self.maps[fd])),
                         ("map_delete", lambda fd, key: self.maps[fd].pop(key, None) is not None)):
            p = mock.patch(f"arx.modules.bpflsm.{name}", fn)
            p.start()
            self.addCleanup(p.stop)
        for name, fn in (("_alive", lambda pid: pid in self.alive), ("genuine", lambda pid: pid in self.real),
                         ("clients", lambda pid, ports, cache=None: set(self.socks.get(pid, ()))),
                         ("_close_entry", lambda: self.closed.append(True) or smbprobe._live.update(eperf=None)),
                         ("proc_trust", lambda pid, main=True: list(self.kid_why.get(pid, ())))):
            p = mock.patch.object(smbprobe, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def fails(self, tgid, ip, n):
        self.maps[IPS][_key(tgid, ip)] = struct.pack("<Q", n)

    def take(self, assured=()):
        return smbprobe.take({139, 445}, assured=lambda: set(assured))


class OnlySmbdCounts(_Live):
    def test_t1_in_the_kernel_only_a_root_thread_called_smbd_reaches_the_maps(self):
        """Los dos programas empiezan por el uid real y el nombre del hilo; la vuelta borra la dirección guardada."""
        for arch in ("x86_64", "aarch64"):
            ent = smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch])
            ret = smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5)
            for prog in (ent, ret):
                calls = _calls(prog)
                self.assertIn(15, calls)   # get_current_uid_gid
                self.assertIn(16, calls)   # get_current_comm
                imms = [struct.unpack_from("<i", prog, i + 4)[0] for i in range(0, len(prog), 8)]
                self.assertIn(smbprobe.SMBD_COMM, imms)
            self.assertIn(smbprobe.HELPER_MAP_DELETE, _calls(ret))
            self.assertLess(_calls(ret).index(smbprobe.HELPER_MAP_DELETE), _calls(ret).index(15))   # antes del filtro
            self.assertIn(smbprobe.HELPER_PROBE_READ, _calls(smbprobe.entry_program(4, 16, smbprobe.HELPER_PROBE_READ)))
        self.assertEqual(struct.pack("<I", smbprobe.SMBD_COMM), b"smbd")

    def test_b1_with_btf_only_the_smbd_executable_reaches_the_maps(self):
        """Un root que se llame «smbd…» no es el ejecutable de smbd (task->mm->exe_file, en `exes`)."""
        off = {"mm": 0x400, "exe_file": 0x3a0, "f_inode": 0x20, "i_ino": 0x40, "i_sb": 0x28, "s_dev": 0x10}
        for arch in ("x86_64", "aarch64"):
            for prog in (smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch], off=off, exes_fd=6),
                         smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=off, exes_fd=6)):
                calls = _calls(prog)
                self.assertIn(smbprobe.HELPER_CURRENT_TASK, calls)
                self.assertGreaterEqual(calls.count(smbprobe.HELPER_PROBE_READ_KERNEL), 6)
            old = smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=off, exes_fd=6, kread=smbprobe.HELPER_PROBE_READ)
            self.assertNotIn(smbprobe.HELPER_PROBE_READ_KERNEL, _calls(old))     # Linux < 5.5
            self.assertNotIn(smbprobe.HELPER_CURRENT_TASK, _calls(smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5)))

    def test_t1_a_live_process_that_is_not_smbd_does_not_count(self):
        self.alive.add(4242)
        self.fails(4242, C, 100)
        self.assertEqual(self.take(assured=(C,)), ({}, {}))

    def test_t1_an_exited_smbd_counts_only_for_an_address_that_completed_a_connection(self):
        self.fails(5000, C, 50)
        self.fails(5001, A, 12)
        ips, _ = self.take(assured=(A,))
        self.assertEqual(ips, {A: 12})

    def test_t1_a_live_smbd_counts_when_the_address_is_one_of_its_sockets(self):
        self.alive.add(6000)
        self.real.add(6000)
        self.socks[6000] = {A}
        self.fails(6000, A, 11)
        self.assertEqual(self.take(), ({A: 11}, {}))
        self.assertEqual(smbprobe._layout["ok"], 1)


class LayoutAndMultichannel(_Live):
    def test_t3_a_closed_channel_of_another_client_counts_for_its_own_address(self):
        """Multicanal: B mandó sus contraseñas por conexiones que Samba pasó al proceso de A y que ya se cerraron."""
        self.alive.add(7000)
        self.real.add(7000)
        self.socks[7000] = {A}
        self.fails(7000, B, 12)
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: True):
            self.assertEqual(self.take(assured=(A, B)), ({B: 12}, {}))
        self.assertEqual(smbprobe._layout, {"ok": 0, "bad": 0})

    def test_t2_addresses_that_match_nothing_switch_to_counting_by_process(self):
        self.alive.add(7100)
        self.real.add(7100)
        self.socks[7100] = {A}
        for i in range(smbprobe.LAYOUT_BAD):
            self.fails(7100, f"203.0.113.{100 + i}", 1)
        self.assertEqual(self.take(assured=(A,)), ({}, {}))
        self.assertEqual(self.closed, [True])
        self.assertEqual(smbprobe._live["mode"], "process")
        self.assertEqual(smbprobe.status()["mode_why"], "layout")

    def test_t2_an_internal_address_that_matches_nothing_is_not_held_against_the_layout(self):
        self.alive.add(7200)
        self.real.add(7200)
        self.socks[7200] = {A}
        for i in range(5):
            self.fails(7200, f"192.168.1.{i + 2}", 1)
        self.take()
        self.assertEqual(smbprobe._layout["bad"], 0)
        self.assertEqual(self.closed, [])

    def test_t2_an_unknown_samba_counts_exited_processes_only_once_its_addresses_matched_real_sockets(self):
        smbprobe._live.update(known=False, mode="probation")
        self.fails(8000, A, 12)
        self.assertEqual(self.take(assured=(A,)), ({}, {}))
        self.alive.add(8001)
        self.real.add(8001)
        self.socks[8001] = {B}
        for _ in range(smbprobe.PROBATION_OK):
            self.fails(8001, B, 1)
            self.take()
        self.fails(8002, A, 12)
        self.assertEqual(self.take(assured=(A,)), ({A: 12}, {}))

    def test_t2_the_version_comes_from_the_library_symbols(self):
        lib = os.path.join(self.tmp, "libauth.so")
        with open(lib, "wb") as f:
            f.write(b"\0" * 64 + b"SAMBA_4.22.11_DEBIAN_4.22.11_DFSG_0_DEB13U3_PRIVATE_SAMBA\0")
        self.assertEqual(smbprobe.samba_version(None, lib), (4, 22))
        self.assertTrue(smbprobe.LAYOUT_KNOWN[0] <= (4, 22) <= smbprobe.LAYOUT_KNOWN[1])
        with open(lib, "wb") as f:
            f.write(b"\0" * 64 + b"GLIBC_2.34\0")
        self.assertIsNone(smbprobe.samba_version(None, lib))

    def test_t3_by_process_with_multichannel_it_is_an_alert_not_an_address(self):
        smbprobe._live.update(ips=None, peer=None, eperf=None, mode="process")
        self.alive |= {9000, 9001}
        self.real |= {9000, 9001}
        self.socks.update({9000: {A}, 9001: {A, B}})
        self.maps[MAP] = {struct.pack("<I", 9000): struct.pack("<Q", 12), struct.pack("<I", 9001): struct.pack("<Q", 5)}
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: True):
            self.assertEqual(self.take(), ({}, {A: 12, f"{A},{B}": 5}))
        self.maps[MAP][struct.pack("<I", 9000)] = struct.pack("<Q", 20)
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: False):
            self.assertEqual(self.take(), ({A: 8}, {}))

    def test_t3_multichannel_is_what_smb_conf_says_or_the_samba_default(self):
        conf = os.path.join(self.tmp, "smb.conf")
        with open(conf, "w") as f:
            f.write("[global]\n   server multi channel support = no\n[docs]\n   path = /srv\n")
        self.assertFalse(smbprobe.multichannel(conf))
        with open(conf, "w") as f:
            f.write("[global]\n   workgroup = X\n")
        smbprobe._live["version"] = "4.22"
        self.assertTrue(smbprobe.multichannel(conf))
        smbprobe._live["version"] = "4.13"
        self.assertFalse(smbprobe.multichannel(conf))


class SharedIsAnAlert(unittest.TestCase):
    def setUp(self):
        for d in (smbwatch._seen, smbwatch._obs, smbwatch._probe, smbwatch._shared):
            d.clear()
        self.addCleanup(lambda: [d.clear() for d in (smbwatch._seen, smbwatch._obs, smbwatch._probe,
                                                       smbwatch._shared)])
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for obj, name, value in ((smbwatch, "served", lambda: True), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True), (smbwatch, "ports", lambda: (139, 445)),
                                 (smbwatch, "hot", lambda read=None: []), (smbwatch, "failing", lambda read=None: []),
                                 (smbwatch, "guests", lambda read=None: []), (smbwatch, "fill", lambda read=None: {})):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)

    def test_t3_refusals_of_a_process_with_several_addresses_alert_without_blocking(self):
        out = smbwatch.sweep(now=time.time(), flows=[], local={"192.0.2.1"}, accepted=set(), logged=set(),
                             ensure_fn=lambda: True, status_fn=dict,
                             probe_fn=lambda: ({}, {f"{A},{B}": smbwatch.FAIL_BURST + 2}))
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertTrue(f["target"]["shared"])
        self.assertEqual(f["target"]["ips"], [A, B])
        self.assertEqual(f["fp_key"], f"auth_bruteforce|smb-fail-shared|{A},{B}")
        self.assertEqual(response.policy.classify(f)["tier"], 0)
        self.assertIn("no se sabe", f["detail"])


class AttachOnlyWhereSafe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved), smbprobe._main.update(
            pid=None, start=None)))
        smbprobe._live.update(perf=None, at=-1e9, retry=smbprobe.RETRY_S)
        smbprobe._main.update(pid=None, start=None)

    def proc(self, procs: dict):
        """procs: {pid: (exe, uid, ppid, ns_host)}."""
        return mock.patch.multiple(
            smbprobe, _exe=lambda pid: procs.get(pid, (None,))[0],
            _status=lambda pid: {"Uid": f"{procs[pid][1]} 0 0 0", "PPid": str(procs[pid][2])} if pid in procs else {},
            _host_ns=lambda pid: procs.get(pid, (0, 0, 0, True))[3], _start=lambda pid: "1")

    def test_t8_b2_no_return_probe_with_a_shadow_stack_the_kernel_cannot_handle(self):
        """Se mira lo que vale para cualquier proceso que cargue la biblioteca (winbindd también): el núcleo y la CPU."""
        st = {"x86_Thread_features": ""}
        with mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"), \
                mock.patch.object(smbprobe, "_status", lambda pid: dict(st)):
            for kernel, flags, extra, want in (((6, 8), {"user_shstk"}, {}, "shstk"),
                                               ((6, 8), set(), {"x86_Thread_features": "shstk wrss"}, "shstk"),
                                               ((6, 8), set(), {}, None), ((6, 12), {"user_shstk"}, {}, None)):
                st.update({"x86_Thread_features": "", **extra})
                with mock.patch.object(smbprobe, "_kernel", lambda k=kernel: k), \
                        mock.patch.object(smbprobe, "_cpu_flags", lambda f=flags: f):
                    self.assertEqual(smbprobe.risk(1), want, (kernel, flags, extra))
        with mock.patch.object(smbprobe.platform, "machine", lambda: "aarch64"):
            with mock.patch.object(smbprobe, "_cpu_flags", lambda: {"paca", "bti"}):
                self.assertIsNone(smbprobe.risk(1))
            with mock.patch.object(smbprobe, "_cpu_flags", lambda: {"paca", "bti", "gcs"}):
                self.assertEqual(smbprobe.risk(1), "shstk")    # la pila de sombra de arm64

    def test_b2_a_system_call_filter_is_tested_on_this_kernel_once_per_boot(self):
        runs = []

        def run(argv, **kw):
            runs.append(argv)
            return SimpleNamespace(returncode=self.rc, stdout="ok\n" if self.rc == 0 else "")
        lib = os.path.join(self.tmp, "libauth.so")
        with open(lib, "wb") as f:
            f.write(b"\x7fELF")
        with mock.patch.object(smbprobe, "_perf_open", lambda path, off, ret=True: os.open(path, os.O_RDONLY)), \
                mock.patch.object(smbprobe.runcmd, "run", run), \
                mock.patch.object(smbprobe, "_boot_id", lambda: "arranque-1"):
            self.rc = -31   # el proceso con el filtro murió por SIGSYS al volver de la función
            self.assertEqual(smbprobe.seccomp_test(lib, 0x10), ("killed", {}))
            self.assertEqual(smbprobe.seccomp_test(lib, 0x10), ("killed", {}))
            self.assertEqual(len(runs), 1)                        # una vez por arranque
            self.assertIn(str(smbprobe.NR_URETPROBE), runs[0])
            self.assertNotEqual(runs[0][-2], lib)                 # en una copia: un inodo que solo carga la prueba
            with mock.patch.object(smbprobe, "_boot_id", lambda: "arranque-2"):
                self.rc = 0
                self.assertEqual(smbprobe.seccomp_test(lib, 0x10), ("ok", {}))
        self.assertEqual(sorted(set(os.listdir(self.tmp)) - {".arx-tmp"}), ["libauth.so", "smbprobe.json"])   # la copia, fuera

    def test_b2_without_it_nothing_is_attached(self):
        with mock.patch.object(smbprobe, "locate", lambda pid: ("/usr/lib/x/libauth.so.0", 0x10, 5, "/usr/lib/x")), \
                mock.patch.object(smbprobe, "samba_version", lambda pid, lib: (4, 22)), \
                mock.patch.object(smbprobe, "_kernel", lambda: (6, 12)), \
                mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"), \
                mock.patch.object(smbprobe, "seccomp_test", lambda lib, off: ("killed", {})), \
                mock.patch("arx.modules.bpflsm.map_create", side_effect=AssertionError("enganchado")):
            self.assertFalse(smbprobe._attach(321, 80))
        self.assertEqual(smbprobe.status()["why"], "seccomp")
        self.assertIn("probado aquí", smbprobe.why_text())

    def test_t8_with_a_risk_nothing_is_attached_and_an_attached_probe_comes_off(self):
        attach = mock.Mock(return_value=True)
        with mock.patch.object(smbprobe, "risk", lambda pid: "shstk"), \
                mock.patch.object(smbprobe, "main_smbd", lambda: (321, False)), \
                mock.patch.object(smbprobe, "_attach", attach), \
                mock.patch.object(smbprobe.os.path, "isdir", lambda p: True), \
                mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"):
            self.assertFalse(smbprobe.ensure(now=1.0))
            attach.assert_not_called()
            self.assertEqual(smbprobe.status()["why"], "shstk")
            smbprobe._live.update(perf=99, ino=5)
            with mock.patch.object(smbprobe, "_close", lambda: smbprobe._live.update(perf=None)):
                self.assertFalse(smbprobe.ensure(now=2.0))
            self.assertIsNone(smbprobe._live["perf"])
            attach.assert_not_called()

    def test_t4_a_new_library_is_probed_at_the_next_sweep(self):
        attach = mock.Mock(return_value=True)
        smbprobe._live.update(perf=99, ino=5, at=1000.0)
        libs = [[("/usr/lib/x/libauth-private-samba.so.0", "/usr/lib/x/libauth-private-samba.so.0", 5)]]
        with mock.patch.object(smbprobe, "risk", lambda pid: None), \
                mock.patch.object(smbprobe, "main_smbd", lambda: (321, False)), \
                mock.patch.object(smbprobe, "mapped_libs", lambda pid: libs[0]), \
                mock.patch.object(smbprobe, "_attach", attach), \
                mock.patch.object(smbprobe, "_close", lambda: smbprobe._live.update(perf=None)), \
                mock.patch.object(smbprobe.os.path, "isdir", lambda p: True), \
                mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"):
            self.assertTrue(smbprobe.ensure(now=1001.0))
            attach.assert_not_called()
            libs[0] = [("/usr/lib/x/libauth-private-samba.so.0", "/usr/lib/x/libauth-private-samba.so.0", 6)]
            self.assertTrue(smbprobe.ensure(now=1002.0))   # no espera RETRY_S
            attach.assert_called_once_with(321, smbprobe.RC_OFF["x86_64"])

    def test_t5_t6_only_the_root_smbd_of_this_system(self):
        procs = {10: ("/usr/sbin/smbd", 1000, 1, True),     # un smbd que lanzó una cuenta
                 20: ("/usr/sbin/smbd", 0, 1, False),       # el de un contenedor
                 30: ("/usr/sbin/python3", 0, 1, True)}
        with self.proc(procs), mock.patch.object(smbprobe.os, "listdir", lambda p: ["10", "20", "30", "self"]):
            self.assertEqual(smbprobe.main_smbd(), (None, True))
            with mock.patch.object(smbprobe.os.path, "isdir", lambda p: True), \
                    mock.patch.object(smbprobe, "risk", lambda pid: None), \
                    mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"):
                self.assertFalse(smbprobe.ensure(now=1.0))
            self.assertEqual(smbprobe.status()["why"], "container")
            self.assertIn("contenedor", smbprobe.why_text())
        procs[40] = ("/usr/sbin/smbd", 0, 1, True)
        procs[41] = ("/usr/sbin/smbd", 0, 40, True)
        with self.proc(procs), mock.patch.object(smbprobe.os, "listdir", lambda p: ["10", "20", "30", "41", "40"]):
            self.assertEqual(smbprobe.main_smbd(), (40, False))
            self.assertTrue(smbprobe.genuine(41))
            self.assertFalse(smbprobe.genuine(40))    # el principal no atiende clientes
            self.assertFalse(smbprobe.genuine(10))

    def test_t5_the_library_has_to_be_a_root_file_in_a_system_directory(self):
        def st(uid=0, mode=0o100644):
            return SimpleNamespace(st_uid=uid, st_mode=mode)
        dirs = {"/usr/lib/x": st(mode=0o040755), "/usr/lib": st(mode=0o040755), "/usr": st(mode=0o040755),
                "/": st(mode=0o040755)}
        lib = "/usr/lib/x/libauth-private-samba.so.0"
        with mock.patch.object(smbprobe.os.path, "realpath", lambda p: p), \
                mock.patch.object(smbprobe.os, "stat", lambda p: dirs[p]):
            self.assertTrue(smbprobe._root_file(lib, st()))
            self.assertFalse(smbprobe._root_file(lib, st(uid=1000)))
            self.assertFalse(smbprobe._root_file(lib, st(mode=0o100664)))
            self.assertFalse(smbprobe._root_file("/home/u/lib/libauth-private-samba.so.0", st()))
            dirs["/usr/lib/x"] = st(mode=0o040777)
            self.assertFalse(smbprobe._root_file(lib, st()))


class SaidInSpanish(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)

    def test_t7_why_and_how_are_translated_and_the_template_never_comes_from_the_file(self):
        self.assertEqual(smbprobe.why_text({"why": "shstk", "args": {"kernel": "6.8.0"}}),
                         "smbd puede correr con pila de sombra y este núcleo (6.8.0) no sabe volver de una sonda en un "
                         "proceso así: Arx no pone ninguna")
        self.assertEqual(smbprobe.why_text({"why": "{0.__class__}"}), "aún no")
        self.assertIn("{0.__class__}", smbprobe.why_text({"why": "attach", "args": {"error": "{0.__class__}"}}))
        self.assertEqual(smbprobe.mode_text({"mode": "process", "mode_why": "layout", "mode_args": {"n": 3}}),
                         "por la conexión de cada proceso smbd (la dirección leída dentro de smbd no casó con sus "
                         "conexiones 3 veces)")

    def test_t7_arx_status_says_whether_refusals_are_counted_inside_smbd(self):
        from arx import cli, config
        config.write_json(config.state_dir() / smbprobe.STATE, {"active": False, "why": "no_uprobes", "args": {}})
        with mock.patch.object(smbwatch, "served", lambda: True):
            info = cli._samba_info()
            self.assertEqual(info, {"inside_smbd": False, "mode": None, "text": "este núcleo no tiene uprobes"})
            buf = io.StringIO()
            with redirect_stdout(buf):
                try:
                    cli.cmd_status(SimpleNamespace(json=False))
                except Exception:  # noqa: BLE001 - lo que no es de Samba puede faltar aquí; lo de Samba sale antes
                    pass
        self.assertIn("samba          rechazos contados solo en la red: este núcleo no tiene uprobes", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
