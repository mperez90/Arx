"""0.1.2 · campo rc3: la séptima revisión de detección (revisiones/rev-deteccion7.md), sobre la sonda de Samba.

  · Hallazgo 2: lo que no se puede mirar vivo solo cuenta si el núcleo vio en ese instante un smbd hijo del principal,
    sin ptrace él ni su padre (con BTF); sin BTF no cuenta; una dirección que no casa con los sockets de un smbd vivo
    solo cuenta con multicanal;
  · Hallazgo 3: la prueba del filtro de llamadas distingue «el núcleo mata» (SIGSYS o SIGILL) de «no se pudo probar»,
    y doctor y status dicen cada cosa.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import smbprobe  # noqa: E402
from test_0112_campo3_revision5 import A, B, _calls, _Live  # noqa: E402

OFF = {"mm": 0x400, "exe_file": 0x3a0, "f_inode": 0x20, "i_ino": 0x40, "i_sb": 0x28, "s_dev": 0x10,
       "real_parent": 0x5a8, "tgid": 0x598, "ptrace": 0x2c}


def _insns(prog: bytes) -> list[tuple[int, int, int, int]]:
    """(código, dst, src, imm) de cada instrucción."""
    return [(prog[i], prog[i + 1] & 0xF, prog[i + 1] >> 4, struct.unpack_from("<i", prog, i + 4)[0])
            for i in range(0, len(prog), 8)]


class LineageInTheKernel(unittest.TestCase):
    def programs(self, **kw):
        for arch in ("x86_64", "aarch64"):
            yield smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch], off=OFF, exes_fd=6, mains_fd=7, **kw)
            yield smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=OFF, exes_fd=6, mains_fd=7, **kw)

    def test_the_caller_and_its_parent_are_not_traced_and_the_parent_is_the_main_smbd(self):
        for prog in self.programs():
            ins = _insns(prog)
            ptrace_reads = [i for i in ins if i[0] == 0x07 and i[1] == 3 and i[3] == OFF["ptrace"]]
            self.assertEqual(len(ptrace_reads), 2)                       # el de quien llama y el de su padre
            self.assertTrue(any(i[0] == 0x07 and i[1] == 3 and i[3] == OFF["real_parent"] for i in ins))
            self.assertTrue(any(i[0] == 0x07 and i[1] == 3 and i[3] == OFF["tgid"] for i in ins))
            at = next(k for k, i in enumerate(ins) if i[0] == 0x18 and i[3] == 7)   # el mapa de los smbd principales
            look = ins[at + 2:at + 8]
            k = next(k for k, i in enumerate(look) if i[0] == 0x85 and i[3] == 1)       # se busca el padre en él…
            self.assertEqual(look[k + 1][:2], (0x15, 0))                               # …y si no está, fuera
            self.assertEqual(look[k + 1][3], 0)
            # cada ptrace leído se compara con 0 y, si no lo es, fuera
            self.assertEqual(sum(1 for i in ins if i[0] == 0x56 and i[3] == 0 and i[1] == 2), 2)

    def test_without_the_main_smbd_map_or_without_btf_there_is_no_lineage(self):
        prog = smbprobe.program(3, 80, 4, 5, off=OFF, exes_fd=6)
        self.assertFalse(any(i[0] == 0x07 and i[3] == OFF["ptrace"] for i in _insns(prog)))
        self.assertNotIn(smbprobe.HELPER_CURRENT_TASK, _calls(smbprobe.program(3, 80, 4, 5)))

    def test_old_kernels_read_with_probe_read(self):
        for prog in self.programs(kread=smbprobe.HELPER_PROBE_READ):
            self.assertNotIn(smbprobe.HELPER_PROBE_READ_KERNEL, _calls(prog))

    def test_the_main_smbd_of_a_domain_controller_is_samba_and_the_smbd_it_starts(self):
        exes = {10: "/usr/sbin/samba", 11: "/usr/sbin/smbd", 12: "/usr/sbin/smbd", 13: "/usr/sbin/winbindd"}
        uids = {11: 0, 12: 1000, 13: 0}
        kids = os.path.join(tempfile.mkdtemp(), "children")
        self.addCleanup(shutil.rmtree, os.path.dirname(kids), True)
        with open(kids, "w") as f:
            f.write("11 12 13 ")
        real_open = open

        def fake_open(path, *a, **kw):
            return real_open(kids, *a, **kw) if path == "/proc/10/task/10/children" else real_open(path, *a, **kw)
        with mock.patch.object(smbprobe, "_exe", lambda pid: exes.get(pid)), \
                mock.patch.object(smbprobe, "_status", lambda pid: {"Uid": f"{uids.get(pid, 0)} 0 0 0"}), \
                mock.patch("builtins.open", fake_open):
            self.assertEqual(smbprobe.mains(10), {10, 11})
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            self.assertEqual(smbprobe.mains(20), {20})

    def test_the_main_smbd_map_follows_a_restart(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        maps: dict = {}
        smbprobe._live.update(mains=9, main_keys=set())
        with mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: maps.__setitem__(k, v)), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: maps.pop(k, None) is not None):
            with mock.patch.object(smbprobe, "mains", lambda pid: {100}):
                smbprobe._fill_mains(100)
            with mock.patch.object(smbprobe, "mains", lambda pid: {200}):
                smbprobe._fill_mains(200)
        self.assertEqual(set(maps), {struct.pack("<I", 200)})


class WhatCannotBeSeenAlive(_Live):
    def test_an_exited_smbd_counts_only_with_the_lineage_seen_by_the_kernel(self):
        self.fails(5001, A, 12)
        self.assertEqual(self.take(assured=(A,)), ({A: 12}, {}))
        smbprobe._live["lineage"] = False   # sin BTF: un root que se llame «smbd…» y salga no basta
        self.fails(5002, A, 12)
        self.assertEqual(self.take(assured=(A,)), ({}, {}))

    def test_without_btf_only_a_live_smbd_with_that_connection_counts(self):
        smbprobe._live["lineage"] = False
        self.alive.add(6000)
        self.real.add(6000)
        self.socks[6000] = {A}
        self.fails(6000, A, 11)
        self.fails(6000, B, 7)
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: True):
            self.assertEqual(self.take(assured=(A, B)), ({A: 11}, {}))

    def test_an_address_that_matches_nothing_counts_only_with_multichannel(self):
        self.alive.add(7000)
        self.real.add(7000)
        self.socks[7000] = {A}
        self.fails(7000, B, 12)
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: False):
            self.assertEqual(self.take(assured=(A, B)), ({}, {}))
        self.assertEqual(smbprobe._layout["bad"], 1)   # sin multicanal, un smbd solo atiende su conexión
        self.fails(7000, B, 12)
        with mock.patch.object(smbprobe, "multichannel", lambda conf=None: True):
            self.assertEqual(self.take(assured=(A, B)), ({B: 12}, {}))

    def test_the_mode_says_when_there_is_no_btf(self):
        self.assertIn("sin BTF", smbprobe.mode_text({"mode": "address", "mode_why": "nobtf"}))


class FilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        self.lib = os.path.join(self.tmp, "libauth.so")
        with open(self.lib, "wb") as f:
            f.write(b"\x7fELF")
        self.runs = []

    def run_test(self, rc, stdout="", perf=None):
        def run(argv, **kw):
            self.runs.append(argv)
            if isinstance(rc, BaseException):
                raise rc
            return SimpleNamespace(returncode=rc, stdout=stdout)
        with mock.patch.object(smbprobe, "_perf_open", perf or (lambda path, off, ret=True: os.open(path, os.O_RDONLY))), \
                mock.patch.object(smbprobe.runcmd, "run", run), \
                mock.patch.object(smbprobe, "_boot_id", lambda: "arranque"):
            return smbprobe.seccomp_test(self.lib, 0x10)

    def test_death_by_sigsys_or_sigill_is_the_kernel_killing(self):
        for rc in (-31, -4):
            os.unlink(os.path.join(self.tmp, "smbprobe.json")) if os.path.exists(
                os.path.join(self.tmp, "smbprobe.json")) else None
            self.assertEqual(self.run_test(rc), ("killed", {}))

    def test_what_could_not_be_tested_is_not_the_kernel_killing_and_is_tested_again(self):
        for rc, want in ((2, {"reason": "load"}), (3, {"reason": "prctl"}), (-11, {"reason": "code", "code": "-11"}),
                         (1, {"reason": "code", "code": "1"}), (0, {"reason": "code", "code": "0"})):
            self.assertEqual(self.run_test(rc), ("untested", want), rc)
        self.assertEqual(len(self.runs), 5)                        # nada se guardó: cada vez, otra prueba
        res, why = self.run_test(OSError(8, "Exec format error"))
        self.assertEqual((res, why["reason"]), ("untested", "launch"))

        def no_probe(path, off, ret=True):
            raise OSError(22, "Invalid argument")
        res, why = self.run_test(0, "ok\n", perf=no_probe)
        self.assertEqual((res, why["reason"]), ("untested", "probe"))
        self.assertEqual(self.run_test(0, "ok\n"), ("ok", {}))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["libauth.so", "smbprobe.json"])

    def test_doctor_and_status_say_which_one(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        for res, why, code, text, not_text in (
                (("untested", {"reason": "load"}), None, "seccomp_untested", "noexec", "probado aquí"),
                (("killed", {}), None, "seccomp", "probado aquí", "no se pudo probar")):
            with mock.patch.object(smbprobe, "locate", lambda pid: ("/usr/lib/x/libauth.so.0", 0x10, 5, "/usr/lib/x")), \
                    mock.patch.object(smbprobe, "samba_version", lambda pid, lib: (4, 22)), \
                    mock.patch.object(smbprobe, "_kernel", lambda: (6, 12)), \
                    mock.patch.object(smbprobe.platform, "machine", lambda: "x86_64"), \
                    mock.patch.object(smbprobe, "seccomp_test", lambda lib, off, r=res: r), \
                    mock.patch("arx.modules.bpflsm.map_create", side_effect=AssertionError("enganchado")):
                self.assertFalse(smbprobe._attach(321, 80))
            st = smbprobe.status()
            self.assertEqual(st["why"], code)
            self.assertIn(text, smbprobe.why_text(st))
            self.assertNotIn(not_text, smbprobe.why_text(st))

    def test_the_test_process_says_why_it_could_not_test(self):
        """El guion del proceso de prueba sale con 2 si no carga la copia y con 3 si no puede poner el filtro."""
        self.assertIn("sys.exit(2)", smbprobe.SECCOMP_TEST)
        self.assertIn("sys.exit(3)", smbprobe.SECCOMP_TEST)
        self.assertEqual(set(smbprobe.KILLED), {-31, -4})


if __name__ == "__main__":
    unittest.main()
