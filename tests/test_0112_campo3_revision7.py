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
import time  # noqa: E402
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
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: maps.pop(k, None) is not None), \
                mock.patch.object(smbprobe, "main_trust", lambda pid: []), \
                mock.patch.object(smbprobe, "_note_trust", lambda bad, ms=None: None):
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
        self.assertEqual(sorted(set(os.listdir(self.tmp)) - {".arx-tmp"}), ["libauth.so", "smbprobe.json"])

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



LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"
LIBAUTH = "/usr/lib/x86_64-linux-gnu/samba/libauth-private-samba.so.0"
SMBD = "/usr/sbin/smbd"
def _smaps(text: str, anon: dict | None = None) -> str:
    """De líneas de maps a smaps: tras cada zona, sus campos (Anonymous: lo que diga `anon` para ese rango, si no 0)."""
    out = []
    for line in text.split("\n"):
        if not line:
            continue
        out.append(line)
        rng = line.split()[0]
        out += ["Size:                 64 kB", "Rss:                  64 kB",
                f"Anonymous:            {(anon or {}).get(rng, 0)} kB", "VmFlags: rd ex mr mw me"]
    return "\n".join(out) + "\n"


CLEAN_MAPS = (f"55d0-55e0 r-xp 00000000 08:01 11 {SMBD}\n"
              f"7f00-7f10 r-xp 00000000 08:01 12 {LIBC}\n"
              f"7f10-7f20 r--p 00000000 08:01 12 {LIBC}\n"
              f"7f20000-7f30000 r-xp 00009000 08:01 13 {LIBAUTH}\n"
              "7f30-7f40 rw-p 00000000 00:00 0 \n"
              "7ffe-7fff r-xp 00000000 00:00 0 [vdso]\n"
              "7fff-8000 r-xp 00000000 00:00 0 [uprobes]\n")


class MainAdmission(unittest.TestCase):
    """El smbd principal entra en el mapa solo si su entorno, su memoria ejecutable, su ejecutable y nadie que lo traza
    lo permiten (lo que pidió el coordinador sobre la séptima revisión)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "state")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.tmp, "state"))
        self.proc = os.path.join(self.tmp, "proc")
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        self.verdicts = {}
        self.status = {"TracerPid": "0", "Uid": "0 0 0 0", "PPid": "1"}
        for obj, name, value in ((smbprobe, "PROC", self.proc), (smbprobe, "_exe", lambda pid: SMBD),
                                 (smbprobe, "_status", lambda pid: dict(self.status)),
                                 (smbprobe, "file_verdicts",
                                  lambda paths, own=None: {p: self.verdicts.get(p, "ok") for p in paths})):
            m = mock.patch.object(obj, name, value)
            m.start()
            self.addCleanup(m.stop)
        self.write(env=b"PATH=/usr/sbin:/usr/bin\0LANG=C\0", maps=CLEAN_MAPS)

    def write(self, env=None, maps=None, anon=None, pid="100"):
        d = os.path.join(self.proc, pid)
        os.makedirs(d, exist_ok=True)
        if env is not None:
            with open(os.path.join(d, "environ"), "wb") as f:
                f.write(env)
        if maps is not None:
            with open(os.path.join(d, "smaps"), "w", encoding="utf-8") as f:
                f.write(_smaps(maps, anon))

    def codes(self):
        return [c for c, _a in smbprobe.main_trust(100)]

    def test_a_clean_main_smbd_is_admitted(self):
        self.assertEqual(smbprobe.main_trust(100), [])

    def test_the_loader_variables_keep_it_out(self):
        for var in (b"LD_PRELOAD", b"LD_LIBRARY_PATH", b"LD_AUDIT"):
            self.write(env=b"PATH=/usr/bin\0" + var + b"=/tmp/x.so\0")
            self.assertEqual(smbprobe.main_trust(100), [("env", {"var": var.decode()})])
        self.write(env=b"LD_PRELOAD=\0LD_PRELOADX=/tmp/x.so\0")    # vacía o con otro nombre: nada que cargar
        self.assertEqual(self.codes(), [])

    def test_someone_tracing_it_keeps_it_out(self):
        self.status["TracerPid"] = "4242"
        self.assertEqual(smbprobe.main_trust(100), [("traced", {"tracer": "4242"})])

    def test_executable_memory_that_is_not_a_package_file_keeps_it_out(self):
        for line, code in (("7f50-7f60 rwxp 00000000 00:00 0 \n", "anon_exec"),
                           ("7f50-7f60 r-xp 00000000 00:00 0 \n", "anon_exec"),
                           ("7f50-7f60 rwxp 00000000 00:00 0 [heap]\n", "anon_exec"),
                           ("7f50-7f60 r-xp 00000000 00:01 9 /memfd:x (deleted)\n", "memfd"),
                           (f"7f50-7f60 r-xp 00000000 08:01 14 {LIBC} (deleted)\n", "deleted")):
            self.write(maps=CLEAN_MAPS + line)
            self.assertEqual(self.codes(), [code], line)
        self.write(maps=CLEAN_MAPS + "7f50-7f60 rw-p 00000000 00:00 0 [heap]\n")   # sin x: no es código
        self.assertEqual(self.codes(), [])

    def test_a_library_or_executable_that_is_not_from_a_verified_package_keeps_it_out(self):
        self.verdicts = {LIBAUTH: "changed", SMBD: "unowned"}
        self.assertEqual(sorted(smbprobe.main_trust(100), key=lambda x: x[0]),
                         [("exe", {"path": SMBD, "state": "unowned"}),
                          ("lib", {"path": LIBAUTH, "state": "changed"})])

    def test_an_executable_that_is_not_the_file_at_its_path_keeps_it_out(self):
        from arx.modules import exeid
        self.verdicts = {LIBAUTH: "changed"}
        asked = []
        with mock.patch.object(exeid, "another", lambda pid, path=None, proc="/proc": asked.append((pid, path, proc)) or True):
            why = smbprobe.main_trust(100)
        self.assertEqual(asked, [(100, SMBD, self.proc)])
        self.assertEqual(why, [("exe", {"path": SMBD, "state": "other"}), ("lib", {"path": LIBAUTH, "state": "changed"})])
        self.assertIn("lo que tiene cargado no es el fichero de esa ruta", smbprobe.trust_text(*why[0]))

    def test_a_library_that_is_not_the_file_at_its_path_keeps_it_out(self):
        from arx.modules import exeid
        for name, code in (("igual", "x"), ("otra", "y")):
            with open(os.path.join(self.tmp, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(code)
        maps = os.path.join(self.proc, "100", "map_files")
        os.makedirs(maps)
        lib = os.path.realpath(os.path.join(self.tmp, "lib.so"))
        with open(lib, "w", encoding="utf-8", newline="\n") as f:
            f.write("x")
        self.write(maps=CLEAN_MAPS + f"7f60-7f70 r-xp 00000000 08:01 15 {lib}\n")
        for to, want in ((lib, []), (os.path.join(self.tmp, "igual"), []),
                         (os.path.join(self.tmp, "otra"), [("lib", {"path": lib, "state": "other"})])):
            os.symlink(to, os.path.join(maps, "7f60-7f70"))
            self.assertEqual(smbprobe.main_trust(100), want, to)
            os.unlink(os.path.join(maps, "7f60-7f70"))
        self.assertEqual(smbprobe.main_trust(100), [], "sin poder mirarlo, lo que diga la ruta")
        self.assertTrue(exeid.swapped(lib, lib + ".no-esta"))

    def test_only_what_is_admitted_enters_the_map_and_counts_and_the_rest_is_an_alert(self):
        self.write(env=b"LD_PRELOAD=/tmp/x.so\0")
        maps: dict = {}
        smbprobe._live.update(mains=9, main_keys=set(), trusted=None, untrusted={})
        with mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: maps.__setitem__(k, v)), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: maps.pop(k, None) is not None):
            smbprobe._fill_mains(100)
        self.assertEqual(maps, {})
        self.assertEqual(smbprobe._live["trusted"], set())
        self.assertIsInstance(smbprobe._live["trust_ms"], float)
        with mock.patch.object(smbprobe, "_is_smbd", lambda pid: True), \
                mock.patch.object(smbprobe, "_host_ns", lambda pid: True), \
                mock.patch.object(smbprobe, "_status", lambda pid: {"PPid": "100", "Uid": "0 0 0 0"}):
            self.assertFalse(smbprobe.genuine(101))            # su hijo tampoco cuenta en espacio de usuario
        f = smbprobe.findings()
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("smbd_untrusted", "high")])
        self.assertIn("LD_PRELOAD", f[0]["detail"])
        self.assertIn("no cuenta nada mientras el smbd principal no sea de fiar", smbprobe.mode_text())
        self.write(env=b"PATH=/usr/bin\0")
        with mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: maps.__setitem__(k, v)), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: maps.pop(k, None) is not None):
            smbprobe._fill_mains(100)
        self.assertEqual(set(maps), {struct.pack("<I", 100)})
        self.assertEqual(smbprobe.findings(), [])
        self.assertNotIn("no cuenta nada", smbprobe.mode_text())

    def test_each_case_has_its_own_severity_and_text(self):
        smbprobe._live["untrusted"] = {100: [("lib", {"path": LIBAUTH, "state": "pending"})]}
        self.assertEqual([x["sev"] for x in smbprobe.findings()], ["info"])       # hallazgo 3: informativo
        smbprobe._live["untrusted"] = {100: [("updated", {"path": LIBC})]}
        f = smbprobe.findings()
        self.assertEqual([x["sev"] for x in f], ["low"])
        self.assertIn("biblioteca actualizada en disco, reinicia smbd", f[0]["detail"])
        self.assertNotIn("inyectada", f[0]["why"])                                # su propio porqué
        smbprobe._live["untrusted"] = {100: [("unreadable", {"what": "smaps", "error": "Permission denied"})]}
        f = smbprobe.findings()
        self.assertEqual([x["sev"] for x in f], ["med"])                         # hallazgo 5: medio, con el motivo
        self.assertIn("Permission denied", f[0]["detail"])
        smbprobe._live["untrusted"] = {100: [("updated", {"path": LIBC}), ("env", {"var": "LD_PRELOAD"})]}
        self.assertEqual([x["sev"] for x in smbprobe.findings()], ["high"])     # lo peor manda

    def test_status_says_why_each_file_is_not_trusted(self):
        smbprobe._note_trust({100: [("lib", {"path": LIBAUTH, "state": "pending"}), ("env", {"var": "LD_PRELOAD"})]}, 3.0)
        text = smbprobe.mode_text()
        self.assertIn("su paquete aún no está verificado", text)
        self.assertNotIn(": ?", text)

    def test_smbwatch_says_it(self):
        from arx.modules import response, smbwatch
        smbprobe._live["untrusted"] = {100: [("traced", {"tracer": "7"})]}
        with mock.patch.object(smbwatch, "served", lambda: True), \
                mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(smbwatch, "ports", lambda: (139, 445)), \
                mock.patch.object(smbwatch, "_probe_counts", lambda now, fn, read: ({}, {})), \
                mock.patch.object(smbwatch, "hot", lambda read=None: []), \
                mock.patch.object(smbwatch, "failing", lambda read=None: []), \
                mock.patch.object(smbwatch, "guests", lambda read=None: []), \
                mock.patch.object(smbwatch, "fill", lambda read=None: {}):
            out = smbwatch.sweep(now=1e9, flows=[], local={"192.0.2.1"}, ensure_fn=lambda: True)
        self.assertEqual([x["kind"] for x in out], ["smbd_untrusted"])


class EighthReview(MainAdmission):
    """rev-deteccion8: código reescrito en memoria (1a), el hijo vivo (1b), nada cuenta sin principal admitido (1c),
    la biblioteca actualizada en disco que sigue valiendo (2) y el coste a la vista."""

    def test_1a_code_rewritten_in_memory_keeps_it_out_also_in_the_page_of_the_probe(self):
        smbprobe._live.update(ino=13, off=0x9ff0)
        self.write(maps=CLEAN_MAPS, anon={"7f00-7f10": 4})                    # una página de libc, copiada
        self.assertEqual(smbprobe.main_trust(100), [("rewritten", {"path": LIBC, "kb": "4"})])
        seen = []
        with mock.patch.object(smbprobe, "only_breakpoints", lambda pid, rng, lo, size, off, odd=None: seen.append(rng) or True):
            self.write(maps=CLEAN_MAPS, anon={"7f20000-7f30000": smbprobe._page_kb()})   # la de la sonda, en libauth
            self.assertEqual(smbprobe.main_trust(100), [])                     # solo su int3, en su sitio
        self.assertEqual(seen, ["7f20000-7f30000"])                            # rev-deteccion10 (5): se mira también
        self.write(maps=CLEAN_MAPS, anon={"7f20000-7f30000": smbprobe._page_kb()})
        self.assertEqual(self.codes(), ["rewritten"])                          # sin ver su contenido, no entra
        self.write(maps=CLEAN_MAPS, anon={"7f30-7f40": 64})                    # memoria de datos: no es código
        self.assertEqual(self.codes(), [])

    def test_b2_a_uprobe_in_the_middle_of_a_function_says_where_and_what_to_do(self):
        """rev-deteccion2 (bajo 2): un uprobe registrado que no está al inicio de una función (bpftrace func+8, una
        biblioteca sin símbolos): el aviso da su desplazamiento y qué hacer, no «código reescrito»."""
        self.write(maps=CLEAN_MAPS, anon={"7f00-7f10": 4})

        def mid(pid, rng, lo, size, off, odd=None):
            odd.extend([0x1a2b8, 0x1a2c0])
            return False
        with mock.patch.object(smbprobe, "only_breakpoints", mid):
            got = smbprobe.main_trust(100)
        self.assertEqual(got, [("uprobe_mid", {"path": LIBC, "at": "0x1a2b8", "n": "2"})])
        text = smbprobe.trust_text(*got[0])
        self.assertIn("0x1a2b8", text)
        self.assertIn("bpftrace", text)
        self.assertIn("reinicia smbd", text)
        self.assertTrue(smbprobe.blocking(got))                                # mientras, no cuenta

    def test_2_a_library_updated_on_disk_that_was_ok_keeps_counting(self):
        d = os.path.join(self.proc, "100", "map_files")
        os.makedirs(d)
        old = os.path.join(d, "7f00-7f10")
        with open(old, "w") as f:
            f.write("la libc de antes")
        st = os.stat(old)
        deleted = CLEAN_MAPS.replace(f"{LIBC}\n", f"{LIBC} (deleted)\n")
        self.write(maps=deleted)
        self.assertEqual(self.codes(), ["deleted"])                            # sin saber que era buena: fuera
        smbprobe._ok_inodes.clear()
        self.addCleanup(smbprobe._ok_inodes.clear)
        smbprobe._remember_ok(old, smbprobe._sig(old))
        why = smbprobe.main_trust(100)
        self.assertEqual(why, [("updated", {"path": LIBC})])
        self.assertEqual(smbprobe.blocking(why), [])                           # sigue admitido
        smbprobe._ok_inodes.clear()                                            # tras reiniciar Arx: del estado
        self.assertEqual(self.codes(), ["updated"])
        os.utime(old, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))           # 6: otro fichero en ese inodo
        self.assertEqual(self.codes(), ["deleted"])

    def test_1b_a_live_child_with_rewritten_code_does_not_count_and_is_said(self):
        from test_0112_campo3_revision5 import A
        smbprobe._live.update(map=101, peer=102, ips=103, perf=7, prog=8, eperf=9, eprog=10, known=True, lineage=True,
                              trusted={1}, untrusted={})
        maps = {101: {}, 102: {}, 103: {struct.pack("<II", 6000, 0) + __import__("ipaddress").IPv6Address(
            f"::ffff:{A}").packed: struct.pack("<Q", 11)}}
        with mock.patch("arx.modules.bpflsm.map_items", lambda fd, ks, vs, limit=0: dict(maps[fd])), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, key: maps[fd].pop(key, None) is not None), \
                mock.patch.object(smbprobe, "_alive", lambda pid: True), \
                mock.patch.object(smbprobe, "genuine", lambda pid: True), \
                mock.patch.object(smbprobe, "clients", lambda pid, ports, cache=None: {A}), \
                mock.patch.object(smbprobe, "proc_trust",
                                  lambda pid, main=True: [("rewritten", {"path": LIBC, "kb": "4"})]):
            self.assertEqual(smbprobe.take({445}), ({}, {}))
        self.assertEqual([x["kind"] for x in smbprobe.findings()], ["smbd_untrusted"])
        self.assertIn(6000, smbprobe._live["untrusted_kids"])

    def test_1c_while_no_main_is_admitted_nothing_read_counts(self):
        from test_0112_campo3_revision5 import A
        smbprobe._live.update(map=101, peer=102, ips=103, perf=7, prog=8, eperf=None, eprog=None, known=True,
                              lineage=True, trusted=set(), untrusted={})
        maps = {101: {}, 102: {}, 103: {struct.pack("<II", 5000, 0) + __import__("ipaddress").IPv6Address(
            f"::ffff:{A}").packed: struct.pack("<Q", 30)}}
        with mock.patch("arx.modules.bpflsm.map_items", lambda fd, ks, vs, limit=0: dict(maps[fd])), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, key: maps[fd].pop(key, None) is not None), \
                mock.patch.object(smbprobe, "_alive", lambda pid: False):
            self.assertEqual(smbprobe.take({445}, assured=lambda: {A}), ({}, {}))

    def test_the_cost_is_shown(self):
        self.assertIn("cuesta 3 ms por barrido", smbprobe.mode_text({"mode": "address", "trust_ms": 3}))
        self.assertEqual([smbprobe._bucket(x) for x in (2.6, 47.0, 314.0)], [3, 50, 300])


OFF_T = {**OFF, "group_leader": 0x5d0, "start": 0x6b8, "ptrace_hook": 4242, "real_cred": 0x780, "cred_uid": 4,
         "cgroups": 0x900, "dfl_cgrp": 0x60, "kn": 0x100, "kn_id": 0x50, "pid": 0x594, "task_free_hook": 4343}


class PtraceHook(unittest.TestCase):
    """1c: el gancho LSM ptrace_access_check marca en el núcleo al smbd tocado, sin ventana entre barridos."""

    def test_the_probes_skip_whoever_or_whose_parent_was_marked(self):
        for arch in ("x86_64", "aarch64"):
            for prog in (smbprobe.entry_program(4, smbprobe.ARG2_OFF[arch], off=OFF_T, exes_fd=6, mains_fd=7,
                                                tainted_fd=9),
                         smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=OFF_T, exes_fd=6, mains_fd=7,
                                          tainted_fd=9)):
                ins = _insns(prog)
                at = [k for k, i in enumerate(ins) if i[0] == 0x18 and i[3] == 9]
                self.assertEqual(len(at), 2)                                      # quien llama, y su padre
                for k in at:
                    look = ins[k + 2:k + 6]
                    j = next(j for j, i in enumerate(look) if i[0] == 0x85 and i[3] == 1)
                    self.assertEqual(look[j + 1][:2], (0x55, 0))                  # si está marcado, fuera
            plain = smbprobe.program(3, smbprobe.RC_OFF[arch], 4, 5, off=OFF_T, exes_fd=6, mains_fd=7)
            self.assertFalse(any(i[0] == 0x18 and i[3] == 9 for i in _insns(plain)))

    def test_marks_of_live_processes_stay_and_the_rest_go(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        smbprobe._live.update(tainted=9, ident_want={(79, 70)}, by_exe={})
        m = {struct.pack("<IIQ", 100, 0, 5000): struct.pack("<IIQ16s", 77, 2, 50, b"gdb"),
             struct.pack("<IIQ", 101, 0, 6000): struct.pack("<IIQ16s", 78, 2, 60, b"strace"),
             struct.pack("<IIQ", 102, 0, 7000): struct.pack("<IIQ16s", 79, 10, 70, b"arx gate"),
             struct.pack("<IIQ", 103, 0, 8000): struct.pack("<IIQ16s", 80, 2, 80, b"gdb")}
        starts = {100: "5000", 101: "6999", 102: "7000", 103: "8000", 77: "50"}    # 101 es ahora otro proceso
        with mock.patch("arx.modules.bpflsm.map_items", lambda fd, ks, vs, limit=0: dict(m)), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: m.pop(k, None) is not None), \
                mock.patch.object(smbprobe, "_start", lambda pid: starts.get(pid)), \
                mock.patch.object(smbprobe, "_exe", lambda pid: {77: "/usr/bin/gdb", 103: "/usr/bin/sleep"}.get(
                    pid, "/usr/sbin/smbd")):
            self.assertEqual(smbprobe.touched(), {100: {"by": "77", "by_start": "50", "by_exe": "/usr/bin/gdb",
                                                        "comm": "gdb", "mode": "2", "start": "5000"}})
        # Arx (por identidad) y el proceso que ya no es él, fuera; el que no es smbd se queda, sin decirse
        self.assertEqual(sorted(m), [struct.pack("<IIQ", 100, 0, 5000), struct.pack("<IIQ", 103, 0, 8000)])

    def test_without_the_bpf_lsm_there_is_no_hook_and_it_is_said(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        with mock.patch("arx.modules.bpflsm.available", lambda: (False, "el LSM bpf no está activo")):
            self.assertIsNone(smbprobe._hook_ptrace(OFF_T, 7))
        self.assertEqual(smbprobe._live["hook_why"], "nolsm")
        self.assertIsNone(smbprobe._hook_ptrace({**OFF, "ptrace_hook": None}, 7))
        text = smbprobe.mode_text({"mode": "address", "ptrace_hook": {"on": False, "why": "nolsm",
                                                                      "detail": "el LSM bpf no está activo"}})
        self.assertIn("sin su programa en el núcleo", text)
        self.assertNotIn("LSM", smbprobe.mode_text({"mode": "address", "ptrace_hook": {"on": True}}))


class TouchedIsOut(MainAdmission):
    def test_a_touched_main_is_not_admitted_and_a_touched_child_is_said(self):
        maps: dict = {}
        smbprobe._live.update(mains=9, main_keys=set(), trusted=None, untrusted={})
        with mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: maps.__setitem__(k, v)), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: maps.pop(k, None) is not None), \
                mock.patch.object(smbprobe, "touched", lambda: {100: {"by": "4242", "comm": "gdb", "mode": "2",
                                                                       "start": "1", "by_start": "9",
                                                                       "by_exe": "/usr/bin/gdb"},
                                                                 6000: {"by": "4243", "comm": "strace", "mode": "2",
                                                                        "start": "2", "by_start": "8",
                                                                        "by_exe": ""}}), \
                mock.patch.object(smbprobe, "overflow", dict), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: set()):
            smbprobe._fill_mains(100)
        self.assertEqual(maps, {})
        self.assertEqual(smbprobe._live["trusted"], set())
        smbprobe._touch_seen.clear()
        f = {x["target"]["pid"]: x for x in smbprobe.findings()}
        self.assertEqual((f[100]["sev"], f[6000]["sev"]), ("high", "high"))
        self.assertIn("4242", f[100]["detail"])
        self.assertIn("hasta que se reinicie smbd", f[100]["detail"])            # el principal: reinicia smbd
        self.assertIn("un smbd hijo (6000)", f[6000]["detail"])                   # 2: el texto del hijo
        self.assertIn("mientras viva", f[6000]["detail"])
        self.assertIn("touched:main:100:1:4242:9", f[100]["fp_key"])              # 2: cada uno con su clave
        self.assertIn("touched:child:6000:2:4243:8", f[6000]["fp_key"])
        self.assertIn("gdb (4242, /usr/bin/gdb)", f[100]["detail"])               # rev10 (2): y su ejecutable
        self.assertIn("strace (4243, ya salió)", f[6000]["detail"])


class NinthReview(unittest.TestCase):
    """rev-deteccion9: Arx no marca (1), cada «tocado» con su clave y un tope por hora (2), el mapa lleno (3), el
    ejecutable de smbd (4) y los puntos de ruptura de un uprobe ajeno (5)."""

    def setUp(self):
        saved = dict(smbprobe._live)
        self.addCleanup(lambda: (smbprobe._live.clear(), smbprobe._live.update(saved)))
        self.addCleanup(smbprobe._touch_seen.clear)
        smbprobe._touch_seen.clear()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)

    def test_2_each_touched_process_has_its_own_alert_and_there_is_a_cap_per_hour(self):
        smbprobe._live.update(untrusted={}, untrusted_kids={},
                              touched={7000 + i: {"by": "9", "comm": "gdb", "start": str(i), "role": "child"}
                                       for i in range(smbprobe.TOUCH_CAP + 3)})
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            f = smbprobe.findings(now=1e6)
        keys = [x["fp_key"] for x in f]
        self.assertEqual(len(set(keys)), smbprobe.TOUCH_CAP + 1)
        self.assertEqual(sum("touched-many" in k for k in keys), 1)
        many = next(x["detail"] for x in f if "touched-many" in x["fp_key"])
        self.assertIn("otros 3 smbd hijos", many)
        self.assertIn("7010, 7011, 7012", many)                                 # rev10 (2): con sus pids
        with mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"):
            again = smbprobe.findings(now=1e6 + 60)                             # los ya avisados siguen saliendo
        self.assertEqual(len(again), smbprobe.TOUCH_CAP + 1)

    def test_3_a_lost_mark_keeps_the_mains_of_then_out_until_they_restart(self):
        starts = {100: "5"}
        seen = {"n": 0}                                                         # over_seen del cgroup de smbd
        smbprobe._live.update(mains=9, main_keys=set(), trusted=None, untrusted={}, overflowed=set())
        with mock.patch.object(smbprobe, "mains", lambda pid: {100}), \
                mock.patch.object(smbprobe, "main_trust", lambda pid: []), \
                mock.patch.object(smbprobe, "_note_trust", lambda bad, ms=None: None), \
                mock.patch.object(smbprobe, "_fill_ident", lambda: set()), \
                mock.patch.object(smbprobe, "touched", dict), \
                mock.patch.object(smbprobe, "_cgid", lambda pid: 55), \
                mock.patch.object(smbprobe, "_ack_overflow", lambda cg, n: seen.update(n=n)), \
                mock.patch("arx.modules.bpflsm.map_update", lambda fd, k, v: None), \
                mock.patch("arx.modules.bpflsm.map_delete", lambda fd, k: True), \
                mock.patch.object(smbprobe, "_start", lambda pid: starts.get(pid)):
            with mock.patch.object(smbprobe, "overflow", lambda: {55: (1, seen["n"])}):
                smbprobe._fill_mains(100)
                self.assertEqual(smbprobe._live["trusted"], set())
                self.assertEqual([c for c, _a in smbprobe._live["untrusted"][100]], ["overflow"])
                self.assertEqual(smbprobe.findings()[0]["sev"], "high")
                smbprobe._fill_mains(100)                                       # sigue fuera mientras viva
                self.assertEqual(smbprobe._live["trusted"], set())
                starts[100] = "6"                                               # reiniciado: entra
                smbprobe._fill_mains(100)
                self.assertEqual(smbprobe._live["trusted"], {100})

    def _fake_proc(self, arch_pat, file_page, mem_page, anon=True):
        page = os.sysconf("SC_PAGE_SIZE")
        d = os.path.join(self.tmp, "proc", "100")
        os.makedirs(os.path.join(d, "map_files"))
        lo = 16 * page
        with open(os.path.join(d, "pagemap"), "wb") as f:
            f.write(b"\0" * (lo // page) * 8 + struct.pack("<Q", (1 << 63) | (0 if anon else 1 << 61)))
        with open(os.path.join(d, "mem"), "wb") as f:
            f.write(b"\0" * lo + mem_page)
        with open(os.path.join(d, "map_files", "r"), "wb") as f:
            f.write(file_page)
        return lo, page

    def test_5_a_page_that_only_has_uprobe_breakpoints_is_not_rewritten(self):
        page = os.sysconf("SC_PAGE_SIZE")
        code = bytes(range(256)) * (page // 256)
        for arch, unit, pat in (("x86_64", 1, b"\xcc"), ("aarch64", 4, struct.pack("<I", 0xD42000A0))):
            for mem, want in ((code[:64] + pat + code[64 + unit:], True),                 # un uprobe ajeno
                              (code[:64] + b"\x90" * unit + code[64 + unit:], False)):   # código reescrito
                shutil.rmtree(os.path.join(self.tmp, "proc"), True)
                lo, page = self._fake_proc(pat, code, mem)
                st = os.stat(os.path.join(self.tmp, "proc", "100", "map_files", "r"))
                smbprobe._live["own_sites"] = {(st.st_dev, st.st_ino, 64)}         # x86: un uprobe registrado ahí
                with mock.patch.object(smbprobe, "PROC", os.path.join(self.tmp, "proc")), \
                        mock.patch.object(smbprobe.platform, "machine", lambda a=arch: a):
                    self.assertEqual(smbprobe.only_breakpoints(100, "r", lo, page, 0), want, (arch, want))


class FileVerdicts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        smbprobe._verdicts.clear()
        self.addCleanup(smbprobe._verdicts.clear)
        self.files = {}
        for name in ("a.so", "b.so", "c.so", "d.so", "e.so"):
            path = os.path.join(self.tmp, name)
            with open(path, "wb") as f:
                f.write(name.encode())
            self.files[name] = path
        self.intact_calls = []

    def verdicts(self, owners, levels, intact, backend="dpkg", own=None):
        from arx.modules import pkgdb, pkgseal, provenance

        def fake_intact(path, pkg):
            self.intact_calls.append(path)
            return intact.get(path)
        with mock.patch.object(pkgdb, "owners", lambda paths: {p: owners.get(p) for p in paths}), \
                mock.patch.object(pkgdb, "backend", lambda: backend), \
                mock.patch.object(pkgseal, "level", lambda pkg: levels.get(pkg)), \
                mock.patch.object(provenance, "intact", fake_intact):
            return smbprobe.file_verdicts(list(self.files.values()), own)

    def test_only_a_sealed_package_file_that_is_intact_is_ok(self):
        f = self.files
        got = self.verdicts({f["a.so"]: "libc6", f["b.so"]: "samba-libs", f["c.so"]: "evil", f["d.so"]: "new"},
                            {"libc6": "signed", "samba-libs": "tofu", "evil": "mismatch", "new": "pending"},
                            {f["a.so"]: True, f["b.so"]: False})
        self.assertEqual(got, {f["a.so"]: "ok", f["b.so"]: "changed", f["c.so"]: "unsigned", f["d.so"]: "pending",
                               f["e.so"]: "unowned"})
        self.intact_calls.clear()
        again = self.verdicts({f["a.so"]: "libc6", f["b.so"]: "samba-libs", f["c.so"]: "evil", f["d.so"]: "new"},
                              {"libc6": "signed", "samba-libs": "tofu", "evil": "mismatch", "new": "signed"},
                              {f["a.so"]: True, f["b.so"]: False, f["d.so"]: True})
        self.assertEqual(self.intact_calls, [f["d.so"]])     # lo ya juzgado no se vuelve a leer; lo pendiente, sí
        self.assertEqual(again[f["d.so"]], "ok")

    def test_4_a_local_package_file_that_is_intact_is_like_tofu(self):
        f = self.files
        got = self.verdicts({f["a.so"]: "libnss-x", f["b.so"]: "libnss-x"}, {"libnss-x": "local"},
                            {f["a.so"]: True, f["b.so"]: False})
        self.assertEqual((got[f["a.so"]], got[f["b.so"]]), ("ok", "changed"))   # alto solo si cambió

    def test_what_was_ok_is_remembered_by_its_inode(self):
        f = self.files
        smbprobe._ok_inodes.clear()
        self.addCleanup(smbprobe._ok_inodes.clear)
        self.verdicts({f["a.so"]: "libc6"}, {"libc6": "signed"}, {f["a.so"]: True})
        st = os.stat(f["a.so"])
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        self.assertIn(key, smbprobe._ok_inodes)
        self.assertIn(list(key), [x[:4] for x in smbprobe.status()["ok_inodes"]])
        smbprobe._ok_inodes.clear()                                       # 6: lo que no se ve en 30 días, caduca
        stale = smbprobe.status()
        stale["ok_inodes"] = [[*key, int(time.time()) - smbprobe.OK_INODES_TTL_S - 1, "0" * 64, st.st_ctime_ns]]
        from arx import config
        config.write_json(config.state_dir() / smbprobe.STATE, stale)
        smbprobe._ok_load()
        self.assertEqual(smbprobe._ok_inodes, {})

    def test_rpm_trusts_the_signed_header_and_an_own_samba_its_prefix(self):
        f = self.files
        got = self.verdicts({f["a.so"]: "samba-libs"}, {}, {f["a.so"]: True}, backend="rpm")
        self.assertEqual(got[f["a.so"]], "ok")
        smbprobe._verdicts.clear()
        with mock.patch.object(smbprobe, "_root_file", lambda p, st=None: True):
            got = self.verdicts({}, {}, {}, own=self.tmp)
        self.assertEqual(set(got.values()), {"ok"})


if __name__ == "__main__":
    unittest.main()
