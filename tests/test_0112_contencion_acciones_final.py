"""Arx 0.1.2 · pista contención-acciones, retoque final (verificación de 2d80e77, N1-N4).

Cada prueba reproduce un hallazgo de la verificación final y falla con 2d80e77. Lo que necesita root, systemd y
cgroup v2 de verdad va con `skipUnless` (lab de campo del integrador).

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_contencion_acciones import tiny_elf  # noqa: E402
from test_0112_contencion_acciones_r3 import LINUX, NOPID, ROOT, SYSTEMD, Isolated  # noqa: E402

from arx.modules import execwatch, procsig, response, safepath  # noqa: E402


def systemctl_show(unit, *props):
    out = subprocess.run(["systemctl", "show", "-p", ",".join(props), "--value", unit], capture_output=True,
                         text=True).stdout
    return out.split()


def stop_area():
    subprocess.run(["systemctl", "stop", response._HOLD_UNIT], capture_output=True)
    subprocess.run(["systemctl", "reset-failed", response._HOLD_UNIT], capture_output=True)


# ── N1 · si el guardián muere con SIGKILL, lo retenido sigue retenido ────────────────────────────────────────────
class GuardianKilled(Isolated):

    def test_every_exit_of_the_guardian_counts_as_success_for_its_unit(self):
        calls = []
        cg = os.path.join(self.d, "cgroup")

        class R:
            returncode, stdout, stderr = 0, "", ""

        def run(argv, **k):
            calls.append(argv)
            area = os.path.join(cg, "arxconfine.slice", "arxhold.service")
            os.makedirs(area, exist_ok=True)
            with open(os.path.join(area, "cgroup.procs"), "w") as f:
                f.write("777\n")
            return R()
        with mock.patch.object(response, "CGROUP_FS", cg), \
                mock.patch.object(response, "_confine_root", lambda: "arxconfine.slice/"), \
                mock.patch.object(response.subprocess, "run", run):
            response._hold_area()
        argv = calls[0]
        i = argv.index("SuccessExitStatus")
        self.assertEqual(argv[i + 1:i + 3], ["(aiai)", "0"])           # ningún código de salida, todas las señales
        n = int(argv[i + 3])
        sigs = {int(s) for s in argv[i + 4:i + 4 + n]}
        self.assertIn(int(signal.SIGKILL), sigs)                       # killall -9, el OOM
        self.assertIn(int(signal.SIGSEGV), sigs)
        props = {"Description", "Slice", "Delegate", "RemainAfterExit", "ExecStart", "SuccessExitStatus"}
        self.assertEqual(int(argv[argv.index("fail") + 1]), len(props & set(argv)))   # el número de propiedades cuadra

    @unittest.skipUnless(SYSTEMD, "lab: root, systemd y cgroup v2 de verdad")
    def test_sigkill_to_the_guardian_leaves_the_area_active_and_the_held_process_held(self):
        exe = os.path.join(self.d, "held")
        if not tiny_elf(exe):
            self.skipTest("sin ELF de prueba para esta arquitectura")
        stop_area()
        self.addCleanup(stop_area)
        p = subprocess.Popen([exe])
        self.addCleanup(lambda: (p.kill(), p.wait()))
        time.sleep(0.2)
        birth = procsig.birth_of(p.pid)
        os.kill(p.pid, signal.SIGSTOP)
        revert = {"tool": "sigstop", "exe": exe, "pids": [p.pid], "pid_only": True, "births": {str(p.pid): birth}}
        self.assertTrue(response._freeze_held(revert))
        guard = int(systemctl_show(response._HOLD_UNIT, "MainPID")[0])
        self.assertGreater(guard, 1)
        os.kill(guard, signal.SIGKILL)
        time.sleep(2)
        self.assertEqual(systemctl_show(response._HOLD_UNIT, "ActiveState", "SubState"), ["active", "exited"])
        self.assertIsNone(p.poll())
        self.assertTrue(response._pid_held(p.pid, revert))
        response._apply_revert(revert)


# ── N2 · la celda de lo retenido que murió por otra vía se quita ─────────────────────────────────────────────────
class HoldEndedDropsItsCell(Isolated):

    def block(self, revert):
        now = response._now()
        response._save_blocks([{"fp": "f1", "detail": "minero", "hold": True, "held_at": response._iso(now),
                                "expires_at": None, "revert": revert}])
        return now

    def test_a_held_process_left_as_a_zombie_ends_the_hold_and_drops_its_cell(self):
        cell = f"arxconfine.slice/arxhold.service/h-{NOPID}-7-ab"
        revert = {"tool": "sigstop", "exe": "/tmp/x", "pids": [NOPID], "births": {str(NOPID): 7}, "frozen": [cell],
                  "origins": {str(NOPID): "system.slice/x.service"}}
        now = self.block(revert)
        dropped = []
        with mock.patch.object(execwatch, "_stat", lambda pid: (1, 7)), \
                mock.patch.object(response, "_live_tasks", lambda pid: []), \
                mock.patch.object(response, "_signal", side_effect=AssertionError("señal a un zombi")), \
                mock.patch.object(response, "_freeze_held", side_effect=AssertionError("celda nueva para un zombi")), \
                mock.patch.object(response, "_drop_cell", dropped.append):
            response.expire_blocks(now=now + timedelta(hours=5))
        self.assertEqual(dropped, [cell])
        self.assertEqual(response._load_blocks(), [])
        kinds = [r.get("kind") for r in self.records]
        self.assertIn("hold_ended", kinds)
        self.assertNotIn("hold_reapplied", kinds)                       # nadie lo reanudó: terminó

    @unittest.skipUnless(SYSTEMD, "lab: root, systemd y cgroup v2 de verdad")
    def test_terminated_while_its_parent_does_not_reap_it_the_cell_is_removed(self):
        exe = os.path.join(self.d, "held")
        if not tiny_elf(exe):
            self.skipTest("sin ELF de prueba para esta arquitectura")
        parent = subprocess.Popen([sys.executable, "-c",
                                   "import os, sys, time\n"
                                   f"pid = os.fork()\n"
                                   f"if pid == 0:\n    os.execv({exe!r}, [{exe!r}])\n"
                                   "print(pid, flush=True)\n"
                                   "time.sleep(120)\n"], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (parent.kill(), parent.wait()))
        child = int(parent.stdout.readline())
        time.sleep(0.2)
        birth = procsig.birth_of(child)
        os.kill(child, signal.SIGSTOP)
        revert = {"tool": "sigstop", "exe": exe, "pids": [child], "pid_only": True, "births": {str(child): birth}}
        cells = response._freeze_held(revert)
        self.assertTrue(cells)
        now = self.block(revert)
        os.kill(child, signal.SIGKILL)                                  # «terminar», el OOM: queda zombi, sin recoger
        time.sleep(0.3)
        self.assertEqual(response._proc_state(child), "Z")
        response.expire_blocks(now=now + timedelta(hours=5))
        self.assertFalse(os.path.isdir(f"{response.CGROUP_FS}/{cells[0]}"))
        self.assertEqual(response._load_blocks(), [])


# ── N3 · los números mágicos que faltaban, y f_type leído con su tipo en cada arquitectura ──────────────────────
class MagicNumbers(unittest.TestCase):

    def test_the_missing_virtual_filesystems_are_known(self):
        # comprobados en las fuentes del núcleo (no de memoria): include/uapi/linux/magic.h (AUTOFS_SUPER_MAGIC,
        # XENFS_SUPER_MAGIC, RDTGROUP_SUPER_MAGIC, AAFS_MAGIC), fs/nfsd/nfsctl.c (simple_fill_super), net/sunrpc/
        # rpc_pipe.c (RPCAUTH_GSSMAGIC), drivers/usb/gadget/function/f_fs.c (FUNCTIONFS_MAGIC) y
        # fs/ocfs2/dlmfs/userdlm.h (DLMFS_MAGIC)
        for name, magic in (("nfsd", 0x6E667364), ("rpc_pipefs", 0x67596969), ("apparmorfs", 0x5A3C69F0),
                            ("resctrl", 0x07655821), ("autofs", 0x0187), ("xenfs", 0xABBA1974),
                            ("functionfs", 0x0A647361), ("ocfs2_dlmfs", 0x76A9F425)):
            self.assertIn(magic, safepath._VIRTUAL_MAGIC, name)

    def test_f_type_is_read_with_its_own_width_and_byte_order(self):
        tail = bytes(120)
        # s390x: struct statfs empieza por dos unsigned int (f_type, f_bsize), big-endian
        self.assertEqual(safepath._f_type_from(struct.pack(">II", 0x9FA0, 4096) + tail, "s390x", "big"), 0x9FA0)
        # ppc64 (big-endian) y x86_64: un long
        self.assertEqual(safepath._f_type_from(struct.pack(">q", 0x9FA0) + tail, "ppc64", "big", 8), 0x9FA0)
        self.assertEqual(safepath._f_type_from(struct.pack("<q", 0x62656572) + tail, "x86_64", "little", 8),
                         0x62656572)
        # 32 bits (armv7, i686): un long de 4
        self.assertEqual(safepath._f_type_from(struct.pack("<ii", 0x9FA0, 4096) + tail, "armv7l", "little", 4),
                         0x9FA0)

    @unittest.skipUnless(LINUX and ROOT, "lab: root")
    def test_nfsd_and_rpc_pipefs_mounted_here_are_virtual(self):
        import tempfile
        seen = 0
        for fs in ("nfsd", "rpc_pipefs"):
            d = tempfile.mkdtemp()
            self.addCleanup(os.rmdir, d)
            if subprocess.run(["mount", "-t", fs, fs, d], capture_output=True).returncode != 0:
                continue
            self.addCleanup(subprocess.run, ["umount", d], capture_output=True)
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, fd)
            with mock.patch.dict(safepath._virtual, {"devs": set()}):
                self.assertTrue(safepath.virtual_fd(fd), fs)
            seen += 1
        if not seen:
            self.skipTest("este núcleo no monta nfsd ni rpc_pipefs")


# ── N4 · textos: lo que se dice es lo que pasó ──────────────────────────────────────────────────────────────────
class TruthfulTexts(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def test_a_webshell_with_a_hard_link_does_not_say_it_stayed_where_it_was(self):
        root = os.path.join(self.d, "www")
        self.cfg(max_file_mb=1)
        p = self.file("www/up/s.php", b"<?php " + os.urandom(2 << 20), 0o644)
        os.link(p, os.path.join(root, "up", "s2.php"))
        with mock.patch("arx.modules.webroots.roots", lambda: [root]):
            out, _ = response._quarantine_webshell({"path": p, "root": root})
        self.assertFalse(os.path.exists(p))
        self.assertNotIn("se quedó en su sitio", out)
        self.assertIn("ese nombre se quitó", out)
        listed = [q for q in response.list_quarantine() if q.get("origin") == p]
        self.assertTrue(listed and listed[0].get("unlinked"))

    def test_undo_of_a_process_ended_for_its_lost_origin_says_why_and_not_sigcont_to_zero(self):
        rv = {"tool": "sigstop", "exe": "/tmp/x", "pids": [NOPID], "births": {str(NOPID): 7}, "frozen": ["c"]}
        with mock.patch.object(response, "_brake_thaw", lambda pids, births=None: None), \
                mock.patch.object(response, "_release_cells", lambda revert: {NOPID}), \
                mock.patch.object(response, "_signal", side_effect=AssertionError("SIGCONT a un terminado")):
            out = response._apply_revert(rv)
        self.assertNotIn("SIGCONT", out)
        self.assertIn("su servicio o su sesión ya no existe", out)
        rv2 = {**rv, "pids": [NOPID, NOPID + 1], "births": {str(NOPID): 7, str(NOPID + 1): 8}}
        with mock.patch.object(response, "_brake_thaw", lambda pids, births=None: None), \
                mock.patch.object(response, "_release_cells", lambda revert: {NOPID}), \
                mock.patch.object(response, "_signal", lambda pid, sig, **k: True):
            out = response._apply_revert(rv2)
        self.assertIn("SIGCONT a 1", out)                                # el que sigue, reanudado
        self.assertIn("1 terminado", out)



# ── Lab systemd (release/0.1.2, systemd 249): desinstalar con celdas huérfanas congeladas ──────────────────────────
class UninstallWithOrphanCells(Isolated):
    """Una celda sin bloqueo (un estado borrado: el lab lo hace entre escenarios) seguía congelada al desinstalar; el
    SIGTERM de `systemctl stop` no llega a un congelado, stop esperaba TimeoutStopSec y el TimeoutExpired tumbaba
    `arx service uninstall`."""
    AREA = "arxconfine.slice/arxhold.service"

    def setUp(self):
        super().setUp()
        self.cg = os.path.join(self.d, "cgroup")
        self.cell = f"{self.AREA}/h-{NOPID}-7-ab"
        os.makedirs(os.path.join(self.cg, self.cell))
        os.makedirs(os.path.join(self.cg, self.AREA, "keep"))
        for name, value in (("cgroup.freeze", "1"), ("cgroup.procs", f"{NOPID}\n")):
            with open(os.path.join(self.cg, self.cell, name), "w") as f:
                f.write(value)
        self.ran, self.sent = [], []
        world = self

        class P:
            fd = None

            def __init__(self, pid):
                self.pid = pid

            def send(self, sig):
                world.sent.append((self.pid, sig))
                with open(os.path.join(world.cg, world.cell, "cgroup.procs"), "w"):
                    pass                                                # muere: la celda se vacía
                return True

            def close(self):
                pass
        for obj, name, value in ((response, "CGROUP_FS", self.cg),
                                 (response, "_confine_root", lambda: "arxconfine.slice/"),
                                 (response, "_cgroup_of", lambda pid: self.cell),
                                 (response, "_pinned_units", lambda: []),
                                 (response, "_SYSTEMD_DIR", os.path.join(self.d, "systemd")),
                                 (procsig, "birth_of", lambda pid: 7),
                                 (procsig, "acquire", lambda pid, **k: P(pid)),
                                 # un cgroup vacío se quita con rmdir aunque tenga sus ficheros; aquí son de verdad
                                 (response, "_drop_cell", lambda c: shutil.rmtree(os.path.join(self.cg, c), True))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_(self, hang_stop):
        def run(argv, **k):
            self.ran.append((list(argv), k.get("timeout")))
            if hang_stop and argv[:2] == ["systemctl", "stop"] and len([a for a, _t in self.ran
                                                                         if a[:2] == ["systemctl", "stop"]]) == 1:
                raise subprocess.TimeoutExpired(argv, k.get("timeout") or 0)
            return mock.Mock(returncode=0, stdout="", stderr="")
        return run

    def test_orphan_cells_are_thawed_emptied_and_removed_before_stopping(self):
        order = []
        real_freeze = response._freeze_cgroup
        with mock.patch.object(response, "_freeze_cgroup", lambda p, on: order.append(("freeze", p, on))
                               or real_freeze(p, on)), \
                mock.patch.object(response.subprocess, "run", self.run_(False)):
            response.release_all_confinements()
        self.assertIn(("freeze", self.cell, False), order)              # descongelada
        self.assertEqual(self.sent, [(NOPID, signal.SIGKILL)])           # sin bloqueo no hay origen: terminado
        self.assertFalse(os.path.isdir(os.path.join(self.cg, self.cell)))   # y la celda, fuera
        stops = [t for a, t in self.ran if a == ["systemctl", "stop", "arxhold.service"]]
        self.assertTrue(stops and all(t and t <= 30 for t in stops))     # con plazo
        self.assertTrue(any(r.get("kind") == "hold_ended_orphan" for r in self.records))

    def test_a_stop_that_times_out_never_brings_the_uninstall_down(self):
        with mock.patch.object(response.subprocess, "run", self.run_(True)):
            response.release_all_confinements()                         # no lanza
        argvs = [a for a, _t in self.ran]
        self.assertIn(["systemctl", "kill", "--signal=SIGKILL", "arxhold.service"], argvs)
        self.assertTrue(any(r.get("kind") == "hold_area_stop_slow" for r in self.records))


if __name__ == "__main__":
    unittest.main()
