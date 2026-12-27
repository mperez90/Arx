"""Arx 0.1.2 · pista contención-acciones, tercera ronda (verificación de 09a13ef por los dos revisores).

Cada prueba reproduce lo que quedaba abierto (S# del revisor de seguridad, O# del de operación) y falla con 09a13ef.
Lo que necesita root, systemd y cgroup v2 de verdad va con `skipUnless` (lab de campo del integrador).

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import procsig, response  # noqa: E402
from arx.modules.response import freezer  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
import _fakecgroup  # noqa: E402

LINUX = sys.platform.startswith("linux")
# como root, los ficheros «de la cuenta» de las pruebas son de nobody (los de root se apartan, no solo se neutralizan)
ACCOUNT = 65534 if hasattr(os, "geteuid") and os.geteuid() == 0 else None
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
SYSTEMD = (LINUX and ROOT and os.path.isdir("/run/systemd/system") and bool(shutil.which("busctl"))
           and os.path.exists("/sys/fs/cgroup/cgroup.controllers"))
# pids que no pueden existir (pid_max llega como mucho a 2^22): una prueba nunca toca un proceso de verdad ni el suyo
NOPID = 4194304 + 101

# un «minero» cuyo hilo principal termina (pthread_exit) y sigue trabajando en otro hilo: /proc/<pid>/stat dice «Z»
ZOMBIE_LEADER = ("import ctypes, sys, threading\n"
                 "def work():\n"
                 "    x = 0\n"
                 "    while True:\n"
                 "        x += 1\n"
                 "threading.Thread(target=work, daemon=False).start()\n"
                 "print('go', flush=True)\n"
                 "ctypes.CDLL(None).pthread_exit(None)\n")


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for obj, name, value in ((response, "record", lambda e: self.records.append(e)),
                                 (response, "_sealed_files", lambda: None),
                                 (response, "_arx_own_paths", lambda: set()),
                                 (response, "note_own_write", lambda *a, **k: None)):
            r = mock.patch.object(obj, name, value)
            r.start()
            self.addCleanup(r.stop)
        response._usage.update(t=None, n=0)
        self.addCleanup(response._usage.update, t=None, n=0)

    def file(self, rel, data=b"x", mode=0o644):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        if ACCOUNT is not None and not rel.startswith("etc/"):   # como root: lo de una cuenta, de una cuenta
            os.chown(p, ACCOUNT, ACCOUNT)
        return p

    def cfg(self, **vault):
        config.write_json(config.config_path(), {"vault": vault})

    def manifest(self):
        return config.read_json(response._vault_manifest_path(), {})

    @staticmethod
    def ticks(pid):
        total = 0
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            total += int(fields[11]) + int(fields[12])
        return total

    def zombie_leader(self):
        p = subprocess.Popen([sys.executable, "-c", ZOMBIE_LEADER], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        p.stdout.readline()
        for _ in range(50):
            if response._proc_state(p.pid) == "Z":
                break
            time.sleep(0.02)
        return p


# ── 1 · S-A: un líder zombi con hilos vivos no escapa del congelador ─────────────────────────────────────────────
class ZombieLeader(Isolated):

    @unittest.skipUnless(LINUX and os.path.isdir("/proc/self/task"), "/proc/<pid>/task")
    def test_a_zombie_leader_with_a_live_thread_is_alive_and_found_by_its_program(self):
        p = self.zombie_leader()
        self.assertEqual(response._proc_state(p.pid), "Z")
        live = response._live_tasks(p.pid)
        self.assertTrue(live and p.pid not in live)                   # el hilo que trabaja, no el líder
        exe = procsig.exe_of(p.pid)
        self.assertEqual(exe, os.path.realpath(sys.executable))       # por sus hilos: /proc/<pid>/exe no se lee
        self.assertIn(p.pid, response._pids_for_exe(exe))
        revert = {"pids": [p.pid], "frozen": []}
        self.assertFalse(response._pid_held(p.pid, revert))           # «Z» pero corriendo: no está retenido

    def test_a_true_zombie_without_threads_is_not_moved(self):
        with mock.patch.object(response, "_live_tasks", lambda pid: []), \
                mock.patch.object(procsig, "acquire", lambda pid, **k: type("P", (), {"fd": None,
                                                                                       "close": lambda s: None})()):
            self.assertIsNone(response._move_into("x/cell", NOPID, 7))

    @unittest.skipUnless(SYSTEMD, "lab: root, systemd y cgroup v2 de verdad")
    def test_the_freezer_holds_a_zombie_leader_against_kill_cont(self):
        p = self.zombie_leader()
        birth = procsig.birth_of(p.pid)
        for tid in response._live_tasks(p.pid):   # SIGSTOP al grupo (un hilo cualquiera lo para entero)
            os.kill(p.pid, signal.SIGSTOP)
            break
        revert = {"tool": "sigstop", "exe": "x", "pids": [p.pid], "pid_only": True, "births": {str(p.pid): birth}}
        self.assertTrue(response._freeze_held(revert))
        os.kill(p.pid, signal.SIGCONT)
        time.sleep(0.3)
        before = self.ticks(p.pid)
        time.sleep(1.0)
        self.assertEqual(self.ticks(p.pid), before)
        self.assertTrue(response._pid_held(p.pid, revert))
        response._apply_revert(revert)


# ── 2 · S-B: un enlace duro ya no deja vivo lo que no cabe ──────────────────────────────────────────────────────
class HardLinks(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def test_an_account_file_with_a_hard_link_is_neutralized_and_this_name_removed_and_restore_brings_it_back(self):
        import stat
        self.cfg(max_file_mb=1)
        p = self.file("tmp/.n/b", os.urandom(2 << 20), 0o755)
        os.link(p, os.path.join(self.d, "tmp", ".n", "b2"))
        q = response.quarantine_file(p)
        self.assertEqual(q.how, "neutralized")
        self.assertFalse(os.path.exists(p))                              # este nombre, fuera
        other = os.path.join(self.d, "tmp", ".n", "b2")
        self.assertEqual(stat.S_IMODE(os.stat(other).st_mode), 0)       # el otro nombre, inerte (mismo inodo)
        self.assertTrue(response.restore_quarantined(os.path.basename(q)).startswith("restaurado"))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)       # vuelve su nombre y su modo
        self.assertEqual(os.stat(p).st_ino, os.stat(other).st_ino)

    def test_a_root_file_with_other_names_is_not_touched_and_it_is_said(self):
        import stat
        from types import SimpleNamespace
        p = self.file("etc/big", b"x" * 4096, 0o755)
        os.link(p, p + ".otro")
        real = os.stat(p)
        st = SimpleNamespace(st_dev=real.st_dev, st_ino=real.st_ino, st_nlink=2, st_uid=0, st_gid=0,
                             st_size=real.st_size, st_mode=real.st_mode)   # el inodo, de root
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        meta = {"quarantined_from": p, "mode": 0o755, "uid": 0, "gid": 0, "size": real.st_size, "at": "x"}
        self.assertIsNone(response._keep_without_copy(fd, st, p, meta, True, 1 << 20, "w", "s"))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)
        self.assertTrue(any(r.get("kind") == "evidence_not_neutralized" for r in self.records))


# ── 3 · O-N1: la persistencia de root con el vault lleno ─────────────────────────────────────────────────────────
class RootPersistence(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def test_small_persistence_is_always_copied_even_with_the_vault_full(self):
        self.cfg(quota_mb=64)
        p = self.file("etc/cron.d/evil2", b"* * * * * root /tmp/x\n")
        with mock.patch.object(response, "vault_usage", lambda fresh=False: 64 << 20):
            out = response._restore_from_vault("cron", only=p)
        self.assertFalse(os.path.exists(p), out)                        # fuera, con su copia
        self.assertEqual([i["origin"] for i in response.list_quarantine() if not i.get("copy")], [p])

    def test_what_does_not_fit_is_renamed_to_a_name_its_reader_ignores_and_restore_puts_it_back(self):
        import stat
        self.cfg(max_file_mb=1)
        p = self.file("etc/systemd/system/evil2.service", b"[Service]\nExecStart=/bin/true\n" + os.urandom(2 << 20))
        out = response._restore_from_vault("systemd", only=p)
        self.assertFalse(os.path.exists(p), out)
        item = response.list_quarantine()[0]
        hidden = os.path.basename(item["renamed_to"])
        self.assertTrue(hidden.startswith(".evil2.service.arx-") and hidden.endswith("~"), hidden)
        self.assertEqual(stat.S_IMODE(os.stat(item["renamed_to"]).st_mode), 0)
        self.assertTrue(response.restore_quarantined(item["id"]).startswith("restaurado"))
        self.assertTrue(os.path.exists(p))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o644)

    def test_the_effect_is_checked_and_a_still_loaded_unit_is_said(self):
        unitdir = os.path.join(self.d, "etc", "systemd", "system")
        os.makedirs(unitdir)
        p = os.path.join(unitdir, "evil2.service")

        class R:
            stdout = "loaded\n"
        with mock.patch.object(response, "_SYSTEMD_UNIT_DIRS", (unitdir + "/",)), \
                mock.patch.object(runcmd, "tool", lambda n: "/bin/" + n), \
                mock.patch.object(response.subprocess, "run", lambda *a, **k: R()):
            self.assertEqual(response._check_removed(p), "loaded")
        self.assertEqual(response._check_removed(os.path.join(self.d, "nada")), "gone")
        q = self.file("x/present")
        self.assertEqual(response._check_removed(q), "still-there")

    def test_big_non_persistence_leaves_the_reserve_free(self):
        self.cfg(quota_mb=64)
        p = self.file("tmp/.x/d", b"\x7fELF" + os.urandom(4000), 0o755)
        reserve = (64 << 20) // response.VAULT_RESERVE_FRACTION
        with mock.patch.object(response, "vault_usage", lambda fresh=False: (64 << 20) - reserve + 1024):
            self.assertEqual(response.quarantine_file(p).how, "neutralized")   # no se come la reserva
            small = self.file("etc/cron.d/x", b"* * * * * root /tmp/x\n")
            self.assertEqual(response.quarantine_file(small, persistence=True).how, "moved")

    def test_the_intrusion_sweep_stops_copying_at_half_the_quota(self):
        import pwd
        from arx.modules import intrusion
        self.cfg(quota_mb=64)
        tmp = os.path.join(self.d, "tmp")
        d = self.file("tmp/d0", b"#!/bin/sh\necho hola\n", 0o755)
        with mock.patch.object(intrusion, "_WRITABLE_PLACES", (tmp + "/",)), \
                mock.patch.object(intrusion, "_actor_owns_dropper", lambda path, user: True), \
                mock.patch.object(response, "vault_usage", lambda fresh=False: 32 << 20):
            intrusion._sweep_drops(pwd.getpwuid(os.stat(d).st_uid).pw_name)
        self.assertEqual([i.get("neutralized") for i in response.list_quarantine()], [True])
        self.assertTrue(os.path.exists(d))


# ── 4 · O-N2: soltar lo retenido cuyo servicio ya no existe ──────────────────────────────────────────────────────
class UndoWithoutOrigin(Isolated):
    AREA = "arxconfine.slice/arxhold.service"

    def setUp(self):
        super().setUp()
        self.cg = os.path.join(self.d, "cgroup")
        self.cell = f"{self.AREA}/h-{NOPID}-7-ab"
        os.makedirs(os.path.join(self.cg, self.cell))
        with open(os.path.join(self.cg, self.cell, "cgroup.freeze"), "w") as f:
            f.write("1")
        os.makedirs(os.path.join(self.cg, "system.slice", "vivo.service"))
        with open(os.path.join(self.cg, "system.slice", "vivo.service", "cgroup.procs"), "w"):
            pass   # el núcleo lo crea con el cgroup
        self.sent, self.cont = [], []
        world = self

        class P:
            fd = None

            def __init__(self, pid):
                self.pid = pid

            def send(self, sig):
                world.sent.append((self.pid, sig))
                return True

            def close(self):
                pass
        for obj, name, value in ((response, "CGROUP_FS", self.cg),
                                 (response, "_ours_frozen_path", lambda path: path.startswith(self.AREA + "/")),
                                 (response, "_cgroup_of", lambda pid: self.cell),
                                 (response, "_live_tasks", lambda pid: [pid]),
                                 (response, "_brake_thaw", lambda pids, births=None: None),
                                 (response, "_signal", lambda pid, sig, **k: self.cont.append((pid, sig)) or True),
                                 (procsig, "acquire", lambda pid, **k: P(pid))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def revert(self, origin):
        return {"tool": "sigstop", "exe": "/tmp/x", "pids": [NOPID], "births": {str(NOPID): 7},
                "frozen": [self.cell], "origins": {str(NOPID): origin}}

    def test_a_held_process_whose_service_is_gone_is_ended_not_resumed_as_an_orphan(self):
        out = response._apply_revert(self.revert("system.slice/parado.service"))
        self.assertEqual(self.sent, [(NOPID, signal.SIGKILL)])
        self.assertEqual(self.cont, [])                                # ni un SIGCONT
        self.assertIn("terminado", out)
        self.assertTrue(any(r.get("kind") == "hold_ended_origin_gone" for r in self.records))

    def test_with_its_service_alive_it_goes_back_there_and_resumes(self):
        response._apply_revert(self.revert("system.slice/vivo.service"))
        with open(os.path.join(self.cg, "system.slice", "vivo.service", "cgroup.procs")) as f:
            self.assertEqual(f.read(), str(NOPID))
        self.assertEqual(self.cont, [(NOPID, signal.SIGCONT)])
        self.assertEqual(self.sent, [])


# ── 5 · O-N3: desinstalar suelta lo retenido y para la zona ──────────────────────────────────────────────────────
class Uninstall(Isolated):

    def test_uninstall_releases_held_cells_and_stops_the_holding_area(self):
        cg = os.path.join(self.d, "cgroup")
        os.makedirs(os.path.join(cg, "arxconfine.slice", "arxhold.service"))
        held = {"tool": "sigstop", "exe": "/tmp/x", "pids": [NOPID], "births": {str(NOPID): 7},
                "frozen": [f"arxconfine.slice/arxhold.service/h-{NOPID}-7-ab"]}
        response._save_blocks([{"fp": "a", "revert": held}, {"fp": "b", "revert": {"tool": "nft_ip", "ip": "1.2.3.4"}}])
        reverted, ran = [], []
        with mock.patch.object(response, "CGROUP_FS", cg), \
                mock.patch.object(response, "_confine_root", lambda: "arxconfine.slice/"), \
                mock.patch.object(response, "_apply_revert", lambda rv: reverted.append(rv) or "ok"), \
                mock.patch.object(response, "_pinned_units", lambda: []), \
                mock.patch.object(response, "_SYSTEMD_DIR", os.path.join(self.d, "systemd")), \
                mock.patch.object(response.subprocess, "run",
                                  lambda argv, **k: ran.append(argv) or mock.Mock(returncode=0)):
            self.assertEqual(response.release_all_confinements(), 1)
        self.assertEqual(reverted, [held])
        self.assertIn(["systemctl", "stop", "arxhold.service"], ran)
        self.assertEqual([b["fp"] for b in response._load_blocks()], ["b"])   # lo demás, como estaba


# ── 6 · O-N4: el fallo de la integridad se nombra ────────────────────────────────────────────────────────────────
class IntegrityFailureIsNamed(unittest.TestCase):

    def test_the_sweep_names_the_integrity_detector_when_it_fails(self):
        import ast
        import inspect
        from arx.modules import guard
        tree = ast.parse(inspect.getsource(guard))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_quietly"
                 and n.args and "integrity_drift" in ast.unparse(n.args[0])]
        named = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "integridad"
                 and "_integrity_drift" in ast.unparse(n)]
        self.assertEqual(calls, [])                                     # ni una lambda con _integrity_drift
        self.assertTrue(named)
        out = []
        with mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            guard._quietly(named and (lambda: None), None)
            def integridad():
                raise RecursionError()
            guard._quietly(integridad, [])
        self.assertIn("integridad", out[-1])


# ── 7 · O-N5: el guardián lo arranca systemd ────────────────────────────────────────────────────────────────────
class HoldAreaBySystemd(Isolated):

    def test_the_holding_area_is_a_delegated_transient_service_started_by_systemd(self):
        cg = os.path.join(self.d, "cgroup")
        calls = []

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
                mock.patch.object(freezer, "kernel_set", _fakecgroup.kernel_set), \
                mock.patch.object(response.subprocess, "run", run), \
                mock.patch.object(response.subprocess, "Popen", side_effect=AssertionError("un hijo de Arx")):
            self.assertEqual(response._hold_area(), "arxconfine.slice/arxhold.service")
        argv = calls[0]
        self.assertIn("arxhold.service", argv)
        for prop in ("Delegate", "RemainAfterExit", "ExecStart"):
            self.assertIn(prop, argv)
        self.assertIn("infinity", argv)
        with open(os.path.join(cg, "arxconfine.slice", "arxhold.service", "keep", "cgroup.procs")) as f:
            self.assertEqual(f.read(), "777")                          # el guardián, a su subgrupo

    def test_no_freezer_no_holding_area(self):
        cg = os.path.join(self.d, "cgroup")
        os.makedirs(os.path.join(cg, "init.scope"))
        open(os.path.join(cg, "cgroup.controllers"), "w").close()
        with mock.patch.object(response, "CGROUP_FS", cg), \
                mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response.os, "geteuid", lambda: 0, create=True), \
                mock.patch.object(runcmd, "tool", lambda n: "/bin/" + n), \
                mock.patch.object(response.os.path, "isdir", lambda p: True), \
                mock.patch.object(response, "_cgroup_of", lambda pid: "init.scope"):
            self.assertFalse(response._can_freeze())                   # cgroup v2 sin cgroup.freeze (Linux < 5.2)
            open(os.path.join(cg, "init.scope", "cgroup.freeze"), "w").close()
            self.assertTrue(response._can_freeze())


# ── 8 · O-N6: las capacidades de fichero vuelven con él ─────────────────────────────────────────────────────────
class FileCaps(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def test_neutralizing_keeps_its_capabilities_and_restore_puts_them_back(self):
        import base64
        from arx.modules import safepath
        self.cfg(max_file_mb=1)
        p = self.file("opt/app/ping", os.urandom(2 << 20), 0o755)
        caps = b"\x01\x00\x00\x02\x00\x20\x00\x00"   # cap_net_raw+ep, como la deja setcap
        set_ = []
        with mock.patch.object(response, "_file_caps", lambda fd: base64.b64encode(caps).decode()), \
                mock.patch.object(safepath, "_set_caps", lambda target, c: set_.append(c)):
            q = response.quarantine_file(p)
            self.assertEqual(q.how, "neutralized")
            self.assertTrue(response.restore_quarantined(os.path.basename(q)).startswith("restaurado"))
        self.assertEqual(set_, [caps])

    def test_a_moved_file_gets_its_capabilities_back_too(self):
        import base64
        from arx.modules import safepath
        p = self.file("opt/app/tool", b"\x7fELF tool", 0o755)
        caps = b"\x01\x00\x00\x02\x00\x10\x00\x00"
        set_ = []
        with mock.patch.object(response, "_file_caps", lambda fd: base64.b64encode(caps).decode()), \
                mock.patch.object(safepath, "_set_caps", lambda target, c: set_.append(c)):
            q = response.quarantine_file(p)
            self.assertEqual(q.how, "moved")
            response.restore_quarantined(os.path.basename(q))
        self.assertIn(caps, set_)


# ── 9 · S-C: /proc y /sys por su tipo, también otra instancia ───────────────────────────────────────────────────
class VirtualByType(Isolated):

    @unittest.skipUnless(LINUX and os.path.exists("/proc/self/status") and os.path.isdir("/sys/kernel"), "Linux")
    def test_proc_and_sysfs_are_recognized_by_their_type_not_by_the_hosts_st_dev(self):
        from arx.modules import safepath
        with mock.patch.dict(safepath._virtual, {"devs": set()}):     # como si fuera otra instancia (otro st_dev)
            for path in ("/proc/self/status", "/sys/kernel/uevent_seqnum"):
                fd = os.open(path, os.O_RDONLY)
                self.addCleanup(os.close, fd)
                self.assertTrue(safepath.virtual_fd(fd), path)
            os.symlink("/proc/self/status", os.path.join(self.d, "ln"))
            self.assertIsNone(safepath.open_regular(os.path.join(self.d, "ln"), trusted_link=True))
        p = self.file("real")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertFalse(safepath.virtual_fd(fd))

    @unittest.skipUnless(LINUX and ROOT and shutil.which("unshare"), "lab: root y unshare")
    def test_another_proc_instance_is_not_opened(self):
        from arx.modules import safepath
        p = subprocess.Popen(["unshare", "-m", "-p", "-f", "--mount-proc", "sleep", "60"])
        self.addCleanup(p.kill)
        time.sleep(0.5)
        inner = int(subprocess.check_output(["pgrep", "-n", "-x", "sleep"]).split()[0])
        for name in ("kmsg", "sysrq-trigger", "kcore"):
            self.assertIsNone(safepath.open_in_root(f"/proc/{inner}/root", f"/proc/{name}"), name)


# ── 10 · S-D: la rotación no borra pruebas a demanda ────────────────────────────────────────────────────────────
class Rotation(Isolated):

    def copies(self, bfp, n):
        out = []
        for i in range(n):
            p = self.file(f"mem/{bfp}/{i}", os.urandom(256 << 10))
            out.append(response.quarantine_file(p, remove=False, bfp=bfp))
            time.sleep(0.002)
        return out

    def test_never_the_current_incident_and_each_keeps_its_newest_copies(self):
        old = self.copies("intrusion:a", 4)
        mine = self.copies("intrusion:b", 3)
        used = response.vault_usage(fresh=True)
        n = response._make_room(used, used, bfp="intrusion:b")          # «hace falta todo»: rota lo que puede
        self.assertEqual(n, 2)                                          # de «a», las 2 más antiguas; de «b», nada
        m = self.manifest()
        self.assertEqual([bool(m[str(q)].get("rotated")) for q in old], [True, True, False, False])
        self.assertFalse(any(m[str(q)].get("rotated") for q in mine))
        rec = next(r for r in self.records if r.get("kind") == "vault_rotated")
        self.assertEqual(rec["sev"], "high")
        self.assertEqual(len(rec["result"]), 2)


# ── 11 · S-7: el script de un proceso que ya terminó ────────────────────────────────────────────────────────────
class ScriptOfAnEndedProcess(Isolated):

    def test_an_ended_process_whose_root_is_not_known_to_be_the_host_is_not_copied_from_the_host(self):
        p = self.file("etc/marca", b"HOST\n")
        out = response._keep_script(p, NOPID)                           # ya terminó; al detectarlo no se supo
        self.assertIn("desconocida", out)
        self.assertEqual(response.list_quarantine(), [])
        out = response._keep_script(p, NOPID, "own")                    # veía otra raíz (contenedor, chroot)
        self.assertIn("desconocida", out)
        out = response._keep_script(p, NOPID, "host")                   # veía lo mismo que el host: su ruta vale
        self.assertIn("cuarentena", out)

    @unittest.skipUnless(LINUX and os.path.exists("/proc/self/ns/mnt"), "/proc/<pid>/ns")
    def test_the_root_is_seen_at_detection(self):
        from arx.modules import execwatch
        self.assertEqual(execwatch.script_root(os.getpid()), "host")
        self.assertEqual(execwatch.script_root(NOPID), "unknown")

    @unittest.skipUnless(LINUX and ROOT, "lab: root")
    def test_a_chrooted_process_that_ended_does_not_copy_the_hosts_file(self):
        """Con un ELF estático propio (verificación final, N4): copiar /bin/sleep no vale con coreutils-single
        (RHEL 10, Alma 10, Fedora: es un script) ni con el coreutils de Rust. Sin unshare(1) ni chroot(1), que no
        están en todas partes ni con los mismos permisos."""
        import ctypes
        from arx.modules import execwatch
        from test_0112_contencion_acciones import tiny_elf
        r = os.path.join(self.d, "croot")
        self.file("croot/etc/marca", b"CONTENEDOR\n")
        os.makedirs(os.path.join(r, "bin"))
        if not tiny_elf(os.path.join(r, "bin", "espera")):
            self.skipTest("sin ELF de prueba para esta arquitectura")
        libc = ctypes.CDLL(None, use_errno=True)

        def inside():
            if libc.unshare(0x00020000):                                 # CLONE_NEWNS
                raise OSError(ctypes.get_errno(), "unshare")
            os.chroot(r)
            os.chdir("/")
        p = subprocess.Popen(["/bin/espera"], preexec_fn=inside)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        pid = p.pid
        for _ in range(100):
            try:
                if os.readlink(f"/proc/{pid}/exe").endswith("/bin/espera"):
                    break
            except OSError:
                pass
            time.sleep(0.02)
        hint = execwatch.script_root(pid)
        self.assertEqual(hint, "own")
        p.kill()
        p.wait()
        time.sleep(0.3)
        self.assertIn("desconocida", response._keep_script("/etc/marca", pid, hint))


# ── 12 · O-N8: el sha256 entero también de lo grande en tamaño lógico ────────────────────────────────────────────
class FullHashOfLogicallyBig(Isolated):

    def test_a_dropper_fattened_past_the_limit_gets_its_real_sha256_for_the_report_and_vaccines(self):
        import hashlib
        p = os.path.join(self.d, "tmp", "xmrig")
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            f.write(b"\x7fELF" + b"A" * 4092)
        os.truncate(p, 80 << 20)                                         # 80 MiB lógicos, 4 KiB de verdad
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        q = response.quarantine_file(p)
        self.assertEqual(q.how, "moved")
        self.assertEqual(self.manifest()[str(q)]["sha256"], h.hexdigest())   # llega al informe, a las vacunas, al dedup

    def test_past_its_cpu_budget_it_keeps_the_data_hash_and_says_so(self):
        p = self.file("tmp/y", b"\x7fELF" + b"B" * 4092)
        os.truncate(p, 80 << 20)
        q = response.quarantine_file(p, hash_budget=0.0)
        m = self.manifest()[str(q)]
        self.assertIsNone(m["sha256"])
        self.assertTrue(m["sparse_sha256"])


if __name__ == "__main__":
    unittest.main()
