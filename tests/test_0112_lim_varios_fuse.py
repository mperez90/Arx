"""0.1.2 · límites · L4-7 (FUSE con user_allow_other) y L4-8 (un hilo colgado en el núcleo).

Lo que se prueba aquí es la decisión, con la tabla de montajes y /proc de un host con un FUSE de usuario (ficheros con el
formato real del núcleo en un directorio temporal: `fusefence.PROC`, `hangguard.PROC_TASK`, `fusefence.FUSECTL`). Con un
FUSE de verdad que no contesta, en un núcleo real, lo prueba `lab/lim-varios/fuse_lab.py` (16/16 en Debian 13, 6.12).

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import doctor, fusefence, hangguard, procid, safepath, sandbox  # noqa: E402

ROOT_LINE = "22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw"
USER_FUSE = ("101 22 0:63 / {p} rw,nosuid,nodev,relatime shared:60 - fuse.hangfs hangfs "
             "rw,user_id=1000,group_id=1000,allow_other")
ROOT_FUSE = "102 22 0:64 / /var/lib/lxcfs rw,nosuid,nodev,relatime - fuse.lxcfs lxcfs rw,user_id=0,group_id=0,allow_other"
PRIVATE_FUSE = "103 22 0:65 / /home/bob/gvfs rw,nosuid,nodev - fuse.gvfsd-fuse gvfsd rw,user_id=1001,group_id=1001"


class _Host(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "conf")
        self.proc = os.path.join(self.d, "proc")
        os.makedirs(os.path.join(self.proc, "self"))
        self.point = os.path.join(self.d, "home", "eve", "mnt")   # un directorio de la cuenta
        os.makedirs(self.point)
        self.mountinfo(ROOT_LINE, USER_FUSE.format(p=self.point.replace(" ", "\\040")), ROOT_FUSE, PRIVATE_FUSE)
        for obj, name, value in ((fusefence, "PROC", self.proc), (fusefence, "FUSECTL", os.path.join(self.d, "fusectl"))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        fusefence._hung.clear()
        self.addCleanup(fusefence._hung.clear)
        fusefence.invalidate()
        self.addCleanup(fusefence.invalidate)

    def mountinfo(self, *lines):
        with open(os.path.join(self.proc, "self", "mountinfo"), "w") as f:
            f.write("\n".join(lines) + "\n")
        fusefence.invalidate()


class Fence(_Host):
    def test_only_a_users_fuse_that_root_can_enter_is_untrusted(self):
        points = {m["point"] for m in fusefence.untrusted_mounts()}
        self.assertEqual(points, {self.point}, "lxcfs (de root) y uno sin allow_other (root ni entra) no")
        m = next(iter(fusefence.untrusted_mounts()))
        self.assertEqual(fusefence.owner_of(m), 1000)
        self.assertEqual(m["dev"], os.makedev(0, 63))

    def test_mountinfo_escapes_are_decoded(self):
        spaced = os.path.join(self.d, "con espacio")
        os.makedirs(spaced)
        self.mountinfo(ROOT_LINE, USER_FUSE.format(p=spaced.replace(" ", "\\040")))
        self.assertIsNotNone(fusefence.risky(os.path.join(spaced, "x")))

    def test_risky_is_by_the_path_text_only(self):
        self.assertIsNotNone(fusefence.risky(self.point))
        self.assertIsNotNone(fusefence.risky(self.point + "/a/b/../c"))
        self.assertIsNone(fusefence.risky(self.point + "x/y"), "otro directorio que empieza igual")
        self.assertIsNone(fusefence.risky("/var/lib/lxcfs/proc/meminfo"))

    def test_safepath_procid_and_the_analysis_do_not_enter(self):
        target = os.path.join(self.point, "x")
        with open(target, "w") as f:   # aquí es un directorio normal: lo que importa es que ni se mira
            f.write("#!/bin/sh\n")
        real_stat, touched = os.stat, []

        def spy(path, *a, **k):
            if str(path).startswith(self.point):
                touched.append(path)
            return real_stat(path, *a, **k)
        with mock.patch.object(os, "stat", spy), mock.patch.object(os, "lstat",
                                                                  lambda p, *a, **k: spy(p, *a, follow_symlinks=False)):
            self.assertIsNone(safepath.open_regular(target))
            self.assertIsNone(safepath.open_regular(target, strict=False))
            self.assertIsNone(safepath.open_parent(target))
            self.assertIsNone(procid.trusted_file(target))
            self.assertEqual(sandbox.analyze(target)["verdict"], "unknown")
            self.assertEqual(sandbox._analyze_cached(target)["verdict"], "unknown")
        self.assertEqual(touched, [], "nada de Arx toca la ruta: ni un stat")

    def test_a_users_link_into_his_fuse_is_not_followed(self):
        home = os.path.join(self.d, "home", "eve")
        os.symlink(self.point, os.path.join(home, ".config"))
        self.assertIsNone(safepath.open_regular(os.path.join(home, ".config", "x"), strict=False))
        with open(os.path.join(home, "ok"), "w") as f:
            f.write("x")
        got = safepath.open_regular(os.path.join(home, "ok"), strict=False)
        self.assertIsNotNone(got, "lo demás se sigue leyendo")
        os.close(got[0])

    def test_a_mount_that_hung_arx_is_untrusted_even_if_roots(self):
        self.assertIsNone(fusefence.risky("/var/lib/lxcfs/x"))
        fusefence.note_hung("/var/lib/lxcfs")
        self.assertIsNotNone(fusefence.risky("/var/lib/lxcfs/x"))

    def test_the_guard_and_doctor_say_it(self):
        conf = os.path.join(self.d, "fuse.conf")
        with open(conf, "w") as f:
            f.write("# mount_max = 1000\nuser_allow_other\n")
        with mock.patch.object(fusefence, "FUSE_CONF", (conf,)):
            found = fusefence.findings()
            self.assertEqual([f["kind"] for f in found], ["fuse_user_mount"])
            self.assertIn("uid 1000", found[0]["detail"])
            c = doctor.check_fuse({})
            self.assertEqual(c["status"], doctor.WARN)
            self.assertIn("user_allow_other", c["fix"])
        with mock.patch.object(fusefence, "FUSE_CONF", (os.path.join(self.d, "none"),)):
            self.mountinfo(ROOT_LINE)
            self.assertEqual(doctor.check_fuse({})["status"], doctor.OK)


class HangGuard(_Host):
    def setUp(self):
        super().setUp()
        self.task = os.path.join(self.proc, "task")
        os.makedirs(self.task)
        conn = os.path.join(self.d, "fusectl", "63")
        os.makedirs(conn)
        with open(os.path.join(conn, "waiting"), "w") as f:
            f.write("2\n")
        open(os.path.join(conn, "abort"), "w").close()
        self.abort_file = os.path.join(conn, "abort")
        for obj, name, value in ((hangguard, "PROC_TASK", self.task), (hangguard, "HANG_S", 0.2),
                                 (hangguard, "LEDGER", os.path.join(self.d, "run", "hung.json"))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        hangguard._seen.clear()
        hangguard._events.clear()
        self.emitted = []
        p = mock.patch.object(hangguard, "_emit", side_effect=self.emitted.append)   # M7: se prueba aparte
        p.start()
        self.addCleanup(p.stop)

    def fake_task(self, tid: int, wchan: str, cpu: int = 7, mnt_id: int | None = None):
        """Un hilo esperando en el núcleo, como lo cuenta /proc: su estado, su espera y su llamada al sistema (un read
        sobre un descriptor cuyo fdinfo dice en qué montaje está). La atribución nunca mira las variables de Python."""
        import platform
        d = os.path.join(self.task, str(tid))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{tid} (python3) S 1 1 1 0 -1 4194560 100 0 0 0 {cpu} 0 0 0 20 0 9 0 100 0 0\n")
        with open(os.path.join(d, "wchan"), "w") as f:
            f.write(wchan)
        with open(os.path.join(d, "syscall"), "w") as f:
            if mnt_id is None:
                f.write("running\n")
            else:
                nr = 0 if platform.machine() == "x86_64" else 63   # read(2)
                fd = 900 + tid % 50
                os.makedirs(os.path.join(self.proc, "self", "fdinfo"), exist_ok=True)
                with open(os.path.join(self.proc, "self", "fdinfo", str(fd)), "w") as fi:
                    fi.write(f"pos:\t0\nflags:\t0100000\nmnt_id:\t{mnt_id}\n")
                f.write(f"{nr} {hex(fd)} 0x0 0x1000 0x0 0x0 0x0 0x0 0x0\n")

    def test_waits_are_told_apart(self):
        self.assertEqual(hangguard.fs_wait({"wchan": "request_wait_answer"}), "fuse")
        self.assertEqual(hangguard.fs_wait({"wchan": "rpc_wait_bit_killable"}), "nfs")
        self.assertIsNone(hangguard.fs_wait({"wchan": "fuse_dev_do_read"}), "el demonio esperando peticiones")
        self.assertIsNone(hangguard.fs_wait({"wchan": "futex_wait_queue"}), "un hilo ocioso")
        self.assertIsNone(hangguard.fs_wait({"wchan": "do_select"}))

    def test_a_thread_stuck_on_a_users_fuse_is_freed_by_aborting_the_connection(self):
        release, started = threading.Event(), threading.Event()
        target = os.path.join(self.point, "secret")

        def victim():
            started.set()
            release.wait(30)
        t = threading.Thread(target=victim, name="arx-exec", daemon=True)
        t.start()
        self.addCleanup(release.set)
        started.wait(5)
        self.fake_task(t.native_id, "request_wait_answer", mnt_id=101)   # el read sobre un fichero del FUSE de eve
        self.assertEqual(hangguard.scan(), [], "la primera vez solo se apunta")
        time.sleep(0.3)
        found = hangguard.scan()
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f["kind"], f["sev"]), ("sensor_hung", "high"))
        self.assertEqual(f["target"]["mount"], self.point)
        self.assertTrue(f["target"]["aborted"])
        with open(self.abort_file) as fh:
            self.assertEqual(fh.read(), "1", "fusectl abort")
        self.assertIsNotNone(fusefence.risky(target), "y queda fuera")
        self.assertEqual(hangguard.scan(), [], "una vez por episodio")
        self.assertIn(self.point, open(hangguard.LEDGER).read())

    def test_a_roots_fuse_is_not_aborted_and_the_guard_does_not_exit_for_it(self):
        release, started = threading.Event(), threading.Event()

        def victim():
            started.set()
            release.wait(30)
        t = threading.Thread(target=victim, name="arx-ports", daemon=True)
        t.start()
        self.addCleanup(release.set)
        started.wait(5)
        self.fake_task(t.native_id, "request_wait_answer", mnt_id=102)   # lxcfs, de root
        hangguard.scan()
        time.sleep(0.3)
        with mock.patch.object(hangguard, "RESTART_S", 0.0), mock.patch.object(os, "_exit") as exit_:
            found = hangguard.scan()
        self.assertEqual(len(found), 1)
        self.assertFalse(found[0]["target"]["aborted"], "lxcfs es de root: no se aborta al minuto")
        exit_.assert_not_called()   # una espera FUSE no la corta ni el reinicio: no se sale
        # revisión L4 ronda 2 (N6): nunca se aborta (es del sistema), pero ya no se vuelve a leer
        self.assertIsNotNone(fusefence.risky("/var/lib/lxcfs/proc/meminfo"), "de root y colgado: no se lee más")
        os.makedirs(os.path.join(self.d, "fusectl", "64"), exist_ok=True)
        with open(os.path.join(self.d, "fusectl", "64", "waiting"), "w") as f:
            f.write("1\n")
        open(os.path.join(self.d, "fusectl", "64", "abort"), "w").close()
        hangguard._seen.clear()
        found = hangguard.scan()
        self.assertFalse(any(f["target"]["aborted"] for f in found), "ni pasado mucho tiempo")
        with open(os.path.join(self.d, "fusectl", "64", "abort")) as f:
            self.assertEqual(f.read(), "")

    def test_python_locals_never_decide_what_is_aborted(self):
        """Revisión L4 (A1): la variable `path` de una función no dice en qué espera el hilo; la llamada al sistema sí."""
        release, started = threading.Event(), threading.Event()

        def victim(path=os.path.join(self.point, "decoy")):   # apunta al FUSE de eve, pero el hilo espera en «/»
            started.set()
            release.wait(30)
        t = threading.Thread(target=victim, name="arx-x", daemon=True)
        t.start()
        self.addCleanup(release.set)
        started.wait(5)
        self.fake_task(t.native_id, "io_schedule", mnt_id=22)
        hangguard.scan()
        time.sleep(0.3)
        found = hangguard.scan()
        self.assertEqual(found[0]["target"]["mount"], "/")
        self.assertFalse(found[0]["target"]["aborted"])
        with open(self.abort_file) as fh:
            self.assertEqual(fh.read(), "")

    def test_a_slow_local_disk_is_never_left_unread_nor_restarts_the_guard(self):
        """Una E/S lenta del disco local (o saturada a propósito) no puede dejar a Arx sin leer «/»: solo se avisa."""
        release, started = threading.Event(), threading.Event()

        def victim():
            started.set()
            release.wait(30)
        t = threading.Thread(target=victim, name="arx-journal", daemon=True)
        t.start()
        self.addCleanup(release.set)
        started.wait(5)
        self.fake_task(t.native_id, "io_schedule", mnt_id=22)   # el disco de «/»
        hangguard.scan()
        time.sleep(0.3)
        with mock.patch.object(hangguard, "RESTART_S", 0.0), mock.patch.object(os, "_exit") as exit_:
            found = hangguard.scan()
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["sev"], "med")
        self.assertIsNone(fusefence.risky("/var/log/syslog"), "la raíz se sigue leyendo")
        self.assertFalse(found[0]["target"]["aborted"])
        exit_.assert_not_called()

    def test_a_dead_nfs_is_left_out_and_a_long_wait_restarts_the_guard(self):
        self.mountinfo(ROOT_LINE, "110 22 0:70 / /srv/nfs rw,relatime - nfs4 10.0.0.5:/export rw,vers=4.2,hard")
        release, started = threading.Event(), threading.Event()

        def victim():
            started.set()
            release.wait(30)
        t = threading.Thread(target=victim, name="arx-integrity", daemon=True)
        t.start()
        self.addCleanup(release.set)
        started.wait(5)
        self.fake_task(t.native_id, "rpc_wait_bit_killable", mnt_id=110)
        hangguard.scan()
        time.sleep(0.3)
        restarts = []
        with mock.patch.object(hangguard, "RESTART_S", 0.0), \
                mock.patch.object(hangguard, "_restart", lambda *a, **k: restarts.append(a[1])):
            found = hangguard.scan()
        self.assertEqual((len(found), found[0]["sev"]), (1, "high"))
        self.assertIsNotNone(fusefence.risky("/srv/nfs/data/y"), "el NFS caído queda fuera")
        self.assertEqual(restarts, ["nfs"], "una espera de red la corta una señal fatal: reinicio ordenado")

    def test_after_a_restart_what_hung_arx_stays_out(self):
        self.mountinfo(ROOT_LINE, "110 22 0:70 / /srv/nfs rw,relatime - nfs4 10.0.0.5:/export rw,vers=4.2,hard")
        hangguard._ledger("/srv/nfs", "nfs", "/srv/nfs/x")
        fusefence._hung.clear()
        self.assertIsNone(fusefence.risky("/srv/nfs/x"))
        hangguard.load_ledger()
        self.assertIsNotNone(fusefence.risky("/srv/nfs/x"))


class SaysItAtOnce(unittest.TestCase):
    """Revisión L4 (M7): hangguard lo dice por sí mismo, sin esperar al barrido (que puede ser lo colgado)."""

    def test_journal_systemd_and_the_record(self):
        import io
        import socket
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "notify")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(path)
        self.addCleanup(srv.close)
        recorded = []
        from arx.modules import response
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": path}), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(response, "record", side_effect=recorded.append):
            hangguard._emit({"kind": "sensor_hung", "sev": "high", "detail": "colgado en /srv/x", "target": {}})
            for t in [t for t in threading.enumerate() if t.name == "arx-hangguard-rec"]:
                t.join(5)
        self.assertTrue(err.getvalue().startswith("<2>arx hangguard: colgado en /srv/x"))
        srv.settimeout(2)
        self.assertEqual(srv.recv(512), "STATUS=colgado en /srv/x".encode())
        self.assertEqual(recorded[0]["kind"], "sensor_hung")


class TheUnitLetsItAbort(unittest.TestCase):
    def test_fusectl_is_writable_inside_the_service(self):
        """Revisión L4 ronda 2 (N2): ReadOnlyPaths=/sys dejaba /sys/fs/fuse/connections en solo lectura dentro del
        servicio, y abortar la conexión FUSE de una cuenta fallaba en producción."""
        from arx.modules import service
        text = service.unit_text("/usr/bin/arx guard")
        rw = " ".join(line.split("=", 1)[1] for line in text.splitlines() if line.startswith("ReadWritePaths="))
        self.assertIn("-/sys/fs/fuse/connections", rw.split())


if __name__ == "__main__":
    unittest.main()
