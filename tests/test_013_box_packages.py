"""0.1.3 (B57) · lo que trae un paquete dentro de un contenedor de sistema y el motor del nodo que se actualiza: qué se reconoce
y qué se sigue tratando como cualquier otro.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (baseline, boxpkg, containers, engineup, fusefence, intrusion, kshield, pkgtx,  # noqa: E402
                         procsig, provenance, response, sensors, webworkers, workwin)
from arx.modules.response import policy  # noqa: E402

LOAD_FINDINGS = response.load_findings      # la de verdad: las pruebas del motor ponen otra en su sitio
BOX = {"runtime": "lxc", "id": "web1", "cgroup": "lxc.payload.web1"}


class InABox(unittest.TestCase):
    """Un contenedor de mentira: /proc/7 con su raíz, su mapa de cuentas y sus paquetes."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.uid = os.getuid() or 100000
        self.root = f"{self.d}/7/root"
        self.patch(containers, "PROC_ROOT", self.d)
        self.patch(containers, "instance", lambda name: {"image": "debian/trixie"})
        self.patch(containers, "own_root", lambda: "")
        self.patch(containers, "verify", lambda pid, box, *a: box)
        self.patch(procsig, "birth_of", lambda pid: 70)
        self.patch(boxpkg, "_is_account", lambda uid: False)
        self.patch(pkgtx, "judge", lambda ev, checker=None: ("unexplained", None))
        self.put("../ns/x")
        os.symlink("user:[2]", f"{self.d}/7/ns/user")
        os.makedirs(f"{self.d}/self/ns")
        os.symlink("user:[1]", f"{self.d}/self/ns/user")
        self.put("../cgroup", "0::/lxc.payload.web1/init.scope\n")
        self.put("../uid_map", f"         0 {self.uid}      65536\n")
        self.put("../mountinfo", "29 1 0:59 /x / rw - btrfs /dev/loop0 rw\n")

    def patch(self, where, name, new):
        p = mock.patch.object(where, name, new)
        p.start()
        self.addCleanup(p.stop)

    def put(self, name, text="x", root=None):
        path = os.path.normpath(f"{root or self.root}/{name}")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        if not os.getuid():
            os.chown(path, self.uid, self.uid)
        return path

    def package(self, name, *files, digest=None):
        info = "var/lib/dpkg/info"
        self.put(f"{info}/{name}.list", "/.\n" + "".join(f"/{f}\n" for f in files))
        self.put(f"{info}/{name}.md5sums", "".join(
            f"{digest or hashlib.md5(open(f'{self.root}/{f}', 'rb').read()).hexdigest()}  {f}\n" for f in files))


class SetIdInABox(InABox):
    def event(self, path, name="(null)", uid=None, mode="9ed", ago=0.0, exe="/usr/bin/dpkg", dev="00:3b"):
        at, st = time.time() - ago, os.stat(path)
        shown = name if name == "(null)" else f'"{name}"'
        return [f'type=SYSCALL msg=audit({at:.3f}:7): arch=c00000b7 syscall=52 success=yes exit=0 a0=8 a1={mode} a2=0 a3=0 '
                f'items=1 ppid=1 pid=4242 auid=4294967295 uid={self.uid if uid is None else uid} gid=0 euid=0 '
                f'comm="x" exe="{exe}" key="arx_privbit"',
                f'type=PATH msg=audit({at:.3f}:7): item=0 name={shown} inode={st.st_ino} dev={dev} mode=0100755 '
                f'ouid=0 ogid=0 nametype=NORMAL']

    def read(self, ev):
        return sensors.read_privbit_events([ev], {"suid": set(), "sgid": set()})

    def test_the_one_a_package_of_the_container_brings(self):
        path = self.put("usr/bin/crontab")
        self.package("cron", "usr/bin/crontab")
        self.assertEqual(self.read(self.event(path)), [])                                  # por su inodo
        self.assertEqual(self.read(self.event(path, "/usr/bin/crontab.dpkg-new")), [])     # con el nombre de antes
        self.assertEqual(self.read(self.event(path, exe="/opt/other")), [])                # el programa no cuenta

    def test_another_one_of_the_container_is_said_with_its_container(self):
        path = self.put("opt/tool")
        self.package("cron")
        f, = self.read(self.event(path, "/opt/tool", ago=300))
        self.assertEqual((f["kind"], f["sev"], f["container"]["name"], f["target"]["inner"]),
                         ("suid_new", "med", "web1", "/opt/tool"))
        self.assertIn("web1", f["detail"])
        self.assertNotIn("path", f["target"])
        self.assertNotIn("set", f)
        self.assertEqual(policy.classify(f)["tier"], 0)
        many = [{**f, "target": {**f["target"], "inner": f"/opt/{i}"}} for i in range(sensors.MAX_EVENTS + 2)]
        self.assertEqual(sensors._summed_up(many)[-1]["target"]["paths"][0][:5], "web1:")

    def test_with_other_content_it_is_not_the_packages(self):
        path = self.put("usr/bin/crontab")
        self.package("cron", "usr/bin/crontab", digest="0" * 32)
        self.assertEqual([f["sev"] for f in self.read(self.event(path, "/usr/bin/crontab", ago=300))], ["med"])

    def test_it_waits_for_the_package_to_be_written_down(self):
        path = self.put("usr/bin/crontab")
        ev = self.event(path, ago=0.01)
        self.assertEqual(boxpkg.set_id_in_box(ev), {"wait": True})
        self.patch(sensors, "_audit_new", lambda key: [ev])
        with mock.patch.dict(sensors._audit_pending, {}, clear=True), mock.patch.object(baseline, "load", lambda: {}):
            self.assertEqual(sensors.read_privbit_events(), [])
            self.assertEqual(sensors._audit_pending[sensors.PRIVBIT_KEY], [ev])

    def as_always(self, ev):
        self.assertIsNone(boxpkg.set_id_in_box(ev))
        self.assertEqual([f["sev"] for f in self.read(ev)], ["crit"])

    def test_a_file_of_this_host_is_as_always(self):
        path = self.put("usr/bin/crontab")
        self.package("cron", "usr/bin/crontab")
        outside = self.put("tool", root=f"{self.d}/host")
        self.as_always(self.event(path, uid=0))                              # el root de aquí
        self.as_always(self.event(path, uid=self.uid + 5))                   # otra cuenta de dentro, no su root
        self.as_always(self.event(path, dev="00:1f"))                        # otro sistema de ficheros
        self.as_always(self.event(outside, outside, ago=300))                # no está en la raíz del contenedor
        with mock.patch.object(boxpkg, "_is_account", lambda uid: True):     # esa cuenta existe aquí
            self.as_always(self.event(path))
        with mock.patch.object(containers, "verify", lambda pid, box, *a: {**box, "rootless": True}):
            self.as_always(self.event(path))

    def test_a_shared_folder_is_as_always(self):
        path = self.put("srv/share/tool")
        self.patch(fusefence, "mnt_id", lambda fd, proc=None: os.fstat(fd).st_ino)     # cada uno en su montaje
        self.as_always(self.event(path, "/srv/share/tool", ago=300))

    def test_with_the_accounts_of_this_host_it_is_as_always(self):
        path = self.put("usr/bin/crontab")
        self.package("cron", "usr/bin/crontab")
        os.unlink(f"{self.d}/7/ns/user")
        os.symlink("user:[1]", f"{self.d}/7/ns/user")
        self.as_always(self.event(path))


class TheProgramOfAUnit(InABox):
    EXE = "/usr/sbin/nginx"

    def setUp(self):
        super().setUp()
        self.file = self.put(self.EXE[1:])
        self.package("nginx", self.EXE[1:])
        self.put("../cgroup", "0::/lxc.payload.web1/system.slice/nginx.service\n")
        self.unit = "usr/lib/systemd/system/nginx.service"
        self.put(self.unit, "[Service]\nExecStartPre=/usr/sbin/nginx -t\nExecStart=/usr/sbin/nginx -g 'daemon on;'\n")
        self.patch(fusefence, "stat_proc_exe", lambda pid: os.stat(self.file))
        self.patch(provenance, "_exe", lambda pid: self.EXE)
        self.patch(provenance, "_ppid", lambda pid: 7)
        self.patch(provenance, "_user_of", lambda pid: None)
        self.patch(provenance, "_from_web_server", lambda pid: False)
        self.patch(provenance, "_login_user", lambda pid: None)

    def harm(self, exe=EXE, boxed=True):
        return provenance.harm_signals(exe, [7], {}, {7: 70}, boxed=boxed)

    def test_the_program_of_its_unit_from_its_package(self):
        self.assertEqual(boxpkg.runs_its_unit(7, self.EXE), "nginx.service")
        self.assertEqual(self.harm(), [])

    def test_the_other_signals_stay(self):
        self.assertEqual(len(self.harm("/tmp/nginx")), 2)

    def test_what_is_not_proven_stays_as_it_was(self):
        def no(why):
            with self.subTest(why):
                self.assertIsNone(boxpkg.runs_its_unit(7, self.EXE))
                self.assertEqual(len(self.harm()), 1)
        self.assertEqual(len(self.harm(boxed=False)) >= 1, True)
        self.put("etc/systemd/system/nginx.service.d/a.conf", "[Service]\nExecStart=\nExecStart=/opt/x\n")
        no("un añadido cambia el programa")
        shutil.rmtree(f"{self.root}/etc")
        self.put("etc/systemd/system/nginx.service", "[Service]\nExecStart=/opt/x\n")
        no("la unidad arranca otro")
        shutil.rmtree(f"{self.root}/etc")
        self.put("../cgroup", "0::/lxc.payload.web1/system.slice/other.service\n")
        no("corre en otra unidad")
        self.put("../cgroup", "0::/lxc.payload.web1/user.slice/session-1.scope\n")
        no("corre en una sesión")
        self.put("../cgroup", "0::/lxc.payload.web1/system.slice/nginx.service\n")
        self.assertIsNotNone(boxpkg.runs_its_unit(7, self.EXE))
        self.package("nginx", self.EXE[1:], digest="0" * 32)
        no("su huella no es la del paquete")
        shutil.rmtree(f"{self.root}/var")
        no("ningún paquete lo trae")

    def test_a_link_does_not_leave_the_container(self):
        outside = self.put("host/usr/sbin/nginx", root=self.d)
        os.unlink(self.file)
        os.symlink(outside, self.file)
        self.assertIsNone(boxpkg._open(7, self.EXE))
        self.patch(fusefence, "stat_proc_exe", lambda pid: os.stat(outside))
        self.assertIsNone(boxpkg.runs_its_unit(7, self.EXE))

    def test_an_interpreter_says_nothing(self):
        self.assertIsNone(boxpkg.runs_its_unit(7, "/usr/bin/python3.13"))
        self.assertIsNone(boxpkg.runs_its_unit(7, "/bin/sh"))


class TheEngineWasUpdated(unittest.TestCase):
    OLD, NEW = "a" * 64, "b" * 64

    def session(self, service):
        """La ficha que logind escribe de esa sesión, leída por la función de verdad."""
        webworkers._sessions.clear()
        with open(f"{self.d}/sessions/4", "w") as f:
            f.write(f"UID=1000\nCLASS=user\nSERVICE={service}\n")

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        data = f"{self.d}/data"
        self.wrapper, self.exe, self.old = f"{self.d}/bin/k3s", f"{data}/{self.NEW}/bin/k3s", f"{data}/{self.OLD}/bin/k3s"
        os.makedirs(os.path.dirname(self.wrapper))
        os.makedirs(f"{self.d}/sessions")
        self.session("sshd")
        with open(self.wrapper, "w") as f:
            f.write(f"elf {self.NEW}.tar.zst")
        os.makedirs(f"{data}/tmp/bin")
        with open(f"{data}/tmp/bin/k3s", "w") as f:
            f.write("engine")
        os.makedirs(f"{data}/tmp/bin/aux")
        for name in ("pigz", "runc", "aux/mount"):
            with open(f"{data}/tmp/bin/{name}", "w") as f:
                f.write(name)
            os.chmod(f"{data}/tmp/bin/{name}", 0o755)
        self.addCleanup(engineup.forget_seen)
        os.rename(f"{data}/tmp", f"{data}/{self.NEW}")
        os.chmod(f"{data}/{self.NEW}", 0o755)
        st = os.stat(self.wrapper)
        self.wrote = [{"at": st.st_ctime, "exe": "/usr/bin/mv", "uid": "0", "auid": "1000", "ses": "4", "ino": str(st.st_ino)}]
        self.windows, self.known, self.main = [], {}, (("k3s.service", self.wrapper))
        self.engines(k3s=(data, r"[0-9a-f]{64}", "bin/k3s", 600.0))
        for where, name, new in (
                (engineup, "_main_of", lambda exe, pids: self.main), (kshield, "engine_owned", lambda p: frozenset(p)),
                (kshield, "_trusted_chain", lambda p: True), (sensors, "poll_writers", lambda: None),
                (sensors, "authors_of", lambda p, since=None: self.wrote if p == self.wrapper else []),
                (baseline, "load", lambda: {"sets": {"executables": [self.old]}}),
                (response, "load_findings", lambda: self.known), (response, "_pids_for_exe", lambda e, births=None: [77]),
                (workwin, "windows", lambda: self.windows), (workwin, "_unix_user", lambda uid: "ana"),
                (webworkers, "LOGIND_SESSIONS", f"{self.d}/sessions"), (webworkers, "_SESSIONS_OWNER", os.getuid()),
                (intrusion, "privilege", lambda user: "admin"), (provenance, "harm_signals", lambda *a, **k: []),
                (provenance, "verify_file", lambda exe: {"verified": False, "reason": "sin paquete"}),
                (policy, "_package_manager_running", lambda: False)):
            p = mock.patch.object(where, name, new)
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import exeid
        p = mock.patch.object(exeid, "another", lambda pid, exe: False)
        p.start()
        self.addCleanup(p.stop)

    def engines(self, **table):
        p = mock.patch.dict(engineup.ENGINES, table)
        p.start()
        self.addCleanup(p.stop)

    def judge(self, exe=None):
        f = provenance.enrich({"kind": "executables", "sev": "low", "detail": "nuevo", "why": "w", "set": "executables",
                               "item": exe or self.exe, "target": {"exe": exe or self.exe}})
        return f, policy.classify(f)

    def kept(self):
        f, plan = self.judge()
        self.assertEqual((f["sev"], plan["tier"], plan.get("confine")), ("high", 0, None))
        return f

    def cut(self, why):
        with self.subTest(why):
            f, plan = self.judge()
            self.assertNotIn("engine_update", f)
            self.assertEqual((plan["tier"], plan["confine"]), (1, True))

    def test_from_the_session_of_an_administrator(self):
        f = self.kept()
        self.assertIn("k3s.service", f["detail"])
        self.assertIn("ana", f["why"])
        self.assertIn("arx accept", f["why"])

    def test_the_version_before_may_be_one_nobody_accepted_yet(self):
        from arx.modules import rootpast
        with mock.patch.object(baseline, "load", lambda: {"sets": {"executables": []}}):
            with mock.patch.object(rootpast, "pending_paths", lambda: {self.old}):
                self.kept()
            with mock.patch.object(rootpast, "pending_paths", lambda: set()):
                self.cut("nunca corrió aquí")
                self.known = {"x": {"engine_update": {"exe": self.old, "ident": [1, 2, 3]}}}
                self.kept()

    def test_a_program_too_long_to_read_and_one_with_a_real_sign(self):
        from arx.i18n import tr
        flagged = tr("static analysis flagged it")
        for hits, harm, kept in ((["analysis-budget"], [flagged], True), (["analysis-budget"], [flagged, "otra"], False),
                                 (["miner"], [flagged], False), (["analysis-budget", "miner"], [flagged], False)):
            with self.subTest(hits=hits, harm=harm), mock.patch.object(provenance, "harm_signals", lambda *a, **k: list(harm)):
                f = provenance.enrich({"kind": "executables", "sev": "med", "detail": "nuevo", "why": "w", "set": "executables",
                                       "item": self.exe, "target": {"exe": self.exe},
                                       "sandbox": {"verdict": "suspicious", "hits": [{"rule": h} for h in hits]}})
                self.assertEqual("engine_update" in f, kept)
                self.assertEqual(policy.classify(f)["tier"], 0 if kept else 1)
                self.assertEqual(f["sev"], "high")
                self.assertEqual(bool(f["harm"]), not kept)

    def test_from_a_work_window(self):
        self.session("cron")
        at = self.wrote[0]["at"]
        win = {"id": "w1", "loginuid": 1000, "ses": 4, "since": at - 60, "until": at + 60, "scope": {}}
        self.windows = [win]
        self.assertIn("w1", self.kept()["why"])
        for why, other in (("de otra sesión", {"ses": 5}), ("abierta después", {"since": at + 1}),
                           ("cerrada antes", {"until": at - 1}), ("no incluye el fichero", {"scope": {"paths": ["/etc"]}})):
            self.windows = [{**win, **other}]
            self.cut(why)
        self.windows = None
        self.cut("el gate no contesta")

    def test_it_is_remembered_for_that_same_file(self):
        self.known = {"x": {"engine_update": self.kept()["engine_update"]}}
        self.wrote = []
        self.session("cron")
        self.kept()
        before = os.stat(self.exe).st_ctime_ns
        while os.stat(self.exe).st_ctime_ns == before:     # el reloj de los ficheros avanza a saltos de milisegundos
            os.chmod(self.exe, 0o700)
        self.cut("el fichero cambió después")

    def test_the_device_number_changes_in_a_reboot(self):
        """Solo el número de dispositivo: sigue siendo el mismo fichero para el motor, sus programas y lo aceptado."""
        from arx.modules import rootpast
        up = self.kept()["engine_update"]
        self.known, self.wrote = {"x": {"engine_update": up}}, []
        self.session("cron")
        real, kept = os.lstat, {}

        def moved(path, *a, **k):
            st = real(path, *a, **k)
            return types.SimpleNamespace(**{n: getattr(st, n) for n in dir(st) if n.startswith("st_")} | {"st_dev": st.st_dev + 1})
        engineup.forget_seen()
        with mock.patch.object(os, "lstat", moved):
            self.assertNotEqual(os.lstat(self.exe).st_dev, real(self.exe).st_dev)
            self.assertEqual(self.kept()["engine_update"], up)
            part = f"{os.path.dirname(self.exe)}/runc"
            with mock.patch.object(engineup, "_unit", lambda pid: up["unit"]):
                engineup.saw(part, 77)
                self.assertEqual(engineup.part_of(part, []), up)
            with mock.patch.object(rootpast, "load", lambda: dict(kept)), \
                    mock.patch.object(rootpast.config, "write_json", lambda path, st: kept.update(st)):
                rootpast.accept_with_engine(up["parts"])
        self.assertEqual(set(kept["updated"]), set(up["parts"]))

    def test_who_wrote_it_is_not_proven(self):
        mine = self.wrote[0]
        self.session("cron")
        self.cut("la sesión no es de una persona")
        self.session("sshd")
        for why, wrote in (("nadie lo vio", []), ("un servicio", [{**mine, "auid": "4294967295", "ses": "4294967295"}]),
                           ("un contenedor", [{**mine, "box": "c1"}]), ("otra sesión también", [{**mine, "ses": "9"}, mine]),
                           ("hubo cambios después", [{**mine, "at": mine["at"] - 100}]),
                           ("lo apuntado es de otro fichero", [{**mine, "ino": "1"}])):
            self.wrote = wrote
            self.cut(why)
        self.wrote = [mine]
        with mock.patch.object(intrusion, "privilege", lambda user: "user"):
            self.cut("una cuenta que no administra")

    def test_it_is_not_the_engine(self):
        main, self.main = self.main, None
        self.cut("no es el proceso principal de una unidad")
        self.main = ("k3s.service", "/opt/other")
        self.cut("la unidad arranca otro programa")
        self.main = main
        with mock.patch.object(kshield, "engine_owned", lambda p: frozenset()):
            self.cut("no es de un motor en marcha")
        with mock.patch.object(baseline, "load", lambda: {"sets": {"executables": ["/usr/bin/x"]}}):
            self.cut("el motor no corría aquí antes")
        with mock.patch.object(engineup, "_names", lambda *a: False):
            self.cut("no salió de ese envoltorio")
        with mock.patch.dict(engineup.ENGINES, k3s=(*engineup.ENGINES["k3s"][:3], -1)):
            self.cut("salió mucho después")

    def test_changed_after_it_was_unpacked(self):
        time.sleep(0.02)
        with open(self.exe, "a") as f:
            f.write("more")
        self.cut("cambió después de salir")


class WhatCameWithTheEngine(TheEngineWasUpdated):
    """Los programas que el motor sacó con su versión nueva."""

    def setUp(self):
        super().setUp()
        self.bin = os.path.dirname(self.exe)
        self.pigz, self.unit = f"{self.bin}/pigz", ("system.slice/k3s.service", "k3s.service")
        p = mock.patch.object(provenance, "unit_of", lambda pid: self.unit)
        p.start()
        self.addCleanup(p.stop)

    def part(self, path=None, unit="k3s.service"):
        engineup.forget_seen()
        self.unit = (f"system.slice/{unit}", unit) if unit else None
        engineup.saw(path or self.pigz, 77)
        return self.judge(path or self.pigz)

    def alone(self, why, path=None, unit="k3s.service"):
        with self.subTest(why):
            f, plan = self.part(path, unit)
            self.assertNotIn("engine_part", f)
            self.assertEqual((plan["tier"], plan["confine"]), (1, True))
            self.assertEqual(engineup.one_alert([f]), [f])

    def test_they_go_in_the_alert_of_the_engine(self):
        engine = self.kept()
        self.assertIn(": 3", engine["detail"])
        parts = []
        for name in ("pigz", "runc", "aux/mount"):
            f, plan = self.part(f"{self.bin}/{name}")
            self.assertEqual((f["engine_part"], plan["tier"], plan.get("confine")), (self.exe, 0, None))
            parts.append(f)
        other = {"kind": "ports"}
        self.assertEqual(engineup.one_alert([*parts, engine, other]), [engine, other])
        self.assertEqual(engineup.one_alert(parts), parts)             # sin el aviso del motor no se callan
        self.known = {"x": engine}
        self.assertEqual(engineup.one_alert(parts), [])

    def test_accepting_the_engine_accepts_them_as_they_are(self):
        from arx.modules import rootpast
        kept = {}
        with mock.patch.object(rootpast, "load", lambda: dict(kept)), \
                mock.patch.object(rootpast.config, "write_json", lambda path, st: kept.update(st)):
            rootpast.accept_with_engine(self.kept()["engine_update"]["parts"])
            self.assertEqual(rootpast.came_with_engine([self.pigz, self.exe]), {self.pigz})
            time.sleep(0.02)
            os.chmod(self.pigz, 0o755)
            self.assertEqual(rootpast.came_with_engine([self.pigz]), set())

    def test_accepting_the_engine_leaves_what_is_not_only_its_update(self):
        """Uno con señales propias y otro que cambió después del aviso conservan el suyo y lo que los contiene."""
        from arx.i18n import tr
        from arx.modules import rootpast
        from arx.modules.response import blocking, decide, findings_store, policy, tier2
        runc, mount = f"{self.bin}/runc", f"{self.bin}/aux/mount"
        with mock.patch.dict(os.environ, ARX_STATE_DIR=f"{self.d}/state", ARX_CONFIG_DIR=f"{self.d}/config"), \
                mock.patch.object(response, "load_findings", LOAD_FINDINGS):
            os.makedirs(f"{self.d}/state")
            os.makedirs(f"{self.d}/config")
            engine = self.kept()
            fps = {}
            unread = {"sandbox": {"hits": [{"rule": "analysis-budget"}]}}     # no dio tiempo a leerlo: no es una señal
            for path, harm in ((self.exe, []), (self.pigz, ["señal"]), (runc, []), (mount, [tr("static analysis flagged it")])):
                f = {"kind": "executables", "sev": "high", "detail": path, "set": "executables", "item": path,
                     "target": {"exe": path}, "harm": harm, **({"engine_update": engine["engine_update"]} if path == self.exe else {}),
                     **(unread if path == mount else {})}
                decide.handle(f)
                decide.handle({**f, "harm": []})       # el barrido siguiente ya no ve la señal
                fps[path] = policy.fingerprint(f)
            blocking._save_blocks([{"fp": fps[p], "kind": "net", "item": p, "expires_at": "2999-01-01T00:00:00+00:00"}
                                   for p in (self.pigz, runc, mount)])
            time.sleep(0.02)
            with open(runc, "a") as f:
                f.write("more")
            with mock.patch.object(baseline, "accept", return_value=True):
                self.assertTrue(tier2.accept(fps[self.exe]))
            left = {fps[self.pigz], fps[runc]}
            self.assertEqual(set(findings_store.load_findings()), left)
            self.assertEqual({b["fp"] for b in blocking._load_blocks()}, left)
            self.assertEqual(rootpast.came_with_engine([self.pigz, runc, mount]), {mount})

    def test_runc_already_in_the_cgroup_of_the_container(self):
        runc, scope = f"{self.bin}/runc", ("kubepods.slice/cri-containerd-x.scope", "cri-containerd-x.scope")
        service = ("system.slice/k3s.service", "k3s.service")
        self.kept()
        for parent, part in ((service, True), (scope, False), (None, False)):   # el motor, el propio contenedor, nadie
            units = {77: scope, 70: parent}
            with mock.patch.object(provenance, "unit_of", units.get), mock.patch.object(provenance, "_ppid", lambda pid: 70), \
                    mock.patch.object(containers, "of_process", lambda pid: {"id": "x"} if pid == 77 else None):
                engineup.forget_seen()
                engineup.saw(runc, 77)
                self.unit = service
                self.assertEqual("engine_part" in self.judge(runc)[0], part)

    def test_one_that_ended_before_its_unit_was_read(self):
        self.kept()
        gone, real = 4_194_399, os.path.exists
        for alive, part in ((False, True), (True, False)):      # acabó: no dice nada; sigue vivo y fuera de todo servicio: sí
            engineup.forget_seen()
            engineup.saw(self.pigz, 77)
            with mock.patch.object(provenance, "unit_of", lambda pid: None), \
                    mock.patch.object(os.path, "exists", lambda p, a=alive: a if p == f"/proc/{gone}" else real(p)):
                engineup.saw(self.pigz, gone)
            self.assertEqual("engine_part" in self.judge(self.pigz)[0], part, alive)

    def test_what_is_not_part_of_it(self):
        self.alone("desde otra unidad", unit="other.service")
        self.alone("desde una sesión", unit=None)
        engineup.forget_seen()
        self.assertNotIn("engine_part", self.judge(self.pigz)[0])       # nadie lo vio correr
        engineup.saw(self.pigz, 77)
        self.unit = ("system.slice/other.service", "other.service")
        engineup.saw(self.pigz, 78)
        self.assertNotIn("engine_part", self.judge(self.pigz)[0])       # y además desde fuera
        other = f"{self.d}/data/{'c' * 64}/bin/pigz"
        os.makedirs(os.path.dirname(other))
        shutil.copy2(self.pigz, other)
        self.alone("de otra versión", other)
        with mock.patch.object(intrusion, "privilege", lambda user: "user"):
            self.alone("el motor no está probado")
        with mock.patch.object(kshield, "_trusted_chain", lambda p: p != self.pigz):
            self.alone("otra cuenta puede cambiarlo")

    def test_added_changed_or_linked_out_afterwards(self):
        time.sleep(0.02)
        added, link, out = f"{self.bin}/added", f"{self.bin}/link", f"{self.d}/tool"
        shutil.copy2(self.pigz, added)
        shutil.copy2(self.pigz, out)
        os.symlink(out, link)
        self.alone("añadido", added)
        self.alone("enlace que sale", link)
        self.alone("adonde lleva el enlace", out)
        self.known = {"x": {"engine_update": self.kept()["engine_update"]}}
        with open(self.pigz, "a") as f:
            f.write("more")
        self.alone("cambiado, también con el motor ya probado")


class Rke2WasUpdated(WhatCameWithTheEngine):
    """rke2 la saca de una imagen: el aviso lo lleva su containerd."""

    def setUp(self):
        super().setUp()
        data, new = f"{self.d}/rke2", f"v1.33.6-rke2r1-{'b' * 12}"
        self.engines(rke2=(data, *engineup.ENGINES["rke2"][1:]))
        self.old, self.wrapper = f"{data}/v1.33.5-rke2r1-{'a' * 12}/bin/containerd", f"{self.d}/bin/rke2"
        with open(self.wrapper, "w") as f:
            f.write("elf rke2-runtime:v1.33.6-rke2r1")
        shutil.copytree(f"{self.d}/data/{self.NEW}", f"{data}/{new}")
        self.exe, self.bin = f"{data}/{new}/bin/containerd", f"{data}/{new}/bin"
        os.rename(f"{self.bin}/k3s", self.exe)
        self.pigz = f"{self.bin}/pigz"
        os.makedirs(f"{data}/{new}/charts")
        st = os.stat(self.wrapper)
        self.wrote = [{**self.wrote[0], "at": st.st_ctime, "ino": str(st.st_ino)}]
        self.main = ("k3s.service", self.wrapper)

    def test_it_is_not_the_engine(self):
        self.kept()
        with open(self.wrapper, "w") as f:
            f.write("elf rke2-runtime:v1.33.7-rke2r1")
        self.wrote[0]["at"] = os.stat(self.wrapper).st_ctime
        self.cut("la carpeta es de otra versión")


class TheProcessOfTheEngine(unittest.TestCase):
    """El del aviso es el principal de su unidad (k3s), o lo lanzó el principal y ese corre el programa de la unidad (rke2)."""

    def test_the_main_one_or_the_one_it_started(self):
        from types import SimpleNamespace

        from arx import sdbus
        with tempfile.TemporaryDirectory() as d:
            exe, wrapper = f"{d}/containerd", f"{d}/rke2"
            for p in (exe, wrapper):
                open(p, "w").close()
            runs, parent, unit = {5: wrapper, 6: exe}, {6: 5}, {5: ("u", "rke2-server.service"), 6: ("u", "rke2-server.service")}
            show = {"MainPID": "5", "ExecStart": f"{{ path={wrapper} ; argv[]={wrapper} server ; ignore_errors=no }}"}
            with mock.patch.object(sdbus, "show", lambda u, props: show), \
                    mock.patch.object(provenance, "unit_of", unit.get), mock.patch.object(provenance, "_ppid", parent.get), \
                    mock.patch.object(fusefence, "stat_proc_exe", lambda pid: SimpleNamespace(
                        st_dev=os.stat(runs[pid]).st_dev, st_ino=os.stat(runs[pid]).st_ino)):
                self.assertEqual(engineup._main_of(exe, [6]), ("rke2-server.service", wrapper))
                self.assertEqual(engineup._main_of(wrapper, [5]), ("rke2-server.service", wrapper))
                parent[6] = 1
                self.assertIsNone(engineup._main_of(exe, [6]))
                parent[6] = 5
                runs[5] = exe
                self.assertIsNone(engineup._main_of(exe, [6]))
                runs[5], unit[5] = wrapper, ("v", "other.service")
                self.assertIsNone(engineup._main_of(exe, [6]))


class RpmAndApk(InABox):
    """Lo mismo con las bases de rpm y de apk de dentro."""
    TOOL = "usr/bin/tool"

    def rpm(self, *files, at=None, where="usr/lib/sysimage/rpm", view=False):
        import sqlite3

        import test_040_rpmdb as made
        blob = made.package("tool", "1", [(f"/{f}", c) for f, c in files], installtime=int(at or time.time()))
        path = self.put(f"{where}/rpmdb.sqlite", "")
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        con.execute(f"CREATE TABLE {'B' if view else 'Basenames'} (key TEXT, hnum INTEGER, idx INTEGER)")
        con.execute("INSERT INTO Packages VALUES (1, ?)", (blob,))
        if view:
            con.execute("CREATE VIEW Basenames AS SELECT 'tool' AS key, 1 AS hnum, 0 AS idx")
        else:
            con.executemany("INSERT INTO Basenames VALUES (?, 1, 0)", [(os.path.basename(f),) for f, _ in files])
        con.commit()
        con.close()

    def apk(self, *files, digest=None):
        import base64
        text = "C:Q1x\nP:tool\nV:1\n"
        for f, c in files:
            sha = base64.b64encode(hashlib.sha1(digest or c).digest()).decode()
            text += f"F:{os.path.dirname(f)}\nR:{os.path.basename(f)}\na:0:0:755\nZ:Q1{sha}\n"
        self.put("lib/apk/db/installed", text + "\n")

    def test_what_the_package_brings_and_what_it_does_not(self):
        path = self.put(self.TOOL)
        st, now = os.stat(path), time.time()
        ident = (st.st_dev, st.st_ino)
        for name, write in (("rpm", self.rpm), ("apk", self.apk)):
            with self.subTest(name):
                self.assertIsNone(boxpkg.package_of(7, self.TOOL))
                write((self.TOOL, b"x"))
                self.assertEqual(boxpkg.package_of(7, self.TOOL, ident, now), "tool")
                self.assertEqual(boxpkg._named_by_inode(7, ident, now), f"/{self.TOOL}")
                self.assertIsNone(boxpkg.package_of(7, self.TOOL, ident, now - 86400))
                self.assertIsNone(boxpkg._named_by_inode(7, ident, now - 86400))
                self.put("usr/bin/other")
                self.assertIsNone(boxpkg.package_of(7, "usr/bin/other"))
                self.put(self.TOOL, "changed")
                self.assertIsNone(boxpkg.package_of(7, self.TOOL))
                self.put(self.TOOL)
            for d in ("usr/lib/sysimage", "lib"):
                shutil.rmtree(f"{self.root}/{d}", True)

    def test_a_base_that_is_not_one(self):
        self.put(self.TOOL)
        self.rpm((self.TOOL, b"x"), view=True)
        self.assertIsNone(boxpkg.package_of(7, self.TOOL))
        for text in ("", "SQLite format 3", "P:tool\nZ:Q1$$$\n"):
            self.put("usr/lib/sysimage/rpm/rpmdb.sqlite", text)
            self.put("lib/apk/db/installed", text)
            self.assertIsNone(boxpkg.package_of(7, self.TOOL))

    def test_a_query_has_an_end(self):
        self.put(self.TOOL)
        self.rpm((self.TOOL, b"x"))
        self.patch(boxpkg, "SQL_STEPS", 0)
        with boxpkg._rpm(7) as con, self.assertRaises(Exception):
            con.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n").fetchone()

    def test_a_service_of_openrc(self):
        file = self.put("usr/sbin/nginx")
        self.put("etc/init.d/nginx", '#!/sbin/openrc-run\ncommand="/usr/sbin/nginx"\n')
        script = open(f"{self.root}/etc/init.d/nginx", "rb").read()
        self.apk(("usr/sbin/nginx", b"x"), ("etc/init.d/nginx", script))
        self.put("../cgroup", "0::/lxc.payload.web1/openrc.nginx\n")
        self.patch(fusefence, "stat_proc_exe", lambda pid: os.stat(file))
        self.assertEqual(boxpkg.runs_its_unit(7, "/usr/sbin/nginx"), "nginx")
        self.put("etc/conf.d/nginx", "command=/opt/x\n")
        self.assertIsNone(boxpkg.runs_its_unit(7, "/usr/sbin/nginx"))
        os.unlink(f"{self.root}/etc/conf.d/nginx")
        self.put("etc/init.d/nginx", script.decode() + "# changed\n")
        self.assertIsNone(boxpkg.runs_its_unit(7, "/usr/sbin/nginx"))


class WhoWritesFromAContainer(unittest.TestCase):
    def test_the_record_says_it_was_a_container(self):
        got = {}
        line = ('type=SYSCALL msg=audit(1765000000.1:7): success=yes pid=42 ppid=1 auid=1000 ses=4 uid=0 euid=0 comm="cp" '
                'exe="/usr/bin/cp"')
        path = 'type=PATH msg=audit(1765000000.1:7): item=0 name="/usr/local/bin/k3s" inode=9 dev=00:1f nametype=CREATE'
        with mock.patch.object(sensors, "_writers_load", lambda: got), \
                mock.patch.object(sensors, "_writer_cgroup", lambda pid, exe: "/lxc.payload.web1/x"), \
                mock.patch.object(containers, "own_root", lambda: ""):
            sensors._note_writer([line, path])
        self.assertEqual(got["/usr/local/bin/k3s"][0]["box"], "web1")


class WhoWritesByARelativeName(unittest.TestCase):
    """The records a real `tar -C /usr/local` leaves (Debian 13, auditd): the name hangs from an open folder, and the
    working directory is another one."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.local, self.bin = f"{self.d}/usr/local", f"{self.d}/usr/local/bin"
        for d in (f"{self.bin}/sub", f"{self.d}/root/bin"):
            os.makedirs(d)
        self.got = {}
        for target, name, new in ((sensors, "_writers_load", lambda: self.got), (sensors, "_writer_cgroup", lambda *a: None),
                                  (sensors, "CFG_WATCH", [self.bin]), (sensors, "IDENT_WATCH", []),
                                  (containers, "own_root", lambda: "")):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def put(self, path):
        with open(path, "w") as f:
            f.write("x")
        return path

    @staticmethod
    def ident(path, ino=None):
        st = os.lstat(path)
        return f"inode={ino or st.st_ino} dev={os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"

    def note(self, cwd, *paths, comm="tar"):
        m = "msg=audit(1798548470.009:474):"
        return sensors._note_writer([
            f'type=SYSCALL {m} arch=c00000b7 syscall=56 success=yes exit=5 a0=4 ppid=52817 pid=52977 auid=501 uid=0 '
            f'euid=0 ses=4 comm="{comm}" exe="/usr/bin/{comm}" subj=unconfined key="arx_cfg"',
            f'type=CWD {m} cwd="{cwd}"',
            *(f'type=PATH {m} item={i} name={name} {ident} mode=0100700 ouid=0 ogid=0 rdev=00:00 nametype={kind}'
              for i, (name, ident, kind) in enumerate(paths))])

    def test_tar_from_another_folder(self):
        f = self.put(f"{self.bin}/rke2")
        self.assertTrue(self.note("/", ('"bin/"', self.ident(self.bin), "PARENT"), ('"bin/rke2"', self.ident(f), "CREATE")))
        self.assertEqual(list(self.got), [f])
        w = self.got[f][0]
        self.assertEqual((w["auid"], w["ses"], w["ino"]), ("501", "4", str(os.stat(f).st_ino)))

    def test_tar_from_a_folder_with_a_file_of_the_same_name(self):
        f = self.put(f"{self.bin}/rke2")
        self.put(f"{self.d}/root/bin/rke2")
        self.note(f"{self.d}/root", ('"bin/"', self.ident(self.bin), "PARENT"), ('"bin/rke2"', self.ident(f), "CREATE"))
        self.assertEqual(list(self.got), [f])

    def test_tar_in_the_working_directory(self):
        f = self.put(f"{self.bin}/rke2")
        with mock.patch.object(sensors, "_watched_dirs", side_effect=AssertionError):   # nothing else to look at
            self.note(self.local, ('"bin/"', self.ident(self.bin), "PARENT"), ('"bin/rke2"', self.ident(f), "CREATE"))
        self.assertEqual(list(self.got), [f])

    def test_a_folder_inside_a_watched_one(self):
        f = self.put(f"{self.bin}/sub/tool")
        self.note("/", ('"sub/"', self.ident(f"{self.bin}/sub"), "PARENT"), ('"sub/tool"', self.ident(f), "CREATE"))
        self.assertEqual(list(self.got), [f])

    def test_a_bare_name_under_an_open_folder(self):   # the PARENT carries the working directory, not the folder
        f = self.put(f"{self.bin}/rke2")
        self.note("/", ('"/"', self.ident(self.bin), "PARENT"), ('"rke2"', self.ident(f), "CREATE"))
        self.assertEqual(list(self.got), [f])

    def test_nothing_matches_and_nobody_is_noted(self):
        f = self.put(f"{self.bin}/rke2")
        other = self.ident(self.bin, 99999999)
        dev = f"inode={os.stat(self.bin).st_ino} dev=7f:7f"
        for parent in (other, dev):   # another folder, and the same number on another disk
            for cwd in ("/", self.local):
                self.assertFalse(self.note(cwd, ('"bin/"', parent, "PARENT"), ('"bin/rke2"', self.ident(f), "CREATE")))
        self.assertEqual(self.got, {})

    def test_without_the_folder_the_file_has_to_be_the_recorded_one(self):
        f = self.put(f"{self.bin}/rke2")
        for cwd in (self.bin, "/"):
            self.got.clear()
            self.note(cwd, ('"rke2"', self.ident(f), "NORMAL"), comm="chmod")
            self.assertEqual(list(self.got), [f])
            self.got.clear()
            self.assertFalse(self.note(cwd, ('"rke2"', self.ident(f, 99999999), "NORMAL"), comm="chmod"))
        self.assertFalse(self.note("/", ("(null)", self.ident(f), "NORMAL"), comm="tar"))
        self.assertEqual(self.got, {})

    def test_two_folders_of_the_same_name(self):
        f, there = self.put(f"{self.bin}/rke2"), f"{self.d}/root/bin"
        self.note(self.local, ('"bin/"', self.ident(there), "PARENT"), ('"bin/"', self.ident(self.bin), "PARENT"),
                  ('"bin/rke2"', self.ident(f), "DELETE"), ('"bin/rke2"', self.ident(f), "CREATE"), comm="mv")
        self.assertEqual(list(self.got), [f])
        self.assertNotIn("op", self.got[f][0])

    def test_the_device_of_the_file_system_on_btrfs(self):
        from arx.modules import kguard
        f = self.put(f"{self.bin}/rke2")
        parent = f"inode={os.stat(self.bin).st_ino} dev=00:2a"
        with mock.patch.object(kguard, "sb_dev", lambda path, info=None: 0x2a):
            self.note("/", ('"bin/"', parent, "PARENT"), ('"bin/rke2"', self.ident(f), "CREATE"))
        self.assertEqual(list(self.got), [f])


if __name__ == "__main__":
    unittest.main()
