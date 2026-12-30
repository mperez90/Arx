"""0.1.2 · cobertura-kernel (revisión 0.1.2, anexo 06: H1, H5, H7, H8, H11, idea B y T1554): la lógica.

Lo del núcleo (los programas eBPF con el verificador de verdad, el conector de procesos, fanotify con FID) se prueba
como root en Linux en test_0112_cob_kernel_root.py; aquí, el juicio con un /proc de mentira en un directorio temporal
(no se simula lo que se prueba: el juicio lee ficheros como los de /proc).
Corre con:  python -m unittest discover -s tests
"""
import collections
import os
import tempfile

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-cobk-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)   # nada se queda en el disco
from unittest import mock  # noqa: E402
# El estado y la configuración de este módulo, solo mientras corren sus pruebas (setUpModule y tearDownModule): unittest importa todos
# los módulos antes de correr ninguno, y lo puesto aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (attack, execfanwatch, intrusion, kcover, kexec, kguard, modguard, privwatch, ransomware,  # noqa: E402
                         response)
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


def cn_msg(what: int, a: int, b: int, c: int, d: int, ts: int = 123) -> bytes:
    """Un datagrama del conector de procesos: nlmsghdr (16) + cn_msg (20) + proc_event (what, cpu, ts, datos)."""
    ev = struct.pack("=IIQ", what, 0, ts) + struct.pack("=IIII", a, b, c, d) + b"\0" * 8
    body = struct.pack("=IIIIHH", 1, 1, 0, 0, len(ev), 0) + ev
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


class FakeProc:
    """Un /proc de mentira: un directorio por pid con stat, status, exe, cmdline, loginuid, cgroup y comm."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="arx-proc-")

    def add(self, pid, ppid, birth, uids=(1000, 1000, 1000, 1000), exe="/tmp/x", argv=None, loginuid=None,
            cgroup="user.slice/user-1000.slice/session-3.scope", comm=None, capeff=0, gids=(1000,) * 4):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        fields = ["S", str(ppid)] + ["0"] * 17 + [str(birth)] + ["0"] * 10
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} ({comm or os.path.basename(exe)}) " + " ".join(fields))
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\t{comm or os.path.basename(exe)}\nUid:\t" + "\t".join(map(str, uids)) +
                    "\nGid:\t" + "\t".join(map(str, gids)) + f"\nCapEff:\t{capeff:016x}\nCapPrm:\t{capeff:016x}\n")
        with open(os.path.join(d, "cmdline"), "w") as f:
            f.write("\0".join(argv or [exe]) + "\0")
        with open(os.path.join(d, "loginuid"), "w") as f:
            f.write(str(4294967295 if loginuid is None else loginuid))
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(f"0::/{cgroup}\n")
        with open(os.path.join(d, "comm"), "w") as f:
            f.write((comm or os.path.basename(exe))[:15] + "\n")
        link = os.path.join(d, "exe")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(exe, link)
        return d

    def close(self):
        shutil.rmtree(self.root, True)


class Connector(unittest.TestCase):
    def test_parse_reads_uid_gid_ptrace_and_process_exits(self):
        data = (cn_msg(privwatch.PROC_EVENT_UID, 50, 50, 1000, 0) + cn_msg(privwatch.PROC_EVENT_GID, 51, 51, 7, 0)
                + cn_msg(privwatch.PROC_EVENT_PTRACE, 60, 60, 70, 70) + cn_msg(privwatch.PROC_EVENT_EXIT, 80, 80, 0, 0)
                + cn_msg(privwatch.PROC_EVENT_EXIT, 81, 80, 0, 0) + cn_msg(privwatch.PROC_EVENT_EXEC, 90, 90, 0, 0)
                + cn_msg(0x200, 91, 91, 0, 0))
        got = privwatch.parse(data)
        self.assertEqual([g[0] for g in got], [privwatch.PROC_EVENT_UID, privwatch.PROC_EVENT_GID,
                                               privwatch.PROC_EVENT_PTRACE, privwatch.PROC_EVENT_EXIT,
                                               privwatch.PROC_EVENT_EXEC])
        self.assertEqual(got[0][1:5], (50, 50, 1000, 0))
        self.assertEqual(got[2][3:5], (70, 70))   # quien se engancha

    def test_a_broken_datagram_never_raises(self):
        privwatch.feed(b"\x99" * 7)
        privwatch.feed(cn_msg(privwatch.PROC_EVENT_UID, 1, 1, 0, 0)[:30])


class Elevation(unittest.TestCase):
    """H1 e idea B: quién se hace root y por qué. El flujo real: la foto al arrancar (y cada fork), después el aviso."""

    def setUp(self):
        privwatch.reset()
        self.p = FakeProc()
        self.addCleanup(self.p.close)
        self.addCleanup(privwatch.reset)
        privwatch._state["proc"] = self.p.root
        privwatch._state["since"] = 100
        privwatch.set_admins({0}, nonadmins={1000, 1001, 1500})
        for m in (mock.patch.object(privwatch, "_own", lambda pid: False),
                  mock.patch.object(privwatch, "_name", lambda uid: {1000: "test", 1500: "oracle"}.get(uid)),
                  mock.patch.object(execfanwatch, "missed", lambda *a: False)):    # no falta el aviso de ningún exec
            m.start()
            self.addCleanup(m.stop)
        self.exploit = os.path.join(self.p.root, "exploit")
        open(self.exploit, "w").close()
        self.p.add(1, 0, 1, uids=(0,) * 4, exe="/usr/lib/systemd/systemd", cgroup="init.scope")

    def snap(self):
        privwatch.snapshot(self.p.root)

    def test_an_account_that_becomes_root_without_reason_is_an_elevation(self):
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        self.snap()
        self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        f = privwatch.on_uid(300, 0, 0, 0, enforce=False)
        self.assertIsNotNone(f)
        self.assertEqual((f["kind"], f["sev"]), ("uid_elevation", "crit"))
        self.assertEqual(f["target"]["user"], "test")         # la cuenta de origen, no root
        self.assertFalse(f["target"]["stopped"])               # sin enforce no se para
        self.assertEqual(privwatch.take()[0]["kind"], "uid_elevation")
        # idea B: lo que lanza ese root sigue siendo de `test`
        self.p.add(301, 300, 510, uids=(0, 0, 0, 0), exe="/usr/bin/sh")
        self.assertEqual(privwatch.origin_of(301), "test")
        self.assertEqual(privwatch.justification(301)["why"], "none")

    def test_two_steps_through_the_saved_uid_and_setfsuid(self):
        """S1: setresuid(-1,-1,0) y luego setuid(0); y setfsuid(0): el aviso solo trae el real y el efectivo."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.p.add(310, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.snap()
        self.p.add(300, 200, 500, uids=(1000, 1000, 0, 1000), exe=self.exploit, loginuid=1000, capeff=1 << 7)
        f = privwatch.on_uid(300, 1000, 1000, 0)                  # el paso 1 ya es la escalada
        self.assertEqual(f["kind"], "uid_elevation")
        self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.assertIsNone(privwatch.on_uid(300, 0, 0, 0))         # el paso 2 vuelve a un 0 que ya tenía
        self.p.add(310, 200, 500, uids=(1000, 1000, 1000, 0), exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.assertEqual(privwatch.on_uid(310, 1000, 1000, 0)["kind"], "uid_elevation")   # setfsuid(0)

    def test_the_capable_parent_does_not_excuse_its_child(self):
        """S2: el `pyc` con cap_setuid hace fork y el hijo setuid(0): el hijo hereda lo del padre (sin 0)."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.snap()
        privwatch.on_fork(300, 301)
        self.p.add(301, 300, 510, uids=(0,) * 4, exe=self.exploit, loginuid=1000, capeff=1 << 7)
        self.assertEqual(privwatch.on_uid(301, 0, 0, 0)["kind"], "uid_elevation")

    def test_a_shell_from_before_arx_is_judged_from_the_snapshot(self):
        """S9: exec ./exploit desde una shell anterior a Arx (mismo pid y nacimiento): la foto la conoce."""
        self.p.add(600, 1, 50, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(601, 600, 90, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.snap()
        self.p.add(601, 600, 90, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        self.assertIsNotNone(privwatch.on_uid(601, 0, 0, 0))

    def test_dropping_privileges_or_coming_back_to_root_is_not(self):
        self.p.add(400, 1, 150, uids=(0,) * 4, exe="/usr/sbin/smbd")
        self.snap()
        self.p.add(400, 1, 150, uids=(0, 1000, 0, 1000), exe="/usr/sbin/smbd")
        self.assertIsNone(privwatch.on_uid(400, 0, 1000, 0))      # baja: smbd con uid real 0
        self.p.add(400, 1, 150, uids=(0,) * 4, exe="/usr/sbin/smbd")
        self.assertIsNone(privwatch.on_uid(400, 0, 0, 0))         # y vuelve
        # un demonio nacido después (su fork, de init) con el uid guardado 0 que baja (setresuid(13,13,0)) y vuelve
        privwatch.on_fork(1, 401)
        self.p.add(401, 1, 150, uids=(13, 13, 0, 13), exe=self.exploit)
        self.assertIsNone(privwatch.on_uid(401, 13, 13, 0))
        self.p.add(401, 1, 150, uids=(0,) * 4, exe=self.exploit)
        self.assertIsNone(privwatch.on_uid(401, 0, 0, 0))
        self.assertEqual(privwatch.take(), [])

    def test_races_reading_the_state(self):
        """O9: (a) el «bajo» se lee cuando ya volvió a 0: se guarda que tiene un 0; (b) sin nada sabido y uid real 0
        en el aviso (un demonio de root nacido de daemon()), no se juzga."""
        self.p.add(910, 1, 500, uids=(0,) * 4, exe="/usr/sbin/squid")
        self.snap()
        self.assertIsNone(privwatch.on_uid(910, 13, 13, 0))      # el estado ya dice 0: guarda un 0
        self.assertIsNone(privwatch.on_uid(910, 13, 0, 0))
        self.p.add(900, 1, 500, uids=(0, 0, 0, 1000), exe="/usr/sbin/glusterfsd")
        self.assertIsNone(privwatch.on_uid(900, 0, 0, 0))
        self.assertEqual(privwatch.take(), [])

    def test_a_child_of_root_inherits_it(self):
        self.p.add(500, 1, 150, uids=(0,) * 4, exe="/usr/sbin/cron")
        self.snap()
        privwatch.on_fork(500, 501)
        self.p.add(501, 500, 600, uids=(0,) * 4, exe=self.exploit)
        self.assertIsNone(privwatch.on_uid(501, 0, 0, 0))         # ya era root: nada que juzgar

    def test_a_program_that_cannot_be_read_gets_no_verdict(self):
        """CI (Linux ≥ 6.6, sin root): el conector se abre sin privilegios y el /proc/<pid>/exe de un set-uid como sudo no
        se deja leer; sin saber qué programa es, ni el aviso ni el escaneo de sesiones lo dan por exploit."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe="/usr/bin/sudo", loginuid=1000)
        self.snap()
        d = self.p.add(300, 200, 500, uids=(1000, 0, 0, 0), exe="/usr/bin/sudo", loginuid=1000)
        os.unlink(os.path.join(d, "exe"))                          # EACCES para quien no es root
        self.assertIsNone(privwatch.on_uid(300, 1000, 0, 0, enforce=True))
        self.p.add(310, 200, 600, uids=(0,) * 4, exe="/usr/bin/sudo", loginuid=1000)
        os.unlink(os.path.join(self.p.root, "310", "exe"))
        privwatch._state["since"] = 100
        self.assertEqual(privwatch.scan_sessions({0}, connector_ok=True), [])
        self.assertEqual(privwatch.scan_sessions({0}, connector_ok=True), [])
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self.assertFalse(privwatch.start_reader(lambda: False))   # y sin root, ni lector propio

    def test_an_exploit_in_a_thread_of_a_fake_rootless_container_is_judged(self):
        """Tercera ronda (S3): el líder en su userns+mntns+chroot dentro de user@1000.service/…/libpod-<hex>.scope y un
        HILO que hace commit_creds(&init_cred): un 0 del espacio de nombres inicial en otro userns nunca se exime."""
        cg = f"user.slice/user-1000.slice/user@1000.service/app.slice/libpod-{'a' * 64}.scope"
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        d = self.p.add(800, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000, cgroup=cg)
        self.snap()
        os.makedirs(os.path.join(d, "ns"))
        os.symlink("user:[4026532777]", os.path.join(d, "ns", "user"))
        os.symlink("mnt:[4026532999]", os.path.join(d, "ns", "mnt"))
        os.symlink(tempfile.mkdtemp(dir=self.p.root), os.path.join(d, "root"))
        me = os.path.join(self.p.root, "self", "ns")
        os.makedirs(me)
        os.symlink("user:[4026531837]", os.path.join(me, "user"))
        t = os.path.join(d, "task", "801")
        os.makedirs(t)
        with open(os.path.join(t, "status"), "w") as f:
            f.write("Name:\texploit\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n")
        from arx.modules import containers
        with mock.patch.object(containers, "verify", lambda pid, box, proc=None: {"id": "x"}), \
                mock.patch.object(privwatch, "procsig", create=True):
            self.assertFalse(privwatch._in_container(800, self.p.root, 801))
            f = privwatch.on_uid(800, 0, 0, 0, enforce=False, tid=801)
        self.assertIsNotNone(f)
        self.assertEqual(f["kind"], "uid_elevation")

    def test_children_past_the_cap_are_stopped_by_the_sweep(self):
        """S4: más allá de INHERIT_MAX quedan marcados; el barrido los para (stop_marked)."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        self.snap()
        self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        sent = []
        with mock.patch("arx.modules.procsig.send", lambda pid, sig, birth=None: sent.append(pid) or True), \
                mock.patch.object(privwatch, "_contain_later", lambda f: None):
            self.assertIsNotNone(privwatch.on_uid(300, 0, 0, 0, enforce=True))
            for c in range(1000, 1000 + privwatch.INHERIT_MAX + 6):
                self.p.add(c, 300, 600, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
                privwatch.on_fork(300, c, enforce=True)
            privwatch.take()
            self.assertNotIn(1069, sent)
            got = privwatch.stop_marked(enforce=True)
        self.assertEqual(len(got), 6)
        self.assertIn(1069, sent)
        self.assertTrue(all(f["target"]["stopped"] for f in got))
        self.assertEqual(privwatch.stop_marked(enforce=True), [])            # una vez

    def test_born_and_escalated_during_lost_events(self):
        """S7: nació y escaló durante la pérdida: se juzga con las credenciales de su padre de nacimiento."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.snap()
        self.p.add(700, 200, 600, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        with mock.patch("arx.modules.procsig.send", lambda *a, **k: True), \
                mock.patch.object(privwatch, "_contain_later", lambda f: None):
            got = privwatch.resync(enforce=False)
        self.assertEqual([(f["kind"], f["target"]["pid"]) for f in got], [("uid_elevation", 700)])

    def test_a_mark_does_not_survive_its_process(self):
        """S-N5: el marcado sale durante una pérdida y otro proceso reutiliza su pid: sus hijos no heredan la marca."""
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        self.snap()
        self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        with mock.patch("arx.modules.procsig.send", lambda *a, **k: True), \
                mock.patch.object(privwatch, "_contain_later", lambda f: None):
            privwatch.on_uid(300, 0, 0, 0, enforce=True)
            privwatch.take()
            shutil.rmtree(os.path.join(self.p.root, "300"))
            privwatch.resync(enforce=True)
            self.assertNotIn(300, privwatch._marked)
            # y aunque la pérdida no se viera: on_fork comprueba el nacimiento del padre marcado
            privwatch._marked[300] = {"pid": 300, "birth": 500, "root": (300, 500)}
            self.p.add(300, 1, 9000, uids=(1001,) * 4, exe="/usr/bin/bash", loginuid=1001)
            self.p.add(1300, 300, 9001, uids=(1001,) * 4, exe="/usr/bin/ls", loginuid=1001)
            privwatch.on_fork(300, 1300, enforce=True)
        self.assertEqual(privwatch.take(), [])
        self.assertNotIn(1300, privwatch._marked)

    def test_an_orphan_of_init_with_no_known_parent_gets_no_excuse(self):
        """S4: sin padre de nacimiento conocido, colgar de init no excusa."""
        self.p.add(700, 1, 700, uids=(1000, 0, 0, 0), exe=self.exploit, loginuid=1000)
        self.assertIsNotNone(privwatch.on_uid(700, 1000, 0, 0))

    def test_a_learned_setuid_program_is_a_reason_but_a_learned_setgid_is_not_for_uid(self):
        """S22: el set-gid aprendido no justifica una escalada de uid."""
        suid = os.path.join(self.p.root, "learned-suid")
        open(suid, "w").close()
        os.chmod(suid, 0o4755)
        sgid = os.path.join(self.p.root, "learned-sgid")
        open(sgid, "w").close()
        os.chmod(sgid, 0o2755)
        privwatch.set_known(suid=[suid, sgid])
        self.p.add(800, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(801, 800, 700, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(802, 800, 700, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.snap()
        self.p.add(801, 800, 700, uids=(1000, 0, 0, 0), exe=suid)
        with mock.patch.object(privwatch, "_same_file", lambda path, pid, proc: os.stat(path)):
            self.assertIsNone(privwatch.on_uid(801, 1000, 0, 0) if os.stat(suid).st_uid == 0 else None)
            self.p.add(802, 800, 700, uids=(1000, 0, 0, 0), exe=sgid)
            self.assertIsNotNone(privwatch.on_uid(802, 1000, 0, 0))

    def test_a_setuid_root_program_outside_the_system_dirs_is_unverified_not_an_exploit(self):
        """O8: Oracle oradism, SAP saposcol, PBS pbs_iff (en /opt, instalados después del sellado): el set-uid de root
        que es el mismo fichero y nadie más puede escribir no se para; se prueba contra su paquete y se avisa (alto)."""
        from arx.modules import provenance
        ora = os.path.join(self.p.root, "opt", "oracle", "bin", "oradism")
        os.makedirs(os.path.dirname(ora))
        open(ora, "w").close()
        os.chmod(ora, 0o4755)
        real = os.stat(ora)
        as_root = os.stat_result((real.st_mode, real.st_ino, real.st_dev, 1, 0, 0) + tuple(real)[6:])
        self.p.add(900, 1, 150, uids=(1500,) * 4, exe="/usr/bin/bash", loginuid=1500)
        self.p.add(901, 900, 700, uids=(1500,) * 4, exe="/usr/bin/bash", loginuid=1500)
        self.snap()
        self.p.add(901, 900, 700, uids=(1500, 0, 0, 0), exe=ora, loginuid=1500)
        local = mock.patch.object(privwatch, "_local_system_fs", lambda pid, path, proc: True)
        local.start()
        self.addCleanup(local.stop)
        with mock.patch.object(privwatch, "_same_file", lambda path, pid, proc: as_root), \
                mock.patch.object(privwatch, "_suid_applies", lambda pid, proc: True):
            self.assertEqual(privwatch.program_reason(901, ora), "suid-unverified")
            self.assertIsNone(privwatch.on_uid(901, 1500, 0, 0, enforce=True))      # ni parado ni crítico
        self.assertNotIn(901, privwatch._marked)
        with mock.patch.object(provenance, "package_of", return_value=None):
            got = privwatch.verify_pending()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["exe"]) for f in got], [("uid_elevation", "high", ora)])
        # en un montaje nosuid (un FUSE de usuario que dice «de root, 4755») el bit no da nada: escalada
        with mock.patch.object(privwatch, "_same_file", lambda path, pid, proc: as_root), \
                mock.patch.object(privwatch, "_suid_applies", lambda pid, proc: False):
            self.assertIsNone(privwatch.program_reason(901, ora))
        # escribible por el grupo: tampoco
        loose = os.stat_result((real.st_mode | 0o020,) + tuple(as_root)[1:])
        with mock.patch.object(privwatch, "_same_file", lambda path, pid, proc: loose), \
                mock.patch.object(privwatch, "_suid_applies", lambda pid, proc: True):
            self.assertIsNone(privwatch.program_reason(901, ora))

    def test_unverified_setuid_only_on_local_system_filesystems(self):
        """S-N4: un set-uid de root en NFS (no_root_squash), CIFS, FUSE, una ISO o un USB sin nosuid: como antes."""
        d = self.p.add(905, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        mi = ("22 1 254:1 / / rw,relatime - ext4 /dev/vda1 rw\n"
              "40 22 0:50 / /mnt/nfs rw,relatime - nfs4 srv:/export rw\n"
              "41 22 0:51 / /opt/iso ro - iso9660 /dev/sr0 ro\n")
        with open(os.path.join(d, "mountinfo"), "w") as f:
            f.write(mi)
        self.assertTrue(privwatch._local_system_fs(905, "/opt/oracle/bin/oradism", self.p.root))
        self.assertFalse(privwatch._local_system_fs(905, "/mnt/nfs/tools/rsh", self.p.root))
        self.assertFalse(privwatch._local_system_fs(905, "/opt/iso/x", self.p.root))
        sysr = tempfile.mkdtemp(dir=self.p.root)
        os.makedirs(os.path.join(sysr, "class", "block", "sdb"))
        with open(os.path.join(sysr, "class", "block", "sdb", "removable"), "w") as f:
            f.write("1\n")
        self.assertTrue(privwatch._removable("/dev/sdb", sys_root=sysr))

    def test_nosuid_mounts(self):
        opened = mock.patch.object(privwatch.fusefence, "safe_open", lambda path, flags: os.open("/", os.O_RDONLY))
        for flag, want in ((getattr(os, "ST_NOSUID", 2), False), (0, True)):
            with opened, mock.patch.object(os, "fstatvfs", return_value=mock.Mock(f_flag=flag)):
                self.assertIs(privwatch._suid_applies(1, self.p.root), want)
        with mock.patch.object(privwatch.fusefence, "safe_open", lambda path, flags: None):
            self.assertFalse(privwatch._suid_applies(1, self.p.root))   # de lo que sirve el FUSE de una cuenta, no

    def test_sudo_chroot_from_an_account_that_does_not_administer(self):
        """CVE-2025-32463: el sudo del paquete, con -R, desde quien no está en sudoers."""
        sudo = os.path.join(self.p.root, "bin", "sudo")
        os.makedirs(os.path.dirname(sudo))
        open(sudo, "w").close()
        os.chmod(sudo, 0o4755)
        privwatch.set_known(suid=[sudo])
        self.p.add(900, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(901, 900, 700, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(902, 900, 700, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.snap()
        learned = mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None:
                                    "learned" if exe == sudo else None)
        learned.start()
        self.addCleanup(learned.stop)
        self.p.add(901, 900, 700, uids=(1000, 0, 0, 0), exe=sudo, argv=[sudo, "-R", "woot", "woot"])
        self.assertIsNone(privwatch.on_uid(901, 1000, 0, 0))
        privwatch.on_exec(901)                                # termina su exec: ya se sabe con qué argumentos
        f, = privwatch.take()
        self.assertEqual(f["target"]["via"], "sudo-chroot")
        self.assertEqual(attack.technique_ids("uid_elevation", f["target"]), ["T1068", "T1548.003"])
        privwatch.set_admins({0, 1000}, nonadmins=set())     # quien administra puede usar -R
        self.p.add(902, 900, 710, uids=(1000, 0, 0, 0), exe=sudo, argv=[sudo, "-R", "/srv/jail", "id"])
        self.assertIsNone(privwatch.on_uid(902, 1000, 0, 0))
        privwatch.on_exec(902)
        self.assertEqual(privwatch.take(), [])

    def test_sudo_chroot_seen_at_exec_when_the_uid_event_came_before_its_command_line(self):
        """El aviso de uid llega en mitad del exec: la línea de órdenes puede no estar; el exec (kexec) la trae."""
        sudo = os.path.join(self.p.root, "sbin", "sudo")
        os.makedirs(os.path.dirname(sudo))
        open(sudo, "w").close()
        os.chmod(sudo, 0o4755)
        self.p.add(950, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(951, 950, 700, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.snap()
        learned = mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None:
                                    "learned" if exe == sudo else None)
        learned.start()
        self.addCleanup(learned.stop)
        self.p.add(951, 950, 700, uids=(1000, 0, 0, 0), exe=sudo, argv=[""])
        self.assertIsNone(privwatch.on_uid(951, 1000, 0, 0))
        self.p.add(951, 950, 700, uids=(1000, 0, 0, 0), exe=sudo, argv=[sudo, "-R", "woot", "woot"])
        rec = kexec.observe_exec(951, proc=self.p.root)
        self.assertIsNone(rec)                                   # sudo no va al barrido: se juzga al momento
        got = privwatch.take()
        self.assertEqual([(f["kind"], f["target"]["via"]) for f in got], [("uid_elevation", "sudo-chroot")])
        self.assertIsNone(privwatch.sudo_exec(951, [sudo, "-R", "woot", "woot"]))   # una vez

    def test_sudo_chroot_option_parsing(self):
        self.assertTrue(privwatch._sudo_chroot(["sudo", "-R", "x", "id"]))
        self.assertTrue(privwatch._sudo_chroot(["sudo", "--chroot=/x", "id"]))
        self.assertTrue(privwatch._sudo_chroot(["sudo", "-sR", "x"]))
        self.assertFalse(privwatch._sudo_chroot(["sudo", "id", "-R"]))       # -R de la orden, no de sudo

    def test_sudo_chroot_parsing_like_sudos_getopt(self):
        """S12 (SudoChrootParsing): las opciones con argumento se comen la palabra siguiente; --chr= es --chroot."""
        yes = (["sudo", "-u", "root", "-R", "w", "w"], ["sudo", "--user", "root", "-R", "w", "id"],
               ["sudo", "-p", "x", "-R", "w", "id"], ["sudo", "--chr=w", "id"], ["sudo", "--chroot", "w", "id"],
               ["sudo", "-nR/w", "id"], ["sudo", "-E", "-R", "w", "id"], ["sudo", "--preserve-env", "-R", "w", "id"],
               ["sudo", "-uroot", "-R", "w", "id"], ["sudo", "--prompt=x", "--chro", "w", "id"])
        no = (["sudo", "-u", "-R", "id"], ["sudo", "-uR", "id"], ["sudo", "--ch=w", "id"], ["sudo", "id", "-R", "w"],
              ["sudo", "--", "-R", "w"], ["sudo", "-g", "R", "id"], ["sudo", "-hR", "id"])
        for argv in yes:
            self.assertTrue(privwatch._sudo_chroot(argv), argv)
        for argv in no:
            self.assertFalse(privwatch._sudo_chroot(argv), argv)
        self.assertFalse(privwatch._sudo_chroot(["sudo", "--", "-R"]))

    def test_a_privileged_group_without_a_set_gid_program(self):
        self.p.add(1000, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(1001, 1000, 700, uids=(1000,) * 4, exe=self.exploit)
        self.snap()
        self.p.add(1001, 1000, 700, uids=(1000,) * 4, exe=self.exploit, gids=(1000, 0, 1000, 1000))
        f = privwatch.on_gid(1001, 1000, 0, 0)
        self.assertEqual((f["kind"], f["sev"]), ("gid_elevation", "crit"))
        # S18: también el gid de ficheros (setfsgid)
        self.p.add(1002, 1000, 700, uids=(1000,) * 4, exe=self.exploit)
        privwatch.on_fork(1000, 1002)
        self.p.add(1002, 1000, 700, uids=(1000,) * 4, exe=self.exploit, gids=(1000, 1000, 1000, 0))
        self.assertEqual(privwatch.on_gid(1002, 1000, 1000, 0)["kind"], "gid_elevation")

    def test_the_user_namespace_before_root_is_crossed(self):
        self.p.add(1100, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(1101, 1100, 700, uids=(1000,) * 4, exe=self.exploit)
        self.snap()
        self.p.add(1101, 1100, 700, uids=(0,) * 4, exe=self.exploit)
        privwatch.note_userns(1101, 1000, 1000, at=time.time() - 3)
        privwatch.on_uid(1101, 0, 0, 0)
        f = privwatch.take()[0]
        self.assertGreaterEqual(f["target"]["userns_s"], 2.0)
        self.assertIn("espacio de nombres", f["detail"])

    def test_credentials_written_in_memory_are_found_by_the_session_scan(self):
        """DirtyCred: un root en la sesión de quien no administra que lo sabido no tiene, dos barridos seguidos; en
        cualquier hilo (S24); y el huérfano de init (S4) también."""
        self.p.add(1200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
        self.p.add(1201, 1200, 700, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        self.p.add(1202, 1, 700, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        self.snap()
        self.p.add(1201, 1200, 700, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
        d = self.p.add(1202, 1, 700, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
        os.makedirs(os.path.join(d, "task", "1203"))
        with open(os.path.join(d, "task", "1203", "status"), "w") as f:
            f.write("Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n")
        os.makedirs(os.path.join(d, "task", "1202"))
        self.assertEqual(privwatch.scan_sessions({0}, connector_ok=True), [])     # el primero: solo sospecha
        got = privwatch.scan_sessions({0}, connector_ok=True)
        self.assertEqual(sorted((f["target"]["pid"], f["target"]["via"], f["sev"]) for f in got),
                         [(1201, "no-transition", "high"), (1202, "no-transition", "high")])
        self.assertEqual(privwatch.scan_sessions({0}, connector_ok=True), [])     # una vez
        privwatch.set_admins({0, 1000}, nonadmins=set())
        self.assertEqual(privwatch.scan_sessions({0, 1000}, connector_ok=True), [])   # quien administra

    def test_lost_events_are_judged_by_looking_again(self):
        """S7: tras ENOBUFS se vuelve a mirar /proc: un 0 que la foto no tenía es una escalada no vista."""
        self.p.add(1300, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash")
        self.p.add(1301, 1300, 700, uids=(1000,) * 4, exe=self.exploit)
        self.snap()
        self.p.add(1301, 1300, 700, uids=(0,) * 4, exe=self.exploit)
        privwatch.lost()
        self.assertEqual([f["kind"] for f in privwatch.take()], ["uid_elevation"])

    def test_ptrace_on_sshd_has_the_auditd_fingerprint(self):
        self.p.add(1300, 1, 150, uids=(0,) * 4, exe="/usr/sbin/sshd", comm="sshd")
        self.p.add(1301, 1, 700, uids=(0,) * 4, exe="/usr/bin/gdb", loginuid=1000)
        f = privwatch.on_ptrace(1300, 1301)
        self.assertEqual((f["kind"], f["sev"], f["fp_key"]), ("ptrace_attach", "high",   # punto 13: solo se apunta
                                                              "ptrace_attach|/usr/bin/gdb|/usr/sbin/sshd"))
        privwatch.set_admins({0, 1000})
        self.assertEqual(privwatch.on_ptrace(1300, 1301)["sev"], "info")   # O5: gdb de quien administra
        self.p.add(1302, 1, 150, uids=(0,) * 4, exe="/usr/bin/top", comm="top")
        self.assertIsNone(privwatch.on_ptrace(1302, 1301))          # no guarda secretos

    def test_a_packaged_service_reading_sshd_is_an_alert_not_a_suspension(self):
        """O10: un EDR, KernelCare/libcare o CRIU (servicio, programa de paquete) → alto y sin suspender; el mismo acto
        desde /tmp o de un programa que no es de ningún paquete, crítico."""
        from arx.modules import provenance
        self.p.add(1300, 1, 150, uids=(0,) * 4, exe="/usr/sbin/sshd", comm="sshd")
        self.p.add(1310, 1, 700, uids=(0,) * 4, exe="/usr/sbin/kcarectl")
        self.p.add(1311, 1, 700, uids=(0,) * 4, exe="/opt/x/dumper")
        with mock.patch.object(provenance, "package_of", lambda exe: "kernelcare" if exe.startswith("/usr/") else None):
            f = privwatch.on_ptrace(1300, 1310)
            g = privwatch.on_ptrace(1300, 1311)
        self.assertEqual((f["sev"], f["target"].get("service_packaged")), ("high", True))
        self.assertEqual((g["sev"], g["target"].get("service_packaged")), ("crit", None))
        with mock.patch.object(response, "_is_linux_root", return_value=True):
            status, revert = response._execute_tier1(f)
        self.assertIsNone(revert)
        self.assertIn("solo aviso", status)


class Containment(unittest.TestCase):
    """Bloque 2 de la revisión: la contención que se esquivaba."""
    setUp = Elevation.setUp
    snap = Elevation.snap

    def test_a_cgroup_named_like_a_container_does_not_exempt(self):
        """S3: libpod-<hex>.scope creado por el usuario en su user@.service, con la raíz y los montajes del host."""
        cg = "user.slice/user-1000.slice/user@1000.service/app.slice/libpod-" + "a" * 64 + ".scope"
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=cg)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000, cgroup=cg)
        self.snap()
        self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000, cgroup=cg)
        self.assertFalse(privwatch._in_container(300, self.p.root))
        self.assertIsNotNone(privwatch.on_uid(300, 0, 0, 0))

    def test_a_double_fork_right_after_escalating_is_caught_at_each_fork(self):
        """S4: el hijo y el nieto de una escalada sin razón heredan la marca y se paran (aunque queden huérfanos)."""
        stops = []
        with mock.patch("arx.modules.procsig.send", lambda pid, sig, birth=None, **k: stops.append(pid) or True), \
                mock.patch.object(privwatch, "_contain_later", lambda f: privwatch._push(f)):
            self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000)
            self.p.add(300, 200, 500, uids=(1000,) * 4, exe=self.exploit, loginuid=1000)
            self.snap()
            self.p.add(300, 200, 500, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
            self.assertIsNotNone(privwatch.on_uid(300, 0, 0, 0, enforce=True))
            self.p.add(301, 300, 501, uids=(0,) * 4, exe=self.exploit, loginuid=1000)
            privwatch.on_fork(300, 301, enforce=True)
            self.p.add(302, 1, 502, uids=(0,) * 4, exe=self.exploit, loginuid=1000)   # nieto, ya huérfano
            privwatch.on_fork(301, 302, enforce=True)
        self.assertEqual(stops, [300, 301, 302])
        self.assertEqual(privwatch.origin_of(302), "test")
        vias = [f["target"]["via"] for f in privwatch.take()]
        self.assertEqual(vias.count("inherited"), 2)

    def test_the_family_includes_children_by_birth(self):
        from arx.modules import born, execwatch
        with born._lock:
            born._alive[999991] = {"at": 0, "parent": 999990, "exec": None}
        self.addCleanup(born._alive.pop, 999991, None)
        with mock.patch.object(execwatch.os, "listdir", lambda path: ["999991"]), \
                mock.patch.object(execwatch, "_stat", lambda p: (1, 7)):
            self.assertEqual(execwatch.descendants(999990), [999991])

    def _busy_host(self, step):
        """200 procesos; el 900 es el padre, y el 901 y el 902 cuelgan de él. Leer cada uno cuesta `step` segundos."""
        from arx.modules import execwatch
        clock, read, sent = [0.0], [], []

        def stat(p):
            clock[0] += step
            read.append(p)
            return ({901: 900, 902: 901}.get(p, 1), 7)
        patches = (mock.patch.object(execwatch.time, "monotonic", lambda: clock[0]),
                   mock.patch.object(execwatch.os, "listdir", lambda path: [str(p) for p in range(703, 903)]),
                   mock.patch.object(execwatch.os, "readlink", lambda path: "/usr/bin/sh"),
                   mock.patch.object(execwatch, "_stat", stat),
                   mock.patch.object(execwatch, "_hot_intent", lambda *a: None),
                   mock.patch.object(execwatch.procsig, "send", lambda pid, sig, **kw: sent.append(pid) or True))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return execwatch, read, sent

    def test_a_slow_first_pass_still_stops_what_it_found(self):
        execwatch, read, sent = self._busy_host(0.01)         # 200 lecturas = 2 s, con medio segundo de plazo
        self.assertEqual([f["pid"] for f in execwatch.freeze_family(900)], [901, 902])
        self.assertEqual(sent, [901, 902])
        self.assertLess(len(read), 60)                        # y el plazo se mira en cada proceso

    def test_with_time_the_whole_table_is_read(self):
        execwatch, read, sent = self._busy_host(0.0)
        self.assertEqual(sorted(execwatch.descendants(900)), [901, 902])
        self.assertEqual(len(read), 200)

    def test_the_kernel_filter_is_asked_only_where_it_exists(self):
        self.assertTrue(privwatch._filter_supported("6.6.0"))
        self.assertTrue(privwatch._filter_supported("6.12.111+deb13-cloud-arm64"))
        self.assertFalse(privwatch._filter_supported("5.14.0-503.el9.x86_64"))
        self.assertFalse(privwatch._filter_supported("6.5.13"))


class AdminSessions(unittest.TestCase):
    """Bloque 3 (S6): quien administra con `su -` (sin sudo) o con un sudo autorizado, administra esa sesión."""
    setUp = Elevation.setUp
    snap = Elevation.snap

    def test_su_that_authenticated_makes_the_session_an_administrators(self):
        scope = "user.slice/user-1000.slice/session-7.scope"
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=scope)
        self.p.add(300, 200, 500, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=scope)
        self.snap()
        su = os.path.join(self.p.root, "usr-bin-su")
        open(su, "w").close()
        os.rename(su, os.path.join(self.p.root, "su"))
        su = os.path.join(self.p.root, "su")
        self.p.add(300, 200, 500, uids=(1000, 0, 0, 0), exe=su, loginuid=1000, cgroup=scope)
        with mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None: "suid"):
            self.assertIsNone(privwatch.on_uid(300, 1000, 0, 0))       # el exec set-uid: aún no autenticó
            privwatch.on_exec(300)
            self.assertFalse(privwatch.admin_session(300))
            self.p.add(300, 200, 500, uids=(0,) * 4, exe=su, loginuid=1000, cgroup=scope)
            self.assertIsNone(privwatch.on_uid(300, 0, 0, 0))          # uid real 0: autenticó
        self.assertTrue(privwatch.admin_session(300))
        self.assertIn(scope, privwatch._admin_scopes)
        self.assertEqual(privwatch.scan_sessions({0}, connector_ok=True), [])

    def test_sudo_counts_by_the_child_that_runs_the_command_as_root(self):
        """sudo pone el uid real a 0 antes de mirar sudoers: cuenta su hijo que ejecuta la orden como root."""
        scope = "user.slice/user-1000.slice/session-8.scope"
        sudo = os.path.join(self.p.root, "sudo")
        open(sudo, "w").close()
        self.p.add(400, 1, 150, uids=(1000, 0, 0, 0), exe=sudo, loginuid=1000, cgroup=scope)   # ya dado su exec
        self.snap()
        self.p.add(400, 1, 150, uids=(0,) * 4, exe=sudo, loginuid=1000, cgroup=scope)
        with mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None: "suid"):
            privwatch.on_uid(400, 0, 0, 0)
        self.assertFalse(privwatch.admin_session(400))                  # aún no: puede ser que no esté en sudoers
        fdisk = os.path.join(self.p.root, "sbin-fdisk")
        open(fdisk, "w").close()
        privwatch.sudo_exec(400, ["sudo", "-n", fdisk, "-l"])          # la orden que pidió (kexec, en su exec)
        # S-N1: un ayudante de PAM que sudo lanza como root ANTES de autorizar no es la orden
        self.p.add(402, 400, 155, uids=(0,) * 4, exe="/usr/local/bin/pam-notify", loginuid=1000, cgroup=scope)
        privwatch.sudo_child_exec(402, 400)
        self.assertFalse(privwatch.admin_session(402))
        # verificación final (N4): ni con el mismo nombre que la orden, ni siendo el mismo fichero si aún lleva el gid
        # de quien lo pidió (sudo pone las credenciales del destino DESPUÉS de autorizar)
        twin = os.path.join(tempfile.mkdtemp(dir=self.p.root), "sbin-fdisk")
        open(twin, "w").close()
        self.p.add(403, 400, 156, uids=(0,) * 4, gids=(0,) * 4, exe=twin, loginuid=1000, cgroup=scope)
        privwatch.sudo_child_exec(403, 400)
        self.assertFalse(privwatch.admin_session(403))
        self.p.add(404, 400, 157, uids=(0,) * 4, exe=fdisk, loginuid=1000, cgroup=scope)       # gid 1000
        privwatch.sudo_child_exec(404, 400)
        self.assertFalse(privwatch.admin_session(404))
        self.p.add(401, 400, 160, uids=(0,) * 4, gids=(0,) * 4, exe=fdisk, loginuid=1000, cgroup=scope)
        privwatch.sudo_child_exec(401, 400)
        self.assertTrue(privwatch.admin_session(401))

    def test_sudo_through_its_monitor_and_a_login_shell(self):
        """use_pty (por defecto desde sudo 1.9.14): la orden es hija del monitor, otro sudo; `sudo -i`, una shell."""
        scope = "user.slice/user-1000.slice/session-11.scope"
        sudo = os.path.join(self.p.root, "sudo")
        open(sudo, "w").close()
        self.p.add(500, 1, 150, uids=(1000, 0, 0, 0), exe=sudo, loginuid=1000, cgroup=scope)
        self.snap()
        self.p.add(500, 1, 150, uids=(0,) * 4, exe=sudo, loginuid=1000, cgroup=scope)
        with mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None: "suid"):
            privwatch.on_uid(500, 0, 0, 0)
        privwatch.sudo_exec(500, ["sudo", "-i"])
        self.p.add(501, 500, 160, uids=(0,) * 4, exe=sudo, loginuid=1000, cgroup=scope)      # el monitor
        self.p.add(502, 501, 170, uids=(0,) * 4, gids=(0,) * 4, exe="/usr/bin/bash", argv=["-bash"], loginuid=1000,
                   cgroup=scope)
        privwatch.sudo_child_exec(502, 501)
        self.assertTrue(privwatch.admin_session(502))
        self.assertEqual(privwatch._sudo_command(["sudo", "-u", "bob", "-e", "/etc/x"]), None)
        self.assertEqual(privwatch._sudo_command(["sudo", "-g", "adm", "--", "less", "/var/log/syslog"]), "less")

    def test_an_exploit_does_not_promote_the_session(self):
        """S-N1: ni un proceso marcado, ni una copia que no es el set-uid del sistema, ni un pkexec sin programa
        (PwnKit corre con argc 0)."""
        scope = "user.slice/user-1000.slice/session-12.scope"
        pk = os.path.join(self.p.root, "pkexec")
        open(pk, "w").close()
        self.p.add(900, 200, 500, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=scope)
        self.p.add(200, 1, 150, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=scope)
        self.snap()
        self.p.add(900, 200, 500, uids=(1000, 0, 0, 0), exe=pk, argv=[""], loginuid=1000, cgroup=scope)
        genuine = mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None: "suid")
        with genuine:
            self.assertIsNone(privwatch.on_uid(900, 1000, 0, 0))
            privwatch.on_exec(900)
            self.p.add(900, 200, 500, uids=(0,) * 4, exe=pk, argv=[""], loginuid=1000, cgroup=scope)
            privwatch.on_uid(900, 0, 0, 0)                              # el payload: setuid(0) sin autenticar
        self.assertNotIn(scope, privwatch._admin_scopes)
        # una copia de su que no es la del sistema (program_reason no la justifica): nada
        su = os.path.join(self.p.root, "su")
        open(su, "w").close()
        self.p.add(910, 200, 600, uids=(1000,) * 4, exe="/usr/bin/bash", loginuid=1000, cgroup=scope)
        self.snap()
        self.p.add(910, 200, 600, uids=(1000, 0, 0, 0), exe=su, loginuid=1000, cgroup=scope)
        privwatch._creds[910] = (1000, 1000, 1000, 1000)
        with mock.patch.object(privwatch, "program_reason", lambda pid, exe, want_gid=None, proc=None: None), \
                mock.patch.object(privwatch, "_elevation", lambda *a, **k: None):
            privwatch._creds[910] = (1000, 0, 0, 0)
            self.p.add(910, 200, 600, uids=(0,) * 4, exe=su, loginuid=1000, cgroup=scope)
            privwatch.on_uid(910, 0, 0, 0)
        self.assertNotIn(scope, privwatch._admin_scopes)
        # el su genuino, pero el proceso viene de una escalada sin razón (marcado): tampoco
        privwatch._marked[920] = {"pid": 920, "birth": 700, "root": (920, 700)}
        self.p.add(920, 200, 700, uids=(1000, 0, 0, 0), exe=su, loginuid=1000, cgroup=scope)
        privwatch._creds[920] = (1000, 0, 0, 0)
        self.p.add(920, 200, 700, uids=(0,) * 4, exe=su, loginuid=1000, cgroup=scope)
        with genuine:
            privwatch.on_uid(920, 0, 0, 0)
        self.assertNotIn(scope, privwatch._admin_scopes)

    def test_the_session_class_like_the_kernel_decides_it(self):
        """S6: una sesión de su/sudo autenticado es de administración antes que «no administra»; S5: un loginuid que no
        se sabe clasificar fuera de su user-<lu>.slice es un servicio."""
        privwatch.set_admins({0}, nonadmins={1000})
        scope = "user.slice/user-1000.slice/session-13.scope"
        self.p.add(950, 1, 150, uids=(0,) * 4, exe="/usr/bin/apt", loginuid=1000, cgroup=scope)
        self.assertEqual(privwatch.session_class(950), "nonadmin")
        privwatch._admin_scopes[scope] = {"uid": 1000}
        self.assertEqual(privwatch.session_class(950), "admin")
        self.assertEqual(ransomware._session_class(1000, 950), "admin")
        with mock.patch.object(kguard, "_packaged", return_value=True):
            self.assertEqual(kguard._sev({"class": "nonadmin", "pid": 950, "exe": "/usr/sbin/grub-install"}, "blk"),
                             "info")
        self.p.add(960, 1, 150, uids=(33,) * 4, exe="/usr/sbin/php-fpm", loginuid=4000000,
                   cgroup="system.slice/php-fpm.service")
        self.assertEqual(privwatch.session_class(960), "service")
        self.p.add(961, 1, 150, uids=(1500,) * 4, exe="/usr/bin/bash", loginuid=1500,
                   cgroup="user.slice/user-1500.slice/session-2.scope")
        privwatch.set_admins({0}, nonadmins=set())
        self.assertEqual(privwatch.session_class(961), "unknown")
        # punto 13: lo de quien no administra en un gancho que solo apunta, alto; en credenciales o negado, crítico
        ev = {"class": "nonadmin", "pid": 999999, "exe": "/usr/bin/gdb"}
        self.assertEqual(kguard._sev(ev, "ptrace"), "high")
        self.assertEqual(kguard._sev({**ev, "denied": True}, "ptrace"), "crit")
        self.assertEqual(kguard._sev(ev, "setuid"), "crit")
        # punto 8: una transacción de paquetes es baja sea quien sea
        self.assertEqual(kguard._sev({**ev, "package_tx": True}, "blk"), "low")


class LoginRecords(unittest.TestCase):
    def test_a_loginuid_set_by_something_that_is_not_a_login_program(self):
        pam = ['type=LOGIN msg=audit(1700000000.1:5): pid=999999901 uid=0 subj=unconfined old-auid=4294967295 '
               'auid=1000 tty=(none) old-ses=4294967295 ses=3 res=1']
        forged = ['type=LOGIN msg=audit(1700000000.2:6): pid=999999902 uid=33 old-auid=4294967295 auid=0 '
                  'tty=(none) old-ses=4294967295 ses=9 res=1']
        from arx.modules import containers, exeid
        with mock.patch.object(kcover.os, "readlink", lambda p: "/usr/sbin/sshd" if "999999901" in p
                               else "/usr/sbin/php-fpm8.2"):
            with mock.patch.object(exeid, "another", return_value=False):
                got = kcover.login_records([pam, forged])
            self.assertEqual([(f["kind"], f["sev"], f["target"]["loginuid"]) for f in got], [("self_tamper", "med", 0)])
            # corre otro fichero que el sshd de aquí: en un contenedor es el suyo; fuera, no es un inicio de sesión
            with mock.patch.object(exeid, "another", lambda pid, path: (pid, path) == (999999901, "/usr/sbin/sshd")):
                for box, n in (({"id": "x"}, 0), (None, 1)):
                    with mock.patch.object(containers, "of_process", return_value=box):
                        self.assertEqual(len(kcover.login_records([pam])), n)
        # O-N4: Teleport, xinetd o Webmin (un script de perl: por su comm) abren sesiones con pam_loginuid
        webmin = ['type=LOGIN msg=audit(1700000000.3:7): pid=999999903 uid=0 old-auid=4294967295 auid=1000 '
                  'tty=(none) old-ses=4294967295 ses=11 comm="miniserv.pl" res=1']
        with mock.patch.object(kcover.os, "readlink", lambda p: "/usr/bin/perl"), \
                mock.patch.object(kcover, "_cgroup_text", lambda pid: "0::/system.slice/webmin.service\n"):
            self.assertEqual(kcover.login_records([webmin]), [])
        # campo rc3 (M1 de la revisión): con ese nombre pero fuera de la unidad de Webmin, no
        with mock.patch.object(kcover.os, "readlink", lambda p: "/usr/bin/perl"), \
                mock.patch.object(kcover, "_cgroup_text", lambda pid: "0::/system.slice/php-fpm.service\n"):
            self.assertEqual(len(kcover.login_records([webmin])), 1)

    def test_the_cron_of_a_container_with_its_own_root(self):
        """Incus 6.0.4 en Debian 13: el root del contenedor es un uid de /etc/subuid, y su cron ya salió al leerlo."""
        from arx.modules import yara

        def ev(uid, new, exe="/usr/sbin/cron", old=4294967295):
            return [f"type=LOGIN msg=audit(1700000000.6:1979): pid=999999369 uid={uid} old-auid={old} auid={new} "
                    "tty=(none) old-ses=4294967295 ses=35 res=1",
                    "type=SYSCALL msg=audit(1700000000.6:1979): arch=c00000b7 syscall=64 success=yes exit=1 ppid=48516 "
                    f'pid=999999369 auid={new} uid={uid} comm="cron" exe="{exe}"']
        with mock.patch.object(yara, "_ranges", lambda path: [(524288, 589824), (1074266113, 2074266113)]):
            self.assertEqual(kcover.login_records([ev(1074266113, 1074266113), ev(1074266113, 1074267113)]), [])
            # una cuenta de este servidor, otro mapa, otro programa o una sesión que ya era de alguien: se dice
            for other in (ev(1074266113, 1000), ev(524288, 1074266113), ev(1074266113, 1074266113, "/tmp/cron"),
                          ev(1074266113, 1074266113, old=1000)):
                self.assertEqual([f["sev"] for f in kcover.login_records([other])], ["med"])

    def test_auditd_and_the_connector_agree_on_the_same_act(self):
        """O-N3: el `sudo strace -p sshd` de quien administra, por auditd, es informativo como por el conector."""
        from arx.modules import sensors
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.set_admins({0, 1000}, nonadmins=set())
        line = ('type=SYSCALL msg=audit(1765000000.1:42): arch=c000003e syscall=101 success=yes exit=0 a0=10 a1=4d2 '
                'a2=0 a3=0 pid=999999777 auid=1000 uid=0 comm="strace" exe="/usr/bin/strace" key="arx_ptrace"')
        with mock.patch.object(sensors, "_proc_cgroup", lambda pid: ""), \
                mock.patch.object(sensors.os, "readlink", lambda path: "/usr/sbin/sshd" if "/1234/" in path else "x"):
            ev = sensors.read_ptrace_events([line])
        self.assertEqual(ev[0]["sev"], "info")


class Intrusion(unittest.TestCase):
    def test_an_elevation_is_an_unequivocal_privilege_escalation_of_its_origin(self):
        f = {"kind": "uid_elevation", "sev": "crit", "detail": "x", "target": {"user": "test", "pid": 5}}
        # sin haber comprobado si su cuenta administra, ninguna cuenta se contiene por esto (bloque 3)
        self.assertIsNone(intrusion.signal_of({**f, "target": {**f["target"], "account_admin": None}}))
        self.assertEqual(intrusion.actor_of(f), ("test", []))
        self.assertEqual(intrusion.signal_of(f), (intrusion.PRIVESC, 4))
        sig = {"cls": intrusion.PRIVESC, "sev": 4, "kind": "uid_elevation"}
        self.assertTrue(intrusion._unambiguous(sig))
        self.assertTrue(intrusion.confirmed([sig], "user"))
        self.assertFalse(intrusion.confirmed([sig], "admin"))       # quien administra necesita otra clase
        self.assertEqual(intrusion.tactic_of({"kind": "memory_access", "cls": intrusion.PRIVESC}), intrusion.TA_CRED)
        self.assertEqual(intrusion.signal_of({"kind": "data_destruction", "sev": "crit"}), (intrusion.IMPACT, 4))

    def test_response_contains_only_what_is_critical(self):
        for kind in response.KERNEL_COVER_CONTAIN:
            self.assertTrue(response.unequivocal({"kind": kind, "sev": "crit"}), kind)
            self.assertFalse(response.unequivocal({"kind": kind, "sev": "high"}), kind)
            self.assertIn(kind, response._PLAN)
        for kind in ("service_stop", "timestomp", "hidden_mount", "system_binary_modified", "bpf_load",
                     "io_uring_use"):
            self.assertEqual(response.classify({"kind": kind, "sev": "high"})["tier"], 0, kind)


class Attack(unittest.TestCase):
    def test_every_new_kind_has_its_technique(self):
        want = {"uid_elevation": ["T1068"], "memory_access": ["T1003.007"], "agent_hijack": ["T1563.001"],
                "disk_wipe": ["T1561"], "data_destruction": ["T1485"], "service_stop": ["T1489"],
                "timestomp": ["T1070.006"], "system_binary_modified": ["T1554"]}
        for kind, ids in want.items():
            self.assertEqual(attack.technique_ids(kind), ids, kind)
        self.assertEqual(attack.technique_ids("uid_elevation", {"via": "kernel"}), ["T1548"])
        self.assertEqual(attack.technique_ids("hidden_mount", {"root": "/", "mount_point": "/proc/7"}), ["T1564.013"])
        self.assertEqual(attack.technique_ids("executables", {"timestomp": {"mtime": 1}}), ["T1070.006"])
        for ids in attack.BY_KIND.values():
            for t in ids:
                self.assertIn(t, attack.NAMES)


@_fakeproc.isolated
class KernelPrograms(unittest.TestCase):
    """kguard: los programas se ensamblan (el verificador del núcleo los prueba en el test de root)."""
    OFF = {"hooks": {h: i for i, h in enumerate(kguard.HOOKS, 1)}, "loginuid": 2000, "tgid": 1200, "comm": 1800,
           "cred_uid": 4, "cred_euid": 20, "cred_suid": 12, "cred_fsuid": 32, "cred_gid": 12, "cred_egid": 28,
           "cred_sgid": 20, "cred_fsgid": 36, "f_mode": 20, "f_inode": 32, "i_mode": 0, "i_rdev": 60,
           "i_ino": 64, "d_inode": 48, "unix_path": 760, "path_dentry": 8, "group_leader": 1440,
           "start_boottime": 1728, "d_name": 32, "d_parent": 24, "qstr_name": 8, "i_uid": 4,
           "mm": 2152, "exe_file": 952, "i_sb": 40, "s_dev": 16,
           "ctime_sec": 120, "ctime_nsec": 128, "ctime_nsec_w": 4,   # 0.1.2 · lim-kernel (L1-7): clave con ctime
           "cred_user_ns": 136, "ns_level": 200, "cred_group_info": 152, "gi_ngroups": 4, "gi_gid": 8,
           "sk_peer_cred": 600,
           "arg": {"setuid": {"new": 0, "old": 1}, "setgid": {"new": 0, "old": 1}, "setgroups": {"new": 0, "old": 1},
                   "ptrace": {"child": 0, "mode": 1}, "blk": {"file": 0}, "blkpg": {"file": 0, "cmd": 1},
                   "agent": {"other": 1}, "userns": {}}}
    FDS = {k: n for n, k in enumerate(("state", "seq", "admins", "victims", "mounted", "agents", "log", "marked",
                                       "nonadmins", "sessions", "fcaps", "userns", "slices", "sgids"), 3)}

    def test_they_assemble_with_and_without_loginuid(self):
        for hook in [h for h in kguard.HOOKS if h not in kguard.SHIELD_HOOKS]:   # los de kshield: su propia prueba
            for task_btf in (True, False):
                code = kguard.program(hook, self.OFF, self.FDS, task_btf)
                self.assertEqual(len(code) % 8, 0, hook)
                self.assertLess(len(code) // 8, 4096)

    def test_only_unequivocal_hooks_can_deny(self):
        """userns nunca niega; sin loginuid (núcleos < 5.11) ningún gancho niega."""
        def denies(hook, task_btf=True):
            code = kguard.program(hook, self.OFF, self.FDS, task_btf)
            ops = [code[i:i + 8] for i in range(0, len(code), 8)]
            # «mov r7, 1» es la decisión de negar
            return any(op[0] == 0xB7 and op[1] & 0xF == 7 and struct.unpack("<i", op[4:])[0] == 1 for op in ops)
        self.assertTrue(denies("setuid"))
        self.assertTrue(denies("ptrace"))
        self.assertFalse(denies("userns"))
        self.assertFalse(denies("setuid", task_btf=False))

    def test_the_session_class_is_decided_in_the_kernel(self):
        code = kguard.program("blk", self.OFF, self.FDS)
        loads = [code[i:i + 8] for i in range(0, len(code), 8) if code[i] == 0x18]
        fds = {struct.unpack("<i", op[4:])[0] for op in loads}
        self.assertTrue({self.FDS[k] for k in ("marked", "nonadmins", "admins", "sessions")} <= fds)

    def test_groups_only_from_the_initial_namespace_and_only_sensitive_ones(self):
        """Punto 3 (O-N1, O-N2): setgid/setgroups miran el espacio de nombres de la credencial nueva y el mapa de gid
        sensibles; un contenedor sin privilegios, mpm-itk o el krb5_child de SSSD no son candidatos."""
        def fds_loaded(code):
            return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x18}
        for hook in ("setgid", "setgroups"):
            code = kguard.program(hook, self.OFF, self.FDS)
            self.assertIn(self.FDS["sgids"], fds_loaded(code), hook)
            self.assertLess(len(code) // 8, 4096)
        self.assertNotIn(self.FDS["sgids"], fds_loaded(kguard.program("setuid", self.OFF, self.FDS)))
        self.assertFalse(kguard.DENY_SERVICES["setgid"] or kguard.DENY_SERVICES["setgroups"])   # punto 13
        gids = kguard.sensitive_gids()
        self.assertEqual(gids[0], 0)
        self.assertEqual(gids, sorted(set(gids)))
        # el aviso de setgroups lleva los grupos ganados (la máscara por posición)
        ev = {"action": "kcover", "hook": "setgroups", "pid": 10, "uid": 33, "loginuid": 1001, "class": "nonadmin",
              "denied": True, "b": 1, "exe": "/usr/sbin/x", "comm": "x"}
        f = kguard.findings([ev])[0]
        self.assertEqual((f["kind"], f["target"]["groups"]), ("gid_elevation", [0]))

    def test_user_namespaces_have_their_own_map_by_account(self):
        """S17: 2100 unshare en 484 ms barrían el registro LRU; userns va a su propio mapa, por cuenta."""
        def fds_loaded(code):
            return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x18}
        code = kguard.program("userns", self.OFF, self.FDS)
        self.assertIn(self.FDS["userns"], fds_loaded(code))
        self.assertNotIn(self.FDS["log"], fds_loaded(code))
        for hook in ("setuid", "ptrace", "blk", "agent"):
            got = fds_loaded(kguard.program(hook, self.OFF, self.FDS))
            self.assertIn(self.FDS["log"], got)
            self.assertNotIn(self.FDS["userns"], got)

    def test_learned_file_capabilities_are_let_through_and_recorded(self):
        """O7: el selinux_child de SSSD ≥ 2.10 (`%caps(cap_setuid,cap_setgid=p)` en sssd.spec.in) hace setuid(0) desde
        la cuenta sssd: el núcleo lo deja (DEC_FCAP) si su inodo está en el mapa; sin los campos, como antes."""
        def fds_loaded(code):
            return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x18}

        def movs_r7(code):
            return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8)
                    if code[i] == 0xB7 and code[i + 1] & 0xF == 7}
        for hook in kguard.CREDENTIAL_HOOKS:
            code = kguard.program(hook, self.OFF, self.FDS)
            self.assertIn(self.FDS["fcaps"], fds_loaded(code), hook)
            self.assertIn(kguard.DEC_FCAP, movs_r7(code))
        self.assertNotIn(self.FDS["fcaps"], fds_loaded(kguard.program("ptrace", self.OFF, self.FDS)))
        self.assertNotIn(self.FDS["fcaps"], fds_loaded(kguard.program("setuid", self.OFF, self.FDS, False)))
        off = {k: v for k, v in self.OFF.items() if k != "exe_file"}
        self.assertNotIn(self.FDS["fcaps"], fds_loaded(kguard.program("setuid", off, self.FDS)))
        # lo apuntado así: ni negado, ni parado, ni hallazgo (lo cruza privwatch, que ya lo justifica)
        value = bytearray(104)
        struct.pack_into("<Q", value, kguard.O_DEC, kguard.DEC_FCAP | kguard.CLS_SERVICE << 8)
        ev = kguard.decode(struct.pack("<Q", 1 << 32 | 77), bytes(value))
        self.assertEqual((ev["hook"], ev["denied"], ev.get("fcap"), ev["class"]), ("setuid", False, True, "service"))
        self.assertFalse(kguard.should_stop(ev))
        self.assertEqual(kguard.findings([{**ev, "action": "kcover", "exe": "/usr/libexec/sssd/selinux_child"}]), [])

    def test_file_capabilities_of_a_verified_package_count_as_learned(self):
        """Punto 10 (O7): el selinux_child de SSSD vive en /usr/libexec/sssd (la base no baja ahí) o se instala después
        del sellado: si su paquete lo instaló y su resumen cuadra, cuenta como aprendido; se rehace al cambiar la base
        de paquetes."""
        from arx.modules import provenance
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "libexec", "sssd"))
        child = os.path.join(d, "libexec", "sssd", "selinux_child")
        planted = os.path.join(d, "libexec", "sssd", "planted")
        plain = os.path.join(d, "libexec", "sssd", "ldap_child")
        for f in (child, planted, plain):
            open(f, "w").close()
        v2 = struct.pack("<IIIII", 0x02000001, 1 << kguard.CAP_SETUID | 1 << kguard.CAP_SETGID, 0, 0, 0)
        dac = struct.pack("<IIIII", 0x02000001, 1 << 2, 0, 0, 0)
        caps = {child: v2, planted: v2, plain: dac}
        kcover._state.pop("pkg_fcaps", None)
        self.addCleanup(kcover._state.pop, "pkg_fcaps", None)
        with mock.patch.object(kcover.os, "getxattr", lambda p, n, follow_symlinks=True: caps[p], create=True), \
                mock.patch.object(provenance, "package_of", lambda p: "sssd-ipa" if p != planted else None), \
                mock.patch.object(provenance, "intact", lambda p, pkg: True), \
                mock.patch.object(kcover, "pkgdb_signature", lambda files=None: ("s1",)):
            got = kcover.packaged_fcaps(0.0, scan=((os.path.join(d, "libexec"), 2),))
            self.assertEqual(got, [child])
            caps[child] = dac                                              # en caché mientras no cambie la base
            self.assertEqual(kcover.packaged_fcaps(1.0, scan=((os.path.join(d, "libexec"), 2),)), [child])
        with mock.patch.object(kcover.os, "getxattr", lambda p, n, follow_symlinks=True: caps[p], create=True), \
                mock.patch.object(provenance, "package_of", lambda p: "sssd-ipa"), \
                mock.patch.object(provenance, "intact", lambda p, pkg: True), \
                mock.patch.object(kcover, "pkgdb_signature", lambda files=None: ("s2",)):
            self.assertEqual(kcover.packaged_fcaps(2.0, scan=((os.path.join(d, "libexec"), 2),)), [planted])

    def test_the_gate_keeps_the_fcap_paths_for_minute_zero(self):
        from arx import config
        from arx.modules import selfprotect

        class Maps:
            def __init__(self):
                self.fcaps = None

            def set_sessions(self, ids):
                pass

            def set_marked(self, tgids):
                pass

            def set_fcaps(self, keys):
                self.fcaps = keys
        k = selfprotect.Keeper({})
        k.maps = Maps()
        k.set_kernel_state([], [], ["/usr/libexec/sssd/selinux_child"])
        saved = config.read_json(config.state_dir() / selfprotect.FCAPS_STATE, {})
        self.assertEqual(saved["paths"], ["/usr/libexec/sssd/selinux_child"])
        self.assertEqual(k.fcap_paths, ["/usr/libexec/sssd/selinux_child"])

    def test_the_gate_checks_the_capability_itself(self):
        v2 = struct.pack("<IIIII", 0x02000001, 1 << kguard.CAP_SETUID | 1 << kguard.CAP_SETGID, 0, 0, 0)
        dac = struct.pack("<IIIII", 0x02000001, 1 << 2, 0, 0, 0)
        self.assertTrue(kguard.fcap_setid(v2))
        self.assertFalse(kguard.fcap_setid(dac))
        self.assertFalse(kguard.fcap_setid(b"\x01\x00"))
        mi = ("22 1 0:31 /@ / rw,relatime shared:1 - btrfs /dev/vda3 rw\n"
              "23 22 0:45 /@home /home rw,relatime shared:2 - btrfs /dev/vda3 rw\n")
        self.assertEqual(kguard.sb_dev("/usr/libexec/sssd/selinux_child", mi), 31)
        self.assertEqual(kguard.sb_dev("/home/x", mi), 45)
        true = shutil.which("true") or "/usr/bin/true"
        st = os.stat(true)
        if st.st_uid != 0 or st.st_mode & 0o022:
            self.skipTest("sin un programa de root para probar")
        caps = {true: v2}
        keys = kguard.fcap_keys([true, "relative", os.path.realpath(__file__)],
                                getxattr=lambda p, name: caps.get(p, dac), mountinfo="")
        # 0.1.2 · lim-kernel (L1-7): la clave es kshield.exe_key (inodo, s_dev, ctime)
        self.assertEqual({struct.unpack_from("<Q", k)[0] for k in keys}, {st.st_ino})   # el de la prueba: fuera
        self.assertEqual(kguard.fcap_keys([true], getxattr=lambda p, name: dac), set())

    def test_disk_tools_and_package_transactions(self):
        """O6/S10: grub-install desde unattended-upgrades, dmeventd, mkfs.*: bajo y nunca parado."""
        self.assertTrue(kguard._disk_tool("/usr/sbin/grub-install"))
        self.assertTrue(kguard._disk_tool("/usr/sbin/mkfs.ext4"))
        self.assertTrue(kguard._disk_tool("/usr/sbin/dmeventd"))
        self.assertFalse(kguard._disk_tool("/usr/bin/dd"))
        self.assertFalse(kguard._disk_tool("/tmp/grub-install"))
        ev = {"hook": "blk", "pid": 9, "denied": True, "class": "service", "package_tx": True}
        self.assertFalse(kguard.should_stop(ev))
        with mock.patch.object(kguard, "_packaged", return_value=True):
            self.assertEqual(kguard._sev(ev, "blk"), "low")
            self.assertEqual(kguard._sev({**ev, "package_tx": False, "exe": "/usr/sbin/grub-install"}, "blk"), "low")
            self.assertEqual(kguard._sev({**ev, "package_tx": False, "exe": "/usr/bin/dd"}, "blk"), "high")
        p = FakeProc()
        self.addCleanup(p.close)
        sysd = tempfile.mkdtemp(dir=p.root)
        mgr = {n: os.path.join(sysd, n) for n in ("dpkg", "unattended-upgrade", "python3", "bash", "dd", "grub")}
        for path in mgr.values():
            open(path, "w").close()
        paths = (mgr["dpkg"], mgr["unattended-upgrade"])
        p.add(10, 1, 5, exe=mgr["python3"], argv=[mgr["python3"], mgr["unattended-upgrade"]])
        p.add(11, 10, 6, exe=mgr["dpkg"])
        p.add(12, 11, 7, exe=mgr["grub"])
        p.add(13, 1, 5, exe=mgr["python3"], argv=[mgr["python3"], mgr["unattended-upgrade"]])
        p.add(14, 13, 6, exe=mgr["grub"])                                    # sin dpkg: el script basta
        p.add(20, 1, 5, exe=mgr["bash"])
        p.add(21, 20, 6, exe=mgr["dd"])
        self.assertTrue(kguard.package_transaction(12, proc=p.root, paths=paths))
        self.assertTrue(kguard.package_transaction(14, proc=p.root, paths=paths))
        self.assertFalse(kguard.package_transaction(21, proc=p.root, paths=paths))
        # lo que corre cada uno, y su script, se miran por el camino que no espera a nadie
        from arx.modules import fusefence
        with mock.patch.object(fusefence, "is_one_of", return_value=False) as asked:
            self.assertFalse(kguard.package_transaction(14, proc=p.root, paths=paths))
        self.assertEqual([c.args[0] for c in asked.call_args_list],
                         [f"{p.root}/14/exe", f"{p.root}/13/exe", mgr["unattended-upgrade"]])
        # S-N3: un padre llamado dpkg que no es el dpkg del sistema (cp /bin/sh /tmp/x/dpkg), o el script detrás de -c
        fake = os.path.join(tempfile.mkdtemp(dir=p.root), "dpkg")
        open(fake, "w").close()
        p.add(30, 1, 5, exe=fake)
        p.add(31, 30, 6, exe=mgr["dd"])
        p.add(32, 1, 5, exe=mgr["python3"], argv=[mgr["python3"], "-c", "x", mgr["unattended-upgrade"]])
        p.add(33, 32, 6, exe=mgr["dd"])
        self.assertFalse(kguard.package_transaction(31, proc=p.root, paths=paths))
        self.assertFalse(kguard.package_transaction(33, proc=p.root, paths=paths))

    def test_decode_and_who_is_stopped(self):
        value = struct.pack("<QQQQQQQQQ", 2, 99, (1000 << 32) | 0, 501, 7, 722, 0, 1 | (kguard.CLS_NONADMIN << 8),
                            12_340_000_000) + b"python3".ljust(16, b"\0") + b"sshd".ljust(16, b"\0")
        ev = kguard.decode(struct.pack("<Q", (2 << 32) | 4803), value)
        self.assertEqual((ev["hook"], ev["pid"], ev["uid"], ev["loginuid"], ev["denied"], ev["class"], ev["comm2"],
                          ev["birth_ns"]), ("ptrace", 4803, 0, 501, True, "nonadmin", "sshd", 12_340_000_000))
        self.assertTrue(kguard.should_stop(ev))
        # una sesión de administración o una desconocida nunca se para (bloque 3)
        self.assertFalse(kguard.should_stop({**ev, "class": "admin"}))
        self.assertFalse(kguard.should_stop({**ev, "class": "unknown"}))
        # un servicio: solo si lo negó el núcleo o su programa no es de un paquete o es temporal (bloque 11)
        blk = {"hook": "blk", "pid": 9, "loginuid": None, "denied": False, "class": "service"}
        with mock.patch.object(kguard, "_packaged", lambda exe, *_a: exe == "/usr/bin/dd" or None):
            self.assertFalse(kguard.should_stop({**blk, "exe": "/usr/bin/dd"}))
        self.assertTrue(kguard.should_stop({**blk, "exe": "/tmp/.x/wiper"}))
        self.assertFalse(kguard.should_stop({**blk, "exe": "/tmp/.x/wiper", "mode": "nolu"}))   # bloque 10
        self.assertFalse(kguard.should_stop({"hook": "ptrace", "pid": 9, "denied": False, "class": "service"}))
        self.assertFalse(kguard.should_stop({"hook": "userns", "pid": 9, "denied": False, "class": "nonadmin"}))
        # la identidad por el nacimiento (S11): 12,34 s desde el arranque son 1234 ticks a 100 Hz
        with mock.patch.object(kguard, "_clk_tck", return_value=100):
            self.assertTrue(kguard.same_birth(4803, 12_340_000_000, 1234))
            self.assertFalse(kguard.same_birth(4803, 12_340_000_000, 1300))

    def test_findings_of_each_hook(self):
        base = {"action": "kcover", "pid": 10, "uid": 0, "comm": "x", "exe": "/tmp/x", "n": 1}
        from arx.modules import provenance
        with mock.patch.object(provenance, "package_of", lambda exe: "pkg" if exe.startswith("/usr/") else None):
            got = kguard.findings([
                {**base, "hook": "setuid", "denied": True, "loginuid": 1000, "a": 1000, "class": "nonadmin"},
                {**base, "hook": "ptrace", "denied": False, "loginuid": None, "a": 722, "comm2": "sshd",
                 "class": "service"},
                {**base, "hook": "ptrace", "denied": False, "loginuid": None, "a": 722, "comm2": "sshd",
                 "class": "service", "exe": "/usr/sbin/kcarectl"},                 # EDR, KernelCare (O10)
                {**base, "hook": "blk", "denied": True, "loginuid": 1000, "a": (254 << 20) | 0, "class": "nonadmin"},
                {**base, "hook": "agent", "denied": False, "loginuid": 501, "a": 1000, "class": "admin"},
                {**base, "hook": "blk", "denied": False, "loginuid": 1002, "a": 8 << 20, "class": "unknown"},
                {**base, "hook": "userns", "loginuid": 1000, "uid": 1000}])
        self.assertEqual([(f["kind"], f["sev"]) for f in got],
                         [("uid_elevation", "crit"), ("memory_access", "crit"), ("memory_access", "high"),
                          ("disk_wipe", "crit"), ("agent_hijack", "info"), ("disk_wipe", "med")])
        self.assertIn("254:0", got[3]["detail"])
        # O5: lo de una sesión de administración o una desconocida no entra en ninguna historia de intrusión
        self.assertIsNone(intrusion.signal_of(got[4]))
        self.assertIsNone(intrusion.signal_of(got[5]))
        self.assertEqual(intrusion.signal_of(got[0])[0], intrusion.PRIVESC)

    def test_accounts_are_checked_when_their_session_appears(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "user.slice", "user-1000.slice"))
        judged = []
        acc = kguard.Accounts(cgroup_root=root, judge=lambda uid: judged.append(uid) or uid == 1000)
        admins_, nonadmins, changed = acc.refresh()
        self.assertEqual((set(admins_), nonadmins, changed), ({1000}, set(), True))
        self.assertEqual(admins_[1000], os.stat(os.path.join(root, "user.slice", "user-1000.slice")).st_ino)
        os.makedirs(os.path.join(root, "user.slice", "user-1001.slice"))     # una sesión nueva: al momento
        admins_, nonadmins, changed = acc.refresh(extra=[1500])
        self.assertEqual((nonadmins, changed), ({1001, 1500}, True))
        self.assertEqual(admins_.get(1500), None)
        self.assertEqual(acc.refresh()[2], False)                             # sin cambios, no se vuelve a juzgar
        self.assertEqual(judged.count(1000), 1)

    def test_mounted_disks_include_the_whole_disk_and_what_is_below(self):
        sysd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, sysd, True)
        for dev, parent, slaves in (("8:1", "8:0", ()), ("253:0", None, ("8:2",)), ("8:2", "8:0", ())):
            d = os.path.join(sysd, "dev", "block", dev)
            os.makedirs(os.path.join(d, "slaves"), exist_ok=True)
            if parent:
                open(os.path.join(d, "partition"), "w").write("1")
                os.makedirs(os.path.join(sysd, "dev", "block"), exist_ok=True)
                with open(os.path.join(d, "..", "dev"), "w") as f:   # el «../dev» del disco entero
                    f.write(parent + "\n")
            for sl in slaves:
                os.makedirs(os.path.join(d, "slaves", sl))
                with open(os.path.join(d, "slaves", sl, "dev"), "w") as f:
                    f.write(sl + "\n")
        mi = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n23 22 253:0 / /srv rw - xfs /dev/mapper/vg-srv rw\n" \
             "24 22 0:22 / /proc rw - proc proc rw\n"
        got = kguard.mounted_devs(mi, sys_root=sysd, swaps="Filename\n")
        blk = kguard.DEV_BLK << 32
        self.assertEqual(got, {kguard.kernel_dev(8, 1) | blk, kguard.kernel_dev(8, 0) | blk,
                               kguard.kernel_dev(253, 0) | blk, kguard.kernel_dev(8, 2) | blk})

    def test_stacked_devices_btrfs_and_pass_through(self):
        """S14: lo que cuelga encima de lo montado (holders), btrfs (0:N en mountinfo: su fuente) y /dev/sg*."""
        sysd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, sysd, True)
        def dev(name, num, partition=None, holders=(), sg=None):
            d = os.path.join(sysd, "devices", name)
            os.makedirs(os.path.join(d, "holders"), exist_ok=True)
            os.makedirs(os.path.join(d, "slaves"), exist_ok=True)
            open(os.path.join(d, "dev"), "w").write(num + "\n")
            if partition:
                open(os.path.join(d, "partition"), "w").write("1")
            for h in holders:
                os.symlink(os.path.join(sysd, "devices", h), os.path.join(d, "holders", h))
            if sg:
                os.makedirs(os.path.join(d, "device", "scsi_generic", "sg0"))
                open(os.path.join(d, "device", "scsi_generic", "sg0", "dev"), "w").write(sg + "\n")
            os.makedirs(os.path.join(sysd, "dev", "block"), exist_ok=True)
            os.symlink(d, os.path.join(sysd, "dev", "block", num))
            os.makedirs(os.path.join(sysd, "block"), exist_ok=True)
            if not partition:
                os.symlink(d, os.path.join(sysd, "block", name))
        dev("dm-7", "253:7")
        dev("sda", "8:0", sg="21:0")
        dev("sda1", "8:1", partition=True, holders=("dm-7",))
        with open(os.path.join(sysd, "devices", "sda1", "..", "dev"), "w") as f:
            f.write("8:0\n")
        mi = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        got = kguard.mounted_devs(mi, sys_root=sysd, swaps="Filename\n")
        blk, chr_ = kguard.DEV_BLK << 32, kguard.DEV_CHR << 32
        self.assertIn(kguard.kernel_dev(253, 7) | blk, got)          # el dm montado encima de la partición
        self.assertIn(kguard.kernel_dev(21, 0) | chr_, got)          # su /dev/sg0
        self.assertEqual(kguard.kernel_dev(8, 1) >> 20, 8)

    def test_agent_sockets_are_recognised_by_name(self):
        """O2/S13: por su nombre y el de su directorio, no por un número de inodo que cada tmpfs repite."""
        yes = [(b"agent.4242", b"ssh-AbC123"), (b"S.gpg-agent.ssh", b"gnupg"), (b"ssh-agent.socket", b"1000"),
               (b"ssh", b"keyring"), (b"s.dfe12.agent.x", b"agent")]
        no = [(b"agent.sock", b"ssh-x"), (b"stdout", b"journal"), (b"system_bus_socket", b"dbus"),
              (b"php-fpm.sock", b"php"), (b"agent.1", b"tmp"), (b"ssh-agent.socket.bak", b"1000"), (b"ssh", b"run")]
        for name, parent in yes:
            self.assertTrue(kguard.is_agent_name(name, parent), name)
        for name, parent in no:
            self.assertFalse(kguard.is_agent_name(name, parent), name)
        code = kguard.program("agent", self.OFF | {"d_name": 32, "d_parent": 24, "qstr_name": 8, "i_uid": 4},
                              self.FDS)
        self.assertEqual(len(code) % 8, 0)


class BpfLoads(unittest.TestCase):
    def test_the_bpf_program_assembles_with_and_without_loads(self):
        off = {"hooks": {"read": 1, "load": 2, "bpf": 3}, "arg": {"read": 1, "load": 0, "bpf": 0, "attr": 1},
               "loginuid": 2000, "group_leader": 16, "start": 24}
        plain = modguard.bpf_program(off, 5, 6, 7)
        maps = {"marked": 12, "nonadmins": 13, "admins": 14, "sessions": 15}
        loads = modguard.bpf_program(off, 5, 6, 7, 8, maps, 10, 11)
        self.assertGreater(len(loads), len(plain))
        self.assertEqual(len(loads) % 8, 0)

    def test_findings_by_decision(self):
        ev = {"action": "kernel_code", "kind": "bpf_load", "pid": 3, "uid": 0, "comm": "loader", "prog_type": 2,
              "insns": 40, "user": "test", "loginuid": 1000}
        with mock.patch.object(kcover, "inspect_bpf_soon") as soon:
            got = modguard.findings([{**ev, "decision": "denied"}, {**ev, "decision": "observed"},
                                     {**ev, "decision": "admin"}, {**ev, "decision": "allowed"}])
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("bpf_load", "crit"), ("bpf_load", "high")])
        self.assertEqual(soon.call_count, 4)    # lo que hace el programa se mira siempre, al momento
        self.assertIn("kprobe", got[0]["detail"])


class ExecTap(unittest.TestCase):
    def setUp(self):
        self.p = FakeProc()
        self.addCleanup(self.p.close)
        kexec.drain()
        kcover._state["stops"].clear()
        kcover._state["reported"].clear()
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.set_admins({0, 1000}, nonadmins={1001})     # punto 2: «no administra», solo lo comprobado

    def test_only_touch_and_systemctl_are_kept(self):
        self.p.add(10, 1, 5, exe="/usr/bin/ls")
        self.p.add(11, 1, 5, exe="/usr/bin/touch", argv=["touch", "-r", "/etc/hostname", "/tmp/x"])
        self.assertIsNone(kexec.observe_exec(10, proc=self.p.root))
        rec = kexec.observe_exec(11, proc=self.p.root)
        self.assertEqual(rec["argv"][:2], ["touch", "-r"])
        self.assertEqual(len(kexec.drain()), 1)

    def test_touch_forging_dates_from_cron_a_service_or_a_session_that_does_not_administer(self):
        self.assertEqual(kcover._touch_forges(["touch", "-d", "2019-01-01", "f"]), "-d")
        self.assertEqual(kcover._touch_forges(["touch", "--reference=/bin/ls", "f"]), "--reference")
        self.assertEqual(kcover._touch_forges(["touch", "-cr", "/bin/ls", "f"]), "-r")
        self.assertIsNone(kcover._touch_forges(["touch", "-c", "f"]))
        r = {"exe": "/usr/bin/touch", "argv": ["touch", "-r", "/bin/ls", "/usr/local/bin/x"], "package": False}
        got = kcover.judge_execs(None, [
            {**r, "loginuid": 1500, "cgroup": "user.slice/user-1500.slice/session-5.scope"},   # sin comprobar: nada
            {**r, "loginuid": None, "cgroup": "system.slice/nginx.service"},
            {**r, "loginuid": 0, "cgroup": "system.slice/cron.service"},
            {**r, "loginuid": 1001, "cgroup": "user.slice/user-1001.slice/session-4.scope"},
            {**r, "loginuid": 1000, "cgroup": "user.slice/user-1000.slice/session-2.scope"},   # administra
            {**r, "loginuid": None, "cgroup": "system.slice/x.service", "package": True}])      # un paquete
        self.assertEqual([f["target"]["context"] for f in got], ["service", "cron", "session"])
        self.assertEqual({f["kind"] for f in got}, {"timestomp"})

    def test_touch_options_like_its_getopt(self):
        """S21: `--ref=`, `--da=`, `--d` (abreviaturas que getopt_long acepta) ponen fecha; --time no."""
        self.assertEqual(kcover._touch_forges(["touch", "--ref=/bin/ls", "f"]), "--reference")
        self.assertEqual(kcover._touch_forges(["touch", "--da=2019-01-01", "f"]), "--date")
        self.assertEqual(kcover._touch_forges(["touch", "--d", "2019-01-01", "f"]), "--date")
        self.assertIsNone(kcover._touch_forges(["touch", "--t=atime", "f"]))
        self.assertIsNone(kcover._touch_forges(["touch", "--", "-d"]))
        self.assertEqual(kcover._touch_args(["touch", "-d", "2019-01-01", "f"])[1], ["f"])
        self.assertEqual(kcover._touch_args(["touch", "-cr", "/bin/ls", "a", "b"])[1], ["a", "b"])
        self.assertEqual(kcover._touch_args(["touch", "--reference", "/bin/ls", "a"])[1], ["a"])

    def test_the_tasks_the_guardian_left_are_picked_up_by_the_next_one(self):
        own = [f"arx-maint-99{i}-1234567-{i}.scope" for i in range(6)]
        stop = {"exe": "/usr/bin/systemctl", "loginuid": None, "parent_exe": "/usr/bin/python3",
                "parent_argv": ["python3"], "package": False}
        from arx.modules import provenance

        def judged(units, cgroup):
            fresh = {"stops": collections.deque(), "reported": set()}   # cada caso, sin lo que ya dijo el anterior
            with mock.patch.object(provenance, "package_of", return_value=None), \
                    mock.patch.dict(kcover._state, fresh):
                return [f["kind"] for f in kcover.judge_execs(
                    {0}, [{**stop, "cgroup": cgroup, "argv": ["systemctl", "stop", *units]}], now=7000.0)]
        for cgroup in ("/arx.slice/arx.service", "system.slice/arx.service"):
            self.assertEqual(judged(own, cgroup), [])
        self.assertEqual(judged(own, "system.slice/x.service"), ["service_stop"])
        self.assertEqual(judged(own, "system.slice/arx.service.d"), ["service_stop"])
        others = ["mysql", "postgresql", "nginx", "cron", "ssh"]
        self.assertEqual(judged(others, "/arx.slice/arx.service"), ["service_stop"])

    def test_globs_rescue_and_wrappers_in_service_stops(self):
        """S21: `systemctl stop '*.service'` cuenta lo que alcanza; `isolate rescue.target`/`emergency`, también; y que
        quien pide sea `service` (de un paquete) o `bash -c` no lo exime."""
        cron = {"exe": "/usr/bin/systemctl", "loginuid": None, "cgroup": "system.slice/cron.service",
                "parent_exe": "/usr/bin/bash", "parent_argv": ["bash", "-c", "x"], "package": False}
        many = {f"u{i}.service" for i in range(7)}
        verb, units = kcover._stop_units(["systemctl", "stop", "*.service"], expand=lambda pat: many)
        self.assertEqual((verb, len(units)), ("stop", 7))
        self.assertEqual(len(kcover._stop_units(["systemctl", "isolate", "rescue.target"])[1]), kcover.STOP_MIN_UNITS)
        self.assertEqual(len(kcover._stop_units(["systemctl", "emergency"])[1]), kcover.STOP_MIN_UNITS)
        self.assertEqual(kcover._stop_units(["systemctl", "isolate", "multi-user.target"]), (None, []))
        from arx.modules import provenance
        with mock.patch.object(provenance, "package_of", return_value="pkg"):
            got = kcover.judge_execs({0}, [{**cron, "argv": ["systemctl", "isolate", "rescue.target"]}], now=5000.0)
            self.assertEqual([f["kind"] for f in got], ["service_stop"])
            self.assertEqual(got[0]["target"]["units"], ["rescue.target"])
            svc = {**cron, "parent_exe": "/usr/sbin/service", "parent_argv": ["service", "x", "stop"]}
            got = []
            for i, u in enumerate(("mysql", "postgresql", "nginx", "cron", "arx")):
                got += kcover.judge_execs({0}, [{**svc, "argv": ["systemctl", "stop", u]}], now=6000.0 + i)
            self.assertEqual([f["kind"] for f in got], ["service_stop"])
            # un programa concreto de un paquete (needrestart) sí exime
            nr = {**cron, "parent_exe": "/usr/sbin/needrestart", "parent_argv": ["needrestart"]}
            self.assertEqual(kcover.judge_execs({0}, [{**nr, "argv": ["systemctl", "stop", "a", "b", "c", "d", "e"]}],
                                                now=7000.0), [])

    def test_one_queue_per_command_and_what_does_not_fit_is_counted(self):
        self.p.add(20, 1, 5, exe="/usr/bin/touch", argv=["touch", "f"])
        self.p.add(21, 1, 5, exe="/usr/bin/systemctl", argv=["systemctl", "stop", "x"])
        kexec.observe_exec(21, proc=self.p.root)
        before = kexec.status()["dropped"]
        for _ in range(kexec.MAX + 40):
            kexec.observe_exec(20, proc=self.p.root)
        self.assertEqual(kexec.status()["dropped"] - before, 40)
        self.assertIn("/usr/bin/systemctl", [r["exe"] for r in kexec.drain()])

    def test_a_burst_of_service_stops(self):
        base = {"exe": "/usr/bin/systemctl", "loginuid": 1001, "cgroup": "user.slice/user-1001.slice/session-4.scope",
                "parent_exe": "/usr/bin/bash", "parent_argv": ["bash", "/tmp/wipe.sh"], "package": False}
        now = 1000.0
        got = kcover.judge_execs({0}, [{**base, "argv": ["systemctl", "stop", "mysql", "postgresql"]}], now=now)
        got += kcover.judge_execs({0}, [{**base, "argv": ["systemctl", "disable", "--now", "nginx", "cron", "arx"]}],
                                  now=now + 10)
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("service_stop", "high")])
        self.assertEqual(got[0]["target"]["requester"], "/tmp/wipe.sh")
        # quien administra, o reiniciar (restart), no
        privwatch.set_admins({0, 1001}, nonadmins=set())
        self.assertEqual(kcover.judge_execs({0, 1001}, [{**base, "argv": ["systemctl", "stop", "a", "b", "c", "d",
                                                                          "e"]}], now=now + 20), [])


class Mounts(unittest.TestCase):
    def setUp(self):
        try:
            os.unlink(kcover._path())
        except OSError:
            pass

    def test_a_mount_over_a_process_and_hidepid(self):
        mi = ("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
              "24 22 0:22 / /proc rw - proc proc rw\n")
        self.assertEqual(kcover.hidden_mounts(mi), [])            # lo primero que se ve, se aprende
        hide = mi + "30 24 8:1 /tmp/empty /proc/4242 rw - ext4 /dev/sda1 rw\n"
        got = kcover.hidden_mounts(hide.replace("proc proc rw", "proc proc rw,hidepid=invisible"))
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("hidden_mount", "crit"), ("hidden_mount", "high")])
        self.assertEqual(got[0]["target"]["pid"], 4242)
        self.assertEqual(attack.technique_ids("hidden_mount", got[0]["target"]), ["T1564.013"])
        self.assertEqual(kcover.hidden_mounts(mi.replace("proc proc rw", "proc proc rw,hidepid=invisible")), [])


def _btime_here() -> bool:
    probe = tempfile.NamedTemporaryFile(dir=_TMP)
    try:
        return kcover.times(probe.name) is not None
    finally:
        probe.close()


@unittest.skipUnless(_btime_here(), "statx con fecha de creación (Linux, ext4/xfs/btrfs/tmpfs reciente)")
class Timestomp(unittest.TestCase):
    def test_modified_before_it_existed_raises_one_level_and_never_to_critical(self):
        d = tempfile.mkdtemp(dir=_TMP)
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "implant")
        open(path, "w").write("x")
        os.utime(path, (time.time() - 86400 * 400, time.time() - 86400 * 400))
        fine = os.path.join(d, "fine")
        open(fine, "w").write("y")
        fs = [{"kind": "executables", "sev": "med", "detail": "nuevo", "target": {"exe": path}},
              {"kind": "suid_new", "sev": "high", "detail": "suid", "target": {"path": path}},
              {"kind": "executables", "sev": "med", "detail": "otro", "target": {"exe": fine}},
              {"kind": "listen_ports", "sev": "med", "detail": "puerto", "target": {"path": path}}]
        from arx.modules import pkgdb
        kcover._state["timestomp"].clear()
        self.addCleanup(kcover._state["timestomp"].clear)

        def fresh():
            return [{"kind": "executables", "sev": "med", "detail": "nuevo", "target": {"exe": path}},
                    {"kind": "suid_new", "sev": "high", "detail": "suid", "target": {"path": path}},
                    {"kind": "executables", "sev": "med", "detail": "otro", "target": {"exe": fine}},
                    {"kind": "listen_ports", "sev": "med", "detail": "puerto", "target": {"path": path}}]
        with mock.patch.object(pkgdb, "owner", return_value=None), \
                mock.patch.object(response, "_package_manager_running", return_value=False):
            # O12: copiado conservando la fecha (tar, rsync -a, cp -p) es lo normal: solo texto
            fs = kcover.mark_timestomp(fresh())
            self.assertEqual([f["sev"] for f in fs], ["med", "high", "med", "med"])
            self.assertTrue(fs[0]["target"].get("dates_kept") and "timestomp" not in fs[0])
            self.assertNotIn("harm", fs[0])
            self.assertNotIn("T1070.006", attack.technique_ids("executables", fs[0]["target"]))
            # con un touch -d/-r visto sobre esa ruta (relativa a donde se lanzó), sube un nivel
            kcover._note_touched([os.path.basename(path)], d, time.time())
            fs = kcover.mark_timestomp(fresh())
        self.assertEqual([f["sev"] for f in fs], ["high", "high", "med", "med"])
        self.assertTrue(fs[0]["timestomp"] and "falsas" in fs[0]["detail"])
        self.assertNotIn("timestomp", fs[2])
        self.assertIn("T1070.006", attack.technique_ids("executables", fs[0]["target"]))


class Bpf(unittest.TestCase):
    def test_a_program_that_opens_but_is_not_listed_is_hidden(self):
        kcover._state["bpf_cursor"] = 1
        exists = {3, 5, 9, 4000}
        got = kcover.bpf_hidden(probe=lambda i: i in exists, listed=[3, 5, 4000])
        self.assertEqual([f["target"]["prog_id"] for f in got], [9])
        self.assertEqual(got[0]["kind"], "rootkit_bpf")


class IoUring(unittest.TestCase):
    def test_a_process_with_io_uring_that_no_package_installed(self):
        p = FakeProc()
        self.addCleanup(p.close)
        p.add(50, 1, 7, exe="/opt/x/agent")
        os.makedirs(os.path.join(p.root, "50", "fd"))
        os.symlink("anon_inode:[io_uring]", os.path.join(p.root, "50", "fd", "3"))
        p.add(51, 1, 8, exe="/usr/sbin/mariadbd")
        os.makedirs(os.path.join(p.root, "51", "fd"))
        os.symlink("anon_inode:[io_uring]", os.path.join(p.root, "51", "fd", "4"))
        kcover._state["uring_seen"].clear()
        from arx.modules import exeid, provenance
        with mock.patch.object(provenance, "package_of", lambda exe: "mariadb-server" if "mariadb" in exe else None), \
                mock.patch.object(exeid, "another", lambda *_a: False):       # el /proc es simulado: no hay programa que mirar
            got = kcover.io_uring_scan(proc=p.root, budget_s=5)
        self.assertEqual([(f["kind"], f["target"]["exe"]) for f in got], [("io_uring_use", "/opt/x/agent")])
        self.assertTrue((kcover._load().get("io_uring") or {}).get("users") is not None)


class Audit(unittest.TestCase):
    def test_process_vm_readv_on_sshd_and_user_namespaces(self):
        p = FakeProc()
        self.addCleanup(p.close)
        p.add(722, 1, 7, exe="/usr/sbin/sshd", comm="sshd")
        line = ('type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=310 success=yes exit=64 a0=2d2 '
                'a1=7ffc a2=1 a3=7ffd items=0 ppid=1 pid=4100 auid=1001 uid=0 exe="/tmp/dump" key="arx_procmem"')
        uns = ('type=SYSCALL msg=audit(1700000001.000:43): arch=c000003e syscall=272 success=yes exit=0 '
               'a0=10000000 pid=4200 auid=1001 uid=1001 exe="/usr/bin/unshare" key="arx_userns"')
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.set_admins({0}, nonadmins={1001})
        got = kcover.audit_events({0}, {"arx_procmem": [[line]], "arx_userns": [[uns]]}, proc=p.root)
        self.assertEqual([(f["kind"], f["sev"], f["target"]["victim_comm"]) for f in got],
                         [("memory_access", "high", "sshd")])   # quien no administra: alto (punto 13)
        self.assertEqual(list(privwatch._userns)[0]["pid"], 4200)
        # una cuenta que no se sabe si administra: medio (nunca crítico por no saber)
        privwatch.set_admins({0}, nonadmins=set())
        got = kcover.audit_events({0}, {"arx_procmem": [[line]], "arx_userns": []}, proc=p.root)
        self.assertEqual([f["sev"] for f in got], ["med"])

    def test_the_pid_of_a_record_is_its_author_only_if_it_still_is(self):
        """auditd se lee después: el número del registro pudo pasar a otro proceso, y la sesión de ese otro no dice nada
        del autor (en la CI, un 4100 vivo de otra cuenta volvía crítico lo que era medio)."""
        p = FakeProc()
        self.addCleanup(p.close)
        with open(os.path.join(p.root, "stat"), "w") as f:
            f.write("cpu  1 2 3\nbtime 1700000000\n")
        hz = os.sysconf("SC_CLK_TCK") or 100
        p.add(4100, 1, 50 * hz, exe="/tmp/dump")          # arrancó 50 s después del arranque: antes del registro
        p.add(4101, 1, 500 * hz, exe="/tmp/dump")         # arrancó 500 s después: después del registro, es otro
        p.add(4102, 1, 50 * hz, exe="/usr/bin/sleep")     # otro programa con ese número
        at = 1700000100.0
        self.assertEqual(kcover._audit_actor(4100, "/tmp/dump", at, p.root), 4100)
        self.assertIsNone(kcover._audit_actor(4101, "/tmp/dump", at, p.root))
        self.assertIsNone(kcover._audit_actor(4102, "/tmp/dump", at, p.root))
        self.assertIsNone(kcover._audit_actor(4103, "/tmp/dump", at, p.root))   # ya no existe
        self.assertIsNone(kcover._audit_actor(None, "/tmp/dump", at, p.root))
        self.assertIsNone(kcover._audit_actor(4100, None, at, p.root))

    def test_a_reused_pid_does_not_lend_its_session_to_the_record(self):
        p = FakeProc()
        self.addCleanup(p.close)
        p.add(722, 1, 7, exe="/usr/sbin/sshd", comm="sshd")
        p.add(4100, 1, 8, exe="/usr/bin/sleep", cgroup="user.slice/user-501.slice/session-9.scope")   # otro, otra cuenta
        line = ('type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=310 success=yes exit=64 a0=2d2 '
                'a1=7ffc a2=1 a3=7ffd items=0 ppid=1 pid=4100 auid=1001 uid=0 exe="/tmp/dump" key="arx_procmem"')
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.set_admins({0}, nonadmins=set())
        seen = []
        real = privwatch.memory_sev
        with mock.patch.object(privwatch, "memory_sev", lambda lu, exe, pid=None: seen.append(pid) or real(lu, exe, pid)):
            got = kcover.audit_events({0}, {"arx_procmem": [[line]], "arx_userns": []}, proc=p.root)
        self.assertEqual(seen, [None])                    # el 4100 de ahora no es el autor: se juzga por su cuenta
        self.assertEqual([f["sev"] for f in got], ["med"])

    def test_the_rules_and_their_presence(self):
        with mock.patch.object(kcover, "ptrace_lsm", lambda: False):   # sin lo que diga el gate de este equipo
            rules = kcover.audit_rules("b64")
        self.assertEqual({r[-1] for r in rules}, {kcover.AUDIT_PROCMEM, kcover.AUDIT_USERNS})
        listed = "-a always,exit -F arch=b64 -S process_vm_readv -F success=1 -F key=arx_procmem"
        self.assertTrue(kcover.rule_present(rules[0], listed))
        self.assertFalse(kcover.rule_present(rules[1], listed))
        from arx.modules import sensors
        self.assertIn(kcover.AUDIT_PROCMEM, sensors.AUDIT_KEYS)


def _elf64(rest: bytes) -> bytes:
    """Una cabecera ELF64 entera con dos cabeceras de programa (PT_LOAD, PT_DYNAMIC) y el resto, lo que sea."""
    import struct as st
    eh = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + st.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, 0x1000, 64, 0, 0, 64, 56, 2, 64,
                                                           0, 0)
    ph = st.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x1000, 0x1000, 0x1000) + st.pack("<IIQQQQQQ", 2, 6, 0, 0, 0, 0, 0, 8)
    return (eh + ph + rest)[:4096]


def _pe64(rest: bytes) -> bytes:
    """Un PE32+ (un .efi de arm64) con su tabla de dos secciones, y el resto, lo que sea."""
    import struct as st
    h = bytearray(rest[:4096])
    h[:2], h[0x3C:0x40] = b"MZ", (0x80).to_bytes(4, "little")
    h[0x80:0x84] = b"PE\0\0"
    h[0x84:0x98] = st.pack("<HHIIIHH", 0xAA64, 2, 0, 0, 0, 0xF0, 0x22)
    h[0x98:0x9A] = st.pack("<H", 0x20B)
    table = 0x98 + 0xF0
    h[table:table + 8] = b".text\0\0\0"
    h[table + 40:table + 48] = b".data\0\0\0"
    return bytes(h)


@_fakeproc.isolated
class Wipers(unittest.TestCase):
    """H7: borrados masivos (FAN_DELETE con FID) y ficheros del sistema machacados."""

    def fid_event(self, mask, pid, dirkey: bytes, name: bytes | None):
        handle = struct.pack("=Ii", 8, 1) + dirkey.ljust(8, b"\0")
        info = b"\0" * 8 + handle + ((name + b"\0") if name else b"")
        itype = 2 if name else 1
        rec = struct.pack("=BBH", itype, 0, 4 + len(info)) + info
        rec += b"\0" * (-len(rec) % 4)
        ev = struct.pack("=IBBHQii", 24 + len(rec), 3, 0, 24, mask, -1, pid) + rec
        return ev

    def test_parse_fid(self):
        data = self.fid_event(ransomware.FAN_DELETE, 77, b"dirA", b"f1") + \
            self.fid_event(ransomware.FAN_CREATE, 77, b"dirB", None)
        got = ransomware.parse_fid(data)
        self.assertEqual([(m, p, n) for m, p, _k, n in got], [(ransomware.FAN_DELETE, 77, b"f1"),
                                                             (ransomware.FAN_CREATE, 77, None)])
        self.assertNotEqual(got[0][2], got[1][2])

    def test_mass_deletion_without_creating_crosses_the_threshold(self):
        t = [0.0]
        d = ransomware.Deletes(now=lambda: t[0])
        hit = None
        for i in range(ransomware.DELETE_MIN):
            hit = d.add(("p:9",), ransomware.FAN_DELETE, b"dir%d" % (i % 3)) or hit
        self.assertEqual(hit[0], "p:9")
        # un `mv` que mueve dentro de las raíces (crea tanto como borra) no
        d2 = ransomware.Deletes(now=lambda: t[0])
        for i in range(ransomware.DELETE_MIN * 3):
            self.assertIsNone(d2.add(("p:9",), ransomware.FAN_MOVED_FROM, b"dir%d" % (i % 3)))
            self.assertIsNone(d2.add(("p:9",), ransomware.FAN_MOVED_TO, b"dst"))

    def test_a_rename_every_nine_deletes_hides_nothing(self):
        """S15: antes, un MOVED_TO cada 9 borrados dejaba «crea» en el 10 % y anulaba la regla."""
        d = ransomware.Deletes(now=lambda: 0.0)
        hit = None
        for i in range(ransomware.DELETE_MIN * 2):
            hit = d.add(("p:9",), ransomware.FAN_DELETE, b"dir%d" % (i % 3)) or hit
            if i % 9 == 8:
                d.add(("p:9",), ransomware.FAN_MOVED_FROM, b"dir0")
                d.add(("p:9",), ransomware.FAN_MOVED_TO, b"dir0")
        self.assertIsNotNone(hit)

    def test_arrivals_from_outside_the_roots_do_not_offset_deletions(self):
        """Tercera ronda (S15): un rename desde /var/tmp (su MOVED_FROM se descarta antes, fuera de las raíces) a la
        carpeta víctima ya no resta del neto; un rename dentro de las raíces sigue sumando cero."""
        d = ransomware.Deletes(now=lambda: 1000.0)
        keys = ("p:7", "c:user.slice/user-1000.slice/session-3.scope", "l:1000", "u:1000")
        hit = None
        for i in range(400):
            hit = d.add(keys, ransomware.FAN_DELETE, b"dir%d" % (i % 5)) or hit
            d.add(keys, ransomware.FAN_MOVED_TO, b"dir%d" % (i % 5))
        self.assertIsNotNone(hit)

    def test_transient_units_count_together(self):
        """S15: una unidad transitoria (systemd-run) por cada 39 borrados: todas cuentan juntas, también para root."""
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        keys = w._keys_of(41, lambda pid: {"pid": pid, "uid": 0, "cgroup": "/system.slice/run-u812.service"})
        self.assertIn("t:0", keys)
        d = ransomware.Deletes(now=lambda: 0.0)
        hit = None
        for i in range(ransomware.DELETE_MIN * 2):
            unit = i // 39
            hit = d.add((f"p:{100 + unit}", f"c:/system.slice/run-u{unit}.service", "t:0"), ransomware.FAN_DELETE,
                        b"dir%d" % (i % 3)) or hit
        self.assertEqual(hit[0], "t:0")

    def test_split_across_processes_is_counted_by_session_and_account(self):
        """S15 (DeletesSplit): `xargs -n39 rm` reparte en procesos de 39; se suma por sesión, persona y cuenta."""
        for keys_of in (lambda pid: (f"p:{pid}", "c:/user.slice/user-1001.slice/session-4.scope", "l:1001", "u:1001"),
                        lambda pid: (f"p:{pid}", f"c:/system.slice/run-{pid}.scope", "u:1001"),
                        lambda pid: (f"p:{pid}", f"c:/x/{pid}", "l:1001")):
            d = ransomware.Deletes(now=lambda: 0.0)
            hit = None
            for i in range(ransomware.DELETE_MIN * 2):
                hit = d.add(keys_of(1000 + i // 39), ransomware.FAN_DELETE, b"dir%d" % (i % 3)) or hit
            self.assertIsNotNone(hit)
            self.assertFalse(hit[0].startswith("p:"))

    def test_cooldown_first_and_bounded(self):
        """O4/O13: lo ya señalado no hace trabajo; `flagged` tiene tope; y el coste por evento es O(1)."""
        d = ransomware.Deletes(now=lambda: 0.0)
        keys = ("p:9", "c:/s", "u:1001")
        for i in range(ransomware.DELETE_MIN):
            d.add(keys, ransomware.FAN_DELETE, b"dir%d" % (i % 3))
        self.assertTrue(all(k in d.flagged for k in keys))      # un solo aviso por las tres claves
        before = [list(b) for b in d.by["p:9"]]
        for i in range(500):
            self.assertIsNone(d.add(keys, ransomware.FAN_DELETE, b"dir%d" % (i % 3)))
        self.assertEqual([list(b) for b in d.by["p:9"]], before)
        with mock.patch.object(ransomware, "FLAGGED_MAX", 8):
            for p_ in range(40):
                for i in range(ransomware.DELETE_MIN):
                    d.add((f"p:{p_}x",), ransomware.FAN_DELETE, b"dir%d" % (i % 3))
            self.assertLessEqual(len(d.flagged), 8)
        self.assertLessEqual(max(len(q) for q in d.by.values()),
                             int(ransomware.DELETE_WINDOW_S / ransomware.DELETE_BUCKET_S) + 1)
        t0 = time.perf_counter()
        d3 = ransomware.Deletes()
        for i in range(20000):
            d3.add(("p:7", "c:/s", "l:5", "u:5"), ransomware.FAN_DELETE, b"d%d" % (i % 3))
        self.assertLess((time.perf_counter() - t0) / 20000, 50e-6)

    def _watch(self, sub=("ana", "luis")):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        dirs = [os.path.join(root, "home", u, "docs") for u in sub] + [os.path.join(root, "home", sub[0], "fotos")]
        for d_ in dirs:
            os.makedirs(d_)
        w = ransomware.Watch([os.path.join(root, "home")], enforce=lambda: False)
        keys = []
        for i, d_ in enumerate(dirs):
            k = b"k%d" % i
            w._dir_paths[k] = d_
            keys.append(k)
        return w, dirs, keys

    def judge(self, w, keys, info, cls, exe_packaged=True, pid=5):
        ransomware._pending.clear()
        from arx.modules import provenance
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value=cls), \
                mock.patch.object(provenance, "package_of", return_value="pkg" if exe_packaged else None), \
                mock.patch.object(ransomware, "canary_touched", return_value=False):
            return w.judge_deletes(pid, set(keys), proc=lambda p_: dict(info), via=f"p:{pid}")

    def test_judging_whose_data_it_was(self):
        w, dirs, keys = self._watch()
        me = os.getuid()
        info = {"pid": 5, "exe": "/tmp/wiper", "uid": me, "uids": [me], "start": 1, "ppid": 1}
        f = self.judge(w, keys, info, "nonadmin")
        self.assertIsNotNone(f)    # dos árboles (/home/ana y /home/luis)
        self.assertEqual((f["kind"], f["sev"]), ("data_destruction", "crit"))
        self.assertEqual(f["item"], "-|/tmp/wiper|" + os.path.dirname(dirs[0]))   # por exe y árbol (O3)
        # tercera ronda (S15): escribir tanto como borra (o la mitad) ya no evita el juicio
        import collections
        w.tracker.by["pid:6"] = collections.deque((w.tracker.now(), f"/home/ana/docs/n{i}") for i in range(40))
        self.assertIsNotNone(self.judge(w, keys, {**info, "pid": 6}, "nonadmin", pid=6))
        # ni una escritura cada 9 borrados (S15)
        w.tracker.by["pid:7"] = collections.deque((w.tracker.now(), f"/home/ana/docs/n{i}") for i in range(4))
        self.assertIsNotNone(self.judge(w, keys, {**info, "pid": 7}, "nonadmin", pid=7))
        # lo propio en un solo árbol: el `rm -rf` de tu proyecto
        only = [keys[0], keys[2]]
        self.assertIsNone(self.judge(w, only, info, "nonadmin"))

    def _deleting(self, w, dirs, info, n, pid=5):
        """`n` borrados de `pid` en `dirs`, contados como los cuenta el vigía; lo que llega al juicio."""
        keys = []
        for d_ in dirs:
            keys.append(d_.encode())
            w._dir_paths[d_.encode()] = d_
        judged = []
        evs = [(ransomware.FAN_DELETE, pid, keys[i % len(keys)], b"f%d" % i) for i in range(n)]
        with mock.patch.object(ransomware, "parse_fid", lambda data: evs), \
                mock.patch.object(ransomware, "_loginuid", lambda p_: 1002), \
                mock.patch.object(w, "judge_deletes", lambda *a, **k: judged.append((a, k))):
            w.handle_deletes(b"", proc=lambda p_: dict(info))
        return judged

    def test_what_a_package_manager_removes_from_the_system_is_not_its_session(self):
        from arx.modules import procring
        etc = ["/etc/init.d", "/etc/logrotate.d", "/usr/lib/systemd/system"]
        scope = "/user.slice/user-1002.slice/session-7.scope"
        root = {"pid": 5, "exe": "/usr/bin/rm", "uid": 0, "uids": [0], "start": 3, "ppid": 4, "cgroup": scope}
        for under, times in ((True, 0), (False, 1)):
            with self.subTest(under=under), mock.patch.object(procring, "under_manager", return_value=under) as asked:
                w = ransomware.Watch(["/home"], enforce=lambda: False)
                self.assertEqual(len(self._deleting(w, etc, root, 60)), times)
                self.assertEqual(asked.call_count, 1)   # una vez por proceso
                self.assertEqual(f"c:{scope}" in w.deletes.by, not under)
        # fuera de los directorios del sistema cuenta como siempre, y lo de otra cuenta que root también
        with mock.patch.object(procring, "under_manager", return_value=True):
            w = ransomware.Watch(["/home"], enforce=lambda: False)
            self.assertEqual(len(self._deleting(w, ["/home/a/x", "/home/b/x", "/home/c/x"], root, 60)), 1)
            w = ransomware.Watch(["/home"], enforce=lambda: False)
            self.assertEqual(len(self._deleting(w, etc, {**root, "uid": 1002}, 60)), 1)

    def test_a_process_that_already_ended_is_judged_by_what_was_read_while_it_lived(self):
        w, _dirs, keys = self._watch()
        scope = "/user.slice/user-1002.slice/session-7.scope"
        seen = {"pid": 5, "exe": "/usr/bin/rm", "uid": 0, "uids": [0], "start": 3, "ppid": 4, "cgroup": scope,
                "loginuid": 1002, "_keys": ("p:5",)}
        for now in ({"pid": 5}, {"pid": 5, "exe": "/usr/bin/otro", "start": 9, "uid": 0, "uids": [0], "cgroup": "/x"}):
            w._who[5] = (w.tracker.now(), dict(seen))
            asked = []
            with mock.patch.object(response, "_is_own_process", return_value=False), \
                    mock.patch.object(ransomware, "_session_class", lambda *a: asked.append(a) or "admin"), \
                    mock.patch.object(ransomware, "canary_touched", return_value=False):
                f = w.judge_deletes(5, set(keys), proc=lambda p_, now=now: dict(now), via="p:5")
            self.assertEqual((f["sev"], f["target"]["exe"], f["target"]["start"]), ("info", "/usr/bin/rm", 3))
            self.assertEqual(asked, [(1002, 5, scope)])
            self.assertNotIn("_keys", f["target"])

    def test_the_session_of_a_process_that_ended_is_the_one_it_had(self):
        scope = "user.slice/user-1002.slice/session-7.scope"
        with mock.patch.object(privwatch, "_is_admin", return_value=False), \
                mock.patch.object(privwatch, "_cgroup", return_value="system.slice/otro.service"), \
                mock.patch.dict(privwatch._admin_scopes, {scope: {"uid": 1002, "at": 0.0}}, clear=True):
            self.assertEqual(privwatch.session_class(5, 1002, cgroup=scope), "admin")
            self.assertEqual(privwatch.session_class(5, 1002, cgroup=f"/{scope}"), "admin")
            self.assertEqual(privwatch.session_class(5, 1002), "nonadmin")

    def test_a_program_of_no_package_does_not_corroborate_for_root_services_or_containers(self):
        """Tercera ronda (O3): restic, rclone o kopia sueltos en /usr/local/bin (de root), o el busybox de una imagen,
        no corroboran para root, un servicio o un contenedor; un sitio temporal o que cualquiera puede cambiar, sí."""
        from arx.modules import provenance
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        exe = shutil.which("true") or "/usr/bin/true"
        with mock.patch.object(provenance, "package_of", return_value=None), \
                mock.patch.object(ransomware, "canary_touched", return_value=False):
            self.assertFalse(w._corroborated(5, exe, {"uid": 0, "uids": [0]}, "unknown"))
            self.assertFalse(w._corroborated(5, exe, {"uid": 998, "uids": [998]}, "service"))
            self.assertFalse(w._corroborated(5, exe, {"uid": 1000, "cgroup": "/system.slice/docker-ab.scope"}, "unknown"))
            self.assertTrue(w._corroborated(5, exe, {"uid": 1001, "uids": [1001]}, "nonadmin"))
            self.assertTrue(w._corroborated(5, "/dev/shm/x", {"uid": 0, "uids": [0]}, "service"))
            mine = os.path.join(tempfile.mkdtemp(), "restic")
            self.addCleanup(shutil.rmtree, os.path.dirname(mine), True)
            open(mine, "w").close()
            if os.getuid() != 0:
                self.assertTrue(w._corroborated(5, mine, {"uid": 0, "uids": [0]}, "service"))   # lo cambia cualquiera

    def test_root_or_a_service_only_alerts_unless_corroborated(self):
        """O3: rsnapshot, doveadm, Puppet purge, un panel de hosting: root o un servicio sin sesión, solo aviso."""
        w, dirs, keys = self._watch()
        info = {"pid": 5, "exe": "/usr/bin/rsnapshot", "uid": 0, "uids": [0], "start": 1, "ppid": 1,
                "unit": "rsnapshot.service"}
        f = self.judge(w, keys, info, "service")
        self.assertEqual(f["sev"], "high")
        self.assertFalse(f["target"]["corroborated"])
        self.assertNotIn(f["sev"], ("crit",))
        # el mismo trabajo desde /dev/shm, o de un programa que no es de ningún paquete: crítico
        self.assertEqual(self.judge(w, keys, {**info, "exe": "/dev/shm/x"}, "service")["sev"], "crit")
        self.assertEqual(self.judge(w, keys, {**info, "exe": "/opt/w/w"}, "service", exe_packaged=False)["sev"],
                         "high")                                # tercera ronda (O3): de ningún paquete ya no basta
        # una sesión de administración: informativo; una desconocida: medio
        self.assertEqual(self.judge(w, keys, info, "admin")["sev"], "info")
        self.assertEqual(self.judge(w, keys, info, "unknown")["sev"], "med")
        # un cebo tocado corrobora
        from arx.modules import provenance
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value="service"), \
                mock.patch.object(provenance, "package_of", return_value="pkg"), \
                mock.patch.object(ransomware, "canary_touched", return_value=True):
            self.assertEqual(w.judge_deletes(5, set(keys), proc=lambda p_: dict(info))["sev"], "crit")

    def test_shared_trees_are_not_another_accounts_data(self):
        """O3: smbd o un usuario borrando una carpeta compartida con ficheros de compañeros no es «otra cuenta»."""
        w, dirs, keys = self._watch(("compartido",))
        extra = os.path.join(os.path.dirname(dirs[0]), "actas")
        os.makedirs(extra)
        w._dir_paths[b"k9"] = extra
        dirs.append(extra)
        keys.append(b"k9")
        me = os.getuid()
        for d_ in dirs:
            os.chmod(d_, 0o2775)
        info = {"pid": 5, "exe": "/usr/sbin/smbd", "uid": me + 1, "uids": [me + 1], "start": 1, "ppid": 1}
        self.assertIsNone(self.judge(w, keys, info, "nonadmin"))   # un solo árbol, g+w: nada
        for d_ in dirs:
            os.chmod(d_, 0o755)
        self.assertIsNotNone(self.judge(w, keys, info, "nonadmin"))   # el mismo, de otra cuenta y sin compartir: sí

    def test_wiping_etc_counts_even_if_it_is_not_a_data_root(self):
        """S15: `rm -rf /etc /usr` no se miraba (solo las raíces de datos)."""
        w, _dirs, _keys = self._watch()
        keys = []
        for i, d_ in enumerate(("/etc/ssh", "/etc/pam.d", "/etc/systemd/system")):
            w._dir_paths[b"s%d" % i] = d_
            keys.append(b"s%d" % i)
        self.assertFalse(w._outside(keys[0]))
        info = {"pid": 5, "exe": "/usr/bin/rm", "uid": 0, "uids": [0], "start": 1, "ppid": 1}
        with mock.patch.object(response, "_package_manager_running", return_value=False):
            f = self.judge(w, keys, info, "service")
        self.assertEqual((f["sev"], f["target"]["tree"]), ("crit", "/etc"))
        with mock.patch.object(response, "_package_manager_running", return_value=True):
            self.assertIsNone(self.judge(w, keys, info, "service"))

    def test_outside_the_roots_costs_nothing_and_overflow_is_counted(self):
        w, dirs, keys = self._watch()
        w._dir_paths[b"out"] = "/var/lib/docker/overlay2/x"
        calls = []
        orig = w.dir_path
        w.dir_path = lambda k: calls.append(k) or orig(k)
        data = b"".join(self.fid_event(ransomware.FAN_DELETE, 9, b"out", None) for _ in range(50))
        w.handle_deletes(data, proc=lambda p_: {"pid": p_})
        self.assertEqual(len(calls), 1)            # se resolvió una vez y se recuerda
        self.assertEqual(dict(w.deletes.by), {})   # nada contado
        before = ransomware._state.get("delete_overflow", 0)
        ov = struct.pack("=IBBHQii", 24, 3, 0, 24, ransomware.FAN_Q_OVERFLOW, -1, 0)
        w.handle_deletes(ov, proc=lambda p_: {"pid": p_})
        self.assertEqual(ransomware._state.get("delete_overflow"), before + 1)

    def test_system_files_turned_into_random_bytes(self):
        import random
        import zlib
        noise = random.Random(7).randbytes(4096)
        self.assertTrue(ransomware.destroyed_system("/etc/x", noise))
        self.assertFalse(ransomware.destroyed_system("/etc/x", b"# config\nkey = value\n" * 300))
        self.assertFalse(ransomware.destroyed_system("/usr/lib/systemd/x", _elf64(noise)))
        self.assertFalse(ransomware.destroyed_system("/boot/initrd", b"\x28\xb5\x2f\xfd" + noise[4:]))
        self.assertIsNone(ransomware.destroyed_system("/etc/x", noise[:100]))
        self.assertTrue(ransomware.under_system("/usr/lib/systemd/system/sshd.service"))
        self.assertFalse(ransomware.under_system("/etcetera/x"))
        # S15: ceros y vaciados
        self.assertTrue(ransomware.destroyed_system("/etc/x", b"\0" * 4096))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b""))
        self.assertTrue(ransomware.destroyed_system("/boot/vmlinuz-6.1.0", b""))
        self.assertIsNone(ransomware.destroyed_system("/etc/motd", b""))
        # S16: un objeto de git (zlib) y un llavero OpenPGP no son destrucción; un byte 0x99 delante del ruido, sí
        self.assertFalse(ransomware.destroyed_system("/etc/x", zlib.compress(b"tree 1234\0" + b"100644 a.conf\0" * 300)))
        self.assertTrue(ransomware.destroyed_system("/etc/x", zlib.compress(noise)))   # N3: zlib válido de bytes al azar
        self.assertTrue(ransomware.destroyed_system("/etc/x", b"\x99" + noise[1:]))
        key = b"\x99\x01\x8d\x04" + noise[4:]   # clave pública v4, longitud de 2 bytes
        self.assertFalse(ransomware.destroyed_system("/etc/apt/trusted.gpg.d/x.gpg", key))
        # tercera ronda (S15): un prefijo de formato sin su estructura, casi ceros o un patrón fijo
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"\x78\x9c" + noise[2:]))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"MZ" + noise[2:]))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"\x1f\x8b" + noise[2:]))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"\x7fELF" + noise[4:]))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"\x01" + b"\0" * 4095))
        self.assertTrue(ransomware.destroyed_system("/etc/passwd", b"A" * 4096))
        self.assertTrue(ransomware.destroyed_system("/etc/x", (b"0123456789abcdef" * 256)))
        self.assertTrue(ransomware.destroyed_system("/etc/x", b"\x28\xb5\x2f\xfd" + noise[4:]))   # zstd fuera de /boot
        self.assertFalse(ransomware.destroyed_system("/boot/initrd.img", b"\x28\xb5\x2f\xfd" + noise[4:]))
        import gzip
        cpio = gzip.compress(b"070701" + b"0000000a" * 400 + noise[:1024])
        self.assertFalse(ransomware.destroyed_system("/boot/initrd.img", cpio[:4096]))
        self.assertTrue(ransomware.destroyed_system("/boot/initrd.img", gzip.compress(noise)[:4096]))   # N3
        # verificación final (N3): un stub MZ que apunta a «PE» ya no basta; hace falta la tabla de secciones
        stub = bytearray(noise)
        stub[:2], stub[0x3C:0x40], stub[0x80:0x84] = b"MZ", (0x80).to_bytes(4, "little"), b"PE\0\0"
        self.assertTrue(ransomware.destroyed_system("/boot/efi/EFI/x.efi", bytes(stub)))
        self.assertFalse(ransomware.destroyed_system("/boot/efi/EFI/x.efi", _pe64(noise)))
        # ni tres bytes de identidad ELF: hacen falta la cabecera y sus cabeceras de programa
        elf = bytearray(noise)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        self.assertTrue(ransomware.destroyed_system("/usr/lib/systemd/x", bytes(elf)))
        self.assertFalse(ransomware.destroyed_system("/usr/lib/systemd/x", _elf64(noise)))
        self.assertTrue(ransomware.destroyed_system("/etc/x", _elf64(noise)))          # un ELF en /etc no
        # un binario de paquete fuera de /etc que ya no es el del paquete cuenta aunque su estructura engañe
        from arx.modules import provenance
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        f = os.path.join(tempfile.mkdtemp(), "systemd-x")
        self.addCleanup(shutil.rmtree, os.path.dirname(f), True)
        with open(f, "wb") as fh:
            fh.write(_elf64(noise))
        with mock.patch.object(provenance, "package_of", lambda p_: "systemd"), \
                mock.patch.object(provenance, "intact", lambda p_, pkg: False):
            self.assertTrue(w._package_says_changed(f))
        with mock.patch.object(provenance, "package_of", lambda p_: "systemd"), \
                mock.patch.object(provenance, "intact", lambda p_, pkg: True):
            self.assertTrue(w._package_says_changed(f))                         # en caché por ruta y fecha
            self.assertFalse(w._package_says_changed("/etc/passwd"))            # conffiles: nunca

    def test_system_files_overwritten_by_a_program_of_no_package(self):
        """Tercera ronda (S15): tres ficheros del sistema sobrescritos en 10 s por un programa de ningún paquete
        cuentan sea cual sea su contenido."""
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        info = {"pid": 5, "exe": "/opt/x/wiper", "uid": 0, "start": 1, "ppid": 1}
        ransomware._pending.clear()
        got = None
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(response, "_package_manager_running", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value="service"), \
                mock.patch.object(ransomware, "destroyed_system", lambda p_: False), \
                mock.patch.object(w, "_loose_writer", lambda pid: True):
            for n in ("passwd", "shadow", "fstab"):
                got = w._system_hit(5, f"/etc/{n}", proc=lambda q: dict(info)) or got
        # verificación final (N5): root o un servicio (consul-template, k3s…), sin contenido destruido: aviso alto
        self.assertEqual((got["kind"], got["sev"], got["harm"]), ("data_destruction", "high", False))
        self.assertIn("ningún paquete", got["detail"])
        w3 = ransomware.Watch(["/home"], enforce=lambda: False)
        got = None
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(response, "_package_manager_running", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value="nonadmin"), \
                mock.patch.object(ransomware, "destroyed_system", lambda p_: False), \
                mock.patch.object(w3, "_loose_writer", lambda pid: True):
            for n in ("passwd", "shadow", "fstab"):
                got = w3._system_hit(5, f"/etc/{n}", proc=lambda q: dict(info)) or got
        self.assertEqual(got["sev"], "crit")                    # quien no administra (o escaló sin razón): sí
        w2 = ransomware.Watch(["/home"], enforce=lambda: False)
        with mock.patch.object(ransomware, "destroyed_system", lambda p_: False), \
                mock.patch.object(w2, "_loose_writer", lambda pid: False):
            self.assertIsNone(w2._system_hit(5, "/etc/passwd", proc=lambda q: dict(info)))
        self.assertEqual(w2._system_hits, {})                   # un programa de paquete: ni se cuenta

    def test_system_hits_skip_git_credstore_and_admin_sessions(self):
        """S16/O13: etckeeper, r10k, llaves LUKS nuevas y credenciales de systemd no congelan a nadie."""
        import random
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        paths = []
        for n in ("a", "b"):
            p_ = os.path.join(d, n)
            with open(p_, "wb") as fh:
                fh.write(random.Random(n).randbytes(4096))
            paths.append(p_)
        info = {"pid": 5, "exe": "/usr/bin/x", "uid": 0, "start": 1, "ppid": 1}

        def run(cls, prefix=""):
            w._system_hits.clear()
            w.tracker.flagged.clear()
            ransomware._pending.clear()
            got = None
            with mock.patch.object(response, "_is_own_process", return_value=False), \
                    mock.patch.object(response, "_package_manager_running", return_value=False), \
                    mock.patch.object(ransomware, "_session_class", return_value=cls), \
                    mock.patch.object(ransomware, "destroyed_system", lambda p_: True):
                for p_ in paths:
                    got = w._system_hit(5, prefix + p_, proc=lambda q: dict(info)) or got
            return got

        self.assertEqual(run("service")["sev"], "crit")
        self.assertIsNone(run("admin"))
        self.assertIsNone(run("service", prefix="/etc/.git/objects"))
        self.assertIsNone(run("service", prefix="/etc/credstore"))

    def test_tree_of(self):
        roots = ["/home", "/var/www"]
        self.assertEqual(ransomware.tree_of("/home/ana/docs/x", roots), "/home/ana")
        self.assertEqual(ransomware.tree_of("/var/www/shop/img", roots), "/var/www/shop")


class Critical(unittest.TestCase):
    def test_a_critical_binary_that_no_longer_matches_its_package(self):
        from arx.modules import provenance
        kcover._state["critical_todo"] = ["/usr/sbin/sshd", "/usr/bin/sudo"]
        with mock.patch.object(provenance, "package_of", lambda p: "openssh-server" if "sshd" in p else "sudo"), \
                mock.patch.object(provenance, "_intact_uncached", lambda p, pkg: pkg != "openssh-server"), \
                mock.patch.object(response, "_package_manager_running", return_value=False):
            got = kcover.critical_check(0.0)
        self.assertEqual([(f["kind"], f["target"]["path"]) for f in got],
                         [("system_binary_modified", "/usr/sbin/sshd")])
        self.assertEqual(attack.technique_ids("system_binary_modified"), ["T1554"])

    def test_nothing_while_a_package_transaction_runs(self):
        kcover._state["critical_todo"] = ["/usr/sbin/sshd"]
        with mock.patch.object(response, "_package_manager_running", return_value=True):
            self.assertEqual(kcover.critical_check(0.0), [])


class Proposals(unittest.TestCase):
    def setUp(self):
        self.sys = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.sys, True)
        from arx.modules import hardening
        self.hardening = hardening
        old = hardening.PROC_SYS
        hardening.PROC_SYS = self.sys
        self.addCleanup(setattr, hardening, "PROC_SYS", old)

    def put(self, key, value):
        path = os.path.join(self.sys, *key.split("."))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").write(value)

    def test_only_after_days_of_watching_and_only_what_nothing_used(self):
        self.put("kernel.io_uring_disabled", "0")
        self.put("kernel.unprivileged_userns_clone", "1")
        from arx import config
        config.write_json(kcover._path(), {"since": time.time() - 3600, "io_uring": {}, "userns": {}})
        self.assertEqual(kcover.conditional_sysctls(), {})                 # aún no lleva días mirando
        config.write_json(kcover._path(), {"since": time.time() - 5 * 86400, "io_uring": {}, "userns": {}})
        self.assertEqual(kcover.conditional_sysctls(), {})                 # bloque 11: 5 días no bastan (14)
        config.write_json(kcover._path(), {"since": time.time() - 15 * 86400, "io_uring": {"root": True},
                                           "userns": {"root": True}})
        with mock.patch.object(kcover, "_io_uring_configured", return_value=False):
            got = kcover.conditional_sysctls()
        self.assertEqual(got["kernel.io_uring_disabled"][0], "1")         # solo root lo usó
        self.assertEqual(got["kernel.unprivileged_userns_clone"][0], "0")
        ids = {p["id"] for p in self.hardening.sysctl_proposals()}
        self.assertIn("sysctl:kernel.io_uring_disabled", ids)
        config.write_json(kcover._path(), {"since": time.time() - 15 * 86400, "io_uring": {"users": True},
                                           "userns": {"users": True}})
        self.assertEqual(kcover.conditional_sysctls(), {})

    def test_postgresql_18_with_io_uring_and_units_that_need_user_namespaces(self):
        """Bloque 11: PG18 con io_method=io_uring nunca ve la propuesta; PrivateUsers=full|managed y las unidades de
        usuario (también las de cada cuenta) cuentan; quitar todos los espacios de nombres pide 30 días."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        conf = os.path.join(d, "pg", "18", "main", "postgresql.conf")
        os.makedirs(os.path.dirname(conf))
        with open(conf, "w") as f:
            f.write("shared_buffers = 1GB\nio_method = 'io_uring'   # PG18\n")
        self.assertTrue(kcover._io_uring_configured((os.path.join(d, "pg", "*", "*", "postgresql.conf"),)))
        self.assertFalse(kcover._io_uring_configured((os.path.join(d, "nada", "*.conf"),)))
        units = os.path.join(d, "user")
        home = os.path.join(d, "home", "ana", ".config", "systemd", "user")
        os.makedirs(units)
        os.makedirs(home)
        self.assertFalse(kcover._units_use_private_users((units,), homes=os.path.join(d, "home")))
        with open(os.path.join(home, "x.service"), "w") as f:
            f.write("[Service]\nPrivateUsers=managed\n")
        self.assertTrue(kcover._units_use_private_users((units,), homes=os.path.join(d, "home")))
        os.unlink(os.path.join(home, "x.service"))
        with open(os.path.join(units, "y.service"), "w") as f:
            f.write("[Service]\nPrivateUsers=full\n")
        self.assertTrue(kcover._units_use_private_users((units,), homes=os.path.join(d, "home")))
        self.put("kernel.io_uring_disabled", "0")
        from arx import config
        config.write_json(kcover._path(), {"since": time.time() - 15 * 86400, "io_uring": {}, "userns": {}})
        with mock.patch.object(kcover, "_io_uring_configured", return_value=True):
            self.assertNotIn("kernel.io_uring_disabled", kcover.conditional_sysctls())
        self.put("user.max_user_namespaces", "1000")
        with mock.patch.object(kcover, "_units_use_private_users", return_value=False):
            self.assertNotIn("user.max_user_namespaces", kcover.conditional_sysctls())       # 15 días: no
            config.write_json(kcover._path(), {"since": time.time() - 31 * 86400, "io_uring": {}, "userns": {}})
            self.assertEqual(kcover.conditional_sysctls()["user.max_user_namespaces"][0], "0")

    def test_agent_forwarding(self):
        from arx import config
        config.write_json(kcover._path(), {"since": time.time() - 15 * 86400})
        self.assertFalse(kcover.agent_forwarding_used())
        kcover.agent_scan("Num ...\n0000: 2 0 10000 1 1 18 /tmp/ssh-AbC/agent.99\n")
        self.assertTrue(kcover.agent_forwarding_used())


class Cost(unittest.TestCase):
    """Bloque 8 (O11, S25, O13): lo que cuesta en reposo y bajo carga."""

    def setUp(self):
        kcover._state.pop("ptrace_lsm", None)
        self.addCleanup(kcover._state.pop, "ptrace_lsm", None)

    def test_process_vm_rules_only_without_the_kernel_ptrace_hook(self):
        from arx.modules import auditwake, selfprotect
        with mock.patch.object(selfprotect, "ask_gate", return_value=None):
            keys = [r[-1] for r in kcover.audit_rules("b64")]
            self.assertIn(kcover.AUDIT_PROCMEM, keys)
            self.assertEqual(kcover.retired_rules("b64"), [])
        kcover._state.pop("ptrace_lsm", None)
        with mock.patch.object(selfprotect, "ask_gate", return_value={"kcover": ["blk", "ptrace", "setuid"]}) as ask:
            keys = [r[-1] for r in kcover.audit_rules("b64")]
            self.assertNotIn(kcover.AUDIT_PROCMEM, keys)
            self.assertIn(kcover.AUDIT_USERNS, keys)
            self.assertEqual({r[-1] for r in kcover.retired_rules("b64")}, {kcover.AUDIT_PROCMEM})
            self.assertEqual(ask.call_count, 1)                      # una pregunta al gate cada 5 min
        self.assertFalse(any(b"arx_procmem" in u for u in auditwake.URGENT))   # no despierta al guardián

    def test_load_retries_back_off(self):
        from arx.modules import selfprotect
        t = [0.0]
        bo = selfprotect.Backoff(now=lambda: t[0])
        self.assertTrue(bo.ready())
        waits = []
        for _ in range(14):
            bo.failed()
            waits.append(bo.delay)
            t[0] = bo.next_at
        self.assertEqual(waits[:4], [2.0, 4.0, 8.0, 16.0])
        self.assertEqual(waits[-1], 3600.0)
        bo.ok()
        self.assertTrue(bo.ready())
        k = selfprotect.Keeper({"kernel": {"guard": "enforce"}})
        k.retry["kcover"] = selfprotect.Backoff(now=lambda: t[0])
        calls = []

        def broken(**kw):
            calls.append(kw)
            raise OSError(1, "verifier said no")
        with mock.patch("arx.modules.bpflsm.available", return_value=(True, None)), \
                mock.patch.object(k, "_session_maps", return_value=object()), \
                mock.patch.object(kguard, "KernelCover", broken), mock.patch("builtins.print"):
            k._sync_kcover()
            k._sync_kcover()
            self.assertEqual(len(calls), 1)
            t[0] += 2.0
            k._sync_kcover()
            self.assertEqual(len(calls), 2)

    def test_the_kernel_cover_loads_in_its_own_thread(self):
        """O13: con el hilo arx-kcover, el repaso del gate (el hilo de fanotify) no carga ni pone al día kguard."""
        from arx.modules import selfprotect
        k = selfprotect.Keeper({"kernel": {"guard": "enforce"}})
        with mock.patch.object(k, "_sync_kcover") as sync, mock.patch.object(k, "_session_maps", return_value=object()), \
                mock.patch.object(k, "_sync_binds"), mock.patch.object(k, "_sync_modules"), \
                mock.patch.object(selfprotect, "arx_procs", return_value={}), \
                mock.patch("arx.modules.bpflsm.available", return_value=(False, "test")):
            k.sync()
            self.assertEqual(sync.call_count, 0)
        with mock.patch.object(k, "_sync_kcover") as sync, mock.patch.object(k, "_session_maps", return_value=None), \
                mock.patch.object(k, "_sync_binds"), mock.patch.object(k, "_sync_modules"), \
                mock.patch.object(selfprotect, "arx_procs", return_value={}), \
                mock.patch("arx.modules.bpflsm.available", return_value=(False, "test")):
            k.sync()
            self.assertEqual(sync.call_count, 1)                     # sin hilo: aquí (barato, dice por qué no)


class NoLoginVariant(unittest.TestCase):
    """S20: si el núcleo no deja leer la sesión de inicio, esos ganchos solo apuntan, y el estado lo dice."""

    def test_the_policy_only_enforces_hooks_with_the_session(self):
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.modes = {"setuid": "full", "ptrace": "nolu", "blk": "nolu", "agent": "full", "userns": "full"}
        kc.flags, kc.state_fd = None, 99
        with mock.patch("arx.modules.bpflsm.map_update") as upd:
            kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.STRICT_HOOKS)
        self.assertEqual(kc.enforcing, {"setuid", "agent"})
        flags = struct.unpack("<Q", upd.call_args[0][2])[0]
        self.assertEqual(flags, kguard.F_ENFORCE["setuid"] | kguard.F_ENFORCE["agent"])
        line = kguard.describe(["agent", "blk", "setuid", "userns"], kc.modes, kc.enforcing)
        self.assertEqual(line, "agent (niega), blk (solo apunta: este núcleo no da la sesión de inicio), "
                               "setuid (niega), userns (apunta)")
        for hook in ("ptrace", "blk", "blkpg", "agent"):
            self.assertFalse(kguard.should_stop({"hook": hook, "pid": 50, "class": "service", "denied": False,
                                                 "mode": "nolu", "exe": "/tmp/x"}))


class SessionsAtOnce(unittest.TestCase):
    """Verificación final (O1): una sesión nueva se comprueba al aparecer (inotify), no en la vuelta siguiente."""

    @unittest.skipUnless(sys.platform.startswith("linux"), "inotify solo en Linux")
    def test_a_new_user_slice_or_logind_file_wakes_the_check(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        users = os.path.join(d, "users")
        os.makedirs(users)
        w = kguard.SliceWatch(paths=(d, users))
        self.addCleanup(w.close)
        self.assertGreaterEqual(w.fd, 0)
        os.makedirs(os.path.join(d, "user-1234.slice"))
        with open(os.path.join(users, ".#tmp"), "w") as f:
            f.write("x")
        os.rename(os.path.join(users, ".#tmp"), os.path.join(users, "1500"))
        t0 = time.monotonic()
        got = w.wait(2.0)
        self.assertEqual(got, {1234, 1500})
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_without_inotify_it_just_waits(self):
        w = kguard.SliceWatch(paths=("/no/such/dir",))
        t0 = time.monotonic()
        self.assertEqual(w.wait(0.05), set())
        self.assertGreaterEqual(time.monotonic() - t0, 0.04)


class Settings(unittest.TestCase):
    def test_kernel_guard_setting(self):
        self.assertEqual(kguard.settings({})["mode"], "enforce")
        self.assertEqual(kguard.settings({"kernel": {"guard": "observe"}})["mode"], "observe")
        self.assertEqual(kguard.settings({"kernel": {"guard": "nonsense"}})["mode"], "enforce")
        from arx.modules import config_cli
        self.assertEqual(config_cli._schema()["kernel.guard"]["default"], "enforce")

    def test_defaults_of_0_1_2(self):
        """Bloque 11: «enforce» niega solo en los ganchos de credenciales; memoria, discos y agentes, con kernel.strict."""
        # 0.1.2 · lim-kernel: «enforce» también niega lo inequívoco de kshield (memoria anónima, set-uid inyectado,
        # credenciales falsificadas, kcore/BPF/swap según la clase)
        self.assertEqual(kguard.settings({})["enforce_hooks"], kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS)
        self.assertEqual(set(kguard.settings({"kernel": {"strict": True}})["enforce_hooks"]),
                         set(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS + kguard.STRICT_HOOKS))
        self.assertEqual(kguard.settings({"kernel": {"guard": "observe", "strict": True}})["enforce_hooks"], ())
        from arx.modules import config_cli
        self.assertIs(config_cli._schema()["kernel.strict"]["default"], False)
        # parar: un servicio en un disco montado o un agente solo si su programa no es de un paquete o es temporal
        ev = {"hook": "blk", "pid": 50, "class": "service", "denied": False, "exe": "/usr/sbin/backupd"}
        with mock.patch.object(kguard, "_packaged", return_value=True):
            self.assertFalse(kguard.should_stop(ev))
            self.assertTrue(kguard.should_stop({**ev, "exe": "/dev/shm/x"}))
        with mock.patch.object(kguard, "_packaged", return_value=False):
            self.assertTrue(kguard.should_stop({**ev, "exe": "/opt/w/w"}))
        with mock.patch.object(kguard, "_packaged", return_value=None):
            self.assertFalse(kguard.should_stop({**ev, "exe": "/opt/w/w"}))   # sin saber, no se para

    def test_strict_cannot_be_dropped_through_the_configuration(self):
        from arx.modules import selfprotect
        k = selfprotect.Keeper({"kernel": {"guard": "enforce"}})
        k.kc_mode = "strict"
        with mock.patch("arx.modules.bpflsm.available", return_value=(False, "test")):
            k._sync_kcover()
        self.assertEqual(k.kc_mode, "strict")
        self.assertEqual(k.events[-1]["action"], "self_kcover_config_refused")

    def test_weakening_it_through_the_configuration_is_refused(self):
        from arx.modules import selfprotect
        k = selfprotect.Keeper({"kernel": {"guard": "observe"}})
        k.kc_mode = "enforce"
        with mock.patch("arx.modules.bpflsm.available", return_value=(False, "test")):
            k._sync_kcover()
        self.assertEqual(k.kc_mode, "enforce")
        self.assertEqual(k.events[-1]["action"], "self_kcover_config_refused")
        got = selfprotect.findings(k.events)
        self.assertEqual((got[0]["kind"], got[0]["sev"]), ("self_tamper", "high"))


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()
