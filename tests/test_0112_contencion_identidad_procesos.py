"""0.1.2 · contención-identidad · 03-H1: los demonios protegidos se reconocen por su IDENTIDAD, no por su nombre.

Antes, `cp cifrador /tmp/.x/sshd && /tmp/.x/sshd` dejaba al cifrador intocable (Tier 0 en `classify`, «proceso crítico»
en `protected_reason`, el gate no lo paraba) y un dropper `/tmp/.x/bash` ni se copiaba ni iba a la cuarentena.

Las pruebas montan un «sistema» de mentira: un directorio de sistema con sus binarios y un /proc con el enlace `exe` de
cada proceso (el kernel de verdad no se puede fabricar sin root). La prueba de identidad (`procid.protected`) corre
entera sobre ellos. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import exeid, gate, procid, ransomware, response  # noqa: E402
from _system_fake import FakeProc, plain_tmpdir  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

_PACKAGE_STATE = procid.package_state   # la de verdad (las pruebas de identidad la sustituyen por un estado elegido)


class FakeHost(unittest.TestCase):
    """Un directorio de sistema (`<d>/usr/…`, del «root» de la prueba), los sitios de un usuario (`<d>/tmp/…`) y un /proc
    con los ejecutables que corre cada pid."""

    def setUp(self):
        # La umask más abierta que se ve en Linux: 0002 (pam_umask con grupos privados, Debian y Ubuntu). Con ella, lo que
        # no lleve su modo explícito sale escribible por el grupo y procid no se fía, con razón; en la umask 0022 del
        # runner de la CI y de macOS pasaba igual. Así lo que modela un fichero de root lleva su modo, en cualquier host.
        self.addCleanup(os.umask, os.umask(0o002))
        self.d = plain_tmpdir(self)   # sin enlaces (macOS: /var → /private/var) ni tramos ocultos (un TMPDIR en ~/.algo)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            p = mock.patch.dict(os.environ, {k: os.path.join(self.d, sub)})
            p.start()
            self.addCleanup(p.stop)
        self.sys_dirs = tuple(os.path.join(self.d, x) + "/" for x in ("usr/sbin", "usr/bin", "usr/lib"))
        self.tmp = os.path.join(self.d, "tmp") + "/"
        self.proc = os.path.join(self.d, "proc")
        os.makedirs(self.proc)
        for x in (*self.sys_dirs, self.tmp):
            os.makedirs(x, exist_ok=True)
            os.chmod(x, 0o755)
        os.chmod(self.d, 0o755)
        self.pkg = {}   # ruta → estado del paquete («intact», «foreign», «modified», None)
        self.in_unit = set()   # pids que corren en la unidad del sistema de su demonio
        self.fp = FakeProc(self.proc)
        for obj, name, value in [
                (procid, "SYSTEM_DIRS", self.sys_dirs),
                (procid, "UNTRUSTED_DIRS", (self.tmp,)),
                # el «root» de esta prueba es quien la corre: sin root no se pueden crear ficheros de root
                (procid, "TRUSTED_UIDS", frozenset({0, os.getuid()})),
                (procid, "PROC", self.proc),
                (procid, "package_state", lambda path: self.pkg.get(path, "intact")),
                (procid, "_own_unit", lambda pid, base: pid in self.in_unit)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def binary(self, where: str, name: str, mode=0o755) -> str:
        path = os.path.join(where, name)
        new, d = [], os.path.dirname(path)
        while not os.path.exists(d):
            new.append(d)
            d = os.path.dirname(d)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        for d in new:   # los directorios que crea, 0755 como los de un paquete (sin depender de la umask)
            os.chmod(d, 0o755)
        with open(path, "wb") as f:
            f.write(b"\x7fELF" + name.encode())
        os.chmod(path, mode)
        return path

    def run_as(self, pid: int, exe: str, **kw) -> int:
        """Un proceso de root, sin depurador, con solo su ejecutable cargado (lo que se pida en `kw`)."""
        return self.fp.process(pid, exe, **kw)


@_fakeproc.isolated
class NamesAreNotIdentity(FakeHost):
    def setUp(self):
        super().setUp()
        self.sshd = self.binary(self.sys_dirs[0], "sshd")
        self.fake = self.binary(self.tmp + ".x", "sshd")

    def test_the_real_sshd_is_protected_and_a_renamed_encryptor_is_not(self):
        self.assertEqual(procid.protected(None, self.run_as(700, self.sshd)), "sshd")
        self.assertIsNone(procid.protected(None, self.run_as(4242, self.fake)))   # el mismo nombre, otro sitio
        self.assertIsNone(procid.protected(self.fake))                             # sin pid, por la ruta

    def test_classify_no_longer_leaves_a_fake_sshd_in_tier_0(self):
        pid = self.run_as(4242, self.fake)
        f = {"kind": "ransomware", "sev": "crit", "target": {"exe": self.fake, "pid": pid}}
        self.assertNotEqual(response.classify(f)["tier"], 0)
        real = {"kind": "ransomware", "sev": "crit", "target": {"exe": self.sshd, "pid": self.run_as(700, self.sshd)}}
        self.assertEqual(response.classify(real)["tier"], 0)                       # el sshd de verdad, nunca

    def test_protected_reason_for_reverse_shell_attack_tool_and_executables(self):
        shell = self.binary(self.tmp, "sshd")
        auditd = self.binary(self.tmp + "shm", "auditd")
        py = self.binary(self.tmp, "python3")
        self.run_as(5001, shell)
        self.run_as(5002, auditd)
        self.run_as(5003, py)
        with mock.patch.object(response, "_untouchable_reason", lambda ip: None):
            self.assertIsNone(response.protected_reason(
                {"kind": "reverse_shell", "target": {"ip": "198.51.100.7", "exe": shell, "pids": [5001]}}, {}))
        self.assertIsNone(response.protected_reason(
            {"kind": "attack_tool", "target": {"exe": auditd, "pids": [5002]}}, {}))
        self.assertIsNone(response.protected_reason({"kind": "executables", "target": {"exe": py, "pids": [5003]}}, {}))

    def test_the_system_interpreter_is_still_protected_for_whole_program_actions(self):
        py = self.binary(self.sys_dirs[1], "python3.12")
        self.run_as(5004, py)
        # sin procesos concretos, la acción iría sobre TODOS los de ese programa: el intérprete del sistema, nunca
        self.assertIn("python3.12", response.protected_reason({"kind": "executables", "target": {"exe": py}}, {}))
        # fusión con contención-acciones: con los procesos concretos del hallazgo, cada uno por su identidad; un
        # proceso de Python suelto no queda protegido por ser un intérprete (S4)
        from arx.modules import procsig
        with mock.patch.object(procsig, "birth_of", lambda pid: 100 if pid == 5004 else None), \
                mock.patch.object(procsig, "exe_of", lambda pid: py if pid == 5004 else None):
            self.assertIsNone(response.protected_reason(
                {"kind": "executables", "target": {"exe": py, "pids": [5004]}}, {}))
        # …ni para una reverse shell: allí lo que cuenta es su pid (W3)
        self.assertIsNone(procid.protected(py, 5004))

    def test_sshd_session_and_sshd_auth_are_sshd(self):
        lib = os.path.join(self.sys_dirs[2], "openssh")
        for name, pid in (("sshd-session", 701), ("sshd-auth", 702)):
            self.assertEqual(procid.protected(None, self.run_as(pid, self.binary(lib, name))), name)


class WhatMakesAnIdentity(FakeHost):
    def setUp(self):
        super().setUp()
        self.sshd = self.binary(self.sys_dirs[0], "sshd")

    def test_pid_1_always(self):
        self.assertEqual(procid.protected("/sbin/init", 1), "init")

    def test_a_deleted_binary_is_never_protected(self):
        self.assertIsNone(procid.protected(self.sshd + " (deleted)"))
        os.makedirs(os.path.join(self.proc, "900"))
        os.symlink(self.sshd + " (deleted)", os.path.join(self.proc, "900", "exe"))
        self.assertIsNone(procid.protected(None, 900))

    def test_a_hidden_component_or_a_writable_file_is_not(self):
        hidden = self.binary(os.path.join(self.sys_dirs[2], ".cache"), "sshd")
        self.assertIsNone(procid.protected(hidden))
        writable = self.binary(self.sys_dirs[1], "auditd", mode=0o777)
        self.assertIsNone(procid.protected(writable))

    def test_a_modified_package_file_is_not_and_an_unprovable_one_is(self):
        self.pkg[self.sshd] = "modified"
        self.assertIsNone(procid.protected(self.sshd))
        self.pkg[self.sshd] = None                       # sin base de paquetes: no se deja al admin fuera
        self.assertEqual(procid.protected(self.sshd), "sshd")

    def test_a_file_of_no_package_only_in_its_system_unit(self):
        self.pkg[self.sshd] = "foreign"
        pid = self.run_as(703, self.sshd)
        self.assertIsNone(procid.protected(None, pid))
        self.in_unit.add(pid)
        self.assertEqual(procid.protected(None, pid), "sshd")

    def test_a_container_binary_with_the_host_path_is_not_the_host_daemon(self):
        # /proc/<pid>/exe dice /usr/sbin/sshd (la ruta DENTRO del contenedor), pero el inodo que corre es otro
        other = self.binary(os.path.join(self.d, "overlay", "usr", "sbin"), "sshd")
        pid = self.run_as(800, other)
        with mock.patch.object(procid, "running_exe", lambda p: self.sshd):
            self.assertIsNone(procid.protected(None, pid))

    def test_package_state_reads_provenance(self):
        from arx.modules import provenance
        cases = [("openssh-server", True, "intact"), ("openssh-server", False, "modified"),
                 ("openssh-server", None, None), (None, None, "foreign")]
        for pkg, ok, want in cases:
            with mock.patch.object(provenance, "available", lambda: True), \
                    mock.patch.object(provenance, "package_of", lambda p, pkg=pkg: pkg), \
                    mock.patch.object(provenance, "intact", lambda p, k, ok=ok: ok):
                self.assertEqual(_PACKAGE_STATE(self.sshd), want, (pkg, ok))
        with mock.patch.object(provenance, "available", lambda: False):
            self.assertIsNone(_PACKAGE_STATE(self.sshd))


@_fakeproc.isolated
class TheProcessNotJustTheBinary(FakeHost):
    """Revisión S2 (alta): el sshd intacto, ejecutado por un usuario con código suyo dentro, pasaba por demonio."""

    def setUp(self):
        super().setUp()
        self.sshd = self.binary(self.sys_dirs[0], "sshd")
        self.lib = self.binary(self.sys_dirs[2], "libc.so.6")
        self.evil = self.binary(self.tmp, "evil.so")

    def test_loaded_user_code_ptrace_or_another_uid_is_not_sshd(self):
        self.assertEqual(procid.protected(None, self.run_as(700, self.sshd, maps=[self.sshd, self.lib])), "sshd")
        self.assertIsNone(procid.protected(None, self.run_as(701, self.sshd, maps=[self.sshd, self.evil])))  # LD_PRELOAD
        self.run_as(4242, self.binary(self.tmp, "gdb"), uid=1000, ppid=4000)
        self.assertIsNone(procid.protected(None, self.run_as(703, self.sshd, tracer=4242)))   # un depurador sin root
        self.assertIsNone(procid.protected(None, self.run_as(704, self.sshd, uid=1000, ppid=4000)))   # de un usuario
        self.assertIsNone(procid.protected(None, self.run_as(705, self.sshd, maps=[self.sshd, "/memfd:x (deleted)"])))

    def test_unusual_but_legit_in_a_root_daemon_is_accepted_and_reported(self):
        """Revisión S-N3/O-N1: un sshd o un dbus de root con código anónimo (JIT, libffi), pila ejecutable (un módulo
        PAM/NSS de proveedor sin noexecstack) o un agente de ld.so.preload en un directorio escribible por su grupo
        dejaba sin verificar todas las sesiones del admin. Un usuario sin root no puede meter código en él."""
        procid.MODIFIED_SEEN.clear()
        self.addCleanup(procid.MODIFIED_SEEN.clear)
        self.assertEqual(procid.protected(None, self.run_as(702, self.sshd, maps=[self.sshd, None])), "sshd")
        agent_dir = os.path.join(self.d, "opt", "agent")
        agent = self.binary(agent_dir, "liboneagent.so")
        os.chmod(agent_dir, 0o775)
        self.assertEqual(procid.protected(None, self.run_as(706, self.sshd, maps=[self.sshd, agent])), "sshd")
        strace = self.binary(self.sys_dirs[1], "strace")
        self.run_as(4300, strace, uid=0)
        self.assertEqual(procid.protected(None, self.run_as(707, self.sshd, tracer=4300)), "sshd")   # strace del admin
        whats = {e["what"] for e in procid.MODIFIED_SEEN.values()}
        self.assertEqual(whats, {"anon_exec", "group_writable", "root_tracer"})
        kinds = {(n["kind"], n["sev"]) for n in response.protected_notices()}
        self.assertIn(("protected_unusual", "med"), kinds)

    def test_a_fuse_mount_never_vouches_for_a_file(self):
        st = os.stat(self.sshd)
        with mock.patch.object(procid, "_fuse_devs", lambda: frozenset({st.st_dev})):
            self.assertIsNone(procid.trusted_file(self.sshd))

    def test_a_session_of_a_user_is_sshd_only_through_its_chain_to_root(self):
        listener = self.run_as(700, self.sshd)
        monitor = self.run_as(710, self.sshd, ppid=listener)
        self.assertEqual(procid.protected(None, self.run_as(711, self.sshd, uid=1000, ppid=monitor)), "sshd")
        bash = self.run_as(720, self.binary(self.sys_dirs[1], "bash"), uid=1000, ppid=711)
        self.assertIsNone(procid.protected(None, self.run_as(721, self.sshd, uid=1000, ppid=bash)))
        # solo el hijo DIRECTO del sshd de root (revisión S): un sshd de usuario bajo otro de usuario, no
        self.assertIsNone(procid.protected(None, self.run_as(712, self.sshd, uid=1000, ppid=711)))
        # y con la cuenta del usuario, lo estricto: nada anónimo
        self.assertIsNone(procid.protected(None, self.run_as(713, self.sshd, uid=1000, ppid=monitor,
                                                             maps=[self.sshd, None])))

    def test_systemd_user_is_not_systemd_and_dbus_runs_as_its_account(self):
        systemd = self.binary(self.sys_dirs[2], "systemd")
        self.assertIsNone(procid.protected(None, self.run_as(900, systemd, uid=1000, ppid=1)))   # systemd --user
        self.assertIsNone(procid.protected(None, self.run_as(901, systemd)))   # el de verdad es el PID 1
        dbus = self.binary(self.sys_dirs[1], "dbus-daemon")
        account = __import__("pwd").struct_passwd(("messagebus", "x", 101, 101, "", "/nonexistent", "/usr/sbin/nologin"))
        with mock.patch("pwd.getpwnam", lambda n: account if n == "messagebus" else (_ for _ in ()).throw(KeyError(n))):
            self.assertEqual(procid.protected(None, self.run_as(902, dbus, uid=101)), "dbus-daemon")
            self.assertIsNone(procid.protected(None, self.run_as(903, dbus, uid=1000)))


class UpdatedWithoutRestart(FakeHost):
    """Revisión O1: tras actualizar openssh-server, las sesiones abiertas corren «sshd (deleted)»; dejar de
    reconocerlas quitaba la protección de la IP del administrador."""

    def setUp(self):
        super().setUp()
        self.sshd = self.binary(self.sys_dirs[0], "sshd")              # el de hoy
        self.old = self.binary(self.sys_dirs[0], "sshd (deleted)")     # el inodo de antes, el que corre

    def test_a_process_older_than_the_update_is_still_sshd(self):
        # lo que diga el gestor de paquetes de esta máquina de un fichero de prueba no cuenta aquí
        with mock.patch.object(exeid, "replaced", lambda link, path, at, ask=True: exeid.UPDATED):
            self.assertEqual(procid.protected(None, self.run_as(700, self.old, maps=[self.old])), "sshd")

    def test_not_if_it_started_after_the_new_file_or_the_old_inode_is_writable(self):
        import time
        self.assertIsNone(procid.protected(None, self.run_as(701, self.old, maps=[self.old], start=time.time() + 3600)))
        os.chmod(self.old, 0o777)
        self.assertIsNone(procid.protected(None, self.run_as(702, self.old, maps=[self.old])))

    def test_a_deleted_library_after_an_update_is_accepted_the_same_way(self):
        lib = self.binary(self.sys_dirs[2], "libc.so.6")
        old_lib = self.binary(self.sys_dirs[2], "libc.so.6 (deleted)")
        self.assertEqual(procid.protected(None, self.run_as(703, self.sshd, maps=[self.sshd, old_lib])), "sshd")
        self.assertTrue(lib)
        pid, at = self.run_as(704, self.sshd, maps=[self.sshd, old_lib]), procid.started_at(703)
        for by, ok in ((exeid.UPDATED, True), (None, True), (exeid.FOREIGN, True), (exeid.OTHER, False)):
            with mock.patch.object(exeid, "replaced", lambda link, path, at, ask=True, by=by: by):
                self.assertIs(procid._maps_check(pid, at, strict=True)[0], ok, by)       # la sesión de un usuario
                self.assertTrue(procid._maps_check(pid, at, strict=False)[0], by)        # un demonio de root

    def test_what_the_package_manager_says_of_it(self):
        """Fuera de su unidad solo vale si lo cambió su paquete; en su unidad sigue protegido y se avisa."""
        procid.MODIFIED_SEEN.clear()
        self.addCleanup(procid.MODIFIED_SEEN.clear)
        for i, (by, out, unit, noted) in enumerate(((exeid.UPDATED, "sshd", "sshd", False), (exeid.COPY, "sshd", "sshd", False),
                                                    (None, "sshd", "sshd", False), (exeid.FOREIGN, None, "sshd", False),
                                                    (exeid.OTHER, None, "sshd", True))):
            with mock.patch.object(exeid, "replaced", lambda link, path, at, ask=True, by=by: by):
                self.assertEqual(procid.protected(None, self.run_as(710 + i, self.old, maps=[self.old])), out, by)
                self.in_unit.add(730 + i)
                self.assertEqual(procid.protected(None, self.run_as(730 + i, self.old, maps=[self.old])), unit, by)
            self.assertEqual(bool(procid.MODIFIED_SEEN), noted, by)


class OwnUnitAndModified(FakeHost):
    """Revisión O3: un sshd compilado en /usr/local/sbin, osqueryd en /opt, uno de paquete con parches: en su unidad,
    protegidos (nunca dejar fuera), y lo modificado con aviso alto."""

    def test_outside_system_dirs_only_in_its_own_unit(self):
        local = self.binary(os.path.join(self.d, "usr", "local", "sbin"), "sshd")
        os.chmod(os.path.join(self.d, "usr", "local"), 0o755)
        pid = self.run_as(700, local)
        self.assertIsNone(procid.protected(None, pid))
        self.in_unit.add(pid)
        self.assertEqual(procid.protected(None, pid), "sshd")

    def test_a_modified_binary_in_its_unit_is_protected_and_reported(self):
        sshd = self.binary(self.sys_dirs[0], "sshd")
        self.pkg[sshd] = "modified"
        procid.MODIFIED_SEEN.clear()
        self.addCleanup(procid.MODIFIED_SEEN.clear)
        pid = self.run_as(700, sshd)
        self.assertIsNone(procid.protected(None, pid))                  # fuera de su unidad, no
        self.in_unit.add(pid)
        self.assertEqual(procid.protected(None, pid), "sshd")
        (notice,) = response.protected_notices()
        self.assertEqual((notice["kind"], notice["sev"]), ("protected_modified", "high"))
        self.assertIn(sshd, notice["detail"])


@_fakeproc.isolated
class PathAndProcess(FakeHost):
    def test_a_reused_pid_does_not_unprotect_the_program(self):
        """Revisión O4: con un pid reutilizado (otro programa), la ruta pedida se juzga también: se actuaría sobre
        todos los sshd."""
        sshd = self.binary(self.sys_dirs[0], "sshd")
        other = self.binary(self.sys_dirs[1], "cron")
        pid = self.run_as(4242, other)
        self.assertEqual(response.protected_program(sshd, [pid]), "sshd")   # el programa entero: por su ruta
        # …pero sobre ESE proceso (una acción por pid), no: ya no corre lo que se observó (revisión S-N1)
        self.assertIsNone(procid.protected(sshd, pid))
        self.assertIsNone(response.protected_daemon(sshd, pid))

    def test_an_attack_tool_in_the_system_python_is_contained(self):
        """Revisión S4: sobre sus procesos, un intérprete no protege por llamarse python3."""
        py = self.binary(self.sys_dirs[1], "python3.12")
        pid = self.run_as(5150, py, uid=33, ppid=4000)
        self.assertIsNone(response.protected_reason({"kind": "attack_tool", "target": {"exe": py, "pids": [pid]}}, {}))
        from arx.ai import operator
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None), \
                mock.patch.object(response, "_signal", lambda *a, **k: True):
            ok, _msg = operator.end_process({"target": {"exe": py, "pids": [pid], "births": {str(pid): 7}}})
        self.assertTrue(ok)


class SharedNeedsRoot(FakeHost):
    def test_a_dropper_named_bash_is_not_shared(self):
        self.assertTrue(response.shared_exe(self.binary(self.sys_dirs[1], "bash")))
        self.assertFalse(response.shared_exe(self.binary(self.tmp + ".x", "bash")))
        self.assertFalse(response.shared_exe(self.binary(self.sys_dirs[1], "python3.12") + " (deleted)"))
        self.assertTrue(response.shared_exe("bash"))      # sin ruta no se sabe: nunca «todos los procesos de…»
        self.assertFalse(response.shared_exe(self.binary(self.tmp, "miner")))   # ni siquiera el nombre

    def test_the_intrusion_keeps_the_dropper_as_evidence(self):
        from arx.modules import intrusion
        drop = self.binary(self.tmp + ".x", "bash")
        kept = []
        with mock.patch.object(response, "quarantine_file",
                               lambda path, source=None, remove=True, **k: kept.append((path, source)) or path + ".q"):
            intrusion._evidence([{"finding": {"target": {"exe": drop, "pids": [4242]}}}], "test")
            intrusion._evidence([{"finding": {"target": {"exe": self.binary(self.sys_dirs[1], "bash"),
                                                         "pids": [4243]}}}], "test")
        self.assertEqual(kept, [(drop, "/proc/4242/exe")])   # el intérprete del sistema no prueba nada


@_fakeproc.isolated
class TheGateAndRansomware(FakeHost):
    def test_the_gate_checks_identity(self):
        real = self.binary(self.sys_dirs[2], "systemd-journald")
        fake = self.binary(self.tmp, "systemd-journald")
        self.assertTrue(gate._protected(real, self.run_as(77, real)))
        self.assertFalse(gate._protected(fake, self.run_as(4242, fake)))

    def test_attribution_only_doubts_the_real_journald(self):
        fake = self.binary(self.tmp, "systemd-journald")
        doc = os.path.join(self.d, "doc.pdf")
        open(doc, "wb").close()
        info = {"exe": fake, "pid": self.run_as(4242, fake), "uids": [os.getuid()]}
        self.assertIsNone(ransomware.attribution(info, [doc]))           # es dueño de lo que destruyó: se le cree
        real = self.binary(self.sys_dirs[2], "systemd-journald")
        info = {"exe": real, "pid": self.run_as(77, real), "uids": [0]}
        self.assertIn("systemd-journald", ransomware.attribution(info, [doc]))

    def test_tier1_suspends_a_fake_daemon_but_never_the_real_one(self):
        fake = self.binary(self.tmp + ".x", "sshd")
        f = {"kind": "executables", "sev": "high", "target": {"exe": fake, "pids": [4242]}}
        with mock.patch.object(response, "_pids_for_exe", lambda exe, births=None: []), \
                mock.patch.object(response, "_is_linux_root", lambda: True):
            status, _ = response._execute_tier1(f, {})
            self.assertNotIn("crítico", status)
            self.assertIn("ya no está vivo", status)        # se intentó: no quedaba ningún proceso
            real = self.binary(self.sys_dirs[0], "sshd")
            status, revert = response._execute_tier1({"kind": "executables", "target": {"exe": real}}, {})
        self.assertIn("crítico", status)
        self.assertIsNone(revert)

    def test_kill_and_quarantine_never_the_real_one(self):
        real = self.binary(self.sys_dirs[0], "sshd")
        self.assertIn("jamás se mata", response._kill_and_quarantine({"target": {"exe": real}}))


if __name__ == "__main__":
    unittest.main()
