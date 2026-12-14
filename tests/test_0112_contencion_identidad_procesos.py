"""0.1.2 · contención-identidad · 03-H1: los demonios protegidos se reconocen por su IDENTIDAD, no por su nombre.

Antes, `cp cifrador /tmp/.x/sshd && /tmp/.x/sshd` dejaba al cifrador intocable (Tier 0 en `classify`, «proceso crítico»
en `protected_reason`, el gate no lo paraba) y un dropper `/tmp/.x/bash` ni se copiaba ni iba a la cuarentena.

Las pruebas montan un «sistema» de mentira: un directorio de sistema con sus binarios y un /proc con el enlace `exe` de
cada proceso (el kernel de verdad no se puede fabricar sin root). La prueba de identidad (`procid.protected`) corre
entera sobre ellos. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, procid, ransomware, response  # noqa: E402

_PACKAGE_STATE = procid.package_state   # la de verdad (las pruebas de identidad la sustituyen por un estado elegido)


class FakeHost(unittest.TestCase):
    """Un directorio de sistema (`<d>/usr/…`, del «root» de la prueba), los sitios de un usuario (`<d>/tmp/…`) y un /proc
    con los ejecutables que corre cada pid."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())   # sin enlaces (macOS: /var → /private/var)
        self.addCleanup(shutil.rmtree, self.d, True)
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
        for obj, name, value in [
                (procid, "SYSTEM_DIRS", self.sys_dirs),
                (procid, "UNTRUSTED_DIRS", (self.tmp,)),
                # el «root» de esta prueba es quien la corre: sin root no se pueden crear ficheros de root
                (procid, "TRUSTED_UIDS", frozenset({0, os.getuid()})),
                (procid, "PROC", self.proc),
                (procid, "package_state", lambda path: self.pkg.get(path, "intact")),
                (procid, "_protected_unit", lambda pid: False)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def binary(self, where: str, name: str, mode=0o755) -> str:
        path = os.path.join(where, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(b"\x7fELF" + name.encode())
        os.chmod(path, mode)
        return path

    def run_as(self, pid: int, exe: str) -> int:
        os.makedirs(os.path.join(self.proc, str(pid)), exist_ok=True)
        os.symlink(exe, os.path.join(self.proc, str(pid), "exe"))
        return pid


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
        self.assertIn("python3.12", response.protected_reason(
            {"kind": "executables", "target": {"exe": py, "pids": [5004]}}, {}))
        # …pero no para una reverse shell: allí lo que cuenta es su pid (W3)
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
        with mock.patch.object(procid, "_protected_unit", lambda p: p == pid):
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
