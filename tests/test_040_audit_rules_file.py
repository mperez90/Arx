"""W9 · las reglas de auditd de Arx también en /etc/audit/rules.d/50-arx.rules.

Sin el fichero, cada reinicio de auditd dejaba a Arx sin autoría hasta su comprobación siguiente, y con las reglas
inmutables (`-e 2`, perfiles STIG/CIS de RHEL) no entraban nunca. Una regla del fichero que no cargue no puede cortar
las que vienen detrás (el `-e 2` del administrador): el fichero solo lleva lo que cargó, y empieza con `-c`.
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import sensors  # noqa: E402

LISTING = ("-w /etc/passwd -p wa -k arx_ident\n"
           "-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 -F key=arx_denied\n")
WANTED = [["-w", "/etc/passwd", "-p", "wa", "-k", "arx_ident"],
          ["-w", "/etc/group", "-p", "wa", "-k", "arx_ident"],          # no cargó (no está en el listado)
          ["-a", "always,exit", "-F", "arch=b64", "-S", "openat", "-F", "path=/etc/shadow", "-F", "success=0",
           "-k", "arx_denied"],
          ["-w", "/home/a b/.ssh", "-p", "wa", "-k", "arx_cfg"]]          # partiría la línea: nunca se escribe


class RulesFile(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.rules_d = os.path.join(self.d, "rules.d")
        os.mkdir(self.rules_d)
        self.file = os.path.join(self.rules_d, "50-arx.rules")
        self.status = ["enabled 1\n"]
        answers = {"auditctl -l": lambda: LISTING, "auditctl -s": lambda: self.status[0]}
        for obj, name, value in ((sensors, "AUDIT_RULES_D", self.rules_d), (sensors, "ARX_AUDIT_RULES", self.file),
                                 (sensors, "_is_root", lambda: True), (sensors, "_wanted_rules", lambda c=None: WANTED),
                                 (sensors.recon, "_run", lambda argv, **k: answers[" ".join(argv)]())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def lines(self):
        return [ln for ln in open(self.file).read().splitlines() if ln and not ln.startswith("#")]

    def test_it_holds_only_what_loaded_and_starts_with_continue_on_error(self):
        self.assertTrue(sensors.persist_audit_rules(create=True))
        self.assertEqual(self.lines(), ["-c", "-w /etc/passwd -p wa -k arx_ident",
                                        "-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 "
                                        "-k arx_denied"])
        self.assertEqual(oct(os.stat(self.file).st_mode & 0o777), "0o640")

    def test_with_immutable_rules_it_holds_what_arx_wants(self):
        """Con -e 2 nada se puede cargar ahora para probarlo: van las que quiere (de rutas que existen)."""
        self.status[0] = "enabled 2\n"
        sensors.persist_audit_rules(create=True)
        self.assertIn("-w /etc/group -p wa -k arx_ident", self.lines())
        self.assertFalse([ln for ln in self.lines() if "a b" in ln])

    def test_the_guard_only_keeps_one_that_exists_up_to_date(self):
        self.assertFalse(sensors.persist_audit_rules())  # sin `arx service install`, el guardián no lo crea
        self.assertFalse(os.path.exists(self.file))
        sensors.persist_audit_rules(create=True)
        with open(self.file, "w") as f:
            f.write("stale\n")
        self.assertTrue(sensors.persist_audit_rules())
        self.assertIn("-w /etc/passwd -p wa -k arx_ident", self.lines())

    def test_it_is_an_own_piece_of_arx_and_goes_away_with_it(self):
        from arx.modules import integrity
        sensors.persist_audit_rules(create=True)
        self.assertIn(self.file, integrity.own_artifacts())
        sensors.remove_audit_rules_file()
        self.assertFalse(os.path.exists(self.file))
        self.assertNotIn(self.file, integrity.own_artifacts())

    def test_without_root_or_rules_d_nothing_is_written(self):
        with mock.patch.object(sensors, "_is_root", lambda: False):
            self.assertFalse(sensors.persist_audit_rules(create=True))
        os.rmdir(self.rules_d)
        self.assertFalse(sensors.persist_audit_rules(create=True))

    def test_installing_the_rules_live_keeps_the_file_in_sync(self):
        sensors.persist_audit_rules(create=True)
        with open(self.file, "w") as f:
            f.write("stale\n")
        with mock.patch.object(sensors.subprocess, "run") as run:
            run.return_value.returncode = 0
            sensors._install_audit_rules()
        self.assertIn("-w /etc/passwd -p wa -k arx_ident", self.lines())

    def test_an_idle_check_asks_auditctl_once(self):
        """Con todo cargado, la comprobación de cada minuto sigue costando un `auditctl -l` (no tres)."""
        loaded = [WANTED[0], WANTED[2]]
        calls = []
        real = sensors.recon._run
        sensors.persist_audit_rules(create=True)
        with mock.patch.object(sensors, "_wanted_rules", lambda c=None: loaded), \
                mock.patch.object(sensors.recon, "_run", lambda argv, **k: calls.append(argv) or real(argv, **k)), \
                mock.patch.object(sensors.subprocess, "run", side_effect=AssertionError("nada que añadir")):
            sensors._install_audit_rules()
        self.assertEqual(calls, [["auditctl", "-l"]])

    def test_the_packages_remove_it_when_the_cli_cannot(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("packaging/build-deb.sh", "packaging/build-rpm.sh"):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                self.assertIn("/etc/audit/rules.d/50-arx.rules", f.read(), name)


class PresenceTests(unittest.TestCase):
    def test_how_auditctl_lists_them(self):
        p = sensors._rule_present
        self.assertTrue(p(WANTED[0], LISTING))
        self.assertFalse(p(WANTED[1], LISTING))
        self.assertTrue(p(WANTED[2], LISTING))
        ptrace = ["-a", "always,exit", "-F", "arch=b64", "-S", "ptrace", "-F", "a0=0x10", "-k", sensors.PTRACE_KEY]
        listed = f"-a always,exit -F arch=b64 -S ptrace -F a0=0x10 -F key={sensors.PTRACE_KEY}\n"
        self.assertTrue(p(ptrace, listed))
        self.assertFalse(p(ptrace, listed.replace("b64", "b32")))


if __name__ == "__main__":
    unittest.main()
