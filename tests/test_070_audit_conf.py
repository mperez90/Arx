"""W12: lo que decide qué ve auditd (reglas, configuración, plugins) se vigila como persistencia.

Una regla `-a never` delante de las de Arx, `-e 0`, el registro a otra parte o un plugin activo (corre como root con
cada evento) dejan ciego a auditd, o persisten, sin tocar nada de lo que Arx ya vigilaba."""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arx.modules import attack, cfgsem, events, integrity  # noqa: E402


def change(before: str, after: str):
    return cfgsem.classify("audit_conf", cfgsem.lines(before), cfgsem.lines(after))


class AuditConf(unittest.TestCase):
    def test_lo_que_ciega_es_alto(self):
        base = "-w /etc/shadow -p wa -k identity\n"
        for line in ("-a never,exit -F arch=b64 -S chmod", "-a exit,never -F path=/etc/shadow", "-A never,task",
                     "-D", "-e 0"):
            c = change(base, base + line + "\n")
            self.assertEqual(c.sev, "high", line)
        c = change("log_file = /var/log/audit/audit.log\n", "log_file = /dev/null\n")
        self.assertEqual(c.sev, "high")

    def test_un_plugin_activo_es_alto(self):
        c = change("", "active = yes\ndirection = out\npath = /usr/local/bin/x\ntype = always\n")
        self.assertEqual(c.sev, "high")

    def test_una_regla_mas_es_medio_y_quitar_tambien(self):
        self.assertEqual(change("", "-w /etc/sudoers -p wa -k scope\n").sev, "med")
        self.assertEqual(change("-w /etc/sudoers -p wa -k scope\n", "").sev, "med")

    def test_un_comentario_no_cuenta(self):
        self.assertIsNone(change("-D\n", "-D\n# nada\n"))

    def test_vigilado_con_inotify_y_con_su_tecnica(self):
        self.assertIn("/etc/audit/auditd.conf", integrity.groups()["audit_conf"])
        self.assertNotIn("/etc/audit/audit.rules", integrity.groups()["audit_conf"])   # lo regenera augenrules
        self.assertIn("/etc/audit/rules.d", events._WHOLE)
        self.assertEqual(attack.technique_ids("integrity", {"file": "audit_conf"}), ["T1685.004"])


if __name__ == "__main__":
    unittest.main()
