"""v0.1.0 · W12 (medido con Atomic Red Team): un SUID o SGID nuevo se ve en el momento (regla de auditd `arx_privbit`),
no al recorrido de cada hora; y lo que auditd ve en tiempo real lleva su técnica ATT&CK por la ruta tocada.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, pkgtx, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


def event(syscall: int, a1: str, a2: str, path: str, exe="/usr/bin/chmod", success="yes", mode="0100755"):
    return [f'type=SYSCALL msg=audit(1765000000.1:7): arch=c00000b7 syscall={syscall} success={success} exit=0 '
            f'a0=ffffff9c a1={a1} a2={a2} a3=0 items=1 ppid=1 pid=4242 auid=1000 uid=0 gid=0 euid=0 '
            f'comm="chmod" exe="{exe}" key="arx_privbit"',
            'type=CWD msg=audit(1765000000.1:7): cwd="/tmp"',
            f'type=PATH msg=audit(1765000000.1:7): item=0 name="{path}" inode=12 dev=00:1f mode={mode} '
            f'ouid=0 ogid=0 nametype=NORMAL']


@_fakeproc.isolated
class PrivBit(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        p = mock.patch.object(pkgtx, "judge", lambda ev, checker=None: ("unexplained", None))
        p.start()
        self.addCleanup(p.stop)

    def read(self, evs, known=None):
        return sensors.read_privbit_events(evs, known or {"suid": set(), "sgid": set()})

    def test_suid_on_a_file_that_is_already_gone(self):
        """Atomic «Set a SetUID flag on file»: /tmp/evilBinary, chmod u+xs, y borrado en segundos."""
        got = self.read([event(53, "7ffd0000a000", "9ed", "/tmp/evilBinary")])        # fchmodat, 04755
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("suid_new", "crit")])
        self.assertIn("ya no está", got[0]["detail"])
        self.assertEqual(got[0]["fp_key"], "suid_new|binario SUID nuevo: /tmp/evilBinary")   # la del recorrido
        self.assertEqual(attack.technique_ids("suid_new"), ["T1548.001"])

    def test_sgid_and_both(self):
        f = os.path.join(self.d, "x")
        open(f, "w").close()
        got = self.read([event(52, "5f8", "0", f)])                                   # fchmod, 02770
        self.assertEqual([f["kind"] for f in got], ["sgid_new"])
        got = self.read([event(53, "7ffd0000a000", "fed", f)])                        # 06755: los dos
        self.assertEqual(sorted(f["kind"] for f in got), ["sgid_new", "suid_new"])

    def test_a_shared_directory_is_not_a_privilege(self):
        """Soak de 0.1.0rc5 en Ubuntu 24.04: `chmod 2775 /usr/local/share/fonts` (el postinst de fontconfig-config) salía
        alto. En un directorio el SUID no hace nada y el SGID solo hereda el grupo: `chmod g+s /srv/compartido`."""
        d = os.path.join(self.d, "compartido")
        os.mkdir(d)
        self.assertEqual(self.read([event(52, "5fd", "0", d, mode="040755")]), [])    # fchmod, 02775
        # sin modo en el evento, lo que hay en la ruta
        self.assertEqual(self.read([[x.replace("mode=0100755 ", "") for x in event(52, "5fd", "0", d)]]), [])
        # sobre un descriptor (`install -d -m2750`): sin ruta, y el modo del núcleo dice que era un directorio
        noname = [x.replace('name="?"', "name=(null)") for x in event(52, "5e8", "4", "?", mode="040700")]
        self.assertEqual(self.read([noname]), [])
        # el modo es el del momento: un fichero que ahora es un directorio en esa ruta sigue contando
        self.assertEqual([x["kind"] for x in self.read([event(52, "5fd", "0", d)])], ["sgid_new"])
        f = os.path.join(self.d, "fichero")
        open(f, "w").close()
        self.assertEqual([x["kind"] for x in self.read([event(52, "5fd", "0", f)])], ["sgid_new"])

    def test_what_the_baseline_knows_and_package_transactions_are_quiet(self):
        ev = event(53, "7ffd0000a000", "9ed", "/usr/bin/sudo", exe="/usr/bin/dpkg")
        self.assertEqual(self.read([ev], {"suid": {"/usr/bin/sudo"}, "sgid": set()}), [])
        with mock.patch.object(pkgtx, "judge", lambda e, checker=None: ("explained", {"package": "sudo"})):
            self.assertEqual(self.read([ev]), [])

    def test_dpkg_setting_the_bit_on_its_dpkg_new_without_a_path(self):
        """Soak de 0.1.0rc4 en Debian 13 (libc6 por unattended-upgrades): dpkg pone el SUID con fchmod sobre el
        descriptor de su .dpkg-new; auditd no trae ruta y salía «SUID set on ? by /usr/bin/dpkg», crítico."""
        ev = [line for line in event(91, "9ed", "0", "", exe="/usr/bin/dpkg") if not line.startswith("type=PATH")]
        ev = [line.replace('comm="chmod"', 'comm="dpkg"').replace("auid=1000", "auid=4294967295") for line in ev]
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: True):
            self.assertEqual(self.read([ev]), [])
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: False):       # sin transacción: sí avisa
            self.assertEqual([f["detail"].split(" ")[3] for f in self.read([ev])], ["?"])
        other = [line.replace('exe="/usr/bin/dpkg"', 'exe="/tmp/x"') for line in ev]
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: True):       # otro programa, aunque haya una
            self.assertEqual(len(self.read([other])), 1)

    def test_planted_again_is_new_again(self):
        """Medido con Atomic Red Team: «Set a SetUID flag on file» y su variante replantan el mismo /tmp/evilBinary
        (borrado entre medias); el segundo no avisaba porque el recorrido de cada hora no había visto que se fue. Cada
        chmod es un acto con su número de auditd: otro acto sobre la misma ruta es otra vez; el recorrido, no."""
        from arx.modules import response
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": state, "ARX_CONFIG_DIR": state}):
            first = self.read([event(53, "7ffd0000a000", "9ed", "/tmp/evilBinary")])[0]
            self.assertEqual(first["target"]["act"], "1765000000.1:7")
            with mock.patch.object(response, "record", lambda e: None), \
                    mock.patch.object(response, "_add_pending", lambda *a, **k: "p1"):
                self.assertTrue(response.handle(first)["new"])
                self.assertFalse(response.handle(first)["new"])                    # el mismo acto, visto otra vez
                scan = {k: v for k, v in first.items()}
                scan["target"] = {"path": "/tmp/evilBinary"}                       # el recorrido: sin acto
                self.assertFalse(response.handle(scan)["new"])
                again = [l.replace("1765000000.1:7", "1765000042.5:9") for l in event(53, "7ffd0000a000", "9ed",
                                                                                       "/tmp/evilBinary")]
                second = self.read([again])[0]
                out = response.handle(second)
                self.assertTrue(out["new"])
                self.assertIn("reappeared", out)

    def test_failed_or_plain_modes_never_alert(self):
        self.assertEqual(self.read([event(53, "7ffd0000a000", "1ed", "/tmp/x")]), [])          # 0755
        self.assertEqual(self.read([event(53, "7ffd0000a000", "9ed", "/tmp/x", success="no")]), [])

    def test_the_rules(self):
        rules = [r for r in sensors._wanted_rules() if r[-1] == sensors.PRIVBIT_KEY]
        self.assertTrue(rules)
        fchmodat = next(r for r in rules if "fchmodat" in r and "arch=b64" in r)
        self.assertIn("a2&0xc00", fchmodat)
        current = "-a always,exit -F arch=b64 -S fchmodat -F a2&0xC00 -F success=1 -F key=arx_privbit\n"
        self.assertTrue(sensors._rule_present(fchmodat, current))                      # como lo escribe auditctl -l
        fchmod = next(r for r in rules if "fchmod" in r and "arch=b64" in r)
        self.assertFalse(sensors._rule_present(fchmod, current))
        self.assertIn(sensors.PRIVBIT_KEY, sensors.AUDIT_KEYS)


if __name__ == "__main__":
    unittest.main()
