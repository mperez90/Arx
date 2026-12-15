"""0.1.2 · pista «cuentas» · revisión de L3: los secretos TOTP de las cuentas, solo del gate.

Vivían en /etc/arx/secrets.json, que root lee: con ellos calculaba el código de cualquier cuenta sin llave. Ahora los
tiene el gate en su fichero (/var/lib/arx/gate-totp.json), el núcleo (bpf-lsm) niega abrirlo a todo proceso que no sea
el gate, y el guardián los quita de secrets.json en cuanto el gate dice tenerlos escritos. Con un TPM, el fichero va
sellado (arx.tpmseal, de la pista L3).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY, _Gate, code_at  # noqa: E402


def disk_secrets():
    return config.load_secrets().get("accounts_totp") or {}


class _Held(_Gate):
    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.clear()                 # lo que vio un guardián no lo hereda la prueba siguiente
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)

    def held_and_scrubbed(self):
        """El gate escribe su fichero (lo hace en cada repaso) y el guardián limpia secrets.json en su barrido."""
        self.start()
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))

    def manage(self, name, key):
        self.assertEqual(self.login(name, key, "accounts", "account manage"), name)

    def code_ok(self, name, key):
        return self.login(name, key, "maintain", "protect unlock", creds=True) is not None


class TheGateKeepsThem(_Held):
    def test_written_0600_and_then_gone_from_secrets_json(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertEqual(selfprotect.load_totp(), {n: self.secrets[n] for n in ("mperez", "ana", "luis")})
        self.assertEqual(disk_secrets(), {})

    def test_codes_still_work_through_the_gate_also_after_a_restart(self):
        self.held_and_scrubbed()
        self.assertTrue(self.code_ok("mperez", KEY))
        self.start()                                   # systemctl restart arx-gate: lo lee de su fichero
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])
        self.assertTrue(self.code_ok("mperez", KEY))

    def test_a_restart_does_not_take_a_secret_root_wrote_into_secrets_json(self):
        self.held_and_scrubbed()
        sec = config.load_secrets()
        sec["accounts_totp"] = {"mperez": totp.new_secret()}
        config.save_secrets(sec)
        self.start()
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_nothing_is_removed_before_it_is_written(self):
        self.start()                                   # sin el repaso del gate, nada escrito todavía
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertEqual(set(disk_secrets()), {"mperez", "ana", "luis"})

    def test_a_secret_the_gate_does_not_hold_stays(self):
        self.held_and_scrubbed()
        sec = config.load_secrets()
        sec["accounts_totp"] = {"mperez": totp.new_secret()}
        config.save_secrets(sec)
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertIn("mperez", disk_secrets())

    def test_a_scrubbed_secret_is_not_a_change_of_the_accounts(self):
        self.held_and_scrubbed()
        self.watch(after=10)
        self.assertEqual(self.tampered(), [])


class ANewAccountAfterward(_Held):
    def test_enrolled_adopted_written_and_scrubbed(self):
        self.held_and_scrubbed()
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "eva", "eva", "subadmin", ["read"])
        self.assertTrue(ok, code)
        ok, why, secret, _seed = accounts.enroll("eva", code, "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.assertIn("eva", disk_secrets())           # lo nuevo, en el disco hasta que el gate lo tenga
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertNotIn("eva", disk_secrets())
        self.assertEqual(selfprotect.load_totp().get("eva"), secret)
        self.now += 60
        self.assertIsNone(accounts.check_code("eva", code_at(secret, self.now), perm="activate"))


class WithATpm(_Held):
    def setUp(self):
        super().setUp()
        from arx import tpmseal as real
        fake = types.ModuleType("arx.tpmseal")
        for k in ("state_open", "state_seal", "state_commit", "nv_read", "status", "DEFAULT_PCRS"):
            setattr(fake, k, getattr(real, k))   # el estado del gate (lim-confianza): el de verdad, sin TPM aquí
        fake.available = lambda: True
        # la API de tpmseal: seal(nombre, datos[, pcrs]) / unseal(nombre, sobre)
        fake.seal = lambda name, b, pcrs=None: b"SEALED" + name.encode() + b"|" + bytes(reversed(b))
        fake.unseal = lambda name, b: bytes(reversed(b[len(b"SEALED" + name.encode() + b"|"):]))
        p = mock.patch.dict(sys.modules, {"arx.tpmseal": fake})
        p.start()
        self.addCleanup(p.stop)
        import arx   # con lim-confianza, arx.tpmseal ya está importado como atributo del paquete
        q = mock.patch.object(arx, "tpmseal", fake, create=True)
        q.start()
        self.addCleanup(q.stop)

    def test_the_file_is_sealed_and_unsealed(self):
        self.held_and_scrubbed()
        raw = json.loads((config.state_dir() / selfprotect.TOTP_FILE).read_text())
        self.assertTrue(raw["tpm"])
        self.assertNotIn("secrets", raw)
        self.assertNotIn(self.secrets["mperez"], json.dumps(raw))
        self.assertTrue(base64.b64decode(raw["blob"]).startswith(b"SEALED"))
        self.assertEqual(selfprotect.load_totp()["mperez"], self.secrets["mperez"])


class TheKernelRefusesEveryoneButTheGate(unittest.TestCase):
    OFF = {"f_inode": 32, "i_ino": 64, "i_sb": 40, "s_dev": 16, "tgid": 0}

    def test_the_program_assembles_with_its_mark(self):
        code = bpflsm.secret_program(self.OFF, 3, 4, 5)
        imms = {struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8)}
        self.assertIn(bpflsm.SECRET_MARK, imms)
        self.assertIn(bpflsm.ROLE_GATE, imms)
        n = len(code) // 8
        for i in range(n):
            op = code[8 * i]
            if op & 0x07 == 0x05 and op not in (0x85, 0x95):
                rel = struct.unpack_from("<h", code, 8 * i + 2)[0]
                self.assertTrue(0 <= i + 1 + rel < n)

    def test_the_map_follows_the_file(self):
        g = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        g.secrets_fd, g.secrets = 9, {}
        calls = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append(("+", struct.unpack("<Q", k)[0]))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: calls.append(("-", struct.unpack("<Q", k)[0]))):
            g.protect_secrets([(2049, 111)])
            g.protect_secrets([(2049, 222)])
        self.assertEqual(calls, [("+", 111), ("-", 111), ("+", 222)])

    def test_the_kernel_device_number(self):
        st_dev = os.makedev(8, 1)
        self.assertEqual(selfprotect._kernel_dev(st_dev), (8 << 20) | 1)

    def test_an_attempt_is_a_critical_alert_that_says_what(self):
        f = selfprotect.findings([{"action": "self_denied", "sig": 253, "comm": "cat", "sender": 4242, "n": 1}])
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("secretos", f[0]["detail"])


if __name__ == "__main__":
    unittest.main()
