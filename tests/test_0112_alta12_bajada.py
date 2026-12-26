"""0.1.2 · alta12: bajar a una versión que lee los códigos de secrets.json y volver, con dos cuentas (una firma).

· Al irse el gate, sale de su fichero solo el secreto devuelto y escrito en secrets.json; el de la otra cuenta se queda.
· Al volver, el gate toma su fichero y el secreto devuelto (si la cuenta es la misma: su clave y su semilla), y el
  contador mayor de cada cuenta: el código gastado en la versión anterior no vale otra vez.
· Lo que no cuadra al volver se dice en crítico con el nombre de cada cuenta y su `sudo arx account recover`.
· `authorize-upgrade` dice antes de firmar quién no entra allí y que todas vuelven a entrar al volver.
Con el fichero cifrado (la llave de datos del TPM) y en claro (sin TPM).
Corre con:  python3 scripts/run_tests.py -k alta12_bajada
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect, upgrade_permit as up  # noqa: E402
from _cuentas_fake import KEY, code_at  # noqa: E402
from test_0112_cuentas_gate import AKEY  # noqa: E402
from test_0112_cuentas_totp_gate import _Held, disk_secrets  # noqa: E402

TO = "0.1.1.1"


class _ThereAndBack(_Held):
    DATA_KEY = None              # sin TPM: el fichero en claro

    def setUp(self):
        super().setUp()
        if self.DATA_KEY is not None:
            p = mock.patch.object(selfprotect, "totp_data_key", lambda create=False: self.DATA_KEY)
            p.start()
            self.addCleanup(p.stop)
            selfprotect._totp_key_path().write_bytes(b"sealed-by-the-tpm")

    def file(self):
        return selfprotect.load_totp(key=self.DATA_KEY, open_key=False)

    def go_back(self):
        """mperez firma la bajada; el paquete la usa y para el gate."""
        self.held_and_scrubbed()
        creds = self.login("mperez", KEY, "configure", f"authorize-upgrade --to {TO}", creds=True)
        ok, msg = up.issue("downgrade", TO, creds)
        self.assertTrue(ok, msg)
        self.assertEqual(disk_secrets(), {"mperez": self.secrets["mperez"]})
        with self.from_package():
            self.assertTrue(self.ask({"op": "permit_check", "what": "downgrade", "to": TO})["permit"])
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        self.k = None

    def spend_there(self, name, counter):
        """La versión anterior apunta en accounts.json el último código gastado de esa cuenta."""
        path = accounts._path()
        with open(path, encoding="utf-8", newline="\n") as f:
            d = json.load(f)
        d["accounts"][name]["totp_counter"] = counter
        config.write_json(path, d)

    def test_only_what_went_back_leaves_the_gates_file(self):
        self.go_back()
        self.assertEqual(self.file(), {n: self.secrets[n] for n in ("ana", "luis")})
        if self.DATA_KEY is not None:
            self.assertTrue(selfprotect._totp_key_path().exists())
            with open(selfprotect._totp_path(), encoding="utf-8", newline="\n") as f:
                self.assertEqual(json.load(f)["v"], 2)                   # cifrado, como estaba

    def test_back_again_every_account_gets_in_and_no_code_spent_there_counts_twice(self):
        self.go_back()
        self.now += 90                                                     # unos minutos en la versión anterior
        step = int(self.now // 30)
        self.spend_there("mperez", step)                                   # gastado allí, después del último del gate
        self.spend_there("luis", 10 ** 12)                                 # imposible: no deja a nadie sin códigos
        self.start()                                                       # la versión de antes otra vez
        self.assertEqual(self.k.accts["secrets"], {n: self.secrets[n] for n in ("mperez", "ana", "luis")})
        self.assertEqual(self.k.auth["counters"]["mperez"], step)
        self.assertLess(self.k.auth["counters"]["luis"], 10 ** 12)
        spent = code_at(self.secrets["mperez"], self.now)                  # el que se gastó allí
        self.assertIsNone(self.login("mperez", KEY, "maintain", "protect unlock", code=spent, creds=True))
        self.assertTrue(self.code_ok("ana", AKEY))
        self.assertTrue(self.code_ok("mperez", KEY))                        # uno nuevo, sí
        self.assertNotIn("self_secrets_replaced", self.events())
        self.k._sync_totp()
        self.assertEqual(self.file(), {n: self.secrets[n] for n in ("mperez", "ana", "luis")})

    def test_a_secret_that_went_back_is_taken_only_for_the_same_account(self):
        self.go_back()
        path = accounts._path()
        with open(path, encoding="utf-8", newline="\n") as f:
            d = json.load(f)
        d["accounts"]["mperez"]["seed"] = {**d["accounts"]["mperez"]["seed"], "salt": "00" * 16}
        config.write_json(path, d)
        self.start()
        self.assertNotIn("mperez", self.k.accts["secrets"])
        self.assertEqual(self.k.accts["secrets"]["ana"], self.secrets["ana"])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_replaced"])
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("sudo arx account recover mperez", found[0]["why"])

    def test_a_file_that_does_not_fit_names_each_account(self):
        self.go_back()
        held = self.file()
        held["ana"] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"                     # otra semilla para ana, con todo parado
        doc = {"v": 1, "secrets": held} if self.DATA_KEY is None else self._sealed_doc(held)
        selfprotect._totp_path().write_text(json.dumps(doc))
        self.start()
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_replaced"])
        self.assertTrue(found, self.events())
        why = " ".join(x["why"] for x in found)
        self.assertIn("sudo arx account recover ana", why)
        self.assertIn("sudo arx account recover luis", why)

    def _sealed_doc(self, held):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._totp_key = self.DATA_KEY
        return k._totp_doc(held)

    def test_without_the_secret_written_in_secrets_json_nothing_leaves_the_file(self):
        self.held_and_scrubbed()
        creds = self.login("mperez", KEY, "configure", f"authorize-upgrade --to {TO}", creds=True)
        with mock.patch.object(up, "restore_totp", lambda held: 0):         # la orden no llegó a escribirlo
            self.assertTrue(up.issue("downgrade", TO, creds)[0])
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        self.assertEqual(self.file(), {n: self.secrets[n] for n in ("mperez", "ana", "luis")})

    def test_a_removal_keeps_the_file_whole(self):
        self.held_and_scrubbed()
        creds = self.login("mperez", KEY, "configure", "authorize-upgrade --remove", creds=True)
        self.assertTrue(up.issue("remove", None, creds)[0])
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        self.assertEqual(self.file(), {n: self.secrets[n] for n in ("mperez", "ana", "luis")})

    def test_before_signing_it_says_who_stays_out_and_that_they_come_back(self):
        notice = up.downgrade_notice(TO)
        self.assertIn("ana", notice)
        self.assertIn("luis", notice)
        self.assertIn("vuelven a entrar con sus códigos cuando vuelvas", notice)

    def test_who_signs_is_not_among_the_others(self):
        notice = up.downgrade_notice(TO, signer="ana")
        self.assertNotIn("ana", notice.split(".", 1)[1], "quien firma no va entre «los demás»")
        self.assertIn("luis", notice)


class WithoutATPM(_ThereAndBack):
    pass


class WithTheTPMsDataKey(_ThereAndBack):
    DATA_KEY = b"\x07" * 32


del _ThereAndBack

if __name__ == "__main__":
    unittest.main()
