"""0.1.2 · las cuentas, atadas a lo escrito (revisión G1, G2, V4): el gate adopta lo que quien anuncia el cambio escribió
en accounts.json y secrets.json (lo manda por el socket), no lo que haya en el disco al atenderlo; si el disco es otra
cosa, lo avisa el vigilante. Y mira quién anuncia antes que la huella.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402


class TheAccountsTakenAreTheOnesWritten(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account perms luis"), "mperez")
        self.path = config.config_dir() / "accounts.json"

    def cli_writes(self):
        d = accounts.load()
        d["accounts"]["luis"]["perms"] = ["read"]                    # lo que la orden cambia, con su pase
        config.write_json(self.path, d)
        return d

    def swap(self, d, pw):
        theirs = {**d, "accounts": {**d["accounts"], "luis": {**d["accounts"]["luis"], "pw": pw}}}
        tmp = self.path.with_name("accounts.json.theirs")
        tmp.write_text(__import__("json").dumps(theirs))
        os.replace(tmp, self.path)                                    # renombrado encima antes de que el gate lo lea

    def test_what_the_command_wrote_is_taken(self):
        self.cli_writes()
        r = accounts.announce("accounts", ["luis"])
        self.assertTrue(r["ok"])
        self.assertEqual(self.k.accts["accounts"]["luis"]["perms"], ["read"])

    def test_an_accounts_file_renamed_over_it_is_not_taken(self):
        before = dict(self.k.accts["accounts"]["luis"])
        d = self.cli_writes()
        self.swap(d, {"scrypt": "suyo"})
        r = accounts.announce("accounts", ["luis"])
        self.assertTrue(r.get("ok"))
        self.assertEqual(self.k.accts["accounts"]["luis"]["pw"], before["pw"])     # su clave no viaja
        self.assertEqual(self.k.accts["accounts"]["luis"]["perms"], ["read"])      # lo que la orden escribió, sí
        self.k.watch_files()
        self.k.watch_files(__import__("time").monotonic() + selfprotect.WATCH_GRACE_S + 1)
        self.assertTrue([e for e in self.k.events if e["action"] == "self_state_tampered"])

    def test_renamed_over_after_the_command_looked_the_gate_does_not_take_it(self):
        before = dict(self.k.accts["accounts"]["luis"])
        d = self.cli_writes()
        mine = config.written_sha256(self.path)             # lo que la orden escribió (y anuncia)
        self.swap(d, {"scrypt": "suyo"})                     # entre el anuncio y la lectura del gate
        r = self.ask({"op": "wrote", "file": "accounts", "grant": accounts._GATE["grant"], "targets": ["luis"],
                      "sha256": {"accounts": mine}})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "changed"))
        self.assertEqual(self.k.accts["accounts"]["luis"], before)

    def test_a_secrets_file_this_command_did_not_write_is_not_taken(self):
        self.cli_writes()
        sec = config.load_secrets()
        sec.setdefault("accounts_totp", {})["luis"] = "JBSWY3DPEHPK3PXP"   # el código de otro, a mano
        p = config.secrets_path()
        p.write_text(__import__("json").dumps(sec))
        config._last_written.pop(str(p), None)    # la orden de ahora no escribió secrets.json
        r = accounts.announce("accounts", ["luis"])
        self.assertTrue(r["ok"])
        self.assertNotEqual((self.k.accts.get("secrets") or {}).get("luis"), "JBSWY3DPEHPK3PXP")

    def test_without_the_print_nothing_is_taken(self):
        self.cli_writes()
        r = self.ask({"op": "wrote", "file": "accounts", "grant": accounts._GATE["grant"], "targets": ["luis"],
                      "sha256": {"accounts": "0" * 64}})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "changed"))
        self.assertNotEqual(self.k.accts["accounts"]["luis"].get("perms"), ["read"])

class WhoAnnouncesComesFirst(_Gate):
    def test_without_a_pass_the_print_is_not_even_looked_at(self):
        self.start()
        (config.state_dir() / "mode.json").write_text('{"mode": "observe"}')
        r = self.ask({"op": "wrote", "file": "mode", "sha256": "0" * 64})
        self.assertEqual(r.get("why"), "grant")
        with self.as_guardian():
            r = self.ask({"op": "wrote", "file": "mode", "sha256": "0" * 64})
        self.assertEqual(r.get("why"), "changed")


if __name__ == "__main__":
    unittest.main()
