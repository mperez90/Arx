"""0.1.2 · las cuentas, atadas a lo escrito (revisión G1, G2, V4): el gate adopta lo que quien anuncia el cambio escribió
en accounts.json y secrets.json (lo manda por el socket), no lo que haya en el disco al atenderlo; si el disco es otra
cosa, lo avisa el vigilante. Y mira quién anuncia antes que la huella.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import opwrites, selfprotect  # noqa: E402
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

class AConfigWrittenByHand(_Gate):
    """With an account's window open it is a change still to be adopted; without it, or once it closes, as always."""

    def setUp(self):
        super().setUp()
        self.start()
        self.t = time.monotonic()

    def loosened(self, name="config"):
        p = config.config_path() if name == "config" else config.state_dir() / "mode.json"
        d = json.loads(p.read_text()) if p.exists() else {}
        d.update({"protect": {**(d.get("protect") or {}), "enabled": False}} if name == "config" else {"mode": "observe"})
        p.write_text(json.dumps(d))
        self.look()

    def look(self):
        for _ in range(2):
            self.k.watch_files(self.t)
            self.t += selfprotect.WATCH_GRACE_S + 1

    def window(self, seconds, account="mperez"):
        now, nb = time.time(), opwrites.boot_now()
        selfprotect._window_set(self.k, "unlock", now + seconds)
        self.k.windows = [{"account": account, "loginuid": 1000, "ses": 3, "since": now, "until": now + seconds,
                           "b_since": nb, "b_until": nb + seconds}] if account else []

    def said(self):
        evs = [e for e in self.k.events if e["action"] == "self_state_tampered"]
        return [(f["sev"], f["fp_key"]) for f in selfprotect.findings(evs)]

    def test_inside_the_window_it_is_not_critical_and_not_in_force(self):
        good = self.k.files["config"]
        self.window(600)
        self.loosened()
        self.assertEqual([s for s, _k in self.said()], ["med"])
        self.assertEqual(self.k.files["config"], good)
        self.look()
        self.assertEqual(len(self.said()), 1, "una vez")

    def test_not_adopted_when_the_window_closes(self):
        self.window(600)
        self.loosened()
        self.window(0)
        self.look()
        said = self.said()
        self.assertEqual([s for s, _k in said], ["med", "crit"])
        self.assertEqual(len({k for _s, k in said}), 2)

    def test_everything_else_is_critical(self):
        self.loosened()
        self.assertEqual([s for s, _k in self.said()], ["crit"], "sin ventana")

    def test_a_window_of_nobody(self):
        self.window(600, account=None)
        self.loosened()
        self.assertEqual([s for s, _k in self.said()], ["crit"])

    def test_another_file_inside_the_window(self):
        self.window(600)
        self.loosened("mode")
        self.assertEqual([s for s, _k in self.said()], ["crit"])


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
