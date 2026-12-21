"""0.1.2 · gatepin (rev-gatepin14, U1): el fichero de los secretos de las cuentas, atado al estado sellado del gate.

El gate guarda en su estado sellado (gate-auth.json; con TPM, atado al contador) las huellas de las semillas que
escribió en gate-totp.json. Al arrancar, un fichero que no casa con ellas (lo puso otro con todo parado: decidiría los
códigos de las cuentas) no se toma: el gate espera y lo dice en crítico. Sin estado (una instalación nueva) se toma.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_totp_gate import _Held  # noqa: E402

NAMES = ("mperez", "ana", "luis")


class TheSecretsFileIsTheOneTheGateSealed(_Held):
    def path(self):
        return config.state_dir() / selfprotect.TOTP_FILE

    def plant(self, secrets):
        """Con todo parado, otro fichero en su sitio (con el formato del gate)."""
        doc = self.k._totp_doc(secrets)
        self.path().write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        os.chmod(self.path(), 0o600)

    def actions(self):
        return [e["action"] for e in self.k.events]

    def test_the_state_remembers_what_the_gate_wrote(self):
        self.held_and_scrubbed()
        state = json.loads((config.state_dir() / accounts.GATE_STATE).read_text(encoding="utf-8"))
        self.assertEqual(state["totp_prints"], [selfprotect._totp_prints({n: self.secrets[n] for n in NAMES})])
        self.assertNotIn(self.secrets["mperez"], json.dumps(state), "huellas, nunca las semillas")

    def test_a_file_put_with_everything_stopped_is_not_taken(self):
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))
        self.assertNotIn(other["mperez"], (self.k.accts.get("secrets") or {}).values())
        self.assertIn("self_secrets_replaced", self.actions())
        got = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_replaced"])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("no lo toma", got[0]["detail"])
        self.k._load_held()
        self.assertEqual(self.k.totp_wait_why, "replaced", "una vuelta después tampoco lo toma")

    def test_one_seed_changed_is_enough(self):
        self.held_and_scrubbed()
        self.plant({**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()})
        self.start()
        self.assertEqual(self.k.totp_wait_why, "replaced")

    def test_without_a_state_it_is_taken(self):
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        (config.state_dir() / accounts.GATE_STATE).unlink()
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], other["mperez"], "una instalación nueva: el que hay")
        self.assertNotIn("self_secrets_replaced", self.actions())

    def test_the_same_file_after_a_restart_is_taken(self):
        self.held_and_scrubbed()
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_what_the_gate_writes_later_stays_bound(self):
        self.held_and_scrubbed()
        new = {**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}
        self.assertTrue(self.k._write_totp(new))
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["ana"], new["ana"])

    def test_a_cut_between_the_state_and_the_file_is_not_an_alarm(self):
        """El estado sabe lo nuevo antes de escribir el fichero: si se corta entre los dos, el de antes sigue valiendo."""
        self.held_and_scrubbed()
        new = {**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}
        before = self.k.auth["totp_prints"][-1]
        self.k.auth["totp_prints"] = [before, selfprotect._totp_prints(new)]
        self.assertTrue(self.k._persist_auth())
        self.start()                                   # el fichero sigue siendo el de antes
        self.assertFalse(self.k.totp_wait)


if __name__ == "__main__":
    unittest.main()
