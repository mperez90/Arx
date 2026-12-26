"""0.1.2 · pista «cuentas» · lo que encontraron los tres revisores de la rama (DevelopDocs/coord/revisiones/
0.1.2-cuentas-{seguridad,criptografia,operacion}.md). Cada clase reproduce un hallazgo (S# seguridad, C# criptografía,
O# operación) y falla sobre 741c7ef.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, obstime  # noqa: E402
from arx.modules import remote, selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY, _Gate, code_at  # noqa: E402
from test_0112_cuentas_llaves import TestKey  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


def stolen(name, t):
    """El código que root calcula con lo que lee de /etc/arx/secrets.json."""
    return code_at(config.load_secrets()["accounts_totp"][name], t)


# ── bloque 1: los pases del gate ─────────────────────────────────────────────
@_fakeproc.isolated
class S1_CodeOnlyPasses(_Gate):
    """La operación «code» daba un pase sin clave ni llave para cualquier permiso por el canal «local» o «remote:zz»,
    y con él se escribía una pausa o el modo «observar» sin aviso."""

    def code_pass(self, name, perm, channel, at=60):
        self.now += at
        return self.ask({"op": "code", "account": name, "code": stolen(name, self.now), "perm": perm,
                         "channel": channel, "action": "nada"})

    def test_local_code_gives_no_maintain_pass_even_less_with_a_key(self):
        self.assertTrue(accounts.key_add("mperez", TestKey("fido", hardware=True).line, "fido", True)[0])
        self.start()
        self.assertFalse(self.code_pass("mperez", "maintain", "local")["ok"])
        self.assertFalse(self.code_pass("mperez", "decide", "local")["ok"])

    def test_remote_code_only_reads_or_hardens_and_only_for_a_real_device_id(self):
        self.enrol("0a1b2c3d", "mperez")
        self.start()
        with self.serving("0a1b2c3d"):
            self.assertFalse(self.code_pass("mperez", "decide", "remote:zz")["ok"])
            self.assertFalse(self.code_pass("mperez", "decide", "remote:0a1b2c3d")["ok"])
            self.assertTrue(self.code_pass("mperez", "operate", "remote:0a1b2c3d")["ok"])

    def test_a_channel_code_pass_does_not_get_a_pause_or_observe_attested(self):
        self.assertTrue(accounts.bind_channel("telegram", "luis")[0])
        self.start()
        with self.as_guardian():
            r = self.code_pass("luis", "decide", "telegram")
        self.assertTrue(r["ok"], r)
        config.write_json(config.state_dir() / "mode.json", {"mode": "observe"})
        self.assertFalse(self.ask({"op": "wrote", "file": "mode", "grant": r["grant"]})["ok"])
        self.assertFalse(self.ask({"op": "attest", "file": "mode"})["same"])

    def test_with_the_full_pass_of_its_permission_it_is(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        config.write_json(config.state_dir() / "mode.json", {"mode": "observe"})
        self.assertTrue(self.ask({"op": "wrote", "file": "mode", "grant": accounts._GATE["grant"],
                                  "sha256": config.written_sha256(config.state_dir() / "mode.json")})["ok"])

    def test_the_first_code_of_a_new_account_activates_it_and_nothing_more(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account invite"), "mperez")
        ok, why, self.secrets["eva"], _ = accounts.add("mperez", "eva", "Eva", "subadmin", ["read", "maintain"],
                                                       "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.assertEqual(self.k.accts["accounts"]["eva"]["status"], "pending")
        self.assertFalse(self.code_pass("eva", "maintain", "local")["ok"])
        self.now += 30
        self.assertIsNone(accounts.check_code("eva", stolen("eva", self.now), self.now, perm="activate"))
        self.assertEqual(self.k.accts["accounts"]["eva"]["status"], "active")
        self.assertFalse(self.code_pass("eva", "activate", "local")["ok"], "ya está activa")


@_fakeproc.isolated
class S5_PassesBoundToTheOperation(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def creds(self, perm, action):
        return self.login("mperez", KEY, perm, action, creds=True)

    def test_a_pass_for_one_operation_does_not_open_another(self):
        c = self.creds("configure", "config set lang")
        self.assertFalse(self.ask({"op": "unlock", **c.gate})["ok"], "no es una apertura")
        self.assertFalse(self.ask({"op": "permit", "what": "remove", **c.gate})["ok"], "ni un permiso de quitar Arx")

    def test_it_is_spent_on_first_use(self):
        c = self.creds("maintain", "protect unlock")
        self.assertTrue(self.ask({"op": "unlock", **c.gate})["ok"])
        self.assertFalse(self.ask({"op": "unlock", **c.gate})["ok"])

    def test_it_lasts_two_minutes(self):
        c = self.creds("maintain", "protect unlock")
        later, real = selfprotect.GRANT_TTL_S + 1, obstime._readings
        wall = time.time() + later
        with mock.patch.object(selfprotect.time, "time", lambda: wall), \
                mock.patch.object(obstime, "_readings", lambda: (wall, real()[1] + later, real()[2])):
            self.assertFalse(self.ask({"op": "unlock", **c.gate})["ok"])
        self.assertLessEqual(selfprotect.GRANT_TTL_S, 120)

    def test_what_the_command_writes_afterwards_is_still_taken(self):
        """`arx protect modules guard off`: abre la ventana de módulos (gasta el pase) y después escribe config.json."""
        c = self.creds("maintain", "protect modules guard")
        self.assertTrue(self.ask({"op": "unlock", "scope": "modules", **c.gate})["ok"])
        config.save_config({**config.load_config_disk(), "modules": {"guard": "observe"}})
        self.assertTrue(self.ask({"op": "wrote", "file": "config", **c.gate,
                                  "sha256": config.written_sha256(config.config_path())})["ok"])


class C7_TheSignedActionIsTheOneThatCounts(_Gate):
    def test_a_signature_for_one_action_does_not_authorize_another(self):
        key = TestKey("portatil")
        self.assertTrue(accounts.key_add("mperez", key.line)[0])
        self.start()
        b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "configure", "action": "config set lang"})
        req = {"op": "authorize", "account": "mperez", "key": KEY, "perm": "configure",
               "sig": key.sign(b["challenge"]["text"]), "nonce": b["challenge"]["nonce"]}
        r = self.ask({**req, "action": "authorize-upgrade"})
        self.assertEqual((r["ok"], r["why"]), (False, "challenge"))
        b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "configure", "action": "config set lang"})
        r = self.ask({**req, "action": "config set lang", "sig": key.sign(b["challenge"]["text"]),
                      "nonce": b["challenge"]["nonce"]})
        self.assertTrue(r["ok"])
        self.assertFalse(self.ask({"op": "permit", "what": "remove", "grant": r["grant"]})["ok"])


@_fakeproc.isolated
class S10_EnrollmentAndSeedPasses(_Gate):
    def test_an_enrollment_pass_is_not_a_maintain_pass(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account invite"), "mperez")
        ok, code = accounts.invite("mperez", "bob", "Bob", "admin", [])
        self.assertTrue(ok, code)
        r = self.ask({"op": "authorize", "account": "bob", "perm": "self", "invite": code})
        self.assertTrue(r["ok"], r)
        self.assertFalse(self.ask({"op": "grant_check", "grant": r["grant"], "perm": "maintain"})["ok"])
        self.assertFalse(self.ask({"op": "unlock", "grant": r["grant"]})["ok"])


class O10_ConfirmingOverRemoteAsksThePermissionOfTheRequest(unittest.TestCase):
    def test_a_pause_request_is_confirmed_with_maintain(self):
        from arx.modules import confirm
        with mock.patch.object(confirm, "find", lambda cid, now=None: {"id": cid, "perm": "maintain"}):
            self.assertEqual(remote.perm_for(*remote.classify(["confirm", "ab12cd"]), ["confirm", "ab12cd"]),
                             "maintain")
        with mock.patch.object(confirm, "find", lambda cid, now=None: None):
            self.assertEqual(remote.perm_for(*remote.classify(["confirm", "ab12cd"]), ["confirm", "ab12cd"]), "decide")


class O7_AUsedCodeIsSaidAndDoesNotCount(_Gate):
    def test_the_same_code_twice_says_used_and_no_wait_starts(self):
        self.start()
        self.now += 60
        code = code_at(self.secrets["mperez"], self.now)
        r = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "code": code, "perm": "decide"})
        self.assertTrue(r["ok"])
        for _ in range(6):
            r = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "code": code, "perm": "decide"})
            self.assertEqual(r["why"], "used")
        self.assertEqual(self.login("mperez", KEY), "mperez", "nadie quedó en espera")


class S11_AnExpelledChallengeIsNoFailure(_Gate):
    def test_root_expelling_challenges_does_not_make_the_owner_wait(self):
        key = TestKey("portatil")
        self.assertTrue(accounts.key_add("mperez", key.line)[0])
        self.start()
        for _ in range(8):
            b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "maintain", "action": "protect unlock"})
            for _ in range(accounts.CHALLENGES_PER_ACCOUNT):       # root pide otros y expulsa el de la persona
                self.ask({"op": "auth_begin", "account": "mperez", "perm": "maintain", "action": "x"})
            r = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "perm": "maintain",
                          "action": "protect unlock", "sig": key.sign(b["challenge"]["text"]),
                          "nonce": b["challenge"]["nonce"]})
            self.assertEqual(r["why"], "challenge")
        b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "maintain", "action": "protect unlock"})
        r = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "perm": "maintain", "action": "protect unlock",
                      "sig": key.sign(b["challenge"]["text"]), "nonce": b["challenge"]["nonce"]})
        self.assertTrue(r["ok"], r)


if __name__ == "__main__":
    unittest.main()
