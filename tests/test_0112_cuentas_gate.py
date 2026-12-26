"""0.1.2 · pista «cuentas» · 01-H2, 01-H3 y 01-L3: el gate es el único que comprueba credenciales.

PoC B de la auditoría: root escribe una cuenta «intruso» (superadmin, con su hash y su secreto TOTP) en accounts.json y
secrets.json, y `authorize("decide", …)` la devolvía sin una sola alarma. Lo mismo escribiendo mode.json o pause.json.
PoC de 01-H3: root borra accounts.json y la marca `accounts_since`, y `apt remove arx` pasaba sin cuenta.

Aquí el gate es un `Keeper` de verdad (el de arx-gate) y `ask_gate` le entrega las peticiones como por su socket.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import pause, selfprotect, telegram  # noqa: E402
from arx.modules import upgrade_permit as up  # noqa: E402
from _cuentas_fake import AKEY, CLI, GATE, GUARD, KEY, LKEY, TestKey, _Gate, code_at  # noqa: E402,F401
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)



@_fakeproc.isolated
class RootWritesAnAccount(_Gate):
    """PoC B."""

    def intruder(self, role="superadmin"):
        secret = totp.new_secret()

        def write(d):
            d["accounts"]["intruso"] = {"name": "intruso", "role": role, "perms": [], "status": "active",
                                        "pw": accounts.hash_pw("la clave larga del intruso")}
        self.by_hand(write)
        sec = config.load_secrets()
        sec["accounts_totp"]["intruso"] = secret
        config.save_secrets(sec)
        self.secrets["intruso"] = secret

    def test_an_account_written_into_the_files_authorizes_nothing(self):
        self.start()
        self.intruder()
        self.assertIsNone(self.login("intruso", "la clave larga del intruso"),
                          "hasta la 0.1.1, authorize() devolvía «intruso»")
        self.assertIn("self_auth_refused", self.events())

    def test_and_it_is_a_critical_alert(self):
        self.start()
        self.watch()
        self.intruder()
        self.watch()
        self.assertEqual(self.tampered(), [], "un momento de gracia: quien cambia con su cuenta lo anuncia enseguida")
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        t = self.tampered()
        self.assertEqual((t[0]["file"], t[0]["what"]), ("accounts", ["intruso"]))
        f = selfprotect.findings(t)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("crit", "self_tamper"))
        self.assertIn("intruso", f[0]["detail"])
        self.watch(after=60)
        self.assertEqual(len(self.tampered()), 1, "una vez por contenido, no cada 2 s")

    def test_the_real_accounts_keep_working_meanwhile(self):
        self.start()
        self.intruder()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.assertIn("self_authorized", self.events())

    def test_it_does_not_slip_in_with_the_next_legitimate_change(self):
        """El intruso se escribe como «admin» (lo que el superadmin SÍ puede crear) y espera a que el superadmin cambie
        algo. Revisión C1: la orden no escribe encima de lo que el gate no reconoce (lo avisa y manda a protect adopt)."""
        self.start()
        self.intruder(role="admin")
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with self.assertRaises(accounts.BaseRefused):
            accounts.passwd("mperez", "una clave nueva y bien larga")
        self.assertNotIn("intruso", self.k.accts["accounts"])
        self.assertEqual(self.login("mperez", KEY), "mperez", "sigue la clave de antes")
        self.assertIsNone(self.login("intruso", "la clave larga del intruso"))
        self.assertTrue(self.tampered(), "y se avisa")

    def test_opening_the_window_adopts_nothing_either(self):
        """Hasta la 0.1.1, una apertura válida adoptaba TODO lo que hubiera en disco."""
        self.start()
        self.intruder(role="admin")
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertNotIn("intruso", self.k.accts["accounts"])

    def test_deleting_from_the_file_by_hand_revokes_nobody_and_is_told(self):
        """Hasta la 0.1.1 «el disco solo quitaba»: borrar a mano dejaba a esa cuenta (o a todas) fuera. Ahora solo
        cuentan los cambios hechos con una cuenta; borrar a mano es una alarma, no una forma de dejar fuera al dueño."""
        self.start()
        self.watch()
        self.by_hand(lambda d: d["accounts"].pop("mperez"))
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered()[0]["what"], ["mperez"])

    def test_removing_with_an_account_takes_effect_at_once(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account remove"), "mperez")
        self.assertTrue(accounts.remove("mperez", "luis")[0])
        self.assertIsNone(self.login("luis", LKEY))
        self.assertEqual(self.tampered(), [])


@_fakeproc.isolated
class OneVerifier(_Gate):
    def test_a_code_is_good_once_in_total(self):
        """01-L3: la terminal y el gate tenían cada uno su contador: el mismo código valía dos veces."""
        self.start()
        code = self.code("mperez")
        self.assertEqual(self.login("mperez", KEY, code=code), "mperez")
        r = self.ask({"op": "unlock", "account": "mperez", "key": KEY, "code": code})
        self.assertEqual((r["ok"], r["why"]), (False, "used"))

    def test_a_pass_belongs_to_the_process_that_got_it(self):
        self.start()
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        with mock.patch.object(self, "pid", 9999):
            self.assertFalse(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertFalse(self.ask({"op": "unlock", **creds.gate})["ok"], "y una ventana lo gasta")

    def test_a_pass_for_one_thing_does_not_open_another(self):
        self.start()
        creds = self.login("luis", LKEY, "decide", "unblock 203.0.113.9", creds=True)
        self.assertEqual(self.ask({"op": "unlock", **creds.gate})["why"], "grant", "luis no tiene «maintain»")
        self.assertFalse(self.ask({"op": "permit", "what": "remove", **creds.gate})["ok"])

    def test_no_permission_no_pass(self):
        self.start()
        self.assertIsNone(self.login("luis", LKEY, "maintain", "pause"))
        self.assertIsNone(self.login("nadie", "x" * 20, code="000000"))

    def test_failures_from_a_channel_do_not_block_the_terminal_at_the_gate(self):
        self.assertTrue(accounts.bind_channel("telegram", "luis")[0])      # la cuenta dedicada del chat
        self.start()
        for _ in range(8):
            with self.as_guardian():
                why, name = accounts.channel_check("telegram", "decide", "000000")
            self.assertEqual((name, bool(why)), ("luis", True))
        self.assertIn("locked", [e.get("why") for e in self.k.events if e["action"] == "self_auth_refused"])
        self.assertEqual(self.login("luis", LKEY), "luis", "el canal en espera es Telegram; la terminal, no")

    def test_the_gate_proposes_the_stronger_hash_and_takes_it(self):
        self.start()
        accounts.SCRYPT_N = 2 ** 11
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"]["n"], 2 ** 11)
        self.assertEqual(self.k.accts["accounts"]["mperez"]["pw"]["n"], 2 ** 11)
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.assertEqual(self.tampered(), [])

    def test_without_a_gate_everything_is_checked_here_as_before(self):
        self.assertEqual(self.login("mperez", KEY), "mperez")


@_fakeproc.isolated
class KeysAtTheGate(_Gate):
    """PoC C, en el gate: el código calculado con el secreto de secrets.json y la clave ya no abren."""

    def setUp(self):
        super().setUp()
        self.key = TestKey("portatil")
        self.assertTrue(accounts.key_add("mperez", self.key.line)[0])
        self.start()

    def stolen(self):
        self.now += totp.STEP_S
        return code_at(config.load_secrets()["accounts_totp"]["mperez"], self.now)

    def test_the_window_needs_the_signature(self):
        r = self.ask({"op": "unlock", "account": "mperez", "key": KEY, "code": self.stolen()})
        self.assertEqual((r["ok"], r["why"]), (False, "challenge"), "pide la firma: sin ella no hay desafío que valga")
        creds = self.login("mperez", KEY, "maintain", "protect unlock", signer=self.key, creds=True)
        self.assertIsNotNone(creds, self.out.getvalue())
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertIn("ssh-keygen -Y sign -n arx", self.out.getvalue())

    def test_removing_the_key_from_the_file_does_not_bring_the_code_back(self):
        self.by_hand(lambda d: d["accounts"]["mperez"].pop("keys"))
        r = self.ask({"op": "unlock", "account": "mperez", "key": KEY, "code": self.stolen()})
        self.assertFalse(r["ok"], "la foto del gate sigue teniendo la llave")

    def test_a_challenge_from_the_gate_is_good_once(self):
        b = self.ask({"op": "auth_begin", "account": "mperez", "perm": "maintain", "action": "protect unlock"})
        self.assertEqual(b["need"], "sig")
        req = {"op": "authorize", "account": "mperez", "key": KEY, "perm": "maintain", "action": "protect unlock",
               "sig": self.key.sign(b["challenge"]["text"]), "nonce": b["challenge"]["nonce"]}
        self.assertTrue(self.ask(req)["ok"])
        self.assertFalse(self.ask(req)["ok"])

    def test_what_is_not_critical_still_takes_the_code(self):
        self.assertEqual(self.login("mperez", KEY, "decide"), "mperez")

    def test_a_session_pass_for_decide_does_not_stretch_to_what_is_critical(self):
        self.assertEqual(self.login("mperez", KEY, "decide"), "mperez")
        g = accounts._GATE["grant"]
        self.assertTrue(self.ask({"op": "grant_check", "grant": g, "perm": "operate"})["ok"])
        self.assertFalse(self.ask({"op": "grant_check", "grant": g, "perm": "configure"})["ok"])


@_fakeproc.isolated
class AdoptingChanges(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def manage(self, name, key):
        self.assertEqual(self.login(name, key, "accounts", "account manage"), name)

    def link_telegram(self):
        """El chat, ligado a su cuenta dedicada (luis, un subadmin) por alguien con «configure»."""
        self.assertEqual(self.login("mperez", KEY, "configure", "account channel telegram"), "mperez")
        self.assertTrue(accounts.bind_channel("telegram", "luis")[0])
        self.assertEqual(self.k.accts["doc"]["channels"], {"telegram": "luis"})

    def test_inviting_and_enrolling_go_through_the_gate(self):
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "eva", "Eva", "subadmin", ["read", "decide"])
        self.assertTrue(ok, code)
        self.assertEqual(self.k.accts["accounts"]["eva"]["status"], "invited")
        self.assertFalse(accounts.enroll("eva", "0000-0000-0000", "frase larga de la invitada")[0])
        ok, why, secret, _seed = accounts.enroll("eva", code, "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.secrets["eva"] = secret
        self.assertIsNone(accounts.check_code("eva", self.code("eva")))
        self.assertEqual(self.k.accts["accounts"]["eva"]["status"], "active")
        self.assertEqual(self.login("eva", "frase larga de la invitada"), "eva")
        self.assertEqual(self.tampered(), [])

    def test_an_admin_manages_subadmins_and_nobody_above(self):
        self.manage("ana", AKEY)
        self.assertTrue(accounts.set_perms("ana", "luis", ["read"])[0])
        self.assertEqual(self.k.accts["accounts"]["luis"]["perms"], ["read"])

        def promote(d):
            d["accounts"]["ana"]["role"] = "superadmin"
            d["accounts"]["mperez"]["role"] = "admin"
        with config.locked("accounts"):
            d = accounts.load()
            promote(d)
            accounts._save(d)
        r = accounts.announce("accounts", ["ana", "mperez"])
        self.assertEqual(sorted(r["refused"]), ["ana", "mperez"])
        self.assertEqual(self.k.accts["accounts"]["ana"]["role"], "admin")
        self.assertTrue(self.tampered())

    def test_a_channel_code_alone_does_not_change_a_key(self):
        """Un código de 6 dígitos (lo único que pide un canal) no basta para cambiar la clave de la cuenta."""
        self.link_telegram()
        with self.as_guardian():
            self.assertIsNone(accounts.channel_check("telegram", "decide", self.code("luis"))[0])
            with config.locked("accounts"):
                d = accounts.load()
                d["accounts"]["luis"]["pw"] = accounts.hash_pw("la clave que pone el ladrón")
                accounts._save(d)
            r = accounts.announce("accounts", ["luis"])
        self.assertEqual(r["refused"], ["luis"])

    def test_handing_over_the_role(self):
        self.manage("mperez", KEY)
        self.assertTrue(accounts.transfer_start("mperez", "ana")[0])
        self.manage("ana", AKEY)
        self.assertTrue(accounts.transfer_accept("ana")[0])
        roles = {n: a["role"] for n, a in self.k.accts["accounts"].items()}
        self.assertEqual((roles["ana"], roles["mperez"]), ("superadmin", "admin"))
        self.assertEqual(self.tampered(), [])

    def test_nobody_takes_the_role_without_the_offer(self):
        self.manage("ana", AKEY)

        def take(d):
            d["accounts"]["ana"]["role"], d["accounts"]["mperez"]["role"] = "superadmin", "admin"
        with config.locked("accounts"):
            d = accounts.load()
            take(d)
            accounts._save(d)
        self.assertTrue(accounts.announce("accounts", ["ana", "mperez"])["refused"])
        self.assertEqual(self.k.accts["accounts"]["mperez"]["role"], "superadmin")

    def emergency(self):
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "eva", "Eva", "admin", [])
        self.assertTrue(ok, code)
        ok, why, self.secrets["eva"], _ = accounts.enroll("eva", code, "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code("eva", self.code("eva")))
        self.manage("ana", AKEY)
        self.assertTrue(accounts.claim("ana", self.now)[0])
        self.manage("eva", "frase larga de la invitada")
        self.assertTrue(accounts.claim("eva", self.now)[0])
        self.assertEqual(sorted(self.k.accts["doc"]["claims"]["by"]), ["ana", "eva"])

    def test_the_emergency_succession_passes_when_the_gate_says_it_is_due(self):
        self.emergency()
        # las 72 h, también en tiempo observado (release 0.1.2 · estado, revisión R): los dos relojes del kernel
        from arx import obstime
        w0, b0, bid = obstime._readings()
        self.now += accounts.EMERGENCY_WAIT_S + 60
        later = self.now
        with self.as_guardian(), mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}), \
                mock.patch.object(obstime, "_readings", lambda: (later, b0 + (later - w0) + 60, bid)):
            self.assertEqual(accounts.process_claims(self.now), "ana")
        self.assertEqual(self.k.accts["accounts"]["ana"]["role"], "superadmin")
        self.assertEqual(self.k.accts["accounts"]["mperez"]["role"], "admin")

    def test_a_claim_dated_in_the_past_by_hand_does_not_pass(self):
        """Dos admins de acuerdo no se saltan las 72 h escribiendo la fecha a mano."""
        self.manage("ana", AKEY)
        old = self.now - accounts.EMERGENCY_WAIT_S - 60
        with config.locked("accounts"):
            d = accounts.load()
            d["claims"] = {"by": ["ana", "luis"], "first": "ana", "since": old}
            accounts._save(d)
        self.assertIn("claims", accounts.announce("accounts", [])["refused"])
        with self.as_guardian(), mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}):
            accounts.process_claims(self.now)
        self.assertEqual(self.k.accts["accounts"]["mperez"]["role"], "superadmin")

    def test_recovering_with_the_seed(self):
        ok, why, secret, _seed = accounts.recover("mperez", "estas no son las palabras " * 2, "otra clave bien larga")
        self.assertFalse(ok)
        ok, why, secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertTrue(ok, why)
        self.secrets["mperez"] = secret
        self.assertEqual(self.login("mperez", "otra clave bien larga"), "mperez")
        self.assertIsNone(self.login("mperez", KEY))

    def test_a_key_is_enrolled_and_then_required(self):
        self.manage("mperez", KEY)
        k = TestKey("nueva")
        self.assertTrue(accounts.key_add("mperez", k.line)[0])
        self.assertEqual(len(self.k.accts["accounts"]["mperez"]["keys"]), 1)
        r = self.ask({"op": "unlock", "account": "mperez", "key": KEY, "code": self.code("mperez")})
        self.assertFalse(r["ok"])

    def test_reopening_a_closed_channel(self):
        from arx import throttle
        self.link_telegram()
        with self.as_guardian():
            for _ in range(throttle.FREE + 2):
                self.now += 31                            # cada fallo, pasada la espera del anterior: cuentan todos
                accounts.channel_check("telegram", "decide", "000000")
            self.assertIn("espera", accounts.channel_check("telegram", "decide", self.code("luis"))[0])
        self.manage("mperez", KEY)
        self.assertTrue(accounts.reopen("luis", "telegram")[0])
        with self.as_guardian():
            self.assertIsNone(accounts.channel_check("telegram", "decide", self.code("luis"))[0])


class FilesWrittenByHand(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        self.sealed = []
        for p in (mock.patch.object(pause, "_record", lambda kind, sev, detail, **e: self.sealed.append((kind, sev))),
                  mock.patch.object(pause, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def test_a_pause_nobody_with_an_account_started_is_ignored(self):
        t = time.time()
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.write_json(pause._path(), {"at": t, "until": t + 3600, "by": "root", "reason": "a mano"})
        self.assertIsNone(pause.active(t), "hasta la 0.1.1, Arx se pausaba")
        self.assertEqual(self.sealed, [], "un momento de gracia antes de avisar")
        self.assertIsNone(pause.active(t + accounts.UNATTESTED_ALARM_S + 1))
        self.assertEqual(self.sealed, [("self_tamper", "crit")])
        pause.active(t + 60)
        self.assertEqual(len(self.sealed), 1)

    def test_a_pause_started_with_an_account_is_obeyed(self):
        self.assertEqual(self.login("mperez", KEY, "maintain", "pause"), "mperez")
        t = time.time()
        self.assertTrue(pause.start(1800, "mantenimiento", "mperez", t)[0])
        self.assertIsNotNone(pause.active(t + 5))

    def test_a_subadmin_without_maintain_cannot_launder_a_pause(self):
        self.assertEqual(self.login("luis", LKEY, "decide"), "luis")
        t = time.time()
        pause.start(1800, "sin permiso", "luis", t)
        self.assertIsNone(pause.active(t + 5))

    def test_observe_written_by_hand_is_ignored_and_protect_is_not(self):
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            telegram.set_mode("observe")
        self.assertTrue(telegram.effective_enforce(True), "hasta la 0.1.1, pasaba a observar")
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            telegram.set_mode("protect")
        self.assertTrue(telegram.effective_enforce(False), "proteger endurece: no pide nada")

    def test_observe_with_an_account_is_obeyed(self):
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        telegram.set_mode("observe")
        self.assertFalse(telegram.effective_enforce(True))

    def test_if_the_gate_goes_silent_what_loosens_fails_closed(self):
        t = time.time()
        self.assertTrue(accounts.gate_rules())
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.write_json(pause._path(), {"at": t, "until": t + 3600, "by": "root", "reason": "a mano"})
        accounts._GATE["seen"] = True
        self.k = None                                   # alguien mató al gate
        self.assertIsNone(pause.active(t))

    def test_a_config_key_changed_by_hand_is_told_with_its_name(self):
        self.watch()
        cfg = config.load_config_disk()
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config({**cfg, "flood": {"allow": ["0.0.0.0/0"]}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        t = self.tampered()
        self.assertEqual((t[0]["file"], t[0]["what"]), ("config", ["flood.allow"]))

    def test_what_only_hardens_is_not_an_alarm(self):
        self.watch()
        cfg = config.load_config_disk()
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config({**cfg, "observe_only": False, "lang": "en", "ai": {"shadow": True},
                                "modules": {"guard": "enforce"}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])

    def test_a_change_made_with_an_account_is_not_an_alarm(self):
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set flood.allow"), "mperez")
        config.save_config({**config.load_config_disk(), "flood": {"allow": ["192.0.2.0/24"]}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])

    def test_nor_one_made_by_the_guardian_itself(self):
        self.watch()
        with self.as_guardian():
            self.assertTrue(accounts.gate_rules())            # el guardián ya habló con el gate (cada barrido)
            accounts._GATE["grant"] = None
            config.save_config({**config.load_config_disk(), "telemetry": {"consent": "no"}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])

    def test_but_the_guardian_does_not_loosen_the_configuration(self):
        """Revisión de cuentasfix2 (K4): de lo que escribe el guardián en la configuración solo se adopta lo que no pide
        cuenta; un cambio a mano que viaje con su escritura avisa."""
        self.watch()
        with self.as_guardian():
            self.assertTrue(accounts.gate_rules())
            accounts._GATE["grant"] = None
            config.save_config({**config.load_config_disk(), "network": {"node": "abc"}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual([t["what"] for t in self.tampered()], [["network.node"]])

    def test_a_decide_pass_does_not_launder_the_configuration(self):
        self.watch()
        self.assertEqual(self.login("luis", LKEY, "decide"), "luis")
        config.save_config({**config.load_config_disk(), "flood": {"enabled": False}})
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual([t["what"] for t in self.tampered()], [["flood.enabled"]])

    def test_adopting_by_hand_changes_with_an_account(self):
        self.watch()
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config({**config.load_config_disk(), "flood": {"allow": ["192.0.2.0/24"]}})

        def ask(prompt):
            low = prompt.lower()
            return "mperez" if "cuenta" in low else self.code("mperez") if "código" in low else "s"
        with contextlib.redirect_stdout(self.out), mock.patch.object(config, "read_word", lambda p: KEY), \
                mock.patch.object(accounts, "_input", ask), \
                mock.patch("arx.modules.response.record", lambda e: None):
            rc = selfprotect.adopt_cmd(ask=ask)
        self.assertEqual(rc, 0, self.out.getvalue())
        self.assertIn("flood.allow", self.out.getvalue())
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])


class TheGateRestarted(_Gate):
    """Un reinicio del gate (arranca con lo que haya en disco) se ve y se avisa."""

    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.update, started=None, accounts=None, tainted=False, down=False)
        self.cfg = config.load_config()
        self.dropin = mock.patch.object(selfprotect.os.path, "exists", lambda p: True)
        self.dropin.start()
        self.addCleanup(self.dropin.stop)

    def sweep(self):
        return selfprotect.keep_dropin(self.cfg)

    def test_with_other_accounts_on_disk_it_keeps_its_own_and_warns(self):
        self.start()
        self.assertEqual([f["sev"] for f in self.sweep()], ["high"], "la primera vez: qué cuentas tomó (0.1.2, S3)")
        self.assertEqual(self.sweep(), [])
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["mperez"], "name": "intruso"}))
        self.assertEqual(self.sweep(), [], "el gate en marcha no la toma: nada que decir aquí (lo dice él)")
        self.start().started += 5                       # systemctl restart arx-gate: sigue con las cuentas selladas
        self.assertNotIn("intruso", self.k.accts["accounts"])
        self.assertEqual([f["sev"] for f in self.sweep()], ["high"], "mismas cuentas que antes: el reinicio, en alto")
        self.assertEqual(self.sweep(), [], "una vez")
        self.watch(after=selfprotect.START_GRACE_S + 1)
        self.assertEqual([e["file"] for e in self.tampered() if e.get("while_stopped")], ["accounts"])

    def test_a_restart_with_the_same_accounts_is_high_not_critical(self):
        """Verificación S-N1: antes no decía nada; ahora un reinicio con el guardián corriendo se avisa en alto."""
        self.start()
        self.sweep()
        self.start().started += 5
        self.assertEqual([x["sev"] for x in self.sweep()], ["high"])

    def test_changes_made_with_an_account_say_nothing(self):
        self.start()
        self.sweep()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(accounts.passwd("mperez", "una clave nueva y bien larga")[0])
        self.assertEqual(self.sweep(), [])


class TurningItOff(_Gate):
    """`arx protect off` vale aunque la sesión que lo pidió acabe en seguida (`ssh servidor arx protect off`)."""

    class SG:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

        def __getattr__(self, name):
            return lambda *a, **k: None if name != "attempts" else []

    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.update, started=None, accounts=None, tainted=False, down=False)
        selfprotect._seen_window["at"] = 0.0
        self.start()
        self.sg = self.SG()
        self.cfg = config.load_config()                       # con la que arrancó el guardián: puesta
        self.wrote = []
        for p in (mock.patch.object(selfprotect, "arx_procs", lambda root=None: {}),
                  mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: []),
                  mock.patch.object(selfprotect, "remove_dropin", lambda: True),
                  mock.patch.object(selfprotect, "_dropins_wanted", lambda: {os.path.join(self.tmp, "no-esta"): ""}),
                  mock.patch.object(selfprotect, "write_dropin", lambda: self.wrote.append(1) or True)):
            p.start()
            self.addCleanup(p.stop)

    def off(self):
        def ask(prompt):
            low = prompt.lower()
            return "mperez" if "cuenta" in low else self.code("mperez")
        with contextlib.redirect_stdout(self.out), mock.patch.object(config, "read_word", lambda p: KEY), \
                mock.patch.object(accounts, "_input", ask):
            return selfprotect.run(argparse.Namespace(protect_cmd="off"))

    def session_ends(self):
        now = time.time()
        self.k._window_session_ended({"account": "mperez", "until": self.k.unlocked_until}, now)
        self.assertLessEqual(self.k.unlocked_until, time.time())

    def sync(self, cfg):
        """Un repaso del gate con sus programas puestos."""
        self.k.sg = self.sg
        self.k.sync(cfg)

    def refused(self):
        return [e for e in self.k.events if e["action"] == "self_config_off_refused"]

    def test_it_stays_off_when_the_session_that_asked_ends_at_once(self):
        self.assertEqual(self.off(), 0, self.out.getvalue())
        self.session_ends()
        self.sync(self.k.in_force_here(config.load_config_disk()))
        self.assertTrue(self.sg.closed)
        self.assertEqual(self.refused(), [])
        self.assertEqual(selfprotect.GateStopPolicy(self.k, self.cfg).decide(), "off")

    def test_the_guard_puts_nothing_back_and_says_nothing(self):
        selfprotect.keep_dropin(self.cfg)                     # el primer barrido: qué cuentas tiene el gate
        self.assertEqual(self.off(), 0, self.out.getvalue())
        self.session_ends()
        self.wrote.clear()
        self.assertEqual(selfprotect.keep_dropin(self.cfg), [])
        self.assertEqual(self.wrote, [])

    def _sweep_with(self, answers, trusted=True):
        """Un barrido que empezó antes de la orden: su primera respuesta del gate (`before`) ya es vieja, y las que pide
        al ir a reponer son `answers`."""
        before, seq = self.ask({"op": "status"}), list(answers)
        selfprotect.keep_dropin(self.cfg)
        self.wrote.clear()
        removed = []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: seq.pop(0)), \
                mock.patch.object(selfprotect, "gate_trusted", lambda st: trusted), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: removed.append(1) or True):
            out = selfprotect._keep_dropin(self.cfg, before, wait=False)
        self.assertEqual(seq, [])
        return out, len(self.wrote), len(removed)

    def test_a_sweep_that_began_before_the_order_asks_again_before_putting_it_back(self):
        off = {"off_vouched": True}
        self.assertEqual(self._sweep_with([off]), ([], 0, 0))
        window = {"unlocked_until": time.time() + 60}
        self.assertEqual(self._sweep_with([window]), ([], 0, 0))

    def test_with_accounts_the_window_is_the_one_of_the_gate_that_was_followed(self):
        window = {"unlocked_until": time.time() + 60, "accounts": "x"}
        self.assertEqual(self._sweep_with([window]), ([], 0, 0))
        selfprotect._seen_window["at"] = 0.0
        out, wrote, removed = self._sweep_with([window, window], trusted=False)
        self.assertEqual(([f["kind"] for f in out], wrote, removed), (["self_tamper"], 1, 0))

    def test_an_order_that_arrives_while_it_is_put_back_takes_it_away_again(self):
        on = {"unlocked_until": 0}
        self.assertEqual(self._sweep_with([on, {"off_vouched": True}]), ([], 1, 1))
        self.assertEqual(self._sweep_with([on, {"unlocked_until": time.time() + 60}]), ([], 1, 1))

    def test_put_back_while_the_gate_did_not_know_yet_they_go_when_it_does(self):
        on, off, removed = {"unlocked_until": 0}, {"off_vouched": True}, []
        self.addCleanup(selfprotect._dropin_put.clear)

        def sweep(*answers):
            del removed[:]
            self.wrote.clear()
            seq = [off, *answers]
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: seq.pop(0) if seq else off), \
                    mock.patch.object(selfprotect, "gate_trusted", lambda st: True), \
                    mock.patch.object(selfprotect, "remove_dropin", lambda: removed.append(1) or True):
                selfprotect.keep_dropin(self.cfg)
            return len(removed), len(self.wrote)
        self.assertEqual(sweep(), (0, 0), "no los puso él")
        self._sweep_with([on, on])
        self.assertEqual(sweep(on), (0, 0), "entretanto se encendió: se quedan")
        self.assertEqual(sweep(off, off), (1, 0))
        self.assertEqual(sweep(), (0, 0), "una vez")
        self._sweep_with([on, on])
        self.assertEqual(sweep(off, on), (1, 1), "encendida mientras los quitaba: vuelven")

    def test_removed_with_no_order_it_is_put_back_and_said(self):
        on = {"unlocked_until": 0}
        selfprotect._seen_window["at"] = 0.0
        out, wrote, removed = self._sweep_with([on, on])
        self.assertEqual(([f["kind"] for f in out], wrote, removed), (["self_tamper"], 1, 0))

    def test_the_guard_that_started_with_it_on_leaves_when_asked(self):
        policy = selfprotect.StopPolicy(self.cfg, ask=self.ask)
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "package_transaction", lambda: False):
            self.assertIsNone(policy.decide())
            self.assertIsNotNone(policy.package_verdict())
            self.assertEqual(self.off(), 0, self.out.getvalue())
            self.session_ends()
            self.assertEqual(policy.decide(), "off")
            self.assertIsNone(policy.package_verdict())
            selfprotect._gate_seen["tainted"] = True             # un gate que el guardián no ha seguido no lo dice
            self.assertIsNone(policy.decide())

    def test_a_window_that_ends_with_its_session_explains_the_missing_dropin(self):
        selfprotect.keep_dropin(self.cfg)
        self.wrote.clear()
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.session_ends()
        self.assertEqual(selfprotect.keep_dropin(self.cfg), [])
        self.assertEqual(self.wrote, [1], "sin ventana, el drop-in vuelve; sin aviso")

    def test_the_file_alone_does_not_turn_it_off(self):
        with accounts.unannounced():
            config.save_config({**config.load_config_disk(), "protect": {"enabled": False}})
        self.assertFalse(self.k.off_vouched())
        self.assertNotEqual(self.ask({"op": "status"})["off_vouched"], True)
        self.sync({"protect": {"enabled": False}})
        self.assertFalse(self.sg.closed)
        self.assertEqual(len(self.refused()), 1)

    def test_what_the_gate_does_not_take_is_not_said_to_be_off(self):
        with mock.patch.object(self.k, "_wrote", lambda req, pid: {"ok": False, "why": "grant"}):
            self.assertEqual(self.off(), 1)
        self.assertNotIn("✓", self.out.getvalue().splitlines()[-1])
        self.assertTrue((config.load_config_disk().get("protect") or {}).get("enabled"))


@_fakeproc.isolated
class RemovingArx(_Gate):
    """01-H3."""

    def setUp(self):
        super().setUp()
        self.start()
        for p in (mock.patch.object(up, "_record", lambda *a, **k: self.records.append(a[0])),
                  mock.patch.object(up, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def wipe(self):
        """El PoC: fuera accounts.json y la marca de la configuración."""
        os.unlink(config.config_dir() / "accounts.json")
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            cfg = config.load_config_disk()
            cfg.pop("accounts_since", None)
            config.save_config(cfg)

    def test_deleting_two_files_no_longer_makes_it_free(self):
        self.wipe()
        self.assertFalse(accounts.exist())
        self.assertTrue(accounts.governed(), "la verdad de «hay cuentas» es la foto del gate")
        self.assertIsNone(up.permitted("remove"), "hasta la 0.1.1: {} (sin cuentas no hace falta permiso)")
        ok, why = up.check("remove")
        self.assertFalse(ok)
        self.assertIn("upgrade_refused", self.records)

    def test_the_accounts_of_the_gate_still_give_the_permit_after_the_wipe(self):
        self.wipe()
        creds = self.login("mperez", KEY, "configure", "authorize-upgrade --remove", creds=True)
        self.assertIsNotNone(creds, "el gate comprueba con SU foto: borrar el fichero no borra las cuentas")
        ok, msg = up.issue("remove", None, creds)
        self.assertTrue(ok, msg)
        self.assertTrue(up.check("remove")[0])
        self.assertGreater(self.ask({"op": "status"})["unlocked_until"], time.time(), "y la ventana, abierta")

    def test_a_permit_file_signed_with_the_key_on_disk_is_worth_nothing(self):
        """El permiso de antes: un fichero con un HMAC cuya llave está en secrets.json. Root lo fabricaba."""
        p = {"what": "remove", "to": None, "until": time.time() + 600, "by": "mperez"}
        p["mac"] = up._mac(p)
        config.write_json(up._path(), p)
        self.assertIsNone(up.permitted("remove"))

    def test_the_permit_is_for_that_and_is_told_once(self):
        creds = self.login("mperez", KEY, "configure", "authorize-upgrade --to 0.0.9", creds=True)
        self.assertTrue(up.issue("downgrade", "0.0.9", creds)[0])
        self.assertIsNone(up.permitted("remove"))
        self.assertIsNone(up.permitted("downgrade", "0.0.8"))
        with mock.patch.object(up, "asking_manager", lambda pid: ("/usr/bin/dpkg", 99)):   # lo pregunta el paquete
            self.assertTrue(up.check("downgrade", "0.0.9")[0])
            self.assertTrue(up.check("downgrade", "0.0.9")[0])
        self.assertEqual(self.records.count("upgrade_permit_used"), 1)

    def policy(self, targets):
        mark = os.path.join(self.tmp, "planned-stop")
        open(mark, "w").close()
        pol = selfprotect.StopPolicy(config.load_config())
        return pol, (mock.patch.object(selfprotect, "PLANNED_STOP", mark),
                     mock.patch.object(selfprotect, "shutting_down", lambda: False),
                     mock.patch.object(selfprotect, "package_transaction", lambda: True),
                     mock.patch.object(up, "transaction_targets", lambda *a, **k: targets))

    def decide(self, targets):
        pol, patches = self.policy(targets)
        with contextlib.ExitStack() as st:
            for p in patches:
                st.enter_context(p)
            return pol.decide(), pol.why_refused

    def test_the_guardian_does_not_leave_for_a_removal_without_the_permit(self):
        why, refused = self.decide([])
        self.assertIsNone(why, "hasta la 0.1.1 salía con «package»")
        self.assertTrue(refused)

    def test_nor_after_the_wipe(self):
        self.wipe()
        self.assertIsNone(self.decide([])[0])

    def test_with_the_permit_it_does(self):
        creds = self.login("mperez", KEY, "configure", "authorize-upgrade --remove", creds=True)
        self.assertTrue(up.issue("remove", None, creds)[0])
        self.assertIn(self.decide([])[0], ("package", "unlocked"))

    def test_an_upgrade_needs_nothing(self):
        self.assertEqual(self.decide(["99.0.0"])[0], "package")

    def test_a_downgrade_still_needs_its_own_permit(self):
        self.assertIsNone(self.decide(["0.0.9"])[0])


if __name__ == "__main__":
    unittest.main()
