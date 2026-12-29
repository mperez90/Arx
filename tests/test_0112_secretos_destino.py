"""0.1.2 · los secretos que deciden adónde van los datos (las llaves de los proveedores de IA, el token del bot, las
credenciales de los destinos de exportación, la llave de AbuseIPDB) los avala el gate: guarda, sellada, una huella de
cada uno (HMAC con una llave suya, nunca el secreto ni un hash sin llave); la orden oficial con cuenta la renueva para
SU entrada; quien va a usar uno cuya huella no cuadra no lo usa, sigue con lo demás y lo dice. La primera vez, lo que
hay se toma y se dice.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, notify  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

OPENAI = "sk-de-la-cuenta-" + "a" * 32
OTHER = "sk-de-otro-" + "b" * 32


class TheEntries(unittest.TestCase):
    def test_what_decides_a_destination(self):
        sec = {"openai": OPENAI, "kimi": "", "telegram_bot_token": "123:abc", "abuseipdb_key": "x" * 40,
               "export_mi_hook_url": "https://h.example/1", "export_mail_password": "p", "telegram_totp": "JBSW",
               "accounts_totp": {"mperez": "S"}, "license_key": "L"}
        self.assertEqual(selfprotect.dest_entries(sec),
                         {"ai.openai": OPENAI, "notify.telegram_bot_token": "123:abc", "intel.abuseipdb": "x" * 40,
                          "export.mi_hook.url": "https://h.example/1", "export.mail.password": "p"})

    def test_the_print_has_a_key(self):
        a = selfprotect.dest_print(b"k" * 32, "ai.openai", OPENAI)
        self.assertNotEqual(a, selfprotect.dest_print(b"j" * 32, "ai.openai", OPENAI))
        self.assertNotEqual(a, hashlib.sha256(OPENAI.encode()).hexdigest())
        self.assertNotIn(OPENAI, a)

    def test_each_order_its_own_entry(self):
        self.assertTrue(selfprotect.dest_covered("ai-key-set-openai", "ai.openai"))
        self.assertFalse(selfprotect.dest_covered("ai-key-set-kimi", "ai.openai"))
        from arx import accounts
        self.assertTrue(selfprotect.dest_covered(accounts._slug("export add mi_hook"), "export.mi_hook.url"))
        self.assertFalse(selfprotect.dest_covered("export-add-otro", "export.mi_hook.url"))
        self.assertTrue(selfprotect.dest_covered("intel-abuseipdb-key", "intel.abuseipdb"))
        self.assertTrue(selfprotect.dest_covered("setup", "notify.telegram_bot_token"))
        self.assertFalse(selfprotect.dest_covered("witness-add", "notify.telegram_bot_token"))
        self.assertFalse(selfprotect.dest_covered("ai-key-set-", "ai.openai"))


class _Dest(_Gate):
    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        p = mock.patch.object(gate, "UNIT_PATH", unit.name)
        p.start()
        self.addCleanup(p.stop)
        selfprotect._dest_memo.forget()
        self.addCleanup(selfprotect._dest_memo.forget)
        selfprotect._dest_told.clear()
        self.addCleanup(selfprotect._dest_told.clear)
        self.put(openai=OPENAI, telegram_bot_token="123:abc")

    def put(self, **values):
        sec = config.load_secrets()
        sec.update(values)
        config.save_secrets(sec)

    def check(self, entry, value):
        return self.ask({"op": "dest_check", "entry": entry, "value": value})


class TheFirstTimeWhatIsThereIsTaken(_Dest):
    def test_taken_said_and_never_the_secret(self):
        self.start()
        self.assertIn("self_dest_taken", self.events())
        prints = self.k.auth["dest_prints"]
        self.assertEqual(sorted(prints), ["ai.openai", "notify.telegram_bot_token"])
        self.assertNotIn(OPENAI, json.dumps(self.k._auth_body()))
        self.assertTrue(self.check("ai.openai", OPENAI)["match"])
        self.assertFalse(self.check("ai.openai", OTHER)["match"])

    def test_kept_across_a_restart(self):
        self.start()
        self.k._persist_auth()
        self.put(openai=OTHER)                                 # a mano, con el gate parado
        self.start()
        self.assertFalse(self.check("ai.openai", OTHER)["match"])
        self.assertTrue(self.check("ai.openai", OPENAI)["match"])

    def test_without_a_state_to_believe_nothing_is_vouched(self):
        self.start()
        self.k.auth.pop("dest_prints", None)
        self.k._dest_baseline(strict=True)
        self.assertEqual(self.k.auth["dest_prints"], {})
        self.assertFalse(self.check("ai.openai", OPENAI)["match"])


class ByHandItIsNotUsed(_Dest):
    def test_a_changed_key_is_not_used_and_is_said(self):
        self.start()
        self.put(openai=OTHER)                                 # root sin cuenta
        self.k._dest_watch()
        self.k._dest_watch()
        self.assertEqual(self.events().count("self_dest_unvouched"), 1)
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.assertIsNone(config.get_api_key("openai"))
            self.assertIsNone(config.get_api_key("openai"))
        self.assertEqual(err.getvalue().count("ai.openai"), 1)  # una vez
        self.assertIn("arx protect adopt", err.getvalue())

    def test_the_others_go_on(self):
        self.start()
        self.put(telegram_bot_token="999:otro")
        with mock.patch("sys.stderr"):
            self.assertIsNone(notify.bot_token())
            self.assertNotIn("telegram", notify.channels({"notify": {"telegram_chat_id": 5}}))
            self.assertEqual(config.get_api_key("openai"), OPENAI)   # lo avalado sigue valiendo

    def test_a_destination_waits_until_all_of_its_secrets_are_vouched(self):
        """Su proxy, su URL y su firma: con uno sin avalar no se manda nada, tampoco sin él, y lo pendiente no se pierde."""
        from arx.export import runner, sinks
        from arx.export.transports import Transient
        self.assertEqual({f for fields in sinks.SECRET_FIELDS.values() for f in fields}, set(selfprotect.DEST_EXPORT_FIELDS))
        good = {"export_ops_url": "https://h.example/1", "export_ops_hmac": "k", "export_ops_proxy": "http://u:p@px.example:3128"}
        self.put(**good)
        self.start()
        spec, sent = {"name": "ops", "type": "webhook"}, []
        with mock.patch("sys.stderr"), mock.patch.object(sinks, "post", lambda *a, **k: sent.append(a)):
            sinks.build(spec).deliver([{"id": 1}])
            self.assertEqual((len(sent), sent[0][-1]), (1, good["export_ops_proxy"]))
            for field, bad in (("url", "https://otro.example/1"), ("hmac", "z"), ("proxy", "http://px.otro.example:3128")):
                self.put(**{**good, f"export_ops_{field}": bad})
                with self.assertRaises(Transient) as e:
                    sinks.build(spec).deliver([{"id": 2}])
                self.assertIn(f"export.ops.{field}", str(e.exception))
                self.assertEqual(e.exception.retry_after, sinks.UNVOUCHED_RETRY_S)
            self.put(**{**good, "export_ops_proxy": "http://px.otro.example:3128"})
            w = runner.Worker(spec, (os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"]))
            self.assertFalse(w.step(now=1000.0))
            self.assertEqual((w.sink, w.next_try), (None, 1000.0 + sinks.UNVOUCHED_RETRY_S))
            self.assertIn("export.ops.proxy", runner.sink_state("ops")["last_error"])
            self.assertFalse(runner.sink_state("ops").get("broken"))
        self.assertEqual(len(sent), 1)

    def test_the_finding_says_how_to_accept_it(self):
        got = selfprotect.findings([{"at": 0, "action": "self_dest_unvouched", "entries": ["ai.openai"]}])
        self.assertEqual(got[0]["sev"], "high")
        self.assertIn("ai.openai", got[0]["detail"])
        self.assertIn("arx protect adopt", got[0]["why"])


class TheOfficialOrderRenewsItsOwn(_Dest):
    def test_ai_key_set_renews_its_provider(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set openai"))
        self.put(openai=OTHER)
        self.assertTrue(self.check("ai.openai", OTHER)["match"])

    def test_but_not_another_one(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set kimi"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.put(kimi="sk-kimi-" + "c" * 32, openai=OTHER)
        self.assertTrue(self.check("ai.kimi", "sk-kimi-" + "c" * 32)["match"])
        self.assertFalse(self.check("ai.openai", OTHER)["match"])
        self.assertIn("ai.openai", err.getvalue())

    def test_removing_is_always_taken(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="witness add"))
        sec = config.load_secrets()
        sec.pop("telegram_bot_token")
        config.save_secrets(sec)
        self.assertNotIn("notify.telegram_bot_token", self.k.auth["dest_prints"])

    def test_adopt_takes_them_all(self):
        self.start()
        self.put(openai=OTHER)
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="protect adopt", creds=True))
        from arx import accounts
        d = self.ask({"op": "diff", "grant": accounts._GATE["grant"]})
        self.assertEqual(d["dest"], ["ai.openai"])
        self.assertTrue(self.ask({"op": "dest_wrote", "grant": accounts._GATE["grant"],
                                  "adopt": d["dest_seen"]})["ok"])
        self.assertTrue(self.check("ai.openai", OTHER)["match"])

    def test_adopt_takes_only_what_it_showed(self):
        from arx import accounts
        self.start()
        self.put(openai=OTHER)
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="protect adopt", creds=True))
        d = self.ask({"op": "diff", "grant": accounts._GATE["grant"]})
        sec = config.load_secrets()
        sec["openai"] = "sk-otra-vez-" + "d" * 32
        with open(config.secrets_path(), "w") as f:                  # otro lo cambia después de enseñarlo
            json.dump(sec, f)
        r = self.ask({"op": "dest_wrote", "grant": accounts._GATE["grant"], "adopt": d["dest_seen"]})
        self.assertEqual((r["ok"], r.get("held")), (False, ["ai.openai"]))
        self.assertTrue(self.check("ai.openai", OPENAI)["match"])


class WhatIsTakenIsWhatTheCommandWrote(_Dest):
    def test_not_what_the_disk_says_when_the_gate_reads_it(self):
        """La huella sale de lo que la orden escribió y anunció (config.written_content), no del disco al atenderla:
        un cambio en medio no entra con su pase, y el vigilante lo dice."""
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set openai"))
        mine, later = "sk-de-la-cuenta-nueva-" + "n" * 32, "sk-escrito-despues-" + "z" * 32
        real = self.ask

        def ask(req, *a, **k):
            if req.get("op") == "dest_wrote":
                path = config.secrets_path()
                with open(path) as f:
                    sec = json.load(f)
                sec["openai"] = later
                with open(path, "w") as f:
                    json.dump(sec, f)
            return real(req, *a, **k)
        with mock.patch.object(selfprotect, "ask_gate", ask):
            self.put(openai=mine)
        self.assertTrue(self.check("ai.openai", mine)["match"])
        self.assertFalse(self.check("ai.openai", later)["match"])
        self.k._dest_watch()
        self.assertIn("self_dest_unvouched", self.events())


class WithTheGateStopped(_Dest):
    def test_the_relay_is_asked_too(self):
        self.assertIn("dest_check", selfprotect.RELAY_OPS)
        asked = []
        with mock.patch.object(selfprotect, "ask_relaying",
                               lambda req, **k: asked.append(req["op"]) or {"ok": True, "match": True}):
            self.assertEqual(notify.bot_token(), "123:abc")
        self.assertEqual(asked, ["dest_check"])


class StatesThatCannotBeBelieved(_Dest):
    def test_none_is_taken_from_the_disk(self):
        self.start()
        self.k.auth.pop("dest_prints", None)
        self.k._dest_strict = True                                    # rolled_back, key_lost…
        self.k._dest_baseline()
        self.assertEqual(self.k.auth["dest_prints"], {})

    def test_without_prints_it_does_not_match(self):
        self.start()
        self.k.auth.pop("dest_prints", None)
        self.k._dest_wait = False
        with mock.patch.object(self.k, "_dest_baseline", lambda *a, **k: None):
            self.assertFalse(self.check("ai.openai", OPENAI)["match"])

    def test_an_unreadable_file_is_said_and_nothing_is_vouched(self):
        self.start()
        self.k.auth.pop("dest_prints", None)
        with mock.patch.object(self.k, "_dest_now", lambda: None):    # el cargador estricto no lo acepta
            self.k._dest_baseline()
            self.assertEqual(self.k.auth["dest_prints"], {})
            self.assertFalse(self.check("ai.openai", OPENAI)["match"])
            self.k._dest_sig = None
            self.k._dest_watch()
            self.k._dest_sig = None
            self.k._dest_watch()
        said = [e for e in self.k.events if e["action"] in ("self_dest_taken", "self_dest_unvouched")
                and e.get("unreadable")]
        self.assertEqual(len(said), 2)                                 # al tomarlas, y el vigilante una vez
        self.assertIn("secrets.json", selfprotect.findings(said[:1])[0]["detail"])


class TheReaderAndTheMemory(_Dest):
    def test_the_telegram_reader_uses_only_the_vouched_token(self):
        from arx.modules import telegram
        self.start()
        cfg = {"notify": {"telegram_interactive": True, "telegram_chat_id": 5}}
        self.assertTrue(telegram.enabled(cfg))
        self.put(telegram_bot_token="999:otro")
        with mock.patch("sys.stderr"):
            self.assertFalse(telegram.enabled(cfg))

    def test_after_adopt_it_is_used_soon(self):
        from arx import accounts
        self.start()
        self.put(openai=OTHER)
        with mock.patch("sys.stderr"), mock.patch.object(selfprotect._dest_memo, "retry", 0.0):
            self.assertIsNone(config.get_api_key("openai"))
            self.assertTrue(self.login("mperez", KEY, perm="configure", action="protect adopt", creds=True))
            d = self.ask({"op": "diff", "grant": accounts._GATE["grant"]})
            self.ask({"op": "dest_wrote", "grant": accounts._GATE["grant"], "adopt": d["dest_seen"]})
            self.assertEqual(config.get_api_key("openai"), OTHER)


from test_0112_cuentas_tpm_espera import _Waiting  # noqa: E402


class WithTheTpmLate(_Waiting):
    """El TPM no contesta al arrancar: las huellas quedan pendientes (ni se vacían ni se toma el disco) y vuelven al
    comprobarse el estado."""

    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        p = mock.patch.object(gate, "UNIT_PATH", unit.name)
        p.start()
        self.addCleanup(p.stop)
        selfprotect._dest_memo.forget()
        self.addCleanup(selfprotect._dest_memo.forget)
        sec = config.load_secrets()
        sec.update(openai=OPENAI)
        config.save_secrets(sec)

    def test_pending_then_back(self):
        from arx import tpmseal as T
        self.start()
        self.k._dest_watch()
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        T._keys.clear()
        self.net.down = True
        self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        r = self.ask({"op": "dest_check", "entry": "ai.openai", "value": OPENAI})
        self.assertEqual((r["ok"], r.get("why")), (False, "wait"))     # sin respuesta: vale lo que ya sabía el cliente
        self.k._dest_watch()
        self.assertNotIn("self_dest_unvouched", [e["action"] for e in self.k.events])
        self.assertNotIn("dest_prints", self.k._auth_body())          # ni vaciadas ni tomadas del disco
        self._back()
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertTrue(self.ask({"op": "dest_check", "entry": "ai.openai", "value": OPENAI})["match"])
        self.assertIn("ai.openai", self.k._auth_body()["dest_prints"])


class WithTheTpmLateTurningOutForged(WithTheTpmLate):
    def test_nothing_is_vouched_and_it_is_said(self):
        from arx import tpmseal as T
        self.start()
        self.k._dest_watch()
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        T._keys.clear()
        self.net.down = True
        self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        r = self.ask({"op": "dest_wrote", "grant": "x", "content": {}})
        self.assertEqual(r.get("why"), "grant")
        raw = dict(self.k._auth_recheck)
        raw["governs"] = not raw.get("governs")                      # lo que se comprueba después no es lo sellado
        self.k._auth_recheck = raw
        self._back()
        self.assertEqual(self.k.auth_seal, "forged")
        self.assertEqual(self.k.auth["dest_prints"], {})
        self.assertTrue([e for e in self.k.events if e["action"] == "self_dest_taken" and e.get("strict")])
        self.assertFalse(self.ask({"op": "dest_check", "entry": "ai.openai", "value": OPENAI})["match"])


class WhileWaitingAWriteIsNotTaken(_Dest):
    def test_it_says_to_run_it_again(self):
        from arx import accounts
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set openai"))
        self.k._dest_wait = True                                       # el TPM aún no contesta: estado sin comprobar
        r = self.ask({"op": "dest_wrote", "grant": accounts._GATE["grant"], "content": {"ai.openai": OTHER}})
        self.assertEqual((r["ok"], r.get("why")), (False, "wait"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            accounts._tell_dest_held(r)
        self.assertIn("Repite la orden", err.getvalue())
        self.k._dest_wait = False
        self.assertFalse(self.check("ai.openai", OTHER)["match"])     # no se apuntó con otra llave


class TheClientAndThePeer(_Dest):
    def test_without_gate_relay_or_memory_it_is_not_used(self):
        err = io.StringIO()
        with mock.patch.object(selfprotect, "ask_relaying", lambda req, **k: None), mock.patch("sys.stderr", err):
            self.assertFalse(selfprotect.dest_secret_ok("ai.openai", OPENAI))
        self.assertIn("no contestó", err.getvalue())

    def test_only_root_asks(self):
        self.start()
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(selfprotect, "_peer_is_root", lambda pid: False):
            self.assertEqual(self.check("ai.openai", OPENAI), {"ok": False, "why": "root"})

    def test_what_is_sent_is_what_was_written_not_what_the_disk_has_later(self):
        """Entre la escritura de la orden y su anuncio, otro cambia el fichero: cuenta lo que escribió la orden."""
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set openai"))
        mine, later = "sk-escrito-por-la-orden-" + "m" * 32, "sk-puesto-en-medio-" + "q" * 32
        real = config._notify_written

        def between(path):
            if os.path.basename(str(path)) == "secrets.json":
                with open(path) as f:
                    sec = json.load(f)
                sec["openai"] = later
                with open(path, "w") as f:
                    json.dump(sec, f)
            return real(path)
        with mock.patch.object(config, "_notify_written", between):
            self.put(openai=mine)
        self.assertTrue(self.check("ai.openai", mine)["match"])
        self.assertFalse(self.check("ai.openai", later)["match"])


from test_0112_tmpleak5 import _Unsaved  # noqa: E402


class _Episode(_Unsaved):
    def setUp(self):
        super().setUp()
        from _tpm2fake import patch_tpm
        from test_0112_lim_confianza_tpm import FakeTPM
        from arx import tpmseal
        self.tpm = FakeTPM()
        counter = tpmseal.NVCounter(device="/dev/fake-tpm")
        counter._xfer = self.tpm.xfer
        p = mock.patch.dict(tpmseal._nv, {"counter": counter, "why": None})
        p.start()
        self.addCleanup(p.stop)
        patch_tpm(self)
        counter.ensure()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        p = mock.patch.object(gate, "UNIT_PATH", unit.name)
        p.start()
        self.addCleanup(p.stop)
        sec = config.load_secrets()
        sec.update(openai=OPENAI)
        config.save_secrets(sec)

    def check(self):
        return self.ask({"op": "dest_check", "entry": "ai.openai", "value": OPENAI})["match"]


class AGoodStateKeepsItsPrints(_Episode):
    def test_a_rollback_that_its_mark_explains_keeps_them(self):
        """S8: el gate de antes no pudo guardar (disco lleno) y dejó su marca: el estado es bueno y sus huellas valen."""
        self.start()
        self.k.auth["dest_prints"] = self.k._dest_now()               # avaladas (una cuenta, setup)
        self.k.files["config"] = selfprotect.read_watched("config")
        self.save()
        self.assertTrue(self.check())
        self.failed_saves()
        self.restart()
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.assertEqual(self.tampered(), [])
        self.assertTrue(self.check())

    def test_an_older_copy_without_prints_takes_nothing_from_the_disk(self):
        """Una copia de antes de esta versión (sin huellas), puesta con el gate parado: nada se toma del disco."""
        with mock.patch.object(selfprotect.Keeper, "_dest_baseline", lambda self, *a, **k: None):
            self.start()
            self.save()
        old = self.disk().read_bytes()
        self.start()
        self.k.auth["dest_prints"] = self.k._dest_now()
        self.save()
        self.assertTrue(self.check())
        self.k.close()
        self.disk().write_bytes(old)
        self.restart()
        self.assertEqual([e["what"] for e in self.tampered()], [["rolled_back"]])
        self.assertEqual(self.k.auth.get("dest_prints"), {})
        self.assertFalse(self.check())


if __name__ == "__main__":
    unittest.main()
