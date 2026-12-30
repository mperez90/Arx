"""0.1.3 · el gate guarda los secretos de destino que avaló una cuenta (las llaves de IA, el token del bot, las credenciales
de los destinos de exportación): en el fichero de los secretos de los códigos, con su mismo cifrado y su misma guarda. El
guardián los quita de secrets.json cuando el gate los tiene escritos, y el gate los da por su canal al guardián y a la
orden de una cuenta que los usa. Sin autoprotección o sin conjunto, todo sigue en secrets.json.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, notify, redact  # noqa: E402
from arx.modules import arxprog, bpflsm, destkeys, gate, selfprotect, upgrade_permit, witness_server  # noqa: E402
from _cuentas_fake import CLI, GUARD, KEY, _Gate  # noqa: E402

OPENAI = "sk-de-la-cuenta-" + "a" * 32
OTHER = "sk-de-otro-" + "b" * 32
TOKEN = "123456:" + "t" * 35
HOOK = "https://hooks.example/T/B/" + "h" * 24


class _Box(_Gate):
    """Un gate con el conjunto del núcleo en marcha (simulado) y los secretos de destino puestos como hoy."""

    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        self.in_set = True
        self.nodump = []             # el proceso de las pruebas es uno para todas: aquí solo se apunta
        for p in (mock.patch.object(gate, "UNIT_PATH", unit.name),
                  mock.patch.object(gate, "_no_core_dumps", lambda: self.nodump.append(self.pid)),
                  mock.patch.object(bpflsm, "available", lambda *a, **k: (self.in_set, "")),
                  mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None)):
            p.start()
            self.addCleanup(p.stop)
        for m in (selfprotect._dest_memo.forget, selfprotect._dest_told.clear, selfprotect._dest_salvaged.clear,
                  destkeys.forget_all, redact._given.clear, redact.invalidate_known, notify._unsaved.clear,
                  lambda: notify._flush_mem.update(next=float("-inf"), fails=0)):
            m()
            self.addCleanup(m)
        self.put(openai=OPENAI, telegram_bot_token=TOKEN, export_ops_url=HOOK)

    def put(self, **values):
        config.save_secrets({**config.load_secrets(), **values})

    def disk(self):
        return selfprotect.dest_entries(config.load_secrets())

    def start(self, sec=True):
        k = super().start()
        k.sec = mock.MagicMock(pinned=True, unheld={}, schema=bpflsm.SET_SCHEMA, created=False, path="/x") if sec else None
        if sec:
            k.sec.lists.return_value = True
        return k

    def keeps(self):
        """Un gate que ya los tiene escritos, y el guardián los ha quitado de secrets.json."""
        self.start()
        self.k._dest_take()
        for e, v in self.disk().items():
            self.assertTrue(self.check(e, v).get("held"), e)
        sec = config.load_secrets()
        config.save_secrets({k: v for k, v in sec.items() if k not in ("openai", "telegram_bot_token", "export_ops_url")})

    def check(self, entry, value, pid=GUARD):
        with mock.patch.object(self, "pid", pid):
            return self.ask({"op": "dest_check", "entry": entry, "value": value})

    def get(self, *entries, pid=GUARD, grant=None):
        with mock.patch.object(self, "pid", pid):
            return self.ask({"op": "dest_get", **({"entries": list(entries)} if entries else {}),
                             **({"grant": grant} if grant else {})})

    def differs(self):
        """Lo que `arx protect adopt` enseñaría de los secretos de destino."""
        self.login("mperez", KEY, "configure", "protect adopt")
        return self.ask({"op": "diff", "grant": accounts._GATE["grant"]})["dest"]


class TheGateTakesThem(_Box):
    def test_written_in_its_file_and_given_to_the_guardian(self):
        self.start()
        self.assertNotIn("held", self.check("ai.openai", OPENAI))          # avalado, aún sin escribir: no se quita
        self.k._dest_take()
        self.assertTrue(self.check("ai.openai", OPENAI)["held"])
        got = self.get()
        self.assertEqual(got["secrets"], {"ai.openai": OPENAI, "notify.telegram_bot_token": TOKEN,
                                          "export.ops.url": HOOK})
        self.assertEqual(self.disk()["ai.openai"], OPENAI)                 # el gate no toca secrets.json

    def test_not_held_until_the_file_is_written(self):
        self.start()
        with mock.patch.object(selfprotect.Keeper, "_write_totp", lambda k, held: False):
            self.k._dest_take()
            self.assertNotIn("held", self.check("ai.openai", OPENAI))
        self.k._dest_take()
        self.assertTrue(self.check("ai.openai", OPENAI)["held"])

    def test_not_held_while_the_kernel_does_not_list_the_file(self):
        self.start()
        self.k._dest_take()
        self.k.sec.lists.return_value = False
        self.assertNotIn("held", self.check("ai.openai", OPENAI))

    def test_after_a_restart_without_them_in_secrets_json(self):
        self.keeps()
        self.k._persist_auth()
        self.start()
        self.assertEqual(self.get("ai.openai")["secrets"], {"ai.openai": OPENAI})
        self.assertEqual(self.differs(), [])                       # que falten allí no es un cambio
        self.assertNotIn("self_dest_unvouched", self.events())

    def test_one_put_by_hand_is_not_taken(self):
        self.keeps()
        self.put(openai=OTHER)
        self.k._dest_take()
        self.assertEqual(self.get("ai.openai")["secrets"], {"ai.openai": OPENAI})
        self.assertFalse(self.check("ai.openai", OTHER)["match"])
        self.assertIn("ai.openai", self.differs())                 # se dice y lo acepta una cuenta

    def test_an_older_file_is_kept_apart_and_not_given(self):
        self.keeps()
        old = selfprotect._totp_path().read_bytes()
        self.login("mperez", KEY, "configure", "ai key set openai")
        self.put(openai=OTHER)
        self.assertEqual(self.get("ai.openai")["secrets"], {"ai.openai": OTHER})
        config.save_secrets({k: v for k, v in config.load_secrets().items() if k != "openai"})
        self.k._persist_auth()
        selfprotect._totp_path().write_bytes(old)
        self.start()
        got = self.get("ai.openai")
        self.assertEqual((got["secrets"], got["unvouched"]), ({}, ["ai.openai"]))
        self.assertIn("ai.openai", self.differs())


class WithoutTheSetTodayAsBefore(_Box):
    def test_no_set(self):
        self.start(sec=False)
        self.k._dest_take()
        self.assertEqual(self.k.dest_box, {})
        self.assertNotIn("held", self.check("ai.openai", OPENAI))

    def test_a_kernel_that_cannot(self):
        self.in_set = False
        self.start(sec=False)
        self.k._dest_take()
        self.assertEqual(self.k.dest_box, {})
        self.assertEqual(self.ask({"op": "status"})["dest_held"], [])

    def test_protection_off(self):
        config.save_config({**config.load_config_disk(), "protect": {"enabled": False}})
        self.start()
        self.k._dest_take()
        self.assertEqual(self.k.dest_box, {})


class WhoGetsThem(_Box):
    def grant(self, perm, action):
        self.assertEqual(self.login("mperez", KEY, perm, action), "mperez")
        return accounts._GATE["grant"]

    def test_no_account_no_secret(self):
        self.keeps()
        got = self.get("ai.openai", pid=self.pid)
        self.assertEqual(got, {"ok": False, "why": "grant"})

    def test_an_order_gets_only_what_it_uses(self):
        self.keeps()
        g = self.grant("operate", "ai test")
        self.assertEqual(self.get("ai.openai", pid=self.pid, grant=g)["secrets"], {"ai.openai": OPENAI})
        self.assertEqual(self.get("notify.telegram_bot_token", pid=self.pid, grant=g)["why"], "grant")
        self.assertEqual(self.get(pid=self.pid, grant=g)["why"], "grant")  # sin decir cuáles: todos, y no le tocan

    def test_an_export_order_gets_its_own_destination(self):
        self.assertTrue(selfprotect.dest_used("export-test-ops", "export.ops.url"))
        self.assertFalse(selfprotect.dest_used("export-test-ops", "export.other.url"))
        self.assertFalse(selfprotect.dest_used("export-test-ops", "ai.openai"))
        self.assertFalse(selfprotect.dest_used("unblock-203-0-113-9", "ai.openai"))

    def test_not_to_a_program_that_is_not_arx(self):
        self.keeps()
        g = self.grant("operate", "ai test")
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: "code"):
            self.assertEqual(self.get("ai.openai", pid=self.pid, grant=g), {"ok": False, "why": "grant"})

    def test_a_permission_that_only_reads_gets_none(self):
        self.keeps()
        g = self.grant("read", "ai test")
        self.assertEqual(self.get("ai.openai", pid=self.pid, grant=g), {"ok": False, "why": "grant"})

    def test_every_order_names_what_it_uses(self):
        for op, e in (("ai key set openai", "ai.openai"), ("ai pending run", "ai.openai"), ("report", "ai.openai"),
                      ("users explain", "ai.openai"), ("vulns review", "ai.openai"), ("network sync", "ai.openai"),
                      ("doctor model", "ai.openai"), ("doctor send-test", "notify.telegram_bot_token"),
                      ("doctor model send-test", "notify.telegram_bot_token"), ("intel check", "intel.abuseipdb"),
                      ("export add ops", "export.ops.token"), ("chat", "ai.openai"), ("setup", "ai.openai")):
            self.assertTrue(selfprotect.dest_used(accounts._slug(op), e), op)
        for op, e in (("ai key set openai", "ai.anthropic"), ("ai pending", "ai.openai"), ("report", "intel.abuseipdb"),
                      ("chat", "notify.telegram_bot_token"), ("ai key remove openai", "ai.openai")):
            self.assertFalse(selfprotect.dest_used(accounts._slug(op), e), op)

    def test_the_status_says_names_only(self):
        self.keeps()
        st = self.ask({"op": "status"})
        self.assertEqual(st["dest_held"], ["ai.openai", "export.ops.url", "notify.telegram_bot_token"])
        for v in (OPENAI, TOKEN, HOOK, *self.k.auth["dest_prints"].values()):
            self.assertNotIn(v, json.dumps(st))


class AnAccountChangesThem(_Box):
    def test_a_new_one_is_taken_at_once(self):
        self.keeps()
        self.login("mperez", KEY, "configure", "ai key set openai")
        self.put(openai=OTHER)
        self.assertEqual(self.get("ai.openai")["secrets"], {"ai.openai": OTHER})
        self.assertTrue(self.check("ai.openai", OTHER)["held"])

    def test_what_is_missing_is_not_removed_but_drop_is(self):
        self.keeps()
        self.login("mperez", KEY, "configure", "ai key remove openai")
        g = accounts._GATE["grant"]
        self.ask({"op": "dest_wrote", "grant": g, "content": {}})
        self.assertIn("ai.openai", self.get()["secrets"])
        self.ask({"op": "dest_wrote", "grant": g, "content": {}, "drop": ["ai.openai", "notify.telegram_bot_token"]})
        self.assertEqual(sorted(self.get()["secrets"]), ["export.ops.url", "notify.telegram_bot_token"])
        self.k._persist_auth()
        self.start()
        self.assertNotIn("ai.openai", self.get()["secrets"])


class _Guardian(_Box):
    """El proceso de la prueba es el guardián; `quiet()`: el gate no contesta."""

    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.unit = mock.patch.object(selfprotect, "in_own_unit", lambda u: self.pid == GUARD)
        self.unit.start()
        self.addCleanup(self.unit.stop)
        p = mock.patch.dict(selfprotect._unit_cache, {"on": False})      # this process is not the gate
        p.start()
        self.addCleanup(p.stop)

    def quiet(self):
        return mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: None)

    def sweep(self):
        return destkeys.sweep(self.ask({"op": "status"}))

    def taken(self):
        """El guardián los quitó de secrets.json en su barrido, y otro proceso empieza sin nada en memoria."""
        self.start()
        self.k._dest_take()
        self.assertEqual(self.sweep(), [])
        self.assertEqual(self.disk(), {})
        destkeys.forget_all()


class AnOrderUsesThem(_Guardian):
    """Las órdenes de una persona, con los secretos en el gate y fuera de secrets.json."""

    def setUp(self):
        super().setUp()
        cfg = config.load_config_disk()
        config.save_config({**cfg, "notify": {**(cfg.get("notify") or {}), "telegram_chat_id": "42"},
                            "providers": {"openai": "m"}, "fallback_order": ["openai"]})
        self.taken()
        self.pid = CLI
        self.asked = []
        real = accounts.authorize

        def authorize(perm, action, **kw):
            self.asked.append((perm, action))
            with mock.patch.object(accounts, "authorize", real):
                return self.login("mperez", KEY, perm, action)
        p = mock.patch.object(accounts, "authorize", authorize)
        p.start()
        self.addCleanup(p.stop)

    def run_quiet(self, fn, *a, **k):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = fn(*a, **k)
        return rc, out.getvalue()

    def test_a_test_of_the_model_asks_for_an_account_and_uses_the_key(self):
        from arx.ai import cli as ai_cli
        used = []
        self.assertEqual(self.nodump, [])               # el guardián, que los quitó, no: lo suyo lo pone su unidad
        with mock.patch.object(ai_cli, "test_provider", lambda cfg, p: (used.append(config.get_api_key(p)) or True, "ok")):
            rc, out = self.run_quiet(ai_cli.key_test, config.load_config(), None)
        self.assertEqual(set(self.nodump), {CLI})       # la orden que ya tiene la llave en memoria, sí
        self.assertEqual((rc, used, self.asked), (0, [OPENAI], [("operate", "ai test")]))
        self.assertNotIn(OPENAI, out)

    def test_without_an_account_nothing_is_sent(self):
        from arx.ai import cli as ai_cli
        used = []
        with mock.patch.object(accounts, "authorize", lambda *a, **k: None), \
                mock.patch.object(ai_cli, "test_provider", lambda cfg, p: used.append(p) or (True, "")):
            rc, _ = self.run_quiet(ai_cli.key_test, config.load_config(), None)
        self.assertEqual((rc, used), (1, []))

    def test_the_status_knows_there_is_a_key_without_asking_for_it(self):
        self.assertTrue(config.has_api_key("openai"))
        self.assertFalse(config.has_api_key("anthropic"))
        self.assertIsNone(config.get_api_key("openai"))
        self.assertEqual(self.asked, [])

    def test_the_alert_test_uses_the_token(self):
        from arx import cli
        sent = []

        def send(text, cfg=None, **k):
            sent.append(notify.bot_token())
            return {"telegram": "ok"}
        with mock.patch.object(notify, "send", send):
            rc, out = self.run_quiet(cli.cmd_notify, None)
        self.assertEqual((rc, sent, self.asked), (0, [TOKEN], [("operate", "notify test")]))
        self.assertNotIn(TOKEN, out)

    def test_the_export_test_uses_its_own(self):
        self.assertTrue(destkeys.account_for("operate", "export test ops", ["export.ops.url", "export.ops.token"]))
        self.assertEqual(destkeys.get("export.ops.url"), HOOK)
        self.assertEqual(self.asked, [("operate", "export test ops")])

    def test_an_optional_use_does_not_ask_outside_a_terminal(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("ARX_ACCOUNT", None)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc, out = self.run_quiet(destkeys.account_for, "operate", "report", ["ai.openai"], optional=True)
        self.assertEqual((rc, out, self.asked), (False, "", []))
        self.assertIn("ai.openai", err.getvalue())                 # se dice en una línea, fuera de la salida
        self.assertEqual(len(err.getvalue().strip().split("\n")), 1)

    def test_the_check_of_the_model_says_it_was_not_made(self):
        from arx.modules import doctor
        cfg = config.load_config()
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.dict(os.environ):
            os.environ.pop("ARX_ACCOUNT", None)
            self.run_quiet(destkeys.account_for, "operate", "doctor --model", ["ai.openai"], optional=True)
            self.assertTrue(destkeys.none_usable(cfg))
            with mock.patch.object(doctor, "_live_verdict", side_effect=AssertionError):
                r = doctor.check_model({"cfg": cfg, "opts": {"model": True, "no_key": True}})
        self.assertEqual(r["status"], "warn")
        self.assertIn("arx doctor --model", r["fix"])
        with mock.patch.dict(os.environ, ARX_OPENAI_API_KEY="x"):
            self.assertFalse(destkeys.none_usable(cfg))

    def test_the_order_without_a_terminal_warns(self):
        from arx import cli
        from arx.modules import doctor
        self.start()
        out = io.StringIO()
        only = [c for c in doctor.CHECKS if c[0] == "model"]
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(out), mock.patch.dict(os.environ), \
                mock.patch.object(doctor, "CHECKS", only), \
                mock.patch.object(doctor, "_live_verdict", side_effect=AssertionError):
            os.environ.pop("ARX_ACCOUNT", None)
            cli.main(["doctor", "--model", "--json"])
        checks = json.loads(out.getvalue())["checks"]
        self.assertEqual([(c["id"], c["status"]) for c in checks], [("model", "warn")])
        self.assertIn("arx doctor --model", checks[0]["fix"])

    def test_an_order_with_the_account_already_given_does_not_ask_again(self):
        self.login("mperez", KEY, "configure", "setup")
        self.asked.clear()
        self.assertTrue(destkeys.account_for("operate", "vulns review", ["ai.openai"]))
        self.assertEqual(self.asked, [])

    def test_removing_a_key_removes_it_from_the_gate(self):
        from arx.ai import cli as ai_cli
        with mock.patch.object(ai_cli, "_saved", lambda *a, **k: True):
            rc, _ = self.run_quiet(ai_cli.key_remove, config.load_config(), "openai")
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(self.get(pid=GUARD)["secrets"]), ["export.ops.url", "notify.telegram_bot_token"])
        self.assertFalse(config.has_api_key("openai"))

    def test_setting_a_key_works_as_before(self):
        from arx.ai import cli as ai_cli
        with mock.patch.object(ai_cli, "_saved", lambda *a, **k: True), \
                mock.patch.object(ai_cli, "_read_key", lambda stdin: OTHER):
            rc, out = self.run_quiet(ai_cli.key_set, config.load_config(), "openai", None, True, False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.get("ai.openai", pid=GUARD)["secrets"], {"ai.openai": OTHER})

    def test_the_error_says_who_keeps_the_key(self):
        from arx import engine
        with self.assertRaises(engine.ProviderError) as e:
            engine.Engine(config.load_config()).ask([{"role": "user", "content": "x"}])
        self.assertIn("gate de Arx", str(e.exception))


class TheGuardianAsksForThem(_Guardian):
    def test_the_sweep_removes_only_what_the_gate_wrote(self):
        self.start()
        self.sweep()
        self.assertEqual(len(self.disk()), 3)                      # el gate aún no los tiene escritos
        self.k._dest_take()
        self.put(telegram_bot_token="999:" + "z" * 35)             # otro valor: ese no se quita
        self.sweep()
        self.assertEqual(list(self.disk()), ["notify.telegram_bot_token"])
        sec = config.load_secrets()
        self.assertEqual(sec[destkeys.MARK], ["ai.openai", "export.ops.url"])
        for v in (OPENAI, HOOK):
            self.assertNotIn(v, json.dumps(sec))
        self.assertEqual(destkeys.get("notify.telegram_bot_token"), TOKEN)  # y vale el avalado

    def test_everyone_finds_it_as_before(self):
        self.taken()
        self.assertEqual(config.get_api_key("openai"), OPENAI)
        self.assertEqual(notify.bot_token(), TOKEN)
        self.assertTrue(destkeys.known("export.ops.url"))
        self.assertFalse(destkeys.known("ai.anthropic"))
        self.assertIsNone(config.get_api_key("anthropic"))
        self.assertFalse(destkeys.waiting("ai.anthropic"))

    def test_the_gate_stops_and_memory_is_enough(self):
        self.taken()
        self.assertEqual(notify.bot_token(), TOKEN)
        with self.quiet(), mock.patch.object(destkeys, "VALUE_S", 0.0):
            self.assertEqual(notify.bot_token(), TOKEN)
            self.assertFalse(notify.token_waits())

    def test_starting_without_a_gate_waits_and_says_it_once(self):
        self.taken()
        with self.quiet(), mock.patch.object(sys, "stderr") as err:
            for _ in range(3):
                self.assertIsNone(notify.bot_token())
            self.assertTrue(notify.token_waits())
        said = "".join(str(c.args[0]) for c in err.write.call_args_list)
        self.assertEqual(said.count("notify.telegram_bot_token"), 1)
        with mock.patch.object(destkeys, "SILENT_S", (0.0,)):
            self.assertEqual(notify.bot_token(), TOKEN)            # vuelve: se le pide otra vez sin reiniciar
        self.assertFalse(notify.token_waits())

    def test_not_asked_on_every_use_while_silent(self):
        self.taken()
        asked = []
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: asked.append(1)), \
                mock.patch.object(sys, "stderr"):
            for _ in range(20):
                destkeys.get("ai.openai")
        self.assertEqual(len(asked), 1)

    def test_its_file_is_lost_and_the_guardian_still_has_them(self):
        self.taken()
        for e in ("ai.openai", "notify.telegram_bot_token", "export.ops.url"):
            self.assertTrue(destkeys.get(e))
        selfprotect._totp_path().unlink()
        self.start()
        self.assertEqual(self.sweep(), [])
        self.assertEqual(len(self.disk()), 3)
        self.k._dest_take()
        self.assertEqual(self.sweep(), [])
        self.assertEqual((self.disk(), notify.bot_token()), ({}, TOKEN))

    def test_its_file_is_lost_and_nobody_has_them(self):
        self.taken()
        selfprotect._totp_path().unlink()
        self.start()
        found = self.sweep()
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("high", "self_tamper")])
        self.assertIn("ai.openai", found[0]["detail"])
        self.assertIsNone(notify.bot_token())
        self.assertTrue(notify.token_waits())                      # un aviso alto se guarda igual
        self.login("mperez", KEY, "configure", "setup")
        self.put(openai=OPENAI, telegram_bot_token=TOKEN, export_ops_url=HOOK)
        self.assertEqual(self.sweep(), [])

    def test_protection_off_puts_them_back(self):
        self.taken()
        cfg = {**config.load_config_disk(), "protect": {"enabled": False}}
        self.k.files["config"] = self.k.cfg = cfg
        self.sweep()
        self.assertEqual(self.disk(), {"ai.openai": OPENAI, "notify.telegram_bot_token": TOKEN, "export.ops.url": HOOK})
        self.assertNotIn(destkeys.MARK, config.load_secrets())
        self.k._dest_take()
        self.assertEqual(self.k.dest_box, {})

    def test_a_gate_of_before_changes_nothing(self):
        self.assertEqual(destkeys.sweep({"ok": True}), [])
        self.assertEqual(destkeys.sweep(None), [])
        self.start()

        def before(req, *a, **k):
            return {"ok": False, "why": "op"} if req["op"] == "dest_get" else self.ask(req)
        with mock.patch.object(selfprotect, "ask_gate", before):
            self.assertEqual(destkeys.get("ai.openai"), OPENAI)
            self.put(openai=None)
            self.assertIsNone(destkeys.get("ai.openai"))
            self.assertFalse(destkeys.waiting("ai.openai", configured=True))

    def test_no_output_shows_the_value_given_by_the_gate(self):
        self.taken()
        odd = "Z9" * 9                                             # sin forma de llave: solo se reconoce por el valor
        self.login("mperez", KEY, "configure", "ai key set openai")
        self.put(openai=odd)
        self.k._dest_take()
        self.sweep()
        destkeys.forget_all()
        redact._given.clear()
        redact.invalidate_known()
        self.assertEqual(self.disk(), {})
        self.assertEqual(destkeys.get("ai.openai"), odd)
        destkeys.get("export.ops.url")
        destkeys.get("notify.telegram_bot_token")
        text = redact.scrub(f"a {odd} b {HOOK} c {TOKEN} d")
        for v in (odd, HOOK, TOKEN):
            self.assertNotIn(v, text)


    def test_another_one_in_its_file_is_as_if_it_were_missing(self):
        self.taken()
        self.assertEqual(notify.bot_token(), TOKEN)
        self.k.auth["dest_prints"] = {}
        self.k._dest_moved()
        self.assertEqual(self.sweep(), [])
        self.assertEqual(notify.bot_token(), TOKEN)                # el de la memoria sigue valiendo
        destkeys.forget_all()
        self.assertIsNone(notify.bot_token())
        self.assertTrue(notify.token_waits())

    def unknown(self):
        """secrets.json dice que los guarda el gate, y ese gate no sabe nada de ellos."""
        self.taken()
        selfprotect._totp_path().unlink()
        self.start()
        self.k.auth.pop("dest_kept", None)
        self.k.auth["dest_prints"], self.k.dest_box = {}, {}

    def test_a_gate_that_never_had_them(self):
        self.unknown()
        self.assertTrue(notify.token_waits())
        found = self.sweep()
        self.assertEqual([f["kind"] for f in found], ["self_tamper"])
        self.assertIn("export.ops.url", found[0]["detail"])
        self.assertIsNone(notify.bot_token())
        self.assertTrue(notify.token_waits())
        self.put(openai=OPENAI, telegram_bot_token=TOKEN, export_ops_url=HOOK)
        self.assertEqual(self.sweep(), [])

    def test_a_copy_of_etc_from_before_an_account_removed_one(self):
        self.taken()
        old = config.load_secrets()
        self.login("mperez", KEY, "configure", "ai key remove openai")
        sec = config.load_secrets()
        self.assertTrue(destkeys.drop(sec, "openai"))
        config.save_secrets(sec)
        self.assertNotIn("ai.openai", self.get()["secrets"])
        accounts._GATE["grant"] = None
        config.save_secrets(old)
        self.assertEqual(self.sweep(), [])
        self.assertNotIn("ai.openai", config.load_secrets()[destkeys.MARK])
        self.assertFalse(destkeys.known("ai.openai"))

    def waits(self):
        """El gate arrancó y aún no puede leer su fichero."""
        self.taken()
        self.box, self.k.dest_box, self.k._dest_wait = self.k.dest_box, {}, True
        self.k._dest_moved()
        destkeys.forget_all()

    def test_while_the_gate_waits_for_its_file_they_are_known(self):
        self.waits()
        self.assertEqual(self.sweep(), [])                         # no falta ninguno: aún no se sabe
        self.assertTrue(destkeys.known("ai.openai"))
        self.assertEqual(destkeys.keeper(), ["ai.openai", "export.ops.url", notify.BOT_TOKEN])
        self.assertFalse(destkeys.known("ai.kimi"))

    def test_one_removed_while_the_gate_waits_can_be_removed_again(self):
        self.waits()
        self.login("mperez", KEY, "configure", "ai key remove openai")
        for turn in ("waits", "ready"):
            sec = config.load_secrets()
            self.assertTrue(destkeys.drop(sec, "openai"), turn)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                config.save_secrets(sec)
            if turn == "waits":
                self.assertIn("ai.openai", err.getvalue())
                self.assertIn("ai.openai", config.load_secrets()[destkeys.MARK])
                self.k.dest_box, self.k._dest_wait = self.box, False
                self.k._dest_moved()
        self.assertNotIn("ai.openai", config.load_secrets().get(destkeys.MARK) or [])
        self.assertEqual(sorted(self.get()["secrets"]), ["export.ops.url", notify.BOT_TOKEN])

    def test_one_put_by_hand_that_gives_way_is_said(self):
        self.taken()
        self.put(openai=OTHER)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertTrue(destkeys.put_back({"ai.openai": OPENAI, notify.BOT_TOKEN: TOKEN}))
        self.assertIn("ai.openai", err.getvalue())
        self.assertNotIn(notify.BOT_TOKEN, err.getvalue())
        for value in (OPENAI, OTHER, TOKEN):
            self.assertNotIn(value, err.getvalue())


class AnAlertIsNeverLost(_Guardian):
    def setUp(self):
        super().setUp()
        cfg = config.load_config_disk()
        config.save_config({**cfg, "notify": {**(cfg.get("notify") or {}), "telegram_chat_id": "42"}})
        self.out = []

    def post(self, ok=True):
        def one(url, payload, **k):
            if not ok:
                raise OSError("down")
            self.out.append(payload["text"])
        return one

    def cfg(self):
        return config.load_config_disk()

    def test_kept_while_the_gate_is_silent_and_sent_after(self):
        self.taken()
        with self.quiet(), mock.patch.object(sys, "stderr"):
            self.assertEqual(notify.channels(self.cfg()), ["telegram"])
            for text in ("🔴 uno", "🔴 uno", "dos"):
                r = notify.send(text, self.cfg(), post=self.post())
                self.assertEqual(r, {"telegram": "waiting"})
                self.assertTrue(notify.taken(r))
            self.assertEqual((self.out, notify.waiting_count()), ([], 2))
            self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 0)
        destkeys.forget_all()
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 2)
        self.assertEqual(len(self.out), 1)
        self.assertIn("🔴 uno", self.out[0])
        self.assertIn("×2", self.out[0])
        self.assertIn("dos", self.out[0])
        self.assertEqual(notify.waiting_count(), 0)
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 0)
        self.assertEqual(len(self.out), 1)

    def test_what_telegram_did_not_take_stays(self):
        self.taken()
        notify.keep_waiting("🔴 uno")
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post(ok=False), now=100.0), 0)
        self.assertEqual(notify.waiting_count(), 1)
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post(), now=101.0), 0)   # espera un poco
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post(), now=200.0), 1)

    def test_when_too_many_the_urgent_stay(self):
        self.start()
        notify.keep_waiting("🔴 importante")
        for i in range(notify.WAITING_MAX + 5):
            notify.keep_waiting(f"aviso {i}")
        self.assertEqual(notify.waiting_count(), notify.WAITING_MAX)
        packs = notify._waiting_packs(*notify._waiting_load().values())
        self.assertIn("🔴 importante", packs[0][0])
        self.assertIn("6", packs[0][0].split("\n")[0])
        self.assertTrue(all(len(p[0]) < 4000 for p in packs))

    def test_no_room_on_disk_and_it_goes_out_anyway(self):
        self.taken()
        with mock.patch.object(config, "write_json", lambda *a, **k: False):
            notify.keep_waiting("🔴 uno")
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 1)
        self.assertIn("🔴 uno", self.out[0])

    def test_without_telegram_they_are_not_kept_forever(self):
        from arx import obstime
        self.start()
        notify.keep_waiting("uno")
        with mock.patch.object(time, "time", lambda at=time.time(): at + 30 * 86400):     # the wall clock moved
            self.assertEqual(notify.flush_waiting({"notify": {}}), 0)
        self.assertEqual(notify.waiting_count(), 1)
        with mock.patch.object(obstime, "boot_now", lambda at=obstime.boot_now(): at + notify.WAITING_KEEP_S + 1):
            notify.flush_waiting({"notify": {}})
        self.assertEqual(notify.waiting_count(), 0)

    def test_an_order_without_an_account_leaves_it_to_the_guardian(self):
        self.taken()
        self.pid = os.getpid()
        accounts._GATE.pop("grant", None)
        self.assertEqual(notify.send("🔴 uno", self.cfg(), post=self.post()), {"telegram": "waiting"})
        self.pid = GUARD
        destkeys.forget_all()
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 1)

    def test_the_bot_reader_waits_for_the_token(self):
        from arx.modules import telegram
        self.taken()

        class Stop(BaseException):
            pass

        def sleep(s):
            raise Stop
        with self.quiet(), mock.patch.object(sys, "stderr"), mock.patch.object(telegram.time, "sleep", sleep), \
                mock.patch.object(telegram, "poll_once", side_effect=Stop) as poll, self.assertRaises(Stop):
            notify.bot_token()
            telegram.loop(self.cfg())
        poll.assert_not_called()

    def test_a_long_one_goes_whole_in_parts(self):
        self.taken()
        text = "🔴 " + "Ж" * 5000 + "\n" + "Ю" * 2500 + "FINAL"
        notify.keep_waiting(text)
        notify.keep_waiting("dos")
        self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 2)
        self.assertTrue(all(len(t) < 3900 for t in self.out))
        self.assertIn("(1/3)", self.out[0])
        whole = "".join(t.split("\n", 1)[1] for t in self.out[:3])
        self.assertEqual((whole.count("Ж"), whole.count("Ю")), (5000, 2500))
        self.assertIn("FINAL", whole)
        self.assertIn("dos", self.out[-1])
        self.assertEqual(notify.waiting_count(), 0)

    def test_a_long_one_goes_on_from_the_part_that_failed(self):
        self.taken()
        text = "🔴 " + "Ж" * 5000 + "\n" + "Ю" * 2500 + "FINAL"
        notify.keep_waiting(text)
        good = self.post()

        def second_fails(url, payload, **k):
            if "(2/3)" in payload["text"]:
                raise OSError("down")
            good(url, payload)
        with mock.patch.object(notify, "RETRY_WAITS", ()):
            self.assertEqual(notify.flush_waiting(self.cfg(), post=second_fails, now=100.0), 0)
        self.assertEqual((len(self.out), notify.waiting_count()), (1, 1))
        notify.keep_waiting(text)                                  # y otra vez el mismo: sigue por donde iba
        self.assertEqual(notify.flush_waiting(self.cfg(), post=good, now=200.0), 1)
        self.assertEqual(["(1/3)" in self.out[0], "(2/3)" in self.out[1], "(3/3)" in self.out[2], len(self.out)],
                         [True, True, True, 3])
        whole = "".join(t.split("/3)\n", 1)[1] for t in self.out)
        self.assertEqual((whole.count("Ж"), whole.count("Ю"), notify.waiting_count()), (5000, 2500, 0))

    def test_a_file_with_other_things_in_it(self):
        self.taken()
        for bad in ({"items": [{"text": "x", "n": "zz", "at": "zz"}], "dropped": "zz"},
                    {"items": [{"text": "x", "n": -3, "at": 1e300, "actions": "zz"}], "dropped": [1]},
                    {"items": [{"text": "x", "n": True, "at": None, "actions": [1]}], "dropped": -1}):
            with self.subTest(str(bad)):
                self.out.clear()
                config.write_json(notify._waiting_path(), bad)
                notify.keep_waiting("x")
                self.assertEqual(notify._waiting_load()["dropped"], 0)
                self.assertEqual(notify.flush_waiting(self.cfg(), post=self.post()), 1)
                self.assertIn("×2", self.out[0])

    def test_its_buttons_are_kept(self):
        self.taken()
        acts = [{"kind": "ban", "ip": "203.0.113.9"}]
        with self.quiet(), contextlib.redirect_stderr(io.StringIO()):
            notify.send("🔴 uno", self.cfg(), post=self.post(), actions=acts)
            notify.send("dos", self.cfg(), post=self.post())
        destkeys.forget_all()
        sent, bodies = [], []
        with mock.patch.object(notify, "keyboard", lambda a, cfg: sent.append(a) or {"inline_keyboard": []} and {"k": 1}):
            notify.flush_waiting(self.cfg(), post=lambda u, b, **k: bodies.append(b))
        self.assertEqual((sent, len(bodies)), ([acts], 2))
        self.assertEqual([b["text"].split("\n")[-1] for b in bodies if "reply_markup" in b], ["🔴 uno"])

    def test_counted_apart(self):
        from arx import telemetry
        from arx.modules import metrics
        events = [{"kind": "notify_result", "results": {"telegram": r}} for r in ("ok", "waiting", "waiting", "HTTP 500")]
        with mock.patch.object(metrics, "_events", lambda: events), mock.patch.object(metrics, "_when", lambda e: datetime.now(timezone.utc)):
            got = json.dumps(telemetry._health(1))
        self.assertIn('{"ok": 1, "failed": 1, "waiting": 2}', got)


class WhenTheGuardianIsDown(_Guardian):
    """arx-down.service: el único proceso que puede decir que el guardián cayó si no vuelve."""

    def setUp(self):
        super().setUp()
        self.taken()
        self.pid = CLI
        self.show = {"MainPID": str(CLI), "ExecStart": "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -m arx.cli "
                                                       "service down ; ignore_errors=no ; pid=0 }"}
        self.cg = "/system.slice/arx-down.service"
        self.ppid = 1
        real = selfprotect._stat
        for p in (mock.patch.object(selfprotect, "_stat", lambda pid: (self.ppid, 5) if pid == CLI else real(pid)),
                  mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.cg if pid == CLI else None),
                  mock.patch("arx.sdbus.show", lambda unit, props, **k: self.show if unit == "arx-down.service" else None)):
            p.start()
            self.addCleanup(p.stop)

    def refused(self):
        self.assertEqual(self.get(notify.BOT_TOKEN, pid=CLI), {"ok": False, "why": "grant"})

    def test_it_gets_only_what_an_alert_needs(self):
        self.assertEqual(self.get(notify.BOT_TOKEN, pid=CLI)["secrets"], {notify.BOT_TOKEN: TOKEN})
        self.assertEqual(self.get("ai.openai", pid=CLI)["why"], "grant")
        self.assertEqual(self.get(pid=CLI)["why"], "grant")

    def test_only_the_process_systemd_started_with_that_order(self):
        good = dict(self.show)
        self.show = {**good, "MainPID": "77"}
        self.refused()
        self.show = {**good, "ExecStart": good["ExecStart"].replace("service down", "chat")}
        self.refused()
        self.show = None
        self.refused()
        self.show, self.ppid = good, 900
        self.refused()
        self.ppid, self.cg = 1, "/user.slice/session-1.scope"
        self.refused()
        self.cg = "/system.slice/arx-down.service"
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: "code"):
            self.refused()

    def test_the_next_one_who_asks_gets_none(self):
        self.assertTrue(self.get(notify.BOT_TOKEN, pid=CLI)["ok"])
        self.show = None
        self.refused()

    def test_the_alert_goes_out(self):
        from arx.modules import response, service
        cfg = config.load_config_disk()
        config.save_config({**cfg, "notify": {**(cfg.get("notify") or {}), "telegram_chat_id": "42"}})
        sent, kept, first = [], [], [arxprog.PENDING]

        def send(text, **k):
            sent.append(notify.bot_token())
            return {"telegram": "ok"}
        with mock.patch.object(notify, "send", send), mock.patch.object(response, "record", kept.append), \
                mock.patch.object(service, "_restart_status", lambda: {"restart_state": "exhausted", "active_state": "failed",
                                                                       "sub_state": "failed", "result": "x", "restarts": 5}), \
                mock.patch.object(destkeys.time, "sleep", lambda s: None), \
                mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: first.pop() if first else None):
            self.assertEqual(service.down(), 0)
        self.assertEqual(sent, [TOKEN])                   # el gate aún no sabía quién era a la primera
        self.assertNotIn(TOKEN, json.dumps(kept))

    def down(self, state="exhausted", active="failed", post=None, in_force=config.load_config_disk):
        """Una ejecución de la unidad, con reloj propio: (código, lo registrado)."""
        from arx.modules import response, service
        cfg = config.load_config_disk()
        config.save_config({**cfg, "notify": {**(cfg.get("notify") or {}), "telegram_chat_id": "42"}})
        kept = []
        fake = mock.Mock(wraps=time, monotonic=lambda: self.clock[0], sleep=self.sleep)
        states = state if callable(state) else lambda: state
        destkeys.forget_all()
        with mock.patch.object(destkeys, "time", fake), mock.patch.object(service, "time", fake), \
                mock.patch.object(notify, "_post", post or (lambda u, b, *a, **k: self.out.append(b["text"]))), \
                mock.patch.object(notify, "RETRY_WAITS", ()), \
                mock.patch.object(response, "record", kept.append), \
                mock.patch.object(service, "_down_incident", lambda: self.incident), \
                mock.patch.object(config, "load_config", in_force), \
                mock.patch.object(service, "_restart_status", lambda: {
                    "restart_state": states(), "active_state": active, "sub_state": "failed", "result": "x",
                    "restarts": 5}), contextlib.redirect_stderr(io.StringIO()):
            rc = service.down()
        return rc, [e.get("event") or e["kind"] for e in kept]

    def sleep(self, s):
        self.clock[0] += s
        if self.clock[0] >= self.back:
            self.silent.stop()
            self.back = float("inf")

    def gate_gone(self, back=float("inf")):
        self.clock, self.back, self.out, self.incident = [1000.0], 1000.0 + back, [], "a"
        self.silent = self.quiet()
        self.silent.start()
        self.addCleanup(mock.patch.stopall)

    def test_the_gate_is_back_within_the_time_of_the_unit(self):
        self.gate_gone(back=30)
        rc, kept = self.down()
        self.assertEqual((rc, len(self.out), notify.waiting_count()), (0, 1, 0))
        self.assertEqual(kept.count("self_down"), 3)               # la caída, el aviso que espera y el que salió

    def test_with_nothing_vouched_it_goes_to_the_destinations_of_the_file(self):
        """Sin gate no hay configuración avalada, y la que rige no trae destinos: el aviso espera y sale igual."""
        from arx.modules import service
        held = [True]

        def in_force():
            cfg = config.load_config_disk()
            return {**cfg, "notify": {}} if held[0] else cfg
        self.gate_gone()
        with mock.patch.object(selfprotect, "held_back", lambda: held[0]):
            rc, kept = self.down(in_force=in_force)
            self.assertEqual((rc, self.out, notify.waiting_count()), (service.DOWN_AGAIN, [], 1))
            held[0] = False
            self.silent.stop()
            rc, kept = self.down(in_force=in_force)
        self.assertEqual((rc, len(self.out), notify.waiting_count()), (0, 1, 0))

    def test_the_gate_is_back_later_and_the_unit_runs_again(self):
        from arx.modules import service
        self.gate_gone()
        rc, kept = self.down()
        self.assertEqual((rc, self.out, notify.waiting_count()), (service.DOWN_AGAIN, [], 1))
        self.assertLessEqual(self.clock[0] - 1000, service.DOWN_RUN_S)
        rc, kept = self.down()
        self.assertEqual((rc, kept, notify.waiting_count()), (service.DOWN_AGAIN, [], 1))   # la misma caída no se repite
        self.silent.stop()
        rc, kept = self.down()
        self.assertEqual((rc, kept, len(self.out), notify.waiting_count()), (0, ["self_down"], 1, 0))

    def test_another_failure_meanwhile_is_said_too(self):
        from arx.modules import service
        self.gate_gone()
        self.assertEqual(self.down()[0], service.DOWN_AGAIN)
        self.incident = "b"
        self.assertIn("self_down", self.down()[1])

    def test_the_guardian_is_back_and_sends_it(self):
        self.gate_gone()
        left = ["recovered", "exhausted"]
        self.assertEqual(self.down(lambda: left.pop() if left else "recovered")[0], 0)
        self.assertEqual((self.out, notify.waiting_count()), ([], 1))
        self.silent.stop()
        destkeys.forget_all()
        self.pid = GUARD
        self.assertEqual(notify.flush_waiting(config.load_config_disk(), post=lambda u, b, **k: self.out.append(b)), 1)

    def test_the_unit_runs_again_only_for_that(self):
        from arx.modules import service
        unit = service.down_unit_text("/usr/bin/python3 -I -m arx.cli")
        for line in ("StartLimitIntervalSec=0", "Restart=on-failure", "RestartPreventExitStatus=1 2", "TimeoutStartSec=90"):
            self.assertIn("\n" + line + "\n", unit)
        self.assertNotIn(str(service.DOWN_AGAIN), unit.split("RestartPreventExitStatus=")[1].split("\n")[0].split())
        self.assertLess(service.DOWN_RUN_S + 15, 90)

    def test_stopped_on_purpose_the_unit_ends(self):
        from arx.modules import service
        self.gate_gone()
        self.assertEqual(self.down()[0], service.DOWN_AGAIN)
        at = self.clock[0]
        self.assertEqual(self.down("unknown", active="inactive"), (0, []))
        self.assertEqual((self.clock[0], notify.waiting_count()), (at, 1))       # enseguida, y el aviso sigue guardado

    def test_back_and_stopped_on_purpose_is_no_failure(self):
        from arx.modules import service
        self.gate_gone()
        self.assertEqual(self.down()[0], service.DOWN_AGAIN)
        self.incident = "b"
        self.assertEqual(self.down("unknown", active="inactive"), (0, []))
        self.assertEqual(notify.waiting_count(), 1)
        self.incident = "c"                                 # la siguiente caída se cuenta
        self.assertIn("self_down", self.down()[1])

    def test_it_ends_after_the_time_of_a_failure(self):
        from arx.modules import service
        self.gate_gone()
        rcs = [self.down()[0]]
        while rcs[-1] and len(rcs) < 100:
            self.clock[0] += 30
            rcs.append(self.down()[0])
        self.assertEqual((rcs[-1], set(rcs[:-1])), (0, {service.DOWN_AGAIN}))
        self.assertLessEqual(self.clock[0] - 1000, service.DOWN_MAX_S + service.DOWN_KEY_WAIT_S + 120)
        self.assertEqual((self.out, notify.waiting_count()), ([], 1))
        self.assertEqual(self.down(), (0, []))
        self.incident = "b"
        self.assertIn("self_down", self.down()[1])

    def test_a_failure_systemd_does_not_name_is_said_once(self):
        from arx.modules import service
        self.gate_gone()
        self.incident = None
        self.assertIn("self_down", self.down()[1])
        self.assertEqual(self.down(), (service.DOWN_AGAIN, []))
        self.incident = "a"                                 # ya lo dice: es la misma
        self.assertEqual(self.down(), (service.DOWN_AGAIN, []))
        self.incident = None
        self.clock[0] += service.DOWN_MAX_S
        self.assertEqual(self.down(), (0, []))
        self.assertIn("self_down", self.down()[1])          # la unidad ya había acabado: es otra

    def test_an_old_unfinished_mark_does_not_hide_another(self):
        from arx.modules import service
        self.gate_gone()
        self.incident = None
        self.down()
        self.clock[0] += service.DOWN_MAX_S + service.DOWN_GAP_S
        self.assertIn("self_down", self.down()[1])

    def test_no_room_for_it_is_said_again_within_the_same_time(self):
        from arx.modules import service
        self.gate_gone()
        with mock.patch.object(notify, "waiting_saved", lambda: False):
            for _ in range(2):
                rc, kept = self.down()
                self.assertEqual((rc, "self_down" in kept), (service.DOWN_AGAIN, True))
            self.clock[0] += service.DOWN_MAX_S
            self.assertEqual(self.down(), (0, []))

    def test_what_the_network_did_not_let_out_is_kept(self):
        import http.client
        import urllib.error
        from arx.modules import service
        http_error = [urllib.error.HTTPError("https://x", c, "x", {}, io.BytesIO(b"{}")) for c in (429, 502, 400, 403)]
        for error, kept in ((urllib.error.URLError("no route"), 1), (TimeoutError("late"), 1),
                            (http.client.IncompleteRead(b""), 1), (http_error[0], 1), (http_error[1], 1),
                            (http_error[2], 0), (http_error[3], 0)):
            with self.subTest(repr(error)):
                self.gate_gone()
                self.silent.stop()
                self.incident = repr(error)

                def fails(*a, error=error, **k):
                    raise error
                rc = self.down(post=fails)[0]
                self.assertEqual((rc, notify.waiting_count()), (service.DOWN_AGAIN, 1) if kept else (0, 0))
                notify._flush_mem.update(next=float("-inf"), fails=0)      # la repetición es otro proceso
                if kept:
                    self.assertEqual((self.down()[0], len(self.out), notify.waiting_count()), (0, 1, 0))

    def test_only_the_alert_of_the_guardian_is_kept_for_the_network(self):
        self.taken()
        cfg = {"notify": {"telegram_chat_id": "42"}}

        def fails(*a, **k):
            raise ConnectionResetError("reset")
        with mock.patch.object(notify, "RETRY_WAITS", ()):
            self.assertTrue(notify.send("uno", cfg, post=fails)["telegram"].startswith("error"))
        self.assertEqual(notify.waiting_count(), 0)

    def test_which_failure_it_is(self):
        from arx.modules import service

        def shown(rc, out):
            return mock.patch.object(service.runcmd, "run", lambda *a, **k: mock.Mock(returncode=rc, stdout=out))
        with shown(0, "InvocationID=ab\nExecMainExitTimestampMonotonic=77\n"):
            one = service._down_incident()
        with shown(0, "InvocationID=cd\nExecMainExitTimestampMonotonic=99\n"):
            self.assertNotEqual(service._down_incident(), one)
        self.assertTrue(one)
        for rc, out in ((1, ""), (0, ""), (0, "InvocationID=\nExecMainExitTimestampMonotonic=0\n")):
            with shown(rc, out):
                self.assertIsNone(service._down_incident())

    def test_no_gate_does_not_hold_the_alert(self):
        clock = [0.0]
        with self.quiet(), mock.patch.object(destkeys.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(destkeys.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            destkeys.wait_for([notify.BOT_TOKEN], 15.0)
        self.assertLessEqual(clock[0], 15.5)


class TheWitnessOfThisServer(_Guardian):
    def setUp(self):
        super().setUp()
        self.taken()
        self.pid = CLI
        self.dir = os.path.join(self.tmp, "creds")
        p = mock.patch.object(witness_server, "CREDS_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)

    def creds(self):
        with open(os.path.join(self.dir, "secrets.json"), encoding="utf-8") as f:
            return json.load(f)

    def write(self, account):
        def authorize(perm, action, **k):
            with mock.patch.object(accounts, "authorize", real):
                return self.login("mperez", KEY, perm, action) if account else None
        real, out = accounts.authorize, io.StringIO()
        with mock.patch.object(accounts, "authorize", authorize), contextlib.redirect_stdout(out):
            witness_server._write_creds()
        return out.getvalue()

    def test_with_an_account(self):
        self.write(True)
        self.assertEqual(self.creds(), {"telegram_bot_token": TOKEN})

    def test_without_one_it_keeps_what_it_had(self):
        self.write(True)
        accounts._GATE.pop("grant", None)
        destkeys.forget_all()
        out = self.write(False)
        self.assertEqual(self.creds(), {"telegram_bot_token": TOKEN})
        self.assertIn("arx witness install", out)


class WhoKeepsThem(_Guardian):
    """`arx protect status` y doctor: los nombres y quién los guarda, nunca un valor."""

    def said(self):
        from arx.modules import doctor
        with contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(selfprotect, "_stop_text", lambda st: "?"):
            selfprotect.run(argparse.Namespace(protect_cmd="status"))
        check = doctor.check_dest_keys({})
        both = out.getvalue() + json.dumps(check, ensure_ascii=False)
        for value in (OPENAI, TOKEN, HOOK):
            self.assertNotIn(value, both)
        self.whole = out.getvalue()
        return [x for x in self.whole.split("\n") if x.startswith("  destinos")], check

    def test_the_gate(self):
        self.taken()
        lines, check = self.said()
        self.assertEqual(len(lines), 1)
        self.assertIn("ai.openai", lines[0])
        self.assertIn("su propio fichero", lines[0])
        self.assertNotIn("los repone", self.whole)
        self.assertEqual(check["status"], "ok")
        self.assertIn(notify.BOT_TOKEN, check["detail"])

    def test_a_gate_that_does_not_answer(self):
        self.taken()
        with self.quiet():
            lines, check = self.said()
        self.assertIn("ahora no puede darlos", lines[0])
        self.assertEqual(check["status"], "warn")
        for text in (self.whole, check["detail"]):
            self.assertIn("sudo arx protect adopt", text)

    def test_the_file(self):
        self.put(openai=OPENAI)
        lines, check = self.said()
        self.assertEqual((len(lines), check["status"]), (1, "ok"))
        self.assertIn("/etc/arx/secrets.json", lines[0])

    def test_none(self):
        config.save_secrets({})
        lines, check = self.said()
        self.assertEqual((lines, check["status"]), ([], "ok"))

    def test_alerts_that_wait(self):
        self.taken()
        with mock.patch.object(notify, "waiting_count", lambda: 3):
            check = self.said()[1]
        self.assertEqual(check["status"], "warn")
        self.assertIn("3 avisos", check["detail"])


class TheyComeBack(_Box):
    def permit(self, what, to=None):
        self.login("mperez", KEY, "configure", f"authorize-upgrade --to {to}" if to else "authorize-upgrade --remove")
        with mock.patch.object(self.k, "_start_units", lambda *a, **k: None, create=True):
            return self.ask({"op": "permit", "grant": accounts._GATE["grant"], "what": what, "to": to})

    def test_to_a_version_that_reads_secrets_json(self):
        self.keeps()
        r = self.permit("downgrade", "0.1.1.1")
        self.assertEqual(r["dest"]["ai.openai"], OPENAI)
        self.assertEqual(self.ask({"op": "status"})["dest_held"], [])      # con el permiso, el guardián no los quita
        self.put(openai=OPENAI)
        self.assertNotIn("held", self.check("ai.openai", OPENAI))

    def issue(self, what, to=None):
        self.login("mperez", KEY, "configure", f"authorize-upgrade --to {to}" if to else "authorize-upgrade --remove")
        creds = ("mperez", KEY, None)

        class Creds(tuple):
            gate = {"grant": accounts._GATE["grant"], "account": "mperez"}
        with mock.patch.object(upgrade_permit, "_record", lambda *a, **k: None), \
                mock.patch.object(upgrade_permit, "_notify", lambda text: None):
            return upgrade_permit.issue(what, to, Creds(creds))

    def test_the_order_writes_them_before_anything_stops(self):
        for what, to in (("downgrade", "0.1.1.1"), ("remove", None)):
            with self.subTest(what):
                self.put(openai=OPENAI, telegram_bot_token=TOKEN, export_ops_url=HOOK)
                self.keeps()
                self.assertEqual(self.disk(), {})
                ok, msg = self.issue(what, to)
                self.assertTrue(ok, msg)
                self.assertEqual(self.disk(), {"ai.openai": OPENAI, notify.BOT_TOKEN: TOKEN, "export.ops.url": HOOK})
                self.assertIn("/etc/arx/secrets.json", msg)
                self.assertNotIn(OPENAI, msg)
                self.assertEqual(os.stat(config.secrets_path()).st_mode & 0o777, 0o600)

    def test_without_the_gate_they_come_back_from_its_file(self):
        for readable in (True, False):
            with self.subTest(readable):
                self.put(openai=OPENAI, telegram_bot_token=TOKEN, export_ops_url=HOOK)
                self.keeps()
                config.save_secrets({destkeys.MARK: ["ai.openai", "export.ops.url", notify.BOT_TOKEN]})
                with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: None), \
                        mock.patch.object(selfprotect, "ask_relaying", lambda *a, **k: None), \
                        mock.patch.object(upgrade_permit, "_record", lambda *a, **k: None), \
                        mock.patch.object(upgrade_permit, "_notify", lambda text: None), \
                        contextlib.ExitStack() as also:
                    if not readable:
                        also.enter_context(mock.patch.object(selfprotect, "load_totp", lambda *a, **k: {}))
                    ok, msg = upgrade_permit.issue("remove", None, ("mperez", KEY, "123456"))
                self.assertTrue(ok, msg)
                self.assertEqual(len(self.disk()), 3 if readable else 0)
                self.assertIn("/etc/arx/secrets.json" if readable else "ai.openai", msg)
                self.assertNotIn(OPENAI, msg)

    def test_to_a_version_that_also_keeps_them_nothing_moves(self):
        self.keeps()
        self.assertNotIn("dest", self.permit("downgrade", selfprotect.DEST_IN_GATE_SINCE))

    def test_what_could_not_be_written_is_said(self):
        self.keeps()
        with mock.patch.object(destkeys, "_rewrite", lambda change: False):
            ok, msg = self.issue("remove")
        self.assertTrue(ok)
        self.assertIn("ai.openai", msg)
        self.assertIn("⚠", msg)

    def test_with_the_protection_off_the_guardian_is_told(self):
        self.keeps()
        cfg = {**config.load_config_disk(), "protect": {"enabled": False}}
        self.k.files["config"] = self.k.cfg = cfg
        st = self.ask({"op": "status"})
        self.assertEqual((st["dest_held"], sorted(st["dest_return"])),
                         ([], ["ai.openai", "export.ops.url", "notify.telegram_bot_token"]))
        self.k._dest_take()
        self.assertEqual(len(self.k.dest_box), 3)                          # aún no están en secrets.json
        self.put(openai=OPENAI)
        self.k._dest_take()
        self.assertEqual(sorted(self.k.dest_box), ["export.ops.url", "notify.telegram_bot_token"])


if __name__ == "__main__":
    unittest.main()
