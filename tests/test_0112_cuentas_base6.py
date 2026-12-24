"""0.1.2 · la base de lo que una orden escribe, sexta revisión (Y1-Y3 y las observaciones): con el cerrojo de otro, lo
que solo endurece se escribe igual y lo que afloja espera (la orden lo dice; el guardián lo reintenta); el gate no toma
un anuncio que ya no corresponde al disco, así que el orden de dos escritores no importa; un fichero que no se lee al
arrancar nunca es la foto (se lee de él lo más estricto) y Arx no escribe uno así; el gate, el guardián y la CLI leen
config, modo, pausa y cuentas con el mismo cargador estricto y con tope; y revert rehace lo que no cabe desde la foto.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import inspect  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import config_cli, gate, remote, selfprotect, telegram  # noqa: E402
from _cuentas_fake import KEY, TestKey, _Gate  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
JUNK = [[] for _ in range(250000)]            # unos 750 KiB de valores pequeños: más que el tope de config.json
BIG_JUNK = [[] for _ in range(720000)]        # unos 2 MiB: más de lo que ocupa en memoria lo que Arx lee


def pad(path, extra=None, junk=None) -> int:
    """Un fichero de Arx rellenado a mano (lo demás, como estaba)."""
    d = json.loads(path.read_text())
    d.update(extra or {})
    d["x"] = JUNK if junk is None else junk
    path.write_text(json.dumps(d))
    return path.stat().st_size


class _Held:
    """Otro proceso de Arx con el cerrojo `name` tomado mientras dura el bloque."""

    def __init__(self, name):
        self.name, self.got, self.release = name, threading.Event(), threading.Event()

    def __enter__(self):
        def hold():
            with config.locked(self.name):
                self.got.set()
                self.release.wait(20)
        self.t = threading.Thread(target=hold, daemon=True)
        self.t.start()
        assert self.got.wait(5)
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.t.join(5)


class _Revert(_Gate):
    def revert(self):
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=lambda prompt: "s")
        return rc, out.getvalue()


class Y1WithTheLockOfAnother(_Gate):
    def test_observe_waits_for_the_next_round_and_is_announced_holding_the_lock(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        held, real = [], accounts._ask_gate

        def ask(req, timeout=20.0):
            if req.get("op") == "wrote" and req.get("file") == "mode":
                held.append(sorted(n for (_d, n) in config._held_locks()))
            return real(req, timeout)
        with mock.patch.object(telegram, "MODE_LOCK_WAIT_S", 0.2), mock.patch.object(accounts, "_ask_gate", ask):
            with _Held("mode"):
                self.assertEqual(telegram.set_mode("observe"), "pending")
                self.assertFalse(telegram._mode_path().exists())          # no se escribió sin el cerrojo
            telegram.retry_pending_mode()                                 # la vuelta siguiente del guardián
        self.assertEqual(json.loads(telegram._mode_path().read_text())["mode"], "observe")
        self.assertTrue(held and all("mode" in h for h in held))
        self.assertEqual(self.k.files["mode"].get("mode"), "observe")
        self.assertNotIn("mode", telegram._PENDING)

    def test_protect_is_written_anyway(self):
        self.start()
        with mock.patch.object(telegram, "MODE_LOCK_WAIT_S", 0.2), _Held("mode"):
            self.assertEqual(telegram.set_mode("protect"), "ok")
        self.assertEqual(json.loads(telegram._mode_path().read_text())["mode"], "protect")

    def test_a_configuration_that_loosens_says_so_and_writes_nothing(self):
        self.start()
        before = config.config_path().read_bytes()
        with mock.patch.object(config, "WRITE_LOCK_WAIT_S", 0.2), _Held("config"):
            with self.assertRaises(config.LockTimeout) as ctx:
                config.save_config({**config.load_config_disk(), "protect": {"enabled": False}})
            config.save_config({**config.load_config_disk(), "lang": "es"})   # lo que no pide cuenta, sí
        self.assertIn("config.json", str(ctx.exception))
        self.assertNotEqual(config.config_path().read_bytes(), before)
        self.assertIsNot((config.load_config().get("protect") or {}).get("enabled"), False)

    def test_the_command_says_it_too(self):
        with mock.patch.object(config, "WRITE_LOCK_WAIT_S", 0.2), _Held("config"):
            ok, why = config_cli.change("flood.enabled", "false", word_ok=lambda: True)
        self.assertFalse(ok)
        self.assertIn("otro proceso de Arx", why)


class Y1TheOrderOfTwoWritersNoLongerMatters(_Gate):
    def test_an_older_announcement_that_loosens_and_arrives_later_is_not_taken(self):
        self.start()
        p = telegram._mode_path()
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        held = []
        with mock.patch.object(accounts, "_ask_gate", lambda req, timeout=20.0: held.append(req)):
            config.write_json(p, {"mode": "observe"})
            accounts.announce("mode")                                  # sale, pero aún no se atiende
        with self.as_guardian():
            config.write_json(p, {"mode": "protect"})
            self.assertTrue(accounts.announce("mode")["ok"])           # después, «proteger»
        r = self.ask(held[-1])                                         # ahora, el anterior
        self.assertEqual((r.get("ok"), r.get("why")), (False, "stale"))
        self.assertEqual(self.k.files["mode"], {"mode": "protect"})
        self.assertTrue(self.ask({"op": "attest", "file": "mode"})["same"])
        self.watch()
        self.watch(after=GRACE)
        self.assertEqual([e for e in self.tampered() if e.get("file") == "mode"], [])

    def test_in_either_order_the_gate_ends_with_what_is_on_disk(self):
        for first_late in (False, True):
            with self.subTest(first_late=first_late):
                self.start()
                p = config.state_dir() / "pause.json"
                self.assertEqual(self.login("mperez", KEY, "maintain", "pause 10m"), "mperez")
                reqs = []
                with mock.patch.object(accounts, "_ask_gate", lambda req, timeout=20.0: reqs.append(req)):
                    config.write_json(p, {"at": 1.0, "until": 9e9, "by": "a", "reason": "uno"})
                    accounts.announce("pause")
                    config.write_json(p, {"at": 2.0, "until": 9e9, "by": "b", "reason": "dos"})
                    accounts.announce("pause")
                for req in (reversed(reqs) if first_late else reqs):
                    self.ask(req)
                self.assertEqual(self.k.files["pause"]["reason"], "dos")
                self.assertTrue(self.ask({"op": "attest", "file": "pause"})["same"])
                os.unlink(p)

    def test_a_command_whose_change_did_not_stay_says_it(self):
        accounts._see_gate()
        with mock.patch.object(accounts, "announce", lambda key, *a, **k: {"ok": False, "why": "stale"}):
            ok, why = config_cli.change("flood.enabled", "false", word_ok=lambda: True)
        self.assertFalse(ok)
        self.assertIn("volvió a cambiar", why)


class Y2WhatCannotBeReadAtStartIsNeverThePhoto(_Revert):
    def test_a_padded_configuration_at_start_is_unknown_and_read_strictly(self):
        cfg = config.load_config_disk()
        config.save_config({**cfg, "accounts": {**(cfg.get("accounts") or {}), "require_key": False}})
        size = pad(config.config_path())
        self.assertGreater(size, selfprotect.WATCH_CAPS["config.json"])
        self.start()                                                  # el gate arranca con él
        self.assertEqual(self.k.files["config"], selfprotect.UNKNOWN)
        self.assertTrue(self.k._require_key())                        # lo más estricto
        self.assertTrue(self.k._tpm_strict())
        self.watch()
        self.watch(after=GRACE)
        told = [e for e in self.tampered() if e.get("file") == "config"]
        self.assertEqual(len(told), 1)
        self.assertEqual(told[0].get("too_large"), size)
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])
        plan = selfprotect._revert_plan({"accounts": self.k.accts["accounts"], "doc": self.k.accts["doc"],
                                         "files": {k: self.k.files.get(k) for k in ("config", "mode", "pause", "remote")}})
        self.assertEqual(plan["unknown"], ["config.json"])           # nada avalado que reponer: se dice, no se escribe
        self.assertNotIn("config", plan["files"])

    def test_accounts_that_cannot_be_read_at_start_are_not_none(self):
        pad(accounts._path(), junk=BIG_JUNK)
        self.start()
        self.assertEqual(self.k.accts["accounts"], {})
        self.assertIsNotNone(self.k.accts_unknown)
        self.assertTrue([e for e in self.k.events if e["action"] == "self_state_tampered"
                         and e.get("file") == "accounts" and e.get("too_large")])
        snap = {"accounts": {"x": {"role": "superadmin"}}, "secrets": {}, "doc": {}}
        self.assertEqual(self.k._first_accounts(snap, None).get("why"), "unknown")   # no toma las primeras
        self.assertEqual(self.k._adopt_accounts("", None).get("why"), "unknown")
        self.k._persist_auth()
        self.assertTrue(accounts.governs_mark())                      # sigue diciendo que se gobierna con cuentas

    def test_arx_does_not_write_what_it_would_not_read(self):
        for path in (config.config_path(), accounts._path(), config.state_dir() / "mode.json"):
            with self.subTest(file=path.name), self.assertRaises(OSError) as ctx:
                config.write_json(path, {"x": "x" * (config.STRICT_CAPS[path.name] + 1)})
            self.assertEqual(ctx.exception.errno, errno.EFBIG)


class Y3TheGateReadsWithItsCapEverywhere(_Gate):
    def test_the_loop_and_the_start_of_the_gate_use_the_strict_loader(self):
        src = inspect.getsource(gate._run_service) + inspect.getsource(gate._verifier_only)
        self.assertNotIn("config.load_config()", src)
        self.assertIn("gate_config", src)                              # al arrancar: la avalada, con tope
        self.assertIn("config_in_force", src)                          # en el bucle: la avalada (W4)
        with mock.patch.object(config, "load_config", lambda: self.fail("load_config in the gate")), \
                mock.patch.object(accounts, "load", lambda: self.fail("accounts.load in the gate")):
            self.start()                                              # Keeper: sus lecturas, también con el cargador
            self.watch()

    def test_a_padded_configuration_is_not_parsed_by_the_gate(self):
        pad(config.config_path())
        seen, real = [], config.loads_strict

        def loads(text):
            seen.append(len(text))
            return real(text)
        with mock.patch.object(config, "loads_strict", loads):
            self.assertEqual(selfprotect.read_config_capped(), {})
        self.assertLessEqual(max(seen or [0]), selfprotect.WATCH_CAPS["config.json"])


class TheGuardianAndTheCommandReadAlikeAndWithTheCap(_Gate):
    def test_a_padded_configuration_is_rejected_by_the_guardian_without_parsing_it(self):
        pad(config.config_path())
        config.take_corrupt_events()
        seen, real = [], config.loads_strict

        def loads(text):
            seen.append(len(text))
            return real(text)
        with mock.patch.object(config, "loads_strict", loads):
            got = config.load_config()                                # el guardián y la CLI
        self.assertNotIn("x", got)
        self.assertLessEqual(max(seen or [0]), config.STRICT_CAPS["config.json"])
        self.assertTrue([e for e in config.take_corrupt_events() if e["path"].endswith("config.json")])

    def test_a_repeated_key_is_rejected_by_the_three(self):
        self.start()
        self.watch()
        p = config.config_path()
        good = p.read_text()
        p.write_text(good[:-1] + ', "lang": "es", "lang": "en"}')
        self.assertEqual(selfprotect.read_watched("config"), {"unreadable": True})   # el gate
        config.take_corrupt_events()
        got = config.load_config()                                    # el guardián y la CLI: el mismo cargador
        self.assertNotEqual(got.get("lang"), "en")
        self.assertTrue([e for e in config.take_corrupt_events() if e["path"].endswith("config.json")])

    def test_an_overlong_number_is_rejected_by_the_three(self):
        self.start()
        p = config.state_dir() / "mode.json"
        p.write_text('{"mode": "observe", "at": ' + "1" * 100 + "}")
        self.assertEqual(selfprotect.read_watched("mode"), {"unreadable": True})
        self.assertEqual(config.read_json(p, {}), {})
        self.assertFalse(telegram.effective_enforce(True) is False)  # el guardián no obedece ese «observar»


class TheRemedyOfWhatGrewTooLarge(_Revert):
    def test_revert_rewrites_the_configuration_from_the_photo(self):
        self.start()
        self.watch()
        before = self.k.files["config"]
        pad(config.config_path())
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue([e for e in self.tampered() if e.get("file") == "config" and e.get("too_large")])
        rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertEqual(selfprotect.read_watched("config"), before)
        self.assertTrue(self.ask({"op": "attest", "file": "config"})["same"])

    def test_revert_rewrites_the_devices_from_the_photo(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        with mock.patch.object(remote, "_write_keys", lambda d: None):
            ok, did = remote.add_device("portátil", TestKey("uno").line, account="mperez")
        self.assertTrue(ok, did)
        self.watch()
        pad(config.config_dir() / "remote.json")
        with mock.patch.object(remote, "_write_keys", lambda d: None):
            rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(config.read_strict(config.config_dir() / "remote.json")["devices"]), [did])
        self.assertTrue(self.ask({"op": "attest", "file": "remote"})["same"])


if __name__ == "__main__":
    unittest.main()
