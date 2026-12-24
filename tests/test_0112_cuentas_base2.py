"""0.1.2 · la base de lo que una orden escribe, segunda revisión (K1, K2, K4, K5 y las observaciones): un fichero que
cambia mientras la orden trabaja (mismos datos, otros bytes) no la bloquea en silencio; los avales van antes de la primera
escritura; el guardián no adopta en la configuración lo que pide cuenta; dos órdenes a la vez no dan un aviso falso; la
base va atada a cada lectura; sin gate no se escribe; `arx protect revert` vuelve a lo que el gate reconoce; y la firma
del vigilante lleva el ctime. Son las pruebas de concepto de la revisión, al revés.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
NEW = "una clave nueva y bien larga"


class _Logged(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")


class K1TheFileChangesWhileTheCommandWorks(_Logged):
    def test_same_data_in_other_bytes_does_not_block_it_and_is_recorded(self):
        path, real = accounts._path(), accounts.hash_pw

        def touched(pw, n=None):
            path.write_bytes(path.read_bytes() + b"\n")      # a mano, entre la lectura y la escritura de la orden
            return real(pw, n)
        for _ in range(3):
            with mock.patch.object(accounts, "hash_pw", touched):
                self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertTrue(accounts.verify_pw(NEW, self.k.accts["accounts"]["mperez"]["pw"]))
        told = [e for e in self.tampered() if e.get("under_lock")]
        self.assertEqual(len(told), 1)                      # anotado, con tope de frecuencia

    def test_other_data_while_it_works_does_not_travel_and_is_recorded(self):
        real, perms = accounts.hash_pw, list(self.k.accts["accounts"]["luis"]["perms"])

        def changed(pw, n=None):
            self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
            return real(pw, n)
        with mock.patch.object(accounts, "hash_pw", changed):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertTrue(accounts.verify_pw(NEW, self.k.accts["accounts"]["mperez"]["pw"]))
        self.assertEqual(self.k.accts["accounts"]["luis"]["perms"], perms)
        self.assertEqual(accounts.load()["accounts"]["luis"]["perms"], perms)   # la orden escribió sobre lo que leyó
        self.assertTrue([e for e in self.tampered() if e.get("under_lock")])


class K2EveryVouchBeforeTheFirstWrite(_Logged):
    def test_a_refused_recovery_leaves_no_secret_behind(self):
        before = (config.load_secrets().get("accounts_totp") or {}).get("mperez")
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        with self.assertRaises(accounts.BaseRefused):
            accounts.recover("mperez", " ".join(self.seed), NEW)
        self.assertEqual((config.load_secrets().get("accounts_totp") or {}).get("mperez"), before)


class K4WhatTheGuardianWrites(_Gate):
    def test_a_change_by_hand_in_the_configuration_does_not_travel_with_its_write(self):
        self.start()
        self.watch()
        path = config.config_path()
        old = json.loads(path.read_text())
        mine = {**old, "protect": {**(old.get("protect") or {}), "enabled": False}}
        path.write_text(json.dumps(mine))
        self.watch()
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            cfg = config.load_config_disk()
            cfg.setdefault("telemetry", {})["consent"] = "no"
            config.save_config(cfg)
            r = accounts.announce("config") or {}
        self.assertFalse(r.get("ok"))
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue(self.tampered())
        self.assertIsNot((self.k.files["config"].get("protect") or {}).get("enabled"), False)


class K5TwoCommandsAtOnce(_Logged):
    def test_the_second_waits_for_the_first_to_be_taken(self):
        got, real = {}, accounts._took

        def second():
            with config.locked("accounts"):                  # otra orden: espera el cerrojo
                d = accounts.load()
                _sha, pristine = accounts._BASE[("accounts", id(d))]
                got["r"] = self.ask({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"],
                                     "content": pristine})

        def took(names):
            got["t"] = threading.Thread(target=second)
            got["t"].start()
            time.sleep(0.2)
            return real(names)
        with mock.patch.object(accounts, "_took", took):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        got["t"].join(5)
        self.assertTrue(got["r"]["same"])
        self.assertEqual(self.tampered(), [])

    def test_every_announcement_of_accounts_is_made_holding_the_lock(self):
        seen = []
        real = accounts.announce

        def watch(file, *a, **k):
            if file == "accounts":
                seen.append(any(n == "accounts" for (_d, n) in config._held_locks()))
            return real(file, *a, **k)
        with mock.patch.object(accounts, "announce", watch):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertTrue(seen and all(seen))


class TheBaseIsThatRead(_Logged):
    def test_a_write_from_an_earlier_read_is_checked_against_that_read(self):
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        with config.locked("accounts"):
            d1 = accounts.load()                              # leída con el cambio a mano
            self.by_hand(lambda d: d["accounts"]["luis"].update(perms=self.k.accts["accounts"]["luis"]["perms"]))
            accounts.load()                                   # otra lectura, ya limpia
            with self.assertRaises(accounts.BaseRefused):
                accounts._save(d1)
        self.assertNotEqual(self.k.accts["accounts"]["luis"].get("perms"), ["read"])

    def test_without_an_answer_from_the_gate_nothing_is_written(self):
        before = accounts._path().read_bytes()
        real = accounts._ask_gate
        with mock.patch.object(accounts, "_ask_gate",
                               lambda req, timeout=20.0: None if req.get("op") == "base" else real(req, timeout)), \
                self.assertRaises(accounts.BaseRefused) as ctx:
            accounts.passwd("mperez", NEW)
        self.assertIn("gate", str(ctx.exception))
        self.assertEqual(accounts._path().read_bytes(), before)


class PuttingItBack(_Logged):
    def test_revert_puts_back_what_the_gate_holds_and_commands_work_again(self):
        held = self.k.accts["accounts"]["luis"].get("perms")
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        with self.assertRaises(accounts.BaseRefused):
            accounts.passwd("mperez", NEW)
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), \
                mock.patch("sys.stdout", new_callable=__import__("io").StringIO):
            self.assertEqual(selfprotect.revert_cmd(ask=lambda p: "s"), 0)
        self.assertEqual(accounts.load()["accounts"]["luis"].get("perms"), held)
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(accounts.passwd("mperez", NEW)[0])


class TheWatchSignature(unittest.TestCase):
    def test_it_carries_the_ctime(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            p = config.state_dir() / "mode.json"
            p.write_text('{"mode": "protect"}')
            st = os.stat(p)
            before = selfprotect._watch_sig("mode")
            time.sleep(0.01)
            with open(p, "r+") as f:                         # el mismo tamaño, en el sitio
                f.write('{"mode": "observ"}'[:len('{"mode": "protect"}')].ljust(len('{"mode": "protect"}')))
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))    # y la fecha de antes
            self.assertNotEqual(selfprotect._watch_sig("mode"), before)


if __name__ == "__main__":
    unittest.main()
