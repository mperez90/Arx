"""0.1.2 · pista «cuentas» · con el disco lleno, lo de un solo uso y el conteo de fallos fallan CERRADOS.

Lo encontró un revisor de la rama de robustez: cuando write_json no podía escribir (ENOSPC), el contador de códigos
usados y los fallos no llegaban al disco; el mismo código TOTP valía una y otra vez y veinte fallos no bloqueaban la
cuenta. Aquí el disco lleno se simula de verdad: os.replace (el último paso de cada escritura atómica) lanza ENOSPC.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, throttle, totp  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.console import cli as ccli  # noqa: E402
from arx.console import relay  # noqa: E402
from arx.modules import confirm, response, telegram  # noqa: E402

KEY = "una frase larga de verdad"
T0 = 1_800_000_000.0


def code_at(secret, t):
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


@contextlib.contextmanager
def disk_full():
    """Ninguna escritura atómica termina: os.replace dice ENOSPC (lo que ve write_json con el disco lleno)."""
    def no_space(*_a, **_k):
        raise OSError(errno.ENOSPC, "No space left on device")
    with mock.patch.object(config.os, "replace", no_space):
        config._last_written.clear()
        yield
    config._last_written.clear()


class _Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)
        for box in (accounts._MEM, telegram._MEM):
            saved = {k: (dict(v) if isinstance(v, dict) else v) for k, v in box.items()}
            self.addCleanup(lambda b=box, s=saved: (b.clear(), b.update(s)))
        accounts._MEM.update(counters={}, fails={}, nonces={})
        telegram._MEM.update(counter={}, fails={})
        self.records = []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: None),
                  mock.patch.object(response, "record", lambda e: None)):
            p.start()
            self.addCleanup(p.stop)


class AccountCodes(_Base):
    def setUp(self):
        super().setUp()
        ok, why, self.secret, _ = accounts.init_superadmin("mperez", "M", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code("mperez", code_at(self.secret, T0 - 600), T0 - 600))

    def test_the_same_code_twice_the_second_is_refused(self):
        code = code_at(self.secret, T0)
        with disk_full():
            first = accounts.check_code("mperez", code, T0)
            second = accounts.check_code("mperez", code, T0 + 1)
        self.assertIsNotNone(first, "su uso no quedó apuntado: no vale (falla cerrado)")
        self.assertIn("disco", first)
        self.assertIsNotNone(second)
        self.assertIn("accounts_unsaved", self.records)

    def test_and_another_process_that_reads_the_disk_does_not_get_it_either(self):
        """El disco se queda como estaba; quien lo lea después tampoco acepta ese código (lo rechazó el primero)."""
        code = code_at(self.secret, T0)
        with disk_full():
            accounts.check_code("mperez", code, T0)
        accounts._MEM["counters"].clear()                 # otro proceso: sin la memoria de este
        self.assertIsNone(accounts.check_code("mperez", code, T0 + 1),
                          "el código nunca se dio por bueno, así que no se usó: vale una vez, cuando se puede apuntar")
        self.assertIsNotNone(accounts.check_code("mperez", code, T0 + 2))

    def test_failures_still_make_it_wait(self):
        with disk_full():
            for i in range(throttle.FREE + 1):
                accounts.check_code("mperez", "000000", T0 + i, channel="telegram")
            self.assertIn("espera", accounts.check_code("mperez", code_at(self.secret, T0 + 10), T0 + 10,
                                                        channel="telegram"))

    def test_n_failures_reach_the_30_day_cap(self):
        t = T0
        with disk_full():
            for _ in range(throttle.WINDOW_MAX):
                accounts.check_code("mperez", "000000", t, channel="telegram")
                t += throttle.CAP_S + 1
            self.assertIn("cerrado", accounts.check_code("mperez", code_at(self.secret, t), t, channel="telegram"))

    def test_wrong_keys_count_too(self):
        with disk_full():
            for i in range(throttle.FREE + 1):
                accounts.authenticate("mperez", "no es la clave de verdad", "000000", now=T0 + i)
            self.assertIn("espera", accounts.authenticate("mperez", KEY, code_at(self.secret, T0 + 5), now=T0 + 5))

    def test_with_room_again_it_works(self):
        with disk_full():
            accounts.check_code("mperez", code_at(self.secret, T0), T0)
        self.assertIsNone(accounts.check_code("mperez", code_at(self.secret, T0 + 60), T0 + 60))


class SignedChallenges(_Base):
    def test_a_challenge_whose_use_cannot_be_recorded_does_not_open(self):
        sys.path.insert(0, os.path.dirname(__file__))
        from test_0112_cuentas_llaves import TestKey
        ok, why, _secret, _ = accounts.init_superadmin("mperez", "M", KEY)
        k = TestKey("portatil")
        self.assertTrue(accounts.key_add("mperez", k.line)[0])
        ch = accounts.challenge("mperez", "maintain", "protect unlock", T0)
        sig = k.sign(ch["text"])
        with disk_full():
            self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=sig, challenge=ch,
                                                       perm="maintain"))
            self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=sig, challenge=ch,
                                                       perm="maintain"))


class TelegramWithoutAccounts(_Base):
    """El código del servidor (sin cuentas): el TOTP de telegram.py."""

    def setUp(self):
        super().setUp()
        self.secret = totp.new_secret()
        config.save_secrets({"telegram_bot_token": "x", "telegram_totp": self.secret})

    def test_the_same_code_twice_the_second_is_refused(self):
        code = code_at(self.secret, T0)
        with disk_full():
            self.assertIsNotNone(telegram._check_code(code, T0))
            self.assertIsNotNone(telegram._check_code(code, T0 + 1))

    def test_failures_make_it_wait(self):
        with disk_full():
            for i in range(throttle.FREE + 1):
                telegram._check_code("000000", T0 + i)
            self.assertIn("min", telegram._check_code(code_at(self.secret, T0 + 5), T0 + 5))

    def test_the_bot_loop_survives(self):
        """Un mensaje y un botón con el disco lleno: se contesta (o se calla) y la ronda sigue."""
        cfg = {"notify": {"telegram_interactive": True, "telegram_chat_id": "1"}}
        sent = []

        def post(url, payload, timeout=15):
            if url.endswith("/getUpdates"):
                return {"result": [{"update_id": 7, "message": {"chat": {"id": 1, "type": "private"},
                                                                "text": "/unlock ana 123456"}},
                                   {"update_id": 8, "callback_query": {"id": "q", "data": "a:x",
                                                                       "message": {"chat": {"id": 1, "type": "private"}}}}]}
            sent.append(payload)
            return {"ok": True}
        with disk_full():
            with self.assertRaises(OSError):
                telegram.poll_once(cfg, post, T0)       # el desplazamiento no se puede apuntar: no se actúa
        telegram._save({"offset": 0})
        with mock.patch.object(telegram, "_save", lambda st: (_ for _ in ()).throw(OSError(errno.ENOSPC, "lleno"))
                               if st.get("last_counter") else None):
            self.assertEqual(telegram.poll_once(cfg, post, T0), 2, "el mensaje y el botón, contestados")
        self.assertTrue(sent)


class TheConsoleScreen(_Base):
    def setUp(self):
        super().setUp()
        d = Path(self.tmp) / "w"
        self.cfg, _ = ccli.ensure(d)
        self.clock = lambda: T0
        self.a = cauth.Auth(d, now_fn=self.clock)
        self.a.set_password("la clave larga de la consola")

    def test_the_same_code_twice_the_second_is_refused(self):
        code = code_at(self.cfg["totp"], T0)
        with disk_full():
            self.assertEqual(self.a.login_password("la clave larga de la consola", code), "store")
            self.assertEqual(self.a.login_password("la clave larga de la consola", code, ip="198.51.100.7"), "bad")

    def test_failures_make_that_address_wait(self):
        with disk_full():
            for _ in range(throttle.FREE + 1):
                self.a.login_password("la clave larga de la consola", "000000", ip="203.0.113.5")
            self.assertEqual(self.a.login_password("la clave larga de la consola", code_at(self.cfg["totp"], T0),
                                                   ip="203.0.113.5"), "wait")


class TheConsoleRelay(_Base):
    URL = "https://consola.example:8445"

    def test_an_action_that_cannot_be_recorded_is_refused_and_the_rest_go_on(self):
        ok, why, secret, _ = accounts.init_superadmin("mperez", "M", KEY)
        accounts.add("mperez", "con-ops", "C", "subadmin", ["read", "operate", "decide"], "otra frase bien larga y distinta")
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["con-ops"]["status"] = "active"
            accounts._save(d)
        self.assertTrue(accounts.bind_channel("console", "con-ops")[0])
        cfg = {"console": {"actions_from": [self.URL]}}
        blocked = []
        with mock.patch.object(response, "block_source", lambda ip, by: blocked.append(ip) or (True, "ok")), \
                mock.patch.object(confirm, "_notify", lambda *a, **k: None), disk_full():
            res = relay.handle(self.URL, [{"id": "0" * 16, "action": "undo", "ref": "203.0.113.9"},
                                          {"id": "1" * 16, "action": "block", "ref": "203.0.113.7"}], cfg)
        self.assertEqual([r["ok"] for r in res], [False, True], res)
        self.assertEqual(blocked, ["203.0.113.7"], "endurecer sigue funcionando")


if __name__ == "__main__":
    unittest.main()
