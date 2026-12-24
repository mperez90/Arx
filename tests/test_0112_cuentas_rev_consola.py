"""0.1.2 · pista «cuentas» · revisión, bloque 8: la consola expuesta (C1, C2, C3, C5, S12, O11, O12).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, throttle, totp, webauthn  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.console import cli as ccli  # noqa: E402
from test_0112_cuentas_consola import CPW, ORIGIN, RP, TheScreen, code_for  # noqa: E402
from test_0112_cuentas_passkeys import FakeAuthenticator  # noqa: E402
from test_060_console import Base as ConsoleBase  # noqa: E402

T0 = 1_800_000_000.0


class _Auth(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        for x in ("s", "c"):
            (self.d / x).mkdir()
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        self.cfg, _ = ccli.ensure(self.d / "w")
        self.now = T0
        self.a = cauth.Auth(self.d / "w", now_fn=lambda: self.now)
        self.a.set_password(CPW)

    def code(self):
        self.now += totp.STEP_S
        return code_for(self.cfg["totp"], self.now)


class C1_UnicodeDigits(_Auth):
    def test_the_totp_check_wants_ascii_digits(self):
        secret = totp.new_secret()
        good = totp._code(base64.b32decode(secret), int(T0 // totp.STEP_S))
        wide = "".join(chr(0xFF10 + int(c)) for c in good)
        arabic = "".join(chr(0x0660 + int(c)) for c in good)
        self.assertIsNotNone(totp.counter_for(good, secret, T0))
        for bad in (wide, arabic, good + "\n", " " + good):
            self.assertIsNone(totp.counter_for(bad, secret, T0), repr(bad))

    def test_a_malformed_code_counts_and_costs_no_scrypt(self):
        with mock.patch.object(accounts, "verify_pw", side_effect=AssertionError("scrypt")):
            for _ in range(throttle.FREE + 1):
                self.assertEqual(self.a.login_password(CPW, "１２３４５６", ip="203.0.113.9"), "bad")
        self.assertGreater(self.a.wait_for("203.0.113.9"), 0)


class C3_TotpFirstAndScryptOutsideTheLock(_Auth):
    def test_a_wrong_code_costs_no_scrypt(self):
        with mock.patch.object(accounts, "verify_pw", side_effect=AssertionError("scrypt")):
            self.assertEqual(self.a.login_password(CPW, "000000", ip="203.0.113.9"), "bad")

    def test_a_slow_scrypt_does_not_freeze_the_sessions(self):
        token, _ = self.a.login_password(CPW, self.code())
        real = accounts.verify_pw

        def slow(pw, stored):
            time.sleep(0.8)
            return real(pw, stored)
        with mock.patch.object(accounts, "verify_pw", slow):
            t = threading.Thread(target=lambda: self.a.login_password("otra clave larga mala", self.code(), ip="x"))
            t.start()
            time.sleep(0.1)
            t0 = time.monotonic()
            self.assertIsNotNone(self.a.session(token))
            elapsed = time.monotonic() - t0
            t.join(5)
        self.assertLess(elapsed, 0.4)


class C2_PasskeyChallengesPerAddress(_Auth):
    def enroll(self):
        key = FakeAuthenticator(rp_id=RP, origin=ORIGIN)
        code = self.a.enroll_code()
        made = key.create(self.a.enroll_begin(code, "192.0.2.1", RP)["challenge"])
        self.assertIsInstance(self.a.enroll_finish(code, made, "192.0.2.1", "", {ORIGIN}, RP), tuple)
        return key

    def test_one_address_cannot_empty_the_table(self):
        key = self.enroll()
        mine = self.a.begin("192.0.2.1", RP)
        for _ in range(200):
            self.a.begin("203.0.113.66", RP)
        r = self.a.login_passkey(key.get(mine["challenge"]), "192.0.2.1", "", {ORIGIN}, RP)
        self.assertIsInstance(r, tuple, r)

    def test_begin_is_limited_per_address(self):
        self.enroll()
        got = [self.a.begin("203.0.113.66", RP) for _ in range(40)]
        self.assertIn("wait", got)

    def test_an_unknown_challenge_is_no_failure_of_whoever_brings_it(self):
        key = self.enroll()
        for _ in range(10):
            self.assertEqual(self.a.login_passkey(key.get(webauthn.b64u(os.urandom(32))), "192.0.2.1", "", {ORIGIN}, RP),
                             "challenge")
        self.assertEqual(self.a.wait_for("192.0.2.1"), 0)

    def test_another_name_is_said(self):
        self.enroll()
        self.assertEqual(self.a.begin("192.0.2.1", "consola.example"), "other_name")


class S12_LoopbackAndPrefixes(_Auth):
    def test_failures_from_the_ssh_tunnel_do_not_count_toward_the_global_cap(self):
        with mock.patch.object(throttle, "WINDOW_MAX", 5):
            for i in range(8):
                self.now += throttle.CAP_S + 1
                self.a.login_password(CPW, "000000", ip="127.0.0.1", local=True)
            self.assertFalse(self.a.password_closed())

    def test_the_global_cap_brakes_instead_of_closing_and_the_tunnel_still_gets_in(self):
        with mock.patch.object(throttle, "WINDOW_MAX", 5):
            for i in range(5):
                self.a.login_password(CPW, "000000", ip=f"198.51.100.{i}")
            self.assertEqual(self.a.login_password(CPW, self.code(), ip="198.51.100.77"), "closed")
            self.assertIsInstance(self.a.login_password(CPW, self.code(), ip="127.0.0.1", local=True), tuple)
            self.now += throttle.CAP_S + 1
            self.assertIsInstance(self.a.login_password(CPW, self.code(), ip="198.51.100.77"), tuple,
                                  "frena: un intento cada 15 min desde fuera, no cerrado para siempre")

    def test_one_ipv6_prefix_is_one_address(self):
        for i in range(throttle.FREE + 1):
            self.a.login_password(CPW, "000000", ip=f"2001:db8:1:2::{i + 1}")
        self.assertGreater(self.a.wait_for("2001:db8:1:2::ff"), 0)
        self.assertEqual(self.a.wait_for("2001:db8:1:3::1"), 0)


class C5_WebauthnRaisesOnlyBad(unittest.TestCase):
    def test_odd_types_in_client_data_are_bad_not_type_error(self):
        key = FakeAuthenticator(rp_id=RP, origin=ORIGIN)
        made = key.create(b"c" * 32)
        cred = webauthn.verify_registration(webauthn.unb64u(made["clientDataJSON"]),
                                            webauthn.unb64u(made["attestationObject"]), b"c" * 32, {ORIGIN}, RP)
        got = key.get(b"d" * 32)
        for change in ({"origin": [ORIGIN]}, {"origin": {"a": 1}}, {"challenge": "ñ" * 43}, {"challenge": 7}):
            client = json.loads(webauthn.unb64u(got["clientDataJSON"]))
            client.update(change)
            with self.assertRaises(webauthn.Bad, msg=str(change)):
                webauthn.verify_assertion(cred, json.dumps(client).encode(), webauthn.unb64u(got["authenticatorData"]),
                                          webauthn.unb64u(got["signature"]), b"d" * 32, {ORIGIN}, RP)

    def test_csrf_with_odd_input(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        a = cauth.Auth(Path(d))
        self.assertFalse(a.csrf_ok({"csrf": "abc"}, "ñ"))
        self.assertFalse(a.csrf_ok({"csrf": "abc"}, 7))


class S12_ANameFromOutsideMeansTls(TheScreen):
    def test_an_outside_host_without_https_is_refused(self):
        self.srv.console.hosts.add("consola.example")
        r, _raw = self.req("GET", "/api/session", headers={"Host": "consola.example"})
        self.assertEqual(r.status, 421)
        r, _raw = self.req("GET", "/api/session", headers={"Host": "consola.example", "X-Forwarded-Proto": "https"})
        self.assertEqual(r.status, 200)

    def test_its_cookie_is_secure_and_its_session_short(self):
        self.srv.console.hosts.add("consola.example")
        self.srv.console.origins.add("https://consola.example")
        self.a.set_password(CPW)
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": code_for(self.secret, time.time())},
                          headers={"Host": "consola.example", "X-Forwarded-Proto": "https",
                                   "Origin": "https://consola.example"})
        self.assertEqual(r.status, 200, raw)
        self.assertIn("Secure", r.getheader("Set-Cookie"))
        token = r.getheader("Set-Cookie").split(";")[0].split("=", 1)[1]
        self.assertTrue(self.a.session(token)["tls"])

    def test_a_proxy_that_sends_a_loopback_host_is_told(self):
        self.srv.console.behind_tls = True
        r, raw = self.req("GET", "/api/session", headers={"X-Forwarded-For": "203.0.113.4"})
        self.assertTrue(raw.get("proxy_host"))


class SN8_AFullTableSaysWait(_Auth):
    """Verificación S-N8: la tabla global de desafíos desalojaba a los demás; con muchas /64 (una /48 es gratis) se
    tumbaba la entrada con passkey. Y el código de alta moría tras 5 fallos desde cualquier dirección."""

    def test_with_the_table_full_a_new_one_waits_and_nobody_is_evicted(self):
        with mock.patch.object(cauth, "MAX_CHALLENGES", 3):
            for i in range(3):
                self.assertIsNotNone(self.a._challenge("get", f"2001:db8:{i}::/64"))
            before = dict(self.a._challenges)
            self.assertIsNone(self.a._challenge("get", "2001:db8:99::/64"))
            self.assertEqual(self.a._challenges, before)

    def test_begin_says_wait(self):
        key = FakeAuthenticator()
        code = self.a.enroll_code()
        made = key.create(self.a.enroll_begin(code, "192.0.2.1", RP)["challenge"])
        self.assertIsInstance(self.a.enroll_finish(code, made, "192.0.2.1", "", {ORIGIN}, RP), tuple)
        with mock.patch.object(self.a, "_challenge", lambda *a, **k: None):
            self.assertEqual(self.a.begin("192.0.2.7", RP), "wait")

    def test_wrong_enrollment_codes_count_per_address(self):
        code = self.a.enroll_code()
        for _ in range(6):
            self.a.enroll_begin("AAAA-BBBB-CCCC-DDDD", "198.51.100.9", RP)
            self.now += 120                                   # pasada la espera de esa dirección
        self.assertIsInstance(self.a.enroll_begin(code, "192.0.2.1", RP), dict, "el código sigue valiendo para otra")


class SN7_BehindTlsNothingIsLocal(TheScreen):
    """Verificación S-N7: un proxy que reescribe Host a 127.0.0.1 y no añade X-Forwarded-For (nginx por defecto) pasaba
    por «túnel local»: todos compartían «127.0.0.1», fuera del freno global, cookie sin Secure y sesión de 7 días."""

    def test_behind_tls_a_loopback_request_is_not_the_tunnel(self):
        self.srv.console.behind_tls = True
        seen = []
        real = self.a.login_password

        def spy(*a, **k):
            seen.append(a[4] if len(a) > 4 else k.get("local"))
            return real(*a, **k)
        with mock.patch.object(self.a, "login_password", spy):
            self.req("POST", "/api/login", {"password": CPW, "code": "000000"})
        self.assertEqual(seen, [False])


class LabConsole_ACodeFromTheScreenArrivesInTime(TheScreen):
    """Lab de la consola (0.1.2, VM Debian 13): «Confirmar» en la consola con el código de su cuenta llegaba al servidor
    en el latido siguiente (60 s por defecto, a veces dos) y el código ya había caducado: «wrong or already used code».
    Mientras alguien tiene la pantalla abierta, la consola le dice al servidor que vuelva pronto (10 s)."""

    def test_an_open_screen_is_noticed(self):
        from arx.modules import witness_server as ws
        self.assertIsNone(self.w.soon_hint())
        self.a.set_password(CPW)
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": code_for(self.secret, time.time())})
        self.assertEqual(r.status, 200, raw)
        token = r.getheader("Set-Cookie").split(";")[0].split("=", 1)[1]
        self.req("GET", "/api/fleet", headers={"Cookie": "arx_console=" + token})
        self.assertEqual(self.w.soon_hint(), ws.SOON_S)
        self.w.now = lambda: time.time() + ws.SCREEN_ACTIVE_S + 1      # nadie mira ya
        self.assertIsNone(self.w.soon_hint())

    def test_the_server_beats_sooner_while_the_console_asks(self):
        from arx.modules import witness
        witness._soon[0] = 0.0
        self.addCleanup(witness._soon.__setitem__, 0, 0.0)
        self.assertEqual(witness.next_interval(60, now=1000.0), 60)
        witness.heard_soon({"soon": 10}, now=1000.0)
        self.assertEqual(witness.next_interval(60, now=1005.0), 10)
        self.assertEqual(witness.next_interval(60, now=1000.0 + witness.SOON_WINDOW_S + 1), 60)
        witness.heard_soon({}, now=2000.0)
        self.assertEqual(witness.next_interval(60, now=2001.0), 60)
        witness.heard_soon({"soon": True}, now=3000.0)           # un booleano no es un número de segundos
        self.assertEqual(witness.next_interval(60, now=3001.0), 60)


class LabConsole_TheBeatHearsTheScreen(ConsoleBase):
    """De punta a punta, con el testigo de verdad (el transporte, sin red): la pantalla abierta llega al servidor en la
    respuesta a su latido, y solo de un testigo que es una consola."""

    def setUp(self):
        super().setUp()
        from arx.modules import witness
        self.witness = witness
        witness._soon[0] = 0.0
        self.addCleanup(witness._soon.__setitem__, 0, 0.0)

    def test_an_open_screen_makes_the_server_come_back_soon(self):
        self.pair()
        self.witness.beat_once()
        self.assertEqual(self.witness.next_interval(60), 60)          # nadie mira
        self.w.screen_seen()
        self.witness.beat_once()
        self.assertEqual(self.witness.next_interval(60), self.witness.SOON_EVERY_S)

    def test_a_witness_that_is_not_a_console_does_not_speed_the_beat(self):
        from arx import config
        self.pair()
        cfg = config.load_config_disk()
        for t in cfg["witness"]["targets"]:
            t["console"] = False
        config.save_config(cfg)
        self.w.screen_seen()
        self.witness.beat_once()
        self.assertEqual(self.witness.next_interval(60), 60)


class ON6_TheHostErrorSaysWhy(TheScreen):
    def test_421_comes_with_a_hint(self):
        self.srv.console.hosts.add("consola.example")
        r, raw = self.req("GET", "/api/session", headers={"Host": "consola.example"})
        self.assertEqual(r.status, 421)
        self.assertIn("X-Forwarded-Proto", raw.get("hint", ""))


if __name__ == "__main__":
    unittest.main()
