"""0.1.2 · pista «cuentas» · 01-M3 y 01-L6: a la pantalla de la consola ya no se entra con un solo código.

La auditoría: un TOTP de 6 dígitos como único factor (expuesta detrás de un proxy: ~40 % al año de acertarlo), un
bloqueo GLOBAL (cinco códigos malos de cualquiera dejaban fuera al operador), sesiones de 7 días y una API que decía sin
sesión cuánto bloqueo quedaba.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import http.client  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, throttle, totp, webauthn  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.console import cli as ccli  # noqa: E402
from arx.console import web  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402
from test_0112_cuentas_passkeys import FakeAuthenticator  # noqa: E402

CPW = "la clave larga de la consola"
RP, ORIGIN = "localhost", "http://localhost:8446"
IP = "203.0.113.5"


def code_for(secret, t):
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class _Console(unittest.TestCase):
    behind_tls = False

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
        self.secret = self.cfg["totp"]
        self.clock = Clock(time.time())
        self.a = cauth.Auth(self.d / "w", now_fn=self.clock, behind_tls=self.behind_tls)

    def code(self):
        self.clock.t += totp.STEP_S
        return code_for(self.secret, self.clock.t)

    def enroll(self, key=None, ip=IP, label="teléfono"):
        key = key or FakeAuthenticator(rp_id=RP, origin=ORIGIN)
        code = self.a.enroll_code()
        opts = self.a.enroll_begin(code, ip, RP)
        self.assertIsInstance(opts, dict, opts)
        made = key.create(opts["challenge"])
        out = self.a.enroll_finish(code, {**made, "label": label}, ip, "navegador", {ORIGIN}, RP)
        self.assertIsInstance(out, tuple, out)
        return key, code

    def passkey_login(self, key, ip=IP, origins=None, rp=RP, **kw):
        opts = self.a.begin(ip, rp)
        if not isinstance(opts, dict):
            return opts
        return self.a.login_passkey(key.get(opts["challenge"], **kw), ip, "navegador", origins or {ORIGIN}, rp)


class TheCodeAloneNoLongerOpens(_Console):
    def test_a_console_from_before_has_no_way_in_until_one_is_set(self):
        """Quien actualiza: su consola solo tenía el código. Ya no abre; la pantalla dice cómo dar de alta lo demás."""
        self.assertEqual(self.a.methods(), {"passkey": False, "password": False})
        self.assertEqual(self.a.login_password("", self.code()), "setup")
        self.assertEqual(self.a.begin(IP, RP), "setup")

    def test_the_key_and_the_code_together(self):
        self.assertIsNone(self.a.set_password(CPW))
        self.assertEqual(self.a.methods(), {"passkey": False, "password": True})
        self.assertEqual(self.a.login_password("", self.code()), "bad", "el código solo")
        self.assertEqual(self.a.login_password(CPW, "000000"), "bad", "la clave sola")
        self.assertEqual(self.a.login_password("otra clave larguísima", self.code()), "bad")
        good = self.code()
        token, csrf = self.a.login_password(CPW, good)
        self.assertEqual(self.a.session(token)["how"], "password")
        self.assertEqual(self.a.login_password(CPW, good), "bad", "un código, una vez")

    def test_a_good_code_with_a_wrong_key_is_not_spent(self):
        self.a.set_password(CPW)
        good = self.code()
        self.assertEqual(self.a.login_password("no es la clave, no", good), "bad")
        self.assertIsInstance(self.a.login_password(CPW, good, ip="198.51.100.7"), tuple)

    def test_the_key_is_stored_hashed_and_must_be_long(self):
        for weak in ("corta", "a" * 20, ""):
            self.assertEqual(self.a.set_password(weak), "weak")
        self.a.set_password(CPW)
        raw = (self.d / "w" / "console.json").read_text()
        self.assertNotIn(CPW, raw)
        self.assertEqual(json.loads(raw)["password"]["algo"], "scrypt")
        self.assertEqual(os.stat(self.d / "w" / "console.json").st_mode & 0o777, 0o600)


class Passkeys(_Console):
    def test_enrolled_with_a_one_time_code_and_then_it_signs_in(self):
        key, code = self.enroll()
        self.assertEqual(self.a.methods()["passkey"], True)
        stored = json.loads((self.d / "w" / "console.json").read_text())
        self.assertNotIn(key.secret.hex(), json.dumps(stored), "aquí solo queda la mitad pública")
        self.assertEqual(stored["passkeys"][0]["public"], key.public.hex())
        self.assertNotIn("enroll", stored, "el código de alta se gastó")
        token, _csrf = self.passkey_login(key)
        self.assertEqual(self.a.session(token)["how"], "passkey")
        self.assertEqual(self.a.enroll_begin(code, IP, RP), "bad", "un código de alta, una passkey")

    def test_the_enrollment_code_is_needed_and_dies_after_five_wrong_tries_or_15_minutes(self):
        """Verificación S-N8: cinco intentos POR DIRECCIÓN (antes, cinco desde cualquiera y moría para todos)."""
        code = self.a.enroll_code()
        for _ in range(5):
            self.assertEqual(self.a.enroll_begin("0000-0000-0000-0000", "198.51.100.1", RP), "bad")
            self.clock.t += 1000                              # pasada la espera de esa dirección
        self.assertEqual(self.a.enroll_begin(code, "198.51.100.1", RP), "bad", "cinco intentos y muere para ella")
        code = self.a.enroll_code()
        self.clock.t += cauth.ENROLL_TTL_S + 1
        self.assertEqual(self.a.enroll_begin(code, "192.0.2.10", RP), "bad")

    def test_a_passkey_without_pin_or_fingerprint_is_not_enrolled(self):
        code = self.a.enroll_code()
        key = FakeAuthenticator(rp_id=RP, origin=ORIGIN, uv=False)
        made = key.create(self.a.enroll_begin(code, IP, RP)["challenge"])
        self.assertEqual(self.a.enroll_finish(code, made, IP, "", {ORIGIN}, RP), "bad")
        self.assertEqual(self.a.passkeys(), [])

    def test_a_challenge_is_good_once_from_the_address_that_asked_and_for_two_minutes(self):
        key, _ = self.enroll()
        opts = self.a.begin(IP, RP)
        signed = key.get(opts["challenge"])
        self.assertEqual(self.a.login_passkey(signed, "198.51.100.7", "", {ORIGIN}, RP), "challenge", "otra dirección")
        self.assertEqual(self.a.login_passkey(signed, IP, "", {ORIGIN}, RP), "challenge", "ya se gastó al intentarlo")
        opts = self.a.begin(IP, RP)
        signed = key.get(opts["challenge"])
        self.clock.t += cauth.CHALLENGE_TTL_S + 1
        self.assertEqual(self.a.login_passkey(signed, IP, "", {ORIGIN}, RP), "challenge", "tarde")
        self.assertEqual(self.a.login_passkey(key.get(webauthn.b64u(b"x" * 32)), IP, "", {ORIGIN}, RP), "challenge",
                         "un desafío que no dimos")

    def test_a_signature_for_another_site_does_not_open_this_one(self):
        key, _ = self.enroll()
        phish = FakeAuthenticator(rp_id=RP, origin="http://localhost.evil.example:8446")
        phish.secret, phish.public, phish.cred_id = key.secret, key.public, key.cred_id
        self.assertEqual(self.passkey_login(phish), "bad")
        self.assertEqual(self.passkey_login(key, origins={"https://consola.example"}), "bad")
        self.assertEqual(self.a.begin(IP, "consola.example"), "other_name", "una passkey es de UN nombre")

    def test_a_cloned_key_is_refused(self):
        key = FakeAuthenticator(rp_id=RP, origin=ORIGIN)
        key.count = 10
        self.enroll(key)
        self.assertIsInstance(self.passkey_login(key), tuple)
        self.assertEqual(self.passkey_login(key, bump=False), "cloned")

    def test_listing_and_removing(self):
        self.enroll()
        self.assertEqual(len(self.a.passkeys()), 1)
        self.assertFalse(self.a.remove_passkey(5))
        self.assertTrue(self.a.remove_passkey(0))
        self.assertEqual(self.a.methods()["passkey"], False)


class WhoWaitsAndWhoDoesNot(_Console):
    def setUp(self):
        super().setUp()
        self.a.set_password(CPW)

    def test_failures_count_per_address_with_backoff(self):
        waits = []
        for _ in range(throttle.FREE + 4):
            self.clock.t += throttle.CAP_S + 1
            self.a.login_password(CPW, "000000", ip=IP)
            waits.append(self.a.wait_for(IP))
        self.assertEqual(waits[:throttle.FREE], [0] * throttle.FREE)
        self.assertTrue(waits[throttle.FREE] > 0 and waits[-1] > waits[throttle.FREE], waits)
        self.assertEqual(self.a.wait_for("198.51.100.7"), 0, "y nadie más espera por eso")

    def test_100_failures_in_30_days_close_the_key_and_code_and_a_passkey_still_gets_in(self):
        key, _ = self.enroll(ip="192.0.2.200")
        out = []
        for i in range(throttle.WINDOW_MAX + 3):            # un atacante repartido: cada intento, de otra dirección
            out.append(self.a.login_password(CPW, "000000", ip=f"198.51.{i // 250}.{i % 250}"))
        self.assertEqual(out[:throttle.WINDOW_MAX - 1], ["bad"] * (throttle.WINDOW_MAX - 1))
        self.assertEqual(out[throttle.WINDOW_MAX - 1], "closed_now", "el que la cierra: se avisa una vez")
        self.assertEqual(out[throttle.WINDOW_MAX:], ["closed"] * 3)
        self.assertTrue(self.a.password_closed())
        self.assertEqual(self.a.login_password(CPW, self.code(), ip="192.0.2.200"), "closed", "ni con el bueno")
        self.assertIsInstance(self.passkey_login(key, ip="192.0.2.200"), tuple, "una firma no se adivina: sigue")
        self.assertIsNone(self.a.set_password("otra clave larga de la consola"))
        self.assertIsInstance(self.a.login_password("otra clave larga de la consola", self.code(), ip="192.0.2.200"),
                              tuple, "una clave nueva la reabre")

    def test_the_table_of_addresses_is_bounded(self):
        for i in range(cauth.MAX_IPS + 40):
            self.a.login_password(CPW, "000000", ip=f"10.{i // 250}.{i % 250}.1")
        ips = json.loads((self.d / "w" / "console-auth.json").read_text())["throttle"]["ip"]
        self.assertLessEqual(len(ips), cauth.MAX_IPS)


class SessionsBehindTls(_Console):
    behind_tls = True

    def test_exposed_behind_tls_a_session_lives_a_day_at_most(self):
        self.a.set_password(CPW)
        token, _ = self.a.login_password(CPW, self.code())
        for _ in range(4):
            self.clock.t += 5 * 3600                          # en uso todo el rato
            self.assertIsNotNone(self.a.session(token))
        self.clock.t += 5 * 3600
        self.assertIsNone(self.a.session(token), "25 h: fuera, aunque se estuviera usando")

    def test_on_this_host_only_it_keeps_the_seven_days(self):
        local = cauth.Auth(self.d / "w", now_fn=self.clock, behind_tls=False)
        local.set_password(CPW)
        token, _ = local.login_password(CPW, self.code())
        for _ in range(6):
            self.clock.t += 11 * 3600
            self.assertIsNotNone(local.session(token))


class TheScreen(_Console):
    """Por HTTP de verdad, en 127.0.0.1 con el nombre «localhost» (el que admiten las passkeys)."""

    def setUp(self):
        super().setUp()
        self.w = ws.Witness(self.d / "w", notify_fn=lambda *_: None, now_fn=time.time, quiet=True)
        self.srv = web.start(self.w, self.d / "w", "127.0.0.1:0")
        self.srv.daemon_threads = False   # al cerrar espera a sus peticiones: ninguna escribe con la carpeta borrada
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.port = self.srv.server_address[1]
        self.host = f"localhost:{self.port}"
        c = self.srv.console
        c.hosts.add(self.host)
        c.loopback.add(self.host)
        c.origins.add(f"http://{self.host}")
        self.a = c.auth
        self.cookie = None

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": self.host, **(headers or {})}
        if self.cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = json.loads(r.read() or b"{}")
        conn.close()
        return r, raw

    def test_the_code_alone_is_refused_and_nothing_says_why(self):
        self.a.set_password(CPW)
        r, raw = self.req("POST", "/api/login", {"code": code_for(self.secret, time.time())})
        self.assertEqual((r.status, raw["error"]), (403, "bad"))
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": code_for(self.secret, time.time())})
        self.assertEqual(r.status, 200, raw)

    def test_without_a_session_it_says_how_to_get_in_and_not_who_is_waiting(self):
        """01-L6: /api/session decía a cualquiera cuánto bloqueo quedaba."""
        self.a.set_password(CPW)
        for _ in range(throttle.FREE + 2):
            self.req("POST", "/api/login", {"password": CPW, "code": "000000"})
        r, raw = self.req("GET", "/api/session")
        self.assertEqual(raw, {"logged": False, "csrf": None, "methods": {"passkey": False, "password": True}})
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": "000000"})
        self.assertEqual(raw["error"], "wait")
        self.assertGreater(raw["wait_s"], 0, "a quien espera sí se le dice lo suyo")

    def test_a_passkey_from_enrollment_to_the_fleet(self):
        key = FakeAuthenticator(rp_id="localhost", origin=f"http://{self.host}")
        code = self.a.enroll_code()
        r, opts = self.req("POST", "/api/passkey/begin", {"code": code})
        self.assertEqual(r.status, 200, opts)
        self.assertEqual((opts["rp"]["id"], opts["authenticatorSelection"]["userVerification"], opts["attestation"]),
                         ("localhost", "required", "none"))
        r, raw = self.req("POST", "/api/passkey/finish", {"code": code, "label": "portátil", **key.create(opts["challenge"])})
        self.assertEqual(r.status, 200, raw)
        r, opts = self.req("POST", "/api/login/begin", {})
        self.assertEqual((r.status, opts["rpId"], opts["userVerification"]), (200, "localhost", "required"))
        r, raw = self.req("POST", "/api/login", key.get(opts["challenge"]))
        self.assertEqual(r.status, 200, raw)
        self.cookie = r.getheader("Set-Cookie").split(";")[0]
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        r, raw = self.req("GET", "/api/fleet")
        self.assertEqual(r.status, 200)

    def test_a_passkey_signed_for_another_origin_over_http(self):
        key = FakeAuthenticator(rp_id="localhost", origin=f"http://{self.host}")
        code = self.a.enroll_code()
        _r, opts = self.req("POST", "/api/passkey/begin", {"code": code})
        self.req("POST", "/api/passkey/finish", {"code": code, **key.create(opts["challenge"])})
        _r, opts = self.req("POST", "/api/login/begin", {})
        r, raw = self.req("POST", "/api/login", key.get(opts["challenge"], origin="http://localhost:1"))
        self.assertEqual((r.status, raw["error"]), (403, "bad"))

    def test_forwarded_for_is_only_believed_behind_the_proxy(self):
        self.a.set_password(CPW)
        for _ in range(throttle.FREE + 1):
            self.req("POST", "/api/login", {"password": CPW, "code": "000000"}, {"X-Forwarded-For": "203.0.113.77"})
        self.assertEqual(self.a.wait_for("203.0.113.77"), 0, "sin proxy, esa cabecera la escribe cualquiera")
        self.assertGreater(self.a.wait_for("127.0.0.1"), 0)

    def test_the_host_view_carries_what_waits_for_a_confirmation(self):
        with self.w.lock:
            self.w.agents["a" * 32] = {"id": "a" * 32, "host": "srv", "status": "ok", "console": True,
                                       "console_state": {"actions": True, "loosen": "confirm",
                                                         "confirm": [{"id": "ab12cd", "what": "<b>deshacer</b>",
                                                                      "via": "telegram"}, "basura", {"id": 7}]}}
        h = self.srv.console.host("a" * 32)
        self.assertEqual(h["loosen"], "confirm")
        self.assertEqual(h["confirm"][0], {"id": "ab12cd", "what": "<b>deshacer</b>", "via": "telegram"})
        self.assertEqual(len(h["confirm"]), 2)


class BehindTheProxy(TheScreen):
    def test_behind_tls_each_client_address_waits_on_its_own(self):
        self.srv.console.behind_tls = True
        self.a.set_password(CPW)
        for _ in range(throttle.FREE + 1):
            self.req("POST", "/api/login", {"password": CPW, "code": "000000"},
                     {"X-Forwarded-For": "198.51.100.1, 203.0.113.77"})
        self.assertGreater(self.a.wait_for("203.0.113.77"), 0, "la última, la que apunta el proxy")
        self.assertEqual(self.a.wait_for("198.51.100.1"), 0, "la que dijo el cliente no cuenta")
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": code_for(self.secret, time.time())},
                          {"X-Forwarded-For": "192.0.2.50"})
        self.assertEqual(r.status, 200, raw)
        self.assertIn("Secure", r.getheader("Set-Cookie"))


class ConsoleCommands(_Console):
    def test_passkey_prints_a_code_that_enrolls(self):
        import contextlib
        import io
        out = io.StringIO()
        with mock.patch.object(ccli, "_auth", lambda: self.a), contextlib.redirect_stdout(out):
            rc = ccli._passkey(mock.Mock(list=False, remove=None))
        self.assertEqual(rc, 0)
        code = next(ln.strip() for ln in out.getvalue().splitlines() if ln.strip().count("-") == 3)
        self.assertIsInstance(self.a.enroll_begin(code, IP, RP), dict)
        self.assertIn("localhost", out.getvalue())

    def test_password_sets_the_key_and_closes_sessions(self):
        import contextlib
        import io
        self.a.set_password(CPW)
        token, _ = self.a.login_password(CPW, self.code())
        with mock.patch.object(ccli, "_auth", lambda: self.a), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(ccli.config, "read_word", lambda p: "una clave nueva para la consola"):
            self.assertEqual(ccli._password(None), 0)
        self.assertIsNone(self.a.session(token))
        self.assertIsInstance(self.a.login_password("una clave nueva para la consola", self.code()), tuple)


if __name__ == "__main__":
    unittest.main()
