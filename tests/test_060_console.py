"""v0.1.0 · fase 6 · W10: la consola ligera (un testigo con pantalla): acceso, pantalla, flota, acciones con el código
del propio host, límite de Core y la pantalla que pinta todo como texto.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import http.client  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, ed25519, totp  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.console import cli as ccli  # noqa: E402
from arx.console import relay, web  # noqa: E402
from arx.modules import response, witness  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

URL = "https://consola.example:8445"
PIN = "cd" * 32
STATIC = Path(__file__).resolve().parent.parent / "src" / "arx" / "console" / "static"


def code_for(secret: str, now: float) -> str:
    return totp._code(base64.b32decode(secret), int(now // 30))


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


CPW = "la clave larga de la consola"


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        os.environ["ARX_WITNESS_DIR"] = str(self.d / "w")
        self.addCleanup(os.environ.pop, "ARX_WITNESS_DIR", None)
        for x in ("s", "c"):
            (self.d / x).mkdir()
        self.cfg, _ = ccli.ensure(self.d / "w")
        # 0.1.2 (01-M3): a la pantalla ya no se entra con solo el código: la clave de la consola + el código (o una
        # passkey: tests/test_0112_cuentas_consola.py). scrypt rápido para las pruebas
        from arx import accounts
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        self.assertIsNone(cauth.Auth(self.d / "w").set_password(CPW))
        self.clock = Clock(time.time())
        self.w = ws.Witness(self.d / "w", notify_fn=lambda *_: None, now_fn=self.clock, quiet=True)
        p = mock.patch.object(witness, "post", self.route)
        p.start()
        self.addCleanup(p.stop)
        witness._guard.update(last_sweep=time.time(), sweeps=1, interval=30, enforce=True)

    def route(self, url, pin, path, obj, timeout=10):
        obj = json.loads(json.dumps(obj))
        status, out = self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj)
        return {**out, "_status": status, "ok": out.get("ok", status == 200)}

    def pair(self):
        response.record({"kind": "incident", "sev": "low", "detail": "antes de la consola"})
        r = witness.pair(URL, PIN, ws.new_code(self.d / "w"), name="consola")
        self.assertTrue(r["ok"], r)
        return r["agent"]


# ── el acceso ────────────────────────────────────────────────────────────────
class Access(Base):
    def setUp(self):
        super().setUp()
        self.a = cauth.Auth(self.d / "w", now_fn=self.clock)
        self.secret = self.cfg["totp"]

    def test_console_json_is_private_and_has_its_own_code(self):
        st = os.stat(self.d / "w" / "console.json")
        self.assertEqual(st.st_mode & 0o777, 0o600)
        self.assertTrue(self.cfg["enabled"])
        self.assertEqual(len(base64.b32decode(self.secret)), 20)
        again, created = ccli.ensure(self.d / "w")
        self.assertFalse(created)
        self.assertEqual(again["totp"], self.secret)

    def test_a_code_works_once(self):
        code = code_for(self.secret, self.clock.t)
        self.assertEqual(self.a.login_password("", code), "bad")                 # el código solo ya no abre
        token, csrf = self.a.login_password(CPW, code)
        self.assertTrue(self.a.session(token))
        self.assertEqual(self.a.login_password(CPW, code), "bad")                # el mismo código, otra vez: no
        raw = json.loads((self.d / "w" / "console-auth.json").read_text())
        self.assertNotIn(token, json.dumps(raw))                                 # en disco, solo su hash
        self.assertTrue(self.a.csrf_ok(self.a.session(token), csrf))
        self.assertFalse(self.a.csrf_ok(self.a.session(token), "otro"))
        self.assertFalse(self.a.csrf_ok(self.a.session(token), None))

    def test_wrong_tries_make_that_address_wait_and_nobody_else(self):
        """0.1.2 (01-M3): antes, cinco códigos malos de cualquiera dejaban fuera a todos durante 15 minutos."""
        from arx import throttle
        for _ in range(throttle.FREE + 1):
            self.assertEqual(self.a.login_password(CPW, "000000", ip="203.0.113.5"), "bad")
        good = code_for(self.secret, self.clock.t)
        self.assertEqual(self.a.login_password(CPW, good, ip="203.0.113.5"), "wait")       # esa dirección espera…
        self.assertGreater(self.a.wait_for("203.0.113.5"), 0)
        self.assertEqual(self.a.wait_for("198.51.100.7"), 0)
        self.assertIsInstance(self.a.login_password(CPW, good, ip="198.51.100.7"), tuple)  # …y el operador entra
        self.clock.t += throttle.BASE_S + 1
        self.assertIsInstance(self.a.login_password(CPW, code_for(self.secret, self.clock.t), ip="203.0.113.5"), tuple)

    def test_sessions_expire_and_can_be_revoked(self):
        token, _ = self.a.login_password(CPW, code_for(self.secret, self.clock.t))
        self.clock.t += cauth.IDLE_S + 1
        self.assertIsNone(self.a.session(token))                                 # 12 h sin uso
        self.clock.t += 31
        token, _ = self.a.login_password(CPW, code_for(self.secret, self.clock.t))
        for _ in range(16):                                                       # en uso, pero 7 días como mucho
            self.clock.t += cauth.IDLE_S - 60
            self.a.session(token)
        self.assertIsNone(self.a.session(token))
        self.clock.t += 31
        t2, _ = self.a.login_password(CPW, code_for(self.secret, self.clock.t))
        sid = self.a.list_sessions()[0]["sid"]
        self.assertEqual(self.a.revoke(sid), 1)
        self.assertIsNone(self.a.session(t2))


# ── la pantalla, de verdad (HTTP en 127.0.0.1) ────────────────────────────────
class ScreenBase(Base):
    def setUp(self):
        super().setUp()
        self.srv = web.start(self.w, self.d / "w", "127.0.0.1:0")
        self.srv.daemon_threads = False   # al cerrar espera a sus peticiones: ninguna escribe con la carpeta borrada
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.port = self.srv.server_address[1]
        self.srv.console.hosts.add(f"127.0.0.1:{self.port}")
        self.srv.console.loopback.add(f"127.0.0.1:{self.port}")
        self.srv.console.origins.add(f"http://127.0.0.1:{self.port}")
        self.cookie = self.csrf = None

    def req(self, method, path, body=None, headers=None, host=None, ctype="application/json"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.csrf and method == "POST":
            h["X-Arx-CSRF"] = self.csrf
        data = None
        if body is not None:
            data = json.dumps(body).encode() if not isinstance(body, bytes) else body
            h["Content-Type"] = ctype
        h.update(headers or {})
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r, raw

    def login(self):
        r, raw = self.req("POST", "/api/login", {"password": CPW, "code": code_for(self.cfg["totp"], time.time())})
        self.assertEqual(r.status, 200, raw)
        self.cookie = r.getheader("Set-Cookie").split(";")[0]
        self.csrf = json.loads(raw)["csrf"]
        return r


class Screen(ScreenBase):

    def test_the_page_and_its_headers(self):
        r, raw = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn(b"/static/app.js", raw)
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe", csp)
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")
        r, _ = self.req("GET", "/static/app.js")
        self.assertTrue(r.getheader("Content-Type").startswith("text/javascript"))
        self.assertEqual(self.req("GET", "/static/../web.py")[0].status, 404)

    def test_only_the_allowed_host(self):
        """Contra DNS rebinding: un nombre cualquiera que apunte a 127.0.0.1 no llega a la pantalla."""
        self.assertEqual(self.req("GET", "/", host="evil.example")[0].status, 421)
        self.assertEqual(self.req("POST", "/api/login", {"code": "1"}, host="evil.example")[0].status, 421)

    def test_nothing_without_login(self):
        self.assertEqual(self.req("GET", "/api/fleet")[0].status, 401)
        r, raw = self.req("GET", "/api/session")
        self.assertFalse(json.loads(raw)["logged"])

    def test_login_cookie(self):
        r = self.login()
        c = r.getheader("Set-Cookie")
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, c)
        self.assertNotIn("Secure", c)                     # en loopback; con --behind-tls, sí
        r, raw = self.req("GET", "/api/session")
        self.assertTrue(json.loads(raw)["logged"])

    def test_every_post_needs_json_its_origin_and_the_csrf_token(self):
        self.login()
        csrf, self.csrf = self.csrf, None
        self.assertEqual(self.req("POST", "/api/logout", {})[0].status, 403)                  # sin token
        self.csrf = csrf
        self.assertEqual(self.req("POST", "/api/logout", {}, headers={"Origin": "https://evil.example"})[0].status,
                         403)
        self.assertEqual(self.req("POST", "/api/logout", b"a=b", ctype="application/x-www-form-urlencoded")[0].status,
                         400)                                                                   # un formulario ajeno
        self.assertEqual(self.req("POST", "/api/logout", b"x" * (web.MAX_BODY + 1))[0].status, 400)
        self.assertEqual(self.req("POST", "/api/logout", {})[0].status, 200)
        self.assertEqual(self.req("GET", "/api/fleet")[0].status, 401)                         # salió de verdad

    def test_a_compromised_server_cannot_break_the_fleet_view(self):
        aid = self.pair()
        self.w.agents[aid]["console_state"] = {"pending": 7, "undoable": "x", "sensors": [1], "actions": True}
        self.w.agents[aid]["last"] = {"guard": "nope", "sensors": "x"}
        self.login()
        r, raw = self.req("GET", "/api/fleet")
        self.assertEqual(r.status, 200)
        self.assertEqual(json.loads(raw)["hosts"][0]["pending"], 0)
        self.assertEqual(self.req("GET", f"/api/host?id={aid}")[0].status, 200)

    def test_behind_tls_needs_the_proxy_to_say_https(self):
        self.srv.console.behind_tls = True
        self.srv.console.hosts.add("console.example.com")
        self.assertEqual(self.req("GET", "/", host="console.example.com")[0].status, 421)
        self.assertEqual(self.req("GET", "/", host="console.example.com",
                                  headers={"X-Forwarded-Proto": "https"})[0].status, 200)
        self.assertEqual(self.req("GET", "/")[0].status, 200)               # por el túnel (loopback), igual

    def test_fleet_host_and_hostile_text(self):
        aid = self.pair()
        evil = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
        response.record({"kind": "incident", "finding_kind": "unexpected_exec", "sev": "high", "detail": evil,
                         "tier": 1, "status": "contained"})
        witness.beat_once()
        self.login()
        r, raw = self.req("GET", "/api/fleet")
        hosts = json.loads(raw)["hosts"]
        self.assertEqual([h["id"] for h in hosts], [aid])
        self.assertEqual(hosts[0]["incidents_24h"]["high"], 1)
        self.assertEqual(r.getheader("Content-Type"), "application/json")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        r, raw = self.req("GET", f"/api/incidents?id={aid}&sev=low")
        rows = json.loads(raw)["rows"]
        self.assertEqual(rows[0]["detail"], evil)          # el texto tal cual: la pantalla lo pinta como texto
        self.assertNotIn(b"<img", raw)                     # y en el JSON va escapado (<)
        self.assertEqual(self.req("GET", "/api/host?id=" + "0" * 32)[0].status, 404)
        self.assertEqual(self.req("GET", "/api/host?id=../../etc")[0].status, 404)


class LockoutAlert(ScreenBase):
    def test_one_alert_when_the_key_is_closed_not_one_per_attempt(self):
        """Revisión: cada intento durante el bloqueo mandaba otro aviso (y ocupaba un hilo 10 s). 0.1.2: el aviso es
        del intento que cierra la clave por fallos (100 en 30 días; aquí, 3)."""
        from arx import throttle
        sent = []
        with mock.patch.object(web, "_notify_closed", lambda: sent.append(1)), \
                mock.patch.object(throttle, "WINDOW_MAX", 3):
            for _ in range(9):
                # desde fuera (con un proxy delante): por el túnel SSH no cuenta para el tope global (0.1.2, S12)
                r, raw = self.req("POST", "/api/login", {"password": CPW, "code": "000000"},
                                  headers={"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual(r.status, 403)
        self.assertIn(json.loads(raw)["error"], ("closed", "wait"))   # con el tope en 3, esa dirección también espera
        self.assertEqual(sent, [1])


class Revocation(Base):
    def test_a_revoked_session_does_not_come_back(self):
        """Revisión: el servidor guardaba su copia vieja y devolvía a la vida una sesión que la CLI revocó."""
        a, cli = cauth.Auth(self.d / "w", now_fn=self.clock), cauth.Auth(self.d / "w", now_fn=self.clock)
        token, _ = a.login_password(CPW, code_for(self.cfg["totp"], self.clock.t))
        self.clock.t += 120
        orig = a._save

        def slow_save(d):        # la CLI revoca justo entre la lectura y la escritura del servidor
            cli_done = getattr(slow_save, "done", False)
            if not cli_done:
                slow_save.done = True
            orig(d)
        a._save = slow_save
        a.session(token)                                              # toca «last»
        self.assertEqual(cli.revoke(None), 1)
        self.assertIsNone(a.session(token))
        self.assertTrue((self.d / "w" / ".console-auth.lock").exists())


class StaticScreen(unittest.TestCase):
    def test_the_script_never_builds_html(self):
        js = (STATIC / "app.js").read_text()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                    "setAttribute(\"on", "javascript:"):
            self.assertNotIn(bad, js, bad)
        self.assertIsNone(re.search(r"setTimeout\(\s*[\"'`]", js))
        html = (STATIC / "index.html").read_text()
        self.assertNotIn("<script>", html)                  # nada en línea: la CSP no lo permitiría
        self.assertNotIn("style=", html)
        self.assertNotIn("onclick", html)


class Packaged(unittest.TestCase):
    def test_the_screen_ships_inside_the_zipapp(self):
        """El .deb y el .rpm llevan Arx en un zipapp: la pantalla se lee con importlib.resources desde dentro."""
        import subprocess
        import zipapp
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        pyz = Path(d) / "arx.pyz"
        src = Path(__file__).resolve().parent.parent / "src"
        zipapp.create_archive(src, pyz, main="arx.cli:entry",
                              filter=lambda p: "__pycache__" not in p.parts and p.suffix != ".pyc")
        r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                            "from arx.console import web; print(len(web._static('app.js')), len(web._static('index.html')))",
                            str(pyz)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        js, html = (int(x) for x in r.stdout.split())
        self.assertGreater(js, 5000)
        self.assertGreater(html, 200)


class Pages(unittest.TestCase):
    def test_tail_pages_through_everything_once(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = Path(d) / "copy.jsonl"
        with open(p, "w") as f:
            for i in range(537):
                f.write(json.dumps({"i": i, "pad": "x" * (i % 97)}) + "\n")
        seen, before = [], None
        while True:
            rows, before = web._tail_lines(p, before, 100, lambda o: {"i": o["i"]})
            seen += [r["i"] for r in rows]
            if before is None:
                break
        self.assertEqual(seen, list(range(536, -1, -1)))
        with mock.patch.object(web, "TAIL_BYTES", 4096):    # tope de lectura por petición: se sigue donde quedó
            seen, before = [], None
            for _ in range(500):
                rows, before = web._tail_lines(p, before, 100, lambda o: {"i": o["i"]} if o["i"] % 50 == 0 else None)
                seen += [r["i"] for r in rows]
                if before is None:
                    break
        self.assertEqual(seen, list(range(500, -1, -50)))


# ── el testigo en modo consola ───────────────────────────────────────────────
class ConsoleWitness(Base):
    def other(self, n):
        sec = bytes([n]) * 32
        pub = ed25519.public_key(sec).hex()
        code = ws.new_code(self.d / "w")
        body = {"code": code, "pub": pub, "host": f"otro{n}", "anchor": {}, "proof": ed25519.sign(
            sec, witness.pair_message(code, pub)).hex()}
        return self.w.pair(body, "192.0.2.9")

    def test_pairing_says_it_is_a_console_and_core_stops_at_five(self):
        aid = self.pair()
        cfg = config.load_config()
        self.assertTrue(cfg["witness"]["targets"][0]["console"])
        self.assertTrue(self.w.agents[aid]["console"])
        for n in range(1, 5):
            self.assertEqual(self.other(n)[0], 200)
        status, out = self.other(9)
        self.assertEqual(status, 403)
        self.assertIn("Business", out["error"])
        with mock.patch.object(ws, "_fleet_licensed", lambda: True):
            self.assertEqual(self.other(9)[0], 200)
        self.assertEqual(self.other(3)[0], 200)            # volver a emparejar uno que ya estaba: no cuenta doble

    def test_the_beat_brings_the_summary_and_takes_the_actions(self):
        aid = self.pair()
        witness.beat_once()
        st = self.w.agents[aid]["console_state"]
        self.assertFalse(st["actions"])                    # apagadas hasta que las activas en el host
        self.assertEqual(self.w.queue_action(aid, "undo", "abc123", "123456"),
                         (False, "actions are off on that server"))
        config.save_config({**config.load_config_disk(), "console": {"actions_from": [URL]}})
        witness.beat_once()
        ok, qid = self.w.queue_action(aid, "undo", "abc123", "123456")
        self.assertTrue(ok)
        with mock.patch.object(relay, "_check_code", lambda c, perm: None), \
                mock.patch.object(response, "undo", lambda ref: (True, f"deshecho {ref}")):
            witness.beat_once()                            # la recoge y la ejecuta
        self.assertEqual(self.w.agents[aid]["console_queue"], [])
        witness.beat_once()                                # y el resultado vuelve en el siguiente
        res = self.w.agents[aid]["console_results"]
        self.assertEqual((res[-1]["id"], res[-1]["ok"]), (qid, True))
        self.assertIn("deshecho abc123", res[-1]["msg"])

    def test_a_cli_beat_never_takes_the_results(self):
        """Revisión: `arx witness test` se llevaba los resultados y la consola los tiraba."""
        aid = self.pair()
        relay._remember(URL, [{"id": "ab" * 8, "ok": True, "msg": "hecho"}], [])
        witness.set_source("cli")
        self.addCleanup(witness.set_source, "service")
        witness.beat_once()
        self.assertEqual(len(relay.take_results(URL)), 1)             # sigue esperando al latido del servicio
        relay._remember(URL, [{"id": "ab" * 8, "ok": True, "msg": "hecho"}], [])
        witness.set_source("service")
        witness.beat_once()
        self.assertEqual(self.w.agents[aid]["console_results"][-1]["msg"], "hecho")

    def test_actions_in_any_batch_are_run(self):
        """Revisión: las acciones que llegaban en el 2º lote (o sin resumen) se perdían."""
        aid = self.pair()
        config.save_config({**config.load_config_disk(), "console": {"actions_from": [URL]}})
        witness.beat_once()
        self.w.queue_action(aid, "block", "203.0.113.5", "")
        blocked = []
        with mock.patch.object(relay, "summary", side_effect=RuntimeError("roto")), \
                mock.patch.object(response, "block_source", lambda ip, by: blocked.append(ip) or (True, "ok")):
            witness.beat_once()
        self.assertEqual(blocked, ["203.0.113.5"])

    def test_business_is_read_from_what_root_published(self):
        """Revisión: la consola (su propio usuario) no lee la licencia de root; root publica el nivel."""
        tier = self.d / "tier.json"
        with mock.patch.object(ws, "TIER_FILE", str(tier)), \
                mock.patch("arx.license.tier_allows", lambda f, tier=None: False):
            self.assertFalse(ws._fleet_licensed())
            tier.write_text(json.dumps({"tier": "business", "at": time.time(), "until": time.time() + 3600}))
            self.assertTrue(ws._fleet_licensed())
            tier.write_text(json.dumps({"tier": "business", "at": 0, "until": time.time() - 1}))
            self.assertFalse(ws._fleet_licensed())                       # caducado: Core
            tier.write_text(json.dumps({"tier": "pro", "until": time.time() + 3600}))
            self.assertFalse(ws._fleet_licensed())

    def test_an_action_nobody_picks_up_expires(self):
        aid = self.pair()
        self.w.agents[aid]["console_state"] = {"actions": True}
        self.w.queue_action(aid, "mute", "2", "123456")
        self.clock.t += ws.CONSOLE_ACTION_TTL_S + 1
        self.assertEqual(self.w._console_out(self.w.agents[aid], self.clock.t), [])


# ── el agente: las acciones las decide él ────────────────────────────────────
class Relay(Base):
    def act(self, **kw):
        return {"id": kw.pop("id", "ab" * 8), "action": "undo", "ref": "abc123", "code": "123456", **kw}

    def test_nothing_unless_you_turned_actions_on_here(self):
        with mock.patch.object(response, "undo", lambda ref: self.fail("no debía ejecutarse")):
            out = relay.handle(URL, [self.act()])
        self.assertFalse(out[0]["ok"])
        self.assertIn("arx console actions on", out[0]["msg"])

    def test_loosening_needs_this_hosts_code_once(self):
        config.save_config({"console": {"actions_from": [URL]}})
        config.save_secrets({"telegram_totp": totp.new_secret()})
        sec = config.load_secrets()["telegram_totp"]
        done = []
        with mock.patch.object(response, "undo", lambda ref: done.append(ref) or (True, "ok")):
            bad = relay.handle(URL, [self.act(id="01" * 8, code="000000")])
            good_code = code_for(sec, time.time())
            good = relay.handle(URL, [self.act(id="02" * 8, code=good_code)])
            replay = relay.handle(URL, [self.act(id="03" * 8, code=good_code)])     # el mismo código: no
            nocode = relay.handle(URL, [self.act(id="04" * 8, code="")])
        self.assertEqual([bad[0]["ok"], good[0]["ok"], replay[0]["ok"], nocode[0]["ok"]], [False, True, False, False])
        self.assertEqual(done, ["abc123"])
        refused = [json.loads(x) for x in response._incidents_path().read_text().splitlines()
                   if "console_action_refused" in x]
        self.assertEqual(len(refused), 3)                                   # el malo, el repetido y sin código

    def test_the_same_request_runs_once_and_hardening_needs_no_code(self):
        config.save_config({"console": {"actions_from": [URL]}})
        blocked = []
        with mock.patch.object(response, "block_source", lambda ip, by: blocked.append((ip, by)) or (True, "ok")):
            a = self.act(action="block", ref="203.0.113.7", code="")
            relay.handle(URL, [a, a])
            relay.handle(URL, [a])
            out = relay.handle(URL, [self.act(id="09" * 8, action="block", ref="not-an-ip", code="")])
        self.assertEqual(blocked, [("203.0.113.7", "console")])
        self.assertFalse(out[0]["ok"])

    def test_refs_by_action(self):
        """Revisión: un id de cuarentena lleva el nombre del fichero (largo, con espacios): se cortaba y no casaba."""
        qid = "q-20261208101010-ab12-suspicious installer script with a long name.sh"
        self.assertTrue(relay.valid_ref("undo", qid))
        self.assertTrue(relay.valid_ref("undo", "203.0.113.7"))
        self.assertFalse(relay.valid_ref("undo", "a\nb"))
        self.assertFalse(relay.valid_ref("undo", ""))
        self.assertTrue(relay.valid_ref("authorize", "f97f79"))
        self.assertFalse(relay.valid_ref("authorize", "../x"))
        self.assertTrue(relay.valid_ref("mute", "4"))
        self.assertFalse(relay.valid_ref("mute", "999"))
        self.assertTrue(relay.valid_ref("block", "2001:db8::7"))
        self.assertFalse(relay.valid_ref("mute", "4\n"))                    # «$» dejaba pasar un \n final
        self.assertFalse(relay.valid_ref("authorize", "f97f79\n"))
        self.assertFalse(relay.valid_ref("block", "1.2.3.4; rm"))
        undo = [{"id": qid, "kind": "quarantine", "detail": "x"}, {"id": "", "ip": "203.0.113.9", "kind": "block"}]
        with mock.patch.object(response, "list_pending", lambda: []), \
                mock.patch.object(response, "undoable", lambda: undo), mock.patch.object(relay, "_hardening", lambda: 1):
            s = relay.summary(URL)
        self.assertEqual([u["id"] for u in s["undoable"]], [qid, "203.0.113.9"])

    def test_loosening_from_the_console_is_told_on_this_hosts_channels(self):
        """Revisión de seguridad (bajo el umbral): el código no va atado a una acción; el host avisa por SUS canales."""
        config.save_config({"console": {"actions_from": [URL]}})
        sent = []
        from arx import notify
        with mock.patch.object(relay, "_check_code", lambda c, perm: None), \
                mock.patch.object(response, "undo", lambda ref: (True, "ok")), \
                mock.patch.object(notify, "channels", lambda cfg=None: ["telegram"]), \
                mock.patch.object(notify, "send", lambda text, **k: sent.append(text)), \
                mock.patch.object(relay.threading, "Thread", lambda target, **k: mock.Mock(start=target)):
            relay.handle(URL, [self.act(id="0a" * 8)])
            relay.handle(URL, [self.act(id="0b" * 8, action="block", ref="203.0.113.8", code="")])
        # R1: bloquear endurece y no pide código, pero también se avisa (una consola comprometida cortaría lo que no
        # está en la lista que nunca se bloquea)
        self.assertEqual(len(sent), 2)
        self.assertIn("arx console actions off", sent[0])
        self.assertIn("203.0.113.8", sent[1])

    def test_bad_shapes_are_ignored(self):
        config.save_config({"console": {"actions_from": [URL]}})
        out = relay.handle(URL, [{"id": "x"}, "nada", self.act(action="rm -rf"), self.act(id="05" * 8, ref="a b")])
        self.assertEqual([r["ok"] for r in out], [False, False])

    def test_results_survive_a_lost_beat(self):
        relay._remember(URL, [{"id": "aa" * 8, "ok": True, "msg": "x"}], [])
        got = relay.take_results(URL)
        self.assertEqual(len(got), 1)
        self.assertEqual(relay.take_results(URL), [])
        relay.give_back(URL, got)
        self.assertEqual(relay.take_results(URL), got)

    def test_summary_is_bounded_and_redacted(self):
        pend = [{"id": f"{i:06x}", "kind": "integrity", "sev": "high", "detail": "sk-ant-" + "A" * 30 + " " + "z" * 900,
                 "remediation": "r"} for i in range(500)]
        with mock.patch.object(response, "list_pending", lambda: pend), \
                mock.patch.object(response, "undoable", lambda: []), \
                mock.patch.object(relay, "_hardening", lambda: 73):
            s = relay.summary(URL)
        self.assertLessEqual(len(json.dumps(s)), relay.MAX_SUMMARY)
        self.assertLessEqual(len(s["pending"]), relay.MAX_ITEMS)
        self.assertNotIn("sk-ant-" + "A" * 30, json.dumps(s))
        self.assertEqual(s["hardening"], 73)


class Cli(Base):
    def test_actions_on_needs_the_word_and_creates_a_code(self):
        self.pair()
        cfg = config.load_config_disk()
        cfg["auth_word"] = config.hash_word("palabra-larga-1") if hasattr(config, "hash_word") else cfg.get("auth_word")
        if not cfg.get("auth_word"):
            self.skipTest("sin hash de palabra en esta versión")
        config.save_config(cfg)
        import argparse
        import io
        with mock.patch("sys.stdin", io.StringIO("mala\n")), mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(ccli.run(argparse.Namespace(console_cmd="actions", state="on", url=None)), 1)
        self.assertFalse(relay.allowed(URL))
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("palabra-larga-1\n")), mock.patch("sys.stdout", out):
            self.assertEqual(ccli.run(argparse.Namespace(console_cmd="actions", state="on", url=None)), 0)
        self.assertTrue(relay.allowed(URL))
        self.assertIn("otpauth://", out.getvalue())
        with mock.patch("sys.stdout", io.StringIO()):
            ccli.run(argparse.Namespace(console_cmd="actions", state="off", url=None))   # apagar no pide nada
        self.assertFalse(relay.allowed(URL))

    def test_the_screen_never_listens_outside_loopback(self):
        with self.assertRaises(ValueError):
            web.parse_ui("0.0.0.0:8446")
        self.assertEqual(web.parse_ui("localhost:9000"), ("127.0.0.1", 9000))

    def test_the_unit_runs_the_console(self):
        text = ws.unit_text("/usr/bin/arx", "0.0.0.0:8445", False, "127.0.0.1:8446")
        self.assertIn("ExecStart=/usr/bin/arx console serve --listen 0.0.0.0:8445 --ui 127.0.0.1:8446", text)
        self.assertIn("CapabilityBoundingSet=\n", text)
        self.assertIn("witness serve", ws.unit_text("/usr/bin/arx", "0.0.0.0:8445", False))


if __name__ == "__main__":
    unittest.main()
