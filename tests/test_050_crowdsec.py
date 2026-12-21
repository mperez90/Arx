"""v0.1.0 · fase 5 · W11: CrowdSec en los dos sentidos. Sus decisiones, aplicadas por Arx (bouncer) como dato hostil;
lo que Arx detecta, a CrowdSec como alertas (watcher, destino de exportación).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.export import sinks, transports  # noqa: E402
from arx.modules import crowdsec  # noqa: E402


def ban(value, scope="Ip", duration="3h59m40.5s", type_="ban"):
    return {"value": value, "scope": scope, "duration": duration, "type": type_, "origin": "crowdsec"}


class Decisions(unittest.TestCase):
    def setUp(self):
        crowdsec._active.clear()
        crowdsec._kernel.clear()
        self.addCleanup(crowdsec._active.clear)
        self.addCleanup(crowdsec._kernel.clear)
        self.scripts = []

    def runner(self, script):
        self.scripts.append(script)
        return True

    def test_durations(self):
        self.assertAlmostEqual(crowdsec.parse_duration("3h59m40.5s"), 3 * 3600 + 59 * 60 + 40.5)
        self.assertEqual(crowdsec.parse_duration("150ms"), 0.15)
        self.assertEqual(crowdsec.parse_duration("-1s"), -1)
        for bad in ("", "3x", "h", "3h garbage", None):
            self.assertIsNone(crowdsec.parse_duration(bad))

    def test_what_is_accepted(self):
        never = {"198.51.100.20"}
        self.assertEqual(crowdsec.accept(ban("185.220.101.5"), never)[:2], ("185.220.101.5", 4))
        self.assertEqual(crowdsec.accept(ban("185.220.101.0/24", "Range"), never)[:2], ("185.220.101.0/24", 4))
        self.assertEqual(crowdsec.accept(ban("2001:db8:1::/48", "Range"), never)[:2], ("2001:db8:1::/48", 6))
        for d in (ban("10.0.0.0/8", "Range"),                    # más ancho que /16: no
                  ban("2001:db8::/16", "Range"),                 # más ancho que /32 en IPv6: no
                  ban("198.51.100.0/24", "Range"),               # contiene una IP que nunca se bloquea
                  ban("198.51.100.20"),
                  ban("127.0.0.1"), ban("::1"), ban("0.0.0.0"), ban("224.0.0.1"),
                  ban("185.220.101.5", type_="captcha"),         # solo «ban»
                  ban("FR", scope="Country"), ban("AS1234", scope="AS"),
                  ban("not-an-ip"), ban("185.220.101.5", duration="-5s"), ban("185.220.101.5", duration="x"),
                  ban("2a01:4f8::1%eth0"), ban("2a01:4f8::/48%x", "Range"),   # zona IPv6: rompía la tanda de nft
                  ban(" 185.220.101.5"), ban("185.220.101.5 }"),
                  "garbage", {}):
            self.assertIsNone(crowdsec.accept(d, never), d)

    def test_ttl_is_capped(self):
        self.assertEqual(crowdsec.accept(ban("185.220.101.5", duration="9999h"), set())[2], crowdsec.MAX_TTL_S)
        self.assertEqual(crowdsec.accept(ban("185.220.101.5", duration="2s"), set())[2], crowdsec.MIN_TTL_S)

    def test_stream_adds_then_deletes_only_what_it_added(self):
        out = crowdsec.handle({"new": [ban("185.220.101.5"), ban("2001:db8:1::/48", "Range"), ban("10.0.0.0/8", "Range")]},
                              now=1000.0, runner=self.runner, never=set())
        self.assertEqual((out["added"], out["refused"]), (2, 1))
        self.assertIn("add element inet arx cs_block4 { 185.220.101.5 timeout 14380s }", self.scripts[0])
        self.assertIn("add element inet arx cs_block6 { 2001:db8:1::/48 timeout 14380s }", self.scripts[0])
        self.scripts.clear()
        out = crowdsec.handle({"deleted": [ban("185.220.101.5"), ban("203.0.113.77")]}, now=1001.0,
                              runner=self.runner, never=set())
        self.assertEqual(out["deleted"], 1)                        # lo que nunca aplicó no se «borra»
        self.assertEqual(self.scripts, ["delete element inet arx cs_block4 { 185.220.101.5 }\n"])

    def test_an_ip_inside_a_range_waits_behind_it(self):
        crowdsec.handle({"new": [ban("185.220.101.5", duration="10h"), ban("185.220.101.0/24", "Range", duration="1h")]},
                        now=1000.0, runner=self.runner, never=set())
        self.assertEqual(len(self.scripts), 1)                     # una transacción, sin conflicto de intervalos
        self.assertIn("185.220.101.0/24 timeout 3600s", self.scripts[0])
        self.assertNotIn("185.220.101.5 ", self.scripts[0])
        self.scripts.clear()
        crowdsec.handle({"deleted": [ban("185.220.101.0/24", "Range")]}, now=2000.0, runner=self.runner, never=set())
        self.assertIn("delete element inet arx cs_block4 { 185.220.101.0/24 }", self.scripts[0])
        self.assertIn("185.220.101.5 timeout 35000s", self.scripts[0])   # sale de detrás, con lo que le queda

    def test_when_the_covering_range_expires_the_ip_takes_over(self):
        crowdsec.handle({"new": [ban("185.220.101.5", duration="10h"), ban("185.220.101.0/24", "Range", duration="1h")]},
                        now=1000.0, runner=self.runner, never=set())
        self.scripts.clear()
        crowdsec.handle({}, now=1000.0 + 3601, runner=self.runner, never=set())   # el rango caducó en el kernel
        self.assertEqual(self.scripts, ["add element inet arx cs_block4 { 185.220.101.5 timeout 32399s }\n"])

    def test_startup_is_the_whole_state(self):
        crowdsec.handle({"new": [ban("185.220.101.5"), ban("185.220.101.6")]}, now=1000.0, runner=self.runner,
                        never=set())
        self.scripts.clear()
        out = crowdsec.handle({"new": [ban("185.220.101.6")]}, now=2000.0, runner=self.runner, never=set(),
                              startup=True)                         # .5 se levantó mientras Arx no estaba
        self.assertTrue(self.scripts[0].startswith("flush set inet arx cs_block4\nflush set inet arx cs_block6\n"))
        self.assertIn("185.220.101.6", self.scripts[0])
        self.assertNotIn("185.220.101.5", self.scripts[0])
        self.assertEqual(out["kernel"], 1)

    def test_a_failed_batch_retries_one_by_one_and_says_so(self):
        crowdsec.handle({"new": [ban("185.220.101.5"), ban("185.220.101.6")]}, now=1000.0, runner=self.runner,
                        never=set())
        calls = []

        def runner(script):
            calls.append(script)
            return len(calls) > 1                                  # el lote falla (una ya caducó en el kernel)
        out = crowdsec.handle({"deleted": [ban("185.220.101.5"), ban("185.220.101.6")]}, now=1001.0, runner=runner,
                              never=set())
        self.assertEqual(len(calls), 3)
        self.assertTrue(out["ok"])                                  # las bajas que fallan no cuentan como fallo
        out = crowdsec.handle({"new": [ban("198.51.100.1")]}, now=1002.0, runner=lambda s: False, never=set())
        self.assertFalse(out["ok"])                                 # un alta que no entra, sí

    def test_one_poller_whatever_its_mode(self):
        alive = mock.Mock(is_alive=lambda: True)
        with mock.patch.object(crowdsec, "_thread", [alive]), \
                mock.patch.object(crowdsec, "settings", lambda cfg=None: {"enabled": True}), \
                mock.patch.object(crowdsec.threading, "Thread") as T:
            crowdsec._state["mode"] = "failing"
            self.assertTrue(crowdsec.start())
            T.assert_not_called()

    def test_redirects_are_not_followed(self):
        h = crowdsec._NoRedirect()
        req = crowdsec.urllib.request.Request("http://127.0.0.1:8080/v1/decisions/stream",
                                              headers={"X-Api-Key": "secret"})
        with self.assertRaises(crowdsec.urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, "http://evil.example/steal")


class Watcher(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        config.save_secrets({"export_cs_password": "pw-123456"})
        self.spec = {"name": "cs", "type": "crowdsec", "machine_id": "arx-web01", "lapi": "http://127.0.0.1:8080"}
        self.posts = []

    def post(self, url, body, headers=None, ca=None, pin=None, proxy=None, want_body=False, **k):
        self.posts.append((url, json.loads(body), headers))
        if url.endswith("/login"):
            return 200, b'{"code": 200, "token": "tok", "expire": "x"}'
        return 201

    def test_validation(self):
        self.assertTrue(sinks.validate({"name": "cs", "type": "crowdsec"}))
        self.assertEqual(sinks.validate(self.spec), [])

    def test_attacks_become_alerts_with_their_source(self):
        ev = {"kind": "auth_bruteforce", "sev": "high", "at": "2026-12-08T10:00:00+00:00", "id": "c:9",
              "detail": "30 failed logins", "target": {"ip": "185.220.101.5"}}
        other = {"kind": "integrity", "sev": "crit", "target": {"path": "/etc/x"}}
        with mock.patch.object(sinks, "post", self.post):
            s = sinks.build(self.spec)
            s.deliver([ev, other])
            s.deliver([ev])                                         # el token se reutiliza
        logins = [p for p in self.posts if p[0].endswith("/login")]
        alerts = [p for p in self.posts if p[0].endswith("/v1/alerts")]
        self.assertEqual(len(logins), 1)
        self.assertEqual(logins[0][1]["machine_id"], "arx-web01")
        self.assertEqual(logins[0][1]["password"], "pw-123456")
        self.assertEqual(len(alerts), 2)
        a = alerts[0][1]
        self.assertEqual(len(a), 1)                                 # la integridad no tiene IP de origen: no va
        self.assertEqual(a[0]["scenario"], "arx/auth_bruteforce")
        self.assertEqual(a[0]["source"], {"scope": "Ip", "value": "185.220.101.5"})
        self.assertEqual(alerts[0][2], {"Authorization": "Bearer tok"})

    def test_a_ban_goes_only_with_what_arx_blocked_here(self):
        """CI, 2026-12-08: la LAPI guarda las alertas tal cual (los perfiles los aplica el agente antes de enviar):
        sin decisión, ningún otro bouncer bloqueaba nada. Con decisión solo si Arx bloqueó la IP y es pública."""
        def ev(ip, applied):
            return {"kind": "auth_bruteforce", "sev": "high", "at": "2026-12-08T10:00:00+00:00", "target": {"ip": ip},
                    "action": {"tier": 1, **({"applied": True} if applied else {})}}
        s = sinks.build(self.spec)
        d = s.alert(ev("185.220.101.5", True))["decisions"]
        self.assertEqual(d, [{"duration": "4h", "origin": "crowdsec", "scenario": "arx/auth_bruteforce",
                              "scope": "Ip", "value": "185.220.101.5", "type": "ban", "simulated": False}])
        self.assertEqual(s.alert(ev("185.220.101.5", False))["decisions"], [])    # solo avisó: señal, sin bloqueo
        self.assertEqual(s.alert(ev("192.168.1.20", True))["decisions"], [])      # la red local nunca va a la flota
        s2 = sinks.build({**self.spec, "ban_duration": "90m"})
        self.assertEqual(s2.alert(ev("185.220.101.5", True))["decisions"][0]["duration"], "90m")
        s3 = sinks.build({**self.spec, "decisions": False})
        self.assertEqual(s3.alert(ev("185.220.101.5", True))["decisions"], [])
        self.assertTrue(sinks.validate({**self.spec, "ban_duration": "forever"}))
        self.assertTrue(sinks.validate({**self.spec, "ban_duration": "4h; drop"}))
        self.assertEqual(sinks.validate({**self.spec, "ban_duration": "12h"}), [])

    def test_the_test_event_checks_the_login(self):
        with mock.patch.object(sinks, "post", self.post):
            sinks.build(self.spec).deliver([{"kind": "export_test", "sev": "info"}])
        self.assertEqual([p[0].rsplit("/", 1)[-1] for p in self.posts], ["login"])

    def test_a_rejected_token_logs_in_again(self):
        calls = []

        def post(url, body, headers=None, ca=None, pin=None, proxy=None, want_body=False, **k):
            calls.append(url)
            if url.endswith("/login"):
                return 200, b'{"token": "tok"}'
            if len([c for c in calls if c.endswith("/alerts")]) == 1:
                raise transports.Permanent("HTTP 401")
            return 201
        # 0.1.2: un escaneo (solo SYN, falsificable) ya no sale a CrowdSec; la fuerza bruta sí
        ev = {"kind": "auth_bruteforce", "sev": "high", "at": "x", "target": {"ip": "185.220.101.5"}}
        with mock.patch.object(sinks, "post", post):
            s = sinks.build(self.spec)
            with self.assertRaises(transports.Permanent):
                s.deliver([ev])
            s.deliver([ev])
        self.assertEqual([c.rsplit("/", 1)[-1] for c in calls], ["login", "alerts", "login", "alerts"])


if __name__ == "__main__":
    unittest.main()
