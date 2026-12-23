"""Arx · núcleo: configuración, estado, redacción, licencia, flota y métricas.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import io  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import PRO, _isolate, setUpModule, tearDownModule  # noqa: E402,F401


class LicenseTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import license as lic
        self.lic = lic
        lic.activate("K", "h", "o", "v", post=lambda u, p: {"id": "a1"})

    def test_four_benefits(self):
        self.assertEqual(len(self.lic._env()["benefits"]), 4)

    def test_fail_open_offline_keeps_tier(self):
        fut = (datetime.now(timezone.utc) + timedelta(days=900)).isoformat()
        self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": PRO, "expires_at": fut})

        def boom(u, p):
            raise ConnectionError("down")

        self.lic.validate(post=boom)  # offline
        self.assertEqual(self.lic.effective_tier()[0], "pro")  # no desarma

    def test_revoked_downgrades_now(self):
        self.lic.validate(post=lambda u, p: {"status": "revoked"})
        self.assertEqual(self.lic.effective_tier()[0], "core")

    def test_expires_at_downgrades(self):
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": PRO, "expires_at": past})
        self.assertEqual(self.lic.effective_tier()[0], "core")

    def test_unknown_benefit_is_core(self):
        r = self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": "xxx"})
        self.assertEqual(r["tier"], "core")

    def test_http_denied_is_not_offline(self):
        import urllib.error

        def deny(u, p):
            raise urllib.error.HTTPError(u, 404, "not found", {}, None)

        r = self.lic.validate(post=deny)
        self.assertFalse(r.get("offline"))  # "me dijeron que no" != "no pude preguntar"
        self.assertEqual(self.lic.effective_tier()[0], "core")

    def test_rate_limit_is_not_a_denial(self):
        import urllib.error
        fut = (datetime.now(timezone.utc) + timedelta(days=900)).isoformat()
        self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": PRO, "expires_at": fut})
        for code in (403, 429, 503):
            def err(u, p, code=code):
                raise urllib.error.HTTPError(u, code, "x", {}, None)
            self.assertTrue(self.lic.validate(post=err).get("offline"))
            self.assertEqual(self.lic.effective_tier()[0], "pro")  # gracia, no degradar

    def test_clock_backward_keeps_tier(self):
        fut = (datetime.now(timezone.utc) + timedelta(days=900)).isoformat()
        self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": PRO, "expires_at": fut})
        past = datetime.now(timezone.utc) - timedelta(days=5)
        self.assertEqual(self.lic.effective_tier(now=past)[0], "pro")  # anomalía de reloj no desarma


class RedactTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import config, redact
        self.config = config
        self.redact = redact

    def test_scrub_keeps_hashes(self):
        self.config.save_secrets({"openai": "sk-REALKEY1234567890"})
        out = self.redact.scrub("key=sk-REALKEY1234567890 hash=a1b2c3d4e5f6a7b8")
        self.assertNotIn("sk-REALKEY", out)
        self.assertIn("a1b2c3d4e5f6a7b8", out)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import config
        self.config = config

    def test_word_hash_roundtrip(self):
        stored = self.config.hash_word("varsovia")
        self.assertNotIn("varsovia", str(stored))  # nunca en claro
        self.assertTrue(self.config.verify_word("varsovia", stored))
        self.assertFalse(self.config.verify_word("otra", stored))


class EngineTests(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        _isolate(self)
        from arx.engine import Engine, ProviderError
        self.Engine, self.ProviderError = Engine, ProviderError
        os.environ["ARX_OPENAI_API_KEY"] = "x"
        os.environ["ARX_ANTHROPIC_API_KEY"] = "y"

    def test_fallback_on_failure(self):
        cfg = {"providers": {"openai": "m1", "anthropic": "m2"}, "fallback_order": ["openai", "anthropic"]}

        def post(url, headers, payload):
            if "openai" in url:
                raise ConnectionError("down")
            return {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "ok"}]}

        ans, prov = self.Engine(cfg, post=post).ask([{"role": "user", "content": "hi"}])
        self.assertEqual((prov, ans), ("anthropic", "ok"))  # salta el bloque thinking

    def test_openai_sends_completion_token_cap(self):
        from arx.engine import _build
        _, _, payload = _build("openai", "k", "m", None, [], 16000)
        self.assertEqual(payload["max_completion_tokens"], 16000)


class FleetTests(unittest.TestCase):
    BUS = "81882e82-5547-479a-a969-4ae6a514faed"

    def setUp(self):
        _isolate(self)
        from arx import license as lic
        from arx.modules import fleet
        self.lic, self.fleet = lic, fleet

    def _make_business(self):
        self.lic.activate("K", "h", "o", "v", post=lambda u, p: {"id": "a1"})
        fut = (datetime.now(timezone.utc) + timedelta(days=700)).isoformat()
        self.lic.validate(post=lambda u, p: {"status": "granted", "benefit_id": self.BUS, "expires_at": fut})

    def test_disabled_without_business(self):
        self.assertFalse(self.fleet.enabled())
        self.assertFalse(self.fleet.enroll("http://c", "tok")["ok"])

    def test_enroll_and_report_redacts(self):
        self._make_business()
        self.assertTrue(self.fleet.enabled())
        self.assertTrue(self.fleet.enroll("http://c", "tok",
                        post=lambda u, h, p: {"agent_id": "ag-1", "agent_token": "t"})["ok"])
        from arx import config
        config.save_secrets({**config.load_secrets(), "openai": "sk-SECRET1234567890"})
        cap = {}

        def post(url, headers, payload):
            cap.update(payload)
            return {}

        self.fleet.report([{"detail": "leak sk-SECRET1234567890"}], post=post)
        self.assertNotIn("sk-SECRET", str(cap))


class StateIOTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import config
        self.config = config

    def test_atomic_private_write(self):
        p = self.config.state_dir() / "x.json"
        self.config.write_json(p, {"a": 1})
        self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        self.assertEqual(self.config.read_json(p), {"a": 1})
        self.assertEqual([f for f in os.listdir(p.parent) if f.endswith(".tmp")], [])

    def test_corrupt_json_returns_default(self):
        p = self.config.state_dir() / "y.json"
        p.write_text("{corrupto")
        self.assertEqual(self.config.read_json(p, []), [])


class VersionTests(unittest.TestCase):
    def test_single_version_everywhere(self):
        import re
        import arx
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        # 0.1.2 (05-A9): el snap toma la versión de arx/__init__.py al construir (adopt-info + craftctl set version)
        snap = (root / "snap" / "snapcraft.yaml").read_text()
        self.assertIn("adopt-info: arx", snap)
        self.assertNotRegex(snap, r"(?m)^version:")
        self.assertIn(f"v{arx.__version__}", (root / "README.md").read_text())
        self.assertFalse(re.search(r"^version\s*=", (root / "pyproject.toml").read_text(), re.M),
                         "pyproject debe leer la versión de arx/__init__.py (dynamic)")


class MetricsTests(unittest.TestCase):
    """La métrica pública: falsos positivos altos por host y día, sacada de lo ya registrado."""

    def setUp(self):
        _isolate(self)
        from arx.modules import metrics, response
        self.m, self.r = metrics, response
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def _event(self, days_ago=0, **e):
        import json
        at = (self.now - timedelta(days=days_ago)).isoformat(timespec="seconds")
        with open(self.r._incidents_path(), "a") as f:
            f.write(json.dumps({"at": at, **e}) + "\n")

    def _inc(self, detail, sev="high", days_ago=0, kind="listen_ports", **extra):
        self._event(days_ago, kind="incident", new=True, sev=sev, detail=detail, finding_kind=kind, **extra)

    def test_empty(self):
        self.assertEqual(self.m.compute()["days_covered"], 0)
        self.assertEqual(self.m.run(), 0)

    def test_accepting_a_high_alert_is_a_false_positive(self):
        self._inc("a", days_ago=7)
        self._inc("b", days_ago=1)
        self._event(1, kind="accepted", detail="a")
        m = self.m.compute(7, now=self.now)
        self.assertEqual(m["alerts_high"], 2)
        self.assertEqual(m["false_positives"], 1)
        self.assertEqual(m["unreviewed_high"], 1)
        self.assertAlmostEqual(m["false_positives_per_day"], 1 / 7, places=2)
        self.assertFalse(m["within_target"])

    def test_alerts_nobody_reviewed_are_not_a_success(self):
        """Con 9 alertas sin revisar, decir "dentro del objetivo" sería falso."""
        self._inc("a", days_ago=7)
        m = self.m.compute(7, now=self.now)
        self.assertIsNone(m["within_target"])
        self.assertEqual(m["false_positives"], 0)

    def test_nothing_to_review_is_within_target(self):
        self._event(7, kind="accepted", detail="leve")
        self.assertTrue(self.m.compute(7, now=self.now)["within_target"])

    def test_accepting_something_minor_does_not_count(self):
        self._inc("leve", sev="med")
        self._event(0, kind="accepted", detail="leve")
        self.assertEqual(self.m.compute(now=self.now)["false_positives"], 0)

    def test_unlocking_an_account_is_a_false_positive(self):
        self._event(0, kind="identity_unlocked", detail="x")
        self.assertEqual(self.m.compute(now=self.now)["false_positives"], 1)

    def test_old_events_are_left_out(self):
        self._inc("viejo", days_ago=30)
        self.assertEqual(self.m.compute(7, now=self.now)["alerts_high"], 0)

    def test_short_coverage_is_not_diluted_by_the_window(self):
        self._inc("a", days_ago=2)
        self.assertEqual(self.m.compute(30, now=self.now)["days_covered"], 2)

    def test_what_is_shareable_has_no_names_paths_or_ips(self):
        self._inc("nuevo en login_users: ana@203.0.113.9", kind="login_users")
        with mock.patch("sys.stdout") as out:
            self.m.run(as_json=True)
        text = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertNotIn("ana", text)
        self.assertNotIn("203.0.113.9", text)
        self.assertIn('"login_users": 1', text)

    def test_handle_records_the_kind(self):
        self.r.handle({"kind": "gauge", "sev": "high", "detail": "d"}, cfg={})
        self.assertEqual(self.m.compute()["high_by_kind"], {"gauge": 1})

    def test_damaged_lines_are_skipped(self):
        with open(self.r._incidents_path(), "a") as f:
            f.write("esto no es json\n[1,2]\n")
        self._inc("a")
        self.assertEqual(self.m.compute(now=self.now)["alerts_high"], 1)


class RedactionTests(unittest.TestCase):
    """DoD-9: claves de API, licencias y tokens jamás en logs: incidentes, journal ni errores del motor."""

    KEY, TOKEN = "sk-ant-api03-SECRETOSECRETO1234", "123456789:AAH-bot-secret-token-xyz"
    LIC, ACT = "ARX-LIC-ABCDEF-123456", "act-9f8e7d6c5b"

    def setUp(self):
        self.d = _isolate(self)
        from arx import config, license
        config.save_secrets({"anthropic": self.KEY, "telegram_token": self.TOKEN})
        license.save({"key": self.LIC, "activation_id": self.ACT})
        self.secrets = (self.KEY, self.TOKEN, self.LIC, self.ACT)

    def test_nothing_secret_reaches_any_log(self):
        import contextlib
        import urllib.error
        from arx import config, engine
        from arx.modules import guard, response
        leak = " ".join(self.secrets)
        response.record({"kind": "incident", "detail": f"cmdline: curl -H 'x-api-key: {leak}'", "result": leak})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            guard._print_sweep([{"sev": "high", "detail": f"proceso con {leak}"}],
                               [{"new": True, "tier": 0, "status": leak}], verbose=False)

        def post(url, headers, payload):
            raise urllib.error.URLError(f"http://user:{self.KEY}@proxy.local refused")
        eng = engine.Engine({"providers": {"anthropic": "claude-x"}, "fallback_order": ["anthropic"]}, post=post)
        with self.assertRaises(engine.ProviderError) as err:
            eng.ask([{"role": "user", "content": "hola"}])
        texts = [out.getvalue(), str(err.exception)]
        for root, _, files in os.walk(config.state_dir()):
            for name in files:
                if name not in ("license.json",):  # su almacén legítimo (0600)
                    texts.append(open(os.path.join(root, name), encoding="utf-8", errors="replace").read())
        for text in texts:
            for secret in self.secrets:
                self.assertNotIn(secret, text)
        self.assertIn("redact", texts[0] + texts[1])


class ForensicsTests(unittest.TestCase):
    """F16 (Core) — informe forense sellado (cadena de hash + HMAC), tamper-evident."""

    def setUp(self):
        _isolate(self)
        from arx.modules import forensics, response
        self.f = forensics
        self.r = response

    def _seed(self):
        self.r.record({"kind": "incident", "sev": "high", "tier": 1,
                       "detail": "escaneo desde 203.0.113.7", "status": "bloqueada"})
        self.r.record({"kind": "incident", "sev": "crit", "tier": 2,
                       "detail": "cambió cron desde el sellado", "status": "PENDIENTE"})

    def test_report_has_timeline_and_double_signature(self):
        self._seed()
        rep = self.f.build_report()
        self.assertEqual(len(rep["timeline"]), 2)
        self.assertEqual(rep["summary"]["max_severity"], "crit")
        firma = rep["seal"]
        self.assertTrue(firma["chain"] and firma["hmac"] and firma["key_id"])
        self.assertIn("chain", firma["algo"])

    def test_verify_passes_untampered(self):
        self._seed()
        ok, msg = self.f.verify(self.f.build_report())
        self.assertTrue(ok, msg)

    def test_tamper_in_timeline_breaks_chain(self):
        self._seed()
        rep = self.f.build_report()
        rep["timeline"][0]["detail"] = "nada que ver aquí"  # borrar huellas
        ok, msg = self.f.verify(rep)
        self.assertFalse(ok)
        self.assertIn("cadena", msg)

    def test_tamper_outside_timeline_breaks_hmac(self):
        self._seed()
        rep = self.f.build_report()
        rep["summary"]["incidents"] = 0  # maquillar el resumen deja la cadena intacta…
        ok, msg = self.f.verify(rep)
        self.assertFalse(ok)              # …pero rompe el HMAC
        self.assertIn("HMAC", msg)

    def test_wrong_key_id_is_rejected(self):
        self._seed()
        rep = self.f.build_report()
        rep["seal"]["key_id"] = "deadbeefcafe"
        ok, msg = self.f.verify(rep)
        self.assertFalse(ok)
        self.assertIn("otra clave", msg)

    def test_recomputed_chain_is_caught_by_the_hmac(self):
        """La cadena sola no protege: quien altera puede recalcularla. Lo detecta el HMAC."""
        self._seed()
        rep = self.f.build_report()
        rep["timeline"][0]["detail"] = "nada que ver aquí"
        rep["seal"]["chain"] = self.f._chain(rep["timeline"])
        ok, msg = self.f.verify(rep)
        self.assertFalse(ok)
        self.assertIn("HMAC", msg)

    def test_observe_mode_is_not_reported_as_actions_taken(self):
        """Un informe forense no puede decir que se actuó si solo se propuso."""
        self._seed()  # Tier 1 y Tier 2 sin ejecutar nada
        self.assertEqual(self.f.build_report()["summary"]["actions_taken"], 0)
        self.r.record({"kind": "incident", "tier": 1, "detail": "x", "status": "bloqueada",
                       "revert": {"tool": "nft_ip", "ip": "203.0.113.7"}})
        self.r.record({"kind": "tier2_executed", "detail": "y", "result": "restaurado"})
        self.assertEqual(self.f.build_report()["summary"]["actions_taken"], 2)

    def test_malformed_report_never_raises(self):
        self._seed()
        good = self.f.build_report()
        for bad in ({"seal": []}, {"seal": {}}, {},
                    {**good, "seal": {**good["seal"], "hmac": 5}},
                    {**good, "seal": {**good["seal"], "hmac": "á"}},
                    {**good, "timeline": "x"}):
            ok, _ = self.f.verify(bad)
            self.assertFalse(ok, bad.get("seal"))

    def test_verify_does_not_create_a_key(self):
        from arx import config
        self._seed()
        rep = self.f.build_report()
        sec = config.load_secrets()
        sec.pop("forensic_hmac_key")
        config.save_secrets(sec)
        ok, msg = self.f.verify(rep)
        self.assertFalse(ok)
        self.assertIn("no tiene la clave", msg)
        self.assertNotIn("forensic_hmac_key", config.load_secrets())

    def test_known_secrets_are_redacted_before_sealing(self):
        from arx import config
        config.save_secrets({"openai": "clave-super-secreta-123"})
        self.r.record({"kind": "incident", "sev": "high", "tier": 0,
                       "detail": "argv: curl -H 'Authorization: clave-super-secreta-123'"})
        rep = self.f.build_report()
        self.assertNotIn("clave-super-secreta-123", str(rep["timeline"]))
        self.assertTrue(self.f.verify(rep)[0])

    def test_report_survives_json_roundtrip_with_hostile_text(self):
        import json
        self.r.record({"kind": "incident", "tier": 0, "detail": "ruta \udcff\x1b[2K\nfalsa"})
        rep = json.loads(json.dumps(self.f.build_report()))
        self.assertTrue(self.f.verify(rep)[0])

    def test_since_filters_and_empty_is_signed(self):
        rep = self.f.build_report(since="2999-01-01T00:00:00+00:00")  # futuro → vacío
        self.assertEqual(rep["timeline"], [])
        ok, _ = self.f.verify(rep)           # un informe vacío también va sellado y verifica
        self.assertTrue(ok)


class OldReportTests(unittest.TestCase):
    """Un informe sellado por una versión anterior es evidencia: no puede dejar de verificarse."""

    def setUp(self):
        _isolate(self)
        from arx.modules import forensics
        self.f = forensics

    def _old_report(self):
        import hashlib
        import hmac
        key, key_id = self.f._hmac_key()
        timeline = [{"at": "2026-11-05T00:00:00+00:00", "kind": "x", "detail": "escaneo desde 203.0.113.9"}]
        chain = self.f._chain(timeline)
        report = {"meta": {"arx_forensics": 1, "id": "abc", "generado": "2026-11-05", "desde": None},
                  "cronologia": timeline, "resumen": {"incidentes": 1}}
        mac = hmac.new(key, self.f._canonical(report | {"chain": chain}), hashlib.sha256).hexdigest()
        report["firma"] = {"algo": "sha256-chain + hmac-sha256", "key_id": key_id, "chain": chain, "hmac": mac}
        return report

    def test_an_old_report_still_verifies(self):
        self.assertTrue(self.f.verify(self._old_report())[0])

    def test_altering_an_old_report_is_still_caught(self):
        report = self._old_report()
        report["cronologia"][0]["detail"] = "borrado"
        self.assertFalse(self.f.verify(report)[0])
        report = self._old_report()
        report["resumen"]["incidentes"] = 0
        self.assertFalse(self.f.verify(report)[0])

    def test_an_old_key_cannot_be_slipped_into_a_new_report(self):
        report = self.f.build_report()
        self.assertTrue(self.f.verify(report)[0])
        report["firma"] = {"forged": True}
        self.assertFalse(self.f.verify(report)[0])

    def test_the_whole_command_saves_and_verifies_a_report(self):
        """Lo que hace `arx forensics`, de principio a fin, y lo que hace después `--verify`."""
        import glob

        from arx import config
        with mock.patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(self.f.run(), 0)
            saved = glob.glob(os.path.join(str(config.state_dir()), "**", "forensic-*.json"), recursive=True)
            self.assertTrue(saved)
            self.assertEqual(self.f.run(verify_path=saved[0]), 0)

    def test_a_new_report_cannot_pose_as_an_old_one(self):
        report = self.f.build_report()
        report["firma"], report["cronologia"] = report.pop("seal"), report.pop("timeline")
        self.assertFalse(self.f.verify(report)[0])


if __name__ == "__main__":
    unittest.main()
