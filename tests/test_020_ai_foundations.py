"""v0.1.0 · fase 2 · cimientos del operador IA: uso medido, huella de comportamiento y memoria de reversiones (E5, E8).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import engine  # noqa: E402
from arx.ai import decisions, fingerprint, usage  # noqa: E402
from arx.modules import response  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

DAY = 86400.0
T0 = 1_796_000_000.0


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")


class Usage(_State):
    def test_what_the_provider_says_it_charged(self):
        self.assertEqual(engine.usage_of("anthropic", {"usage": {"input_tokens": 100, "cache_read_input_tokens": 50,
                                                                 "output_tokens": 20}}), (150, 20))
        self.assertEqual(engine.usage_of("openai", {"usage": {"prompt_tokens": 7, "completion_tokens": 3}}), (7, 3))
        self.assertEqual(engine.usage_of("kimi", {}), (0, 0))

    def test_engine_counts_and_uses_the_model_of_its_role(self):
        seen, counted = [], []
        cfg = {"providers": {"openai": "big"}, "ai": {"models": {"triage": {"openai": "small"}}}}

        def post(url, headers, payload):
            seen.append(payload["model"])
            return {"choices": [{"message": {"content": "hola"}}], "usage": {"prompt_tokens": 9, "completion_tokens": 2}}
        with mock.patch.object(engine.config, "get_api_key", lambda p: "k"):
            e = engine.Engine(cfg, post=post, role="triage", on_usage=lambda *a: counted.append(a))
            self.assertEqual(e.ask([{"role": "user", "content": "x"}])[0], "hola")
            engine.Engine(cfg, post=post).ask([{"role": "user", "content": "x"}])
        self.assertEqual(seen, ["small", "big"])
        self.assertEqual(counted, [("openai", "small", 9, 2, "triage", 0)])

    def test_money_only_with_a_known_price(self):
        cfg = {"ai": {"prices": {"claude-sonnet-*": [3, 15]}}}
        usage.record("anthropic", "claude-sonnet-5-5", 1_000_000, 100_000, cfg=cfg, now=T0)
        self.assertAlmostEqual(usage.day(T0)["usd"], 4.5)
        usage.record("kimi", "k2", 10, 10, cfg=cfg, now=T0)
        self.assertFalse(usage.day(T0)["priced"])  # hoy hay un modelo sin precio: el dinero es un mínimo

    def test_measured_kimi_prices_and_the_cache(self):
        """A3: Moonshot no publica sus precios donde Arx pueda leerlos: los medidos (saldo real, 2026-12-09) son el
        valor por defecto; los tuyos mandan. La entrada de caché, a su precio si se conoce; si no, como entrada."""
        usage.record("kimi", "kimi-k3.1-pro", 71881, 32, "decision", now=T0)
        self.assertAlmostEqual(usage.day(T0)["usd"], (71881 * 2 + 32 * 10) / 1e6)
        # la misma entrada, servida de la caché (medido: 0,014989 USD con 71680 de caché, 134 sin y 40 de salida)
        self.assertAlmostEqual(usage.cost("kimi-k3.1-pro", 71814, 40, 71680), 0.014989, delta=0.00003)
        self.assertEqual(usage.price_full("kimi-k3", {})[3], "measured")
        self.assertEqual(usage.price_full("kimi-k3", {"ai": {"prices": {"kimi-*": [1, 2, 0.1]}}}),
                         (1.0, 2.0, 0.1, "config"))
        self.assertAlmostEqual(usage.cost("x", 1_000_000, 0, 600_000, {"ai": {"prices": {"x": [1, 2, 0.1]}}}), 0.46)
        self.assertAlmostEqual(usage.cost("x", 1_000_000, 0, 600_000, {"ai": {"prices": {"x": [1, 2]}}}), 1.0)
        self.assertIsNone(usage.cost("unknown-model", 10, 10))

    def test_the_engine_reads_the_cache_of_each_provider(self):
        self.assertEqual(engine.cached_of("kimi", {"usage": {"prompt_tokens_details": {"cached_tokens": 70000}}}),
                         70000)
        self.assertEqual(engine.cached_of("anthropic", {"usage": {"cache_read_input_tokens": 5}}), 5)
        self.assertEqual(engine.cached_of("openai", {"usage": {}}), 0)

    def test_soft_budget_in_money_or_in_tokens(self):
        usage.record("openai", "m", 600, 500, now=T0)
        self.assertTrue(usage.over_soft_budget({"ai": {"soft_budget_tokens": 1000}}, now=T0))
        self.assertFalse(usage.over_soft_budget({"ai": {"soft_budget_tokens": 5000}}, now=T0))
        self.assertFalse(usage.over_soft_budget({}, now=T0))

    def test_an_anomalous_day_is_noticed(self):
        for i in range(4):
            usage.record("openai", "m", 1000, 0, now=T0 + i * DAY)
        self.assertIsNone(usage.anomaly(now=T0 + 3 * DAY))
        usage.record("openai", "m", 9000, 0, now=T0 + 4 * DAY)
        self.assertEqual(usage.anomaly(now=T0 + 4 * DAY), {"today": 9000, "mean": 1000})


class Fingerprint(_State):
    def test_same_behavior_same_print_and_pids_do_not_matter(self):
        a = {"kind": "reverse_shell", "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.5", "port": 4444,
                                                 "pids": [101]}}
        b = {"kind": "reverse_shell", "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.5", "port": 4444,
                                                 "pids": [202]}}
        c = {"kind": "reverse_shell", "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.6", "port": 4444}}
        with mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): "h1"):
            self.assertEqual(fingerprint.behavior(a)["fp"], fingerprint.behavior(b)["fp"])
            self.assertNotEqual(fingerprint.behavior(a)["fp"], fingerprint.behavior(c)["fp"])

    def test_another_binary_at_the_same_path_is_another_behavior(self):
        p = os.path.join(self.tmp, "tool")
        with open(p, "wb") as f:
            f.write(b"one")
        f1 = fingerprint.behavior({"kind": "executables", "item": p, "target": {"exe": p}})
        os.unlink(p)
        with open(p, "wb") as f:
            f.write(b"two")
        f2 = fingerprint.behavior({"kind": "executables", "item": p, "target": {"exe": p}})
        self.assertNotEqual(f1["fp"], f2["fp"])
        self.assertEqual(len(f1["parts"]["exe_sha256"]), 64)

    def test_parts_by_kind(self):
        login = fingerprint.parts_of({"kind": "login_users", "target": {"user": "bob@198.51.100.4",
                                                                        "access": {"fingerprint": "SHA256:abc"}}})
        self.assertEqual((login["user"], login["origin"], login["key"]), ("bob", "198.51.100.4", "SHA256:abc"))
        scan = fingerprint.parts_of({"kind": "port_scan", "target": {"ip": "198.51.100.9"}})
        self.assertEqual(scan["origin"], "198.51.100.9")
        unit = fingerprint.parts_of({"kind": "unexpected_exec", "target": {"cgroup": "system.slice/nginx.service/x"}})
        self.assertEqual(unit["unit"], "nginx.service")
        self.assertEqual(fingerprint.argv_shape(["curl", "-o", "/tmp/a1b2c3d4e5f6a7", "http://h:8080/x"]),
                         "curl -o /tmp/H http://h:N/x")


class Decisions(_State):
    NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    def test_a_reversion_is_remembered_and_expires(self):
        self.assertTrue(decisions.record_reverted("abc", "undo", detail="x", sev="high", now=self.NOW))
        self.assertEqual(decisions.reverted("abc", now=self.NOW)["by"], "undo")
        self.assertIsNone(decisions.reverted("abc", now=self.NOW + timedelta(days=91)))
        self.assertFalse(decisions.record_reverted(None, "undo"))

    def test_more_severe_now_is_a_new_case(self):
        decisions.record_reverted("abc", "undo", sev="med", now=self.NOW)
        self.assertIsNotNone(decisions.still_reverted("abc", "med", now=self.NOW))
        self.assertIsNotNone(decisions.still_reverted("abc", "low", now=self.NOW))
        self.assertIsNone(decisions.still_reverted("abc", "crit", now=self.NOW))

    def test_forget_and_list(self):
        decisions.record_reverted("abc", "undo", now=self.NOW)
        self.assertEqual([d["bfp"] for d in decisions.listed(now=self.NOW)], ["abc"])
        self.assertTrue(decisions.forget("abc"))
        self.assertEqual(decisions.listed(now=self.NOW), [])


@_fakeproc.isolated
class ReversalFlow(_State):
    """E5 de punta a punta: Arx actúa → lo deshaces → el mismo comportamiento vuelve → se avisa y no se actúa."""

    def finding(self):
        return {"kind": "reverse_shell", "sev": "crit", "detail": "shell → 203.0.113.5:4444",
                "fp_key": "reverse_shell|/usr/bin/python3|203.0.113.5:4444",
                "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.5", "port": 4444, "pids": [4242]}}

    def test_undo_then_reappearance(self):
        executed = []
        with mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): "h1"), \
                mock.patch.object(response, "_is_linux_root", lambda: False), \
                mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_execute_tier1",
                                  lambda f, cfg: executed.append(f) or response.register_block(
                                      f, {"tool": "nft_c2", "ip": "203.0.113.5", "port": 4444}) or
                                  ("canal cortado", {"tool": "nft_c2"})):
            o1 = response.handle(self.finding(), enforce=True, cfg={})
            self.assertEqual(o1["tier"], 1)
            self.assertEqual(len(executed), 1)
            bfp = response._load_blocks()[0]["bfp"]
            ok, _ = response.undo(response._load_blocks()[0]["fp"][:10])
            self.assertTrue(ok)
            self.assertEqual(decisions.reverted(bfp)["by"], "undo")
            again = self.finding()
            again["target"]["pids"] = [5151]
            response._save_findings({})  # que vuelva como nuevo
            o2 = response.handle(again, enforce=True, cfg={})
        self.assertEqual(len(executed), 1)  # no se volvió a actuar
        self.assertEqual(o2["tier"], 0)
        self.assertIn("revertiste", o2["status"])

    def test_expiry_is_not_a_human_decision(self):
        with mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): "h1"), \
                mock.patch.object(response, "_is_linux_root", lambda: False), \
                mock.patch.object(response, "record", lambda e: None):
            response.register_block(self.finding(), {"tool": "nft_c2", "ip": "203.0.113.5", "port": 4444}, ttl_min=0)
            response.expire_blocks(now=datetime.now(timezone.utc) + timedelta(minutes=1))
        self.assertEqual(decisions.listed(), [])


if __name__ == "__main__":
    unittest.main()


class Notices(_State):
    """El operador avisa por su cuenta como mucho una vez: gasto anómalo (al día) y la oferta de salir de la sombra."""

    def test_anomaly_once_a_day_and_offer_once(self):
        from arx.modules import guard
        sent = []
        for i in range(4):
            usage.record("openai", "m", 1000, 0, now=T0 + i * DAY)
        usage.record("openai", "m", 9000, 0, now=T0 + 4 * DAY)
        with mock.patch.object(guard.notify, "channels", lambda cfg=None: ["telegram"]), \
                mock.patch.object(guard.notify, "send", lambda text, cfg=None, **k: sent.append(text)), \
                mock.patch("arx.ai.cli.offer", lambda cfg: "oferta"):
            guard._ai_notices({}, now=T0 + 4 * DAY)
            guard._ai_notices({}, now=T0 + 4 * DAY + 60)
        self.assertEqual(len(sent), 2)
        self.assertIn("9.000", sent[0])   # 0.1.2 (ia, O-E): con separador de miles
        self.assertEqual(sent[1], "oferta")
