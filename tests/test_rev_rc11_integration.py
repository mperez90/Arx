"""Revisión de la integración de la red por pares (pista Q, rc11, sobre 7be1723): pruebas de mecánica que faltaban y
un defecto en rojo. Lo de compartir un bloqueo (decide_blocks «shared») y la vista previa ya lo cubre test_0104.

  · intrusion.contain → peers.consider: el origen y el C2 de una intrusión contenida quedan como candidatos de la red
    (si este host participa), y un fallo de la red nunca rompe la contención.
  · peers.consider: solo participando, una vez por IP cada 7 días, bandeja con tope, nunca una red entera.
  · setup: la pregunta de la red solo con IA y «no» por defecto.
    HZ#6  con `network.max_reviews_day` no numérico en la configuración, `arx setup` muere (ValueError) al imprimir la
          pregunta; peers.settings sí lo tolera.
  · arx network: subórdenes y argumentos; join y leave piden root.
  · vaccines.network_due: sin maestra no hay canal; la de laboratorio solo con net = lab.
  · peers.due: nunca un segundo hilo de la red mientras corre uno.

Corre con:  python -m unittest tests.test_rev_rc11_integration
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import cli, config  # noqa: E402
from arx.modules import intrusion, peers, response, setup, telegram, vaccines  # noqa: E402

import _intrusion_base as ti  # noqa: E402  (su Base no tiene pruebas propias: heredarla no las repite)

C2 = "195.24.237.240"


def _c2_block(ip=C2, group="intrusion:test", fp="c2aaaaaaaa"):
    return {"fp": fp, "kind": "c2_contact", "decision": "pending", "group": group, "detail": f"C2 {ip}:80",
            "applied_at": "2026-12-10T00:29:27+00:00", "revert": {"tool": "nft_c2", "ip": ip, "port": 80},
            "expires_at": None}


class _Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": os.path.join(self.tmp, "cfg"),
                                         "ARX_STATE_DIR": os.path.join(self.tmp, "state")})
        p.start()
        self.addCleanup(p.stop)
        # exist_ok: un hilo rezagado de otra prueba puede crear el directorio del estado entre el patch y aquí (la CI
        # de 5dfa1cf falló una vez con FileExistsError).
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)

    def participate(self, on=True):
        config.save_config({"network": {"participate": on}})


class ContainHandsToTheNetwork(ti.Base):
    """intrusion.contain → peers.consider con los bloqueos de ESA intrusión."""

    def _contain(self, consider):
        response._save_blocks([_c2_block(), _c2_block("45.9.148.4", group="intrusion:other", fp="otherbbbbb")])
        with mock.patch.object(peers, "consider", consider), \
                mock.patch.object(intrusion, "_evidence", lambda s, u=None: []), \
                mock.patch.object(intrusion, "_can_log_in", lambda u, ips=None: False), \
                mock.patch.object(response, "_load_pending", lambda: []), \
                mock.patch.object(response, "_save_pending", lambda p: None):
            return intrusion.contain("test", {"signals": [], "ips": []}, {}, True)

    def test_its_blocks_become_candidates(self):
        calls = []
        self._contain(lambda b, by: calls.append((b["fp"], by)) or True)
        self.assertEqual(calls, [("c2aaaaaaaa", "ai")], "solo los bloqueos de esa intrusión, y los decidió la IA")

    def test_a_network_failure_never_breaks_containment(self):
        def broken(b, by):
            raise RuntimeError("sin red")
        rep = self._contain(broken)
        self.assertIsInstance(rep, dict)


class ConsiderLimits(_Isolated):
    def test_only_when_participating(self):
        self.participate(False)
        self.assertFalse(peers.consider(_c2_block(), "operator"))
        self.assertEqual(peers._load().get("outbox") or {}, {})

    def test_once_per_address_every_seven_days(self):
        self.participate()
        self.assertTrue(peers.consider(_c2_block(), "operator"))
        self.assertFalse(peers.consider(_c2_block(fp="dddddddddd"), "operator"))
        later = time.time() + 7 * 86400 + 1
        with mock.patch.object(peers.time, "time", lambda: later):
            self.assertTrue(peers.consider(_c2_block(fp="eeeeeeeeee"), "operator"))

    def test_the_outbox_keeps_the_newest_fifty(self):
        self.participate()
        t0 = time.time()
        for i in range(peers.MAX_OUTBOX + 5):
            with mock.patch.object(peers.time, "time", lambda i=i: t0 + i):
                self.assertTrue(peers.consider(_c2_block(f"185.220.{100 + i // 250}.{i % 250 + 1}", fp=f"{i:010x}"),
                                               "operator"))
        box = peers._load()["outbox"]
        self.assertEqual(len(box), peers.MAX_OUTBOX)
        self.assertNotIn("185.220.100.1", box, "la más vieja sale")
        self.assertIn(f"185.220.100.{peers.MAX_OUTBOX + 5}", box)

    def test_never_a_whole_network_nor_a_private_address(self):
        self.participate()
        net = {**_c2_block(), "kind": "auth_bruteforce", "revert": {"tool": "nft_net", "net": "185.220.101.0/24"}}
        self.assertFalse(peers.consider(net, "operator"))
        self.assertFalse(peers.consider(_c2_block("10.0.0.15"), "operator"))


class SetupNetworkQuestion(_Isolated):
    WORD = "una-palabra-larga-y-segura-2026"

    def setUp(self):
        super().setUp()
        for name in ("bot_name", "detect_chat_id"):
            p = mock.patch.object(telegram, name, lambda *a, **k: None)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(os.environ, {"ARX_TEST_OPENAI": "sk-test-0123456789"})
        p.start()
        self.addCleanup(p.stop)

    def _setup(self, **answers):
        path = os.path.join(self.tmp, "respuestas.json")
        with open(path, "w") as f:
            json.dump({"lang": "es", "admin_name": "mperez", "admin_key": self.WORD, "telemetry": False, **answers}, f)
        os.chmod(path, 0o600)
        with redirect_stdout(io.StringIO()):
            rc = setup.run(answers=path)
        return rc, (config.load_config().get("network") or {})

    def test_with_ai_and_yes_it_joins(self):
        rc, net = self._setup(openai_key="env:ARX_TEST_OPENAI", network=True)
        self.assertEqual((rc, net.get("participate")), (0, True))

    def test_default_is_no(self):
        rc, net = self._setup(openai_key="env:ARX_TEST_OPENAI")
        self.assertEqual((rc, net.get("participate")), (0, False))

    def test_without_ai_it_never_joins(self):
        rc, net = self._setup(network=True)
        self.assertEqual((rc, net.get("participate")), (0, False))

    def test_a_non_numeric_review_quota_does_not_break_setup(self):
        config.save_config({"network": {"max_reviews_day": "diez", "participate": True}})
        rc, net = self._setup(openai_key="env:ARX_TEST_OPENAI", network=True)
        self.assertEqual((rc, net.get("participate")), (0, True))


class NetworkCommand(_Isolated):
    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                rc = cli.main(["network", *argv])
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def test_reviews_lists_what_this_host_judged(self):
        peers._save({"voted": {"ab" * 32: {"at": 1_765_400_000, "verdict": "insufficient", "target": "185.220.101.5"}}})
        rc, out, _ = self._cli("reviews")
        self.assertEqual(rc, 0)
        self.assertIn("185.220.101.5", out)
        self.assertIn("insufficient", out)

    def test_preview_needs_a_reference(self):
        rc, _, err = self._cli("preview")
        self.assertEqual(rc, 2)
        self.assertIn("ref", err)

    def test_preview_of_an_unknown_block(self):
        rc, out, _ = self._cli("preview", "nada")
        self.assertEqual(rc, 1)

    @unittest.skipIf(os.geteuid() == 0, "como root, join sí escribe la configuración")
    def test_join_and_leave_need_root(self):
        for action in ("join", "leave"):
            rc, _, _ = self._cli(action)
            self.assertEqual(rc, 1, action)
        self.assertNotIn("network", config.load_config() or {})


class NetworkDue(_Isolated):
    LAB = "aa" * 32

    def test_no_master_no_channel(self):
        with mock.patch.object(vaccines, "ASL_PUBKEY", ""):
            self.assertFalse(vaccines.network_due())

    def test_lab_master_only_with_net_lab(self):
        with mock.patch.object(vaccines, "ASL_PUBKEY", ""):
            config.save_config({"network": {"net": "lab", "lab_master": self.LAB}})
            self.assertTrue(vaccines.network_due())
            config.save_config({"network": {"net": "prod", "lab_master": self.LAB}})
            self.assertFalse(vaccines.network_due(), "la maestra de laboratorio nunca abre el canal en prod")


class NoSecondThread(_Isolated):
    def test_due_is_false_while_a_cycle_runs(self):
        cfg = {"network": {"participate": True}}
        self.assertTrue(peers.due(cfg))
        peers._running.set()
        self.addCleanup(peers._running.clear)
        self.assertFalse(peers.due(cfg))

    def test_participate_safely_never_runs_twice(self):
        calls = []
        peers._running.set()
        self.addCleanup(peers._running.clear)
        with mock.patch.object(peers, "participate", lambda cfg: calls.append(cfg)):
            peers.participate_safely({})
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
