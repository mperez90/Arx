"""rc7 · lo que una intrusión confirmada deja bloqueado (su C2, su origen) no caduca: espera a que una persona lo
mantenga, lo haga permanente o lo levante (decisión de Mauricio, 2026-12-10: «a los 7 días pueden volver con un ataque
mayor»). Un reinicio no se lo devuelve al atacante, y se recuerda cada semana mientras nadie decida."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import actions, response  # noqa: E402


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in old.items()])
        self.nft: list[list[str]] = []
        self.kernel: set[str] = set()   # lo que hay en los conjuntos de nftables

        def run(argv, **kw):
            argv = [str(a) for a in argv]
            self.nft.append(argv)
            if argv[:4] == ["nft", "add", "element", "inet"]:
                self.kernel.add(f"{argv[5]} {argv[6]}")
            if argv[:4] == ["nft", "delete", "element", "inet"]:
                self.kernel = {k for k in self.kernel if not k.startswith(argv[5])}
            return _R(0)
        for p in (mock.patch.object(response.subprocess, "run", run),
                  mock.patch.object(response, "_nft_available", lambda: True),
                  mock.patch.object(response, "_nft_setup", lambda: True),
                  # lo que se añade aquí no estaba antes en el kernel (las órdenes se miran una a una)
                  mock.patch.object(response, "_nft_has", lambda name, el: False),
                  mock.patch.object(response, "_never_block_ips", lambda: set()),
                  mock.patch.object(response, "record", lambda e: None)):
            p.start()
            self.addCleanup(p.stop)

    def cut(self, ip="45.9.148.4", port=443, user="test"):
        return response.cut_c2(ip, port, user)


class CutWithNoTimeLimit(Base):
    def test_the_c2_of_an_intrusion_has_no_timeout_and_waits_for_someone(self):
        msg = self.cut()
        self.assertIn("sin plazo", msg)
        add = next(c for c in self.nft if c[:4] == ["nft", "add", "element", "inet"])
        self.assertEqual(add[5], "c2_out4")
        # 0.1.2, 03-H5: en el kernel, el plazo largo que Arx renueva (si Arx deja de correr, no se queda para siempre)
        self.assertIn(f"timeout {response.LONG_NATIVE_MIN}m", add[6])
        (b,) = response._load_blocks()
        self.assertEqual((b["decision"], b["group"], b["expires_at"]), ("pending", "intrusion:test", None))
        self.assertIsNotNone(response._parse_dt(b["native_until"]))
        self.assertTrue(response._holds_until_human(b))
        self.assertEqual(response.pending_decisions()[0]["group"], "intrusion:test")

    def test_the_clock_never_lifts_it(self):
        self.cut()
        later = response._now() + timedelta(days=30)
        response.expire_blocks(now=later)
        self.assertEqual(len(response._load_blocks()), 1)
        (item,) = [i for i in response.undoable(now=later) if i["kind"] == "block"]
        self.assertIsNone(item["until"])                        # «hasta que decidas»

    def test_a_reboot_does_not_give_the_channel_back(self):
        self.cut()
        self.kernel.clear()                                      # reinicio o `flush ruleset`
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_has", lambda name, el: f"{name} {{ {el} }}" in self.kernel):
            found = response.restore_kernel_blocks()
        self.assertEqual(found["kind"], "firewall_reset")
        back = [c for c in self.nft if c[:4] == ["nft", "add", "element", "inet"]][-1]
        # repuesto, sin plazo para Arx (en el kernel, el largo que renueva)
        self.assertEqual(back[5:], ["c2_out4", f"{{ 45.9.148.4 . 443 timeout {response.LONG_NATIVE_MIN}m }}"])


class Decisions(Base):
    def test_keep_stops_the_reminders_and_stays(self):
        self.cut()
        ok, msg = response.decide_blocks("intrusion:test", "kept", "prueba")
        self.assertTrue(ok, msg)
        (b,) = response._load_blocks()
        self.assertEqual(b["decision"], "kept")
        self.assertEqual(response.pending_decisions(), [])
        self.assertIsNone(response.remind_decisions())

    def test_permanent_comes_back_even_if_the_block_registry_is_lost(self):
        self.cut()
        self.assertTrue(response.decide_blocks("45.9.148.4:443", "permanent", "prueba")[0])
        response._save_blocks([])                                # el registro se perdió
        self.assertEqual(response.ensure_permanent(), 1)
        (b,) = response._load_blocks()
        self.assertEqual((b["decision"], b["revert"]["ip"]), ("permanent", "45.9.148.4"))

    def test_lift_removes_it_from_the_kernel_and_from_the_permanent_list(self):
        self.cut()
        response.decide_blocks("intrusion:test", "permanent", "prueba")
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_apply_revert", lambda r: "levantado"):
            ok, msg = response.lift_blocks("intrusion:test", "prueba")
        self.assertTrue(ok, msg)
        self.assertEqual(response._load_blocks(), [])
        self.assertEqual(response._permanent(), [])
        self.assertEqual(response.ensure_permanent(), 0)        # no vuelve: se levantó a propósito

    def test_arx_undo_lifts_it_too(self):
        self.cut()
        (b,) = response._load_blocks()
        with mock.patch.object(response, "_is_linux_root", lambda: False):
            ok, msg = response.undo(b["fp"][:10])
        self.assertTrue(ok, msg)
        self.assertEqual(response._load_blocks(), [])

    def test_nothing_else_matches(self):
        self.cut()
        self.assertFalse(response.decide_blocks("intrusion:otra", "kept", "prueba")[0])
        self.assertFalse(response.decide_blocks("abc", "kept", "prueba")[0])   # un prefijo de huella corto no vale
        self.assertFalse(response.decide_blocks("intrusion:test", "lift", "prueba")[0])


class Reminder(Base):
    def test_once_a_week_while_someone_has_to_decide(self):
        self.cut()
        now = response._now()
        first = response.remind_decisions(now=now)
        self.assertEqual(first["kind"], "block_decisions")
        self.assertEqual(first["target"]["groups"], ["intrusion:test"])
        self.assertIsNone(response.remind_decisions(now=now + timedelta(days=3)))
        self.assertIsNotNone(response.remind_decisions(now=now + timedelta(days=8)))


class Buttons(Base):
    def test_the_alert_offers_keep_permanent_and_lift(self):
        self.assertEqual(actions.block_decision_offers("intrusion:test", "x"), [])   # nada pendiente: sin botones
        self.cut()
        offers = actions.block_decision_offers("intrusion:test", "x")
        self.assertEqual([o["action"] for o in offers], ["hold", "permanent", "share", "lift"])
        hold, perm, share, lift = offers
        self.assertFalse(actions.needs_code(hold))     # endurecer: sin código
        self.assertFalse(actions.needs_code(perm))
        self.assertFalse(actions.needs_code(share))
        self.assertTrue(actions.needs_code(lift))      # aflojar: con código
        token = actions.issue(lift)
        ok, msg = actions.execute(token, "telegram")
        self.assertFalse(ok)
        self.assertIn("código", msg)
        self.assertEqual(len(response._load_blocks()), 1)
        ok, msg = actions.execute(actions.issue(perm), "telegram")
        self.assertTrue(ok, msg)
        self.assertEqual(response._load_blocks()[0]["decision"], "permanent")

    def test_the_weekly_reminder_carries_the_buttons(self):
        self.cut()
        finding = response.remind_decisions()
        offers = actions.offers(finding, {"fp": "x"})
        self.assertEqual([o["action"] for o in offers], ["hold", "permanent", "share", "lift"])

    def test_the_console_needs_the_code_only_to_lift(self):
        from arx.console import relay
        self.assertIn("lift", relay.NEEDS_CODE)
        self.assertNotIn("hold", relay.NEEDS_CODE)
        self.assertNotIn("permanent", relay.NEEDS_CODE)
        for ref in ("intrusion:test", "45.9.148.4", "45.9.148.4:443", "2001:db8::1:443"):
            self.assertTrue(relay.valid_ref("hold", ref), ref)
        for ref in ("intrusion:te st", "x\ny", "<script>", ""):
            self.assertFalse(relay.valid_ref("lift", ref), ref)


class OriginOfAnIntrusion(Base):
    def test_the_origin_of_a_confirmed_intrusion_has_no_time_limit(self):
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "protected_reason", lambda f, cfg: None):
            msg = response._block_origin("185.220.101.4", "test", {}, indefinite=True)
        self.assertIn("sin plazo", msg)
        add = next(c for c in self.nft if c[:4] == ["nft", "add", "element", "inet"])
        self.assertEqual(add[5:], ["block_ipv4", f"{{ 185.220.101.4 timeout {response.LONG_NATIVE_MIN}m }}"])
        (b,) = response._load_blocks()
        self.assertEqual((b["decision"], b["group"]), ("pending", "intrusion:test"))

    def test_a_brute_force_origin_still_expires(self):
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "protected_reason", lambda f, cfg: None):
            response._block_origin("185.220.101.4", "test", {})
        add = next(c for c in self.nft if c[:4] == ["nft", "add", "element", "inet"])
        self.assertIn("timeout", add[6])
        (b,) = response._load_blocks()
        self.assertNotIn("decision", b)


if __name__ == "__main__":
    unittest.main()
