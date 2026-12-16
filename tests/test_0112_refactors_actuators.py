"""0.1.2 · refactors (05-B, R1): el registro de herramientas de contención (response.actuators.REGISTRY) y lo que se
despacha por él: la orden que deshace cada una, deshacerla, comprobar que está y sus propiedades.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from types import MappingProxyType  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

# las claves que quedan guardadas en el estado: no se renombran nunca
TOOLS = {"nft", "nft_ip", "nft_c2", "nft_c2u", "nft_c2s", "nft_c2u_peer", "nft_tarpit", "nft_flood", "nft_ctr_iso",
         "nft_net", "nft_scan", "ufw", "ufw_ip", "nft_exfil", "cpuquota", "sigstop", "confine", "ctr_freeze",
         "pkg_rollback", "usermod"}


class FakeActuator(response.Actuator):
    tool = "fake"

    def __init__(self):
        self.calls = []

    def argv(self, rv):
        self.calls.append(("argv", rv))
        return ["true", "fake"]

    def revert(self, rv):
        self.calls.append(("revert", rv))
        return "deshecho"


class TheRegistry(unittest.TestCase):
    def test_the_tools_are_the_persisted_names(self):
        self.assertEqual(set(response.REGISTRY), TOOLS)
        for tool, act in response.REGISTRY.items():
            self.assertEqual(act.tool, tool)
            self.assertIsInstance(act, response.Actuator)

    def test_it_is_closed(self):
        self.assertIsInstance(response.REGISTRY, MappingProxyType)
        with self.assertRaises(TypeError):
            response.REGISTRY["otra"] = FakeActuator()

    def test_the_nft_elements_are_those_of_the_element_table(self):
        self.assertEqual(response.NFT_TOOLS, tuple(response._NFT_ELEMENT))

    def test_of_only_a_known_text_tool(self):
        self.assertIs(response.of({"tool": "nft_ip", "ip": "203.0.113.7"}), response.REGISTRY["nft_ip"])
        for rv in (None, 42, "ufw delete deny 22/tcp", {}, {"tool": "otra"}, {"tool": ["nft"]}, {"tool": 7}):
            self.assertIsNone(response.of(rv), rv)


class DispatchThroughTheRegistry(unittest.TestCase):
    def setUp(self):
        self.fake = FakeActuator()
        p = mock.patch.object(response, "REGISTRY", MappingProxyType({**response.REGISTRY, "fake": self.fake}))
        p.start()
        self.addCleanup(p.stop)

    def test_argv_and_revert_go_to_the_tool(self):
        rv = {"tool": "fake", "x": 1}
        self.assertEqual(response._revert_argv(rv), ["true", "fake"])
        self.assertEqual(response._apply_revert(rv), "deshecho")
        self.assertEqual(self.fake.calls, [("argv", rv), ("revert", rv)])

    def test_an_unknown_tool_is_nothing(self):
        self.assertIsNone(response._revert_argv({"tool": "desconocida"}))
        self.assertIsNone(response._apply_revert({"tool": "desconocida"}))
        self.assertEqual(self.fake.calls, [])

    def test_the_old_text_form_comes_before_the_registry(self):
        seen = []
        with mock.patch.object(response.runcmd, "run",
                               lambda argv, **kw: seen.append(argv) or mock.Mock(returncode=0, stderr="")):
            self.assertEqual(response._apply_revert("ufw delete deny 22/tcp"), "ufw delete deny 22/tcp")
            self.assertIsNone(response._apply_revert("ufw delete deny 22/tcp; x"))
        self.assertEqual(seen, [["ufw", "delete", "deny", "22/tcp"]])
        self.assertEqual(self.fake.calls, [])


class EachTool(unittest.TestCase):
    def test_an_nft_element_is_deleted_with_its_validated_element(self):
        self.assertEqual(response._revert_argv({"tool": "nft_c2", "ip": "203.0.113.7", "port": 4444}),
                         ["nft", "delete", "element", "inet", "arx", "c2_out4", "{ 203.0.113.7 . 4444 }"])
        self.assertIsNone(response._revert_argv({"tool": "nft_ip", "ip": "fe80::1%eth0"}))

    def test_the_exfil_limit_goes_by_its_comment_never_by_argv(self):
        rv = {"tool": "nft_exfil", "handle": 7, "path": "system.slice/x.service", "tag": "t"}
        with mock.patch.object(response, "_revert_exfil", lambda r: "por comentario") as _, \
                mock.patch.object(response.runcmd, "run", side_effect=AssertionError("argv")):
            self.assertEqual(response._apply_revert(rv), "por comentario")
        self.assertEqual(response._revert_argv(rv), ["nft", "delete", "rule", "inet", "arx", "exfil", "handle", "7"])

    def test_tools_without_an_order_have_no_argv(self):
        for tool in ("sigstop", "confine", "ctr_freeze", "pkg_rollback", "usermod"):
            self.assertIsNone(response._revert_argv({"tool": tool}), tool)


class TheProperties(unittest.TestCase):
    """Lo que antes eran conjuntos sueltos por herramienta (R1b): las mismas herramientas, ahora en el registro."""

    def by(self, prop):
        return {t for t, a in response.REGISTRY.items() if getattr(a, prop)}

    def test_each_property_names_the_same_tools(self):
        self.assertEqual(self.by("persistent"), {"usermod", "confine", "ufw", "ufw_ip", "pkg_rollback"})
        self.assertEqual(self.by("liftable"), {"nft_ip", "ufw_ip", "nft_scan", "nft_c2", "nft_tarpit", "nft_net"})
        self.assertEqual(self.by("self_expiring"), set(response._NFT_ELEMENT))
        self.assertEqual(self.by("renewable"), set(response._NFT_ELEMENT) - {"nft_flood"})
        self.assertEqual(self.by("never_lifts"), {"nft_c2", "nft_c2u", "nft_c2s"})
        self.assertEqual({t: a.setup for t, a in response.REGISTRY.items() if a.setup},
                         {"nft_net": "_nft_setup_net", "nft_scan": "_nft_setup_scan"})
        self.assertEqual(response._PERSISTENT_TOOLS, frozenset(self.by("persistent")))
        self.assertEqual(response._LIFTABLE_TOOLS, frozenset(self.by("liftable")))
        for a in response.REGISTRY.values():
            if a.setup:
                self.assertTrue(callable(getattr(response, a.setup)), a.setup)

    def test_where_an_intent_goes(self):
        for tool in ("usermod", "confine", "ufw", "ufw_ip", "pkg_rollback"):
            self.assertTrue(response.revert_tool_persists({"tool": tool}), tool)
        for rv in ({"tool": "nft_ip"}, {"tool": "sigstop"}, {"tool": ["ufw"]}, {}, "ufw delete deny 22/tcp"):
            self.assertFalse(response.revert_tool_persists(rv), rv)

    def test_a_c2_cut_is_never_lifted_alone(self):
        for tool in ("nft_c2", "nft_c2u", "nft_c2s"):
            self.assertTrue(response._never_lift({"revert": {"tool": tool}}), tool)
        self.assertFalse(response._never_lift({"revert": {"tool": "nft_ip"}}))
        self.assertFalse(response._never_lift({"revert": {"tool": ["nft_c2"]}}))


class AppliedThroughTheRegistry(unittest.TestCase):
    def test_applied_goes_to_the_tool(self):
        class Checked(FakeActuator):
            def applied(self, b, rv, view=None):
                return True, {**rv, "seen": True}
        fake = Checked()
        with mock.patch.object(response, "REGISTRY", MappingProxyType({**response.REGISTRY, "fake": fake})):
            self.assertEqual(response._intent_applied({"revert": {"tool": "fake"}}), (True, {"tool": "fake", "seen": True}))
        self.assertEqual(response._intent_applied({"revert": {"tool": "desconocida"}}), (None, {"tool": "desconocida"}))
        self.assertEqual(response._intent_applied({"revert": "texto"}), (None, {}))

    def test_an_invalid_nft_element_never_reached_the_kernel(self):
        self.assertEqual(response._intent_applied({"revert": {"tool": "nft_ip", "ip": "x"}}),
                         (False, {"tool": "nft_ip", "ip": "x"}))

    def test_reapply_puts_the_validated_element_back(self):
        seen = []
        with mock.patch.object(response.runcmd, "run", lambda argv, **kw: seen.append(argv) or mock.Mock(returncode=0)):
            response.REGISTRY["nft_scan"].reapply({"tool": "nft_scan", "ip": "203.0.113.7"}, " timeout 3600s")
        self.assertEqual(seen, [["nft", "add", "element", "inet", "arx", "scan_block4", "{ 203.0.113.7 timeout 3600s }"]])
        with self.assertRaises(ValueError):
            response.REGISTRY["nft_ip"].reapply({"tool": "nft_ip", "ip": "fe80::1%x"}, "")


class TheResponders(unittest.TestCase):
    """_execute_tier1 despacha por RESPONDERS (R1c): un respondedor por tipo de tier 1."""

    def test_closed_and_one_per_automatic_kind(self):
        from arx import kinds
        self.assertIsInstance(response.RESPONDERS, MappingProxyType)
        self.assertEqual(set(response.RESPONDERS),
                         {k for k, s in kinds.FINDING_KINDS.items() if s.plan and s.plan.tier == 1})
        for kind in response.KERNEL_COVER_CONTAIN:
            self.assertIs(response.RESPONDERS[kind], response._respond_kernel_cover)

    def test_dispatch(self):
        seen = []

        def fake(finding, target, cfg, ttl_min):
            seen.append((finding["kind"], target, cfg, ttl_min))
            return "hecho", {"tool": "fake"}
        with mock.patch.object(response, "RESPONDERS", MappingProxyType({"canary": fake})), \
                mock.patch.object(response, "_is_linux_root", lambda: True):
            self.assertEqual(response._execute_tier1({"kind": "canary", "target": {"x": 1}}, {"c": 1}, 5),
                             ("hecho", {"tool": "fake"}))
            self.assertEqual(response._execute_tier1({"kind": "canary"}), ("hecho", {"tool": "fake"}))
            self.assertEqual(response._execute_tier1({"kind": "port_scan", "target": {"ip": "203.0.113.7"}}),
                             response._proposal())
        self.assertEqual(seen, [("canary", {"x": 1}, {"c": 1}, 5), ("canary", {}, None, response.DEFAULT_TTL_MIN)])

    def test_outside_linux_root_nothing_runs(self):
        with mock.patch.object(response, "_is_linux_root", lambda: False), \
                mock.patch.object(response, "RESPONDERS", MappingProxyType({})):
            status, revert = response._execute_tier1({"kind": "port_scan", "target": {"ip": "203.0.113.7"}})
        self.assertIsNone(revert)
        self.assertIn("Linux", status)

    def test_without_what_it_needs_it_is_a_proposal(self):
        with mock.patch.object(response, "_is_linux_root", lambda: True):
            for f in ({"kind": "listen_ports", "target": {}}, {"kind": "port_scan", "target": {}},
                      {"kind": "reverse_shell", "target": {"port": 4444}}, {"kind": "rootkit_process", "target": {}},
                      {"kind": "no_such_kind"}):
                self.assertEqual(response._execute_tier1(f), response._proposal(), f)


if __name__ == "__main__":
    unittest.main()
