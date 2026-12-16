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


if __name__ == "__main__":
    unittest.main()
