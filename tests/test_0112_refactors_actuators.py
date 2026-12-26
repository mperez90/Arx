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

from arx import runcmd  # noqa: E402
from arx.modules import response  # noqa: E402

# las claves que quedan guardadas en el estado: no se renombran nunca
TOOLS = {"nft", "nft_ip", "nft_c2", "nft_c2u", "nft_c2s", "nft_c2u_peer", "nft_tarpit", "nft_flood", "nft_ctr_iso",
         "nft_net", "nft_scan", "nft_sshslow", "nft_sshslownet", "ufw", "ufw_ip", "ufw_limit", "nft_exfil", "cpuquota", "sigstop", "confine", "ctr_freeze", "acct_freeze",
         "pkg_rollback", "usermod",
         "user_freeze", "gpasswd", "linger", "unit_freeze", "unit_stop",   # 0.1.3 (F3): containing an account
         "file_restore", "key_line", "unit_state", "pkg_revert", "gpasswd_back", "account_entry", "port_stop",
         "ctr_state"}   # 0.1.3 (F4): reverting what it did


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
        for tool in ("sigstop", "confine", "ctr_freeze", "acct_freeze", "pkg_rollback", "usermod"):
            self.assertIsNone(response._revert_argv({"tool": tool}), tool)


class TheProperties(unittest.TestCase):
    """Lo que antes eran conjuntos sueltos por herramienta (R1b): las mismas herramientas, ahora en el registro."""

    def by(self, prop):
        return {t for t, a in response.REGISTRY.items() if getattr(a, prop)}

    def test_each_property_names_the_same_tools(self):
        self.assertEqual(self.by("persistent"), {"usermod", "confine", "ufw", "ufw_ip", "ufw_limit", "pkg_rollback",
                                                 "gpasswd", "linger", "gpasswd_back", "pkg_revert", "account_entry",
                                                 "file_restore", "key_line", "unit_state", "port_stop"})
        self.assertEqual(self.by("liftable"), {"nft_ip", "ufw_ip", "nft_scan", "nft_c2", "nft_tarpit", "nft_net",
                                               "nft_sshslow", "nft_sshslownet", "ufw_limit"})
        self.assertEqual(self.by("self_expiring"), set(response._NFT_ELEMENT))
        self.assertEqual(self.by("renewable"), set(response._NFT_ELEMENT) - {"nft_flood"})
        self.assertEqual(self.by("never_lifts"), {"nft_c2", "nft_c2u", "nft_c2s"})
        self.assertEqual({t for t, a in response.REGISTRY.items() if a.setup is not None},
                         {"nft_net", "nft_scan", "nft_sshslow", "nft_sshslownet"})
        self.assertEqual(response._PERSISTENT_TOOLS, frozenset(self.by("persistent")))
        self.assertEqual(response._LIFTABLE_TOOLS, frozenset(self.by("liftable")))

    def test_the_nft_setup_is_found_in_nft_itself_and_late_bound(self):
        """La preparación la da nft (SETUPS), no un nombre en texto: en el módulo que la llama, y lo que se sustituya
        en nft llega."""
        nftmod = vars(sys.modules["arx.modules.response.nft"])
        self.assertEqual(set(nftmod["SETUPS"]), {"nft_net", "nft_scan", "nft_sshslow", "nft_sshslownet"})
        self.assertTrue(set(nftmod["SETUPS"]) <= set(response.REGISTRY))
        for name in ("_nft_setup_net", "_nft_setup_scan"):
            self.assertTrue(callable(nftmod.get(name)), name)
        seen = []
        with mock.patch.object(response, "_nft_setup_net", lambda: seen.append("net") or True), \
                mock.patch.object(response, "_nft_setup_scan", lambda: seen.append("scan") or True):
            response.REGISTRY["nft_net"].setup()
            response.REGISTRY["nft_scan"].setup()
        self.assertEqual(seen, ["net", "scan"])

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


class PuttingBlocksBack(unittest.TestCase):
    """restore_kernel_blocks y boot_restore (revisión de T4, M1): la preparación de la red y del escaneo, y bloqueo a
    bloqueo: si uno falla, los demás vuelven igual, y el fallo se cuenta y se dice."""

    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "cfg")):
            p = mock.patch.dict(os.environ, {k: os.path.join(d, sub)})
            p.start()
            self.addCleanup(p.stop)
        self.calls, self.setups, self.swallowed = [], [], []
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv))
            return mock.Mock(stdout="", stderr="", returncode=1 if argv[:2] == ["nft", "get"] else 0)
        from arx.modules import vitals
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_setup", lambda: True),
                                 (response, "_nft_available", lambda: True),
                                 (response, "_nft_setup_net", lambda: test.setups.append("net") or True),
                                 (response, "_nft_setup_scan", lambda: test.setups.append("scan") or True),
                                 (response.subprocess, "run", fake_run),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}"),
                                 (vitals, "swallowed", lambda where, err: test.swallowed.append((where, err)))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        from datetime import datetime, timezone
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        for rv in ({"tool": "nft_scan", "ip": "203.0.113.8"}, {"tool": "nft_net", "net": "198.51.100.0/24"},
                   {"tool": "nft_ip", "ip": "203.0.113.7"}):
            response.register_block({"detail": rv["tool"]}, rv, ttl_min=30, now=self.now)

    def added(self):
        return [c for c in self.calls if c.startswith("nft add element")]

    def test_the_net_and_scan_sets_are_prepared_first_and_every_block_comes_back(self):
        from datetime import timedelta
        found = response.restore_kernel_blocks(now=self.now + timedelta(minutes=5))
        self.assertEqual(self.setups, ["net", "scan"])   # en el orden del registro
        self.assertEqual(len(self.added()), 3, self.added())
        self.assertIn("3 de 3", found["detail"])

    def test_one_block_that_fails_does_not_keep_the_others_out(self):
        from datetime import timedelta
        real = response.of

        class Broken:
            setup = None

            def reapply(self, rv, timeout):
                raise RuntimeError("roto")

        def of(rv):
            return Broken() if isinstance(rv, dict) and rv.get("tool") == "nft_net" and self.setups else real(rv)
        with mock.patch.object(response, "of", of):
            found = response.restore_kernel_blocks(now=self.now + timedelta(minutes=5))
        self.assertEqual(len(self.added()), 2, self.added())   # el de la IP y el del escaneo vuelven
        self.assertTrue(any(where == "response.restore_kernel_blocks" and isinstance(err, RuntimeError)
                            for where, err in self.swallowed))
        self.assertIn("1 bloqueo(s) no se pudieron comprobar ni reponer", found["detail"])

    def test_boot_restore_puts_back_confinements_even_if_the_blocks_fail(self):
        def broken(now=None):
            raise RuntimeError("roto")
        with mock.patch.object(response, "restore_kernel_blocks", broken), \
                mock.patch.object(response, "_nft_setup_confine", lambda: True), \
                mock.patch.object(response, "_restore_confinements", lambda report=None: 2):
            msg = response.boot_restore()
        self.assertIn("no se pudo comprobar", msg)
        self.assertIn("2", msg)
        self.assertTrue(any(where == "response.boot_restore" for where, _e in self.swallowed))


if __name__ == "__main__":
    unittest.main()
