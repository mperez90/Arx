"""Arx 0.1.2: the proxy of Arx's own connections has its own legitimate way: `arx config set network.proxy` (with an
account), validated as a URL (http or https, host and port, nothing else) before anything is written, never with a user
and a password (they would be readable in the unit); Arx writes its own drop-in with the exact text, and keep_units
takes it as Arx's only while it is the one the gate vouches for. A foreign drop-in that only set a proxy is removed as
always, and the notice says Arx's own way.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import config_cli, selfprotect, service  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cuentas_fake import _Gate  # noqa: E402


class TheProxyIsAUrlAndNothingElse(unittest.TestCase):
    def test_good_ones(self):
        for url in ("http://proxy:3128", "https://10.0.0.1:8080/", "http://[::1]:3128", "http://p.corp.example:80"):
            self.assertIsNone(service.proxy_url_problem(url), url)

    def test_what_is_refused_before_anything_is_written(self):
        for url in ("http://u:p@proxy:3128", "http://proxy", "http://proxy:3128/path", "ftp://proxy:21",
                    "http://pr oxy:1", "http://proxy:3128\nExecStartPre=/bin/x", 'http://proxy:3128";x',
                    "http://proxy:3128'", "http://proxy:99999", "http://proxy:3128`id`", "http://proxy:3128$x"):
            self.assertIsNotNone(service.proxy_url_problem(url), url)
            with self.assertRaises(ValueError):
                config_cli.parse(config_cli._schema()["network.proxy"], url)

    def test_a_user_and_a_password_are_refused_with_the_reason(self):
        why = service.proxy_url_problem("http://u:p@proxy:3128")
        self.assertIn("a la vista de cualquiera", why)
        for url in ("http://pr oxy:3128", "http://proxy:3128\nx", "http://proxy:3128\t"):
            self.assertIn("sin espacios", service.proxy_url_problem(url), url)

    def test_empty_is_no_proxy(self):
        self.assertEqual(config_cli.parse(config_cli._schema()["network.proxy"], ""), "")
        self.assertIsNone(service.proxy_dropin_text(""))


class ArxWritesItsOwnDropin(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "arx.service.d", "60-arx-proxy.conf")
        for p in (mock.patch.object(service, "PROXY_DROPIN", self.path),
                  mock.patch.object(service.runcmd, "run", lambda *a, **kw: mock.Mock(returncode=0))):
            p.start()
            self.addCleanup(p.stop)

    def test_written_with_the_exact_text_and_removed_without_proxy(self):
        self.assertTrue(service.write_proxy_dropin("http://proxy:3128"))
        with open(self.path, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text, service.proxy_dropin_text("http://proxy:3128"))
        self.assertIn("Environment=https_proxy=http://proxy:3128 http_proxy=http://proxy:3128", text)
        self.assertTrue(service.write_proxy_dropin(None))
        self.assertFalse(os.path.exists(self.path))

    def test_keep_units_takes_it_as_arxs_only_with_the_vouched_proxy(self):
        service.write_proxy_dropin("http://proxy:3128")
        self.assertTrue(selfprotect._proxy_dropin_is("http://proxy:3128"))
        self.assertFalse(selfprotect._proxy_dropin_is("http://other:3128"))   # el gate avala otro
        self.assertFalse(selfprotect._proxy_dropin_is(None))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("ExecStartPre=/tmp/x\n")                                   # con algo más, ya no es el de Arx
        self.assertFalse(selfprotect._proxy_dropin_is("http://proxy:3128"))

    def test_a_foreign_dropin_that_only_sets_a_proxy_is_recognised(self):
        p = os.path.join(self.d, "proxy.conf")
        with open(p, "w", encoding="utf-8") as f:
            f.write("[Service]\nEnvironment=\"https_proxy=http://u:p@x:1\" HTTP_PROXY=http://x:1\n")
        self.assertTrue(selfprotect._only_proxy(p))
        with open(p, "a", encoding="utf-8") as f:
            f.write("ExecStartPre=/tmp/x\n")
        self.assertFalse(selfprotect._only_proxy(p))

    def keep(self, found, st=None):
        """keep_units con estos drop-ins ajenos en arx.service; st None: el gate no contesta (a ciegas)."""
        from arx.modules import gate
        removed = []
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                mock.patch.object(selfprotect, "_identity_units", lambda: ("arx.service",)), \
                mock.patch.object(selfprotect, "foreign_dropins",
                                  lambda unit, acc, proxy=None: list(found) if unit == "arx.service" else []), \
                mock.patch.object(selfprotect.os, "unlink", lambda p: removed.append(p)), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(gate, "keep_own_limits", lambda *a, **k: []):
            out = selfprotect.keep_units({"protect": {"enabled": True}}, st, wait=False)
        return removed, out

    def foreign(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def test_without_the_gate_arxs_proxy_dropin_waits_and_a_foreign_one_goes(self):
        service.write_proxy_dropin("http://proxy:3128")
        theirs = self.foreign("70-x.conf", "[Service]\nExecStartPre=/tmp/x\n")
        removed, _out = self.keep([self.path, theirs])
        self.assertEqual(removed, [theirs])           # el de Arx se juzga cuando el gate diga qué proxy avala

    def test_a_foreign_proxy_dropin_is_removed_and_the_notice_says_arxs_way(self):
        proxy = self.foreign("70-proxy.conf", "[Service]\nEnvironment=https_proxy=http://x:1\n")
        removed, out = self.keep([proxy], st={"ok": True})
        self.assertEqual(removed, [proxy])
        self.assertIn("arx config set network.proxy", out[-1].get("fix", ""))
        other = self.foreign("70-env.conf", "[Service]\nEnvironment=FOO=1\n")
        removed, out = self.keep([other], st={"ok": True})
        self.assertEqual(removed, [other])
        self.assertNotIn("fix", out[-1])                   # no era un proxy: sin la vía del proxy

    def test_an_update_writes_it_from_the_configuration(self):
        from arx import config
        from arx.modules import dnsearly, gate
        units = {n: os.path.join(self.d, n) for n in ("arx.service", "arx-gate.service", "arx-dnsearly.service")}
        for p in units.values():
            with open(p, "w", encoding="utf-8") as f:
                f.write("[Service]\nExecStart=/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz service run\n")
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state")}), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_refresh_auto_timer", lambda: None), \
                mock.patch.object(service, "UNIT_PATH", units["arx.service"]), \
                mock.patch.object(service, "SLICE_PATH", os.path.join(self.d, "arx.slice")), \
                mock.patch.object(service, "MAINTENANCE_SLICE_PATH", os.path.join(self.d, "arx-maintenance.slice")), \
                mock.patch.object(service, "_refresh_own_units", lambda sealed: []), \
                mock.patch.object(service, "_persist_audit_rules", lambda: None), \
                mock.patch.object(dnsearly, "UNIT_PATH", units["arx-dnsearly.service"]), \
                mock.patch.object(gate, "UNIT_PATH", units["arx-gate.service"]), \
                mock.patch.object(selfprotect, "settings", lambda cfg=None: {"enabled": False}), \
                mock.patch.object(config, "load_config", lambda: {"network": {"proxy": "http://proxy:3128"}}):
            self.assertEqual(service.refresh_maintenance(), 0)
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(f.read(), service.proxy_dropin_text("http://proxy:3128"))

    def test_setting_it_writes_the_dropin(self):
        with mock.patch.object(config_cli, "_word_ok", lambda cfg, key, new: True), \
                mock.patch("arx.config.load_config", lambda: {}), mock.patch("arx.config.save_config"), \
                mock.patch("arx.modules.response.record"), \
                mock.patch("arx.accounts.last_announced", lambda *a, **kw: {}):
            ok, _msg = config_cli.change("network.proxy", "http://proxy:3128")
        self.assertTrue(ok)
        self.assertTrue(os.path.exists(self.path))
        with mock.patch.object(config_cli, "_word_ok", lambda cfg, key, new: True), \
                mock.patch("arx.config.save_config") as save:
            ok, msg = config_cli.change("network.proxy", "http://u:p@proxy:3128")
        self.assertFalse(ok)
        save.assert_not_called()
        self.assertIn("a la vista de cualquiera", msg)



class WhatArxGoesThroughIsNeverCut(unittest.TestCase):
    """The proxy of Arx's connections and the export destinations of the configuration in force are among the
    destinations Arx never blocks or cuts; nothing from a file root writes without an account is."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            p = mock.patch.dict(os.environ, {k: os.path.join(self.d, sub)})
            p.start()
            self.addCleanup(p.stop)
            os.makedirs(os.path.join(self.d, sub))
        from arx.modules import selfnet
        self.selfnet = selfnet
        for name, value in (("APT_SOURCES", ()), ("YUM_REPOS", ())):
            p = mock.patch.object(selfnet, name, value)
            p.start()
            self.addCleanup(p.stop)

    def hosts(self, cfg, system=None):
        from arx import runcmd
        with mock.patch.object(runcmd, "system_proxy", lambda: dict(system or {})):
            return self.selfnet.hosts(cfg)

    def test_arxs_own_proxy_and_not_the_one_a_system_file_declares(self):
        got = self.hosts({"network": {"proxy": "http://proxy.corp.example:3128"}},
                         system={"https_proxy": "http://203.0.113.66:443"})
        self.assertEqual(got.get("proxy.corp.example"), "proxy")
        self.assertNotIn("203.0.113.66", got)           # /etc/environment lo escribe root sin cuenta

    def test_export_destinations_of_the_configuration_and_not_of_the_secrets(self):
        from arx import config
        config.save_secrets({"export_ops_url": "https://203.0.113.67/T0/X",
                             "export_ops_proxy": "http://u:p@203.0.113.68:3128"})
        got = self.hosts({"export": {"sinks": [{"name": "ops", "type": "webhook", "url_host": "hooks.example.com",
                                                "proxy_host": "egress.example"},
                                               {"name": "team", "type": "slack", "proxy": "http://10.0.0.8:3128"}]}})
        for h in ("10.0.0.8", "hooks.example.com", "egress.example"):   # los de la configuración avalada
            self.assertEqual(got.get(h), "export", h)
        for h in ("203.0.113.67", "203.0.113.68"):     # secrets.json lo escribe root sin cuenta
            self.assertNotIn(h, got, h)


class TheSystemsEgressIsLearned(unittest.TestCase):
    """The package mirrors and the proxy the system declares are learned by the baseline: once sealed, only those are
    never cut; a new one is a deviation that can be accepted. A baseline sealed before takes the current ones once."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            p = mock.patch.dict(os.environ, {k: os.path.join(self.d, sub)})
            p.start()
            self.addCleanup(p.stop)
            os.makedirs(os.path.join(self.d, sub))
        from arx.modules import baseline, selfnet
        self.baseline, self.selfnet = baseline, selfnet
        self.now = {"deb.debian.org": "package mirror", "proxy.corp.example": "proxy"}
        p = mock.patch.object(selfnet, "system_egress_hosts", lambda: dict(self.now))
        p.start()
        self.addCleanup(p.stop)

    def sealed(self, sets):
        b = self.baseline.new_baseline()
        b["meta"]["sealed"] = True
        b["sets"].update(sets)
        self.baseline.save(b)

    def test_a_new_one_after_sealing_is_a_deviation_and_not_untouchable(self):
        self.sealed({"egress_hosts": {"deb.debian.org": 3, "proxy.corp.example": 3}})
        self.now["203.0.113.70"] = "proxy"
        self.assertEqual(self.selfnet.sealed_egress(), {"deb.debian.org", "proxy.corp.example"})
        got = self.baseline.compare(self.baseline.load(), {"sets": {"egress_hosts": sorted(self.now)}, "gauges": {}})
        self.assertEqual([(a["kind"], a["item"]) for a in got], [("egress_hosts", "203.0.113.70")])
        self.assertTrue(self.baseline.accept("egress_hosts", "203.0.113.70"))
        self.assertIn("203.0.113.70", self.selfnet.sealed_egress())

    def test_a_baseline_sealed_before_takes_the_current_ones_once(self):
        self.sealed({})
        self.assertEqual(self.selfnet.sealed_egress(), {"deb.debian.org", "proxy.corp.example"})
        self.now["203.0.113.71"] = "proxy"
        self.assertNotIn("203.0.113.71", self.selfnet.sealed_egress())      # ya sembrada: lo nuevo, no

    def test_while_learning_none(self):
        b = self.baseline.new_baseline()
        b["sets"]["egress_hosts"] = {"deb.debian.org": 1}
        self.baseline.save(b)
        self.assertEqual(self.selfnet.sealed_egress(), set())


class TheGateSaysTheProxyItVouches(_Gate):
    def test_its_status_carries_the_proxy_of_its_configuration(self):
        from arx import config
        config.save_config({**config.load_config_disk(), "network": {"proxy": "http://proxy:3128"}})
        self.start()
        self.assertEqual(self.ask({"op": "status"}).get("proxy"), "http://proxy:3128")


if __name__ == "__main__":
    unittest.main()
