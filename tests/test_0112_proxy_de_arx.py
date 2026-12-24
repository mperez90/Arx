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
    """The proxy Arx goes out through, and the export destinations it keeps with the secrets, are among the destinations
    Arx never blocks or cuts."""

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

    def test_arxs_own_proxy_and_the_systems(self):
        got = self.hosts({"network": {"proxy": "http://proxy.corp.example:3128"}},
                         system={"https_proxy": "10.0.0.7:8080", "no_proxy": "internal.example"})
        self.assertEqual(got.get("proxy.corp.example"), "proxy")
        self.assertEqual(got.get("10.0.0.7"), "proxy")
        self.assertNotIn("internal.example", got)       # lo que no va por el proxy no es el proxy

    def test_export_destinations_kept_with_the_secrets(self):
        from arx import config
        config.save_secrets({"export_ops_url": "https://hooks.example.com/T0/X",
                             "export_ops_proxy": "http://u:p@egress.example:3128",
                             "export_other_url": "https://not-configured.example/x"})
        got = self.hosts({"export": {"sinks": [{"name": "ops", "type": "webhook"},
                                               {"name": "team", "type": "slack", "proxy": "http://10.0.0.8:3128"}]}})
        for h in ("hooks.example.com", "egress.example", "10.0.0.8"):
            self.assertEqual(got.get(h), "export", h)
        self.assertNotIn("not-configured.example", got)


if __name__ == "__main__":
    unittest.main()
