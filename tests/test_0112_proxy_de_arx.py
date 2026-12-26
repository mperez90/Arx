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
                mock.patch.object(service, "_units_to_refresh", lambda sealed: {}), \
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
                mock.patch("arx.accounts.last_announced", lambda *a, **kw: {"ok": True}):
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


class TheSystemsEgressIsTheGates(unittest.TestCase):
    """The package mirrors and the proxy the system declares are never cut only if the gate holds them in its sealed
    state: its one-time seeding (said) or one an account accepted with a pass for that exact order. Never because
    baseline.json, or any file root writes without an account, says so."""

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
        selfnet._egress_known.update(hosts=None, silent_told=False)
        self.addCleanup(selfnet._egress_known.update, hosts=None, silent_told=False)
        self.now = {"deb.debian.org": "package mirror", "proxy.corp.example": "proxy"}
        p = mock.patch.object(selfnet, "system_egress_hosts", lambda: dict(self.now))
        p.start()
        self.addCleanup(p.stop)
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.auth, self.k.events, self.k.lock = {}, [], __import__("threading").Lock()
        self.k._persist_auth = lambda now=False: True
        self.recorded = []

    def ask(self, req, **kw):
        if req["op"] == "status":
            return {"ok": True, "egress_hosts": self.k.egress_trusted(), "egress_seeded": self.k.auth.get("egress_seeded")}
        if req["op"] == "egress_seed":
            return self.k._egress_seed()
        return None

    def sealed(self, ask=None):
        from arx.modules import baseline, response
        with mock.patch.object(selfprotect, "ask_gate", ask or self.ask), \
                mock.patch.object(response, "record", lambda r: self.recorded.append(r)), \
                mock.patch.object(baseline, "seed_egress", lambda: None), mock.patch("builtins.print"):
            return self.selfnet.sealed_egress()

    def test_the_first_time_the_gate_seeds_them_once_and_it_is_said(self):
        self.assertEqual(self.sealed(), {"deb.debian.org", "proxy.corp.example"})
        self.assertEqual([r["kind"] for r in self.recorded], ["egress_seeded"])
        self.now["203.0.113.72"] = "proxy"                     # puesto después: ni intocable ni sembrado otra vez
        self.assertNotIn("203.0.113.72", self.sealed())
        self.assertEqual(len(self.recorded), 1)
        again = self.k._egress_seed()                          # aunque se lo pida otra vez, el gate no siembra dos
        self.assertFalse(again["new"])
        self.assertNotIn("203.0.113.72", again["egress_hosts"])

    def test_baseline_json_says_nothing(self):
        from arx.modules import baseline
        b = baseline.new_baseline()
        b["meta"]["sealed"] = True
        b["sets"]["egress_hosts"] = {"203.0.113.73": 9}
        baseline.save(b)
        self.assertNotIn("203.0.113.73", self.sealed())

    def test_with_the_gate_silent_only_what_this_guardian_knew_and_it_is_said(self):
        self.sealed()
        out = []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertEqual(self.selfnet.sealed_egress(), {"deb.debian.org", "proxy.corp.example"})
            self.selfnet.sealed_egress()
        self.assertEqual(len(out), 1)                          # una vez
        self.selfnet._egress_known.update(hosts=None, silent_told=False)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None), mock.patch("builtins.print"):
            self.assertEqual(self.selfnet.sealed_egress(), set())

    def test_a_gate_without_its_sealed_state_takes_them_unconfirmed_and_says_it_loudly(self):
        from arx import accounts
        for seal in selfprotect.NO_REFERENCE:
            self.k.auth, self.k.auth_seal = {}, seal
            got = self.k._egress_seed()
            self.assertTrue(got["egress_seeded"]["unconfirmed"], seal)
            self.assertEqual(self.k.egress_trusted(), [], seal)           # sin confirmar: no son intocables
        # con el estado aún sin comprobar (el TPM sin contestar), se espera: nada pisa la siembra confirmada
        confirmed = {"at": 1.0, "hosts": ["deb.debian.org"], "seen": None, "unconfirmed": False}
        for pending in ({"auth_seal": "unavailable"}, {"auth_seal": "ok", "_auth_recheck": object()}):
            self.k.auth = {"egress_seeded": dict(confirmed)}
            self.k.__dict__.update(pending)
            self.assertEqual(self.k._egress_seed()["why"], "wait")
            self.assertEqual(self.k.auth["egress_seeded"], confirmed)
            self.k.__dict__.pop("_auth_recheck", None)
        self.k.auth, self.k.auth_seal = {}, "unavailable"
        self.assertEqual(self.k._egress_seed()["why"], "wait")
        self.assertNotIn("egress_seeded", self.k.auth)
        self.recorded.clear()
        self.k.auth, self.k.auth_seal = {}, "gone"
        self.assertEqual(self.sealed(), set())
        self.assertEqual([(r["kind"], r["sev"]) for r in self.recorded], [("egress_unconfirmed", "high")])
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            self.assertIn("arx accept --egress-seen", self.selfnet.seeded_text())
        self.k._grant = self.grant(accounts._slug("accept egress seen"))
        self.assertTrue(self.k._egress_accept({"seen": True, "grant": "t"}, 4242)["ok"])   # una cuenta la confirma
        self.assertEqual(self.k.egress_trusted(), ["deb.debian.org", "proxy.corp.example"])
        self.k.auth, self.k.auth_seal = {}, "ok"
        self.assertFalse(self.k._egress_seed()["egress_seeded"]["unconfirmed"])

    def test_only_the_guardian_asks_the_gate_for_the_seeding(self):
        k = selfprotect.Keeper({})
        k._persist_auth = lambda now=False: True
        with mock.patch.object(selfprotect, "is_service", lambda pid: pid == 500):
            k._dispatch("egress_seed", {}, 501)                  # otro proceso: nada
            self.assertIsNone(k.auth.get("egress_seeded"))
            k._dispatch("egress_seed", {}, 500)                  # el guardián
        self.assertEqual(k.auth["egress_seeded"]["hosts"], ["deb.debian.org", "proxy.corp.example"])

    def grant(self, op, full=True):
        return lambda token, pid, use=None: ({"op": op, "full": full, "account": "ana", "perm": "decide"}
                                             if use == "egress_accept" else None)

    def test_accepting_one_takes_a_pass_for_that_exact_order(self):
        from arx import accounts
        self.k._egress_seed()
        self.now["mirror.new.example"] = "package mirror"
        self.k._grant = self.grant(accounts._slug("accept egress other.example"))
        self.assertFalse(self.k._egress_accept({"host": "mirror.new.example", "grant": "t"}, 4242)["ok"])
        self.k._grant = self.grant(accounts._slug("accept egress mirror.new.example"), full=False)
        self.assertFalse(self.k._egress_accept({"host": "mirror.new.example", "grant": "t"}, 4242)["ok"])
        self.k._grant = self.grant(accounts._slug("accept egress mirror.new.example"))
        self.assertTrue(self.k._egress_accept({"host": "mirror.new.example", "grant": "t"}, 4242)["ok"])
        self.assertIn("mirror.new.example", self.k.egress_trusted())
        self.k._grant = self.grant(accounts._slug("accept egress 203.0.113.74"))
        self.assertEqual(self.k._egress_accept({"host": "203.0.113.74", "grant": "t"}, 4242)["why"], "not_declared")

    def test_the_seeding_is_shown_until_an_account_has_seen_it(self):
        from arx import accounts
        self.k._egress_seed()
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            self.assertIn("arx accept --egress-seen", self.selfnet.seeded_text())
        self.k._grant = self.grant(accounts._slug("accept egress seen"))
        self.assertTrue(self.k._egress_accept({"seen": True, "grant": "t"}, 4242)["ok"])
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            self.assertIsNone(self.selfnet.seeded_text())


class TheGateSaysTheProxyItVouches(_Gate):
    def test_its_status_carries_the_proxy_of_its_configuration(self):
        from arx import config
        config.save_config({**config.load_config_disk(), "network": {"proxy": "http://proxy:3128"}})
        self.start()
        self.assertEqual(self.ask({"op": "status"}).get("proxy"), "http://proxy:3128")
        self.assertEqual(self.ask({"op": "status"}).get("proxies"), ["http://proxy:3128"])

    def test_a_change_counts_at_once_and_the_one_before_for_a_moment(self):
        k = selfprotect.Keeper({"network": {"proxy": "http://old:1"}})   # self.cfg: la de su última relectura
        k.accts = {"accounts": {"ana": {}}}
        k.files = {"config": {"network": {"proxy": "http://old:1"}}}
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            self.assertEqual(k.vouched_proxies(), ["http://old:1"])
            k.files["config"] = {"network": {"proxy": "http://new:2"}}   # una cuenta lo cambia: vale ya
            self.assertEqual(k.vouched_proxies(), ["http://new:2", "http://old:1"])
            clock[0] += selfprotect.PROXY_CHANGE_S + 1
            self.assertEqual(k.vouched_proxies(), ["http://new:2"])
            k.files["config"] = {}
            self.assertEqual(k.vouched_proxies(), [None, "http://new:2"])


class SystemdNamesArxsOwnDropin(unittest.TestCase):
    setUp = ArxWritesItsOwnDropin.setUp

    def seen(self, proxy, unit="arx.service"):
        return selfprotect.unit_foreign(unit, shown={"DropInPaths": self.path}, proxy=proxy)[0]

    def test_the_unit_with_the_vouched_proxy_carries_nothing_foreign(self):
        service.write_proxy_dropin("http://proxy:3128")
        self.assertEqual(self.seen("http://proxy:3128"), [])
        self.assertEqual(self.seen(["http://new:1", "http://proxy:3128"]), [])
        self.assertEqual(self.seen(["http://new:1"]), [self.path])
        self.assertEqual(self.seen(None), [self.path])
        self.assertEqual(self.seen("http://proxy:3128", "arx-gate.service"), [self.path])   # solo el guardián lo lleva
        service.write_proxy_dropin(None)
        self.assertEqual(self.seen([None, "http://proxy:3128"]), [])     # quitado: systemd aún no volvió a leer
        self.assertEqual(self.seen([None]), [self.path])                 # y con el tiempo, ya no se explica


class ProtectionGoesOffWithAnAccount(unittest.TestCase):
    def test_the_configuration_an_account_vouched_and_no_other(self):
        k = selfprotect.Keeper({"protect": {"enabled": False}})
        k.accts = {"accounts": {"ana": {}}}
        k.files = {"config": {"protect": {"enabled": False}}}
        k._strict_files = {}
        self.assertTrue(k.off_vouched())
        k._strict_files = {"config": {}}                                 # la provisional de un arranque: no
        self.assertFalse(k.off_vouched())
        k._strict_files = {}
        k.files = {"config": {"protect": {"enabled": True}}}             # el disco dice que no; la avalada, que sí
        self.assertFalse(k.off_vouched())
        k.files = {"config": {"protect": {"enabled": False}}}
        k.accts = {}                                                     # sin cuentas, la ventana de la palabra
        self.assertFalse(k.off_vouched())


if __name__ == "__main__":
    unittest.main()
