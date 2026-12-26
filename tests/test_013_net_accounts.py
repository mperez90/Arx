"""0.1.3 · What a program does on the network, in the report of the accounts: whose it is, how it raises the level of
that account, and «no known account» when nobody can say it."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import i18n, kinds  # noqa: E402
from arx.modules import profile, report, response, tunnels, users  # noqa: E402

NOW = 1_800_000_000.0


def inc(kind, sev="med", fp="aaaaaaaaaaaa", **target):
    return {"kind": "incident", "fp": fp, "finding_kind": kind, "sev": sev, "detail": f"visto {kind}", "why": "porque",
            "target": target, "_t": NOW - 60, "status": "avisado"}


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.addCleanup(i18n.set_lang, "es")
        i18n.set_lang("es")
        self.stored = {}
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}),
                  mock.patch.object(response, "load_findings", lambda: self.stored)):
            p.start()
            self.addCleanup(p.stop)
        self.owners = report._Owners([{"name": "root", "uid": 0}, {"name": "bob", "uid": 1005}, {"name": "www", "uid": 33}])

    def items(self, *incidents, base=None):
        return report.from_guard(self.owners, NOW, list(incidents), base)

    def one(self, kind="net_tunnel", **target):
        it, = self.items(inc(kind, **target))
        return it


class WhoseItIs(Base):
    def test_every_way_of_saying_it(self):
        for t in ({"principal": "uid:1005"}, {"principal": "session:1005"}, {"principal": "cron:bob"},
                  {"principal": "user-unit:1005/x.service"}, {"user": "bob"}, {"uid": 1005},
                  {"principal": "unit:app.service", "uid": 1005}):
            with self.subTest(t):
                it = self.one(**t)
                self.assertEqual((it["accounts"], it["evidence"]["account"], it["section"]), (["bob"], "bob", "intrusions"))

    def test_the_process_only_while_it_is_the_same_program(self):
        with mock.patch.object(self.owners, "of_pid", return_value="bob"):
            with mock.patch.object(report.os, "readlink", return_value="/opt/app"):
                self.assertEqual(self.one(pid=77, exe="/opt/app")["accounts"], ["bob"])
                self.assertEqual(self.one(pid=77, exe="/opt/other")["accounts"], [])
            with mock.patch.object(report.os, "readlink", side_effect=OSError):
                self.assertEqual(self.one(pid=77, exe="/opt/app")["accounts"], [])

    def test_a_service_that_does_not_say_it(self):
        with mock.patch.object(self.owners, "of_cgroup", return_value="www") as of:
            self.assertEqual(self.one("beacon", unit="web.service")["accounts"], ["www"])
            of.assert_called_with("system.slice/web.service")

    def test_the_first_process_of_its_control_group(self):
        with mock.patch.object(profile, "_cgroup_pids", return_value=[77, 78]) as pids, \
                mock.patch.object(self.owners, "of_pid", side_effect={77: "www"}.get):
            self.assertEqual(self.owners.of_cgroup("/system.slice/web.service"), "www")
            pids.assert_called_with("system.slice/web.service")
            self.assertIsNone(self.owners.of_cgroup("../x"))
            pids.return_value = []
            self.assertIsNone(self.owners.of_cgroup("system.slice/web.service"))

    def test_without_a_known_account_it_is_said_in_both_languages(self):
        for t in ({}, {"principal": "image:shop/web", "uid": 1005}, {"container": "shop/web"}):
            for lang, said in (("es", "sin cuenta"), ("en", "no known account")):
                i18n.set_lang(lang)
                with self.subTest(t=t, lang=lang):
                    it = self.one(**t)
                    self.assertEqual((it["accounts"], it["evidence"]["account"]), ([], said))
                    self.assertIn(said, report._ev_text(it["evidence"]))

    def test_root_is_said_and_is_not_raised(self):
        it = self.one(uid=0)
        self.assertEqual((it["accounts"], it["evidence"]["account"]), ([], "root"))

    def test_every_kind_of_the_network_and_only_from_medium(self):
        self.assertLessEqual({"net_tunnel", "raw_socket", "egress_volume", "beacon"}, report.NETWORK_KINDS)
        for kind in sorted(kinds.tagged("network")):
            with self.subTest(kind):
                self.assertEqual(self.one(kind, uid=1005)["accounts"], ["bob"])
                self.assertEqual(self.items(inc(kind, sev="low", uid=1005)), [])

    def test_what_is_gone_or_accepted_does_not_count(self):
        base = {"sets": {"tunnels": {"a": 1, "b": 1}}}
        for e, n in (({"set": "tunnels", "item": "c"}, 1), ({"set": "tunnels", "item": "a"}, 0),
                     ({"set": "tunnels", "item": "a + b"}, 0), ({"set": "tunnels", "item": "a + c"}, 1),
                     ({"set": "tunnels", "item": "c", "gone_at": "x"}, 0)):
            with self.subTest(e):
                self.stored = {"aaaaaaaaaaaa": e}
                self.assertEqual(len(self.items(inc("net_tunnel", uid=1005), base=base)), n)


class TheLevelOfTheAccount(Base):
    ACC = {"name": "bob", "uid": 1005, "gid": 1005, "gecos": "", "home": "/home/bob", "shell": "/bin/bash"}

    def assess(self, *incidents):
        ctx = users.context(root=os.environ["ARX_STATE_DIR"], now=NOW, network=report.network_of(self.items(*incidents), {}))
        return users.assess(dict(self.ACC), ctx)

    def test_it_raises_it(self):
        quiet = self.assess()
        self.assertLess(quiet["level"], 2)
        for kind, level in (("beacon", 2), ("egress_volume", 2), ("raw_socket", 3), ("net_tunnel", 3)):
            for lang, said in (("es", "un programa de esta cuenta"), ("en", "a program of this account")):
                i18n.set_lang(lang)
                with self.subTest(kind=kind, lang=lang):
                    a = self.assess(inc(kind, uid=1005))
                    p, = [p for p in a["paths"] if p["code"] == f"net_{kind}"]
                    self.assertEqual((a["level"], p["level"]), (level, level))
                    self.assertIn(said, p["text"])
                    self.assertIn(f"visto {kind}", p["text"])
                    self.assertEqual(users.standing_level(a), quiet["level"])   # what is sealed: its permissions

    def test_one_path_for_each_kind_and_nothing_for_another_account(self):
        a = self.assess(inc("beacon", fp="a" * 12, uid=1005), inc("beacon", fp="b" * 12, uid=1005, port=1))
        self.assertEqual(sum(p["code"] == "net_beacon" for p in a["paths"]), 1)
        self.assertEqual(self.assess(inc("net_tunnel", uid=33))["level"], self.assess()["level"])


class WhoseATunnelIs(unittest.TestCase):
    def test_who_has_it_open_or_who_made_it(self):
        with mock.patch.dict(tunnels._state, {"keepers": {"tun0": {"principal": "uid:1005", "pid": 9, "uid": 1005}}}):
            t = {"name": "tun0", "holder": "app", "maker_uid": 0}
            self.assertEqual(tunnels._whose(t)["uid"], 1005)
            self.assertEqual(tunnels._whose({**t, "holder": None}), {"uid": 0})
            self.assertEqual(tunnels._whose({**t, "holder": None, "box": "shop/web"}), {"container": "shop/web"})
            self.assertEqual(tunnels._whose({**t, "holder": None, "maker_uid": None}), {})


if __name__ == "__main__":
    unittest.main()
