"""0.1.2 · tablestate: la tabla de Arx en nftables, comparada con la que Arx escribe, y escrita otra vez si no es esa.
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
sys.path.insert(0, os.path.dirname(__file__))

from _nft_kernel import Kernel  # noqa: E402

from arx.modules import ctrescape, guard, intrusion, nftrules, profile, selfnet, tablestate, tablewatch, vitals  # noqa: E402
from arx.modules.response import confinement, nft, policy  # noqa: E402

OWN = "system.slice/arx.service"
SSH = {"name": "nft", "pid": 77, "cgroup": "user.slice/user-1000.slice/session-3.scope", "user": "ana", "unit": "session-3.scope",
       "parent": "bash"}


class Tables(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.k = Kernel(self)
        self.now, self.slept, self.ports, self.want = 1000.0, [], {22}, {}
        env = {f"ARX_{x}_DIR": os.path.join(d, x.lower()) for x in ("STATE", "CONFIG", "RUN")}
        for p in (mock.patch.dict(os.environ, env), mock.patch.dict(tablestate._seen, at=None, found=None),
                  mock.patch.dict(tablestate._wait, {"until": float("-inf"), "for": None}), mock.patch.object(tablestate, "_sig", [None]),
                  mock.patch.object(tablestate, "_known", [None]), mock.patch.object(tablestate.time, "sleep", self.sleep),
                  mock.patch.object(tablestate.time, "monotonic", lambda: self.now), mock.patch.object(tablestate, "_saved", self.saved),
                  mock.patch.object(selfnet, "own_cgroup", lambda: OWN), mock.patch.object(policy, "ssh_ports", lambda: self.ports),
                  mock.patch.object(profile, "enforced_now", lambda: self.want), mock.patch.dict(nft._tracking),
                  mock.patch.dict(nft._kernel_verified)):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(env["ARX_STATE_DIR"])
        self.addCleanup(tablestate._events.clear)
        self.lay("base")

    def sleep(self, s):
        self.slept.append(s)
        self.now += s

    def saved(self, name):
        s = self.k.tables["arx"]["sets"].get(name)
        return None if s is None else list(s["elements"])

    def lay(self, *pieces):
        groups = tablestate._groups()
        self.assertTrue(self.k.load("\n".join(ln for p in pieces for ln in groups[p][1])))
        if "base" in pieces:
            self.assertTrue(self.k.load("\n".join(tablestate._lines(selfnet.mark_rules("", OWN)))))

    def do(self, *lines):
        self.assertTrue(self.k.load("\n".join(lines)), lines)

    def whole(self):
        self.assertEqual(tablestate.look(), ())
        self.assertIsNone(tablestate.check())
        self.k.loads.clear()

    def written(self, *who):
        """Lo que pasó al mirar la tabla: escrita otra vez, de una vez, y como la escribe Arx."""
        event = tablestate.check(who)
        self.assertEqual(tablestate.look(), ())
        self.assertEqual(len([x for x in self.k.loads if "delete table inet arx\n" in x]), 1)
        return event


class Same(Tables):
    def test_every_piece_as_arx_writes_it(self):
        self.whole()
        self.lay(*(p for p in tablestate._groups() if p != "base"))
        self.assertEqual(tablestate.look(), ())
        for level in confinement._CONFINE_SETS:
            self.do(*tablestate._lines(confinement.allow_cmds(level, "")),
                    f"insert rule inet arx output {' '.join(confinement.ssh_live_rule(level, [22]))} comment \"arx-ssh-live-{level}\"")
        self.assertEqual(tablestate.look(), ())
        self.assertFalse([x for x in self.k.loads if "delete table inet arx\n" in x])

    def test_nothing_is_asked_while_nothing_changes(self):
        self.whole()
        with mock.patch.object(nftrules, "table", side_effect=AssertionError):
            self.assertEqual(tablestate.look(), ())
        self.k.touched()
        with mock.patch.object(nftrules, "table", return_value=None):
            self.assertIsNone(tablestate.look())

    def test_what_does_not_get_in_the_way(self):
        self.whole()
        self.do("add rule inet arx input ip saddr 192.0.2.7 drop", "add rule inet arx input counter",
                "add chain inet arx mira", "add rule inet arx mira tcp dport 1 return", "add rule inet arx output jump mira",
                "add chain inet arx suelta", "add rule inet arx suelta accept",
                "add rule inet arx input meta nftrace set 1", "add table inet otra", "add chain inet otra input { type filter hook input priority 0; policy accept; }",
                "add rule inet otra input accept", "delete set inet arx tarpit4",
                "add set inet arx tarpit4 { type ipv4_addr; flags dynamic, timeout; }")
        self.assertEqual(tablestate.look(), ())

    def test_ports_of_ssh_that_changed_since(self):
        self.lay("confine")
        tablestate.pinned([2222, 22])
        tablestate.pinned([22, 2222])
        self.do(f"insert rule inet arx output {' '.join(confinement.ssh_live_rule(3, [22, 2222]))}")
        self.assertEqual(tablestate.look(), ())
        self.assertEqual(tablestate._state()["ports"], [[22, 2222]])
        for port in range(1, tablestate.PORTS_MAX + 1):
            tablestate.pinned([port])
        self.assertEqual(tablestate._state()["ports"], [[p] for p in range(1, tablestate.PORTS_MAX + 1)])
        tablestate.pinned([2222, 22])
        self.do(f"insert rule inet arx output {' '.join(confinement.ssh_live_rule(3, [1, 65535]))}")
        self.assertEqual([d[:2] for d in tablestate.look()], [("passes", "output")])

    def test_the_way_out_of_an_earlier_start_of_arx(self):
        def does(cgroup):
            return f"aa bb\0{cgroup.to_bytes(8, sys.byteorder).hex()} cc"
        alive = {7: OWN, 9: "system.slice/otro.service"}
        with mock.patch.object(ctrescape, "cgroup_path_of", alive.get):
            for other, want in ((8, True), (9, False)):
                self.assertIs(tablestate._of_before(does(other), [does(7)]), want)
            self.assertFalse(tablestate._of_before(does(8).replace("cc", "cd"), [does(7)]))
            self.assertFalse(tablestate._of_before(does(8) + " dd", [does(7)]))
            self.assertFalse(tablestate._of_before(does(8), []))
        self.whole()
        self.do("insert rule inet arx output ip daddr 192.0.2.5 accept")
        for of_before, want in ((True, ()), (False, ("passes",))):
            self.k.touched()
            asked = []
            with mock.patch.object(tablestate, "_of_before", lambda does, mine: asked.append(mine) or of_before):
                self.assertEqual(tuple(d.what for d in tablestate.look()), want)
            self.assertEqual([len(mine) for mine in asked], [len(self.k.rules("output")) - 1])     # con las de su cadena

    def test_without_a_table_or_without_an_answer(self):
        self.k.tables.clear()
        self.k.touched()
        self.assertEqual((tablestate.look(), tablestate.check()), ((), None))
        self.k.answers = False
        self.assertIsNone(tablestate.look())
        self.assertIsNone(tablestate.check())
        self.assertEqual(self.k.tables, {})

    def test_without_knowing_how_arx_s_own_way_out_looks_one_like_it_is_not_judged(self):
        self.whole()
        real = tablestate._piece
        with mock.patch.object(tablestate, "_piece", lambda lines, sig: None if any("socket mark" in ln for ln in lines) else real(lines, sig)):
            self.k.touched()
            self.assertEqual(tablestate.look(), ())
            self.do("insert rule inet arx output ip daddr 192.0.2.5 accept")
            self.assertEqual([d.what for d in tablestate.look()], ["passes"])

    def test_a_piece_this_kernel_does_not_take_is_not_missed(self):
        real = nftrules._load
        self.do("add set inet arx block_net4 { type ipv4_addr; flags interval,timeout; }")
        with mock.patch.object(nftrules, "_load", lambda t: "block_net4" not in t and real(t)):
            self.assertEqual(tablestate.look(), ())
        self.k.touched()
        self.assertEqual({d.what for d in tablestate.look()}, {"missing", "set"})


class Another(Tables):
    CASES = {
        "asleep": (["add table inet arx { flags dormant; }"], ""),
        "unhooked": (["flush chain inet arx input", "delete chain inet arx input", "add chain inet arx input"], "input"),
        "passes": (["insert rule inet arx input accept"], "input"),
        "missing": (["flush chain inet arx forward"], "forward"),
        "set": (["delete set inet arx block_ipv4", "add set inet arx block_ipv4 { type ipv4_addr; flags timeout; size 1; }"], "block_ipv4"),
    }

    def test_each_thing_is_seen_and_written_again_with_what_was_blocked(self):
        self.whole()
        for what, (lines, at) in self.CASES.items():
            with self.subTest(what):
                self.do("flush set inet arx block_ipv6", "add element inet arx block_ipv6 { 2001:db8::1 timeout 5m, 2001:db8::2 }")
                self.assertEqual(tablestate.look(), ())
                self.do(*lines)
                self.assertIn((what, at), [d[:2] for d in tablestate.look()])
                epoch = nft.tracking_epoch()
                self.k.loads.clear()
                event = self.written(SSH)
                self.assertIn((what, at), [d[:2] for d in event["found"]])
                self.assertEqual((event["left"], event["who"]), ((), [SSH]))
                self.assertEqual(self.saved("block_ipv6"), ["2001:db8::1 timeout 5m", "2001:db8::2"])
                self.assertEqual(nft.tracking_epoch(), epoch + 1)      # los sensores ponen lo suyo otra vez
                self.assertEqual((nft._tracking["ok_until"], nft._kernel_verified["gen"]), (0.0, None))
                own = [ln for ln in tablestate._lines(selfnet.mark_rules("", OWN)) if ln.startswith("insert rule inet arx input ")]
                self.assertEqual("insert rule inet arx input " + self.k.rules("input")[0][1], own[-1])

    def test_what_a_confined_service_needs_goes_back_with_it(self):
        self.lay("confine")
        name, allow = confinement._CONFINE_SETS[2], confinement._allow_set(2, 4)
        self.do(*tablestate._lines(confinement.allow_cmds(2, "")))
        tablestate.pinned([22])
        self.whole()
        live = f'{" ".join(confinement.ssh_live_rule(2, [22]))} comment "arx-ssh-live-2"'
        for confined, there in ((False, False), (True, True)):
            with self.subTest(confined):
                if confined:
                    self.do(f'add element inet arx {name} {{ "system.slice/ssh.service" }}',
                            f'add element inet arx {allow} {{ "system.slice/ssh.service" . tcp . 192.0.2.9 . 389 }}')
                self.do("flush chain inet arx output")
                self.k.loads.clear()
                self.written()
                (script,) = [x for x in self.k.loads if "delete table inet arx\n" in x]
                self.assertIs(f"insert rule inet arx output {live}\n" in script, there)
                self.assertTrue([r for r in self.k.rules("output") if r[1].endswith(f"@{allow} accept")])
        self.assertEqual(self.saved(allow), ['"system.slice/ssh.service" . tcp . 192.0.2.9 . 389'])

    def test_a_chain_hooked_another_way(self):
        self.whole()
        for how in ("type filter hook input priority -300; policy accept;", "type filter hook input priority 0; policy drop;",
                    "type filter hook output priority 0; policy accept;", "type route hook input priority 0; policy accept;"):
            self.do("flush chain inet arx input", "delete chain inet arx input", f"add chain inet arx input {{ {how} }}")
            self.assertIn(("unhooked", "input", ""), tablestate.look(), how)

    def test_every_way_of_skipping_the_rest(self):
        self.whole()
        for lines in (["insert rule inet arx input ip saddr 192.0.2.1 return"], ["insert rule inet arx forward ip saddr 192.0.2.1 queue"],
                      ["add chain inet arx x", "insert rule inet arx output goto x"],
                      ["add chain inet arx x", "add chain inet arx y", "add rule inet arx y tcp dport 1 accept", "add rule inet arx x jump y",
                       "add rule inet arx output jump x"],
                      ["insert rule inet arx input ip saddr vmap { 192.0.2.1 : accept }"],
                      ["insert rule inet arx input ip saddr set 192.0.2.9"], ["insert rule inet arx input meta mark set 0x7"],
                      ["insert rule inet arx output notrack"]):
            with self.subTest(lines[-1]):
                self.do(*lines)
                self.assertEqual({d.what for d in tablestate.look()}, {"passes"})
                self.k.loads.clear()
                self.written()
                self.assertEqual(set(self.k.tables["arx"]["chains"]), {"input", "forward", "output"})

    def test_a_rule_changed_for_another_that_looks_like_it(self):
        self.whole()
        rules = self.k.rules("input")
        at, (_h, text, _m) = next((i, r) for i, r in enumerate(rules) if r[1] == "ip saddr @block_ipv4 drop")
        for other in ("ip saddr @block_ipv4 counter", "ip saddr != @block_ipv4 drop"):
            self.k.rules("input")[at] = (999, other, "")
            self.k.touched()
            self.assertEqual(tablestate.look(), (tablestate.Defect("missing", "input", text),))
            self.k.loads.clear()
            self.written()

    def test_a_set_of_another_kind(self):
        self.whole()
        for spec in ("type ipv6_addr; flags timeout; size 65536;", "type ipv4_addr; size 65536;", "type ipv4_addr; flags timeout; timeout 1m; size 65536;"):
            self.do("delete set inet arx block_ipv4", f"add set inet arx block_ipv4 {{ {spec} }}")
            self.assertEqual(tablestate.look(), (tablestate.Defect("set", "block_ipv4"),), spec)
        self.do("delete set inet arx block_ipv4")
        self.assertEqual(tablestate.look(), (tablestate.Defect("set", "block_ipv4"),))

    def test_more_blocked_than_the_set_has_room_for(self):
        self.whole()
        many = [f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}" for i in range(70000)]
        self.k.tables["arx"]["sets"]["block_ipv4"]["elements"] = many
        self.do("insert rule inet arx input accept")
        self.written()
        self.assertEqual(self.saved("block_ipv4"), many)
        self.assertGreaterEqual(self.k.tables["arx"]["sets"]["block_ipv4"]["size"], 140000)

    def test_with_the_cut_of_the_watched_services(self):
        self.want = {"system.slice/w.service": {"id": 5, "fams": set(), "text": "add element inet arx watched2 { \"system.slice/w.service\" }\n"}}
        self.whole()
        self.do("insert rule inet arx input accept")
        self.written()
        self.assertEqual(self.saved("watched2"), ['"system.slice/w.service"'])
        self.assertTrue(self.k.rules("cut"))
        self.want["system.slice/w.service"]["text"] = "add element inet arx nadie { 1 }\n"      # paró: su lista no entra, lo demás sí
        self.do("insert rule inet arx input accept")
        self.k.loads.clear()
        self.assertEqual(tablestate.check()["left"], ())
        self.assertTrue(self.k.rules("cut"))

    def test_what_cannot_be_kept_does_not_stop_the_rest(self):
        self.whole()
        self.do("add element inet arx block_tcp { 23 }", "insert rule inet arx input accept")
        real, before = tablestate._saved, vitals.silenced_status(50)["total"]
        with mock.patch.object(tablestate, "_saved", lambda n: None if n == "block_ipv4" else real(n)):
            self.written()
        self.assertEqual((self.saved("block_tcp"), vitals.silenced_status(50)["total"]), (["23"], before + 1))
        load = nftrules._load
        self.do("insert rule inet arx input accept")
        with mock.patch.object(nftrules, "_load", lambda t: "{ 23 }" not in t and load(t)):
            self.assertEqual(tablestate.check()["left"], ())
        self.assertEqual(self.saved("block_tcp"), [])


class When(Tables):
    def test_someone_of_arx_s_was_still_writing_it(self):
        self.whole()
        rule = self.k.rules("input").pop()
        self.k.touched()

        def sleep(s):
            self.slept.append(s)
            self.k.rules("input").append(rule)
            self.k.touched()
        with mock.patch.object(tablestate.time, "sleep", sleep):
            self.assertIsNone(tablestate.check())
        self.assertEqual((self.slept, self.k.loads, list(tablestate._events)), ([tablestate.SETTLE_S], [], []))

    def test_one_that_changes_all_the_time_is_written_anyway(self):
        self.whole()
        self.do("insert rule inet arx input accept")

        def sleep(s):
            self.slept.append(s)
            self.do("insert rule inet arx input accept")
        self.k.loads.clear()
        with mock.patch.object(tablestate.time, "sleep", sleep):
            self.assertEqual(tablestate.check()["left"], ())
        self.assertEqual(len(self.slept), tablestate.SETTLES)

    def test_the_table_of_another_version_is_written_without_a_word(self):
        self.do("insert rule inet arx input ip saddr 192.0.2.1 accept")
        self.assertIsNone(self.written())
        self.assertEqual(tablestate.findings(), [])
        self.assertEqual(tablestate._state()["tag"], tablestate._tag())
        self.do("insert rule inet arx input ip saddr 192.0.2.1 accept")
        self.k.loads.clear()
        self.assertIsNotNone(self.written())

    def test_another_nft_writes_the_rules_its_own_way(self):
        self.whole()
        self.k.nft = "nft-2"
        self.k.rules("input").pop()
        self.k.touched()
        self.assertIsNone(self.written())
        self.assertEqual(tablestate._sig, ["nft-2"])
        self.k.rules("input").pop()
        self.k.touched()
        self.k.loads.clear()
        self.assertIsNotNone(self.written())

    def test_if_it_cannot_be_written_it_is_said_and_not_repeated_at_once(self):
        self.whole()
        self.do("insert rule inet arx input accept")
        self.k.loads.clear()
        load, tried = nftrules._load, []
        with mock.patch.object(nftrules, "_load", lambda t: tried.append(1) if "delete table inet arx\n" in t else load(t)):
            self.assertEqual([d.what for d in tablestate.check()["left"]], ["passes"])
            (f,) = tablestate.findings()
            self.assertIn("sin reponer: no se ha podido", f["detail"])
            self.assertTrue(f["fp_key"].endswith(", pending"))
            n = len(tried)
            self.assertIsNone(tablestate.check())
            self.now += tablestate.AGAIN_S
            self.assertEqual(len(tried), n)
        self.assertIsNotNone(tablestate.check())
        self.assertEqual(tablestate.look(), ())

    def test_a_table_someone_keeps_for_himself(self):
        self.whole()
        self.k.tables["arx"]["owner"] = 4321
        self.k.touched()
        self.assertEqual(tablestate.check([SSH])["left"], (tablestate.Defect("owned", "4321"),))
        self.assertEqual(self.k.loads, [])
        (f,) = tablestate.findings()
        self.assertEqual((f["target"]["pid"], f["sev"]), (4321, "high"))
        self.assertIn("otro proceso (4321) tiene la tabla para él solo", f["detail"])
        self.assertIn("termínalo (pid 4321)", f["why"])


class Told(Tables):
    def test_one_notice_with_who_and_what(self):
        self.whole()
        self.do("insert rule inet arx input accept", "flush chain inet arx forward")
        tablestate.check([SSH])
        (f,) = tablestate.findings()
        self.assertEqual((f["kind"], f["sev"], f["target"]["by"], f["target"]["left"]), ("nft_table_changed", "high", [SSH], []))
        self.assertIn("nft (pid 77, ana, session-3.scope, bash) cambió la tabla de nftables de Arx", f["detail"])
        self.assertIn("una regla en input dejaba que el tráfico se saltara las de Arx", f["detail"])
        self.assertIn("faltaban reglas de Arx, o eran otras, en forward", f["detail"])
        self.assertIn("escrita otra vez, con todos los bloqueos, en ", f["detail"])
        self.assertEqual(tablestate.findings(), [])
        self.do("insert rule inet arx input accept")
        tablestate.check()
        with mock.patch.object(tablewatch, "lately", lambda: []):
            self.assertIn("alguien con root (no se pudo ver quién) cambió", tablestate.findings()[0]["detail"])

    def test_the_reload_of_the_host_firewall_with_an_old_copy_is_not_someone_s_doing(self):
        self.whole()
        unit = {"name": "nft", "pid": 90, "cgroup": "system.slice/nftables.service", "unit": "nftables.service"}
        with mock.patch.object(tablewatch, "_as_installed", lambda unit, exes: True):
            for who, times, sev in (([unit], 1, "info"), ([unit, SSH], 1, "high"), ([unit], tablewatch.RELOADS + 1, "high")):
                for _ in range(times):
                    self.do("insert rule inet arx input accept")
                    tablestate.check(who)
                (f,) = tablestate.findings()
                self.assertEqual((f["sev"], f["target"].get("unit")), (sev, "nftables.service" if sev == "info" else None))
        self.assertIsNone(intrusion.signal_of({"kind": "nft_table_changed", "sev": "info", "target": {"unit": "nftables.service"}}))

    def test_one_at_a_time(self):
        self.whole()
        self.do("insert rule inet arx input accept")
        with tablestate._lock:
            self.assertIsNone(tablestate.check())
        waits = []
        self.assertIsNotNone(tablestate.check(pause=lambda s: waits.append(s)))
        self.assertEqual((waits, self.slept), ([tablestate.SETTLE_S], []))

    def test_the_sweep_looks_and_tells(self):
        with mock.patch.object(tablestate, "findings", lambda: [{"kind": "nft_table_changed"}]):
            self.assertIn({"kind": "nft_table_changed"}, guard._tamper({"sysctl": {}}, {"sets": {"sysctl": {}}}))


class Kept(unittest.TestCase):
    def test_what_is_left_of_each_one(self):
        out = """table inet arx {
\tset block_ipv4 {
\t\ttype ipv4_addr
\t\tsize 65536
\t\tflags timeout
\t\telements = { 192.0.2.1 timeout 1h expires 59m3s500ms, 192.0.2.2,
\t\t\t     192.0.2.3 expires 4m }
\t}
}
"""
        r = mock.Mock(returncode=0, stdout=out)
        with mock.patch.object(tablestate.runcmd, "run", lambda *a, **k: r):
            self.assertEqual(tablestate._saved("block_ipv4"), ["192.0.2.1 timeout 59m3s500ms", "192.0.2.2", "192.0.2.3 timeout 4m"])
            r.stdout = "table inet arx {\n\tset c2 {\n\t\telements = { \"a.slice/b.service\" . tcp . 192.0.2.0/24 . 443 }\n\t}\n}\n"
            self.assertEqual(tablestate._saved("c2"), ['"a.slice/b.service" . tcp . 192.0.2.0/24 . 443'])
            r.stdout = "table inet arx {\n\tset c2 {\n\t\ttype ipv4_addr\n\t}\n}\n"
            self.assertEqual(tablestate._saved("c2"), [])
            r.returncode = 1
            self.assertIsNone(tablestate._saved("c2"))


if __name__ == "__main__":
    unittest.main()
