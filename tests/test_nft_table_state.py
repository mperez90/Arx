"""0.1.2 · tablestate: la tabla de Arx en nftables, comparada con la que Arx escribe, y puesta como estaba si no es esa.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _nft_kernel import Kernel  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import crowdsec, ctrescape, guard, intrusion, nftrules, profile, selfnet, tablestate, tablewatch, vitals  # noqa: E402
from arx.modules.response import confinement, nft, policy  # noqa: E402

OWN = "system.slice/arx.service"
WHOLE = "delete table inet arx\n"
SSH = {"name": "nft", "pid": 77, "cgroup": "user.slice/user-1000.slice/session-3.scope", "user": "ana", "unit": "session-3.scope",
       "parent": "bash"}


class Tables(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.k = Kernel(self)
        self.now, self.slept, self.ports, self.want = 1000.0, [], {22}, {}
        env = {f"ARX_{x}_DIR": os.path.join(d, x.lower()) for x in ("STATE", "CONFIG", "RUN")}
        for p in (mock.patch.dict(os.environ, env), mock.patch.dict(tablestate._seen, at=None, found=None), mock.patch.object(tablestate, "_busy", [0]),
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
        self.do(*(ln for p in pieces for ln in groups[p][1] if p != "crowdsec" or ln.startswith("add set ")))
        if "base" in pieces:
            self.do(*tablestate._lines(selfnet.mark_rules("", OWN)))
        if "crowdsec" in pieces:       # como las pone él: detrás de la salida de Arx
            at = {c: next((r[0] for r in self.k.rules(c) if "socket mark" in r[1]), None) for c in ("input", "forward")}
            self.do(*(f"add rule inet arx {c} position {h} {r}" if h else f"insert rule inet arx {c} {r}" for c, h in at.items()
                      for r in reversed(crowdsec.DROPS)))

    def do(self, *lines):
        self.assertTrue(self.k.load("\n".join(lines)), lines)

    def whole(self):
        self.assertEqual(tablestate.look(), ())
        self.assertIsNone(tablestate.check())
        self.k.loads.clear()

    def sensors(self):
        """Lo que tienen en la tabla los demás: sus conjuntos, con lo que llevan contado, sus cadenas y sus reglas, delante y detrás."""
        self.do("add set inet arx seen4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 4096; }",
                "add element inet arx seen4 { 192.0.2.9 timeout 1m }", "add chain inet arx cap_volume",
                "add rule inet arx cap_volume update @seen4 { ip daddr } counter", "add chain inet arx cut { type filter hook output priority 10; policy accept; }",
                "add rule inet arx cut ct state established accept", *(f"insert rule inet arx {c} counter comment \"arx-first\"" for c in tablestate.CHAINS),
                *(f"add rule inet arx {c} jump cap_volume" for c in tablestate.CHAINS))

    def layout(self):
        t = self.k.tables["arx"]
        return ({c: (x["base"], [r[1:] for r in x["rules"]]) for c, x in t["chains"].items()},
                {n: dict(x, elements=list(x["elements"])) for n, x in t["sets"].items()}, t["flags"])

    def same(self, want, sort=lambda rules: rules):
        (chains, sets, flags), (chains2, sets2, flags2) = self.layout(), want
        self.assertEqual((flags, set(chains)), (flags2, set(chains2)))
        for c, (base, rules) in chains.items():
            self.assertEqual((c, base, "\n".join(map(str, sort(rules)))), (c, chains2[c][0], "\n".join(map(str, sort(chains2[c][1])))))
        self.assertEqual(sets, sets2)

    def other(self, name, spec):
        """El mismo conjunto, hecho de otra manera y con lo que tenía."""
        sets = self.k.tables["arx"]["sets"]
        had = sets.pop(name)["elements"]
        self.assertTrue(self.k.set(sets, "add", name, f"{{ {spec} }}"))
        sets[name]["elements"] = had
        self.k.touched()

    def put(self, *who):
        """Lo que pasó al mirar la tabla: puesta como estaba, sin escribirla entera."""
        self.k.loads.clear()
        event = tablestate.check(who)
        self.assertEqual(tablestate.look(), ())
        self.assertFalse([x for x in self.k.loads if WHOLE in x])
        return event

    @contextlib.contextmanager
    def only_whole(self):
        """Un nft que no admite cambiar solo una parte de la tabla."""
        load = nftrules._load
        with mock.patch.object(nftrules, "_load", lambda t: t.startswith((f"add table inet arx\n{WHOLE}", "add table inet arx_ref_")) and load(t)):
            yield

    def written(self, *who, times=1):
        """Lo que pasó al mirar la tabla: escrita entera otra vez, de una vez."""
        self.k.loads.clear()
        with self.only_whole():
            event = tablestate.check(who)
        self.assertEqual(tablestate.look(), ())
        self.assertEqual(len([x for x in self.k.loads if WHOLE in x]), times)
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
        self.assertFalse([x for x in self.k.loads if WHOLE in x])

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
                "add rule inet otra input accept")
        self.other("tarpit4", "type ipv4_addr; flags dynamic, timeout;")
        self.sensors()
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
        self.assertEqual(tablestate.look(), ())
        self.now += tablestate.DARK_S          # se vuelve a mirar, aunque la tabla no cambie
        self.assertEqual({d.what for d in tablestate.look()}, {"missing", "set"})


class Another(Tables):
    CASES = {
        "asleep": (["add table inet arx { flags dormant; }"], ""),
        "unhooked": (["flush chain inet arx input", "delete chain inet arx input", "add chain inet arx input"], "input"),
        "passes": (["insert rule inet arx input accept"], "input"),
        "missing": (["flush chain inet arx forward"], "forward"),
        "set": ([], "block_ipv4"),
    }

    def test_each_thing_is_seen_and_put_back_with_what_was_blocked(self):
        self.whole()
        for how in (self.put, self.written):
            for what, (lines, at) in self.CASES.items():
                with self.subTest(what, how=how.__name__):
                    self.do("flush set inet arx block_ipv6", "add element inet arx block_ipv6 { 2001:db8::1 timeout 5m, 2001:db8::2 }")
                    self.assertEqual(tablestate.look(), ())
                    if lines:
                        self.do(*lines)
                    else:
                        self.other(at, "type ipv4_addr; flags timeout; size 1;")
                    self.assertIn((what, at), [d[:2] for d in tablestate.look()])
                    epoch = nft.tracking_epoch()
                    nft._kernel_verified["gen"] = 5
                    event = how(SSH)
                    self.assertIn((what, at), [d[:2] for d in event["found"]])
                    self.assertEqual((event["left"], event["who"]), ((), [SSH]))
                    self.assertEqual(self.saved("block_ipv6"), ["2001:db8::1 timeout 5m", "2001:db8::2"])
                    self.assertIsNone(nft._kernel_verified["gen"])
                    again = how == self.written or what not in ("asleep", "passes")
                    self.assertEqual(nft.tracking_epoch(), epoch + again)      # los sensores miran si lo suyo sigue ahí
                    if again:
                        self.assertEqual(nft._tracking["ok_until"], 0.0)
                    own = [ln for ln in tablestate._lines(selfnet.mark_rules("", OWN)) if ln.startswith("insert rule inet arx input ")]
                    self.assertEqual("insert rule inet arx input " + self.k.rules("input")[0][1], own[-1])

    def test_nothing_else_of_the_table_changes(self):
        self.lay(*(p for p in tablestate._groups() if p != "base"))
        self.sensors()
        self.do("add element inet arx block_ipv4 { 192.0.2.1 timeout 1h, 192.0.2.2 }", "add element inet arx c2_out4 { 192.0.2.3 . 443 }")
        self.whole()
        want = self.layout()
        t = self.k.tables["arx"]
        for what in ("asleep", "passes", "deep", "missing", "unhooked", "gone", "set"):
            with self.subTest(what):
                if what == "asleep":
                    self.do("add table inet arx { flags dormant; }")
                elif what == "passes":
                    self.do("insert rule inet arx input accept", "add rule inet arx forward ip saddr 192.0.2.1 accept")
                elif what == "deep":
                    self.do("insert rule inet arx cap_volume ip saddr 192.0.2.1 accept")
                elif what == "missing":
                    for chain in tablestate.CHAINS:
                        t["chains"][chain]["rules"] = [r for r in self.k.rules(chain) if "drop" not in r[1]]
                    self.k.touched()
                elif what == "unhooked":
                    t["chains"]["input"]["base"] = ("filter", 1, -300, 1)
                    t["chains"]["output"]["base"] = None
                    self.k.touched()
                elif what == "gone":
                    rules = t["chains"].pop("input")["rules"]
                    self.k.touched()
                else:
                    self.other("block_ipv4", "type ipv4_addr; size 65536;")
                    self.other("c2_out4", "type ipv4_addr . inet_service; flags timeout; timeout 1m;")
                self.assertEqual(self.put(SSH)["left"], ())
                t = self.k.tables["arx"]
                if what == "gone":     # lo de los sensores se fue con ella
                    self.assertCountEqual([r[1] for r in self.k.rules("input")], [r[1] for r in rules if r[1] != "counter" and "jump" not in r[1]])
                    t["chains"]["input"]["rules"] = rules
                    self.k.touched()
                if what == "missing":  # y con ellas, dónde iban: los que cuentan, delante o detrás, siguen
                    self.same(want, sorted)
                    want = self.layout()
                self.same(want)

    def test_every_rule_goes_back_to_its_place(self):
        self.sensors()                 # entre unas piezas y otras
        self.lay(*(p for p in tablestate._groups() if p != "base"))
        self.whole()
        want = self.layout()
        ours = {m.groups(): n for n, (_k, lines) in tablestate._groups().items() for m in map(tablestate._RULE.fullmatch, lines) if m}
        for chain in tablestate.CHAINS:
            for i in range(len(self.k.rules(chain))):
                rules = self.k.rules(chain)
                out = [r for r in rules[i:i + 1 + i % 3] if (chain, r[1]) in ours]
                if out:
                    self.k.tables["arx"]["chains"][chain]["rules"] = left = [r for r in rules if r not in out]
                    self.k.touched()
                    gone = {ours[chain, r[1]] for r in out} - {ours.get((chain, r[1])) for r in left}
                    self.put()
                    with self.subTest(chain, out=[r[1] for r in out]):
                        self.same(want, sorted if gone else list)
                    if gone:           # sin ninguna de su pieza, no hay con qué saber su sitio: delante de lo que corta
                        self.k.tables["arx"]["chains"][chain]["rules"] = rules
                        self.k.touched()

    def test_a_chain_left_with_only_what_a_sensor_added(self):
        self.lay("confine")
        own = self.k.rules("output").pop(0)
        self.do(f'add element inet arx {confinement._CONFINE_SETS[2]} {{ "system.slice/ssh.service" }}',
                f'insert rule inet arx output {" ".join(confinement.ssh_live_rule(2, [22]))} comment "arx-ssh-live-2"',
                *tablestate._lines(confinement.allow_cmds(2, "")), f"insert rule inet arx output {own[1]}")
        tablestate.pinned([22])
        self.lay("crowdsec")
        self.do("add chain inet arx cap_volume", *(f"add rule inet arx {c} jump cap_volume" for c in tablestate.CHAINS))
        self.whole()
        want = self.layout()
        for chain in tablestate.CHAINS:
            for how in (self.put, self.written):
                with self.subTest(chain, how=how.__name__):
                    del self.k.rules(chain)[:-1]
                    self.k.touched()
                    how()
                    if how == self.written:        # lo del sensor lo pone él
                        self.do("add chain inet arx cap_volume", *(f"add rule inet arx {c} jump cap_volume" for c in tablestate.CHAINS))
                    self.same(want)

    def test_the_open_sessions_on_an_earlier_port_keep_their_rule_alone(self):
        self.lay("confine")
        tablestate.pinned([2222])
        self.do(f'add element inet arx {confinement._CONFINE_SETS[2]} {{ "system.slice/ssh.service" }}',
                f'insert rule inet arx output {" ".join(confinement.ssh_live_rule(2, [2222]))} comment "arx-ssh-live-2"')
        self.whole()
        want = self.layout()
        self.do("insert rule inet arx output accept")
        self.put()
        self.same(want)

    def test_the_rule_that_counts_by_address_goes_back_with_its_set(self):
        self.whole()
        want = self.layout()
        rules = self.k.rules("input")
        rules.remove(next(r for r in rules if " meter arx_tpn4 " in r[1]))
        self.k.touched()
        self.put()
        self.same(want)
        rules = self.k.rules("input")  # la misma, cambiada por otra que cuenta en el mismo sitio
        i, (h, text, _m) = next((i, r) for i, r in enumerate(rules) if " meter arx_tpn4 " in r[1])
        self.do("add set inet arx seen4 { type ipv4_addr; flags dynamic, timeout; }")
        want = self.layout()
        rules[i] = (h, text.replace("ip saddr @tarpit4", "ip saddr @tarpit4 ip saddr != @seen4"), "")
        self.k.touched()
        self.put()
        self.same(want)
        self.do("add chain inet arx mira", "add rule inet arx mira ip saddr @arx_tpn4 counter",        # y si otra cadena lo mira, se queda
                "add rule inet arx output jump mira")
        want = self.layout()
        self.k.same_meter = True
        for also in ((), ("insert rule inet arx mira accept",)):       # también si es una de las que se tocan
            del self.k.rules("input")[i]
            self.k.touched()
            if also:
                self.do(*also)
            self.put()
            self.same(want)

    def test_pieces_that_share_a_set(self):
        self.lay("slow", "slownet")
        self.whole()
        want, real = self.layout(), tablestate._piece
        for texts in (nftrules.texts, lambda c: {}):
            self.other("sshports", "type inet_service; flags interval;")
            with mock.patch.object(tablestate, "_piece", lambda ls, sig: None if any("arx_sshw6" in x for x in ls) else real(ls, sig)), \
                    mock.patch.object(nftrules, "texts", texts):
                self.put()
            self.same(want)

    def test_a_chain_goes_back_without_what_nft_does_not_take(self):
        self.lay("net")
        self.sensors()
        self.whole()
        texts, epoch = nftrules.texts, nft.tracking_epoch()
        base = [r[1] for r in self.k.rules("input") if r[1] != "counter" and "jump" not in r[1]]
        self.k.tables["arx"]["chains"]["input"]["base"] = None
        self.k.touched()
        with mock.patch.object(nftrules, "texts", lambda c: {h: t.replace("counter", "counter @nadie") for h, t in texts(c).items()}):
            self.assertEqual(self.put(SSH)["left"], ())
        self.assertEqual([r[1] for r in self.k.rules("input")], base)
        self.assertEqual((nft.tracking_epoch(), self.saved("seen4")), (epoch + 1, ["192.0.2.9 timeout 1m"]))

    def test_a_piece_that_cannot_be_compared_now_stays(self):
        self.lay("crowdsec", "confine")
        cs, sets, live = crowdsec.SETS[4], confinement._CONFINE_SETS, confinement.ssh_live_rule(2, [22])
        self.do(f"add element inet arx {cs} {{ 198.51.100.7 }}", *tablestate._lines(confinement.allow_cmds(2, "")),
                f'add element inet arx {sets[2]} {{ "system.slice/ssh.service" }}',
                f'insert rule inet arx output {" ".join(live)} comment "arx-ssh-live-2"')
        tablestate.pinned([22])
        self.sensors()
        self.whole()
        want, real, texts = self.layout(), tablestate._piece, nftrules.texts
        for hidden, chain in ((cs, "input"), ("arx-ssh-live", "output"), ("socket mark", "output")):
            for what in ("passes", "unhooked", "without texts"):
                with self.subTest(hidden, what=what):
                    if what == "passes":
                        self.do(f"insert rule inet arx {chain} accept", "add rule inet arx forward ip saddr 192.0.2.1 accept")
                    else:
                        self.k.tables["arx"]["chains"][chain]["base"] = None
                        self.k.touched()
                    with mock.patch.object(tablestate, "_piece", lambda ls, sig: None if any(hidden in x for x in ls) else real(ls, sig)), \
                            mock.patch.object(nftrules, "texts", (lambda c: {}) if what == "without texts" else texts):
                        self.put(SSH)
                    if what == "without texts":      # vuelve lo de Arx; lo de los sensores lo ponen ellos
                        rules = [r for r in want[0][chain][1] if r[0] != "counter" and "jump" not in r[0]]
                        self.assertCountEqual([r[1:] for r in self.k.rules(chain)], rules)
                        self.k.tables["arx"]["chains"][chain]["rules"] = [(9000 + i, *r) for i, r in enumerate(want[0][chain][1])]
                        self.k.touched()
                    self.same(want)

    def test_a_chain_goes_back_without_a_piece_nft_no_longer_takes(self):
        self.lay("net")
        self.do("add element inet arx block_net4 { 192.0.2.0/24 }")
        self.whole()
        base = [r[1] for r in self.k.rules("input") if "@block_net" not in r[1]]
        load, fits = nftrules._load, nftrules.fits
        self.k.tables["arx"]["chains"]["input"]["base"] = None
        self.k.touched()
        with mock.patch.object(nftrules, "_load", lambda t: "@block_net" not in t and load(t)), \
                mock.patch.object(nftrules, "fits", lambda t: "@block_net" not in t and fits(t)):
            nftrules._known.clear()
            self.put()
        self.assertEqual([r[1] for r in self.k.rules("input")], base)
        self.assertEqual(self.saved("block_net4"), ["192.0.2.0/24"])

    def test_what_a_confined_service_needs_goes_back_with_it(self):
        self.lay("confine")
        name, allow = confinement._CONFINE_SETS[2], confinement._allow_set(2, 4)
        self.do(*tablestate._lines(confinement.allow_cmds(2, "")))
        tablestate.pinned([22])
        self.whole()
        live = " ".join(confinement.ssh_live_rule(2, [22])), "arx-ssh-live-2"
        for confined, how, there in ((False, self.put, 0), (False, self.written, 0), (True, self.put, 1), (True, self.written, 1)):
            with self.subTest(confined, how=how.__name__):
                if confined:
                    self.do(f"flush set inet arx {allow}", f"flush set inet arx {name}",
                            f'add element inet arx {name} {{ "system.slice/ssh.service" }}',
                            f'add element inet arx {allow} {{ "system.slice/ssh.service" . tcp . 192.0.2.9 . 389 }}')
                self.do("flush chain inet arx output")
                how()
                rules = [r[1:] for r in self.k.rules("output")]
                self.assertEqual(rules.count(live), there)
                cuts = min(i for i, r in enumerate(rules) if r[0].endswith("drop"))
                self.assertLess(max(i for i, r in enumerate(rules) if r[0].endswith("accept")), cuts)
                self.assertTrue([r for r in rules if r[0].endswith(f"@{allow} accept")])
        self.assertEqual(self.saved(allow), ['"system.slice/ssh.service" . tcp . 192.0.2.9 . 389'])

    def test_when_it_is_not_known_if_a_service_is_confined_its_open_sessions_stay(self):
        self.lay("confine")
        tablestate.pinned([22])
        self.whole()
        self.do("flush chain inet arx output")
        with mock.patch.object(tablestate, "_saved", lambda n: None):
            self.put()
        self.assertEqual(sum("arx-ssh-live-" in r[2] for r in self.k.rules("output")), len(confinement._CONFINE_SETS))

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
                self.put()

    def test_a_rule_changed_for_another_that_looks_like_it(self):
        self.whole()
        rules = self.k.rules("input")
        at, (_h, text, _m) = next((i, r) for i, r in enumerate(rules) if r[1] == "ip saddr @block_ipv4 drop")
        for other in ("ip saddr @block_ipv4 counter", "ip saddr != @block_ipv4 drop"):
            self.k.rules("input")[at] = (999, other, "")
            self.k.touched()
            self.assertEqual(tablestate.look(), (tablestate.Defect("missing", "input", text),))
            self.put()
            self.assertNotIn("ip saddr != @block_ipv4 drop", [r[1] for r in self.k.rules("input")])

    def test_a_set_of_another_kind(self):
        self.whole()
        for spec in ("type ipv6_addr; flags timeout; size 65536;", "type ipv4_addr; size 65536;", "type ipv4_addr; flags timeout; timeout 1m; size 65536;"):
            self.other("block_ipv4", spec)
            self.assertEqual(tablestate.look(), (tablestate.Defect("set", "block_ipv4"),), spec)
        self.k.tables["arx"]["sets"].pop("block_ipv4")
        self.k.touched()
        self.assertEqual(tablestate.look(), (tablestate.Defect("set", "block_ipv4"),))
        self.put()
        self.assertEqual(self.saved("block_ipv4"), [])

    def test_a_set_that_the_rule_of_a_sensor_uses_too(self):
        self.sensors()
        self.do("add rule inet arx cap_volume ip saddr @block_ipv4 counter", "add rule inet arx cap_volume counter")
        self.whole()
        want = self.layout()
        self.other("block_ipv4", "type ipv4_addr; size 65536;")
        self.put()
        self.same(want)

    def test_more_blocked_than_the_set_has_room_for(self):
        self.whole()
        many = [f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}" for i in range(70000)]
        for how in (self.put, self.written):
            self.other("block_ipv4", "type ipv4_addr; flags timeout; size 7;")
            self.k.tables["arx"]["sets"]["block_ipv4"]["elements"] = many
            how()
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
        self.written(times=2)
        self.assertTrue(self.k.rules("cut"))
        self.do("insert rule inet arx input accept")
        with mock.patch.object(tablestate.cutchain, "text", lambda: "add rule inet arx nadie drop\n"):
            self.written(times=3)
        self.assertNotIn("cut", self.k.tables["arx"]["chains"])

    def test_what_cannot_be_kept_does_not_stop_the_rest(self):
        self.whole()
        real = tablestate._saved
        for how in (self.put, self.written):
            with self.subTest(how.__name__):
                self.do("flush set inet arx block_tcp", "flush set inet arx c2_out4", "add element inet arx block_tcp { 22, 23, 24, 25, 26 }",
                        "add element inet arx c2_out4 { 192.0.2.3 . 443 }")
                self.do("flush set inet arx scan4", "add element inet arx scan4 { 192.0.2.7 . 80 }")
                before = vitals.silenced_status(50)["total"]
                self.other("block_ipv4", "type ipv4_addr; size 65536;")
                with mock.patch.object(tablestate, "_saved", lambda n: None if n == "block_ipv4" else real(n)):
                    how()
                self.assertGreater(vitals.silenced_status(50)["total"], before)
                self.assertEqual(self.saved("block_tcp"), ["22", "23", "24", "25", "26"])
                self.assertEqual(self.saved("scan4"), ["192.0.2.7 . 80"] if how == self.put else [])     # lo de hace un momento no se guarda

    def test_only_what_does_not_go_in_is_left_out(self):
        self.whole()
        self.do("add element inet arx block_tcp { 22, 23, 24, 25, 26 }", "add element inet arx c2_out4 { 192.0.2.3 . 443 }")
        load, before = nftrules._load, vitals.silenced_status(50)["total"]

        def picky(text):
            return not any(" 24" in ln for ln in text.split("\n") if "block_tcp" in ln)
        for what, times in (("in place", 0), ("whole", 2)):
            with self.subTest(what):
                self.other("block_tcp", "type inet_service;")
                self.do("flush set inet arx block_tcp", "add element inet arx block_tcp { 22, 23, 24, 25, 26 }")
                self.k.loads.clear()
                with mock.patch.object(nftrules, "fits", lambda t: picky(t) and self.k.fits(t) and (WHOLE in t or not times)), \
                        mock.patch.object(nftrules, "_load", lambda t: ("arx_ref_" in t or WHOLE in t or not times) and (load(t) and picky(t))):
                    event = tablestate.check()
                self.assertEqual((event["left"], self.saved("block_tcp"), self.saved("c2_out4")), ((), ["22", "23", "25", "26"], ["192.0.2.3 . 443"]))
                self.assertGreater(vitals.silenced_status(50)["total"], before)

    def test_whole_with_every_piece_that_goes_in(self):
        self.lay("net", "crowdsec")
        cs, real, load = crowdsec.SETS[4], tablestate._piece, nftrules._load
        self.do(f"add element inet arx {cs} {{ 198.51.100.7 }}", "add element inet arx block_net4 { 192.0.2.0/24 }")
        self.whole()
        want = self.layout()
        with mock.patch.object(tablestate, "_piece", lambda ls, sig: None if any(cs in x for x in ls) else real(ls, sig)):
            self.do("insert rule inet arx input accept")
            self.written()             # la que ahora no se puede comparar, también
            self.same(want)
            with mock.patch.object(nftrules, "_load", lambda t: f"@{cs}" not in t and load(t)), \
                    mock.patch.object(nftrules, "fits", lambda t: f"@{cs}" not in t and self.k.fits(t)):
                self.do("insert rule inet arx input accept")
                self.written()         # y si este nft no la admite, sin ella
        self.assertEqual((self.saved(cs), self.saved("block_net4")), (None, ["192.0.2.0/24"]))
        self.do("insert rule inet arx input accept")
        with mock.patch.object(nftrules, "_load", lambda t: ("add element" not in t or "arx_ref_" in t) and load(t)):
            self.written()             # lo guardado no entra ahora: la tabla sí, y lo bloqueado lo repone el barrido
        self.assertEqual(self.saved("block_net4"), [])

    def test_looking_for_what_does_not_go_in_ends(self):
        self.whole()
        self.do("add element inet arx block_tcp { " + ", ".join(map(str, range(1000, 2000))) + " }")
        self.other("block_tcp", "type inet_service;")
        load, asked = self.k.load, []

        def fits(text):
            asked.append(text)
            return "add element" not in text
        with mock.patch.object(nftrules, "fits", fits), mock.patch.object(nftrules, "_load", lambda t: "add element" not in t and load(t)):
            self.put()
        self.assertEqual((len(asked), self.saved("block_tcp")), (tablestate.CHECKS + 1, []))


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
        self.sensors()
        self.do("add rule inet arx forward ip saddr @block_ipv4 update @seen4 { ip saddr }")
        want = self.layout()
        self.do("insert rule inet arx input ip saddr 192.0.2.1 accept", "add rule inet arx forward ip saddr @block_ipv4 counter drop")
        self.assertEqual([d.what for d in tablestate.look()], ["passes", "stale"])
        self.assertIsNone(self.put())
        self.same(want)
        self.assertEqual(tablestate.findings(), [])
        self.assertEqual(tablestate._state()["tag"], tablestate._tag())
        self.do("insert rule inet arx input ip saddr 192.0.2.1 accept")
        self.assertIsNotNone(self.put())

    def test_a_downgrade_forgets_that_the_table_was_whole(self):
        """Lo que hace el paquete al bajar (packaging/pkg-stop.sh): la versión anterior reescribe la tabla a su manera."""
        path = str(config.state_dir() / tablestate.STATE)
        with open(os.path.join(os.path.dirname(__file__), "..", "packaging", "pkg-stop.sh"), encoding="utf-8", newline="\n") as f:
            sh = f.read().replace("/var/lib/arx/nft_table.json", path)
        self.whole()
        had = tablestate._state()
        self.assertEqual(had["tag"], tablestate._tag())
        for _again in range(2):
            subprocess.run(["sh", "-c", sh + "\narx_forget_table"], check=True)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {k: v for k, v in had.items() if k != "tag"})
        self.assertEqual(os.listdir(os.path.dirname(path)).count("nft_table.json.left"), 0)
        tablestate._known[0] = None                          # al volver es otro proceso
        self.do("insert rule inet arx output meta mark 0x1 accept")
        self.assertIsNone(self.put())
        self.assertEqual(tablestate.findings(), [])
        self.assertEqual(tablestate._state()["tag"], tablestate._tag())

    def test_after_a_permitted_return_the_table_is_the_one_the_older_version_wrote(self):
        """El estado sellado dice que la tabla era de esta versión, y quien la escribió la última fue la anterior."""
        for back in (True, False):
            with self.subTest(back=back):
                self.whole()
                tablestate._known[0] = None
                self.do("insert rule inet arx output meta mark 0x1 accept")
                with mock.patch.object(tablestate.stateseal, "came_back", lambda back=back: back):
                    said = self.put()
                self.assertEqual(said is None, back)
                tablestate.findings()

    def test_the_rules_of_another_version_that_cannot_be_changed_are_told_as_any_other(self):
        self.do("add rule inet arx forward ip saddr @block_ipv4 counter drop")
        load = nftrules._load
        with mock.patch.object(nftrules, "_load", lambda t: "arx_ref_" in t and load(t)):
            self.assertEqual([d.what for d in tablestate.check()["left"]], ["stale"])
        (f,) = tablestate.findings()
        self.assertIn("faltaban reglas de Arx, o eran otras, en forward; sin reponer", f["detail"])

    def test_another_nft_writes_the_rules_its_own_way(self):
        self.whole()
        self.sensors()
        want = self.layout()
        self.k.nft = "nft-2"
        chains, ours = self.k.tables["arx"]["chains"], {t for _k, ls in tablestate._groups().values() for ln in ls for t in [ln.split(" ", 5)[-1]]}
        for c in tablestate.CHAINS:            # así las escribía el de antes
            chains[c]["rules"] = [(h, f"{t} " if t in ours else t, m) for h, t, m in chains[c]["rules"]]
        self.k.touched()
        self.assertIsNone(self.put())
        self.same(want, sorted)
        self.assertEqual(tablestate._sig, ["nft-2"])
        self.k.rules("forward").pop(1)
        self.k.touched()
        self.assertIsNotNone(self.put())

    def test_if_it_cannot_be_written_it_is_said_and_not_repeated_at_once(self):
        self.whole()
        self.do("insert rule inet arx input accept")
        load, tried, epoch = nftrules._load, [], nft.tracking_epoch()
        with mock.patch.object(nftrules, "_load", lambda t: load(t) if "arx_ref_" in t else tried.append(1)):
            self.assertEqual([d.what for d in tablestate.check()["left"]], ["passes"])
            self.assertEqual(nft.tracking_epoch(), epoch)
            (f,) = tablestate.findings()
            self.assertIn("sin reponer: no se ha podido", f["detail"])
            self.assertTrue(f["fp_key"].endswith(", pending"))
            n = len(tried)
            self.assertIsNone(tablestate.check())
            self.now += tablestate.AGAIN_S
            self.assertEqual(len(tried), n)
        self.assertIsNotNone(tablestate.check())
        self.assertEqual(tablestate.look(), ())

    def test_what_loads_and_changes_nothing_is_written_whole(self):
        self.whole()
        self.k.rules("forward").clear()
        self.k.touched()
        load = nftrules._load
        with mock.patch.object(nftrules, "_load", lambda t: load(t) if WHOLE in t or "arx_ref_" in t else True):
            self.assertEqual(tablestate.check()["left"], ())
        self.assertEqual(len([x for x in self.k.loads if WHOLE in x]), 1)

    def test_what_another_process_releases_meanwhile_stays_released(self):
        self.whole()
        for how, what in ((self.put, "set"), (self.written, "set"), (self.written, "passes")):
            with self.subTest(what, how=how.__name__):
                self.do("flush set inet arx block_ipv4", "add element inet arx block_ipv4 { 192.0.2.50, 192.0.2.51 }")
                if what == "set":
                    self.other("block_ipv4", "type ipv4_addr; size 65536;")
                else:
                    self.do("insert rule inet arx input accept")
                real, others, tried = self.saved, [], threading.Event()

                over = threading.Event()

                def release(tried=tried, over=over):
                    try:
                        with config.locked(timeout=0):
                            self.k.tables["arx"]["sets"]["block_ipv4"]["elements"].remove("192.0.2.50")
                    except config.LockTimeout:         # ahora no puede: cuando lo suelte quien escribe la tabla
                        tried.set()
                        over.wait(30)
                        with config.locked(timeout=0):
                            self.k.tables["arx"]["sets"]["block_ipv4"]["elements"].remove("192.0.2.50")
                    tried.set()

                def saved(name, real=real, others=others, release=release, tried=tried):
                    got = real(name)
                    if name == "block_ipv4" and not others:
                        others.append(threading.Thread(target=release))
                        others[0].start()
                        tried.wait(5)
                    return got
                with mock.patch.object(tablestate, "_saved", saved):
                    how()
                over.set()
                others[0].join(30)
                self.assertEqual(self.saved("block_ipv4"), ["192.0.2.51"])

    def test_while_it_looks_for_what_does_not_go_in_anyone_blocks_and_releases(self):
        self.whole()
        self.do("add element inet arx block_tcp { 22, 23, 24, 25 }")
        self.other("block_tcp", "type inet_service;")
        real, load, left, busy = self.saved, self.k.load, [], []

        def fits(text):
            """Mientras se busca: otro hilo suelta el 22, bloquea el 26, y a cada uno le va quedando menos."""
            def other_process():
                try:
                    with config.locked(timeout=0):
                        self.k.tables["arx"]["sets"]["block_tcp"]["elements"][:] = ["23", "24", "25", "26"]
                except config.LockTimeout as err:
                    busy.append(err)
            t = threading.Thread(target=other_process)
            t.start()
            t.join(30)
            return "24 timeout" not in text

        def saved(name):
            left.append(name)
            return [f"{x} timeout {900 - len(left)}s" for x in real(name) or ()]
        with mock.patch.object(tablestate, "_saved", saved), mock.patch.object(nftrules, "fits", fits), \
                mock.patch.object(nftrules, "_load", lambda t: "24 timeout" not in t and load(re.sub(r" timeout \d+s", "", t))):
            self.put()
        self.assertEqual((busy, self.saved("block_tcp")), ([], ["23", "25", "26"]))

    def test_with_the_blocks_busy_it_waits_for_the_next_round_and_then_says_it(self):
        self.whole()
        self.other("block_ipv4", "type ipv4_addr; size 65536;")
        epoch, before = nft.tracking_epoch(), vitals.silenced_status(50)["total"]
        with mock.patch.object(config, "locked", side_effect=config.LockTimeout):
            for left in (None, 1, None):
                event = tablestate.check([SSH])
                self.assertEqual(event and len(event["left"]), left)
        self.assertEqual((self.k.loads, nft.tracking_epoch(), vitals.silenced_status(50)["total"]), ([], epoch, before + 3))
        self.assertIsNotNone(self.put())       # sin esperar nada más
        self.assertEqual(tablestate._busy, [0])
        self.other("block_ipv4", "type ipv4_addr; size 65536;")
        with mock.patch.object(config, "locked", side_effect=config.LockTimeout):
            self.assertIsNone(tablestate.check())
        self.other("block_ipv4", "type ipv4_addr; flags timeout; size 65536;")       # otro la puso bien
        self.assertIsNone(tablestate.check())
        self.assertEqual(tablestate._busy, [0])
        self.do("insert rule inet arx input accept")
        with mock.patch.object(tablestate, "_blocks_lock", side_effect=AssertionError):    # sin conjuntos de por medio, no hace falta
            self.put()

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

    def test_the_rules_of_a_chain_as_nft_writes_them(self):
        out = """table inet arx {
\tchain input { # handle 7
\t\ttype filter hook input priority filter; policy accept;
\t\tip saddr @block_ipv4 drop # handle 12
\t\ttcp dport { 22, 80 } counter packets 3 bytes 180 comment "a # handle 9" # handle 30
\t}
}
"""
        asked = []
        with mock.patch.object(nftrules.runcmd, "run", lambda cmd, **k: asked.append(cmd) or mock.Mock(returncode=0, stdout=out)):
            self.assertEqual(nftrules.texts("input"), {12: "ip saddr @block_ipv4 drop", 30: 'tcp dport { 22, 80 } counter packets 3 bytes 180 comment "a # handle 9"'})
        self.assertEqual(asked, [["nft", "-t", "-a", "list", "chain", "inet", "arx", "input"]])
        with mock.patch.object(nftrules.runcmd, "run", lambda cmd, **k: mock.Mock(returncode=1, stdout=out)):
            self.assertEqual(nftrules.texts("input"), {})

    def test_asking_if_it_goes_in_changes_nothing(self):
        asked = []
        with mock.patch.object(nftrules.runcmd, "run", lambda cmd, **k: asked.append((cmd, k["input"])) or mock.Mock(returncode=0)):
            self.assertTrue(nftrules.fits("add table inet arx\n"))
        self.assertEqual(asked, [(["nft", "-c", "-f", "-"], "add table inet arx\n")])


if __name__ == "__main__":
    unittest.main()
