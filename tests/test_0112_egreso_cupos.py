"""0.1.2 · egreso: cuánto puede ocupar cada cuenta de los sensores de red.

  · en el kernel, cada sensor anota tras un límite por cuenta, por cgroup y de todo el servidor (`sensorcap`), y con el
    último su set no se llena;
  · en memoria, lo que se deja de seguir por falta de sitio sale de quien más ocupa;
  · quien pasa de su límite se dice, con su nombre."""
import os
import pwd
import struct
import sys
import tempfile
import unittest
from array import array
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import baseline, beacon, egress, egressbook, flowwatch, netcover, netnew, sensorcap  # noqa: E402
from test_0112_limred_beacon import C2, NOW, reset  # noqa: E402

ME = pwd.getpwuid(os.getuid()).pw_name


class Listing(unittest.TestCase):
    """Lo que falta se decide con la lista de lo que hay. Sin ella no se añade nada; y se pide sin los elementos."""

    def run_with(self, answers, act):
        from arx.modules import response
        asked, put = [], []

        def run(argv, **kw):
            if argv[1:3] == ["-f", "-"]:
                put.append(kw["input"])
                return mock.Mock(returncode=0, stdout="", stderr="")
            asked.append(argv)
            code = answers[min(len(asked), len(answers)) - 1]
            return mock.Mock(returncode=code, stdout="" if code else "table inet arx {\n}\n", stderr="")
        with mock.patch.object(netcover.runcmd, "run", run), mock.patch.object(netcover.time, "sleep", lambda s: None), \
                mock.patch.object(response, "_nft_setup", lambda: True), \
                mock.patch.object(response, "own_change", lambda f: f()):
            try:
                got = act()
            except OSError as e:
                got = e
        return got, asked, put

    def test_without_the_list_nothing_is_added(self):
        for act in (netcover.install, netnew.install):
            with self.subTest(act.__module__):
                got, asked, put = self.run_with([1], act)
                self.assertTrue(got is False or isinstance(got, OSError))
                self.assertEqual(put, [])
                self.assertTrue(asked and all("-t" in a for a in asked), asked)

    def test_one_failure_is_asked_again(self):
        got, asked, put = self.run_with([1, 0], netcover._known)
        self.assertEqual((got[:14], len(asked)), ("table inet arx", 2))

    def test_the_new_connections_are_installed_once_listed(self):
        from arx.modules import crowdsec
        got, asked, put = self.run_with([0], netnew.install)
        self.assertTrue(got and put and asked == [["nft", "-a", "-t", "list", "table", "inet", "arx"]])
        got, asked, put = self.run_with([1], crowdsec.ensure_sets)
        self.assertEqual((got, put), (False, []))


class Limits(unittest.TestCase):
    def test_the_set_of_a_sensor_never_fills(self):
        for name, cap in sensorcap.CAPS.items():
            with self.subTest(name):
                self.assertLessEqual((cap.common.n + cap.spare.n) * cap.ttl_s + cap.common.burst + cap.spare.burst, cap.size)
                self.assertLess(cap.each.n, cap.common.n)                         # una cuenta sola no lo gasta todo
                self.assertLessEqual(cap.each.n, cap.group.n)
                self.assertLess(cap.group.n, cap.common.n + cap.spare.n)
                self.assertEqual({r.per for r in (cap.each, cap.group, cap.common, cap.spare)}, {"second"})

    def test_a_few_that_open_a_lot_leave_most_of_the_reserve_to_the_rest(self):
        for name, cap in sensorcap.CAPS.items():
            with self.subTest(name):
                little = cap.little.n / {"second": 1, "minute": 60}[cap.little.per]
                self.assertLessEqual(5 * little, cap.spare.n)
                self.assertLessEqual(5 * cap.little.burst, cap.spare.burst + 5 * cap.spare.n)

    def test_the_sizes_and_the_timeouts_are_the_ones_of_the_sets(self):
        self.assertEqual((beacon.SET_SIZE, beacon.SET_TIMEOUT), (sensorcap.CAPS["beacon"].size, "20m"))
        self.assertEqual((flowwatch.QUIC_SIZE, flowwatch.QUIC_TIMEOUT), (sensorcap.CAPS["quic"].size, "20m"))
        self.assertEqual((netnew.SEEN_TTL, sensorcap.CAPS["new"].ttl_s), ("10m", 600))

    def test_the_order_of_a_chain(self):
        text = sensorcap.chain("new", ["NOTE"], True)
        lines = [ln for ln in text if ln.startswith("add rule inet arx cap_new ")]
        self.assertEqual(len(lines), 5)
        self.assertIn("update @cap_new_u { meta skuid limit rate over 20/second burst 50 packets }", lines[0])
        self.assertIn("update @cap_new_c { socket cgroupv2 level 2 limit rate over", lines[1])
        self.assertEqual(lines[2], "add rule inet arx cap_new limit rate 70/second burst 140 packets goto cap_new_n")
        self.assertEqual(lines[3], "add rule inet arx cap_new update @cap_new_s { socket cgroupv2 level 2 limit rate 3/second "
                                   "burst 10 packets } limit rate 30/second burst 60 packets goto cap_new_n")
        self.assertIn('counter name "cap_new_all"', lines[4])
        for ln in (lines[0], lines[1], lines[4]):   # quien pasa de un límite suma con su cuenta y no se anota
            self.assertTrue(ln.endswith('counter name "cap_new" update @cap_new_o { meta skuid counter } return'), ln)
        self.assertEqual([ln for ln in text if ln.endswith("NOTE")], ["add rule inet arx cap_new_n NOTE"])
        self.assertLess(text.index("add chain inet arx cap_new_n"), text.index(lines[2]))
        made = {ln.split()[4] for ln in text if ln.startswith(("add set", "add counter"))}
        self.assertEqual({w.lstrip("@") for ln in lines for w in ln.split() if w.startswith("@")} - made, set())
        self.assertNotIn("cgroupv2", "\n".join(sensorcap.chain("new", ["NOTE"], False)))
        self.assertIn("update @cap_new_s { meta skuid limit rate", "\n".join(sensorcap.chain("new", ["NOTE"], False)))
        fwd = "\n".join(sensorcap.chain("beaconf6", ["NOTE"], True, "ip6 saddr"))
        self.assertIn("update @cap_beaconf6_u { ip6 saddr limit rate over", fwd)
        self.assertIn("update @cap_beaconf6_s { ip6 saddr limit rate", fwd)
        self.assertNotIn("skuid", fwd)

    def test_it_is_there_with_its_two_chains(self):
        listing = "\tchain cap_new_n {\n\t}\n\tchain cap_new {\n\t}\n"
        self.assertTrue(sensorcap.present(listing, "new"))
        self.assertFalse(sensorcap.present(listing.replace("cap_new_n", "cap_quic_n"), "new"))
        self.assertFalse(sensorcap.present("\tchain cap_new_n {\n\t}\n", "new"))

    def test_the_rules_of_the_new_connections_are_added_once(self):
        listed, chain = ["table inet arx {"], None
        text = netnew.rules_text("")
        for i, ln in enumerate(text.splitlines()):
            if ln.startswith("add set"):
                listed.append(f"\tset {ln.split()[4]} {{\n\t}}")
        for name in ("cap_new_n", "cap_new", "output"):
            chain = [ln for ln in text.splitlines() if ln.startswith(f"add rule inet arx {name} ")]
            listed += [f"\tchain {name} {{", *(f"\t\t{ln.split(' ', 5)[5]} # handle {i}" for i, ln in enumerate(chain)), "\t}"]
        self.assertEqual(netnew.rules_text("\n".join([*listed, "}"])), "")

    def test_every_sensor_jumps_to_its_chain_only_for_what_is_not_noted_yet(self):
        text = beacon.rules_text("") + netnew.rules_text("") + flowwatch.rules_text("")
        jumps = [ln for ln in text.split("\n") if " jump cap_" in ln]
        self.assertEqual(len(jumps), 12 + 2 + 2)
        for ln in jumps:
            self.assertRegex(ln, r"!= @(beacon|beaconf|seen_new|quicp)[46] jump cap_")
        order = text.split("\n")
        for ln in jumps:   # la cadena existe antes de saltar a ella
            ch = ln.split(" jump ")[1].split(" ")[0]
            self.assertLess(order.index(f"add chain inet arx {ch}"), order.index(ln))


class WhoIsOver(unittest.TestCase):
    def setUp(self):
        sensorcap._state.update(at=None, counters={}, who={}, told={}, full={})
        self.addCleanup(sensorcap._state.update, {"at": None, "counters": {}, "who": {}, "told": {}, "full": {}})
        reset(self)

    def look(self, n, whole=0, who=None, learning=False, known=(), at=0):
        counters = {"cap_new": (0, n), "cap_new_all": (0, whole)}
        return sensorcap.findings(learning, known, now=NOW + at, counters=counters,
                                  over=lambda name: who if who is not None else {os.getuid(): n})

    def test_what_was_counted_before_is_the_reference(self):
        self.assertEqual(self.look(9000), [])
        self.assertEqual(self.look(9000, at=700), [])
        (f,) = self.look(9000 + sensorcap.OVER_MIN, at=1400)
        self.assertEqual((f["kind"], f["sev"], f["item"]), ("sensor_flooded", "med", ME))
        self.assertIn(str(sensorcap.OVER_MIN), f["detail"])
        self.assertIn("conexiones nuevas", f["detail"])

    def test_a_little_over_is_nothing(self):
        self.look(0)
        self.assertEqual(self.look(sensorcap.OVER_MIN - 1, at=700), [])

    def test_it_is_checked_every_ten_minutes_and_said_once_a_day(self):
        self.look(0)
        self.assertEqual(self.look(5000, at=60), [])
        self.assertEqual(len(self.look(5000, at=700)), 1)
        self.assertEqual(self.look(10000, at=1400), [])
        self.assertEqual(len(self.look(15000, at=700 + 25 * 3600)), 1)

    def test_a_proxy_is_learned_up_to_what_it_did(self):
        self.look(0)
        self.assertEqual(self.look(5000, learning=True, at=700), [])
        self.assertEqual(self.look(8000, learning=True, at=1400), [])                 # 3000: el máximo sigue siendo 5000
        self.assertEqual(egressbook.part("busy")[ME]["top"], 5000)
        self.assertEqual(self.look(18000, at=2100), [])                               # 10000: el doble
        (f,) = self.look(28001, at=2800)                                              # y una más
        self.assertEqual((f["item"], f["target"]["over"]), (ME, 10001))

    def test_what_was_learned_expires_when_it_is_not_done_any_more(self):
        self.look(0)
        self.look(5000, learning=True, at=700)
        self.assertEqual(self.look(7500, at=40 * 86400), [])                          # la mitad: sigue siendo lo suyo
        self.assertEqual(self.look(9500, at=80 * 86400), [])                          # menos de la mitad no cuenta
        self.assertEqual(len(self.look(14500, at=86 * 86400)), 1)                     # 46 días desde la última

    def test_an_accepted_account_is_quiet(self):
        self.look(0)
        self.assertEqual(self.look(90000, known=(ME,), at=700), [])
        self.assertIn(sensorcap.SET_KEY, baseline.COB_RED_SETS)
        self.assertNotIn(ME, egressbook.part("busy"))

    def test_the_limit_of_the_whole_server_is_said_apart_and_high(self):
        self.look(0)
        found = self.look(5000, whole=2000, known=(ME,), at=700)
        self.assertEqual([(f["sev"], f["item"]) for f in found], [("high", "*")])
        self.assertIn(ME, found[0]["detail"])

    def test_the_limit_of_the_whole_server_is_never_learned(self):
        self.look(0)
        found = self.look(5000, whole=2000, learning=True, at=700)
        self.assertEqual([(f["sev"], f["item"]) for f in found], [("info", "*")])
        self.assertNotIn("*", egressbook.part("busy"))
        found = self.look(10000, whole=4000, at=1400)                                 # y al acabar, se dice
        self.assertEqual([(f["sev"], f["item"]) for f in found], [("high", "*")])
        self.assertEqual(self.look(20000, whole=9000, known=("*",), at=90000), [])    # lo acepta una persona

    def test_a_set_almost_full_is_said_with_who_has_the_most(self):
        self.look(0)
        sensorcap.note_size("beacon", 100, 16384)
        self.assertEqual(self.look(0, at=700), [])
        sensorcap.note_size("beacon", 14000, 16384, lambda: "acme")
        (f,) = self.look(0, at=1400)
        self.assertEqual(f["sev"], "high")
        self.assertIn("acme", f["detail"])

    def test_the_sets_are_only_read_when_their_counter_moves(self):
        asked = []
        counters = {"cap_new": (0, 5), "cap_beacon": (0, 0)}
        for _ in range(2):
            sensorcap.read(counters, lambda name: asked.append(name) or {})
        self.assertEqual(asked, ["new"])

    def test_a_table_made_again_starts_from_zero(self):
        self.look(9000)
        self.assertEqual(len(self.look(700, who={os.getuid(): 700}, at=700)), 1)

    def test_the_keys_of_the_kernel(self):
        elems = [{"key": struct.pack("=I", 33), "counter": (100, 7)}]
        with mock.patch.object(sensorcap.nftnl, "set_elements", lambda name: elems):
            self.assertEqual(sensorcap._over_of("new"), {33: 7})
        elems = [{"key": bytes([172, 17, 0, 2]), "counter": (100, 9)}]
        with mock.patch.object(sensorcap.nftnl, "set_elements", lambda name: elems):
            self.assertEqual(sensorcap._over_of("beaconf4"), {"172.17.0.2": 9})


class Owners(unittest.TestCase):
    def test_a_subordinate_uid_belongs_to_its_account(self):
        with tempfile.NamedTemporaryFile("w", suffix=".subuid") as f:
            f.write(f"# nada\n{ME}:100000:65536\nnadie-asi:300000:65536\n1234:400000:10\nmal:x:y\n")
            f.flush()
            own = {u: egress.owner_uid(u, f.name) for u in (0, 1000, 99999, 100000, 165535, 165536, 300001, 400003)}
        self.assertEqual(own, {0: 0, 1000: 1000, 99999: 99999, 100000: os.getuid(), 165535: os.getuid(), 165536: 165536,
                               300001: 300001, 400003: 1234})
        self.assertEqual(egress.owner_uid(100000, "/no/existe"), 100000)

    def test_what_it_talked_to_is_remembered_as_its_account(self):
        src = open(netnew.__file__, encoding="utf-8").read()
        self.assertIn("remember(egress.owner_uid(uid)", src)


class Room(unittest.TestCase):
    """Lo que se deja de seguir por falta de sitio sale de quien más ocupa."""

    def setUp(self):
        reset(self)

    def test_the_series_of_the_others_stay(self):
        victim = [("out", 1001, None, f"93.184.216.{i}", 443) for i in range(1, 21)]
        for i, k in enumerate(victim):
            beacon._series[k] = {"m": array("I", [i + 1]), "c": array("H", [1]), "last": 0, "b": array("f")}   # sueltas y viejas
        minute = int(NOW // 60)
        n = 0
        while n < 3 * beacon.KEYS_MAX:   # una cuenta con miles de destinos, cada uno con varios latidos
            k = ("out", 1002, None, f"45.10.{n // 250}.{n % 250 + 1}", 443)
            if len(beacon._series) >= beacon.KEYS_MAX:
                beacon._evict(minute)
            beacon._series[k] = {"m": array("I", [minute - 9, minute - 5, minute]), "c": array("H", [1] * 3), "last": 0,
                                 "b": array("f")}
            n += 1
        self.assertTrue(all(k in beacon._series for k in victim))
        self.assertLessEqual(len(beacon._series), beacon.KEYS_MAX)

    def test_with_one_account_alone_the_loose_ones_go_first(self):
        minute = int(NOW // 60)
        slow = ("out", 1001, None, C2, 443)
        beacon._series[slow] = {"m": array("I", range(minute - 600, minute - 30, 30)), "c": array("H", [1] * 19), "last": 0,
                                "b": array("f")}
        for i in range(beacon.KEYS_MAX - 1):
            beacon._series[("out", 1001, None, f"45.10.{i // 250}.{i % 250 + 1}", 443)] = {
                "m": array("I", [minute]), "c": array("H", [1]), "last": 0, "b": array("f")}
        beacon._evict(minute)
        self.assertIn(slow, beacon._series)
        self.assertEqual(len(beacon._series), beacon.KEYS_MAX - beacon.EVICT_BATCH)

    def test_a_series_that_comes_back_does_not_beat_by_itself(self):
        """El elemento sigue en el kernel 20 min con lo que contó: volver a seguirlo no es una conexión nueva."""
        key = ("out", 1001, None, C2, 443)
        beacon.ingest([(key, 3)], NOW)
        beacon._series.clear()                                  # se dejó de seguir por falta de sitio
        self.assertEqual(beacon.ingest([(key, 3)], NOW + 60), 0)
        self.assertNotIn(key, beacon._series)
        self.assertEqual(beacon.ingest([(key, 4)], NOW + 120), 1)
        self.assertEqual(list(beacon._series[key]["m"]), [int((NOW + 120) // 60)])
        beacon.ingest([], NOW + 180)                            # caducó: lo siguiente cuenta desde cero
        self.assertEqual(beacon.ingest([(key, 1)], NOW + 240), 1)

    def test_long_connections_of_one_account_leave_room_for_the_others(self):
        def sock(uid, i, segs):
            return {"cookie": uid * 100000 + i, "uid": uid, "dst": f"45.{uid % 200}.{i // 250}.{i % 250 + 1}", "dport": 443,
                    "sport": 40000, "inode": 1, "mark": None, "data_segs_out": segs, "bytes_acked": 1}
        per, users = flowwatch.UID_FLOWS_MAX, flowwatch.FLOWS_MAX // flowwatch.UID_FLOWS_MAX
        flood = [sock(2000 + u, i, 1) for u in range(users) for i in range(per)]
        flowwatch.note(flood, NOW, listening=set())
        self.assertEqual(len(flowwatch._flows), flowwatch.FLOWS_MAX)
        flowwatch.note(flood + [sock(1001, 1, 1)], NOW + 60, listening=set())
        self.assertIn(("tcp", 1001, sock(1001, 1, 1)["dst"]), flowwatch._flows)       # la que llega tiene sitio
        self.assertEqual(len(flowwatch._flows), flowwatch.FLOWS_MAX)
        self.assertNotIn(1001, flowwatch._overflow)                                   # y el aviso es de quien ocupa
        self.assertTrue(flowwatch._overflow)

    def test_subordinate_uids_spend_from_their_account(self):
        with mock.patch.object(egress, "owner_uid", lambda uid, path=None: 1002 if uid >= 100000 else uid):
            socks = [{"cookie": i, "uid": 100000 + i, "dst": f"45.10.{i // 250}.{i % 250 + 1}", "dport": 443, "sport": 40000,
                      "inode": 1, "mark": None, "data_segs_out": 1, "bytes_acked": 1} for i in range(900)]
            flowwatch.note(socks, NOW, listening=set())
        self.assertEqual(flowwatch._per_uid, {1002: flowwatch.UID_FLOWS_MAX})
        self.assertEqual(flowwatch._overflow, {1002: 900 - flowwatch.UID_FLOWS_MAX})


if __name__ == "__main__":
    unittest.main()
