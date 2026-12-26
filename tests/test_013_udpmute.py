"""Arx 0.1.3 · udpwatch: quién recibe por UDP o por ICMP y no contesta nunca.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import attack, baseline, egressbook, flowwatch, nftnl, portwatch, rawsock, udpwatch, volume  # noqa: E402
from test_013_rawsock import DAY, NOW, owned  # noqa: E402

MIN = 60.0


def port(n: int, count: int) -> dict:
    return {"key": n.to_bytes(2, "big") + b"\0\0", "counter": (count * 100, count)}


def ping(uid: int, cg: int, count: int) -> dict:
    return {"key": uid.to_bytes(4, sys.byteorder) + cg.to_bytes(8, sys.byteorder), "counter": (count * 84, count)}


class Case(unittest.TestCase):
    """Un host con sus sockets (`udp`: {inodo: (dirección, puerto)}; `pings`: inodos), quién los tiene y lo que cuentan las reglas."""

    def setUp(self):
        for reset in (udpwatch.reset, rawsock.reset, egressbook.reset):
            reset()
            self.addCleanup(reset)
        self.udp, self.owner, self.who, self.at = {}, {}, {}, 0.0
        self.sets, self.loads, self.real, self.works = {}, [], False, True
        self.learned, self.asked, self.gone = [], [], set()
        egressbook.part("since")["udpmute"] = {"at": NOW - 30 * DAY}
        for obj, name, fn in (
                (portwatch, "listening_udp", lambda: {("udp", h, p, i): 0 for i, (h, p) in self.udp.items()}),
                (flowwatch, "_owner_pids", lambda inodes: self.asked.append(set(inodes)) or {i: self.owner[i] for i in inodes if i in self.owner}),
                (rawsock, "_owner", lambda pid: {**owned(self.who.get(pid, f"unit:s{pid}.service"), pid=pid), "path": f"system.slice/s{pid}.service", "uid": 0}),
                (rawsock, "_gone", lambda of: of["pid"] in self.gone), (rawsock, "_alone", lambda pid, path: False), (rawsock, "_uptime", lambda: 1e6),
                (rawsock, "packaged", lambda of: self.real), (udpwatch, "_level2", lambda path: 77), (udpwatch, "_ephemeral", lambda: 32768),
                (nftnl, "set_elements", lambda name: self.sets.get(name)), (volume, "counts_twice", lambda: True),
                (baseline, "update_items", lambda key, items: self.learned.append(sorted(items))),
                (baseline, "adopt_items", lambda key, items: self.learned.append(["adopt", *sorted(items)]))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def run_nft(self, text):
        self.loads.append(text)
        if self.works:                                                # la tabla queda como dice el texto, con las cuentas a cero
            self.sets = {n: [] for n in (udpwatch.MUTE_IN, udpwatch.MUTE_OUT, udpwatch.MUTE_PING) if f"add set inet arx {n} " in text and "add rule" in text}
        return self.works

    def turn(self, minutes=1):
        for _ in range(minutes):
            rawsock._state["at"] = self.at
            udpwatch.mute_scan(self.run_nft, now=self.at)
            self.at += MIN

    def day(self):
        self.at += DAY
        self.turn()

    def said(self, known=(), **k):
        return [f["item"] for f in udpwatch.mute_findings(known, now=NOW, **k)]


class Rules(Case):
    def test_what_is_counted(self):
        text = udpwatch.mute_text({514, 6000}, True)
        for line in ("add rule inet arx udpmutei meta iifname != lo meta pkttype host udp dport { 514, 6000 } update @udpmute_in { udp dport counter }",
                     "add rule inet arx udpmuteo udp sport { 514, 6000 } update @udpmute_out { udp sport counter }",
                     "add rule inet arx udpmuteo meta l4proto { icmp, ipv6-icmp } update @udpmute_ping { meta skuid . socket cgroupv2 level 2 counter }"):
            self.assertIn(line + "\n", text)
        self.assertNotIn("cgroupv2", udpwatch.mute_text((), True, cgroup_key=False))
        self.assertNotIn("add rule", udpwatch.mute_text((), False))
        self.assertIn("delete chain inet arx udpmutei\n", udpwatch.mute_text((), False))

    def test_with_nothing_to_know_there_are_no_rules(self):
        self.udp = {1: ("127.0.0.1", 323), 2: ("::1", 323), 3: ("0.0.0.0", 68)}
        self.turn(30)
        self.assertEqual((len(self.loads), "add rule" in self.loads[0], self.asked), (1, False, []))


class Silent(Case):
    def setUp(self):
        super().setUp()
        self.udp, self.owner = {1: ("0.0.0.0", 6000)}, {1: 10}

    def test_it_receives_and_never_answers(self):
        self.turn(20)
        self.assertEqual([("add rule" in t) for t in self.loads], [False, True])           # se espera antes de contar, y se ponen una vez
        self.sets[udpwatch.MUTE_IN] = [port(6000, 9)]
        self.turn()
        self.assertEqual(self.said(), [])                                                    # un día entero
        self.day()
        (f,) = udpwatch.mute_findings([], now=NOW)
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"], f["target"]["port"]), ("med", "mute_listener", "raw_sockets", "unit:s10.service udp 6000 unanswered", 6000))
        self.assertIn("lleva un día escuchando en el puerto UDP 6000: le han llegado 9 paquetes y no ha contestado a ninguno", f["detail"])
        self.assertEqual(self.said(["unit:s10.service udp 6000 unanswered"]), [])
        self.assertEqual(attack.technique_ids("mute_listener"), ["T1205"])
        self.assertEqual(len(self.asked), 1)

    def test_it_answers_once(self):
        self.turn(10)
        self.sets = {udpwatch.MUTE_IN: [port(6000, 9)], udpwatch.MUTE_OUT: [port(6000, 1)]}
        self.turn(2)
        self.day()
        self.assertEqual((self.said(), "add rule" in self.loads[-1]), ([], False))         # y ya no se cuenta nada

    def test_almost_nothing_arrives(self):
        self.turn(10)
        self.sets[udpwatch.MUTE_IN] = [port(6000, udpwatch.MUTE_MIN - 1)]
        self.turn()
        self.day()
        self.assertEqual(self.said(), [])

    def test_the_table_was_made_again(self):
        self.turn(10)
        self.sets[udpwatch.MUTE_IN] = [port(6000, 5)]
        self.turn()
        self.sets = {}
        self.turn(2)
        self.assertIn("add rule", self.loads[-1])
        self.sets[udpwatch.MUTE_IN] = [port(6000, 4)]
        self.day()
        self.assertIn("le han llegado 9 paquetes", udpwatch.mute_findings([], now=NOW)[0]["detail"])

    def test_the_rules_do_not_load(self):
        self.works = False
        self.turn(10)
        self.day()
        self.assertEqual((self.said(), udpwatch._mute["have"]), ([], None))

    def test_the_program_of_a_package_or_what_was_there(self):
        self.turn(10)
        self.sets[udpwatch.MUTE_IN] = [port(6000, 9)]
        self.day()
        for self.real in (True, None):                                                        # chrony o syslog de su paquete; sin saberlo aún, tampoco
            self.assertEqual(self.said(), [])
        self.real = False
        self.assertEqual((self.said([], learning=True), self.said(None)), ([], []))
        egressbook.part("since")["udpmute"] = {"at": NOW - DAY}
        self.assertEqual((self.said(), self.learned),
                         ([], [["unit:s10.service udp 6000 unanswered"], ["adopt", "unit:s10.service udp 6000 unanswered"], ["unit:s10.service udp 6000 unanswered"]]))

    def test_a_port_the_kernel_gave(self):
        self.udp = {1: ("0.0.0.0", 45001)}
        self.turn(10)
        self.sets[udpwatch.MUTE_IN] = [port(45001, 9)]
        self.day()
        self.assertEqual(self.said(), ["unit:s10.service udp unanswered"])                    # otro número cada vez: cuenta quién

    def test_a_question_and_a_kernel_tunnel(self):
        self.turn(3)
        self.udp = {2: ("0.0.0.0", 51820)}                                                    # nadie lo tiene: es del núcleo
        self.turn(20)
        self.assertEqual((len(self.loads), udpwatch._mute["socks"][2]["done"]), (1, True))


class Pings(Case):
    def test_it_gets_every_ping_and_sends_none(self):
        rawsock._state["pings"], self.owner = {5: "icmp"}, {5: 20}
        self.turn(10)
        self.sets[udpwatch.MUTE_PING] = [ping(0, 78, 4), ping(33, 77, 4)]                      # los de otra cuenta o de otro servicio
        self.day()
        self.assertEqual(self.said(), ["unit:s20.service icmp unanswered"])
        self.assertIn("recibe todos los ping de este servidor, y nunca ha mandado ninguno", udpwatch.mute_findings([], now=NOW)[0]["detail"])

    def test_a_monitor(self):
        rawsock._state["pings"], self.owner = {5: "icmp"}, {5: 20}
        self.turn(10)
        self.sets[udpwatch.MUTE_PING] = [ping(0, 77, 1)]
        self.day()
        self.assertEqual(self.said(), [])


if __name__ == "__main__":
    unittest.main()
