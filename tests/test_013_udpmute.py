"""Arx 0.1.3 · udpwatch: quién recibe por UDP o por ICMP y no contesta nunca.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import socket  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import attack, baseline, containers, egressbook, flowwatch, nftnl, portwatch, rawsock, udpwatch, volume  # noqa: E402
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
        self.boot, self.boxes = "b1", {}                                       # {pid: (direcciones, {inodo: puerto}, [inodos de ICMP])}
        egressbook.part("since")["udpmute"] = {"at": NOW - 30 * DAY}
        for obj, name, fn in (
                (portwatch, "listening_udp", lambda: {("udp", h, p, i): 0 for i, (h, p) in self.udp.items()}),
                (flowwatch, "_owner_pids", lambda inodes: self.asked.append(set(inodes)) or {i: self.owner[i] for i in inodes if i in self.owner}),
                (rawsock, "_owner", lambda pid: {**owned(self.who.get(pid, f"unit:s{pid}.service"), pid=pid), "path": f"system.slice/s{pid}.service", "uid": 0}),
                (rawsock, "_gone", lambda of: of["pid"] in self.gone), (rawsock, "_alone", lambda pid, path: False), (rawsock, "_uptime", lambda: 1e6),
                (rawsock, "packaged", lambda of: self.real), (udpwatch, "_level2", lambda path: 77), (udpwatch, "_ephemeral", lambda: 32768),
                (flowwatch, "_boot", lambda: (self.boot, 0.0)), (flowwatch, "spaces", lambda: {f"net:[{p}]": p for p in self.boxes}),
                (flowwatch, "in_netns", lambda pid, fn: self.boxes[pid][1]), (containers, "addresses", lambda pid: self.boxes[pid][0]),
                (rawsock, "table", lambda pid, pings: pings.update(dict.fromkeys(self.boxes[pid][2], "icmp 1"))),
                (nftnl, "set_elements", lambda name: self.sets.get(name)), (volume, "counts_twice", lambda: True),
                (baseline, "update_items", lambda key, items: self.learned.append(sorted(items))),
                (baseline, "adopt_items", lambda key, items: self.learned.append(["adopt", *sorted(items)]))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def run_nft(self, text):
        self.loads.append(text)
        if self.works:                                                # la tabla queda como dice el texto, con las cuentas a cero
            names = (udpwatch.MUTE_IN, udpwatch.MUTE_OUT, udpwatch.MUTE_PING, *udpwatch.MUTE_BOX)
            self.sets = {n: [] for n in names if f"delete set inet arx {n}\n" not in text}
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
        for gone in ("chain inet arx udpmutei", "chain inet arx udpmutef", "set inet arx udpmute_in", "set inet arx udpmute_ping", "set inet arx udpmute_i6p"):
            self.assertIn(f"delete {gone}\n", udpwatch.mute_text((), False))
        self.assertNotIn("delete set inet arx udpmute_ping", text)

    def test_what_is_counted_of_a_container(self):
        text = udpwatch.mute_text((), False, boxes={("172.17.0.2", 514), ("172.17.0.2", None), ("fd00::2", 514)})
        for line in ("add rule inet arx udpmutef ip daddr . udp dport { 172.17.0.2 . 514 } update @udpmute_i4 { ip daddr . udp dport counter }",
                     "add rule inet arx udpmutef ip6 saddr . udp sport { fd00::2 . 514 } update @udpmute_o6 { ip6 saddr . udp sport counter }",
                     "add rule inet arx udpmutef icmp type echo-request ip daddr { 172.17.0.2 } update @udpmute_i4p { ip daddr counter }",
                     "add rule inet arx udpmutef icmp type echo-request ip saddr { 172.17.0.2 } update @udpmute_o4p { ip saddr counter }",
                     "delete set inet arx udpmute_i6p", "delete chain inet arx udpmutei"):
            self.assertIn(line + "\n", text)
        for gone in ("delete chain inet arx udpmutef", "delete set inet arx udpmute_i4\n", "icmpv6"):
            self.assertNotIn(gone, text)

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

    def test_without_the_cgroup_of_the_socket(self):
        nft = self.run_nft

        def older(text):
            self.works = "cgroupv2" not in text
            return nft(text)
        self.run_nft = older
        self.turn(10)
        self.assertIn("add rule", self.loads[-1])
        self.sets[udpwatch.MUTE_IN] = [port(6000, 9)]
        self.day()
        self.assertEqual(self.said(), ["unit:s10.service udp 6000 unanswered"])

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
        self.assertEqual((len(self.loads), udpwatch._mute["socks"][2]["done"], len(self.asked)), (1, False, 4))   # se busca cada vez más tarde
        self.turn(20)
        self.assertEqual((len(self.loads), udpwatch._mute["socks"][2]["done"], len(self.asked)), (1, True, 5))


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


class Uses(Case):
    def test_the_port_of_a_collector_is_told_low_and_what_it_is_for(self):
        for n, (number, use) in enumerate(((8125, "recibir métricas"), (2003, "recibir métricas"), (24224, "recibir registros de aplicaciones"),
                                           (5044, "recibir registros de aplicaciones"), (514, "recibir registros del sistema"), (162, "recibir avisos de equipos de red"),
                                           (6343, "recibir estadísticas de tráfico"), (69, "se contestan desde otro puerto"), (1194, "una VPN"), (51820, "una VPN"),
                                           (6000, None), (40123, None))):
            with self.subTest(number):
                udpwatch.reset()
                egressbook.part("mute").clear()
                self.udp, self.owner = {100 + n: ("0.0.0.0", number)}, {100 + n: 10}
                self.turn(10)
                self.sets[udpwatch.MUTE_IN] = [port(number, 9)]
                self.day()
                (f,) = udpwatch.mute_findings([], now=NOW)
                self.assertEqual(f["sev"], "low" if use else "med")
                self.assertIn(use or "un servicio contesta a quien lo llama", f["why"])
                self.assertEqual(f["item"], "unit:s10.service udp unanswered" if number == 40123 else f"unit:s10.service udp {number} unanswered")


class Boxes(Case):
    def setUp(self):
        super().setUp()
        self.who[30] = "image:web"
        self.boxes, self.owner = {30: (["172.17.0.2", "fd00::2"], {7: 6000}, [])}, {7: 30}

    def heard(self, fam, addr, number, count, way="i"):
        raw = socket.inet_pton(socket.AF_INET6 if fam == 6 else socket.AF_INET, addr)
        what = "" if number else "p"
        self.sets[f"udpmute_{way}{fam}{what}"] = [{"key": raw + (number.to_bytes(2, "big") + b"\0\0" if number else b""), "counter": (count * 90, count)}]

    def test_a_container_that_never_answers(self):
        self.turn(12)
        self.assertIn("{ 172.17.0.2 . 6000 }", self.loads[-1])
        self.heard(4, "172.17.0.2", 6000, 4)
        self.heard(6, "fd00::2", 6000, 3)
        self.day()
        (f,) = udpwatch.mute_findings([], now=NOW)
        self.assertEqual((f["sev"], f["item"]), ("med", "image:web udp 6000 unanswered"))
        self.assertIn("le han llegado 7 paquetes", f["detail"])

    def test_one_that_answers_and_the_packets_of_another(self):
        self.turn(12)
        self.heard(4, "172.17.0.2", 6000, 4)
        self.heard(6, "fd00::2", 6000, 1, "o")
        self.day()
        self.assertEqual((self.said(), "add rule" in self.loads[-1]), ([], False))
        self.boxes[31], self.owner[8] = (["172.17.0.3"], {8: 6000}, []), 30
        self.turn(12)
        self.heard(4, "172.17.0.2", 6000, 9)
        self.day()
        self.assertEqual(self.said(), [])

    def test_the_pings_of_a_container(self):
        self.boxes, self.owner = {30: (["172.17.0.2"], {}, [9])}, {9: 30}
        self.turn(12)
        self.heard(4, "172.17.0.2", None, 5)
        self.day()
        (f,) = udpwatch.mute_findings([], now=NOW)
        self.assertEqual(f["item"], "image:web icmp unanswered")
        self.assertIn("todos los ping de su contenedor (5)", f["detail"])
        self.heard(4, "172.17.0.2", None, 1, "o")                                              # y uno que pregunta es un monitor
        self.turn()
        self.assertEqual(self.said(), [])

    def test_with_no_ping_there_is_nothing_to_say(self):
        self.boxes, self.owner = {30: (["172.17.0.2"], {}, [9])}, {9: 30}
        self.turn(12)
        self.day()
        self.assertEqual(self.said(), [])

    def test_without_a_way_in_there_are_no_rules_until_it_has_one(self):
        self.boxes[30] = ([], *self.boxes[30][1:])
        self.turn(12)
        self.assertNotIn("add rule", self.loads[-1])
        self.boxes[30] = (["10.8.0.4"], *self.boxes[30][1:])
        self.turn(6)
        self.assertIn("{ 10.8.0.4 . 6000 }", self.loads[-1])

    def test_one_that_could_not_be_entered_keeps_its_count(self):
        self.turn(12)
        self.heard(4, "172.17.0.2", 6000, 4)
        self.turn()
        self.boxes[30] = (["172.17.0.2"], None, [])
        self.day()
        self.assertEqual(self.said(), ["image:web udp 6000 unanswered"])


class AnotherStart(Case):
    """Arx se reinicia: lo que llevaba contado sigue, y lo que llegó mientras no estaba también."""

    def setUp(self):
        super().setUp()
        self.udp, self.owner = {1: ("0.0.0.0", 6000), 2: ("0.0.0.0", 53)}, {1: 10, 2: 11}
        self.turn(10)
        self.sets = {udpwatch.MUTE_IN: [port(6000, 2), port(53, 5)], udpwatch.MUTE_OUT: [port(53, 5)]}
        self.turn(6)
        self.since = udpwatch._mute["socks"][1]["from"]

    def restart(self):
        self.assertTrue(egressbook.save(NOW, force=True))
        udpwatch.reset()
        egressbook.reset()
        egressbook.part("since")["udpmute"] = {"at": NOW - 30 * DAY}
        self.loads.clear()

    def test_it_goes_on(self):
        self.restart()
        self.sets[udpwatch.MUTE_IN] = [port(6000, 4)]                                          # con las reglas puestas, se siguió contando
        self.turn(2)
        s = udpwatch._mute["socks"]
        self.assertEqual((s[1]["from"], s[1]["in"], s[2]["done"], self.loads), (self.since, 6, True, []))
        self.at = self.since + DAY
        self.turn()
        self.assertEqual(self.said(), ["unit:s10.service udp 6000 unanswered"])

    def test_the_rules_were_taken_away_or_are_of_another_version(self):
        for lose in (lambda: self.sets.clear(), lambda: egressbook.part("mute")["now"].update(sign=1)):
            self.restart()
            lose()
            self.turn(2)
            s = udpwatch._mute["socks"][1]
            self.assertEqual((s["from"], s["in"], "add rule" in self.loads[-1]), (self.since, 2, True))

    def test_not_what_is_no_longer_the_same(self):
        def other_boot():
            self.boot = "b2"
        for change in (other_boot, lambda: self.gone.add(10), lambda: self.udp.update({1: ("0.0.0.0", 6001)}), lambda: egressbook.part("mute")["now"].pop("counts"),
                       lambda: egressbook.part("mute")["now"].update(socks={"1": 3})):
            with self.subTest(change):
                self.gone.clear()
                self.udp[1], self.boot = ("0.0.0.0", 6000), "b1"
                self.restart()
                change()
                self.turn()
                self.assertIsNone(udpwatch._mute["socks"][1]["from"])
                self.gone.clear()
                self.udp[1], self.boot = ("0.0.0.0", 6000), "b1"
                self.turn(12)


if __name__ == "__main__":
    unittest.main()
