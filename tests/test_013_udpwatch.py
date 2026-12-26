"""Arx 0.1.3 · udpwatch: con quién habla cada cuenta y cada contenedor por UDP.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import beacon, boxnet, dnstunnel, egress, egressbook, lasting, netcover, netroles, nftnl, sensorcap, tunnels, udpwatch, volume  # noqa: E402

OUT, OUT6 = "45.10.20.30", "2606:4700::1111"
MAC = "02:42:ac:11:00:02"
NOW = 1_790_000_000.0 // 3600 * 3600
DAY = 86400
BASE = "table inet arx {\n set beacon_ng4 {\n }\n set beacon_ng6 {\n }\n set box_if {\n }\n chain output {\n }\n chain forward {\n }\n}\n"


def packed(ip: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)


def out(uid: int, dst: str, port: int, n: int, cg: int | None = 9) -> dict:
    return {"key": struct.pack("=I", uid) + (struct.pack("=Q", cg) if cg is not None else b"") + packed(dst) + struct.pack("!Hxx", port),
            "counter": (n * 100, n)}


def box(iif: str, mac: str, dst: str, port: int, n: int) -> dict:
    return {"key": iif.encode().ljust(16, b"\0") + bytes.fromhex(mac.replace(":", "")) + b"\0\0" + packed(dst) + struct.pack("!Hxx", port),
            "counter": (n * 100, n)}


class Rules(unittest.TestCase):
    def test_what_is_counted(self):
        text = udpwatch.rules_text(BASE)
        jumps = [ln for ln in text.split("\n") if "jump udpwatch" in ln]
        self.assertEqual(jumps[0], "add rule inet arx output meta l4proto udp meta oifname != lo ct direction original udp dport != "
                                   "{ 53, 443 } meta nfproto ipv4 ip daddr != @beacon_ng4 jump udpwatch comment \"arx-udp-1cb\"")
        self.assertEqual(jumps[2], "add rule inet arx forward meta l4proto udp iifname @box_if ct direction original udp dport != "
                                   "{ 53, 443 } meta nfproto ipv4 ip daddr != @beacon_ng4 jump udpwatchf comment \"arx-udp-1cb\"")
        self.assertEqual((len(jumps), "@beacon_ng6" in jumps[1], "@beacon_ng6" in jumps[3]), (4, True, True))
        key = "meta skuid . socket cgroupv2 level 2 . ip daddr . udp dport"
        self.assertIn(f"add rule inet arx udpwatch meta nfproto ipv4 {key} @udpo4 update @udpo4 {{ {key} counter }} return", text)
        self.assertIn(f"add rule inet arx cap_udp_n meta nfproto ipv4 meta l4proto udp update @udpo4 {{ {key} counter }}", text)
        self.assertIn(f"add set inet arx udpo4 {{ typeof {key}; flags dynamic, timeout; timeout 20m; size 4096; }}", text)
        self.assertIn("add set inet arx udpf6 { type ifname . ether_addr . ipv6_addr . inet_service; flags dynamic, timeout; ", text)
        self.assertIn("add rule inet arx udpwatchf jump cap_udpf", text)

    def test_without_the_cgroup_and_without_containers(self):
        text = udpwatch.rules_text(BASE.replace(" set box_if {\n }\n", ""), cgroup_key=False)
        self.assertNotIn("cgroupv2", text)
        self.assertNotIn("forward", text)
        self.assertIn('"arx-udp-1n"', text)
        self.assertEqual(udpwatch.rules_text(BASE.replace("beacon_ng4", "x")), "")

    def test_once(self):
        def there(tag, chains="".join(f" chain cap_{n} {{\n }}\n" for n in ("udp", "udp_n", "udpf", "udpf_n"))):
            return BASE.replace(" chain output {\n", chains + " chain output {\n" + "".join(
                f'  jump udpwatch comment "{tag}" # handle {h}\n' for h in (5, 6))).replace(" chain forward {\n", " chain forward {\n" + "".join(
                    f'  jump udpwatchf comment "{tag}" # handle {h}\n' for h in (7, 8)))
        self.assertEqual(udpwatch.rules_text(there("arx-udp-1cb")), "")
        for other in (there("arx-udp-1c"), there("arx-udp-1cb", " chain cap_udp {\n }\n chain cap_udp_n {\n }\n")):
            text = udpwatch.rules_text(other)
            self.assertIn("delete rule inet arx output handle 5\ndelete rule inet arx output handle 6\ndelete rule inet arx forward handle 7", text)


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(d, x.lower()) for x in ("STATE", "CONFIG", "RUN")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        udpwatch.reset()
        self.addCleanup(udpwatch.reset)
        lasting._state.update(cands=[])
        self.addCleanup(lasting._state.update, {"cands": []})
        self.sets = {n: [] for n in (*udpwatch.SETS_OUT, *udpwatch.SETS_BOX)}
        self.names, self.who = {}, {1001: ("uid:deploy", "la cuenta deploy", "deploy")}
        self.boxes = {MAC: ("image:web", "imagen web")}
        for obj, name, fn in ((nftnl, "set_elements", lambda n: self.sets[n]), (volume, "counts_twice", lambda: False), (beacon, "_resolved", lambda ip: ip in self.names or False),
                              (beacon, "_dest_name", lambda ip: self.names.get(ip, ip)), (beacon, "_own_destinations", set),
                              (beacon, "principal", lambda key, *a: self.who[key[1]]), (boxnet, "who", lambda iif, mac, *a: self.boxes.get(mac)),
                              (boxnet, "of_mac", lambda mac: "image:web"), (beacon, "_bad_reputation", lambda ip: False),
                              (tunnels, "carriers", dict)):
            q = mock.patch.object(obj, name, fn)
            q.start()
            self.addCleanup(q.stop)

    def eyes(self, now, learning=False):
        return beacon._Eyes(learning, NOW - 60 * DAY, now, subjects={}, guards=beacon._nobody)


class Read(Case):
    def read(self, now, *elements, boxed=()):
        for name, some in (("udpo", elements), ("udpf", boxed)):
            for v in "46":
                self.sets[name + v] = [e for e in some if (len(e["key"]) - (12 if name == "udpo" else 24) > 8) == (v == "6")]
        udpwatch.read_kernel(now)
        return {k: f for k, f in udpwatch._flows.items()}

    def test_the_keys_of_the_kernel(self):
        self.assertEqual(udpwatch.decode("udpo4", out(1001, OUT, 4500, 1)["key"]), ("out", 1001, 9, OUT, 4500))
        self.assertEqual(udpwatch.decode("udpo6", out(1001, OUT6, 4500, 1)["key"]), ("out", 1001, 9, OUT6, 4500))
        self.assertEqual(udpwatch.decode("udpo4", out(1001, OUT, 4500, 1, cg=None)["key"]), ("out", 1001, None, OUT, 4500))
        self.assertEqual(udpwatch.decode("udpf4", box("docker0", MAC, OUT, 4500, 1)["key"]), ("box", "docker0", MAC, OUT, 4500))
        self.assertIsNone(udpwatch.decode("udpo4", b"\0" * 5))
        self.assertIsNone(udpwatch.decode("udpf4", b"\0" * 5))

    def test_the_minutes_in_which_it_grew(self):
        got = self.read(NOW, out(1001, OUT, 4500, 10))                       # lo de antes de este proceso
        (f,) = got.values()
        self.assertEqual((f["h"], f["s"]), ({}, set()))
        self.read(NOW + 60, out(1001, OUT, 4500, 10))                        # sin nada nuevo
        self.read(NOW + 120, out(1001, OUT, 4500, 12), out(1001, OUT6, 7000, 1))
        self.read(NOW + 130, out(1001, OUT, 4500, 13))                       # dos lecturas en un minuto
        got = self.read(NOW + 3700, out(1001, OUT, 4500, 3))                 # caducó y volvió a nacer
        h, half = int(NOW // 3600), int(NOW // 1800)
        self.assertEqual({k[3]: (f["h"], f["s"]) for k, f in got.items()}, {OUT: ({h: 1, h + 1: 1}, {half, half + 2}), OUT6: ({h: 1}, {half})})

    def test_what_is_not_the_internet_and_what_is_old_go(self):
        self.read(NOW)
        got = self.read(NOW + 60, out(1001, "10.0.0.7", 4500, 5), out(1001, OUT, 4500, 5))
        self.assertEqual([k[3] for k in got], [OUT])
        for h in range(1, udpwatch.KEEP_H + 1):
            got = self.read(NOW + 60 + h * 3600)
            self.assertEqual(len(got), h < udpwatch.KEEP_H, h)

    def test_how_many_it_sent_and_for_how_long(self):
        self.read(NOW, out(1001, OUT, 4500, 10))
        for i, n in enumerate((12, 12, 30, 4)):                              # 2, nada, 18 y, tras caducar, 4
            got = self.read(NOW + 60 * (i + 1), out(1001, OUT, 4500, n))
        (f,) = got.values()
        self.assertEqual(f["all"], 24)
        for d in range(1, 13):                                               # una vez al día: lo de hace más de diez días se olvida
            (f,) = self.read(NOW + d * DAY, out(1001, OUT, 4500, d * 2 + 40)).values()
        self.assertEqual(len(f["s"]), egressbook.SLOTS_KEEP // 48)

    def test_ports_of_the_local_network_towards_the_internet_count(self):
        self.read(NOW)
        got = self.read(NOW + 60, *(out(1001, OUT, p, 5) for p in (67, 123, 853, 1900, 5353)))
        self.assertEqual(sorted(k[4] for k in got), [67, 123, 853, 1900, 5353])

    def test_there_is_a_top(self):
        self.read(NOW)
        with mock.patch.object(udpwatch, "FLOWS_MAX", 3):
            self.assertEqual(len(self.read(NOW + 60, *(out(1001, OUT, p, 1) for p in range(4000, 4010)))), 3)

    def test_whose_is_what_a_container_sent_is_known_when_it_sends_it(self):
        self.read(NOW)
        self.read(NOW + 60, boxed=[box("docker0", MAC, OUT, 4500, 5)])
        self.boxes.clear()
        (f,) = self.read(NOW + 120, boxed=[box("docker0", MAC, OUT, 4500, 9)]).values()
        self.assertEqual(f["who"], ("image:web", "imagen web"))

    def test_almost_full(self):
        self.addCleanup(sensorcap._state.update, {"full": {}})
        sensorcap._state["full"] = {}
        small = {n: sensorcap.CAPS[n]._replace(size=2) for n in ("udp", "udpf")}
        with mock.patch.dict(sensorcap.CAPS, small), mock.patch.object(egress, "account", lambda uid: f"cuenta{uid}"):
            self.read(NOW, out(1001, OUT, 1, 1), out(1001, OUT, 2, 1), boxed=[box("docker0", MAC, OUT, p, 5) for p in (1, 2)])
        self.assertEqual(sensorcap._state["full"], {"udp": (2, 2, "cuenta1001"), "udpf": (2, 2, "container:image:web")})

    def test_without_the_rules(self):
        self.sets = {n: nftnl.ABSENT for n in self.sets}
        self.assertFalse(udpwatch.read_kernel(NOW))
        self.assertEqual(udpwatch.status(), {"flows": 0, "reads": 0})


class Told(Case):
    def talk(self, dst, port=4500, uid=1001, days=1.0, every=60, now=NOW, kind="out", sent=1000):
        """Lo que quedaría apuntado de hablar así hasta `now`."""
        key = (kind, uid, 9, dst, port) if kind == "out" else ("box", "docker0", MAC, dst, port)
        f = {"n": 1, "all": sent, "at": 0, "h": {}, "s": set(), "seen": int(now // 60)}
        t = now - days * DAY
        while t <= now:
            f["h"][int(t // 3600)] = f["h"].get(int(t // 3600), 0) + 1
            f["s"].add(int(t // 1800))
            t += every
        if kind == "box":
            f["who"] = self.boxes.get(MAC)
        udpwatch._flows[key] = f

    def judge(self, now=NOW, learning=False, known=()):
        eyes = self.eyes(now, learning)
        udpwatch.offer(eyes, None, None, now)
        return lasting.judge(known, (), eyes.since, now)

    def began(self, days):
        egressbook.part("since")["udp"] = {"at": NOW - days * DAY}

    def test_a_channel_open_all_day_to_an_address_nobody_looked_up(self):
        self.began(30)
        self.talk(OUT)
        (f,), learn = self.judge()
        self.assertEqual((f["kind"], f["sev"], f["item"], learn), ("egress_lasting", "med", f"uid:deploy|{OUT}|4500", []))
        self.assertIn(f"la cuenta deploy habla con {OUT}:4500/udp", f["detail"])
        self.assertEqual(f["target"]["shown"], f"{OUT}:4500/udp")

    def test_the_first_week_is_what_is_usual(self):
        self.talk(OUT)
        self.assertEqual(self.judge(), ([], [f"uid:deploy|{OUT}|4500"]))
        self.assertTrue(egressbook.settling("udp", NOW + 6 * DAY))
        self.assertFalse(egressbook.settling("udp", NOW + 7 * DAY))
        egressbook.save(NOW, force=True)
        egressbook.reset()
        self.assertEqual(egressbook.began("udp", NOW + 9 * DAY), round(NOW))
        egressbook.part("since")["udp"] = {"at": "x"}
        self.assertFalse(egressbook.settling("udp", NOW))

    def test_but_an_address_with_no_name_that_came_later_is_said(self):
        self.began(3)
        egressbook.use("uid:deploy", OUT, 4500, NOW - DAY)
        self.talk(OUT)
        self.assertEqual([f["target"]["reasons"] for f in self.judge()[0]], [["bare"]])
        egressbook.reset()
        self.began(3)
        self.names[OUT] = "sip.example.com"
        egressbook.use("uid:deploy", "sip.example.com", 4500, NOW - DAY)
        self.assertEqual(self.judge(), ([], ["uid:deploy|sip.example.com|4500"]))

    def test_new_is_counted_from_when_it_is_looked_at(self):
        self.names[OUT] = "sip.example.com"
        self.talk(OUT)
        for began, told in ((10, 0), (30, 1)):
            egressbook.reset()
            self.began(began)
            egressbook.use("uid:deploy", "sip.example.com", 4500, NOW - 5 * DAY)
            self.assertEqual(len(self.judge()[0]), told, began)

    def test_a_named_destination_of_before_is_not_news(self):
        self.began(30)
        self.names[OUT] = "sip.example.com"
        egressbook.use("uid:deploy", "sip.example.com", 4500, NOW - 29 * DAY)
        self.talk(OUT)
        self.assertEqual(self.judge(), ([], []))

    def test_who_talks_to_many_with_no_name_does_it_by_design(self):
        self.began(30)
        for i in range(udpwatch.MESH + 1):
            self.talk(f"45.10.21.{i}", 6881 + i)
        self.assertEqual(self.judge(), ([], []))
        udpwatch._flows.pop(("out", 1001, 9, "45.10.21.0", 6881))                     # con uno menos ya son pocos
        got, _l = self.judge()
        self.assertEqual(sum(f["target"].get("count", 1) for f in got) >= 1, True)

    def test_but_not_with_a_packet_to_each(self):
        self.began(30)
        self.talk(OUT)
        for days, told in ((0.01, 1), (0.3, 1), (0.6, 0)):                             # lo que duran las demás, frente a un día entero
            for i in range(30):
                self.talk(f"45.10.21.{i}", 6881, days=days)
            self.assertEqual([f["item"] for f in self.judge()[0]], [f"uid:deploy|{OUT}|4500"] * told, days)
            egressbook.reset()
            egressbook._path().unlink(missing_ok=True)
            self.began(30)
        udpwatch.reset()
        self.talk(OUT)
        for i in range(30):                                                            # ni preguntando la hora a muchos
            self.talk(f"45.10.21.{i}", 123)
        self.assertIn(f"uid:deploy|{OUT}|4500", str(self.judge()[0]))

    def test_a_new_named_one_among_many_seen_once(self):
        self.began(30)
        self.names[OUT] = "c2.example.com"
        egressbook.use("uid:deploy", "x", 1, NOW - 29 * DAY)
        self.talk(OUT)
        for i in range(lasting.MANY_NEW + 5):
            egressbook.use("uid:deploy", f"h{i}.example.com", 5060, NOW - DAY)
        self.assertEqual([f["target"]["reasons"] for f in self.judge()[0]], [["new"]])
        for some, told in ((lasting.MANY_NEW - 2, 1), (lasting.MANY_NEW, 0)):          # los que duran sí cuentan (y él mismo es uno)
            egressbook.reset()
            egressbook._path().unlink(missing_ok=True)
            self.began(30)
            for i in range(some):
                egressbook.use("uid:deploy", f"h{i}.example.com", 5060, NOW - DAY)
                egressbook.slots(egressbook.key("uid:deploy", f"h{i}.example.com", 5060), [int(NOW // 1800) - j for j in range(3)], NOW)
            self.assertEqual(len(self.judge()[0]), told, some)

    def test_the_time(self):
        self.began(30)
        self.who[0] = ("unit:chrony.service", "service chrony.service", "root")
        self.talk(OUT, 123, uid=0)
        asked = []
        with mock.patch.object(netroles, "all_verified", lambda unit, path: asked.append((unit, path)) or True):
            udpwatch.offer(self.eyes(NOW), lambda cg: "system.slice/chrony.service", None, NOW)
        self.assertEqual((asked, lasting._state["cands"]), ([("chrony.service", "system.slice/chrony.service")], []))
        self.talk(OUT, 4500, uid=0)                                                    # lo suyo es la hora, no lo demás
        with mock.patch.object(netroles, "all_verified", lambda *a: True):
            self.assertIn("4500", str(self.judge()[0]))
        egressbook.reset()
        udpwatch.reset()
        self.began(30)
        self.talk(OUT, 123, uid=0)
        with mock.patch.object(netroles, "all_verified", lambda *a: False):            # se llama igual y no es el del paquete
            self.assertEqual([f["target"]["reasons"] for f in self.judge()[0]], [["bare", "new"]])

    def test_the_time_asked_by_another(self):
        self.began(30)
        egressbook.use("uid:deploy", "x", 1, NOW - 29 * DAY)
        self.talk(OUT, 123)
        self.assertEqual([f["target"]["reasons"] for f in self.judge()[0]], [["bare", "new"]])
        for port in (123, 853):
            egressbook.reset()
            egressbook._path().unlink(missing_ok=True)
            udpwatch.reset()
            self.began(30)
            self.names[OUT] = "time.example.com"
            self.talk(OUT, port)
            self.assertEqual(self.judge(), ([], []), port)                             # con nombre, es un servidor más
            with mock.patch.object(beacon, "_bad_reputation", lambda ip: True):
                self.assertEqual([f["target"]["reasons"] for f in self.judge()[0]], [["reputation"]])

    def test_the_encrypted_dns_of_a_known_resolver(self):
        self.began(30)
        self.talk("9.9.9.9", 853)
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), 0)
        self.assertTrue(dnstunnel.doh_resolver("9.9.9.9"))
        self.talk("9.9.9.9", 854)
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), 1)

    def test_the_addresses(self):
        self.who[0] = ("unit:networking.service", "service networking.service", "root")
        self.talk(OUT, 67, uid=0)
        for ok, n in ((True, 0), (False, 1)):
            with mock.patch.object(netroles, "all_verified", lambda *a, ok=ok: ok):
                self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), n)

    def test_many_named_ones_do_not_hide_one_with_no_name(self):
        self.began(30)
        for i in range(12):
            self.names[f"45.10.21.{i}"] = f"h{i}.example.com"
            egressbook.use("uid:deploy", f"h{i}.example.com", 5060, NOW - 29 * DAY)
            self.talk(f"45.10.21.{i}", 5060)
        self.talk(OUT)
        self.assertEqual([f["item"] for f in self.judge()[0]], [f"uid:deploy|{OUT}|4500"])

    def test_who_carries_a_tunnel_is_seen_there(self):
        self.began(30)
        self.who[0] = ("unit:tailscaled.service", "service tailscaled.service", "root")
        self.talk(OUT, uid=0)
        with mock.patch.object(tunnels, "carriers", lambda: {"unit:tailscaled.service": True}):
            self.assertEqual(self.judge(), ([], []))
        self.assertEqual(len(self.judge()[0]), 1)

    def test_and_if_it_is_not_the_one_of_a_package_only_the_other_end(self):
        self.began(30)
        self.talk(OUT, sent=100000)
        self.talk("45.10.20.31", 4501, sent=11300)
        self.talk("45.10.20.32", 4502, sent=900)
        with mock.patch.object(tunnels, "carriers", lambda: {"uid:deploy": False}):
            self.assertEqual([f["item"] for f in self.judge()[0]], ["uid:deploy|45.10.20.32|4502"])
        with mock.patch.object(tunnels, "carriers", lambda: {"uid:other": False}):
            self.assertIn(OUT, str(self.judge()[0]))

    def test_neither_arx_nor_what_a_profile_watches(self):
        self.began(30)
        self.talk(OUT)
        with mock.patch.object(egress, "own", lambda path: True):
            self.assertEqual(self.judge(), ([], []))
        with mock.patch.object(beacon, "_own_destinations", lambda: {OUT}):
            self.assertEqual(self.judge(), ([], []))
        with mock.patch.object(beacon._Eyes, "skip", lambda *a: True):
            self.assertEqual(self.judge(), ([], []))

    def test_a_container(self):
        self.began(30)
        self.talk(OUT, kind="box")
        self.assertEqual(self.judge(), ([], [f"image:web|{OUT}|4500"]))  # una imagen recién llegada se aprende, como en el resto
        egressbook.reset()
        udpwatch.reset()
        self.began(30)
        egressbook.use("image:web", "x", 1, NOW - 29 * DAY)
        egressbook.use("image:web", OUT, 4500, NOW - DAY)
        self.talk(OUT, kind="box")
        (f,), _l = self.judge()
        self.assertEqual((f["target"]["principal"], f["target"]["reasons"]), ("image:web", ["new"]))      # su DNS no pasa por aquí: que no tenga nombre no dice nada
        udpwatch.reset()
        self.boxes[MAC] = ("network:docker0", "los contenedores de la red docker0")
        self.assertFalse(egress.young("network:docker0", NOW))         # donde se cuenta lo que no se sabe de quién es, no hay recién llegados
        self.assertTrue(egress.young("image:nueva", NOW))
        self.talk(OUT, kind="box")
        (f,), learn = self.judge()
        self.assertEqual((f["target"]["principal"], f["target"]["reasons"], learn), ("network:docker0", ["new"], []))
        udpwatch.reset()
        self.boxes.clear()
        self.talk(OUT, kind="box")                                     # una máquina virtual: no es de este host
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), 0)

    def test_one_of_many_seen_once_is_not_offered(self):
        self.began(30)
        for i in range(udpwatch.MESH + 1):
            self.talk(f"45.10.21.{i}", 6881, days=0.01)
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), 0)
        udpwatch._flows.popitem()
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), udpwatch.MESH)
        for i in range(200):
            self.talk(f"45.10.22.{i}", 6881)
        self.assertEqual(udpwatch.offer(self.eyes(NOW), None, None, NOW), udpwatch.OFFER_EACH)


class Carriers(unittest.TestCase):
    def test_only_of_a_tunnel_that_is_there_and_a_service(self):
        self.addCleanup(tunnels._state.update, {"now": None, "carriers": {}})
        tunnels._state.update(now=[{"name": f"tun{i}"} for i in range(4)], carriers={
            "tun0": ("unit:openvpn@x.service", 5), "tun1": ("session:ana", 6), "tun2": ("image:vpn", 7), "tun3": ("unit:mine.service", 8),
            "tun9": ("unit:gone.service", 9)})
        with mock.patch.object(netroles, "verified", lambda unit, pid: {("openvpn@x.service", 5): True}.get((unit, pid))):
            self.assertEqual(tunnels.carriers(), {"unit:openvpn@x.service": True, "image:vpn": False, "unit:mine.service": False})
        tunnels._state.update(now=None)
        self.assertEqual(tunnels.carriers(), {})

    def test_the_service_of_the_program(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(netcover, "image_of", lambda what: None):
            os.makedirs(f"{root}/10")
            with open(f"{root}/10/cgroup", "w", encoding="utf-8", newline="\n") as f:
                f.write("0::/system.slice/tailscaled.service\n")
            self.assertEqual(tunnels._service(root, "10"), "unit:tailscaled.service")


class Limits(Case):
    def setUp(self):
        super().setUp()
        fresh = {"at": None, "counters": {}, "who": {}, "told": {}, "full": {}}
        sensorcap._state.update({k: dict(v) if v is not None else None for k, v in fresh.items()})
        self.addCleanup(sensorcap._state.update, fresh)

    def look(self, now, counters, over):
        return sensorcap.findings(False, now=now, counters=counters, over=lambda name: over.get(name, {}), force=True)

    def test_their_first_week_is_learned_and_not_said(self):
        self.assertEqual(self.look(NOW, {"cap_udp": (0, 5000), "cap_udp_all": (0, 900)}, {"udp": {1001: 5000}}), [])
        sensorcap.note_size("udp", 4096, 4096)
        self.assertEqual(self.look(NOW + DAY, {"cap_udp": (0, 5000), "cap_udp_all": (0, 900)}, {}), [])
        got = self.look(NOW + 8 * DAY, {"cap_udp": (0, 14000), "cap_udp_all": (0, 900)}, {"udp": {1001: 14000}})
        self.assertEqual(got, [])                                       # menos del doble de lo aprendido
        got = self.look(NOW + 9 * DAY, {"cap_udp": (0, 40000), "cap_udp_all": (0, 900)}, {"udp": {1001: 40000}})
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("med", "sensor_flooded")])
        self.assertIn("destinos por UDP", got[0]["detail"])

    def test_the_others_do_not_wait(self):
        got = self.look(NOW, {"cap_new": (0, 5000), "cap_udp": (0, 5000)}, {"new": {1001: 5000}, "udp": {1002: 5000}})
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["target"]["sensors"], ["new"])

    def test_a_container_by_its_name(self):
        egressbook.part("since")["udp"] = {"at": NOW - 30 * DAY}
        self.assertEqual([f["item"] for f in self.look(NOW, {"cap_udpf": (0, 5000)}, {"udpf": {"image:web": 5000}})], ["image:web"])

    def test_the_limit_of_the_server_is_medium_if_it_is_only_udp(self):
        egressbook.part("since")["udp"] = {"at": NOW - 30 * DAY}
        for counters, sev in (({"cap_udp": (0, 900), "cap_udp_all": (0, 900)}, "med"), ({"cap_new": (0, 900), "cap_new_all": (0, 900)}, "high")):
            sensorcap._state.update(counters={}, who={}, told={}, full={})
            self.assertEqual([f["sev"] for f in self.look(NOW, counters, {}) if f["item"] == "*"], [sev])


if __name__ == "__main__":
    unittest.main()
