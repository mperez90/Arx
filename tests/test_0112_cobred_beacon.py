"""0.1.2 · cobertura-red, 06-H4 e idea C: latidos de un C2 por su periodicidad (beacon) y el jurado de latidos (un caso
«beacon» que solo se abre con varios hosts de redes distintas, y lo que comprueba cada jurado)."""
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx import config, consensus, jury  # noqa: E402
from arx.modules import attack, beacon, intrusion, nftnl, volume  # noqa: E402
from _nft_listing import listing  # noqa: E402
from unittest import mock  # noqa: E402

NOW = 1_765_400_000.0
C2 = "45.9.148.99"
# las estadísticas de un «beacon_here». 0.1.2 · lim-confianza (L3-3): con su serie (cada 5 min, 40 latidos), de la que
# se recalculan; cuatro números sueltos ya no son evidencia
EV = {"period": 300, "beats": 40, "coherence": 1.0, "madm": 0.0, "minutes": list(range(0, 200, 5)), "t0": 29_666_000}
EV900 = {"period": 900, "beats": 40, "coherence": 1.0, "madm": 0.0, "minutes": list(range(0, 600, 15)), "t0": 29_666_000}


def reset():
    beacon._series.clear()
    beacon._watched.clear()
    beacon._bytes_last.clear()
    beacon._packets.clear()
    beacon._state.update(analyzed=0.0, told={})


def feed(key, minutes, start=NOW - 6 * 3600, per=1):
    """Cada minuto de `minutes` (desde `start`), `per` conexiones nuevas a esa clave: lo que contaría el kernel."""
    total = 0
    for m in sorted(minutes):
        total += per
        beacon.ingest([(key, total)], start + m * 60)


class Statistics(unittest.TestCase):
    def setUp(self):
        reset()

    def test_a_cron_every_five_minutes_with_jitter_is_periodic(self):
        rng = random.Random(7)
        minutes, t = [], 0
        while t < 300:
            minutes.append(t)
            t += 5 + rng.choice((-1, 0, 0, 1))
        coherence, period = beacon.periodicity(minutes)
        self.assertEqual(period, 5)
        self.assertGreaterEqual(coherence, beacon.COHERENCE_MIN)

    def test_a_missed_beat_does_not_break_the_series(self):
        minutes = [m for m in range(0, 300, 10) if m not in (50, 120)]
        self.assertGreaterEqual(beacon.periodicity(minutes)[0], beacon.COHERENCE_MIN)

    def test_human_or_random_traffic_is_not(self):
        rng = random.Random(3)
        minutes = sorted(rng.sample(range(0, 360), 30))
        got = beacon.periodicity(minutes)
        self.assertTrue(got is None or got[0] < beacon.COHERENCE_MIN, got)
        self.assertIsNone(beacon.periodicity(list(range(0, 100, 10))))   # menos de 12 latidos

    def test_relative_variance_of_a_steady_poller_and_of_a_bursty_client(self):
        steady = list(range(100, 160))
        self.assertLess(beacon.count_rv(steady, [2] * len(steady), 170), beacon.RV_MAX)
        rng = random.Random(5)
        bursty = [rng.choice((1, 1, 2, 9, 0, 14)) for _ in steady]
        minutes = [m for m, c in zip(steady, bursty) if c]
        rv = beacon.count_rv(minutes, [c for c in bursty if c], 170)
        self.assertGreater(rv, beacon.RV_MAX)
        self.assertIsNone(beacon.count_rv([10, 40, 70], [1, 1, 1], 100))   # periodo largo: lo mide periodicity

    def test_bytes_coefficient_of_variation(self):
        self.assertLess(beacon.bytes_cv([512, 520, 508, 515, 511, 519]), beacon.BYTES_CV_MAX)
        self.assertGreater(beacon.bytes_cv([200, 9000, 450, 31000, 70, 1200]), beacon.BYTES_CV_MAX)
        self.assertIsNone(beacon.bytes_cv([500, 510]))

    def test_kernel_counters_are_cumulative_and_restart_when_the_element_expires(self):
        key = ("out", 1001, None, C2, 443)
        beacon.ingest([(key, 3)], NOW)
        beacon.ingest([(key, 5)], NOW + 60)
        beacon.ingest([(key, 1)], NOW + 120)   # caducó y volvió a nacer
        s = beacon._series[key]
        self.assertEqual((list(s["m"]), list(s["c"])), ([int(NOW // 60), int(NOW // 60) + 1, int(NOW // 60) + 2],
                                                        [3, 2, 1]))

    def test_reading_several_sets_does_not_reset_each_others_counters(self):
        """beacon4 y beacon6 se leen por separado: lo de uno no puede darse por caducado al leer el otro."""
        v4 = ("out", 1001, None, C2, 443)
        v6 = ("out", 1001, None, "2a01:4f8:1:2::7", 443)
        sets = {"beacon4": [v4], "beacon6": [v6], "beaconf4": [], "beaconf6": []}
        counts = {v4: 3, v6: 2}

        def fake(name):
            return [{"key": k, "counter": (0, counts[k])} for k in sets.get(name, [])] if name in sets else []
        real_elems, real_decode = nftnl.set_elements, beacon.decode
        nftnl.set_elements = fake
        once = mock.patch.object(volume, "counts_twice", return_value=False)
        once.start()
        self.addCleanup(once.stop)
        beacon.decode = lambda name, key: key
        try:
            beacon.read_kernel(NOW)
            counts[v4], counts[v6] = 4, 3
            beacon.read_kernel(NOW + 60)
        finally:
            nftnl.set_elements, beacon.decode = real_elems, real_decode
        self.assertEqual(list(beacon._series[v4]["c"]), [3, 1])
        self.assertEqual(list(beacon._series[v6]["c"]), [2, 1])

    def test_dns_ntp_private_and_loopback_are_never_stored(self):
        beacon.ingest([(("out", 1001, None, "8.8.8.8", 53), 1), (("out", 1001, None, "10.0.0.5", 443), 1),
                       (("out", 1001, None, "127.0.0.1", 8080), 1), (("out", 1001, None, "169.254.169.254", 80), 1)],
                      NOW)
        self.assertEqual(beacon._series, {})


class Findings(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        reset()
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)

    def _beacon(self, key, every=5, size=600):
        minutes = list(range(0, 300, every))
        feed(key, minutes)
        bkey = (key[1], key[3], key[4])
        for i, m in enumerate(minutes):
            beacon._series[key]["m"]  # la serie existe
            beacon.ingest_bytes([(bkey, (i + 1) * size + (i % 3))])
        return minutes

    def test_two_of_three_tests_make_a_finding_that_never_contains_alone(self):
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        found, learn, watch = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(learn, [])
        (f,) = found
        self.assertEqual((f["kind"], f["sev"]), ("beacon", "med"))
        self.assertEqual((f["target"]["ip"], f["target"]["port"], f["target"]["period_s"]), (C2, 443, 300))
        self.assertGreaterEqual(f["target"]["tests"], 2)
        self.assertEqual(attack.technique_ids("beacon"), ["T1071"])
        self.assertEqual(intrusion.signal_of(f), ("c2", 2))
        self.assertEqual(intrusion.tactic_of({"kind": "beacon", "cls": "c2"}), "TA0011")
        from arx.modules import response
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_timing_alone_asks_for_the_size_and_is_not_yet_a_finding(self):
        key = ("out", 1001, None, C2, 443)
        feed(key, range(0, 300, 5))
        found, _learn, watch = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(found, [])
        self.assertEqual(watch, [(1001, C2, 443)])

    def test_learning_and_accepted_are_quiet_and_services_are_left_to_their_profile(self):
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        found, learn, _w = beacon.analyze(True, now=NOW, force=True)
        self.assertEqual(found, [])
        self.assertEqual(len(learn), 1)
        found, _l, _w = beacon.analyze(False, known=set(learn), now=NOW, force=True)
        self.assertEqual(found, [])
        reset()
        svc = ("out", 33, 7, C2, 443)
        self._beacon(svc)
        watched = beacon._Eyes(False, None, NOW, guards=lambda path, opened=None: True, subjects={})
        found, _l, _w = beacon.analyze(False, cgroup_path=lambda cg: "system.slice/nginx.service", now=NOW, force=True,
                                       eyes=watched)
        self.assertEqual(found, [])

    def test_a_beacon_to_a_bare_ip_is_never_learned_in_silence(self):
        """Ronda 3 (S-N3): ni mientras la base madura ni en la ventana tras actualizar."""
        from arx.modules import dnstunnel
        dnstunnel._state["listening"] = True
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        self._beacon(("out", 1001, None, C2, 443))
        found, learn, _w = beacon.analyze(True, now=NOW, force=True)
        self.assertEqual(([f["sev"] for f in found], learn), (["high"], []))

    def test_a_destination_three_accounts_share_is_common_infrastructure(self):
        for uid in (1001, 1002, 1003):
            self._beacon(("out", uid, None, C2, 443))
        found, _l, _w = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(found, [])

    def test_a_bare_ip_nobody_resolved_is_high_and_goes_to_the_network(self):
        from arx.modules import dnstunnel
        dnstunnel._state["listening"] = True
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        (f,) = beacon.analyze(False, now=NOW, force=True)[0]
        self.assertEqual(f["sev"], "high")
        self.assertTrue(f["target"]["literal_ip"])
        entry = beacon.report_entry(f)
        self.assertEqual(entry, {"ip": C2, "port": 443, "period": 300, "beats": f["target"]["beats"],
                                 "tests": f["target"]["tests"]})
        self.assertIsNone(beacon.report_entry({**f, "target": {**f["target"], "literal_ip": False}}))

    def test_kernel_keys_with_and_without_the_cgroup(self):
        v4 = struct.pack("=I", 1001) + struct.pack("=Q", 77) + bytes([45, 9, 148, 99]) + struct.pack("!H", 443) + b"\0\0"
        self.assertEqual(beacon.decode("beacon4", v4), ("out", 1001, 77, C2, 443))
        v4 = struct.pack("=I", 1001) + bytes([45, 9, 148, 99]) + struct.pack("!H", 443) + b"\0\0"
        self.assertEqual(beacon.decode("beacon4", v4), ("out", 1001, None, C2, 443))
        f4 = bytes([172, 17, 0, 2]) + bytes([45, 9, 148, 99]) + struct.pack("!H", 8443) + b"\0\0"
        self.assertEqual(beacon.decode("beaconf4", f4), ("fwd", "172.17.0.2", C2, 8443))

    def test_nftnl_reads_the_counter_of_each_element(self):
        """Un elemento con su contador, como lo manda el kernel (5.4: NFTA_SET_ELEM_EXPR; 5.11+: EXPRESSIONS)."""
        a = nftnl._attr
        counter = a(nftnl.NFTA_EXPR_NAME, b"counter\0") + a(nftnl.NFTA_EXPR_DATA | 0x8000,
                                                          a(1, struct.pack("!Q", 640)) + a(2, struct.pack("!Q", 5)))
        key = a(nftnl.NFTA_SET_ELEM_KEY | 0x8000, a(nftnl.NFTA_DATA_VALUE, b"\x01\x02\x03\x04"))
        old = a(nftnl.NFTA_LIST_ELEM | 0x8000, key + a(nftnl.NFTA_SET_ELEM_EXPR | 0x8000, counter))
        new = a(nftnl.NFTA_LIST_ELEM | 0x8000, key + a(nftnl.NFTA_SET_ELEM_EXPRESSIONS | 0x8000,
                                                        a(nftnl.NFTA_LIST_ELEM | 0x8000, counter)))
        for blob in (old, new):
            (e,) = nftnl._elements_of(blob)
            self.assertEqual(e["counter"], (640, 5))

    def test_rules_are_idempotent_and_fall_back_without_the_cgroup(self):
        text = beacon.rules_text("")
        key, key6 = "meta skuid . socket cgroupv2 level 2 . ip daddr . tcp dport", "ip6 saddr . ip6 daddr . tcp dport"
        head, head6 = "ct state new meta l4proto tcp ip daddr != @beacon_ng4", "ct state new meta l4proto tcp ip6 daddr != @beacon_ng6"
        # lo ya anotado se cuenta siempre; un destino nuevo pasa por los límites de su cuenta y entonces se anota
        # y las instancias de una plantilla, que comparten el nivel 2, por el 3
        inst = "meta skuid . socket cgroupv2 level 3 . ip daddr . tcp dport"
        for whose, k in (("socket cgroupv2 level 2 != @nested2", key), ("socket cgroupv2 level 2 @nested2", inst)):
            self.assertIn(f"output {head} {whose} {k} @beacon4 update @beacon4 {{ {k} counter }}", text)
            self.assertIn(f"output {head} {whose} {k} != @beacon4 jump cap_beacon", text)
            self.assertIn(f"cap_beacon_n meta nfproto ipv4 meta l4proto tcp {whose} update @beacon4 {{ {k} counter }}", text)
        self.assertIn("add set inet arx nested2 { typeof socket cgroupv2 level 2; }", text)
        self.assertNotIn("nested2", beacon.rules_text("", False))
        self.assertIn(f"forward {head6} {key6} != @beaconf6 jump cap_beaconf6", text)
        self.assertIn(f"cap_beaconf6_n meta nfproto ipv6 meta l4proto tcp update @beaconf6 {{ {key6} counter }}", text)
        # S11 (QUIC/UDP); ronda 3 (O-N6): solo al 443, para que TURN, WebRTC o BitTorrent no llenen el set
        self.assertIn("meta l4proto udp ip daddr != @beacon_ng4 udp dport 443 socket cgroupv2 level 2 != @nested2 meta skuid", text)
        self.assertIn("meta l4proto udp ip daddr != @beacon_ng4 udp dport 443 meta skuid", beacon.rules_text("", False))
        self.assertIn("delete rule inet arx output handle", beacon.rules_text(listing(beacon.rules_text("", False))))
        self.assertIn("add set inet arx beacon_ng4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, "
                      "10.0.0.0/8,", text)
        self.assertNotIn("socket cgroupv2", beacon.rules_text("", cgroup_key=False))
        for cg in (True, False):
            self.assertEqual(beacon.rules_text(listing(beacon.rules_text("", cg)), cg), "")

    def test_the_counting_rules_of_before_are_replaced_by_their_handle(self):
        old = ("table inet arx {\n\tchain output {\n\t\tct state new meta l4proto tcp update @beacon4 { meta skuid . "
               "socket cgroupv2 level 2 . ip daddr . tcp dport counter } # handle 31\n\t}\n\tchain forward {\n"
               "\t\tct state new meta l4proto tcp update @beaconf4 { ip saddr . ip daddr . tcp dport counter } "
               "# handle 32\n\t}\n}\nset beacon4 {\nset beaconf4 {\n")
        text = beacon.rules_text(old)
        self.assertIn("delete rule inet arx output handle 31", text)
        self.assertIn("delete rule inet arx forward handle 32", text)
        self.assertEqual(text.count("jump cap_beaconf4 "), 2)   # tcp y udp

    def test_a_slow_beacon_survives_the_churn_of_one_off_connections(self):
        """O10: desalojar por «último latido más antiguo» echaba primero al latido lento de cada 30 min."""
        slow = ("out", 1001, None, C2, 443)
        feed(slow, range(0, 360, 30), start=NOW - 6 * 3600)
        for i in range(beacon.KEYS_MAX + 300):
            beacon.ingest([(("out", 1002, None, f"45.10.{i // 250}.{i % 250 + 1}", 443), 1)], NOW)
        self.assertIn(slow, beacon._series)
        self.assertLessEqual(len(beacon._series), beacon.KEYS_MAX)

    def test_learned_and_accepted_by_who_destination_and_port_with_the_domain_when_resolved(self):
        from arx.modules import dnstunnel
        dnstunnel._resolved.clear()
        self.addCleanup(dnstunnel._resolved.clear)
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        learn = beacon.analyze(True, now=NOW, force=True)[1]
        (item,) = learn   # «uid:<cuenta>|destino|puerto» (el nombre de la cuenta 1001 depende de la máquina)
        self.assertTrue(item.startswith("uid:") and item.endswith(f"|{C2}|443"), item)
        # otro destino de la misma cuenta por el mismo puerto ya no queda tapado por lo aprendido (cron:root|443)
        reset()
        other = ("out", 1001, None, "45.9.148.100", 443)
        self._beacon(other)
        self.assertEqual(len(beacon.analyze(False, known=set(learn), now=NOW, force=True)[0]), 1)
        # con DNS: por su dominio (las IP de una API rotan)
        reset()
        import time
        dnstunnel._resolved["45.9.148.101"] = ("example.net", time.time())
        self._beacon(("out", 1001, None, "45.9.148.101", 443))
        learn = beacon.analyze(True, now=NOW, force=True)[1]
        self.assertTrue(learn[0].endswith("|example.net|443"), learn)

    def test_one_account_under_three_names_is_not_common_infrastructure_and_units_do_not_count(self):
        paths = {1: "user.slice/user-1001.slice", 2: "system.slice/cron.service", 3: "system.slice/nginx.service",
                 4: "system.slice/php-fpm.service"}
        for cg in (1, 2):
            self._beacon(("out", 1001, cg, C2, 443))
        for cg in (3, 4):
            self._beacon(("out", 33, cg, C2, 443))   # dos servicios (SSRF): no suman «quiénes»
        watched = beacon._Eyes(False, None, NOW, guards=lambda path, opened=None: True, subjects={})
        found, _l, _w = beacon.analyze(False, cgroup_path=lambda cg: paths.get(cg), now=NOW, force=True, eyes=watched)
        # antes: cuatro «quiénes» (sesión, cron y dos unidades) bastaban para darlo por infraestructura común
        self.assertGreaterEqual(len(found), 1)
        self.assertTrue(all(f["target"]["principal"].startswith(("session:", "cron:")) for f in found))

    def test_a_beacon_with_fifty_percent_jitter(self):
        rng = random.Random(11)
        minutes, t = [], 0
        while t < 340:
            minutes.append(t)
            t += max(2, int(round(10 * rng.uniform(0.5, 1.5))))
        self.assertLess(beacon.periodicity(minutes)[0], beacon.COHERENCE_MIN)   # antes: no se veía
        madm, skew, med = beacon.dispersion(minutes)
        self.assertLessEqual(madm, beacon.MADM_MAX)
        self.assertTrue(beacon.tests({"m": minutes, "c": [1] * len(minutes), "b": []}, 360)["timing"])
        rng = random.Random(4)
        human, t = [], 0
        while t < 340:
            human.append(t)
            t += max(1, int(rng.expovariate(1 / 10)))
        self.assertFalse(beacon.tests({"m": human, "c": [1] * len(human), "b": []}, 360)["timing"])

    def test_an_implant_that_rotates_among_bare_ips(self):
        from arx.modules import dnstunnel
        dnstunnel._state["listening"] = True
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        rng = random.Random(9)
        ips = ["45.9.148.11", "45.9.148.12", "91.215.85.3"]
        per_ip: dict = {ip: [] for ip in ips}
        for m in range(0, 360, 5):
            per_ip[rng.choice(ips)].append(m)
        for ip, minutes in per_ip.items():
            feed(("out", 1001, None, ip, 443), minutes)
        found, _l, _w = beacon.analyze(False, now=NOW, force=True)
        (f,) = found
        self.assertEqual((f["sev"], sorted(f["target"]["rotating"])), ("high", sorted(ips)))
        self.assertTrue(f["item"].endswith("|*|443"))

    def test_a_container_polling_cloudfront_is_not_a_rotating_beacon(self):
        """Ronda 3 (O8): el DNS de un contenedor sale por FORWARD y no se ve; un contenedor que sondea una API en
        CloudFront cada 5 min daba un «rotating» alto."""
        from arx.modules import dnstunnel
        dnstunnel._state["listening"] = True
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        rng = random.Random(9)
        ips = ["13.32.1.10", "13.32.1.11", "13.32.1.12"]   # CloudFront
        per_ip: dict = {ip: [] for ip in ips}
        for m in range(0, 360, 5):
            per_ip[rng.choice(ips)].append(m)
        for ip, minutes in per_ip.items():
            feed(("fwd", "172.17.0.5", ip, 443), minutes)
        found, _l, _w = beacon.analyze(False, now=NOW, force=True)
        self.assertFalse(any(f["target"].get("rotating") for f in found))
        # y un latido de contenedor nunca es «una IP que nadie resolvió» (su DNS va por FORWARD): no sale alto
        r = beacon.tests({"m": list(range(0, 300, 5)), "c": [1] * 60, "b": [500.0] * 10}, int(NOW // 60))
        f = beacon._finding(False, beacon.Known(), {}, NOW, ("fwd", "172.17.0.6", C2, 443), "image:acme/api", "x", None, C2,
                            443, r)
        self.assertEqual((f["sev"], f["target"]["literal_ip"]), ("med", False))

    def test_without_the_cgroup_the_owner_of_the_connection_says_it_is_a_service(self):
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        os.makedirs(os.path.join(proc, "77"))
        with open(os.path.join(proc, "77", "cgroup"), "w") as f:
            f.write("0::/system.slice/backup.service\n")
        owners = [{"remote_ip": C2, "remote_port": 443, "uid": 0, "pid": 77}]
        got = beacon._owner_cgroups([("out", 0, None, C2, 443)], owners=owners, proc=proc)
        self.assertEqual(got, {(0, C2, 443): "system.slice/backup.service"})
        real = beacon._owner_cgroups
        beacon._owner_cgroups = lambda keys: got
        self.addCleanup(setattr, beacon, "_owner_cgroups", real)
        self._beacon(("out", 0, None, C2, 443))
        asked = []
        watched = beacon._Eyes(False, None, NOW, guards=lambda path, opened=None: asked.append(path) or True, subjects={})
        self.assertEqual(beacon.analyze(False, now=NOW, force=True, eyes=watched)[0], [])   # una unidad: la mira su perfil
        self.assertEqual(asked, ["system.slice/backup.service"])


def _seal(secret_byte: int, body: dict) -> dict:
    from arx import ed25519
    sk = bytes([secret_byte]) * 32
    node = ed25519.public_key(sk).hex()
    body = {**body, "node": node}
    return {**consensus.seal(body, sk), "node": node}, body


def report(at, period=300, port=443, target=C2):
    return {"ctx": "arx-report-v1", "net": "prod", "at": at, "target": {"type": "ip", "value": target},
            "kind": "beacon", "tactics": ["T1071", "TA0011"], "timeline": [{"code": "c2_contact", "n": 40, "dt": 0}],
            "samples": [], "ai": {"verdict": "confirm", "confidence": 80},
            "beacon": {"port": port, "period": period, "beats": 40, "tests": 2}}


class BeaconJury(unittest.TestCase):
    AT = 1_766_000_000

    def test_a_beacon_report_carries_only_its_evidence(self):
        (_env, body) = _seal(1, report(self.AT))
        self.assertIsNone(jury.report_problem(body, "prod"))
        self.assertEqual(jury.report_problem({**body, "beacon": {**body["beacon"], "host": "x"}}, "prod"), "beacon")
        self.assertEqual(jury.report_problem({k: v for k, v in body.items() if k != "beacon"}, "prod"), "beacon")
        self.assertEqual(jury.report_problem({**body, "kind": "c2"}, "prod"), "fields")
        self.assertEqual(jury.report_problem({**body, "beacon": {**body["beacon"], "beats": 3}}, "prod"), "beacon")

    def test_quorum_counts_distinct_compatible_signed_reports(self):
        lead_env, lead = _seal(1, report(self.AT))
        e2, _ = _seal(2, report(self.AT + 3600, period=320))
        e3, _ = _seal(3, report(self.AT + 7200, period=290))
        far, _ = _seal(4, report(self.AT + 4 * 86400))                 # fuera de la ventana
        other_port, _ = _seal(5, report(self.AT, port=8443))
        other_period, _ = _seal(6, report(self.AT, period=900))
        same_node = lead_env                                              # el mismo nodo no cuenta dos veces
        forged = {**e2, "node": _seal(7, report(self.AT))[0]["node"]}     # firmado por otro
        got = jury.beacon_quorum(lead, [e2, e3, far, other_port, other_period, same_node, forged], "prod",
                                 consensus.unseal)
        self.assertEqual(got, 3)
        self.assertEqual(jury.beacon_quorum(lead, [e2], "prod", consensus.unseal), 2)

    def test_a_beacon_vote_is_confirmed_only_by_corroboration_and_vetoed_by_a_legit_service(self):
        args = ("prod", "a" * 64, 1, "b" * 64, {"type": "ip", "value": C2}, "c" * 64)

        def vote(verdict, signals, llm="confirm"):
            return jury.vote_body(*args[:5], args[5], verdict, signals, [], llm, self.AT)
        self.assertIsNone(jury.vote_problem(vote("confirm", ["beacon_corroborated"]), *args, "beacon"))
        self.assertEqual(jury.vote_problem(vote("confirm", ["beacon_here"]), *args, "beacon"),
                         "confirm without own evidence")
        self.assertEqual(jury.vote_problem(vote("confirm", ["auth_attempts"]), *args, "beacon"),
                         "confirm without own evidence")
        self.assertIsNone(jury.vote_problem(vote("veto", ["legit_service_dest"], "none"), *args, "beacon"))
        # en un caso que no es un latido, la corroboración de latidos no confirma ni el servicio veta
        self.assertEqual(jury.vote_problem(vote("confirm", ["beacon_corroborated"]), *args, "c2"),
                         "confirm without own evidence")
        self.assertEqual(jury.vote_problem(vote("veto", ["legit_service_dest"], "none"), *args, "origin"),
                         "veto without evidence")


class OwnEvidence(unittest.TestCase):
    def test_a_beacon_case_needs_two_jurors_with_evidence_of_their_own(self):
        panel = [f"{i:064x}" for i in range(7)]
        corr = {"verdict": "confirm", "signals": ["beacon_corroborated"]}
        own = {"verdict": "confirm", "signals": ["beacon_corroborated", "beacon_here"], "evidence": EV}
        votes = {k: corr for k in panel}
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        votes[panel[0]] = own
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        votes[panel[1]] = {"verdict": "confirm", "signals": ["beacon_corroborated", "blocked_here"]}
        self.assertTrue(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        self.assertTrue(jury.tally(panel, {k: corr for k in panel}, 7, "prod", "c2")["approved"])
        # ronda 3: un «beacon_here» sin sus estadísticas, o con un periodo que no es el del caso, no cuenta
        votes[panel[1]] = {"verdict": "confirm", "signals": ["beacon_corroborated", "beacon_here"]}
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        votes[panel[1]] = {**own, "evidence": EV900}
        self.assertTrue(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon", period=300)["approved"])
        self.assertFalse(jury.beacon_evidence_ok({**EV, "coherence": 0.4, "madm": 0.6}))
        self.assertFalse(jury.beacon_evidence_ok({**EV, "beats": 3}))

    def test_a_juror_that_accepted_the_destination_vetoes_and_a_unit_is_not_evidence(self):
        """Ronda 3 (S2): seen_here contaba cualquier serie, también las aprendidas o aceptadas y las de unidades."""
        reset()
        feed(("out", 1001, None, C2, 443), range(0, 300, 5))
        known = {f"uid:{beacon.principal(('out', 1001, None, C2, 443))[2]}|{C2}|443"}
        self.assertEqual(beacon.seen_here(C2, 443, 300, known=known, cgroup_path=lambda cg: None)[0], "accepted")
        here, stats = beacon.seen_here(C2, 443, 300, known=set(), cgroup_path=lambda cg: None)
        self.assertEqual(here, "seen")
        self.assertTrue(jury.beacon_evidence_ok(stats, 300))
        reset()
        feed(("out", 33, 7, C2, 443), range(0, 300, 5))
        self.assertEqual(beacon.seen_here(C2, 443, 300, known=set(), cgroup_path=lambda cg: "system.slice/x.service"),
                         (None, None))

    def test_never_towards_a_cdn_for_the_authority_the_jurors_and_the_vaccines(self):
        _env, body = _seal(7, report(1_766_000_000, target="104.16.248.249"))
        self.assertEqual(jury.report_problem(body, "prod"), "cdn")
        _env, ok = _seal(7, report(1_766_000_000))
        self.assertIsNone(jury.report_problem(ok, "prod"))
        item = {k: None for k in jury.ITEM_FIELDS}
        item.update(ctx="arx-network-item-v1", net="prod", kind="beacon", case_id="a" * 64,
                    target={"type": "ip", "value": "104.16.248.249"})
        self.assertEqual(jury.verify_item(item, "prod", 1_766_000_000, lambda env, node: None), (None, "cdn"))
        signals = beacon.juror_signals(body, [], "prod", lambda env, node: None, legit=lambda ip, port: False)
        self.assertNotIn("beacon_here", signals)
        self.assertNotIn("beacon_corroborated", signals)

    def test_corroborators_and_their_networks_are_never_jurors(self):
        pool = [{"node": f"{i:064x}", "x25519": "0" * 64, "asn": 100 + i, "country": f"C{i}", "prefix_h": f"p{i}"}
                for i in range(40)]
        reporter = dict(pool[0])
        others = [dict(pool[1]), {**pool[2], "node": "f" * 64}]   # un nodo y una red (el ASN de pool[2])
        panel = jury.draw("a" * 64, 1, "b" * 64, pool, reporter, 7, others=others)
        nodes = {p["node"] for p in panel}
        self.assertNotIn(pool[1]["node"], nodes)
        self.assertNotIn(pool[2]["node"], nodes)

    def test_a_container_or_a_cdn_is_never_reported(self):
        base = {"kind": "beacon", "target": {"ip": C2, "port": 443, "period_s": 300, "beats": 40, "tests": 2,
                                             "literal_ip": True}}
        self.assertIsNotNone(beacon.report_entry(base))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "container": "image:x"}}))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "src": "172.17.0.2"}}))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "ip": "104.16.248.249"}}))


class AuthorityQuorum(unittest.TestCase):
    """De punta a punta con la autoridad de verdad (sus pruebas traen el relevo, drand y el reloj de mentira)."""

    def test_the_case_waits_for_three_networks_draws_with_the_last_reports_round_and_carries_its_corroboration(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        w.ready_for_a_report()
        r0, r1, r2 = w.nodes[0], w.nodes[1], w.nodes[2]
        same_asn = w.nodes[3]
        same_asn.asn = r0.asn                       # otro prefijo, el mismo sistema autónomo que r0
        w.relay.beat(same_asn)
        extra = {"kind": "beacon", "tactics": ["T1071", "TA0011"], "ai": {"verdict": "confirm", "confidence": 80},
                 "beacon": {"port": 443, "period": 300, "beats": 40, "tests": 2}}
        lead = w.report(r0, target=C2, **extra)
        w.cycle()
        w.t = jury.draw_time(w.case(lead)["at"]) + 1
        w.beat_all()
        w.relay.beat(same_asn)
        w.cycle()
        self.assertEqual(w.case(lead)["status"], "waiting")                 # solo, no hay caso
        w.report(same_asn, target=C2, relay={"asn": r0.asn}, **extra)         # mismo ASN que r0: no suma un ASN
        w.cycle()
        w.report(r1, target=C2, **extra)
        w.cycle()
        w.t += 600
        w.beat_all()
        w.relay.beat(same_asn)
        w.cycle()
        self.assertEqual(w.case(lead)["status"], "waiting")                 # dos ASN: aún no
        w.t += 3600
        w.ready_for_a_report()
        third = w.report(r2, target=C2, **extra)
        w.cycle()
        last_at = w.case(third)["at"]
        w.t = jury.draw_time(last_at) + 1
        w.beat_all()
        w.cycle()
        cases = {c["case_id"]: c for c in w.authority.store.all("SELECT * FROM cases WHERE kind = 'beacon'")}
        drawn = [c for c in cases.values() if c["status"] == "drawn"]
        self.assertEqual(len(drawn), 1)
        drawn = drawn[0]
        merged = sorted(c["case_id"] for c in cases.values() if c["status"] == "merged")
        self.assertTrue(all(cases[m]["reason"] == drawn["case_id"] for m in merged))
        group = [cases[m] for m in merged] + [drawn]
        self.assertEqual(drawn["round"], jury.drand_round(max(c["at"] for c in group)))
        self.assertIn(third, {c["case_id"] for c in group})
        ids = [drawn["case_id"]]
        panel = w.panel(ids[0])
        self.assertEqual(sorted(c["case_id"] for c in panel["corroboration"]), merged)
        reporters = {json.loads(c["reporter"])["node"] for c in group}
        self.assertFalse(reporters & {m["node"] for m in panel["panel"]})   # quien corrobora no es jurado (S2)
        members = [m["node"] for m in panel["panel"]]
        # todos confirman por la corroboración, pero ninguno con evidencia de su host: no basta (S2)
        for node in members:
            w.vote(ids[0], node, "confirm", signals=["beacon_corroborated"], panel=panel)
        w.cycle()
        self.assertEqual((w.case(ids[0])["status"], w.case(ids[0])["reason"]), ("rejected", "confirmations"))

    @staticmethod
    def _commit_all(w, ta):
        """0.1.2 · lim-confianza (L3-3): cada nodo publica en su latido el compromiso de la serie que ve hacia C2:443;
        devuelve {nodo: apertura} para su evidencia."""
        from arx import beaconstats
        at = int(w.t) + 60
        out = {}
        for node in w.nodes:
            salt = beaconstats.obs_salt(node.secret, at)
            root = beaconstats.merkle_root([beaconstats.obs_leaf(salt, C2, 443, EV["t0"], EV["minutes"])]).hex()
            w.relay.beat(node, node.beat(at, "prod", obs=root))
            out[node.pub] = {"at": at, "salt": salt, "i": 0, "n": 1, "proof": []}
        w.cycle()
        return out

    def _beacon_case(self, commit_before=True, verified=True, same_asn=False, tweak=None, big=False):
        import test_0123_authority as ta
        w = ta.mature(self)
        if big:   # una red ya grande: por encima de los mínimos del arranque
            from unittest import mock
            p = mock.patch.multiple(jury, BOOTSTRAP_MIN_POOL=1, BOOTSTRAP_MIN_ASNS=1)
            p.start()
            self.addCleanup(p.stop)
        if verified:   # revisión (Sybil): solo cuenta el beacon_here de nodos atestados, con antigüedad, uno por ASN
            w.authority._attest = lambda beat, node, at, asn, country: {"state": "verified", "provider": "test"}
            w.authority.store.db.execute("UPDATE nodes SET att_state = 'verified', first_seen = first_seen - ?",
                                         (40 * 86400,))
        w.ready_for_a_report()
        opening = self._commit_all(w, ta) if commit_before else None
        extra = {"kind": "beacon", "tactics": ["T1071", "TA0011"], "ai": {"verdict": "confirm", "confidence": 80},
                 "beacon": {"port": 443, "period": 300, "beats": 40, "tests": 2}}
        ids = []
        for node in w.nodes[:3]:
            ids.append(w.report(node, target=C2, **extra))
            w.cycle()
        if not commit_before:   # el compromiso llega DESPUÉS de que la autoridad viera el caso: no vale
            w.t += 120
            opening = self._commit_all(w, ta)
        w.t = jury.draw_time(max(w.case(c)["at"] for c in ids)) + 1
        w.beat_all()
        w.cycle()
        lead = min(ids)
        panel = w.panel(lead)
        for i, member in enumerate(panel["panel"]):
            w.vote(lead, member["node"], "confirm", panel=panel,
                   signals=["beacon_corroborated", "beacon_here"] if i < 2 else ["beacon_corroborated"],
                   **({"evidence": {**EV, "obs": opening[member["node"]]}} if i < 2 else {}))
        if same_asn:   # los dos con beacon_here propio, en la misma red
            for member in panel["panel"][:2]:
                w.authority.store.db.execute("UPDATE nodes SET asn = 64999 WHERE node = ?", (member["node"],))
        w.cycle()
        return w, ta, lead

    def test_sybil_unattested_or_same_network_jurors_do_not_count(self):
        """Revisión (Sybil): dos jurados con beacon_here propio pero sin atestar, o en la misma red, no confirman. Decisión
        9: en una red pequeña ese caso va a revisión humana («beacon_unverified»), nunca se publica solo; con la red ya
        grande, se rechaza."""
        for kw in ({"verified": False}, {"same_asn": True}):
            w, _ta, lead = self._beacon_case(**kw)
            self.assertEqual((w.case(lead)["status"], w.case(lead)["reason"]), ("escalated", "beacon_unverified"), kw)
            self.assertFalse((w.published("network.json", "feed") or {}).get("items"))
        w, _ta, lead = self._beacon_case(verified=False, big=True)
        self.assertEqual((w.case(lead)["status"], w.case(lead)["reason"]), ("rejected", "confirmations"))

    def test_an_unverified_beacon_approved_by_a_person_is_published(self):
        w, _ta, lead = self._beacon_case(verified=False)
        w.authority.approve(lead)
        w.cycle()
        (item,) = w.published("network.json", "feed")["items"]
        self.assertEqual(len(item["draw"]["obs_ok"]), 2)   # lo firmó la autoridad tras la revisión

    def test_a_beacon_here_committed_only_after_the_case_does_not_count(self):
        """L3-3: un jurado Sybil que «ve» el latido solo después de conocer el caso (su compromiso llega tarde)."""
        w, _ta, lead = self._beacon_case(commit_before=False)
        self.assertEqual((w.case(lead)["status"], w.case(lead)["reason"]), ("rejected", "confirmations"))

    def test_with_own_evidence_from_two_jurors_it_goes_to_review_and_then_the_channel(self):
        w, ta, lead = self._beacon_case()
        self.assertEqual(w.case(lead)["status"], "escalated")             # arranque: revisión humana
        w.authority.approve(lead)
        w.cycle()
        feed = w.published("network.json", "feed")
        (item,) = feed["items"]
        self.assertEqual(item["kind"], "beacon")
        self.assertLessEqual(item["expires"], ta.epoch(feed["issued"]) + jury.BEACON_ITEM_TTL_S)
        self.assertEqual(jury.verify_item(item, "prod", ta.epoch(feed["issued"]), consensus.unseal), (C2, ""))
        self.assertEqual(len(item["draw"]["obs_ok"]), 2)   # L3-3: lo que comprobó la autoridad, firmado en el ítem
        forged = {**item, "draw": {**item["draw"], "obs_ok": []}}
        self.assertEqual(jury.verify_item(forged, "prod", ta.epoch(feed["issued"]), consensus.unseal)[0], None)

    def test_without_quorum_in_three_days_it_closes(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        w.ready_for_a_report()
        lead = w.report(w.nodes[0], target=C2, kind="beacon", tactics=["T1071"],
                        ai={"verdict": "confirm", "confidence": 80},
                        beacon={"port": 443, "period": 300, "beats": 40, "tests": 2})
        w.cycle()
        w.t += jury.BEACON_WINDOW_S + 3600
        w.beat_all()
        w.cycle()
        self.assertEqual((w.case(lead)["status"], w.case(lead)["reason"]), ("rejected", "no_quorum"))

    def test_a_young_node_cannot_report_a_beacon(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        young = ta.Node(40)
        w.nodes.append(young)
        w.by_pub[young.pub] = young
        for _ in range(8):   # una semana: puede informar de un ataque, no de un latido
            w.days(1)
            w.relay.beat(young)
        w.ready_for_a_report()
        cid = w.report(young, target=C2, kind="beacon", tactics=["T1071"], ai={"verdict": "confirm", "confidence": 80},
                       beacon={"port": 443, "period": 300, "beats": 40, "tests": 2})
        w.cycle()
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("rejected", "reporter"))


class PeersReport(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)

    def test_prepare_builds_a_valid_beacon_report_and_the_ai_can_hold_it_back(self):
        from arx.modules import peers
        entry = {"state": "candidate", "beacon": {"ip": C2, "port": 443, "period": 300, "beats": 40, "tests": 2}}
        ident = {"node": "d" * 64}
        obj, samples, why = peers.prepare({"network": {"participate": True}}, entry, ident, NOW,
                                          judge=lambda facts: {"verdict": "confirm"})
        self.assertEqual(why, "")
        self.assertIsNone(jury.report_problem(obj, "prod"))
        self.assertEqual((obj["kind"], obj["beacon"]["period"], samples), ("beacon", 300, []))
        for v in obj.values():
            self.assertNotIn("/", str(v) if not isinstance(v, (dict, list)) else "")
        obj, _s, why = peers.prepare({"network": {"participate": True}}, entry, ident, NOW,
                                     judge=lambda facts: {"verdict": "insufficient"})
        self.assertIsNone(obj)
        self.assertIn("held it back", why)

    def test_consider_puts_it_in_the_outbox_only_when_participating(self):
        from arx.modules import peers
        f = {"kind": "beacon", "target": {"ip": C2, "port": 443, "period_s": 300, "beats": 40, "tests": 2,
                                          "literal_ip": True}}
        self.assertFalse(beacon.consider(f))
        config.write_json(config.config_path() if hasattr(config, "config_path") else
                          os.path.join(self.tmp, "config.json"), {"network": {"participate": True}})
        if peers.settings(config.load_config())["participate"]:
            self.assertTrue(beacon.consider(f))
            self.assertIn(f"beacon:{C2}:443", peers._load()["outbox"])


if __name__ == "__main__":
    unittest.main()
