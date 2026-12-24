"""0.1.2 · lim-red, L2-1: los latidos que no se veían.

  · jitter del 70-90 %: la dispersión ACOTADA (CV de los intervalos ≤ 0,6 con ≥ 40) y la persistencia (late casi todas
    las horas durante 6 h o más), en vez del periodo exacto;
  · rotación de puerto, de IP de un dominio o de una red: se agrupa por destino lógico;
  · un C2 por una sola conexión persistente (TCP o QUIC): el ritmo de los datos dentro del flujo, por tcp_info."""
import os
import random
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from array import array
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import beacon, dnsearly, dnstunnel, egressbook, flowwatch, selfnet  # noqa: E402
from _nft_listing import listing  # noqa: E402

NOW = 1_765_400_000.0
C2 = "45.9.148.99"


def reset(test):
    beacon._series.clear()
    beacon._watched.clear()
    beacon._bytes_last.clear()
    beacon._packets.clear()
    egressbook.reset()
    beacon._state.update(analyzed=0.0, told={})
    flowwatch._flows.clear()
    for m in (flowwatch._per_uid, flowwatch._overflow, flowwatch._cg_of):
        m.clear()
    flowwatch._foreign_marks.clear()
    # Arx ya muestreaba (un muestreo en t=0) y miraba el DNS desde entonces: lo que se abre en la prueba se abrió con el
    # DNS a la vista (las que prueban una conexión de antes de mirarlo lo cambian)
    flowwatch._state.update(analyzed=0.0, told={}, told_marks={}, told_over={}, last_round=0.0)
    flowwatch._restart.update(loaded=False, cookies={}, floor=None, saved=0.0)
    dnstunnel._coverage.clear()
    dnstunnel._persist.update(at=0.0, loaded=False)
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
    os.environ["ARX_STATE_DIR"] = os.environ["ARX_CONFIG_DIR"] = d

    def restore():
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        dnstunnel.set_listening(False)
        dnstunnel._resolved.clear()
        dnstunnel._coverage.clear()
        dnstunnel._persist.update(at=0.0, loaded=False)
        flowwatch._state.pop("last_round", None)
        flowwatch._restart.update(loaded=False, cookies={}, floor=None, saved=0.0)
    test.addCleanup(restore)
    dnstunnel.set_listening(True, now=0.0)   # se ve el DNS (desde siempre): lo no resuelto es una IP sin DNS


def jittered(period: float, jitter: float, hours: float, rng: random.Random) -> list[int]:
    out, t = [], 0.0
    while t < hours * 60:
        out.append(int(t))
        t += period * rng.uniform(1 - jitter, 1 + jitter)
    return sorted(set(out))


def feed(key, minutes, start):
    total = 0
    for m in minutes:
        total += 1
        beacon.ingest([(key, total)], start + m * 60)


class HighJitter(unittest.TestCase):
    def setUp(self):
        reset(self)

    def _found(self, minutes, hours):
        start = NOW - hours * 3600
        feed(("out", 1001, None, C2, 443), minutes, start)
        return beacon.analyze(False, now=NOW, force=True)[0]

    def test_ninety_percent_jitter_was_invisible_and_is_now_seen(self):
        minutes = jittered(5, 0.9, 8, random.Random(21))
        self.assertFalse(beacon.periodicity(minutes)[0] >= beacon.COHERENCE_MIN)   # el periodo no se ve
        madm = beacon.dispersion(minutes)[0]
        self.assertGreater(madm, beacon.MADM_MAX)                                  # ni la dispersión de antes
        (f,) = self._found(minutes, 8)
        self.assertEqual(f["sev"], "high")                                          # IP sin DNS
        self.assertLessEqual(f["target"]["bounded_cv"], beacon.BOUNDED_CV_MAX)
        self.assertGreaterEqual(f["target"]["coverage"], beacon.PERSIST_COVERAGE)

    def test_seventy_percent_jitter(self):
        (f,) = self._found(jittered(10, 0.7, 10, random.Random(22)), 10)
        self.assertGreaterEqual(f["target"]["tests"], 2)

    def test_human_or_poisson_traffic_all_day_is_not(self):
        rng = random.Random(23)
        minutes, t = [], 0.0
        while t < 10 * 60:
            minutes.append(int(t))
            t += rng.expovariate(1 / 6)
        self.assertEqual(self._found(sorted(set(minutes)), 10), [])

    def test_a_short_jittered_burst_is_not_persistent(self):
        # tres horas: aún no hay persistencia ni tamaño: solo «tiempo» → se vigila de cerca, sin hallazgo
        self.assertEqual(self._found(jittered(5, 0.9, 3, random.Random(24)), 3), [])


class LogicalDestinations(unittest.TestCase):
    def setUp(self):
        reset(self)

    def test_rotating_ports_on_one_address(self):
        rng = random.Random(31)
        ports = [8443, 9443, 10443, 11443]
        per: dict = {p: [] for p in ports}
        for m in jittered(10, 0.3, 7, rng):
            per[rng.choice(ports)].append(m)
        for p, minutes in per.items():
            feed(("out", 1001, None, C2, p), minutes, NOW - 7 * 3600)
        found = beacon.analyze(False, now=NOW, force=True)[0]
        self.assertEqual(len(found), 1, found)
        self.assertEqual(found[0]["target"]["group"], "ports")
        self.assertTrue(found[0]["item"].endswith(f"|{C2}|*"))

    def test_ftp_passive_and_a_monitor_get_no_rotation_bonus(self):
        # revisión #13: tres horas (sin persistencia aún): solo el ritmo, y la rotación de puertos no suma
        rng = random.Random(33)
        minutes = jittered(10, 0.2, 3, rng)
        feed(("out", 1001, None, C2, 21), minutes[:1], NOW - 3 * 3600)              # el control, una vez
        for i, m in enumerate(minutes[1:]):                                          # un puerto de datos por vuelta
            feed(("out", 1001, None, C2, 40000 + i), [m], NOW - 3 * 3600)
        self.assertEqual(beacon.analyze(False, now=NOW, force=True)[0], [])
        reset(self)
        for p in (22, 80, 443):                                                      # un monitor: todos en cada vuelta
            feed(("out", 1001, None, C2, p), minutes, NOW - 3 * 3600)
        self.assertEqual([f for f in beacon.analyze(False, now=NOW, force=True)[0]
                          if f["target"].get("group") == "ports"], [])

    def test_rotating_one_port_at_a_time_keeps_the_bonus(self):
        rng = random.Random(34)
        minutes = jittered(10, 0.2, 3, rng)
        for i, m in enumerate(minutes):
            feed(("out", 1001, None, C2, 8443 + 1000 * (i % 4)), [m], NOW - 3 * 3600)
        found = beacon.analyze(False, now=NOW, force=True)[0]
        self.assertEqual([f["target"].get("group") for f in found], ["ports"])

    def test_rotating_addresses_of_one_domain_even_on_a_cdn(self):
        ips = ["13.32.1.10", "13.32.99.20", "54.230.7.30", "99.86.4.40"]   # CloudFront: la red no vale, el nombre sí
        for ip in ips:
            dnstunnel._resolved[ip] = ("evil-c2.example", time.time())
        rng = random.Random(32)
        per: dict = {ip: [] for ip in ips}
        for m in jittered(10, 0.3, 7, rng):
            per[rng.choice(ips)].append(m)
        for ip, minutes in per.items():
            feed(("out", 1001, None, ip, 443), minutes, NOW - 7 * 3600)
        found = beacon.analyze(False, now=NOW, force=True)[0]
        self.assertEqual(len(found), 1, found)
        self.assertEqual((found[0]["target"]["group"], found[0]["sev"]), ("domain", "med"))
        self.assertIn("evil-c2.example", found[0]["item"])

    def test_one_api_polled_by_cron_is_learned_while_the_baseline_matures(self):
        ips = ["13.32.1.10", "13.32.99.20"]
        for ip in ips:
            dnstunnel._resolved[ip] = ("api.example", time.time())
        rng = random.Random(33)
        per: dict = {ip: [] for ip in ips}
        for m in jittered(10, 0.2, 7, rng):
            per[rng.choice(ips)].append(m)
        for ip, minutes in per.items():
            feed(("out", 1001, None, ip, 443), minutes, NOW - 7 * 3600)
        found, learn, _w = beacon.analyze(True, now=NOW, force=True)
        self.assertEqual(found, [])
        self.assertTrue(any("api.example" in x for x in learn), learn)


def _diag_msg(dst: str, dport: int, uid: int, inode: int, cookie: int, segs: int, acked: int, mark: int = 0,
              sport: int = 40000) -> bytes:
    sid = struct.pack("!HH", sport, dport) + socket.inet_aton("10.0.0.4") + b"\0" * 12 + \
        socket.inet_aton(dst) + b"\0" * 12 + struct.pack("=I", 0) + struct.pack("=Q", cookie)
    msg = struct.pack("=BBBB", socket.AF_INET, 1, 0, 0) + sid + struct.pack("=IIIII", 0, 0, 0, uid, inode)
    info = bytearray(232)
    struct.pack_into("=I", info, 44, 1000)
    struct.pack_into("=QQ", info, 120, acked, 0)
    struct.pack_into("=I", info, 156, segs)
    attrs = struct.pack("=HH", 4 + len(info), flowwatch.INET_DIAG_INFO) + bytes(info)
    attrs += struct.pack("=HH", 8, flowwatch.INET_DIAG_MARK) + struct.pack("=I", mark)
    body = msg + attrs
    return struct.pack("=IHHII", 16 + len(body), flowwatch.SOCK_DIAG_BY_FAMILY, 2, 1, 0) + body


class PersistentFlows(unittest.TestCase):
    def setUp(self):
        reset(self)

    def test_tcp_info_is_parsed_from_sock_diag(self):
        data = _diag_msg(C2, 443, 1001, 777, 42, 10, 5000, mark=7) + struct.pack("=IHHII", 16, 3, 2, 1, 0)
        (s,), done = flowwatch.parse_dump(data)
        self.assertTrue(done)
        self.assertEqual((s["dst"], s["dport"], s["uid"], s["inode"], s["data_segs_out"], s["bytes_acked"],
                          s["mark"]), (C2, 443, 1001, 777, 10, 5000, 7))

    def _drive(self, beats: list[int], hours: float, mark: int = 0, size=420):
        start = NOW - hours * 3600
        segs = acked = 0
        beats = set(beats)
        for minute in range(int(hours * 60) + 1):
            if minute in beats:
                segs += 2
                acked += size
            s = {"cookie": 99, "uid": 1001, "dst": C2, "dport": 443, "sport": 40000, "inode": 777,
                 "data_segs_out": segs, "bytes_acked": acked, "mark": mark}
            flowwatch.note([s], start + minute * 60, listening={22, 80})

    def test_one_long_connection_that_polls_with_jitter(self):
        self._drive(jittered(4, 0.6, 8, random.Random(41)), 8)
        found, _l = flowwatch.analyze(False, now=NOW, force=True,
                                      owner=lambda f: ("session:bob", "session of bob", "bob", None))
        self.assertEqual(len(found), 1, found)
        t = found[0]["target"]
        self.assertTrue(t["persistent"])
        self.assertGreaterEqual(t["flow_minutes"], 8 * 60 - 1)
        self.assertEqual(found[0]["sev"], "high")

    def test_arx_own_long_poll_never_counts(self):
        self._drive(jittered(4, 0.6, 8, random.Random(42)), 8, mark=selfnet.OWN_MARK)
        self.assertEqual(flowwatch._flows, {})

    def test_a_service_is_left_to_its_profile(self):
        self._drive(jittered(4, 0.6, 8, random.Random(43)), 8)
        watched = beacon._Eyes(False, None, NOW, guards=lambda path, opened=None: True, subjects={})
        found, _l = flowwatch.analyze(False, now=NOW, force=True, eyes=watched,
                                      owner=lambda f: ("unit:nginx.service", "nginx", "www-data", None))
        self.assertEqual(found, [])

    def test_an_idle_connection_with_rare_human_bursts_is_not(self):
        rng = random.Random(44)
        beats, t = [], 0.0
        while t < 8 * 60:
            beats.append(int(t))
            t += rng.expovariate(1 / 25)
        self._drive(beats, 8, size=rng.randint(100, 9000))
        found, _l = flowwatch.analyze(False, now=NOW, force=True,
                                      owner=lambda f: ("session:bob", "session of bob", "bob", None))
        self.assertEqual(found, [])

    def test_only_outbound_sockets_are_dumped_by_a_kernel_filter(self):
        # S_GE efímero bajo y S_LE alto; «no» salta más allá del final (rechazo), como inet_diag_bc_run
        bc = flowwatch.bytecode(32768, 60999)
        self.assertEqual(struct.unpack("=BBH BBH BBH BBH", bc),
                         (flowwatch.INET_DIAG_BC_S_GE, 8, 20, 0, 0, 32768, flowwatch.INET_DIAG_BC_S_LE, 8, 12, 0, 0,
                          60999))
        req = flowwatch._request(socket.AF_INET, (32768, 60999))
        self.assertEqual(struct.unpack_from("=I", req, 0)[0], len(req))
        self.assertTrue(req.endswith(bc))

    def test_a_persistent_c2_inside_a_container_network_namespace(self):
        start = NOW - 8 * 3600
        segs = 0
        beats = set(jittered(4, 0.6, 8, random.Random(45)))
        for minute in range(8 * 60 + 1):
            segs += 2 if minute in beats else 0
            s = {"cookie": 77, "uid": 0, "dst": C2, "dport": 443, "sport": 41000, "inode": 9, "mark": 0,
                 "data_segs_out": segs, "bytes_acked": segs * 200, "netns": "net:[4026532700]", "ns_pid": 3100}
            flowwatch.note([s], start + minute * 60, listening={80})
        found, _l = flowwatch.analyze(False, now=NOW, force=True,
                                      owner=lambda f: ("image:docker.io/evil", "container image evil", None, None))
        self.assertEqual(len(found), 1, found)
        self.assertEqual(found[0]["sev"], "med")        # su DNS va por FORWARD: nunca «IP sin DNS» por eso
        self.assertIn("container", found[0]["detail"])

    def test_the_container_namespaces_to_sample(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        for pid, ns in ((1, "net:[1]"), (10, "net:[1]"), (20, "net:[2]"), (21, "net:[2]"), (30, "net:[3]")):
            os.makedirs(os.path.join(root, str(pid), "ns"))
            os.symlink(ns, os.path.join(root, str(pid), "ns", "net"))
        got = flowwatch.netns_targets(root)
        self.assertEqual(sorted(got), ["net:[2]", "net:[3]"])
        self.assertEqual(len(flowwatch.netns_targets(root, limit=1)), 1)

    def test_the_kernel_filter_rejects_only_listening_ports(self):
        # el mismo examen que hace el núcleo (inet_diag_bc_audit) y la misma ejecución (inet_diag_bc_run)
        for listening in ([443, 20000], [22], [1, 80, 443, 8080, 65535], list(range(1000, 1256))):
            bc = flowwatch.bytecode_not(listening)
            self.assertTrue(_bc_audit(bc), listening)
            for port in (1, 22, 80, 443, 444, 8080, 20000, 20001, 33000, 65534, 65535):
                self.assertEqual(_bc_run(bc, port), port not in listening, (listening, port))
        self.assertTrue(_bc_audit(flowwatch.bytecode(32768, 60999)))
        self.assertTrue(_bc_run(flowwatch.bytecode(32768, 60999), 40000))
        self.assertFalse(_bc_run(flowwatch.bytecode(32768, 60999), 443))

    def test_filler_connections_do_not_evict_the_c2(self):
        # la prueba del revisor (p_flow_evict): 2100 conexiones de relleno de la misma cuenta, el C2 al final
        for churn in (False, True):
            reset(self)
            for minute in range(70):
                fill = [{"cookie": (10_000 + minute * 3000 + i) if churn else 10_000 + i, "uid": 1001,
                         "dst": "203.0.114.7", "dport": 443, "sport": 40000, "inode": 1, "mark": None,
                         "data_segs_out": 1, "bytes_acked": 100} for i in range(2100)]
                c2 = {"cookie": 1, "uid": 1001, "dst": C2, "dport": 443, "sport": 40000, "inode": 2, "mark": None,
                      "data_segs_out": minute + 1, "bytes_acked": (minute + 1) * 100}
                flowwatch.note(fill + [c2], NOW + minute * 60, listening=set())
            f = flowwatch._flows.get(("tcp", 1001, C2))
            self.assertIsNotNone(f, churn)
            self.assertGreaterEqual(69 * 60 - (f["first"] - NOW), 60 * 60)
            self.assertGreaterEqual(len(f["m"]), 60)
            # revisión (ronda 2): el relleno hacia un mismo sitio es UN flujo (cuenta, destino), con sus conexiones
            self.assertEqual(len(flowwatch._flows), 2)
            self.assertLessEqual(len(flowwatch._flows[("tcp", 1001, "203.0.114.7")]["c"]), flowwatch.CONNS_PER_FLOW)

    def test_a_full_quota_keeps_what_it_follows_and_says_so(self):
        # relleno hacia miles de destinos distintos: lleno el cupo de la cuenta, no entra lo nuevo (nada se desaloja)
        c2 = {"cookie": 1, "uid": 1001, "dst": C2, "dport": 443, "sport": 40000, "inode": 2, "mark": None,
              "data_segs_out": 1, "bytes_acked": 100}
        flowwatch.note([c2], NOW, listening=set())
        for minute in range(1, 5):
            fill = [{"cookie": 10_000 + minute * 3000 + i, "uid": 1001, "dst": f"203.0.{i // 250}.{i % 250 + 1}",
                     "dport": 443, "sport": 40000, "inode": 1, "mark": None, "data_segs_out": 1, "bytes_acked": 100}
                    for i in range(700)]
            flowwatch.note(fill + [dict(c2, data_segs_out=minute + 1)], NOW + minute * 60, listening=set())
        self.assertIn(("tcp", 1001, C2), flowwatch._flows)
        self.assertEqual(flowwatch._per_uid[1001], flowwatch.UID_FLOWS_MAX)
        found = flowwatch._overflow_findings(NOW + 300)
        self.assertEqual([f["kind"] for f in found], ["flow_overflow"])

    def test_quic_rules_and_flows(self):
        text = flowwatch.rules_text("")
        self.assertIn("udp dport 443 ct direction original", text)
        self.assertIn("update @quicp4 { meta skuid . ip daddr . udp dport counter }", text)
        self.assertIn("ip daddr . udp dport != @quicp4 jump cap_quic", text)
        self.assertEqual(flowwatch.rules_text(listing(text)), "")
        old = listing("add set inet arx quicp4 {\nadd set inet arx quicp6 {\nadd rule inet arx output meta l4proto udp udp "
                      "dport 443 ct direction original meta nfproto ipv4 update @quicp4 { meta skuid . ip daddr . udp dport "
                      "counter }", first=31)
        self.assertIn("delete rule inet arx output handle 31", flowwatch.rules_text(old))
        start = NOW - 8 * 3600
        pk = 0
        for minute in range(8 * 60 + 1):
            if minute % 5 == 0:
                pk += 3
            flowwatch.note([], start + minute * 60, listening=set(), quic=[(1001, C2, 443, pk)])
        found, _l = flowwatch.analyze(False, now=NOW, force=True,
                                      owner=lambda f: ("cron:bob", "cron of bob", "bob", None))
        self.assertEqual(len(found), 1)
        self.assertIn("QUIC", found[0]["detail"])



def _bc_ops(bc: bytes, off: int):
    code, yes, no = struct.unpack_from("=BBH", bc, off)
    port = struct.unpack_from("=BBH", bc, off + 4)[2] if code in (2, 3, 4, 5, 6, 7) else None
    return code, yes, no, port


def _bc_audit(bc: bytes) -> bool:
    """inet_diag_bc_audit (net/ipv4/inet_diag.c): la cadena de «yes» recorre todo y acaba justo al final; cada «no»
    cae en una prueba de esa cadena, al final o 4 bytes después."""
    chain, off = set(), 0
    while off < len(bc):
        chain.add(off)
        code, yes, no, _p = _bc_ops(bc, off)
        min_len = 8 if code in (2, 3, 4, 5, 6, 7) else 4
        length = len(bc) - off
        if no < min_len or no > length + 4 or no & 3 or yes < min_len or yes > length + 4 or yes & 3:
            return False
        if no < length and off + no not in _yes_chain(bc):
            return False
        off += yes
    return off == len(bc)


def _yes_chain(bc: bytes) -> set:
    out, off = set(), 0
    while 0 <= off < len(bc):
        out.add(off)
        off += _bc_ops(bc, off)[1]
    return out


def _bc_run(bc: bytes, sport: int) -> bool:
    off = 0
    while off < len(bc):
        code, yes, no, port = _bc_ops(bc, off)
        ok = {2: sport >= port, 3: sport <= port}.get(code, True)
        off += yes if ok else no
    return off == len(bc)


class CommandArrival(unittest.TestCase):
    """Revisión, punto 8: una orden que llega por una conexión de salida y, en menos de 2 s, un descendiente del dueño
    del socket que ejecuta una shell."""

    def setUp(self):
        reset(self)
        flowwatch._cmd.clear()
        self.addCleanup(flowwatch._cmd.clear)
        flowwatch._cmd_budget.update(t=0.0, n=0, by={})
        flowwatch._state["told_cmd"] = {}
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        # por defecto, el dueño del socket es de un paquete y la base no tiene sellado (las pruebas lo cambian)
        for name, value in (("_foreign_program", lambda pid, exe, proc="/proc": False), ("_sealed_at", lambda: None),
                            ("_unpackaged_path", lambda path, packaged=None: False)):
            patcher = mock.patch.object(flowwatch, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _proc(self, pid, ppid, exe, sockets=()):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "fd"), exist_ok=True)
        if not os.path.lexists(os.path.join(d, "exe")):
            os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
        for i, ino in enumerate(sockets):
            os.symlink(f"socket:[{ino}]", os.path.join(d, "fd", str(10 + i)))

    def _sock(self, recv=300, dst=C2):
        return [{"inode": 777, "uid": 1001, "dst": dst, "dport": 443, "sport": 50000, "cookie": 9, "mark": None,
                 "last_data_recv": recv, "last_data_sent": 4000}]

    def _commands(self, n=2, recv=300, dst=C2, shell="/bin/sh"):
        self._proc(2999, 1, "/tmp/.x/updater", sockets=(777,))
        for i in range(n):
            self._proc(3000 + i, 2999, shell)
            flowwatch._cmd_budget.update(t=0.0, n=0, by={})
            flowwatch.note_exec(3000 + i, proc=self.root, now=NOW + i * 60, socks=self._sock(recv, dst))

    def test_two_commands_to_an_address_nobody_resolved(self):
        self._commands()
        found, _ = flowwatch.command_findings(False, (), NOW + 300)
        self.assertEqual([(f["kind"], f["sev"], f["target"]["count"]) for f in found], [("c2_command", "high", 2)])
        self.assertEqual(found[0]["target"]["exe"], "/tmp/.x/updater")

    def test_one_command_is_not_enough(self):
        self._commands(n=1)
        self.assertEqual(flowwatch.command_findings(False, (), NOW + 300)[0], [])

    def test_data_that_arrived_long_before_is_not_a_command(self):
        self._commands(recv=60000)
        self.assertEqual(flowwatch.command_findings(False, (), NOW + 300)[0], [])

    def test_a_program_that_is_not_a_shell_is_not_looked_at(self):
        self._commands(shell="/usr/bin/ls")
        self.assertEqual(dict(flowwatch._cmd), {})

    def test_a_download_from_a_known_name_then_a_script_is_not_a_c2(self):
        # pip descarga de un nombre resuelto y ejecuta setup.py: ni IP sin DNS, ni conexión que dure, ni destino nuevo
        dnstunnel._resolved[C2] = ("pypi.org", time.time())
        self._commands(shell="/usr/bin/python3.12")
        self.assertEqual(flowwatch.command_findings(False, (), NOW + 300)[0], [])

    def test_a_new_destination_is_learned_while_the_baseline_matures(self):
        from unittest import mock

        from arx.modules import netnew
        dnstunnel._resolved[C2] = ("agent.example.com", time.time())
        self._commands()
        with mock.patch.object(netnew, "first_seen", lambda uid, d, p, now=None: NOW - 60):
            found, learn = flowwatch.command_findings(True, (), NOW + 300)
            self.assertEqual(found, [])
            self.assertEqual(learn, [f"{_user(1001) or 1001}|/tmp/.x/updater|{C2}:443"])
            found, _ = flowwatch.command_findings(False, (), NOW + 300)
            self.assertEqual([f["sev"] for f in found], ["med"])


class CommandArrivalAndTheDnsThatWasSeen(CommandArrival):
    """«Una dirección que nadie resolvió por DNS» se afirma con lo que Arx vio mientras la conexión se abría, y con la IP
    en su forma única (un socket de doble pila habla con ::ffff:…). Lab de contenedores en la CI: el Runner.Worker del
    runner de GitHub salía alto."""

    RUNNER = "20.85.130.105"

    def _commands_from(self, dst):
        self._proc(2999, 1, "/home/runner/actions-runner/bin/Runner.Worker", sockets=(777,))
        for i in range(2):
            self._proc(3000 + i, 2999, "/usr/bin/python3.14")
            flowwatch._cmd_budget.update(t=0.0, n=0, by={})
            flowwatch.note_exec(3000 + i, proc=self.root, now=NOW + i * 60, socks=self._sock(300, dst))

    def test_a_dual_stack_socket_is_compared_with_what_dns_answered(self):
        dnstunnel._resolved[self.RUNNER] = ("broker.actions.githubusercontent.com", time.time())
        self.assertIs(dnstunnel.resolved("::ffff:" + self.RUNNER), True)
        self._commands_from("::ffff:" + self.RUNNER)
        self.assertEqual(flowwatch.command_findings(False, (), NOW + 300)[0], [])   # de un paquete, resuelto: nada

    def _arx_starts(self, dns_since, boot=NOW - 86400, boot_id="arranque-1"):
        """Un Arx que arranca: lo de memoria, fuera; lo guardado en el estado, ahí sigue (como tras un reinicio)."""
        dnstunnel.set_listening(False, now=dns_since - 1)
        dnstunnel._coverage.clear()
        dnstunnel._persist.update(at=0.0, loaded=False)
        flowwatch._flows.clear()
        flowwatch._per_uid.clear()
        flowwatch._state["last_round"] = None
        flowwatch._restart.update(loaded=False, cookies={}, floor=None, saved=0.0)
        p = mock.patch.object(flowwatch, "_boot", lambda: (boot_id, boot))
        p.start()
        self.addCleanup(p.stop)
        dnstunnel.set_listening(True, now=dns_since)

    def _conn(self, dst=None, cookie=9):
        return dict(self._sock(300, dst or self.RUNNER)[0], cookie=cookie, data_segs_out=5, bytes_acked=500)

    def _judge(self, dst=None):
        with mock.patch.object(flowwatch, "_foreign_program", lambda pid, exe, proc="/proc": True):   # el runner
            self._commands_from(dst or self.RUNNER)
            found, learn = flowwatch.command_findings(True, (), NOW + 300)   # base aún madurando
        return [(f["sev"], f["target"]["literal"]) for f in found], learn

    def test_the_runner_of_the_ci_lab_is_medium_and_never_learned(self):
        """Arx recién instalado (el lab de la CI), con la conexión del runner ya abierta."""
        self._arx_starts(dns_since=NOW - 30)
        flowwatch.note([self._conn()], NOW - 20, listening=set())   # la conexión ya estaba en el primer muestreo
        found, learn = self._judge()
        self.assertEqual(found, [("med", False)])
        self.assertEqual(learn, [])   # de ningún paquete: medio y a la vista, nunca aprendido en silencio

    def test_a_connection_opened_while_arx_watched_dns_is_still_high(self):
        # lo de siempre, sin aflojar: abierta con el DNS a la vista y sin respuesta que la nombre → alto
        self._arx_starts(dns_since=NOW - 600)
        flowwatch.note([], NOW - 120, listening=set())   # un muestreo sin ella: se abrió después
        flowwatch.note([self._conn(C2)], NOW - 60, listening=set())
        self._commands()
        found, _ = flowwatch.command_findings(True, (), NOW + 300)
        self.assertEqual([(f["sev"], f["target"]["literal"]) for f in found], [("high", True)])

    def test_after_a_restart_of_arx_what_the_previous_one_watched_is_still_judged(self):
        """Revisión de flakes5 (1): una conexión abierta mientras el Arx de antes miraba el DNS se juzga también tras
        reiniciar (o actualizar) Arx: lo visto y los tramos vigilados se guardan."""
        self._arx_starts(dns_since=NOW - 7200)
        flowwatch.note([], NOW - 3060, listening=set())
        flowwatch.note([self._conn(C2)], NOW - 3000, listening=set())   # abierta con el DNS a la vista
        flowwatch._persist_openings(NOW - 3000)
        dnstunnel.heartbeat(NOW - 100)
        dnstunnel.persist(NOW - 100, force=True)
        self._arx_starts(dns_since=NOW - 30)                             # reinicio de Arx, mismo arranque del host
        flowwatch.note([self._conn(C2)], NOW - 20, listening=set())
        self._commands()
        found, _ = flowwatch.command_findings(True, (), NOW + 300)
        self.assertEqual([(f["sev"], f["target"]["literal"]) for f in found], [("high", True)])

    def test_each_connection_is_judged_by_what_was_watched_while_it_opened(self):
        self._arx_starts(dns_since=NOW - 7200)
        flowwatch.note([], NOW - 200, listening=set())                  # el último muestreo del Arx de antes
        flowwatch._persist_openings(NOW - 200)
        dnstunnel.heartbeat(NOW - 100)
        dnstunnel.persist(NOW - 100, force=True)
        self._arx_starts(dns_since=NOW - 30)                             # el Arx de ahora, desde NOW-30
        flowwatch.note([self._conn(C2)], NOW - 20, listening=set())     # abierta entre NOW-200 y NOW-20
        self.assertFalse(flowwatch._dns_saw_opening([9], NOW + 300))
        flowwatch.note([self._conn(C2), self._conn(C2, cookie=10)], NOW + 40, listening=set())
        self.assertTrue(flowwatch._dns_saw_opening([10], NOW + 300))   # lo abierto después, sí

    def test_one_connection_from_before_does_not_hide_the_ones_opened_after(self):
        """Revisión de flakes5 (2): basta una conexión abierta con el DNS a la vista (any, no all)."""
        self._arx_starts(dns_since=NOW - 30)
        flowwatch.note([self._conn(C2, cookie=9)], NOW - 20, listening=set())   # de antes de mirar
        flowwatch.note([self._conn(C2, cookie=9), self._conn(C2, cookie=10)], NOW + 40, listening=set())
        found = flowwatch._dns_saw_opening([9, 10], NOW + 300)
        self.assertTrue(found)
        self.assertFalse(flowwatch._dns_saw_opening([9], NOW + 300))

    def test_after_a_reboot_only_this_boot_counts(self):
        self._arx_starts(dns_since=NOW - 7200, boot_id="arranque-1")
        flowwatch.note([self._conn(C2)], NOW - 3000, listening=set())
        flowwatch._persist_openings(NOW - 3000)
        self._arx_starts(dns_since=NOW - 30, boot=NOW - 60, boot_id="arranque-2")   # el host reinició
        flowwatch.note([self._conn(C2)], NOW - 20, listening=set())    # la misma cookie es otra conexión
        self.assertFalse(flowwatch._dns_saw_opening([9], NOW + 300))


class CommandArrivalTwoAtOnce(unittest.TestCase):
    """Dos órdenes a dos programas en los mismos milisegundos: el volcado de la tanda se hizo para el primero; lo que le
    llegó al segundo justo después se lee otra vez del núcleo (lab de dnstemprano, con las dos órdenes a la vez)."""

    def setUp(self):
        reset(self)
        flowwatch._cmd.clear()
        self.addCleanup(flowwatch._cmd.clear)
        flowwatch._cmd_budget.update(t=0.0, n=0, by={})
        flowwatch._cmd_socks.update(at=-1e9, socks=None)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for name, value in (("_foreign_program", lambda pid, exe, proc="/proc": False), ("_sealed_at", lambda: None),
                            ("_unpackaged_path", lambda path, packaged=None: False)):
            p = mock.patch.object(flowwatch, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _proc(self, pid, ppid, exe, sockets=()):
        CommandArrival._proc(self, pid, ppid, exe, sockets)

    def test_the_second_one_is_not_lost_in_the_first_dump(self):
        self._proc(2001, 1, "/opt/a/client", sockets=(701,))
        self._proc(2002, 1, "/opt/b/client", sockets=(702,))
        self._proc(3001, 2001, "/bin/sh")
        self._proc(3002, 2002, "/bin/sh")
        sock = lambda ino, dst, recv: {"inode": ino, "uid": 1001, "dst": dst, "dport": 4444, "sport": 40000 + ino,
                                       "cookie": ino, "mark": None, "last_data_recv": recv, "last_data_sent": 4000}
        dumps = [[sock(701, C2, 100), sock(702, "45.9.148.96", 9900)],     # a la segunda aún no le había llegado
                 [sock(701, C2, 150), sock(702, "45.9.148.96", 40)]]
        with mock.patch.object(flowwatch, "dump_tcp", lambda **k: dumps.pop(0)):
            a = flowwatch.note_exec(3001, proc=self.root, now=NOW)
            b = flowwatch.note_exec(3002, proc=self.root, now=NOW)
        self.assertEqual((a["dst"], b["dst"]), (C2, "45.9.148.96"))
        self.assertEqual(dumps, [])                                         # una sola lectura más, la que hacía falta


class CommandArrivalFromBoot(CommandArrivalAndTheDnsThatWasSeen):
    """0.1.2 (dnstemprano): una conexión abierta al arrancar el host, antes de que arrancara el guardián, se juzga con lo
    que vio el vigía del DNS desde antes de la red (arx-dnsearly, otro proceso)."""

    BOOT = NOW - 600

    def setUp(self):
        super().setUp()
        self.early = None
        p = mock.patch.object(dnsearly, "store", lambda force=False: self.early)
        p.start()
        self.addCleanup(p.stop)

    def _watch_from_boot(self, spans=None, before=(), net_up=False, resolved=None):
        self.early = {"same_boot": True, "at": NOW + 290, "listening": True, "bound": True, "rule": True,
                      "spans": list(spans or [(self.BOOT + 4.0, NOW + 290)]), "resolved": dict(resolved or {}),
                      "before_at": None if net_up else self.BOOT + 4.5, "before": frozenset(before),
                      "net_up": net_up, "refused": 0, "error": None}

    def _host_boots(self):
        """El host acaba de arrancar: ningún guardián miraba antes (lo guardado por otra prueba es de otro arranque)."""
        from arx import config
        dnstunnel.set_listening(False, now=self.BOOT - 60)
        dnstunnel._coverage.clear()
        for name in ("dns_seen.json", "flow_openings.json"):
            try:
                os.unlink(config.state_dir() / name)
            except OSError:
                pass
        self._arx_starts(dns_since=NOW - 30, boot=self.BOOT, boot_id="arranque-3")

    def _boot_and_guard(self, cookie=9, netns=None):
        self._host_boots()
        conn = self._conn(C2, cookie=cookie)
        if netns:
            conn.update(netns=netns, ns_pid=4321)
        flowwatch.note([conn], NOW - 20, listening=set())   # ya abierta en el primer muestreo del guardián
        self._commands()
        found, _ = flowwatch.command_findings(True, (), NOW + 300)
        # (lo que sale, ¿se miraba el DNS mientras se abría?): sin «nadie la resolvió», de un paquete, nada alto
        return [(f["sev"], f["target"]["literal"]) for f in found], flowwatch._dns_saw_opening([cookie], NOW + 300)

    def test_opened_at_boot_without_dns_is_high_with_the_watch_from_boot(self):
        self._watch_from_boot()
        self.assertEqual(self._boot_and_guard(), ([("high", True)], True))

    def test_without_the_watch_from_boot_nothing_is_claimed_about_it(self):
        self.assertEqual(self._boot_and_guard(), ([], False))

    def test_an_answer_the_watch_saw_at_boot_counts_as_dns(self):
        self._watch_from_boot(resolved={C2: ("c2.example.net", time.time())})
        self.assertIs(dnstunnel.resolved(C2), True)
        self.assertEqual(self._boot_and_guard(), ([], True))   # se miraba, y alguien la resolvió

    def test_a_connection_that_already_existed_when_it_started_is_not_claimed(self):
        self._watch_from_boot(before=(9,))
        self.assertEqual(self._boot_and_guard(), ([], False))

    def test_a_pause_in_the_watch_is_not_covered(self):
        self._watch_from_boot(spans=[(self.BOOT + 4.0, self.BOOT + 100), (self.BOOT + 160, NOW + 290)])
        self.assertEqual(self._boot_and_guard(), ([], False))

    def test_started_with_the_network_already_up_claims_nothing_from_before(self):
        self._watch_from_boot(net_up=True)
        self.assertEqual(self._boot_and_guard(), ([], False))

    def test_a_connection_of_another_network_namespace_keeps_its_own_floor(self):
        self._watch_from_boot()
        self._host_boots()
        self.assertEqual(flowwatch._opened_after_floor(9, "netns:[4026532000]"), self.BOOT)
        self.assertEqual(flowwatch._opened_after_floor(9), self.BOOT + 4.5)

    def test_the_guard_alone_still_answers_when_the_watch_is_not_listening(self):
        dnstunnel.set_listening(False, now=NOW)
        self._watch_from_boot()
        self.assertIs(dnstunnel.resolved(C2, NOW + 300), False)          # el vigía escucha: nadie lo resolvió
        self.early["at"] = NOW - 3600                                     # lo suyo es viejo: ya no se sabe
        self.assertIsNone(dnstunnel.resolved(C2, NOW + 300))


class CommandArrivalRound2(CommandArrival):
    """Revisión (ronda 2): agentes de gestión de verdad (conexión que dura, destino con DNS) no dan alto; se aprenden
    por (unidad, programa, destino) mientras madura la base; la IP virtual de Azure es de la plataforma; el tope es
    por cuenta."""

    def _lasting(self):
        flowwatch._flows[("tcp", 1001, C2)] = {"uid": 1001, "dst": C2, "port": 443, "first": NOW - 7200,
                                               "seen": NOW, "c": {9: [5, 500, NOW - 7200, 0.0]}, "m": array("I"),
                                               "b": array("f")}

    def test_a_lasting_connection_to_a_resolved_name_is_medium_not_high(self):
        dnstunnel._resolved[C2] = ("ssm.eu-west-1.amazonaws.com", time.time())
        self._lasting()
        self._commands()
        found, _ = flowwatch.command_findings(False, (), NOW + 300)
        self.assertEqual([(f["sev"], f["target"]["persistent"]) for f in found], [("med", True)])

    def test_what_is_high_is_never_learned_while_maturing(self):
        # revisión (ronda 3): un webshell dentro de php-fpm (unidad de antes del sellado, programa de paquete) que
        # recibe órdenes de una IP suelta mientras la base madura se quedaba aprendido; ahora se dice siempre
        with mock.patch.object(flowwatch, "_unit_name", lambda pid, proc="/proc": "php8.2-fpm.service"):
            self._commands()   # IP sin DNS: alto
        found, learn = flowwatch.command_findings(True, (), NOW + 300, sealed_at=NOW - 86400,
                                                  packaged=lambda exe: True)
        self.assertEqual(([f["sev"] for f in found], learn), (["high"], []))

    def test_the_azure_platform_address_is_not_internet(self):
        self.assertTrue(beacon._skip("168.63.129.16", 80))
        self._commands(dst="168.63.129.16")
        self.assertEqual(dict(flowwatch._cmd), {})

    def test_the_budget_is_per_account(self):
        self._proc(2999, 1, "/tmp/.x/updater", sockets=(777,))
        flowwatch._cmd_budget.update(t=time.monotonic(), n=0, by={})
        uid = os.stat(self.root).st_uid
        flowwatch._cmd_budget["by"][uid + 1] = flowwatch.CMD_CHECKS_PER_S   # otra cuenta agotó el suyo
        self._proc(3100, 2999, "/bin/sh")
        hit = flowwatch.note_exec(3100, proc=self.root, now=NOW, socks=self._sock())
        self.assertIsNotNone(hit)
        flowwatch._cmd_budget["by"][uid] = flowwatch.CMD_CHECKS_PER_S      # la suya, agotada
        self._proc(3101, 2999, "/bin/sh")
        self.assertIsNone(flowwatch.note_exec(3101, proc=self.root, now=NOW, socks=self._sock()))


class CommandArrivalRound3(unittest.TestCase):
    """Revisión (ronda 3, p_c2cmd_r3): un C2 con dominio propio, resuelto y sin mala reputación, con conexiones cortas,
    pasado el primer día; lo nuevo se mide desde el sellado; el dueño del socket que no es de un paquete."""

    def setUp(self):
        reset(self)
        flowwatch._cmd.clear()
        self.addCleanup(flowwatch._cmd.clear)
        flowwatch._state["told_cmd"] = {}
        dnstunnel._resolved[C2] = ("cdn.c2-propio.example", time.time())

    def _case(self, first_age_h, lasting=False, unpackaged=None, learning=False, exe="/var/tmp/.cache/agent",
              packaged=False):
        flowwatch._cmd.clear()
        flowwatch._flows.clear()
        flowwatch._state["told_cmd"] = {}
        flowwatch._cmd[(33, exe, C2, 443)] = {"n": 3, "first": NOW - 600, "last": NOW, "shells": ["sh"], "cookies": [7],
                                              "unit": None, "pid": 4242, "unpackaged": unpackaged}
        if lasting:
            flowwatch._flows[("tcp", 33, C2)] = {"uid": 33, "dst": C2, "c": {7: [1, 1, NOW - 7200]}, "first": NOW - 7200,
                                                 "m": array("I"), "b": array("f")}
        with mock.patch.object(flowwatch, "_first_seen", lambda uid, dst, port, now: NOW - first_age_h * 3600):
            return flowwatch.command_findings(learning, (), NOW, sealed_at=NOW - 86400, packaged=lambda e: packaged)

    def test_an_own_domain_with_short_connections_after_a_day(self):
        found, _ = self._case(30)   # su programa: /var/tmp, de ningún paquete
        self.assertEqual([(f["sev"], f["target"]["unpackaged"]) for f in found], [("med", True)])
        self.assertEqual(self._case(30, packaged=True, exe="/usr/bin/telegraf")[0], [])   # de paquete, de antes: nada
        self.assertEqual([f["sev"] for f in self._case(2, packaged=True, exe="/usr/bin/telegraf")[0]], ["med"])
        self.assertEqual([f["sev"] for f in self._case(30, lasting=True, packaged=True, exe="/usr/bin/x")[0]], ["med"])

    def test_new_is_measured_from_the_seal_not_a_day(self):
        found, _ = self._case(23, packaged=True, exe="/usr/bin/telegraf")
        self.assertEqual([f["target"]["new"] for f in found], [True])
        self.assertEqual(self._case(25, packaged=True, exe="/usr/bin/telegraf")[0], [])   # antes del sellado

    def test_an_unpackaged_owner_is_not_learned_in_silence(self):
        found, learn = self._case(30, learning=True)
        self.assertEqual(([f["sev"] for f in found], learn), (["med"], []))

    def test_the_owner_program_or_its_script(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        proc = os.path.join(d, "proc")
        os.makedirs(os.path.join(proc, "50"))
        os.symlink("/", os.path.join(proc, "50", "cwd"))

        def argv(*a):
            with open(os.path.join(proc, "50", "cmdline"), "wb") as f:
                f.write(b"\0".join(x.encode() for x in a) + b"\0")
        pkg = {"/usr/bin/python3", "/usr/bin/telegraf", "/usr/lib/agent/run.py"}
        with mock.patch.object(flowwatch, "_unpackaged_path", lambda path, packaged=None: path not in pkg):
            argv("/usr/bin/python3", "-u", "/tmp/.x/agent.py")
            self.assertTrue(flowwatch._foreign_program(50, "/usr/bin/python3", proc))     # script de nadie
            argv("/usr/bin/python3", "-c", "import socket")
            self.assertTrue(flowwatch._foreign_program(50, "/usr/bin/python3", proc))     # código en la orden
            argv("/usr/bin/python3", "/usr/lib/agent/run.py")
            self.assertFalse(flowwatch._foreign_program(50, "/usr/bin/python3", proc))    # script de un paquete
            argv("/usr/bin/telegraf", "--config", "/etc/telegraf.conf")
            self.assertFalse(flowwatch._foreign_program(50, "/usr/bin/telegraf", proc))
            self.assertTrue(flowwatch._foreign_program(50, "/tmp/.x/kworker", proc))
        self.assertTrue(flowwatch._unpackaged_path("/usr/bin/x (deleted)"))
        self.assertTrue(flowwatch._unpackaged_path(os.path.join(d, "no-existe")))


def _user(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


if __name__ == "__main__":
    unittest.main()
