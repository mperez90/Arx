"""0.1.2 (dnstemprano): el vigía del DNS desde el arranque (arx-dnsearly.service). Su regla, lo que escucha y guarda
(tramos vigilados, respuestas, las conexiones que ya existían al empezar), lo que el guardián lee de ello, su unidad,
su autoprotección y que no carga código nuevo después de arrancar."""
import errno
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts  # noqa: E402
from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import dnsearly, dnstunnel, flowwatch, gate, selfprotect, service  # noqa: E402
from _stopped import units_stopped  # noqa: E402
import _nohost  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
C2 = "45.9.148.99"


def qname(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def query(name: str, qid=1) -> bytes:
    dns = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 50000, 53, 8 + len(dns), 0) + dns
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("10.0.0.4"),
                       socket.inet_aton("9.9.9.9")) + udp


def response(name: str, ips=(), qid=1) -> bytes:
    dns = struct.pack("!HHHHHH", qid, 0x8180, 1, len(ips), 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    for ip in ips:
        dns += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    udp = struct.pack("!HHHH", 53, 50000, 8 + len(dns), 0) + dns
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("9.9.9.9"),
                       socket.inet_aton("10.0.0.4")) + udp


def nflog(prefix: str, pkt: bytes) -> bytes:
    def attr(t, v):
        raw = struct.pack("=HH", 4 + len(v), t) + v
        return raw + b"\0" * ((-len(raw)) % 4)
    body = struct.pack("=BBH", 2, 0, 0) + attr(10, prefix.encode() + b"\0") + attr(9, pkt)
    return struct.pack("=IHHII", 16 + len(body), (4 << 8) | 0, 0, 0, 0) + body


class FakeSock:
    """Un socket de netlink sin bloqueo: lo que hay en la cola y, al vaciarse, EAGAIN."""

    def __init__(self):
        self.q: list = []
        self.closed = False

    def recv(self, n):
        if not self.q:
            raise BlockingIOError(errno.EAGAIN, "empty")
        x = self.q.pop(0)
        if isinstance(x, BaseException):
            raise x
        return x

    def close(self):
        self.closed = True


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _isolate(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")

    def restore():
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    test.addCleanup(restore)
    dnsearly._cache.update(at=float("-inf"), sig=None, data=None)
    test.addCleanup(dnsearly._cache.update, {"at": float("-inf"), "sig": None, "data": None})
    return d


# ── la regla ─────────────────────────────────────────────────────────────────
class Rules(unittest.TestCase):
    def test_queries_out_and_only_their_answers_in(self):
        text = dnsearly.rules_text("table inet arx {\n}\n")
        self.assertIn("add set inet arx dnse_rl { typeof socket cgroupv2 level 2;", text)
        self.assertIn("add set inet arx dnse_rlq { typeof socket cgroupv2 level 2;", text)
        rules = [ln for ln in text.splitlines() if ln.startswith("add rule")]
        asks = [r for r in rules if 'log prefix "arxdnseq:" group 10' in r]
        answers = [r for r in rules if 'log prefix "arxdnse:" group 10' in r]
        self.assertEqual((len(asks), len(answers), len(rules)), (2, 2, 4))
        self.assertTrue(all(r.startswith("add rule inet arx output ") and "@dnse_rlq" in r for r in asks), asks)
        self.assertTrue(all(r.startswith("add rule inet arx input ct state established ct direction reply ")
                            and "@dnse_rl " in r for r in answers), answers)
        self.assertIn("udp dport 53", asks[0])
        self.assertIn("tcp sport 53 tcp flags & psh == psh", answers[1])

    def test_without_cgroups_one_common_limit(self):
        text = dnsearly.rules_text("", cgroup_key=False)
        self.assertNotIn("dnse_rl", text)
        self.assertEqual(text.count("limit rate 100/second burst 200 packets"), 4)

    def test_idempotent_and_replaces_what_is_not_its_own(self):
        lim = "update @{s} {{ socket cgroupv2 level 2 limit rate 100/second burst 200 packets }}"
        q, a = dnsearly._logs("arxdnseq:"), dnsearly._logs("arxdnse:")      # registran en los dos grupos (el relevo)
        present = ("table inet arx {\n\tset dnse_rl {\n\t}\n\tset dnse_rlq {\n\t}\n\tchain output {\n"
                   f'\t\tudp dport 53 {lim.format(s="dnse_rlq")} {q} # handle 51\n'
                   f'\t\ttcp dport 53 tcp flags & psh == psh {lim.format(s="dnse_rlq")} {q} # handle 52\n'
                   '\t}\n\tchain input {\n'
                   f'\t\tct state established ct direction reply udp sport 53 {lim.format(s="dnse_rl")} {a} # handle 41\n'
                   f'\t\tct state established ct direction reply tcp sport 53 tcp flags & psh == psh '
                   f'{lim.format(s="dnse_rl")} {a} # handle 42\n\t}}\n}}\n')
        self.assertEqual(dnsearly.rules_text(present), "")
        one = 'log prefix "arxdnse:" group 10'
        for broken in (present.replace(f"{a} # handle 42", f"{one} # handle 42"),       # la de antes: un solo grupo
                       present.replace("ct state established ct direction reply udp", "udp")):
            text = dnsearly.rules_text(broken)
            for h in ("input handle 41", "input handle 42", "output handle 51", "output handle 52"):
                self.assertIn(f"delete rule inet arx {h}", text)
            self.assertEqual(text.count("add rule"), 4)
            self.assertEqual(text.count("group 11"), 4)

    def test_each_rule_logs_to_both_groups(self):
        self.assertEqual(dnsearly._logs("p:"), 'log prefix "p:" group 10 log prefix "p:" group 11')


# ── el proceso ───────────────────────────────────────────────────────────────
class Listening(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.clock = Clock()
        self.sock, self.changes = FakeSock(), FakeSock()
        self.ident = [(7, (41, 42))]
        self.cookies = {101, 102}
        self.net = [False]
        for obj, name, value in (
                (dnsearly, "boot_id", lambda: "arranque-1"),
                (dnsearly, "_subscribe", lambda group=dnsearly.GROUP: self.sock), (dnsearly, "_changes_socket", lambda: self.changes),
                (dnsearly, "rule_identity", lambda: self.ident[0]), (dnsearly, "tcp_cookies", lambda: self.cookies),
                (dnsearly, "network_up", lambda proc="/proc": self.net[0]), (dnsearly, "uptime", lambda proc="/proc": 4.5),
                (dnsearly.fdwait, "wait", lambda r, w=(), t=None: (r, []))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _watch(self):
        w = dnsearly.Watch(now=self.clock)
        w.bind()
        w.check_rule()
        return w

    def _saved(self):
        return dnsearly.parse(config.read_json(config.state_dir() / dnsearly.STORE, {}), boot="arranque-1")

    def test_from_before_the_network_it_records_what_already_existed(self):
        w = self._watch()
        self.assertEqual(w.spans, [[1000.0, 1000.0]])
        self.assertEqual((w.before_at, w.before, w.net_up), (1000.0, [101, 102], False))
        self.sock.q.append(nflog("arxdnseq:", query("c2.example.net")))
        self.sock.q.append(nflog("arxdnse:", response("c2.example.net", ips=(C2,))))
        self.sock.q.append(nflog("arxdnsr:", response("otro.example.org", ips=("1.2.3.4",))))   # de otro grupo
        self.clock.t = 1010.0
        w.step()
        self.assertEqual(w.resolved[C2], ("example.net", 1010.0))
        self.assertNotIn("1.2.3.4", w.resolved)
        self.assertEqual(w.spans, [[1000.0, 1010.0]])
        data = self._saved()
        self.assertTrue(data["same_boot"] and data["listening"] and data["bound"] and data["rule"])
        self.assertEqual(data["spans"], [(1000.0, 1010.0)])
        self.assertEqual((data["before_at"], data["before"], data["boot_s"]), (1000.0, frozenset({101, 102}), 4.5))
        self.assertEqual(data["resolved"][C2], ("example.net", 1010.0))

    def test_an_answer_nobody_here_asked_for_is_not_adopted(self):
        w = self._watch()
        self.sock.q.append(nflog("arxdnse:", response("wordpress.org", ips=(C2,), qid=0x1234)))   # forjada
        self.sock.q.append(nflog("arxdnseq:", query("api.example.com", qid=7)))
        self.sock.q.append(nflog("arxdnse:", response("api.example.com", ips=("198.51.100.7",), qid=8)))  # otro id
        self.sock.q.append(nflog("arxdnse:", response("api.example.com", ips=("198.51.100.6",), qid=7)))
        self.clock.t = 1004.0
        w.step()
        self.assertEqual(set(w.resolved), {"198.51.100.6"})
        self.assertEqual((w.answers, w.unasked), (1, 2))
        self.assertEqual(self._saved()["resolved"].get(C2), None)

    def test_with_the_network_already_up_nothing_is_claimed_from_before(self):
        self.net[0] = True
        w = self._watch()
        self.assertIsNone(w.before_at)
        self.assertTrue(w.net_up)

    def test_a_change_elsewhere_keeps_the_span_a_new_rule_starts_another(self):
        w = self._watch()
        self.clock.t = 1005.0
        self.changes.q.append(b"x" * 20)            # otra tabla cambió: la regla es la misma
        w.step()
        self.assertEqual(w.spans, [[1000.0, 1005.0]])
        self.clock.t = 1009.0
        self.ident[0] = (7, (41, 57))               # su regla se quitó y se puso otra: entre medias, sin mirar
        self.changes.q.append(b"x" * 20)
        w.step()
        self.assertEqual(w.spans, [[1000.0, 1005.0], [1009.0, 1009.0]])
        self.clock.t = 1012.0
        self.ident[0] = None                        # y ahora no está
        self.changes.q.append(b"x" * 20)
        w.step()
        self.assertIsNone(w.span)
        self.assertFalse(self._saved()["listening"])

    def test_dropped_messages_end_the_span_where_everything_was_read(self):
        w = self._watch()
        self.clock.t = 1003.0
        w.step()
        self.clock.t = 1006.0
        self.sock.q.append(OSError(errno.ENOBUFS, "dropped"))
        w.step()
        self.assertEqual(w.spans, [[1000.0, 1003.0], [1006.0, 1006.0]])

    def test_a_burst_of_changes_is_checked_once_and_the_span_waits_for_it(self):
        w = self._watch()
        calls = []
        real = dnsearly.rule_identity
        with mock.patch.object(dnsearly, "rule_identity", lambda: calls.append(1) or real()):
            self.clock.t = 1000.1                      # recién mirada: el cambio espera su turno
            self.changes.q.append(b"x" * 20)
            w.step()
            self.assertEqual((calls, w.pending, w.spans), ([], True, [[1000.0, 1000.0]]))
            self.clock.t = 1000.2
            self.changes.q.append(b"x" * 20)
            w.step()
            self.assertEqual((calls, w.spans), ([], [[1000.0, 1000.0]]))   # el tramo no avanza a ciegas
            self.clock.t = 1000.4
            w.step()
            self.assertEqual((calls, w.pending, w.spans), ([1], False, [[1000.0, 1000.4]]))

    def test_lost_change_notices_are_checked_against_the_rule(self):
        w = self._watch()
        self.clock.t = 1004.0
        self.changes.q.append(OSError(errno.ENOBUFS, "dropped"))
        w.step()
        self.assertEqual(w.spans, [[1000.0, 1004.0]])   # misma identidad: no se perdió nada de lo suyo

    def test_a_restart_in_the_same_boot_keeps_what_was_seen_and_when_it_started(self):
        w = self._watch()
        self.sock.q.append(nflog("arxdnseq:", query("c2.example.net")))
        self.sock.q.append(nflog("arxdnse:", response("c2.example.net", ips=(C2,))))
        self.clock.t = 1010.0
        w.step()
        w.close()
        w.persist(force=True)
        self.cookies = {999}
        self.clock.t = 1012.0
        w2 = self._watch()
        self.assertEqual((w2.before_at, w2.before), (1000.0, [101, 102]))   # lo del arranque, no lo de ahora
        self.assertIn(C2, w2.resolved)
        self.assertEqual(w2.spans, [[1000.0, 1010.0], [1012.0, 1012.0]])

    def test_another_boot_keeps_the_answers_but_not_the_spans(self):
        w = self._watch()
        self.sock.q.append(nflog("arxdnseq:", query("c2.example.net")))
        self.sock.q.append(nflog("arxdnse:", response("c2.example.net", ips=(C2,))))
        w.step()
        w.persist(force=True)
        raw = config.read_json(config.state_dir() / dnsearly.STORE, {})
        other = dnsearly.parse(raw, boot="arranque-2")
        self.assertEqual((other["spans"], other["before_at"], other["listening"]), ([], None, False))
        self.assertIn(C2, other["resolved"])

    def test_without_its_group_it_says_why_and_keeps_trying(self):
        def busy(group=dnsearly.GROUP):
            raise OSError(errno.EPERM, "Operation not permitted")
        with mock.patch.object(dnsearly, "_subscribe", busy), mock.patch.object(dnsearly.time, "sleep", lambda s: None):
            w = dnsearly.Watch(now=self.clock)
            w.step()
        data = self._saved()
        self.assertFalse(data["bound"])
        self.assertIn("EPERM" if "EPERM" in data["error"] else "not permitted", data["error"])
        self.assertEqual(w.retry_at, 1000.0 + dnsearly.RETRY_S)

    def test_a_refused_stop_is_counted_for_the_guard(self):
        w = self._watch()
        with mock.patch("sys.stdout"):
            w.refused_stop({"kind": "self_tamper"})
        self.assertEqual(self._saved()["refused"], 1)

    def test_new_code_restarts_only_while_the_guard_watches_dns(self):
        w = self._watch()
        w.code = "antes"
        self.clock.t += dnsearly.CODE_EVERY_S
        with mock.patch.object(dnsearly, "guard_watching", lambda now=None: False):
            self.assertFalse(w.new_code())
        self.clock.t += dnsearly.CODE_EVERY_S
        with mock.patch.object(dnsearly, "guard_watching", lambda now=None: True):
            self.assertTrue(w.new_code())

    def test_new_code_waits_for_the_guard_but_not_for_ever(self):
        w = self._watch()
        w.code = "antes"
        with mock.patch.object(dnsearly, "guard_watching", lambda now=None: False):
            self.clock.t += dnsearly.CODE_EVERY_S
            self.assertFalse(w.new_code())
            self.assertEqual(self._saved_after(w)["new_code_since"], self.clock.t)
            self.clock.t += dnsearly.NEW_CODE_MAX_S
            self.assertTrue(w.new_code())
        self.assertEqual(w.restart, "code-late")

    def test_new_python_is_new_code(self):
        before = dnsearly.code_id()
        with tempfile.TemporaryDirectory() as d:
            for name in ("python3.12", "python3.13"):
                open(os.path.join(d, name), "w").close()
            ids = []
            for name in ("python3.12", "python3.13"):
                with mock.patch.object(dnsearly.sys, "executable", os.path.join(d, name)):
                    ids.append(dnsearly.code_id())
        self.assertEqual(len({before, *ids}), 3)

    def test_new_code_waits_for_the_packages(self):
        w = self._watch()
        w.code = "antes"
        with mock.patch.object(dnsearly, "guard_watching", lambda now=None: True), \
                mock.patch.object(dnsearly, "_packages_moving", lambda: self.moving):
            for self.moving, want in ((True, False), (False, True)):
                self.clock.t += dnsearly.CODE_EVERY_S
                self.assertEqual(w.new_code(), want, self.moving)

    def _saved_after(self, w):
        w.persist(force=True)
        return self._saved()

    def test_the_guard_watches_dns_if_its_span_is_recent(self):
        path = config.state_dir() / "dns_seen.json"
        config.write_json(path, {"resolved": {}, "coverage": [[900.0, 995.0]]})
        self.assertTrue(dnsearly.guard_watching(1000.0))
        self.assertFalse(dnsearly.guard_watching(1100.0))


# ── lo que lee el guardián ───────────────────────────────────────────────────
class GuardSide(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.early = None
        p = mock.patch.object(dnsearly, "store", lambda force=False: self.early)
        p.start()
        self.addCleanup(p.stop)
        dnstunnel._coverage.clear()
        dnstunnel._resolved.clear()
        dnstunnel._state["listening"] = False
        self.addCleanup(dnstunnel._coverage.clear)
        self.addCleanup(dnstunnel._state.update, {"listening": False})

    def _early(self, spans, at=1000.0, listening=True, resolved=None):
        self.early = {"same_boot": True, "at": at, "listening": listening, "spans": spans, "resolved": resolved or {},
                      "before_at": None, "before": frozenset(), "refused": 0}

    def test_spans_are_joined_where_they_overlap(self):
        self.assertTrue(dnstunnel.covers([(0, 10), (5, 20)], 2, 18))
        self.assertFalse(dnstunnel.covers([(0, 10), (11, 20)], 2, 18))
        self.assertTrue(dnstunnel.covers([(0, 10), (10, 20)], 2, 18))

    def test_the_guard_and_the_watch_from_boot_together(self):
        self._early([(100.0, 520.0)])
        dnstunnel._coverage.append([500.0, 900.0])
        self.assertTrue(dnstunnel.watched(150.0, 880.0, now=1000.0))
        self.assertFalse(dnstunnel.watched(50.0, 880.0, now=1000.0))   # antes de que nadie escuchara
        self._early([(100.0, 480.0)])                                     # un hueco entre los dos
        self.assertFalse(dnstunnel.watched(150.0, 880.0, now=1000.0))

    def test_a_watch_from_another_boot_or_stale_says_nothing(self):
        self._early([(100.0, 520.0)], at=1000.0)
        self.assertIs(dnstunnel.resolved(C2, now=1010.0), False)
        self.assertIsNone(dnstunnel.resolved(C2, now=1000.0 + dnsearly.LIVE_S + 1))
        self.early = None
        self.assertIsNone(dnstunnel.resolved(C2, now=1010.0))

    def test_the_watch_from_boot_also_names_a_domain(self):
        self._early([(100.0, 520.0)], resolved={C2: ("example.net", 990.0)})
        self.assertEqual(dnstunnel.domain_of(C2, now=1000.0), "example.net")

    def test_dropped_guard_messages_cut_its_own_span(self):
        dnstunnel._state["listening"] = True
        dnstunnel._coverage.append([100.0, 200.0])
        dnstunnel.coverage_break(150.0, now=210.0)
        self.assertEqual(dnstunnel._coverage, [[100.0, 150.0], [210.0, 210.0]])
        dnstunnel.coverage_break(None, now=220.0)                          # sin saber hasta dónde, ese tramo no cuenta
        self.assertEqual(dnstunnel._coverage, [[100.0, 150.0], [220.0, 220.0]])


class StoreFile(unittest.TestCase):
    def setUp(self):
        _isolate(self)

    def test_types_are_checked_and_spans_belong_to_this_boot(self):
        raw = {"v": 1, "boot": "b1", "at": 5.0, "listening": True, "coverage": [[1, 2], ["x", 3], [4, 3]],
               "resolved": {C2: ["example.net", 4.0], "no-es-ip": ["x", 1.0], "::ffff:1.2.3.4": ["y", 1.0]},
               "before_at": 1.5, "before": [1, "2", 3]}
        got = dnsearly.parse(raw, boot="b1")
        self.assertEqual(got["spans"], [(1.0, 2.0)])
        self.assertEqual(set(got["resolved"]), {C2})
        self.assertEqual(got["before"], frozenset({1, 3}))
        self.assertIsNone(dnsearly.parse({**raw, "v": 2}, boot="b1"))

    def test_nothing_from_the_future_is_believed(self):
        raw = {"v": 1, "boot": "b1", "at": 100.0, "listening": True, "coverage": [[10.0, 90.0], [95.0, 5000.0]],
               "resolved": {C2: ["example.net", 99.0], "1.2.3.4": ["x", 4000.0]}, "before_at": 50.0, "before": []}
        got = dnsearly.parse(raw, boot="b1", now=200.0)
        self.assertEqual((got["spans"], set(got["resolved"]), got["listening"]), ([(10.0, 90.0)], {C2}, True))
        late = dnsearly.parse({**raw, "at": 9999.0}, boot="b1", now=200.0)   # escrito «en el futuro»
        self.assertEqual((late["spans"], late["listening"], late["before_at"]), ([], False, None))
        with mock.patch.object(dnsearly, "store", lambda force=False: {"resolved": {C2: ("example.net", 500.0)}}):
            self.assertIsNone(dnsearly.resolved_at(C2, now=200.0))
            self.assertEqual(dnsearly.resolved_at(C2, now=600.0), 500.0)

    def test_store_reads_from_the_state_and_follows_changes(self):
        with mock.patch.object(dnsearly, "boot_id", lambda: "b1"):
            config.write_json(config.state_dir() / dnsearly.STORE, {"v": 1, "boot": "b1", "at": 5.0, "coverage": [],
                                                                     "resolved": {}, "answers": 1})
            self.assertEqual(dnsearly.store(force=True)["answers"], 1)
            time.sleep(0.01)
            config.write_json(config.state_dir() / dnsearly.STORE, {"v": 1, "boot": "b1", "at": 6.0, "coverage": [],
                                                                     "resolved": {}, "answers": 22})
            self.assertEqual(dnsearly.store(force=True)["answers"], 22)


# ── el apagado, sin procesos ─────────────────────────────────────────────────
class ShutdownCheck(unittest.TestCase):
    """El vigía decide como el guardián (selfprotect.shutting_down, por el socket de systemd, sin procesos); si no se
    pudo leer, le vale lo que diga el gate, que lo comprueba él mismo."""

    def test_it_follows_the_guard_check(self):
        for verdict in (True, False):
            with mock.patch.object(selfprotect, "shutting_down", lambda v=verdict: v):
                self.assertIs(dnsearly.shutting_down(), verdict)

    def test_without_an_answer_it_asks_the_gate(self):
        with mock.patch.object(selfprotect, "shutting_down", lambda: None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"shutdown": True}):
            self.assertTrue(dnsearly.shutting_down())
        with mock.patch.object(selfprotect, "shutting_down", lambda: None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
            self.assertIsNone(dnsearly.shutting_down())


# ── la autoprotección ────────────────────────────────────────────────────────
class Protection(unittest.TestCase):
    def setUp(self):
        self.d = _isolate(self)

    def test_its_stop_follows_the_same_policy_and_turning_protection_on_needs_no_restart(self):
        pol = selfprotect.StopPolicy({}, shutdown=lambda: False, live_settings=True)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
            self.assertEqual(pol.decide(), "off")
            config.save_config({"protect": {"enabled": True}})
            self.assertIsNone(pol.decide())                                   # puesta después de arrancar: cuenta
        pol = selfprotect.StopPolicy({}, shutdown=lambda: True, live_settings=True)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
            self.assertEqual(pol.decide(), "shutdown")

    def test_the_guard_policy_keeps_the_settings_it_started_with(self):
        config.save_config({"protect": {"enabled": True}})
        pol = selfprotect.StopPolicy({}, shutdown=lambda: False)
        self.assertEqual(pol.decide(), "off")

    def test_the_kernel_protects_it_like_the_guard(self):
        root = os.path.join(self.d, "cg")
        for unit, pids in (("arx.service", "100\n"), ("arx-gate.service", "200\n"), ("arx-dnsearly.service", "300\n")):
            os.makedirs(os.path.join(root, unit))
            with open(os.path.join(root, unit, "cgroup.procs"), "w") as f:
                f.write(pids)
            open(os.path.join(root, unit, "cgroup.kill"), "w").close()
            with open(os.path.join(root, unit, "cgroup.stat"), "w") as f:
                f.write("nr_descendants 0\n")
        # su propio papel: protegido como el guardián, sin poder sobre los demás procesos de Arx. Quién es: el MainPID
        # de systemd y lo que desciende de él (no el cgroup), como el guardián y el gate
        mains = {"arx.service": 100, "arx-gate.service": 200, "arx-dnsearly.service": 300}
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: mains.get(unit)), \
                mock.patch.object(selfprotect, "_children", lambda pid: []):
            self.assertEqual(selfprotect.arx_procs(root), {100: 1, 200: 2, 300: 3})
        roles = selfprotect._arx_cgfiles(root)
        ino = os.stat(os.path.join(root, "arx-dnsearly.service", "cgroup.kill")).st_ino
        self.assertEqual(roles[ino], 3)
        self.assertIn(("arx-dnsearly.service", root, os.stat(os.path.join(root, "arx-dnsearly.service")).st_ino),
                      selfprotect._cgfiles_key(root))

    def test_its_drop_in_comes_and_goes_with_the_guards(self):
        unit = os.path.join(self.d, "arx-dnsearly.service")
        mine = os.path.join(self.d, "arx.service.d", "50-arx-protect.conf")
        dns = os.path.join(self.d, "arx-dnsearly.service.d", "50-arx-protect.conf")
        # el barrido mira además el equipo (unidades, montajes, el gate): aquí solo cuentan los drop-ins
        quiet = [mock.patch.object(selfprotect, name, lambda *a, **k: []) for name in (
            "gate_restart_findings", "gate_health_findings", "relay_findings", "cg_mount_findings",
            "cg_options_findings", "cg_tree_findings", "self_identity_findings", "unit_cuts", "keep_units")]
        quiet += [mock.patch.object(selfprotect, "guardian_hold_sets", lambda st: None),
                  mock.patch.object(accounts, "untaken_findings", lambda: []),
                  mock.patch.object(selfprotect, "DROPIN_GATE",
                                    os.path.join(self.d, "arx-gate.service.d", "50-arx-protect.conf")),
                  mock.patch.object(gate, "UNIT_PATH", os.path.join(self.d, "arx-gate.service"))]
        for p in quiet:
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(selfprotect, "DROPIN", mine), mock.patch.object(selfprotect, "DROPIN_DNS", dns), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(dnsearly, "UNIT_PATH", unit), \
                mock.patch.dict(selfprotect._dropin_doubt, clear=True):
            self.assertTrue(selfprotect.write_dropin())
            self.assertFalse(os.path.exists(dns))                             # sin su unidad, no
            open(unit, "w").close()
            self.assertTrue(selfprotect.write_dropin())
            self.assertIn("RefuseManualStop=yes", open(dns).read())
            self.assertIn("arx-dnsearly", open(dns).read())
            os.unlink(dns)
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
                out = selfprotect.keep_dropin({"protect": {"enabled": True}})
            self.assertTrue(os.path.exists(dns))                              # vuelve, y se avisa
            self.assertEqual([f["kind"] for f in out], ["self_tamper"])
            self.assertTrue(service._own_dropin(dns))
            self.assertTrue(selfprotect.remove_dropin())
            self.assertFalse(os.path.exists(dns) or os.path.exists(mine))

    def test_what_the_watch_writes_while_the_guard_looks_is_not_silence(self):
        unit = os.path.join(self.d, "unit")
        open(unit, "w").close()
        dnsearly._told["refused"] = None
        self.addCleanup(dnsearly._told.update, {"refused": None})
        clock = [1000.0]

        def store():
            clock[0] += 0.5                                   # el vigía escribe después de que el guardián mire la hora
            return {"same_boot": True, "at": clock[0], "refused": 0}
        with mock.patch.object(dnsearly, "UNIT_PATH", unit), mock.patch.object(dnsearly, "store", store), \
                mock.patch.object(dnsearly, "heal_failed", lambda now: None), \
                mock.patch.object(dnsearly.time, "time", lambda: clock[0]), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
            self.assertEqual(dnsearly.findings(), [])

    def test_the_guard_reports_refused_stops_and_a_silent_watch(self):
        unit = os.path.join(self.d, "unit")
        open(unit, "w").close()
        dnsearly._told["refused"] = None
        self.addCleanup(dnsearly._told.update, {"refused": None})
        now = time.time()
        data = {"same_boot": True, "at": now - 5, "refused": 0}
        with mock.patch.object(dnsearly, "UNIT_PATH", unit), mock.patch.object(dnsearly, "store", lambda: data), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
            self.assertEqual(dnsearly.findings(now), [])
            data["refused"] = 2
            out = dnsearly.findings(now)
            self.assertEqual([(f["kind"], f["sev"]) for f in out], [("self_tamper", "high")])
            self.assertEqual(dnsearly.findings(now), [])                      # una vez
            data["at"] = now - dnsearly.DOWN_S - 1
            out = dnsearly.findings(now)
            self.assertEqual([(f["kind"], f["sev"]) for f in out], [("self_tamper", "high")])
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unlocked_until": now + 60}):
                self.assertEqual(dnsearly.findings(now), [])                  # la ventana de una cuenta
        with mock.patch.object(dnsearly, "UNIT_PATH", os.path.join(self.d, "no")):
            self.assertEqual(dnsearly.findings(now), [])                      # sin su unidad, nada


# ── la unidad y su instalación ───────────────────────────────────────────────
class Unit(unittest.TestCase):
    def test_before_the_network_hardened_and_without_a_network_of_its_own(self):
        text = dnsearly.unit_text("/usr/bin/env python3 /usr/lib/arx/arx.pyz")
        for line in ("DefaultDependencies=no", "Before=network-pre.target cloud-init-local.service arx.service "
                     "shutdown.target", "Wants=network-pre.target", "Conflicts=shutdown.target", "Type=notify",
                     "ExecStart=/usr/bin/env python3 /usr/lib/arx/arx.pyz service dns-watch", "Restart=always",
                     "ProtectSystem=strict", "ReadWritePaths=/var/lib/arx", "ProtectHome=yes", "NoNewPrivileges=yes",
                     "RestrictAddressFamilies=AF_NETLINK AF_UNIX", "IPAddressDeny=any",
                     "CapabilityBoundingSet=CAP_NET_ADMIN", "WantedBy=sysinit.target"):
            self.assertIn(line + "\n", text)
        self.assertNotIn("AF_INET", text)

    def test_an_upgrade_refreshes_it_like_the_other_units(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        exe = "/usr/bin/env python3 /usr/lib/arx/arx.pyz"
        paths = {"UNIT_PATH": os.path.join(d, "arx.service")}
        with open(paths["UNIT_PATH"], "w") as f:
            f.write(service.unit_text(exe))
        old = os.path.join(d, "arx-dnsearly.service")
        with open(old, "w") as f:
            f.write("[Unit]\nDescription=old\n")
        with mock.patch.object(service, "UNIT_PATH", paths["UNIT_PATH"]), \
                mock.patch.object(dnsearly, "UNIT_PATH", old), mock.patch("sys.stdout"):
            texts = service._units_to_refresh({**{p: "-" for p in service._units()},     # las demás, de antes
                                               **{p: service._sha(p) for p in (old, *paths.values())}})
        new = service.isolated(exe)      # -I -S, como las demás
        self.assertEqual(texts, {old: dnsearly.unit_text(new), paths["UNIT_PATH"]: service.unit_text(new)})

    def test_install_writes_seals_puts_its_rule_and_starts_it(self):
        d = _isolate(self)
        unit = os.path.join(d, "arx-dnsearly.service")
        calls, sealed = [], []
        with mock.patch.object(dnsearly, "UNIT_PATH", unit), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_seal_extra", lambda paths, add: sealed.append((tuple(paths), add))), \
                mock.patch.object(service, "systemctl", lambda *a, **k: calls.append(a)), \
                mock.patch.object(dnsearly, "ensure_rules", lambda: calls.append(("rule",)) or True):
            self.assertTrue(dnsearly.install_unit("/usr/bin/arx"))
        self.assertIn("ExecStart=/usr/bin/arx service dns-watch", open(unit).read())
        self.assertEqual(sealed, [((unit,), True)])
        self.assertEqual(calls, [("rule",), ("daemon-reload",), ("enable", "--now", "arx-dnsearly.service")])

    def test_uninstall_stops_it_with_the_guard_while_the_gate_still_answers(self):
        _nohost.own_root(self)
        d = _isolate(self)
        calls = []
        dirs = (os.path.join(d, "arx.service.d"), os.path.join(d, "arx-dnsearly.service.d"))
        for x in dirs:
            os.makedirs(x)
        config.write_json(config.state_dir() / dnsearly.STORE, {"v": 1})
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(d, "planned")), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "DROPIN_DIRS", dirs), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: True), \
                mock.patch.object(service, "systemctl", lambda *a, **k: calls.append(a)), \
                units_stopped(), \
                mock.patch.object(service, "_units", lambda: ()), \
                mock.patch.object(service, "DNSEARLY_UNIT_PATH", os.path.join(d, "u")), \
                mock.patch.object(service.maintenance, "stop_all", lambda: None), \
                mock.patch.object(runcmd, "tool", lambda c: None), \
                mock.patch("sys.stdout"):
            from arx.modules import gate as g, profile, response, sensors
            with mock.patch.object(g, "UNIT_PATH", os.path.join(d, "g")), \
                    mock.patch.object(profile, "release_all", lambda: None), \
                    mock.patch.object(response, "release_all_confinements", lambda: 0), \
                    mock.patch.object(sensors, "remove_audit_rules_file", lambda: None):
                service.uninstall()
        stops = [c for c in calls if c[:2] == ("disable", "--now")]
        self.assertIn("arx-dnsearly", stops[0])
        self.assertIn("arx", stops[0])
        self.assertEqual(stops[1][2:], ("arx-gate",))
        # nada queda: ni sus directorios de drop-ins vacíos ni lo que vio el vigía (una instalación posterior no lo adopta)
        self.assertFalse(any(os.path.exists(x) for x in dirs))
        self.assertFalse((config.state_dir() / dnsearly.STORE).exists())

    def test_the_drop_in_directory_is_watched_like_the_guards(self):
        self.assertIn("/etc/systemd/system/arx-dnsearly.service.d", service.DROPIN_DIRS)
        self.assertEqual(service.DNSEARLY_UNIT_PATH, dnsearly.UNIT_PATH)

    def test_the_cli_runs_it(self):
        from arx import cli
        args = cli.build_parser().parse_args(["service", "dns-watch"])
        self.assertEqual(args.saction, "dns-watch")
        with mock.patch.object(dnsearly, "run_service", lambda cfg=None: 7):
            self.assertEqual(service.run("dns-watch"), 7)

    def test_packages_clean_it_up(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        for name in ("packaging/build-deb.sh", "packaging/build-rpm.sh"):
            text = open(os.path.join(root, name)).read()
            self.assertIn("systemctl disable --now arx arx-dnsearly arx-gate arx-firewall", text, name)
            self.assertIn("/etc/systemd/system/arx-dnsearly.service", text, name)
        for hook in ("post-refresh", "remove"):
            path = os.path.join(root, "snap", "hooks", hook)
            self.assertTrue(os.access(path, os.X_OK), hook)
        self.assertIn("service refresh-maintenance", open(os.path.join(root, "snap", "hooks", "post-refresh")).read())
        self.assertIn("service uninstall", open(os.path.join(root, "snap", "hooks", "remove")).read())


# ── sin procesos y sin código cargado después ────────────────────────────────
class WhileItLoads(unittest.TestCase):
    """Un host lento tarda en compilar el código del vigía: el arranque del host no lo espera más de READY_BY_S, y
    systemd no lo corta a medias."""

    def setUp(self):
        self.said = []
        for patch in (mock.patch.object(dnsearly, "_tell_systemd", self.said.append),
                      mock.patch.dict(dnsearly._loading, {"told": False})):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_quick_start_says_nothing_until_it_listens(self):
        with mock.patch.object(dnsearly, "_age_s", lambda: 1.0):
            dnsearly._preload()
        self.assertEqual(self.said, [])

    def test_a_slow_one_is_ready_once_and_keeps_its_watchdog(self):
        ages = iter([2.0, dnsearly.READY_BY_S])
        with mock.patch.object(dnsearly, "_age_s", lambda: next(ages)):
            for _ in range(4):
                dnsearly._loading_step()
        self.assertEqual(self.said, ["READY=1", "WATCHDOG=1", "WATCHDOG=1"])

    def test_the_limit_of_the_unit_leaves_room_for_it(self):
        text = dnsearly.unit_text("/usr/bin/arx")
        limit = int(text.partition("TimeoutStartSec=")[2].split()[0])
        self.assertGreaterEqual(limit, 4 * dnsearly.READY_BY_S)

    @unittest.skipUnless(sys.platform.startswith("linux"), "/proc")
    def test_its_age_counts_from_its_birth(self):
        out = subprocess.run([sys.executable, "-c", "import sys,time; sys.path.insert(0, sys.argv[1]); time.sleep(0.5)\n"
                              "from arx.modules import dnsearly; print(dnsearly._age_s())",
                              os.path.dirname(os.path.dirname(os.path.abspath(config.__file__)))],
                             capture_output=True, text=True, timeout=60)
        self.assertGreaterEqual(float(out.stdout), 0.5)


class TheWordToSystemd(unittest.TestCase):
    def test_it_reaches_the_socket_and_never_raises(self):
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(path)
            s.settimeout(5)
            with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
                dnsearly._tell_systemd("READY=1")
            self.assertEqual(s.recv(64), b"READY=1")
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": os.path.join(d, "nobody")}):
            dnsearly._tell_systemd("READY=1")
        with mock.patch.dict(os.environ):
            os.environ.pop("NOTIFY_SOCKET", None)
            dnsearly._tell_systemd("READY=1")


class NoProcesses(unittest.TestCase):
    def test_the_python_barrier_says_who_tried(self):
        code = textwrap.dedent("""
            import os, subprocess, sys
            sys.path.insert(0, sys.argv[1])
            os.environ["ARX_LANG"] = "en"
            from arx.modules import gate
            gate._forbid_processes(label="DNS watch")
            try:
                subprocess.run(["true"])
            except PermissionError as e:
                print("refused:", e)
        """)
        r = subprocess.run([sys.executable, "-c", code, SRC], capture_output=True, text=True, timeout=60)
        self.assertIn("DNS watch: ", r.stdout)
        self.assertIn("it never runs processes", r.stdout)
        self.assertIn("refused: [Errno 1] this Arx process never runs processes", r.stdout)

    def test_after_starting_it_loads_no_more_arx_code(self):
        """Una actualización cambia el código instalado bajo el proceso vivo: todo lo que usa el bucle (escuchar,
        guardar, decidir una parada, ver si hay código nuevo) ya está cargado antes de empezar."""
        code = textwrap.dedent("""
            import errno, os, sys
            sys.path.insert(0, sys.argv[1])
            d = sys.argv[3]
            os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
            os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
            os.environ["ARX_LANG"] = "es"
            from arx.modules import dnsearly
            dnsearly._preload()
            class Block:
                def find_spec(self, name, path=None, target=None):
                    if name == "arx" or name.startswith("arx."):
                        raise ImportError("late import: " + name)
                    return None
            sys.meta_path.insert(0, Block())
            from arx.modules import selfprotect
            class S:
                def __init__(self, q): self.q = q
                def recv(self, n):
                    if not self.q: raise BlockingIOError(errno.EAGAIN, "x")
                    x = self.q.pop(0)
                    if isinstance(x, BaseException): raise x
                    return x
                def close(self): pass
            sock = S([bytes.fromhex(sys.argv[2]), OSError(errno.ENOBUFS, "x")])
            dnsearly._subscribe = lambda group=dnsearly.GROUP: sock
            dnsearly._changes_socket = lambda: S([b"x" * 20])
            dnsearly.rule_identity = lambda: (1, (2, 3))
            dnsearly.tcp_cookies = lambda: {5}
            dnsearly.network_up = lambda proc="/proc": False
            dnsearly.fdwait.wait = lambda r, w=(), t=None: (r, [])
            dnsearly._dbus_call = lambda *a, **k: None
            selfprotect.ask_gate = lambda req, **k: {}
            w = dnsearly.Watch()
            w.bind(); w.check_rule()
            for _ in range(3):
                w.step()
            w.persist(force=True)
            w.refused_stop({})
            w.code_at = float("-inf"); w.code = "x"
            w.new_code()
            pol = selfprotect.StopPolicy({"protect": {"enabled": True}}, record=w.refused_stop,
                                         shutdown=dnsearly.shutting_down, live_settings=True)
            print("decide:", pol.decide())
            pol.on_term(15, None)
            print("answers:", w.answers)
        """)
        pkt = (nflog("arxdnseq:", query("c2.example.net")) + nflog("arxdnse:", response("c2.example.net", ips=(C2,)))).hex()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        r = subprocess.run([sys.executable, "-c", code, SRC, pkt, d], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("decide: None", r.stdout)
        self.assertIn("answers: 1", r.stdout)


class Cookies(unittest.TestCase):
    def test_sock_diag_cookies_are_numbers(self):
        body = flowwatch._MSG.pack(2, 1, 0, 0, struct.pack("!H", 40000), struct.pack("!H", 443),
                                   socket.inet_aton("10.0.0.4") + b"\0" * 12, socket.inet_aton(C2) + b"\0" * 12, 0,
                                   struct.pack("<Q", 0x1122334455), 0, 0, 0, 1001, 777)
        msg = struct.pack("=IHHII", 16 + len(body), flowwatch.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + body
        socks, _done = flowwatch.parse_dump(msg)
        self.assertEqual(socks[0]["cookie"], 0x1122334455)

    def test_the_dump_asks_for_the_states_it_is_given(self):
        req = flowwatch._request(socket.AF_INET, states=dnsearly.TCP_STATES_BUT_LISTEN)
        states = struct.unpack_from("=I", req, 16 + 4)[0]
        self.assertFalse(states & (1 << 10))                                  # nada en escucha
        self.assertTrue(states & (1 << 1) and states & (1 << 2))              # establecidas y abriéndose
        self.assertEqual(struct.unpack_from("=I", flowwatch._request(socket.AF_INET), 16 + 4)[0], 1 << 1)


class NetworkUp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "net"))

    def _write(self, route, route6):
        with open(os.path.join(self.d, "net", "route"), "w") as f:
            f.write("Iface\tDestination\tGateway\n" + route)
        with open(os.path.join(self.d, "net", "ipv6_route"), "w") as f:
            f.write(route6)

    def test_only_loopback_and_link_local_is_no_network(self):
        ll = ("fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
              "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
              "00000000000000000000000000000001 80 00000000000000000000000000000000 00 "
              "00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo\n")
        self._write("lo\t0000007F\t00000000\n", ll)
        self.assertFalse(dnsearly.network_up(self.d))
        self._write("eth0\t00000000\t0101A8C0\n", ll)
        self.assertTrue(dnsearly.network_up(self.d))
        glob6 = ("20010db8000000000000000000000000 40 00000000000000000000000000000000 00 "
                 "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n")
        self._write("", ll + glob6)
        self.assertTrue(dnsearly.network_up(self.d))


if __name__ == "__main__":
    unittest.main()
