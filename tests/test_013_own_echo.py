"""Los cebos con eco que llevan un nombre del dominio del cliente: el nombre, la comprobación, lo que oye el testigo y lo
que llega al servidor. El testigo es de verdad, en 127.0.0.1; solo la respuesta del DNS es de la prueba."""
import os

os.environ["ARX_LANG"] = "es"
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
import test_0112_canarios_echo as te  # noqa: E402
from _nohost import no_installed_arx  # noqa: E402
from arx import cli, config  # noqa: E402
from arx.modules import canaries, canaryecho as ce, canaryops, gatesign, ownecho, witness  # noqa: E402
from arx.modules import witness_echo as we  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

OWN = "echo.example.com"


def free_ports(n):
    socks = [socket.create_server(("127.0.0.1", 0)) for _ in range(n)]
    try:
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def until(ok, wait=8.0):
    end = time.monotonic() + wait
    while not (r := ok()) and time.monotonic() < end:
        time.sleep(0.02)
    return r


class Own(te.Base):
    def setUp(self):
        super().setUp()
        no_installed_arx(self)
        self.base = Path(self.tmp) / "w"
        self.pin = ws.ensure_cert(self.base)
        self.w = ws.Witness(self.base, notify_fn=lambda t: None, quiet=True)
        srv = ws.Server(("127.0.0.1", 0), ws.make_context(self.base), self.w)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        srv.daemon_threads = False
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.url = f"https://127.0.0.1:{srv.server_address[1]}"
        r = witness.pair(self.url, self.pin, ws.new_code(self.base))
        self.assertTrue(r["ok"], r)
        self.aid = r["agent"]
        self.ports = dict(zip(ownecho.PORTS, free_ports(6)))
        self.w._echo = None
        self.echo_ = we.of(self.w, "127.0.0.1")
        self.addCleanup(self.echo_.close)
        self.switch(True)
        disk = config.load_config_disk() or {}
        self.cfg = {**disk, **self.cfg, "canaries": {**self.cfg["canaries"], "own_zone": OWN}}
        config.save_config(self.cfg)
        self.dns = ["127.0.0.1"]
        for p in (mock.patch.object(ownecho, "resolve", side_effect=lambda name: list(self.dns)),
                  mock.patch.object(ce, "_get", side_effect=OSError("offline")),    # el relevo, solo el de la prueba
                  mock.patch.object(ce, "_post", side_effect=OSError("offline"))):
            p.start()
            self.addCleanup(p.stop)

    def switch(self, on, **ports):
        self.ports.update(ports)
        config.write_json(self.base / we.CONF, {"on": on, "ports": self.ports, "rev": str(time.time())})
        self.echo_.retry_at = 0
        self.echo_.tick()

    def homes(self, n):
        out = []
        for i in range(n):
            h = os.path.join(self.tmp, "home", f"u{i}")
            os.makedirs(h, exist_ok=True)
            out.append(h)
        return out

    def baits(self):
        """{tipo: (registro, nombre, texto)} de los cebos plantados."""
        out = {}
        for c in self.echo_canaries():
            with open(c["path"]) as f:
                text = f.read()
            m = re.search(r"[a-z0-9]+-[a-z2-7]{12}\." + re.escape(OWN), text)
            out[c["echo"]["kind"]] = (c, m and m.group(0), text)
        return out

    def call(self, svc, name=None, data=b"", sni=True, verify=False):
        """Lo que contesta el puerto del testigo a un programa que llama con ese nombre."""
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", self.ports[svc]), timeout=8) as raw:
            s = raw
            if sni:
                if svc == "pg":
                    raw.sendall(struct.pack("!ii", 8, ownecho.PG_SSL))
                    self.assertEqual(raw.recv(1), b"S")
                s = ctx.wrap_socket(raw, server_hostname=name)
            with s:
                s.sendall(data)
                got = b""
                with contextlib.suppress(OSError):
                    while chunk := s.recv(4096):
                        got += chunk
                return got

    def get(self, svc, name, ua="curl/8.5.0", **kw):
        return self.call(svc, name, f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: {ua}\r\n\r\n".encode(), **kw)

    def rows(self):
        return self.echo_.state[self.aid]["hits"]

    def heard(self, n=1):
        until(lambda: sum(h["n"] for h in self.rows()) >= n and not self.echo_.calls)
        self.assertEqual(sum(h["n"] for h in self.rows()), n)

    def own(self):
        return ce.load()["own"]


class Names(unittest.TestCase):
    def test_a_label_is_ordinary_stable_and_its_digest_is_all_the_witness_keeps(self):
        a = ownecho.own_label("env", "ab" * 8)
        self.assertRegex(a, r"^db-[a-z2-7]{12}$")
        self.assertTrue(we._LABEL.fullmatch(a))
        self.assertEqual(a, ownecho.own_label("env", "ab" * 8))
        self.assertNotEqual(a[3:], ownecho.own_label("s3", "ab" * 7 + "ac")[3:])
        self.assertNotIn("abab", a)
        self.assertEqual(ownecho.tid_for(a.upper()), ownecho.tid_for(a))
        for kind in ownecho.SERVICES:
            self.assertTrue(we._LABEL.fullmatch(ownecho.own_label(kind, "00" * 8)), kind)

    def test_ports_of_the_command(self):
        self.assertEqual(we.parse_ports(["es=9201", "git=off"]), {"es": 9201, "git": None})
        self.assertEqual(we.parse_ports([]), {})
        for bad in ("es=80", "es=70000", "ftp=2100", "es", "es=", "es=-1", "es=٩٢٠١"):
            self.assertIsNone(we.parse_ports([bad]), bad)

    def test_a_kind_needs_every_port_of_its_file(self):
        own = {"why": None, "ok_at": 1, "ports": {"pg": 5432, "s3": 9000}}
        self.assertEqual(ownecho.usable(own), {"s3"})
        self.assertEqual(ownecho.usable({**own, "ports": {**own["ports"], "es": 9200}}), {"s3", "env"})
        self.assertEqual(ownecho.usable({**own, "why": "closed"}), set())
        self.assertEqual(ownecho.usable(None), set())

    def test_every_reason_says_what_to_do(self):
        for why in ("no_witness", *ownecho._RANK):
            text = ownecho.reason({"why": why, "zone": OWN, "name": "w"})
            self.assertGreater(len(text), 40, why)
            self.assertNotIn("{", text)


class Planting(Own):
    def test_baits_carry_the_name_once_it_works_and_nothing_goes_to_the_relay(self):
        self.plant(self.homes(5))
        got = self.baits()
        self.assertEqual(set(got), set(ownecho.SERVICES))
        for kind, (c, name, text) in got.items():
            self.assertTrue(name, kind)
            self.assertEqual(c["echo"]["own"]["tid"], ownecho.tid_for(name.split(".")[0]))
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), c["sha256"])
            for svc in ownecho.SERVICES[kind]:
                self.assertIn(f"{name}:{self.ports[svc]}", text)
        self.assertEqual(self.posts, [])
        self.assertEqual(self.fetched, [])
        self.assertIsNone(self.own()["why"])
        self.assertEqual(ce.findings(now=self.now), [])

    def test_the_witness_gets_digests_only(self):
        self.plant(self.homes(5))
        dump = json.dumps(self.echo_.state)
        for _kind, (c, name, _text) in self.baits().items():
            self.assertNotIn(name.split(".")[0], dump)
            self.assertNotIn(c["path"], dump)
        self.assertNotIn(self.tmp, dump)
        self.assertNotIn(OWN, dump)
        saved = json.loads((self.base / we.DIR / f"{self.aid}.json").read_text())
        self.assertEqual(len(saved["ids"]), 5)

    def test_while_it_does_not_work_baits_use_the_relay_and_the_reason_is_said(self):
        def tried(why, words):
            canaries.run_op("rotate", [])
            with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
                canaries.plant([self.home])
            self.serial += 1
            self.publish()
            self.sync()
            self.assertEqual(self.own()["why"], why)
            live = self.echo_canaries()
            self.assertTrue(live)
            self.assertFalse(any(c["echo"].get("own") for c in live), why)
            self.assertIn(words, ownecho.reason(self.own()))
        self.dns = []
        tried("no_dns", "*." + OWN)
        self.dns = ["127.0.0.1"]
        with mock.patch.object(ownecho, "knock", return_value=True):   # contesta otra máquina
            tried("elsewhere", "DNS")
        with mock.patch.object(ownecho, "knock", return_value=False):
            tried("closed", str(self.ports["pg"]))
        self.switch(False)
        tried("off", "arx witness echo on")
        with mock.patch.object(witness, "post", side_effect=OSError("no route")):
            tried("unreachable", "arx witness status")
        with mock.patch.object(witness, "post", side_effect=witness.PinError("x")):
            tried("pin", "certificado")
        with mock.patch.object(witness, "post", return_value={"_status": 404, "ok": False}):
            tried("old", "actualiza")
        with mock.patch.object(witness, "post", return_value={"_status": 404, "ok": False, "error": "unknown agent"}):
            tried("unpaired", "arx witness pair")
        with mock.patch.object(witness, "_sealed", side_effect=gatesign.Unavailable("x")):
            tried("no_signature", "systemctl start arx")
        self.cfg = {**self.cfg, "witness": {}}
        tried("no_witness", "arx witness add")

    def test_a_kind_whose_port_is_shut_goes_through_the_relay(self):
        self.switch(True, git=None)
        self.plant(self.homes(5))
        own = {k: bool(c["echo"].get("own")) for k, (c, _n, _t) in self.baits().items()}
        self.assertEqual(own, {"s3": True, "env": True, "kube": True, "npm": True, "git": False})
        self.assertEqual(len(self.posts), 1)
        self.assertIn("git", "\n".join(ownecho.lines(self.own(), OWN)))

    def test_without_the_network_the_own_name_still_works(self):
        self.cfg = {**self.cfg, "vaccines_enabled": False}
        self.assertTrue(ce.settings(self.cfg)["enabled"])
        self.plant()
        self.assertTrue(self.echo_canaries()[0]["echo"]["own"])
        self.assertEqual((self.posts, self.fetched), ([], []))
        self.cfg = {**self.cfg, "canaries": {**self.cfg["canaries"], "echo": False}}
        self.assertFalse(ce.settings(self.cfg)["enabled"])


class Uses(Own):
    def used(self):
        """Los hallazgos tras recoger."""
        self.sync()
        return [f for f in ce.findings(now=time.time()) if f["kind"] == "canary_echo"]

    def test_a_use_over_http_reaches_the_server_once_and_is_then_erased(self):
        self.plant()
        _c, name, _t = self.baits()["s3"]
        got = self.get("s3", name, ua="aws-cli/2.15.0")
        self.assertIn(b"403 Forbidden", got)
        self.assertIn(b"InvalidAccessKeyId", got)
        self.get("s3", name, ua="aws-cli/2.15.0")
        self.heard(2)
        self.assertEqual(len(self.rows()), 1)
        fs = self.used()
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["target"]["uses"], 2)
        hit = ce.load()["hits"][0]
        self.assertEqual((hit["via"], hit["client"], hit["method"], hit["ip"]), ("own", "aws", "GET", "127.0.0.1"))
        self.assertEqual(self.sync()["echoes"], 0)
        self.assertEqual(self.rows(), [])            # confirmado: ya no está en el testigo
        self.assertEqual(self.sync()["echoes"], 0)
        self.assertEqual(len(ce.load()["hits"]), 1)

    def test_a_program_that_refuses_the_certificate_counts(self):
        self.plant()
        with self.assertRaises(ssl.SSLError):
            self.get("s3", self.baits()["s3"][1], verify=True)
        self.heard(1)
        self.assertEqual(self.rows()[0]["client"], "none")

    def test_the_host_header_counts_without_tls(self):
        self.plant()
        self.assertIn(b"403", self.get("s3", self.baits()["s3"][1], sni=False))
        self.heard(1)
        self.assertEqual(self.rows()[0]["client"], "http")

    @staticmethod
    def startup(password, user="app"):
        body = b"user\0" + user.encode() + b"\0database\0app\0application_name\0psql\0\0"
        word = password.encode() + b"\0"
        return struct.pack("!ii", len(body) + 8, 196608) + body + b"p" + struct.pack("!i", len(word) + 4) + word

    def test_the_database_by_name_and_by_password(self):
        self.plant(self.homes(2))
        _c, name, text = self.baits()["env"]
        word = re.search(r"postgres://app:([^@]+)@", text).group(1)
        got = self.call("pg", name, self.startup(word))
        self.assertIn(b"28P01", got)
        self.heard(1)
        self.assertEqual((self.rows()[0]["client"], self.rows()[0]["ua"]), ("postgres", "psql"))
        self.assertIn(b"28P01", self.call("pg", data=self.startup(word), sni=False))   # sin nombre: por la contraseña
        self.heard(2)
        self.assertIn(b"28P01", self.call("pg", data=self.startup("otra"), sni=False))
        self.call("pg", data=b"\0\0\0\x08\0\0\0\0", sni=False)
        self.heard(2)

    def test_a_name_that_is_no_bait_leaves_nothing_and_answers_the_same(self):
        self.plant()
        name = self.baits()["s3"][1]
        other = f"{ownecho.own_label('s3', '77' * 8)}.{OWN}"
        self.assertEqual(self.get("s3", name), self.get("s3", other))
        self.get("s3", "www.example.com")
        self.heard(1)
        self.assertNotIn(ownecho.tid_for(other.split(".")[0]), json.dumps(self.echo_.state))

    def test_rotated_baits_keep_being_heard(self):
        self.plant()
        _c, name, _t = self.baits()["s3"]
        canaries.run_op("rotate", [])
        self.sync()
        fresh = {n for _c, n, _t in self.baits().values()}
        self.assertTrue(fresh and all(fresh))
        self.assertNotIn(name, fresh)
        self.get("s3", name)
        self.heard(1)
        self.assertEqual(len(self.used()), 1)

    def test_turning_the_zone_off_keeps_listening_to_the_old_ones(self):
        self.plant()
        _c, name, _t = self.baits()["s3"]
        self.cfg["canaries"].pop("own_zone")
        config.save_config(self.cfg)
        canaries.run_op("rotate", [])
        self.serial += 1
        self.publish()
        self.sync()
        self.assertFalse(any(c["echo"].get("own") for c in self.echo_canaries()))
        self.get("s3", name)
        self.heard(1)
        self.assertTrue(ce.due(self.cfg, now=time.time() + 86400))
        self.assertEqual(len(self.used()), 1)


class Exchange(Own):
    def test_a_clock_that_went_back_and_a_signature_that_is_not_its_own(self):
        t = ownecho._targets(self.cfg, None)[0]
        ahead = int(time.time() * 1000) + 10 ** 9
        self.echo_._of(self.aid)["eseq"] = ahead
        r, why = ownecho.exchange(t, {"ids": []})
        self.assertIsNone(why)
        self.assertEqual(self.echo_.state[self.aid]["eseq"], ahead + 1)
        body = witness._sealed(ownecho._beat({"eseq": ahead + 5}), witness._signing_key())
        self.assertEqual(we.exchange(self.w, {**body, "agent": "00" * 16}, "127.0.0.1")[0], 404)
        self.assertEqual(we.exchange(self.w, {**body, "agent": 7}, "127.0.0.1")[0], 404)
        beat = witness._sealed({"v": 1, "type": "beat"}, witness._signing_key())
        self.assertEqual(we.exchange(self.w, beat, "127.0.0.1")[0], 400)
        self.w.agents[self.aid]["pub"] = "11" * 32
        self.assertEqual(we.exchange(self.w, body, "127.0.0.1")[0], 403)

    def test_what_comes_from_a_server_is_checked(self):
        good = ["a" * 64, "s3", "b" * 16, ""]
        s, out = self.echo_.exchange(self.aid, {"eseq": 2 ** 50, "trust": ["10.0.0.0/8", 5, "x" * 65], "ack": 3, "ids": [
            good, ["a" * 64, "ftp", "b" * 16, ""], ["z" * 64, "s3", "b" * 16, ""], ["a" * 64, "s3"], "x", None,
            ["a" * 64, "s3", "b" * 16, "c"]]}, "127.0.0.1")
        self.assertEqual(s, 200)
        self.assertEqual(self.echo_.state[self.aid]["ids"], [good])
        self.assertEqual(self.echo_.state[self.aid]["trust"], ["10.0.0.0/8"])
        for bad in (None, True, 0, -1, "5", 2 ** 53):
            self.assertEqual(self.echo_.exchange(self.aid, {"eseq": bad}, "127.0.0.1")[0], 400, bad)

    def test_what_comes_from_the_witness_is_checked(self):
        st = {}
        refs = {"a" * 64: ("p" * 64, {})}
        ok = {"hid": "1" * 32, "tid": "a" * 64, "at": 100, "n": 3, "client": "aws", "ip": "203.0.113.9"}
        hits = [ok, ok, {**ok, "hid": "2" * 32, "tid": "b" * 64}, {**ok, "hid": "x"}, {**ok, "hid": "3" * 32, "at": "1"}, 4,
                {**ok, "hid": "4" * 32, "n": -1, "client": "??", "ip": "no", "ua": "a\x1b[2Jb", "method": "get", "at": 10 ** 12}]
        ack = set()
        self.assertEqual(ownecho.take(st, {"hits": hits, "dropped": [
            {"tid": "a" * 64, "n": 4, "day": 9}, {"tid": "c" * 64, "n": 4, "day": 9}, {"tid": [], "n": 1, "day": 1}]},
            refs, 1000.0, [], ack), 2)
        self.assertEqual(ack, {"1" * 32, "2" * 32, "3" * 32, "4" * 32})
        self.assertEqual((st["hits"][0]["n"], st["hits"][0]["ip"]), (3, "203.0.113.9"))
        last = st["hits"][1]
        self.assertEqual((last["n"], last["client"], last["at"]), (1, "other", 1060))
        self.assertNotIn("ip", last)
        self.assertNotIn("method", last)
        self.assertNotIn("\x1b", last["ua"])
        self.assertEqual(list(st["drops"]), ["p" * 64 + ":9"])


class Limits(Own):
    def note(self, ip, ua="curl/8", tid=None, svc="s3"):
        c = we._Call(self.echo_, svc, None, ip)
        c.tid, c.ua, c.method = tid or self.tid, ua, "GET"
        self.echo_.came(c)

    def setUp(self):
        super().setUp()
        self.plant()
        self.tid = self.echo_.state[self.aid]["ids"][0][0]

    def test_rows_have_a_cap_and_the_rest_is_counted_and_told(self):
        for i in range(we.ROWS_PER_BAIT + 7):
            self.note(f"203.0.113.{i}")
        self.assertEqual(len(self.rows()), we.ROWS_PER_BAIT)
        self.assertEqual(sum(self.echo_.state[self.aid]["dropped"].values()), 7)
        self.sync()
        fs = [f for f in ce.findings(now=time.time()) if f["kind"] == "canary_echo_flooded"]
        self.assertEqual(fs[0]["target"]["dropped"], 7)
        self.assertIn("testigo", fs[0]["detail"])

    def test_connections_have_a_cap_per_origin_and_in_all(self):
        self.assertEqual([self.echo_.admit("a") for _ in range(we.PER_IP + 1)], [True] * we.PER_IP + [False])
        n = we.PER_IP
        while self.echo_.admit(f"b{n}"):
            n += 1
        self.assertEqual(n, we.SLOTS)
        self.echo_.release("a")
        self.assertTrue(self.echo_.admit("c"))

    def test_the_witness_tells_once_by_origin_with_its_gravity(self):
        self.echo_.state[self.aid].update(trust=["198.51.100.0/24"], ip="203.0.113.5")
        for ip in ("203.0.113.9", "203.0.113.9", "203.0.113.5", "198.51.100.3"):
            self.note(ip)
            self.note(ip, ua="aws-cli/2")
        got = [self.echo_.news.get_nowait() for _ in range(self.echo_.news.qsize())]
        self.assertEqual([g[1] for g in got], ["crit", "high", "info"])
        self.assertIn("203.0.113.9", got[0][2])
        for i in range(20):
            self.note(f"192.0.2.{i}")
        self.assertEqual(self.echo_.news.qsize(), we.TOLD_PER_BAIT - 3)

    def test_the_loop_delivers_the_alert(self):
        stop, told = threading.Event(), []
        self.echo_.news.put(("ff" * 16, "crit", "de nadie"))
        self.note("203.0.113.9")
        with mock.patch.object(self.w, "alert", side_effect=lambda a, *x: told.append((a, x)) or stop.set()):
            t = threading.Thread(target=we.loop, args=(self.w, stop, 0.05))
            t.start()
            t.join(8)
        self.assertFalse(t.is_alive())
        self.assertEqual([(a is self.w.agents[self.aid], x[0]) for a, x in told], [(True, "crit")])
        self.assertEqual(self.echo_.listeners, {})

    def test_what_was_heard_survives_a_restart_and_a_removed_server_is_forgotten(self):
        self.note("9.9.9.9")
        self.echo_.tick()
        self.assertEqual(self.echo_.outside.keys(), {"s3"})
        again = we.Echo(self.w, "127.0.0.1")
        self.assertEqual(again.state[self.aid]["hits"], self.rows())
        path = self.base / we.DIR / f"{self.aid}.json"
        self.assertTrue(path.exists())
        self.w.agents.pop(self.aid)
        self.echo_.tick()
        self.assertFalse(path.exists())
        self.assertEqual(self.echo_.state, {})


class Notices(Own):
    def test_a_name_that_stops_working_is_said_after_six_hours_and_louder_after_a_day(self):
        self.plant()
        self.switch(False)
        t0 = self.now + 10

        def said(at):
            return [(f["sev"], f["target"]["zone"]) for f in ce.findings(now=at) if f["kind"] == "canary_echo_stale"]
        self.sync(now=t0)
        self.assertEqual(said(t0 + 600), [])
        for hours, expected in ((2, []), (5.9, []), (6.5, [("med", OWN)]), (23, [("med", OWN)]), (30, [("high", OWN)])):
            with self.subTest(hours):
                self.sync(now=t0 + hours * 3600)
                self.assertEqual(said(t0 + hours * 3600 + 60), expected)
        end = t0 + 30 * 3600
        f = next(f for f in ce.findings(now=end + 60) if f["kind"] == "canary_echo_stale")
        self.assertIn("arx witness echo on", f["why"])
        self.assertEqual(said(end + 5 * 3600), [])     # la última prueba es de hace horas: se dice con una nueva
        self.switch(True)
        self.sync(now=end + 5 * 3600)
        self.assertEqual(said(end + 5 * 3600 + 60), [])

    def test_a_port_nobody_from_outside_reaches_is_said_after_a_week(self):
        self.plant()
        tracked = {"p": {"own": {"tid": "x"}}}
        own = {"zone": OWN, "why": None, "since": 1000.0, "ports": {"pg": 5432, "es": 9200, "git": 9443},
               "outside": {"es": 1200}, "addr": "203.0.113.4"}
        soon, late = 1000.0 + 86400, 1000.0 + 8 * 86400
        self.assertEqual(ownecho.findings({"own": own}, tracked, soon), [])
        fs = ownecho.findings({"own": own}, tracked, late)
        self.assertEqual([f["target"]["ports"] for f in fs], [[5432]])
        self.assertEqual(ownecho.findings({"own": {**own, "private": True}}, tracked, late), [])
        self.assertEqual(ownecho.findings({"own": own}, {}, late), [])


class Commands(Own):
    def arx(self, *a):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli, "_is_root", return_value=True), \
                mock.patch.object(cli, "_authorized", side_effect=lambda *x: self.asked.append(x) or True):
            rc = cli.main(["canaries", *a])
        return rc, out.getvalue()

    def zone_on_disk(self):
        return ((config.load_config_disk() or {}).get("canaries") or {}).get("own_zone")

    def setUp(self):
        super().setUp()
        self.asked = []
        self.cfg["canaries"].pop("own_zone")
        config.save_config(self.cfg)

    def test_a_zone_is_kept_only_if_it_works(self):
        rc, out = self.arx("own-zone", "no es un dominio")
        self.assertEqual((rc, self.asked, self.zone_on_disk()), (1, [], None))
        self.dns = []
        rc, out = self.arx("own-zone", OWN)
        self.assertEqual((rc, self.zone_on_disk()), (1, None))
        self.assertIn("*." + OWN, out)
        self.assertFalse((ce.load().get("own") or {}).get("zone"))
        self.dns = ["127.0.0.1"]
        rc, out = self.arx("own-zone", f"*.{OWN.upper()}.")
        self.assertEqual((rc, self.zone_on_disk()), (0, OWN), out)
        self.assertEqual(self.asked[-1], ("configure", "canaries own-zone"))
        rc, out = self.arx("own-zone")
        self.assertEqual(rc, 0, out)
        self.assertIn(OWN, out)
        rc, out = self.arx("own-zone", "off")
        self.assertEqual((rc, self.zone_on_disk()), (0, None))
        rc, out = self.arx("own-zone")
        self.assertEqual(rc, 0)

    def test_the_guardian_takes_the_order_and_checks_the_zone(self):
        self.assertIn("own-zone", canaryops.OPS)
        self.assertEqual(canaries.serve_op("own-zone", {"zone": "no vale"})[0], 1)
        self.assertEqual(canaries.serve_op("own-zone", {"zone": OWN})[0], 0)

    def witness_cmd(self, *a):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = we.run_cli(self.base, a[0], list(a[1:]), wait_s=8)
        return rc, out.getvalue()

    def test_the_witness_command(self):
        stop = threading.Event()
        t = threading.Thread(target=we.loop, args=(self.w, stop, 0.05))
        t.start()
        self.addCleanup(t.join, 8)
        self.addCleanup(stop.set)
        self.assertEqual(self.witness_cmd("off")[0], 0)
        self.assertFalse(we.conf(self.base)["on"])
        rc, out = self.witness_cmd("on")
        self.assertEqual(rc, 0, out)
        self.assertIn("arx canaries own-zone", out)
        self.assertEqual(self.witness_cmd("status")[0], 0)
        self.assertEqual(self.witness_cmd("on", "es=80")[0], 1)
        self.assertEqual(self.witness_cmd("on", f"es={self.ports['pg']}")[0], 1)
        busy = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(busy.close)
        rc, out = self.witness_cmd("on", f"es={busy.getsockname()[1]}")
        self.assertEqual(rc, 1)
        self.assertIn("no se pudo abrir", out)

    def test_without_a_witness_here_it_says_so(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(we.run_cli(Path(self.tmp) / "none", "on", []), 1)
        self.assertIn("arx witness install", out.getvalue())


if __name__ == "__main__":
    unittest.main()
