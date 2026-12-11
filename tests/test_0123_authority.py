"""rc11 · la autoridad de la red de Arx (`tools/network/authority.py`): de los latidos al canal «red», de punta a punta.

El relevo (Worker), drand y el reloj son de mentira; las firmas, no. Cada Arx que recibe el canal vuelve a comprobar los
ítems con `jury.verify_item`: aquí se hace lo mismo con lo publicado.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "network"))

import authority  # noqa: E402

from arx import consensus, ed25519, jury  # noqa: E402

DAY, HOUR = 86400, 3600
T0 = 1_766_000_000 - 1_766_000_000 % DAY + 12 * HOUR      # mediodía UTC
NOWHERE = lambda *a, **k: []  # noqa: E731 - las pruebas no resuelven nombres


def secret(tag: str, i: int = 0) -> bytes:
    return hashlib.sha256(f"{tag}-{i}".encode()).digest()


MASTER = secret("master")
MASTER_PUB = ed25519.public_key(MASTER).hex()
NAS = secret("nas")
NAS_PUB = ed25519.public_key(NAS).hex()


class Node:
    """Un Arx de la red: su llave, y lo que el Worker ve de él."""

    def __init__(self, i: int, asn=None, country=None, prefix=None, ai=True, participate=True):
        self.secret = secret("node", i)
        self.pub = ed25519.public_key(self.secret).hex()
        self.x25519 = hashlib.sha256(b"x" + self.secret).hexdigest()
        self.asn = 64500 + i if asn is None else asn
        self.country = f"C{i % 12}" if country is None else country
        self.prefix = f"prefix-{i}" if prefix is None else prefix
        self.ai, self.participate = ai, participate

    def sealed(self, body: dict) -> dict:
        return {**consensus.seal(body, self.secret), "node": self.pub}

    def beat(self, at: int, net: str = "prod", **over) -> dict:
        body = {"ctx": "arx-beat-v1", "net": net, "at": at, "node": self.pub, "x25519": self.x25519, "ai": self.ai,
                "participate": self.participate, "version": "0.1.0", **over}
        return self.sealed(body)


class Relay:
    """El Worker: guarda lo que llega, con lo que solo él ve, y lo exporta por cursor a quien firme con la llave NAS."""

    def __init__(self, clock, net="prod"):
        self.clock, self.net = clock, net
        self.nodes, self.reports, self.votes = {}, [], []
        self.seq = {"nodes": 0, "reports": 0, "votes": 0, "samples": 0}
        self.limit, self.requests = None, []
        self.published, self.uploads, self.publish_fails = {}, [], False

    def _next(self, table):
        self.seq[table] += 1
        return self.seq[table]

    def beat(self, node: Node, envelope: dict | None = None, rx_at=None):
        envelope = envelope or node.beat(int(self.clock()), self.net)
        self.nodes[node.pub] = {"node": node.pub, "env": json.dumps(envelope), "rx_at": rx_at or int(self.clock()),
                                "asn": node.asn, "country": node.country, "prefix_h": node.prefix,
                                "x25519": node.x25519, "seq": self._next("nodes")}

    def report(self, node: Node, sealed: dict, rx_at=None, **over):
        self.reports.append({"case_id": jury.case_id(base64.b64decode(sealed["payload"])), "node": node.pub,
                             "payload": sealed["payload"], "sig": sealed["sig"], "rx_at": rx_at or int(self.clock()),
                             "asn": node.asn, "country": node.country, "prefix_h": node.prefix,
                             "seq": self._next("reports"), **over})

    def vote(self, case_id: str, juror: str, sealed: dict, rx_at=None):
        self.votes.append({"case_id": case_id, "juror": juror, "sealed": json.dumps(sealed),
                           "rx_at": rx_at or int(self.clock()), "seq": self._next("votes")})

    def publish(self, url: str, envelope: dict, request: dict) -> bytes:
        """Como el Worker: solo la llave NAS, sha256 de los bytes UTF-8, `at` creciente por nombre."""
        if self.publish_fails:
            raise urllib.error.HTTPError(url, 500, "no", {}, io.BytesIO(b"boom"))
        body = request["body"].encode()
        assert envelope["node"] == request["node"] == NAS_PUB and request["ctx"] == "arx-publish-v1"
        assert request["net"] == self.net and request["name"] in ("network.json", "network-panels.json", "network-pool.json")
        assert request["sha256"] == hashlib.sha256(body).hexdigest() and abs(request["at"] - self.clock()) <= 300
        old = self.published.get(request["name"])
        if old and request["at"] <= old["at"] and old["sha256"] != request["sha256"]:
            raise urllib.error.HTTPError(url, 409, "stale", {}, io.BytesIO(b'{"error":"stale"}'))
        self.published[request["name"]] = {"body": body, "at": request["at"], "sha256": request["sha256"]}
        self.uploads.append(request["name"])
        return b'{"ok": true}'

    def post(self, url: str, body: bytes) -> bytes:
        envelope = json.loads(body)
        request = consensus.unseal(envelope, NAS_PUB)
        if url.endswith("/network/v1/publish"):
            return self.publish(url, envelope, request)
        self.requests.append(request)
        if not (url.endswith("/network/v1/export") and envelope["node"] == NAS_PUB and request
                and request["ctx"] == "arx-req-v1" and request["net"] == self.net and request["node"] == NAS_PUB
                and request["path"] == "/network/v1/export" and abs(request["at"] - self.clock()) <= 300):
            raise urllib.error.HTTPError(url, 401, "no", {}, io.BytesIO(b'{"error":"unauthorized"}'))
        limit = self.limit or request["limit"]
        out, cursor, more = {}, dict(request["cursor"]), False
        for table, rows in (("nodes", sorted(self.nodes.values(), key=lambda r: r["seq"])),
                            ("reports", self.reports), ("votes", self.votes)):
            pending = [r for r in rows if r["seq"] > request["cursor"][table]]
            out[table] = pending[:limit]
            more = more or len(pending) > limit
            if out[table]:
                cursor[table] = out[table][-1]["seq"]
        return json.dumps({"ok": True, **out, "samples": [], "cursor": cursor, "more": more}).encode()


class Drand:
    """Dos operadores que dan la misma firma, salvo que la prueba diga otra cosa."""

    def __init__(self):
        self.lying, self.down, self.asked = set(), set(), []

    @staticmethod
    def signature(round_: int, salt: str = "") -> str:
        return (hashlib.sha256(f"{salt}{round_}".encode()).hexdigest() * 2)[:96]

    def get(self, url: str) -> bytes:
        round_ = int(url.rsplit("/", 1)[1])
        operator = "api.drand.sh" if "api.drand.sh" in url else "cloudflare"
        self.asked.append((operator, round_, url))
        if operator in self.down:
            raise urllib.error.URLError("down")
        sig = self.signature(round_, "lie" if operator in self.lying else "")
        return json.dumps({"round": round_, "signature": sig, "randomness": jury.randomness_of(sig)}).encode()


class World:
    def __init__(self, root: str, nodes: list[Node], net: str = "prod", t: float = T0):
        self.root, self.nodes, self.net, self.t = root, nodes, net, float(t)
        self.by_pub = {n.pub: n for n in nodes}
        self.relay = Relay(lambda: self.t, net)
        self.drand = Drand()
        self.logs: list[str] = []
        self.state, self.out = os.path.join(root, "state"), os.path.join(root, "public")
        self.delegation = os.path.join(root, "delegation.json")
        self.delegate()
        self.authority = self.make()

    def make(self, **over):
        if getattr(self, "authority", None):
            self.authority.close()
        args = dict(worker="https://relay.test", secret=NAS, delegation=self.delegation, out=self.out,
                    master=MASTER_PUB, clock=lambda: self.t, post=self.relay.post, get=self.drand.get,
                    resolve=NOWHERE, log=self.logs.append)
        args.update(over)
        _OPEN.append(authority.Authority(self.state, self.net, **args))
        return _OPEN[-1]

    def delegate(self, start=None, end=None, kind="network-delegation", key=NAS_PUB, master=MASTER, net=None):
        start = start or datetime.fromtimestamp(T0 - DAY, timezone.utc)
        end = end or start + timedelta(days=30)
        sealed = consensus.seal({"ctx": "arx-delegation-v1", "kind": kind, "net": net or self.net, "network_key": key,
                                 "serial": 1, "not_before": start.isoformat(timespec="seconds"),
                                 "not_after": end.isoformat(timespec="seconds")}, master)
        with open(self.delegation, "w") as f:
            json.dump(sealed, f)

    # ── el tiempo y los latidos ──────────────────────────────────────────────
    def beat_all(self, nodes=None):
        for n in self.nodes if nodes is None else nodes:
            self.relay.beat(n)

    def cycle(self):
        self.authority.cycle()

    def days(self, count: int, nodes=None):
        """Cada día a mediodía, todos laten y la autoridad hace su ciclo."""
        for _ in range(count):
            self.t += DAY
            self.beat_all(nodes)
            self.cycle()

    def ready_for_a_report(self):
        """Una foto firmada de la hora actual y ya en la hora siguiente: ahí puede llegar un informe."""
        self.t += HOUR
        self.beat_all()
        self.cycle()
        self.t += HOUR
        self.beat_all()
        self.cycle()

    # ── informes, paneles y votos ────────────────────────────────────────────
    def report(self, reporter: Node, target="45.9.148.99", at=None, rx_at=None, node=None, relay=None, **over) -> str:
        at = int(self.t) if at is None else at
        body = {"ctx": "arx-report-v1", "net": self.net, "at": at, "node": reporter.pub,
                "target": {"type": "ip", "value": target}, "kind": "c2", "tactics": ["TA0011"],
                "timeline": [{"code": "c2_contact", "n": 3, "dt": 0}], "samples": [],
                "ai": {"verdict": "confirm", "confidence": 90}, **over}
        sealed = reporter.sealed(body)
        self.relay.report(node or reporter, sealed, rx_at=at if rx_at is None else rx_at, **(relay or {}))
        return jury.case_id(base64.b64decode(sealed["payload"]))

    def case(self, case_id: str):
        return self.authority.store.one("SELECT * FROM cases WHERE case_id = ?", case_id)

    def draw(self, case_id: str):
        """Hasta justo después de T: la autoridad ya vio el informe y sortea."""
        self.cycle()
        at = self.case(case_id)["at"]
        self.t = max(self.t, jury.draw_time(at) + 1)
        self.beat_all()
        self.cycle()

    def published(self, name: str, field: str) -> dict:
        with open(os.path.join(self.out, name)) as f:
            outer = json.load(f)
        delegation = consensus.unseal(outer["delegation"], MASTER_PUB)
        assert delegation["network_key"] == NAS_PUB
        return consensus.unseal(outer[field], delegation["network_key"])

    def panel(self, case_id: str) -> dict:
        panels = self.published("network-panels.json", "panels")["panels"]
        return next(p for p in panels if p["case_id"] == case_id)

    def vote(self, case_id: str, juror: str, verdict="confirm", signals=None, panel=None, rx_at=None, **over):
        panel = panel or self.panel(case_id)
        signals = ["auth_attempts"] if signals is None and verdict == "confirm" else \
            ["legit_established_login"] if signals is None and verdict == "veto" else signals or []
        body = jury.vote_body(self.net, case_id, panel["round"], panel["pool_root"], panel["target"], juror, verdict,
                              signals, [], "confirm", int(self.t))
        body.update(over)
        node = self.by_pub[juror]
        self.relay.vote(case_id, juror, node.sealed(body), rx_at=rx_at)

    def vote_all(self, case_id: str, verdicts: dict | None = None):
        panel = self.panel(case_id)
        for member in panel["panel"]:
            verdict = (verdicts or {}).get(member["node"], "confirm")
            if verdict:
                self.vote(case_id, member["node"], verdict, panel=panel)

    def items(self) -> list[dict]:
        return self.published("network.json", "feed")["items"]


_MATURE: dict = {}
_OPEN: list = []          # toda autoridad abierta por las pruebas, para cerrarla al final


def tearDownModule():
    for made in _OPEN:
        made.close()
    _OPEN.clear()


def mature(test: unittest.TestCase, count: int = 20, **node_kwargs) -> World:
    """Una red de `count` nodos que han latido lo bastante para ser jurados. Se construye una vez y se copia."""
    if count not in _MATURE:
        root = tempfile.mkdtemp()
        world = World(root, [Node(i) for i in range(count)])
        world.beat_all()
        world.cycle()
        world.days(17)
        world.authority.close()
        _MATURE[count] = (root, world.t, world.relay)
    source, t, relay = _MATURE[count]
    root = tempfile.mkdtemp()
    shutil.copytree(os.path.join(source, "state"), os.path.join(root, "state"))
    world = World(root, [Node(i) for i in range(count)], t=t)
    test.addCleanup(lambda: world.authority.close())
    world.relay.nodes = dict(relay.nodes)
    world.relay.seq = dict(relay.seq)
    world.authority.store.db.execute("DELETE FROM meta WHERE k LIKE 'relay:%'")    # relevo nuevo: aún no tiene nada
    test.addCleanup(shutil.rmtree, root, ignore_errors=True)
    return world


def epoch(iso: str) -> int:
    at = datetime.fromisoformat(iso)
    assert at.utcoffset() == timedelta(0), iso
    return int(at.timestamp())


def global_ip(i: int) -> str:
    return f"45.{(i >> 8) % 200 + 10}.{i % 250 + 1}.7"


# ── de punta a punta ─────────────────────────────────────────────────────────
class EndToEnd(unittest.TestCase):

    def test_nodes_that_beat_for_days_form_a_pool_judge_a_case_and_the_channel_reaches_every_arx(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        nodes = [Node(i) for i in range(14)]
        w = World(root, nodes)
        w.beat_all()
        w.cycle()
        w.days(13)
        self.assertEqual(w.published("network-pool.json", "pool")["entries"], [])          # aún no hay antigüedad
        w.days(4)
        w.ready_for_a_report()
        pool = w.published("network-pool.json", "pool")
        self.assertEqual((pool["kind"], pool["net"], pool["size"], len(pool["entries"])), ("network-pool", "prod", 14, 14))
        self.assertEqual(pool["pool_root"], jury.pool_root(pool["entries"]))
        self.assertEqual(set(pool["entries"][0]), set(jury.POOL_FIELDS))

        reporter = nodes[0]
        cid = w.report(reporter)
        w.draw(cid)
        panel = w.panel(cid)
        self.assertEqual((panel["n"], panel["need"], len(panel["panel"])), (7, 5, 7))
        self.assertEqual(panel["report_hash"], hashlib.sha256(base64.b64decode(w.relay.reports[0]["payload"])).hexdigest())
        self.assertNotIn(reporter.pub, [p["node"] for p in panel["panel"]])
        self.assertEqual(panel["round"], jury.drand_round(w.case(cid)["at"]))
        self.assertEqual({u for o, r, u in w.drand.asked},
                         {f"https://{h}/{jury.DRAND_CHAIN}/public/{panel['round']}"
                          for h in ("drand.cloudflare.com", "api.drand.sh")})

        w.vote_all(cid)
        w.cycle()
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("escalated", "bootstrap"))   # arranque
        self.assertEqual(w.items(), [])
        w.authority.approve(cid)
        w.cycle()
        feed = w.published("network.json", "feed")
        self.assertEqual((feed["kind"], feed["net"]), ("network-feed", "prod"))
        (item,) = feed["items"]
        ip, why = jury.verify_item(item, "prod", epoch(feed["issued"]), consensus.unseal)   # lo que hará cada Arx
        self.assertEqual((ip, why), ("45.9.148.99", ""))
        self.assertEqual(item["reporter"], {"node": reporter.pub, "report_hash": panel["report_hash"]})
        self.assertIs(type(item["expires"]), int)
        self.assertLessEqual(item["expires"], epoch(feed["issued"]) + jury.ITEM_MAX_TTL_S)
        self.assertEqual(item["draw"]["pool_root"], pool["pool_root"])
        for field in ("asn", "country", "prefix_h"):
            self.assertNotIn(field, json.dumps(item))                                     # nada de la red de los jurados

    def test_with_a_big_enough_network_an_approved_case_is_published_without_review(self):
        w = mature(self)
        with mock.patch.object(jury, "BOOTSTRAP_MIN_POOL", 10), mock.patch.object(jury, "BOOTSTRAP_MIN_ASNS", 5):
            w.ready_for_a_report()
            cid = w.report(w.nodes[0])
            w.draw(cid)
            w.vote_all(cid)
            w.cycle()
            w.cycle()
        self.assertEqual(w.case(cid)["status"], "approved")
        self.assertEqual([i["case_id"] for i in w.items()], [cid])

    def test_a_big_pool_from_too_few_networks_is_still_a_bootstrap(self):
        w = mature(self)
        with mock.patch.object(jury, "BOOTSTRAP_MIN_POOL", 10), mock.patch.object(jury, "BOOTSTRAP_MIN_ASNS", 100):
            w.ready_for_a_report()
            cid = w.report(w.nodes[0])
            w.draw(cid)
            w.vote_all(cid)
            w.cycle()
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("escalated", "bootstrap"))

    def test_the_request_to_the_relay_is_signed_with_the_network_key_and_says_what_it_is(self):
        w = mature(self)
        w.cycle()
        request = w.relay.requests[-1]
        self.assertEqual((request["ctx"], request["net"], request["path"], request["node"]),
                         ("arx-req-v1", "prod", "/network/v1/export", NAS_PUB))
        self.assertLessEqual(abs(request["at"] - w.t), 1)

    def test_a_relay_that_pages_its_export_is_read_to_the_end(self):
        w = mature(self)
        w.relay.limit = 3
        w.t += DAY
        w.beat_all()
        w.cycle()
        seen = w.authority.store.one("SELECT COUNT(*) FROM nodes WHERE last_seen >= ?", int(w.t) - 5)[0]
        self.assertEqual(seen, len(w.nodes))

    def test_a_relay_that_goes_back_is_not_followed_until_rewound(self):
        w = mature(self)
        w.cycle()
        before = w.authority.store.meta("cursor")
        w.relay.post = lambda url, body: json.dumps({"ok": True, "nodes": [], "reports": [], "votes": [], "samples": [],
                                                     "cursor": {k: 0 for k in before}, "more": False}).encode()
        w.authority = w.make(post=w.relay.post)
        w.cycle()
        self.assertEqual(w.authority.store.meta("cursor"), before)
        self.assertTrue(any("pull failed" in line for line in w.logs))

    def test_a_relay_that_is_down_does_not_stop_the_rest_of_the_cycle(self):
        w = mature(self)
        w.ready_for_a_report()
        cid = w.report(w.nodes[0])
        w.cycle()
        w.authority = w.make(post=mock.Mock(side_effect=urllib.error.URLError("sin relevo")))
        w.t = jury.draw_time(w.case(cid)["at"]) + 1
        w.cycle()
        self.assertEqual(w.case(cid)["status"], "drawn")


# ── latidos, antigüedad y piscina ────────────────────────────────────────────
class Nodes(unittest.TestCase):

    def setUp(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.node = Node(1)
        self.w = World(root, [self.node])

    def row(self):
        return self.w.authority.store.one("SELECT * FROM nodes WHERE node = ?", self.node.pub)

    def test_a_beat_the_authority_sees_late_does_not_count(self):
        hour = int(self.w.t) // HOUR * HOUR
        envelope = self.node.beat(hour + 100)
        self.w.t = hour + 2 * HOUR            # justo en h + 2 h: ya tarde
        self.w.relay.beat(self.node, envelope)
        self.w.cycle()
        self.assertIsNone(self.row())
        self.w.t = hour + 2 * HOUR - 1        # un segundo antes, cuenta
        self.w.relay.beat(self.node, self.node.beat(hour + 200))
        self.w.cycle()
        self.assertIsNotNone(self.row())

    def test_a_replayed_older_beat_changes_nothing(self):
        now = int(self.w.t)
        self.w.relay.beat(self.node, self.node.beat(now))
        self.w.cycle()
        self.w.relay.beat(self.node, self.node.beat(now - 60, ai=False))
        self.w.cycle()
        self.assertEqual((self.row()["ai"], self.row()["beat_at"]), (1, now))

    def test_beats_that_are_not_what_they_say_are_ignored(self):
        now = int(self.w.t)
        other = Node(2)
        bad = [other.beat(now),                                              # firmado por otro, a nombre de este
               self.node.beat(now, net="lab"),
               self.node.beat(now, ctx="arx-vote-v1"),
               self.node.beat(now + 3600),                                   # del futuro
               self.node.beat(now, x25519="zz"),
               self.node.beat(now, ai="yes")]
        for envelope in bad:
            envelope = {**envelope, "node": self.node.pub}
            self.w.relay.beat(self.node, envelope)
            self.w.cycle()
            self.assertIsNone(self.row(), envelope)

    def test_a_beat_another_key_signed_in_this_nodes_name_is_ignored(self):
        other = Node(2)
        envelope = other.beat(int(self.w.t), node=self.node.pub)          # firmado por otro, dice ser este
        self.w.relay.beat(self.node, envelope)
        self.w.cycle()
        self.assertIsNone(self.row())

    def test_a_small_order_key_cannot_register_a_node(self):
        """Con la clave «identidad» cualquiera firma cualquier cosa: sin comprobar la clave, un latido falso valdría."""
        identity = (1).to_bytes(32, "little")
        body = {"ctx": "arx-beat-v1", "net": "prod", "at": int(self.w.t), "node": identity.hex(),
                "x25519": "a" * 64, "ai": True, "participate": True, "version": "0.1.0"}
        payload = consensus.canonical(body)
        signature = ed25519.compress(ed25519.mul(5, ed25519.G)) + (5).to_bytes(32, "little")
        self.assertTrue(ed25519.verify(identity, payload, signature))     # firma «válida» sin llave secreta
        fake = Node(3)
        fake.pub = identity.hex()
        self.w.relay.beat(fake, {"node": identity.hex(), "payload": base64.b64encode(payload).decode(),
                                 "sig": signature.hex()})
        self.w.cycle()
        self.assertEqual(self.w.authority.store.one("SELECT COUNT(*) FROM nodes")[0], 0)

    def test_first_seen_is_the_authoritys_clock_not_the_nodes(self):
        self.w.relay.beat(self.node, self.node.beat(int(self.w.t) - 3000))
        self.w.cycle()
        self.assertEqual(self.row()["first_seen"], int(self.w.t))

    def test_a_juror_needs_age_days_seen_consent_ai_and_having_beaten_today(self):
        w = self.w
        w.beat_all()
        w.cycle()
        w.days(13)
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))       # 13 días: aún no
        w.days(1)
        self.assertTrue(w.authority._juror_ok(self.row(), int(w.t)))
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t) + DAY + 1))    # sin latir en 24 h
        for column, value in (("ai", 0), ("participate", 0), ("suspended_until", int(w.t) + 1)):
            w.authority.store.db.execute(f"UPDATE nodes SET {column} = ? WHERE node = ?", (value, self.node.pub))
            self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)), column)
            w.authority.store.db.execute(f"UPDATE nodes SET {column} = ? WHERE node = ?",
                                         (0 if column == "suspended_until" else 1, self.node.pub))

    def test_ten_of_the_last_fourteen_days(self):
        w = self.w
        w.beat_all()
        w.cycle()
        for day in range(1, 20):
            w.t += DAY
            if day <= 14 or day % 3:            # los últimos días, con huecos
                w.beat_all()
            w.cycle()
        w.authority.store.db.execute("DELETE FROM seen_days WHERE node = ?", (self.node.pub,))
        today = int(w.t) // DAY
        for offset in range(9):
            w.authority.store.db.execute("INSERT INTO seen_days VALUES(?, ?)", (self.node.pub, today - offset))
        w.authority.store.db.execute("UPDATE nodes SET last_seen = ?", (int(w.t),))
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))
        w.authority.store.db.execute("INSERT INTO seen_days VALUES(?, ?)", (self.node.pub, today - 13))
        self.assertTrue(w.authority._juror_ok(self.row(), int(w.t)))
        w.authority.store.db.execute("UPDATE seen_days SET day = ? WHERE day = ?", (today - 14, today - 13))
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))      # fuera de la ventana de 14

    def test_new_jurors_are_admitted_a_few_a_day_the_oldest_first(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        nodes = [Node(i) for i in range(12)]
        w = World(root, nodes)
        w.beat_all(nodes[:3])
        w.cycle()
        w.t += HOUR
        w.beat_all(nodes[3:])
        w.cycle()
        for _ in range(14):                      # el día 14, todos cumplen la antigüedad a la vez
            w.t += DAY
            w.beat_all()
            w.cycle()
        admitted = {r["node"] for r in w.authority.store.all("SELECT node FROM nodes WHERE admitted IS NOT NULL")}
        self.assertEqual(len(admitted), authority.ADMIT_MIN)                # cupo: max(5, 2 %)
        self.assertTrue({n.pub for n in nodes[:3]} <= admitted)              # primero los más antiguos
        w.t += HOUR
        w.beat_all()
        w.cycle()                                # otra foto el mismo día: no entra nadie más
        self.assertEqual(w.authority.store.one("SELECT size FROM pools ORDER BY h DESC")["size"], 5)
        w.days(2)
        self.assertEqual(w.authority.store.one("SELECT size FROM pools ORDER BY h DESC")["size"], 12)

    def test_a_small_pool_admits_five_a_day_and_a_big_one_two_percent(self):
        self.assertEqual([max(authority.ADMIT_MIN, int(n * authority.ADMIT_SHARE)) for n in (0, 100, 250, 1000)],
                         [5, 5, 5, 20])

    def test_a_pool_snapshot_chains_to_the_previous_one(self):
        w = mature(self)
        w.t += HOUR
        w.beat_all()
        w.cycle()
        first = w.published("network-pool.json", "pool")
        w.t += HOUR
        w.beat_all()
        w.cycle()
        second = w.published("network-pool.json", "pool")
        self.assertEqual((second["prev"], second["h"]), (first["pool_root"], first["h"] + 1))
        self.assertGreater(second["serial"], first["serial"])


# ── los casos ────────────────────────────────────────────────────────────────
class Cases(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        self.w.ready_for_a_report()
        self.reporter = self.w.nodes[0]

    def rejected(self, cid, why):
        c = self.w.case(cid)
        self.assertEqual((c["status"], c["reason"]), ("rejected", why))

    def test_a_case_the_authority_sees_too_close_to_the_draw_is_rejected(self):
        at = int(self.w.t)
        self.w.t = jury.draw_time(at) - jury.SEEN_BEFORE_S        # justo T − 60
        self.w.beat_all()
        cid = self.w.report(self.reporter, at=at)
        self.w.cycle()
        self.rejected(cid, "late")
        at = int(self.w.t) - 100
        self.w.t = jury.draw_time(at) - jury.SEEN_BEFORE_S - 1    # un segundo antes: vale
        self.w.beat_all()
        cid = self.w.report(self.reporter, target="45.9.148.100", at=at, rx_at=at)
        self.w.cycle()
        self.assertEqual(self.w.case(cid)["status"], "waiting")

    def test_a_report_the_relay_got_far_from_its_time_is_rejected(self):
        cid = self.w.report(self.reporter, rx_at=int(self.w.t) + 301)
        self.w.cycle()
        self.rejected(cid, "clock")

    def test_reports_that_are_not_valid_are_rejected_with_their_reason(self):
        cid = self.w.report(self.reporter, target="10.1.2.3")             # no es una dirección global
        self.w.cycle()
        self.rejected(cid, "target")
        cid = self.w.report(self.reporter, target="45.9.148.101", net="lab")
        self.w.cycle()
        self.rejected(cid, "context")

    def test_a_report_not_signed_by_its_reporter_is_not_even_kept(self):
        """Ni ocupa el case_id del informe de verdad ni le gasta el cupo a quien nombra."""
        at = int(self.w.t)
        cid = self.w.report(self.reporter, node=Node(50), at=at)             # a nombre de un nodo que no lo firmó
        self.w.cycle()
        self.assertIsNone(self.w.case(cid))
        self.assertTrue(any("not signed by its reporter" in line for line in self.w.logs))
        self.assertEqual(self.w.report(self.reporter, at=at), cid)           # el mismo informe, ahora de quien dice
        self.w.cycle()
        self.assertEqual(self.w.case(cid)["status"], "waiting")

    def test_a_report_signed_by_one_node_naming_another_is_not_kept(self):
        impostor = Node(50)
        body = {"ctx": "arx-report-v1", "net": "prod", "at": int(self.w.t), "node": self.reporter.pub,
                "target": {"type": "ip", "value": "45.9.148.99"}, "kind": "c2", "tactics": ["TA0011"],
                "timeline": [], "samples": [], "ai": {"verdict": "confirm", "confidence": 90}}
        sealed = impostor.sealed(body)
        self.w.relay.report(impostor, sealed)
        self.w.cycle()
        self.assertIsNone(self.w.case(jury.case_id(base64.b64decode(sealed["payload"]))))

    def test_a_report_the_relay_cannot_place_in_a_network_is_rejected(self):
        for field in ("asn", "country", "prefix_h"):
            cid = self.w.report(self.reporter, target="45.9.148.110", relay={field: None}, at=int(self.w.t) - len(field))
            self.w.cycle()
            self.rejected(cid, "attributes")

    def test_a_reporter_that_stopped_beating_cannot_report(self):
        self.w.t += DAY + HOUR
        self.w.beat_all([n for n in self.w.nodes if n is not self.reporter])
        self.w.cycle()
        cid = self.w.report(self.reporter)
        self.w.cycle()
        self.rejected(cid, "reporter")

    def test_a_reporter_needs_a_week_and_to_have_beaten_in_the_last_day(self):
        newcomer = Node(60)
        self.w.relay.beat(newcomer)
        cid = self.w.report(newcomer)
        self.w.cycle()
        self.rejected(cid, "reporter")

    def test_a_target_in_the_never_block_list_is_not_judged(self):
        for target in ("8.8.8.8", "104.16.5.5", "2606:4700::1111"):
            cid = self.w.report(self.reporter, target=target)
            self.w.cycle()
            self.rejected(cid, "never_block")

    def test_a_manual_entry_in_the_state_also_protects(self):
        with open(os.path.join(self.w.state, authority.MANUAL_NEVER_BLOCK), "w") as f:
            f.write("45.9.148.0/24   # un cliente\n")
        cid = self.w.report(self.reporter)
        self.w.cycle()
        self.rejected(cid, "never_block")

    def test_a_typo_in_the_manual_list_stops_everything_rather_than_dropping_the_protection(self):
        with open(os.path.join(self.w.state, authority.MANUAL_NEVER_BLOCK), "w") as f:
            f.write("45.9.148.0/240\n")
        with self.assertRaisesRegex(ValueError, "never-block.local.txt:1"):
            self.w.cycle()

    def test_two_cases_for_the_same_target_in_a_window_only_the_lowest_id_is_drawn(self):
        at = int(self.w.t) // 600 * 600 + 10
        self.w.t = at + 30
        self.w.beat_all()
        ids = [self.w.report(self.w.nodes[i], at=at + i, rx_at=at + i) for i in range(3)]
        self.w.draw(min(ids))
        statuses = {i: (self.w.case(i)["status"], self.w.case(i)["reason"]) for i in ids}
        self.assertEqual(statuses[min(ids)][0], "drawn", statuses)
        for other in set(ids) - {min(ids)}:
            self.assertEqual(statuses[other], ("rejected", "duplicate_window"))

    def test_no_more_than_two_draws_per_target_in_thirty_days(self):
        ids = []
        for i in range(3):
            self.w.ready_for_a_report()
            ids.append(self.w.report(self.reporter, at=int(self.w.t) + i))
            self.w.draw(ids[-1])
        self.assertEqual([self.w.case(c)["status"] for c in ids[:2]], ["drawn", "drawn"])
        self.rejected(ids[2], "target_cap")

    def test_a_node_cannot_send_more_than_twenty_reports_a_day(self):
        ids = [self.w.report(self.reporter, target=global_ip(i)) for i in range(jury.MAX_REPORTS_PER_NODE_DAY + 1)]
        self.w.cycle()
        statuses = [self.w.case(c)["status"] for c in ids]
        self.assertEqual(statuses.count("waiting"), jury.MAX_REPORTS_PER_NODE_DAY)
        self.rejected(ids[-1], "reporter_cap")

    def test_the_daily_draw_quota_protects_jurors_from_spam(self):
        """piscina 20, n 7: ⌊20·10/7/2⌋ = 14 sorteos al día."""
        ids = []
        for i in range(16):
            reporter = self.w.nodes[i % 2]
            ids.append(self.w.report(reporter, target=global_ip(100 + i)))
        self.w.cycle()
        self.w.t = max(jury.draw_time(self.w.case(c)["at"]) for c in ids) + 1
        self.w.beat_all()
        self.w.cycle()
        reasons = [self.w.case(c)["reason"] for c in ids]
        self.assertEqual(sum(self.w.case(c)["status"] == "drawn" for c in ids), 14)
        self.assertEqual(reasons.count("quota"), 2)

    def test_a_case_from_an_hour_without_a_snapshot_has_no_jury(self):
        cid = self.w.report(self.reporter)
        self.w.cycle()
        hour = jury.pool_hour(self.w.case(cid)["at"])                      # solo falta la foto que cuenta
        self.w.authority.store.db.execute("DELETE FROM pools WHERE h = ?", (hour,))
        self.w.t = jury.draw_time(self.w.case(cid)["at"]) + 1
        self.w.authority.draw_due()
        self.rejected(cid, "no_pool")

    def test_when_the_pool_cannot_make_a_diverse_jury_there_is_none(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w = World(root, [Node(i, asn=64500, country="ES") for i in range(8)])
        w.beat_all()
        w.cycle()
        w.days(17)
        w.ready_for_a_report()
        outsider = Node(70, asn=1, country="FR")
        w.by_pub[outsider.pub] = outsider
        w.relay.beat(outsider)
        w.cycle()
        w.days(8, w.nodes + [outsider])
        w.ready_for_a_report()
        cid = w.report(outsider)
        w.draw(cid)
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("rejected", "no_jury"))

    def test_a_case_nobody_drew_in_two_days_expires(self):
        cid = self.w.report(self.reporter)
        self.w.cycle()
        self.w.t = jury.draw_time(self.w.case(cid)["at"]) + jury.CASE_TTL_S
        self.w.authority.draw_due()
        self.rejected(cid, "expired")


class DrandRounds(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        self.w.ready_for_a_report()
        self.cid = self.w.report(self.w.nodes[0])
        self.w.cycle()
        self.w.t = jury.draw_time(self.w.case(self.cid)["at"]) + 1

    def status(self):
        c = self.w.case(self.cid)
        return c["status"], c["reason"]

    def test_two_operators_that_disagree_freeze_the_case_and_an_hour_later_it_closes(self):
        self.w.drand.lying = {"api.drand.sh"}
        self.w.authority.draw_due()
        self.assertEqual(self.status(), ("waiting", None))
        self.w.t += 3599
        self.w.authority.draw_due()
        self.assertEqual(self.status(), ("waiting", None))
        self.w.t += 1
        self.w.authority.draw_due()
        self.assertEqual(self.status(), ("rejected", "drand_mismatch"))

    def test_if_they_agree_again_in_time_the_case_is_drawn(self):
        self.w.drand.lying = {"cloudflare"}
        self.w.authority.draw_due()
        self.w.drand.lying = set()
        self.w.t += 600
        self.w.authority.draw_due()
        self.assertEqual(self.status()[0], "drawn")

    def test_one_operator_down_is_not_enough_to_draw(self):
        self.w.drand.down = {"api.drand.sh"}
        self.w.authority.draw_due()
        self.assertEqual(self.status()[0], "waiting")

    def test_a_signature_that_does_not_match_its_own_randomness_is_not_accepted(self):
        real = self.w.drand.get

        def forged(url):
            data = json.loads(real(url))
            data["randomness"] = "0" * 64
            return json.dumps(data).encode()
        self.w.authority = self.w.make(get=forged)
        self.w.authority.draw_due()
        self.assertEqual(self.status()[0], "waiting")

    def test_the_same_forged_answer_from_both_for_another_round_is_not_accepted(self):
        def other_round(url):
            sig = Drand.signature(1)
            return json.dumps({"round": 1, "signature": sig, "randomness": jury.randomness_of(sig)}).encode()
        self.w.authority = self.w.make(get=other_round)
        self.w.authority.draw_due()
        self.assertEqual(self.status()[0], "waiting")

    def test_nothing_is_drawn_before_t(self):
        self.w.t = jury.draw_time(self.w.case(self.cid)["at"]) - 1
        self.w.authority.draw_due()
        self.assertEqual((self.status()[0], self.w.drand.asked), ("waiting", []))


# ── votos y recuento ─────────────────────────────────────────────────────────
class Votes(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        self.w.ready_for_a_report()
        self.reporter = self.w.nodes[0]
        self.cid = self.w.report(self.reporter)
        self.w.draw(self.cid)
        self.members = [p["node"] for p in self.w.panel(self.cid)["panel"]]

    def status(self):
        c = self.w.case(self.cid)
        return c["status"], c["reason"]

    def stored(self):
        return {r["juror"]: r["verdict"] for r in self.w.authority.store.all("SELECT * FROM votes")}

    def test_a_vote_from_outside_the_panel_does_not_count(self):
        outsider = next(n for n in self.w.nodes if n.pub not in self.members and n.pub != self.reporter.pub)
        self.w.vote(self.cid, outsider.pub)
        self.w.cycle()
        self.assertEqual(self.stored(), {})

    def test_only_the_first_valid_vote_of_each_juror_counts(self):
        self.w.vote(self.cid, self.members[0], "insufficient")
        self.w.cycle()
        self.w.vote(self.cid, self.members[0], "confirm")
        self.w.cycle()
        self.assertEqual(self.stored(), {self.members[0]: "insufficient"})

    def test_votes_that_do_not_bind_to_this_case_are_ignored(self):
        panel = self.w.panel(self.cid)
        self.w.vote(self.cid, self.members[0], pool_root="0" * 64, panel=panel)
        self.w.vote(self.cid, self.members[1], target={"type": "ip", "value": "45.9.148.1"}, panel=panel)
        self.w.vote(self.cid, self.members[2], round=panel["round"] + 1, panel=panel)
        self.w.vote(self.cid, self.members[3], "confirm", signals=[], panel=panel)       # confirma sin evidencia propia
        self.w.cycle()
        self.assertEqual(self.stored(), {})

    def test_it_closes_early_when_everyone_has_voted(self):
        self.w.vote_all(self.cid)
        self.w.cycle()
        self.assertEqual(self.status(), ("escalated", "bootstrap"))

    def test_it_waits_while_votes_are_missing_and_closes_at_the_deadline(self):
        for juror in self.members[:4]:
            self.w.vote(self.cid, juror)
        self.w.cycle()
        self.assertEqual(self.status()[0], "drawn")
        self.w.t = self.w.case(self.cid)["deadline"]
        self.w.cycle()
        self.assertEqual(self.status(), ("rejected", "confirmations"))       # 4 de 5: quien no vota no confirma

    def test_a_vote_after_the_deadline_does_not_count(self):
        deadline = self.w.case(self.cid)["deadline"]
        for juror in self.members[:4]:
            self.w.vote(self.cid, juror)
        self.w.t = deadline + 10
        self.w.vote(self.cid, self.members[4], rx_at=deadline + 1)
        self.w.cycle()
        self.assertEqual(self.status(), ("rejected", "confirmations"))

    def test_a_vote_that_arrives_after_the_case_closed_is_not_kept(self):
        panel = self.w.panel(self.cid)
        deadline = self.w.case(self.cid)["deadline"]
        for juror in self.members[:4]:
            self.w.vote(self.cid, juror, panel=panel)
        self.w.t = deadline
        self.w.cycle()
        self.w.vote(self.cid, self.members[4], panel=panel, rx_at=deadline - 10)
        self.w.cycle()
        self.assertEqual(len(self.stored()), 4)

    def test_one_veto_goes_to_review(self):
        self.w.vote_all(self.cid, {self.members[0]: "veto"})
        self.w.cycle()
        self.assertEqual(self.status(), ("escalated", "veto"))
        self.assertEqual(self.w.items(), [])

    def test_two_vetoes_from_different_networks_reject_it_and_cost_the_reporter(self):
        self.w.vote_all(self.cid, {self.members[0]: "veto", self.members[1]: "veto"})
        self.w.cycle()
        self.assertEqual(self.status(), ("rejected", "veto"))
        strikes = self.w.authority.store.all("SELECT node, why FROM penalties")
        self.assertEqual([tuple(r) for r in strikes], [(self.reporter.pub, "report")])

    def test_two_vetoes_from_the_same_network_go_to_review(self):
        panel = self.w.case(self.cid)["panel"]
        entries = json.loads(panel)
        entries[1]["asn"] = entries[0]["asn"]
        self.w.authority.store.db.execute("UPDATE cases SET panel = ?", (json.dumps(entries),))
        self.w.vote_all(self.cid, {entries[0]["node"]: "veto", entries[1]["node"]: "veto"})
        self.w.cycle()
        self.assertEqual(self.status(), ("escalated", "veto"))

    def test_claiming_samples_the_report_does_not_carry_is_deterministic_evidence_against_the_juror(self):
        panel = self.w.panel(self.cid)                                       # el informe no lleva muestras
        lies = [dict(signals=["sample_malicious"]), dict(signals=["sample_known_here", "auth_attempts"]),
                dict(signals=["auth_attempts"], sandbox=[{"sha256": "a" * 64, "verdict": "malicious"}])]
        for i, lie in enumerate(lies):
            self.w.vote(self.cid, self.members[i], "confirm", panel=panel, **lie)
        self.w.vote(self.cid, self.members[3], "insufficient", panel=panel, signals=["sample_known_here"])
        self.w.cycle()
        self.assertEqual(self.stored(), {self.members[3]: "insufficient"})    # «insuficiente» nunca se castiga
        struck = {r["node"] for r in self.w.authority.store.all("SELECT node FROM penalties")}
        self.assertEqual(struck, set(self.members[:3]))

    def test_a_sample_claim_that_matches_the_report_is_fine(self):
        sha = "b" * 64
        sample = [{"sha256": sha, "type": "elf", "size": 100, "verdict": "malicious"}]
        self.w.ready_for_a_report()
        cid = self.w.report(self.reporter, target="45.9.148.120", samples=sample)
        self.w.draw(cid)
        juror = self.w.panel(cid)["panel"][0]["node"]
        self.w.vote(cid, juror, "confirm", signals=["sample_malicious"], sandbox=[{"sha256": sha, "verdict": "malicious"}])
        self.w.cycle()
        rows = self.w.authority.store.all("SELECT juror FROM votes WHERE case_id = ?", cid)
        self.assertEqual([r["juror"] for r in rows], [juror])

    def test_a_recusal_brings_the_next_juror_in_and_the_recused_cannot_vote(self):
        panel = self.w.panel(self.cid)
        out = self.members[0]
        self.w.vote(self.cid, out, "recuse", panel=panel)
        self.w.cycle()
        new_panel = [p["node"] for p in self.w.panel(self.cid)["panel"]]
        self.assertNotIn(out, new_panel)
        self.assertEqual(len(new_panel), len(self.members))
        self.w.vote(self.cid, out, "confirm", panel=panel)
        self.w.cycle()
        self.assertNotIn(out, self.stored())
        self.w.vote_all(self.cid)
        self.w.cycle()
        self.assertEqual(self.status()[0], "escalated")


# ── revisión, reputación y publicación ───────────────────────────────────────
class Review(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        self.w.ready_for_a_report()
        self.reporter = self.w.nodes[0]

    def judged(self, target="45.9.148.99", verdicts=None) -> tuple[str, list]:
        cid = self.w.report(self.reporter, target=target)
        self.w.draw(cid)
        members = [p["node"] for p in self.w.panel(cid)["panel"]]
        self.w.vote_all(cid, verdicts and verdicts(members))
        self.w.cycle()
        return cid, members

    def penalties(self, node):
        return [r["why"] for r in self.w.authority.store.all("SELECT why FROM penalties WHERE node = ?", node)]

    def test_approving_a_vetoed_case_publishes_it_without_the_veto_and_costs_the_vetoer(self):
        cid, members = self.judged(verdicts=lambda m: {m[0]: "veto"})
        self.w.authority.approve(cid)
        self.w.cycle()
        (item,) = self.w.items()
        self.assertNotIn(members[0], [v["node"] for v in item["votes"]])
        self.assertEqual(len(item["panel"]), 7)
        issued = epoch(self.w.published("network.json", "feed")["issued"])
        self.assertEqual(jury.verify_item(item, "prod", issued, consensus.unseal)[1], "")
        self.assertEqual(self.penalties(members[0]), ["vote"])

    def test_approval_is_refused_when_nodes_would_reject_the_item(self):
        cid, _ = self.judged(verdicts=lambda m: {m[0]: "veto", m[1]: "insufficient", m[2]: "insufficient"})
        with self.assertRaisesRegex(ValueError, "only 4 of 5"):
            self.w.authority.approve(cid)

    def test_only_escalated_cases_are_resolved_by_hand(self):
        cid = self.w.report(self.reporter)
        self.w.draw(cid)
        for action in (lambda: self.w.authority.approve(cid), lambda: self.w.authority.reject(cid, "x"),
                       lambda: self.w.authority.approve("0" * 64)):
            with self.assertRaises(ValueError):
                action()

    def test_rejecting_a_confirmed_case_costs_those_who_confirmed_and_the_reporter(self):
        cid, members = self.judged()
        self.w.authority.reject(cid, "es de un proveedor legítimo")
        self.assertEqual(self.w.case(cid)["status"], "rejected")
        self.assertEqual(self.penalties(members[3]), ["vote"])
        self.assertEqual(self.penalties(self.reporter.pub), ["report"])
        self.assertEqual(self.penalties(self.w.nodes[1].pub) if self.w.nodes[1].pub not in members else ["vote"],
                         [] if self.w.nodes[1].pub not in members else ["vote"])

    def test_saying_insufficient_is_never_punished(self):
        cid, members = self.judged(verdicts=lambda m: {m[0]: "insufficient"})
        self.w.authority.reject(cid, "x")
        self.assertEqual(self.penalties(members[0]), [])

    def test_two_strikes_in_thirty_days_put_a_node_out_for_thirty_days(self):
        first, members = self.judged()
        self.w.authority.reject(first, "x")
        self.assertEqual(self.w.authority.store.one("SELECT suspended_until FROM nodes WHERE node = ?",
                                                    self.reporter.pub)[0], 0)
        self.w.ready_for_a_report()
        second, _ = self.judged(target="45.9.148.100")
        self.w.authority.reject(second, "y")
        until = self.w.authority.store.one("SELECT suspended_until FROM nodes WHERE node = ?", self.reporter.pub)[0]
        self.assertEqual(until, int(self.w.t) + 30 * DAY)
        self.w.ready_for_a_report()
        cid = self.w.report(self.reporter, target="45.9.148.101")
        self.w.cycle()
        self.assertEqual(self.w.case(cid)["reason"], "reporter")
        jurors = [p["node"] for p in json.loads(self.w.authority.store.one("SELECT entries FROM pools ORDER BY h DESC")[0])]
        self.assertNotIn(self.reporter.pub, jurors)

    def test_a_published_case_can_be_withdrawn_and_the_channel_says_so(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid)
        self.w.cycle()
        first = self.w.published("network.json", "feed")
        self.w.authority.reject(cid, "era un error")
        self.w.cycle()
        second = self.w.published("network.json", "feed")
        self.assertEqual((len(first["items"]), second["items"]), (1, []))
        self.assertGreater(second["serial"], first["serial"])

    def test_the_serial_only_moves_when_something_changes(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid)
        self.w.cycle()
        first = self.w.published("network.json", "feed")
        panels = self.w.published("network-panels.json", "panels")
        self.w.t += 600
        self.w.cycle()
        self.assertEqual(self.w.published("network.json", "feed"), first)
        self.assertEqual(self.w.published("network-panels.json", "panels"), panels)

    def test_an_expired_item_leaves_the_channel(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid)
        self.w.cycle()
        self.assertEqual(len(self.w.items()), 1)
        self.w.t += jury.ITEM_MAX_TTL_S
        self.w.delegate(start=datetime.fromtimestamp(self.w.t - DAY, timezone.utc))
        self.w.cycle()
        self.assertEqual(self.w.items(), [])

    def test_a_target_added_to_never_block_after_approval_is_withdrawn(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid)
        self.w.cycle()
        with open(os.path.join(self.w.state, authority.MANUAL_NEVER_BLOCK), "w") as f:
            f.write("45.9.148.99\n")
        self.w.cycle()
        self.assertEqual(self.w.items(), [])

    def test_an_item_the_nodes_would_reject_is_never_published(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid)
        self.w.authority.store.db.execute("UPDATE cases SET kind = 'zzz' WHERE case_id = ?", (cid,))
        self.w.cycle()
        self.assertEqual(self.w.items(), [])
        self.assertTrue(any("not published" in line for line in self.w.logs))

    def test_the_targets_of_rejected_cases_are_forgotten_after_a_month(self):
        cid, _ = self.judged()
        self.w.authority.reject(cid, "x")
        self.w.t += 30 * DAY + 1
        self.w.authority.purge()
        self.assertIsNone(self.w.case(cid)["target"])
        self.assertIsNone(self.w.case(cid)["report"])
        self.assertEqual(self.w.authority.store.all("SELECT * FROM votes"), [])

    def test_every_decision_leaves_a_line_in_the_escalation_log(self):
        cid, _ = self.judged()
        self.w.authority.reject(cid, "porque sí")
        with open(os.path.join(self.w.state, "escalated.jsonl")) as f:
            lines = [json.loads(line) for line in f]
        self.assertEqual([(x.get("why"), x.get("decision")) for x in lines], [("bootstrap", None), (None, "reject")])
        escalated = lines[0]                                    # con lo que hace falta para decidir
        self.assertEqual((escalated["target"], escalated["kind"], escalated["verdicts"], escalated["need"]),
                         ("45.9.148.99", "c2", {"confirm": 7}, 5))
        self.assertEqual((escalated["signals"], escalated["tactics"], escalated["samples"]),
                         ({"auth_attempts": 7}, ["TA0011"], []))
        self.assertEqual(escalated["reporter"], self.reporter.pub)


# ── con el receptor de verdad ────────────────────────────────────────────────
def host_reads(feed_raw: bytes, panels_raw: bytes | None, now: float, cfg: dict):
    """Un Arx con su propio estado lee lo publicado: `vaccines.update_network` y `peers.open_panels`, tal cual."""
    from arx.modules import peers, vaccines
    d = tempfile.mkdtemp()
    when = datetime.fromtimestamp(now, timezone.utc)
    master = vaccines.network_settings(cfg)["lab_master"] or MASTER_PUB
    with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")}), \
            mock.patch.object(vaccines, "_legit_sources", lambda: (set(), [])):
        os.makedirs(os.path.join(d, "s"))
        panels = peers.open_panels(panels_raw, vaccines.network_settings(cfg), master, when) if panels_raw else None
        applied = vaccines.update_network(fetch=lambda url: feed_raw, pubkey=master, cfg=cfg, now=when)
    shutil.rmtree(d, ignore_errors=True)
    return panels, applied


class RealReceiver(unittest.TestCase):

    def test_a_host_reads_the_panels_and_applies_the_approved_case(self):
        w = mature(self)
        w.ready_for_a_report()
        cid = w.report(w.nodes[0])
        w.draw(cid)
        with open(os.path.join(w.out, "network-panels.json"), "rb") as f:
            panels_raw = f.read()
        w.vote_all(cid)
        w.cycle()
        w.authority.approve(cid)
        w.cycle()
        with open(os.path.join(w.out, "network.json"), "rb") as f:
            feed_raw = f.read()
        (doc, why), applied = host_reads(feed_raw, panels_raw, w.t, {})
        self.assertEqual((why, [p["case_id"] for p in doc["panels"]]), ("", [cid]))
        self.assertEqual((applied["ok"], applied["rejected"], applied["applied"]), (True, [], [f"net.{cid[:16]}"]))


# ── publicar también por el relevo ───────────────────────────────────────────
class Publishing(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)

    def on_disk(self, name):
        with open(os.path.join(self.w.out, name), "rb") as f:
            return f.read()

    def test_the_three_signed_files_go_up_to_the_relay_with_their_exact_bytes(self):
        self.w.cycle()
        for name in ("network-pool.json", "network-panels.json", "network.json"):
            self.assertEqual(self.w.relay.published[name]["body"], self.on_disk(name), name)

    def test_what_did_not_change_is_not_uploaded_again_until_it_is_time_to_refresh(self):
        self.w.cycle()
        self.w.relay.uploads.clear()
        self.w.t += 600
        self.w.cycle()
        self.assertNotIn("network.json", self.w.relay.uploads)
        self.w.t += authority.PUBLISH_REFRESH_S
        self.w.cycle()
        self.assertIn("network.json", self.w.relay.uploads)

    def test_a_failed_upload_is_tried_again_in_the_next_cycle(self):
        self.w.relay.publish_fails = True
        self.w.cycle()
        self.assertEqual(self.w.relay.uploads, [])
        self.assertTrue(any("publish network.json failed" in line for line in self.w.logs))
        self.w.relay.publish_fails = False
        self.w.t += 600
        self.w.cycle()
        self.assertIn("network.json", self.w.relay.uploads)

    def test_an_answer_that_is_not_ok_is_not_taken_as_published(self):
        real = self.w.relay.post
        self.w.authority = self.w.make(post=lambda url, body: b'{"ok": false}' if url.endswith("/publish")
                                       else real(url, body))
        self.w.cycle()
        self.assertIsNone(self.w.authority.store.meta("relay:network.json"))

    def test_without_publishing_the_files_are_only_written(self):
        self.w.authority = self.w.make(relay_publish=False)
        self.w.cycle()
        self.assertEqual(self.w.relay.uploads, [])
        self.assertTrue(self.on_disk("network.json"))

    def test_issued_is_iso_utc_and_expiry_is_epoch_seconds(self):
        self.w.cycle()
        for name, field in (("network.json", "feed"), ("network-panels.json", "panels"), ("network-pool.json", "pool")):
            self.assertLessEqual(epoch(self.w.published(name, field)["issued"]), self.w.t, name)   # ISO en UTC

    def test_the_channel_carries_only_the_newest_items_the_hosts_will_read(self):
        from arx.modules import vaccines
        self.assertEqual(authority.MAX_ITEMS, getattr(vaccines, "NETWORK_MAX_ITEMS", authority.MAX_ITEMS))
        self.w.ready_for_a_report()
        cases = []
        for i in range(3):
            cid = self.w.report(self.w.nodes[i], target=f"45.9.150.{i + 1}")
            self.w.draw(cid)
            self.w.vote_all(cid)
            self.w.cycle()
            self.w.authority.approve(cid)
            self.w.t += 60
            cases.append(cid)
            self.w.ready_for_a_report()
        with mock.patch.object(authority, "MAX_ITEMS", 2):
            self.w.cycle()
        self.assertEqual(sorted(i["case_id"] for i in self.w.items()), sorted(cases[1:]))


# ── delegación, llave, modos y CLI ───────────────────────────────────────────
class Delegation(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)

    def published(self):
        return os.path.exists(os.path.join(self.w.out, "network.json"))

    def test_nothing_is_published_without_a_delegation_the_nodes_would_accept(self):
        now = datetime.fromtimestamp(self.w.t, timezone.utc)
        for kwargs in (dict(kind="decoy-delegation"), dict(key="0" * 64), dict(master=secret("otra")), dict(net="lab"),
                       dict(start=now + timedelta(days=1)), dict(start=now - timedelta(days=40), end=now - timedelta(days=1)),
                       dict(start=now - timedelta(days=1), end=now + timedelta(days=31))):
            self.w.delegate(**kwargs)
            self.w.cycle()
            self.assertFalse(self.published(), kwargs)
        os.unlink(self.w.delegation)
        self.w.cycle()
        self.assertFalse(self.published())

    def test_a_valid_delegation_travels_with_every_file(self):
        self.w.cycle()
        for name, field in (("network.json", "feed"), ("network-panels.json", "panels"), ("network-pool.json", "pool")):
            self.w.published(name, field)                          # comprueba la delegación con la maestra
            self.assertEqual(os.stat(os.path.join(self.w.out, name)).st_mode & 0o777, 0o644, name)

    def test_an_almost_expired_delegation_is_announced(self):
        now = datetime.fromtimestamp(self.w.t, timezone.utc)
        self.w.delegate(start=now - timedelta(days=27), end=now + timedelta(days=3))
        self.w.cycle()
        self.assertTrue(self.published())
        self.assertTrue(any("renew" in line for line in self.w.logs))


class Setup(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def make(self, net, **kw):
        _OPEN.append(authority.Authority(os.path.join(self.root, "state"), net, resolve=NOWHERE, **kw))
        return _OPEN[-1]

    def test_production_relaxes_nothing(self):
        self.assertEqual(self.make("prod").policy, authority.Policy(14 * DAY, 7 * DAY, 10, 14, DAY, DAY))
        self.assertEqual((jury.BOOTSTRAP_MIN_POOL, jury.BOOTSTRAP_MIN_ASNS), (200, 15))

    def test_the_lab_only_relaxes_what_is_measured_in_days(self):
        policy = self.make("lab").policy
        self.assertEqual((policy.juror_age, policy.reporter_age, policy.seen_days, policy.admit_every),
                         (600, 600, 1, 60))
        self.assertEqual(policy.seen_within, DAY)

    def test_a_lab_of_a_few_machines_of_one_provider_judges_and_publishes(self):
        """VMs del mismo proveedor y país: en `lab` solo se excluye a quien informa, y un jurado que confirma."""
        nodes = [Node(i, asn=64500, country="ES", prefix="mismo") for i in range(4)]
        w = World(self.root, nodes, net="lab")
        self.addCleanup(w.authority.close)
        w.beat_all()
        w.cycle()
        for _ in range(2):
            w.t += 600
            w.beat_all()
            w.cycle()
        w.ready_for_a_report()
        cid = w.report(nodes[0])
        w.draw(cid)
        panel = w.panel(cid)
        self.assertEqual((panel["n"], panel["need"], len(panel["panel"])), (1, 1, 1))
        self.assertNotIn(nodes[0].pub, [p["node"] for p in panel["panel"]])
        w.vote_all(cid)
        w.cycle()
        w.authority.approve(cid)
        w.cycle()
        feed = w.published("network.json", "feed")
        (item,) = feed["items"]
        self.assertEqual(jury.verify_item(item, "lab", epoch(feed["issued"]), consensus.unseal), ("45.9.148.99", ""))
        with open(os.path.join(w.out, "network.json"), "rb") as f:      # un host de laboratorio, con su maestra de lab
            _, applied = host_reads(f.read(), None, w.t, {"network": {"net": "lab", "lab_master": MASTER_PUB}})
        self.assertEqual((applied["ok"], applied["rejected"], len(applied["applied"])), (True, [], 1))

    def test_a_state_of_one_net_never_serves_the_other(self):
        self.make("lab")
        with self.assertRaisesRegex(ValueError, "belongs to net lab"):
            self.make("prod")

    def test_production_needs_https_and_the_master_every_arx_carries(self):
        with self.assertRaisesRegex(ValueError, "https"):
            self.make("prod", worker="http://relay.test")
        self.make("lab", worker="http://relay.test") if False else None
        key = os.path.join(self.root, "k")
        with open(os.open(key, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(NAS.hex())
        with self.assertRaisesRegex(SystemExit, "lab"):
            authority.main(["run", "--state", os.path.join(self.root, "s2"), "--worker", "https://r", "--key", key,
                            "--delegation", "d", "--out", self.root, "--net", "prod", "--master", MASTER_PUB])

    def test_the_net_must_be_said(self):
        for argv in (["run", "--state", "x", "--worker", "https://r", "--key", "k", "--delegation", "d", "--out", "o"],):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                authority.main(argv)

    def test_a_key_others_can_read_is_refused(self):
        path = os.path.join(self.root, "key")
        with open(path, "w") as f:
            f.write(NAS.hex() + "\n")
        for mode in (0o644, 0o640, 0o604):
            os.chmod(path, mode)
            with self.assertRaisesRegex(ValueError, "chmod 600"):
                authority.load_key(path)
        os.chmod(path, 0o400)
        self.assertEqual(authority.load_key(path), NAS)
        os.chmod(path, 0o600)
        with open(path, "w") as f:
            f.write("no es una llave")
        with self.assertRaisesRegex(ValueError, "not a key"):
            authority.load_key(path)

    def test_the_master_key_of_the_authority_is_the_one_every_arx_carries(self):
        from arx.modules import vaccines
        self.assertEqual(authority.MASTER_PUBKEY, vaccines.ASL_PUBKEY)

    def test_the_state_is_private(self):
        self.make("prod")
        self.assertEqual(os.stat(os.path.join(self.root, "state")).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.root, "state", "authority.db")).st_mode & 0o777, 0o600)

    def test_the_shipped_never_block_list_is_readable_and_covers_the_obvious(self):
        never = authority.NeverBlock.load([(authority.NEVER_BLOCK_FILE, True)], resolve=NOWHERE)
        for ip in ("8.8.8.8", "1.1.1.1", "9.9.9.9", "198.41.0.4", "104.16.0.1", "151.101.1.1", "140.82.112.3",
                   "2606:4700::1111", "::ffff:8.8.8.8"):
            self.assertIn(ip, never, ip)
        self.assertNotIn("45.9.148.99", never)

    def test_own_infrastructure_is_resolved_and_protected(self):
        def resolve(host, port, **kw):
            return [(0, 0, 0, "", ("203.0.113.50", port))] if host == "telemetry.adsyslabs.com" else []
        never = authority.NeverBlock.load([], hosts=authority.OWN_HOSTS, resolve=resolve)
        self.assertIn("203.0.113.50", never)


class CommandLine(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        self.w.ready_for_a_report()
        self.cid = self.w.report(self.w.nodes[0])
        self.w.draw(self.cid)
        self.w.vote_all(self.cid)
        self.w.cycle()

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = authority.main([*argv, "--state", self.w.state], resolve=NOWHERE, clock=lambda: self.w.t,
                                  log=self.w.logs.append)
        return code, out.getvalue()

    def test_status_names_what_waits_for_a_person(self):
        code, text = self.run_cli("status")
        data = json.loads(text)
        self.assertEqual((code, data["net"], data["escalated"][0]["case_id"]), (0, "prod", self.cid))
        self.assertEqual(data["escalated"][0]["why"], "bootstrap")
        self.assertEqual(data["pool"]["size"], 20)

    def test_pool_summarises_the_snapshot_in_force(self):
        data = json.loads(self.run_cli("pool")[1])
        self.assertEqual((data["size"], data["asns"] > 1, len(data["root"])), (20, True, 64))

    def test_approve_and_reject(self):
        self.assertEqual(self.run_cli("approve", self.cid)[0], 0)
        self.assertEqual(self.w.case(self.cid)["status"], "approved")
        self.assertEqual(self.run_cli("reject", self.cid, "--reason", "no")[0], 0)
        self.assertEqual(self.w.case(self.cid)["reason"], "review: no")
        with self.assertRaises(SystemExit):
            self.run_cli("approve", self.cid)

    def test_rewind_pulls_the_relay_again_without_counting_twice(self):
        before = self.w.authority.store.one("SELECT COUNT(*) FROM cases")[0]
        self.run_cli("rewind")
        self.assertIsNone(self.w.authority.store.meta("cursor"))
        self.w.cycle()
        self.assertEqual(self.w.authority.store.one("SELECT COUNT(*) FROM cases")[0], before)

    def test_the_command_line_does_not_leave_its_umask_behind(self):
        before = os.umask(0o022)
        self.addCleanup(os.umask, before)
        self.run_cli("status")
        after = os.umask(0o022)
        self.assertEqual(after, 0o022)

    def test_commands_on_a_missing_state_say_so(self):
        with self.assertRaises(SystemExit):
            authority.main(["status", "--state", os.path.join(self.w.root, "nada")])

    def test_run_once_does_one_cycle_and_leaves_a_heartbeat(self):
        key = os.path.join(self.w.root, "network.key")
        with open(os.open(key, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(NAS.hex() + "\n")
        code = authority.main(["run", "--state", self.w.state, "--worker", "https://relay.test", "--key", key,
                               "--delegation", self.w.delegation, "--out", self.w.out, "--net", "prod", "--once"],
                              post=self.w.relay.post, get=self.w.drand.get, resolve=NOWHERE,
                              clock=lambda: self.w.t, log=self.w.logs.append)
        self.assertEqual(code, 0)
        with open(os.path.join(self.w.state, "last_cycle")) as f:
            self.assertEqual(int(f.read()), int(self.w.t))


# ── R2 · red estable del informante y de los jurados ─────────────────────────
class StableNetwork(unittest.TestCase):
    """«14 días con latidos desde la misma red»: el ASN y el país, no el /16."""

    def setUp(self):
        self.w = mature(self)
        self.node = self.w.nodes[3]

    def row(self, node=None):
        return self.w.authority.store.one("SELECT * FROM nodes WHERE node = ?", (node or self.node).pub)

    def move(self, node, **network):
        """El nodo late desde otra red (un minuto después, para que el latido no sea un reenvío)."""
        for field, value in network.items():
            setattr(node, field, value)
        self.w.t += 60
        self.w.beat_all([node])
        self.w.cycle()

    def rejected(self, cid, why):
        c = self.w.case(cid)
        self.assertEqual((c["status"], c["reason"]), ("rejected", why))

    def test_net_since_is_when_the_asn_or_the_country_last_changed_and_not_the_prefix(self):
        first = self.row()["first_seen"]
        self.assertEqual(self.row()["net_since"], first)                # desde su primer latido
        self.move(self.node, prefix="otro-16")                          # el /16 puede variar dentro del mismo ASN
        self.assertEqual(self.row()["net_since"], first)
        self.move(self.node)                                            # y lo mismo, otra vez
        self.assertEqual(self.row()["net_since"], first)
        self.move(self.node, asn=64999)
        self.assertEqual(self.row()["net_since"], int(self.w.t))
        since = self.row()["net_since"]
        self.move(self.node)
        self.assertEqual(self.row()["net_since"], since)
        self.move(self.node, country="ZZ")
        self.assertEqual(self.row()["net_since"], int(self.w.t))
        self.assertGreater(self.row()["net_since"], since)

    def test_a_juror_that_changed_network_is_not_one_until_it_has_been_stable_for_the_juror_age(self):
        w = self.w
        self.assertTrue(w.authority._juror_ok(self.row(), int(w.t)))
        self.move(self.node, asn=64999)
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))
        w.days(13)
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))   # 13 días: aún no
        w.days(1)
        self.assertTrue(w.authority._juror_ok(self.row(), int(w.t)))    # 14 días desde el cambio

    def test_a_node_that_moved_leaves_the_next_pool_snapshot(self):
        w = self.w
        w.t += HOUR
        w.beat_all()
        w.cycle()
        self.assertIn(self.node.pub, [e["node"] for e in json.loads(w.authority.store.one(
            "SELECT entries FROM pools ORDER BY h DESC")["entries"])])
        self.move(self.node, country="ZZ")
        w.t += HOUR
        w.beat_all()
        w.cycle()
        self.assertNotIn(self.node.pub, [e["node"] for e in json.loads(w.authority.store.one(
            "SELECT entries FROM pools ORDER BY h DESC")["entries"])])

    def test_a_report_from_another_network_than_the_registered_one_is_rejected(self):
        """El informe por VPN de quien late desde casa: ni el ASN ni el país del informe son los de sus latidos."""
        w = self.w
        w.ready_for_a_report()
        reporter = w.nodes[0]
        for i, (field, value) in enumerate((("asn", 64999), ("country", "ZZ"))):
            cid = w.report(reporter, target=f"45.9.148.{100 + i}", relay={field: value}, at=int(w.t) - i)
            w.cycle()
            self.rejected(cid, "network")
        cid = w.report(reporter, target="45.9.148.120", relay={"prefix_h": "otro-16"}, at=int(w.t) - 5)
        w.cycle()
        self.assertEqual(w.case(cid)["status"], "waiting")              # solo el /16: es la misma red

    def test_a_report_that_does_not_say_its_network_is_still_an_attributes_problem(self):
        w = self.w
        w.ready_for_a_report()
        cid = w.report(w.nodes[0], relay={"asn": None})
        w.cycle()
        self.rejected(cid, "attributes")

    def test_a_reporter_that_changed_network_waits_the_reporter_age_even_if_it_always_reports_from_there(self):
        w = self.w
        w.ready_for_a_report()
        reporter = w.nodes[0]
        self.move(reporter, asn=64999)                                  # latidos e informes, ya desde la red nueva
        cid = w.report(reporter, target="45.9.148.130")
        w.cycle()
        self.rejected(cid, "reporter")
        w.days(6)
        cid = w.report(reporter, target="45.9.148.131")
        w.cycle()
        self.rejected(cid, "reporter")
        w.days(1)                                                       # 7 días
        cid = w.report(reporter, target="45.9.148.132")
        w.cycle()
        self.assertEqual(w.case(cid)["status"], "waiting")

    def test_the_jury_of_that_case_is_drawn_without_the_reporters_registered_network(self):
        w = self.w
        w.ready_for_a_report()
        reporter = w.nodes[0]
        cid = w.report(reporter)
        w.draw(cid)
        panel = w.panel(cid)
        shared = {n.pub for n in w.nodes if n.asn == reporter.asn or n.country == reporter.country
                  or n.prefix == reporter.prefix}
        self.assertFalse(shared & {p["node"] for p in panel["panel"]})

    def test_the_lab_applies_the_same_rules_with_lab_ages(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        nodes = [Node(i, asn=64500, country="ES", prefix="mismo") for i in range(3)]
        w = World(root, nodes, net="lab")
        self.addCleanup(w.authority.close)
        w.beat_all()
        w.cycle()
        w.t += 600
        w.beat_all()
        w.cycle()
        mover = nodes[0]
        self.assertTrue(w.authority._reporter_ok(mover.pub, int(w.t)))
        self.assertTrue(w.authority._juror_ok(w.authority.store.one("SELECT * FROM nodes WHERE node = ?", mover.pub),
                                              int(w.t)))
        mover.asn = 64999
        w.t += 60
        w.beat_all([mover])
        w.cycle()
        row = w.authority.store.one("SELECT * FROM nodes WHERE node = ?", mover.pub)
        self.assertFalse(w.authority._reporter_ok(mover.pub, int(w.t)))
        self.assertFalse(w.authority._juror_ok(row, int(w.t)))
        w.t += 600
        w.beat_all()
        w.cycle()
        self.assertTrue(w.authority._reporter_ok(mover.pub, int(w.t)))
        self.assertTrue(w.authority._juror_ok(row, int(w.t)))
        cid = w.report(mover, relay={"asn": 64500})                      # del ASN de antes: no es la red registrada
        w.cycle()
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("rejected", "network"))

    def test_a_state_from_before_net_since_is_migrated_without_losing_anyone(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        state = os.path.join(root, "state")
        os.makedirs(state)
        import sqlite3
        db = sqlite3.connect(os.path.join(state, "authority.db"))
        db.executescript("""
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE nodes(node TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
              beat_at INTEGER NOT NULL, x25519 TEXT NOT NULL, ai INTEGER NOT NULL, participate INTEGER NOT NULL,
              version TEXT, asn INTEGER, country TEXT, prefix_h TEXT, admitted INTEGER,
              suspended_until INTEGER NOT NULL DEFAULT 0);
            INSERT INTO meta VALUES('net', '"prod"');
            INSERT INTO nodes VALUES('ab', 1000, 5000, 5000, 'x', 1, 1, '0.1.0', 64500, 'ES', 'p', NULL, 0);
        """)
        db.commit()
        db.close()
        made = authority.Authority(state, "prod", worker="https://relay.test", secret=NAS, clock=lambda: T0)
        self.addCleanup(made.close)
        self.assertEqual(made.store.one("SELECT net_since FROM nodes")[0], 1000)
        again = authority.Authority(state, "prod", worker="https://relay.test", secret=NAS, clock=lambda: T0)
        self.addCleanup(again.close)                                     # abrir otra vez no lo toca
        self.assertEqual(again.store.one("SELECT net_since FROM nodes")[0], 1000)


if __name__ == "__main__":
    unittest.main()
