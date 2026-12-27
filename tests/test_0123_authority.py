"""rc11 · la autoridad de la red de Arx (`tools/network/authority.py`): de los latidos al canal «red», de punta a punta.

El relevo (Worker), drand y el reloj son de mentira; las firmas, no. Cada Arx que recibe el canal vuelve a comprobar los
ítems con `jury.verify_item`: aquí se hace lo mismo con lo publicado.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os

os.environ["ARX_LANG"] = "es"

import base64
import collections
import contextlib
import hashlib
import io
import json
import re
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
import overrule  # noqa: E402

from arx import consensus, ed25519, jury  # noqa: E402

DAY, HOUR = 86400, 3600
# lo que el relevo publica: los tres de siempre y las páginas 1…256 de los paneles y de la piscina, sin ceros a la izquierda
PUBLISHED_NAME = re.compile(r"network\.json|network-panels\.json|network-pool\.json|"
                            r"network-(?:panels-|pool-|(?!1\.))(?:[1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-6])\.json")
T0 = 1_766_000_000 - 1_766_000_000 % DAY + 12 * HOUR      # mediodía UTC
NOWHERE = lambda *a, **k: []  # noqa: E731 - las pruebas no resuelven nombres


def secret(tag: str, i: int = 0) -> bytes:
    return hashlib.sha256(f"{tag}-{i}".encode()).digest()


MASTER = secret("master")
MASTER_PUB = ed25519.public_key(MASTER).hex()
NAS = secret("nas")
NAS_PUB = ed25519.public_key(NAS).hex()
REVIEWER = secret("reviewer")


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
        self.prepared: list = []              # (índice, trozo) que se le pidió comprobar antes de publicarlo
        self.fail_names: set = set()          # nombres que el relevo rechaza (los demás suben)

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
        assert envelope["node"] == request["node"] == NAS_PUB and request["ctx"] in ("arx-publish-v1", "arx-put-v1")
        assert request["net"] == self.net and PUBLISHED_NAME.fullmatch(request["name"]), request["name"]
        assert request["sha256"] == hashlib.sha256(body).hexdigest() and abs(request["at"] - self.clock()) <= 300
        assert len(body) <= 1_900_000, "the real relay answers 413"
        if request["name"] in self.fail_names:
            raise urllib.error.HTTPError(url, 500, "no", {}, io.BytesIO(b"boom"))
        old = self.published.get(request["name"])
        if old and request["at"] <= old["at"] and old["sha256"] != request["sha256"]:
            raise urllib.error.HTTPError(url, 409, "stale", {}, io.BytesIO(b'{"error":"stale"}'))
        self.published[request["name"]] = {"body": body, "at": request["at"], "sha256": request["sha256"]}
        self.uploads.append(request["name"])
        return b'{"ok": true}'

    def post(self, url: str, body: bytes) -> bytes:
        head, _, doc = body.partition(b"\n")
        envelope = json.loads(head)
        request = consensus.unseal(envelope, NAS_PUB)
        if url.endswith("/network/v1/put"):
            return self.publish(url, envelope, {**request, "body": doc.decode("ascii")})
        if url.endswith("/network/v1/prepare"):
            assert request["sha256"] == hashlib.sha256(doc).hexdigest()
            self.prepared.append((request["name"], json.loads(doc)))
            return b'{"ok": true}'
        if url.endswith("/network/v1/publish"):
            return self.publish(url, envelope, request)
        if url.endswith("/network/v1/copy"):   # este no saca copias (test_013_relay_copy.py)
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO(b'{"error":"not found"}'))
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

    def reviewed(self, cid, key=REVIEWER, over=None):
        """Lo que firma quien revisa ese caso en su máquina, con su delegación ya en la autoridad."""
        self.authority.reviewer_path = os.path.join(self.root, "reviewer-delegation.json")
        start = datetime.fromtimestamp(self.t - DAY, timezone.utc)
        with open(self.authority.reviewer_path, "w") as f:
            json.dump(consensus.seal({
                "kind": "reviewer-delegation", "net": self.net, "reviewer_key": ed25519.public_key(REVIEWER).hex(),
                "serial": 1, "not_before": start.isoformat(), "not_after": (start + timedelta(days=30)).isoformat(),
                **(over or {})}, MASTER), f)
        return overrule.sign(json.loads(json.dumps(self.authority.review(cid))), key, int(self.t))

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

    def read(self, name: str) -> bytes:
        with open(os.path.join(self.out, name), "rb") as f:
            return f.read()

    def pages(self, family: str) -> tuple[dict, list[dict]]:
        """El índice firmado de `network-<family>.json` y sus páginas, cada una comprobada contra el hash del índice."""
        index = self.published(f"network-{family}.json", family)
        raws = [self.read(f"network-{family}-{k + 1}.json") for k in range(len(index["pages"]))]
        for k, (raw, digest) in enumerate(zip(raws, index["pages"], strict=True)):
            assert hashlib.sha256(raw).hexdigest() == digest, f"{family} page {k + 1}"
        return index, [json.loads(raw) for raw in raws]

    def panels(self) -> list[dict]:
        """Todos los paneles publicados (una vez cada caso), como los reuniría quien bajara todas las páginas."""
        index, pages = self.pages("panels")
        found = {}
        for b, page in enumerate(pages):
            assert (page["ctx"], page["net"], page["serial"], page["bucket"], page["buckets"]) == \
                ("arx-panels-page-v1", index["net"], index["serial"], b, index["buckets"])
            found.update({p["case_id"]: p for p in page["panels"]})
        return [found[k] for k in sorted(found)]

    def pool(self) -> dict:
        """La foto de la piscina: su índice y las entradas de todas las páginas, comprobadas y concatenadas."""
        index, pages = self.pages("pool")
        entries = []
        for k, page in enumerate(pages, 1):
            assert (page["ctx"], page["net"], page["h"], page["page"]) == ("arx-pool-page-v1", index["net"], index["h"], k)
            entries += page["entries"]
        return {**index, "entries": entries}

    def panel(self, case_id: str) -> dict:
        return next(p for p in self.panels() if p["case_id"] == case_id)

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
        atexit.register(shutil.rmtree, root, True)   # la copia de partida dura toda la ejecución: se borra al salir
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
        self.assertEqual(w.pool()["entries"], [])                                          # aún no hay antigüedad
        w.days(4)
        w.ready_for_a_report()
        pool = w.pool()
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
        with self.assertRaisesRegex(ValueError, "authority.py review"):
            self.w.authority.approve(cid)
        self.w.authority.approve(cid, self.w.reviewed(cid))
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
        files = {n: self.w.read(n) for n in os.listdir(self.w.out)}
        self.w.t += 600
        self.w.cycle()
        self.assertEqual(self.w.published("network.json", "feed"), first)
        self.assertEqual(self.w.published("network-panels.json", "panels"), panels)
        self.assertEqual({n: self.w.read(n) for n in os.listdir(self.w.out)}, files)     # ni un byte, páginas incluidas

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
def host_reads(feed_raw: bytes, now: float, cfg: dict):
    """Un Arx con su propio estado lee el canal: `vaccines.update_network`, tal cual."""
    from arx.modules import vaccines
    d = tempfile.mkdtemp()
    when = datetime.fromtimestamp(now, timezone.utc)
    master = vaccines.network_settings(cfg)["lab_master"] or MASTER_PUB
    with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")}), \
            mock.patch.object(vaccines, "_legit_sources", lambda: (set(), [])):
        os.makedirs(os.path.join(d, "s"))
        applied = vaccines.update_network(fetch=lambda url: feed_raw, pubkey=master, cfg=cfg, now=when)
    shutil.rmtree(d, ignore_errors=True)
    return applied


def host_panels(read, now: float, cfg: dict, wanted: list[str]) -> tuple[list | None, str, list[str]]:
    """Un Arx lee los paneles como `peers.participate`: el índice firmado (`peers.open_panels`) y solo las páginas que le
    tocan (`peers.open_pages`), comprobadas por hash. Devuelve (paneles, por qué no, ficheros que pidió)."""
    from arx.modules import peers, vaccines
    d = tempfile.mkdtemp()
    when = datetime.fromtimestamp(now, timezone.utc)
    master = vaccines.network_settings(cfg)["lab_master"] or MASTER_PUB
    s = peers.settings(cfg)
    asked = []

    def fetch(url):
        asked.append(url.rsplit("/", 1)[-1])
        return read(asked[-1])

    with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")}):
        os.makedirs(os.path.join(d, "s"))
        doc, why = peers.open_panels(fetch(s["panels_url"]), s, master, when)
        panels, why = peers.open_pages(doc, wanted, s, fetch) if doc else (None, why)
    shutil.rmtree(d, ignore_errors=True)
    return panels, why, asked


class RealReceiver(unittest.TestCase):

    def test_a_host_reads_the_panels_and_applies_the_approved_case(self):
        w = mature(self)
        w.ready_for_a_report()
        cid = w.report(w.nodes[0])
        w.draw(cid)
        self.assertEqual([p["case_id"] for p in w.panels()], [cid])
        # quien informa encuentra su caso por el case_id; un jurado, por su llave (con el lector de verdad de peers)
        juror = w.panel(cid)["panel"][0]["node"]
        for wanted in ([cid], [juror]):
            panels, why, asked = host_panels(w.read, w.t, {}, wanted)
            self.assertEqual((why, [p["case_id"] for p in panels]), ("", [cid]))
            self.assertEqual(asked, ["network-panels.json", "network-panels-1.json"])
        w.vote_all(cid)
        w.cycle()
        w.authority.approve(cid)
        w.cycle()
        applied = host_reads(w.read("network.json"), w.t, {})
        self.assertEqual((applied["ok"], applied["rejected"], applied["applied"]), (True, [], [f"net.{cid[:16]}"]))

    def test_with_several_buckets_each_host_reads_only_its_own_page_with_the_real_client(self):
        """El autor de verdad reparte en varios cubos (se baja el tope de página para forzarlo) y el cliente de verdad de
        peers lee la página de su llave (jurado) o la del case_id de su informe, y solo esa."""
        w = mature(self)
        w.ready_for_a_report()
        cids = [w.report(w.nodes[i], target=f"45.9.152.{i + 1}", at=int(w.t) - i) for i in range(5)]
        for cid in cids:
            w.draw(cid)
        panels = w.panels()
        one_bucket = len(w.read("network-panels-1.json"))
        # la página de un jurado lleva todos los casos que juzga: el tope deja sitio al que más juzga, y a nadie más
        most = max(collections.Counter(m["node"] for p in panels for m in p["panel"]).values())
        limit = (one_bucket - 200) * (most + 1) // len(panels)
        self.assertLess(limit, one_bucket)                                          # con un solo cubo no cabrían
        with mock.patch.object(authority, "PAGE_MAX", limit):
            w.t += 600
            w.cycle()
        buckets = w.published("network-panels.json", "panels")["buckets"]
        self.assertGreater(buckets, 1)
        self.assertFalse([line for line in w.logs if "overflow" in line])           # ningún caso retenido
        for cid in cids:
            readers = [("reporter", cid)] + [("juror", m["node"]) for m in w.panel(cid)["panel"]]
            self.assertEqual(len(readers), 8)
            for role, key in readers:
                found, why, asked = host_panels(w.read, w.t, {}, [key])
                self.assertEqual(why, "", (role, key))
                self.assertIn(cid, [p["case_id"] for p in found], (role, key))
                self.assertEqual(asked, ["network-panels.json", f"network-panels-{jury.bucket(key, buckets) + 1}.json"])


# ── publicar también por el relevo ───────────────────────────────────────────
class Publishing(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)

    def on_disk(self, name):
        with open(os.path.join(self.w.out, name), "rb") as f:
            return f.read()

    def test_every_published_file_goes_up_to_the_relay_with_its_exact_bytes(self):
        self.w.cycle()
        names = set(os.listdir(self.w.out))
        self.assertEqual(names, {"network.json", "network-panels.json", "network-panels-1.json", "network-pool.json",
                                 "network-pool-1.json"})
        self.assertEqual(set(self.w.relay.published), names)
        for name in names:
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

    def test_each_page_carries_the_items_the_hosts_will_read(self):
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
        self.assertEqual(sorted(i["case_id"] for i in self.w.items()), sorted(cases[:2]))
        self.assertEqual([i["case_id"] for i in self.w.published("network-2.json", "feed")["items"]], cases[2:])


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
            applied = host_reads(f.read(), w.t, {"network": {"net": "lab", "lab_master": MASTER_PUB}})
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
        since = self.row()["net_since"]
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))
        w.days(13)
        self.assertFalse(w.authority._juror_ok(self.row(), int(w.t)))   # 13 días: aún no
        self.assertFalse(w.authority._juror_ok(self.row(), since + 14 * DAY - 1))     # ni un segundo antes…
        self.assertTrue(w.authority._juror_ok(self.row(), since + 14 * DAY))          # …ni uno después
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
        since = w.authority.store.one("SELECT net_since FROM nodes WHERE node = ?", reporter.pub)[0]
        self.assertFalse(w.authority._reporter_ok(reporter.pub, since + 7 * DAY - 1))
        self.assertTrue(w.authority._reporter_ok(reporter.pub, since + 7 * DAY))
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


# ── R1 · lo publicado, en páginas ────────────────────────────────────────────
def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def fake_panel(i: int, n: int = 7) -> dict:
    """Un panel como los que publica la autoridad (mismo objeto), sin pasar por un sorteo."""
    return {"case_id": sha(f"case-{i}"), "report_hash": sha(f"report-{i}"),
            "target": {"type": "ip", "value": f"45.9.{i % 250 + 1}.{i // 250 + 1}"}, "kind": "c2", "round": 1000 + i,
            "randomness": sha(f"rand-{i}"), "pool_root": sha(f"root-{i % 3}"), "pool_size": 20, "n": n, "need": 5,
            "deadline": 1_770_000_000 + i * 600,
            "panel": [{"node": sha(f"juror-{i}-{k}"), "x25519": sha(f"x-{i}-{k}")} for k in range(n)]}


def oracle_pages(panels: list[dict], buckets: int, serial: int, net: str = "prod") -> list[bytes]:
    """Las páginas de los paneles como las pide el brief, escritas aparte de la autoridad: cada caso, en la página de
    cada jurado y en la de su case_id; dentro de la página, por case_id; JSON canónico."""
    pages = [[] for _ in range(buckets)]
    for p in sorted(panels, key=lambda p: p["case_id"]):
        for b in {jury.bucket(m["node"], buckets) for m in p["panel"]} | {jury.bucket(p["case_id"], buckets)}:
            pages[b].append(p)
    return [jury.canonical({"ctx": "arx-panels-page-v1", "net": net, "serial": serial, "bucket": b, "buckets": buckets,
                            "panels": ps}) for b, ps in enumerate(pages)]


def pool_entries(count: int) -> list[dict]:
    return [{"node": f"{i:064x}", "x25519": sha(f"x{i}"), "asn": 64500 + i % 900, "country": f"C{i % 12}",
             "prefix_h": sha(f"p{i}")[:32]} for i in range(count)]


class PagePartition(unittest.TestCase):
    """`authority.panel_pages`: la partición en cubos, sin relevo ni sorteo."""

    SERIAL = 1_770_000_123

    def test_the_default_limit_is_what_the_relay_can_carry_with_room(self):
        self.assertEqual(authority.PAGE_MAX, 1_500_000)

    def test_no_cases_is_one_empty_page(self):
        buckets, pages, held = authority.panel_pages([], "prod", self.SERIAL)
        self.assertEqual((buckets, held, pages), (1, 0, oracle_pages([], 1, self.SERIAL)))
        self.assertEqual(json.loads(pages[0])["panels"], [])

    def test_what_fits_in_one_page_is_one_page_with_every_case_in_case_id_order(self):
        panels = [fake_panel(i) for i in range(5)]
        buckets, pages, held = authority.panel_pages(panels, "prod", self.SERIAL)
        self.assertEqual((buckets, held), (1, 0))
        self.assertEqual(pages, oracle_pages(panels, 1, self.SERIAL))
        self.assertEqual([p["case_id"] for p in json.loads(pages[0])["panels"]], sorted(p["case_id"] for p in panels))

    def test_it_takes_the_smallest_power_of_two_that_keeps_every_page_under_the_limit(self):
        panels = [fake_panel(i) for i in range(200)]
        for limit in (400_000, 120_000, 60_000, 40_000, 25_000):
            buckets, pages, held = authority.panel_pages(panels, "prod", self.SERIAL, limit)
            fitting = [b for b in jury.BUCKETS if max(map(len, oracle_pages(panels, b, self.SERIAL))) < limit]
            self.assertEqual((buckets, held), (fitting[0], 0), limit)
            self.assertEqual(pages, oracle_pages(panels, buckets, self.SERIAL), limit)
            self.assertTrue(all(len(raw) < limit for raw in pages))
        self.assertGreater(buckets, 1)

    def test_the_limit_counts_every_byte_of_the_page_and_a_page_must_be_below_it(self):
        panels = [fake_panel(i) for i in range(30)]

        def smallest(limit):
            return next((b for b in jury.BUCKETS if max(map(len, oracle_pages(panels, b, self.SERIAL))) < limit), None)
        for buckets in (4, 16):
            biggest = max(map(len, oracle_pages(panels, buckets, self.SERIAL)))
            for limit in (biggest + 1, biggest):                   # con `biggest` justo, esa página ya no queda por debajo
                got, pages, held = authority.panel_pages(panels, "prod", self.SERIAL, limit)
                self.assertEqual((got, held), (smallest(limit), 0), limit)
                self.assertTrue(all(len(raw) < limit for raw in pages), limit)

    def test_a_case_is_in_the_page_of_each_juror_and_of_its_case_id_and_in_no_other(self):
        panels = [fake_panel(i, n=7 if i % 2 else 15) for i in range(60)]
        buckets, pages, _ = authority.panel_pages(panels, "prod", self.SERIAL, 30_000)
        self.assertGreater(buckets, 4)
        where = {p["case_id"]: set() for p in panels}
        for b, raw in enumerate(pages):
            page = json.loads(raw)
            self.assertEqual((page["bucket"], page["buckets"], page["serial"], page["net"]),
                             (b, buckets, self.SERIAL, "prod"))
            for p in page["panels"]:
                where[p["case_id"]].add(b)
        for p in panels:
            self.assertEqual(where[p["case_id"]], {jury.bucket(m["node"], buckets) for m in p["panel"]}
                             | {jury.bucket(p["case_id"], buckets)})

    def test_what_does_not_fit_even_in_256_pages_holds_back_the_farthest_deadlines(self):
        panels = [fake_panel(i) for i in range(600)]
        buckets, pages, held = authority.panel_pages(panels, "prod", self.SERIAL, 4_000)
        self.assertEqual((buckets, len(pages)), (256, 256))
        self.assertGreater(held, 0)
        self.assertTrue(all(len(raw) < 4_000 for raw in pages))
        ordered = sorted(panels, key=lambda p: (p["deadline"], p["case_id"]))
        kept = ordered[:len(panels) - held]
        self.assertEqual(pages, oracle_pages(kept, 256, self.SERIAL))               # los de plazo más cercano se quedan
        self.assertGreaterEqual(max(map(len, oracle_pages(ordered[:len(kept) + 1], 256, self.SERIAL))), 4_000)  # lo máximo

    def test_a_limit_nothing_fits_in_holds_every_case_but_still_makes_the_pages(self):
        buckets, pages, held = authority.panel_pages([fake_panel(i) for i in range(5)], "prod", self.SERIAL, 300)
        self.assertEqual((buckets, held), (256, 5))
        self.assertTrue(all(json.loads(raw)["panels"] == [] for raw in pages))

    def test_the_same_cases_always_give_the_same_bytes(self):
        panels = [fake_panel(i) for i in range(50)]
        self.assertEqual(authority.panel_pages(panels, "prod", self.SERIAL, 20_000),
                         authority.panel_pages(list(reversed(panels)), "prod", self.SERIAL, 20_000))

    def test_four_thousand_open_cases_fit_the_real_limit_quickly(self):
        """El escenario que motivó el paginado: unos 4000 casos abiertos a la vez con jurados de 15."""
        import time
        panels = [fake_panel(i, n=15) for i in range(4000)]
        started = time.monotonic()
        buckets, pages, held = authority.panel_pages(panels, "prod", self.SERIAL)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(held, 0)
        self.assertGreater(buckets, 1)
        self.assertLess(max(map(len, pages)), authority.PAGE_MAX)


class PoolPages(unittest.TestCase):

    def test_a_big_pool_is_split_in_key_order_under_the_limit(self):
        entries = pool_entries(12_000)
        pages = authority.pool_pages(entries, "prod", 480_000)
        self.assertGreater(len(pages), 1)
        self.assertTrue(all(len(raw) < authority.PAGE_MAX for raw in pages))
        got = []
        for k, raw in enumerate(pages, 1):
            page = json.loads(raw)
            self.assertEqual(set(page), {"ctx", "net", "h", "page", "entries"})
            self.assertEqual((page["ctx"], page["net"], page["h"], page["page"]), ("arx-pool-page-v1", "prod", 480_000, k))
            self.assertEqual(raw, jury.canonical(page))
            got += page["entries"]
        self.assertEqual(got, entries)

    def test_pages_are_filled_before_the_next_one_is_opened(self):
        pages = authority.pool_pages(pool_entries(300), "prod", 7, limit=6_000)
        self.assertGreater(len(pages), 3)
        sizes = [len(json.loads(raw)["entries"]) for raw in pages]
        self.assertTrue(all(len(raw) < 6_000 for raw in pages))
        one_more = jury.canonical({"ctx": "arx-pool-page-v1", "net": "prod", "h": 7, "page": 1,
                                   "entries": pool_entries(sizes[0] + 1)})
        self.assertGreaterEqual(len(one_more), 6_000)                               # la primera no admitía otra entrada

    def test_an_empty_pool_is_one_empty_page(self):
        (raw,) = authority.pool_pages([], "prod", 5)
        self.assertEqual(json.loads(raw)["entries"], [])

    def test_a_pool_that_would_need_more_than_256_pages_is_refused_not_cut(self):
        with self.assertRaises(ValueError):
            authority.pool_pages(pool_entries(300), "prod", 5, limit=400)

    def test_256_pages_are_allowed_and_257_are_not(self):
        self.assertEqual(len(authority.pool_pages(pool_entries(256), "prod", 5, limit=400)), 256)
        with self.assertRaises(ValueError):
            authority.pool_pages(pool_entries(257), "prod", 5, limit=400)

    def test_a_pool_page_is_below_the_limit_not_just_at_it(self):
        entries = pool_entries(40)
        for count in (3, 7):
            page = jury.canonical({"ctx": "arx-pool-page-v1", "net": "prod", "h": 5, "page": 1, "entries": entries[:count]})
            pages = authority.pool_pages(entries, "prod", 5, limit=len(page) + 1)
            self.assertEqual(len(json.loads(pages[0])["entries"]), count)               # por debajo del límite: cabe
            self.assertEqual(len(json.loads(authority.pool_pages(entries, "prod", 5, limit=len(page))[0])["entries"]),
                             count - 1)                                                   # justo en el límite: ya no


    def test_an_entry_that_alone_does_not_fit_a_page_is_refused_not_put_out_of_the_limit(self):
        big = {**pool_entries(1)[0], "prefix_h": "p" * 5000}
        with self.assertRaises(ValueError):
            authority.pool_pages([big], "prod", 5, limit=2_000)
        with self.assertRaises(ValueError):                                          # ni en medio de otras
            authority.pool_pages(pool_entries(3) + [big], "prod", 5, limit=2_000)
        self.assertEqual(len(authority.pool_pages(pool_entries(3), "prod", 5, limit=2_000)), 1)


class PoolEntries(unittest.TestCase):
    """Una entrada de la piscina se valida acotada antes de publicarse: la que no vale no entra en la foto."""

    GOOD = pool_entries(1)[0]

    def problem(self, **over):
        return authority.pool_entry_problem({**self.GOOD, **over})

    def test_a_well_formed_entry_has_no_problem(self):
        self.assertIsNone(authority.pool_entry_problem(self.GOOD))
        self.assertIsNone(self.problem(country="C" * 8, prefix_h="p" * 128, asn=2 ** 32))

    def test_every_field_is_bounded(self):
        for over, why in (({"asn": -1}, "asn"), ({"asn": 2 ** 32 + 1}, "asn"), ({"asn": True}, "asn"),
                          ({"asn": "1"}, "asn"), ({"asn": None}, "asn"),
                          ({"country": ""}, "network"), ({"country": "C" * 9}, "network"), ({"country": 5}, "network"),
                          ({"prefix_h": ""}, "network"), ({"prefix_h": "p" * 129}, "network"),
                          ({"prefix_h": None}, "network"),
                          ({"node": "zz"}, "key"), ({"node": "A" * 64}, "key"), ({"x25519": None}, "key"),
                          ({"x25519": "a" * 63}, "key")):
            self.assertEqual(self.problem(**over), why, over)

    def test_an_entry_with_other_fields_than_the_pool_has_is_not_one(self):
        self.assertEqual(authority.pool_entry_problem({**self.GOOD, "extra": 1}), "fields")
        self.assertEqual(authority.pool_entry_problem({k: v for k, v in self.GOOD.items() if k != "asn"}), "fields")

    def test_one_that_does_not_fit_a_page_is_a_size_problem(self):
        self.assertEqual(authority.pool_entry_problem(self.GOOD, limit=100), "size")
        self.assertIsNone(authority.pool_entry_problem(self.GOOD, limit=authority.PAGE_MAX))

    def test_the_page_must_be_below_the_limit_with_the_entry_alone_in_it(self):
        """La página de una sola entrada, en el peor caso de dígitos, pesa justo `overhead + entrada`."""
        item = authority._canonical(self.GOOD)
        worst = authority.pool_pages([self.GOOD], "prod", 2 ** 40, limit=10 ** 6)[0]
        self.assertLessEqual(len(worst), authority.POOL_PAGE_OVERHEAD + len(item))         # el peor caso es una cota
        exact = authority.POOL_PAGE_OVERHEAD + len(item)
        self.assertEqual(authority.pool_entry_problem(self.GOOD, limit=exact), "size")
        self.assertIsNone(authority.pool_entry_problem(self.GOOD, limit=exact + 1))
        with self.assertRaises(ValueError):
            authority.pool_pages([self.GOOD], "prod", 5, limit=exact)
        self.assertEqual(len(authority.pool_pages([self.GOOD], "prod", 5, limit=exact + 1)), 1)

    def test_a_node_whose_entry_is_out_of_bounds_is_left_out_with_a_log_and_the_pool_stays_consistent(self):
        w = mature(self)
        victim, another = w.nodes[7].pub, w.nodes[8].pub
        w.authority.store.db.execute("UPDATE nodes SET prefix_h = ? WHERE node = ?", ("p" * 129, victim))
        w.authority.store.db.execute("UPDATE nodes SET country = ? WHERE node = ?", ("C" * 9, another))
        w.t += HOUR
        w.authority.snapshot_pool()
        w.authority.publish()
        pool = w.pool()
        keys = {e["node"] for e in pool["entries"]}
        self.assertEqual((pool["size"], len(keys), victim in keys, another in keys), (18, 18, False, False))
        self.assertEqual(len([line for line in w.logs if "left out of the pool" in line]), 2)
        self.assertEqual(jury.pool_root(pool["entries"]), pool["pool_root"])          # lo publicado es lo que se firmó
        authority.audit_pool(w.read, master=MASTER_PUB, now=w.t)
        self.assertTrue(all(len(w.read(f"network-pool-{k}.json")) < authority.PAGE_MAX
                            for k in range(1, len(pool["pages"]) + 1)))

    def newcomers(self, w, count):
        """`count` nodos que hoy cumplen todo para ser jurados y aún no han sido admitidos (el más antiguo, primero)."""
        now = int(w.t)
        made = [Node(100 + i) for i in range(count)]
        for i, n in enumerate(made):
            w.authority.store.db.execute(
                "INSERT INTO nodes(node, first_seen, last_seen, beat_at, x25519, ai, participate, version, asn, country, "
                "prefix_h, admitted, suspended_until, net_since) VALUES(?,?,?,?,?,1,1,'0.1.0',?,?,?,NULL,0,?)",
                (n.pub, now - 20 * DAY + i, now, now, n.x25519, n.asn, n.country, n.prefix, now - 20 * DAY + i))
            for back in range(14):
                w.authority.store.db.execute("INSERT OR IGNORE INTO seen_days(node, day) VALUES(?, ?)",
                                             (n.pub, now // DAY - back))
        return made

    def admitted_today(self, w, nodes):
        period = int(w.t) // DAY
        return sum(w.authority.store.one("SELECT admitted FROM nodes WHERE node = ?", n.pub)[0] == period for n in nodes)

    def test_a_bad_member_does_not_change_how_many_newcomers_are_admitted(self):
        """El cupo de altas es el 2 % de los miembros: un miembro cuya entrada no vale se queda fuera de la foto, pero
        sigue contando para el cupo (la admisión no depende de lo que se publique)."""
        w = mature(self)
        w.t += DAY
        w.beat_all()
        made = self.newcomers(w, 12)
        w.authority.store.db.execute("UPDATE nodes SET prefix_h = ? WHERE node = ?", ("p" * 129, w.nodes[3].pub))
        with mock.patch.object(authority, "ADMIT_SHARE", 0.5):                       # cupo = max(5, 20 × 0,5) = 10
            w.authority.snapshot_pool()
        self.assertEqual(self.admitted_today(w, made), 10)
        pool = w.authority.store.one("SELECT size, entries FROM pools ORDER BY h DESC")
        self.assertEqual(pool["size"], 20 - 1 + 10)                                  # el miembro malo, fuera de la foto
        self.assertNotIn(w.nodes[3].pub, [e["node"] for e in json.loads(pool["entries"])])

    def test_a_bad_newcomer_takes_its_place_in_the_queue_and_stays_out_of_the_photo(self):
        w = mature(self)
        w.t += DAY
        w.beat_all()
        made = self.newcomers(w, 12)
        w.authority.store.db.execute("UPDATE nodes SET prefix_h = ? WHERE node = ?", ("p" * 129, made[0].pub))
        w.authority.snapshot_pool()                                                  # cupo: max(5, 2 % de 20) = 5
        self.assertEqual(self.admitted_today(w, made), 5)                            # el cupo no se corre por el malo
        self.assertEqual(self.admitted_today(w, made[:1]), 1)                        # el más antiguo ocupa su plaza
        entries = json.loads(w.authority.store.one("SELECT entries FROM pools ORDER BY h DESC")["entries"])
        keys = {e["node"] for e in entries}
        self.assertEqual((len(keys), made[0].pub in keys), (20 + 4, False))
        self.assertEqual(len([line for line in w.logs if "left out of the pool" in line]), 1)

    def test_an_entry_that_would_not_fit_the_page_is_left_out_whatever_its_fields_say(self):
        w = mature(self)
        w.t += HOUR
        with mock.patch.object(authority, "PAGE_MAX", 100):                           # ninguna cabe: la foto queda vacía
            w.authority.snapshot_pool()
        row = w.authority.store.one("SELECT size FROM pools ORDER BY h DESC LIMIT 1")
        self.assertEqual(row["size"], 0)
        self.assertEqual(len([line for line in w.logs if "left out of the pool" in line]), 20)


class PagedPublishing(unittest.TestCase):
    """La autoridad de verdad, con paneles inventados y un límite pequeño para que haya muchas páginas."""

    def setUp(self):
        self.w = mature(self)
        self.fake = [fake_panel(i) for i in range(40)]
        for patcher in (mock.patch.object(authority.Authority, "panels", lambda me: list(self.fake)),
                        mock.patch.object(authority, "PAGE_MAX", 20_000)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def names(self, prefix):
        return sorted((n for n in os.listdir(self.w.out) if re.fullmatch(prefix + r"-\d+\.json", n)),
                      key=lambda n: int(re.search(r"-(\d+)\.json", n).group(1)))

    def test_the_index_is_signed_and_every_page_is_checked_by_its_hash(self):
        self.w.cycle()
        index, pages = self.w.pages("panels")
        self.assertEqual(set(index), {"ctx", "kind", "net", "serial", "issued", "buckets", "pages",
                                      "attest_x25519", "attest_more"})   # la llave para la prueba y qué se admite
        self.assertEqual((index["ctx"], index["kind"], index["net"]), ("arx-panels-v1", "network-panels", "prod"))
        self.assertGreater(index["buckets"], 1)
        self.assertIn(index["buckets"], jury.BUCKETS)
        self.assertEqual(len(self.names("network-panels")), index["buckets"])
        for raw in (self.w.read(n) for n in self.names("network-panels")):
            self.assertLess(len(raw), 20_000)
            self.assertNotIn("sig", json.loads(raw))                                 # las páginas no van firmadas
        self.assertEqual([p["case_id"] for p in self.w.panels()], sorted(p["case_id"] for p in self.fake))
        self.assertEqual(index["serial"], pages[0]["serial"])

    def test_the_feed_goes_first_then_the_pages_of_each_family_and_only_then_its_index(self):
        self.w.cycle()
        up = self.w.relay.uploads
        panel_pages, pool_pages = self.names("network-panels"), self.names("network-pool")
        self.assertEqual(up[0], "network.json")
        self.assertEqual(up[1:1 + len(panel_pages)], panel_pages)
        self.assertEqual(up[1 + len(panel_pages)], "network-panels.json")
        rest = up[2 + len(panel_pages):]
        self.assertEqual(rest, pool_pages + ["network-pool.json"])

    def test_a_page_that_does_not_go_up_holds_back_its_index_and_not_the_other_families(self):
        self.w.relay.fail_names = {"network-panels-2.json"}
        self.w.cycle()
        up = self.w.relay.uploads
        self.assertNotIn("network-panels.json", up)
        self.assertIn("network-panels-1.json", up)
        self.assertNotIn("network-panels-3.json", up)                              # tras un fallo, el resto espera al ciclo
        self.assertIn("network.json", up)
        self.assertIn("network-pool.json", up)
        self.assertTrue(any("publish network-panels-2.json failed" in line for line in self.w.logs))
        self.assertTrue(os.path.exists(os.path.join(self.w.out, "network-panels.json")))      # en disco, todo
        self.w.relay.fail_names = set()
        self.w.t += 600
        self.w.cycle()
        self.assertEqual(up.count("network-panels-1.json"), 1)                     # lo que subió no se repite
        for name in self.names("network-panels") + ["network-panels.json"]:
            self.assertEqual(self.w.relay.published[name]["body"], self.w.read(name), name)

    def test_while_a_page_is_missing_the_relay_keeps_serving_the_previous_index(self):
        self.w.cycle()
        before = self.w.relay.published["network-panels.json"]["body"]
        self.fake = self.fake[:-3]
        self.w.relay.fail_names = {"network-panels-3.json"}
        self.w.t += 600
        self.w.cycle()
        self.assertEqual(self.w.relay.published["network-panels.json"]["body"], before)
        self.w.relay.fail_names = set()
        self.w.t += 600
        self.w.cycle()
        self.assertNotEqual(self.w.relay.published["network-panels.json"]["body"], before)

    def test_a_family_that_cannot_be_published_does_not_stop_the_others(self):
        with mock.patch.object(authority, "pool_pages", side_effect=ValueError("too big")):
            self.w.cycle()
        self.assertIn("network.json", self.w.relay.uploads)
        self.assertIn("network-panels.json", self.w.relay.uploads)
        self.assertNotIn("network-pool.json", self.w.relay.uploads)
        self.assertTrue(any("pool" in line and "not published" in line for line in self.w.logs))

    def test_the_serial_and_every_page_move_together_and_only_when_the_cases_change(self):
        self.w.cycle()
        first, files = self.w.published("network-panels.json", "panels"), \
            {n: self.w.read(n) for n in os.listdir(self.w.out)}
        self.w.t += 600
        self.w.cycle()
        self.assertEqual({n: self.w.read(n) for n in os.listdir(self.w.out)}, files)
        self.fake = self.fake[:-1]
        self.w.t += 600
        self.w.cycle()
        second = self.w.published("network-panels.json", "panels")
        self.assertGreater(second["serial"], first["serial"])
        self.assertGreaterEqual(second["serial"], int(self.w.t))
        self.assertEqual({page["serial"] for page in self.w.pages("panels")[1]}, {second["serial"]})

    def test_the_serial_stays_ahead_of_what_the_old_format_had_signed(self):
        """Un estado de rc11 trae su serial en la meta: el nuevo índice nunca baja de ahí."""
        with self.w.authority.store.tx():
            self.w.authority.store.set_meta("signed:panels", {"digest": "viejo", "serial": int(self.w.t) + 5000,
                                                              "sealed": {}})
        self.w.cycle()
        self.assertGreater(self.w.published("network-panels.json", "panels")["serial"], int(self.w.t) + 5000)

    def test_when_the_cases_shrink_the_pages_that_are_left_over_leave_the_public_directory(self):
        self.w.cycle()
        many = len(self.names("network-panels"))
        self.assertGreater(many, 1)
        self.fake = self.fake[:1]
        self.w.t += 600
        self.w.cycle()
        self.assertEqual(self.names("network-panels"), [f"network-panels-{k}.json" for k in range(1, len(
            self.w.published("network-panels.json", "panels")["pages"]) + 1)])
        self.assertLess(len(self.names("network-panels")), many)
        self.assertTrue(os.path.exists(os.path.join(self.w.out, "network-pool-1.json")))

    def test_when_nothing_fits_even_in_256_pages_the_farthest_cases_wait_and_the_rest_is_published(self):
        with mock.patch.object(authority, "PAGE_MAX", 5_000):
            self.w.cycle()
        index, _ = self.w.pages("panels")
        self.assertEqual(index["buckets"], 256)
        published = [p["case_id"] for p in self.w.panels()]
        kept = sorted(self.fake, key=lambda p: (p["deadline"], p["case_id"]))[:len(published)]
        self.assertEqual(sorted(published), sorted(p["case_id"] for p in kept))
        self.assertLess(len(published), len(self.fake))
        self.assertTrue(any(f"panels overflow: {len(self.fake) - len(published)} case(s) held" in line
                            for line in self.w.logs), self.w.logs)
        self.assertIn("network-panels.json", self.w.relay.uploads)                  # nunca deja la publicación sin hacer

    def test_an_index_that_does_not_describe_the_pages_it_would_ship_is_signed_again(self):
        """Mismo contenido y mismos cubos, pero las páginas ya no son las que firmó el índice guardado (otra versión del
        código, por ejemplo): se firma uno nuevo con otro serial, nunca se publica el viejo sobre páginas nuevas."""
        self.w.cycle()
        first = self.w.published("network-panels.json", "panels")
        last = self.w.authority.store.meta("signed:panels")
        stale = consensus.seal({**consensus.unseal(last["sealed"], NAS_PUB), "pages": ["0" * 64] * first["buckets"]}, NAS)
        with self.w.authority.store.tx():
            self.w.authority.store.set_meta("signed:panels", {**last, "sealed": stale})
        self.w.t += 600
        self.w.cycle()
        second = self.w.published("network-panels.json", "panels")
        self.assertGreater(second["serial"], first["serial"])
        self.assertEqual(self.w.pages("panels")[0]["buckets"], first["buckets"])         # y los hashes cuadran con las páginas

    def test_a_new_limit_with_the_same_cases_gives_a_new_index_with_a_new_serial(self):
        self.w.cycle()
        first = self.w.published("network-panels.json", "panels")
        with mock.patch.object(authority, "PAGE_MAX", 40_000):
            self.w.t += 600
            self.w.cycle()
        second = self.w.published("network-panels.json", "panels")
        self.assertLess(second["buckets"], first["buckets"])
        self.assertGreater(second["serial"], first["serial"])
        self.assertEqual({p["serial"] for p in self.w.pages("panels")[1]}, {second["serial"]})   # y las páginas, comprobadas

    def test_every_page_the_index_cites_is_uploaded_again_before_the_relay_forgets_it(self):
        """El relevo borra lo que lleva más de 7 días sin subirse: lo que cita el índice vigente se refresca (≤ 6 h)
        aunque no cambie. Se recorren 8 días de ciclos y, tras cada uno, ninguna página citada es más vieja que eso."""
        step, oldest = 3 * HOUR, 0
        with mock.patch.object(authority, "PAGE_MAX", 60_000):
            self.w.cycle()
            panel_files = self.w.read("network-panels-1.json")
            for _ in range(int(8 * DAY // step)):
                self.w.t += step
                self.w.beat_all()
                self.w.cycle()
                cited = ["network.json", "network-panels.json", "network-pool.json"]
                for family in ("panels", "pool"):
                    cited += [f"network-{family}-{k + 1}.json" for k in range(len(self.w.published(
                        f"network-{family}.json", family)["pages"]))]
                for name in cited:
                    oldest = max(oldest, int(self.w.t) - self.w.relay.published[name]["at"])
            self.assertEqual(self.w.read("network-panels-1.json"), panel_files)       # y sin cambiar nada: solo refresco
        self.assertLess(oldest, 7 * DAY)
        self.assertLessEqual(authority.PUBLISH_REFRESH_S, 6 * HOUR)
        self.assertLessEqual(oldest, 6 * HOUR + step)                              # el refresco de 6 h del brief

    def test_tidying_one_family_never_touches_the_other(self):
        self.w.cycle()
        for stray in ("network-pool-7.json", "network-panels-7.json", "network-pool-0.json", "readme-7.json"):
            with open(os.path.join(self.w.out, stray), "w") as f:
                f.write("{}")
        self.w.authority._family("panels", {"network-panels-1.json": b"{}"}, "network-panels.json", {})
        left = set(os.listdir(self.w.out))
        self.assertNotIn("network-panels-7.json", left)
        self.assertNotIn("network-panels-2.json", left)
        self.assertTrue({"network-panels-1.json", "network-pool-7.json", "network-pool-0.json", "readme-7.json"} <= left)

    def test_a_country_that_is_not_ascii_still_publishes_and_audits(self):
        w = self.w
        w.cycle()
        pub = w.nodes[5].pub
        w.t += HOUR
        w.authority.store.db.execute("UPDATE nodes SET country = ? WHERE node = ?", ("É", pub))
        w.authority.snapshot_pool()
        w.authority.publish()
        raw = w.read("network-pool-1.json")
        raw.decode("ascii")                                                      # el relevo recibe texto ASCII
        self.assertIn("É", [e["country"] for e in w.pool()["entries"]])
        self.assertEqual(w.relay.published["network-pool-1.json"]["body"], raw)
        authority.audit_pool(lambda name: w.read(name), master=MASTER_PUB, now=w.t)

    def test_the_lab_pages_say_their_net(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w = World(root, [Node(i, asn=64500, country="ES", prefix="mismo") for i in range(3)], net="lab")
        self.addCleanup(w.authority.close)
        w.beat_all()
        w.cycle()
        index, pages = w.pages("panels")
        self.assertEqual({index["net"]} | {p["net"] for p in pages}, {"lab"})


class PoolPublishing(unittest.TestCase):

    def setUp(self):
        self.w = mature(self)
        patcher = mock.patch.object(authority, "PAGE_MAX", 3_000)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.w.cycle()

    def test_the_pool_is_an_index_with_the_hash_of_each_page_and_no_entries(self):
        index, pages = self.w.pages("pool")
        self.assertEqual(set(index), {"ctx", "kind", "net", "serial", "issued", "h", "pool_root", "prev", "size", "asns",
                                      "pages"})
        self.assertGreater(len(pages), 1)
        self.assertTrue(all(len(self.w.read(f"network-pool-{k}.json")) < 3_000 for k in range(1, len(pages) + 1)))
        pool = self.w.pool()
        self.assertEqual((len(pool["entries"]), pool["size"]), (20, 20))
        self.assertEqual(jury.pool_root(pool["entries"]), pool["pool_root"])
        self.assertEqual([e["node"] for e in pool["entries"]], sorted(e["node"] for e in pool["entries"]))

    def test_the_pool_pages_that_are_left_over_leave_the_public_directory(self):
        before = len(self.w.pages("pool")[1])
        with mock.patch.object(authority, "PAGE_MAX", 1_500_000):
            self.w.t += HOUR
            self.w.beat_all()
            self.w.cycle()
        self.assertEqual(len(self.w.pages("pool")[1]), 1)
        self.assertEqual(sorted(n for n in os.listdir(self.w.out) if n.startswith("network-pool-")),
                         ["network-pool-1.json"])
        self.assertGreater(before, 1)


class PoolAudit(unittest.TestCase):
    """Quien audite baja todas las páginas, comprueba los hashes, las junta y comprueba la raíz y el tamaño."""

    def setUp(self):
        self.w = mature(self)
        with mock.patch.object(authority, "PAGE_MAX", 3_000):
            self.w.cycle()

    def reader(self, directory=None):
        directory = directory or self.w.out

        def read(name):
            with open(os.path.join(directory, name), "rb") as f:
                return f.read()
        return read

    def audit(self, directory=None, **kw):
        return authority.audit_pool(self.reader(directory), master=MASTER_PUB, now=self.w.t, **kw)

    def copy(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        directory = os.path.join(directory, "out")
        shutil.copytree(self.w.out, directory)
        return directory

    def rewrite_index(self, directory, mutate):
        path = os.path.join(directory, "network-pool.json")
        with open(path) as f:
            outer = json.load(f)
        body = consensus.unseal(outer["pool"], NAS_PUB)
        mutate(body)
        outer["pool"] = consensus.seal(body, NAS)
        with open(path, "w") as f:
            json.dump(outer, f)

    def test_the_published_pool_audits_clean(self):
        result = self.audit()
        index = self.w.published("network-pool.json", "pool")
        self.assertEqual((result["size"], result["pages"], result["pool_root"], result["h"]),
                         (20, len(index["pages"]), index["pool_root"], index["h"]))
        self.assertGreater(result["pages"], 1)

    def test_a_page_that_was_touched_is_found(self):
        """Un solo valor cambiado, con JSON válido y todo lo demás en su sitio: solo el hash del índice lo delata."""
        directory = self.copy()
        path = os.path.join(directory, "network-pool-2.json")
        with open(path, "rb") as f:
            page = json.loads(f.read())
        page["entries"][0]["country"] = "ZZ"
        with open(path, "wb") as f:
            f.write(jury.canonical(page))
        with self.assertRaisesRegex(ValueError, "page 2 does not match the hash"):
            self.audit(directory)

    def test_a_page_that_says_it_belongs_elsewhere_is_found_even_when_its_hash_is_right(self):
        index, pages = self.w.pages("pool")
        for field, value in (("ctx", "arx-pool-page-v2"), ("net", "lab"), ("h", index["h"] - 1), ("page", 2),
                             ("entries", {})):
            directory = self.copy()
            page = {**pages[0], field: value}
            raw = jury.canonical(page)
            with open(os.path.join(directory, "network-pool-1.json"), "wb") as f:
                f.write(raw)
            self.rewrite_index(directory, lambda body, r=raw: body.update(
                {"pages": [hashlib.sha256(r).hexdigest()] + body["pages"][1:]}))
            with self.assertRaisesRegex(ValueError, "page 1 is not a page of this snapshot", msg=field):
                self.audit(directory)

    def test_a_missing_page_is_found(self):
        directory = self.copy()
        os.unlink(os.path.join(directory, "network-pool-2.json"))
        with self.assertRaisesRegex(ValueError, "page 2"):
            self.audit(directory)

    def test_a_page_of_another_snapshot_is_found(self):
        old = self.copy()
        self.w.t += HOUR
        self.w.beat_all()
        with mock.patch.object(authority, "PAGE_MAX", 3_000):
            self.w.cycle()
        directory = self.copy()
        shutil.copy(os.path.join(old, "network-pool-1.json"), os.path.join(directory, "network-pool-1.json"))
        with self.assertRaisesRegex(ValueError, "page 1"):
            self.audit(directory)

    def test_an_index_that_lies_about_the_size_or_the_root_is_found(self):
        for field, value, why in (("size", 21, "size"), ("pool_root", "0" * 64, "root")):
            directory = self.copy()
            self.rewrite_index(directory, lambda body, f=field, v=value: body.update({f: v}))
            with self.assertRaisesRegex(ValueError, why):
                self.audit(directory)

    def test_entries_out_of_key_order_are_found(self):
        directory = self.copy()
        index, pages = self.w.pages("pool")
        page = dict(pages[0])
        page["entries"] = list(reversed(page["entries"]))
        raw = jury.canonical(page)
        with open(os.path.join(directory, "network-pool-1.json"), "wb") as f:
            f.write(raw)
        self.rewrite_index(directory, lambda body: body.update({"pages": [hashlib.sha256(raw).hexdigest()] + body["pages"][1:]}))
        with self.assertRaisesRegex(ValueError, "order"):
            self.audit(directory)

    def test_a_repeated_entry_is_found(self):
        directory = self.copy()
        index, pages = self.w.pages("pool")
        page = dict(pages[0])
        page["entries"] = [page["entries"][0]] + page["entries"]                  # la misma entrada dos veces seguidas
        raw = jury.canonical(page)
        with open(os.path.join(directory, "network-pool-1.json"), "wb") as f:
            f.write(raw)
        everything = [e for p in [page] + pages[1:] for e in p["entries"]]

        def mutate(body):
            body.update({"size": len(everything), "pool_root": jury.pool_root(everything),
                         "pages": [hashlib.sha256(raw).hexdigest()] + body["pages"][1:]})
        self.rewrite_index(directory, mutate)
        with self.assertRaisesRegex(ValueError, "order"):
            self.audit(directory)

    def test_an_index_that_is_not_the_networks_is_not_audited(self):
        with self.assertRaisesRegex(ValueError, "delegation|signature"):
            authority.audit_pool(self.reader(), master=secret("otra").hex(), now=self.w.t)
        with self.assertRaisesRegex(ValueError, "net"):
            self.audit(expect_net="lab")

    def rewrite_outer(self, directory, field, mutate, key):
        """Rehace `field` ('delegation' o 'pool') del índice con `mutate(cuerpo)` y la firma de `key`."""
        path = os.path.join(directory, "network-pool.json")
        with open(path) as f:
            outer = json.load(f)
        signer = MASTER_PUB if field == "delegation" else NAS_PUB
        body = consensus.unseal(outer[field], signer)
        mutate(body)
        outer[field] = consensus.seal(body, key)
        with open(path, "w") as f:
            json.dump(outer, f)

    def test_an_index_that_is_not_a_pool_index_is_not_audited(self):
        for field, value in (("ctx", "arx-panels-v1"), ("kind", "network-panels")):
            directory = self.copy()
            self.rewrite_index(directory, lambda body, f=field, v=value: body.update({f: v}))
            with self.assertRaisesRegex(ValueError, "malformed", msg=field):
                self.audit(directory)

    def test_the_command_line_audits_against_the_net_of_the_state_it_runs_on(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        lab = World(root, [Node(i, asn=64500, country="ES", prefix="mismo") for i in range(3)], net="lab")
        self.addCleanup(lab.authority.close)
        lab.beat_all()
        lab.cycle()
        self.assertTrue(os.path.exists(os.path.join(lab.out, "network-pool.json")))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = authority.main(["pool", "--state", self.w.state, "--master", MASTER_PUB, "--source", lab.out],
                                  resolve=NOWHERE, clock=lambda: lab.t, log=self.w.logs.append)
        data = json.loads(out.getvalue())
        self.assertEqual((code, data["audit"]["ok"]), (1, False))
        self.assertIn("net", data["audit"]["error"])

    def test_a_delegation_out_of_its_window_is_not_audited(self):
        for shift in (40 * DAY, -40 * DAY):                      # ya caducada / aún no vigente
            with self.assertRaisesRegex(ValueError, "delegation"):
                authority.audit_pool(self.reader(), master=MASTER_PUB, now=self.w.t + shift)

    def test_a_delegation_longer_than_thirty_days_is_not_audited(self):
        directory = self.copy()

        def stretch(body):
            start = datetime.fromisoformat(body["not_before"])
            body["not_after"] = (start + timedelta(days=31)).isoformat(timespec="seconds")
        self.rewrite_outer(directory, "delegation", stretch, MASTER)
        with self.assertRaisesRegex(ValueError, "delegation"):
            self.audit(directory)

    def test_an_index_signed_by_another_key_than_the_delegated_one_is_not_audited(self):
        directory = self.copy()
        self.rewrite_outer(directory, "pool", lambda body: None, secret("otra"))
        with self.assertRaisesRegex(ValueError, "signature"):
            self.audit(directory)

    def test_a_delegation_of_another_net_is_not_audited(self):
        directory = self.copy()
        self.rewrite_outer(directory, "delegation", lambda body: body.update({"net": "lab"}), MASTER)
        with self.assertRaisesRegex(ValueError, "net"):
            self.audit(directory)

    def test_the_command_line_audits_what_the_state_published_and_what_the_relay_serves(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = authority.main(["pool", "--state", self.w.state, "--master", MASTER_PUB], resolve=NOWHERE,
                                  clock=lambda: self.w.t, log=self.w.logs.append)
        data = json.loads(out.getvalue())
        self.assertEqual((code, data["size"], data["audit"]["ok"], data["audit"]["size"]), (0, 20, True, 20))
        asked = []

        def get(url):
            asked.append(url)
            return self.w.read(url.rsplit("/", 1)[1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            authority.main(["pool", "--state", self.w.state, "--master", MASTER_PUB, "--source",
                            "https://relay.test/vaccines"], resolve=NOWHERE, get=get, clock=lambda: self.w.t,
                           log=self.w.logs.append)
        self.assertTrue(json.loads(out.getvalue())["audit"]["ok"])
        self.assertEqual(asked[0], "https://relay.test/vaccines/network-pool.json")
        self.assertEqual(len(asked), 1 + json.loads(out.getvalue())["audit"]["pages"])

    def test_a_state_that_has_published_nothing_and_has_no_source_is_not_audited_and_says_so(self):
        with self.w.authority.store.tx():
            self.w.authority.store.db.execute("DELETE FROM meta WHERE k = 'out'")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = authority.main(["pool", "--state", self.w.state, "--master", MASTER_PUB], resolve=NOWHERE,
                                  clock=lambda: self.w.t, log=self.w.logs.append)
        data = json.loads(out.getvalue())
        self.assertEqual((code, data["audit"]["ok"], data["size"]), (1, False, 20))      # el resumen sigue ahí
        self.assertIn("not audited", data["audit"]["error"])

    def test_the_command_line_says_so_when_the_audit_fails(self):
        os.unlink(os.path.join(self.w.out, "network-pool-2.json"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = authority.main(["pool", "--state", self.w.state, "--master", MASTER_PUB], resolve=NOWHERE,
                                  clock=lambda: self.w.t, log=self.w.logs.append)
        data = json.loads(out.getvalue())
        self.assertEqual((code, data["audit"]["ok"]), (1, False))
        self.assertIn("page 2", data["audit"]["error"])


if __name__ == "__main__":
    unittest.main()
