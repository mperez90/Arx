"""0.1.3 · B69 · la segunda firma de la red (el relevo) y su registro público: la cadena y sus vectores, lo que hace un
Arx con y sin ella, la llave del relevo en el productor, el repaso de la autoridad, las cabezas en el testigo y una
vuelta entera con el Worker de verdad.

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
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for part in ("src", os.path.join("tools", "vaccines"), os.path.join("tools", "network")):
    sys.path.insert(0, os.path.join(HERE, "..", part))

import authority  # noqa: E402
import feed  # noqa: E402
import publiclog  # noqa: E402
import test_0123_authority as base  # noqa: E402
from test_0112_canarios_e2e import SERVE, _node_ok  # noqa: E402
from test_0123_authority import HOUR, MASTER, MASTER_PUB, NAS, NAS_PUB, Node, World, secret  # noqa: E402

from arx import config, consensus, ed25519, jury, relaylog  # noqa: E402
from arx.modules import response, vaccines  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

RELAY, RELAY2 = secret("relay", 1), secret("relay", 2)
RELAY_PUB = ed25519.public_key(RELAY).hex()
NOW = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
DAY = timedelta(days=1)
URL = "https://relay.test/vaccines/network.json"


def vectors(name: str) -> dict:
    with open(os.path.join(HERE, "vectors", name), encoding="utf-8") as f:
        return json.load(f)


class Vectors(unittest.TestCase):
    """Los mismos ficheros que comprueba el Worker (test/cosign.test.mjs)."""

    def test_the_chain(self):
        v = vectors("netlog.json")
        self.assertEqual(relaylog.genesis(v["net"]), v["heads"][0])
        self.assertEqual(list(relaylog.walk(0, v["heads"][0], v["entries"]).values()), v["heads"])

    def test_the_draw(self):
        v = vectors("jury.json")
        self.assertEqual(jury.pool_root(v["pool"]), v["pool_root"])
        for t in v["times"]:
            self.assertEqual((jury.draw_time(t["at"]), jury.drand_round(t["at"]), jury.pool_hour(t["at"])),
                             (t["draw_time"], t["round"], t["pool_hour"]))
        for s in v["sizes"]:
            n = jury.jury_size(s["pool"])
            self.assertEqual((n, jury.need(n)), (s["n"], s["need"]))
        for c in v["draw"]:
            got = jury.draw(c["cid"], c["round"], c["randomness"], v["pool"], c["reporter"], net=c["net"],
                            recused=frozenset(c["recused"]), keep=c["keep"], others=c["others"])
            self.assertEqual(got and [p["node"] for p in got], c["panel"], c["cid"])

    def test_a_series_that_is_not_consecutive_is_not_a_chain(self):
        v = vectors("netlog.json")
        self.assertIsNone(relaylog.walk(0, v["heads"][0], v["entries"][1:]))
        self.assertIsNone(relaylog.walk(0, v["heads"][0], [[1, "other.json", "0" * 64, 1]]))
        self.assertIsNone(relaylog.walk(0, v["heads"][0], [[1, "network.json", "0" * 63, 1]]))


class Cosigner:
    """El relevo, con su registro: firma cada índice y sirve sus páginas."""

    def __init__(self, key=RELAY, serial=1, net="prod", tail=64):
        self.key, self.serial, self.net, self.tail = key, serial, net, tail
        self.entries, self.heads, self.purged = [], [relaylog.genesis(net)], 0

    def delegation(self, now=NOW, **over):
        return consensus.seal({"kind": "relay-delegation", "ctx": "arx-delegation-v1", "net": self.net, "serial": self.serial,
                               "relay_key": ed25519.public_key(self.key).hex(), "not_before": (now - DAY).isoformat(),
                               "not_after": (now + 20 * DAY).isoformat(), **over}, MASTER)

    def add(self, name, doc, at):
        n = len(self.entries) + 1
        self.entries.append([n, name, doc, at])
        self.heads.append(relaylog.link(self.heads[-1], n, name, doc, at))

    def fill(self, count, at=1):
        for i in range(count):
            self.add("network-pool.json", hashlib.sha256(f"{at}|{i}".encode()).hexdigest(), at)

    def sign(self, outer, part, name="network.json", now=NOW, **over):
        doc, at = hashlib.sha256(base64.b64decode(outer[part]["payload"])).hexdigest(), int(now.timestamp())
        self.add(name, doc, at)
        n = len(self.entries)
        first = max(0, n - self.tail)
        body = {"ctx": "arx-relay-sign-v1", "net": self.net, "name": name, "doc": doc, "at": at, "ok": True, "out": [],
                "entry": n, "log": {"n": n, "head": self.heads[n]}, **over}
        return {**outer, "relay": {"delegation": self.delegation(now), "sign": consensus.seal(body, self.key),
                                   "log": {"from": {"n": first, "h": self.heads[first]}, "entries": self.entries[first:]}}}

    def head(self, now=NOW, n=None):
        n = len(self.entries) if n is None else n
        return consensus.seal({"ctx": "arx-relay-head-v1", "net": self.net, "n": n, "head": self.heads[n],
                               "at": int(now.timestamp())}, self.key)

    def page(self, url):
        k = int(url.rsplit("-", 1)[1][:-5])
        rows = self.entries[(k - 1) * relaylog.PAGE:k * relaylog.PAGE]
        if not rows:
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO())
        rows = [r for r in rows if r[0] > self.purged]
        if not rows:
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO())
        return json.dumps({"ctx": "arx-netlog-page-v1", "net": self.net, "page": k, "entries": rows,
                           "first": [rows[0][0], self.heads[rows[0][0]]]}).encode()


class Host(unittest.TestCase):
    """Un Arx con su propio estado que lee el canal con `vaccines.update_network`, tal cual."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d + "/s", "ARX_CONFIG_DIR": d + "/c"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(d + "/s")
        os.makedirs(d + "/c")
        self.events = []
        p = mock.patch.object(response, "record", self.events.append)
        p.start()
        self.addCleanup(p.stop)
        self.relay, self.serial = Cosigner(), 0

    def outer(self, now=NOW, relay_from=None, serial=None):
        self.serial = serial or self.serial + 1
        d = {"ctx": "arx-delegation-v1", "kind": "network-delegation", "net": "prod", "network_key": NAS_PUB, "serial": 1,
             "not_before": (now - DAY).isoformat(), "not_after": (now + 20 * DAY).isoformat()}
        if relay_from:
            d["relay_from"] = relay_from.isoformat()
        body = {"kind": "network-feed", "net": "prod", "serial": self.serial, "issued": now.isoformat(), "items": []}
        return {"delegation": consensus.seal(d, MASTER), "feed": consensus.seal(body, NAS)}

    def update(self, outer, now=NOW):
        return vaccines.update_network(fetch=lambda url: json.dumps(outer).encode(), pubkey=MASTER_PUB, cfg={}, now=now)

    def kinds(self):
        return [e["kind"] for e in self.events]

    def test_an_index_without_the_second_signature_still_applies_before_the_date(self):
        self.assertTrue(self.update(self.outer())["ok"])
        self.assertTrue(self.update(self.outer(relay_from=NOW + DAY))["ok"])
        self.assertEqual(self.events, [])

    def test_from_the_date_on_both_signatures_are_needed(self):
        since = NOW - DAY
        r = self.update(self.outer(relay_from=since))
        self.assertFalse(r["ok"])
        self.assertIn("relevo", r["reason"])
        self.update(self.outer(relay_from=since))
        self.assertEqual(self.kinds(), ["vaccine_rejected"])              # por lo mismo, se dice una vez
        self.assertTrue(self.update(self.relay.sign(self.outer(relay_from=since), "feed"))["ok"])
        self.assertIn("dos firmas", relaylog.status_line(NOW))

    def test_the_date_stays_even_if_a_later_delegation_does_not_carry_it(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(relay_from=NOW - DAY), "feed"))["ok"])
        self.assertFalse(self.update(self.outer())["ok"])

    def test_the_date_can_come_in_the_revocation_list(self):
        out = self.outer()
        out["revocations"] = feed.revocations(MASTER, relay_from=(NOW - DAY).isoformat(), now=NOW)
        self.assertFalse(self.update(out)["ok"])

    def test_a_signature_of_another_key_document_or_name_is_not_the_relays(self):
        for change in ("key", "doc", "name", "net", "head"):
            with self.subTest(change):
                relay, outer = Cosigner(), self.outer(relay_from=NOW - DAY)
                if change == "key":
                    signed = relay.sign(outer, "feed")
                    signed["relay"]["sign"] = consensus.seal(consensus.unseal(signed["relay"]["sign"], RELAY_PUB), RELAY2)
                elif change == "doc":
                    signed = {**relay.sign(self.outer(relay_from=NOW - DAY), "feed"), "feed": outer["feed"]}
                elif change == "head":
                    signed = relay.sign(outer, "feed", log={"n": 1, "head": "0" * 64})
                else:
                    signed = relay.sign(outer, "feed", **{change: "lab" if change == "net" else "network-pool.json"})
                self.assertFalse(self.update(signed)["ok"])

    def test_what_the_relay_does_not_back_waits_only_once_it_is_required(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed", ok=False))["ok"])
        self.assertFalse(self.update(self.relay.sign(self.outer(relay_from=NOW - DAY), "feed", ok=False))["ok"])

    def test_the_cases_the_relay_backs_can_come_by_name(self):
        a, b, c = ("%064x" % i for i in range(3))

        def cases(**over):
            outer = self.relay.sign(self.outer(relay_from=NOW - DAY), "feed", **over)
            v = relaylog.check(outer, "network.json", "feed", consensus.unseal(outer["delegation"], MASTER_PUB), MASTER_PUB,
                               "prod", {}, NOW)
            return [v.ok] + [v.leaves_out(x) for x in (a, b, c, None)]
        self.assertEqual(cases(), [True, False, False, False, False])
        self.assertEqual(cases(out=[b]), [True, False, True, False, False])
        self.assertEqual(cases(only=[a, "x"]), [True, False, True, True, True])
        self.assertEqual(cases(only=[]), [True, True, True, True, True])
        self.assertEqual(cases(only="all"), [True, True, True, True, True])

    def test_the_state_keeps_only_what_has_its_form(self):
        h = "ab" * 32
        good = {"heads": {"7": h}, "gaps": [{"from": [7, h], "to": [9, h], "at": 5, "tries": 1, "tried": 6}],
                "tip": [9, h, 5], "relay_key": RELAY_PUB, "relay_from": NOW.isoformat(), "delegation_serial": 3}
        config.write_json(relaylog._path(), good)
        self.assertEqual(relaylog.load(), good)
        bad = {"heads": {"7": h, "x": h, "-1": h, "8": 5, "٣": h}, "tip": ["9", h, 5], "relay_key": 4, "relay_from": "soon",
               "delegation_serial": "3", "fork": "yes",
               "gaps": [5, {}, {"from": [7, h]}, {"from": [9, h], "to": [7, h], "at": 5}, {"from": "a", "to": [7, h], "at": 1},
                        {"from": [1, h], "to": [7, h], "at": 5, "tried": "x"}]}
        config.write_json(relaylog._path(), bad)
        self.assertEqual(relaylog.load(), {"heads": {"7": h}, "gaps": []})
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.assertEqual(relaylog.tip()["n"], 1)
        self.assertIsInstance(relaylog.status_line(NOW), str)

    def test_a_revoked_relay_key_does_not_sign(self):
        out = self.relay.sign(self.outer(relay_from=NOW - DAY), "feed")
        out["revocations"] = feed.revocations(MASTER, relay_revoked=[RELAY_PUB], now=NOW)
        self.assertFalse(self.update(out)["ok"])

    def test_the_log_must_continue_the_one_already_seen(self):
        self.relay.fill(3)
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        other = Cosigner()
        other.fill(5, at=2)
        self.assertTrue(self.update(other.sign(self.outer(), "feed"))["ok"])   # aún no hace falta: solo se dice
        self.assertEqual(self.kinds(), ["network_log_fork"])
        self.assertFalse(self.update(other.sign(self.outer(relay_from=NOW - DAY), "feed"))["ok"])
        self.assertEqual(self.kinds().count("network_log_fork"), 1)
        fresh = Cosigner(RELAY2, serial=2)                                     # la maestra delega otra llave: otra historia
        self.assertTrue(self.update(fresh.sign(self.outer(relay_from=NOW - DAY), "feed"))["ok"])

    def test_the_head_of_a_beat_is_compared_with_the_index(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.relay.fill(2)
        relaylog.note_head(self.relay.head(), "prod", NOW.timestamp())
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.assertEqual(self.events, [])
        other = Cosigner()
        other.fill(3, at=9)
        relaylog.note_head(other.head(), "prod", NOW.timestamp())
        self.assertEqual(self.kinds(), ["network_log_fork"])

    def test_a_stretch_not_seen_is_checked_with_the_pages(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.relay.fill(5 * relaylog.PAGE)
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.assertIn("1 tramo", relaylog.status_line(NOW))
        asked, t = [], NOW.timestamp()
        fetch = lambda url: asked.append(url) or self.relay.page(url)  # noqa: E731
        self.assertEqual(relaylog.catch_up(URL, "prod", fetch, now=t), 1)
        self.assertEqual(len(asked), relaylog.PAGES_PER_CYCLE)
        self.assertEqual(relaylog.catch_up(URL, "prod", fetch, now=t + 1), 0)
        n = len(asked)
        relaylog.catch_up(URL, "prod", fetch, now=t + 2)                       # sin nada pendiente no pide nada
        self.assertEqual((len(asked), self.events), (n, []))

    def test_a_stretch_nobody_shows_is_told_after_two_days(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        self.relay.fill(200)
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])

        def nothing(url):
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO())
        relaylog.catch_up(URL, "prod", nothing, now=NOW.timestamp())
        self.assertEqual(self.events, [])
        relaylog.catch_up(URL, "prod", nothing, now=NOW.timestamp() + 3 * 86400)
        self.assertEqual([(e["kind"], e["sev"]) for e in self.events], [("network_log_fork", "med")])

    def test_a_stretch_that_never_joins_is_another_history(self):
        self.assertTrue(self.update(self.relay.sign(self.outer(), "feed"))["ok"])
        other = Cosigner()
        other.fill(200, at=4)
        self.assertTrue(self.update(other.sign(self.outer(), "feed"))["ok"])
        for i in range(relaylog.GAP_TRIES):
            self.assertEqual(self.events, [])
            relaylog.catch_up(URL, "prod", other.page, now=NOW.timestamp() + i * relaylog.GAP_RETRY_S)
        self.assertEqual([(e["kind"], e["sev"]) for e in self.events], [("network_log_fork", "high")])


class Producer(unittest.TestCase):
    def test_the_relay_key_and_its_delegation(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.assertEqual(feed.main(["relay-keygen", "--out", d]), 0)
        self.assertEqual(os.stat(d + "/arx-relay.key").st_mode & 0o777, 0o600)
        sealed = feed.delegate(MASTER, RELAY_PUB, 30, 4, kind="relay")
        body = consensus.unseal(sealed, MASTER_PUB)
        self.assertEqual((body["kind"], body["relay_key"], body["serial"]), ("relay-delegation", RELAY_PUB, 4))
        req = feed.relay_request(MASTER, sealed)
        inner = consensus.unseal(req, MASTER_PUB)
        self.assertEqual((req["node"], inner["ctx"], inner["delegation"]), (MASTER_PUB, "arx-relay-delegation-v1", sealed))
        with self.assertRaises(ValueError):
            feed.relay_request(MASTER, feed.delegate(MASTER, NAS_PUB, 30, 1, kind="network"))
        with self.assertRaises(ValueError):                                    # una llave retirada no se delega más
            feed.delegate(MASTER, RELAY_PUB, 30, 5, kind="relay", revoked={RELAY_PUB})

    def test_the_date_only_moves_earlier(self):
        first = feed.revocations(MASTER, relay_from="2027-02-01T00:00:00+00:00")
        later = feed.revocations(MASTER, previous=first, relay_from="2027-03-01")
        earlier = feed.revocations(MASTER, previous=later, relay_from="2027-01-15")
        kept = feed.revocations(MASTER, previous=earlier, relay_revoked=[RELAY_PUB])
        got = [consensus._parse(consensus.unseal(x, MASTER_PUB)["relay_from"]).date().isoformat()
               for x in (first, later, earlier, kept)]
        self.assertEqual(got, ["2027-02-01", "2027-02-01", "2027-01-15", "2027-01-15"])
        self.assertEqual(consensus.unseal(kept, MASTER_PUB)["relay_revoked"], [RELAY_PUB])
        with self.assertRaises(ValueError):
            feed.revocations(MASTER, relay_from="soon")


class AuthorityAudit(unittest.TestCase):
    """La autoridad repasa el registro del relevo: lo que hay en él salió de ella."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(base.tearDownModule)          # cierra las autoridades que abre World
        self.w = World(self.d, [Node(i) for i in range(3)])
        self.relay, self.answer = Cosigner(), {}
        self.raw, self.refuse, self.urls, self.said = True, None, [], None
        post = self.w.relay.post

        def cosigned(url, raw):
            path = url.split("relay.test", 1)[1]
            self.urls.append(path)
            head, _, tail = raw.partition(b"\n")
            req = json.loads(base64.b64decode(json.loads(head)["payload"]))
            if not self.raw and path in (authority.PUT_PATH, authority.PREPARE_PATH):
                raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO())
            if req.get("signed") and self.refuse:
                raise urllib.error.HTTPError(url, 503, "no", {}, io.BytesIO(json.dumps(
                    {"error": "second signature", "relay": self.refuse}).encode()))
            out = post(url, raw)
            if path == authority.PREPARE_PATH:
                cases = self.w.relay.prepared[-1][1]
                part = json.loads(base64.b64decode(cases[publiclog.part_of(req["name"])]["payload"]))
                kept = [c["case_id"] for c in part.get("items", part.get("entries", []))]
                return json.dumps({"ok": True, "relay": {"ok": True, "pending": 0, "out": 0, "kept": kept,
                                                         **(self.said or {})}}).encode()
            if relaylog.known_name(req.get("name")) and path in (authority.PUT_PATH, authority.PUBLISH_PATH):
                index = json.loads(tail or req["body"])
                doc = hashlib.sha256(base64.b64decode(index[publiclog.part_of(req["name"])]["payload"])).hexdigest()
                self.relay.add(req["name"], doc, int(self.w.t))
                n = len(self.relay.entries)
                relay = {"ok": True, "out": 0, "pending": 0, "n": n, "head": self.relay.heads[n], **self.answer}
                out = json.dumps({**json.loads(out), "relay": relay}).encode()
            return out

        def get(url):
            return self.relay.page(url) if "network-log-" in url else self.w.drand.get(url)
        self.w.authority = self.w.make(post=cosigned, get=get)

    def alerts(self):
        return [x for x in self.w.logs if "ALERT public log" in x]

    def test_its_own_entries_are_its_own(self):
        self.w.ready_for_a_report()
        st = self.w.authority.status()["public_log"]
        self.assertGreater(st["entry"], 0)
        self.assertEqual((st["head"], st["not_ours"], st["other_histories"]),
                         (self.relay.heads[st["entry"]], [], []))
        self.assertEqual(self.alerts(), [])

    def test_an_entry_from_elsewhere_and_another_head_are_told_once(self):
        self.w.ready_for_a_report()
        self.relay.add("network-panels.json", "ab" * 32, int(self.w.t))
        node = self.w.nodes[0]
        self.w.t += 60
        env = node.sealed({**json.loads(base64.b64decode(node.beat(int(self.w.t), "prod")["payload"])),
                           "log": {"n": 1, "head": "cd" * 32}})
        self.w.relay.beat(node, env)
        for _ in range(3):
            self.w.t += HOUR
            self.w.beat_all(self.w.nodes[1:])
            self.w.cycle()
        st = self.w.authority.status()["public_log"]
        self.assertEqual(len(st["not_ours"]), 1)
        self.assertEqual(st["other_histories"], [{"n": 1, "head": "cd" * 32, "seen_by": 1}])
        self.assertEqual(len(self.alerts()), 2)

    def test_what_the_relay_does_not_back_yet_is_uploaded_again(self):
        self.answer = {"pending": 1}
        self.w.ready_for_a_report()
        n = len(self.relay.entries)
        self.w.cycle()
        self.assertGreater(len(self.relay.entries), n)
        self.answer = {}
        self.w.cycle()
        n = len(self.relay.entries)
        self.w.cycle()
        self.assertEqual(len(self.relay.entries), n)

    def test_the_documents_go_raw_once_the_relay_has_signed_and_the_old_way_if_it_stops_knowing(self):
        self.w.ready_for_a_report()
        self.assertEqual([u for u in self.urls if u in (authority.PUBLISH_PATH, authority.PUT_PATH)][0],
                         authority.PUBLISH_PATH)          # el primero, por la ruta de siempre
        self.assertIn(authority.PUT_PATH, self.urls)
        self.raw, self.urls[:] = False, []
        self.w.t += HOUR
        self.w.beat_all()
        self.w.cycle()
        self.assertIn(authority.PUBLISH_PATH, self.urls)
        self.assertEqual(json.loads(self.w.relay.published["network-pool.json"]["body"]), json.loads(
            self.w.read("network-pool.json")))

    def test_an_index_without_its_second_signature_is_not_replaced_once_both_are_required(self):
        self.w.ready_for_a_report()
        before = self.w.relay.published["network-pool.json"]
        self.w.authority._two_signatures = lambda: True
        self.refuse = {"ok": False, "why": "not from this pool"}
        self.w.t += HOUR
        self.w.beat_all()
        self.w.cycle()
        self.assertEqual(self.w.relay.published["network-pool.json"], before)
        self.assertTrue(any("no second signature: not from this pool" in x for x in self.w.logs))
        self.refuse = None
        self.w.cycle()                                                  # y se vuelve a intentar solo
        self.assertNotEqual(self.w.relay.published["network-pool.json"]["sha256"], before["sha256"])

    def test_an_answer_without_a_signature_does_not_count_when_there_was_one_before(self):
        log = self.w.authority.public_log
        self.assertTrue(log.answered("network.json", None))
        self.assertFalse(log.answered("network.json", None, required=True))
        self.assertTrue(log.answered("network-feed-1.json", None, required=True))
        log.answered("network.json", {"ok": True, "n": 1, "head": "ab" * 32, "key": "a" * 16})
        self.assertFalse(log.answered("network.json", None))

    def test_the_heads_of_the_nodes_count_for_the_key_that_signs_today(self):
        log, heads = self.w.authority.public_log, lambda: {r["src"] for r in self.w.authority.store.all(
            "SELECT src FROM log_heads")}
        good = {"ok": True, "n": 3, "head": "ab" * 32}
        log.answered("network.json", {**good, "key": "a" * 16})
        log.head("n1", 2, "cd" * 32, "a" * 16)
        log.head("n2", 2, "cd" * 32, "b" * 16)
        self.assertEqual(heads(), {"relay", "n1"})
        log.answered("network.json", {**good, "key": "b" * 16})
        self.assertEqual(heads(), {"relay"})
        self.assertTrue(any("signs with another key" in x for x in self.w.logs))

    def test_a_log_whose_old_entries_are_gone_is_read_from_the_oldest_one_served(self):
        self.relay.fill(1700)
        self.relay.purged = 700
        self.w.ready_for_a_report()
        st = self.w.authority.status()["public_log"]
        self.assertEqual((st["entry"], st["head"]), (len(self.relay.entries), self.relay.heads[-1]))
        self.assertEqual(self.alerts(), [])
        self.assertTrue(any("the oldest one the relay serves" in x for x in self.w.logs))

    def test_forgetting_reads_the_log_from_the_start(self):
        self.w.ready_for_a_report()
        self.w.authority.public_log.forget()
        self.assertIsNone(self.w.authority.status()["public_log"]["entry"])


class WitnessHeads(unittest.TestCase):
    def test_two_servers_with_another_head_for_the_same_entry(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        w = ws.Witness(Path(d), notify_fn=lambda *a: None, quiet=True)
        a, b, c = ({"id": x * 32, "host": f"srv-{x}"} for x in "abc")
        w.agents.update({x["id"]: x for x in (a, b, c)})
        with mock.patch.object(w, "alert") as alert:
            w._netlog_check(a, {"n": 7, "head": "11" * 32, "key": "k1"})
            w._netlog_check(b, {"n": 7, "head": "11" * 32, "key": "k1"})
            w._netlog_check(b, {"n": 8, "head": "22" * 32, "key": "k1"})
            w._netlog_check(c, {"n": 7, "head": "33" * 32, "key": "k2"})       # la llave nueva del relevo: otro registro
            w._netlog_check(c, {"n": "7", "head": None})
            alert.assert_not_called()
            w._netlog_check(a, {"n": 8, "head": "44" * 32, "key": "k1"})
            self.assertEqual(alert.call_args[0][1:3], ("high", "netlog|8"))
            self.assertIn("srv-b", alert.call_args[0][3])
        for n in range(200):
            w._netlog_check(a, {"n": n + 9, "head": "55" * 32, "key": "k1"})
        self.assertEqual(len(a["netlog"]), ws.NETLOG_KEEP)


@unittest.skipUnless(_node_ok(), "sin Node con node:sqlite sin bandera (22.13+)")
class RealRelay(unittest.TestCase):
    """La autoridad y el productor (Python) contra el Worker de verdad (JavaScript), y un Arx que lee el resultado."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d + "/s", "ARX_CONFIG_DIR": self.d + "/c"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(self.d + "/s")
        os.makedirs(self.d + "/c")
        self.start()
        self.addCleanup(self.stop)
        self.delegation = self.d + "/delegation.json"
        config.write_json(Path(self.delegation), feed.delegate(
            MASTER, NAS_PUB, 20, 1, now=datetime.now(timezone.utc) - DAY, kind="network", net="lab",
            relay_from=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()))
        self.logs = []

    def start(self, key=RELAY):
        """Un relevo con su base recién creada."""
        self.proc = subprocess.Popen(["node", "--no-warnings", SERVE, NAS_PUB, "example-echo.net", "4"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                     env={**os.environ, "TEST_MASTER_PUBKEY": MASTER_PUB, "TEST_RELAY_SIGN_KEY": key.hex() + "\n"})
        line = self.proc.stdout.readline().strip()
        if not line.isdigit():
            self.stop()
            self.skipTest("el Worker local no arrancó")
        self.url = f"http://127.0.0.1:{int(line)}"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stdout.close()

    def authority(self, name):
        a = authority.Authority(os.path.join(self.d, name), "lab", worker=self.url, secret=NAS, delegation=self.delegation,
                                out=os.path.join(self.d, name + "-public"), master=MASTER_PUB, resolve=lambda *a, **k: [],
                                log=self.logs.append)
        self.addCleanup(a.close)
        return a

    def update(self):
        def fetch(url):
            with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - 127.0.0.1
                return r.read()
        return vaccines.update_network(fetch=fetch, pubkey=MASTER_PUB,
                                       cfg={"network": {"net": "lab", "feed_url": self.url + "/vaccines/network.json"}})

    def beats(self, nodes):
        for n in nodes:
            req = urllib.request.Request(self.url + "/network/v1/beat", method="POST",
                                         data=json.dumps(n.beat(int(time.time()), "lab")).encode(),
                                         headers={"X-Arx-Lab-Attrs": "64500,NL,203.0.113.9"})
            with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - 127.0.0.1
                self.assertEqual(r.status, 200)

    def delegate_relay(self, pub=RELAY_PUB, serial=1):
        sealed = feed.delegate(MASTER, pub, 20, serial, now=datetime.now(timezone.utc) - DAY, kind="relay", net="lab")
        status, out = feed.post_json(self.url + "/network/v1/relay-delegation", feed.relay_request(MASTER, sealed, net="lab"))
        self.assertEqual(status, 200, out)

    def one_relay(self):
        """Tres nodos, un ciclo con las dos firmas publicado y un Arx al día; la autoridad ya guardó la copia."""
        self.delegate_relay()
        self.beats([Node(i) for i in range(3)])
        a = self.authority("one")
        a.cycle()
        self.assertTrue(self.update()["ok"], self.logs)
        return a

    def test_a_new_database_goes_on_from_the_copy(self):
        a = self.one_relay()
        self.assertEqual(a.status()["relay_copy"]["rows"].get("nodes"), 3, self.logs)
        before = relaylog.load()["heads"]
        self.stop()
        self.start()
        a.worker = a.copies.worker = a.public_log.worker = self.url
        done = a.copies.restore()
        self.assertEqual(done["rows"].get("nodes"), 3)
        self.delegate_relay()
        late = Node(7)
        self.beats([late])
        self.logs.clear()
        time.sleep(1.1)
        a.cycle()
        self.assertEqual([m for m in self.logs if "history" in m or "back it" in m or "leaves out" in m], [], self.logs)
        self.assertIsNotNone(a.store.one("SELECT 1 FROM nodes WHERE node = ?", late.pub))   # lo nuevo se numera detrás
        got = self.update()
        self.assertTrue(got["ok"], (got, self.logs))
        now = relaylog.load()["heads"]
        self.assertGreater(max(map(int, now)), max(map(int, before)))
        mine = {str(r["n"]): r["h"] for r in a.store.all("SELECT n, h FROM log_entries")}
        for heads in (before, now):                                            # una sola historia, antes y después
            both = set(heads) & set(mine)
            self.assertTrue(both)
            self.assertEqual({n: mine[n] for n in both}, {n: heads[n] for n in both})
        st = a.status()["public_log"]
        self.assertEqual((st["not_ours"], st["other_histories"]), ([], []))
        with a.store.tx():
            a.store.set_meta("log_audit", 0)
        a.public_log.audit()                                                   # y el repaso la lee entera
        self.assertEqual(a.status()["public_log"]["other_histories"], [])

    def test_every_page_of_the_feed_has_both_signatures(self):
        a = self.one_relay()
        time.sleep(1.1)
        a.feed_pages = lambda: [[], [], []]
        a.cycle()
        got = self.update()
        self.assertTrue(got["ok"], (got, self.logs))
        self.assertNotIn("pending", got)
        self.assertEqual(set(vaccines._load()["network_pages"]), {"2", "3"})
        for k in (2, 3):
            with urllib.request.urlopen(f"{self.url}/vaccines/network-{k}.json", timeout=10) as r:  # noqa: S310 - 127.0.0.1
                outer = json.loads(r.read())
            d = consensus.unseal(outer["delegation"], MASTER_PUB)
            now = datetime.now(timezone.utc)
            seen = relaylog.check(outer, f"network-{k}.json", "feed", d, MASTER_PUB, "lab", {}, now)
            self.assertEqual((seen.ok, seen.required, seen.why), (True, True, ""))
            self.assertFalse(relaylog.check(outer, "network.json", "feed", d, MASTER_PUB, "lab", {}, now).ok)
        self.assertEqual(a.status()["public_log"]["not_ours"], [])

    def test_with_a_new_key_the_master_orders_it(self):
        a = self.one_relay()
        name = a.copies.names()[-1]
        self.stop()
        other = secret("relay-two")
        pub = ed25519.public_key(other).hex()
        self.start(other)
        a.worker = a.copies.worker = a.public_log.worker = self.url
        with self.assertRaises(OSError):
            a.copies.restore()                                                 # la firmó la llave anterior
        order, path = self.d + "/order.json", os.path.join(a.copies.directory, name)
        args = ["restore-order", path, "-o", order, "--net", "lab"]
        with mock.patch("sys.stdin", io.StringIO(MASTER.hex() + "\nyes\n")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(feed.main([*args, "--relay-pub", RELAY_PUB]), 0)
        self.assertIn("nodes: 3", out.getvalue())
        with self.assertRaises(SystemExit):
            feed.main([*args, "--relay-pub", pub])
        a.copies.restore(name, json.loads(Path(order).read_text()))
        self.assertIsNone(a.store.one("SELECT 1 FROM log_entries"))
        self.delegate_relay(pub, 2)
        time.sleep(1.1)
        self.logs.clear()
        a.cycle()
        got = self.update()
        self.assertTrue(got["ok"], (got, self.logs))
        self.assertEqual(a.status()["public_log"]["other_histories"], [], self.logs)

    def test_both_signatures_and_one_history(self):
        self.beats([Node(i) for i in range(3)])
        a = self.authority("one")
        a.cycle()
        self.assertFalse(self.update()["ok"])                                  # el relevo aún no tiene su delegación
        self.delegate_relay()
        with a.store.tx():
            a.store.db.execute("DELETE FROM meta WHERE k LIKE 'relay:%'")      # lo mismo, otra vez, ya con las dos llaves
        time.sleep(1.1)
        a.cycle()
        got = self.update()
        self.assertTrue(got["ok"], (got, self.logs))
        self.assertIsNotNone(relaylog.tip())
        self.assertEqual(sum(a.status()["versions"].values()), 3)              # quién late, por versión
        st = a.status()["public_log"]
        self.assertGreaterEqual(st["entry"], 1)
        self.assertEqual((st["not_ours"], st["other_histories"]), ([], []))
        mine = {str(r["n"]): r["h"] for r in a.store.all("SELECT n, h FROM log_entries")}
        both = set(mine) & set(relaylog.load()["heads"])
        self.assertTrue(both)
        self.assertEqual({n: mine[n] for n in both}, {n: relaylog.load()["heads"][n] for n in both})


if __name__ == "__main__":
    unittest.main()
