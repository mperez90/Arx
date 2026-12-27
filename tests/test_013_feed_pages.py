"""0.1.3 · el canal de la red en varias páginas: el sitio de cada resultado, los que esperan, su caducidad, y lo que hace
un Arx con cada página.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for part in ("src", os.path.join("tools", "vaccines"), os.path.join("tools", "network")):
    sys.path.insert(0, os.path.join(HERE, "..", part))

import authority  # noqa: E402
import test_0123_authority as base  # noqa: E402
from test_0123_authority import DAY, HOUR, MASTER_PUB, NAS, mature  # noqa: E402

from arx import consensus, jury, relaylog  # noqa: E402
from arx.modules import response, vaccines  # noqa: E402


class Pages(unittest.TestCase):
    def setUp(self):
        self.addCleanup(base.tearDownModule)          # cierra las autoridades que abre World
        self.w = mature(self)
        self.a = self.w.authority

    def approved(self, n, kind="c2"):
        self.w.ready_for_a_report()
        cid = self.w.report(self.w.nodes[n], target=f"45.9.150.{n + 1}", kind=kind)
        self.w.draw(cid)
        self.w.vote_all(cid)
        self.w.cycle()
        self.a.approve(cid)
        self.w.t += 60
        return cid

    def limit(self, items=1, pages=64):
        for name, value in (("MAX_ITEMS", items), ("FEED_PAGES", pages)):
            p = mock.patch.object(authority, name, value)
            p.start()
            self.addCleanup(p.stop)

    def page(self, k):
        return self.w.published(relaylog.feed_name(k), "feed")

    def ids(self, k):
        return [i["case_id"] for i in self.page(k)["items"]]


class Places(Pages):
    def test_the_same_limits_on_both_sides(self):
        self.assertEqual((authority.MAX_ITEMS, authority.FEED_PAGES),
                         (vaccines.NETWORK_MAX_ITEMS, vaccines.NETWORK_MAX_PAGES))
        self.assertTrue(relaylog.known_name(relaylog.feed_name(authority.FEED_PAGES)))
        self.assertFalse(relaylog.known_name("network-1.json"))

    def test_one_page_is_what_it_always_was(self):
        cid = self.approved(0)
        self.w.cycle()
        self.assertEqual(self.ids(1), [cid])
        self.assertEqual(set(self.page(1)), {"ctx", "kind", "net", "serial", "issued", "items"})
        self.assertFalse(os.path.exists(os.path.join(self.w.out, "network-2.json")))

    def test_a_published_result_keeps_its_page_and_a_new_one_opens_the_next(self):
        self.limit()
        first = self.approved(0)
        self.w.cycle()
        second = self.approved(1)
        self.w.cycle()
        self.assertEqual((self.ids(1), self.ids(2)), ([first], [second]))
        self.assertEqual(self.page(1)["pages"], [self.page(2)["serial"]])
        self.assertEqual((self.page(2)["kind"], self.page(2)["page"]), ("network-feed-page", 2))
        before = self.page(2)["serial"]
        self.w.cycle()
        self.assertEqual(self.page(2)["serial"], before)          # sin cambios no se firma otra

    def test_a_result_stays_until_it_expires_and_leaves_its_place(self):
        self.limit(pages=1)
        first = self.approved(0)
        self.w.cycle()
        since = self.w.case(first)["published_at"]
        second = self.approved(1)
        self.w.cycle()
        self.assertEqual(self.ids(1), [first])
        self.assertEqual(self.a.status()["feed"], {"published": 1, "waiting": 1,
                                                   "oldest_waiting": self.w.case(second)["approved_at"]})
        self.assertTrue(any("feed full: 1 result(s) waiting" in x for x in self.w.logs))
        self.w.t = since + jury.ITEM_MAX_TTL_S + 1
        self.w.delegate()
        self.w.cycle()
        self.assertEqual(self.ids(1), [second])
        item = self.page(1)["items"][0]                            # su caducidad cuenta desde que se publicó
        self.assertEqual(item["expires"], self.w.case(second)["published_at"] + jury.ITEM_MAX_TTL_S)
        self.assertGreater(self.w.case(second)["published_at"], self.w.case(second)["approved_at"] + 6 * DAY)
        self.assertEqual(jury.verify_item(item, "prod", int(self.w.t), consensus.unseal)[1], "")
        self.assertEqual(self.a.status()["feed"], {"published": 1, "waiting": 0, "oldest_waiting": None})

    def test_the_most_urgent_first_and_then_by_time(self):
        cases = [self.approved(i) for i in range(4)]
        for cid, kind in zip(cases, ("repeat", "origin", "c2", "c2"), strict=True):
            self.a.store.db.execute("UPDATE cases SET kind = ?, published_at = NULL WHERE case_id = ?", (kind, cid))
        self.assertEqual([c["case_id"] for c in self.a._feed_rows()[1]], [cases[2], cases[3], cases[1], cases[0]])

    def test_the_first_page_keeps_room_for_the_most_urgent(self):
        self.limit(items=4)
        cases = [self.approved(i) for i in range(5)]
        with self.a.store.tx():
            for cid in cases:
                self.a.store.db.execute("UPDATE cases SET kind = ?, published_at = NULL, feed_page = NULL WHERE case_id = ?",
                                        ("c2" if cid == cases[4] else "repeat", cid))
        with mock.patch.object(jury, "verify_item", lambda item, *a, **k: (item["target"]["value"], "")):
            self.w.cycle()
        self.assertEqual(sorted(self.ids(1)), sorted([*cases[:2], cases[4]]))   # el cuarto sitio sigue guardado
        self.assertEqual(sorted(self.ids(2)), sorted(cases[2:4]))

    def test_without_a_page_yet_the_latest_go_first(self):
        cases = [self.approved(i) for i in range(3)]
        for i, cid in enumerate(cases):
            self.a.store.db.execute("UPDATE cases SET published_at = approved_at, feed_page = ? WHERE case_id = ?",
                                    (1 if i == 1 else None, cid))
        self.assertEqual([c["case_id"] for c in self.a._feed_rows()[0]], [cases[1], cases[2], cases[0]])

    def test_the_count_leaves_out_what_is_never_published(self):
        self.limit(pages=1)
        self.approved(0)
        self.w.cycle()
        self.approved(1)
        self.assertEqual(self.a.status()["feed"]["waiting"], 1)
        with mock.patch.object(type(self.a), "never", {"45.9.150.2"}):
            self.assertEqual(self.a.status()["feed"], {"published": 1, "waiting": 0, "oldest_waiting": None})

    def test_what_is_published_of_a_case_does_not_change(self):
        cid = self.approved(0)
        self.w.cycle()
        item, serial = self.page(1)["items"][0], self.page(1)["serial"]
        with self.a.store.tx():
            self.a.store.db.execute("DELETE FROM obs")
            self.a.store.db.execute("UPDATE cases SET panel = '[]' WHERE case_id = ?", (cid,))
        self.w.t += HOUR
        self.w.cycle()
        self.assertEqual(self.page(1)["items"], [item])
        self.assertEqual(self.page(1)["serial"], serial)
        self.a.reject(cid, "x")
        self.w.cycle()
        self.assertEqual(self.ids(1), [])
        self.assertIsNone(self.w.case(cid)["item"])

    def test_the_pages_left_over_go_away(self):
        self.limit()
        self.approved(0)
        second = self.approved(1)
        self.w.cycle()
        self.assertTrue(os.path.exists(os.path.join(self.w.out, "network-2.json")))
        self.a.reject(second, "x")
        self.w.cycle()
        self.assertFalse(os.path.exists(os.path.join(self.w.out, "network-2.json")))
        self.assertNotIn("pages", self.page(1))

    def test_a_database_from_before_the_pages(self):
        cid = self.approved(0)
        at = self.w.case(cid)["approved_at"]
        db = self.a.store.db
        ddl = db.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cases'").fetchone()["sql"]
        new = ("published_at INTEGER", "feed_page INTEGER", "item TEXT")
        for column in new:
            self.assertIn(", " + column, ddl)
            ddl = ddl.replace(", " + column, "")
        kept = ", ".join(r["name"] for r in db.execute("PRAGMA table_info(cases)")
                         if r["name"] not in {c.split()[0] for c in new})
        with self.a.store.tx():     # the table made again: DROP COLUMN needs SQLite 3.35
            db.execute("ALTER TABLE cases RENAME TO cases_now")
            db.execute(re.sub(r'^CREATE TABLE "?cases"?', "CREATE TABLE cases", ddl))
            db.execute(f"INSERT INTO cases({kept}) SELECT {kept} FROM cases_now")
            db.execute("DROP TABLE cases_now")
        path = self.a.store.db.execute("PRAGMA database_list").fetchone()["file"]
        self.a.store.db.commit()
        store = authority.Store(os.path.dirname(path))
        self.addCleanup(store.db.close)
        row = store.one("SELECT * FROM cases WHERE case_id = ?", cid)
        self.assertEqual((row["published_at"], row["feed_page"], row["item"]), (at, None, None))


class Host(Pages):
    """Un Arx con su estado lee lo que publicó la autoridad."""

    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(d + "/s")
        os.makedirs(d + "/c")
        self.events, self.asked, self.down, self.old = [], [], set(), {}
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": d + "/s", "ARX_CONFIG_DIR": d + "/c"}),
                  mock.patch.object(vaccines, "_legit_sources", lambda: (set(), [])),
                  mock.patch.object(response, "record", self.events.append)):
            p.start()
            self.addCleanup(p.stop)
        self.limit()

    def fetch(self, url):
        name = url.rsplit("/", 1)[1]
        self.asked.append(name)
        if name in self.down:
            raise urllib.error.URLError("no")
        return self.old.get(name) or self.w.read(name)

    def update(self):
        self.asked.clear()
        return vaccines.update_network(fetch=self.fetch, pubkey=MASTER_PUB, cfg={},
                                       now=datetime.fromtimestamp(self.w.t, timezone.utc))

    def applied(self):
        return {a["case"]: a.get("page", 1) for a in vaccines._load()["applied"].values() if a["channel"] == "network"}

    def two(self):
        first, second = self.approved(0), self.approved(1)
        self.w.cycle()
        self.assertEqual((self.ids(1), self.ids(2)), ([first], [second]))
        return first, second

    def test_it_applies_every_page_and_reads_only_what_changed(self):
        first, second = self.two()
        out = self.update()
        self.assertEqual((out["ok"], len(out["applied"])), (True, 2))
        self.assertEqual(self.applied(), {first: 1, second: 2})
        self.assertEqual(self.asked, ["network.json", "network-2.json"])
        self.update()
        self.assertEqual(self.asked, ["network.json"])
        third = self.approved(2)
        self.w.cycle()
        with mock.patch.object(jury, "verify_item", side_effect=jury.verify_item) as verify:
            self.update()
        self.assertEqual(self.asked, ["network.json", "network-3.json"])
        self.assertEqual(verify.call_count, 1)                     # lo ya comprobado no se vuelve a comprobar
        self.assertEqual(self.applied(), {first: 1, second: 2, third: 3})

    def test_a_page_that_does_not_arrive_keeps_what_it_brought(self):
        first, second = self.two()
        self.update()
        third = self.approved(2)
        self.a.reject(second, "x")
        old = self.w.read("network-2.json")
        self.w.cycle()
        self.assertEqual(self.ids(2), [third])
        self.down.add("network-2.json")
        self.assertEqual(self.update()["pending"], [2])
        self.assertEqual(self.applied(), {first: 1, second: 2})
        self.down.clear()
        self.old["network-2.json"] = old                           # la de antes: tampoco es la anunciada
        self.assertEqual(self.update()["pending"], [2])
        self.assertEqual(self.applied(), {first: 1, second: 2})
        with contextlib.redirect_stdout(io.StringIO()) as said:
            vaccines.run("status")
        self.assertIn("por llegar: página(s) 2", said.getvalue())
        self.old.clear()
        self.assertNotIn("pending", self.update())
        self.assertEqual(self.applied(), {first: 1, third: 2})
        self.assertEqual([e for e in self.events if e["kind"] == "vaccine_rejected"], [])

    def test_a_page_that_is_another_document_is_told_once(self):
        first, _ = self.two()
        doc = json.loads(self.w.read("network-2.json"))
        body = consensus.unseal(doc["feed"], self.a.pub)
        for change in ({"page": 3}, {"kind": "network-feed"}, {"net": "lab"}):
            self.events.clear()
            self.old["network-2.json"] = json.dumps({**doc, "feed": consensus.seal({**body, **change}, NAS)}).encode()
            self.assertEqual(self.update()["pending"], [2])
            self.assertEqual(self.applied(), {first: 1})
        self.assertEqual([e for e in self.events if e["kind"] == "vaccine_rejected"], [])   # por lo mismo, una vez

    def test_a_page_under_another_delegation_is_still_to_come(self):
        first, second = self.two()
        self.update()
        doc = json.loads(self.w.read("network-2.json"))
        body = consensus.unseal(doc["delegation"], MASTER_PUB)
        other = os.urandom(32)
        feed = consensus.unseal(doc["feed"], self.a.pub)
        self.old["network-2.json"] = json.dumps({
            **doc, "delegation": consensus.seal({**body, "serial": body["serial"] + 1}, base.MASTER),
            "feed": consensus.seal({**feed, "serial": feed["serial"] + 1}, other)}).encode()
        third = self.approved(2)
        self.a.reject(second, "x")
        self.w.cycle()
        self.assertEqual(self.ids(2), [third])
        self.assertEqual(self.update()["pending"], [2])
        self.assertEqual(self.applied(), {first: 1, second: 2})
        self.assertEqual([e for e in self.events if e["kind"] == "vaccine_rejected"], [])

    def test_what_a_page_no_longer_brings_is_withdrawn(self):
        first, second = self.two()
        self.update()
        self.a.reject(second, "x")
        self.w.cycle()
        self.assertEqual(len(self.update()["withdrawn"]), 1)
        self.assertEqual(self.applied(), {first: 1})
        self.assertEqual(vaccines._load()["network_pages"], {})

    def test_a_result_that_changes_page_stays_applied(self):
        first, second = self.two()
        self.update()
        self.a.reject(first, "x")
        with self.a.store.tx():
            self.a.store.db.execute("UPDATE cases SET feed_page = 1 WHERE case_id = ?", (second,))
        self.w.cycle()
        self.assertEqual(self.ids(1), [second])
        out = self.update()
        self.assertEqual((out["applied"], len(out["withdrawn"])), ([], 1))
        self.assertEqual(self.applied(), {second: 1})

    def test_the_result_of_the_check_is_kept_for_the_next_reading(self):
        self.two()
        self.update()
        self.assertEqual([len(vaccines._load()["network_verified"]),
                          len(vaccines._load()["network_pages"]["2"]["verified"])], [1, 1])


if __name__ == "__main__":
    unittest.main()
