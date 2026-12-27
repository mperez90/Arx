"""0.1.3 · B69 · la copia diaria del relevo que guarda la autoridad: páginas comprobadas, una al día, y las últimas siete."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "tools", "network"), os.path.join(ROOT, "tests")]

import authority  # noqa: E402
import relaycopy  # noqa: E402
from test_0123_authority import DAY, HOUR, NAS, NAS_PUB, secret  # noqa: E402

from arx import consensus, ed25519, relaylog  # noqa: E402

RELAY = secret("relay")
RELAY_PUB = ed25519.public_key(RELAY).hex()
T0 = 1_800_000_000


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Copier:
    """El relevo, solo lo que hace falta: saca copias de dos páginas y recibe las que le devuelven."""

    def __init__(self, clock):
        self.clock, self.key, self.log, self.asked, self.got, self.fail = clock, RELAY, [], [], [], None
        self.prev, self.id, self.alter = "", "", lambda head: head

    def post(self, url, body):
        head, _, page = body.partition(b"\n")
        request = consensus.unseal(json.loads(head), NAS_PUB)
        assert request["path"] == url.removeprefix("https://relay") and request["net"] == "lab"
        if self.fail:
            raise urllib.error.HTTPError(url, self.fail, "no", {}, io.BytesIO(b'{"error":"no"}'))
        if request["path"].endswith("/restore"):
            self.got.append((request, page))
            last = json.loads(page.split(b"\n")[1])[:1] != ["node"]
            return json.dumps({"ok": True, "key": ed25519.public_key(self.key).hex()[:16],
                               **({"done": True} if last else {})}).encode()
        self.asked.append((request["id"], request["k"]))
        if not request["id"]:
            self.id, self.prev, self.at = sha(b"%d" % self.clock())[:32], "", int(self.clock())
        k = request["k"]
        rows = json.dumps(self.log if k else ["node", "rows"]).encode()
        line = json.dumps(consensus.seal(self.alter(
            {"ctx": relaycopy.CTX, "net": "lab", "key": ed25519.public_key(self.key).hex(), "id": self.id, "at": self.at,
             "k": k, "part": "log" if k else "nodes", "n": len(self.log) if k else 2, "prev": self.prev, "last": k == 1,
             "sha256": sha(rows)}), self.key)).encode()
        self.prev = sha(line)
        return line + b"\n" + rows


class Daily(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.now, self.logs = T0, []
        self.relay = Copier(lambda: self.now)
        self.a = authority.Authority(self.d, "lab", worker="https://relay", secret=NAS, post=self.relay.post,
                                     clock=lambda: self.now, log=self.logs.append)
        self.addCleanup(self.a.close)
        self.copies = self.a.copies

    def entries(self, n):
        """n entradas del registro, encadenadas como las encadena el relevo."""
        plain = [[i, "network.json", sha(b"%d" % i), T0 + i] for i in range(1, n + 1)]
        return plain, relaylog.walk(0, relaylog.genesis("lab"), plain)

    def told(self, n):
        """El relevo apuntó n entradas y la autoridad las tiene, con la última cabeza firmada."""
        plain, heads = self.entries(n)
        for e in plain:
            head = {"ctx": "arx-relay-head-v1", "net": "lab", "n": e[0], "head": heads[e[0]]}
            self.a.public_log._told(e, consensus.seal(head, RELAY))

    def test_one_a_day_and_the_last_seven(self):
        for day in range(9):
            for hour in (0, 5, 23):
                self.now = T0 + day * DAY + hour * HOUR
                self.copies.daily()
        self.assertEqual(len(self.relay.asked), 9 * 2)
        self.assertEqual(len(self.copies.names()), relaycopy.KEPT)
        st = self.a.status()["relay_copy"]
        self.assertEqual((st["last"], st["kept"], st["rows"]["nodes"]), (self.copies.names()[-1], 7, 2))
        reader, pages = relaycopy.read(os.path.join(self.copies.directory, st["last"]), "lab", RELAY_PUB)
        self.assertEqual((reader.at, len(pages), len(reader.digests)), (T0 + 8 * DAY, 2, 2))

    def test_when_it_does_not_come_out_it_is_tried_again_in_an_hour(self):
        self.copies.daily()
        kept = self.copies.names()
        self.now += DAY
        self.relay.fail = 503
        with self.assertRaises(OSError):
            self.copies.daily()
        self.copies.daily()                                     # todavía no toca
        self.assertEqual(self.copies.names(), kept)
        self.now += HOUR
        self.relay.fail = None
        self.copies.daily()
        self.assertEqual(len(self.copies.names()), 2)

    def test_only_whole_copies_of_this_relay_are_kept(self):
        for change in ({"net": "prod"}, {"k": 5}, {"prev": "0" * 64}, {"sha256": "0" * 64}, {"ctx": "arx-req-v1"},
                       {"key": NAS_PUB}):
            with self.subTest(change=change):
                self.relay.alter = lambda head, change=change: {**head, **change}
                with self.assertRaises((ValueError, KeyError)):
                    self.copies.take()
        self.relay.alter = lambda head: head
        with self.a.store.tx():
            self.a.store.set_meta("log_key", NAS_PUB[:16])      # los índices llevan la firma de otra llave
        with self.assertRaises(ValueError):
            self.copies.take()
        self.assertEqual(self.copies.names(), [])

    def test_restore_takes_what_the_log_says_after_the_copy(self):
        self.told(2)
        self.relay.log = [[1, "network.json", "x", T0, "h"]]
        self.copies.take()
        done = self.copies.restore()
        self.assertEqual(done["key"], RELAY_PUB)
        (first, _), (last, page) = self.relay.got
        self.assertEqual((first["entries"], [e[0] for e in last["entries"]]), ([], [2]))
        self.assertEqual(consensus.unseal(last["log"], RELAY_PUB)["n"], 2)
        self.assertEqual(set(last["floors"]), {"nodes", "reports", "votes", "samples", "canary_hits"})
        self.assertEqual(json.loads(page.split(b"\n")[1]), self.relay.log)

    def test_restore_asks_for_the_whole_log(self):
        self.copies.take()
        self.told(3)
        with self.a.store.tx():
            self.a.store.db.execute("DELETE FROM log_entries WHERE n = 2")
        with self.assertRaisesRegex(ValueError, "not complete here"):
            self.copies.restore()

    def test_with_another_key_the_log_starts_again(self):
        self.told(3)
        self.copies.take()
        self.relay.key = secret("relay-two")
        self.copies.restore(order={"payload": "", "sig": ""})
        self.assertEqual(self.relay.got[-1][0]["entries"], [])
        self.assertIsNone(self.a.store.one("SELECT 1 FROM log_entries"))
        self.assertIsNone(self.a.store.meta("log_signed"))

    def test_the_name_is_one_of_its_own(self):
        with self.assertRaises(ValueError):
            self.copies.restore()
        with self.assertRaises(ValueError):
            self.copies.restore("../authority.db")


if __name__ == "__main__":
    unittest.main()
