"""Arx 0.1.3 · beacon: hacer sitio saca una tanda entera de una vez, y de quien pasa de su parte.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from array import array  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import beacon  # noqa: E402

MINUTE = 29_000_000


def serie(beats: int = 1, last: int = MINUTE) -> dict:
    return {"m": array("I", range(last - beats + 1, last + 1)), "c": array("H", [1] * beats), "last": 0, "b": array("f")}


def full(counts: dict) -> None:
    """La tabla con tantas series de cada cuenta."""
    beacon._series.clear()
    for uid, n in counts.items():
        for i in range(n):
            beacon._series[("out", uid, None, f"45.{uid % 200}.{i // 250}.{i % 250 + 1}", 443)] = serie()


def left() -> dict:
    out: dict = {}
    for k in beacon._series:
        out[k[1]] = out.get(k[1], 0) + 1
    return out


class Room(unittest.TestCase):
    def setUp(self):
        self.addCleanup(beacon._series.clear)

    def test_equal_accounts_give_a_whole_batch(self):
        for users in (2, 3, 7, 64, beacon.KEYS_MAX):
            per, extra = divmod(beacon.KEYS_MAX, users)
            full({5000 + u: per + (u < extra) for u in range(users)})
            beacon._evict(MINUTE)
            self.assertEqual(len(beacon._series), beacon.KEYS_MAX - beacon.EVICT_BATCH, users)
            got = left().values()
            self.assertLessEqual(max(got) - min(got) if len(got) == users else 1, max(1, beacon.EVICT_BATCH // users + 1), users)

    def test_who_has_less_than_its_part_loses_nothing(self):
        few = {1001: 40, 1002: 200, 1003: 1}
        full({**few, 1004: beacon.KEYS_MAX - sum(few.values())})
        beacon._evict(MINUTE)
        self.assertEqual(left(), {**few, 1004: beacon.KEYS_MAX - sum(few.values()) - beacon.EVICT_BATCH})

    def test_with_room_to_spare_nobody_loses_anything(self):
        full({1001: 300, 1002: 300})
        beacon._evict(MINUTE)
        self.assertEqual(left(), {1001: 300, 1002: 300})

    def test_two_big_ones_share_it(self):
        full({1001: 24, 1002: 510, 1003: 490})
        beacon._evict(MINUTE)
        got = left()
        self.assertEqual((got[1001], sum(got.values())), (24, beacon.KEYS_MAX - beacon.EVICT_BATCH))
        self.assertGreaterEqual(min(got[1002], got[1003]), (beacon.KEYS_MAX - beacon.EVICT_BATCH) // 3)

    def test_the_loose_and_old_ones_of_each_go_first(self):
        beacon._series.clear()
        slow = {}
        for uid in (1001, 1002):
            for i in range(beacon.KEYS_MAX // 2):
                beats = 5 if i < 100 else 1
                k = ("out", uid, None, f"45.{uid % 200}.{i // 250}.{i % 250 + 1}", 443)
                beacon._series[k] = serie(beats, MINUTE - 60 if beats == 5 else MINUTE)
                if beats == 5:
                    slow[k] = True
        beacon._evict(MINUTE)
        self.assertTrue(all(k in beacon._series for k in slow))


if __name__ == "__main__":
    unittest.main()
