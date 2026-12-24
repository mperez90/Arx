"""Arx 0.1.3 · lasting y egressbook: quien vuelve a un destino cada varias horas durante días.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import random  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from array import array  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import beacon, egressbook, flowwatch, lasting  # noqa: E402

DAY, SLOT = 86400, egressbook.SLOT_S
NOW = 1_790_000_000.0
THIS = int(NOW // SLOT)
SINCE = NOW - 60 * DAY
C2 = "45.10.20.30"


def every(hours: float, days: float = 10, jitter: float = 0.0, rng=None) -> list[int]:
    """Las medias horas de quien vuelve cada tantas horas, hasta ahora."""
    rng, t, out = rng or random.Random(1), NOW - days * DAY, set()
    while True:
        t += hours * 3600 * (1 + jitter * rng.uniform(-1, 1))
        if t > NOW:
            return sorted(out)
        out.add(int(t // SLOT))


class Slow(unittest.TestCase):
    def test_every_few_hours_or_once_a_day_whatever_its_jitter(self):
        for hours, jitter in ((3, 0), (3, .5), (6, .5), (12, .3), (12, .5), (24, 0), (24, .1), (24, .3)):
            seen = sum(lasting.slow(every(hours, jitter=jitter, rng=random.Random(i))) is not None for i in range(100))
            self.assertGreaterEqual(seen, 97, (hours, jitter))

    def test_what_it_says(self):
        got = lasting.slow(every(12))
        self.assertEqual((got["every"], got["cv"], got["beats"], got["days"]), (12.0, 0.0, 20, 10))

    def test_neither_chance_nor_a_person(self):
        for mean in (3, 6, 12, 24):
            hits = 0
            for i in range(400):
                rng, t, s = random.Random(i), NOW - 10 * DAY, set()
                while (t := t + rng.expovariate(1 / (mean * 3600))) <= NOW:
                    s.add(int(t // SLOT))
                hits += lasting.slow(sorted(s)) is not None
            self.assertLessEqual(hits, 8, mean)
        for times in (1, 2, 3, 5):
            hits = 0
            for i in range(200):
                rng = random.Random(i)
                s = {int((NOW - d * DAY - NOW % DAY + rng.uniform(9, 18) * 3600) // SLOT) for d in range(1, 11) if (d + i) % 7 > 1
                     for _ in range(times)}
                hits += lasting.slow(sorted(s)) is not None
            self.assertLessEqual(hits, 2, times)

    def test_few_times_or_a_short_stretch_say_nothing(self):
        self.assertIsNone(lasting.slow(every(24, days=6.9)))
        self.assertIsNone(lasting.slow(every(3, days=4.9)))
        self.assertIsNotNone(lasting.slow(every(3, days=5.5)))
        self.assertIsNone(lasting.slow([]))

    def test_more_often_than_every_two_hours_is_not_for_here(self):
        self.assertIsNone(lasting.slow(every(1.5)))
        self.assertIsNotNone(lasting.slow(every(2)))

    def test_two_half_hours_in_a_row_are_one_time(self):
        one = every(12)
        self.assertEqual(lasting.slow(sorted({*one, *(s + 1 for s in one)}))["beats"], len(one))

    def test_one_missed_does_not_break_it_but_a_long_silence_does(self):
        beats = every(6)
        self.assertIsNotNone(lasting.slow(beats[:9] + beats[10:]))
        self.assertIsNone(lasting.slow(beats[:12] + beats[24:]))
        few = [0, 48, 96, 144, 192, 336, 480]          # y una cola larga con pocos intervalos, tampoco
        self.assertIsNone(lasting.slow(few))

    def test_neither_do_a_few_silences_among_many_times(self):
        def of(gaps):
            return lasting.slow([sum(gaps[:i]) for i in range(len(gaps) + 1)])
        self.assertIsNotNone(of(([12] * 9 + [29]) * 4))
        self.assertIsNone(of(([12] * 9 + [33]) * 4))


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(d, x.lower()) for x in ("STATE", "CONFIG", "RUN")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        lasting._state.update(cands=[])
        self.addCleanup(lasting._state.update, {"cands": []})


class Slots(Case):
    def test_they_add_up_and_get_old(self):
        self.assertEqual(egressbook.slots("a|b|1", {THIS, THIS - 3}, NOW), [THIS - 3, THIS])
        self.assertEqual(egressbook.slots("a|b|1", {THIS + 2}, NOW + 2 * SLOT), [THIS - 3, THIS, THIS + 2])
        self.assertEqual(egressbook.slots("a|b|1", (), NOW + (egressbook.SLOTS_KEEP - 1) * SLOT), [THIS, THIS + 2])
        self.assertEqual(egressbook.slots("a|b|1", (), NOW + 2 * egressbook.SLOTS_KEEP * SLOT), [])
        self.assertEqual(egressbook.part("slots"), {})

    def test_and_what_is_kept_does_not_grow(self):
        for day in range(40):
            egressbook.slots("a|b|1", {THIS + 48 * day}, NOW + day * DAY)
        self.assertLessEqual(len(egressbook.part("slots")["a|b|1"]["bits"]), egressbook.SLOTS_KEEP // 4)

    def test_nothing_from_the_future_nor_too_old(self):
        self.assertEqual(egressbook.slots("a|b|1", {THIS + 1, THIS - egressbook.SLOTS_KEEP}, NOW), [])
        egressbook.slots("a|b|1", {THIS, THIS - 5}, NOW)
        self.assertEqual(egressbook.slots("a|b|1", (), NOW - 2 * SLOT), [THIS - 5])          # el reloj volvió atrás

    def test_they_survive_a_restart(self):
        egressbook.slots("a|b|1", {THIS, THIS - 400}, NOW)
        egressbook.save(NOW, force=True)
        egressbook.reset()
        self.assertEqual(egressbook.slots("a|b|1", (), NOW + SLOT), [THIS - 400, THIS])

    def test_what_is_damaged_starts_again(self):
        for bad in ({"at": "x", "bits": "ff"}, {"bits": "ff"}, {"at": THIS, "bits": "zz"}, {"at": -10 ** 15, "bits": "ff"}, {"at": None, "bits": "ff"}, {}):
            egressbook.part("slots")["a|b|1"] = bad
            self.assertEqual(egressbook.slots("a|b|1", {THIS}, NOW), [THIS], bad)
            egressbook.part("slots")["c|d|2"] = bad
            egressbook._slots_rank(bad)

    def test_who_talks_to_thousands_leaves_room_for_the_others(self):
        beats = {THIS - i * 12 for i in range(30)}
        egressbook.slots(f"uid:bob|{C2}|443", beats, NOW - DAY)
        for i in range(3 * egressbook.SLOTS_MAX):
            egressbook.slots(f"uid:proxy|h{i}.example|443", {THIS}, NOW)
        self.assertEqual(len(egressbook.part("slots")), egressbook.SLOTS_PER_WHO + 1)
        self.assertIn(f"uid:bob|{C2}|443", egressbook.part("slots"))
        slow = f"uid:proxy|{C2}|443"
        egressbook.slots(slow, beats, NOW - DAY)
        for i in range(egressbook.SLOTS_PER_WHO):
            egressbook.slots(f"uid:proxy|k{i}.example|443", {THIS}, NOW)
        self.assertIn(slow, egressbook.part("slots"))                                       # antes sale lo de una vez

    def test_and_there_is_a_top_for_all(self):
        for i in range(egressbook.SLOTS_MAX + 40):
            egressbook.slots(f"uid:u{i}|{C2}|443", {THIS}, NOW)
        self.assertLessEqual(len(egressbook.part("slots")), egressbook.SLOTS_MAX)


class Judge(Case):
    def look(self, slots, dest=C2, first=3, known=(), accepted=(), since=SINCE, **kw):
        egressbook.use("uid:deploy", dest, 443, NOW - first * DAY)
        lasting.offer([{"who": "uid:deploy", "label": "la cuenta deploy", "user": "deploy", "uid": 1001, "dest": dest, "ip": C2, "port": 443,
                        "hours": {}, "slots": set(slots), "open_h": 0.0, "beaconing": False, "shared": False, "literal": dest == C2,
                        "learns": False, "knew": False, **kw}])
        return lasting.judge(known, accepted, since, NOW)

    def blank(self):
        os.unlink(egressbook._path())
        egressbook.reset()

    def verdict(self):
        (m,) = egressbook.report()
        return m["verdict"]

    def test_an_address_with_no_name(self):
        (f,), learn = self.look(every(6, jitter=.4))
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"], learn), ("med", "egress_lasting", "egress_lasting", f"uid:deploy|{C2}|443", []))
        self.assertRegex(f["detail"], rf"la cuenta deploy vuelve a {C2}:443 cada (5|5\.5|6|6\.5|7) h más o menos, \d\d veces en (9|10) días: ")
        self.assertIn("unas veces al día", f["why"])
        self.assertIn("bare", f["target"]["reasons"])
        self.assertGreaterEqual(f["target"]["beats"], 30)
        self.assertNotIn("coverage", f["target"])
        self.assertIn(f["target"]["every_h"], (5, 5.5, 6, 6.5, 7))
        self.assertIn(f["target"]["days"], (9, 10))
        self.assertEqual(self.look(every(6, jitter=.4)), ([], []))                            # dicho una vez

    def test_a_named_destination_of_always_is_not_news(self):
        self.assertEqual(self.look(every(24), dest="deb.debian.org", first=50), ([], []))
        self.assertEqual(self.verdict(), "usual")

    def test_a_job_at_its_hour_is_not_news_either(self):
        self.assertEqual(self.look(every(24), dest="updates.example.com"), ([], []))
        self.assertEqual(self.verdict(), "clock")

    def test_but_at_any_hour_to_a_new_place_it_is(self):
        (f,), _l = self.look(every(12, jitter=.4), dest="cdn-static.example.net")
        self.assertEqual(f["target"]["reasons"], ["new"])

    def test_at_its_hour_to_an_address_with_no_name_too(self):
        (f,), _l = self.look(every(24))
        self.assertIn("bare", f["target"]["reasons"])

    def test_accepting_it_silences_it(self):
        item = f"uid:deploy|{C2}|443"
        self.assertEqual(self.look(every(6), known=[item]), ([], []))
        self.assertEqual(self.look(every(6), accepted=[item]), ([], []))
        self.assertEqual(self.verdict(), "known")

    def test_what_started_while_learning_is_learned(self):
        item = [f"uid:deploy|{C2}|443"]
        self.assertEqual(self.look(every(24), first=9.5, since=NOW - 10 * DAY), ([], item))      # su primera vuelta
        self.assertEqual(self.verdict(), "learned")
        self.blank()
        self.assertEqual(len(self.look(every(24), first=8, since=NOW - 10 * DAY)[0]), 1)         # empezó después, y sin nombre
        self.blank()
        dest = "cdn-static.example.net"
        self.assertEqual(self.look(every(12, jitter=.4), dest=dest, first=8, since=NOW - 10 * DAY), ([], [f"uid:deploy|{dest}|443"]))
        self.blank()
        with mock.patch.object(beacon, "_bad_reputation", lambda ip: True):
            self.assertEqual(len(self.look(every(12), dest=dest, first=9.5, since=NOW - 10 * DAY)[0]), 1)

    def test_every_hour_of_the_day_is_still_the_other_test(self):
        hours = {h: 6 for h in range(int(NOW // 3600) - 24, int(NOW // 3600) + 1)}
        (f,), _l = self.look(every(6), hours=hours)
        self.assertIn("a todas horas", f["detail"].replace("a cada hora", "a todas horas"))
        self.assertEqual(f["target"]["coverage"], 1.0)


class Fed(Case):
    """Lo que ofrecen los dos que miran la red."""

    def test_the_half_hours_of_both(self):
        eyes = mock.Mock(learning=False, since=SINCE)
        eyes.skip.return_value = eyes.learns.return_value = eyes.knew.return_value = eyes.used.return_value = False
        m0 = int(NOW // 60)
        key = ("out", 1001, None, C2, 443)
        self.addCleanup(beacon._series.clear)
        beacon._series[key] = {"m": array("I", [m0 - 700, m0 - 5]), "c": array("H", [1, 1]), "last": 0, "b": array("f"), "h": {(m0 - 5) // 60: 1}}
        with mock.patch.object(beacon, "principal", lambda *a: ("uid:deploy", "x", "deploy")):
            beacon._offer_lasting(NOW, {}, {}, {}, set(), set(), lambda k: False, lambda k: True, eyes, None, None)
        self.assertEqual(lasting._state["cands"][0]["slots"], {(m0 - 700) // 30, (m0 - 5) // 30})
        lasting._state.update(cands=[])
        flow = {"m": [m0 - 700, m0 - 400, m0 - 5], "dst": C2, "port": 443, "uid": 1001, "first": NOW - DAY, "c": None}
        with mock.patch.object(flowwatch, "_opened", lambda f: NOW - DAY), mock.patch.object(flowwatch, "_flow_path", lambda *a: None):
            flowwatch._offer_lasting([(key, flow)], set(), eyes, None, None, lambda f: ("uid:deploy", "x", "deploy", None), NOW, set())
        self.assertEqual(lasting._state["cands"][0]["slots"], {(m0 - 700) // 30, (m0 - 400) // 30, (m0 - 5) // 30})

    def test_the_addresses_of_one_name_together(self):
        a = {"who": "uid:x", "dest": "api.example.com", "port": 443, "hours": {}, "open_h": 0.0}
        (e,) = lasting._merge([{**a, "slots": {1, 2}}, {**a, "slots": {5}}, a]).values()
        self.assertEqual(e["slots"], {1, 2, 5})


if __name__ == "__main__":
    unittest.main()
