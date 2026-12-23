"""0.1.2 · egreso: un destino con el que alguien habla a todas horas, tenga el ritmo que tenga (`lasting`), el cuaderno donde
se apunta (`egressbook`) y lo que se mide para elegir los umbrales."""
import os
import random
import sys
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import attack, beacon, egressbook, flowwatch, intrusion, lasting, netnew, response  # noqa: E402
from test_0112_egreso import WEB, eyes, subject  # noqa: E402
from test_0112_limred_beacon import C2, NOW, reset  # noqa: E402

DAY, SINCE = 86400, NOW - 40 * 86400       # se empezó a apuntar hace 40 días


def arrivals(mean_min: float, hours: float, rng: random.Random) -> list[int]:
    """Minutos con conexiones de llegadas sin memoria (intervalos exponenciales)."""
    out, t = [], 0.0
    while (t := t + rng.expovariate(1 / mean_min)) < hours * 60:
        out.append(int(t))
    return sorted(set(out))


def per_hour(minutes, hours: float) -> dict[int, int]:
    base = int(NOW // 60) - int(hours * 60)
    out: dict[int, int] = {}
    for m in minutes:
        out[(base + m) // 60] = out.get((base + m) // 60, 0) + 1
    return out


class Persistence(unittest.TestCase):
    def test_no_rhythm_but_every_hour(self):
        rng = random.Random(5)
        for mean, least in ((5, 1.0), (10, 0.95), (20, 0.75)):
            ok = sum(lasting.persistence(per_hour(arrivals(mean, 26, rng), 26), NOW, 24) is not None for _ in range(100))
            self.assertGreaterEqual(ok / 100, least, mean)

    def test_a_person_or_a_daily_job_does_not(self):
        rng = random.Random(6)
        for _ in range(100):
            office = [m for h in range(9, 18) for m in range(h * 60, h * 60 + 60) if rng.random() < 0.4]
            self.assertIsNone(lasting.persistence(per_hour(office, 24), NOW, 24))
            nightly = list(range(120, 300))                                                   # tres horas de copia
            self.assertIsNone(lasting.persistence(per_hour(nightly, 24), NOW, 24))
        day_cycle = [m for m in range(26 * 60) if rng.random() < (0.5 if 8 <= m // 60 % 24 < 20 else 0.05)]   # clientes
        self.assertIsNone(lasting.persistence(per_hour(day_cycle, 26), NOW, 24))

    def test_the_hour_in_course_does_not_count(self):
        full = {h: 5 for h in range(int(NOW // 3600) - 24, int(NOW // 3600))}
        self.assertEqual(lasting.persistence(full, NOW, 24), {"cov": 1.0, "beats": 120, "quarter": 1.0})
        self.assertIsNone(lasting.persistence({h + 1: n for h, n in full.items() if h > int(NOW // 3600) - 22}, NOW, 24))

    def test_one_busy_hour_does_not_hide_the_rest(self):
        hours = {h: 2 for h in range(int(NOW // 3600) - 24, int(NOW // 3600))}
        hours[int(NOW // 3600) - 3] = 60
        self.assertIsNotNone(lasting.persistence(hours, NOW, 24))


class Judge(unittest.TestCase):
    """Qué se dice de lo que persiste."""

    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        lasting._state.update(cands=[])
        self.addCleanup(lasting._state.update, {"cands": []})

    def cand(self, dest=C2, ip=C2, who="uid:deploy", hours=None, **kw):
        return {"who": who, "label": "account deploy", "user": "deploy", "uid": 1001, "dest": dest, "ip": ip, "port": 443,
                "hours": hours if hours is not None else {h: 6 for h in range(int(NOW // 3600) - 24, int(NOW // 3600) + 1)},
                "open_h": 0.0, "beaconing": False, "shared": False, "literal": dest == ip, "learns": False, "knew": False, **kw}

    def look(self, *cands, known=(), accepted=(), since=SINCE, now=NOW):
        lasting.offer(list(cands))
        return lasting.judge(known, accepted, since, now)

    def used_since(self, days, dest, who="uid:deploy"):
        egressbook.use(who, dest, 443, NOW - days * DAY)

    def verdict(self, dest):
        (m,) = [m for m in egressbook.report() if f"|{dest}|" in m["pair"]]
        return m["verdict"]

    def test_an_address_with_no_name_is_said_medium_and_weighs_nothing(self):
        self.used_since(1, C2)
        (f,), learn = self.look(self.cand())
        self.assertEqual((f["kind"], f["sev"], learn), ("egress_lasting", "med", []))
        self.assertEqual(f["item"], f"uid:deploy|{C2}|443")
        self.assertIn("a todas horas", f["detail"])
        self.assertIn("nadie resolvió", f["detail"])
        self.assertIsNone(intrusion.signal_of({**f, "sev": "high"}))         # no cuenta en la historia de la cuenta
        self.assertEqual(response.classify(f)["tier"], 0)                     # ni actúa
        self.assertIsNone(beacon.report_entry(f))                             # ni sale a la red
        self.assertEqual(attack.technique_ids("egress_lasting"), ["T1071"])

    def test_it_is_said_even_if_the_book_cannot_be_written(self):
        from arx import config
        self.used_since(1, C2)
        egressbook._book["saved"] = 0.0
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "")):
            self.assertEqual(len(self.look(self.cand())[0]), 1)

    def test_accepting_it_silences_it(self):
        self.used_since(1, C2)
        (f,), _l = self.look(self.cand())
        self.assertEqual(self.look(self.cand()), ([], []))                             # se dice una vez
        egressbook.part("uses")[f["item"]].pop("said")
        self.assertEqual(self.look(self.cand(), known=(f["item"],)), ([], []))
        self.assertEqual(self.look(self.cand(), accepted=(f["item"],)), ([], []))      # o si ya se aceptó como latido
        self.assertEqual(self.look(self.cand(), accepted=("uid:deploy|any|443",)), ([], []))

    def test_what_beats_with_a_rhythm_is_told_by_beacon(self):
        self.used_since(1, C2)
        self.assertEqual(self.look(self.cand(beaconing=True)), ([], []))

    def test_a_named_destination_of_always_is_not_news(self):
        """La API de pagos que usan los clientes a todas horas, desde hace un mes."""
        self.used_since(30, "pagos.example")
        self.assertEqual(self.look(self.cand("pagos.example", "93.184.216.10")), ([], []))
        self.assertEqual(self.verdict("pagos.example"), "usual")

    def test_a_named_destination_it_started_using_now_is(self):
        self.used_since(2, "nuevo.example")
        (f,), _l = self.look(self.cand("nuevo.example", "93.184.216.10"))
        self.assertEqual(f["target"]["reasons"], ["new"])

    def test_someone_who_is_always_trying_new_places_says_nothing_by_doing_it(self):
        for i in range(lasting.MANY_NEW):
            self.used_since(3, f"sitio{i}.example")
        self.used_since(2, "nuevo.example")
        self.assertEqual(self.look(self.cand("nuevo.example", "93.184.216.10")), ([], []))

    def test_one_more_destination_of_who_talks_to_many_is_not_news(self):
        for i in range(lasting.MANY_USED):
            self.used_since(60 + i, f"sitio{i}.example")
        self.used_since(2, "nuevo.example")
        self.assertEqual(self.look(self.cand("nuevo.example", "93.184.216.10")), ([], []))
        self.used_since(2, C2)
        self.assertEqual(len(self.look(self.cand())[0]), 1)                            # sin nombre, sí

    def test_what_beacon_said_is_not_repeated(self):
        self.used_since(2, "nuevo.example")
        egressbook.say(["uid:deploy|nuevo.example|443"], NOW - DAY)
        self.assertEqual(self.look(self.cand("nuevo.example", "93.184.216.10")), ([], []))

    def test_infrastructure_that_several_accounts_share(self):
        self.used_since(1, C2)
        self.assertEqual(self.look(self.cand(shared=True)), ([], []))

    def test_a_generated_name_or_a_bad_reputation_are_said_whenever_they_started(self):
        self.used_since(30, "x9k2qz7vbn4w8r3t.example")
        (f,), _l = self.look(self.cand("x9k2qz7vbn4w8r3t.example", "93.184.216.10"))
        self.assertEqual(f["target"]["reasons"], ["generated"])
        self.used_since(30, "cdn.example")
        with mock.patch.object(beacon, "_bad_reputation", lambda ip: True):
            (f,), learn = self.look(self.cand("cdn.example", "93.184.216.11", learns=True))
        self.assertEqual((f["target"]["reasons"], learn), (["reputation"], []))

    def test_while_it_learns(self):
        """La semana de después de actualizar: lo que ya estaba (con o sin nombre) se aprende; lo que llega en ella sin
        nombre, se dice."""
        since = NOW - 3 * DAY
        egressbook.use("uid:deploy", C2, 443, since + 60)                                    # estaba al empezar a apuntar
        egressbook.use("uid:deploy", "cola.example", 443, since + 2 * DAY)
        egressbook.use("uid:deploy", "45.9.148.100", 443, since + 2 * DAY)
        found, learn = self.look(self.cand(learns=True), self.cand("cola.example", "93.184.216.10", learns=True),
                                 self.cand("45.9.148.100", "45.9.148.100", learns=True), since=since)
        self.assertEqual(learn, [f"uid:deploy|{C2}|443", "uid:deploy|cola.example|443"])
        self.assertEqual([f["item"] for f in found], ["uid:deploy|45.9.148.100|443"])

    def test_nothing_is_new_during_the_first_two_weeks(self):
        since = NOW - 10 * DAY                          # la ventana se cerró hace tres días
        egressbook.use("uid:deploy", "cola.example", 443, since + 6 * DAY)
        self.assertEqual(self.look(self.cand("cola.example", "93.184.216.10"), since=since), ([], []))

    def test_one_open_connection_all_day_counts_without_data(self):
        self.used_since(1, C2)
        self.assertEqual(self.look(self.cand(hours={}, open_h=23.0)), ([], []))
        (f,), _l = self.look(self.cand(hours={}, open_h=24.5))
        self.assertEqual(f["target"]["open_hours"], 24.5)

    def test_one_notice_for_all_of_an_actor(self):
        for d in ("a.example", "b.example"):
            self.used_since(2, d)
        (f,), _l = self.look(self.cand("a.example", "93.184.216.10"), self.cand("b.example", "93.184.216.11"))
        self.assertEqual(f["target"]["count"], 2)
        self.assertEqual(f["item"].split(" + "), ["uid:deploy|a.example|443", "uid:deploy|b.example|443"])

    def test_addresses_of_one_name_are_one_destination(self):
        this = int(NOW // 3600)
        odd = {h: 6 for h in range(this - 24, this + 1) if h % 2}
        even = {h: 6 for h in range(this - 24, this + 1) if not h % 2}
        self.used_since(2, "api.example")
        found, _l = self.look(self.cand("api.example", "93.184.216.10", hours=odd),
                              self.cand("api.example", "93.184.216.11", hours=even))
        self.assertEqual([f["item"] for f in found], ["uid:deploy|api.example|443"])

    def test_an_ssh_client_does_not_count(self):
        self.used_since(1, C2)
        with mock.patch.object(flowwatch, "_owner_pids", lambda inodes, proc="/proc": {7: 99}), \
                mock.patch.object(flowwatch, "_ssh_client", lambda pid: pid == 99):
            self.assertEqual(self.look(self.cand(inode=7))[0], [])

    def test_the_measure_says_when_each_window_would_have_told(self):
        this = int(NOW // 3600)
        self.used_since(1, C2)
        for h in range(5, 26):
            now = NOW - (25 - h) * 3600
            seen = {x: 6 for x in range(this - 25, this - 25 + h + 1)}
            self.look(self.cand(hours=seen), now=now)
        (m,) = egressbook.report()
        self.assertEqual(sorted(m["at"], key=int), ["6", "12", "24"])
        self.assertAlmostEqual((m["at"]["12"] - m["at"]["6"]) / 3600, 6, delta=1)
        self.assertAlmostEqual((m["at"]["24"] - m["at"]["12"]) / 3600, 12, delta=1)
        self.assertEqual((m["test"], m["verdict"], m["why"]), ("lasting", "told", ["bare", "new"]))


class Fed(unittest.TestCase):
    """De los sensores al aviso."""

    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        lasting._state.update(cands=[])
        p = mock.patch.object(time, "time", lambda: NOW)
        p.start()
        self.addCleanup(p.stop)

    def feed(self, key, minutes, hours):
        for i, m in enumerate(minutes, 1):
            beacon.ingest([(key, i)], NOW - hours * 3600 + m * 60)

    def run_all(self, e):
        beacon.analyze(False, (), cgroup_path=lambda cg: WEB if cg == 7 else None, now=NOW, force=True, eyes=e)
        return lasting.judge((), (), SINCE, NOW)

    def test_a_busy_channel_without_a_rhythm(self):
        """Más de 400 minutos con conexiones en el día: la serie de ritmo no los guarda todos, las horas sí."""
        rng = random.Random(9)
        self.feed(("out", 1001, None, C2, 443), arrivals(2, 26, rng), 26)
        self.assertEqual(len(beacon._series[("out", 1001, None, C2, 443)]["m"]), beacon.BEATS_MAX)
        found, _l = self.run_all(eyes())
        self.assertEqual([f["kind"] for f in found], ["egress_lasting"])

    def test_a_service_with_a_working_profile_is_left_to_it(self):
        rng = random.Random(9)
        self.feed(("out", 33, 7, C2, 443), arrivals(5, 26, rng), 26)
        self.assertEqual(self.run_all(eyes(guards=lambda path, opened=None: True)), ([], []))
        found, _l = self.run_all(eyes(subjects={WEB: subject("nginx.service")}, start=NOW - 20 * 3600))
        self.assertEqual([f["target"]["principal"] for f in found], ["unit:nginx.service"])

    def test_a_single_quiet_connection(self):
        for minute in range(0, 25 * 60 + 1, 1):
            flowwatch.note([{"cookie": 5, "uid": 1001, "dst": C2, "dport": 443, "sport": 40000, "inode": 9, "mark": 0,
                             "data_segs_out": 1, "bytes_acked": 10}], NOW - 25 * 3600 + minute * 60, listening=set())
        found, _l = flowwatch.analyze(False, now=NOW, force=True, eyes=eyes(),
                                      owner=lambda f: ("uid:bob", "account bob", "bob", None))
        self.assertEqual(found, [])                                        # sin datos no hay ritmo
        found, _l = lasting.judge((), (), SINCE, NOW)
        self.assertEqual([(f["kind"], f["target"]["reasons"]) for f in found], [("egress_lasting", ["bare", "new"])])

    def test_what_an_account_used_before_is_known(self):
        netnew._first.clear()
        self.addCleanup(netnew._first.clear)
        netnew.remember(1001, C2, 443, NOW - 5 * DAY)
        netnew.remember(1001, C2, 443, NOW - DAY)
        e = eyes(since=NOW - 3 * DAY)
        self.assertTrue(e.used(("out", 1001, None, C2, 443), C2, 443))
        self.assertFalse(e.used(("out", 1001, None, C2, 443), C2, 8443))
        self.assertFalse(eyes(since=NOW - 6 * DAY).used(("out", 1001, None, C2, 443), C2, 443))


class Book(unittest.TestCase):
    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)

    def test_it_survives_a_restart(self):
        egressbook.use("uid:bob", "a.example", 443, NOW - 9 * DAY)
        egressbook.hours("uid:bob|a.example|443", {int(NOW // 3600) - 3: 4}, NOW)
        egressbook.measure("lasting", "x", [6], NOW, cov=1.0)
        self.assertTrue(egressbook.save(NOW, force=True))
        egressbook.reset()
        self.assertEqual(egressbook.use("uid:bob", "a.example", 443, NOW), round(NOW - 9 * DAY))
        self.assertEqual(egressbook.hours("uid:bob|a.example|443", {int(NOW // 3600): 1}, NOW),
                         {int(NOW // 3600) - 3: 4, int(NOW // 3600): 1})
        self.assertEqual(egressbook.report()[0]["at"], {"6": round(NOW)})

    def test_it_is_written_now_and_then(self):
        egressbook.use("uid:bob", "a.example", 443, NOW)
        self.assertTrue(egressbook.save(NOW))
        self.assertFalse(egressbook.save(NOW + 60))
        self.assertTrue(egressbook.save(NOW + egressbook.SAVE_EVERY_S))

    def test_a_damaged_file_is_an_empty_book(self):
        from arx import config
        for bad in ([], {"uses": {"a": 3, "b": {"first": "x", "last": 1}}, "hours": 7}, "x"):
            config.write_json(egressbook._path(), bad)
            egressbook.reset()
            self.assertEqual((egressbook.part("uses"), egressbook.part("hours")), ({}, {}))

    def test_one_actor_does_not_push_out_the_others(self):
        egressbook.use("uid:bob", "a.example", 443, NOW - DAY)
        for i in range(3 * egressbook.USES_PER_WHO):
            egressbook.use("unit:squid.service", f"s{i}.example", 443, NOW + i)
        table = egressbook.part("uses")
        self.assertIn("uid:bob|a.example|443", table)
        self.assertEqual(sum(v["who"] == "unit:squid.service" for v in table.values()), egressbook.USES_PER_WHO)

    def test_what_is_used_once_a_month_is_not_new(self):
        egressbook.use("uid:bob", "mes.example", 443, NOW - 60 * DAY)
        egressbook.use("uid:bob", "mes.example", 443, NOW - 30 * DAY)
        self.assertEqual(egressbook.use("uid:bob", "mes.example", 443, NOW), round(NOW - 60 * DAY))
        self.assertEqual(egressbook.use("uid:bob", "mes.example", 443, NOW + 200 * DAY), round(NOW + 200 * DAY))

    def test_names_only_stay_here(self):
        self.assertEqual(oct(os.stat(self._saved()).st_mode & 0o777), "0o600")

    def _saved(self):
        egressbook.use("uid:bob", "a.example", 443, NOW)
        egressbook.save(NOW, force=True)
        return egressbook._path()


if __name__ == "__main__":
    unittest.main()
