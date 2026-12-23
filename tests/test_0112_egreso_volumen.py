"""0.1.2 · egreso: cuánto manda cada actor a cada destino en un día (`volume`) y el día entero de cada servicio (`exfil`)."""
import os
import random
import struct
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import attack, baseline, dnstunnel, egressbook, exfil, intrusion, response, sensorcap, volume  # noqa: E402
from _nft_listing import listing  # noqa: E402
from test_0112_egreso import WEB, eyes, subject  # noqa: E402
from test_0112_limred_beacon import C2, NOW, reset  # noqa: E402

DAY, GB, MB = 86400, 1 << 30, 1 << 20
CG = {7: WEB, 8: "system.slice/restic.service", 9: "user.slice/user-1001.slice", 10: "system.slice/arx.service"}
S3 = "52.95.110.1"


class Rules(unittest.TestCase):
    BASE = "add set inet arx beacon_ng4 {\nadd set inet arx beacon_ng6 {\n"

    def test_only_what_this_host_opens_to_the_internet(self):
        text = volume.rules_text(listing(self.BASE))
        jump = next(ln for ln in text.split("\n") if ln.startswith("add rule inet arx output meta") or " output " in ln)
        self.assertIn("ct direction original", jump)               # las respuestas de una web a quien la visita, no
        self.assertIn("ip daddr != @beacon_ng4 jump volume", jump)  # ni la red local
        self.assertIn("meta oifname != lo", jump)

    def test_what_is_noted_adds_up_and_the_rest_goes_through_the_limits(self):
        lines = [ln for ln in volume.rules_text(listing(self.BASE)).split("\n") if ln.startswith("add rule inet arx volume")]
        key = "meta skuid . socket cgroupv2 level 2 . ip daddr"
        self.assertEqual(lines[0], f"add rule inet arx volume meta nfproto ipv4 {key} @vol4 update @vol4 {{ {key} counter }} return")
        self.assertEqual(lines[2], "add rule inet arx volume jump cap_volume")
        self.assertIn("volume", sensorcap.CAPS)

    def test_it_is_idempotent_and_changes_with_the_cgroup(self):
        for cg in (True, False):
            now = listing(self.BASE, volume.rules_text(listing(self.BASE), cg))
            self.assertEqual(volume.rules_text(now, cg), "")
            self.assertIn("delete rule inet arx output handle", volume.rules_text(now, not cg))
        self.assertNotIn("cgroupv2", volume.rules_text(listing(self.BASE), False))

    def test_without_the_list_of_what_is_not_the_internet_there_is_nothing(self):
        self.assertEqual(volume.rules_text("table inet arx {\n}\n"), "")

    def test_the_keys_of_the_kernel(self):
        cg = struct.pack("=I", 33) + struct.pack("=Q", 77) + bytes([45, 9, 148, 99])
        self.assertEqual(volume.decode("vol4", cg), (33, 77, C2))
        self.assertEqual(volume.decode("vol4", struct.pack("=I", 33) + bytes([45, 9, 148, 99])), (33, None, C2))


class Days(unittest.TestCase):
    def setUp(self):
        reset(self)
        egressbook.reset()
        volume._state.update(last={}, acc={}, judged=0.0, reads=1, waiting={})
        self.addCleanup(volume._state.update, {"last": {}, "acc": {}, "judged": 0.0, "reads": 0, "waiting": {}})
        self.addCleanup(egressbook.reset)
        p = mock.patch.object(dnstunnel, "domain_of", lambda ip, now=None: {S3: "amazonaws.com"}.get(ip))
        p.start()
        self.addCleanup(p.stop)
        self.known: dict = {}

    def day(self, d, sends, learning=False, subjects=None):
        """Un día: {(uid, cgroup, destino): bytes del día}, repartido entre las horas de `hours`. Devuelve los hallazgos."""
        out = []
        for h in range(24):
            for key, (total, hours) in sends.items():
                if h in hours:
                    volume._state["acc"][key] = volume._state["acc"].get(key, 0) + int(total / len(hours))
            now = NOW + (d * 24 + h) * 3600
            out += volume.judge(self.known, CG.get, eyes(learning=learning, subjects=subjects, now=now), now=now, force=True)
        return out

    def week(self, sends, first=0, days=8):
        return [f for d in range(first, first + days) for f in self.day(d, sends, learning=True)]

    def test_a_slow_copy_of_the_data_is_said(self):
        """190 MB cada 5 minutos, todo el día."""
        self.assertEqual(self.week({(33, 7, C2): (5 * MB, range(24))}), [])
        found = self.day(9, {(33, 7, C2): (190 * MB * 288, range(24))})
        self.assertEqual([(f["kind"], f["sev"]) for f in found][:1], [("egress_volume", "med")])
        f = found[0]
        self.assertEqual((f["target"]["principal"], f["target"]["ip"]), ("unit:nginx.service", C2))
        self.assertIn("sin nombre", f["detail"])
        self.assertIsNone(intrusion.signal_of({**f, "sev": "high"}))
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertEqual(attack.technique_ids("egress_volume"), ["T1041", "T1030"])

    def test_the_backup_of_every_night_is_not(self):
        rng = random.Random(3)
        backup = {(0, 8, S3): (50 * GB, range(2, 4))}
        self.assertEqual(self.week(backup), [])
        for d in range(9, 40):
            self.assertEqual(self.day(d, {(0, 8, S3): (int(50 * GB * rng.uniform(0.6, 2.2)), range(2, 4))}), [], d)

    def test_a_backup_that_grows_a_little_every_day_is_not(self):
        self.week({(0, 8, S3): (5 * GB, range(2, 4))})
        size = 5 * GB
        for d in range(9, 100):
            size = int(size * 1.03)
            self.assertEqual(self.day(d, {(0, 8, S3): (size, range(2, 4))}), [], d)
        self.assertGreater(size, 50 * GB)

    def test_the_first_copy_to_a_new_place_is_said_once_and_accepted_with_its_size(self):
        self.week({(0, 8, S3): (50 * GB, range(2, 4))})
        with mock.patch.object(dnstunnel, "domain_of", lambda ip, now=None: "copias.example"):
            new = {(0, 8, "93.184.216.10"): (20 * GB, range(2, 4))}
            found = self.day(9, new)
            self.assertEqual(len(found), 1, found)
            self.assertIn("20.0 GB a copias.example", found[0]["detail"])          # entera, no sus primeros minutos
            baseline.save({"meta": {"sealed": True}, "sets": {}})
            self.assertTrue(baseline.accept(volume.SET_KEY, found[0]["item"]))
            self.known = baseline.load()["sets"][volume.SET_KEY]
            for d in range(10, 14):
                self.assertEqual(self.day(d, new), [], d)
            found = self.day(14, {(0, 8, "93.184.216.10"): (300 * GB, range(2, 4))})      # quince veces lo aceptado: otra cosa
            self.assertEqual(len(found), 1)

    def test_the_same_every_night_is_said_once(self):
        self.week({(0, 8, S3): (MB, range(2, 4))})
        nightly = {(0, 8, C2): (20 * GB, range(2, 4))}
        self.assertEqual([len(self.day(d, nightly)) for d in range(9, 14)], [1, 0, 0, 0, 0])
        self.assertEqual(len(self.day(14, {(0, 8, C2): (60 * GB, range(2, 4))})), 1)                 # el triple, otra vez

    def test_little_is_never_said(self):
        self.week({(1001, 9, C2): (MB, range(24))})
        self.assertEqual(self.day(9, {(1001, 9, C2): (900 * MB, range(24))}), [])

    def test_spread_over_many_destinations(self):
        self.week({(1001, 9, S3): (20 * MB, range(24))})
        names = {f"93.184.{i}.10": f"sitio{i}.example" for i in range(20)}
        with mock.patch.object(dnstunnel, "domain_of", lambda ip, now=None: names.get(ip)):
            found = self.day(9, {(1001, 9, ip): (400 * MB, range(24)) for ip in names})
        self.assertEqual({f["target"]["destination"] for f in found}, {volume.ALL})
        self.assertIn("todos sus destinos", found[0]["detail"])

    def test_the_full_copy_of_every_week_or_month_is_said_once(self):
        """Tras la semana en que se aprende la copia de cada día, la completa: la primera se dice, las siguientes no."""
        for every in (7, 14, 30):
            with self.subTest(every):
                egressbook.part("days").clear()
                volume._state.update(waiting={})
                daily, full = {(0, 8, S3): (5 * GB, range(2, 4))}, {(0, 8, S3): (200 * GB, range(1, 9))}
                self.week(daily)
                said = [d for d in range(9, 9 + 4 * every) if self.day(d, full if (d - 9) % every == 0 else daily)]
                self.assertEqual(said, [9])

    def test_a_peak_out_of_its_cycle_or_much_bigger_is_said(self):
        daily = {(0, 8, S3): (5 * GB, range(2, 4))}
        self.week(daily)
        self.assertEqual(len(self.day(9, {(0, 8, S3): (100 * GB, range(2, 4))})), 1)
        for d in range(10, 39):
            self.assertEqual(self.day(d, daily), [], d)
        self.assertEqual(len(self.day(39, {(0, 8, S3): (900 * GB, range(2, 4))})), 1)        # al mes, nueve veces más
        e = {"peaks": [[NOW, NOW + DAY, 100 * GB]]}
        got = [d for d in range(0, 100) if volume.cycle(e, NOW + d * DAY)]
        self.assertEqual(got, [6, 7, 8, 9, 10, *range(13, 18), *range(27, 35), *range(88, 97)])
        e["peaks"][0][1] = NOW + 5 * DAY                                                    # un nivel, no un pico
        self.assertEqual([d for d in range(0, 100) if volume.cycle(e, NOW + d * DAY)], [])

    def test_the_peaks_kept_are_bounded_and_readable(self):
        e = {"peaks": ["x", [1, 2], [1, "a", 3]]}
        self.assertEqual(volume.cycle(e, NOW), 0)
        for d in range(0, 200, 2):
            volume.note_peak(e, d, NOW + d * DAY)
        self.assertLessEqual(len(e["peaks"]), volume.PEAKS_MAX)
        volume.note_peak(e, 999, NOW + 198 * DAY + 3600)                                   # el mismo pico, que sigue
        self.assertEqual(e["peaks"][-1], [NOW + 198 * DAY, NOW + 198 * DAY + 3600, 999])

    def test_the_session_of_who_administers_has_a_higher_floor(self):
        out = {}
        for admins in ((), {"ana"}):
            egressbook.part("days").clear()
            volume._state.update(waiting={})
            with mock.patch("pwd.getpwuid", lambda uid: mock.Mock(pw_name="ana")):
                real = volume.judge
                with mock.patch.object(volume, "judge", lambda *a, **k: real(*a, **k, admins=admins)):
                    self.week({(1001, 9, C2): (MB, range(24))})
                    out[bool(admins)] = [len(self.day(9, {(1001, 9, C2): (4 * GB, range(24))})),
                                         len(self.day(12, {(1001, 9, C2): (30 * GB, range(24))}))]
        self.assertEqual(out, {False: [1, 1], True: [0, 1]})

    def test_what_was_found_is_said_even_if_the_book_cannot_be_written(self):
        from arx import config
        self.week({(33, 7, C2): (5 * MB, range(24))})
        egressbook._book["saved"] = 0.0
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "")):
            self.assertEqual(len(self.day(9, {(33, 7, C2): (54 * GB, range(24))})), 1)
            self.assertFalse(egressbook.save(NOW, force=True))
        self.assertTrue(egressbook.save(NOW, force=True))                                  # sigue en memoria

    def test_when_a_destination_is_said_its_actor_total_is_not(self):
        self.week({(1001, 9, S3): (20 * MB, range(24))})
        found = self.day(9, {(1001, 9, C2): (3 * GB, range(24))})
        self.assertEqual([f["target"]["destination"] for f in found if f["item"].endswith("G")][:1], [volume.UNNAMED])
        self.assertFalse([f for f in found if f["target"]["destination"] == volume.ALL])

    def test_the_day_is_the_last_24_hours_not_the_calendar(self):
        self.week({(1001, 9, C2): (MB, range(24))})
        self.assertEqual(self.day(9, {(1001, 9, C2): (700 * MB, range(18, 24))}), [])
        self.assertEqual(len(self.day(10, {(1001, 9, C2): (700 * MB, range(0, 6))})), 1)

    def test_a_new_level_that_lasts_a_week_is_the_normal_one(self):
        self.week({(0, 8, S3): (2 * GB, range(2, 4))})
        for d in range(9, 20):
            self.assertEqual(self.day(d, {(0, 8, S3): (6 * GB, range(2, 4))}), [])
        self.assertGreaterEqual(egressbook.part("days")["unit:restic.service|amazonaws.com"]["max"], int(5.9 * GB))

    def test_what_is_said_is_not_learned(self):
        self.week({(33, 7, C2): (5 * MB, range(24))})
        for d in range(9, 18):
            self.day(d, {(33, 7, C2): (54 * GB, range(24))})
        self.assertLess(egressbook.part("days")[f"unit:nginx.service|{volume.UNNAMED}"]["max"], GB)

    def test_the_first_week_of_a_packaged_service(self):
        from datetime import datetime, timezone
        born = datetime.fromtimestamp(NOW + 9 * DAY, timezone.utc).isoformat()
        subs = {CG[8]: {**subject("restic.service"), "first_seen": born}}
        self.assertEqual(self.day(10, {(0, 8, S3): (30 * GB, range(2, 4))}, subjects=subs), [])
        subs[CG[8]]["first_seen"] = "2020-01-01T00:00:00+00:00"
        self.assertEqual(self.day(11, {(0, 8, S3): (30 * GB, range(2, 4))}, subjects=subs), [])

    def test_arx_own_traffic_is_not_counted(self):
        self.assertEqual(self.day(0, {(0, 10, C2): (30 * GB, range(24))}), [])
        self.assertEqual(egressbook.part("days"), {})

    def test_the_measure_keeps_when_each_threshold_was_crossed(self):
        self.week({(33, 7, C2): (100 * MB, range(24))})
        self.day(9, {(33, 7, C2): (4 * GB, range(24))})
        m = next(m for m in egressbook.report() if m["pair"] == f"unit:nginx.service|{volume.UNNAMED}")
        self.assertEqual(set(m["at"]), {"3x0.5G", "3x1G", "5x0.5G", "5x1G", "10x0.5G", "10x1G"})
        self.assertLessEqual(m["at"]["3x0.5G"], m["at"]["10x1G"])


class Reading(unittest.TestCase):
    def setUp(self):
        volume._state.update(last={}, acc={}, reads=0)
        self.addCleanup(volume._state.update, {"last": {}, "acc": {}, "judged": 0.0, "reads": 0, "waiting": {}})

    def test_the_first_reading_is_the_reference(self):
        """Tras reiniciar Arx el kernel conserva lo contado: un elemento con semanas de copias no es de hoy."""
        k = (0, 8, S3)
        volume.ingest([(k, 900 * GB)])
        self.assertEqual(volume._state["acc"], {})
        volume.ingest([(k, 901 * GB), ((33, 7, C2), 5)])
        self.assertEqual(volume._state["acc"], {k: GB, (33, 7, C2): 5})
        volume.ingest([])                                # caducó
        volume.ingest([(k, 100)])
        self.assertEqual(volume._state["acc"][k], GB + 100)


class WholeService(unittest.TestCase):
    """`exfil`: el día entero de un servicio, respuestas incluidas."""

    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        self.st = {"svc": {}, "prev": {}}
        self.total, self.t = 0, NOW

    def run_day(self, status, mb_5min, exposed=(), known=()):
        out = []
        for _ in range(24 * 12):
            self.t += 300
            self.total += mb_5min * MB
            out += exfil.step({WEB: {"status": status}}, {exfil.counter_name(WEB): self.total}, self.st, self.t,
                              int(self.t // 3600) % 24, set(exposed), known)
        return out

    def test_a_slow_leak_of_a_quiet_service(self):
        for _ in range(8):
            self.assertEqual(self.run_day("observing", 1), [])
        self.assertEqual(self.run_day("watching", 2), [])
        found = self.run_day("watching", 190)
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("egress_volume", "med")])
        self.assertIn("respuestas incluidas", found[0]["detail"])
        self.assertEqual(response.classify(found[0])["tier"], 0)            # sin limitar su salida

    def test_a_service_that_answers_the_network_has_a_higher_floor(self):
        for _ in range(8):
            self.run_day("observing", 1, {"nginx.service"})
        self.assertEqual(self.run_day("watching", 12, {"nginx.service"}), [])         # 3,4 GB en un día: un vídeo nuevo
        self.assertEqual(len(self.run_day("watching", 30, {"nginx.service"})), 1)     # 8,4 GB

    def test_a_host_that_upgrades_has_no_days_and_uses_what_it_learned_by_hours(self):
        self.st["svc"][WEB] = {"hours": {str(h): 60 * MB for h in range(24)}, "acc": 0, "start": 0, "streak": 0, "sent": 0}
        self.assertEqual(self.run_day("watching", 60), [])                             # lo de siempre, 17 GB al día
        self.assertEqual(self.run_day("watching", 150), [])

    def test_accepted_up_to_that_size(self):
        for _ in range(8):
            self.run_day("observing", 1)
        (f,) = self.run_day("watching", 60)
        self.assertRegex(f["item"], r"^unit:nginx\.service\|all\|\d+G$")
        self.st["svc"][WEB]["day"].pop("told")
        self.assertEqual(self.run_day("watching", 60, known=lambda: (f["item"].replace(f["item"].split("|")[-1], "17G"),)), [])


if __name__ == "__main__":
    unittest.main()
