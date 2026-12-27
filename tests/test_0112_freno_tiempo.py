"""0.1.2 · las esperas y la ventana de fallos van con el tiempo que Arx ha visto pasar (arx.obstime), en todos los que usan
arx.throttle: el gate, las cuentas sin gate, Telegram y la consola. La hora de pared solo sirve para lo que lleva hora.
Corre con:  python3 scripts/run_tests.py
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import KEY, _Accounts, _Gate  # noqa: E402
import _fakeproc  # noqa: E402

from arx import accounts, config, obstime, throttle  # noqa: E402
from arx.console import auth as cauth  # noqa: E402
from arx.console import cli as ccli  # noqa: E402
from arx.modules import procid, selfprotect, telegram  # noqa: E402

DEV = "0a1b2c3d"
YEAR = 365 * throttle.DAY_S
WALLS = (0, 31 * throttle.DAY_S, -YEAR, 10 * YEAR)      # la hora de pared, donde quiera que se ponga


class TheBrake(unittest.TestCase):
    """throttle: lo medido con un reloj solo se compara con ese reloj."""

    def test_what_comes_from_another_clock_waits_the_longest_and_once(self):
        e = {"streak": 9, "until": 1.8e9, "days": {"20261201": 4, "20261215": 5}}      # de antes: con hora de pared
        now = ("a", 40 * throttle.DAY_S + 7.0)
        self.assertEqual(throttle.blocked(e, now), ("wait", throttle.CAP_S + 1))
        self.assertTrue(throttle.rebase(e, now))
        self.assertEqual(e, {"e": "a", "streak": 9, "until": now[1] + throttle.CAP_S, "days": {"26": 4, "40": 5}})
        self.assertFalse(throttle.rebase(e, now), "una vez")
        later = ("a", now[1] + throttle.CAP_S)
        self.assertIsNone(throttle.blocked(e, later))
        self.assertFalse(throttle.rebase(e, later))
        self.assertEqual(throttle.recent(e, later), 9)

    def test_one_made_from_what_is_left(self):
        for wait, until in ((40.5, 45.5), (1e12, 5 + throttle.CAP_S), (float("inf"), 5 + throttle.CAP_S), (0, 0), (-3, 0),
                            (float("nan"), 0)):
            self.assertEqual(throttle.fresh(("a", 5.0), 2, wait), {"e": "a", "streak": 2, "until": until, "days": {"0": 2}}, wait)
        self.assertEqual(throttle.fresh(("a", 5.0), 0, 9), {"e": "a", "streak": 0, "until": 14.0, "days": {}})

    def test_nothing_waits_more_than_the_longest(self):
        e = {"e": "a", "until": 1e12, "days": {"9999": 3, "7": 2}}
        self.assertEqual(throttle.blocked(e, ("a", 0.0)), ("wait", throttle.CAP_S + 1))
        self.assertEqual(throttle.recent(e, ("a", 0.0)), 5, "un día por venir cuenta en hoy")

    def test_without_knowing_the_time_nothing_is_over(self):
        for e in ({"e": "a", "until": 1.0}, {"until": 1.0}, {"e": throttle.NOWHERE, "until": 1.0}):
            self.assertEqual(throttle.blocked(e, None), ("wait", throttle.CAP_S + 1), e)
            self.assertFalse(throttle.rebase(e, None))
        full = {"e": "a", "days": {"3": throttle.WINDOW_MAX}}
        self.assertEqual(throttle.blocked(full, None)[0], "closed")
        self.assertEqual(throttle.paused(throttle.pause(None, "x"), ("a", 9e9)), throttle.CAP_S + 1)

    def test_what_is_written_by_hand_does_not_break_it(self):
        for e in ({"streak": -5, "until": float("nan"), "days": {"x": 1, "3": -4, "4": True, "5": "9"}}, {"days": 7},
                  {"until": "mañana", "streak": "?"}, {"until": float("inf")}):
            self.assertIsNone(throttle.blocked(dict(e), ("a", 5.0)), e)
            self.assertEqual(throttle.recent(e, ("a", 5.0)), 0)
        e = {"streak": -5}
        self.assertEqual([throttle.fail(e, ("a", 5.0)) for _ in range(throttle.FREE + 1)],
                         [0] * throttle.FREE + [throttle.BASE_S])

    def test_a_closed_one_opens_when_its_days_go_by(self):
        e = {"e": "a", "streak": 0, "until": 0, "days": {"10": throttle.WINDOW_MAX}}
        why, left = throttle.blocked(e, ("a", 10 * throttle.DAY_S + 5.0))
        self.assertEqual((why, left), ("closed", throttle.WINDOW_DAYS * throttle.DAY_S - 5 + 1))
        self.assertIsNone(throttle.blocked(e, ("a", 10 * throttle.DAY_S + 5.0 + left)))
        # con un día por venir, como si fuera hoy
        e["days"] = {"50": throttle.WINDOW_MAX}
        self.assertEqual(throttle.blocked(e, ("a", 10 * throttle.DAY_S + 5.0)), (why, left))

    def test_each_wait_says_whose_clock_it_is(self):
        for start, wait in ((lambda e, now: [throttle.fail(e, now) for _ in range(throttle.FREE + 1)], throttle.BASE_S),
                            (throttle.hold, throttle.CAP_S)):
            for e in ({}, {"streak": 0, "days": {}}, {"e": "b", "days": {"3": 1}}):
                start(e, ("a", 100.0))
                self.assertEqual(e["e"], "a")
                self.assertEqual(throttle.blocked(e, ("a", 100.0 + wait - 1)), ("wait", 2))
                self.assertIsNone(throttle.blocked(e, ("a", 100.0 + wait)))


class _Clock(unittest.TestCase):
    """Un reloj de pared y uno de arranque, cada uno por su lado."""

    def setUp(self):
        self.wall, self.boot, self.boot_id = 1_800_000_000.0, 5000.0, "uno"
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.dir, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(self.dir, "c")}),
                  mock.patch.object(obstime, "_readings", lambda: (self.wall, self.boot, self.boot_id))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        os.makedirs(os.environ["ARX_CONFIG_DIR"])
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)

    def passes(self, s):
        self.boot += s
        self.wall += s

    def reboot(self, off=0.0):
        self.boot, self.boot_id = 3.0, self.boot_id + "+"
        self.wall += off
        obstime.reset_cache()


class TheOwnBase(_Clock):
    """obstime.Own: el tiempo observado de quien guarda su propia base."""

    def test_it_goes_on_from_what_it_kept(self):
        a = obstime.Own()
        e, o = a.now()
        self.passes(100)
        self.assertEqual(a.now(), (e, o + 100))
        kept = json.loads(json.dumps(a.kept()))
        self.passes(50)
        self.assertEqual(obstime.Own(kept).now(), (e, o + 150), "un reinicio del programa")
        self.reboot(off=9999)
        self.assertEqual(obstime.Own(kept).now(), (e, o + 103), "uno de la máquina: lo apagado no cuenta")

    def test_what_was_kept_rounded_up_is_of_this_boot(self):
        a = obstime.Own()
        for boot in (5000.0004, 5000.0006, 5000.0009):
            with self.subTest(boot), mock.patch.object(obstime, "_readings", lambda boot=boot: (boot, boot, "uno")):
                e, o = a.now()
                got = obstime.Own(a.kept()).now()
                self.assertEqual(got[0], e)
                self.assertAlmostEqual(got[1], o, delta=0.002)

    def test_what_is_not_its_own_starts_again(self):
        good = obstime.Own().kept()
        for bad in (None, {}, "x", {**good, "e": ""}, {**good, "e": 5}, {**good, "o": "1"}, {**good, "b": None},
                    {**good, "o": float("inf")}, {**good, "o": -1}, {**good, "b": True}):
            self.assertNotEqual(obstime.Own(bad).epoch, good["e"], bad)
        self.assertNotEqual(obstime.Own().epoch, obstime.Own().epoch)

    def test_it_neither_reads_nor_writes_the_file_of_the_guardian(self):
        a = obstime.Own()
        a.now(), a.kept()
        self.assertFalse(os.path.exists(os.path.join(os.environ["ARX_STATE_DIR"], obstime.STATE)))

    def test_a_reading_there_always_is(self):
        e, o = obstime.reading()
        self.assertEqual(obstime.now(), (e, o))
        self.passes(10)
        with mock.patch.object(obstime, "now", lambda *a: None):
            self.assertEqual(obstime.reading(), (e, o + 10), "sin poder escribir, con lo guardado")
            os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], obstime.STATE))
            self.assertEqual(obstime.reading(), ("buno", self.boot), "sin nada guardado, este arranque")


class WithoutTheGate(_Accounts):
    """Las cuentas en el disco: el tiempo de esperar es el observado."""

    def setUp(self):
        super().setUp()
        self.superadmin()
        self.wall, self.boot = 1_800_000_000.0, 5000.0
        for p in (mock.patch.object(obstime, "_readings", lambda: (self.wall, self.boot, "uno")),
                  mock.patch.object(accounts, "_now", lambda: self.wall)):
            p.start()
            self.addCleanup(p.stop)
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)

    def bad(self, channel="remote:" + DEV):
        n = len(self.records)
        accounts.authenticate("mperez", "otra", "000000", channel=channel)
        return "account_auth_failed" in self.records[n:]          # se miró (y falló), o esperaba

    def until_it_waits(self, channel="remote:" + DEV):
        for _ in range(throttle.FREE + 1):
            self.assertTrue(self.bad(channel))
        self.assertFalse(self.bad(channel))

    def test_the_hour_neither_opens_nor_lengthens_a_wait(self):
        for full in (False, True):
            with mock.patch.object(accounts, "_persist", lambda d: False) if full else mock.MagicMock():
                chan = "telegram" if full else "remote:" + DEV
                self.until_it_waits(chan)
                for w in WALLS:
                    self.wall = 1_800_000_000.0 + w
                    self.assertFalse(self.bad(chan), (full, w))
                self.boot += throttle.BASE_S + 1
                self.assertTrue(self.bad(chan), full)

    def test_neither_does_it_empty_the_window(self):
        d = accounts.load()
        e, o = obstime.reading()
        d["accounts"]["mperez"]["throttle"] = {"remote:" + DEV: {
            "e": e, "streak": 0, "until": 0, "days": {throttle._day(o): throttle.WINDOW_MAX}}}
        accounts._save(d)
        for w in WALLS:
            self.wall = 1_800_000_000.0 + w
            self.assertFalse(self.bad(), w)
        self.boot += throttle.WINDOW_DAYS * throttle.DAY_S
        self.assertTrue(self.bad())

    def test_the_single_count_of_before_goes_to_the_terminal(self):
        d = accounts.load()
        d["accounts"]["mperez"].update(fails=4, locked_until=self.wall + 600)
        config.write_json(accounts._path(), d)
        self.assertFalse(self.bad("local"), "sigue esperando")
        self.assertTrue(self.bad("telegram"))
        a = accounts.load()["accounts"]["mperez"]
        self.assertFalse({"fails", "locked_until"} & set(a))
        self.assertEqual((a["throttle"]["local"]["streak"], sum(a["throttle"]["local"]["days"].values())), (4, 4))
        self.assertLessEqual(a["throttle"]["local"]["until"], self.boot + obstime.reading()[1] + throttle.CAP_S)
        self.boot += throttle.CAP_S + 1
        self.assertTrue(self.bad("local"), "y se acaba")

    def test_it_leaves_the_file_with_any_change(self):
        d = accounts.load()
        d["accounts"]["mperez"].update(fails=2, locked_until=0)
        accounts._save(d)
        a = config.read_json(accounts._path(), {})["accounts"]["mperez"]
        self.assertFalse({"fails", "locked_until"} & set(a))
        self.assertEqual(a["throttle"]["local"]["streak"], 2)
        for odd in ({"fails": True}, {"fails": "4"}, {"fails": -3}, {"fails": 0, "locked_until": None}, {"locked_until": True},
                    {"locked_until": "9e9"}, {"locked_until": [1]}, {"locked_until": float("nan")}, {"locked_until": 5}):
            self.assertIsNone(accounts._old_fails(odd, ("a", 5.0)), odd)
        self.assertEqual(accounts._old_fails({"fails": 10 ** 9}, ("a", 5.0))["streak"], throttle.WINDOW_MAX)

    def old_file(self, which, past=0.0):
        """El accounts.json que escribió la 0.1.1.1 con una cuenta activa, con la hora de pared puesta `past` segundos
        después de los fallos: «three», tras tres códigos malos; «locked», tras seis; «after», tras entrar al día
        siguiente."""
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "accounts-0111.json"),
                  encoding="utf-8", newline="\n") as f:
            d = json.load(f)[which]
        self.assertEqual((d["accounts"]["marta"]["status"], d["accounts"]["marta"]["fails"],
                          d["accounts"]["marta"].get("locked_until")),
                         ("active", 3, None) if which == "three" else ("active", 0, 1_797_180_000 + 900))
        self.wall = 1_797_180_000.0 + past
        config.write_json(accounts._path(), d)

    def tried(self):
        n = len(self.records)
        accounts.authenticate("marta", "otra", "000000", channel="local")
        return "account_auth_failed" in self.records[n:]

    def test_a_wait_of_the_hour_that_is_over_does_not_wait(self):
        for which, past in (("after", throttle.DAY_S), ("after", YEAR), ("locked", 900), ("locked", 901)):
            self.old_file(which, past)
            self.assertTrue(self.tried(), (which, past))
            e = accounts.load()["accounts"]["marta"]["throttle"]["local"]
            self.assertEqual((e["streak"], e["until"], sum(e["days"].values())), (1, 0, 1), "solo el de ahora")

    def test_the_failures_in_a_row_go_on(self):
        self.old_file("three", YEAR)
        self.assertTrue(self.tried())
        e = accounts.load()["accounts"]["marta"]["throttle"]["local"]
        self.assertEqual((e["streak"], sum(e["days"].values())), (4, 4))
        self.assertFalse(self.tried(), "el cuarto seguido ya espera")

    def test_one_that_goes_on_waits_what_is_left_and_no_more_than_the_longest(self):
        for past, left in ((900 - 120, 120), (0, 900), (-60, 900), (-YEAR, 900)):
            self.old_file("locked", past)
            self.assertFalse(self.tried(), past)
            a = accounts.load()["accounts"]["marta"]
            self.assertFalse({"fails", "locked_until"} & set(a))
            for w in WALLS:                                       # comparada una vez: la hora ya no cuenta
                self.wall = 1_797_180_000.0 + past + w
                self.assertFalse(self.tried(), (past, w))
            self.boot += left - 1
            self.assertFalse(self.tried(), past)
            self.boot += 2
            self.assertTrue(self.tried(), past)

    def test_without_knowing_the_time_it_waits_from_when_it_is_known(self):
        self.old_file("locked", 900 - 120)
        a = accounts.load()["accounts"]["marta"]
        accounts._settle(a, None)
        self.assertEqual(throttle.blocked(a["throttle"]["local"], ("a", 7.0), hard=False), ("wait", throttle.CAP_S + 1))
        self.old_file("after", YEAR)
        a = accounts.load()["accounts"]["marta"]
        accounts._settle(a, None)
        self.assertNotIn("throttle", a)

    def test_a_wait_of_before_is_the_longest_and_once(self):
        d = accounts.load()
        d["accounts"]["mperez"]["throttle"] = {"local": {"streak": 5, "until": self.wall + 40, "days": {"20270115": 5}}}
        accounts._save(d)
        self.assertFalse(self.bad("local"))
        self.boot += throttle.CAP_S - 5
        self.assertFalse(self.bad("local"))
        self.boot += 6
        self.assertTrue(self.bad("local"), "la primera mirada la fijó, y las demás no la alargan")

    def test_telegram_without_accounts(self):
        """El código del chat de antes de las cuentas."""
        from arx import totp
        secret = totp.new_secret()
        with mock.patch.object(accounts, "exist", lambda: False), \
                mock.patch.object(config, "load_secrets", lambda: {"telegram_totp": secret}), \
                mock.patch.dict(telegram._MEM, {"fails": {}, "counter": {}}):
            for full in (False, True):
                with mock.patch.object(telegram, "_save_quiet", lambda st: False) if full else mock.MagicMock():
                    for _ in range(throttle.FREE + 1):
                        self.assertIn("incorrecto", telegram._check_code("000000"))
                    for w in WALLS:
                        self.wall = 1_800_000_000.0 + w
                        self.assertIn("min", telegram._check_code("000000"), (full, w))
                    self.boot += throttle.CAP_S + 1
                    self.assertIn("incorrecto", telegram._check_code("000000"))
                    self.boot += throttle.CAP_S + 1


class TheConsole(_Clock):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        self.web = Path(self.dir) / "w"
        ccli.ensure(self.web)
        self.a = self.screen()
        self.a.set_password("una clave bien larga 1")

    def screen(self):
        return cauth.Auth(self.web)

    def bad(self, a=None, ip="203.0.113.9"):
        return (a or self.a).login_password("mala", "000000", ip)

    def test_the_hour_neither_opens_nor_lengthens_a_wait(self):
        for full in (False, True):
            with mock.patch.object(cauth.Auth, "_save_quiet", lambda a, d: False) if full else mock.MagicMock():
                ip = f"203.0.113.{int(full) + 1}"
                self.assertEqual([self.bad(ip=ip) for _ in range(throttle.FREE + 2)],
                                 ["bad"] * (throttle.FREE + 1) + ["wait"])
                for w in WALLS:
                    self.wall = 1_800_000_000.0 + w
                    self.assertEqual(self.bad(ip=ip), "wait", (full, w))
                self.passes(throttle.BASE_S + 1)
                self.assertEqual(self.bad(ip=ip), "bad")

    def test_another_process_or_another_boot_goes_on_from_there(self):
        for _ in range(throttle.FREE + 3):
            self.bad()
            self.passes(throttle.CAP_S + 1)
        self.bad()
        self.assertEqual(self.bad(self.screen()), "wait")
        self.reboot(off=YEAR)
        self.assertEqual(self.bad(self.screen()), "wait")
        self.passes(throttle.CAP_S)
        self.assertEqual(self.bad(self.screen()), "bad")

    def test_the_brake_of_the_password(self):
        now = self.a.seen()
        d = self.a._load()
        d["throttle"] = {"pw": {"e": now[0], "days": {throttle._day(now[1]): throttle.WINDOW_MAX}}, "brake": self.wall + 5}
        config.write_json(self.a._path(), d)                 # el de antes, una hora suelta
        self.assertEqual(self.bad(), "closed")
        for w in WALLS:
            self.wall = 1_800_000_000.0 + w
            self.assertEqual(self.bad(), "closed", w)
        self.passes(throttle.CAP_S + 1)
        self.assertEqual(self.bad(), "bad")
        self.assertEqual(self.bad(ip="203.0.113.77"), "closed", "y otra vez, uno cada quince minutos")

    def test_who_is_forgotten_first(self):
        now = self.a.seen()
        d = {"throttle": {"ip": {"a": {"e": now[0], "until": now[1] + 60}, "b": {"e": now[0], "until": now[1] + 5},
                                 "c": {"until": 9e9}}}}
        with mock.patch.object(cauth, "MAX_IPS", 3):
            self.a._ip_entry(d, "nueva", now)
        self.assertEqual(set(d["throttle"]["ip"]), {"a", "c", "nueva"})


@_fakeproc.isolated
class TheGate(_Gate):
    def setUp(self):
        super().setUp()
        self.enrol(DEV, "mperez")
        self.start()

    def bad(self, channel="remote:" + DEV):
        with self.serving(DEV):
            return self.ask({"op": "authorize", "account": "mperez", "perm": "decide", "key": KEY, "code": "000000",
                             "channel": channel})["why"]

    def test_the_hour_neither_opens_nor_lengthens_a_wait(self):
        self.assertEqual([self.bad() for _ in range(throttle.FREE + 2)], ["denied"] * (throttle.FREE + 1) + ["locked"])
        for w in WALLS:
            self.wall = w
            self.assertEqual(self.bad(), "locked", w)
        self.now += throttle.BASE_S + 1
        self.assertEqual(self.bad(), "denied")

    def test_neither_does_it_empty_the_window(self):
        for _ in range(throttle.WINDOW_MAX):
            self.bad()
            self.now += throttle.CAP_S + 1
        for w in WALLS:
            self.wall = w
            self.assertEqual(self.bad(), "closed", w)
        self.wall = 0
        self.now += throttle.WINDOW_DAYS * throttle.DAY_S
        self.assertEqual(self.bad(), "denied")

    def test_neither_does_a_restart(self):
        for _ in range(throttle.FREE + 1):
            self.bad()
        for w in WALLS:
            self.k.close()
            self.wall = w
            self.start()
            self.assertEqual(self.bad(), "locked", w)
        self.now += throttle.BASE_S + 1
        self.assertEqual(self.bad(), "denied")

    def test_it_does_not_look_at_the_file_of_the_guardian(self):
        for _ in range(throttle.FREE + 1):
            self.bad()
        path = config.state_dir() / obstime.STATE
        for d in ({"epoch": "x", "boot": "arranque", "base": 9e8, "last_o": 9e8}, {}, None):
            obstime.reset_cache()
            if d is None:
                path.unlink(missing_ok=True)
            else:
                config.write_json(path, d)
            self.assertEqual(self.bad(), "locked", d)
            self.k.close()
            self.start()
            self.assertEqual(self.bad(), "locked", d)

    def test_what_the_gate_of_before_kept_with_the_hour(self):
        self.k.close()
        path = config.state_dir() / accounts.GATE_STATE
        today = "20270115"
        config.write_json(path, {"governs": True, "counters": {}, "sk_counters": {}, "fails": {"mperez": {
            "remote:" + DEV: {"streak": 5, "until": self.now + 9999, "days": {today: 60}}}}})
        self.start()
        self.assertEqual(self.bad(), "locked")
        e = self.k.auth["fails"]["mperez"]["remote:" + DEV]
        self.assertEqual(throttle.recent(e, self.k._seen_now()), 60)
        self.k.close()
        self.now += throttle.CAP_S - 5
        self.start()
        self.assertEqual(self.bad(), "locked")
        self.now += 6
        self.assertEqual(self.bad(), "denied", "fijada una vez: otro reinicio no la empieza de nuevo")

    def test_the_first_one_takes_what_the_file_of_accounts_had(self):
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        d = accounts.load()
        d["accounts"]["mperez"].update(fails=4, locked_until=self.now + 600)
        config.write_json(accounts._path(), d)
        self.start()
        self.assertEqual(self.bad("local"), "locked")
        self.assertEqual(self.k.auth["fails"]["mperez"]["local"]["streak"], 4)
        self.assertEqual(set(self.k.auth["fails"]), {"mperez"}, "solo lo que llevaba algo")
        self.now += 590
        self.assertEqual(self.bad("local"), "locked")
        self.now += 11
        self.assertEqual(self.login("mperez", KEY), "mperez", "lo que le quedaba")

    def test_with_failures_noted_its_clock_is_kept_every_hour(self):
        saved = lambda: config.read_json(config.state_dir() / accounts.GATE_STATE, {})["clock"]["o"]  # noqa: E731
        self.bad()
        first = saved()
        self.now += 7200
        self.k.watch_auth_file()
        self.assertEqual(saved(), first, "aún no toca")
        self.k._saved_at -= selfprotect.CLOCK_SAVE_S + 1
        self.k.watch_auth_file()
        self.assertGreater(saved(), first + 7000)
        self.k.auth["fails"].clear()
        self.k._persist_auth()
        first = saved()
        self.now += 7200
        self.k._saved_at -= selfprotect.CLOCK_SAVE_S + 1
        self.k.watch_auth_file()
        self.assertEqual(saved(), first, "sin fallos, no se escribe")

    def test_what_there_is_to_keep_does_not_change_with_its_clock(self):
        self.bad()
        before = self.k._auth_digest()
        self.now += 7200
        self.assertEqual(self.k._auth_digest(), before)
        self.bad()
        self.assertNotEqual(self.k._auth_digest(), before)

    def test_reopened_is_kept(self):
        for _ in range(throttle.FREE + 1):
            self.bad()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account reopen"), "mperez")
        self.assertTrue(accounts.reopen("mperez", "remote")[0])
        saved = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        self.assertNotIn("remote:" + DEV, saved["fails"].get("mperez", {}), "ya, no al parar")
        self.k.close()
        self.start()
        self.assertEqual(self.bad(), "denied")

    def test_what_waits_for_the_state_does_not_change_it(self):
        """El estado por comprobar se guarda como se leyó: lo de ahora no cambia lo que hay que comprobar."""
        for _ in range(throttle.FREE + 1):
            self.bad()
        self.k.close()
        raw = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        raw["clock"]["e"] = "otra"
        config.write_json(config.state_dir() / accounts.GATE_STATE, raw)
        with mock.patch.object(selfprotect, "_open_state", lambda d: ("unavailable", d)):
            self.start()
        self.assertEqual(self.k._auth_recheck, raw)
        self.assertNotEqual(self.k.auth["fails"], raw["fails"])


class TheSessionOfAUser(unittest.TestCase):
    """procid.user_session: lo estricto, sea de donde sea el binario."""

    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        p = mock.patch.multiple(procid, PROC=self.proc, trusted_file=lambda path: path.startswith("/usr/") or None)
        p.start()
        self.addCleanup(p.stop)
        self.put(1, "")

    def put(self, pid, maps, tracer=0, uid=990):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "status"), "w", encoding="ascii") as f:
            f.write(f"Name:\tsshd\nPPid:\t1\nTracerPid:\t{tracer}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        with open(os.path.join(d, "maps"), "w", encoding="ascii") as f:
            f.write(maps)

    OWN = "55d0-55d1 r-xp 00000000 fe:01 77 /usr/local/sbin/sshd\n7f00-7f01 r--p 00000000 fe:01 8 /home/x/datos\n"

    def test_all_it_runs_is_trusted_and_nobody_traces_it(self):
        self.put(47, self.OWN)
        self.assertTrue(procid.user_session(47))
        self.put(47, self.OWN + "7f10-7f11 r-xp 00000000 fe:01 9 /tmp/x.so\n")
        self.assertFalse(procid.user_session(47))
        self.put(47, self.OWN + "7f10-7f11 rwxp 00000000 00:00 0\n")
        self.assertFalse(procid.user_session(47))
        self.put(60, "", uid=990)
        self.put(47, self.OWN, tracer=60)
        self.assertFalse(procid.user_session(47))
        self.put(60, "", uid=0)
        self.assertTrue(procid.user_session(47), "el strace de root")
        self.assertFalse(procid.user_session(48), "ya no está")


class WhoIsAtTheOtherSide(unittest.TestCase):
    """El pidfd de la conexión: el que da el núcleo al conectar o, si no lo da, uno al aceptar."""

    def test_the_one_the_kernel_gives(self):
        from arx.modules import opwrites, peerid
        c = mock.Mock()
        c.getsockopt.return_value = 31
        with mock.patch.object(opwrites, "_pidfd", lambda pid: 40 + pid):
            self.assertEqual(selfprotect._peer_pidfd(c, 5), 31)
            c.getsockopt.assert_called_once_with(socket.SOL_SOCKET, 77)
            c.getsockopt.side_effect = OSError(92, "ENOPROTOOPT")
            with mock.patch.dict(peerid._kernel, {"peerpidfd": False}):     # un núcleo que no lo da
                self.assertEqual(selfprotect._peer_pidfd(c, 5), 45)
                for none in (None, 0, -1, "5"):
                    self.assertIsNone(selfprotect._peer_pidfd(c, none), none)
            with mock.patch.dict(peerid._kernel, {"peerpidfd": True}):      # uno que lo da: nunca por su número
                self.assertIsNone(selfprotect._peer_pidfd(c, 5))
        for bad in (None, -1):
            with mock.patch.object(opwrites, "_pidfd", lambda pid, bad=bad: bad), \
                    mock.patch.dict(peerid._kernel, {"peerpidfd": False}):
                self.assertIsNone(selfprotect._peer_pidfd(c, 5))

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "pidfd es de Linux")
    def test_with_a_real_connection(self):
        """Un proceso que se conecta y termina: mientras vive es él; después, su número ya no vale."""
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(os.path.join(d, "g"))
            s.listen(1)
            p = subprocess.Popen([sys.executable, "-c", "import socket,sys;c=socket.socket(socket.AF_UNIX);"
                                  "c.connect(sys.argv[1]);sys.stdin.read()", os.path.join(d, "g")], stdin=subprocess.PIPE)
            c, _ = s.accept()
            with c:
                fd = selfprotect._peer_pidfd(c, p.pid)
                self.assertIsInstance(fd, int)
                self.addCleanup(os.close, fd)
                k = selfprotect.Keeper.__new__(selfprotect.Keeper)
                k._tl = mock.Mock(peer=(p.pid, fd, c))
                verify = mock.patch.object(selfprotect, "_conn_verified", lambda *a, **kw: True)   # V1: aparte
                verify.start()
                self.addCleanup(verify.stop)
                self.assertTrue(k._peer_is(p.pid))
                self.assertFalse(k._peer_is(os.getpid()))
                p.stdin.close()
                p.wait(20)
                self.assertFalse(k._peer_is(p.pid))


if __name__ == "__main__":
    unittest.main()
