"""Arx 0.1.2: what opens something (an upgrade permit, a pass the gate keeps for its restart) only lasts with its
deadline on the clocks the wall does not move; every deadline is bounded by what could have been given; the gate's
periodic pass closes the windows that ended; and signatures are judged no earlier than the last authenticated time.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, obstime, openpgp  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

DAY = 86400.0


class _Dirs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.wall, self.boot = 1_800_000_000.0, 1000.0
        for p in (mock.patch.object(selfprotect.time, "time", lambda: self.wall),
                  mock.patch.object(obstime, "_readings", lambda: (self.wall, self.boot, "arranque-1")),
                  mock.patch.object(obstime, "now", lambda *a, **k: ("e1", self.boot))):
            p.start()
            self.addCleanup(p.stop)


class APermitNeedsItsDeadline(_Dirs):
    def setUp(self):
        super().setUp()
        from arx.modules import upgrade_permit as up
        self.up = up

    def write(self, p):
        p["mac"] = self.up._mac(p)
        config.write_json(self.up._path(), p)

    def test_one_without_it_is_not_taken_and_goes(self):
        self.write({"what": "downgrade", "to": "0.1.1", "until": self.wall + self.up.TTL_S, "by": "ana"})
        for now in (self.wall + 60, self.wall + DAY, self.wall):
            self.assertIsNone(self.up._file_permit(now))
        self.assertFalse(self.up._path().exists())

    def test_one_just_given_is_good_whatever_the_fraction_of_a_second(self):
        for boot in (1000.0004, 1000.0005, 1000.0006, 1000.0009, 561979.198501):
            self.boot = boot
            with self.subTest(boot=boot):
                self.assertTrue(obstime.alive({"plazo": obstime.stamp(1800)}, ttl_max=1800))
                self.assertFalse(obstime.alive({"plazo": obstime.stamp(1801)}, ttl_max=1800))

    def test_one_with_it_lasts_what_was_given_and_then_goes(self):
        self.write({"what": "downgrade", "to": "0.1.1", "until": self.wall + self.up.TTL_S, "by": "ana",
                    "plazo": obstime.stamp(self.up.TTL_S)})
        self.wall -= DAY
        self.assertEqual((self.up._file_permit(self.wall) or {}).get("by"), "ana")
        self.boot += self.up.TTL_S + 1
        self.wall += 2 * DAY
        self.assertIsNone(self.up._file_permit(self.wall))
        self.assertFalse(self.up._path().exists())

    def test_its_deadline_is_signed(self):
        self.write({"what": "downgrade", "to": "0.1.1", "until": self.wall + self.up.TTL_S, "by": "ana",
                    "plazo": obstime.stamp(60)})
        p = config.read_json(self.up._path(), {})
        p["plazo"] = obstime.stamp(self.up.TTL_S)
        config.write_json(self.up._path(), p)
        self.assertIsNone(self.up._file_permit(self.wall))


class WhatTheGateKeepsForItsRestart(_Dirs):
    def test_a_pass_keeps_its_deadline_and_without_it_is_not_taken(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.grants = {"tok": {"account": "ana", "perm": "configure", "op": "x", "full": True, "first_key": False,
                            "exp": self.wall + selfprotect.GRANT_TTL_S, "pid": 4242, "start": 77,
                            "plazo": obstime.stamp(selfprotect.GRANT_TTL_S, persist=False)}}
        kept = k._grants_to_keep()
        self.assertEqual(len(kept), 1)
        self.assertIsInstance(next(iter(kept.values())).get("plazo"), dict)
        with mock.patch.object(selfprotect, "_stat", lambda pid: (pid, 77)):
            k.relay_grants = kept
            self.wall -= DAY
            self.assertEqual((k._relay_grant("tok", 4242) or {}).get("account"), "ana")
            k.relay_grants = {h: {key: v for key, v in g.items() if key != "plazo"} for h, g in kept.items()}
            self.wall += DAY
            self.assertIsNone(k._relay_grant("tok", 4242))


class EveryDeadlineIsBounded(_Dirs):
    def test_a_stamp_longer_than_could_be_given(self):
        self.assertFalse(obstime.alive({"plazo": obstime.stamp(10 * 900, persist=False)}, ttl_max=900))
        self.assertTrue(obstime.alive({"plazo": obstime.stamp(900, persist=False)}, ttl_max=900))

    def test_a_pause_longer_than_allowed(self):
        from arx.modules import pause
        self.assertFalse(pause._live({"deadline": obstime.mark(pause.MAX_S + 60)}, self.wall))
        self.assertTrue(pause._live({"deadline": obstime.mark(pause.MAX_S - 60)}, self.wall))

    def test_a_mute_longer_than_allowed(self):
        from arx import notify
        config.write_json(notify._mute_path(), {"at": self.wall, "until": self.wall + 30 * DAY,
                                                "plazo": obstime.stamp(30 * DAY)})
        self.assertFalse(notify.muted(now=self.wall))
        notify.mute(10_000, now=self.wall)
        self.assertTrue(notify.muted(now=self.wall))
        self.boot += notify.MUTE_MAX_H * 3600 + 1
        self.assertFalse(notify.muted(now=self.wall))

    def test_a_telegram_code_wait_longer_than_allowed(self):
        from arx.modules import telegram
        st = {"await": {"token": "t1", "at": self.wall, "until": self.wall + DAY, "plazo": obstime.stamp(DAY)}}
        with mock.patch.object(telegram, "_load", lambda: st), mock.patch.object(telegram, "_who_id", lambda: None):
            self.assertIsNone(telegram._awaiting(now=self.wall))

    def test_a_confirmation_longer_than_allowed_is_not_listed(self):
        from arx.modules import confirm
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.confirms = {"c1": {"state": "waiting", "until": self.wall + DAY, "plazo": obstime.stamp(DAY, persist=False)},
                      "c2": {"state": "waiting", "until": self.wall + 60, "plazo": obstime.stamp(60, persist=False)}}
        got = k._confirm("confirm_list", {}, None)
        self.assertEqual([e["until"] for e in got["entries"]], [self.wall + 60])
        self.assertLess(60, confirm.TTL_S)


class TheGatesPassClosesWhatEnded(_Dirs):
    def test_sync_closes_the_windows(self):
        k = selfprotect.Keeper({"protect": {"enabled": True}, "auth_word": config.hash_word("buena")})
        closed = []
        with mock.patch.object(selfprotect, "arx_procs", lambda root=None: {}), \
                mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: []), \
                mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen")), \
                mock.patch.object(selfprotect.Keeper, "_close_ended_windows", lambda me: closed.append(1)):
            k.sync({"protect": {"enabled": True}, "auth_word": config.hash_word("buena")})
        self.assertEqual(closed, [1])


class AVerdictFromTheFuture(_Dirs):
    def test_is_measured_again(self):
        from arx.modules import trust
        calls = []
        facts = {"package": "p", "version": "1"}
        cache = {"p=1|quick": {"t": time.time() + DAY, "checks": [], "v": trust.CACHE_V}}
        config.write_json(trust._cache_path(), cache)
        fake = {n: (lambda f, n=n: calls.append(n) or {"name": n, "result": "pass"}) for n in trust.CHECKS}
        with mock.patch.object(trust, "package_facts", lambda pkg: facts), \
                mock.patch.dict(trust.CHECKS, fake), \
                mock.patch.object(trust, "check_fresh", lambda f, now: calls.append("fresh") or
                                  {"name": "fresh", "result": "pass"}):
            self.assertIsNone(trust.cached("p"))
            trust.assess("p")
        self.assertTrue(calls)


class SignaturesNoEarlierThanTheAuthenticatedTime(_Dirs):
    def setUp(self):
        super().setUp()
        import _pgptest
        self.key = _pgptest.Key(b"\x0d" * 32)
        self.certs = openpgp.read_keyring(self.key.keyring())
        self.created = 1_750_000_000
        self.data = b"Release\n"
        self.sig = self.key._sig(0x00, self.data, self.created, _pgptest._sub(3, struct.pack(">I", 3600)))

    def verify(self, wall, mark):
        from arx.modules import trusttime
        with mock.patch.object(openpgp.time, "time", lambda: wall), \
                mock.patch.object(trusttime, "mark", lambda: mark):
            return openpgp.verify_detached(self.sig, self.data, self.certs)

    def test_setting_the_wall_back_does_not_bring_back_an_expired_one(self):
        self.assertIsNotNone(self.verify(self.created + 60, 0.0))
        self.assertIsNone(self.verify(self.created + 60, float(self.created + 7200)))

    def test_an_unauthenticated_wall_seen_in_the_future_does_not_count(self):
        config.write_json(obstime._path(), {"last_wall": float(self.created + 20 * 365 * DAY)})
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)
        self.assertIsNotNone(self.verify(self.created + 60, 0.0))


if __name__ == "__main__":
    unittest.main()
