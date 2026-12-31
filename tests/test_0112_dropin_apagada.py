"""0.1.2 · los drop-ins de la autoprotección, con ella apagada por una cuenta: el guardián quita los que dejara puestos una instalación.
Corre con:  python3 scripts/run_tests.py
"""
import os
import sys
import tempfile
import time

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import selfprotect  # noqa: E402

OFF = {"protect": {"enabled": False}}


class _Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "50-arx-protect.conf")
        self.did = []
        for name, value in (("dropins", lambda: {self.path: "x\n"}),
                            ("write_dropin", lambda: self.did.append("write") or True),
                            ("remove_dropin", lambda: self.did.append("remove") or True),
                            ("gate_trusted", lambda st: st.get("trusted", True))):
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)

    def put(self):
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write("x\n")


class LeftOver(_Case):
    OFF_ST, ON_ST = {"off_vouched": True}, {"off_vouched": False}

    def sweep(self, *answers, cfg=None):
        left = list(answers)
        cfg = {"protect": {"enabled": True}} if cfg is None else cfg
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: left.pop(0)), \
                mock.patch.object(selfprotect.config, "load_config", lambda: cfg):
            selfprotect._drop_left_over()
        self.assertEqual(left, [])
        return self.did

    def test_nothing_there_nothing_asked(self):
        self.assertEqual(self.sweep(), [])

    def test_turned_off_by_an_account_it_goes(self):
        self.put()
        self.assertEqual(self.sweep(self.OFF_ST, self.OFF_ST), ["remove"])

    def test_turned_on_meanwhile_it_stays(self):
        self.put()
        self.assertEqual(self.sweep(self.ON_ST), [])
        self.assertEqual(self.sweep(self.OFF_ST, self.ON_ST), ["remove", "write"])

    def test_still_off_in_the_configuration_nothing_is_put_back(self):
        self.put()
        self.assertEqual(self.sweep(self.OFF_ST, self.ON_ST, cfg=OFF), ["remove"])

    def test_without_an_answer_or_from_another_gate_it_stays(self):
        self.put()
        self.assertEqual(self.sweep(None), [])
        self.assertEqual(self.sweep({"off_vouched": True, "trusted": False}), [])

    def test_the_sweep_of_the_guard_does_it(self):
        self.put()
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: dict(self.OFF_ST)):
            out = selfprotect.keep_dropin(OFF)
        self.assertEqual(self.did, ["remove"])
        self.assertNotIn("dropin", " ".join(str(f.get("fp_key")) for f in out))


class WithoutTheGate(_Case):
    """El guardián que arranca sin gate: va como si la autoprotección estuviera puesta. Repone los drop-ins y no dice que
    alguien los quitó hasta que el gate diga cómo la dejó la cuenta."""
    ON = {"protect": {"enabled": True}}

    def setUp(self):
        super().setUp()
        for target, values in ((selfprotect._dropin_doubt, {}), (selfprotect._in_force_cache, {"cfg": None}),
                               (selfprotect._seen_window, {"at": 0.0})):
            p = mock.patch.dict(target, values, clear=target is selfprotect._dropin_doubt)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(selfprotect, "write_dropin", lambda: self.did.append("write") or self.put() or True)
        p.start()
        self.addCleanup(p.stop)

    def keep(self, st, disk):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: st), \
                mock.patch.object(selfprotect, "_dropins_wanted", lambda: [self.path]), \
                mock.patch.object(selfprotect, "left_window_open", lambda: False), \
                mock.patch.object(selfprotect, "followed_window", lambda st: False), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: disk):
            return [f["fp_key"].split("|")[1] for f in selfprotect._keep_dropin(self.ON, st, wait=False)]

    def test_off_in_the_configuration_it_waits_for_the_gate(self):
        self.assertEqual(self.keep(None, OFF), [])
        self.assertEqual(self.did, ["write"])
        self.assertEqual(self.keep(None, OFF), [])
        self.assertEqual(self.keep({"off_vouched": None}, OFF), [])
        self.assertIn("at", selfprotect._dropin_doubt)

    def test_the_gate_that_comes_back_with_it_off_takes_them_away(self):
        self.assertEqual(self.keep(None, OFF), [])
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"off_vouched": True}):
            out = selfprotect.keep_dropin(self.ON)
        self.assertEqual(self.did, ["write", "remove"])
        self.assertNotIn("dropin", " ".join(str(f.get("fp_key")) for f in out))
        self.assertEqual(dict(selfprotect._dropin_doubt), {})

    def test_the_gate_that_comes_back_with_it_on_has_it_told(self):
        self.assertEqual(self.keep(None, OFF), [])
        self.assertEqual(self.keep({"off_vouched": False}, OFF), ["dropin"])

    def test_on_in_the_configuration_it_is_told_at_once(self):
        self.assertEqual(self.keep(None, self.ON), ["dropin"])

    def test_without_a_configuration_it_is_told_at_once(self):
        self.assertEqual(self.keep(None, {}), ["dropin"])

    def test_with_what_the_gate_vouched_it_is_told_at_once(self):
        selfprotect._in_force_cache["cfg"] = self.ON
        self.assertEqual(self.keep(None, OFF), ["dropin"])


class TurnedOnByTheFile(unittest.TestCase):
    """Una cuenta la apagó y después la enciende el fichero, que no pide cuenta: los drop-ins faltan por aquella orden."""

    def keeper(self, photo=None, verdict="ok", **more):
        k = selfprotect.Keeper({})
        k.accts = {"accounts": {"ana": {}}}
        k.files = {"config": {"protect": {"enabled": True}}}
        k.sealed = {"verdict": verdict, "photos": {} if photo is None else {"config": photo}, **more}
        return k

    def test_while_it_runs(self):
        k = self.keeper()
        self.assertEqual(k.off_at(), 0.0)
        k.files = {"config": dict(OFF)}
        at = k.off_at()
        self.assertAlmostEqual(at, time.time(), delta=5)
        k.files = {"config": {"protect": {"enabled": True}}}
        self.assertEqual(k.off_at(), at)

    def test_with_the_gate_stopped(self):
        k = self.keeper(dict(OFF))
        self.assertEqual(k.off_at(), k.started)

    def test_what_is_not_vouched_does_not_count(self):
        for k in (self.keeper({"protect": {"enabled": True}}), self.keeper(), self.keeper(selfprotect.UNKNOWN),
                  self.keeper(dict(OFF), reseal=True), *(self.keeper(dict(OFF), v) for v in selfprotect.STRICT_AT_START)):
            with self.subTest(k.sealed):
                self.assertEqual(k.off_at(), 0.0)
        k = self.keeper(dict(OFF))
        k._strict_files = {"config": {}}
        self.assertEqual(k.off_at(), 0.0)
        k._strict_files = {}                                   # comprobado ya: ahora sí
        self.assertEqual(k.off_at(), k.started)

    def test_the_sweep_says_nothing_and_puts_them_back(self):
        put, now = [], time.time()
        with mock.patch.object(selfprotect, "_dropins_wanted", lambda: {"/nonexistent/arx-dropin": ""}), \
                mock.patch.object(selfprotect, "write_dropin", lambda: put.append(1) or True), \
                mock.patch.dict(selfprotect._dropin_doubt, {}, clear=True), \
                mock.patch.dict(selfprotect._seen_window, {"at": 0.0}):
            said = {off: selfprotect._keep_dropin({"protect": {"enabled": True}}, st={
                "window_known": True, "off_vouched": False, "last_window": 0, "off_at": off}) for off in (now - 60, now - 7200, 0)}
        self.assertEqual([len(x) for x in said.values()], [0, 1, 1])
        self.assertEqual(len(put), 3)


class TakenAwayDuringTheSweep(unittest.TestCase):
    """Lo que Arx saca de la base antes de borrarlo, con el barrido ya empezado, no se compara con lo que se leyó."""

    def left(self, kept, sig=None):
        from arx.modules import baseline, guard
        files = {"/etc/a": {"g": "x"}, "/etc/b": {"g": "x"}}
        with mock.patch.object(baseline, "_baseline_path", lambda: __file__), \
                mock.patch.object(baseline, "load", lambda: kept), \
                mock.patch.dict(guard._base_seen, {"sig": sig}):
            guard._dropped_meanwhile(files, {"/etc/b": {"g": "x"}})
        return sorted(files)

    def test_what_the_base_no_longer_has_goes(self):
        self.assertEqual(self.left({"integrity_files": {"/etc/b": {}}}), ["/etc/b"])

    def test_what_the_base_still_has_is_compared(self):
        self.assertEqual(self.left({"integrity_files": {"/etc/a": {}, "/etc/b": {}}}), ["/etc/a", "/etc/b"])

    def test_without_a_base_that_can_be_read_everything_is_compared(self):
        for kept in (None, {}, {"integrity_files": {}}):
            self.assertEqual(self.left(kept), ["/etc/a", "/etc/b"])

    def test_the_same_base_is_not_read_again(self):
        from arx.modules import statsig
        with mock.patch.object(statsig, "settled", lambda *a, **k: True):
            sig = statsig.sig(os.stat(__file__))
            self.assertEqual(self.left({"integrity_files": {"/etc/b": {}}}, sig=sig), ["/etc/a", "/etc/b"])

    def test_a_base_still_waiting_in_memory_is_read(self):
        from arx import stateseal
        from arx.modules import guard, statsig
        with mock.patch.object(statsig, "settled", lambda *a, **k: True), \
                mock.patch.dict(stateseal._staged, {__file__: (b"{}", None, 0.0)}):
            sig = statsig.sig(os.stat(__file__))
            self.assertEqual(self.left({"integrity_files": {"/etc/b": {}}}, sig=sig), ["/etc/b"])
            with mock.patch.object(guard.baseline, "_baseline_path", lambda: __file__), \
                    mock.patch.object(guard.baseline, "load", lambda: {"new": 1}), \
                    mock.patch.dict(guard._base_seen, {"sig": sig, "at": guard.time.monotonic()}):
                self.assertEqual(guard._reload_base({"old": 1}), {"new": 1})
                stateseal._staged.clear()
                guard._base_seen.update(sig=sig, at=guard.time.monotonic())
                self.assertEqual(guard._reload_base({"old": 1}), {"old": 1})


class AfterInstalling(_Case):
    def install(self, *answers):
        left, slept = list(answers), []
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: left.pop(0) if left else None), \
                mock.patch.object(selfprotect.time, "sleep", slept.append), \
                mock.patch.object(selfprotect.config, "load_config", lambda: OFF):
            selfprotect.dropin_after_install()
        self.assertEqual(left, [])
        return self.did, len([s for s in slept if s])

    def test_nothing_there_nothing_waited(self):
        self.assertEqual(self.install(), ([], 0))

    def test_a_gate_that_never_answers_holds_the_installation_only_so_long(self):
        self.put()
        clock, asked = [0.0], []

        def ask(req, timeout=3.0):
            asked.append(timeout)
            clock[0] += timeout
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            selfprotect.dropin_after_install()
        self.assertLessEqual(clock[0], selfprotect.SETTLE_TOTAL_S + selfprotect.SETTLE_S)
        self.assertGreater(len(asked), 1)
        self.assertEqual(self.did, [])

    def test_it_waits_for_a_gate_that_still_does_not_know(self):
        self.put()
        off = {"off_vouched": True}
        self.assertEqual(self.install(None, {"off_vouched": None}, off, off, off), (["remove"], 2))

    def test_with_the_protection_on_it_stays_and_waits_nothing(self):
        self.put()
        on = {"off_vouched": False}
        self.assertEqual(self.install(on, on), ([], 0))

    def test_without_a_gate_it_stays_and_the_wait_ends(self):
        self.put()
        self.assertEqual(self.install(), ([], selfprotect.SETTLE_TRIES - 1))


if __name__ == "__main__":
    unittest.main()
