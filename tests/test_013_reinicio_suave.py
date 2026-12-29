"""Un reinicio suave (systemctl soft-reboot) conserva el núcleo, bpffs y /run: el gate deja su conjunto vacante, como en
las demás salidas aceptadas, y el del arranque siguiente lo toma."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import sdbus, tpmseal  # noqa: E402
from arx.modules import bpflsm, gatesign, gaterelay, life, selfprotect, tpmlock  # noqa: E402

SOFT = [("soft-reboot.target", "start"), ("arx-gate.service", "stop")]


def _pid1(test, jobs, state):
    for where, name, what in ((selfprotect, "systemd_jobs", lambda run=None, fresh=False: jobs),
                              (sdbus, "system_state", lambda path=None: state),
                              (selfprotect, "pid1_shutting_down", lambda proc="/proc": False)):
        p = mock.patch.object(where, name, what)
        p.start()
        test.addCleanup(p.stop)


class WhenItIsOne(unittest.TestCase):
    def test_its_job_and_the_system_stopping(self):
        _pid1(self, SOFT, "stopping")
        self.assertTrue(selfprotect.soft_reboot_ending())
        self.assertTrue(gaterelay.final_shutdown())

    def test_anything_else_is_not(self):
        for jobs, state in ((SOFT, "running"), (SOFT, None), ([("soft-reboot.target", "stop")], "stopping"),
                            ([("reboot.target", "start")], "stopping"), ([], "stopping"), (None, "stopping")):
            with self.subTest(jobs=jobs, state=state):
                _pid1(self, jobs, state)
                self.assertFalse(selfprotect.soft_reboot_ending())
                self.assertFalse(gaterelay.final_shutdown())

    def test_without_an_answer_it_is_not(self):
        def broken(run=None, fresh=False):
            raise OSError("x")
        with mock.patch.object(selfprotect, "systemd_jobs", broken):
            self.assertFalse(selfprotect.soft_reboot_ending())


def _keeper(**over):
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.permits, k.unlocked_until = {}, 0.0
    k.protected_now = lambda: True
    k._me = lambda: (4194304 + 7, 99)
    k._leave_to_guard = lambda sec: None
    k._half_to_set = lambda sec, reason=None: None
    for name, value in over.items():
        setattr(k, name, value)
    return k


class _Set:
    pinned = True

    def __init__(self, others=False):
        self.calls, self.others = [], others
        self.fds = {"who": 11, "occupied": 12}

    def leave_mark(self, permitted):
        self.calls.append(("mark", permitted))

    def anchor_put(self, kind, *rest, **kw):
        self.calls.append(("anchor", kind))

    def vacate(self, me):
        self.calls.append(("vacate", me[1]))
        return not self.others

    def unpin(self):
        self.calls.append(("unpin",))

    def close(self):
        self.calls.append(("close",))


class TheGateLeavesItsSet(unittest.TestCase):
    def setUp(self):
        for name, what in (("package_transaction", lambda: False), ("vacate_if_dead", self._dead)):
            p = mock.patch.object(selfprotect, name, what)
            p.start()
            self.addCleanup(p.stop)
        self.dead = []

    def _dead(self, who, occupied):
        self.dead.append((who, occupied))

    def test_vacant_for_the_next_one(self):
        _pid1(self, SOFT, "stopping")
        k, s = _keeper(), _Set()
        k.sec = s
        self.assertEqual(k._exit_reason(), "soft-reboot")
        k.leave_secrets()
        self.assertEqual(s.calls, [("mark", True), ("anchor", bpflsm.ANCHOR_GATE_LEFT),
                                   ("vacate", bpflsm.ROLE_GATE), ("close",)])
        self.assertEqual(self.dead, [])
        self.assertIsNone(k.sec)

    def test_with_a_registration_of_somebody_already_gone(self):
        _pid1(self, SOFT, "stopping")
        k, s = _keeper(), _Set(others=True)
        k.sec = s
        k.leave_secrets()
        self.assertEqual(self.dead, [(11, 12)])

    def test_a_stop_of_its_own_leaves_it_as_it_is(self):
        for jobs, state in (([("arx-gate.service", "stop")], "running"), (SOFT, "running"),
                            ([("reboot.target", "start")], "stopping")):
            with self.subTest(jobs=jobs, state=state):
                _pid1(self, jobs, state)
                k, s = _keeper(), _Set()
                k.sec = s
                self.assertIsNone(k._exit_reason())
                k.leave_secrets()
                self.assertEqual(s.calls, [("close",)])

    def test_a_permitted_exit_keeps_its_own_reason(self):
        _pid1(self, SOFT, "stopping")
        self.assertEqual(_keeper(protected_now=lambda: False)._exit_reason(), "off")
        with mock.patch.object(selfprotect, "package_transaction", lambda: True):
            self.assertEqual(_keeper()._exit_reason(), "package")

    def test_the_reason_is_read_once(self):
        k, s, asked = _keeper(), _Set(), []
        k.sec = s
        k._exit_reason = lambda: asked.append(1) or ("soft-reboot" if len(asked) == 1 else None)
        k.leave_secrets()
        self.assertEqual(len(asked), 1)
        self.assertIn(("vacate", bpflsm.ROLE_GATE), s.calls)


class ItsFarewellIsAReboot(unittest.TestCase):
    def test_signed_as_one(self):
        said = []
        s = gatesign.Signer.__new__(gatesign.Signer)
        s.keeper = _keeper(_exit_reason=lambda: "soft-reboot")
        s._life = SimpleNamespace(farewell=lambda why, until, st: said.append((why, until)) or {"why": why},
                                  not_said=lambda why, err: said.append(("not", why, err)))
        s._said, s._left = None, {}
        s.vouched = lambda *a: False
        s._going = lambda k: False
        s._life_st = lambda: None
        s._farewell()
        self.assertEqual(said, [("reboot", None)])
        self.assertIn("reboot", life.GRACE)


class TheValueOfTheTpmIsCovered(unittest.TestCase):
    """Lo que un gate deja al siguiente en un reinicio suave no dice nada sin la mitad del disco."""
    DISK, AUTH = bytes(range(32)), bytes(range(100, 132))

    def test_it_comes_back_with_the_half_of_the_disk_and_only_with_it(self):
        covered, nonce = tpmseal.half_wrap(self.DISK, self.AUTH)
        self.assertEqual((len(covered), len(nonce)), (32, 34))
        self.assertEqual(tpmseal.half_unwrap(self.DISK, covered, nonce), self.AUTH)
        self.assertNotEqual(tpmseal.half_unwrap(b"x" * 32, covered, nonce), self.AUTH)

    def test_no_two_are_alike(self):
        one, two = tpmseal.half_wrap(self.DISK, self.AUTH), tpmseal.half_wrap(self.DISK, self.AUTH)
        self.assertNotEqual(one[0], two[0])
        self.assertNotEqual(one[1], two[1])

    def test_values_of_another_size_are_refused(self):
        covered, nonce = tpmseal.half_wrap(self.DISK, self.AUTH)
        for f, args in ((tpmseal.half_wrap, (b"", self.AUTH)), (tpmseal.half_wrap, (self.DISK, b"a")),
                        (tpmseal.half_unwrap, (b"", covered, nonce)), (tpmseal.half_unwrap, (self.DISK, covered, b""))):
            with self.subTest(f=f.__name__, args=args), self.assertRaises(ValueError):
                f(*args)


class WhatStartedBeforeTheIndexWasClosed(unittest.TestCase):
    def test_nothing_is_said_after_a_soft_reboot(self):
        """El índice se cerró en el arranque de antes: lo que arranca ahora no pudo leerlo."""
        def asked(*a):
            raise AssertionError("no hace falta preguntarlo")
        with mock.patch.object(selfprotect, "_soft_count", lambda: 1), mock.patch.object(tpmlock, "_mono", asked):
            self.assertIsNone(tpmlock.started_before())


class TheLastSaveComesFirst(unittest.TestCase):
    """El último guardado del estado va antes de dejar el conjunto, con tope y una sola vez."""

    def _k(self, saved=True, unsaved=None):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._auth_nv, k.auth_unsaved, k.saves = 7, unsaved, []
        k._persist_auth = lambda *a, **kw: (k.saves.append(k._auth_nv), saved)[1]
        return k

    def _commits(self):
        from arx import config, tpmseal
        got = []
        for where, name, what in ((tpmseal, "state_commit", got.append), (config, "disk_resting", lambda: False)):
            p = mock.patch.object(where, name, what)
            p.start()
            self.addCleanup(p.stop)
        return got

    def test_once_and_with_the_next_epoch(self):
        got, k = self._commits(), self._k()
        k.end_epoch()
        k.end_epoch()
        k._close_epoch()
        self.assertEqual((k.saves, got, k._auth_nv), ([8], [{"tpm": {"nv": 8}}], 8))

    def test_what_was_not_written_does_not_move_the_counter(self):
        got, k = self._commits(), self._k(saved=False)
        k.end_epoch()
        self.assertEqual((got, k._auth_nv), ([], 7))

    def test_with_its_mark_it_does(self):
        got, k = self._commits(), self._k(saved=False, unsaved="x")
        k.end_epoch()
        self.assertEqual((got, k._auth_nv), ([{"tpm": {"nv": 8}}], 8))

    def test_a_slow_one_does_not_hold_the_exit(self):
        import threading
        self._commits()
        k, go = self._k(), threading.Event()
        k._persist_auth = lambda *a, **kw: go.wait(20)
        k.end_epoch(0.01)
        self.assertTrue(k._epoch_thread.is_alive())
        go.set()
        k._epoch_thread.join(20)
        self.assertFalse(k._epoch_thread.is_alive())

    def test_the_gate_does_it_before_leaving_its_set(self):
        import inspect

        from arx.modules import gate
        for src, after in ((inspect.getsource(gate._run_service), "keeper.leave_secrets()"),
                           (inspect.getsource(gate._run_service), "g.bpf_exit_pins(reason)"),
                           (inspect.getsource(selfprotect.Keeper.close), "self.leave_secrets()")):
            self.assertIn("end_epoch()", src)
            self.assertLess(src.index("end_epoch()"), src.index(after))


if __name__ == "__main__":
    unittest.main()
