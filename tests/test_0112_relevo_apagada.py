"""0.1.2 · el conjunto que guarda los secretos de los códigos, cuando la autoprotección se apaga y el gate para a
continuación: el gate decide su salida con la configuración avalada ahora, lo que queda en el núcleo se decide con lo que
el núcleo tiene, y lo que no se pudo hacer se dice con su motivo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, doctor, selfprotect  # noqa: E402

ON, OFF = {"protect": {"enabled": True}}, {"protect": {"enabled": False}}
OCC = struct.pack("<I", 0)
SET = "/sys/fs/bpf/arx-sec-7"


def _keeper(cfg, held, accounts=True, **kw):
    k = object.__new__(selfprotect.Keeper)
    k.cfg = cfg
    k.files = {"config": held}
    k.accts = {"accounts": {"ana": {}}} if accounts else {}
    k.permits = {}
    k._strict_files = {}
    for name, v in kw.items():
        setattr(k, name, v)
    return k


class WhatTheGateLeavesWith(unittest.TestCase):
    """protected_now: lo avalado ahora, sin esperar al repaso."""

    def test_switched_off_since_the_last_review(self):
        k = _keeper(ON, OFF)
        self.assertFalse(k.protected_now())
        self.assertTrue(k.cfg_behind())
        self.assertEqual(k._exit_reason(), "off")

    def test_switched_on_since_the_last_review(self):
        k = _keeper(OFF, ON)
        self.assertTrue(k.protected_now())
        self.assertTrue(k.cfg_behind())
        self.assertNotEqual(k._exit_reason(), "off")

    def test_the_review_it_brings_forward_is_one_per_change(self):
        k = _keeper(ON, OFF)
        self.assertEqual([k.newly_behind() for _ in range(3)], [True, False, False])   # sin poder leer la configuración
        k.cfg = OFF
        self.assertFalse(k.newly_behind())
        k.files = {"config": ON}
        self.assertEqual([k.newly_behind() for _ in range(2)], [True, False])
        k.cfg = ON
        self.assertFalse(k.newly_behind())

    def test_nothing_changed(self):
        self.assertFalse(_keeper(ON, ON).cfg_behind())
        self.assertFalse(_keeper(OFF, OFF).cfg_behind())
        self.assertIsNone(_keeper(ON, ON)._exit_reason())

    def test_what_is_not_vouched_for_changes_nothing(self):
        self.assertTrue(_keeper(ON, OFF, _strict_files={"config": 1}).protected_now())
        self.assertTrue(_keeper(ON, None).protected_now())
        with mock.patch.object(selfprotect, "_unknown", lambda v: True):
            self.assertTrue(_keeper(ON, OFF).protected_now())

    def test_without_accounts_the_last_review_rules(self):
        self.assertTrue(_keeper(ON, OFF, accounts=False).protected_now())

    def test_a_gate_that_failed_before_having_its_configuration(self):
        k = object.__new__(selfprotect.Keeper)
        self.assertEqual(k.protected_now(), bool(selfprotect.settings(None)["enabled"]))


class _Kernel:
    """Los mapas del conjunto, y lo que el núcleo deja quitar de ellos."""

    def __init__(self, who=(), occupied=True, sticky=False):
        self.m = {1: {k: b"\1\0\0\0" for k in who}, 2: {OCC: b"\1\0\0\0"} if occupied else {}}
        self.sticky = sticky

    def delete(self, fd, key):
        if self.sticky and fd == 2:
            return False
        return self.m[fd].pop(key, None) is not None

    def items(self, fd, ks, vs, limit=0):
        return dict(self.m[fd])

    def on(self, case):
        for name, fn in (("map_delete", self.delete), ("map_items", self.items)):
            p = mock.patch.object(bpflsm, name, fn)
            p.start()
            case.addCleanup(p.stop)
        return self


class OnlyTheDeadAreLeftOut(unittest.TestCase):
    DEAD, LIVE = struct.pack("<IIQ", 77, 2, 5), struct.pack("<IIQ", 78, 2, 6)

    def setUp(self):
        for obj, name, fn in ((selfprotect, "_stat", lambda pid: (1, 6) if pid == 78 else None),
                              (selfprotect.os, "stat", mock.Mock(side_effect=FileNotFoundError))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def test_only_the_dead(self):
        k = _Kernel([self.DEAD]).on(self)
        self.assertTrue(selfprotect.vacate_if_dead(1, 2))
        self.assertEqual(k.m, {1: {}, 2: {}})

    def test_nobody(self):
        k = _Kernel().on(self)
        self.assertTrue(selfprotect.vacate_if_dead(1, 2))
        self.assertEqual(k.m[2], {})

    def test_someone_alive_keeps_it_and_everybody_in_it(self):
        k = _Kernel([self.DEAD, self.LIVE]).on(self)
        self.assertFalse(selfprotect.vacate_if_dead(1, 2))
        self.assertEqual((set(k.m[1]), set(k.m[2])), ({self.DEAD, self.LIVE}, {OCC}))

    def test_in_doubt_it_stays(self):
        k = _Kernel([self.DEAD]).on(self)
        for doubt in (mock.Mock(side_effect=PermissionError), mock.Mock(return_value=object())):
            with mock.patch.object(selfprotect.os, "stat", doubt):
                self.assertFalse(selfprotect.vacate_if_dead(1, 2))
        self.assertEqual(set(k.m[2]), {OCC})

    def test_the_same_pid_of_another_start_is_dead(self):
        _Kernel([struct.pack("<IIQ", 78, 2, 1)]).on(self)
        self.assertTrue(selfprotect.vacate_if_dead(1, 2))

    def test_the_kernel_keeps_it_occupied(self):
        _Kernel([self.DEAD], sticky=True).on(self)
        with self.assertRaises(OSError) as c:
            selfprotect.vacate_if_dead(1, 2)
        self.assertEqual(c.exception.errno, errno.EPERM)

    def test_already_vacant_is_not_a_failure(self):
        _Kernel(occupied=False).on(self)
        bpflsm.make_vacant(2)


class RemovingItInOrder(unittest.TestCase):
    def test_occupied_goes_last(self):
        with tempfile.TemporaryDirectory() as d:
            p, gone = os.path.join(d, "arx-sec-1"), []
            os.mkdir(p)
            for n in ("occupied", "who", "files", "zz_link"):
                open(os.path.join(p, n), "w").close()
            unlink = os.unlink
            with mock.patch.object(bpflsm.os, "unlink", lambda f: (gone.append(os.path.basename(f)), unlink(f))):
                bpflsm.discard_set(p)
            self.assertEqual(gone[-1], "occupied")
            self.assertFalse(os.path.exists(p))

    def test_vacant_before_anything_is_removed(self):
        _Kernel().on(self)
        g, did = object.__new__(bpflsm.SecretGuard), []
        g.path, g.fds, g.who = SET, {"who": 1, "occupied": 2}, set()
        with mock.patch.object(bpflsm, "make_vacant", lambda fd: did.append(("vacant", fd))), \
                mock.patch.object(bpflsm, "discard_set", lambda p: did.append(("discard", p))), \
                mock.patch.object(bpflsm.SecretGuard, "close", lambda s: did.append("close")):
            g.unpin()
        self.assertEqual(did, [("vacant", 2), ("discard", SET), "close"])


class TheReasonIsWritten(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(selfprotect._set_troubles, {}, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.out = []
        p = mock.patch("builtins.print", lambda *a, **k: self.out.append(" ".join(map(str, a))))
        p.start()
        self.addCleanup(p.stop)

    def test_once_per_reason(self):
        for _ in range(3):
            selfprotect.set_trouble("quitarlo", OSError(1, "no"), SET)
        self.assertEqual(len(self.out), 1)
        self.assertIn("arx-sec-7", self.out[0])
        self.assertIn("quitarlo", self.out[0])
        selfprotect.set_trouble("quitarlo", OSError(5, "otro"), SET)
        self.assertEqual(len(self.out), 2)

    def test_an_exit_that_could_not_remove_the_set_says_so(self):
        sec = SimpleNamespace(unpin=mock.Mock(side_effect=PermissionError(1, "denied")), close=mock.Mock())
        k = _keeper(ON, OFF)
        k._leave_held(sec, k._exit_reason())
        self.assertEqual(sec.close.call_count, 1)
        self.assertEqual(len(self.out), 1)
        self.assertIn("denied", self.out[0])

    def test_the_guardian_says_which_set_it_could_not_hand_over(self):
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(selfprotect, "_guard_registered", lambda p: True), \
                mock.patch.object(bpflsm, "obj_get", mock.Mock(side_effect=PermissionError(1, "denied"))), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda g: None), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: 50), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(selfprotect, "_ambiguous", {}), mock.patch.object(selfprotect, "_forged", {}):
            got = selfprotect._try_handover_locked({"started": 1.0})
        self.assertTrue(got.startswith("no-set (arx-sec-7: PermissionError"), got)


class WhatIsSaidWithTheProtectionOff(unittest.TestCase):
    GST = {"totp_wait": ["ana"], "totp_wait_why": "", "secrets": "off"}

    def doctor(self, orphaned, **st):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {**self.GST, **st}), \
                mock.patch.object(selfprotect, "secrets_orphaned", lambda: list(orphaned)), \
                mock.patch.object(selfprotect, "guard_running", lambda: True):
            return doctor.check_gate_secrets({})

    def test_doctor_tells_the_way_out(self):
        got = self.doctor([SET])
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("reiniciar el servidor", got["fix"])
        self.assertIn("sudo arx account recover", got["fix"])

    def test_doctor_has_nothing_to_say_otherwise(self):
        self.assertEqual(self.doctor([])["status"], doctor.OK)
        self.assertEqual(self.doctor([SET], totp_wait=[])["status"], doctor.OK)
        self.assertEqual(self.doctor([SET], totp_wait_why="tpm")["status"], doctor.OK)

    def status(self, orphaned):
        out, st = [], {"enabled": False, "kernel": True, "unlocked_until": 0}
        with mock.patch.object(selfprotect, "status", lambda cfg: st), \
                mock.patch.object(selfprotect, "_stop_text", lambda st: "-"), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: dict(self.GST)), \
                mock.patch.object(selfprotect, "secrets_orphaned", lambda: list(orphaned)), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))), \
                contextlib.suppress(KeyError):          # lo que sigue a los secretos no es de esta prueba
            selfprotect.run(SimpleNamespace(protect_cmd="status"))
        return "\n".join(out)

    def test_protect_status_tells_the_way_out(self):
        got = self.status([SET])
        self.assertIn("reiniciar el servidor", got)
        self.assertIn("sudo arx account recover", got)
        self.assertNotIn("en el fichero del gate", got)

    def test_protect_status_as_before_without_such_a_set(self):
        self.assertIn("en el fichero del gate", self.status([]))


if __name__ == "__main__":
    unittest.main()
