"""Arx 0.1.2: the limits systemd puts back on Arx's units in the daemon-reload of a transaction of Arx's package that the
gate vouched for are counted, not alerted; in any other case the notice is said. What says it is the transaction the
gate wrote in its pinned set (only registered processes write there), never a file in /run nor a time margin.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, selfprotect  # noqa: E402

MGR, MGR_START = 4321, 777


class _Set:
    def __init__(self):
        self.anchors_map, self.tries = {}, []

    def anchor_put(self, kind, aux, aid, at, digest, only=False):
        if only:
            self.anchors_map = {k: v for k, v in self.anchors_map.items() if k[0] != kind}
        self.anchors_map[(kind, aux, aid)] = (at, digest)
        return True

    def anchors(self):
        return dict(self.anchors_map)

    def attempts(self):
        out, self.tries = self.tries, []
        return out


class TheVouchedTransactionOfThePackage(unittest.TestCase):
    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec, k.sg, k.mg, k.kc = _Set(), None, None, None
        k.events, k.lock = [], __import__("threading").Lock()
        return k

    def limit_denial(self, sender=1):
        return {"sender": sender, "sig": 254, "n": 4, "target": 99, "uid": 0, "comm": "systemd"}

    def poll(self, k, alive_start, sender=1):
        with mock.patch.object(selfprotect, "_unit_limit", lambda t, root=None: "arx-dnsearly.service/pids.max"), \
                mock.patch.object(selfprotect, "_stat",
                                  lambda pid: (1, alive_start) if pid == MGR and alive_start else None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                mock.patch.object(selfprotect, "_tries_full", lambda s: []), \
                mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/lib/systemd/systemd"):
            k.sec.tries = [self.limit_denial(sender)]
            return [e for e in k.poll() if e.get("action") in ("self_denied", selfprotect.USUAL_ACTION)]

    def test_the_gate_that_vouches_notes_the_manager_in_its_set(self):
        k = self.keeper()
        with mock.patch.object(selfprotect, "package_manager", lambda proc="/proc": MGR), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, MGR_START)):
            k._note_package_tx()
        self.assertIn((bpflsm.ANCHOR_PKG_TX, MGR, MGR_START), k.sec.anchors())

    def test_during_that_transaction_the_limits_put_back_are_counted_not_said(self):
        k = self.keeper()
        k.sec.anchor_put(bpflsm.ANCHOR_PKG_TX, MGR, MGR_START, 1.0, bytes(32))
        self.assertEqual(self.poll(k, MGR_START), [])
        self.assertEqual(k.pkg_limits_quiet, 4)

    def test_only_what_systemd_puts_back_is_counted(self):
        k = self.keeper()
        k.sec.anchor_put(bpflsm.ANCHOR_PKG_TX, MGR, MGR_START, 1.0, bytes(32))
        self.assertEqual(len(self.poll(k, MGR_START, sender=4242)), 1)   # otro proceso, también en la transacción
        self.assertEqual(int(getattr(k, "pkg_limits_quiet", 0) or 0), 0)

    def test_a_refused_downgrade_is_noted_only_for_its_own_transaction(self):
        from arx.modules import upgrade_permit
        k = self.keeper()
        with mock.patch.object(selfprotect, "package_manager", lambda proc="/proc": MGR), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, MGR_START)), \
                mock.patch.object(upgrade_permit, "_in_transaction", lambda pid, root, born: pid == 4242):
            self.assertEqual(k._downgrade_refused(4242), {"ok": True})
            self.assertEqual(k.refused_downgrade(), [MGR, MGR_START])
            self.assertFalse(k._downgrade_refused(7777)["ok"])          # alguien de fuera de la transacción
        self.assertEqual([a for a in k.sec.anchors() if a[0] == bpflsm.ANCHOR_DOWNGRADE_REFUSED],
                         [(bpflsm.ANCHOR_DOWNGRADE_REFUSED, MGR, MGR_START)])

    def test_one_transaction_at_a_time(self):
        k = self.keeper()
        k.sec.anchor_put(bpflsm.ANCHOR_PKG_TX, 77, 1, 1.0, bytes(32))       # la de antes
        with mock.patch.object(selfprotect, "package_manager", lambda proc="/proc": MGR), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, MGR_START)):
            k._note_package_tx()
        self.assertEqual([a for a in k.sec.anchors() if a[0] == bpflsm.ANCHOR_PKG_TX],
                         [(bpflsm.ANCHOR_PKG_TX, MGR, MGR_START)])

    def test_without_it_or_once_it_ended_they_are_said(self):
        k = self.keeper()
        self.assertEqual(len(self.poll(k, MGR_START)), 1)              # sin transacción avalada
        k.sec.anchor_put(bpflsm.ANCHOR_PKG_TX, MGR, MGR_START, 1.0, bytes(32))
        self.assertEqual(len(self.poll(k, None)), 1)                   # el gestor ya no está
        self.assertEqual(len(self.poll(k, MGR_START + 1)), 1)          # su número es de otro proceso


class TheRefusedDowngradeIsAskedToTheGate(unittest.TestCase):
    def refused(self, status, absent):
        from arx.modules import upgrade_permit
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: status), \
                mock.patch.object(selfprotect, "gate_absent", lambda: absent), \
                mock.patch.object(upgrade_permit, "_in_transaction", lambda pid, root, born: (root, born) == (MGR, 5)):
            return upgrade_permit.refused_here()

    def test_what_the_gate_says(self):
        self.assertTrue(self.refused({"ok": True, "downgrade_refused": [MGR, 5]}, False))
        self.assertFalse(self.refused({"ok": True, "downgrade_refused": [MGR, 6]}, False))   # otra transacción
        self.assertFalse(self.refused({"ok": True, "downgrade_refused": None}, False))

    def test_a_gate_alive_that_does_not_answer_refuses_and_without_a_gate_nothing_is_refused(self):
        self.assertTrue(self.refused(None, False))
        self.assertFalse(self.refused(None, True))


class WithoutAProcessTable(unittest.TestCase):
    def test_there_is_no_transaction(self):
        self.assertIsNone(selfprotect.package_manager("/no/such/proc"))
        self.assertFalse(selfprotect.package_transaction("/no/such/proc"))


if __name__ == "__main__":
    unittest.main()
