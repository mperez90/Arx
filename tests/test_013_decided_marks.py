"""0.1.3 · what a person accepts while a sweep is under way: that sweep neither contains it again nor writes it down again.

  · accepted between the sweep's look and its turn: nothing is done, and what had been stopped on the spot is released;
  · accepted while Arx acts, with the lock released: what was just registered is lifted;
  · the next sweep, and whoever decides outside a sweep, decide as always;
  · an account lock is not lifted by accepting."""""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.i18n import tr  # noqa: E402
from arx.modules import response  # noqa: E402

EXE = "/tmp/.x/agent"
FINDING = {"kind": "executables", "sev": "high", "set": "executables", "item": EXE, "detail": f"nuevo en executables: {EXE}",
           "target": {"pid": 4242, "exe": EXE}}
REVERT = {"tool": "sigstop", "exe": EXE, "pids": [4242]}


class DecidedMarks(unittest.TestCase):

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.enterContext(mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"),
                                                       "ARX_CONFIG_DIR": os.path.join(d, "c")}))
        self.undone, self.acted, self.during = [], [], lambda: None
        self.patch(response._base, "_is_linux_root", lambda: True)
        self.patch(response.actuators, "_apply_revert", lambda r: self.undone.append(r) or "ok")
        self.patch(response.actuators, "stopped_unheld", lambda f: False)
        self.patch(response.policy, "protected_reason", lambda *a, **k: None)
        self.patch(response.tier1, "_execute_tier1", self.act)
        self.fp = response.fingerprint(FINDING)

    def patch(self, *a):
        self.enterContext(mock.patch.object(*a))

    def enterContext(self, cm):   # Python 3.10
        got = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return got

    def act(self, finding, cfg):
        self.acted.append(finding["detail"])
        response.register_block(finding, dict(REVERT))
        self.during()
        return "contained", dict(REVERT)

    def handle(self, **k):
        return response.handle(dict(FINDING), enforce=True, cfg={}, **k)

    def known(self):
        """The finding, seen once and waiting: what a person has in front to accept."""
        response.handle(dict(FINDING), enforce=False, cfg={})
        self.assertIn(self.fp, response.load_findings())

    def blocks(self):
        return [b for b in response._load_blocks() if b.get("fp") == self.fp]

    def test_accepted_before_its_turn(self):
        self.known()
        with response.seen_since(response.decided_mark()):
            response.forget(self.fp)
            out = self.handle()
        self.assertEqual((self.acted, self.blocks(), out["tier"], out["new"]), ([], [], 0, False))
        self.assertEqual(out["status"], tr("already accepted while this sweep was under way: nothing to do"))
        self.assertNotIn(self.fp, response.load_findings())

    def test_what_was_stopped_on_the_spot_is_released(self):
        self.known()
        freed = []
        with mock.patch.object(response.actuators, "stopped_unheld", lambda f: True), \
                mock.patch.object(response.actuators, "let_go", lambda f: freed.append(f["item"]) or True), \
                response.seen_since(response.decided_mark()):
            response.forget(self.fp)
            out = self.handle()
        self.assertEqual(freed, [EXE])
        self.assertIn(tr(" · it had been stopped on the spot: released, it goes on"), out["status"])

    def test_accepted_while_arx_acts(self):
        self.known()
        self.during = lambda: response.forget(self.fp)
        with response.seen_since(response.decided_mark()):
            out = self.handle()
        self.assertEqual(len(self.acted), 1)
        self.assertEqual((self.undone, self.blocks()), ([REVERT], []))
        self.assertEqual((out["tier"], out["status"], out.get("revert")),
                         (0, tr("accepted while Arx was containing it: the containment was lifted"), None))
        self.assertNotIn(self.fp, response.load_findings())

    def test_the_next_sweep_decides_as_always(self):
        self.known()
        response.forget(self.fp)
        with response.seen_since(response.decided_mark()):
            out = self.handle()
        self.assertEqual((len(self.acted), len(self.blocks()), out["tier"]), (1, 1, 1))

    def test_outside_a_sweep_nothing_changes(self):
        self.known()
        response.forget(self.fp)
        self.assertEqual((self.handle()["tier"], len(self.blocks())), (1, 1))
        self.assertFalse(response.decided_since(self.fp))
        with response.seen_since(None):
            self.assertFalse(response.decided_since(self.fp))

    def test_only_what_was_accepted(self):
        self.known()
        with response.seen_since(response.decided_mark()):
            response.forget("0000000000")   # nothing known with that id: it takes no number
            self.assertEqual(response.decided_mark(), 0)
            self.assertEqual((self.handle()["tier"], len(self.blocks())), (1, 1))

    def test_an_account_lock_stays(self):
        self.known()
        self.during = lambda: response.forget(self.fp)
        with mock.patch.object(response.blocking, "_is_account_lock", lambda b: True), \
                response.seen_since(response.decided_mark()):
            out = self.handle()
        self.assertEqual((self.undone, len(self.blocks()), out["revert"]), ([], 1, REVERT))

    def test_the_file_is_bounded_and_keeps_the_last(self):
        with mock.patch.object(response.findings_store, "DECIDED_MAX", 3):
            for i in range(5):
                response.note_decided(f"f{i}")
            response.note_decided("f3")
        self.assertEqual(response._read_decided(), (6, {"f2": 3, "f4": 5, "f3": 6}))

    def test_an_unreadable_file_is_an_empty_one(self):
        response.DECIDED_FILE.write({"n": "x", "fps": ["a"]})
        self.assertEqual(response._read_decided(), (0, {}))


if __name__ == "__main__":
    unittest.main()
