"""0.1.3 · F5: /revert in the chat. The marked of the plan, by page; confirmed with its fingerprint and the code; the
plan is worked out again then and done only if it is the same one; with revert.double_approval, a second person."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import revert, telegram  # noqa: E402


def _plan(seen="s1", n=1, op="restore"):
    items = [{"id": f"k{i}", "action": f"cambió /home/bob/.config/f{i}", "certainty": "strong", "available": True,
              "default": True, "undo": {"op": op}, "seen": seen, "text": f"vuelve /home/bob/.config/f{i}",
              "warnings": [], "needs": None, "danger": None} for i in range(1, n + 1)]
    return {"user": "bob", "items": items, "notes": [], "refusal": None}


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.applied = []
        a = mock.patch.object(revert, "apply", side_effect=lambda pl, todo, by: self.applied.append((todo, by)) or
                              {"done": [{"id": i["id"], "ok": True, "text": i["text"]} for i in todo]})
        a.start()
        self.addCleanup(a.stop)

    def fp(self, pl=None):
        pl = pl or _plan()
        return revert.fingerprint(pl, revert._chat_todo(pl))


class ThePlan(Isolated):
    def test_the_marked_with_its_fingerprint_and_never_a_path(self):
        with mock.patch.object(revert, "plan", return_value=_plan()):
            t = revert.chat_plan("bob")
        self.assertIn("[x] k1", t)
        self.assertIn(self.fp(), t)
        self.assertNotIn("/home/bob", t)

    def test_by_pages(self):
        with mock.patch.object(revert, "plan", return_value=_plan(n=30)):
            p1, p3 = revert.chat_plan("bob"), revert.chat_plan("bob", 3)
        self.assertIn("k1 ", p1)
        self.assertNotIn("k13 ", p1)
        self.assertIn("k25 ", p3)
        self.assertIn("Página 1 de 3", p1)


class Confirming(Isolated):
    def test_done_only_if_the_plan_is_the_one_shown(self):
        fp = self.fp()
        with mock.patch.object(revert, "plan", return_value=_plan(seen="otro")):
            ok, msg = revert.chat_apply("bob", fp, "telegram:sec", {})
        self.assertFalse(ok)
        self.assertEqual(self.applied, [])
        self.assertIn("El plan cambió", msg)
        with mock.patch.object(revert, "plan", return_value=_plan()):
            ok, msg = revert.chat_apply("bob", fp, "telegram:sec", {})
        self.assertTrue(ok)
        self.assertEqual(self.applied[0][1], "telegram:sec")
        self.assertNotIn("/home/bob", msg)

    def test_never_in_observe_only(self):
        with mock.patch.object(revert, "plan", return_value=_plan()):
            self.assertFalse(revert.chat_apply("bob", self.fp(), "telegram:sec", {"observe_only": True})[0])
        self.assertEqual(self.applied, [])

    def test_two_people_when_double_approval_is_on(self):
        cfg = {"revert": {"double_approval": True}}
        pl = _plan(op="remove")
        fp = self.fp(pl)
        with mock.patch.object(revert, "plan", return_value=pl):
            ok, msg = revert.chat_apply("bob", fp, "telegram:sec", cfg)
            self.assertTrue(ok)
            self.assertEqual(self.applied, [])
            aid = msg.split("/revertir aprobar ")[1].split()[0]
            self.assertFalse(revert.chat_approve(aid, "telegram:sec", cfg)[0])          # the same person
            self.assertFalse(revert.chat_approve(aid, "telegram:otra", {**cfg, "observe_only": True})[0])
            self.assertEqual(self.applied, [])
            ok, _ = revert.chat_approve(aid, "telegram:otra", cfg)
            self.assertFalse(revert.chat_approve(aid, "telegram:tercera", cfg)[0])      # once
        self.assertTrue(ok)
        self.assertEqual(len(self.applied), 1)
        self.assertEqual(self.applied[0][1], "telegram:sec+telegram:otra")

    def test_the_second_approval_also_sees_the_plan_again(self):
        cfg = {"revert": {"double_approval": True}}
        pl = _plan(op="remove")
        with mock.patch.object(revert, "plan", return_value=pl):
            _ok, msg = revert.chat_apply("bob", self.fp(pl), "telegram:sec", cfg)
        aid = msg.split("/revertir aprobar ")[1].split()[0]
        with mock.patch.object(revert, "plan", return_value=_plan(seen="otro", op="remove")):
            self.assertFalse(revert.chat_approve(aid, "telegram:otra", cfg)[0])
        self.assertEqual(self.applied, [])


class WhatWasDone(unittest.TestCase):
    def test_a_step_not_done_says_why_and_never_a_path(self):
        out = "\n".join(revert._chat_done({"done": [
            {"id": "k1", "ok": True, "text": "vuelve /etc/zz", "done": "x"},
            {"id": "k2", "ok": False, "text": "vuelve /etc/yy", "done": "cambió /etc/yy desde entonces"}]}))
        self.assertIn("✓ k1", out)
        self.assertIn("⚠ k2", out)
        self.assertIn("desde entonces", out)
        self.assertNotIn("/etc/", out)


class InTheChat(Isolated):
    def _say(self, text):
        with mock.patch.object(telegram, "_may", return_value=None), \
                mock.patch.object(telegram, "_check_code", return_value=None) as chk, \
                mock.patch("arx.modules.response.record"):
            out = telegram.handle_text(text, {}, 1_800_000_000.0)
        return out, chk

    def test_the_commands(self):
        with mock.patch.object(revert, "chat_plan", return_value="PLAN") as cp, \
                mock.patch.object(revert, "chat_apply", return_value=(True, "HECHO")) as ca, \
                mock.patch.object(revert, "chat_approve", return_value=(True, "APROBADO")) as cv:
            self.assertEqual(self._say("/revertir bob")[0], "PLAN")
            self.assertEqual(self._say("/revertir bob 2")[0], "PLAN")
            self.assertEqual(cp.call_args[0][:2], ("bob", 2))
            out, chk = self._say("/revertir bob 3f2a91c0aa 123456")
            self.assertEqual(out, "HECHO")
            self.assertEqual(chk.call_args[0][2], "decide")
            self.assertEqual(ca.call_args[0][:2], ("bob", "3f2a91c0aa"))
            self.assertEqual(self._say("/revertir aprobar ab12cd 123456")[0], "APROBADO")
            self.assertEqual(cv.call_args[0][0], "ab12cd")
            self.assertIn("Uso:", self._say("/revertir bob x")[0])


if __name__ == "__main__":
    unittest.main()
