"""What the gate writes down reaches people: every event it makes becomes a notice, or is in a list with the reason."""
import ast
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx.modules import custody, gate, selfprotect  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
# an event without a notice of its own, and who tells it or why it needs none
SILENT = {
    "self_account_activated": "gate.ACCOUNT_ACTIONS: the guardian reads the accounts again, and it is who tells a new one",
    "self_accounts_follow": "gate.ACCOUNT_ACTIONS: it only asks the guardian to read the accounts again",
    "self_confirmed": "the confirmation of a person, in the channel where they gave it",
    "self_gate_trusted": "selfprotect.follow_accounts tells it when the guardian takes the gate again",
    "egress_seeded": "selfnet tells it, with the addresses",
    "work_window_opened": "workwin.findings",
    "work_window_closed": "workwin.findings",
    "work_window_confirmed": "workwin.findings",
}
TELLERS = {"gate.py": ("findings",), "selfprotect.py": ("findings",), "bootclock.py": None, "gatebreak.py": None}


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8", newline="\n") as f:
        return ast.parse(f.read())


def _texts(node) -> set[str]:
    return {k.value for k in ast.walk(node) if isinstance(k, ast.Constant) and isinstance(k.value, str)}


def made() -> dict[str, str]:
    """{event: file} of every `_event("…")` of the source."""
    out = {}
    for base, _dirs, files in os.walk(SRC):
        for name in files:
            if not name.endswith(".py"):
                continue
            for n in ast.walk(_tree(os.path.join(base, name))):
                if isinstance(n, ast.Call) and n.args and isinstance(n.func, ast.Attribute) and n.func.attr == "_event":
                    first = n.args[0]
                    parts = [first.body, first.orelse] if isinstance(first, ast.IfExp) else [first]
                    out.update({p.value: name for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, str)})
    return out


def told() -> set[str]:
    """The names that whoever makes the notices compares with."""
    out: set[str] = set()
    for name, functions in TELLERS.items():
        for n in _tree(os.path.join(SRC, "modules", name)).body:
            if functions is None or isinstance(n, ast.FunctionDef) and n.name in functions:
                for c in ast.walk(n):
                    if isinstance(c, ast.Compare):
                        out |= _texts(c)
    return out


class EveryEvent(unittest.TestCase):
    def test_each_one_has_a_notice_or_a_reason(self):
        events, notices = made(), told()
        self.assertGreater(len(events), 60)
        lost = sorted(e for e in events if not e.startswith("custody_") and e not in notices and e not in SILENT)
        self.assertEqual(lost, [], "the gate writes them down and nobody tells them")
        self.assertEqual(sorted(set(SILENT) - set(events)), [], "no longer made")

    def test_what_selfprotect_tells_gets_to_it(self):
        """Each name selfprotect.findings looks for is one gate.findings hands over."""
        with open(os.path.join(SRC, "modules", "selfprotect.py"), encoding="utf-8", newline="\n") as f:
            tree = ast.parse(f.read())
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "findings")
        names = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name) and n.left.id == "a":
                names |= _texts(n)
        self.assertIn("egress_accepted", names)
        self.assertEqual(sorted(n for n in names if not n.startswith(gate.KEEPER_EVENTS)), [])


class Custody(unittest.TestCase):
    EVENTS = (
        {"action": "custody_add", "account": "ana", "path": "/srv/p", "id": "1"},
        {"action": "custody_request", "account": "ana", "path": "/srv/p/a", "id": "ab", "kind": "release", "size": 3,
         "sha256": "0" * 64, "reason": "auditoria"},
        {"action": "custody_released", "account": "ana", "path": "/srv/p/a", "id": "ab", "signers": ["eva", "leo"],
         "sha256": "0" * 64, "reason": "auditoria"},
        {"action": "custody_refused", "path": "/srv/p/a", "uid": 1000, "comm": "cat", "op": "open", "n": 2},
        {"action": "custody_first", "units": ["copia.service"]},
        {"action": "custody_unarmed", "why": "x"},
        {"action": "custody_absent", "path": "/srv/p", "why": "x"},
    )

    def test_the_guardian_gets_them(self):
        for e in self.EVENTS:
            e = {"at": 1000.0, **e}
            with self.subTest(e["action"]):
                want = custody.event_findings(e)
                self.assertTrue(want)
                self.assertEqual(gate.findings([e]), want)

    def test_a_request_wakes_the_guardian(self):
        self.assertIn(b'"action": "custody_request"', gate.WAKE_ACTIONS)


class Others(unittest.TestCase):
    def test_an_accepted_destination(self):
        (f,) = gate.findings([{"at": 1000.0, "action": "egress_accepted", "account": "ana", "host": "espejo.example"}])
        self.assertEqual((f["kind"], f["sev"]), ("self_unlocked", "med"))
        self.assertIn("espejo.example", f["detail"])

    def test_an_account_that_could_not_vouch(self):
        (f,) = gate.findings([{"at": 1000.0, "action": "self_trust_refused", "account": "ana"}])
        self.assertEqual((f["kind"], f["sev"]), ("self_accounts", "med"))
        self.assertIn("ana", f["detail"])
        self.assertEqual(f, selfprotect.findings([{"at": 1000.0, "action": "self_trust_refused", "account": "ana"}])[0])


if __name__ == "__main__":
    unittest.main()
