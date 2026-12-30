"""Arx 0.1.2 (C2): no security deadline is measured with the wall clock. In the modules that hold windows, permits,
passes, pauses, mutes, codes and "said a moment ago" checks, no comparison puts a wall reading (time.time(), or a name
bound to it) against a deadline or a "when it happened" value; the valid forms are obstime (its sealed counter, for what
outlives a restart), CLOCK_BOOTTIME or the monotonic clock, or the bounded `0 <= now - t < X`. What is left is
reviewed, one by one, with its reason. Whatever the clock does, it neither lengthens nor shortens a deadline.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import _wall_deadlines  # noqa: E402

MODULES = ("modules/selfprotect.py", "accounts.py", "modules/gate.py", "modules/gaterelay.py", "modules/pause.py",
           "notify.py", "modules/telegram.py", "modules/witness.py", "modules/remote.py", "modules/dnsearly.py",
           "modules/vitals.py", "modules/upgrade_permit.py",
           "modules/actionlog.py", "modules/workwin.py", "modules/users.py", "modules/contain.py", "modules/revert.py",
           "modules/sessexec.py", "modules/report.py", "console/relay.py")
GATE_UNTIL = "the gate works out `until` when it answers, from what is left by the clock since boot (_window_wall_until)"

# (módulo, lo que dice la línea) → por qué no es un plazo que mueva la pared
REVIEWED = {
    ("modules/selfprotect.py", 'if self.confirms[k]["until"] <= now - 3600'):
        "housekeeping: a confirmation already answered or expired is forgotten after an hour; nothing is decided",
    ("modules/selfprotect.py", "if float(until) > time.time():"):
        "`until` is the Keeper's unlocked_until, a property measured with CLOCK_BOOTTIME",
    ("modules/remote.py", 'float(o.get("execute_at") or 0) <= now]'):
        "an operation scheduled for a wall-clock hour on purpose (what the person asked: at 03:00)",
    ("modules/dnsearly.py", "if at is not None and at > now + FUTURE_S:"):
        "it detects a beat from the future, which is what a wall clock moved back looks like",
    ("modules/dnsearly.py", '-FUTURE_S <= now - data["at"] <= LIVE_S'):
        "bounded on both sides (a little clock skew allowed)",
    ("modules/selfprotect.py", "fresh = time.time() - at < KEXEC_LEFT_S"):
        "strict on purpose: with the wall moved back the kexec kernel loaded in the window counts as fresh and is unloaded",
    ("modules/telegram.py", 'now - float(v.get("at") or 0) < ASKED_KEEP_S]'):
        "presentation: who wrote in the group in the last days, for arx status; nothing is decided with it",
    ("modules/workwin.py", 'or [] if float(w.get("until") or 0) > now]'): GATE_UNTIL,
    ("modules/selfprotect.py", "and _window_wall_until(w, now_l) > now_l - 86400]}"): GATE_UNTIL,
    ("modules/report.py", "if now - at <= days * 86400:"):
        "how far back the report looks in the incident log; one with a time ahead of the clock is not left out",
    ("modules/workwin.py", 'if float(w.get("until") or 0) > now and not w.get("closed_by")'): GATE_UNTIL,
    ("modules/workwin.py", 'now - float(r.get("until") or 0) > SILENT_S'):
        "when the summary is said if the gate does not answer; what comes after it is alerted as always",
    ("modules/workwin.py", 'if not isinstance(v, dict) or now - float(v.get("until") or 0)'):
        "housekeeping: the record of a window already over is forgotten; nothing is decided with it",
    ("modules/vitals.py", 'now - d["ok_since"] < DETECTOR_OK_S'):
        "strict on purpose: with the wall moved back a detector stays unproven longer, never proven sooner",
    ("modules/selfprotect.py", "return at <= time.time()"):
        "strict on purpose: with the wall moved back the refused stop is told, never left out",
}


class NoDeadlineOnTheWallClock(unittest.TestCase):
    def hits(self):
        mods = [m for m in MODULES if os.path.exists(os.path.join(_wall_deadlines.SRC, m))]
        return _wall_deadlines.hits(mods)

    def test_none_outside_the_reviewed_list(self):
        left = [f"{m}:{n}: {line}" for m, n, line in self.hits()
                if not any(m == rm and snippet in line for rm, snippet in REVIEWED)]
        self.assertEqual(left, [], "\n".join(left))

    def test_every_reviewed_one_is_still_there(self):
        found = self.hits()
        stale = [k for k in REVIEWED if not any(m == k[0] and k[1] in line for m, _n, line in found)]
        self.assertEqual(stale, [])

    def test_the_scanner_sees_what_it_must(self):
        import ast
        import tempfile
        bad = ("import time\n"
               "def f(p):\n    now = time.time()\n    return p['until'] > now\n"
               "def g(w):\n    return time.time() - w.last_seen < 60\n"
               "def ok(w):\n    now = time.time()\n    return 0 <= now - w['at'] < 60\n")
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "x.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(bad)
            ast.parse(bad)
            old = _wall_deadlines.SRC
            _wall_deadlines.SRC = d
            try:
                got = [n for _m, n, _l in _wall_deadlines.hits(["x.py"])]
            finally:
                _wall_deadlines.SRC = old
        finally:
            import shutil
            shutil.rmtree(d, True)
        self.assertEqual(got, [4, 6])


if __name__ == "__main__":
    unittest.main()
