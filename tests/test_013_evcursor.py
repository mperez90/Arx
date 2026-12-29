"""El cursor de los registros del gate: lo entregado y no atendido se vuelve a entregar, y nada se queda sin leer."""
import collections
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arx import config
from arx.modules import evcursor, filewatch, gate, guard


def _line(n, **more):
    return json.dumps({"n": n, **more}) + "\n"


class _Dir(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "log.jsonl")
        self.cur = {}
        self.r = evcursor.Reader()

    def add(self, *ns):
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("".join(_line(n) for n in ns))

    def rotate(self):
        os.replace(self.path, self.path + ".1")

    def take(self, r=None, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            events, mark = (r or self.r).take(self.path, self.cur, **kw)
        self.said = out.getvalue()
        if mark:
            self.cur = json.loads(json.dumps(mark))     # como vuelve del disco
        return [e["n"] for e in events]

    def done(self, r=None):
        mark = (r or self.r).done(self.cur)
        if mark:
            self.cur = json.loads(json.dumps(mark))
        return bool(mark)

    def begin(self, *ns):
        self.add(*ns)
        self.assertEqual(self.take(), list(ns))
        self.assertTrue(self.done())


class WhatIsNotDoneComesBack(_Dir):
    def test_done_moves_the_cursor(self):
        self.begin(1, 2)
        self.assertEqual(self.take(), [])
        self.add(3)
        self.assertEqual(self.take(), [3])

    def test_a_process_that_ended_halfway(self):
        self.begin(1)
        self.add(2, 3)
        self.assertEqual(self.take(), [2, 3])
        self.r = evcursor.Reader()
        self.add(4)
        self.assertEqual(self.take(), [2, 3, 4])
        self.assertTrue(self.done())
        self.assertEqual(self.take(evcursor.Reader()), [])

    def test_again_in_the_same_process(self):
        self.begin(1)
        self.add(2)
        self.assertEqual(self.take(), [2])
        self.r.again()
        self.assertFalse(self.done())
        self.assertEqual(self.take(), [2])

    def test_a_second_call_goes_on_and_done_covers_both(self):
        self.begin(1)
        self.add(2)
        self.assertEqual(self.take(), [2])
        self.add(3)
        self.assertEqual(self.take(), [3])
        self.assertTrue(self.done())
        self.assertEqual(self.take(evcursor.Reader()), [])

    def test_at_most_three_times_and_then_what_follows(self):
        for first in (True, False):          # también sin ningún cursor guardado todavía
            with self.subTest(first=first):
                self.cur = {}
                if os.path.exists(self.path):
                    os.unlink(self.path)
                if not first:
                    self.begin(1)
                self.add(2)
                for _ in range(evcursor.TRIES_MAX):
                    self.assertEqual(self.take(evcursor.Reader()), [2])
                self.assertEqual(self.take(evcursor.Reader()), [])
                self.add(3)
                r = evcursor.Reader()
                self.assertEqual(self.take(r), [3])
                self.assertTrue(self.done(r))
                self.assertEqual(self.take(evcursor.Reader()), [])

    def test_what_came_after_the_first_delivery_keeps_its_own_tries(self):
        self.begin(1)
        self.add(2)
        self.take(evcursor.Reader())
        self.add(3)
        self.assertEqual(self.take(evcursor.Reader()), [2, 3])
        self.assertEqual(self.take(evcursor.Reader()), [2, 3])
        self.assertEqual(self.take(evcursor.Reader()), [3])

    def test_two_processes_do_not_move_it_back(self):
        self.begin(1)
        self.add(2)
        other = evcursor.Reader()
        self.assertEqual(self.take(), [2])
        self.assertEqual(self.take(other), [2])
        self.add(3)
        self.assertEqual(self.take(other), [3])
        self.assertTrue(self.done(other))
        self.assertFalse(self.done())
        self.assertEqual(self.take(evcursor.Reader()), [])


class TheFileIsRotated(_Dir):
    def test_the_rest_of_the_rotated_one_first(self):
        self.begin(1)
        self.add(2, 3)
        self.rotate()
        self.add(4)
        self.assertEqual(self.take(), [2, 3, 4])
        self.assertEqual(self.said, "")
        self.assertTrue(self.done())
        self.assertEqual(self.take(), [])

    def test_rotated_and_not_written_again_yet(self):
        self.begin(1)
        self.add(2)
        self.rotate()
        self.assertEqual(self.take(), [2])
        self.assertTrue(self.done())
        self.add(3)
        self.assertEqual(self.take(), [3])

    def test_a_long_rotated_one_in_parts(self):
        self.begin(1)
        ns = list(range(2, 60))
        self.add(*ns)
        self.rotate()
        self.add(60)
        got = []
        with mock.patch.object(evcursor, "OLD_LIMIT", 100):
            for _ in range(20):
                got += self.take(limit=100)
                self.done()
        self.assertEqual(got, ns + [60])

    def test_twice_before_being_read(self):
        self.begin(1)
        self.add(2)
        self.rotate()
        self.add(3)
        self.rotate()
        self.add(4)
        self.assertEqual(self.take(evcursor.Reader()), [3, 4])
        self.assertIn("se rotó dos veces", self.said)
        self.assertEqual(self.take(evcursor.Reader()), [3, 4])
        self.assertEqual(self.said, "")

    def test_a_removed_one_is_not_told_as_lost(self):
        self.add(0)
        self.rotate()
        self.begin(1)
        os.unlink(self.path)
        with open(self.path + ".new", "w", encoding="utf-8") as f:
            f.write(_line(7))
        os.replace(self.path + ".new", self.path)
        self.assertEqual(self.take(), [7])
        self.assertEqual(self.said, "")

    def test_the_same_inode_with_another_content(self):
        self.begin(1, 2)
        with open(self.path, "r+", encoding="utf-8") as f:
            f.write(_line(8) + _line(9) + _line(10))
        self.assertEqual(self.take(), [8, 9, 10])


class WhatTheFileHolds(_Dir):
    def test_a_half_line_waits(self):
        self.begin(1)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write('{"n": 2')
        self.assertEqual(self.take(), [])
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("}\n")
        self.assertEqual(self.take(), [2])

    def test_a_line_longer_than_the_limit_is_passed(self):
        self.begin(1)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(_line(2, x="a" * 500))
        self.add(3)
        got = []
        for _ in range(12):
            got += self.take(limit=100)
            self.done()
        self.assertEqual(got, [3])

    def test_what_is_not_a_note_is_left_out(self):
        with open(self.path, "wb") as f:
            f.write(b"\xff\xfe\n[1]\nnull\n" + _line(1).encode())
        self.assertEqual(self.take(), [1])

    def test_no_file(self):
        self.assertEqual(self.take(), [])
        self.assertEqual(self.cur, {})
        self.assertFalse(self.done())

    def test_a_cursor_of_an_earlier_version(self):
        self.add(1, 2)
        st = os.stat(self.path)
        self.cur = {"ino": st.st_ino, "off": len(_line(1))}
        self.assertEqual(self.take(), [2])
        self.assertTrue(self.done())
        self.assertTrue(self.cur["tail"])

    def test_a_cursor_that_makes_no_sense(self):
        self.add(1)
        for cur in ({"ino": "x", "off": 1}, {"ino": 1, "off": -4}, {"tries": "a", "past": 3}, [], None, "x"):
            with self.subTest(cur=cur):
                self.cur = cur
                self.assertEqual(self.take(evcursor.Reader()), [1])


class _State(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name, "ARX_CONFIG_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        for mod in (gate, filewatch):
            p = mock.patch.object(mod, "_notes", evcursor.Reader())
            p.start()
            self.addCleanup(p.stop)
        for name, value in (("_events", collections.deque(maxlen=filewatch.MAX_EVENTS)), ("_given", []), ("_repeats", [0]),
                            ("_pending", collections.deque())):
            p = mock.patch.object(filewatch, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.dir = Path(tmp.name)

    def gate_files(self, *ns):
        with open(config.state_dir() / "gate_files.jsonl", "a", encoding="utf-8") as f:
            f.write("".join(_line(n, file="/etc/x", unit="a.service", pid=4194304 + 7) for n in ns))

    def ns(self):
        return [e["n"] for e in filewatch.drain()]


class TheGateNotes(_State):
    def write(self, *ns):
        gate.events_path().parent.mkdir(parents=True, exist_ok=True)
        with open(gate.events_path(), "a", encoding="utf-8") as f:
            f.write("".join(_line(n) for n in ns))

    def read(self):
        return [e["n"] for e in gate.read_events()]

    def test_until_they_are_done(self):
        self.write(1)
        self.assertEqual(self.read(), [1])
        self.assertEqual(self.read(), [])
        gate.events_again()
        self.assertEqual(self.read(), [1])
        gate.events_done()
        gate.events_again()
        self.assertEqual(self.read(), [])

    def test_findings_that_fail_read_them_again(self):
        self.write(1)
        seen = []

        def findings(events=None):
            seen.append([e["n"] for e in events])
            if len(seen) == 1:
                raise RuntimeError("x")
            return [{"kind": "k"}]

        from arx.modules import ftguard, gatebreak, recovery
        with mock.patch.object(gate, "findings", findings), mock.patch.object(gate, "health_findings", lambda: [{"kind": "h"}]), \
                mock.patch.object(ftguard, "local_findings", lambda: [{"kind": "f"}]), \
                mock.patch.object(gatebreak, "answer"), mock.patch.object(recovery, "asked"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual([f["kind"] for f in guard._gate_findings()], ["h", "f"])
            gate.events_done()
            self.assertEqual([f["kind"] for f in guard._gate_findings()], ["k", "h", "f"])
        self.assertEqual(seen, [[1], [1]])


class TheFilesOfTheGate(_State):
    def test_more_than_the_queue_holds(self):
        with mock.patch.object(filewatch, "MAX_EVENTS", 5), \
                mock.patch.object(filewatch, "_events", collections.deque(maxlen=5)):
            self.gate_files(*range(20))
            self.assertEqual(self.ns(), list(range(20)))

    def test_until_they_are_done(self):
        self.gate_files(1)
        filewatch._events.append({"n": 2})
        self.assertEqual(self.ns(), [1, 2])
        filewatch._events.append({"n": 3})
        filewatch.events_again()
        self.assertEqual(self.ns(), [1, 2, 3])
        filewatch.events_done()
        filewatch.events_again()
        self.assertEqual(self.ns(), [])

    def test_the_local_ones_as_many_times_as_the_others(self):
        filewatch._events.append({"n": 2})
        times = 0
        for _ in range(6):
            times += len(self.ns())
            filewatch.events_again()
        self.assertEqual(times, evcursor.TRIES_MAX)

    def test_only_what_fits_goes_back(self):
        with mock.patch.object(filewatch, "MAX_EVENTS", 3), \
                mock.patch.object(filewatch, "_events", collections.deque([{"n": 1}, {"n": 2}, {"n": 3}], maxlen=3)):
            self.assertEqual(self.ns(), [1, 2, 3])
            filewatch._events.extend([{"n": 4}, {"n": 5}])
            filewatch.events_again()
            self.assertEqual(self.ns(), [3, 4, 5])


class TheEndOfTheSweep(_State):
    def test_both_records_are_told(self):
        for what in ("events_again", "events_done"):
            with mock.patch.object(gate, what) as g, mock.patch.object(filewatch, what) as f:
                guard._notes_of_the_gate(what)
            g.assert_called_once_with()
            f.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
