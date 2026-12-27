"""The per-line seal and the sealed retention rule on the log itself: its files, its cuts, the witness (logchain)."""
import base64
import copy
import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, obstime  # noqa: E402
from arx.modules import fsseal, gatesign, logchain, response, witness  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

DAY = 86400.0
F = logchain.FIELD
SRC = str(Path(__file__).resolve().parent.parent / "src")


def earlier():
    """How a version without the per-line seal writes: it does not know the file of its keys."""
    def seals(cid, k, st, items):
        st, out = copy.deepcopy(st), []
        for e, x in items:
            out.append(logchain._seal_body(e, st, k, x)[logchain.FIELD])
        return out, None
    return mock.patch.multiple(logchain, _tree_info=lambda st, k: None, _tree_seal=seals)


class Cut(BaseException):
    """The machine stopped here: nothing that comes after ran."""


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for n in ("s", "c"):
            (self.d / n).mkdir()
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = str(self.d / "s"), str(self.d / "c")
        self.log = response._incidents_path()
        logchain._queue.clear()
        self.addCleanup(logchain._queue.clear)
        logchain._rot_backoff.update(fails=0, until=0.0)
        logchain._pieces_look[0] = True
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        self.addCleanup(config.forget_failures)
        config._overlay.clear()
        self.addCleanup(config._overlay.clear)
        config.degrade_when_unwritable(False)

    def add(self, n=1, now=None, **kw):
        for i in range(n):
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"x{i}",
                                       **({"at": logchain._iso_at(now)} if now else {}), **kw}, now)

    def rows(self, path=None):
        return [r for x in Path(path or self.log).read_bytes().splitlines() if (r := logchain.parse(x)) is not None]

    def every(self):
        return [r for p in [*logchain.rotated_files(self.log), self.log] for r in self.rows(p)]

    def kinds(self):
        return [r["kind"] for r in self.every()]

    def key(self):
        a = logchain.anchor()
        return a["id"], a["ep"], bytes.fromhex(a["key"]), a.get("fs")

    def check(self, anchor=None):
        rep = logchain.verify(self.log, anchor_key=logchain.parse_anchor(anchor) if isinstance(anchor, str) else anchor)
        self.assertTrue(rep["ok"], rep["problems"])
        return rep

    def tree(self):
        return logchain._tree_read()[0]


class TestTheLog(Base):
    def test_every_line_is_checked_with_the_anchor_that_was_kept(self):
        self.add(2)
        a = logchain.format_anchor(logchain.anchor())
        self.assertEqual(a.count(":"), 3)
        self.add(5)
        rep = self.check(a)
        self.assertGreaterEqual(rep["per_line"]["checked"], 5)
        self.assertTrue(all("fs" in r[F] for r in self.rows()))
        rows = self.log.read_bytes().splitlines()
        rows[-2] = rows[-2].replace(b'"x', b'"y')
        self.log.write_bytes(b"\n".join(rows) + b"\n")
        self.assertFalse(logchain.verify(self.log, anchor_key=logchain.parse_anchor(a))["ok"])

    def test_a_log_from_before_goes_on_without_a_word(self):
        with earlier():
            self.add(3)
            old = logchain.format_anchor(logchain.anchor())
        self.assertFalse((self.d / "s" / "logchain.tree").exists())
        self.add(3)
        self.assertEqual(self.kinds(), ["incident"] * 6)
        self.assertEqual(["fs" in r[F] for r in self.rows()], [False] * 3 + [True] * 3)
        self.check()
        self.check(old)              # el ancla que se guardó antes sigue valiendo

    def test_back_to_the_earlier_version_and_forward_again(self):
        self.add(3)
        a = logchain.format_anchor(logchain.anchor())
        with earlier():
            self.add(4)
            self.check()
        self.add(2)
        self.assertEqual(self.kinds().count("log_seal_bound"), 1)
        self.assertNotIn("log_tamper", self.kinds())
        self.assertEqual(next(r for r in self.rows() if r["kind"] == "log_seal_bound")["lines"], 4)
        self.check(a)

    def test_lines_of_the_earlier_version_only_where_their_keys_are_not_spent(self):
        """The lines without their own seal are bound by the keys of the numbers they took: with those spent (they were
        given to other lines), it is a warning and not a binding."""
        self.add(3)
        st = (self.d / "s" / "logchain.json").read_bytes()
        log = self.log.read_bytes()
        self.add(4)
        (self.d / "s" / "logchain.json").write_bytes(st)
        self.log.write_bytes(log)
        with earlier():
            self.add(2)
        self.add(1)
        self.assertNotIn("log_seal_bound", self.kinds())
        self.assertIn("log_tamper", self.kinds())

    def test_the_anchor_is_printed_in_its_two_forms(self):
        import argparse
        import contextlib
        import io
        from arx.modules import witness_cli
        self.add(2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(witness_cli, "_word", lambda *a, **k: True):
            self.assertEqual(witness_cli.run_log(argparse.Namespace(log_cmd="anchor")), 0)
        short, whole = [x.strip() for x in out.getvalue().splitlines()
                        if x.startswith("  ") and logchain.parse_anchor(x.strip())]
        self.assertLess(len(short), len(whole))
        self.add(2)
        for text in (short, whole):
            self.check(text)
        bad = self.log.read_bytes().replace(b'"detail": "x1"', b'"detail": "x2"')
        self.log.write_bytes(bad)
        for text in (short, whole):
            self.assertFalse(logchain.verify(self.log, anchor_key=logchain.parse_anchor(text))["ok"])

    def test_the_file_of_the_keys_is_gone(self):
        self.add(3)
        os.unlink(self.d / "s" / "logchain.tree")
        self.add(3)
        self.assertEqual(self.kinds().count("log_tamper"), 1)
        self.assertEqual(self.rows()[-1][F]["seq"], 6)

    def test_two_processes_add_at_the_same_time(self):
        self.add(1)
        a = logchain.format_anchor(logchain.anchor())
        code = ("import sys; from arx.modules import logchain, response\n"
                "for i in range(15): logchain.append(response._incidents_path(), "
                "{'kind': 'incident', 'sev': 'low', 'detail': sys.argv[1] + str(i)})")
        env = {**os.environ, "PYTHONPATH": SRC}
        ps = [subprocess.Popen([sys.executable, "-W", "ignore", "-c", code, x], env=env) for x in "ab"]
        self.assertEqual([p.wait(60) for p in ps], [0, 0])
        self.assertEqual(self.kinds(), ["incident"] * 31)
        self.assertEqual(self.check(a)["per_line"]["checked"], 30)


class TestCuts(Base):
    def cut(self, what, **kw):
        with mock.patch.object(*what, **kw):
            with self.assertRaises(Cut):
                self.add(1)

    def after(self, lost):
        a = self.a
        self.add(2)
        self.assertNotIn("log_tamper", self.kinds())
        gaps = [r["lines"] for r in self.rows() if r["kind"] == "log_seal_gap"]
        self.assertEqual(gaps, [lost] if lost else [])
        rep = self.check(a)
        self.assertEqual([n["lost"] for n in rep["per_line"]["notes"] if n.get("lost")], gaps)
        self.assertEqual([r[F]["seq"] for r in self.rows()], list(range(len(self.rows()))))

    def setUp(self):
        super().setUp()
        self.add(3)
        self.a = logchain.format_anchor(logchain.anchor())

    def test_before_the_keys_are_spent(self):
        self.cut((logchain, "_tree_write"), side_effect=Cut)
        self.after(0)

    def test_after_the_keys_are_spent(self):
        real = logchain._tree_write

        def write(*a, **k):
            real(*a, **k)
            raise Cut
        self.cut((logchain, "_tree_write"), side_effect=write)
        self.after(1)

    def test_with_the_state_ready_and_no_line(self):
        self.cut((logchain, "_write_all"), side_effect=Cut)
        self.after(1)

    def test_with_the_line_and_without_its_state(self):
        real = logchain._write_all

        def write(fd, data):
            real(fd, data)
            raise Cut
        self.cut((logchain, "_write_all"), side_effect=write)
        self.after(0)

    def test_with_the_state_of_some_lines_before(self):
        old = logchain._state_path().read_bytes()
        self.add(4)
        logchain._state_path().write_bytes(old)          # sus nombres nuevos no llegaron al disco
        self.after(0)
        self.assertNotIn("log_tamper", self.kinds())

    def test_the_state_is_on_disk_before_the_key_changes(self):
        order, sync, key = [], config._fsync_dir, logchain._write_key
        with mock.patch.object(config, "_fsync_dir", side_effect=lambda d: (order.append(Path(d).name), sync(d))[1]), \
                mock.patch.object(logchain, "_write_key", side_effect=lambda *a, **k: (order.append("key"), key(*a, **k))[1]):
            self.add(1)
            self.assertEqual(order, [])
            self.add(1, time.time() + 2 * 3600)
        self.assertGreater(order.index("key"), 0)
        self.assertEqual(order[order.index("key") - 1], "s")
        self.check(self.a)

    def piece(self, n, more=()):
        """The write stops after n(data) bytes. The bytes that did reach the log."""
        got = []

        def write(fd, data):
            got.append(data[:n(data)])
            os.write(fd, got[0])
            raise Cut
        with mock.patch.object(logchain, "_write_all", write), self.assertRaises(Cut):
            logchain.append(self.log, {"kind": "incident", "detail": "a"}, more=list(more))
        return got[0]

    def said(self):
        return [(r["lines"], r.get("pieces")) for r in self.every() if r["kind"] == "log_seal_gap"]

    @staticmethod
    def named(raw):
        return [{"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}]

    def test_with_a_piece_of_the_line(self):
        for n in (1, 40):
            with self.subTest(n):
                raw = self.piece(lambda d, n=n: n)
                self.add(2)
                self.assertNotIn("log_tamper", self.kinds())
                self.assertEqual(self.said()[-1], (1, self.named(raw)))
                kept = logchain._pieces()[-1]
                self.assertEqual((base64.b64decode(kept["data"]), kept["told"]), (raw, True))
                self.check(self.a)
        self.assertEqual(len(self.said()), 2)

    def test_the_check_of_every_minute_sets_the_piece_aside_too(self):
        raw = self.piece(lambda d: 40)
        for i in range(3):
            logchain.tick(time.time() + 60 * i)
        self.assertEqual(self.said(), [(1, self.named(raw))])
        self.check(self.a)

    def test_with_the_whole_line_but_its_last_byte(self):
        raw = self.piece(lambda d: len(d) - 1)
        self.add(1)
        self.assertNotIn("log_tamper", self.kinds())
        self.assertEqual(self.said(), [(1, self.named(raw))])
        self.check(self.a)

    def test_with_some_whole_lines_and_a_piece_of_the_next(self):
        more = [{"kind": "incident", "detail": x * 200} for x in "bcde"]
        raw = self.piece(lambda d: d.index(b"\n", d.index(b"\n") + 1) + 60, more)
        self.add(1)
        self.assertEqual([r["detail"][:1] for r in self.rows() if r["kind"] == "incident"], ["x"] * 3 + ["a", "b", "x"])
        self.assertEqual(self.said(), [(3, self.named(raw[raw.rindex(b"\n") + 1:]))])
        self.assertNotIn("log_tamper", self.kinds())
        self.check(self.a)

    def test_a_piece_that_no_sealed_line_explains(self):
        with open(self.log, "ab") as f:
            f.write(b'{"kind": "inc')
        self.add(1)
        self.assertIn("log_tamper", self.kinds())
        self.assertEqual((self.said(), logchain._pieces()), ([], []))

    def test_something_else_after_the_piece(self):
        self.piece(lambda d: 40)
        with open(self.log, "ab") as f:
            f.write(b"\nabc\n")
        self.add(1)
        self.assertIn("log_tamper", self.kinds())
        self.assertEqual(logchain._pieces(), [])

    def test_a_cut_after_setting_the_piece_aside(self):
        """Out of the log and nothing said yet: the next one says it, once, also from another process."""
        for where in ("ftruncate", "_write_all"):
            with self.subTest(where):
                raw, real = self.piece(lambda d: 40), os.ftruncate
                if where == "ftruncate":
                    def cut(fd, n):
                        real(fd, n)
                        raise Cut
                    self.cut((logchain.os, "ftruncate"), side_effect=cut)
                else:
                    self.cut((logchain, "_write_all"), side_effect=Cut)
                logchain._pieces_look[0] = True
                n = len(self.said())
                self.add(2)
                self.assertEqual([x[1] for x in self.said()[n:]], [self.named(raw)])
                self.assertNotIn("log_tamper", self.kinds())
                self.check(self.a)

    def test_no_room_to_keep_the_piece(self):
        """Without it on disk the log is not touched, and nothing is called what it is not."""
        self.piece(lambda d: 40)
        was, real = self.log.read_bytes(), config.write_json

        def full(p, *a, **k):
            if p.name == logchain.PIECES:
                raise OSError(errno.ENOSPC, "x")
            return real(p, *a, **k)
        with mock.patch.object(config, "write_json", full), self.assertRaises(OSError):
            self.add(1)
        self.assertEqual(self.log.read_bytes(), was)
        config.forget_failures()
        self.add(1)
        self.assertEqual(len(self.said()), 1)
        self.assertNotIn("log_tamper", self.kinds())
        self.check(self.a)

    def test_an_unsealed_line_does_not_join_the_piece(self):
        for can in (True, False):
            with self.subTest(can):
                config.degrade_when_unwritable(not can)       # con el permiso negado, el guardián
                raw = self.piece(lambda d: 40)
                deny = {} if can else {"side_effect": PermissionError(errno.EPERM, "x")}
                with mock.patch.object(logchain, "_set_aside", **({"wraps": logchain._set_aside} | deny)):
                    logchain.append_unsealed(self.log, {"kind": "incident", "detail": "alone"}, "x")
                self.assertEqual([r["detail"] for r in self.rows()].count("alone"), 1 if can else 2)
                n = len(self.said())
                self.add(1)
                if can:
                    self.assertEqual([x[1] for x in self.said()[n:]], [self.named(raw)])
                    self.assertNotIn("log_tamper", self.kinds())
                    self.check(self.a)
                else:
                    self.assertIn("log_tamper", self.kinds())       # no se pudo apartar: como cualquier trozo ajeno

    def test_a_command_leaves_the_piece_to_the_guardian(self):
        """A command that may not shorten the log writes nothing after the piece, by any of its ways, and says so."""
        entry = {"kind": "incident", "detail": "alone"}
        for write in (lambda: logchain.append_unsealed(self.log, dict(entry), "x"),
                      lambda: logchain.append(self.log, dict(entry)), lambda: logchain.record(self.log, dict(entry))):
            raw = self.piece(lambda d: 40)
            was, n = self.log.read_bytes(), len(self.said())
            with mock.patch.object(logchain.os, "ftruncate", side_effect=PermissionError(errno.EPERM, "x")), \
                    self.assertRaises(config.NotYet):
                write()
            self.assertEqual(self.log.read_bytes(), was)
            logchain.append(self.log, None)                         # la vuelta del guardián
            self.assertEqual([x[1] for x in self.said()[n:]], [self.named(raw)])
            write()
            self.add(1)
            self.assertNotIn("log_tamper", self.kinds())
            self.check(self.a)
        self.assertEqual([r["detail"] for r in self.rows()].count("alone"), 3)

    def test_an_unsealed_line_after_a_piece_that_was_not_sealed(self):
        with open(self.log, "ab") as f:
            f.write(b'{"kind": "inc')
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "alone"}, "x")
        self.add(2)
        said = [r["found"].get("pieces") for r in self.rows() if r["kind"] == "log_tamper"]
        self.assertEqual(said, [self.named(b'{"kind": "inc')])
        self.assertEqual([r["detail"] for r in self.rows()].count("alone"), 1)

    def test_an_unsealed_line_after_a_log_cut_inside_a_line_already_written(self):
        end = self.log.read_bytes()[:-30]
        raw = end[end.rindex(b"\n") + 1:]
        os.truncate(self.log, len(end))
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "alone"}, "x")
        self.add(2)
        said = [r["found"].get("pieces") for r in self.rows() if r["kind"] == "log_tamper"]
        self.assertEqual(said, [self.named(raw)])
        self.assertTrue(logchain._pieces()[-1]["told"])

    def test_what_is_kept_of_the_pieces(self):
        with mock.patch.object(logchain, "PIECE_MAX", 20):
            for _ in range(logchain.PIECES_MAX + 2):
                self.piece(lambda d: 40)
                self.add(1)
        got = logchain._pieces()
        self.assertEqual(len(got), logchain.PIECES_MAX)
        self.assertEqual([len(base64.b64decode(p["data"])) if "data" in p else 0 for p in got],
                         [0] * (len(got) - logchain.PIECES_WHOLE) + [20] * logchain.PIECES_WHOLE)
        self.assertEqual({p["bytes"] for p in got}, {40})
        t = time.time()
        logchain._pieces_clean(t + 89 * DAY)
        self.assertEqual(len(logchain._pieces()), len(got))
        with mock.patch.object(obstime, "elapsed_for", lambda m, wall, *a: wall):
            logchain._pieces_clean(t + 91 * DAY)
        self.assertFalse(os.path.lexists(logchain._pieces_path()))
        self.check(self.a)

    @staticmethod
    def _raise():
        raise Cut

    def test_in_the_middle_of_several_lines_written_at_once(self):
        def piece(fd, data):
            os.write(fd, data[:data.index(b"\n", data.index(b"\n") + 1) + 1])
            raise Cut
        with mock.patch.object(logchain, "_write_all", side_effect=piece), self.assertRaises(Cut):
            logchain.append(self.log, {"kind": "incident", "detail": "a"},
                            more=[{"kind": "incident", "detail": x} for x in "bcde"])
        self.add(2)
        gap = [r for r in self.rows() if r["kind"] == "log_seal_gap"]
        self.assertEqual([r["lines"] for r in gap], [3])
        self.assertNotIn("log_tamper", self.kinds())
        self.check(self.a)

    def test_several_cuts_in_a_row_are_one_line(self):
        for _ in range(4):
            self.cut((logchain, "_write_all"), side_effect=Cut)
        self.add(3)
        self.assertEqual(self.kinds().count("log_seal_gap"), 1)
        self.check(self.a)

    def test_a_full_disk_does_not_spend_a_key_on_every_try(self):
        n = self.tree().front.n

        def full(fd, data):
            raise OSError(errno.ENOSPC, "x")
        with mock.patch.object(logchain, "_write_all", full), mock.patch.object(logchain, "_reserve", lambda *a: True):
            with self.assertRaises(OSError):
                self.add(1)
        spent = self.tree().front.n
        with mock.patch.object(logchain, "_reserve", lambda *a: False):
            for _ in range(5):
                with self.assertRaises(OSError):
                    self.add(1)
        self.assertEqual(self.tree().front.n, spent)
        self.assertGreater(spent, n)
        self.add(2)
        self.assertEqual(self.kinds().count("log_seal_gap"), 1)
        self.check(self.a)

    def back(self, n):
        rows = self.log.read_bytes().splitlines(True)
        self.log.write_bytes(b"".join(rows[:-n]))
        st = logchain._load_state()
        last = json.loads(rows[-n - 1])
        st.update(seq=last[F]["seq"], head=logchain.head_of(last), size=self.log.stat().st_size)
        (self.d / "s" / "logchain.json").write_text(json.dumps(st))

    def test_missing_lines_that_were_confirmed(self):
        """Log and state end two lines before what was sealed: one is confirmed by the line after it."""
        self.add(2)
        self.back(2)
        self.add(1)
        t = [r for r in self.rows() if r["kind"] == "log_tamper"]
        self.assertEqual([(r["found"]["missing"], r["found"]["sealed"]) for r in t], [(2, 4)])

    def test_a_clean_stop_confirms_the_last_one(self):
        self.add(1)
        self.assertTrue(logchain.confirm())
        self.assertFalse(logchain.confirm())          # nada nuevo que anotar: no escribe
        self.back(1)
        self.add(1)
        self.assertEqual([r["found"]["missing"] for r in self.rows() if r["kind"] == "log_tamper"], [1])

    def test_the_check_of_every_minute_says_the_cut_and_goes_on(self):
        for dt in (15, 3700):
            with self.subTest(dt):
                self.cut((logchain, "_write_all"), side_effect=Cut)
                n, t = len(self.said()), time.time()
                for i in range(4):
                    logchain.tick(t + dt + 60 * i)
                self.assertEqual(len(self.said()), n + 1)
                size = self.log.stat().st_size
                logchain.tick(t + dt + 300)
                self.assertEqual(self.log.stat().st_size, size)
                self.add(1, t + dt + 310)
                self.assertNotIn("log_tamper", self.kinds())
                self.check(self.a)

    def test_the_check_of_every_minute_writes_nothing(self):
        self.add(1)
        logchain.tick()
        was = {p.name: (p.stat().st_mtime_ns, p.stat().st_ino) for p in (self.d / "s").iterdir() if p.is_file()}
        for _ in range(3):
            logchain.tick()
        now = {p.name: (p.stat().st_mtime_ns, p.stat().st_ino) for p in (self.d / "s").iterdir() if p.is_file()}
        self.assertEqual({n: x for n, x in now.items() if not n.endswith(".lock")},
                         {n: x for n, x in was.items() if not n.endswith(".lock")})


class TestTheQueue(Base):
    def setUp(self):
        super().setUp()
        logchain._queue.clear()
        logchain._qindex.clear()
        self.add(1)

    def wait(self, n, size=1):
        for i in range(n):
            logchain._enqueue({"kind": "incident", "sev": "low", "fp_key": f"k{i}", "detail": f"{i:03d}" * size})

    def order(self):
        return [r["detail"][:3] for r in self.every() if r.get("late")]

    def test_what_waited_is_written_in_order_in_a_few_requests(self):
        a = logchain.format_anchor(logchain.anchor())
        self.wait(70)
        with mock.patch.object(logchain, "_tree_write", side_effect=logchain._tree_write) as spent:
            self.assertEqual(logchain.flush_queued(self.log), 70)
        self.assertLess(spent.call_count, 5)
        self.assertEqual(self.order(), [f"{i:03d}" for i in range(70)])
        self.assertEqual(logchain.queued(), {"waiting": 0, "dropped": 0, "repeats": 0})
        self.assertFalse(logchain._qindex)
        self.check(a)

    def test_each_line_once_when_the_log_is_set_aside_in_between(self):
        self.wait(40, size=300)
        with mock.patch.object(logchain, "ROTATE_BYTES", 12000):
            self.assertEqual(logchain.flush_queued(self.log), 40)
        self.assertTrue(logchain.rotated_files(self.log))
        self.assertEqual(self.order(), [f"{i:03d}" for i in range(40)])
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])

    def test_nothing_leaves_the_queue_when_it_cannot_be_written(self):
        self.wait(5)
        with mock.patch.object(logchain, "_reserve", return_value=False):
            self.assertEqual(logchain.flush_queued(self.log), 0)
        self.assertEqual(logchain.queued()["waiting"], 5)
        self.assertEqual(logchain.flush_queued(self.log), 5)
        self.assertEqual(self.order(), [f"{i:03d}" for i in range(5)])
        self.assertNotIn("log_seal_gap", self.kinds())

    def test_one_that_is_made_room_for_while_writing_is_not_written_twice(self):
        self.wait(5)
        real = logchain._write_all

        def write(fd, data):
            real(fd, data)
            with logchain._queue_lock:
                gone = logchain._queue[1]
                del logchain._queue[1]
                logchain._qindex.pop(gone["key"], None)
        with mock.patch.object(logchain, "_write_all", side_effect=write):
            logchain.flush_queued(self.log)
        self.assertEqual(self.order(), [f"{i:03d}" for i in range(5)])
        self.assertEqual(logchain.queued()["waiting"], 0)


class TestWhenTheKeyStepWaits(Base):
    """The lines are in the log and what goes after them cannot be done now: they are not reported as unwritten."""

    def rotate(self, now, *what):
        due = [True]
        with mock.patch.object(logchain, "_rotation_due", lambda *a: bool(due and due.pop())), \
                mock.patch.object(*what, side_effect=gatesign.Unavailable("quiet")) as m:
            logchain.append(self.log, {"kind": "incident", "sev": "high", "detail": "one"}, now)
        self.assertTrue(m.called)

    def test_the_step_after_a_rotation(self):
        self.add(3)
        a = logchain.format_anchor(logchain.anchor())
        t = time.time() + 3700
        with mock.patch.object(logchain, "_trim_rotated", wraps=logchain._trim_rotated) as trim:
            self.rotate(t, logchain, "_promote_sign")
        self.assertTrue(trim.called)                       # la retención de esa vuelta no se salta
        self.assertIsNotNone(logchain._read_sign()[2])     # anunciada y sin promover
        self.add(1, t + 1)
        self.assertIsNone(logchain._read_sign()[2])
        self.assertEqual([r["detail"] for r in self.every() if r["kind"] == "incident"].count("one"), 1)
        self.assertEqual([r["kind"] for r in self.rows()].count("log_epoch"), 1)
        self.check(a)

    def test_the_retention_after_a_rotation(self):
        self.add(3)
        a, t = logchain.format_anchor(logchain.anchor()), time.time() + 3700
        self.rotate(t, logchain, "_trim_rotated")
        self.add(1, t + 1)
        self.assertEqual([r["detail"] for r in self.every() if r["kind"] == "incident"].count("one"), 1)
        self.check(a)

    def test_a_fault_is_still_a_fault(self):
        self.add(1)
        with mock.patch.object(logchain, "_rotation_due", lambda *a: True), \
                mock.patch.object(logchain, "_trim_rotated", side_effect=ValueError("x")), self.assertRaises(ValueError):
            self.add(1, time.time() + 3700)


class TestRetention(Base):
    """One rotation per call of `turn`: what the rule removes, and that `verify` agrees."""

    def setUp(self):
        super().setUp()
        self.t = time.time() - 400 * DAY
        p = mock.patch.object(obstime, "elapsed_for", lambda mark, wall: wall)
        p.start()                       # aquí el tiempo que pasa es el de la prueba, no el de esta máquina
        self.addCleanup(p.stop)
        self.rule(log_keep_files=3, log_keep_compact_mb=0)

    def check(self):
        rep = logchain.verify(self.log, history=True)     # la retención se juzga con los ficheros apartados delante
        self.assertTrue(rep["ok"], rep["problems"])
        return rep

    def rule(self, **kw):
        cfg = config.load_config_disk()
        cfg.update(kw)
        config.save_config(cfg)

    def turn(self, days=1.0, n=1):
        for _ in range(n):
            self.t += days * DAY
            due = [True]                # aparta con esta línea, y no con las que escriba la propia retención
            with mock.patch.object(logchain, "_rotation_due", lambda st, size, now: bool(size and due and due.pop())):
                self.add(1, self.t)

    def files(self):
        return [p.name for p in logchain.rotated_files(self.log)]

    def gone(self):
        return [r for r in self.every() if r["kind"] == "log_rotated"]

    def test_the_line_after_a_rotation_says_what_was_set_aside(self):
        import hashlib
        self.add(3, self.t)
        self.turn()
        p = logchain.rotated_files(self.log)[-1]
        rows, cont = self.rows(p), self.rows()[0][F]["cont"]
        self.assertEqual(cont["bytes"], p.stat().st_size)
        self.assertEqual(cont["sha256"], hashlib.sha256(p.read_bytes()).hexdigest())
        self.assertIn(rows[0][F]["seq"], cont.values())
        self.assertIn(rows[-1][F]["seq"], cont.values())
        self.assertIn(logchain.head_of(rows[-1]), cont.values())
        self.check()

    def test_by_count(self):
        self.turn(n=6)
        self.assertEqual(len(self.files()), 3)
        self.assertTrue(all(set(r["removed_why"].values()) == {"count"} for r in self.gone()))
        self.check()

    def test_by_space_once_they_are_compacted(self):
        self.rule(log_keep_files=2, log_keep_compact_mb=1)
        for _ in range(8):                  # cada fichero apartado, unos 400 KB que la compactación conserva
            self.add(35, self.t, sev="crit", **{f"f{i}": "y" * 4000 for i in range(4)})
            self.add(1, self.t)
            self.turn(days=20)
        self.assertIn("log_compacted", self.kinds())
        gone = self.gone()
        self.assertTrue(gone, [p.stat().st_size for p in logchain.rotated_files(self.log)])
        self.assertEqual({w for r in gone for w in r["removed_why"].values()}, {"space"})
        left = [p.stat().st_size for p in logchain.rotated_files(self.log)[:-2]]
        self.assertTrue(left)
        self.assertLessEqual(sum(left), 1024 * 1024)
        self.check()

    def test_by_age_and_not_by_default(self):
        self.rule(log_keep_files=100)
        self.turn(days=40, n=4)
        self.assertEqual(len(self.files()), 3)        # sin límite de edad no se va ninguno
        self.rule(log_keep_days=90)
        self.turn(days=1)
        left = self.files()
        self.turn(days=100)
        self.assertLess(len(self.files()), len(left) + 1)
        self.assertIn("age", {w for r in self.gone() for w in r["removed_why"].values()})
        self.check()

    def test_a_lower_rule_is_said_and_does_not_reach_what_is_recent(self):
        self.turn(days=1, n=3)
        had = self.files()
        self.rule(log_keep_files=1)
        self.turn(days=1)
        self.assertEqual([r["lowered"] for r in self.every() if r["kind"] == "log_keep_rule"][-1], True)
        self.assertEqual(self.files()[:len(had)], had)
        self.turn(days=40, n=2)
        self.assertLessEqual(len(self.files()), 2)
        self.check()

    def test_the_minute_check_applies_a_changed_rule_and_then_rests(self):
        self.turn(days=1, n=2)
        self.assertFalse(logchain._retention_due(self.log, self.t))
        self.rule(log_keep_days=200)
        self.assertTrue(logchain._retention_due(self.log, self.t))
        logchain._trim_rotated(self.log, self.t)
        self.assertFalse(logchain._retention_due(self.log, self.t))
        self.check()

    def test_a_cut_while_saying_the_rule_says_it_again(self):
        self.turn(days=1, n=2)
        self.rule(log_keep_days=200)
        real = logchain._save_state_or_raise
        with mock.patch.object(logchain, "_save_state_or_raise",
                               lambda st: real(st) if (st.get("keep_rule") or {}).get("telling") else self._cut()):
            logchain._trim_rotated(self.log, self.t)
        self.assertTrue(logchain._retention_due(self.log, self.t))
        logchain._trim_rotated(self.log, self.t)
        said = [r["rule"]["days"] for r in self.every() if r["kind"] == "log_keep_rule"]
        self.assertEqual(said[-1], 200)
        self.assertFalse(logchain._retention_due(self.log, self.t))
        self.check()

    @staticmethod
    def _cut():
        raise OSError(errno.EIO, "x")

    def test_the_line_of_a_cut_that_an_earlier_version_dropped(self):
        """It compacts without knowing log_seal_gap: the keys that are missing follow no line, and it is no alarm."""
        cfg = config.load_config_disk()
        config.save_config({**cfg, "log_keep_files": 1, "log_keep_compact_mb": 50})
        t, real = time.time() - 300 * DAY, logchain.keeps
        self.add(3, t)
        with mock.patch.object(logchain, "_write_all", side_effect=Cut), self.assertRaises(Cut):
            self.add(1, t)
        self.add(3, t + 5)
        self.assertIn("log_seal_gap", self.kinds())
        with mock.patch.object(logchain, "keeps", lambda o: not (isinstance(o, dict) and o.get("kind") in
                                                                 (fsseal.GAP, fsseal.BOUND)) and real(o)):
            for i in range(1, 4):
                due = [True]
                with mock.patch.object(logchain, "_rotation_due", lambda st, size, now: bool(size and due and due.pop())):
                    self.add(1, t + i * 40 * DAY)
        self.add(1)
        self.assertNotIn("log_seal_gap", self.kinds())
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_a_removal_the_rule_does_not_allow_is_seen(self):
        self.rule(log_keep_files=9)
        self.turn(days=1, n=2)
        with mock.patch.object(fsseal, "removable", lambda files, held, now, full=False: {files[0]["name"]: "count"}):
            self.turn(days=1)
        self.assertFalse(logchain.verify(self.log, history=True)["ok"])

    def test_a_clock_that_jumps_ages_nothing(self):
        self.rule(log_keep_files=100, log_keep_days=60)
        self.turn(days=1, n=3)
        had = self.files()
        with mock.patch.object(obstime, "elapsed_for", lambda mark, wall: 60.0):
            for jump in (900, -900):
                logchain._trim_rotated(self.log, self.t + jump * DAY)
                self.assertEqual(self.files(), had)
        self.check()


class TestWitness(Base):
    URL, PIN = "https://192.0.2.9:8443", "ab" * 32

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {"ARX_WITNESS_DIR": str(self.d / "w")})
        env.start()
        self.addCleanup(env.stop)
        self.alerts, self.given = [], []
        self.w = ws.Witness(self.d / "w", notify_fn=self.alerts.append, quiet=True)
        p = mock.patch.object(witness, "post", self.route)
        p.start()
        self.addCleanup(p.stop)
        real = witness.fs_anchor

        def spy(url, head):
            got = real(url, head)
            self.given += [got] if got is not None else []
            return got
        q = mock.patch.object(witness, "fs_anchor", spy)
        q.start()
        self.addCleanup(q.stop)
        witness._guard.update(last_sweep=time.time(), sweeps=1, interval=30, enforce=True)

    def route(self, url, pin, path, obj, timeout=10):
        obj = json.loads(json.dumps(obj))
        status, out = (self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj))
        return {**out, "_status": status, "ok": out.get("ok", status == 200)}

    def pair(self):
        r = witness.pair(self.URL, self.PIN, ws.new_code(self.d / "w"), name="casa")
        self.assertTrue(r["ok"], r)
        self.aid = r["agent"]

    def chain(self):
        return self.w.agents[self.aid]["chain"]

    def beats(self, n=3):
        for _ in range(n):
            self.add(1)
            witness.beat_once()

    def test_it_receives_what_checks_every_line_once(self):
        self.add(2)
        self.pair()
        self.beats(4)
        self.assertEqual(self.chain()["fs"]["tid"], self.tree().tid)
        self.assertGreater(self.chain()["judge"].get("checked", 1), 0)
        self.assertEqual(len(self.given), 1)
        self.assertTrue(self.w.verify_copy(self.aid)["ok"])
        self.assertNotIn("log_tamper", self.kinds())
        self.assertFalse([x for x in self.alerts if "registro" in x.lower() and "roto" in x.lower()], self.alerts)

    def test_paired_with_the_earlier_version(self):
        with earlier():
            self.add(2)
            self.pair()
            self.beats(2)
        n = len(self.alerts)
        self.beats(4)
        self.assertEqual(self.chain()["fs"]["tid"], self.tree().tid)
        self.assertEqual(len(self.alerts), n, self.alerts)
        self.assertTrue(self.w.verify_copy(self.aid)["ok"])

    def test_a_witness_that_lost_it_is_sent_it_again(self):
        """Its state came back from an older copy."""
        self.add(1)
        self.pair()
        self.beats(3)
        self.assertEqual(len(self.given), 1)
        for k in ("fs", "fs_last", "judge", "fs_later"):
            self.chain().pop(k, None)
        n = len(self.alerts)
        self.beats(4)
        self.assertEqual(len(self.given), 2)
        self.assertEqual(self.chain()["fs"]["tid"], self.tree().tid)
        self.assertEqual(len(self.alerts), n, self.alerts)
        self.assertTrue(self.w.verify_copy(self.aid)["ok"])

    def test_a_witness_of_the_earlier_version_is_not_sent_it(self):
        with mock.patch.object(ws, "CAPS", ("kd2", "rekey")):
            self.add(1)
            self.pair()
            self.beats(3)
        self.assertEqual(self.given, [])

    def test_a_cut_is_not_an_alarm_at_the_witness(self):
        self.add(1)
        self.pair()
        self.beats(3)
        n = len(self.alerts)
        with mock.patch.object(logchain, "_write_all", side_effect=Cut):
            with self.assertRaises(Cut):
                self.add(1)
        self.beats(3)
        self.assertEqual(len(self.alerts), n, self.alerts)
        self.assertTrue(self.w.verify_copy(self.aid)["ok"])

    def test_after_a_gap_that_was_said_every_line_is_checked_again(self):
        self.add(1)
        self.pair()
        self.beats(2)
        t = time.time()
        cfg = config.load_config_disk()
        config.save_config({**cfg, "log_keep_files": 1, "log_keep_compact_mb": 0})
        for i in range(4):                  # sin latidos: la retención borra lo que el testigo aún no tenía
            due = [True]
            with mock.patch.object(logchain, "_rotation_due", lambda st, size, now: bool(size and due and due.pop())):
                self.add(2, t + 40 * DAY * (i + 1))
        n = len((self.d / "w" / "events.jsonl").read_text().splitlines())
        for _ in range(3):
            witness.beat_once()
        new = [json.loads(x) for x in (self.d / "w" / "events.jsonl").read_text().splitlines()[n:]]
        self.assertTrue([e for e in new if str(e.get("key") or "").startswith("gap:")], new)
        self.assertEqual([e["text"] for e in new if e["sev"] == "crit" and not e["key"].startswith("gap:")], [])
        self.assertEqual(self.chain()["seq"], logchain.head()["seq"])
        self.assertEqual(self.chain()["fs"]["tid"], self.tree().tid)

    def test_a_changed_line_is_seen(self):
        self.add(1)
        self.pair()
        self.beats(3)
        v, real = [], logchain._tree_seal

        def other(cid, k, st, items):
            chains, info = real(cid, k, st, items)
            key = k[1]
            for (e, _x), c in zip(items, chains):
                c["fs"] = "0" * len(c["fs"])
                c["mac"] = logchain.mac_of(key, {**e, F: {n: x for n, x in c.items() if n != "mac"}})
                v.append(1)
            return chains, info
        with mock.patch.object(logchain, "_tree_seal", other):
            self.add(1)
        n = len(self.alerts)
        witness.beat_once()
        self.assertTrue(v)
        self.assertGreater(len(self.alerts), n)


if __name__ == "__main__":
    unittest.main()
