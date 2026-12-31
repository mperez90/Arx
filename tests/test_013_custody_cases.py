"""0.1.3: files in custody, case by case: services that read two folders, what is mounted inside, the room there is to take a
file out, what a terminal has been shown and how it is kept, and what each command says."""
import contextlib
import io
import os
import re
import struct
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_013_custody as base
import test_013_custody_hooks as hooks
from _cuentas_fake import KEY

from arx import accounts, config
from arx.modules import custody, custody_cli, custodyroom, selfprotect

unit_of, FakeBus = base.unit_of, base.FakeBus


class _Rooms(base.Base):
    open, join, opened = base.Salas.open, base.Salas.join, base.Salas.opened
    release, said, hashed = base.Sacar.release, base.Sacar.said, base.Sacar.hashed

    def setUp(self):
        super().setUp()
        self.ok(self.add(roles=["operator"]))


class ReadersOfTwo(base.Base):
    def setUp(self):
        super().setUp()
        self.other = os.path.join(self.dir, "datos")
        os.makedirs(self.other)
        self.ok(self.add())
        self.ok(self.add(path=self.other))
        self.bus.prints["arc.service"] = "f1"
        self.at("arc.service")
        for r in self.desk.roots():
            self.desk.st().setdefault("readers", []).append({"unit": "arc.service", "root": r["id"], "print": "f1",
                                                             "by": "ana", "wall": 1})
        self.desk._refresh_readers()

    def at(self, cg):
        self.bus.units["arc.service"] = {"ActiveState": "active", "ControlGroup": "/system.slice/" + cg, "pid": 5}
        return FakeBus.cgid("/system.slice/" + cg)

    def test_one_that_changes_stops_reading_both(self):
        self.assertEqual([len(v) for v in self.book.readers.values()], [2])
        self.bus.prints["arc.service"] = "f2"
        self.at("arc.service.2")
        self.desk._refresh_readers()
        self.assertEqual(self.book.readers, {})
        self.assertEqual({e["path"] for e in self.k.said("reader_changed")}, {self.path, self.other})

    def test_without_its_definition_it_is_looked_at_again(self):
        self.bus.prints.clear()
        self.at("arc.service.2")
        self.desk._refresh_readers()
        self.bus.prints["arc.service"] = "f2"
        self.desk._refresh_readers()
        self.assertEqual(self.book.readers, {})
        self.assertEqual(len(self.k.said("reader_changed")), 2)


class NotCheckedYet(base.Base):
    def test_accounts_are_not_compared_with_half_a_record(self):
        self.ok(self.add())
        self.k.auth["custody"].pop("acc")
        self.k._auth_recheck, saved = "waiting", self.k.saved
        self.assertFalse(self.desk.trusted())
        self.assertEqual(self.desk.look(), [])
        self.assertEqual((self.k.said("signer"), self.k.saved), ([], saved))


class Mounts(base.Base):
    def table(self, *points):
        p = os.path.join(self.dir, "mountinfo")
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            for i, at in enumerate(points):
                f.write(f"{i + 30} 1 8:1 / {at} rw,relatime shared:1 - ext4 /dev/sda1 rw\n")
        return (p,)

    def test_what_is_below(self):
        t = self.table("/", "/srv", "/srv/a", "/srv/a2/x", "/srv/a/mi\\040sitio")
        self.assertEqual(custody.mounted_below("/srv/a", t), "/srv/a/mi sitio")
        self.assertIsNone(custody.mounted_below("/srv/a/mi sitio", t))
        self.assertIsNone(custody.mounted_below("/srv/a", (self.dir + "/nada",)))
        self.assertEqual(custody.mounted_below("/srv/a", (self.dir + "/nada", *t)), "/srv/a/mi sitio")

    def test_it_is_not_taken(self):
        seen = []
        with mock.patch.object(custody, "mounted_below", lambda p: seen.append(p) or self.path + "/sub"):
            r = self.no(self.add(), "mount")
        self.assertEqual(r["path"], self.path + "/sub")
        self.assertEqual((seen, self.book.roots, self.desk.roots()), ([self.path], [], []))
        self.assertNotIn("roots", self.book.log)

    def test_nor_if_it_appears_while_it_is_looked_at(self):
        said = iter([None, self.path + "/sub"])
        with mock.patch.object(custody, "mounted_below", lambda _p: next(said)):
            self.no(self.add(), "mount")
        self.assertEqual(self.desk.roots(), [])

    def test_a_file_that_goes_away_meanwhile(self):
        real = os.scandir

        class Gone:
            def __init__(self, e):
                self.path, self.name = e.path, e.name

            def stat(self, **_k):
                raise FileNotFoundError(2, "gone", self.path)

        class Scan(list):
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return None

        def one(at):
            if at.endswith("/sub"):
                raise FileNotFoundError(2, "gone", at)
            with real(at) as it:
                return Scan(Gone(e) if e.name == "a.c" else e for e in it)
        with mock.patch.object(os, "scandir", one):
            self.assertIsNone(custody.survey(self.path, os.stat(self.path).st_dev, pause=0))
        with self.assertRaises(FileNotFoundError):
            custody.survey(self.path + "/nada", 1, pause=0)


class RoomForTheCopy(_Rooms):
    def test_half_of_what_is_free(self):
        v = mock.Mock(f_bavail=100, f_frsize=4096)
        with mock.patch.object(os, "statvfs", return_value=v):
            self.assertEqual(custody.copy_max(), 50 * 4096)
            v.f_bavail = 1 << 30
            self.assertEqual(custody.copy_max(), custody.COPY_MAX)

    def test_when_it_is_asked_for(self):
        with mock.patch.object(custody, "copy_max", return_value=4):
            r = self.no(self.release(), "size")
        self.assertEqual(r["max"], 4)
        self.assertIn("(3 MiB)", custody.error_text({"why": "size", "max": 3 << 20}))

    def test_and_before_the_copy(self):
        rid = self.hashed()
        self.ok(self.sign("ana", rid))
        with mock.patch.object(custody, "copy_max", return_value=3 << 20):
            self.desk._req(rid)["detail"]["size"] = 5 << 20
            self.sign("luis", rid)
        self.assertNotIn(unit_of(rid, "copy"), self.bus.started)
        self.assertEqual(self.desk._req(rid)["state"], "failed")
        self.assertIn("(3 MiB)", custody.fail_text(f"size:{3 << 20}"))


class WhatWasShown(_Rooms):
    def ask_for(self, rid, n=1):
        said = []
        with mock.patch.object(custody._Link, "say", lambda _s, d: said.append(d) or True):
            for _ in range(n):
                self.desk._room_said(self.desk.links[rid], {"lease": custody.LEASE})
        return said

    def spent(self):
        return self.desk.answer("custody_list", {}, 1)["spent"].get("opi", [0, 0])[0]

    def test_one_save_and_never_less_than_what_was_shown(self):
        rid, _r, _b = self.opened()
        saved = self.k.saved
        got = self.ask_for(rid, 100)
        self.assertEqual(self.k.saved, saved + 1)
        shown = sum(x["lease"] for x in got)
        self.assertGreaterEqual(shown, 4 * custody.LEASE)
        self.assertEqual(self.spent(), shown)
        kept = self.k.auth["custody"]["spent"]["opi"]["h"][1]
        self.assertGreaterEqual(kept, shown)
        self.assertEqual(len(got), 100 - len(self.desk._asks))              # the rest waits for its turn
        self.desk._kept_at -= custody.KEEP_S
        with mock.patch.object(custody._Link, "say", lambda _s, d: got.append(d) or True):
            self.desk._give_later()
        self.assertEqual(self.k.saved, saved + 2)
        self.assertGreater(len(got), 100 - 90)

    def test_a_cut_gives_nothing_more(self):
        rid, _r, _b = self.opened()
        shown = sum(x["lease"] for x in self.ask_for(rid, 3))
        self.desk = self.new_desk()                                          # nothing was settled
        self.assertGreaterEqual(self.spent(), shown)
        self.assertLessEqual(self.spent(), self.desk.limits()["hour"])

    def test_the_limit_is_the_same(self):
        rid, _r, _b = self.opened()
        with mock.patch.object(custody, "KEEP_S", 0):
            got = self.ask_for(rid, 3 * self.desk.limits()["hour"] // custody.LEASE)
        self.assertEqual(sum(x["lease"] for x in got), self.desk.limits()["hour"])
        self.assertEqual(got[-1]["lease"], 0)

    def test_the_last_room_gives_back_what_nobody_saw(self):
        rid, _r, _b = self.opened()
        shown = sum(x["lease"] for x in self.ask_for(rid, 3))
        self.desk._room_over(rid, "closed")
        self.assertEqual(self.k.auth["custody"]["spent"]["opi"]["h"][1], shown)
        self.assertEqual(self.desk.ahead, {})

    def test_and_so_does_a_gate_that_stops_in_order(self):
        rid, _r, _b = self.opened()
        shown = sum(x["lease"] for x in self.ask_for(rid, 3))
        self.desk.leave(False)
        self.assertEqual(self.k.auth["custody"]["spent"]["opi"]["h"][1], shown)


class Opening(_Rooms):
    def test_its_unit_takes_a_moment(self):
        rid = self.ok(self.open())["id"]
        self.bus.units[unit_of(rid)]["ActiveState"] = "inactive"             # systemd took the job and has not begun it
        self.desk.round()
        self.assertIsNotNone(self.desk._room(rid))
        self.k.clock += custody.STARTING_S + 1
        self.desk.round()
        self.assertIsNone(self.desk._room(rid))

    def test_a_round_before_the_unit_is_there(self):
        real = self.bus.start

        def start(unit, props):
            self.desk.round()
            return real(unit, props)
        with mock.patch.object(self.bus, "start", start):
            rid = self.ok(self.open())["id"]
        self.assertIsNotNone(self.desk._room(rid))

    def test_systemd_is_not_asked_with_the_state_taken(self):
        rid = self.ok(self.open())["id"]
        self.bus.units[unit_of(rid)]["pid"] = 900
        real, taken = self.bus.shell, []
        with mock.patch.object(self.bus, "shell", lambda u: taken.append(self.k.state_lock._is_owned()) or real(u)):
            self.ok(self.join(rid)[0])
        self.assertEqual(taken, [False])

    def test_systemd_waits_more_than_the_room(self):
        props = dict(custodyroom.room_props("ab12cd", self.path, True, "opi"))
        self.assertGreaterEqual(props["TimeoutStopUSec"][1], (custodyroom.END_S + 5) * 1_000_000)


class TheRestOfArx(base.Base):
    def hint(self):
        return os.path.join(self.run_dir, custody.HINT)

    def test_it_knows_even_if_it_could_not_be_closed(self):
        self.ok(self.add())
        os.unlink(self.hint())
        self.book.why = "the kernel does not let it"
        self.new_desk().start()
        self.assertTrue(os.path.exists(self.hint()))

    def test_a_second_folder_is_known_at_once(self):
        other = os.path.join(self.dir, "datos")
        os.makedirs(other)
        gate = mock.Mock(side_effect=lambda *_a, **_k: self.desk.answer("custody_list", {}, 1))
        self.ok(self.add())
        os.utime(self.hint(), ns=(1, 1))
        custody._known["own"] = None                                       # any other process
        with mock.patch.object(selfprotect, "ask_gate", gate):
            self.assertEqual(custody.roots_now(), [self.path])
            self.ok(self.add(path=other))
            custody._known["own"] = None
            self.assertEqual(custody.roots_now(), [self.path, other])
            custody.roots_now()
        self.assertEqual(gate.call_count, 2)

    def test_what_is_remembered_is_of_one_arx(self):
        self.ok(self.add())
        self.assertEqual(custody.roots_now(), [self.path])
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.dir + "/otro"}), \
                mock.patch.object(selfprotect, "SOCK", self.dir + "/otro/gate.sock"):
            self.assertEqual(custody.roots_now(), [])

    def test_a_watched_folder_that_is_deleted(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        os.set_blocking(r, False)
        watch = custody._Watch()
        watch.close()
        watch.fd, watch.dirs = r, {"/a": 1, "/b": 2}
        self.addCleanup(watch.close)
        os.write(w, struct.pack("iIII", 1, 0x100, 0, 16) + b"x.service".ljust(16, b"\0") + struct.pack("iIII", 2, 0x8000, 0, 0))
        watch.drain()
        self.assertEqual(watch.dirs, {"/a": 1})


class TakenOut(_Rooms):
    def test_if_it_could_not_be_opened_it_is_closed_again(self):
        self.book.release = mock.Mock(side_effect=base.Refused("busy"))
        rid = self.ok(self.remove())["id"]
        self.sign("sara", rid)
        self.sign("cus", rid)
        self.assertFalse(self.desk.armed)
        self.assertEqual(self.desk.why, "busy")
        self.assertEqual([r["path"] for r in self.desk.roots()], [self.path])
        del self.book.release
        self.book.log.clear()
        self.desk._next_arm = 0.0
        self.desk.tick()
        self.assertTrue(self.desk.armed)
        self.assertIn("roots", self.book.log)

    def test_one_that_was_moved_is_forgotten_when_it_is_taken_out(self):
        at = self.dir + "/otra"
        self.book.moved = lambda: {1: at}
        self.desk.tick()
        self.assertTrue(custody.covers(at + "/a.c"))
        rid = self.ok(self.remove())["id"]
        self.sign("sara", rid)
        self.sign("cus", rid)
        self.assertEqual(self.desk.roots(), [])
        self.assertFalse(custody.covers(at + "/a.c"))
        self.assertFalse(custody.covers(self.path + "/a.c"))

    def test_a_folder_that_was_moved(self):
        here, at, note = self.path, self.dir + "/otra", "está en otra parte"
        self.book.moved, self.book.notes = lambda: {1: at}, lambda: {1: note}
        self.desk.tick()
        self.desk.tick()
        self.assertEqual([(e["path"], e["why"], e["moved"]) for e in self.k.said("noted")], [(here, note, True)])
        self.assertTrue(custody.covers(at + "/a.c"))
        self.assertTrue(custody.covers(here + "/a.c"))
        r = self.desk.answer("custody_list", {}, 1)
        self.assertEqual((r["roots"][0]["moved"], r["roots"][0]["note"]), (at, note))
        self.assertTrue(any(note in x for x in custody_cli.status_lines(r)))
        custody._known.update(own=None, at=float("-inf"))
        with mock.patch.object(selfprotect, "ask_gate", return_value=r):
            self.assertEqual(custody.roots_now(), [here, at])
        for op, act, more in (("custody_open", custody.action("work", here), {"path": here}),
                              ("custody_ask", custody.action("release", here + "/a.c", "para el cliente"),
                               {"path": here + "/a.c", "reason": "para el cliente"})):
            with self.subTest(op):
                self.assertIn(at, self.no(self.ask("opi", op, "window", act, **more), "unarmed")["detail"])
        file = at + "/a.c"
        for who, op, perm, act, more in (
                ("opi", "custody_open", "window", custody.action("work", at), {"path": at}),
                ("opi", "custody_ask", "window", custody.action("release", file, "para el cliente"),
                 {"path": file, "reason": "para el cliente"}),
                ("ana", "custody_remove", "configure", custody.action("remove", at), {"path": at})):
            with self.subTest(op, at=at):
                r = self.no(self.ask(who, op, perm, act, **more), "strayed")
                self.assertEqual((r["path"], r["detail"]), (here, at))
                self.assertIn(here, custody.error_text(r))
                self.assertIn(at, custody.error_text(r))
        os.makedirs(at + "/dentro")
        for path in (at, at + "/dentro"):
            with self.subTest("add", path=path):
                self.assertEqual(self.no(self.add(path=path), "already")["path"], at)
        del self.book.moved
        self.book.absent = lambda: {1: "no está"}
        self.assertEqual(self.desk._out(self.desk.roots()[0]), "no está")
        self.book.absent = lambda: {}
        self.book.moved = self.book.notes = lambda: {}
        self.desk.tick()
        self.desk.tick()
        self.assertEqual([e["path"] for e in self.k.said("back")], [here])
        self.assertFalse(custody.covers(at + "/a.c"))

    def test_a_folder_that_the_server_needs(self):
        self.book.moved, self.book.notes = lambda: {}, lambda: {1: "la necesita"}
        self.desk.tick()
        got = custody.event_findings({"action": "custody_noted", **self.k.said("noted")[0]})
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertIsNone(self.desk._out(self.desk.roots()[0]))

    def test_what_no_gate_governs_is_said(self):
        self.assertEqual(self.desk.answer("custody_list", {}, 1)["orphaned"], [])
        gone = self.dir + "/antes"
        self.no(self.ask("ana", "custody_remove", "configure", custody.action("remove", gone), path=gone), "not_in")
        self.book.orphaned = lambda: ["/sys/fs/bpf/arx-sec-1"]
        r = self.desk.answer("custody_list", {}, 1)
        self.assertEqual(r["orphaned"], ["/sys/fs/bpf/arx-sec-1"])
        for said in (r, {**r, "roots": []}):
            self.assertEqual(sum("reinicie el servidor" in x for x in custody_cli.status_lines(said)), 1)
        r = self.no(self.ask("ana", "custody_remove", "configure", custody.action("remove", gone), path=gone), "orphaned")
        self.assertIn("reinicie el servidor", custody.error_text(r))


class Texts(unittest.TestCase):
    def test_too_many_requests(self):
        t = custody.hold_text({"why": "custody", "detail": "full"})
        self.assertIn("demasiadas peticiones", t)
        self.assertNotEqual(t, custody.hold_text({"why": "custody", "detail": "account"}))

    def test_an_account_that_was_removed(self):
        f = custody.event_findings({"action": "custody_signer", "account": "luis", "change": ["removed"], "at": 1})[0]
        self.assertIn("se quitó la cuenta luis", str(f))
        self.assertNotIn("72", str(f))


class Commands(unittest.TestCase):
    Q = {"id": "ab12cd", "kind": "remove", "by": "ana", "state": "waiting", "left": 60, "signs": [], "sha": "f" * 64, "wall": 1,
         "detail": {"path": "/srv/a"}}

    def run_it(self, argv_fn, args, asks, grant=None):
        asks, out = iter(asks), io.StringIO()
        out.isatty = lambda: True
        with mock.patch.object(sys, "stdin", out), mock.patch.object(custody_cli, "_ask", lambda *_a, **_k: next(asks)), \
                mock.patch.object(custody_cli, "_pass", side_effect=grant or (lambda *_a: {"grant": "x"})), \
                contextlib.redirect_stdout(out):
            rc = argv_fn(args)
        return rc, " ".join(out.getvalue().split())

    def test_sign_while_the_fingerprint_is_calculated(self):
        args = mock.Mock(id="ab12cd", action="approve", custody_cmd="approve", yes=True)
        q = {**self.Q, "kind": "release", "state": "hashing", "detail": {"path": "/srv/a/b", "reason": "x" * 9}}
        rc, out = self.run_it(custody_cli._sign, args, [{"ok": True, "req": q}])
        self.assertEqual(rc, 1)
        self.assertIn("repite esto en un momento", out)

    def test_sign_that_takes_long(self):
        args = mock.Mock(id="ab12cd", action="approve", custody_cmd="approve", yes=True)
        for state, code in (("done", 0), ("waiting", 1)):
            rc, out = self.run_it(custody_cli._sign, args, [{"ok": True, "req": self.Q}, None,
                                                            {"ok": True, "req": {**self.Q, "state": state}}])
            self.assertEqual(rc, code, out)
            self.assertIn("Así está ahora la petición", out)
            self.assertNotIn("no responde", out)

    def test_work_says_its_own_errors(self):
        roots = {"ok": True, "roots": [{"id": 1, "path": "/srv/a"}]}
        with self.assertRaises(PermissionError):
            self.run_it(custody_cli._work, mock.Mock(path="/srv/a"), [roots], PermissionError(13, "x"))
        rc, out = self.run_it(custody_cli._work, mock.Mock(path="/srv/a"), [roots], KeyboardInterrupt())
        self.assertEqual((rc, out), (130, ""))

    def test_add_says_what_changes_on_that_disk(self):
        with open(custody_cli.__file__, encoding="utf-8") as f:
            src = re.sub(r'"\s+"', "", f.read())
        self.assertIn("a tool that reads files by their path, not by their number as xfsdump does.",
                      src[src.index("def _add("):src.index("_pass(\"configure\"")])


class AccountsThatSign(hooks._Custody):
    def held(self):
        gate = {"ok": True, "roots": [{"id": 1, "path": self.folder, "roles": [], "accounts": ["ana"]}]}
        return mock.patch.multiple(custody, roots_now=lambda: [self.folder]), mock.patch.object(
            selfprotect, "ask_gate", side_effect=lambda req, *_a, **_k: gate if req["op"] == "custody_list" else self.ask(req))

    def test_what_is_left_short(self):
        photos = accounts.load()["accounts"]
        self.assertEqual(custody.left_short(photos), [])
        a, b = self.held()
        with a, b:
            got = custody.left_short({"ana": photos["ana"]})
        self.assertEqual(len(got), 1)
        self.assertIn(self.folder, got[0])

    def test_said_when_the_mark_or_the_account_goes(self):
        self.start()
        self.login("mperez", KEY, "accounts", "account custodian")
        self.assertTrue(accounts.set_custodian("mperez", "luis", True)[0])
        for act, do in (("account custodian", lambda: accounts.set_custodian("mperez", "luis", False)),
                        ("account remove", lambda: accounts.remove("mperez", "luis"))):
            self.login("mperez", KEY, "accounts", act)
            with mock.patch.object(custody, "left_short", return_value=["En X: faltan firmas"]):
                ok, msg = do()
            self.assertTrue(ok, msg)
            self.assertIn("\n⚠ En X: faltan firmas", msg)

    def test_an_account_that_is_not_active_yet(self):
        self.start()
        self.login("mperez", KEY, "accounts", "account custodian")
        d = accounts.load()
        d["accounts"]["luis"]["status"] = "pending"
        with mock.patch.object(accounts, "load", return_value=d), mock.patch.object(accounts, "_save"):
            ok, msg = accounts.set_custodian("mperez", "luis", True)
        self.assertTrue(ok, msg)
        self.assertIn("después de que esa cuenta esté activa", msg)

    def test_the_clock_is_kept_while_somebody_waits_to_sign(self):
        saved = lambda: config.read_json(config.state_dir() / accounts.GATE_STATE, {})["clock"]["o"]  # noqa: E731
        self.start()

        def hour():
            self.now += 7200
            self.k._saved_at = self.k.__dict__.get("_saved_at", 0) - selfprotect.CLOCK_SAVE_S - 1
            self.k.watch_auth_file()
            return saved()
        self.k._persist_auth()
        first = saved()
        hour()
        self.assertEqual(hour(), first)                                    # nothing in custody, nothing written
        self.close_it()
        self.now -= custody.MATURE_S - 3600
        self.k._persist_auth()
        self.assertTrue(self.k.desk.waiting())
        first = saved()
        self.assertGreater(hour(), first)
        self.now += custody.MATURE_S
        self.assertFalse(self.k.desk.waiting())


if __name__ == "__main__":
    unittest.main()
