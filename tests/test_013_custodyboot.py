"""Custody from the start of the server: the list that the gate leaves, the unit that closes it before the services, and what
the gate does with what it finds closed."""
from __future__ import annotations

import contextlib
import fnmatch
import gc
import io
import json
import os
import queue
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, i18n, sdbus  # noqa: E402
from arx.modules import bpflsm as b, custody, custodyboot as boot, custodybook as cb, custodyready, earlyunits, pkgdb  # noqa: E402
from arx.modules import tpmlock  # noqa: E402
from test_013_custodybook import ONE, TWO, WithKernel  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
NAME = cb.name_of(UUID)
KEY = (100, NAME, 7, 1)


class TheList(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name})
        p.start()
        self.addCleanup(p.stop)
        self.path = os.path.join(tmp.name, boot.LIST)

    def write(self, **changes):
        d = {"v": 1, "roots": [list(ONE)], "keys": [list(KEY)], **changes}
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f)
        os.chmod(self.path, 0o600)

    def test_it_comes_back_as_it_was_saved(self):
        boot.save([ONE, TWO], [KEY, (0, NAME, 9, 0)])
        self.assertEqual(boot.load(), ([ONE, TWO], [(0, NAME, 9, 0), KEY]))
        self.assertEqual(os.stat(self.path).st_mode & 0o077, 0)
        boot.forget()
        boot.forget()
        self.assertRaises(FileNotFoundError, boot.load)

    def test_a_key_of_a_folder_that_is_not_in_the_list_is_left_out(self):
        self.write(keys=[list(KEY), [5, NAME, 1, 2]])
        self.assertEqual(boot.load()[1], [KEY])

    def test_with_too_many_keys_the_folders_and_their_disks_go_first(self):
        rows = [ONE, *(ONE._replace(id=i, ino=5000 + i, path=f"/srv/{i}") for i in range(2, 5))]
        own = [(r.ino, NAME, 7, r.id) for r in rows]
        below = [(n, NAME, g, r.id) for r in rows for n in (2, 3) for g in range(300)]
        around = [(4, NAME, g, 0) for g in range(900)]
        self.write(roots=[list(r) for r in rows], keys=[list(k) for k in sorted([*own, *below, *around, (0, NAME, 0, 0)])])
        got = boot.load()[1]
        self.assertEqual(len(got), cb.MAX_ROOTS * 4)
        self.assertEqual(set(got[:5]), {*own, (0, NAME, 0, 0)})
        self.assertFalse(set(got) & set(around))
        self.assertEqual({sum(k[3] == r.id for k in got) for r in rows}, {255, 256})          # the same for each one

    def test_what_is_not_a_list_of_the_gate_is_refused(self):
        row = list(ONE)
        for changes in ({"v": 2}, {"roots": []}, {"roots": None}, {"keys": None}, {"roots": [row, row]}, {"roots": [row[:5]]},
                        {"roots": [[0, *row[1:]]]}, {"roots": [[True, *row[1:]]]}, {"roots": [[*row[:3], "/", *row[4:]]]},
                        {"roots": [[*row[:3], "srv/a", *row[4:]]]}, {"roots": [[*row[:3], "/srv/../a", *row[4:]]]},
                        {"roots": [[*row[:4], 1, row[5]]]}, {"roots": [[*row[:5], 7]]}, {"roots": [[1, -1, *row[2:]]]},
                        {"keys": [[100, 5, 7, 1]]}, {"keys": [[100, NAME, 7]]}, {"keys": [[100, NAME, 7, cb.TMP_BIT]]},
                        {"roots": [[i + 1, *row[1:]] for i in range(cb.MAX_ROOTS + 1)]}):
            with self.subTest(str(changes)[:80]):
                self.write(**changes)
                self.assertRaises(ValueError, boot.load)

    def test_a_file_that_others_can_write_or_that_is_a_link_is_refused(self):
        self.write()
        os.chmod(self.path, 0o620)
        self.assertRaises(ValueError, boot.load)
        os.chmod(self.path, 0o600)
        os.rename(self.path, self.path + ".x")
        os.symlink(self.path + ".x", self.path)
        self.assertRaises(OSError, boot.load)


class BothUnits(unittest.TestCase):
    """What arx-early-custody and arx-tpm-lock have in common."""

    def test_they_wait_for_the_local_disks_and_for_nothing_else(self):
        for text in (boot.unit_text("/usr/bin/arx"), tpmlock.unit_text("/usr/bin/arx")):
            self.assertEqual(re.findall(r"^After=(.*)$", text, re.M), ["local-fs.target"])

    def test_they_run_once_in_each_start(self):
        for text in (boot.unit_text("/usr/bin/arx"), tpmlock.unit_text("/usr/bin/arx")):
            self.assertIn("\nRemainAfterExit=yes\n", text)
            self.assertIn("\nConflicts=shutdown.target\n", text)
            self.assertIn("shutdown.target", re.search(r"^Before=(.*)$", text, re.M).group(1).split())

    def test_who_takes_them_away_stops_them_first(self):
        top = os.path.join(os.path.dirname(__file__), "..")
        for name in ("packaging/pkg-stop.sh", "packaging/build-deb.sh", "packaging/build-rpm.sh"):
            with open(os.path.join(top, name), encoding="utf-8") as f:
                self.assertEqual(re.findall(r"systemctl (.*?)arx-tpm-lock\.service arx-early-custody\.service", f.read()),
                                 ["disable --now "], name)


class TheUnit(unittest.TestCase):
    def fields(self, name):
        return [v for line in boot.unit_text("/usr/bin/arx").split("\n") for k, _s, v in [line.partition("=")] if k == name]

    def test_it_is_between_the_disks_and_the_services(self):
        self.assertLessEqual({"sysinit.target", "arx-gate.service"}, set(self.fields("Before")[0].split()))
        self.assertEqual(self.fields("DefaultDependencies"), ["no"])
        self.assertEqual(self.fields("WantedBy"), ["sysinit.target"])

    def test_the_start_of_the_server_does_not_depend_on_it(self):
        text = boot.unit_text("/usr/bin/arx")
        self.assertIsNone(re.search(r"^(Requires|RequiredBy|BindsTo|OnFailure|Restart)\w*=", text, re.M))
        self.assertLessEqual(int(self.fields("TimeoutStartSec")[0]), 10)

    def test_without_anything_in_custody_it_does_not_run(self):
        self.assertIn("/var/lib/arx/" + boot.LIST, self.fields("ConditionPathExists"))
        self.assertIn(boot.LOADED_ONLY, self.fields("ConditionPathExists"))

    def test_the_gate_starts_after_it_and_does_not_need_it(self):
        from arx.modules import gate
        text = gate.unit_text("/usr/bin/arx")
        self.assertIsNone(re.search(rf"^(Requires|BindsTo)=.*{re.escape(boot.UNIT)}", text, re.M))


class WhatTheUnitDoes(unittest.TestCase):
    def setUp(self):
        self.sets, self.early, self.closed = [], None, []
        fd, self.there = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.unlink, self.there)
        for obj, name, value in ((b, "secret_sets", lambda: self.sets), (b, "early_custody", lambda: self.early),
                                 (boot, "LOADED_ONLY", self.there), (boot, "load", lambda: ([ONE, TWO], [KEY])),
                                 (boot, "close", self.close)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

        self.addCleanup(i18n.set_lang, None)
        self.addCleanup(gc.enable)

    def close(self, roots, named):
        self.closed.append((roots, named))
        return {2: "no está"}

    def run_unit(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(boot.run_unit(), 0)
        return out.getvalue(), err.getvalue()

    def test_it_closes_the_list_and_says_nothing(self):
        self.assertEqual(self.run_unit(), ("", ""))
        self.assertEqual(self.closed, [([ONE, TWO], [KEY])])

    def test_nothing_when_a_gate_is_or_was_here(self):
        self.sets = ["/x"]
        self.run_unit()
        self.sets, self.early = [], "/y"
        self.run_unit()
        self.assertEqual(self.closed, [])

    def test_whatever_fails_the_server_goes_on(self):
        for e in (OSError(1, "x"), ValueError("custody list"), RuntimeError(""), KeyError("a")):
            with mock.patch.object(boot, "load", mock.Mock(side_effect=e)):
                self.assertIn("gate", self.run_unit()[1])
        with mock.patch.object(boot, "LOADED_ONLY", self.there + ".no"):
            self.run_unit()
        self.assertEqual(self.closed, [])


class HowFastItStarts(unittest.TestCase):
    """The package has no bytecode: each module that the unit imports is compiled when the server starts."""

    def test_it_does_not_import_the_large_modules_of_the_gate(self):
        code = ("import sys; from arx.modules import custodyboot, custodybook\n"
                "print(*sorted(m for m in sys.modules if m.startswith('arx.')))")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=True,
                             env={**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")})
        there = set(out.stdout.split())
        self.assertIn("arx.modules.custodybook", there)
        self.assertEqual(there & {"arx.modules." + m for m in ("selfprotect", "kshield", "custody", "gate", "service")} |
                         there & {"arx.cli", "arx.locale_es"}, set())


class TheLanguageWithoutTheGate(unittest.TestCase):
    def setUp(self):
        self.addCleanup(i18n.set_lang, None)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config = os.path.join(tmp.name, "config.json")
        env = {k: v for k, v in os.environ.items() if k not in ("ARX_LANG", "LC_ALL", "LANG")}
        p = mock.patch.dict(os.environ, {**env, "ARX_CONFIG_DIR": tmp.name}, clear=True)
        p.start()
        self.addCleanup(p.stop)

    def lang(self, text=None, **env):
        if text is not None:
            with open(self.config, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        with mock.patch.dict(os.environ, env):
            i18n.set_from_disk()
            return i18n.lang()

    def test_the_configuration_the_environment_and_english(self):
        self.assertEqual(self.lang(), "en")
        self.assertEqual(self.lang(LANG="es_ES.UTF-8"), "es")
        self.assertEqual(self.lang('{"lang": "es"}'), "es")
        self.assertEqual(self.lang(LANG="en_US.UTF-8"), "es")
        self.assertEqual(self.lang(ARX_LANG="en"), "en")

    def test_a_configuration_that_cannot_be_read_does_not_stop_it(self):
        self.assertEqual(self.lang("{", LANG="C"), "en")
        with mock.patch.object(config, "load_config_disk", side_effect=SystemExit(1)):
            self.assertEqual(self.lang(LANG="es_ES.UTF-8"), "es")


class TheDiskThatIsMountedWhenLookedAt(unittest.TestCase):
    def test_only_what_is_under_an_automatic_mount_that_has_not_happened(self):
        with tempfile.NamedTemporaryFile("w", suffix="mi", newline="\n") as f:
            f.write("1 0 8:1 / / rw - ext4 /dev/a rw\n"
                    "2 1 0:40 / /srv/far rw shared:1 - autofs systemd-1 rw\n"
                    "3 1 0:41 / /srv/a\\040b rw - autofs systemd-1 rw\n"
                    "4 2 8:2 / /srv/near rw - autofs systemd-1 rw\n"
                    "5 4 8:3 / /srv/near rw - xfs /dev/b rw\n")
            f.flush()
            for path, want in (("/srv/far/x", True), ("/srv/far", True), ("/srv/farther", False), ("/srv/a b/x", True),
                               ("/srv/near/x", False), ("/srv/p", False)):
                self.assertIs(boot.waits_for_its_disk(path, f.name), want, path)


class FromTheStartToTheGate(WithKernel):
    """With the book of the gate and the kernel of test_013_custodybook."""

    def setUp(self):
        super().setUp()
        self.disk = {5: UUID}
        self.early = os.path.join(self.dir, "early")
        self.patch(b, "EARLY_CUSTODY", self.early)
        self.patch(b, "secret_sets", lambda: [os.path.join(self.dir, n) for n in sorted(os.listdir(self.dir)) if n != "early"])
        self.patch(b, "early_custody", lambda: self.early if os.path.isdir(self.early) else None)
        self.patch(b, "drop_early_custody", lambda: self._discard(self.early) if os.path.isdir(self.early) else None)
        self.patch(boot, "waits_for_its_disk", lambda p: False)

    def names(self, book):
        return {cb.ROOT_KEY.unpack(k): v for k, v in book._all_keys().items() if cb.ROOT_KEY.unpack(k)[1] & cb.NAME_BIT}

    def test_what_was_closed_is_the_gates_and_there_is_one_set(self):
        self.assertEqual(boot.close([ONE], []), {})
        self.assertTrue(self.pins(self.early))
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        book.set_roots([ONE])
        self.assertTrue(book.active())
        self.assertFalse(os.path.exists(self.early))
        self.assertTrue(self.pins(os.path.join(self.dir, "arx-sec-1")))

    def test_a_disk_that_is_not_here_yet_is_closed_by_its_name(self):
        self.gone.add("/srv/a")
        self.assertEqual(list(boot.close([ONE._replace(fs=UUID)], [KEY])), [1])
        self.assertTrue(self.pins(self.early))
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        book.recall([KEY])
        book.set_roots([ONE._replace(fs=UUID)])
        self.assertIn((100, NAME, 7), self.names(book))

    def let_go(self, fn):
        """What each map had when the programs were taken away."""
        left, drop = [], b.drop_early_custody
        with mock.patch.object(b, "drop_early_custody", lambda: (left.append(self.folders()), drop())):
            fn()
        return left

    def folders(self):
        fd = b.obj_get(os.path.join(self.early, cb.PIN_MAP + "roots"))
        try:
            return len(list(b.map_items(fd, cb.ROOT_KEY.size, 4, cb.MAPS["roots"][3], whole=True)))
        finally:
            b.close_fds([fd])

    def test_what_nobody_wants_closed_is_open_before_its_programs_go(self):
        boot.close([ONE, TWO], [KEY])
        self.assertGreater(self.folders(), 0)
        self.assertEqual(self.let_go(cb.let_early_go), [0])
        self.assertFalse(os.path.exists(self.early))

    def test_it_goes_also_when_its_map_cannot_be_opened(self):
        boot.close([ONE], [])
        with mock.patch.object(b, "obj_get", side_effect=OSError(1, "no")):
            cb.let_early_go()
        self.assertFalse(os.path.exists(self.early))
        cb.let_early_go()                      # and without it, nothing

    def test_the_gate_opens_the_folders_before_it_takes_its_programs_away(self):
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        book.set_roots([ONE, TWO])
        left, drop = [], book._drop
        fd = b.obj_get(os.path.join(self.dir, "arx-sec-1", cb.PIN_MAP + "roots"))
        self.assertTrue(list(b.map_items(fd, cb.ROOT_KEY.size, 4, cb.MAPS["roots"][3], whole=True)))

        def look(*a, **k):
            left.append(len(list(b.map_items(fd, cb.ROOT_KEY.size, 4, cb.MAPS["roots"][3], whole=True))))
            return drop(*a, **k)
        with mock.patch.object(book, "_drop", look):
            book.release()
        self.assertEqual(left[0], 0)

    def test_with_nothing_to_close_nothing_is_left(self):
        self.k.fail["load"] = OSError(1, "no")
        with self.assertRaises(OSError):
            boot.close([ONE], [])
        self.assertFalse(os.path.exists(self.early))

    def test_each_folder_goes_in_with_the_name_of_its_disk(self):
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        book.set_roots([ONE, TWO])
        self.assertEqual(self.names(book)[100, NAME, 7], 1)
        self.assertEqual(self.names(book)[101, NAME, 7], 2)
        self.assertEqual({k[:3] for k in book.named()}, set(self.names(book)))
        self.assertTrue(all(not cb.ROOT_KEY.unpack(k)[1] & cb.NAME_BIT for k in book._keys()))
        book.set_roots([TWO])
        self.assertNotIn(1, self.names(book).values())
        self.assertIn(2, self.names(book).values())

    def test_a_disk_without_a_uuid_has_only_its_number(self):
        self.disk = {}
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        book.set_roots([ONE])
        self.assertEqual(self.names(book), {})
        self.assertEqual(book.named(), ())

    def test_only_keys_with_a_name_are_recalled(self):
        book = cb.Book(self.keeper(self.set("arx-sec-1")))
        for bad in ((100, 5, 7, 1), (100, NAME, 7, cb.TMP_BIT)):
            self.assertRaises(ValueError, book.recall, [bad])


class TheNameOfADisk(unittest.TestCase):
    def test_it_is_never_a_number_and_needs_a_whole_uuid(self):
        self.assertTrue(NAME & cb.NAME_BIT)
        self.assertEqual(cb.name_of(UUID.upper()), NAME)
        for bad in ("", "disco-5", "1234-ABCD", "0" * 32, UUID[:-1]):
            self.assertIsNone(cb.name_of(bad), bad)


class Book:
    def __init__(self):
        self.names, self.told, self.released = (KEY,), None, 0

    def named(self):
        return self.names

    def recall(self, keys):
        self.told = keys

    def release(self):
        self.released += 1


class TheGateKeepsTheList(unittest.TestCase):
    """The parts of custody.Desk that look after the list, on their own."""

    def setUp(self):
        TheList.setUp(self)
        self.early = None
        for obj, name, value in ((b, "early_custody", lambda: self.early), (b, "drop_early_custody", self.drop)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = c = custody.Desk.__new__(custody.Desk)
        c.k = types.SimpleNamespace(cfg={}, auth_seal=None)
        c.lock, c.armed, c._book, c._listed, c._recalled, c._first = threading.RLock(), True, Book(), None, False, None
        c._first_due, c._first_wait, c._first_said = 0.0, custody.FIRST_AGAIN_S, False
        self.rows = [{"id": 1, "path": "/srv/a", "dev": 5, "ino": 100, "dir": True, "fs": UUID}]
        self.state, self.notes = {}, []
        c.active, c.roots, c.trusted = lambda: bool(self.rows), lambda: self.rows, lambda: True
        c.st, c._save = lambda: self.state, lambda: None
        c._note = lambda what, **k: self.notes.append((what, k))
        c.book = lambda: c._book

    def drop(self):
        self.early = None

    def test_it_is_written_once_and_again_when_something_changes(self):
        with mock.patch.object(custody, "_root_of", lambda r: ONE), mock.patch.object(boot, "save", wraps=boot.save) as save:
            self.c._boot_list()
            self.c._boot_list()
            self.assertEqual(save.call_count, 1)
            self.assertEqual(boot.load(), ([ONE], [KEY]))
            self.c._book.names = ()
            self.c._boot_list()
            os.unlink(self.path)
            self.c._boot_list()
            self.assertEqual(save.call_count, 3)

    def test_it_goes_away_with_the_last_folder_and_with_the_protection(self):
        for rows, cfg in (([], {}), (self.rows, {"protect": {"enabled": False}}), (self.rows, {"gate": {"mode": "off"}})):
            self.rows, self.c.k.cfg, self.c._listed = rows, cfg, None
            boot.save([ONE], [])
            self.c._boot_list()
            self.assertFalse(os.path.exists(self.path), (rows, cfg))

    def test_it_stays_while_the_record_cannot_be_trusted_or_it_cannot_be_closed(self):
        boot.save([ONE], [])
        self.rows, self.c.k.auth_seal = [], "gone"
        self.c._boot_list()
        self.c.trusted, self.c.k.auth_seal = lambda: False, None
        self.c._boot_list()
        self.rows, self.c.armed = [{}], False
        self.c._boot_list()
        self.assertTrue(os.path.exists(self.path))

    def test_what_has_no_owner_is_let_go(self):
        self.early = "/x"
        self.c._boot_left()
        self.assertEqual(self.early, "/x")                     # it is the gate's, that takes it
        self.c.k.cfg = {"protect": {"enabled": False}}
        self.c.k.auth_seal = "forged"
        self.c._boot_left()
        self.assertEqual(self.early, "/x")
        self.c.k.auth_seal = None
        self.c._boot_left()
        self.assertIsNone(self.early)

    def test_the_names_of_the_last_list_are_told_once(self):
        boot.save([ONE, TWO], [KEY, (101, NAME, 7, 2), (0, NAME, 7, 0)])
        self.c._boot_names()
        self.assertEqual(self.c._book.told, [(0, NAME, 7, 0), KEY])
        self.c._book.told = None
        self.c._boot_names()
        self.assertIsNone(self.c._book.told)

    def first(self, units, unsure=()):
        with mock.patch.object(boot, "ran_before", lambda: (units, list(unsure))), \
                mock.patch.object(custody.threading, "Thread", Now):
            self.c._look_first()
        self.c._first = None

    def test_what_ran_before_is_said_once(self):
        self.state["readers"] = [{"unit": "copia.service"}]
        self.first([])
        self.assertEqual(self.notes, [])
        self.first(["copia.service", "raro.service"])
        self.first(["raro.service"])
        self.assertEqual(self.notes, [("first", {"units": ["raro.service"]})])

    def test_what_could_not_be_checked_is_looked_at_later(self):
        self.c._first_due, self.c._first_wait, self.c._first_said = 0.0, custody.FIRST_AGAIN_S, False
        self.first(["raro.service"], ["ssh.service"])
        self.assertEqual(self.notes, [("first", {"units": ["raro.service"]})])
        self.assertGreater(self.c._first_due, time.monotonic())
        self.c._first_due = 0.0
        self.first(["raro.service"])
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(self.c._first_due, 0.0)              # everything is known: nothing else to ask

    def test_if_systemd_does_not_answer_it_is_asked_again(self):
        clock, waits, said = [1000.0], [], []
        c = self.c
        c._stopping, c._ticks, c._looked, c._next_arm, c.absent, c.moved, c.noted = False, 1, None, 0.0, {}, {}, {}
        for name in ("look", "_keep_deep", "_boot_list", "_run", "_expire", "_negations"):
            setattr(c, name, lambda *_a: None)
        c._stands = lambda: True
        c._book.poll, c._book.look = lambda: [], lambda: ({}, {}, {})
        asked = []
        with mock.patch.object(boot, "ran_before", lambda: asked.append(clock[0])), \
                mock.patch.object(custody.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(custody.threading, "Thread", Now), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            for _ in range(12):
                c.tick()
                waits.append(c._first_due - clock[0])
                said.append(err.getvalue().count("▸ custod"))
                clock[0] = c._first_due - 1
                c.tick()                                      # not yet
                clock[0] = c._first_due
        self.assertEqual(waits, [30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600, 3600, 3600])
        self.assertEqual(len(asked), 12)
        self.assertEqual(said, [0] * 7 + [1] * 5)             # once, and not as an incident
        self.assertEqual(self.notes, [])

    def test_with_nowhere_to_write_it_is_asked_again_too(self):
        c = self.c
        c._first, c._first_wait, c._first_said = object(), custody.FIRST_SLOW_S, False
        with mock.patch("builtins.print", side_effect=BrokenPipeError):
            c._ask_later()
        self.assertIsNone(c._first)
        self.assertTrue(c._first_said)


class Now:
    """A thread that does its work when it is started."""

    def __init__(self, target, **_k):
        self.start = target


SYSINIT = "sysinit.target"
START = {boot.UNIT: {"ActiveEnterTimestampMonotonic": 100}, SYSINIT: {"ActiveEnterTimestampMonotonic": 200}}


class Pid1:
    """systemd at the other end of its private socket, with `units` as {name: properties}."""

    def __init__(self, units):
        self.units = {sdbus.unit_path(u): (u, p) for u, p in units.items()}
        self.asked, self.longest = [], 0

    @contextlib.contextmanager
    def session(self, _path, _deadline):
        ours, theirs = socket.socketpair()
        at = threading.Thread(target=self.serve, args=(theirs,), daemon=True)
        at.start()
        serial = iter(range(1, 1 << 30))
        with ours:
            yield ours, lambda: next(serial)
        at.join(5)

    def serve(self, s):
        answers = queue.SimpleQueue()                         # systemd goes on reading while its answers wait to be read
        at = threading.Thread(target=self.send, args=(s, answers), daemon=True)
        at.start()
        with s:
            with contextlib.suppress(OSError, sdbus.Error):
                self.read(s, answers)
            answers.put(b"")
            at.join(5)

    @staticmethod
    def send(s, answers):
        with contextlib.suppress(OSError):
            while one := answers.get():
                s.sendall(one)

    def read(self, s, answers):
        while True:
            head = sdbus._recv_exact(s, 16, time.monotonic() + 5)
            size, serial, fields = struct.unpack_from("<III", head, 4)
            r = sdbus._Reader(head + sdbus._recv_exact(s, fields + (-fields) % 8 + size, time.monotonic() + 5), 12)
            fields = dict(r.read("a(yv)"))
            r.align(8)
            answers.put(self.answer(serial, fields, r))

    def answer(self, serial, fields, args):
        name, props = self.units.get(fields[1], ("", {}))
        member, sig, what = fields[3], "v", None
        self.asked.append(member)
        if member == "ListUnitsByPatterns":
            _states, patterns = args.read("as"), args.read("as")
            sig = "a(ssssssouso)"
            what = [(u, u, "loaded", "", "", "", at, 0, "", "/") for at, (u, _p) in self.units.items()
                    if any(fnmatch.fnmatch(u, p) for p in patterns)]
        elif member == "GetAll":
            sig, what = "a{sv}", [(k, self.kind(v)) for k, v in props.items()]
        else:
            args.read("s")
            prop = args.read("s")
            blank = [] if prop in ("After", "WantedBy", "RequiredBy") else "" if prop == "FragmentPath" else 0
            what = self.kind(props.get(prop, blank))
        out, h = sdbus._Writer(), sdbus._Writer()
        out.write(sig, what)
        h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(out.b), 99)
        h.write("a(yv)", [(5, ("u", serial)), (8, ("g", sig))])
        h.align(8)
        self.longest = max(self.longest, len(out.b))
        return bytes(h.b) + bytes(out.b)

    @staticmethod
    def kind(v):
        return ("t" if isinstance(v, int) else "as" if isinstance(v, list) else "s"), v


def unit(began, **props):
    return {"InactiveExitTimestampMonotonic": began, "FragmentPath": "/etc/systemd/system/x.service", **props}


class WhatRanBefore(unittest.TestCase):
    def look(self, units, start=START, owners=None):
        self.pid1 = Pid1({**start, **units})
        with mock.patch.object(sdbus, "_session", self.pid1.session), \
                mock.patch.object(pkgdb, "owners", owners or (lambda paths, once=False: dict.fromkeys(paths))), \
                mock.patch.object(earlyunits, "RETRY_WAITS", ()):
            got = boot.ran_before()
        self.unsure = got and got[1]
        return got and got[0]

    def test_only_what_began_before_the_closing(self):
        self.assertEqual(self.look({"antes.service": unit(50), "despues.service": unit(150), "nunca.service": unit(0),
                                    "servicio.service": unit(300), "antes.socket": unit(99), "disco.device": unit(5),
                                    tpmlock.UNIT: unit(60)}), ["antes.service", "antes.socket"])

    def test_what_already_waits_for_the_closing_is_not_said(self):
        self.assertEqual(self.look({"ya.service": unit(50, After=["local-fs.target", boot.UNIT]),
                                    "no.service": unit(50, After=["local-fs.target"])}), ["no.service"])

    def test_what_has_run_again_since_may_have_run_before_as_well(self):
        self.assertEqual(self.look({"otra.service": unit(900, WantedBy=[SYSINIT]),
                                    "exige.service": unit(900, RequiredBy=["local-fs.target"]),
                                    "espera.service": unit(900, WantedBy=[SYSINIT], After=[boot.UNIT]),
                                    "despues.service": unit(900, WantedBy=[SYSINIT], After=[SYSINIT]),
                                    "normal.service": unit(900, WantedBy=["multi-user.target"])}),
                         ["exige.service", "otra.service"])

    def test_the_disks_that_systemd_only_saw_are_not_said(self):
        for name in (r"dev-disk-by\x2duuid-0a1b\x2d2c3d.swap", r"run-credentials-systemd\x2djournald.service.mount", "-.mount",
                     "run-user-501.mount"):
            self.assertEqual(self.look({name: unit(50, FragmentPath="")}), [], name)
            self.assertEqual(self.look({name: unit(50)}), [name])                         # with a file, as before
            self.assertEqual(self.look({name: unit(900, FragmentPath="", WantedBy=[SYSINIT])}), [], name)
        self.assertEqual(self.look({"solo.service": unit(50, FragmentPath=""), "solo.socket": unit(50, FragmentPath="")}),
                         ["solo.service", "solo.socket"])

    def test_with_thousands_of_units_it_asks_in_parts(self):
        many = {f"var-lib-pods-{n:0200d}.mount": unit(300, FragmentPath="") for n in range(4000)}
        with mock.patch.object(sdbus, "ask", side_effect=sdbus.ask) as ask, \
                mock.patch.object(sdbus, "DEADLINE_S", 60), mock.patch.object(sdbus, "TIMEOUT_S", 20):
            got = self.look({**many, "antes.service": unit(50)})
        self.assertEqual(got, ["antes.service"])
        self.assertLessEqual(max(len(c.args[0]) for c in ask.call_args_list), 3 * boot.ASK_UNITS)
        self.assertGreater(self.pid1.longest, sdbus.REPLY_MAX)                # the list is larger than any other reply may be

    def test_nothing_if_it_did_not_close_on_the_way_to_the_services(self):
        early = {"antes.service": unit(50)}
        for ours in ({}, {"ActiveEnterTimestampMonotonic": 300},                                 # not run; later than them
                     {"ActiveEnterTimestampMonotonic": 100, "InactiveEnterTimestampMonotonic": 90}):         # not the first time
            self.assertEqual(self.look(early, {**START, boot.UNIT: ours}), [], ours)
            self.assertEqual(self.pid1.asked, ["Get"] * 4)
        self.assertEqual(self.look(early), ["antes.service"])

    def test_what_is_explained_or_cannot_be_checked_is_not_said(self):
        with mock.patch.object(earlyunits, "look", lambda seen: ({"a.service"}, {"c.service"})):
            self.assertEqual(self.look({u: unit(50) for u in ("a.service", "b.service", "c.service")}), ["b.service"])

    def test_without_an_answer_it_is_not_known(self):
        for fails in ("ask", "list_units"):
            with mock.patch.object(sdbus, fails, lambda *_a: None):
                self.assertIsNone(self.look({"antes.service": unit(50)}))

    def test_inside_the_gate_it_runs_nothing(self):
        code = """
import contextlib, io
from arx.modules import gate
import test_013_custodyboot as t
gate._forbid_processes()
case, out = t.WhatRanBefore(), io.StringIO()
with contextlib.redirect_stdout(out):
    got = case.look({"antes.service": t.unit(50), "ya.service": t.unit(50, After=[t.boot.UNIT])})
print(got, repr(out.getvalue()))
"""
        here = os.path.dirname(os.path.abspath(__file__))
        run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                             env={**os.environ, "PYTHONPATH": os.pathsep.join([os.path.join(here, "..", "src"), here])})
        self.assertEqual(run.stdout.strip(), "['antes.service'] ''", run.stderr[-800:])

    def test_it_is_a_finding_with_the_unit(self):
        got = custody.event_findings({"action": "custody_first", "units": ["raro.service"]})
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("custody_alert", "med")])
        self.assertIn("raro.service", str(got[0]))


class TheReaderThatStartsEarly(unittest.TestCase):
    def test_what_the_start_closed_counts_as_closed(self):
        for there, want in ((b.EARLY_CUSTODY, True), ("/sys/fs/bpf/arx-sec-3", True), ("/sys/fs/bpf/other", False)):
            with mock.patch.object(custodyready.glob, "glob", lambda p, there=there: fnmatch.filter([f"{there}/cu_x"], p)):
                self.assertIs(custodyready.closed(), want, there)


if __name__ == "__main__":
    unittest.main()
