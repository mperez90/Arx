"""0.1.3: files in custody. What copies, compares or analyses files leaves them out without an alert and without trying
again; doctor and the console say how they are. With nothing in custody all of it does what it always did."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.console import relay
from arx.modules import (custody, custody_cli, doctor, firstcopy, fsworker, fusefence, integrity, recovery, response,
                         sandbox, selfprotect)
from arx.modules.response import vault


class _Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.site, self.state, run = (os.path.join(self.tmp, n) for n in ("site", "state", "run"))
        self.held = os.path.join(self.site, "motor")
        for d in (self.held, self.state, run):
            os.makedirs(d)
        for p in ("index.html", "motor/a.c", "motores.txt"):
            with open(os.path.join(self.site, p), "w", encoding="utf-8", newline="\n") as f:
                f.write(f"content of {p}\n")
        self.gate = {"ok": True, "roots": [{"id": 1, "path": self.held, "by": "ana", "wall": 100}], "armed": True}
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.state}),
                  mock.patch.object(selfprotect, "SOCK", os.path.join(run, "gate.sock")),
                  mock.patch.object(selfprotect, "ask_gate", side_effect=lambda req, **_k: self.gate),
                  mock.patch.dict(custody._known, at=float("-inf"), roots=[], own=None)):
            p.start()
            self.addCleanup(p.stop)

    def close_it(self):
        for name in (custody.HINT, "gate.sock"):
            with open(os.path.join(os.path.dirname(selfprotect.SOCK), name), "w", encoding="utf-8"):
                pass

    def refusing(self):
        """The kernel: whatever is in custody does not open."""
        real = os.open

        def opened(path, *a, **k):
            if isinstance(path, (str, bytes)) and os.fsdecode(path).startswith(self.held + "/"):
                raise PermissionError(1, "Operation not permitted", path)
            return real(path, *a, **k)
        return mock.patch.object(os, "open", opened)


class CopiesAndAnalysis(_Tree):
    def test_the_version_is_whole_without_what_is_in_custody(self):
        self.close_it()
        with self.refusing():
            meta, failed = recovery.copy_version({"root": self.site, "kind": "copies"}, "arx-20261231T000000", {})[:2]
        kept = {f for _d, _s, fs in os.walk(self.state) for f in fs}
        self.assertFalse(failed, (meta, failed))
        self.assertTrue({"index.html", "motores.txt"} <= kept, kept)
        self.assertNotIn("a.c", kept)

    def test_with_nothing_in_custody_all_is_copied_and_nobody_is_asked(self):
        recovery.copy_version({"root": self.site, "kind": "copies"}, "arx-20261231T000000", {})
        self.assertIn("a.c", {f for _d, _s, fs in os.walk(self.state) for f in fs})
        self.assertIn(sandbox.analyze(self.held + "/a.c")["verdict"], ("clean", "unknown"))
        selfprotect.ask_gate.assert_not_called()

    def test_within_uses_the_name_of_who_asks(self):
        self.close_it()
        link = os.path.join(self.tmp, "link")
        os.symlink(self.site, link)
        self.assertEqual(custody.within(link), (link + "/motor/",))
        self.assertEqual(custody.within(self.held), (self.held + "/",))
        self.assertEqual(custody.within(self.held + "/sub"), (self.held + "/sub/",))
        self.assertEqual(custody.within(self.state), ())

    def test_the_analysis_does_not_open_it(self):
        self.close_it()
        real, opened = os.open, []

        def watched(path, *a, **k):
            opened.append(str(path))
            return real(path, *a, **k)
        with mock.patch.object(os, "open", side_effect=watched):
            r = sandbox.analyze(self.held + "/a.c")
        self.assertEqual([p for p in opened if p.startswith(self.held)], [])
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(sandbox.analyze(self.site + "/index.html")["ok"], True)

    def test_the_first_copy_leaves_it(self):
        self.close_it()
        fc = firstcopy.First.__new__(firstcopy.First)       # with no attribute: past the first look it raises
        with open(self.held + "/a.c", "rb") as f:
            self.assertIsNone(fc._save_now(f.fileno(), os.fstat(f.fileno()), self.held + "/a.c", 1, {}, None, 0, None))
        with open(self.site + "/index.html", "rb") as f, self.assertRaises(AttributeError):
            fc._save_now(f.fileno(), os.fstat(f.fileno()), self.site + "/index.html", 1, {}, None, 0, None)


class WhatArxReads(_Tree):
    """The common way to open a file for Arx: what is in custody is not even tried."""

    def setUp(self):
        super().setUp()
        self.inside = os.path.join(self.held, "a.c")
        self.beside = os.path.join(self.site, "motores.txt")
        p = mock.patch.dict(fusefence._closed, given=None)
        p.start()
        self.addCleanup(p.stop)

    def opened(self, path):
        """What safe_open gives for `path`, and whether its content was asked for (O_PATH opens nothing)."""
        real, asked = os.open, []

        def seen(p, flags, *a, **k):
            fd = real(p, flags, *a, **k)
            if not flags & getattr(os, "O_PATH", 0) and os.fstat(fd).st_ino == os.stat(path).st_ino:
                asked.append(p)
            return fd
        with mock.patch.object(os, "open", seen):
            fd = fusefence.safe_open(path)
        if fd is not None:
            os.close(fd)
        return fd is not None, bool(asked)

    def test_a_file_in_custody_is_not_asked_for(self):
        self.assertEqual(self.opened(self.inside), (True, True))
        self.close_it()
        self.assertEqual(self.opened(self.inside), (False, False))
        self.assertEqual(self.opened(self.beside), (True, True))

    def test_nor_through_a_link_from_outside(self):
        link = os.path.join(self.site, "link.c")
        os.symlink(self.inside, link)
        self.close_it()
        self.assertEqual(self.opened(link), (False, False))

    def test_the_gate_reads_what_it_looks_after(self):
        self.close_it()
        with mock.patch.dict(custody._known, here=custody._here(), own=[self.held]):
            self.assertEqual(self.opened(self.inside), (True, True))

    def test_the_same_path_of_a_container_is_another_file(self):
        self.close_it()
        self.assertTrue(fusefence._in_custody(os.stat(self.inside), path=self.inside))
        self.assertFalse(fusefence._in_custody(os.stat(self.beside), path=self.inside))

    def test_the_helper_process_knows_them_from_the_request(self):
        got = fsworker.file_hash(self.inside)
        self.assertTrue(got)
        self.close_it()
        self.assertIsNone(fsworker.file_hash(self.inside))
        self.assertTrue(fsworker.file_hash(self.beside))

    def test_the_helper_process_never_asks_the_gate(self):
        fusefence.adopt_closed([self.held, 7, "relative"])
        with mock.patch.object(custody, "roots_now", side_effect=AssertionError("asked")):
            self.assertEqual(fusefence.closed_now(), [self.held])
            self.assertEqual(self.opened(self.inside), (False, False))

    def test_while_asking_the_gate_nothing_waits_for_the_answer(self):
        self.close_it()
        seen = []

        def gate(_req, **_k):
            seen.append(fusefence.closed_now())
            return self.gate
        with mock.patch.object(selfprotect, "ask_gate", side_effect=gate):
            self.assertEqual(fusefence.closed_now(), [self.held])
        self.assertEqual(seen, [[]])

    def test_the_mark_is_the_one_the_gate_leaves(self):
        self.assertEqual(os.path.basename(fusefence.CLOSED_MARK), custody.HINT)
        self.assertEqual(os.path.dirname(fusefence.CLOSED_MARK), "/run/arx")


class WhatIsWatched(_Tree):
    def _drift(self, path):
        was = {"g": "web", "sha": "a" * 64, "size": 5, "mode": 0o644, "uid": 0, "gid": 0}
        return integrity.drift({path: was}, {path: {**was, "sha": None, "size": 9}})

    def test_no_alert_for_what_cannot_be_read(self):
        path = self.held + "/a.c"
        before = self._drift(path)
        self.assertTrue(before[0] if isinstance(before, tuple) else before)
        self.close_it()
        after = self._drift(path)
        self.assertFalse(any(after) if isinstance(after, tuple) else after)

    def test_a_link_to_custody_is_still_a_change(self):
        """What is looked at is the name: pointing a watched file at the folder in custody is said as ever."""
        self.close_it()
        link = self.site + "/conf"
        os.symlink(self.held + "/a.c", link)
        got = self._drift(link)
        self.assertTrue(got[0] if isinstance(got, tuple) else got)

    def test_the_vault_does_not_put_it_back(self):
        path = self.held + "/a.c"
        bak = os.path.join(self.tmp, "bak")
        shutil.copy(self.site + "/index.html", bak)
        meta = {"sha256": "0" * 64}
        self.assertEqual(vault._vault_state(path, meta, bak), "changed")
        self.close_it()
        self.assertEqual(vault._vault_state(path, meta, bak), "intact")
        self.assertIs(response._vault_state, vault._vault_state)


class WhatDoctorSays(_Tree):
    def look(self):
        with mock.patch.object(custody_cli, "unencrypted", return_value=getattr(self, "plain", None)), \
                mock.patch.object(doctor, "_custody_unit", return_value=None):       # no el systemd de esta máquina
            r = doctor.check_custody({"cfg": {}})
        self.assertNotIn("{", r["detail"])
        return r["status"], r["detail"]

    def test_with_nothing(self):
        self.assertEqual(self.look(), (doctor.OK, "no hay ninguna carpeta en custodia"))
        selfprotect.ask_gate.assert_not_called()
        self.gate = {"ok": True, "roots": []}
        self.close_it()
        self.assertEqual(self.look()[0], doctor.OK)

    def test_what_it_says_of_each_thing(self):
        self.close_it()
        self.assertEqual(self.look()[0], doctor.OK)
        self.plain = "El disco no está cifrado"
        self.assertEqual(self.look(), (doctor.WARN, self.plain))
        self.gate["roots"][0]["absent"] = "no volume"
        self.assertIn("no volume", self.look()[1])
        self.gate["roots"][0].update(absent=None, note="ahora está en /otra")
        self.assertEqual(self.look(), (doctor.WARN, "ahora está en /otra"))
        self.gate["orphaned"] = ["/sys/fs/bpf/arx-sec-1"]
        self.assertIn("reinicie el servidor", self.look()[1])
        self.gate["roots"][0]["absent"] = "no volume"
        self.assertIn("no volume", self.look()[1])
        self.gate["roots"][0]["absent"] = None
        self.gate.update(armed=False, why_not="starting")
        self.assertIn("starting", self.look()[1])
        self.gate.update(armed=True, why_not=None)
        self.gate.pop("orphaned")
        self.gate.update(armed=False, why_not="starting")
        st, text = self.look()
        self.assertEqual(st, doctor.WARN)
        self.assertIn("starting", text)
        self.assertEqual(custody.roots_now(), [self.held])
        self.gate = None
        self.assertEqual(self.look()[0], doctor.WARN)


class WhatIsRemembered(_Tree):
    def test_a_gate_that_does_not_answer_is_asked_again_soon(self):
        self.close_it()
        said, self.gate = self.gate, None
        custody._known.update(at=float("-inf"))
        custody.roots_now()
        custody.roots_now()
        self.assertEqual(selfprotect.ask_gate.call_count, 1)
        self.gate = said
        custody._known["at"] -= custody.KNOWN_AGAIN_S
        self.assertEqual(custody.roots_now(), [self.held])
        custody._known["at"] -= custody.KNOWN_AGAIN_S
        self.assertEqual(custody.roots_now(), [self.held])
        self.assertEqual(selfprotect.ask_gate.call_count, 2)


class WhatTheConsoleSees(_Tree):
    def test_nothing_with_nothing(self):
        self.assertIsNone(relay._custody())
        selfprotect.ask_gate.assert_not_called()

    def test_the_list(self):
        self.close_it()
        self.gate.update(
            readers=[{"unit": "app.service", "root": 1, "running": True}],
            rooms=[{"id": "ab12", "root": 1, "account": "opi", "wall": 200, "seen": 4096, "files": [], "programs": []}],
            reqs=[{"id": "cd34", "kind": "release", "by": "opi", "state": "waiting", "left": 60, "signs": ["ana"],
                   "detail": {"path": self.held + "/a.c"}},
                  {"id": "ef56", "kind": "release", "by": "opi", "state": "done", "left": 0, "detail": {}}])
        d = relay._custody()
        self.assertTrue(d["closed"])
        self.assertEqual([r["path"] for r in d["roots"]], [self.held])
        self.assertEqual((d["rooms"][0]["kib"], d["rooms"][0]["account"]), (4, "opi"))
        self.assertEqual([(q["id"], q["signs"]) for q in d["requests"]], [("cd34", 1)])
        self.assertIn("a.c", d["requests"][0]["what"])
        json.dumps(d)


if __name__ == "__main__":
    unittest.main()
