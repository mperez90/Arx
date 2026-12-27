"""0.1.3 (A19) · La auditoría del disco desde el testigo: qué concluye, qué dice y de dónde saca la copia."""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from arx import config  # noqa: E402
from arx.modules import coldaudit, coldcli, coldcloud, coldref, coldsource  # noqa: E402
from test_013_coldref import f, view  # noqa: E402
from test_030_witness import Base  # noqa: E402

AID = "a1" * 16


def report(**kw):
    return {"os": "Ubuntu 24.04", "unread": [], "packages": {"manager": "dpkg", "checked": 10, "changed": []},
            "persistence": {"preload": None, "modules": [], "suid": [], "pam": []},
            "boot": {"changed": [], "unread": []}, **kw}


class Src:
    """Un origen de mentira: lo que hay en el disco y si lleva la marca."""

    def __init__(self, cold, rep=None, apart=False, marked=True, fails="", now=None, loads=None):
        self.cold, self.rep, self.apart, self.marked, self.fails, self.did = cold, rep or report(), apart, marked, fails, []
        self.rid, self.now, self.loads = "", now or {}, loads

    def _step(self, what):
        self.did.append(what)
        if what == self.fails:
            raise coldaudit.AuditError("no se pudo")

    def take(self):
        self._step("take")

    def look(self):
        self._step("look")
        body = json.dumps({"view": self.cold, "rep": self.rep, "now": self.now, "loads": self.loads})
        return {"body": body, "tag": coldsource._tag(self.rid if self.marked else "", body)}

    def done(self, verdict):
        self.did.append(verdict)
        return ""


class Desk(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.base = Path(d.name)
        self.now = time.time()
        old = self.now - 86400
        self.dirs = {"/usr/bin": [int(old) * 10**9, 2]}
        self.files = {"/usr/bin/ls": f("a" * 64, int(old))}
        self.live = [None, None]
        self.ask = []
        for p in (mock.patch.object(coldaudit, "_ask", self.asked), mock.patch.object(coldaudit, "_wait", self.answer)):
            p.start()
            self.addCleanup(p.stop)
        with coldaudit.edit(self.base, AID) as st:
            st["spoke"] = self.now

    def asked(self, _base, _aid, rid, step):
        self.src.rid = rid
        self.ask.append(step)

    def store(self, v):
        d, blob = coldref.pack(v)
        config.write_file(coldaudit.folder(self.base, AID) / f"{d}.z", blob)
        return d

    def answer(self, _base, _aid, step, _limit, _sleep):
        v = self.live[step - 1]
        if v is None:
            return False
        with coldaudit.edit(self.base, AID) as st:
            st["run"][f"v{step}"] = self.store(v)
        return True

    def view(self, at, files=None, **kw):
        return view(self.now + at, files=self.files if files is None else files, dirs=self.dirs, **kw)

    def ref(self, at, files):
        with coldaudit.edit(self.base, AID) as st:
            st["refs"] = [*(st.get("refs") or []), {"d": self.store(self.view(at, files)), "at": self.now + at}]

    def run_(self, cold=None, live1=None, live2=None, repeats=False, **kw):
        self.src = Src(cold or self.view(30), **kw)
        self.live = [live1 or self.view(0), live2 or live1 or self.view(60)]
        self.live[1] = {**self.live[1], "at": self.now + 60, "end": self.now + 60}
        return coldaudit.perform(self.base, AID, self.src, "a mano", repeats=repeats)


class Audit(Desk):
    def test_the_same_is_clean_and_ends_the_doubt(self):
        self.ref(-5000, self.files)
        coldaudit.suspect(self.base, AID, "algo", self.now)
        res = self.run_()
        self.assertEqual((res["verdict"], res["left"], res["compared"]), ("clean", [], 1))
        self.assertEqual((self.ask, self.src.did), ([1, 2], ["take", "look", "clean"]))
        st = coldaudit.load(self.base, AID)
        self.assertFalse({"doubt", "wanted", "run"} & set(st))
        self.assertIn("memoria", coldaudit.report(res, "web1"))

    def test_what_the_server_hides_is_critical_with_its_date(self):
        both = {**self.files, "/usr/bin/x": f("b" * 64, int(self.now) - 9000)}
        self.ref(-80000, self.files)
        self.ref(-5000, both)
        res = self.run_(cold=self.view(30, both))
        self.assertEqual((res["verdict"], [(r["what"], r["path"]) for r in res["lies"]]), ("lies", [("hidden", "/usr/bin/x")]))
        self.assertAlmostEqual(res["lies"][0]["since"], self.now - 5000, delta=2)
        sev, text = coldaudit.message(res, "web1")
        self.assertEqual(sev, "crit")
        self.assertIn("/usr/bin/x", text)
        self.assertEqual(self.src.did[-1], "lies")

    def test_what_changed_in_between_is_not_a_lie(self):
        self.ref(-5000, self.files)
        new = {"/usr/bin/ls": f("c" * 64, int(self.now) + 20)}
        res = self.run_(cold=self.view(30), live2=self.view(60, new))
        self.assertEqual((res["verdict"], res["lies"], res["moving"]), ("incomplete", [], 1))

    def test_without_its_answer_it_is_never_clean(self):
        self.ref(-5000, self.files)
        with coldaudit.edit(self.base, AID) as st:
            st["spoke"] = 0
        res = self.run_()
        self.assertEqual((res["verdict"], res["live"], self.ask), ("incomplete", False, []))
        self.assertNotIn("limpio", coldaudit.message(res, "web1")[1])

    def test_the_reference_is_the_last_one_before_the_doubt(self):
        evil = {"/usr/bin/ls": f("e" * 64, int(self.now) - 2000)}
        self.ref(-5000, self.files)
        coldaudit.suspect(self.base, AID, "algo", self.now - 3000)
        self.ref(-1000, evil)
        res = self.run_(cold=self.view(30, evil), live1=self.view(0, evil))
        self.assertEqual((res["verdict"], [r["what"] for r in res["changes"]]), ("review", ["changed"]))
        self.assertAlmostEqual(res["ref"], self.now - 5000, delta=2)
        again = self.run_(cold=self.view(30, evil), live1=self.view(0, evil))
        self.assertEqual(again["news"], 0)                   # ya dicho: no se repite el aviso
        self.assertTrue(again["changes"])

    def test_a_reference_it_cannot_read_gives_way_to_the_one_before(self):
        self.ref(-6000, self.files)
        self.ref(-5000, self.files)
        coldaudit.suspect(self.base, AID, "algo", self.now - 3000)
        real, bad = coldaudit.read, {coldaudit.load(self.base, AID)["refs"][1]["d"]}

        def read(base, aid, d):
            if d in bad:
                raise ValueError("format")
            return real(base, aid, d)
        with mock.patch.object(coldaudit, "read", read):
            bad.add(coldaudit.load(self.base, AID)["refs"][0]["d"])
            res = self.run_()
            self.assertEqual((res["verdict"], res["ref"]), ("incomplete", None))
            self.assertIn("doubt", coldaudit.load(self.base, AID))
            bad.remove(coldaudit.load(self.base, AID)["refs"][0]["d"])
            res = self.run_()
        self.assertEqual((res["verdict"], res["left"]), ("clean", []))
        self.assertAlmostEqual(res["ref"], self.now - 6000, delta=2)
        self.assertNotIn("doubt", coldaudit.load(self.base, AID))

    def test_what_was_already_told_is_still_to_check(self):
        self.ref(-5000, self.files)
        coldaudit.suspect(self.base, AID, "algo", self.now - 3000)
        rep = report(packages={"manager": "dpkg", "checked": 9, "changed": [{"path": "/usr/bin/ls", "package": "coreutils"}]})
        self.assertEqual([(r["verdict"], r["news"]) for r in (self.run_(rep=rep), self.run_(rep=rep))], [("review", 1), ("review", 0)])
        self.assertEqual(self.src.did[-1], "review")
        self.assertIn("doubt", coldaudit.load(self.base, AID))

    def test_other_contents_in_the_same_file_are_another_warning(self):
        self.ref(-5000, self.files)
        news = []
        for h in "eec":
            now = {"/usr/bin/ls": f(h * 64, int(self.now) - 2000)}
            news.append(self.run_(cold=self.view(30, now), live1=self.view(0, now))["news"])
        self.assertEqual(news, [1, 0, 1])

    def test_whatever_changes_while_it_is_copied_is_left_to_compare(self):
        for p in ("/boot/initrd.img-6", "/etc/crontab"):
            self.dirs = {os.path.dirname(p): [int(self.now - 86400) * 10**9, 2]}
            old, new = {p: f("a" * 64, int(self.now) - 86400)}, {p: f("c" * 64, int(self.now) + 20)}
            with coldaudit.edit(self.base, AID) as st:
                st.clear()
                st["spoke"] = self.now
            self.ref(-5000, old)
            res = self.run_(cold=self.view(30, new), live1=self.view(0, old), live2=self.view(60, new))
            self.assertEqual((res["verdict"], res["moving"]), ("incomplete", 1), p)
            self.assertIn(p, res["left"][0])

    def test_a_file_mounted_over_another_is_left_to_compare(self):
        self.ref(-5000, self.files)
        over = {"/usr/bin/ls": ["m", None, 0, 0, 0, 0, 0, 0]}
        res = self.run_(live1=self.view(0, over), live2=self.view(60, over))
        self.assertEqual((res["verdict"], res["compared"]), ("incomplete", 0))
        self.assertIn("/usr/bin/ls", res["left"][0])

    def test_a_list_of_another_format_is_neither_clean_nor_an_alarm(self):
        with mock.patch.object(coldref, "VERSION", 1):
            self.ref(-5000, self.files)
        res = self.run_()
        self.assertEqual((res["verdict"], res["lies"], res["changes"]), ("incomplete", [], []))

    def test_the_owner_seen_through_another_map(self):
        n = 100000
        own = {"map": {k: [[0, n, 65536]] for k in ("uid", "gid")}, "at": {"/": False}}
        rows = {p: f("a" * 64, int(self.now) - 86400, uid=u) for p, u in (("/usr/bin/ls", 0), ("/usr/bin/at", 1))}
        disk = {p: [*r[:6], r[6] + n, n] for p, r in rows.items()}
        self.store(self.view(-5000, rows, owners=own))
        with coldaudit.edit(self.base, AID) as st:
            st["refs"] = [{"d": self.store(self.view(-5000, rows, owners=own)), "at": self.now - 5000}]
        def run(cold):
            return self.run_(cold=self.view(30, cold), live1=self.view(0, rows, owners=own), live2=self.view(60, rows, owners=own))
        self.assertEqual(run(disk)["verdict"], "clean")
        disk["/usr/bin/at"] = [*disk["/usr/bin/at"][:6], n, n]
        res = run(disk)
        self.assertEqual((res["verdict"], [r["path"] for r in res["lies"]], [r["path"] for r in res["changes"]]),
                         ("lies", ["/usr/bin/at"], ["/usr/bin/at"]))

    def test_an_update_while_it_is_copied_is_not_a_finding_and_is_repeated(self):
        self.ref(-5000, self.files)
        new = {"/usr/bin/ls": f("c" * 64, int(self.now) + 20)}
        rep = report(packages={"manager": "dpkg", "checked": 9, "changed": [{"path": "/usr/bin/ls", "package": "coreutils"}]})
        res = self.run_(cold=self.view(30, new), live2=self.view(60, new), rep=rep, repeats=True)
        self.assertEqual((res["verdict"], res["found"], res["moving"]), ("incomplete", [], 1))
        self.assertAlmostEqual(res["again"], time.time() + coldaudit.REPEAT_S, delta=30)
        self.assertIn("Se repite sola el", coldaudit.message(res, "web1")[1])

    def test_an_update_the_server_has_not_sealed_yet_is_left_for_the_next_one(self):
        self.ref(-5000, self.files)
        new = {"/usr/bin/ls": f("c" * 64, int(self.now) - 300)}
        cold = self.view(30, new, pkg=int((self.now - 290) * 1e9))
        out = [self.run_(cold=cold, live1=self.view(0, new), repeats=True) for _ in range(coldaudit.REPEATS_MAX + 1)]
        self.assertEqual([r["verdict"] for r in out], ["incomplete"] * coldaudit.REPEATS_MAX + ["review"])
        self.assertIn("/usr/bin/ls", out[0]["left"][0])
        self.assertIsNone(out[-1].get("again"))
        with coldaudit.edit(self.base, AID) as st:       # la lista nueva llega: ya se compara todo
            st.clear()
            st["spoke"] = self.now
        self.ref(-100, new)
        self.assertEqual(self.run_(cold=cold, live1=self.view(0, new))["verdict"], "clean")

    def test_what_is_older_than_the_update_is_told_at_once(self):
        self.ref(-50000, self.files)
        new = {"/usr/bin/ls": f("c" * 64, int(self.now) - 20000)}
        res = self.run_(cold=self.view(30, new, pkg=int((self.now - 290) * 1e9)), live1=self.view(0, new))
        self.assertEqual((res["verdict"], len(res["changes"])), ("review", 1))

    def test_an_unfinished_one_is_repeated_at_its_time(self):
        with coldaudit.edit(self.base, AID) as st:
            st["again"] = {"n": 1, "at": self.now + 500}
        self.assertIsNone(coldaudit.due(self.base, AID, False, False))
        with coldaudit.edit(self.base, AID) as st:
            st["again"]["at"] = self.now - 1
        self.assertTrue(coldaudit.due(self.base, AID, False, False))
        self.assertIsNone(coldaudit.due(self.base, AID, False, False))

    def test_a_server_that_does_not_answer_is_known_by_its_last_list(self):
        self.ref(-5000, self.files)
        with coldaudit.edit(self.base, AID) as st:
            st["spoke"] = 0
        res = self.run_(cold=self.view(30, mid="otro"))
        self.assertEqual((res["verdict"], res["live"]), ("failed", False))

    def test_what_another_audit_left_half_received_is_dropped(self):
        with coldaudit.edit(self.base, AID) as st:
            st["part"] = {"key": ["v1", "d" * 64, None], "n": 3, "got": 1}
        self.run_()
        self.assertNotIn("part", coldaudit.load(self.base, AID))

    def test_the_clock_of_the_server(self):
        self.ref(-5000, self.files)
        with mock.patch.object(coldaudit, "_wait", lambda *a: self.answer(*a)):
            self.src = Src(self.view(30))
            self.live = [self.view(9000), {**self.view(9060), "at": self.now + 9060}]
            res = coldaudit.perform(self.base, AID, self.src, "a mano")
        self.assertEqual(res["verdict"], "incomplete")
        self.assertIn("reloj", " ".join(res["left"]))

    def test_another_disk_is_not_compared(self):
        res = self.run_(cold=self.view(30, {}, mid="otro"))
        self.assertEqual((res["verdict"], res["lies"]), ("failed", []))

    def test_what_could_not_be_read_is_never_clean(self):
        self.ref(-5000, self.files)
        res = self.run_(rep=report(unread=["/etc"]))
        self.assertEqual(res["verdict"], "incomplete")
        self.assertIn("/etc", coldaudit.report(res, "web1"))

    def test_a_copy_that_fails_is_undone_and_told(self):
        for step in ("take", "look"):
            res = self.run_(fails=step)
            self.assertEqual((res["verdict"], self.src.did[-1]), ("failed", "failed"))
            self.assertIn("no se pudo", coldaudit.message(res, "web1")[1])

    def test_a_separate_copy_asks_again_before_reading_it(self):
        did = []
        self.ref(-5000, self.files)
        with mock.patch.object(Src, "look", autospec=True, side_effect=lambda s, real=Src.look: did.append(list(self.ask)) or real(s)):
            self.run_(apart=True)
        self.assertEqual(did, [[1, 2]])

    def test_one_at_a_time(self):
        import threading
        out = []

        def other():
            with config.locked(f"audit-run-{AID[:32]}", timeout=1, where=self.base):
                ready.set()
                go.wait(10)
        ready, go = threading.Event(), threading.Event()
        t = threading.Thread(target=other)
        t.start()
        ready.wait(10)
        try:
            self.run_()
        except coldaudit.AuditError as e:
            out.append(str(e))
        go.set()
        t.join()
        self.assertEqual(len(out), 1)

    def test_when_it_is_due(self):
        due = lambda w, a: coldaudit.due(self.base, AID, w, a)  # noqa: E731
        self.assertIsNone(due(False, True))
        coldaudit.suspect(self.base, AID, "algo", self.now)
        self.assertIsNone(due(False, False))
        self.assertTrue(due(False, True))
        self.assertIsNone(due(True, True))                    # recién intentado
        for tries, ago, want in ((1, 7, True), (3, 7, False), (3, 24 * 8, True)):
            with coldaudit.edit(self.base, AID) as st:
                st.update(tries=tries, tried=self.now - ago * 3600)
            self.assertEqual(bool(due(True, True)), want, (tries, ago))
        self.run_()
        with coldaudit.edit(self.base, AID) as st:
            st["tried"] = 0
        self.assertIsNone(due(True, True))
        coldaudit.suspect(self.base, AID, "otra vez", time.time())
        self.assertIsNone(due(True, True))                    # la misma alarma, dentro del día

    def test_it_is_told_once_and_the_restart_confirmed(self):
        self.ref(-5000, self.files)
        self.run_()
        news = lambda boot, at=0: coldaudit.news(self.base, AID, "web1", boot, time.time() + at)  # noqa: E731
        self.assertEqual([s for s, _t in news("b1")], ["info"])
        self.assertEqual(news("b1"), [])
        with coldaudit.edit(self.base, AID) as st:
            st["restart"] = {"at": time.time(), "from": "b1"}
        self.assertEqual((news("b1"), news(None)), ([], []))
        self.assertEqual(len(news("b2")), 1)
        self.assertIn("memoria", coldaudit.report(coldaudit.load(self.base, AID)["last"], "web1"))
        self.assertEqual(news("b2"), [])
        with coldaudit.edit(self.base, AID) as st:
            st["restart"] = {"at": time.time(), "from": "b2"}
            st["spoke"] = time.time()
        [(sev, text)] = news("b2", 3600)                      # no ha vuelto a hablar
        self.assertEqual((sev, "consola" in text), ("med", True))
        self.assertEqual(news("b2", 3600), [])
        with coldaudit.edit(self.base, AID) as st:
            st["restart"] = {"at": time.time(), "from": "b2"}
            st["spoke"] = time.time() + 3600
        [(sev, text)] = news("b2", 3600)                      # habla, y sigue en el mismo arranque
        self.assertIn("mismo arranque", text)


class Reading(unittest.TestCase):
    def test_only_who_read_the_mark_can_sign_the_answer(self):
        body = json.dumps({"view": view(1.0), "rep": report()})
        rid = "ab" * 16
        self.assertEqual(coldsource.opened({"body": body, "tag": coldsource._tag(rid, body)}, rid)["mark"], {"id": rid})
        self.assertEqual(coldsource.opened({"body": body, "tag": coldsource._tag("", body)}, rid)["mark"], {})
        for bad in (None, {}, {"body": "{", "tag": ""}, {"body": "[]", "tag": ""}, {"body": "[" * 10**5, "tag": ""},
                    {"body": json.dumps({"view": view(1.0), "rep": {}}), "tag": ""}):
            with self.assertRaises(coldaudit.AuditError):
                coldsource.opened(bad, rid)


class Order(unittest.TestCase):
    """La orden del anfitrión, de verdad, en el proceso aparte."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": str(self.d / "c"), "ARX_STATE_DIR": str(self.d / "s")})
        p.start()
        self.addCleanup(p.stop)
        self.sh("saca", 'echo hola; cp "$0" "$1.$ARX_AUDIT_SERVER"; echo "$1.$ARX_AUDIT_SERVER"')
        self.sh("quita", 'rm "$1"')
        self.sh("mal", "echo de verdad que no >&2; exit 3")

    def sh(self, name, text):
        p = self.d / name
        p.write_text("#!/bin/sh\n" + text + "\n")
        p.chmod(stat.S_IRWXU)

    def fetch(self, order=None, undo="quita"):
        return coldsource.Fetch(AID, "web1", order or f"{self.d}/saca {self.d}/copia", f"{self.d}/{undo}")

    def test_taken_and_undone(self):
        h = coldsource.Helper(self.fetch())
        h.take()
        self.assertTrue((self.d / "copia.web1").exists())
        self.assertEqual(h.done("clean"), "")
        h.close()
        self.assertFalse((self.d / "copia.web1").exists())
        self.assertEqual(coldsource._conf(coldsource.OPEN), {})

    def test_if_who_asked_goes_away_it_is_undone(self):
        h = coldsource.Helper(self.fetch())
        h.take()
        h.close()
        self.assertFalse((self.d / "copia.web1").exists())

    def test_an_order_that_fails_says_why(self):
        h = coldsource.Helper(self.fetch(f"{self.d}/mal"))
        with self.assertRaisesRegex(coldaudit.AuditError, "de verdad que no"):
            h.take()
        self.assertIn("mira si quedó una", h.done("failed"))
        h.close()
        self.assertEqual(coldsource._conf(coldsource.OPEN), {})

    def test_a_copy_made_by_an_order_that_does_not_end_well_is_told(self):
        self.sh("tarda", 'cp "$0" "$1"; echo "$1"; exec sleep 5')
        self.sh("medio", 'cp "$0" "$1"; echo "$1"; exit 1')
        for name in ("tarda", "medio"):
            with mock.patch.object(coldsource, "FETCH_S", 1):
                src = self.fetch(f"{self.d}/{name} {self.d}/c-{name}")
                with self.assertRaises(coldaudit.AuditError):
                    src.take()
                self.assertTrue(coldsource._conf(coldsource.OPEN)[AID]["cut"])
                self.assertIn("mira si quedó una", src.done("failed"))
        src = self.fetch(f"{self.d}/no-existe")               # no llegó a empezar: no hay nada que mirar
        with self.assertRaises(coldaudit.AuditError):
            src.take()
        self.assertEqual((src.done("failed"), coldsource._conf(coldsource.OPEN)), ("", {}))

    def test_what_was_cut_is_undone_later(self):
        (self.d / "copia").write_text("x")
        coldsource.note(AID, {"undo": f"{self.d}/mal", "path": f"{self.d}/copia", "host": "web1"})
        [(aid, why)] = coldsource.collect()
        self.assertEqual((aid, "de verdad que no" in why), (AID, True))
        coldsource.note(AID, {"undo": f"{self.d}/quita", "path": f"{self.d}/copia", "host": "web1"})
        self.assertEqual(coldsource.collect(), [(AID, "")])
        self.assertFalse((self.d / "copia").exists())

    def test_not_a_disk(self):
        h = coldsource.Helper(self.fetch())
        h.take()
        with self.assertRaises(coldaudit.AuditError):
            h.look()
        h.done("failed")
        h.close()


class Accepted(Desk):
    """Lo que su dueño da por suyo."""
    ANA = "ana (uid 1000)"

    def of(self, sha="e", mode=None, uid=0, gid=0, **kw):
        ls = f(sha * 64, int(self.now) - 2000, **({"mode": mode} if mode else {}), uid=uid, gid=gid)
        both = {**self.files, "/usr/bin/ls": ls}
        return self.run_(cold=self.view(30, both), live1=self.view(0, both), live2=self.view(60, both), **kw)

    def accept(self, res, *paths, base=None, aid=AID, by=ANA):
        got = coldaudit.offer(base or self.base, aid, res["rid"], list(paths))
        return coldaudit.accept(base or self.base, aid, "web1", res["rid"], [coldaudit.akey(r) for r in got["rows"]], by)

    def log(self):
        return [json.loads(x) for x in (self.base / "events.jsonl").read_text(encoding="utf-8").split("\n") if x]

    def setUp(self):
        super().setUp()
        self.ref(-5000, self.files)
        coldaudit.suspect(self.base, AID, "algo", self.now - 3000)

    def test_accepted_it_is_clean_and_says_how_many(self):
        res = self.of()
        self.assertEqual((res["verdict"], res["accepted"]), ("review", 0))
        self.assertEqual(self.accept(res), 1)
        self.assertIn("doubt", coldaudit.load(self.base, AID))                     # la duda la quita la auditoría, no la orden
        res = self.of()
        self.assertEqual((res["verdict"], res["changes"], res["accepted"]), ("clean", [], 1))
        self.assertNotIn("doubt", coldaudit.load(self.base, AID))
        self.assertIn("aceptados antes: 1", coldaudit.message(res, "web1")[1])
        self.assertIn("limpio, con cambios aceptados: 1", coldaudit.report(res, "web1"))

    def test_only_that_content_those_permissions_and_that_owner(self):
        for kw in ({"sha": "d"}, {"mode": stat.S_IFREG | 0o4755}, {"uid": 1000}, {"gid": 1000}):
            self.accept(self.of())
            res = self.of(**kw)
            self.assertEqual((res["verdict"], res["ended"], res["accepted"]), ("review", ["/usr/bin/ls"], 0), kw)
            self.assertEqual(self.of()["verdict"], "review")                       # y no revive al volver al de antes
            self.assertFalse(coldaudit.load(self.base, AID)["accepted"])

    def test_only_that_server(self):
        self.accept(self.of())
        other = "b2" * 16
        with coldaudit.edit(self.base, other) as st:
            self.assertFalse(st.get("accepted"))
            st["last"] = {**coldaudit.load(self.base, AID)["last"], "rid": "otra"}
        with self.assertRaises(coldaudit.AuditError):
            coldaudit.offer(self.base, other, coldaudit.load(self.base, AID)["last"]["rid"], [])
        self.assertEqual(len(coldaudit.offer(self.base, other, "otra", [])["rows"]), 1)

    def test_only_the_last_audit_and_what_was_shown(self):
        first = self.of()
        seen = [coldaudit.akey(r) for r in coldaudit.offer(self.base, AID, first["rid"], [])["rows"]]
        last = self.of("d")
        for rid in (first["rid"], "", last["rid"][:8], last["rid"]):               # la última, pero con lo de la primera, tampoco
            with self.assertRaises(coldaudit.AuditError):
                coldaudit.accept(self.base, AID, "web1", rid, seen, self.ANA)
        self.assertFalse((self.base / "events.jsonl").exists())
        self.assertEqual(self.of("d")["verdict"], "review")

    def test_only_to_be_checked_and_read_in_full(self):
        res = self.of()
        for verdict in ("lies", "failed", "incomplete", "clean"):
            with coldaudit.edit(self.base, AID) as st:
                st["last"]["verdict"] = verdict
            with self.assertRaises(coldaudit.AuditError):
                self.accept(res)
        full, disk = coldaudit.load(self.base, AID)["last"]["changes"][0]["seal"]
        for seal in (["", disk], [full, ""], None):
            with coldaudit.edit(self.base, AID) as st:
                st["last"].update(verdict="review")
                st["last"]["changes"][0]["seal"] = seal
            with self.assertRaises(coldaudit.AuditError):
                self.accept(res)
        self.assertFalse(coldaudit.load(self.base, AID).get("accepted"))

    def test_what_the_server_hides_is_told_whatever_was_accepted(self):
        self.accept(self.of())
        both = {**self.files, "/usr/bin/ls": f("e" * 64, int(self.now) - 2000)}
        self.assertEqual(self.run_(cold=self.view(30, both), live1=self.view(0, self.files))["verdict"], "lies")

    def test_one_of_two_leaves_the_other(self):
        pam = "/etc/pam.d/sshd"
        rep = report(persistence={"preload": None, "modules": [], "suid": [], "pam": [pam]})
        now = {pam: ["b" * 64, 5, stat.S_IFREG | 0o644, 0, 0]}
        self.accept(self.of(rep=rep, now=now), "/usr/bin/ls")
        res = self.of(rep=rep, now=now)
        self.assertEqual((res["verdict"], [r["path"] for r in res["found"]], res["changes"]), ("review", [pam], []))
        with self.assertRaises(coldaudit.AuditError):
            self.accept(res, "/etc/otro")
        self.accept(res)
        self.assertEqual((self.of(rep=rep, now=now)["verdict"], len(self.log())), ("clean", 2))
        now[pam][0] = "c" * 64
        self.assertEqual(self.of(rep=rep, now=now)["verdict"], "review")
        self.assertEqual(self.of(rep=rep)["verdict"], "review")                    # sin poder leerlo, tampoco

    def test_a_preloaded_library_counts_with_its_contents(self):
        row = ["f", "a" * 64, 9, 5, 7, stat.S_IFREG | 0o644, 0, 0]
        rep = report(persistence={"preload": "/usr/lib/x.so", "modules": [], "suid": [], "pam": []})
        self.files[coldaudit.PRELOAD] = row
        with coldaudit.edit(self.base, AID) as st:
            st["refs"] = []
        self.ref(-5000, self.files)
        lib = lambda c, uid=0: {"/usr/lib/x.so": [c * 64, 5, stat.S_IFREG | 0o644, uid, 0]}       # noqa: E731
        with self.assertRaises(coldaudit.AuditError):
            self.accept(self.run_(rep=rep), coldaudit.PRELOAD)
        self.accept(self.run_(rep=rep, loads=lib("b")))
        self.assertEqual(self.run_(rep=rep, loads=lib("b"))["verdict"], "clean")
        self.assertEqual(self.run_(rep=rep, loads=lib("c"))["verdict"], "review")
        self.accept(self.run_(rep=rep, loads=lib("b")))
        self.assertEqual(self.run_(rep=rep, loads=lib("b", 1000))["verdict"], "review")

    def test_it_is_written_down_with_who_and_when_before_it_counts(self):
        res = self.of()
        with mock.patch.object(config, "append_line", side_effect=OSError("lleno")), self.assertRaises(OSError):
            self.accept(res)
        self.assertFalse(coldaudit.load(self.base, AID).get("accepted"))
        self.accept(res)
        rec = self.log()[0]
        self.assertEqual((rec["host"], rec["agent"], rec["sev"]), ("web1", AID, "info"))
        for told in (self.ANA, res["rid"], "/usr/bin/ls"):
            self.assertIn(told, rec["text"])
        self.assertEqual(rec["rows"][0][:2], ["changed", "/usr/bin/ls"])
        self.assertTrue(rec["at"].startswith(time.strftime("%Y-", time.gmtime())))

    def test_withdrawn_it_is_to_check_again(self):
        self.accept(self.of())
        self.assertEqual(self.of()["verdict"], "clean")
        self.ref(-10, {"/usr/bin/ls": f("e" * 64, int(self.now) - 2000)})          # la referencia ya lo trae
        self.assertEqual(coldaudit.withdraw(self.base, AID, "web1", ["/usr/bin/ls"], "eva (uid 1001)"), 1)
        self.assertIn("eva", self.log()[-1]["text"])
        with self.assertRaises(coldaudit.AuditError):
            coldaudit.withdraw(self.base, AID, "web1", ["/usr/bin/ls"], self.ANA)
        res = self.of()
        self.assertEqual((res["verdict"], [r["what"] for r in res["changes"]], res["accepted"]), ("review", ["changed"], 0))
        self.accept(res)
        self.assertEqual(self.of()["verdict"], "clean")

    def test_withdrawn_and_not_read_now_is_left_to_compare(self):
        res = self.of()
        self.accept(res)
        self.assertEqual(self.of()["verdict"], "clean")
        with coldaudit.edit(self.base, AID) as st:
            st["accepted"][0]["off"] = {"at": self.now, "by": self.ANA}
        lost = {"/usr/bin/ls": ["?", None, 0, 0, 0, 0, 0, 0]}
        bad = {"/usr/bin/ls": "dañado"}
        res = self.run_(cold=self.view(30, lost, bad=bad), live1=self.view(0, lost, bad=bad), live2=self.view(60, lost, bad=bad))
        self.assertEqual((res["verdict"], res["changes"]), ("incomplete", []))
        self.assertTrue(any("se retiró su aceptación" in x for x in res["left"]), res["left"])
        self.assertEqual(self.of()["verdict"], "review")                           # y al leerse otra vez, se vuelve a preguntar

    def test_there_is_a_limit(self):
        with mock.patch.object(coldaudit, "ACCEPTED_MAX", 0), self.assertRaises(coldaudit.AuditError):
            self.accept(self.of())


class Libraries(unittest.TestCase):
    def test_which_files_a_name_may_be(self):
        got = coldsource._libraries(b"/usr/lib/a.so:b.so\n/usr/$LIB/c.so")
        self.assertEqual(got[0], ["/usr/lib/a.so"])
        self.assertIn("/usr/lib/x86_64-linux-gnu/b.so", got[1])
        self.assertIn("/usr/lib64/c.so", got[2])
        for raw in (b"", b"/x/$ORIGIN/a.so", b"rel/a.so", b"a.so " * 99):
            self.assertIsNone(coldsource._libraries(raw), raw)


class Cli(Base):
    def order(self, *argv):
        import argparse
        p = argparse.ArgumentParser()
        coldcli.register(p.add_subparsers())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {"ARX_WITNESS_DIR": str(self.d / "w")}):
            code = coldcli.run(p.parse_args(["audit", *argv]))
        return code, out.getvalue()

    def test_the_order_from_end_to_end(self):
        aid = self.pair()
        host = self.w.agents[aid]["host"]
        self.assertEqual(self.order("nadie")[0], 1)
        self.assertEqual(self.order(host)[0], 0)
        self.assertEqual(self.order(host, "--weekly")[0], 1)                       # sin decir de dónde
        with mock.patch.object(coldcli, "_timer") as timer:
            code, text = self.order(host, "--fetch", "/bin/saca x", "--undo", "/bin/quita", "--weekly", "--auto")
            self.assertEqual((code, timer.call_args.args), (0, (True,)))
            self.assertEqual(coldaudit.load(self.d / "w", aid)["plan"], {"ready": True, "auto": True, "weekly": True})
            self.assertEqual(self.order(host, "--off")[0], 0)
            self.assertEqual((timer.call_args.args, coldsource.servers()), ((False,), []))
        code, text = self.order(host, "--disk", str(self.d / "no-existe"))
        self.assertEqual(code, 1)
        self.assertIn("no-existe", text)
        self.assertEqual(self.order(host, "--reboot")[0], 1)                       # sin auditoría limpia, no

    def test_what_costs_money_is_told_and_accepted_first(self):
        aid = self.pair()
        host = self.w.agents[aid]["host"]
        at = ("--hetzner", "42", "--from", "203.0.113.1")
        with mock.patch.object(coldcli, "_timer"), \
                mock.patch.object(coldcloud, "estimate", side_effect=lambda _b, *a: f"COSTE {a}") as est:
            for argv, code, told in ((at, 1, "(42, False, False)"), ((*at, "--yes"), 0, "(42, False, False)"),
                                     (("--weekly",), 1, "(42, True, False)"), (("--auto",), 1, "(42, False, True)"),
                                     (("--weekly", "--yes"), 0, "(42, True, False)"), (("--weekly",), 0, ""),
                                     (("--weekly", "--auto"), 1, "(42, True, True)")):
                n = est.call_count
                got, text = self.order(host, *argv)
                self.assertEqual((got, est.call_count - n, told in text), (code, int(bool(told)), True), argv)
            self.assertFalse(coldsource.settings(aid).get("auto"))
        coldsource.configure(aid, agreed=None)
        with mock.patch.object(coldcli, "_audit") as did:
            code, text = self.order(host, "--now")
            self.assertEqual((code, "--yes" in text, did.called), (1, True, False))

    def test_a_restart_says_what_it_does_and_is_accepted_first(self):
        aid = self.pair()
        host = self.w.agents[aid]["host"]
        coldsource.configure(aid, hetzner=42, agreed=[42, False, False])

        def last(verdict, **kw):
            with coldaudit.edit(self.d / "w", aid) as st:
                st["last"] = {"verdict": verdict, "at": time.time(), **kw}
        with mock.patch.object(coldcloud, "restart") as did, mock.patch.object(coldcli, "CONFIRM_S", 0):
            last("review", found=[{"path": "/x", "what": "suid"}])
            code, text = self.order(host, "--reboot", "--hard")
            self.assertEqual((code, did.called), (1, False))
            for told in (host, "42", "cambios por comprobar", "quedan 1 cosas", "--yes"):
                self.assertIn(told, text)
            self.assertEqual(self.order(host, "--reboot", "--weekly", "--yes")[0], 1)       # cada cosa, su orden
            for verdict in ("lies", "failed"):
                last(verdict)
                self.assertEqual(self.order(host, "--reboot", "--yes")[0], 1)
            self.assertFalse(did.called)
            last("clean")
            self.assertEqual(self.order(host, "--reboot", "--yes")[0], 0)
            self.assertEqual(did.call_args.args[1:], (42, False))

    def test_what_is_yours_is_shown_and_accepted_by_its_identifier(self):
        aid = self.pair()
        host, rid, base = self.w.agents[aid]["host"], "9" * 24, self.d / "w"
        ref, disk = "f 0755 " + "a" * 64, "f 0755 " + "e" * 64
        row = {"path": "/usr/bin/ls", "what": "changed", "seal": [ref, disk], "now": "x"}
        blind = {"path": "/etc/pam.d/x", "what": "pam", "seal": ["", ""], "now": "y"}
        with coldaudit.edit(base, aid) as st:
            st["last"] = {"rid": rid, "verdict": "review", "at": time.time(), "how": "a mano", "source": "x", "live": True, "ref": None,
                          "found": [blind], "changes": [row], "lies": [], "left": [], "compared": 1, "moving": 0, "pending": 0,
                          "accepted": 0, "ended": [], "news": 2, "again": None}
        self.assertIn(f"--accept {rid}", self.order(host)[1])
        code, text = self.order(host, "--accept", rid)
        self.assertEqual((code, coldaudit.load(base, aid).get("accepted")), (1, None))
        for told in (host, coldaudit.day(time.time())[:10], "/usr/bin/ls", ref, disk, "cambi", "/etc/pam.d/x", "--yes"):
            self.assertIn(told, text)
        for argv in (("--accept", "otra", "--yes"), ("--accept", rid, "--path", "/etc/pam.d/x", "--yes"), ("--path", "/usr/bin/ls"),
                     ("--accept", rid, "--reboot", "--yes"), ("--accept", rid, "--withdraw", "/usr/bin/ls", "--yes"),
                     ("--accept", rid, "--weekly", "--yes"), ("--accept", "", "--yes")):
            self.assertEqual(self.order(host, *argv)[0], 1, argv)
        with mock.patch("arx.accounts.exist", return_value=True), mock.patch("arx.accounts.authorize", return_value=None) as asked:
            self.assertEqual(self.order(host, "--accept", rid, "--yes")[0], 1)     # sin su cuenta y su código, no
            self.assertEqual(asked.call_args.args[0], "decide")
            self.assertFalse(coldaudit.load(base, aid).get("accepted"))
            asked.return_value = "mperez"
            self.assertEqual(self.order(host, "--accept", rid, "--yes")[0], 0)
        self.assertEqual([(e["path"], e["by"]) for e in coldaudit.load(base, aid)["accepted"]], [("/usr/bin/ls", "mperez")])
        text = self.order(host)[1]
        self.assertIn("(aceptado)", text)
        self.assertIn("/usr/bin/ls: mperez, ", text)
        self.assertEqual(self.order(host, "--withdraw", "/usr/bin/ls")[0], 1)
        self.assertFalse(coldaudit.load(base, aid)["accepted"][0].get("off"))
        self.assertEqual(self.order(host, "--withdraw", "/usr/bin/ls", "--yes")[0], 0)
        self.assertIn("retirado: ", self.order(host)[1])
        self.assertEqual(self.order(host, "--withdraw", "/usr/bin/ls", "--yes")[0], 1)

    def test_a_warning_about_the_kernel_gives_the_order(self):
        aid = self.pair()
        a = self.w.agents[aid]
        line = json.dumps({"kind": "incident", "sev": "high", "finding_kind": "rootkit_hook", "detail": "algo"})
        with mock.patch.object(self.w, "alert") as alert:
            self.w._audit_line(a, line, time.time())
            self.assertIn("--disk", alert.call_args.args[3])
            with coldaudit.edit(self.d / "w", aid) as st:
                st["plan"] = {"ready": True, "auto": True}
            alert.reset_mock()
            self.w._audit_line(a, line, time.time())
            self.w._audit_line(a, line.replace("rootkit_hook", "port_new"), time.time())
            alert.assert_not_called()
        self.assertIn("wanted", coldaudit.load(self.d / "w", aid))


if __name__ == "__main__":
    unittest.main()
