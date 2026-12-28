"""0.1.3 · poderes por unidad (unitpowers): lo poco común que hace cada servicio, aprendido por unidad y programa.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, guard, kguard, kshield, lastknown, rareasks, unitpowers as up  # noqa: E402

NOW = datetime.now(timezone.utc)
EV = {"hook": "scriptw", "unit": "web@2.service", "exe": "/usr/bin/python3.13", "comm2": "job.py", "denied": False}


def _ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def _fixed():
    """Lo que vale siempre, sin nada aprendido (rareasks): va en todo mensaje admitido."""
    return {k for _u, _n, k, _v in rareasks.learned((), {})}


def _base(power_days=30, sealed=True, items=()):
    meta = {"sealed": sealed, "created_at": _ago(90), "matured": True}
    meta.update({up.since_key(n): _ago(power_days) for n in up.POWERS})
    return {"meta": meta, "sets": {up.SET: list(items)}}


def _finding(**kw):
    return up.findings_for({**EV, **kw}, {"pid": 5}, "job (pid 5)", None, "apuntado", "service")


class Case(unittest.TestCase):
    def enterContext(self, cm):   # Python 3.10
        got = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return got


class Names(unittest.TestCase):
    def test_instances_of_a_template_are_learned_as_one(self):
        self.assertEqual(up.stable("web@2.service"), "web@.service")
        self.assertEqual(up.stable("run-r0a1b.service"), "run-*.service")
        self.assertEqual(up.stable("cron.service"), "cron.service")

    def test_an_item_reads_back(self):
        it = up.item("web@2.service", "/opt/a|b/python3", "libw")
        self.assertEqual(up.split_item(it), ("web@.service", "/opt/a|b/python3", "libw"))
        for bad in (None, "", "x|y|libw", "x|/y|other", "a/b|/y|libw", "|/y|libw", "x|/y|libw\n"):
            self.assertIsNone(up.split_item(bad), bad)

    def test_containers_are_left_out(self):
        for n in ("kubepods-burstable.slice", "docker-0a.scope", "a" * 64):
            self.assertTrue(up.is_container(n), n)
        self.assertFalse(up.is_container("nginx.service"))
        self.assertEqual(up.second_level("/system.slice/system-web.slice/web@1.service"), "system-web.slice")


class Entries(unittest.TestCase):
    KEY = struct.pack("<QQQ", 7, 8, 9)

    def _entries(self, msg, **kw):
        with mock.patch.object(up, "exe_keys", lambda paths, *a: {p: frozenset({self.KEY}) for p in paths}):
            return {k: v for k, v in up.entries(msg, lambda p: self.KEY, **kw).items() if k not in _fixed()}

    def test_what_is_learned_the_observed_units_and_the_horizon(self):
        msg = {"v": up.VERSION, "items": [up.item("a.service", "/usr/bin/python3.13", "execmem")], "units": ["a.service"],
               "on": ["execmem"]}
        got = self._entries(msg, now=10_000)
        bit = struct.pack("<Q", up.POWERS["execmem"][0])
        self.assertEqual(got[up.raw_name("a.service") + bit + self.KEY], 1)
        self.assertEqual(got[up.raw_name("a.service") + bit + bytes(24)], 1)
        self.assertEqual(got[bytes(up.KEY)], 10_000 - up.FRESH_S)
        self.assertEqual(len(got), 3)

    def test_a_running_instance_gets_what_its_template_learned(self):
        msg = {"v": up.VERSION, "items": [up.item("web@1.service", "/usr/bin/php", "libw")], "units": [], "on": []}
        names = {k[:up.NAME] for k in self._entries(msg, seen=["web@7.service", "run-r12.service"])}
        self.assertEqual(names, {up.raw_name("web@.service"), up.raw_name("web@7.service")})

    def test_a_message_that_is_missing_or_of_another_version_is_nothing(self):
        for msg in (None, {}, [], {"v": 99, "items": [], "units": [], "on": []}, {"v": up.VERSION, "items": 3},
                    {"v": up.VERSION, "items": [], "units": [], "on": ["unheard"]}):
            self.assertEqual(self._entries(msg, now=5), {}, msg)

    def test_the_next_version_of_a_packaged_program_keeps_what_was_learned(self):
        with tempfile.TemporaryDirectory() as d:
            new = os.path.join(d, "python3.13")
            open(new, "w").close()
            for ok, want in (([new], new), ([], None)):
                with mock.patch.object(kshield, "file_verdicts", lambda paths, ok=ok: dict.fromkeys(ok, "ok")):
                    self.assertEqual(up.successor(os.path.join(d, "python3.11")), want)
            self.assertIsNone(up.successor(new))
            wait = {}
            with mock.patch.object(kshield, "file_verdicts", lambda paths: {}):
                self.assertIsNone(up.successor(os.path.join(d, "python3.11"), wait))
            self.assertEqual(wait, {os.path.join(d, "python3.11"): "package"})

    def test_what_is_on_hold_is_not_refused(self):
        msg = {"v": up.VERSION, "items": [], "units": ["a.service", "b.service"], "on": ["libw", "execmem"],
               "hold": ["a.service|libw|start"]}
        notes = set()
        got = {(k[:up.NAME], k[up.NAME]) for k in self._entries(msg, notes=notes)}
        a, b_ = up.raw_name("a.service"), up.raw_name("b.service")
        self.assertEqual(got, {(a, 1), (b_, 1), (b_, 3)})
        self.assertEqual(notes, {("a.service", "libw", "start")})
        self.assertIn("a.service", " ".join(up.notes_text(notes)))
        for bad in ("x", ["a|b"], ["a|other|start"], [3]):
            self.assertIsNone(up.valid({**msg, "hold": bad}), bad)

    def test_what_does_not_fit_is_not_refused_and_is_said(self):
        items = [up.item(f"s{n:05}.service", "/opt/x", "libw") for n in range(up.MAX + 2)]
        units = ["s00001.service", f"s{up.MAX + 1:05}.service"]
        notes = set()
        got = self._entries({"v": up.VERSION, "items": items, "units": units, "on": ["libw"]}, now=5, notes=notes)
        zero = {k[:up.NAME] for k in got if k[up.NAME + 8:] == bytes(24)}
        self.assertEqual(zero - {bytes(up.NAME)}, {up.raw_name(units[0])})
        self.assertEqual(notes, {(f"s{n:05}.service", "libw", "room") for n in (up.MAX, up.MAX + 1)})
        with mock.patch.object(up, "_profile_items", lambda prof: set()):
            st = up.state(_base(3, items=items), {})
        self.assertEqual((len(st["items"]), len(st["hold"])), (up.MAX, 2))


class Keys(Case):
    """Which file of now an item that was learned stands for."""
    K1, K2 = struct.pack("<QQQ", 1, 1, 1), struct.pack("<QQQ", 2, 2, 2)

    def setUp(self):
        self.enterContext(mock.patch.dict(up._good, clear=True))

    def keys(self, path, said, key, kept=None):
        wait = {}
        with mock.patch.object(kshield, "file_verdicts", lambda paths: {path: said} if said else {}), \
                mock.patch.object(up, "successor", lambda p, w=None: None):
            return up.exe_keys([path], lambda p: key, kept, wait).get(path), wait

    def test_a_file_that_no_package_installed_goes_by_its_path(self):
        p = "/usr/lib/app/python3"
        self.assertEqual(self.keys(p, "unowned", self.K1), (frozenset({self.K1}), {}))
        self.assertEqual(self.keys("/opt/app/python3", None, self.K1), (frozenset({self.K1}), {}))

    def test_a_changed_file_is_the_one_that_was_accepted_or_none(self):
        p = "/usr/bin/python3.13"
        self.assertEqual(self.keys(p, "altered", self.K1), (None, {}))
        self.assertEqual(self.keys(p, "altered", self.K1, {p: self.K1.hex()}), (frozenset({self.K1}), {}))
        self.assertEqual(self.keys(p, "altered", self.K2, {p: self.K1.hex()}), (None, {}))

    def test_while_the_packages_do_not_answer_the_last_good_one_stays(self):
        p = "/usr/bin/python3.13"
        self.assertEqual(self.keys(p, None, self.K1), (None, {p: "package"}))
        self.keys(p, "ok", self.K1)
        self.assertEqual(self.keys(p, None, self.K1), (frozenset({self.K1}), {}))
        self.assertEqual(self.keys(p, None, self.K2), (None, {p: "package"}))

    def test_an_unreadable_list_is_not_a_no(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(kshield.SomeUnread):
                kshield._dpkg_owners(["/usr/bin/x"], d)
            with open(os.path.join(d, "a.list"), "w", encoding="utf-8") as fh:
                fh.write("/usr/bin/x\n")
            os.symlink("/nonexistent", os.path.join(d, "b.list"))
            self.assertEqual(kshield._dpkg_owners(["/usr/bin/x"], d), {"/usr/bin/x": "a"})
            with self.assertRaises(kshield.SomeUnread) as cm:
                kshield._dpkg_owners(["/usr/bin/x", "/usr/bin/y"], d)
            self.assertEqual(cm.exception.found, {"/usr/bin/x": "a"})

    def test_a_snap_goes_by_its_name_and_not_its_revision(self):
        from arx.modules import snapwrote
        it = up.item("snap.demo.web.service", "/snap/demo/11/bin/node", "execmem")
        self.assertEqual(it, up.item("snap.demo.web.service", "/snap/demo/12/bin/node", "execmem"))
        path = up.split_item(it)[1]
        self.assertEqual(path, "/snap/demo/current/bin/node")
        keys = {"/snap/demo/11/bin/node": self.K1, "/snap/demo/12/bin/node": self.K2}
        said = {"/snap/demo/11/bin/node": object(), "/snap/demo/12/bin/node": None}
        with mock.patch.object(up, "_names", lambda d: ["11", "12", "current"]), \
                mock.patch.object(up.os.path, "lexists", lambda p: p in keys), \
                mock.patch.object(up.os.path, "realpath", lambda p: p), \
                mock.patch.object(snapwrote, "program", lambda p, wait=True: said[p]), \
                mock.patch.object(snapwrote, "summed", lambda p: said[p] is False and self.done):
            def ask():
                wait = {}
                return up.exe_keys([path], keys.get, {}, wait).get(path), wait
            self.assertEqual(ask(), (frozenset({self.K1}), {path: "snap"}))
            msg = {"v": up.VERSION, "items": [it], "units": ["snap.demo.web.service"], "on": ["execmem", "libw"]}
            notes = set()
            zero = {k[up.NAME] for k in up.entries(msg, keys.get, notes=notes) if k[up.NAME + 8:] == bytes(24)}
            self.assertEqual((zero, notes), ({3}, {("snap.demo.web.service", "execmem", "snap")}))
            said["/snap/demo/12/bin/node"], self.done = False, False
            self.assertEqual(ask()[1], {path: "snap"})
            self.done = True
            self.assertEqual(ask(), (frozenset({self.K1}), {}))
            said["/snap/demo/12/bin/node"] = object()
            self.assertEqual(ask(), (frozenset({self.K1, self.K2}), {}))


class Starts(Case):
    """A service is refused something only after one of its starts was seen from beginning to end."""

    def setUp(self):
        from arx.modules import unitstart
        self.us = unitstart
        d = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch("arx.config.state_dir", lambda: Path(d)))
        self.enterContext(mock.patch.dict(unitstart._asked, {"at": None, "since": None}))

    @staticmethod
    def row(start, state="active", end=0, kind="simple", result="success"):
        return {"Type": kind, "ActiveState": state, "Result": result, "InactiveExitTimestampMonotonic": str(int(start * 1e6)),
                "InactiveEnterTimestampMonotonic": str(int(end * 1e6)), "ExecMainStartTimestampMonotonic": str(int(start * 1e6))}

    def test_the_phase_of_a_start(self):
        row, ph = self.row, self.us.phase
        self.assertEqual(ph({}, 100, 1000), "before")
        self.assertEqual(ph(row(50), 100, 1000), "before")
        self.assertEqual(ph(row(150), 100, 200), "during")
        self.assertEqual(ph(row(150), 100, 1000), "done")
        self.assertEqual(ph(row(150, "inactive", 151), 100, 160), "during")
        self.assertEqual(ph(row(150, "inactive", 151), 100, 1000), "done")
        self.assertEqual(ph(row(150, "failed", 151, result="exit-code"), 100, 1000), "before")
        self.assertEqual(ph(row(150, "activating", kind="oneshot"), 100, 1000), "during")

    def test_it_is_kept_and_every_service_of_a_slice_counts(self):
        prof = {"subjects": {
            "system.slice/a.service": {"unit": "a.service", "status": "watching"},
            "system.slice/system-w.slice/w@1.service": {"unit": "w@1.service", "status": "watching"},
            "system.slice/system-w.slice/w@2.service": {"unit": "w@2.service", "status": "observing"},
            "system.slice/system-w.slice/v.service": {"unit": "v.service", "status": "watching"}}}
        sv = up.services(prof)
        self.assertEqual(up.observed(prof), ["a.service", "system-w.slice"])
        rows = {"a.service": self.row(150), "w@2.service": self.row(150), "v.service": self.row(20)}
        ask = lambda units: {u: rows[u] for u in units if u in rows}  # noqa: E731
        self.assertTrue(self.us.sweep(sv, {"libw": 100.0}, 1000, ask))
        self.assertEqual(self.us.unseen(sv, up.observed(prof), ["libw", "execmem"]),
                         {("a.service", "execmem"), ("system-w.slice", "libw"), ("system-w.slice", "execmem")})
        rows["v.service"] = self.row(1100)
        self.assertFalse(self.us.sweep(sv, {"libw": 100.0}, 1001, ask))
        self.assertTrue(self.us.sweep(sv, {"libw": 100.0}, 2000, ask))
        self.assertNotIn(("system-w.slice", "libw"), self.us.unseen(sv, up.observed(prof), ["libw"]))
        prof["subjects"]["system.slice/system-w.slice/v.service"]["status"] = "observing"
        self.assertEqual(up.observed(prof), ["a.service"])

    def test_a_service_that_left_the_profile_is_forgotten_and_nothing_is_written_without_news(self):
        ask = lambda units: {u: self.row(150) for u in units}  # noqa: E731
        two = {u: {u: [[u], True]} for u in ("a.service", "b.service")}
        self.assertTrue(self.us.sweep(two, {"libw": 100.0}, 1000, ask))
        with mock.patch("arx.config.write_json") as write:
            self.assertFalse(self.us.sweep(two, {"libw": 100.0}, 2000, ask))
            self.assertFalse(self.us.sweep({}, {"libw": 100.0}, 3000, ask))
        write.assert_not_called()
        self.assertFalse(self.us.sweep({"a.service": two["a.service"]}, {"libw": 100.0}, 4000, ask))
        self.assertEqual(self.us.load(), {"a.service|a.service": ["libw"]})

    def test_there_is_no_limit_of_services(self):
        many = {f"s{n}.service": {f"s{n}.service": [[f"s{n}.service"], True]} for n in range(5000)}
        ask = lambda units: {u: self.row(150) for u in units}  # noqa: E731
        self.assertTrue(self.us.sweep(many, {"libw": 100.0}, 1000, ask))
        self.assertEqual(len(self.us.load()), 5000)
        self.assertFalse(self.us.sweep(many, {"libw": 100.0}, 2000, ask))

    def test_only_the_names_of_services_are_asked_about(self):
        asked = []
        with mock.patch("arx.sdbus.show_many", lambda units, props: asked.append(units) or {u: self.row(1) for u in units}):
            got = self.us._rows(("a.service", "w@1\\x2d2.service", "init.scope", "a b.service", "\n.service", "x" * 260 + ".service"))
            self.assertEqual(self.us._rows(("init.scope",)), {})
        self.assertEqual((asked, set(got)), ([("a.service", "w@1\\x2d2.service")], {"a.service", "w@1\\x2d2.service"}))

    def test_what_could_not_be_noted_is_tried_again(self):
        a = up.item("a.service", "/opt/x", "libw")
        tries = []

        def accept(key, it):
            tries.append(it)
            if len(tries) == 1:
                raise OSError("disk full")
            return True
        with mock.patch.dict(up._live, {"since": {"libw": 5.0}}), mock.patch.dict(up._seeded, {"at": None, "since": None}), \
                mock.patch.object(self.us, "running", lambda: {a}), mock.patch.object(self.us, "sweep", lambda *x: False), \
                mock.patch("arx.modules.profile.load", lambda: {}), mock.patch("arx.modules.response.record"), \
                mock.patch("arx.modules.baseline.accept", accept):
            with self.assertRaises(OSError):
                up.already(_base(3))
            self.assertEqual(up.already(_base(3)), [a])
            self.assertEqual(up.already(_base(3)), [])

    def test_the_first_start_that_is_seen_is_learned(self):
        ask = lambda units: {u: self.row(150) for u in units}  # noqa: E731
        with mock.patch.object(self.us, "_service_of", lambda pid: ("", "")):
            self.assertTrue(self.us.starting("a.service", "libw", 5, {"libw": 100.0}, 200, ask))
            self.assertFalse(self.us.starting("a.service", "libw", 5, {"libw": 160.0}, 200, ask))
            self.assertFalse(self.us.starting("a.service", "libw", 5, {"libw": 100.0}, 900, ask))
            self.us.sweep({"a.service": {"a.service": [["a.service"], True]}}, {"libw": 100.0}, 900, ask)
            self.assertFalse(self.us.starting("a.service", "libw", 5, {"libw": 100.0}, 200, ask))

    def test_a_service_that_is_still_observed_keeps_learning(self):
        prof = {"subjects": {"system.slice/a.service": {"unit": "a.service", "status": "observing"},
                             "system.slice/b.service": {"unit": "b.service", "status": "watching"}}}
        self.assertTrue(up.observing("a.service", prof))
        self.assertFalse(up.observing("b.service", prof))
        self.assertFalse(up.observing("run-r12.service", prof))
        with mock.patch.object(up, "_unit_texts", lambda unit, dirs: ["[Service]"] if unit == "new.service" else []):
            self.assertTrue(up.observing("new.service", prof))
            self.assertFalse(up.observing("gone.service", prof))

    def test_what_is_already_mapped_is_read_from_the_process(self):
        text = ("7000-8000 r-xp 00000000 08:01 11 /srv/a/libx.so\n8000-9000 r-xp 00000000 00:00 0 [vdso]\n"
                "9000-a000 rw-p 00000000 00:00 0 \n")
        jit = "a000-b000 rwxp 00000000 00:00 0 \n"
        for more, plain, mine, want in (("", True, False, set()), ("", True, True, {"libw"}), (jit, True, None, {"execmem"}),
                                        (jit, False, None, set())):
            with mock.patch("builtins.open", mock.mock_open(read_data=text + more)), \
                    mock.patch.object(self.us, "_others", lambda *a, mine=mine: mine):
                self.assertEqual(self.us.present(5, plain), want, (more, plain, mine))

    def test_what_was_running_before_is_learned_once(self):
        a, b_ = up.item("a.service", "/opt/x", "libw"), up.item("b.service", "/opt/x", "scriptw")
        got = []
        with mock.patch.dict(up._live, {"since": {"libw": 5.0}}), \
                mock.patch.dict(up._seeded, {"at": None, "since": None}), \
                mock.patch.object(self.us, "running", lambda: {a, b_}), mock.patch.object(self.us, "sweep", lambda *x: False), \
                mock.patch("arx.modules.profile.load", lambda: {}), \
                mock.patch("arx.modules.response.record", got.append), \
                mock.patch("arx.modules.baseline.accept", lambda key, it: True):
            self.assertEqual(up.already(_base(3)), [a])
            self.assertEqual(up.already(_base(3)), [])
            up._seeded["at"] = None
            up._seeded["since"] = None
            with mock.patch.object(up, "matured", lambda *x: True):
                self.assertEqual(up.already(_base(30)), [])
        self.assertEqual([g["kind"] for g in got], ["adopted_while_maturing"])


class Smaller(unittest.TestCase):
    """A kernel that does not take the longer programs gets the rest of each hook, and the state says so."""

    def test_the_hook_loads_without_the_powers(self):
        from arx.modules import bpflsm as b, kguard
        kc = object.__new__(kguard.KernelCover)
        kc.off, kc.loaded, kc.modes, kc.why, kc.retried, kc.shield = {"hooks": {"mmapx": 1, "libx": 2}}, {}, {}, {}, {}, object()
        links = []
        kc._link = lambda hook, fd: links.append(hook)

        def load(code, *a, **kw):
            if code == b"long":
                raise b.BpfError("BPF program is too large")
            return 9, ""
        with mock.patch.object(kguard, "program", lambda hook, off, fds, lu=True: b"long" if "powers" in fds else b"short"), \
                mock.patch.object(b, "prog_load", load):
            kc._load_shield("mmapx", {"powers": 3, "unit_names": 4, "exempt": 5})
        self.assertEqual((links, kc.loaded, kc.modes), (["mmapx"], {"mmapx": True}, {"mmapx": "full"}))
        self.assertIn("too large", kc.retried["mmapx"])
        self.assertEqual(kc.powers_since(), {})
        text = kguard.describe(kc.loaded, kc.modes, [], lesser=kc.retried, held=[("a.service", "libw", "start")])
        self.assertIn("too large", text)
        self.assertIn("a.service", text)

        with mock.patch.object(kguard, "program", lambda hook, off, fds, lu=True: b"long" if "powers" in fds else b"short"), \
                mock.patch.object(b, "prog_load", lambda *a, **kw: (9, "")):
            kc.retried, kc.why = {}, {}
            kc._load_shield("mmapx", {"powers": 3, "unit_names": 4, "exempt": 5})
        self.assertEqual((set(kc.powers_since()), kc.retried), ({"execmem", "libw", "scriptw"}, {}))

    def test_the_next_starts_load_the_same_form_without_asking_again(self):
        """The refusal stays with the form that was refused: the shorter one keeps loading after each restart."""
        from arx.modules import bpflsm as b, kguard
        from test_0112_gate_vuelve import FakeSet
        asked = []

        def kernel(code, *a, **kw):
            asked.append(code)
            if code == b"long":
                err = b.BpfError("BPF program is too large")
                err.errno, err.verifier_log = 7, "BPF program is too large. Processed 1000001 insn"
                raise err
            return 9, ""

        def start():
            asked.clear()
            kc = object.__new__(kguard.KernelCover)
            kc.off, kc.loaded, kc.modes, kc.why, kc.retried, kc.shield = {"hooks": {"mmapx": 1}}, {}, {}, {}, {}, object()
            kc._link = lambda hook, fd: None
            with mock.patch.dict(b._sealer, {"sec": None, "sealed": {}, "loaded": {}, "may_seal": None}), \
                    mock.patch.object(kguard, "program",
                                      lambda hook, off, fds, lu=True: b"long" if "powers" in fds else b"short"), \
                    mock.patch.object(b, "_prog_load", kernel):
                b.seal_with(sec)
                kc._load_shield("mmapx", {"powers": 3, "unit_names": 4, "exempt": 5})
                return kc.loaded, list(asked), b.sealed_now(), sorted(kc.retried)
        sec = FakeSet()
        self.assertEqual(start(), ({"mmapx": True}, [b"long", b"short"], {}, ["mmapx"]))
        for _ in range(2):
            self.assertEqual(start(), ({"mmapx": True}, [b"short"], {}, ["mmapx"]))

    def test_a_power_is_there_since_the_last_of_its_programs(self):
        from arx.modules import kguard
        kc = object.__new__(kguard.KernelCover)
        kc.shield, kc.modes = object(), {"mmapx": "full", "mprot": "full", "memopen": "full"}
        kc.powers_at = {"mmapx": 5.0, "mprot": 9.0, "heapx": 20.0}         # heapx ya no está
        self.assertEqual(kc.powers_since(), {"execmem": 9.0, "libw": 5.0, "scriptw": 5.0})
        kc.powers_at = {"mprot": 9.0}                                      # mmapx cargó sin esa parte
        self.assertEqual(kc.powers_since(), {"execmem": 9.0})
        kc.shield = None
        self.assertEqual(kc.powers_since(), {})


class Learning(unittest.TestCase):
    def test_a_power_is_learned_for_a_week_of_its_own(self):
        with mock.patch.object(up, "_known", set()), \
                mock.patch("arx.modules.baseline.in_maturation", lambda base, *a, **k: False), \
                mock.patch("arx.modules.baseline._maturation_hwm", lambda now: now):
            self.assertTrue(up.matured(_base(8), "libw"))
            self.assertFalse(up.matured(_base(3), "libw"))
            self.assertFalse(up.matured(_base(8, sealed=False), "libw"))
            self.assertFalse(up.matured({"meta": {"sealed": True}}, "libw"))
            self.assertEqual(up.state(_base(3), {})["on"], [])
            st = up.state(_base(8), {"subjects": {
                "system.slice/a.service": {"unit": "a.service", "status": "watching"},
                "system.slice/b.service": {"unit": "b.service", "status": "observing"}}})
            self.assertEqual((sorted(st["on"]), st["units"]), (sorted(set(up.POWERS) - set(up.ASKS)), ["a.service"]))
            self.assertEqual(sorted(up.state(_base(15), {})["on"]), sorted(up.POWERS))      # lo que pide al núcleo, dos semanas
            self.assertIsNotNone(up.valid(st))

    def test_while_it_is_learned_it_is_adopted_and_not_reported(self):
        f = _finding()[0]
        with mock.patch.object(up, "matured", lambda *a: False), mock.patch.object(guard.baseline, "accept") as accept, \
                mock.patch.object(guard.response, "record") as record:
            self.assertTrue(guard._adopt_power(f, {}))
            accept.assert_called_once_with(up.SET, "web@.service|/usr/bin/python3.13|scriptw")
            self.assertTrue(guard._adopt_power(_finding(exe=None, comm="app")[0], {}))
            accept.assert_called_with(up.SET, "web@.service|?app|scriptw")
            self.assertEqual((accept.call_count, record.call_count), (2, 2))
        with mock.patch.object(up, "matured", lambda *a: True), mock.patch.object(guard.baseline, "accept") as accept:
            self.assertFalse(guard._adopt_power(f, {}))
            accept.assert_not_called()


class Findings(unittest.TestCase):
    def test_a_service_that_does_something_new(self):
        f = _finding()[0]
        self.assertEqual((f["kind"], f["set"], f["item"]), ("unit_power", up.SET, "web@.service|/usr/bin/python3.13|scriptw"))
        self.assertIn("job.py", f["detail"])
        self.assertIn("arx accept", f["why"])
        self.assertEqual(f["sev"], "high")
        self.assertEqual(_finding(unit="run-u12.service")[0]["sev"], "med")
        for hook in set(up.POWERS) - set(up.ASKS):
            self.assertEqual(_finding(hook=hook)[0]["target"]["power"], hook)

    def test_a_program_whose_path_is_not_known_goes_by_its_name(self):
        f = _finding(exe=None, comm="app 1|x\n")[0]
        self.assertEqual(f["item"], "web@.service|?app_1_x_|scriptw")
        self.assertIn("arx accept", f["why"])
        with mock.patch.object(up, "_known", {f["item"]}):
            self.assertEqual((_finding(exe=None, comm="app 1|x\n"), len(_finding(exe=None, comm="other"))), ([], 1))
        msg = {"v": up.VERSION, "items": [f["item"]], "units": ["web@.service", "db.service"], "on": ["execmem", "scriptw", "libw"]}
        got = {(k[:up.NAME].rstrip(b"\0"), struct.unpack_from("<Q", k, up.NAME)[0])
               for k in set(up.entries(msg, lambda p: None)) - _fixed()}
        self.assertNotIn((b"web@.service", up.POWERS["scriptw"][0]), got)       # se apunta: no se podría dejar pasar solo a él
        self.assertEqual(len(got), 5)

    def test_nothing_during_a_package_change_in_a_container_or_already_learned(self):
        self.assertEqual(_finding(package_tx=True), [])
        self.assertEqual(_finding(unit="docker-0a.scope"), [])
        self.assertEqual(_finding(unit=None), [])
        with mock.patch.object(up, "_known", {"web@.service|/usr/bin/python3.13|scriptw"}):
            self.assertEqual(_finding(), [])

    def test_what_was_refused_is_always_told_with_what_to_do_next(self):
        it = up.item("web@2.service", EV["exe"], "scriptw")
        with mock.patch.object(up, "_known", {it}):
            self.assertEqual(_finding(), [])
            got = _finding(denied=True)
        self.assertEqual(len(got), 1)
        self.assertIn("systemctl restart web@2.service", got[0]["why"])

    def test_cron_runs_the_scripts_of_each_account(self):
        own = {"unit": "cron.service", "uid": 1000, "owner": 1000, "fmode": 0o664, "birth_ns": 0}
        self.assertEqual(_finding(**own), [])
        self.assertEqual(_finding(**{**own, "fgid": 1000}), [])
        self.assertEqual(_finding(unit="atd.service", hook="libw"), [])
        self.assertTrue(_finding(unit="cron.service", hook="execmem"))

    def test_a_job_that_another_account_can_change_is_told_once(self):
        ev = {"unit": "cron.service", "uid": 0, "owner": 1000, "fmode": 0o644, "birth_ns": 7, "script": "/srv/a/job.py"}
        with mock.patch.dict(up._told, clear=True), mock.patch.dict(up._seen_runs, clear=True), \
                mock.patch.object(up, "_known", set()):
            f, = _finding(pid=1, **ev)
            self.assertEqual((f["sev"], f["set"], f["item"]), ("low", up.SCRIPTS, "cron.service|/srv/a/job.py"))
            self.assertTrue(up.learning(_base(1), f))
            self.assertFalse(up.learning(_base(30), f))
            self.assertEqual(_finding(pid=1, **{**ev, "comm2": "mod.py", "script": None}), [])     # lo que carga después
            self.assertEqual(_finding(pid=2, **ev)[0]["fp_key"], f["fp_key"])
            up.state({**_base(), "sets": {up.SCRIPTS: [f["item"]]}}, {})
            self.assertEqual(_finding(pid=3, **ev), [])
            self.assertEqual(_finding(pid=4, **{**ev, "script": None}), [])                        # solo se supo su nombre
            self.assertTrue(_finding(pid=5, **{**ev, "script": "/srv/b/job.py"}))
            for n, kw in enumerate(({"owner": 0, "fmode": 0o666}, {"owner": 0, "fmode": 0o664, "fgid": 50},
                                    {"uid": 33, "owner": 1000})):
                self.assertTrue(_finding(pid=10 + n, **{**ev, "script": f"/srv/{n}", **kw}), kw)
            self.assertEqual(_finding(pid=20, **{**ev, "script": "/srv/z", "owner": 0, "fmode": 0o664, "fgid": 0}), [])

    def test_the_path_of_a_job_comes_from_the_crontabs(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("etc/cron.d", "srv/a", "srv/b"):
                os.makedirs(os.path.join(d, n))
            for n in ("srv/a/job.py", "srv/b/job.py"):
                with open(os.path.join(d, n), "w", newline="\n") as f:
                    f.write("pass\n")
            with open(os.path.join(d, "etc/cron.d/x"), "w", newline="\n") as f:
                f.write("* * * * * root cd / && /srv/b/job.py\n* * * * * root python3 /srv/a/job.py >/dev/null\n")
            ino = os.stat(os.path.join(d, "srv/a/job.py")).st_ino
            with mock.patch.object(up, "_named_by", return_value=[]):
                self.assertEqual(up.script_path({"comm2": "job.py", "a": ino}, d)[0], "/srv/a/job.py")
                self.assertEqual(up.script_path({"comm2": "job.py", "a": 1}, d), (None, None))


class OneFinding(unittest.TestCase):
    """Un guion de un sitio escribible lo miran el núcleo, al abrirlo, y el perfil, cuando ya corre: un solo aviso."""
    UNIT = "web.service"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.script = os.path.join(os.path.realpath(self.tmp.name), "job.py")
        with open(self.script, "w", newline="\n") as f:
            f.write("pass\n")
        os.chmod(self.script, 0o666)
        self.prog = os.path.join(os.path.realpath(self.tmp.name), "python3")
        with open(self.prog, "w", newline="\n") as f:
            f.write("")
        self.ev = {"pid": 4242, "exe": self.prog, "unit": f"system.slice/{self.UNIT}", "script": self.script}
        root, real, link = "/proc/4242/root", os.stat, os.readlink
        self.alive = True

        def stat_(path, *a, **kw):
            st = real(path, *a, **kw)
            return mock.Mock(st_mode=st.st_mode, st_uid=st.st_uid, st_ctime=0) if path == self.prog else st

        def inside(path):
            return real(path[len(root):]) if self.alive and path.startswith(root) else None

        def readlink(path, *a, **kw):
            if path != "/proc/4242/exe":
                return link(path, *a, **kw)
            if not self.alive:
                raise FileNotFoundError(path)
            return self.prog
        for p in (mock.patch.object(up, "_DIRS", (os.path.dirname(self.prog),)), mock.patch.object(up.os, "stat", stat_),
                  mock.patch.object(up.fusefence, "safe_stat", inside), mock.patch.object(up.os, "readlink", readlink),
                  mock.patch.dict(up._live), mock.patch.dict(up._told, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        saved = set(up._known)
        self.addCleanup(lambda: (up._known.clear(), up._known.update(saved)))
        up._known.clear()
        up.answered({"units": [self.UNIT]}, {"ok": True, "powers_refused": ["scriptw"]})

    def test_the_kernel_decides_only_what_it_refuses(self):
        self.assertIs(up.decides(self.ev), True)
        self.assertIs(up.decides({**self.ev, "unit": "system.slice/other.service"}), False)
        self.assertIs(up.decides({**self.ev, "script": "| python3"}), False)
        up._known.add(up.item(self.UNIT, self.prog, "scriptw"))
        self.assertIs(up.decides(self.ev), False)
        up._known.clear()
        for reply in ({"ok": True}, None, {"ok": True, "powers_refused": []}):
            up.answered({"units": [self.UNIT]}, reply)
            self.assertIs(up.decides(self.ev), False, reply)

    def test_a_finished_process_waits_for_the_record(self):
        self.alive = False
        self.assertIsNone(up.decides(self.ev))
        self.alive = True
        with mock.patch.object(up.fusefence, "safe_stat", lambda path: None):      # corre, y su fichero no se pudo mirar
            self.assertIs(up.decides(self.ev), False)

    def test_what_the_profile_said_is_not_said_again(self):
        ev = {"pid": 77, "exe": EV["exe"], "unit": "web.service"}
        up.tell(ev, "profile")
        self.assertEqual(_finding(pid=77), [])
        self.assertEqual(len(_finding(pid=77, denied=True)), 1)
        self.assertTrue(up.told(ev, "kernel"))
        self.assertEqual(len(_finding(pid=78)), 1)

    def test_what_the_profile_already_knew_is_sent_as_learned(self):
        prof = {"subjects": {"system.slice/web.service": {"writable_scripts": ["python3.13", "|bash"]}},
                "writable_scripts": {"system.slice/system-jobs.slice/jobs@.service": ["bash"]}}
        progs = {"/usr/bin/python3.13": kshield.X_SCRIPT, "/usr/bin/bash": kshield.X_SCRIPT, "/usr/bin/lua": 0}
        with mock.patch.object(up, "interpreters", lambda: progs):
            self.assertEqual(up._profile_items(prof), {"web.service|/usr/bin/python3.13|scriptw",
                                                       "system-jobs.slice|/usr/bin/bash|scriptw"})

    def test_accepting_it_once_is_enough(self):
        from arx.modules import baseline, profile
        book = {}
        with mock.patch.object(baseline, "accept", lambda s, i: True), mock.patch.object(profile, "load", lambda: book), \
                mock.patch.object(profile, "_save", lambda st: None):
            self.assertTrue(up.accept("system-web.slice|/usr/bin/python3.13|scriptw"))
        self.assertEqual(profile._accepted_scripts("system.slice/system-web.slice/web@4.service", book), {"python3.13"})
        self.assertFalse(up.accept("nothing"))

    def test_accepting_it_changes_the_file_the_guard_watches(self):
        from arx.modules import baseline, events
        from pathlib import Path
        path = up.mark()
        self.assertIn(path, events.watch_files())
        before = os.stat(path).st_ino, Path(path).read_bytes()
        self.assertEqual(up.mark(), path)
        self.assertEqual((os.stat(path).st_ino, Path(path).read_bytes()), before)
        with mock.patch.object(baseline, "accept", lambda s, i: True):
            self.assertTrue(up.accept("web.service|/usr/bin/python3.13|execmem"))
        self.assertNotEqual((os.stat(path).st_ino, Path(path).read_bytes()), before)


class Programs(unittest.TestCase):
    def test_a_finished_program_is_found_next_to_its_unit(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            os.makedirs(os.path.join(d, "opt", "bin"))
            os.makedirs(os.path.join(d, "units", "a.service.d"))
            start, exe = os.path.join(d, "opt", "start"), os.path.join(d, "opt", "bin", "job")
            for p in (start, exe):
                open(p, "w").close()
                os.chmod(p, 0o755)
            with open(os.path.join(d, "units", "a.service.d", "x.conf"), "w", encoding="utf-8") as fh:
                fh.write(f"[Service]\nExecStart=\nExecStart=-{start} --now\n")
            ino, units = os.stat(exe).st_ino, (os.path.join(d, "units"),)
            self.assertEqual(up.find_exe(ino, "a.service", (), units), exe)
            self.assertEqual(up.find_exe(ino, "a.service", (), units), exe)
            self.assertIsNone(up.find_exe(ino, "b.service", (), units))
            self.assertIsNone(up.find_exe(0, "a.service", (), units))
            names = os.path.join(d, "names")
            os.mkdir(names)
            os.symlink(exe, os.path.join(names, "job"))
            os.symlink("nowhere", os.path.join(names, "gone"))
            self.assertEqual(up.find_exe(ino, "c.service", (names,), units), exe)

    def test_only_what_generates_code_on_its_own_is_left_alone(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            for n in ("python3.11", "perl", "node", "luajit", "cat", "php8.4"):
                open(os.path.join(d, n), "w").close()
            with mock.patch.object(up, "_running", lambda: set()), mock.patch.object(up, "_MODPHP", ()):
                for jit in (True, False):
                    with mock.patch.object(up, "php_jit", lambda *a, jit=jit: jit):
                        got = {os.path.basename(p): bits for p, bits in up.interpreters((d,)).items()}
                    self.assertTrue(got["python3.11"] & kshield.X_INTERP)
                    self.assertTrue(got["perl"] & kshield.X_INTERP and got["perl"] >> kshield.X_FAMILY_SHIFT == up.family("perl"))
                    self.assertFalse(got.get("node", 0) & kshield.X_INTERP)
                    self.assertFalse(got.get("luajit", 0) & kshield.X_INTERP)
                    self.assertNotIn("cat", got)
                    self.assertEqual(bool(got["php8.4"] & kshield.X_INTERP), not jit)

    def test_php_generates_code_when_its_configuration_says_so(self):
        cases = (("", False), ("opcache.jit_buffer_size=64M\n", True), ("opcache.jit=off\nopcache.jit_buffer_size=64M\n", False),
                 ("opcache.jit=tracing\n", True), ("opcache.jit=tracing\nopcache.jit_buffer_size=0\n", False),
                 ("; opcache.jit_buffer_size=64M\n", False), ("php_admin_value[opcache.jit_buffer_size] = 8M\n", True))
        for text, want in cases:
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "a.ini"), "w", encoding="utf-8") as fh:
                    fh.write(text)
                self.assertEqual(up.php_jit((d,)), want, text)


class Reading(unittest.TestCase):
    """Dónde lee cada intérprete su guion."""
    def test_the_options_that_take_a_value_are_those_of_execwatch(self):
        from arx.modules import execwatch
        table = up.option_table()
        self.assertEqual(len(table), up.FAMILIES * 128)
        for names, letters, takes, _script in execwatch._FAMILIES:
            row = table[up.family(names[0]) * 128:][:128]
            for o in takes:
                if len(o) == 2 and o[0] == "-":
                    with self.subTest(program=names[0], option=o):
                        self.assertTrue(row[ord(o[1])] & up.REST or row[ord(o[1])] == up.SHELL_O)
            for c in letters:
                with self.subTest(program=names[0], option=c):
                    self.assertTrue(row[ord(c)] & up.INLINE or row[ord(c)] & up.CODE)

    def test_each_name_has_its_family(self):
        for name, like in (("python3.13", "python"), ("bash", "sh"), ("perl5.40", "perl"), ("ruby3.3", "ruby"), ("lua5.4", "lua")):
            self.assertEqual(up.family(name), up.family(like), name)
        self.assertEqual((up.family("perl"), up.family("php8.4"), up.family("php-fpm8.4"), up.family("php-cgi")),
                         (up.PERL, up.PHP, up.SERVER, up.SERVER))
        self.assertEqual(up.family("cat"), up.FAMILIES - 1)

    def test_no_two_long_options_look_the_same(self):
        words = up._LONG_INLINE + up._LONG_VALUE + up._LONG_SCRIPT
        self.assertEqual(len({up.digest(w.encode()) for w in words}), len(set(words)))

    def test_the_text_a_unit_carries_is_its_own(self):
        ev = {"hook": "anonscript", "unit": "job@1.service", "exe": "/usr/bin/python3.13", "comm2": "memfd:data-fd",
              "b": up.BY_STDIN, "denied": False, "pid": 5}
        def sev():
            return [f["sev"] for f in kshield.findings_for(ev, {"pid": 5}, "job", None, "apuntado", "service")]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(up.own_input, "__defaults__", ((d,),)):
            self.assertEqual((up.own_input(ev), sev()), (None, ["low"]))            # la unidad ya no está
            unit = Path(d, "job@.service")
            unit.write_text("[Service]\nExecStart=/usr/bin/python3 -\n# StandardInputText=x\n")
            self.assertEqual((up.own_input(ev), sev()), (False, ["crit"]))
            Path(d, "job@1.service.d").mkdir()
            Path(d, "job@1.service.d", "in.conf").write_text("[Service]\nStandardInputText=print(1)\n")
            self.assertEqual((up.own_input(ev), sev()), (True, []))
            for other in ({"b": 0}, {"comm2": "memfd:x"}, {"unit": ""}):
                self.assertFalse(up.own_input({**ev, **other}))
            ev["denied"] = True
            self.assertEqual(sev(), ["crit"])


class LastKnown(Case):
    """What the gate does with an account whose directory does not answer."""

    def setUp(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(d) / "accounts.json"
        self.passwd, self.group = os.path.join(d, "passwd"), os.path.join(d, "group")
        with open(self.passwd, "w", encoding="utf-8") as fh:
            fh.write("root:x:0:0::/root:/bin/sh\nop:x:1000:1000::/home/op:/bin/sh\nguest:x:1001:1001::/home/g:/bin/sh\n")
        with open(self.group, "w", encoding="utf-8") as fh:
            fh.write("sudo:x:27:op\nop:x:1000:\nguest:x:1001:\n")
        self.now, self.mono, self.sessions = 1_000_000.0, 500.0, {}

    def past(self):
        local = lastknown.Local(self.passwd, self.group)
        local.read()
        return lastknown.Past(self.path, local, lambda uid: self.sessions.get(uid, set()), lambda: self.now,
                              lambda: self.mono)

    def settle(self, past, known, slices=None):
        out = past.settle(known, set(known) if slices is None else slices)
        return out, past.unproven

    def test_a_new_account_waits_a_minute(self):
        p = self.past()
        self.assertEqual(self.settle(p, {1000: True, 7000: None}), ({1000: True, 7000: None}, set()))
        self.mono += lastknown.WAIT_S - 1
        self.assertEqual(self.settle(p, {1000: True, 7000: None})[1], set())
        self.mono += 1
        self.assertEqual(self.settle(p, {1000: True, 7000: None}), ({1000: True, 7000: None}, {7000}))
        self.assertEqual(self.settle(p, {1000: True, 7000: False}), ({1000: True, 7000: False}, set()))

    def test_without_a_known_administrator_nobody_is_pending(self):
        p = self.past()
        for known in ({7000: None}, {0: True, 7000: None}):
            self.settle(p, known, {7000})
            self.mono += 100
            self.assertEqual(self.settle(p, known, {7000})[1], set())
        self.assertEqual(self.settle(p, {0: True, 7000: None})[1], {7000})

    def test_what_was_last_known_survives_a_restart(self):
        p = self.past()
        self.settle(p, {1000: True, 7000: True, 7001: False, 1001: False}, {1000, 7000, 7001, 1001})
        self.sessions = {7001: {7001}}
        self.mono += 2
        self.settle(p, {1000: True, 7000: True, 7001: False, 1001: False})
        p.save()
        self.sessions = {}
        p = self.past()
        out, pending = self.settle(p, {1000: True, 7000: None, 7001: None, 1001: None})
        self.assertEqual((out[7000], out[7001], out[1001], pending), (True, False, None, {1001}))
        self.now += lastknown.NO_S + 1
        self.mono += 1
        self.assertEqual(self.settle(p, {1000: True, 7001: None}), ({1000: True, 7001: None}, set()))
        self.now += lastknown.YES_S
        self.mono += 1000
        self.assertEqual(self.settle(p, {1000: True, 7000: None}), ({1000: True, 7000: None}, set()))

    def test_a_local_administrator_that_cannot_be_asked_is_left_unknown(self):
        p = self.past()
        self.settle(p, {1000: True, 1001: True})
        self.mono += 1000
        self.assertEqual(self.settle(p, {1000: None, 1001: None}), ({1000: True, 1001: None}, set()))

    def test_the_groups_of_the_session_say_it(self):
        p = self.past()
        p.note_gids({27, 5000})
        self.sessions = {7000: {5000, 7000}, 7001: {27}, 7002: {7002}}
        self.mono += 1000
        out, pending = self.settle(p, {7000: None, 7001: False, 7002: False})
        self.assertEqual((out, pending), ({7000: True, 7001: True, 7002: False}, set()))
        self.assertEqual({u: r[0] for u, r in p.last.items()}, {7000: True, 7002: False})

    def test_a_session_keeps_the_group_for_a_while_only(self):
        p = self.past()
        self.settle(p, {7000: True, 1000: True})
        p.note_gids({27})
        self.sessions = {7000: {27}}
        for after, value, want in ((1, False, True), (lastknown.NO_S - 5, False, True), (10, False, False),
                                   (lastknown.AGAIN_S + 1, None, False)):
            self.mono += after
            self.now += after
            self.assertEqual(self.settle(p, {7000: value, 1000: True})[0][7000], want, (after, value))
        self.settle(p, {1000: True})
        self.assertEqual(p.ending, {})

    def test_a_clock_that_went_back_does_not_keep_a_yes(self):
        p = self.past()
        self.settle(p, {7000: True, 1000: True})
        self.assertIs(p._recent(7000, self.now), True)
        self.assertIsNone(p._recent(7000, self.now - 365 * 86400))

    def test_a_number_that_changed_hands_starts_again(self):
        p = self.past()
        self.settle(p, {1001: True, 1000: True})
        p.local.names.pop(1001)
        self.assertIsNone(p._recent(1001, self.now))

    def test_a_broken_or_newer_file_is_nothing(self):
        for text in ("", "{", '{"v": 2, "last": {"1": [true, 1, false]}}', '{"v": 1, "last": {"x": 1, "2": [1, 1, 1]}}'):
            self.path.write_text(text, encoding="utf-8")
            self.assertEqual(self.past().last, {})

    def test_a_slow_answer_does_not_hold_the_round(self):
        go, slices = threading.Event(), {1000: 11, 7000: 70}
        self.addCleanup(go.set)
        answers = {7000: True}
        with mock.patch.object(kguard.Accounts, "slices", lambda acc: dict(slices)), \
                mock.patch("arx.modules.admins.network_sources", lambda: True), \
                mock.patch("arx.modules.admins.admin_gids", lambda: {27, 5000}), \
                mock.patch.object(kguard, "_account_is_admin", lambda uid, **kw: go.wait(30) and answers.get(uid)):
            acc = kguard.Accounts(cgroup_root="/nonexistent", local_only=True, past=self.past())
            with mock.patch.object(acc.past.local, "read", lambda: None):
                t0 = time.monotonic()
                admins_, nonadmins, _ = acc.refresh()
                self.assertLess(time.monotonic() - t0, 5)
                self.assertEqual((admins_, nonadmins), ({1000: 11}, set()))
                go.set()
                end = time.monotonic() + 20
                while not acc.pending() and time.monotonic() < end:
                    time.sleep(0.01)
                admins_, nonadmins, changed = acc.refresh()
        self.assertEqual((admins_, nonadmins, changed), ({1000: 11, 7000: 70}, set(), True))
        self.assertFalse(acc.asker.fresh)

    def test_the_names_of_the_groups_are_read_the_same_way_apart(self):
        import pwd
        me = pwd.getpwuid(os.getuid())
        got = []
        t = threading.Thread(target=lambda: (admins.let_others_run(), got.append(admins._groups_of(me.pw_name, me.pw_gid))))
        t.start()
        t.join()
        self.assertEqual(got, [admins._groups_of(me.pw_name, me.pw_gid)])

    def _names(self, lookup):
        with open(self.passwd, "w", newline="\n") as f:
            f.write("root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\n")
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(admins, "network_sources", lambda *a: True).start()
        return lastknown.Names(self.past(), lookup, lambda: self.mono)

    def test_whoever_writes_a_name_down_does_not_wait_for_the_directory(self):
        gate, asked = threading.Event(), []
        self.addCleanup(gate.set)

        def lookup(uid):
            asked.append(uid)
            gate.wait(10)
            return f"u{uid}"
        names = self._names(lookup)
        t0 = time.monotonic()
        self.assertEqual(names.get(1000), "ana")                 # de aquí: ni se pregunta
        self.assertEqual(asked, [])
        self.assertEqual([names.get(u) for u in (7000, 7001, 7002, 7000)], [None] * 4)
        self.assertLess(time.monotonic() - t0, 2.0)
        gate.set()
        end = time.monotonic() + 10
        while names.get(7002) is None and time.monotonic() < end:
            time.sleep(0.01)
        self.assertEqual([names.get(u) for u in (7000, 7001, 7002)], ["u7000", "u7001", "u7002"])
        self.assertEqual(sorted(asked), [7000, 7001, 7002])      # una pregunta por cuenta

    def test_the_last_name_the_directory_gave_outlives_a_restart(self):
        names = self._names(lambda uid: "eva")
        end = time.monotonic() + 10
        while names.get(7000) is None and time.monotonic() < end:
            time.sleep(0.01)
        names.past.save()
        names.asker.judge = None
        again = lastknown.Names(self.past(), lambda uid: None, lambda: self.mono)
        self.assertEqual(again.get(7000), "eva")

    def test_the_gate_uses_those_names(self):
        from arx.modules import selfprotect
        names = self._names(lambda uid: None)
        with mock.patch.object(selfprotect, "_account_names", names):
            self.assertEqual((selfprotect._user(1000), selfprotect._user(None), selfprotect._user("x")), ("ana", None, None))

    def test_the_finding_says_the_account_could_not_be_checked(self):
        rec = {"action": "kcover", "hook": "memexec", "pid": 1, "uid": 7000, "loginuid": 7000, "class": "unknown",
               "denied": True, "comm": "x", "comm2": "y", "exe": "/usr/bin/x"}
        plain, = kguard.findings([rec])
        told, = kguard.findings([{**rec, "unproven": True}])
        self.assertEqual((plain["sev"], told["sev"]), ("med", "high"))
        self.assertIn("LDAP", told["why"])
        self.assertIn("Se corrige solo", told["why"])
        self.assertNotIn("LDAP", plain["why"])

    def test_only_the_hooks_that_say_so_look_at_it(self):
        for hook in kguard.UNPROVEN_HOOKS:
            self.assertIn(hook, (*kguard.HOOKS, *kshield.FILTERS))
        self.assertTrue(kshield.C_ALL & kshield.C_UNPROVEN)
        self.assertEqual(kshield.C_UNPROVEN, 1 << kguard.CLS_UNPROVEN)


import test_0112_lim_kernel_root as lim  # noqa: E402


@unittest.skipUnless(lim._ready(), f"root on Linux with bpf in lsm=, BTF, a session with loginuid and the account {lim.USER}")
class Kernel(unittest.TestCase):
    """The programs loaded in a kernel: a service per unit name, and a session of each kind."""
    UNIT = "arx-poderes-test.service"
    MAP = ("import mmap,sys\ntry:\n m=mmap.mmap(-1,4096,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,7)\n"
           "except OSError as e:\n sys.exit(e.errno)\n")

    @classmethod
    def setUpClass(cls):
        cls.lin = kshield.Lineage()
        try:
            cls.kc = kguard.KernelCover(lineage=cls.lin)
        except kshield.b.BpfError as e:
            cls.lin.close()
            raise unittest.SkipTest(str(e)) from None
        cls.addClassCleanup(cls.lin.close)
        cls.addClassCleanup(cls.kc.close)
        cls.kc.set_mounted(kguard.mounted_devs())
        cls.kc.shield.refresh()
        cls.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS)

    def setUp(self):
        self.kc.maps.set_accounts({0: 1}, set())
        self.kc.drain()

    def events(self, hook):
        time.sleep(0.2)
        return [e for e in self.kc.drain() if e["hook"] == hook]

    def service(self):
        import shlex
        import subprocess
        prog = os.path.realpath("/usr/bin/python3")
        return subprocess.run(f"systemd-run -q --wait --collect --unit={self.UNIT} {prog} -c {shlex.quote(self.MAP)}",
                              shell=True, capture_output=True, timeout=60).returncode, prog

    def powers(self, items=(), units=(), on=()):
        self.kc.shield.set_powers({"v": up.VERSION, "items": sorted(items), "units": list(units), "on": list(on)})
        self.kc.set_powers_on(bool(on))
        self.addCleanup(self.kc.set_powers_on, False)

    def test_everything_loads(self):
        self.assertEqual(self.kc.why, {})
        self.assertTrue({"memexec", "mmapx", "memopen", "mprot", "heapx", "setuid"} <= set(self.kc.loaded))

    def test_a_service_only_does_what_was_learned_of_it(self):
        self.powers()
        rc, prog = self.service()
        ev = self.events("execmem")
        self.assertEqual((rc, [e["denied"] for e in ev], {e.get("unit") for e in ev}), (0, [False], {self.UNIT}))
        self.powers((), [self.UNIT], up.POWERS)
        rc, _ = self.service()
        self.assertNotEqual(rc, 0)
        self.assertTrue(all(e["denied"] for e in self.events("execmem")))
        self.powers([up.item(self.UNIT, prog, "execmem")], [self.UNIT], up.POWERS)
        self.assertEqual((self.service()[0], self.events("execmem")), (0, []))

    def test_what_a_service_is_given_to_read_is_its_own(self):
        import subprocess
        prog = os.path.realpath("/usr/bin/python3")
        with tempfile.TemporaryDirectory() as d:
            data = Path(d, "job.py")
            data.write_text("import sys\nsys.stdin.read()\n")
            for extra, words in ((["-p", f"StandardInput=file:{data}"], [prog, "-"]),
                                 (["-p", f"StandardInput=file:{data}"], [prog, "-W", "ignore", str(data)]),
                                 ([], ["/bin/sh", "-c", f"echo pass | {prog} -"])):
                rc = subprocess.run(["systemd-run", "-q", "--wait", "--collect", f"--unit={self.UNIT}", *extra, *words],
                                    capture_output=True, timeout=60).returncode
                self.assertEqual((rc, [e for e in self.events("anonscript") if e["denied"]]), (0, []), words)

    def test_an_account_that_could_not_be_checked(self):
        lu, slices = lim.loginuid(), kguard.Accounts(judge=lambda uid: None).slices()
        py = lim.MEMFD_EXEC.format(flags=0, src="/usr/bin/true", seal="")
        for unproven, want in ((set(), 0), ({lu}, 101), (set(), 0)):
            self.kc.maps.set_accounts({0: 1}, set(), slices, unproven=unproven)
            rc, out = lim.sh(lim.as_user(py))
            self.assertEqual(rc, want, out)
            ev = self.events("memexec")
            self.assertEqual([(e["class"], e["denied"], bool(e.get("unproven"))) for e in ev][:1],
                             [("unknown", bool(unproven), bool(unproven))])
        self.kc.maps.set_accounts({0: 1}, set(), slices, unproven={lu})
        for cmd in (lim.as_user("import subprocess,ctypes;print(subprocess.check_output(['id']))"), "id", "su root -c id",
                    lim.as_user(lim.SHARED_EXEC), lim.as_user(self.MAP)):
            self.assertEqual(lim.sh(cmd)[0], 0, cmd)
        self.assertEqual([e for e in self.kc.drain() if e["denied"]], [])
        self.kc.maps.set_accounts({0: 1, lu: slices.get(lu, 1)}, set(), slices, unproven={lu})
        self.assertEqual(lim.sh(lim.as_user(py))[0], 0)        # administers: that is what counts


if __name__ == "__main__":
    unittest.main()
