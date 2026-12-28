"""0.1.3 · las versiones de recuperación: las hace, las cuenta y las quita Arx (recovery, snapkeep), las guarda el núcleo
(keepguard) y una cuenta puede quitarlas antes de tiempo (`arx recover --drop`)."""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, cli, config, runcmd  # noqa: E402
from arx.modules import filecopy, firstcopy, guard, keepguard, ransomware, recovery, selfprotect, snapkeep  # noqa: E402
from _cuentas_fake import CLI, GUARD, KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402,F401  (pids inventados: su /proc, simulado)

DAY = 86400
GUARD_RUNNING = selfprotect._guard_running
T0 = 1_790_000_000.0


class ZfsHolds(unittest.TestCase):
    def setUp(self):
        self.ran, self.held = [], set()
        for p in (mock.patch.object(snapkeep, "_left", [False]), mock.patch.object(snapkeep, "_holding", set())):
            p.start()
            self.addCleanup(p.stop)

    def run_(self, argv, timeout=0):
        self.ran.append(argv[1])
        names = [a for a in argv[2:] if "@" in a]
        if argv[1] == "holds":
            return 0, "".join(f"{n}\tarx\tmon jan  1  0:00 2026\n" for n in names if n in self.held)
        (self.held.update if argv[1] == "hold" else self.held.difference_update)(names)
        return 0, ""

    def test_each_version_is_held_once(self):
        self.held.add("t/d@arx-1")
        self.assertTrue(snapkeep.hold(self.run_, "t/d", ["arx-1", "arx-2"]))
        self.assertEqual((self.ran, self.held), (["holds", "hold"], {"t/d@arx-1", "t/d@arx-2"}))
        snapkeep.hold(self.run_, "t/d", ["arx-1", "arx-2"])
        self.assertEqual(self.ran, ["holds", "hold"])            # ya se sabe: ni un programa más

    def test_an_authorized_stop_lets_go_of_all_and_holds_no_more(self):
        snapkeep.hold(self.run_, "t/d", ["arx-1", "arx-2"])
        self.assertTrue(snapkeep.let_go(self.run_))
        self.assertEqual(self.held, set())
        snapkeep.hold(self.run_, "t/d", ["arx-3"])
        self.assertEqual(self.held, set())

    def test_the_guardian_lets_go_before_leaving(self):
        for e in (recovery._go, recovery._wake, recovery._rush):         # las del proceso: que no lleguen a otra prueba
            self.addCleanup(e.clear)
        with mock.patch.object(snapkeep, "let_go") as z, mock.patch("arx.modules.ransomware.let_go") as r:
            guard._leaving()
        self.assertEqual((z.call_count, r.call_count), (1, 1))


class WhatStaysHeld(unittest.TestCase):
    """Lo que `zfs release` no pudo soltar sigue contando como retenido."""

    def test_one_that_fails_does_not_keep_the_others(self):
        with mock.patch.object(snapkeep, "_holding", {"t/a@arx-1", "t/b@arx-2"}), \
                mock.patch.object(snapkeep, "_closed", False, create=True):
            self.assertFalse(snapkeep.let_go(lambda a, t=0: (1, "dataset is busy") if "t/a@arx-1" in a else (0, "")))
            self.assertEqual(snapkeep._holding, {"t/a@arx-1"})
            self.assertTrue(snapkeep.let_go(lambda a, t=0: (1, "no such tag on this dataset")))

    def test_uninstalling_lets_go_of_the_ones_left_by_another_run(self):
        held = {"t/a@arx-20260101T000000": "1", "t/a@mia": "1", "t/b@arx-20260102T000000": "2",
                "t/b@arx-20260103T000000": "0"}
        asked = []

        def run(argv, timeout=0):
            if argv[1] == "list":
                return 0, "".join(f"{n}\t{r}\n" for n, r in held.items())
            asked.append(argv[3:])
            return (0, "") if argv[3:] == ["t/a@arx-20260101T000000"] else (1, "dataset is busy")
        with mock.patch.object(snapkeep.os.path, "isdir", lambda p: True), mock.patch.object(runcmd, "tool", lambda n: n):
            self.assertEqual(snapkeep.free_all(run), ["t/b@arx-20260102T000000"])
        self.assertEqual(asked[0], ["t/a@arx-20260101T000000", "t/b@arx-20260102T000000"])
        self.assertFalse(any("@mia" in n for a in asked for n in a))

    def test_removing_the_package_lets_go_of_them_too(self):
        root = Path(__file__).resolve().parent.parent / "packaging"
        for name in ("build-deb.sh", "build-rpm.sh"):
            text = (root / name).read_text(encoding="utf-8").replace("\\$", "$")
            block = re.search(r"^ *(timeout -k 5 60 sh -c 'zfs list.*?' \|\| true)$", text, re.S | re.M).group(1)
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                tools = {"timeout": 'shift 3; exec "$@"',
                         "zfs": 'if [ "$1" = list ]; then printf "t/a b@arx-20260101T000000\\t1\\nt/a@mia\\t1\\n'
                                't/b@arx-20260102T000000\\t2\\nt/b@arx-20260103T000000\\t0\\n"; exit; fi\n'
                                f'echo "$*" >> "{d}/asked"; cat; exit 1'}
                for tool, body in tools.items():
                    Path(d, tool).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                    os.chmod(os.path.join(d, tool), 0o755)
                r = subprocess.run(["sh", "-ec", block + "\necho sigue"], capture_output=True, text=True, timeout=30,
                                   env={**os.environ, "PATH": d + os.pathsep + os.environ["PATH"]})
                self.assertEqual((r.returncode, r.stdout), (0, "sigue\n"), r.stderr)
                self.assertEqual(Path(d, "asked").read_text(encoding="utf-8").splitlines(),
                                 ["release arx t/a b@arx-20260101T000000", "release arx t/b@arx-20260102T000000"])


class ThinVolumes(unittest.TestCase):
    def test_what_lvs_says(self):
        out = "  datos|1||Vwi-aotz--\n  arx-20260101T000000|7|datos|Vri---tz-k\n  pool|||twi-aotz--\n"
        got = snapkeep.thin(lambda argv, t=0: (0, out), "vg")
        self.assertEqual(got["arx-20260101T000000"], {"id": "7", "origin": "datos", "ro": True})
        self.assertFalse(got["datos"]["ro"])
        self.assertIsNone(snapkeep.thin(lambda argv, t=0: (5, ""), "vg"))


class _Volumes(unittest.TestCase):
    """Un volumen de mentira: `self.disk` es lo que hay en él, {versión: número}."""
    KIND = "btrfs"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.disk, self.n, self.taken, self.dropped, self.stuck = {}, 100, [], [], set()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp, "ARX_CONFIG_DIR": self.tmp}),
                  mock.patch.object(recovery, "_backend_cached", lambda root, cfg, now: self.back(root)),
                  mock.patch.object(recovery, "fs_id", lambda b: self.fs), mock.patch.object(recovery, "take", self.take),
                  mock.patch.object(recovery, "drop", self.drop),
                  mock.patch.object(recovery, "existing", lambda b: dict(self.disk)),
                  mock.patch.object(recovery, "_run", lambda argv, timeout=0: self.ran.append(argv) or (0, ""))):
            p.start()
            self.addCleanup(p.stop)
        self.fs, self.ran = "uno", []

    def back(self, root):
        return {"root": root, "kind": self.KIND, "mount": "/srv", "subvol": "/srv", "vg": "vg", "lv": "datos", "source": "/dev/x"}

    def take(self, b, now, cfg=None):
        name = recovery.PREFIX + recovery._stamp(now)
        if name in self.disk:
            return None, "File exists"
        self.n += 1
        self.disk[name] = str(self.n)
        self.taken.append(b["root"])
        return name, None

    def drop(self, b, name):
        if name in self.stuck:
            return False
        self.dropped.append(name)
        return self.disk.pop(name, None) is not None

    def names(self, root):
        return [v["name"] for v in recovery.versions(root)]


class TheVersionsOfAVolume(_Volumes):
    def test_two_roots_of_one_volume_share_each_snapshot(self):
        self.assertEqual(recovery.tick(["/srv/a", "/srv/b"], {}, T0), [])
        self.assertEqual(self.taken, ["/srv/a"])
        self.assertEqual(self.names("/srv/a"), self.names("/srv/b"))

    def test_a_shared_one_goes_when_the_last_root_lets_it_go(self):
        recovery.tick(["/srv/a", "/srv/b"], {}, T0)
        d = recovery._load()
        a, b = d["roots"]["/srv/a"], d["roots"]["/srv/b"]
        recovery._bye(d, a, self.back("/srv/a"), list(a["versions"]), ["/srv/a", "/srv/b"])
        self.assertEqual((self.dropped, a["versions"]), ([], []))
        recovery._bye(d, b, self.back("/srv/b"), list(b["versions"]), ["/srv/a", "/srv/b"])
        self.assertEqual((len(self.dropped), self.disk), (1, {}))

    def test_rotation_says_nothing(self):
        for h in range(60):
            self.assertEqual(recovery.tick(["/srv/a"], {}, T0 + h * 3600), [])
        self.assertEqual(sorted(self.disk), self.names("/srv/a"))
        self.assertLess(len(self.disk), 30)

    def test_one_gone_or_changed_is_said_and_another_is_made_at_once(self):
        for change in (lambda n: self.disk.pop(n), lambda n: self.disk.update({n: "9999"})):
            with self.subTest():
                recovery.tick(["/srv/a"], {}, T0)
                name = self.names("/srv/a")[-1]
                change(name)
                found = recovery.tick(["/srv/a"], {}, T0 + 60)
                self.assertEqual([(f["sev"], f["kind"], f["fp_key"].split("|")[1]) for f in found],
                                 [("high", "recovery", "lost")])
                self.assertIn(name, found[0]["detail"])
                self.assertNotIn(name, self.names("/srv/a"))
                self.assertEqual(len(self.names("/srv/a")), 1)
                self.assertEqual(recovery.tick(["/srv/a"], {}, T0 + 120), [])
                self.disk.clear()
                recovery._save({"roots": {}})

    def test_one_that_arx_was_removing_is_not_said(self):
        recovery.tick(["/srv/a"], {}, T0)
        d = recovery._load()
        r = d["roots"]["/srv/a"]
        self.stuck.add(r["versions"][0]["name"])       # el guardián cayó a mitad: se fue del disco y no del estado
        recovery._bye(d, r, self.back("/srv/a"), list(r["versions"]), ["/srv/a"])
        recovery._save(d)
        self.disk.clear()
        self.assertEqual(recovery.tick(["/srv/a"], {}, T0 + 60), [])

    def test_what_no_root_names_goes_when_it_is_old(self):
        old, young = "arx-" + recovery._stamp(T0 - 8 * DAY), "arx-" + recovery._stamp(T0 - DAY)
        recovery.tick(["/srv/a"], {}, T0 - 9 * DAY)
        self.disk.update({old: "1", young: "2"})
        recovery.tick(["/srv/a"], {}, T0)
        self.assertNotIn(old, self.disk)
        self.assertIn(young, self.disk)
        recovery.drop_asked([{"root": "/srv/a", "name": "all"}])
        self.assertEqual(self.disk, {})

    def test_a_loss_in_a_shared_volume_is_said_once(self):
        recovery.tick(["/srv/a", "/srv/b"], {}, T0)
        self.disk.clear()
        self.assertEqual(len(recovery.tick(["/srv/a", "/srv/b"], {}, T0 + 60)), 1)

    def test_not_knowing_is_not_that_they_are_gone(self):
        recovery.tick(["/srv/a"], {}, T0)
        with mock.patch.object(recovery, "existing", lambda b: None):
            self.assertEqual(recovery.tick(["/srv/a"], {}, T0 + 60), [])
        self.assertEqual(len(self.names("/srv/a")), 1)

    def test_another_volume_in_its_place_is_said_and_the_same_one_seen_otherwise_keeps_them(self):
        recovery.tick(["/srv/a"], {}, T0)
        self.fs = "dos"                                  # el mismo volumen, con otro nombre: sus versiones están
        self.assertEqual(recovery.tick(["/srv/a"], {}, T0 + 60), [])
        self.assertEqual(len(self.names("/srv/a")), 2)
        self.fs = "tres"
        self.disk.clear()
        found = recovery.tick(["/srv/a"], {}, T0 + 120)
        self.assertEqual([(f["sev"], f["fp_key"].split("|")[1]) for f in found], [("med", "moved")])

    def test_of_a_root_no_longer_watched_the_old_ones_go(self):
        recovery.tick(["/srv/a"], {}, T0)
        recovery.tick(["/home"], {}, T0 + DAY)
        self.assertEqual(len(self.names("/srv/a")), 1)
        recovery.tick(["/home"], {}, T0 + 9 * DAY)
        self.assertEqual(self.names("/srv/a"), [])

    def test_the_ones_an_account_asked_for(self):
        for h in range(3):
            recovery.tick(["/srv/a", "/srv/b"], {}, T0 + h * 3600)
        first = self.names("/srv/a")[0]
        self.assertEqual(recovery.drop_asked([{"root": "/srv/a", "name": first}]), [first])
        self.assertEqual([len(self.names(r)) for r in ("/srv/a", "/srv/b")], [2, 2])
        recovery.drop_asked([{"root": "/srv/a", "name": "all"}, {"root": "/no", "name": "all"}])
        self.assertEqual((self.names("/srv/a"), self.names("/srv/b"), self.disk), ([], [], {}))
        self.assertEqual(recovery.tick(["/srv/a", "/srv/b"], {}, T0 + 2 * 3600 + 60), [])     # ni un aviso


class TwoVolumes(_Volumes):
    """Las versiones de dos volúmenes hechas a la vez se llaman igual."""

    def setUp(self):
        super().setUp()
        self.disks = {"/srv": {}, "/var": {}}
        for name, f in (("existing", lambda b: dict(self.disks[b["mount"]])), ("take", self.take_on),
                        ("drop", lambda b, n: self.disks[b["mount"]].pop(n, None) is not None)):
            p = mock.patch.object(recovery, name, f)
            p.start()
            self.addCleanup(p.stop)

    def back(self, root):
        m = "/" + root.split("/")[1]
        return {**super().back(root), "mount": m, "subvol": m}

    def take_on(self, b, now, cfg=None):
        name = recovery.PREFIX + recovery._stamp(now)
        self.disks[b["mount"]][name] = "7"
        return name, None

    def test_asked_together_each_one_goes(self):
        recovery.tick(["/srv/a", "/var/b"], {}, T0)
        done = recovery.drop_asked([{"root": "/srv/a", "name": "all"}, {"root": "/var/b", "name": "all"}])
        self.assertEqual((len(done), self.disks), (2, {"/srv": {}, "/var": {}}))
        self.assertEqual((self.names("/srv/a"), self.names("/var/b")), ([], []))


class OneAtATime(_Volumes):
    def test_asked_while_one_is_being_made_it_waits_its_turn(self):
        got = []

        def take(b, now, cfg=None):
            got.append(recovery.drop_asked([{"root": "/srv/a", "name": "all"}]))
            return self.take(b, now)
        with mock.patch.object(recovery, "take", take):
            recovery.tick(["/srv/a"], {}, T0)
        self.assertEqual((got, self.names("/srv/a")), ([None], sorted(self.disk)))

    @unittest.skipIf(config.fcntl is None, "sin flock")
    def test_another_process_with_them_is_waited_for(self):
        with config.locked("recovery"):
            pass
        with open(config._lock_path(config.state_dir(), "recovery"), "rb") as f, \
                mock.patch.object(recovery, "DROP_LOCK_S", 0.05), mock.patch.object(recovery, "TICK_LOCK_S", 0.05), \
                mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: None):
            config.fcntl.flock(f, config.fcntl.LOCK_EX)
            self.assertEqual(recovery.ask_drop("/srv/a", "all"), recovery.BUSY)
            self.assertEqual((recovery.tick(["/srv/a"], {}, T0), self.taken), ([], []))
        self.assertEqual(recovery.tick(["/srv/a"], {}, T0), [])
        self.assertEqual(self.taken, ["/srv/a"])

    def test_what_could_not_be_removed_yet_is_not_forgotten(self):
        recovery.tick(["/srv/a"], {}, T0)
        self.addCleanup(recovery._owed.clear)
        self.addCleanup(recovery._ask.__setitem__, 0, recovery._ask[0])
        recovery._ask[0] = True
        with mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: None):
            recovery._drops()
        self.assertTrue(recovery._ask[0])                          # el gate no contestó: se vuelve a preguntar
        answer = {"ok": True, "drops": [{"root": "/srv/a", "name": "all"}]}
        with mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: answer), \
                mock.patch.object(recovery, "drop_asked", lambda asks: None):
            recovery._drops()
        self.assertEqual((recovery._ask[0], recovery._owed), (False, answer["drops"]))
        recovery._drops()
        self.assertEqual((recovery._owed, self.disk), ([], {}))


class WhenTheVolumeIsNotThere(_Volumes):
    """Un disco que no arrancó, un `umount` o un `zpool export`: la carpeta es la del volumen de encima."""

    def setUp(self):
        super().setUp()
        self.root = os.path.join(os.path.realpath(self.tmp), "vol")
        os.mkdir(self.root)
        self.table = [{"mount": "/"}, {"mount": self.root}]
        self.at = self.root
        p = mock.patch.object(recovery, "mounts", lambda: self.table)
        p.start()
        self.addCleanup(p.stop)

    def back(self, root):
        return {**super().back(root), "mount": self.at, "subvol": self.at}

    def gone(self):
        self.table, self.at, self.fs, self.disk = [{"mount": "/"}], "/", "otro", {}

    def test_its_versions_wait_for_it(self):
        recovery.tick([self.root], {}, T0)
        kept, had = dict(self.disk), self.names(self.root)
        self.gone()
        for t in (60, 3600, 40 * DAY):                             # vacía, no hay nada nuevo que guardar
            self.assertEqual(recovery.tick([self.root], {}, T0 + t), [])
        self.assertEqual((self.names(self.root), self.disk, self.dropped), (had, {}, []))
        self.assertIn(self.root, recovery._load()["roots"][self.root]["error"])
        self.table, self.at, self.fs, self.disk = [{"mount": "/"}, {"mount": self.root}], self.root, "uno", kept
        self.assertEqual(recovery.tick([self.root], {}, T0 + 41 * DAY), [])
        self.assertIsNone(recovery._load()["roots"][self.root].get("error"))
        self.assertIn(self.names(self.root)[-1], self.disk)

    def test_if_the_data_live_there_now_they_have_their_versions(self):
        recovery.tick([self.root], {}, T0)
        self.gone()
        Path(self.root, "a").write_text("a")
        recovery.tick([self.root], {}, T0 + 60)
        self.assertEqual(self.disk, {})
        recovery.tick([self.root], {}, T0 + 60 + DAY)
        self.assertEqual(self.names(self.root), sorted(self.disk))
        self.assertEqual(len(self.disk), 1)


class TheNameOfAVolume(unittest.TestCase):
    """Un volumen de LVM que cambia de nombre estando montado."""

    def thin(self, **lvs):
        return mock.patch.object(snapkeep, "thin", lambda run, vg: {
            n.replace("_", "-"): {"id": i, "origin": o, "ro": True} for n, (i, o) in lvs.items()})

    def test_its_device_is_the_one_it_has_now(self):
        with tempfile.TemporaryDirectory() as d:
            n = os.stat(d).st_dev
            dm = os.path.join(d, f"{os.major(n)}:{os.minor(n)}", "dm")
            self.assertEqual(recovery._lv_device(d, "/dev/mapper/vg-datos", d), "/dev/mapper/vg-datos")
            os.makedirs(dm)
            Path(dm, "name").write_text("vg-otro\n")
            self.assertEqual(recovery._lv_device(d, "/dev/mapper/vg-datos", d), "/dev/mapper/vg-otro")

    def test_with_another_name_it_is_not_that_they_are_gone(self):
        b = {"root": "/srv", "kind": "lvm-thin", "vg": "vg", "lv": "datos", "mount": "/srv"}
        with self.thin(otro=("1", "p"), arx_20260101T000000=("2", "otro")):
            self.assertIsNone(recovery.existing(b))
            self.assertEqual(recovery.existing({**b, "lv": "otro"}), {"arx-20260101T000000": "2r"})

    def test_of_another_volume_that_was_removed_they_are_not_taken_as_its_own(self):
        b = {"root": "/srv", "kind": "lvm-thin", "vg": "vg", "lv": "datos", "mount": "/srv"}
        state = {"roots": {"/srv": {"versions": [{"name": "arx-20260102T000000"}]}}}
        with self.thin(datos=("1", ""), arx_20260101T000000=("2", ""), arx_20260102T000000=("3", "")), \
                mock.patch.object(recovery, "_load", lambda: state):
            self.assertEqual(set(recovery.existing(b)), {"arx-20260102T000000"})

    def test_if_lvm_does_not_answer_it_is_still_the_same(self):
        table = [{"mount": "/srv", "fstype": "ext4", "source": "/dev/mapper/vg-datos"}]
        with mock.patch.object(recovery, "_run", lambda *a, **k: (127, "TimeoutExpired")), \
                mock.patch.object(recovery, "_is_lvm", lambda d: True), mock.patch.object(recovery, "mount_of", lambda r, t: t[0]):
            b = recovery.backend_for("/srv", {}, table, which=lambda n: n)
        self.assertTrue(b["unsure"])
        self.assertEqual(recovery._settled_backend(b, {"kind": "lvm-thin", "vg": "vg", "lv": "datos"})["lv"], "datos")
        self.assertEqual(recovery._settled_backend(b, None)["kind"], "copies")

    def test_the_versions_of_before_the_change_still_count(self):
        b = {"root": "/srv", "kind": "copies"}
        with mock.patch.object(recovery, "fs_id", lambda b: "ext4|/dev/b|=9"), \
                mock.patch.object(recovery, "_old_fs_id", lambda b: "ext4|/dev/b|/"):
            self.assertTrue(recovery._same_fs("ext4|/dev/a|=9", b))
            self.assertTrue(recovery._same_fs("ext4|/dev/b|/", b))
            for was in (None, "", "ext4|/dev/a|=8", "xfs|/dev/b|=9", "ext4|/dev/a|/"):
                self.assertFalse(recovery._same_fs(was, b), was)

    def test_a_name_with_a_date_that_does_not_exist_is_of_someone_else(self):
        self.assertTrue(recovery._dated("arx-20261231T235959"))
        for n in ("arx-20261399T000000", "arx-20260230T000000", "arx-x", ""):
            self.assertFalse(recovery._dated(n), n)


class WhenThereIsNoRoom(_Volumes):
    KIND = "lvm-thin"

    def setUp(self):
        super().setUp()
        self.full = lambda: 50.0
        for p in (mock.patch.object(recovery, "_full", lambda b: self.full()),
                  mock.patch.object(recovery, "_store_of", lambda b: b and "uno")):
            p.start()
            self.addCleanup(p.stop)

    def back(self, root):
        return {**super().back(root), "pool": "p", "dataset": "p/d"}

    def fill(self, hours):
        for h in range(hours):
            recovery.tick(["/srv/a"], {}, T0 + h * 3600)
        return T0 + hours * 3600

    def refuse(self, b, now, cfg=None):
        return None, "full"

    def test_they_are_pruned_even_if_no_new_one_is_made(self):
        now = self.fill(24 * 5)
        self.assertGreater(len(self.disk), recovery.KEEP_HOURLY)
        with mock.patch.object(recovery, "take", self.refuse):
            recovery.tick(["/srv/a"], {}, now + 40 * 86400)
        self.assertEqual(len(self.disk), recovery.KEEP_HOURLY)
        self.assertEqual(self.names("/srv/a")[-1], max(self.disk))

    def test_the_oldest_ones_go_first_and_those_of_a_day_stay(self):
        now = self.fill(60)
        self.dropped.clear()
        self.full = lambda: 85.0
        with mock.patch.object(recovery, "take", self.refuse):
            out = recovery.tick(["/srv/a"], {}, now)
        self.assertEqual(self.dropped, sorted(self.dropped))
        left = [recovery._at(n) for n in self.disk]
        self.assertTrue(left and all(now - at < 86400 for at in left))
        self.assertEqual([f["fp_key"].split("|")[1] for f in out if f["sev"] == "low"], ["room"])

    def test_almost_full_only_the_last_one_stays(self):
        for kind in ("lvm-thin", "zfs"):
            self.KIND = kind
            now = self.fill(30)
            newest = max(self.disk)
            self.full = lambda: 97.0
            with mock.patch.object(recovery, "take", self.refuse):
                recovery.tick(["/srv/a"], {}, now)
            self.assertEqual(list(self.disk), [newest])
            self.full = lambda: 50.0
            shutil.rmtree(self.tmp)
            os.mkdir(self.tmp)
            self.disk.clear()

    def test_it_stops_when_there_is_room(self):
        now = self.fill(60)
        said = iter([90.0, 90.0, 88.0, 70.0] + [70.0] * 9)
        self.full = lambda: next(said)
        self.dropped.clear()
        with mock.patch.object(recovery, "take", self.refuse):
            recovery.tick(["/srv/a"], {}, now)
        self.assertLessEqual(len(self.dropped), 4)

    def test_nothing_goes_if_it_is_not_known(self):
        now = self.fill(30)
        before = dict(self.disk)
        self.full = lambda: None
        with mock.patch.object(recovery, "take", self.refuse):
            recovery.tick(["/srv/a"], {}, now)
        self.assertEqual(self.disk, before)


class HowFullItIs(unittest.TestCase):
    def full(self, b, said):
        with mock.patch.object(recovery, "_run", lambda argv, timeout=0: said):
            return recovery._full(b)

    def test_what_each_tool_says(self):
        thin, zfs = {"kind": "lvm-thin", "vg": "vg", "pool": "p"}, {"kind": "zfs", "dataset": "p/d"}
        self.assertEqual(self.full(thin, (0, "  83.20\n")), 83.2)
        self.assertEqual(self.full(zfs, (0, "50\t50\t0\n10\t50\t0\n")), 50.0)
        self.assertEqual(self.full(zfs, (0, "50\t50\t0\n19\t1\t20\n")), 95.0)       # la cuota del dataset
        for b, said in ((thin, (5, "")), (thin, (0, "nada")), (zfs, (1, "")), ({"kind": "btrfs"}, (0, "99")), ({}, (0, "99"))):
            self.assertIsNone(self.full(b, said))

    def test_no_new_one_in_a_full_pool_of_zfs(self):
        with mock.patch.object(recovery, "_full", lambda b: 96.0), mock.patch.object(recovery, "_run") as ran:
            name, why = recovery.take({"kind": "zfs", "dataset": "p/d", "mount": "/p", "root": "/p"}, T0)
        self.assertIsNone(name)
        self.assertIn("96", why)
        ran.assert_not_called()


class ThinVersions(_Volumes):
    KIND = "lvm-thin"

    def test_the_ones_of_before_become_read_only(self):
        name = "arx-20260101T000000"
        r = {"versions": [{"name": name, "at": T0}]}
        self.assertEqual(recovery._still_there(r, self.back("/srv"), {name: "7w"}), [])
        self.assertEqual(self.ran, [["lvchange", "-q", "-pr", f"vg/{name}"]])
        self.assertEqual(r["versions"][0]["id"], "7r")
        self.assertEqual(recovery._still_there(r, self.back("/srv"), {name: "7w"}), [name])    # escribible otra vez


class TheIdentityOfAFileSystem(unittest.TestCase):
    def test_the_number_it_keeps_itself(self):
        b = {"root": "/", "kind": "btrfs", "source": "/dev/x", "fstype": "btrfs"}
        with mock.patch.object(os, "statvfs", lambda p: mock.Mock(f_fsid=0xabc)):
            self.assertEqual(recovery.fs_id(b), "btrfs|/dev/x|=abc")
            self.assertTrue(recovery.fs_id({**b, "fstype": "xfs"}).endswith(f"|{os.stat('/').st_dev}"))
            with tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp, "ARX_CONFIG_DIR": tmp}), \
                    mock.patch.object(recovery, "_backend_cached", lambda r, c, n: b), \
                    mock.patch.object(recovery, "existing", lambda x: {"arx-20260101T000000": "5"}):
                recovery._save({"roots": {"/": {"fs": recovery._old_fs_id(b), "last_try": T0, "versions": [
                    {"name": "arx-20260101T000000", "at": T0}]}}})
                self.assertEqual(recovery.tick(["/"], {}, T0 + 60), [])
                self.assertEqual(len(recovery.versions("/")), 1)            # la de antes de actualizar sigue valiendo


class WhenOneOfTheirToolsRuns(unittest.TestCase):
    def setUp(self):
        self.addCleanup(recovery._wake.clear)
        recovery._wake.clear()

    def saw(self, comm, tools=True, until=0.0):
        with mock.patch.object(recovery, "_tools", [tools]), mock.patch.object(recovery, "_ours", [until]), \
                mock.patch.object(recovery, "open", lambda *a, **k: io.StringIO(comm + "\n"), create=True):
            recovery.saw(4242)
        got = recovery._wake.is_set()
        recovery._wake.clear()
        return got

    def test_the_versions_are_looked_at(self):
        self.assertTrue(self.saw("zfs"))
        self.assertTrue(self.saw("lvremove"))
        self.assertFalse(self.saw("bash"))
        self.assertFalse(self.saw("zfs", tools=False))                    # aquí no hay versiones de esas
        self.assertFalse(self.saw("zfs", until=time.monotonic() + 9))     # el que lanzó Arx


class AskedByAnAccount(_Gate):
    NAME = "arx-20260101T000000"

    def setUp(self):
        super().setUp()
        real, born = selfprotect._stat, {CLI: (1, 777), GUARD: (1, 555)}
        p = mock.patch.object(selfprotect, "_stat", lambda pid: born.get(pid) or real(pid))
        p.start()
        self.addCleanup(p.stop)
        self.start()

    def drop(self, name=NAME, root="/srv", grant=None):
        with mock.patch.object(self, "pid", CLI):
            return self.ask({"op": "version_drop", "root": root, "name": name, "grant": grant})

    def queue(self, pid):
        with mock.patch.object(selfprotect, "is_service_now", lambda p: p == GUARD), mock.patch.object(self, "pid", pid):
            return self.ask({"op": "version_drops"})

    def test_with_its_pass_the_guardian_gets_it_once(self):
        self.assertTrue(self.login("mperez", KEY))
        self.assertTrue(self.drop(grant=accounts._GATE["grant"])["ok"])
        self.assertFalse(self.queue(CLI)["ok"])                           # a otro no se le dan, y siguen ahí
        self.assertEqual(self.queue(GUARD)["drops"], [{"root": "/srv", "name": self.NAME}])
        self.assertEqual(self.queue(GUARD)["drops"], [])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_version_drop"])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("info", "self_authorized")])

    def test_without_it_nothing_is_asked(self):
        self.assertEqual(self.drop()["why"], "grant")
        self.assertEqual(self.queue(GUARD)["drops"], [])

    def test_only_a_folder_and_a_version_of_arx(self):
        self.assertTrue(self.login("mperez", KEY))
        g = accounts._GATE["grant"]
        for root, name in (("srv", "all"), ("/srv", "../x"), ("/srv", "mia"), (None, "all"), ("/srv", None)):
            with self.subTest(root=root, name=name):
                self.assertEqual(self.drop(name, root, g)["why"], "path")

    def test_a_volume_taken_away_is_said(self):
        found = selfprotect.findings([{"action": "self_keep_gone", "at": T0, "paths": ["/srv/.arx-snapshots"]}])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("med", "recovery")])


class TheCommand(unittest.TestCase):
    def go(self, have, why=None, allowed=True):
        out, have = io.StringIO(), list(have)

        def ask(root, name):
            if why is None:
                have[:] = [n for n in have if name not in ("all", n)]
            return why
        with mock.patch.object(recovery, "versions", lambda r: [{"name": n, "at": 0} for n in have]), \
                mock.patch.object(recovery, "ask_drop", ask), mock.patch.object(cli, "_authorized", lambda *a: allowed), \
                contextlib.redirect_stdout(out):
            return cli._drop_versions("/srv", "arx-1"), out.getvalue(), have

    def test_it_removes_one(self):
        self.assertEqual(self.go(["arx-1", "arx-2"])[::2], (0, ["arx-2"]))

    def test_it_says_the_names_there_are(self):
        rc, out, _ = self.go(["arx-2"])
        self.assertEqual(rc, 1)
        self.assertIn("arx-2", out)

    def test_while_one_is_being_made_it_says_to_run_it_again(self):
        rc, out, have = self.go(["arx-1"], why=recovery.BUSY)
        self.assertEqual((rc, have), (1, ["arx-1"]))
        self.assertIn("minuto", out)

    def test_not_authorized_changes_nothing(self):
        self.assertEqual(self.go(["arx-1"], allowed=False)[::2], (1, ["arx-1"]))
        self.assertEqual(self.go(["arx-1"], why="grant")[::2], (1, ["arx-1"]))


class WhereTheyAre(unittest.TestCase):
    """keepguard.Roots: las raíces que se guardan, en un sistema de ficheros de mentira."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.there = {}                                  # ruta → (clave, fsid)
        self.table = []
        self.sys = os.path.join(self.tmp, "sys")
        os.makedirs(os.path.join(self.sys, "ab"))
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp, "ARX_CONFIG_DIR": self.tmp}),
                  mock.patch("arx.config.standing_state_dir", lambda: Path(self.tmp)),
                  mock.patch("arx.modules.fusefence.mounts", lambda: self.table),
                  mock.patch.object(keepguard, "SYS_BTRFS", self.sys),
                  mock.patch.object(keepguard.Roots, "_key", staticmethod(lambda path, fsid: self.there.get(path))),
                  mock.patch.object(keepguard.Roots, "_fsid", staticmethod(lambda point: "ab"))):
            p.start()
            self.addCleanup(p.stop)
        self.r = keepguard.Roots()

    def mount(self, *points):
        self.table = [{"point": p, "root": r, "fstype": "btrfs", "dev": 0x30} for p, r in points]

    def test_the_copies_and_each_btrfs(self):
        self.there = {os.path.join(self.tmp, keepguard.COPIES_DIR): ((5, 1, 0), None), "/srv/.arx-snapshots": ((300, 9, 5), "ab")}
        self.mount(("/srv", "/"))
        self.assertEqual(self.r.look(), [])
        self.assertEqual(self.r.keys(), [(5, 1, 0), (300, 9, 5)])

    def test_it_stays_while_its_file_system_is_mounted_and_goes_after(self):
        self.there = {"/srv/.arx-snapshots": ((300, 9, 5), "ab")}
        self.mount(("/srv", "/"))
        self.r.look()
        self.there = {}
        self.mount(("/mnt", "/otro"))
        self.assertEqual((self.r.look(), self.r.keys()), ([], [(300, 9, 5)]))
        os.rmdir(os.path.join(self.sys, "ab"))
        self.mount()
        self.assertEqual([g["path"] for g in self.r.look()], ["/srv/.arx-snapshots"])
        self.assertEqual(self.r.keys(), [])

    def test_more_than_fit_the_ones_of_before_stay(self):
        most = keepguard.bpflsm.SEC_MAP_SPECS["keep"][2]
        copies = ((5, 1, 0), None)
        found = {copies[0]: {"fsid": None, "path": "copias"}}
        self.r.have = dict(found)
        found.update({(256, 100 + i, 5): {"fsid": str(i), "path": f"/n{i}"} for i in range(most)})
        old = [(256, 100 + i, 5) for i in range(most - 9, most)]
        self.r.have.update({k: found[k] for k in old})
        fit = self.r._fit(found)
        self.assertLessEqual(len(fit) + len({k[1] for k in fit}), most)
        self.assertGreater(len(fit), most // 2 - 2)
        self.assertLessEqual({copies[0], *old}, set(fit))

    def test_with_nothing_changed_it_is_not_looked_at_again(self):
        self.mount(("/srv", "/"))
        self.r.look()
        with mock.patch.object(keepguard.Roots, "_btrfs", side_effect=AssertionError):
            self.r.look()


class TheGuardianFirst(unittest.TestCase):
    """Keeper._sync_keep: las raíces entran por primera vez en un conjunto cuando el guardián en marcha ya consta en él."""

    def setUp(self):
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k._event = mock.Mock()
        self.k.__dict__["_keep_roots"] = mock.Mock(look=lambda _i, _d=(): [], keys=lambda: [(5, 1, 0)])
        self.sec = mock.Mock(fds={"keep": 9}, who=set())
        self.sec.set_keep.return_value = True
        self.put, self.now = {}, 100.0
        self.running, self.inside = True, {}
        for p in (mock.patch.object(selfprotect, "_guard_running", lambda: self.running),
                  mock.patch.object(selfprotect, "_who_alive", lambda _key: True),
                  mock.patch.object(keepguard, "entries", lambda _fd: self.inside),
                  mock.patch.object(selfprotect.time, "monotonic", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)

    def sync(self) -> bool:
        """Una vuelta. ¿Están puestas?"""
        self.k._sync_keep(self.put, self.sec)
        self.assertEqual(self.k._keep_wait, not self.sec.set_keep.called, "mientras espera, cada vuelta es entera")
        return self.sec.set_keep.called

    def test_it_waits_until_the_guardian_is_registered(self):
        self.assertFalse(self.sync())
        self.now += 2
        self.assertFalse(self.sync())
        self.sec.who = {(50, keepguard.bpflsm.ROLE_GUARD, 7)}
        self.assertTrue(self.sync())
        self.sec.set_keep.assert_called_once_with([(5, 1, 0)])

    def test_not_for_ever(self):
        self.assertFalse(self.sync())
        self.now += self.k.KEEP_WAIT_S
        self.sec.set_keep.side_effect = OSError(errno.EPERM, "x")
        for _ in range(2):                              # y si no se pudo, no se vuelve a esperar
            with self.assertRaises(OSError):
                self.sync()

    def test_without_a_guardian_at_once(self):
        self.running = False
        self.assertTrue(self.sync())

    def test_a_set_that_already_has_them_does_not_wait(self):
        self.inside = {(5, 1, 0): 1}
        self.assertTrue(self.sync())

    def test_what_changes_afterwards_does_not_wait(self):
        self.running = False
        self.assertTrue(self.sync())
        self.running = True
        self.sec.set_keep.reset_mock()
        self.k.__dict__["_keep_roots"].keys = lambda: [(5, 1, 0), (300, 9, 5)]
        self.assertTrue(self.sync())

    def test_who_is_in_its_cgroup(self):
        with mock.patch.object(selfprotect, "_cg_text", side_effect=[FileNotFoundError(), "populated 1\nfrozen 0\n"]):
            self.assertTrue(GUARD_RUNNING())
        with mock.patch.object(selfprotect, "_cg_text", side_effect=["populated 0\n", FileNotFoundError()]):
            self.assertFalse(GUARD_RUNNING())


def _btrfs_tools() -> bool:
    return sys.platform == "linux" and os.geteuid() == 0 and bool(shutil.which("mkfs.btrfs"))


class _Marks:
    def __init__(self):
        self.on, self.fail = set(), False

    def fanotify_mark(self, _fd, how, _mask, _at, path):
        if self.fail:
            return -1
        (self.on.add if how & firstcopy.FAN_MARK_ADD else self.on.discard)(os.fsdecode(path))
        return 0


class JustBeforeTheChange(unittest.TestCase):
    """Con la primera señal, lo que el proceso va a cambiar se guarda antes de contestarle."""
    ME = 4242

    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.docs = self.tmp / "docs"
        self.docs.mkdir()
        self.told, self.intent = [], "write"
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.tmp / "st")}),
                  mock.patch.object(recovery, "_disk_budget", lambda *_a: 10 << 30),
                  mock.patch.object(firstcopy, "_parent_of", lambda pid: 77),
                  mock.patch.object(firstcopy, "_exe", lambda pid: "/x/enc")):
            p.start()
            self.addCleanup(p.stop)
        self.libc = _Marks()
        self.first = firstcopy.First(self.libc, 9, lambda efd, ok: self.told.append((efd, ok)),
                                     lambda pid: self.intent, {}, lambda: [str(self.tmp / "zone")])
        self.first.roots = [str(self.tmp)]
        self.path = {}
        real = os.readlink
        p = mock.patch.object(firstcopy.os, "readlink",
                              lambda q: self.path.get(q) or real(q))      # /proc/self/fd, también fuera de Linux
        p.start()
        self.addCleanup(p.stop)

    def file(self, name, data=b"%PDF-1.4 the contract\n"):
        f = self.docs / name
        f.write_bytes(data)
        return f

    def opens(self, f, pid=ME):
        efd = os.open(f, os.O_RDONLY)
        self.path[f"/proc/self/fd/{efd}"] = str(f)
        took = self.first.take(efd, pid)
        if not took:
            os.close(efd)
            return False
        end = time.monotonic() + 10
        while efd in self.first.waiting and time.monotonic() < end:
            time.sleep(0.005)
        self.assertEqual(self.told[-1], (efd, True))         # siempre se permite
        return True

    def kept(self, f):
        return [Path(m["src"]).read_bytes() for m in firstcopy.rows().get(str(f), [])]

    def test_who_answers_the_gate_itself_is_there_before_the_first_mark(self):
        seen = []
        self.first.marking = lambda: seen.append(set(self.libc.on))
        self.first.reader(self.ME, 1, str(self.docs))
        self.assertEqual((seen[0], self.libc.on), (set(), {str(self.docs)}))
        self.first.reader(self.ME, 1, str(self.tmp / "zone"))        # donde ya hay otras marcas: ni una suya
        self.assertEqual(len(seen), 1)

    def test_who_read_a_decoy_has_what_it_opens_to_write_saved(self):
        f = self.file("a.pdf")
        self.assertFalse(self.opens(f))                      # nadie sospechoso: ni una espera
        self.first.reader(self.ME, 1, str(self.docs))
        self.assertEqual(self.libc.on, {str(self.docs)})
        self.assertFalse(self.opens(f, pid=5))               # otro, en la misma carpeta: en el acto
        self.intent = "read"
        self.assertFalse(self.opens(f))                      # una copia de seguridad lee, y sigue a lo suyo
        self.intent = "write"
        self.assertTrue(self.opens(f))
        self.assertTrue(self.opens(f))
        self.assertEqual(self.kept(f), [f.read_bytes()])     # una vez

    def test_a_new_name_beside_saves_the_one_it_is_going_to_replace(self):
        a, b = self.file("a.pdf"), self.file("b.pdf")
        self.first.reader(self.ME, 1, str(self.docs))
        self.opens(self.file("a.pdf.locked", b""))
        self.opens(self.file(".b.pdf.Xy12", b""))
        self.assertEqual((self.kept(a), self.kept(b)), ([a.read_bytes()], [b.read_bytes()]))

    def test_who_destroyed_one_document_has_the_next_ones_saved_around_it(self):
        (self.docs / "sub").mkdir()
        (self.tmp / "zone").mkdir()
        self.first.destroyer(self.ME, 1, str(self.docs / "x.pdf"))
        end = time.monotonic() + 10
        while str(self.docs / "sub") not in self.libc.on and time.monotonic() < end:
            time.sleep(0.005)
        self.assertNotIn(str(self.tmp / "zone"), self.libc.on)       # ahí el gate tiene las suyas
        self.intent = "read"
        f = self.file("a.pdf")
        self.assertTrue(self.opens(f, pid=self.ME + 1))      # un proceso por fichero: el mismo padre y programa
        self.assertEqual(self.kept(f), [f.read_bytes()])

    def test_what_is_already_destroyed_or_does_not_fit_is_not_saved(self):
        self.first.reader(self.ME, 1, str(self.docs))
        bad = self.file("bad.pdf", os.urandom(4096))
        self.opens(bad)
        self.assertEqual(self.kept(bad), [])
        f = self.file("a.pdf")
        with mock.patch.object(firstcopy, "PROC_BYTES", 3):
            self.assertTrue(self.opens(f))
        self.assertEqual((self.kept(f), self.first.counts["full"]), ([], 1))

    def test_a_disk_that_does_not_answer_holds_nobody(self):
        import threading
        go, copying = threading.Event(), threading.Event()
        self.addCleanup(go.set)
        self.first.reader(self.ME, 1, str(self.docs))
        f = self.file("a.pdf")
        efd = os.open(f, os.O_RDONLY)
        self.path[f"/proc/self/fd/{efd}"] = str(f)

        def stuck(*_a):
            copying.set()
            return go.wait(20) and "late"
        with mock.patch.object(self.first, "_copy", stuck):
            self.assertTrue(self.first.take(efd, self.ME))
            self.assertTrue(copying.wait(10))    # el hilo ya está en el disco: si no llegó, no hay nada parado
            self.first.tick(time.monotonic() + firstcopy.WAIT_S + 0.1)
            self.assertEqual(self.told, [(efd, True)])       # contestado sin esperar al hilo
            self.assertFalse(self.opens(f))                  # y mientras siga así, no se le da más
            go.set()
            end = time.monotonic() + 10
            while self.first.waiting and time.monotonic() < end:
                time.sleep(0.005)
        self.assertEqual((self.told, self.kept(f)), ([(efd, True)], []))       # una sola respuesta, y nada a medias
        self.assertEqual(firstcopy._entries(), [])

    def test_the_loop_wakes_when_the_wait_is_over(self):
        self.assertIsNone(self.first.due())
        with self.first.lock:
            self.first.waiting[901] = (time.monotonic() + 0.2, False)
            self.first.waiting[902] = (time.monotonic() + 9, False)
            self.first.waiting[903] = (time.monotonic() - 9, True)          # a ese ya se le contestó
        self.assertAlmostEqual(self.first.due(), 0.2, delta=0.1)
        self.first.waiting.clear()

    def test_what_was_saved_and_is_no_longer_there_is_saved_again(self):
        self.first.reader(self.ME, 1, str(self.docs))
        f = self.file("a.pdf")
        self.opens(f)
        for m in firstcopy.rows()[str(f)]:
            os.unlink(m["src"])
            os.unlink(m["src"] + ".json")
        self.opens(f)
        self.assertEqual(self.kept(f), [f.read_bytes()])

    def test_the_marks_go_with_the_suspicion(self):
        now = time.monotonic()
        self.first.reader(self.ME, 1, str(self.docs), now)
        self.first.tick(now + firstcopy.READER_S - 1)
        self.assertTrue(self.libc.on)
        self.first.tick(now + firstcopy.READER_S + 1)
        self.assertEqual((self.libc.on, self.first.busy()), (set(), False))

    def test_what_is_saved_leaves_the_budget_and_goes_when_old(self):
        self.first.reader(self.ME, 1, str(self.docs))
        self.opens(self.file("a.pdf"))
        self.assertGreater(firstcopy.taken(), 0)
        b = {"root": str(self.docs), "peers": []}
        self.assertEqual(recovery._limit(b, {}), (10 << 30) - firstcopy.taken())
        self.assertEqual(firstcopy.prune(time.time()), 0)
        self.assertEqual(firstcopy.prune(time.time() + firstcopy.KEEP_S + 60), 2)
        self.assertEqual(firstcopy.taken(), 0)

    def test_recover_uses_it_when_it_is_newer_than_the_hourly_one(self):
        self.first.reader(self.ME, 1, str(self.docs))
        f = self.file("new.pdf")
        good = f.read_bytes()
        self.opens(f)
        f.write_bytes(os.urandom(4096))
        self.opens(f)
        f.rename(self.docs / "new.pdf.locked")
        with mock.patch.object(ransomware, "touched", lambda _r: {"paths": [str(self.docs / "new.pdf.locked")],
                                                                 "since": time.time()}), \
                mock.patch.object(recovery, "backend_for", lambda *_a: {"root": str(self.docs), "kind": None}), \
                mock.patch.object(recovery, "evidence_dir", lambda *_a: str(self.tmp)), \
                mock.patch.object(recovery, "_to_evidence", lambda p, *_a: os.unlink(p) is None):
            res = recovery.recover("ab12", {"touched": "x", "ext": ".locked"}, {}, [str(self.docs)])
        self.assertEqual((res["restored"], res["missing"]), (1, 0), res)
        self.assertEqual(f.read_bytes(), good)

    def test_of_several_the_first_one_of_the_attack(self):
        rows = [{"at": t, "src": __file__} for t in (100.0, 500.0, 510.0)]
        self.assertEqual(firstcopy.pick(rows, 0, 505.0)["at"], 500.0)
        self.assertEqual(firstcopy.pick(rows, 505.0, 505.0)["at"], 510.0)
        self.assertEqual(firstcopy.pick(rows, 0, 900.0)["at"], 510.0)
        self.assertIsNone(firstcopy.pick(rows, 600.0, 505.0))


class HowItEnded(unittest.TestCase):
    def test_each_file_says_if_it_was_kept(self):
        first = firstcopy.First(None, 9, None, None)
        now = time.time_ns()
        self.assertIsNone(first.kept("/srv/a", now))
        first._end("/srv/a", None)
        first._end("/srv/a", "/x")                             # lo de después ya no es lo que era
        first._end("/srv/b", "/x")
        self.assertEqual((first.kept("/srv/a", now), first.kept("/srv/b", now)), (False, True))
        self.assertIsNone(first.kept("/srv/b", now + int(2 * firstcopy.AROUND_S * 10**9)))      # de otra vez

    def test_a_copy_that_fails_or_has_no_thread(self):
        first = firstcopy.First(None, 9, None, None)
        with mock.patch.object(first, "_save_now", side_effect=OSError), self.assertRaises(OSError):
            first._save(3, None, "/srv/a", 1, {}, None, 0.0)
        with mock.patch.object(first, "_going", return_value=False):
            self.assertFalse(first.going(3, "/srv/b", 1, {}))
        self.assertEqual([first.kept(p, time.time_ns()) for p in ("/srv/a", "/srv/b")], [False, False])


class AsItWas(unittest.TestCase):
    """Un fichero recuperado vuelve con sus huecos, su ACL y sus etiquetas; lo que no se pueda poner se dice."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src, self.dest = os.path.join(self.tmp, "src"), os.path.join(self.tmp, "dest")
        self.xattr = {}                                    # los del destino
        self.no = set()                                    # los que ese sistema no admite

        def put(_fd, n, v):
            if n in self.no:
                raise OSError(95, "no")
            self.xattr[n] = v
        for name, f in (("listxattr", lambda fd: list(self.xattr)), ("getxattr", lambda fd, n: self.xattr[n]),
                        ("setxattr", put), ("removexattr", lambda fd, n: self.xattr.pop(n))):
            p = mock.patch.object(filecopy.os, name, f, create=True)
            p.start()
            self.addCleanup(p.stop)

    def back(self, attrs, mode=0o640):
        Path(self.src).write_bytes(b"x")
        left = {}
        self.assertTrue(recovery._restore_one(self.src, {"mode": mode, "uid": os.getuid(), "gid": os.getgid(),
                                                         "mtime_ns": 1, "attrs": filecopy.packed(attrs)}, self.dest, left))
        return left

    def acl(self, group, mask):
        rows = ((1, 6, 0xffffffff), (2, 6, 1000), (4, group, 0xffffffff), (16, mask, 0xffffffff), (32, 0, 0xffffffff))
        return b"\x02\0\0\0" + b"".join(filecopy.struct.pack("<HHI", *r) for r in rows)

    def test_the_holes_are_still_holes(self):
        with open(self.src, "wb") as f:
            f.write(b"a" * 4096)
            f.seek(24 << 20)
            f.write(b"b" * 5000)
            f.truncate(48 << 20)
        for still in (False, True):
            with self.subTest(still=still), open(self.src, "rb") as s, open(self.dest, "wb") as d:
                self.assertTrue(filecopy.data(s.fileno(), d.fileno(), still))
                if os.fstat(s.fileno()).st_blocks * 512 < 40 << 20:           # aquí hay huecos
                    self.assertLess(os.fstat(d.fileno()).st_blocks * 512, 10 << 20)
            self.assertEqual(Path(self.dest).read_bytes(), Path(self.src).read_bytes())

    def test_its_attributes_come_back(self):
        want = {"system.posix_acl_access": self.acl(4, 6), "security.selinux": b"system_u:object_r:etc_t:s0\0",
                "user.nota": b"\0\xff", "trusted.x": b""}
        self.assertEqual((self.back(want), self.xattr), ({}, want))

    def test_what_cannot_be_put_is_said_and_the_file_is_there(self):
        self.no = {"trusted.x", "system.posix_acl_access"}
        left = self.back({"trusted.x": b"1", "user.a": b"1", "security.capability": b"c", "security.evm": b"f",
                          "system.posix_acl_access": self.acl(4, 6)}, 0o4660)
        self.assertEqual(left, {n: 1 for n in ("trusted.x", "security.capability", "system.posix_acl_access", "setuid/setgid")})
        self.assertEqual(self.xattr, {"user.a": b"1"})
        self.assertEqual(os.stat(self.dest).st_mode & 0o7777, 0o640)      # sin la ACL, el grupo no gana lo de su máscara
        self.assertIn("trusted.x (1)", recovery.summary_text({"ok": True, "restored": 1, "missing": 0, "attrs": left}))

    def test_one_inherited_from_the_folder_is_not_left(self):
        self.xattr = {"system.posix_acl_access": self.acl(7, 7)}
        self.assertEqual((self.back({}), self.xattr), ({}, {}))

    def test_what_does_not_fit_keeps_its_name(self):
        big = filecopy.unpacked(filecopy.packed({"user.big": b"x" * 9000, "security.selinux": b"etc_t"}, 1000))
        self.assertEqual(big, {"user.big": None, "security.selinux": b"etc_t"})
        self.assertEqual(self.back(big), {"user.big": 1})

    def test_if_the_near_one_does_not_open_the_hourly_one_is_used(self):
        docs = os.path.join(self.tmp, "docs")
        view = os.path.join(self.tmp, "view")
        os.mkdir(docs)
        os.mkdir(view)
        f = os.path.join(docs, "a.pdf")
        Path(f).write_bytes(b"cifrado")
        Path(view, "a.pdf").write_bytes(b"bueno")
        now = time.time()

        class View:
            def __init__(self, *_a):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return None

            def source(self, _p):
                return os.path.join(view, "a.pdf"), None
        state = {"roots": {docs: {"fs": "uno", "versions": [{"name": "arx-20260101T000000", "at": now - 99, "started": now - 99}]}}}
        os.symlink(f, os.path.join(self.tmp, "near"))             # está, y no se deja abrir
        near = {f: [{"at": now - 5, "src": os.path.join(self.tmp, "near"), "mode": 0o600}]}
        with mock.patch.object(ransomware, "touched", lambda _r: {"paths": [f], "since": now - 10}), \
                mock.patch.object(recovery, "backend_for", lambda *_a: {"root": docs, "kind": "btrfs"}), \
                mock.patch.object(recovery, "_load", lambda: state), mock.patch.object(recovery, "fs_id", lambda b: "uno"), \
                mock.patch.object(recovery, "existing", lambda b: {"arx-20260101T000000": "1"}), \
                mock.patch.object(recovery, "_View", View), mock.patch.object(firstcopy, "rows", lambda: near), \
                mock.patch.object(recovery, "evidence_dir", lambda *_a: self.tmp), \
                mock.patch.object(recovery, "_to_evidence", lambda p, *_a: os.unlink(p) is None):
            res = recovery.recover("ab12", {"touched": "x"}, {}, [docs])
        self.assertEqual((res["restored"], Path(f).read_bytes()), (1, b"bueno"), res)


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0, "marcas de fanotify: root en Linux")
class JustBeforeTheChangeForReal(unittest.TestCase):
    """El grupo de permiso de verdad: el fichero que otro proceso vacía al abrirlo ya está guardado."""

    def test_a_truncating_open_waits_for_its_copy(self):
        from arx.modules import gate
        tmp = Path(tempfile.mkdtemp(dir="/var/lib"))
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(tmp / "st")}):
            g = gate.Gate({"gate": {}}, mode="observe")
            g.open()
            self.addCleanup(g.release)
            f = tmp / "a.pdf"
            f.write_bytes(b"%PDF-1.4 " + b"x" * 300000)
            was = f.read_bytes()
            p = subprocess.Popen([sys.executable, "-c", f"input(); open({str(f)!r}, 'wb').write(b'zz')"],
                                 stdin=subprocess.PIPE)
            g.first.roots = [str(tmp)]
            g.first.reader(p.pid, gate._start_of(p.pid), str(tmp))
            self.assertEqual(g.first.dirs, {str(tmp)})
            p.stdin.write(b"\n")
            p.stdin.close()
            end = time.monotonic() + 20
            while p.poll() is None and time.monotonic() < end:
                g.loop_once()
            # el bucle ya no corre, y la carpeta sigue marcada: leerla desde aquí no espera para siempre
            self.assertEqual((p.wait(5), f.read_bytes()), (0, b"zz"))
            self.assertEqual([Path(m["src"]).read_bytes() for m in firstcopy.rows()[str(f)]], [was])

    def test_the_next_file_with_the_inode_of_a_bait_is_not_the_bait(self):
        from arx.modules import gate, ransomcanary
        tmp = Path(tempfile.mkdtemp(dir="/var/lib"))
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(tmp / "st")}):
            g = gate.Gate({"gate": {}}, mode="observe")
            g.open()
            self.addCleanup(g.release)
            bait = tmp / "00.pdf"
            bait.write_bytes(b"%PDF-1.4 ")
            st = bait.stat()
            fd = os.open(bait, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            with mock.patch.object(ransomcanary, "load", return_value=[{"path": str(bait), "dev": st.st_dev, "ino": st.st_ino}]):
                self.assertEqual(g.mark_canaries(), 1)
            self.assertTrue(g._is_canary(fd))
            other = tmp / "otro.pdf"
            other.write_bytes(b"%PDF-1.4 otro")
            new, key = os.open(other, os.O_RDONLY), (other.stat().st_dev, other.stat().st_ino)
            self.addCleanup(os.close, new)
            self.assertFalse(g._is_canary(new))
            g.canaries, g.canary_handles = {key}, {key: g.canary_handles[(st.st_dev, st.st_ino)]}   # el inodo, reutilizado
            self.assertFalse(g._is_canary(new))


@unittest.skipUnless(_btrfs_tools(), "necesita root y btrfs-progs")
class OnARealBtrfs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/run")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.vol = os.path.join(self.tmp, "vol")
        os.mkdir(self.vol)
        img = os.path.join(self.tmp, "img")
        with open(img, "wb") as f:
            f.truncate(200 << 20)
        subprocess.run(["mkfs.btrfs", "-q", img], check=True, capture_output=True, timeout=60)
        if subprocess.run(["mount", "-o", "loop", img, self.vol], capture_output=True, timeout=60).returncode:
            self.skipTest("este núcleo no monta btrfs")
        self.addCleanup(subprocess.run, ["umount", self.vol], capture_output=True, timeout=60)
        self.b = {"root": self.vol, "kind": "btrfs", "subvol": self.vol, "mount": self.vol, "fstype": "btrfs", "source": img}

    def test_a_version_is_taken_listed_and_removed(self):
        Path(self.vol, "a").write_text("uno")
        name, err = recovery.take(self.b, T0)
        self.assertIsNone(err)
        Path(self.vol, "a").write_text("dos")
        snap = os.path.join(self.vol, recovery.SNAP_DIR, name)
        self.assertEqual(Path(snap, "a").read_text(), "uno")
        with self.assertRaises(OSError):
            Path(snap, "a").write_text("tres")
        self.assertEqual(os.stat(os.path.dirname(snap)).st_mode & 0o777, 0o700)
        self.assertEqual(set(recovery.existing(self.b)), {name})
        second, _ = recovery.take(self.b, T0 + 5)
        ids = recovery.existing(self.b)
        self.assertEqual(len(set(ids.values())), 2)            # cada una con su número
        self.assertTrue(recovery.drop(self.b, name))
        self.assertEqual(set(recovery.existing(self.b)), {second})

    def test_a_link_in_place_of_the_folder_is_not_followed(self):
        os.mkdir(os.path.join(self.vol, "otra"))
        os.symlink("otra", os.path.join(self.vol, recovery.SNAP_DIR))
        self.assertIsNone(recovery.take(self.b, T0)[0])
        self.assertEqual(os.listdir(os.path.join(self.vol, "otra")), [])


if __name__ == "__main__":
    unittest.main()
