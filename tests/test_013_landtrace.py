"""0.1.3 · landtrace: qué niega Landlock a un servicio en su arranque de prueba, contado por sus propios ganchos.

Los registros, las rutas y lo que hace con ellos landlock; y, en Linux como root, un hijo confinado de verdad y una unidad
de systemd.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import bpflsm, landlock, landtrace  # noqa: E402

DEV = 8 << 20 | 1
MOUNTS = ("30 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
          "31 30 8:1 /srv/data /mnt/with\\040space rw - ext4 /dev/sda1 rw\n"
          "32 30 0:40 / /run rw - tmpfs tmpfs rw\n")
FULL = landlock.HANDLED | landlock.FS_READ_FILE | landlock.FS_READ_DIR


def raw(hook, names=(), whole=1, tgid=70, ret=-13, mode=0, exe=(5, DEV), dev=DEV, ino=9, peer=0, flags=0, done=1):
    """Un registro como lo deja el núcleo: los nombres, del fichero hacia arriba."""
    stored = [*names[::-1], *(["/"] if whole else [])]
    head = landtrace.HEADER.pack(tgid, landtrace.NAMES.index(hook), ret, mode, *exe, dev, ino, len(stored) - 1 if stored else 0,
                                 whole, peer, flags, done)
    body = b"".join(os.fsencode(n).ljust(landtrace.NAME, b"\0") for n in stored)
    return (head.ljust(landtrace.HEAD, b"\0") + body).ljust(landtrace.HEAD + landtrace.DEPTH * landtrace.NAME, b"\0")


def lstat(path):
    return types.SimpleNamespace(st_ino=9)


class TheRecords(unittest.TestCase):
    def said(self, *raws, main=70, exes=(), stat=lstat):
        return landtrace.denials([landtrace.parse(r) for r in raws], main, exes, landtrace.mounts(MOUNTS), stat)

    def test_the_header_fits_before_the_names(self):
        self.assertLessEqual(landtrace.HEADER.size, landtrace.HEAD)
        names = [landtrace.prog_name(h) for h in landtrace.NAMES]
        self.assertEqual((len(set(names)), max(map(len, names))), (len(names), 15))

    def test_a_record_not_finished_is_not_read(self):
        self.assertIsNone(landtrace.parse(raw("file_open", ["etc", "x"], done=0)))

    def test_what_each_opening_was_for(self):
        names = ["etc", "app.conf"]
        got = self.said(raw("file_open", names, mode=1), raw("file_open", names, mode=3),
                        raw("file_open", names, mode=1, flags=landtrace.F_EXEC))
        self.assertEqual([(d["op"], d["path"], d.get("reads", False)) for d in got],
                         [("read", "/etc/app.conf", False), ("write", "/etc/app.conf", True), ("exec", "/etc/app.conf", True)])
        self.assertTrue(all(d["landlock"] and not d["create"] for d in got))

    def test_the_root_of_a_disk_is_its_mount_point(self):
        run = {"dev": 40}
        self.assertEqual([d["path"] for d in self.said(raw("file_open", ["app.sock"], **run), raw("file_open", [], **run))],
                         ["/run/app.sock", "/run"])

    def test_a_creation_is_placed_by_its_directory(self):
        d, = self.said(raw("path_mkdir", ["usr", "new"], ino=0))
        self.assertEqual((d["op"], d["path"], d["create"], d.get("unsure")), ("write", "/usr/new", True, None))
        d, = self.said(raw("path_mkdir", ["not-here-at-all", "new"], ino=0))
        self.assertEqual((d["path"], d["unsure"]), ("…/not-here-at-all/new", True))

    def test_a_path_that_is_another_file_now_is_unsure(self):
        d, = self.said(raw("file_open", ["etc", "x"], mode=1, ino=10))
        self.assertTrue(d["unsure"])
        d, = self.said(raw("file_open", ["deep", "x"], whole=0, mode=1))
        self.assertTrue(d["unsure"])

    def test_the_same_disk_seen_from_two_places(self):
        def only_there(path):
            if path.startswith("/srv"):
                raise FileNotFoundError(path)
            return lstat(path)
        rec = raw("file_open", ["srv", "data", "f"], mode=1)
        self.assertEqual(self.said(rec)[0]["path"], "/srv/data/f")
        self.assertEqual(self.said(rec, stat=only_there)[0]["path"], "/mnt/with space/f")

    def test_ports(self):
        def peer(family, port):
            return struct.unpack("<I", struct.pack("<H", family) + struct.pack(">H", port))[0]
        got = self.said(raw("socket_bind", dev=0, whole=0, peer=peer(2, 443), mode=1),
                        raw("socket_connect", dev=0, whole=0, peer=peer(10, 53), mode=2))
        self.assertEqual([(d["op"], d["port"], d.get("proto")) for d in got], [("bind", 443, None), ("connect", 53, "udp")])

    def test_a_hook_without_a_path_says_its_name(self):
        d, = self.said(raw("ptrace_access_check", dev=0, whole=0, ret=-1))
        self.assertEqual((d["op"], d["path"]), ("other", "ptrace_access_check"))

    def test_only_the_main_process_or_its_program(self):
        rec = raw("file_open", ["etc", "x"], mode=1)
        self.assertEqual(self.said(rec, main=71), [])
        self.assertEqual(len(self.said(rec, main=71, exes={(5, DEV)})), 1)
        self.assertEqual(len(self.said(rec, rec)), 1)


class WhichFunctions(unittest.TestCase):
    """Cada gancho que el núcleo tenga se mira en él o en quien lo llama; si no se puede, se dice cuál es."""

    def targets(self, known, symbols):
        """`known`: {función: sus parámetros} del BTF."""
        btf = types.SimpleNamespace(KIND_FUNC=12, find=lambda kind, name: 100 + list(known).index(name) if name in known else None)
        with mock.patch("arx.modules.kbrake.func_params", lambda _btf, func: known.get(func)):
            return landtrace.targets(btf, symbols)

    def test_in_the_btf_or_through_who_calls_it(self):
        known = {"hook_file_open": ["file"], "security_file_open": ["file"], "security_path_mkdir": ["dir", "dentry", "mode"],
                 "security_path_rmdir": ["dir", "dentry"]}
        self.assertEqual(self.targets(known, {"file_open", "path_mkdir"}),
                         {"file_open": (100, ["file"], False), "path_mkdir": (102, ["dir", "dentry", "mode"], True)})

    def test_one_that_cannot_be_read_is_named(self):
        with self.assertRaisesRegex(ValueError, "security_path_mkdir"):
            self.targets({"hook_file_open": ["file"]}, {"file_open", "path_mkdir"})
        with self.assertRaisesRegex(ValueError, "hook_file_open"):
            self.targets({"hook_file_open": ["f"]}, {"file_open"})

    def test_the_symbols(self):
        landtrace._symbols.cache_clear()
        self.addCleanup(landtrace._symbols.cache_clear)
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("0000000000000000 t hook_file_open\n0000000000000000 t hook_path_mkdir\t[landlock]\n"
                    "0000000000000000 T security_path_rmdir\n0000000000000000 t hook_other\n")
            f.flush()
            self.assertEqual(landtrace._symbols(f.name), {"file_open", "path_mkdir"})


class WhatLandlockDoesWithIt(unittest.TestCase):
    def setUp(self):
        self.show = {"ActiveState": "failed", "SubState": "failed", "ExecMainPID": "70"}
        for name, value in (("_show", lambda unit, keys: dict(self.show)), ("_start_once", lambda unit, wait=None: None),
                            ("available", lambda: 4), ("_trial_exes", lambda unit: set())):
            p = mock.patch.object(landlock, name, value)
            p.start()
            self.addCleanup(p.stop)

    def trial(self, records=(), lost=0, watched=5):
        trace = mock.Mock()
        trace.read.return_value = ([landtrace.parse(r) for r in records], lost, watched)
        with mock.patch.object(landtrace, "start", lambda unit: trace), \
                mock.patch("arx.modules.kguard.own_mountinfo", lambda: MOUNTS):
            got = landlock._trial("x.service", {"User": "nobody-here"})
        trace.close.assert_called_once_with()
        return got

    def test_what_was_denied(self):
        got = self.trial([raw("socket_bind", dev=0, whole=0, peer=0xBB010002, mode=1)])
        self.assertEqual(got, [{"op": "bind", "landlock": True, "port": 443}])

    def test_nothing_denied_is_a_measure(self):
        got = self.trial()
        self.assertEqual((got, type(got), got.running), ([], landlock.Measured, False))

    def test_nobody_seen_or_something_lost_is_not(self):
        self.assertIsNone(self.trial(watched=0))
        self.assertIsNone(self.trial(lost=1))
        self.assertIsNone(self.trial([raw("file_open", ["x"], tgid=99)]))

    def test_one_that_starts(self):
        self.show = {"ActiveState": "active", "SubState": "running", "ExecMainPID": "70"}
        self.assertTrue(self.trial().running)
        for more in ({"records": [raw("file_open", ["x"])]}, {"lost": 1}, {"watched": 0}):
            with self.subTest(more):
                got = self.trial(**more)
                self.assertEqual((got, type(got)), ([], list))

    def test_a_delegated_group_is_not_a_measure(self):
        for state, want in ((("failed", "failed"), None), (("active", "running"), [])):
            self.show = {"ActiveState": state[0], "SubState": state[1], "ExecMainPID": "70", "Delegate": "yes"}
            got = self.trial()
            self.assertEqual((got, type(got)), (want, type(want)))

    def test_the_finding_says_the_cause_is_another(self):
        for running in (False, True):
            with self.subTest(running=running):
                m = landlock.Measured()
                m.running = running
                with mock.patch.object(landlock, "_trial", lambda *a: m):
                    f = landlock.trial_and_heal("x.service", {})
                self.assertEqual((f["kind"], f["sev"], f["target"]["running"]), ("landlock_cleared", "med", running))
                self.assertIn("Landlock", f["detail"])

    def test_a_plain_empty_answer_says_nothing(self):
        with mock.patch.object(landlock, "_trial", lambda *a: []), \
                mock.patch.object(landlock, "_orig_exe", lambda unit: ""):
            self.assertIsNone(landlock.trial_and_heal("x.service", {}, rebuild=lambda unit: (None, "")))

    def test_reading_is_looked_at_apart(self):
        old = {"handled_fs": FULL, "paths": [["/var/lib/app", int(landlock.WRITE_RIGHTS)]]}
        d = {"op": "write", "path": "/var/lib/app/db", "landlock": True, "reads": True, "create": False}
        legit, rest = landlock.heal_plan([d], old, None, "", package_of=lambda p: None)
        self.assertEqual((legit, [r["op"] for r in rest]), ([], ["read"]))
        self.assertEqual(landlock.heal_plan([d], dict(old, handled_fs=0), None, "", package_of=lambda p: None), ([], []))

    def test_an_unsure_path_is_for_a_person(self):
        d = {"op": "read", "path": "…/usr/share/app/x", "landlock": True, "unsure": True}
        legit, rest = landlock.heal_plan([d], {}, {"paths": [["/", int(FULL)]]}, "/usr/bin/app", package_of=lambda p: "app")
        self.assertEqual((legit, rest), ([], [d]))


def _ready():
    return sys.platform == "linux" and os.geteuid() == 0 and os.path.exists(bpflsm.BTF_PATH) and landlock.available() > 0


@unittest.skipUnless(_ready(), "hace falta Linux, root, BTF y Landlock")
class ForReal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)

    @staticmethod
    def without(*names):
        """Un BTF que no trae esas funciones."""
        real = bpflsm.BTF.find
        return mock.patch.object(bpflsm.BTF, "find", lambda btf, kind, name: None if name in names else real(btf, kind, name))

    def child(self, code, policy):
        """Un hijo que se confina con esa política y hace `code` (cada error, tragado)."""
        text = ("import os, socket, sys\nfrom arx.modules import landlock\n"
                f"ok, why = landlock.ll_restrict({policy!r})\nassert ok, why\n"
                "def go(f):\n    try:\n        f()\n    except OSError:\n        pass\n" + code)
        env = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(landlock.__file__), "..", ".."))
        p = subprocess.Popen([sys.executable, "-c", text], env=env, stderr=subprocess.PIPE, text=True)
        self.assertEqual((p.communicate(timeout=30)[1], p.returncode), ("", 0))
        return p.pid

    def test_a_confined_child(self):
        self.confined()

    def test_a_confined_child_without_the_hooks_in_the_btf(self):
        with self.without("hook_file_open"):
            self.confined()
        with self.without(*("hook_" + n for n in landtrace.HOOKS)):
            self.confined()

    def test_an_answer_that_was_not_seen_is_lost(self):
        """Sin lo que apunta el kretprobe, no se sabe qué respondió Landlock: no es una medida."""
        from arx.modules import origin
        with self.without("hook_file_open"), \
                mock.patch.object(origin, "_kprobe", lambda *a, **kw: os.open("/dev/null", os.O_RDONLY)):
            trace = landtrace.Trace(None, parent=os.getpid())
        try:
            self.child("go(lambda: open('/etc/hostname').close())\n", {"handled_fs": int(landlock.HANDLED), "paths": []})
            records, lost, watched = trace.read()
        finally:
            trace.close()
        self.assertEqual(records, [])
        self.assertGreater(lost, 10)
        self.assertGreaterEqual(watched, lost)

    def confined(self):
        kept, tool = os.path.join(self.dir, "kept"), os.path.join(self.dir, "tool")
        for path in (kept, tool):
            with open(path, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(path, 0o755)
        everywhere = int(landlock.FS_READ_FILE | landlock.FS_READ_DIR | landlock.FS_EXECUTE)
        paths = [[p, everywhere] for p in ("/usr", "/etc", "/lib", "/proc", "/dev", "/root", os.path.dirname(sys.executable))
                 if os.path.exists(p)]
        policy = {"handled_fs": int(FULL), "paths": paths, "net": True, "bind": [1], "connect": []}
        code = (f"d = {self.dir!r}\n"
                "go(lambda: open(d + '/kept').close())\ngo(lambda: open(d + '/kept', 'r+').close())\n"
                "go(lambda: open(d + '/new', 'w').close())\ngo(lambda: os.mkdir(d + '/sub'))\n"
                "go(lambda: os.rename(d + '/kept', d + '/moved'))\ngo(lambda: os.unlink(d + '/tool'))\n"
                "go(lambda: os.execv(d + '/tool', ['tool']))\n"
                "s = socket.socket()\ngo(lambda: s.bind(('127.0.0.1', 4567)))\n")
        trace = landtrace.Trace(None, parent=os.getpid())
        try:
            pid = self.child(code, policy)
            records, lost, watched = trace.read()
        finally:
            trace.close()
        self.assertEqual(lost, 0)
        self.assertGreater(watched, 10)
        self.assertTrue(all(r["ret"] < 0 for r in records), records)
        got = {(d["op"], d.get("path") or d.get("port"), d.get("create", False)) for d in landtrace.denials(records, pid)
               if not d.get("unsure")}
        want = {("read", kept, False), ("write", kept, False), ("write", os.path.join(self.dir, "new"), True),
                ("write", os.path.join(self.dir, "sub"), True), ("write", kept, True), ("write", tool, True),
                ("write", os.path.join(self.dir, "moved"), True), ("exec", tool, False)}
        if landlock.available() >= 4:
            want.add(("bind", 4567, False))
        self.assertEqual(got, want)

    def test_another_group_is_not_watched(self):
        trace = landtrace.Trace("somebody-else.service", parent=os.getpid())
        try:
            self.child("go(lambda: open('/etc/hostname', 'w'))\n", {"handled_fs": int(landlock.HANDLED), "paths": []})
            self.assertEqual(trace.read(), ([], 0, 0))
        finally:
            trace.close()

    @unittest.skipUnless(os.path.isdir("/run/systemd/system") and shutil.which("systemctl"), "hace falta systemd")
    def test_a_unit_of_systemd(self):
        """La prueba entera de landlock con una unidad de verdad, que sale con error si no puede escribir su fichero."""
        unit = f"arx-landtrace-{os.getpid()}.service"
        path, src = f"/run/systemd/system/{unit}", os.path.realpath(os.path.join(os.path.dirname(landlock.__file__), "..", ".."))
        body = os.path.join(self.dir, "run.py")
        self.addCleanup(subprocess.run, ["systemctl", "daemon-reload"], check=False)
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        self.addCleanup(subprocess.run, ["systemctl", "reset-failed", unit], check=False, stderr=subprocess.DEVNULL)
        self.addCleanup(subprocess.run, ["systemctl", "stop", unit], check=False)
        nested = ("import os\nif not os.fork():\n    try:\n        open(%r, 'w')\n    finally:\n        os._exit(0)\n"
                  "os.wait()\nsys.exit(3)\n")
        for what, policy, last in (("nested", {"handled_fs": int(landlock.HANDLED), "paths": []}, nested),
                                   ("denied", {"handled_fs": int(landlock.HANDLED), "paths": []}, "open(%r, 'w')\n"),
                                   ("clean", {"handled_fs": int(landlock.HANDLED), "paths": []}, "sys.exit(3)  # %r\n"),
                                   ("running", {"handled_fs": int(landlock.HANDLED), "paths": []}, "time.sleep(60)  # %r\n")):
            with self.subTest(what):
                target = os.path.join(self.dir, "state")
                with open(body, "w") as f:
                    f.write(f"import sys, time\nsys.path.insert(0, {src!r})\nfrom arx.modules import landlock\n"
                            f"ok, why = landlock.ll_restrict({policy!r})\nassert ok, why\n" + last % target)
                with open(path, "w") as f:
                    f.write(f"[Service]\nEnvironment=ARX_CONFIG_DIR={self.dir} ARX_STATE_DIR={self.dir}\n"
                            f"ExecStart={sys.executable} -B {body}\n")
                subprocess.run(["systemctl", "daemon-reload"], check=True)
                with mock.patch.object(landlock, "available", lambda: 4):      # la vía de los ganchos, en cualquier núcleo
                    got = landlock._trial(unit, {"User": "root"})
                if what == "nested":                  # lo negado fue a quien lanzó: ni es lo suyo ni es «nada»
                    self.assertIsNone(got)
                elif what == "denied":
                    self.assertEqual(got, [{"op": "write", "landlock": True, "path": target, "create": True}])
                else:
                    self.assertEqual((got, type(got).__name__, got.running), ([], "Measured", what == "running"))


if __name__ == "__main__":
    unittest.main()
