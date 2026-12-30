"""0.1.3 · tomar otro proceso (proctrace), lo que ve el núcleo de cada función y lo que un programa puede cambiar de ellas.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpfasks, bpflsm as b, kguard, kshield, pkgtx, proctrace, rareasks, unitpowers as up, unitstart  # noqa: E402
from arx.modules import tracehooks as th, tracewatch as tw, uprobes  # noqa: E402
import _bpfvm  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402
from test_0112_lim_kernel import FDS, OFF  # noqa: E402
import test_013_decisiones_nucleo as hooks  # noqa: E402
import test_013_poderes_nucleo as loads  # noqa: E402

BASE, STEP = 0x5000000000, 0x100000
NAMEIDATA = 0x7000000000


class Tasks:
    """Las tareas de un núcleo de prueba: cada una con su padre, su cgroup, su espacio de pids y su programa."""

    def __init__(self, vm):
        self.vm, self.next, self.tasks, self.groups = vm, BASE, {}, {}

    def room(self) -> int:
        self.next += STEP
        return self.next

    def link(self, at, to, n=8):
        self.vm.put(at, to.to_bytes(n, "little"))

    def group(self, path: str) -> int:
        """El cgroup de esa ruta, con todos los de encima."""
        parts = [p for p in path.split("/") if p]
        if path in self.groups:
            return self.groups[path]
        at = self.groups[path] = self.room()
        self.link(at + OFF["cg_level"], len(parts), 4)
        self.link(at + OFF["cg_kn"], at + 0x4000)
        self.link(at + 0x4000 + OFF["kn_name"], at + 0x5000)
        self.vm.put(at + 0x5000, (parts[-1] if parts else "").encode() + b"\0")
        if parts:
            up_ = self.group("/".join(parts[:-1]))
            self.link(at + OFF["cg_self"] + OFF["css_parent"], up_ + OFF["cg_self"])
        for n in range(len(parts) + 1):
            self.link(at + OFF["cg_ancestors"] + 8 * n, self.group("/".join(parts[:n])) if n < len(parts) else at)
        return at

    def task(self, pid: int, comm: str, parent: int = 0, cgroup: str = "", level: int = 0, reaper: int = 0, at: int = 0,
             ino: int = 900) -> int:
        at = self.tasks[pid] = at or self.room()
        link = self.link
        link(at + OFF["tgid"], pid, 4)
        link(at + OFF["group_leader"], at)
        self.vm.put(at + OFF["comm"], comm.encode()[:15].ljust(16, b"\0"))
        link(at + OFF["real_parent"], self.tasks.get(parent, 0))
        link(at + OFF["loginuid"], kguard.UNSET, 4)
        cred, pidst, sets, mm, exe, inode, sb = (at + 0x8000 + 0x2000 * n for n in range(7))
        link(at + OFF["task_cred"], cred)
        link(at + OFF["cgroups"], sets)
        link(sets + OFF["dfl_cgrp"], self.group(cgroup))
        link(at + OFF["thread_pid"], pidst)
        link(pidst + OFF["pid_level"], level, 4)
        if level:
            space = self.room()
            link(pidst + OFF["pid_numbers"] + 16 + OFF["upid_ns"], space)
            link(space + OFF["child_reaper"], self.tasks[reaper] if reaper else at)
        link(at + OFF["mm"], mm)
        link(mm + OFF["exe_file"], exe)
        link(exe + OFF["f_inode"], inode)
        link(inode + OFF["i_ino"], ino)
        link(inode + OFF["i_sb"], sb)
        link(inode + OFF["ctime_sec"], 22)
        link(sb + OFF["s_dev"], 5, 4)
        return at


class Taken(unittest.TestCase):
    """El programa: qué cuenta como tomar otro proceso, y a quién."""
    READ, ATTACH, FS = 0x11, 0x12, 0x0A
    APP, DB = "system.slice/app.service", "system.slice/db.service"

    @classmethod
    def setUpClass(cls):
        cls.CODE = kguard.program("tracex", OFF, FDS)

    def take(self, build, *, mode=ATTACH, opening=False, powers=None, pid=77, arx=None):
        """(negado, registro o None) de que `pid` tome la tarea que devuelve `build(k)`."""
        maps = {FDS[n]: _bpfvm.HashMap(4, 8) for n in ("marked", "admins", "nonadmins", "slices", "unproven", "sgids")}
        maps.update({FDS["sessions"]: _bpfvm.HashMap(8, 8), FDS["seq"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}),
                     FDS["state"]: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", kshield.F_POWERS)}),
                     FDS["log"]: _bpfvm.HashMap(8, kguard.VALUE), FDS["exempt"]: _bpfvm.HashMap(24, 8),
                     FDS["powers"]: _bpfvm.HashMap(up.KEY, 8, {k: struct.pack("<Q", v) for k, v in (powers or {}).items()}),
                     FDS["unit_names"]: _bpfvm.HashMap(8, up.NAME), FDS["exe_names"]: _bpfvm.HashMap(8, up.EXE_VALUE),
                     FDS["exe_changes"]: _bpfvm.HashMap(24, 8), FDS["arxid"]: _bpfvm.HashMap(16, 4, arx or {}),
                     FDS["hashes"]: _bpfvm.HashMap(32, 8),
                     FDS["script_buf"]: _bpfvm.HashMap(4, up.SCRATCH_LEN, {bytes(4): bytes(up.SCRATCH_LEN)})})
        vm = _bpfvm.VM(maps, pid=pid, now=10 ** 12)
        k = Tasks(vm)
        k.task(1, "systemd", cgroup="init.scope")
        other = build(k)
        if opening:
            k.link(k.tasks[pid] + OFF["task_nameidata"], NAMEIDATA)
        vm.put(_bpfvm.CTX, struct.pack("<QQ", other, mode))
        r = vm.run(self.CODE, limit=10 ** 5)
        self.assertIn(r, (0, -b.EPERM))
        rows = [kguard.decode(key, v) for key, v in vm.items(FDS["log"]).items()]
        if not rows:
            self.assertEqual(r, 0)
            return False, None
        self.assertEqual(rows[0]["denied"], r != 0)
        return r != 0, rows[0]

    def me(self, k, pid=77, parent=1, cgroup=APP, comm="app"):
        return k.task(pid, comm, parent, cgroup, at=_bpfvm.TASK)

    def of_db(self, k, **kw):
        self.me(k, **kw)
        return k.task(500, "postgres", 1, self.DB)

    def known(self, items=(), units=("app.service",), hold=()):
        return up.entries({"v": up.VERSION, "items": list(items), "units": list(units), "on": [proctrace.NAME], "hold": list(hold),
                           "keys": {}, "boxes": {}}, lambda path, *_: struct.pack("<QIIQ", 900, 5, 0, 22) if path == "/usr/bin/app" else None, now=10 ** 9)

    def test_one_of_another_service(self):
        denied, ev = self.take(self.of_db, powers=self.known())
        self.assertEqual((denied, ev["hook"], ev["a"], ev["comm2"], ev["class"], ev["pid"]),
                         (True, "traceproc", 500, "postgres", "service", 77))

    def test_the_program_of_an_engine_and_criu(self):
        def container(k):                                               # conmon no es antepasado de quien lo toma
            k.task(60, "podman", 1, "system.slice/podman.service")
            k.task(61, "conmon", 1, "machine.slice/libpod-conmon-1.scope")
            self.me(k, parent=60, cgroup="system.slice/podman.service", comm="criu")
            return k.task(500, "nginx", 61, "machine.slice/libpod-1.scope", level=1)
        there = {"/usr/sbin/criu", "/usr/bin/podman", "/usr/bin/dockerd"}
        whole = set(there)
        with mock.patch.object(pkgtx, "open_now", return_value=False), mock.patch.object(proctrace, "_intact", set()), \
                mock.patch.object(proctrace.os.path, "isfile", there.__contains__), mock.patch.object(proctrace.os.path, "realpath", lambda p: p), \
                mock.patch.object(kshield, "verified_files", lambda paths: frozenset(set(paths) & whole)), \
                mock.patch.object(up, "matured", return_value=True), mock.patch.object(up, "_known", set()), \
                mock.patch.object(unitstart, "unseen", return_value=set()), mock.patch.object(bpfasks, "observed", return_value=[]), \
                mock.patch.object(up, "kept_keys", return_value={}):
            self.assertEqual(proctrace.engines(["podman.service", "app.service"]),
                             {"podman.service|/usr/sbin/criu|traceproc", "podman.service|/usr/bin/podman|traceproc"})
            prof = {"subjects": {"/system.slice/podman.service": {"unit": "podman.service", "status": "watching"}}}

            def key(path, *_):
                return struct.pack("<QIIQ", *{"/usr/sbin/criu": (900, 5, 0, 22), "/usr/bin/podman": (901, 5, 0, 22)}[path])
            msg = up.state({}, prof)
            self.assertIn("podman.service", msg["units"])
            self.assertEqual(self.take(container, powers=up.entries(msg, key, now=10 ** 9)), (False, None))
            whole.discard("/usr/sbin/criu")                             # ya no es el de su paquete
            with mock.patch.object(pkgtx, "open_now", return_value=True):        # lo está cambiando el gestor de paquetes
                self.assertIn("podman.service|/usr/sbin/criu|traceproc", up.state({}, prof)["items"])
            msg = up.state({}, prof)
            self.assertNotIn("podman.service|/usr/sbin/criu|traceproc", msg["items"])
            self.assertTrue(self.take(container, powers=up.entries(msg, key, now=10 ** 9))[0])

    def test_it_is_only_noted_until_its_service_was_observed(self):
        for powers in ({}, self.known(units=()), self.known(units=("other.service",)), self.known(hold=("app.service",))):
            denied, ev = self.take(self.of_db, powers=powers)
            self.assertEqual((denied, ev["comm2"]), (False, "postgres"))

    def test_what_it_did_before_leaves_no_trace(self):
        self.assertEqual(self.take(self.of_db, powers=self.known(["app.service|/usr/bin/app|traceproc"])), (False, None))
        self.assertTrue(self.take(self.of_db, powers=self.known(["app.service|/usr/bin/app|libw"]))[0])

    def test_to_look_is_not_to_take(self):
        self.assertEqual(self.take(self.of_db, mode=self.READ, powers=self.known()), (False, None))
        self.assertEqual(self.take(self.of_db, mode=0x09, opening=True, powers=self.known()), (False, None))
        self.assertEqual(self.take(self.of_db, mode=self.FS, powers=self.known()), (False, None))       # /proc/<pid>/stack
        self.assertTrue(self.take(self.of_db, mode=self.FS, opening=True, powers=self.known())[0])      # /proc/<pid>/mem

    def test_what_it_started_is_its_own(self):
        def child(depth):
            def build(k):
                self.me(k)
                k.task(100, "sh", 77, "system.slice/run-1.scope")
                for n in range(1, depth):
                    k.task(100 + n, "sh", 99 + n, "system.slice/run-1.scope")
                return k.tasks[99 + depth]
            return build
        for depth in (1, 3, proctrace.DEPTH):
            self.assertEqual(self.take(child(depth), powers=self.known()), (False, None), depth)

    def test_its_own_unit(self):
        def build(k):
            self.me(k, cgroup=self.APP + "/main")
            return k.task(500, "renderer", 1, self.APP + "/zygote")
        self.assertEqual(self.take(build, powers=self.known()), (False, None))

    def test_a_runtime_and_its_container(self):
        def build(shim_of):
            def do(k):
                k.task(60, "shim", 1, "system.slice/containerd.service")
                k.task(61, "shim", 1, "system.slice/containerd.service")
                k.task(70, "runc", 60, "system.slice/containerd.service")
                self.me(k, parent=70, cgroup="system.slice/containerd.service", comm="criu")
                return k.task(500, "nginx", shim_of, "system.slice/docker-1.scope", level=1)
            return do
        on = self.known(units=("containerd.service",))
        self.assertEqual(self.take(build(60), powers=on), (False, None))
        self.assertTrue(self.take(build(61), powers=on)[0])

    def test_who_is_not_asked(self):
        self.assertEqual(self.take(lambda k: self.of_db(k, pid=1), pid=1, powers=self.known()), (False, None))
        for group in ("", "init.scope"):                  # lo que lanza el núcleo (un volcado) y el propio systemd
            self.assertEqual(self.take(lambda k: self.of_db(k, cgroup=group), powers=self.known()), (False, None), group)

        def boxed(k):
            k.task(77, "gdb", 1, self.APP, level=1, at=_bpfvm.TASK)
            return k.task(500, "x", 1, self.DB)
        self.assertEqual(self.take(boxed, powers=self.known()), (False, None))


class Learned(unittest.TestCase):
    def test_fourteen_days(self):
        now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        for days, want in ((8, False), (rareasks.DAYS + 1, True)):
            since = (now - timedelta(days=days)).isoformat()
            with mock.patch("arx.modules.baseline._maturation_hwm", lambda n: n), \
                    mock.patch("arx.modules.baseline.in_maturation", lambda b: False):
                self.assertEqual(up.matured({"meta": {"sealed": True, up.since_key(proctrace.NAME): since}}, proctrace.NAME, now), want, days)

    def test_what_was_held_when_arx_started(self):
        with tempfile.TemporaryDirectory() as tmp:
            for pid, by in ((10, 0), (20, 30), (40, 50)):
                Path(tmp, str(pid)).mkdir()
                Path(tmp, str(pid), "status").write_text(f"Name:\tx\nTracerPid:\t{by}\nUid:\t0\n", encoding="utf-8")
            Path(tmp, "60").mkdir()                                     # lo tomó un hilo: cuenta su proceso
            Path(tmp, "60", "status").write_text("Name:\tx\nTracerPid:\t71\n", encoding="utf-8")
            Path(tmp, "71").mkdir()
            Path(tmp, "71", "status").write_text("Name:\ty\nTgid:\t70\nPid:\t71\nTracerPid:\t0\n", encoding="utf-8")
            of = {20: "a.service", 30: "b.service", 40: "c.service", 50: "c.service", 60: "a.service", 70: "b.service"}
            with mock.patch.object(unitstart, "_service_of", lambda pid: (of.get(pid), None)):
                self.assertEqual(proctrace.holding([10, 20, 40, 60, 99], tmp), {30, 70})


class Told(unittest.TestCase):
    EVENT = {"hook": "traceproc", "comm": "app", "comm2": "postgres", "a": 500, "pid": 77, "unit": "app.service",
             "exe": "/usr/bin/app", "denied": True, "class": "service"}

    def finding(self, unit="db.service", **kw):
        e = {**self.EVENT, **kw}
        with mock.patch.object(proctrace, "_unit_of", lambda e: unit):
            return up.findings_for(e, {"comm": "app"}, "app.service", "root", "negado", "service")

    def test_it_says_who_and_whom(self):
        f, = self.finding()
        self.assertIn("postgres, pid 500, de db.service", f["detail"])
        self.assertEqual((f["kind"], f["sev"], f["target"]["victim_pid"], f["target"]["victim_comm"], f["target"]["power"]),
                         ("unit_power", "high", 500, "postgres", "traceproc"))
        self.assertNotIn("file", f["target"])
        self.assertIn("(postgres, pid 500)", self.finding(unit="")[0]["detail"])

    def test_one_that_is_watched_is_told_once(self):
        name = sorted(kguard.VICTIMS)[0]
        self.assertEqual(self.finding(comm2=name, denied=False), [])
        self.assertEqual(len(self.finding(comm2=name)), 1)
        seen = {"hook": "ptrace", "pid": 77, "a": 500, "comm2": name}
        self.assertTrue(proctrace.denied_too(seen, [seen, {**self.EVENT, "comm2": name}]))
        self.assertFalse(proctrace.denied_too(seen, [seen, {**self.EVENT, "comm2": name, "denied": False}]))



ENABLED = """do_sys_openat2 (1) R I   \ttramp: 0xffffffffc0312000 (kprobe_ftrace_handler+0x0/0x210) ->kprobe_ftrace_ops+0x0/0x100
schedule (1)    \ttramp: 0xffffffffc0315000 (klp_ftrace_handler+0x0/0x1a0) ->0xffff8881
bpf_lsm_file_open (1) R   D   M \tdirect(0)-->bpf_trampoline_6442549842+0x0/0x100
vfs_read (1) R   \ttramp: 0xffffffffc0318000 (my_watch+0x0/0x40 [helper_mod]) ->ops+0x0/0x90 [helper_mod]
vfs_write (1)    \ttramp: 0xffffffffc0319000 (function_trace_call+0x0/0x130) ->global_ops
"""


class Watching(hooks.Kernel):
    """tracewatch: quién mira dentro del núcleo, de qué lista sale y qué se dice."""

    def setUp(self):
        super().setUp()
        self.files, self.sites, self.perf = {}, {}, {}
        self.walks = []

        def perf(want, *_a):
            self.walks.append(set(want))
            return {p: s for p, s in self.perf.items() if p in want}
        self.patch(tw, "text", lambda name, *_a: self.files.get(name))
        self.patch(tw, "_probe", lambda link, info: self.sites.get(link))
        self.patch(tw, "_perf", perf)
        self.patch(tw, "arx_files", lambda: {(8, 5): "/usr/bin/python3.11"})
        self.patch(uprobes, "_key", lambda p: {"/usr/bin/python3.11": (8, 5)}.get(p, (8, 9)))
        for d in (tw._whose, tw._sites, tw._by_fd, tw._walked, tw._loose, tw._at):
            p = mock.patch.dict(d, clear=True)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(tw._now, rows=None, new=False, seen=set(), begin=None, scans=0)
        p.start()
        self.addCleanup(p.stop)
        self.sets = {tw.SET: {}}
        th._funcs.update({40: "security_file_permission", 41: "tcp_connect"})

    def probe(self, prog, site, name="p", pids=(), link=None):
        """Un programa de kprobe; con `link`, el núcleo lo enseña en un enlace; si no, en un descriptor perf."""
        self.progs[prog] = {"id": prog, "type": "kprobe", "name": name, "tag": f"{prog:016x}", "hook": 0}
        self.held[prog] = list(pids)
        if link:
            self.infos.append(struct.pack("<3I", tw.LINK_PERF, link, prog).ljust(256, b"\0"))
            self.sites[link] = site
        elif site:
            self.perf[prog] = site

    def look(self, learning=False, told=()):
        tw.scan(self.infos, told)
        return tw.findings(self.sets, learning)

    def test_what_each_source_says(self):
        self.owner(7, "unit:agent.service", "agent")
        self.hook(1, tw.FENTRY, 41, "a", [7])
        self.hook(2, tw.FEXIT, 40, "b", [7])
        self.hook(3, th.MODIFY_RETURN, 14, "c", [7])                   # decide: es de tracehooks
        self.probe(4, ("kprobe", ["tcp_close"]), link=4, pids=[7])
        self.probe(5, ("kprobe", ["do_exit"]), pids=[7])
        self.probe(6, None, pids=[7])                                   # cargado y sin poner en nada
        self.probe(8, None, link=8, pids=[7])                           # un enlace del que el núcleo no da la función
        self.look()
        self.assertEqual([r["shown"] for r in tw._now["rows"]], [
            f"{w} (servicio agent.service)" for w in ("fentry tcp_connect", "fexit security_file_permission", "kprobe tcp_close", "kprobe do_exit",
                                                      "probe ?")])
        self.assertEqual(tw.items(), sorted(r["shown"] for r in tw._now["rows"]))

    def test_the_owner_is_said_once(self):
        self.owner(7, "unit:agent.service", "agent")
        self.probe(4, ("kprobe", ["tcp_close"]), link=4, pids=[7])
        (one,) = self.look()
        self.assertEqual((one["kind"], one["sev"], one["item"]), ("trace_watch_new", "low", "functions (unit:agent.service)"))
        self.assertIn("tcp_close", one["detail"])
        self.sets = {tw.SET: {one["item"]: 1}}
        self.probe(5, ("kprobe", ["do_exit"]), link=5, pids=[7])
        self.assertEqual(self.look(), [])
        self.hook(6, tw.FENTRY, 40, "b", [7])                          # del camino de seguridad: es otra cosa
        self.assertEqual([(f["sev"], f["item"]) for f in self.look()], [("med", "security (unit:agent.service)")])

    def test_the_ones_of_a_package_and_what_was_there(self):
        self.owner(7, "unit:falco.service", "falco", packaged=True)
        self.owner(8, "image:agent", "agent")
        self.hook(1, tw.FENTRY, 40, "a", [7])
        self.assertEqual(self.look(), [])
        self.assertEqual(self.added, ["security (unit:falco.service)"])
        self.hook(2, tw.FENTRY, 40, "b", [8])
        self.assertEqual(self.look(learning=True), [])
        self.sets = {}
        self.assertEqual(self.look(), [])
        self.assertEqual(self.adopted, [(tw.SET, ["security (image:agent)", "security (unit:falco.service)"])])

    def test_a_person_with_bpftrace(self):
        self.owner(7, "session:ana", "bpftrace")
        self.probe(4, ("kprobe", ["tcp_close"]), link=4, pids=[7])
        self.hook(5, tw.FENTRY, 40, "b", [7])
        self.assertEqual(sorted(f["sev"] for f in self.look()), ["info", "low"])

    def test_a_uprobe_counts_in_the_files_of_arx(self):
        self.owner(7, "unit:agent.service", "agent")
        self.probe(4, ("uprobe", [(8, 9, 64)]), link=4, pids=[7])
        self.assertEqual(self.look(), [])
        self.assertEqual(tw._now["rows"], [])
        self.probe(5, ("uprobe", [(8, 5, 64)]), link=5, pids=[7])
        (one,) = self.look()
        self.assertEqual((one["sev"], one["item"]), ("med", "uprobe (unit:agent.service)"))
        self.assertIn("/usr/bin/python3.11", one["detail"])

    def test_the_lists_of_the_kernel_are_compared(self):
        self.owner(7, "unit:agent.service", "agent", packaged=True)
        self.probe(4, ("kprobe", ["tcp_close"]), link=4, pids=[7])
        self.files = {"kprobe_events": "p:probe/do_exit do_exit+0 code=%di\nr4:kprobes/r_x nf:nf_hook\n",
                      "kprobes/list": "ffffffff81 k tcp_close+0x0 [FTRACE]\nffffffff82 k do_exit+0x0\nffffffff83 r nf_hook+0x0\n"
                                      "ffffffff84 k commit_creds+0x0\n",
                      "enabled_functions": ENABLED}
        self.look()
        self.assertEqual([r["shown"] for r in tw._now["rows"][1:]], ["kprobe do_exit (tracefs)", "kprobe nf_hook (tracefs)"])
        self.assertEqual(tw._loose, {"kprobe commit_creds": 1, "ftrace functions my_watch [helper_mod]": 1})
        self.look()                                                     # sigue ahí a la vuelta siguiente
        self.assertEqual([r["shown"] for r in tw._now["rows"][3:]], ["ftrace vfs_read (my_watch [helper_mod])", "kprobe commit_creds (?)"])
        self.files["kprobes/list"] = None                               # sin debugfs, las que van por ftrace
        self.look(), self.look()
        self.assertEqual([r["shown"] for r in tw._now["rows"][3:]], ["ftrace vfs_read (my_watch [helper_mod])", "kprobe do_sys_openat2 (?)"])

    def adopting(self):
        from arx.modules import baseline
        self.sets = {}
        self.patch(baseline, "adopt_items", lambda name, got: self.sets.setdefault(name, {}).update(dict.fromkeys(got, 1)))

    def test_the_first_list_is_made_when_it_is_whole(self):
        self.adopting()
        self.files = {"enabled_functions": ENABLED, "kprobes/list": "ffffffff84 k commit_creds+0x0\n"}
        self.assertEqual((self.look(), self.sets), ([], {}))
        self.assertEqual(self.look(), [])
        self.assertEqual(set(self.sets[tw.SET]), {"ftrace functions (my_watch [helper_mod])", "kprobe commit_creds (?)"})
        self.assertEqual(self.look(), [])
        self.files["kprobes/list"] += "ffffffff85 k tcp_close+0x0\n"     # y lo que llega después, se dice
        self.assertEqual(self.look(), [])
        self.assertEqual([f["item"] for f in self.look()], ["kprobe tcp_close (?)"])

    def test_the_first_list_does_not_wait_for_ever(self):
        self.adopting()
        for n in range(tw.FIRST):
            self.files = {"kprobes/list": f"ffffffff84 k fn_{n}+0x0\n"}
            self.look()
            for _ in range(9):                                       # entre dos vueltas hay varios barridos: no cuentan
                self.assertEqual(tw.findings(self.sets), [])
            self.assertEqual(self.sets, {})
        self.files = {"kprobes/list": "ffffffff84 k fn_x+0x0\n"}
        self.look()
        self.assertEqual(self.sets, {tw.SET: {}})

    def test_what_comes_while_the_first_list_is_made_is_told(self):
        self.adopting()
        self.files = {"kprobes/list": "ffffffff84 k fn_a+0x0\n", "kprobe_events": "p:a/b do_exit\n"}
        self.assertEqual(self.look(), [])
        self.files = {"kprobes/list": "ffffffff84 k fn_a+0x0\nffffffff85 k security_file_open+0x0\n", "kprobe_events": "p:a/b do_exit\n"}
        self.assertEqual((self.look(), self.sets), ([], {}))
        self.assertEqual([f["item"] for f in self.look()], ["kprobe security_file_open (?)"])
        self.assertEqual(set(self.sets[tw.SET]), {"kprobe fn_a (?)", "kprobe do_exit (tracefs)"})

    def test_a_list_that_is_removed_is_made_again(self):
        self.files = {"kprobe_events": "p:a/b do_exit\n"}
        self.sets = {tw.SET: {"kprobe do_exit (tracefs)": 1}}
        self.assertEqual(self.look(), [])
        self.adopting()
        self.assertEqual((tw.findings(self.sets), self.sets), ([], {}))
        self.assertEqual(self.look(), [])
        self.assertEqual(set(self.sets[tw.SET]), {"kprobe do_exit (tracefs)"})

    def test_a_program_that_moves_to_another_function(self):
        self.owner(7, "unit:agent.service", "agent")
        self.probe(5, ("kprobe", ["do_exit"]), pids=[7])
        self.files = {"kprobes/list": "ffffffff82 k do_exit+0x0\n"}
        self.look()
        self.sets = {tw.SET: {"functions (unit:agent.service)": 1}}
        self.perf[5] = ("kprobe", ["do_exit", "tcp_close"])
        self.files["kprobes/list"] += "ffffffff83 k tcp_close+0x0\n"
        self.assertEqual([self.look() for _ in range(4)], [[]] * 4)
        self.assertEqual([r["shown"] for r in tw._now["rows"]], ["kprobe do_exit, tcp_close (servicio agent.service)"])

    def test_the_same_function_with_another_name(self):
        self.owner(7, "unit:agent.service", "agent", packaged=True)
        self.probe(4, ("kprobe", ["__x64_sys_openat", "nf_conntrack:nf_x"]), link=4, pids=[7])
        self.files = {"kprobes/list": "0000000000000814 k __se_sys_openat+0x4 [FTRACE]\n0000000000000904 k do_exit_2+0x0\n"
                                      "0000000000000a00 k nf_x+0x0  nf_conntrack\n"}
        names = "0000000000000810 T __se_sys_openat\n0000000000000810 T __x64_sys_openat\n0000000000000900 T do_exit\n0000000000000904 T do_exit_2\n"
        with mock.patch.object(tw, "open", mock.mock_open(read_data=names), create=True) as opened:
            self.look(), self.look()
        opened.assert_called_once()                                     # y no en cada vuelta
        self.assertEqual([r["shown"] for r in tw._now["rows"][1:]], ["kprobe do_exit_2 (?)"])
        self.assertEqual([tw.plain(n) for n in ("nf_conntrack:nf_x", "nf:x+0x4", "vfs_read%return", "do_exit")], ["nf_x", "x", "vfs_read", "do_exit"])

    def test_many_functions_of_one_module(self):
        self.files = {"enabled_functions": "".join(f"{f} (1) R  \ttramp: 0xff (my_h+0x0/0x10 [helper_mod]) ->x\n"
                                                   for f in [*(f"fn_{i}" for i in range(6000)), "security_file_open"])}
        self.look()
        med, low = sorted(self.look(), key=lambda f: f["sev"], reverse=True)
        self.assertEqual((low["item"], med["item"]), ("ftrace functions (my_h [helper_mod])", "ftrace security (my_h [helper_mod])"))
        self.assertIn("fn_0, fn_1, fn_10 +5997", low["detail"])
        self.files = {"kprobe_events": "".join(f"p:a/b{i} fn_{i}\n" for i in range(tw.MANY + 1))}
        self.look()
        self.assertEqual([r["item"] for r in tw._now["rows"]], ["kprobe functions (tracefs)"])

    def test_the_dynamic_events(self):
        both = "p:a/b do_exit\n"
        self.files = {"kprobe_events": both, "dynamic_events": both + "f:fprobes/v tcp_close a=$arg1\nf:fprobes/w nf:nf_x%return\n"
                      "p:u/x /bin/bash:0x10\nt:tp/x sched_switch\ne:e/x sched.sched_switch\n"}
        self.look()
        self.assertEqual([r["shown"] for r in tw._now["rows"]], ["kprobe do_exit (tracefs)", "fprobe tcp_close (tracefs)", "fprobe nf_x (tracefs)"])

    def test_a_place_counted_from_the_start_of_the_kernel(self):
        tw._from.clear()
        self.addCleanup(tw._from.clear)
        self.files = {"kprobe_events": "p:probe/a _text+4660\np:probe/b 0xffff800000002010\np:probe/c _text+16\np:probe/d tcp_close+8\n"}
        symbols = ("ffff800000000000 T _text\nffff800000000000 t _stext\nffff800000001200 T vfs_fallocate\n"
                   "ffff800000001200 T __alias\nffff800000002000 t do_exit\nffff800000003000 D data\n")
        opened = mock.mock_open(read_data=symbols)
        with mock.patch.object(tw, "open", opened, create=True):
            self.look()
            self.look()
        self.assertEqual(sorted(r["shown"] for r in tw._now["rows"]), [
            "kprobe _text (tracefs)", "kprobe do_exit (tracefs)", "kprobe tcp_close (tracefs)", "kprobe vfs_fallocate (tracefs)"])
        self.assertEqual(opened.call_count, 1)

    def test_a_kernel_that_does_not_show_its_addresses(self):
        for symbols in ("0000000000000000 T _text\n0000000000000000 T do_exit\n", ""):
            tw._from.clear()
            with mock.patch.object(tw, "open", mock.mock_open(read_data=symbols), create=True):
                self.assertEqual(tw.named(["_text+4660", "do_exit"]), {"_text+4660": "_text"})
        tw._from.clear()
        with mock.patch.object(tw, "open", side_effect=OSError, create=True):
            self.assertEqual(tw.named(["_text+4660"]), {"_text+4660": "_text"})
        self.assertEqual(tw._from, {})                       # se vuelve a mirar

    def test_the_callbacks_of_the_kernel(self):
        for name in ("irqsoff_tracer_call", "wakeup_tracer_call", "pstore_ftrace_call", "function_trace_call"):
            self.assertEqual(tw.callbacks(f"schedule (1) \t({name}+0x0/0x50)\n"), [], name)
            self.assertEqual(len(tw.callbacks(f"schedule (1) \t({name}+0x0/0x50 [helper_mod])\n")), 1, name)

    def test_a_kernel_that_does_not_say_where(self):
        info = struct.pack("<7I", th.LINK_TRACING, 1, 9, 0, tw.FENTRY, 0, 0).ljust(256, b"\0")
        self.assertEqual(tw._tracing(info, {}), ("fentry", ["?"]))

    def test_without_tracefs_in_sight_arx_opens_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "kprobe_events").write_text("p:a/b do_exit\n", encoding="utf-8")
            fd = os.open(d, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            with mock.patch.dict(tw._mounts, clear=True), mock.patch("arx.modules.procsys.mount_detached", return_value=fd) as asked:
                self.assertEqual(TEXT("kprobe_events", ("/nonexistent",), "tracefs"), "p:a/b do_exit\n")
                self.assertIsNone(TEXT("other", ("/nonexistent",), "tracefs"))
            asked.assert_called_once_with("tracefs")

    def test_the_processes_are_walked_only_for_one_nobody_explains(self):
        self.probe(4, ("kprobe", ["tcp_close"]), link=4)
        self.look()
        self.assertEqual(self.walks, [])
        self.probe(5, ("kprobe", ["do_exit"]))
        self.look(), self.look()
        self.assertEqual(self.walks, [{5}])
        self.probe(6, None)                                             # cargado y sin poner en nada
        for _ in range(tw.AGAIN):
            self.look()
        self.assertEqual(self.walks[1:], [{6}] * th.ASK + [{5}])

    def test_the_function_of_a_link(self):
        def info(link, fill):
            i = bytearray(256)
            fill(i)
            at, size = struct.unpack_from("<QI", i, 24 if link == 1 else 16)
            tw.ctypes.memmove(at, b"do_exit\0" if link == 1 else struct.pack("<2Q", 16, 32), 8 if link == 1 else 8 * size)
        with mock.patch.object(tw, "_details", info), mock.patch.dict(tw._syms, {16: "a_one", 32: "b_two"}, clear=True):
            self.assertEqual(PROBE(1, struct.pack("<5I", tw.LINK_PERF, 1, 9, 0, tw.PERF_KPROBE).ljust(256, b"\0")), ("kprobe", ["do_exit"]))
            self.assertEqual(PROBE(2, struct.pack("<4IQI", tw.LINK_KPROBES, 2, 9, 0, 0, 2).ljust(256, b"\0")), ("kprobe", ["a_one", "b_two"]))
        self.assertIsNone(PROBE(3, struct.pack("<3I", tw.LINK_PERF, 3, 9).ljust(256, b"\0")))       # antes de 6.6
        self.assertEqual(PROBE(3, struct.pack("<5I", tw.LINK_PERF, 3, 9, 0, 5).ljust(256, b"\0")), ())      # un tracepoint


class Changing(loads.Loads):
    """Un programa que puede cambiar lo que devuelve una función: el núcleo lo distingue, y se dice con más gravedad."""
    OVER, SECURITY = "2:0:ro:", "26:26:-:security_bpf_map"

    def test_a_service_has_its_own_list(self):
        on = self.message([f"falco.service|prog:{self.KPROBE}|bpfload"], ["falco.service"])
        self.assertEqual(self.load(self.KPROBE, powers=on), (False, None))
        for other in (self.OVER, "2:0:o:", "2:0:rwo:", self.SECURITY):          # la misma kprobe, si además decide, es otra
            denied, ev = self.load(other, powers=on)
            self.assertEqual((denied, ev["value"], ev["unit"]), (True, other, "falco.service"))
        on = self.message([f"falco.service|prog:{self.OVER}|bpfload"], ["falco.service"])
        self.assertEqual(self.load(self.OVER, powers=on), (False, None))
        denied, ev = self.load(self.OVER, powers={})                           # sin observar todavía: se dice
        self.assertEqual((denied, ev["value"]), (False, self.OVER))

    def test_the_text_of_each(self):
        for how in range(8):
            raw = struct.pack("<IIQ", 2, 0, how) + bytes(bpfasks.FUNC_LEN)
            self.assertEqual(bpfasks.raw(bpfasks.text_of(raw)), raw)
        for bad in ("2:0::", "2:0:or:", "2:0:-o:", "2:0:rr:"):
            self.assertIsNone(bpfasks.raw(bad))
        self.assertEqual(bpfasks.said("26:26:-:hid_bpf_device_event"),
                         "tracing (hid_bpf_device_event), puede cambiar lo que devuelve una función")
        self.assertNotIn("cambiar", bpfasks.said("26:24:r:security_bpf_map"))

    def test_which_ones_decide(self):
        yes = (self.OVER, "2:0:o:", self.SECURITY, "26:26:r:__x64_sys_kill", "26:26:-:__arm64_sys_bpf", "26:26:-:bpf_lsm_file_open")
        no = (self.KPROBE, self.FALCO, "26:24:r:security_bpf_map", "26:25:r:__x64_sys_kill", "26:26:-:hid_bpf_device_event",
              "29:27:r:bpf_lsm_file_open", "28:0:-:xdp_dispatcher", "27:0:r:", "")
        self.assertEqual([bpfasks.changes(t) for t in yes + no], [True] * len(yes) + [False] * len(no))

    def test_it_is_said_with_more_weight(self):
        def say(text, unit="a.service", **kw):
            with mock.patch.object(up, "_known", set()), mock.patch.object(bpfasks, "_matured", return_value=True), \
                    mock.patch.object(bpfasks, "observed", return_value=[]), mock.patch.object(bpfasks, "learning", return_value=False):
                return bpfasks.findings_for({"value": text, "unit": unit, "denied": False, **kw}, {"pid": 7}, "x", None, "v", "service")
        (one,), (two,), (box,) = say(self.KPROBE), say(self.OVER), say(self.OVER, "image:x")
        self.assertEqual((one["sev"], two["sev"], box["sev"]), ("med", "high", "high"))
        self.assertNotEqual(one["why"], two["why"])
        self.assertIn("arx accept", two["why"])
        self.assertEqual(box["item"], f"image:x|prog:{self.OVER}|bpfload")       # el programa, y no «una imagen nueva»
        self.assertEqual(say(self.OVER, package_tx=True), [])

    def test_the_bit_of_a_field(self):
        t = BTFBuilder()
        u16 = t.add("unsigned short", 1, 0, 2, struct.pack("<I", 16))
        fields = [("pages", 0, 0), ("jited", 16, 1), ("kprobe_override", 25, 1), ("two", 26, 2), ("type", 32, 0)]
        rows = b"".join(struct.pack("<III", t.s(n), u16, size << 24 | at) for n, at, size in fields)
        t.add("bpf_prog", 4, len(fields), 8, rows, kflag=1)
        got = b.BTF(t.blob())
        self.assertEqual([got.bit("bpf_prog", n) for n in ("jited", "kprobe_override", "two", "type", "x")], [16, 25, None, None, None])
        self.assertIsNone(got.bit("nothing", "jited"))

    def test_a_kernel_without_the_mark(self):
        code = kguard.program("bpfprog", {**OFF, "prog_override": None}, FDS)
        self.assertLess(len(code), len(kguard.program("bpfprog", OFF, FDS)))


for _name in [n for n in dir(loads.Loads) if n.startswith("test_") and n not in vars(Changing)]:
    setattr(Changing, _name, None)                       # las suyas ya corren en su módulo

TEXT, PROBE = tw.text, tw._probe


if __name__ == "__main__":
    unittest.main()
