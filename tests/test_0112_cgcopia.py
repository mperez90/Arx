"""0.1.2 · la copia del árbol de cgroups del gate (H1 de rev-clase7).

  · la raíz que mira el gate es una copia separada del montaje de cgroup2 (open_tree): lo montado debajo en su espacio
    de montajes no tapa nada; sin poder hacerla, la ruta, como antes;
  · paso a paso, cada descriptor es del mismo montaje que la raíz (mnt_id): uno montado encima de verdad se ve, y el
    directorio de una unidad tapado así falta en la vista (y se dice);
  · la copia de escritura solo abre los topes de una lista cerrada, de los cgroups que se le dan, y solo la usan
    HeldSliceLimits y keep_own_limits (guardiana sobre el código);
  · la unidad del gate no lleva ReadWritePaths= de cgroups, y de las llamadas de montaje solo deja las que usa;
  · sin la copia de escritura, el estado del gate y arx doctor lo dicen.
"""
import ast
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

from arx import cgroupfs  # noqa: E402
from arx.modules import doctor, gate, selfprotect  # noqa: E402

SRC = Path(__file__).resolve().parents[1] / "src" / "arx"
UNITS = ("arx.service", "arx-gate.service", "arx-dnsearly.service")
CONTROL = ("cgroup.kill", "cgroup.freeze", "cgroup.procs", "cgroup.threads", "memory.high", "memory.max",
           "memory.swap.max", "pids.max")


class _Tree(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sl = os.path.join(self.d, "arx.slice")
        for unit in UNITS:
            os.makedirs(os.path.join(self.sl, unit))
            for name in CONTROL:
                with open(os.path.join(self.sl, unit, name), "w") as f:
                    f.write("max\n" if name.startswith(("memory", "pids")) else "")
        for name in CONTROL:
            with open(os.path.join(self.sl, name), "w") as f:
                f.write("max\n" if name.startswith(("memory", "pids")) else "")
        for d in (self.d, self.sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        p = mock.patch.object(selfprotect.vitals, "slice_writer", lambda **k: None)
        p.start()
        self.addCleanup(p.stop)

    def mounted_on(self, *parts):
        """mnt_id como si algo estuviera montado en ese directorio (otro montaje del mismo sistema de ficheros)."""
        over = os.stat(os.path.join(self.d, *parts)).st_ino
        return lambda fd: 2 if os.fstat(fd).st_ino == over else 1

    def view(self, mnt):
        r = self.root()
        r.openat2 = False
        selfprotect._cgfiles_view.update(units=(), verified=False, real=False)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_cg_root", lambda: r), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), \
                mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "LEGACY_CGROUP", os.path.join(self.d, "system.slice")), \
                mock.patch.object(cgroupfs, "mnt_id", mnt):
            files = selfprotect._arx_cgfiles(self.sl)
        return files

    def view_with(self, r):
        selfprotect._cgfiles_view.update(units=(), verified=False, real=False)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "why": None})
        with mock.patch.object(selfprotect, "_cg_root", lambda: r), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), \
                mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "LEGACY_CGROUP", os.path.join(self.d, "system.slice")), \
                mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            return selfprotect._arx_cgfiles(self.sl)

    def root(self, **kw):
        with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            r = cgroupfs.Root(self.d, magic=None, **kw)
        self.addCleanup(r.close)
        return r


class TheCopyOfTheTree(_Tree):
    def test_a_copy_when_it_can_and_the_path_when_it_cannot(self):
        calls = []

        def clone(path):
            calls.append(path)
            return os.open(path, os.O_RDONLY)
        with mock.patch.object(cgroupfs, "open_tree_clone", clone):
            r = self.root(clone=True)
        self.assertTrue(r.detached)
        self.assertEqual(r.mounts_below(), set())                  # en la copia no hay nada montado
        self.assertEqual(calls, [self.d])

        def nope(path):
            raise OSError(errno.ENOSYS, "open_tree")
        with mock.patch.object(cgroupfs, "open_tree_clone", nope):
            r = self.root(clone=True)
            self.assertFalse(r.detached)
            self.assertIn("open_tree", r.clone_why)
            with self.assertRaises(OSError):
                cgroupfs.Root(self.d, magic=None, writable=True)     # la de escritura no se hace por la ruta

    def test_without_the_copy_it_is_said_and_nothing_is_taken_away(self):
        def nope(path):
            raise OSError(errno.EPERM, "open_tree")
        with mock.patch.object(cgroupfs, "open_tree_clone", nope):
            r = self.root(clone=True)
        self.assertFalse(r.checkable())                            # por la ruta, sin la copia: no se da por buena
        files = self.view_with(r)
        self.assertTrue(files)
        self.assertFalse(selfprotect._cgfiles_view["verified"])
        self.assertIn("open_tree", selfprotect._cgfiles_view["why"])
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            self.assertFalse(selfprotect.cgfiles_complete())        # el gate no quita nada de lo que protege
        (f,) = selfprotect.findings([{"at": 1.0, "action": "self_cgroup_view", "missing": [], "verified": False,
                                      "why": selfprotect._cgfiles_view["why"]}])
        self.assertEqual(f["sev"], "high")
        self.assertIn("su propia copia del árbol de cgroups", f["detail"])

    def test_the_copy_is_asked_with_cloexec(self):
        got = []
        lib = SimpleNamespace(syscall=lambda *a: got.append([getattr(x, "value", x) for x in a]) or 7)
        with mock.patch.object(cgroupfs, "_lib", lambda: lib), mock.patch.object(cgroupfs.sys, "platform", "linux"):
            self.assertEqual(cgroupfs.open_tree_clone("/sys/fs/cgroup"), 7)
        self.assertEqual(got[0][0], cgroupfs.SYS_OPEN_TREE)
        self.assertEqual(got[0][3], cgroupfs.OPEN_TREE_CLONE | os.O_CLOEXEC)

    def test_a_mount_on_the_way_is_seen_by_its_mount_id(self):
        r = self.root()
        r.openat2 = False
        with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            self.assertTrue(r.exists("arx.slice/arx-gate.service/cgroup.freeze"))
        with mock.patch.object(cgroupfs, "mnt_id", self.mounted_on("arx.slice", "arx-gate.service")):
            with self.assertRaises(cgroupfs.ViewError):
                r.stat("arx.slice/arx-gate.service")
            with self.assertRaises(cgroupfs.ViewError):
                r.read("arx.slice/arx-gate.service/cgroup.freeze")
            self.assertEqual(r.read("arx.slice/arx.service/memory.max"), b"max\n")
        with mock.patch.object(cgroupfs, "mnt_id", self.mounted_on("arx.slice", "memory.high")):
            with self.assertRaises(cgroupfs.ViewError):
                r.stat("arx.slice/memory.high")                    # también un fichero tapado


class WhatTheGateSeesAndSays(_Tree):
    def events_over(self, files, now):
        k = selfprotect.Keeper({})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            keep = not selfprotect.cgfiles_complete()
            k._cgview_event(keep, now=now)
            k._cgview_event(keep, now=now + selfprotect.CGVIEW_TELL_S + 1)
        return [e for e in k.events if e["action"] == "self_cgroup_view"]

    def test_a_healthy_tree_is_complete_and_said_nothing(self):
        files = self.view(lambda fd: 1)
        self.assertEqual(sorted(selfprotect._cgfiles_view["units"]), sorted(UNITS))
        for name in ("cgroup.freeze", "cgroup.kill", "memory.high", "memory.max", "pids.max"):
            self.assertIn(os.stat(os.path.join(self.sl, "arx-gate.service", name)).st_ino, files)
        for name in ("memory.high", "memory.max", "memory.swap.max", "pids.max"):
            self.assertIn(os.stat(os.path.join(self.sl, name)).st_ino, files)
        self.assertEqual(self.events_over(files, 100.0), [])

    def test_something_mounted_over_a_unit_is_missing_and_said(self):
        files = self.view(self.mounted_on("arx.slice", "arx-gate.service"))
        self.assertNotIn("arx-gate.service", selfprotect._cgfiles_view["units"])
        self.assertNotIn(os.stat(os.path.join(self.sl, "arx-gate.service", "cgroup.freeze")).st_ino, files)
        ev = self.events_over(files, 100.0)
        self.assertEqual([e["missing"] for e in ev], [["arx-gate.service"]])
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "high")


class TheWritableCopy(_Tree):
    def files(self, dirs=("arx.slice/arx-gate.service", "arx.slice")):
        with mock.patch.object(cgroupfs, "open_tree_clone", lambda path: os.open(path, os.O_RDONLY)), \
                mock.patch.object(cgroupfs, "mount_writable", lambda fd: None), \
                mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            lf = cgroupfs.LimitFiles(self.d, dirs, magic=None, host_root="")
        self.addCleanup(lf.close)
        return lf

    def test_only_the_limits_of_its_cgroups(self):
        lf = self.files()
        with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            for d in ("arx.slice/arx-gate.service", "arx.slice"):
                for name in cgroupfs.LIMIT_FILES:
                    os.close(lf.open(d, name))
            for d, name in (("arx.slice/arx-gate.service", "cgroup.freeze"), ("arx.slice", "cgroup.procs"),
                            ("arx.slice/arx.service", "memory.max"), ("arx.slice/arx-gate.service", "cgroup.kill"),
                            ("arx.slice/../arx.slice", "memory.max")):
                with self.assertRaises(PermissionError):
                    lf.open(d, name)
            with self.assertRaises(PermissionError):
                lf.open("arx.slice", "memory.max", os.O_RDONLY | os.O_APPEND)
        self.assertEqual(cgroupfs.LIMIT_FILES, ("memory.high", "memory.max", "memory.swap.max", "pids.max"))

    def test_the_gate_puts_back_its_limits_through_it(self):
        lf = self.files()
        cg = os.path.join(self.sl, "arx-gate.service")
        with open(os.path.join(cg, "pids.max"), "w") as f:
            f.write("3\n")
        proc = os.path.join(self.d, "proc")
        os.makedirs(proc)
        with open(os.path.join(proc, "cgroup"), "w") as f:
            f.write("0::/arx.slice/arx-gate.service\n")
        with open(os.path.join(proc, "oom_score_adj"), "w") as f:
            f.write(str(gate.GATE_OOM_SCORE))
        with mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            got = gate.keep_own_limits({"pids.max": gate.GATE_TASKS_MAX}, cgroup_root="/nonexistent", proc=proc,
                                       files=lf)
        self.assertEqual(got, ["pids.max=3"])
        with open(os.path.join(cg, "pids.max")) as f:
            self.assertEqual(f.read(), str(gate.GATE_TASKS_MAX))
        with open(os.path.join(self.sl, "memory.high"), "w") as f:
            f.write("8388608")
        with mock.patch.object(selfprotect, "CGROUP", self.sl), mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), \
                mock.patch.object(cgroupfs, "mnt_id", lambda fd: 1):
            held = gate.HeldSliceLimits(files=lf)
        self.addCleanup(held.close)
        self.assertEqual(held.keep(), ["arx.slice/memory.high=8388608"])

    def test_without_it_the_state_and_doctor_say_so(self):
        k = SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, lock=threading.Lock(), events=[])
        asked = []
        with mock.patch.dict(gate._limit_files, {"files": None, "why": "OSError: Function not implemented"}), \
                mock.patch.object(gate, "keep_own_limits", lambda limits=None, *a, **kw: asked.append(limits) or []), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **kw: []), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            gate._keep_limits(k)
        self.assertEqual(asked, [{}])                               # su OOM, sí; sus topes, no
        st = {"backend": {"kernel": False}, "limits": {"why": "OSError: Function not implemented"}}
        with mock.patch.object(doctor.config, "read_json", lambda *a, **k: st):
            got = doctor.check_gate_pin({})
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("topes", got["detail"])


def _service_lines(text: str) -> list[str]:
    out, on = [], False
    for line in text.splitlines():
        if line.startswith("["):
            on = line == "[Service]"
        elif on and line and not line.startswith("#"):
            out.append(line)
    return out


class TheGatesUnit(_Tree):
    def test_no_cgroup_path_is_mounted_writable_in_its_namespace(self):
        lines = _service_lines(gate.unit_text("/usr/bin/arx"))
        rw = [p.lstrip("-") for x in lines if x.startswith("ReadWritePaths=") for p in x.split("=", 1)[1].split()]
        cg = [p for p in rw if p == "/sys/fs/cgroup" or p.startswith("/sys/fs/cgroup/")]
        # una ruta de cgroups de escritura es un montaje encima en su espacio: lo de debajo no se vería desde la ruta.
        # Cada una tendría que estar entre lo protegido, y hoy no hay ninguna
        files = self.view(lambda fd: 1)
        for p in cg:
            rel = os.path.relpath(p, "/sys/fs/cgroup")
            self.assertIn(os.stat(os.path.join(self.d, rel)).st_ino, files, p)
        self.assertEqual(cg, [])
        self.assertIn("ReadOnlyPaths=/sys/fs/cgroup", lines)

    def test_of_the_mount_calls_only_what_it_uses(self):
        lines = _service_lines(gate.unit_text("/usr/bin/arx"))
        filters = [x.split("=", 1)[1] for x in lines if x.startswith("SystemCallFilter=")]
        self.assertEqual(filters, ["~fsopen fsconfig fsmount fspick move_mount pivot_root"])
        denied = set(filters[0][1:].split())
        self.assertFalse(denied & {"open_tree", "mount_setattr", "mount", "umount2"})
        self.assertIn("SystemCallErrorNumber=EPERM", lines)


MOUNT_CALLS = {"mount", "umount", "umount2", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount", "pivot_root",
               "open_tree", "mount_setattr"}
UNIFIED = {428: "open_tree", 429: "move_mount", 430: "fsopen", 431: "fsconfig", 432: "fsmount", 433: "fspick",
           442: "mount_setattr"}
BY_ARCH = {"x86_64": {155: "pivot_root", 165: "mount", 166: "umount2", **UNIFIED},
           "aarch64": {41: "pivot_root", 40: "mount", 39: "umount2", **UNIFIED}}


def _mount_calls_in_code() -> dict[str, set]:
    """De todo el código de Arx, las llamadas de montaje que hace: por su nombre (libc.mount, libc.umount2…), por su
    número en syscall() (una constante del módulo) y por su número en una tabla por arquitectura."""
    used: dict[str, set] = {}
    for path in sorted(SRC.rglob("*.py")):
        if path.name.startswith("locale_"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        consts = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = node.targets[0].elts if isinstance(node.targets[0], ast.Tuple) else node.targets
                values = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
                for t, v in zip(targets, values):
                    if isinstance(t, ast.Name) and isinstance(v, ast.Constant) and type(v.value) is int:
                        consts[t.id] = v.value
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                f = node.func
                name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None
                if name in MOUNT_CALLS:
                    used.setdefault(name, set()).add(path.name)
                if name in ("syscall", "_syscall") and node.args:
                    a = node.args[0]
                    if isinstance(a, ast.Call) and a.args:
                        a = a.args[0]
                    nr = a.value if isinstance(a, ast.Constant) else consts.get(a.id) if isinstance(a, ast.Name) else None
                    if type(nr) is int and nr in UNIFIED:
                        used.setdefault(UNIFIED[nr], set()).add(path.name)
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    arch = k.value if isinstance(k, ast.Constant) else None
                    if arch not in BY_ARCH:
                        continue
                    for c in ast.walk(v):
                        if isinstance(c, ast.Constant) and type(c.value) is int and c.value in BY_ARCH[arch]:
                            used.setdefault(BY_ARCH[arch][c.value], set()).add(path.name)
    return used


class TheMountCallsTheCodeMakes(unittest.TestCase):
    """El filtro de la unidad del gate no se queda corto ni sobra: las llamadas de montaje del código son exactamente
    estas, y ninguna de las que la unidad niega."""

    # rev-cgvista3: el superbloque de cgroup2 solo lo reconfigura el guardián (cgroupfs.restore_options → _reconfigure:
    # fspick + fsconfig); la unidad del gate las sigue negando
    GUARDIAN_ONLY = {"fspick", "fsconfig"}
    # la raíz propia del proceso que compila y pasa las reglas (yara._build_root): lo lanza el guardián, nunca el gate
    SCANNER_ONLY = {"pivot_root"}

    def test_exactly_these_and_none_denied(self):
        used = _mount_calls_in_code()
        self.assertEqual(set(used), {"mount", "umount2", "open_tree", "mount_setattr"} | self.GUARDIAN_ONLY | self.SCANNER_ONLY, used)
        self.assertEqual(used["open_tree"] | used["mount_setattr"], {"cgroupfs.py"})
        self.assertEqual(set().union(*(used[c] for c in self.GUARDIAN_ONLY)), {"cgroupfs.py"})
        self.assertEqual(set().union(*(used[c] for c in self.SCANNER_ONLY)), {"yara.py"})
        lines = _service_lines(gate.unit_text("/usr/bin/arx"))
        denied = set(next(x for x in lines if x.startswith("SystemCallFilter=~")).split("~", 1)[1].split())
        gate_used = set(used) - self.GUARDIAN_ONLY - self.SCANNER_ONLY
        self.assertFalse(denied & gate_used, denied & gate_used)
        self.assertEqual(denied, MOUNT_CALLS - gate_used - {"umount"})   # umount: en estas arquitecturas no hay

    def test_only_the_guardian_reconfigures_the_superblock(self):
        """fspick y fsconfig, solo en cgroupfs._reconfigure; esta, solo desde restore_options; y restore_options, solo
        desde el repaso del guardián (selfprotect.cg_options_findings). El gate (gate.py) no la nombra."""
        callers: dict = {}
        for path in sorted(SRC.rglob("*.py")):
            if path.name.startswith("locale_"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))

            def walk(node, fn, path=path):
                for child in ast.iter_child_nodes(node):
                    name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                    if isinstance(child, ast.Call):
                        f = child.func
                        called = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None
                        if called in ("restore_options", "_reconfigure", "cg_options_findings"):
                            callers.setdefault(called, set()).add((path.name, fn))
                        if called == "_syscall" and child.args and isinstance(child.args[0], ast.Name) and \
                                child.args[0].id in ("SYS_FSPICK", "SYS_FSCONFIG"):
                            callers.setdefault("fs", set()).add((path.name, fn))
                    walk(child, name)
            walk(tree, "<module>")
        self.assertEqual(callers.get("fs"), {("cgroupfs.py", "_reconfigure")})
        self.assertEqual(callers.get("_reconfigure"), {("cgroupfs.py", "restore_options")})
        self.assertEqual(callers.get("restore_options"), {("selfprotect.py", "cg_options_findings")})
        # cgvista4: el repaso, solo desde el guardián (su barrido, su arranque y su propio aviso del núcleo)
        self.assertEqual(callers.get("cg_options_findings"), {("selfprotect.py", "keep_dropin"),
                                                              ("selfprotect.py", "guardian_cg_watch"),
                                                              ("selfprotect.py", "series")})


class WhoTouchesTheWritableCopy(unittest.TestCase):
    """Guardiana: la copia de escritura solo la abre open_limit_files, y solo la usan _keep_limits y el hilo de los
    topes (que la pasan a keep_own_limits y HeldSliceLimits). Ningún otro módulo la nombra."""

    ALLOWED = {"open_limit_files": {"files", "why"}, "_keep_limits": {"files"}, "loop": {"files"}}

    def test_only_where_it_belongs(self):
        tree = ast.parse((SRC / "modules" / "gate.py").read_text(encoding="utf-8"))
        uses: list[tuple[str, str]] = []

        def walk(node, fn):
            for child in ast.iter_child_nodes(node):
                name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                if isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name) and \
                        child.value.id == "_limit_files" and isinstance(child.slice, ast.Constant):
                    uses.append((fn, child.slice.value))
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and \
                        isinstance(child.func.value, ast.Name) and child.func.value.id == "_limit_files":
                    uses.append((fn, child.func.attr))
                if isinstance(child, ast.Name) and child.id == "LimitFiles" or \
                        isinstance(child, ast.Attribute) and child.attr == "LimitFiles":
                    uses.append((fn, "LimitFiles"))
                walk(child, name)
        walk(tree, "<module>")
        for fn, what in uses:
            if what == "get":
                continue                                            # leer su motivo (el estado del gate)
            self.assertIn(fn, self.ALLOWED, (fn, what))
            if what in ("update", "LimitFiles"):
                self.assertEqual(fn, "open_limit_files", (fn, what))
            else:
                self.assertIn(what, self.ALLOWED[fn], (fn, what))
        for path in SRC.rglob("*.py"):
            if path.name in ("gate.py", "cgroupfs.py") or path.name.startswith("locale_"):
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("LimitFiles", text, path)
            self.assertNotIn("_limit_files", text, path)


if __name__ == "__main__":
    unittest.main()
