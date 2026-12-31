"""0.1.2 · cgvista: el árbol de cgroups se lee desde un descriptor de su raíz (arx.cgroupfs), lo protegido no se quita
con una vista que no se puede comprobar, y el núcleo niega montar encima de lo de las unidades de Arx desde los espacios
de montajes que importan.

Sin núcleo: árboles en un directorio temporal, el programa de montaje en el intérprete por bytes de
test_0112_setlinks y bpf(2) simulado para la carga.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import errno  # noqa: E402
import functools  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_0112_lanzamiento_setattr import run_prog  # noqa: E402
from test_0112_setlinks import ByteVM  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402

from arx import cgroupfs  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402


CG = "/sys/fs/cgroup"   # la guardiana de abajo: quién lee o escribe el árbol por su ruta
FS_CALLS = {"open", "os.open", "os.stat", "os.lstat", "os.listdir", "os.scandir", "os.walk", "os.path.exists",
            "os.path.isdir", "os.path.isfile", "os.path.lexists", "os.path.islink", "os.path.getmtime",
            "os.path.getsize", "os.path.realpath", "os.readlink", "os.access", "os.rmdir", "os.mkdir", "os.makedirs",
            "os.utime", "os.unlink", "os.remove", "os.rename", "os.replace", "os.chmod", "os.chown", "os.statvfs",
            "glob.glob", "Path", "pathlib.Path", "textread", "_read", "fswalk.walk", "fswalk.tree", "fswalk.rmtree"}


@functools.lru_cache(maxsize=4)
def _parsed(src: Path) -> dict:
    """{fichero: su AST} de src/arx sin cgroupfs ni los textos (las dos guardianas los leen una vez)."""
    return {p: ast.parse(p.read_text(encoding="utf-8")) for p in sorted(src.rglob("*.py"))
            if not p.name.startswith("locale_") and p.name != "cgroupfs.py"}


def _dotted(f):
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        b = _dotted(f.value)
        return f"{b}.{f.attr}" if b else None
    return None


PATH_BUILD = {"os.path.join", "os.path.dirname", "os.path.abspath", "os.path.normpath", "os.path.realpath", "os.fspath",
              "str", "Path", "pathlib.Path", "os.scandir", "os.listdir", "os.walk", "fswalk.walk", "fswalk.tree",
              "glob.glob", "sorted", "reversed", "list", "tuple", "set"}
STR_METHODS = {"strip", "lstrip", "rstrip", "replace", "removeprefix", "removesuffix", "format", "join", "pop", "popleft"}


def _path_parts(node):
    """Lo que de una expresión llega a ser (parte de) una ruta: nombres, atributos, literales, f-strings, sumas,
    os.path.join y compañía, y lo que se lista de una carpeta; no lo que se lee de un fichero (un pid no es una ruta)."""
    todo, out = [node], []
    while todo:
        x = todo.pop()
        out.append(x)
        if isinstance(x, ast.JoinedStr):
            todo += [v.value if isinstance(v, ast.FormattedValue) else v for v in x.values]
        elif isinstance(x, ast.BinOp):
            todo += [x.left, x.right]
        elif isinstance(x, ast.IfExp):
            todo += [x.body, x.orelse]
        elif isinstance(x, ast.BoolOp):
            todo += x.values
        elif isinstance(x, (ast.Tuple, ast.List, ast.Set)):
            todo += x.elts
        elif isinstance(x, ast.Starred):
            todo.append(x.value)
        elif isinstance(x, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            todo.append(x.elt)
        elif isinstance(x, ast.Attribute) and not isinstance(x.value, ast.Name):
            todo.append(x.value)
        elif isinstance(x, ast.Call):
            d = _dotted(x.func) or ""
            if d in PATH_BUILD:
                todo += [*x.args, *[k.value for k in x.keywords]]
            elif isinstance(x.func, ast.Attribute) and x.func.attr in STR_METHODS:
                todo += [x.func.value, *x.args]
    return out


def _info(node):
    """(¿lleva la ruta?, nombres, atributos de un nombre, llamadas «f», llamadas «m.f») de lo que de una expresión
    llega a ser una ruta."""
    const, names, attrs, calls, mcalls = False, set(), set(), set(), set()
    for x in _path_parts(node):
        if isinstance(x, ast.Constant) and isinstance(x.value, str) and CG in x.value:
            const = True
        elif isinstance(x, ast.Name):
            names.add(x.id)
        elif isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name):
            attrs.add(x.attr)
            names.add(x.value.id)
        if isinstance(x, ast.Call):
            d = _dotted(x.func) or ""
            mod, _, fn = d.rpartition(".")
            (mcalls.add((mod.rpartition(".")[2], fn)) if mod else calls.add(fn))
    return const, frozenset(names), frozenset(attrs), frozenset(calls), frozenset(mcalls)


class _Fn:
    def __init__(self, fn):
        self.name, self.flows, self.returns, self.fs, self.calls = fn.name, [], [], [], []
        a = fn.args
        pos = a.posonlyargs + a.args
        self.params = [x.arg for x in pos]
        self.kw = {x.arg for x in [*pos, *a.kwonlyargs]}
        for arg, d in [*zip(pos[len(pos) - len(a.defaults):], a.defaults), *zip(a.kwonlyargs, a.kw_defaults)]:
            if d is not None:
                self.flows.append(({arg.arg}, _info(d)))
        for x in ast.walk(fn):
            src, tgts = None, []
            if isinstance(x, ast.Assign):
                src, tgts = x.value, x.targets
            elif isinstance(x, (ast.AnnAssign, ast.AugAssign)) and x.value is not None:
                src, tgts = x.value, [x.target]
            elif isinstance(x, (ast.For, ast.comprehension)):
                src, tgts = x.iter, [x.target]
            elif isinstance(x, ast.withitem) and x.optional_vars is not None:
                src, tgts = x.context_expr, [x.optional_vars]
            elif isinstance(x, ast.NamedExpr):
                src, tgts = x.value, [x.target]
            elif isinstance(x, ast.Return) and x.value is not None:
                self.returns.append(_info(x.value))
            elif isinstance(x, ast.Call) and _dotted(x.func) in FS_CALLS:
                for g in [*x.args, *[k.value for k in x.keywords]]:
                    self.fs.append((x.lineno, _info(g)))
            if isinstance(x, ast.Call) and (d := _dotted(x.func)) and d.count(".") <= 1 and not d.startswith("self."):
                # lo que se le pasa a otra función (de este módulo o de otro): su parámetro lleva la ruta
                mod, _, name = d.rpartition(".")
                args = [(i, _info(g)) for i, g in enumerate(x.args) if not isinstance(g, ast.Starred)]
                self.calls.append((x.lineno, mod, name, args + [(k.arg, _info(k.value)) for k in x.keywords if k.arg]))
            if src is not None:
                self.flows.append(({n.id for t in tgts for n in ast.walk(t) if isinstance(n, ast.Name)}, _info(src)))


# la raíz abierta: lo que se le pasa no va por la ruta, y lo que devuelven es la copia del árbol (/proc/self/fd/N)
THROUGH_THE_ROOT = {("selfprotect", "_cg_view"), ("selfprotect", "cg_tree_dir"), ("freezer", "_cgfs")}


def scan_by_path(src: Path) -> dict[str, list[tuple[int, str]]]:
    """{módulo: [(línea, función)]} de las llamadas a ficheros cuyo argumento sale de una ruta del árbol de cgroups:
    la ruta escrita, una constante de módulo que la lleva (de cualquier módulo), un parámetro que la tiene por defecto,
    lo que se calcula de ellos o lo que devuelve una función que la calcula (de ese módulo o de otro)."""
    mods = {}
    for p, tree in _parsed(src).items():
        g = {t.id for st in tree.body if isinstance(st, ast.Assign) and _info(st.value)[0]
             for t in st.targets if isinstance(t, ast.Name)}
        mods[p] = (g, [_Fn(f) for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))])
    consts = set().union(*(g for g, _f in mods.values()))
    producers: set[tuple[str, str]] = set()
    stems = {p: p.stem for p in mods}
    byname = {(stems[p], fn.name): fn for p, (_g, fns) in mods.items() for fn in fns}

    def callee(here, mod, name):
        return byname.get((mod.rpartition(".")[2] or here, name))

    def param_of(fn, at):
        if isinstance(at, int):
            return fn.params[at] if at < len(fn.params) else None
        return at if at in fn.kw else None

    def closure(fn, t):
        t = set(t)
        for _ in range(4):
            n = len(t)
            for tgts, info in fn.flows:
                if info[1] & t:
                    t |= tgts
            if len(t) == n:
                break
        return t
    # parámetros que llegan a una llamada a ficheros (en la función o en otra a la que se pasan): quien les pasa la
    # ruta del árbol, la usa
    sinks: dict[tuple[str, str], set] = {}
    closures = {}
    for p, (_g, fns) in mods.items():
        for fn in fns:
            if (stems[p], fn.name) in THROUGH_THE_ROOT:
                continue
            for prm in fn.params + sorted(fn.kw - set(fn.params)):
                t = closure(fn, {prm})
                if any(info[1] & t for _l, info in fn.fs):
                    sinks.setdefault((stems[p], fn.name), set()).add(prm)
                elif fn.calls:
                    closures[(p, fn.name, prm)] = (fn, t)
    for _ in range(6):
        n = sum(len(v) for v in sinks.values())
        for (p, name, prm), (fn, t) in closures.items():
            here = stems[p]
            if prm in sinks.get((here, name), ()):
                continue
            if any((c := callee(here, mod, cname)) is not None and
                   any(info[1] & t and param_of(c, at) in sinks.get((mod.rpartition(".")[2] or here, cname), ())
                       for at, info in args)
                   for _l, mod, cname, args in fn.calls):
                sinks.setdefault((here, name), set()).add(prm)
        if sum(len(v) for v in sinks.values()) == n:
            break

    def hit(info, here, t):
        const, names, attrs, calls, mcalls = info
        return const or bool(names & t) or bool(attrs & consts) or any((here, c) in producers for c in calls) or \
            any(m in producers for m in mcalls)

    def taint(here, g, fn):
        t = set(g)
        for _ in range(4):
            n = len(t)
            for tgts, info in fn.flows:
                if hit(info, here, t):
                    t |= tgts
            if len(t) == n:
                break
        return t
    for _ in range(4):
        n = len(producers)
        for p, (g, fns) in mods.items():
            for fn in fns:
                if not fn.returns or (stems[p], fn.name) in THROUGH_THE_ROOT or (stems[p], fn.name) in producers:
                    continue
                t = taint(stems[p], g, fn)
                if any(hit(r, stems[p], t) for r in fn.returns):
                    producers.add((stems[p], fn.name))
        if len(producers) == n:
            break
    out: dict[str, list] = {}
    for p, (g, fns) in mods.items():
        for fn in fns:
            if not fn.fs and not fn.calls:
                continue
            t = taint(stems[p], g, fn)
            for line, info in fn.fs:
                if hit(info, stems[p], t):
                    out.setdefault(str(p.relative_to(src)), []).append((line, fn.name))
            for line, mod, name, args in fn.calls:
                c = callee(stems[p], mod, name)
                want = sinks.get((mod.rpartition(".")[2] or stems[p], name), ())
                if c is not None and want and any(param_of(c, at) in want and hit(info, stems[p], t)
                                                  for at, info in args):
                    out.setdefault(str(p.relative_to(src)), []).append((line, fn.name))
    return out


CG_NAME = "sys/fs/cgroup"   # la guardiana de las menciones


def _lit(v) -> bool:
    """¿Un literal que lleva la ruta del árbol, o un trozo de ella (/sys/fs al final, fs/cgroup dentro)?"""
    return isinstance(v, str) and (CG_NAME in v or "fs/cgroup" in v or v.rstrip("/").endswith("/sys/fs"))


def _docstrings(tree):
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body and \
                isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            out.add(id(n.body[0].value))
    return out


def mentions_of_the_tree(src: Path, lines: dict | None = None) -> dict[tuple[str, str], int]:
    """{(módulo, función): menciones} de la ruta del árbol de cgroups: un literal que la lleva (o que acaba en /sys/fs),
    cada nombre de una constante del módulo que la lleva (también las hechas a partir de otra), cada atributo con el
    nombre de una de cualquier módulo y cada importación de una. Los docstrings no cuentan."""
    trees = _parsed(src)
    consts: dict[str, set] = {p.stem: set() for p in trees}
    imported: dict[str, set] = {p.stem: set() for p in trees}
    froms, assigns = {}, {}
    for p, tree in trees.items():
        froms[p] = [(n.module.rpartition(".")[2], a.name, a.asname or a.name) for n in ast.walk(tree)
                    if isinstance(n, ast.ImportFrom) and n.module for a in n.names]
        assigns[p] = []
        for st in tree.body:
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                vals = list(ast.walk(st.value))
                tg = st.targets if isinstance(st, ast.Assign) else [st.target]
                assigns[p].append(({t.id for t in tg if isinstance(t, ast.Name)},
                                   any(isinstance(x, ast.Constant) and _lit(x.value) for x in vals),
                                   {x.id for x in vals if isinstance(x, ast.Name)},
                                   {x.attr for x in vals if isinstance(x, ast.Attribute)}))
    for _ in range(4):
        before = sum(map(len, consts.values())) + sum(map(len, imported.values()))
        every = set().union(*consts.values())
        for p in trees:
            for src_mod, name, as_ in froms[p]:
                if name in consts.get(src_mod, ()):
                    imported[p.stem].add(as_)
            mine = consts[p.stem] | imported[p.stem]
            for targets, lit, names, attrs in assigns[p]:
                if lit or names & mine or attrs & every:
                    consts[p.stem] |= targets
        if sum(map(len, consts.values())) + sum(map(len, imported.values())) == before:
            break
    every = set().union(*consts.values())
    out: dict[tuple[str, str], int] = {}
    for p, tree in trees.items():
        docs, rel, mine = _docstrings(tree), str(p.relative_to(src)), consts[p.stem] | imported[p.stem]

        def visit(node, where):
            for ch in ast.iter_child_nodes(node):
                w = where
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    w = f"{where}.{ch.name}" if where != "<module>" else ch.name
                hit = (isinstance(ch, ast.Constant) and _lit(ch.value) and id(ch) not in docs) or \
                    (isinstance(ch, ast.Name) and ch.id in mine) or \
                    (isinstance(ch, ast.Attribute) and ch.attr in every) or \
                    (isinstance(ch, ast.alias) and ch.name in every)
                if hit:
                    out[(rel, w)] = out.get((rel, w), 0) + 1
                    if lines is not None and hasattr(ch, "lineno"):
                        lines.setdefault((rel, w), set()).add(ch.lineno)
                visit(ch, w)
        visit(tree, "<module>")
    return out


class _Tree(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sl = os.path.join(self.d, "system.slice")
        for unit in ("arx.service", "arx-gate.service"):
            os.makedirs(os.path.join(self.sl, unit))
            for name in ("cgroup.kill", "cgroup.procs", "memory.max"):
                with open(os.path.join(self.sl, unit, name), "w") as f:
                    f.write("10\n" if name == "cgroup.procs" else "")
        for d in (self.d, self.sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        p = mock.patch.object(selfprotect.vitals, "slice_writer", lambda **k: None)
        p.start()
        self.addCleanup(p.stop)

    def ino(self, *parts):
        return os.stat(os.path.join(self.d, *parts)).st_ino


class TheRootOfTheTree(_Tree):
    def test_paths_are_resolved_beneath_it(self):
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        self.assertEqual(r.stat("system.slice/arx.service").st_ino, self.ino("system.slice", "arx.service"))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")
        self.assertIn(("arx.service", True), r.listdir("system.slice"))
        up = cgroupfs.Root(self.sl, magic=None)
        self.addCleanup(up.close)
        with self.assertRaises(OSError):
            up.stat("../cgroup.controllers")                       # existe, pero fuera de la raíz
        with self.assertRaises(OSError):
            up.read("../cgroup.controllers")

    def test_no_symbolic_links(self):
        os.symlink(os.path.join(self.sl, "arx.service"), os.path.join(self.sl, "link.service"))
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        with self.assertRaises(OSError):
            r.read("system.slice/link.service/cgroup.procs")
        os.symlink("cgroup.procs", os.path.join(self.sl, "arx.service", "alias"))
        with self.assertRaises(OSError):
            r.read("system.slice/arx.service/alias")               # tampoco el último

    def test_it_has_to_be_cgroup2_and_the_real_root(self):
        with self.assertRaises(cgroupfs.ViewError):
            cgroupfs.Root(self.d)                                   # un directorio temporal no es cgroup2
        with mock.patch.object(cgroupfs, "fstype", lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC):
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root(self.d, host_root="")                 # su inodo no es el de la raíz del árbol
            with mock.patch.object(cgroupfs, "CGROUP2_ROOT_INO", os.stat(self.d).st_ino):
                cgroupfs.Root(self.d, host_root="").close()
                real_stat = os.stat
                other = SimpleNamespace(st_dev=os.stat(self.d).st_dev + 1)
                with mock.patch.object(cgroupfs.os, "stat",
                                       lambda p, *a, **k: other if p == "/h" + os.path.abspath(self.d)
                                       else real_stat(p, *a, **k)):
                    with self.assertRaises(cgroupfs.ViewError):
                        cgroupfs.Root(self.d, host_root="/h")       # no es el árbol de cgroups de PID 1
                cgroupfs.Root(self.d, host_root="/sin-pid1").close()   # sin poder mirarlo: como antes
                open(os.path.join(self.d, "cgroup.events"), "w").close()   # la raíz de un espacio de nombres de cgroups
                with self.assertRaises(cgroupfs.ViewError):
                    cgroupfs.Root(self.d, host_root="")

    def test_a_hybrid_tree_by_its_unified(self):
        """rev-cgvista3: en un árbol híbrido (tmpfs en /sys/fs/cgroup y cgroup2 en unified/), la raíz es unified/, y su
        copia separada; sin unified/, no es cgroup2."""
        unified = os.path.join(self.d, "unified")
        os.makedirs(unified)
        ino = os.stat(unified).st_ino
        cloned = []

        def clone(path):
            cloned.append(path)
            return os.open(path, os.O_RDONLY)
        with mock.patch.object(cgroupfs, "fstype",
                               lambda fd: cgroupfs.CGROUP2_SUPER_MAGIC if os.fstat(fd).st_ino == ino else 0x01021994), \
                mock.patch.object(cgroupfs, "CGROUP2_ROOT_INO", ino), mock.patch.object(cgroupfs, "open_tree_clone", clone):
            r = cgroupfs.Root(self.d, clone=True, host_root="")
            self.addCleanup(r.close)
            self.assertEqual((r.path, r.how, cloned), (unified, "open_tree", [self.d, unified]))
            os.rmdir(unified)
            with self.assertRaises(cgroupfs.ViewError):
                cgroupfs.Root(self.d, clone=True, host_root="")

    def test_the_walk_lists_files_and_goes_down(self):
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        got = dict(r.walk("system.slice/arx.service"))
        self.assertIn("cgroup.kill", got["system.slice/arx.service"])
        self.assertIn("system.slice/arx.service/sub", got)


class WithoutOpenat2(_Tree):
    """RestrictSUIDSGID= deja openat2 en ENOSYS (seccomp no puede mirar el modo dentro de struct open_how): entonces,
    componente a componente, cada descriptor del mismo montaje que la raíz (rev-cgvista C1: su mnt_id, no mountinfo)."""

    def root(self, mounted=(), ids=True):
        """Una raíz por ruta sin openat2; `mounted`: directorios con otro montaje encima (otro mnt_id, mismo st_dev:
        un bind de cgroup2)."""
        other = {os.stat(os.path.join(self.d, m)).st_ino for m in mounted}

        def mnt_id(fd):
            return (2 if os.fstat(fd).st_ino in other else 1) if ids else None
        p = mock.patch.object(cgroupfs, "mnt_id", mnt_id)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(cgroupfs.Root, "_probe", lambda self: False):
            r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        return r

    def test_nothing_is_read_across_a_mount(self):
        r = self.root(["system.slice/arx.service"])
        self.assertEqual((r.how, r.checkable()), ("path", True))
        for read in (lambda: r.stat("system.slice/arx.service"), lambda: r.read("system.slice/arx.service/cgroup.procs"),
                     lambda: r.listdir("system.slice/arx.service")):
            with self.assertRaises(cgroupfs.ViewError):
                read()
        self.assertEqual(r.read("system.slice/arx-gate.service/cgroup.procs"), b"10\n")   # lo de al lado, sí

    def test_the_root_itself_is_listed(self):
        r = self.root()
        names = sorted(os.listdir(self.d))
        for _ in range(2):   # cada vez desde el principio
            self.assertEqual(sorted(n for n, _dir, _ino in r.entries("")), names)
            self.assertEqual(sorted(n for n, _dir in r.listdir("")), names)
        self.assertIn("system.slice/arx.service", [d for d, _files in r.walk("")])

    @unittest.skipIf(cgroupfs.O_PATH is None, "O_PATH solo en Linux")
    def test_the_root_of_a_separate_copy_is_listed_too(self):
        """La copia separada (open_tree) es un descriptor O_PATH: lo de debajo se abre desde él, él no se lee."""
        from arx.modules import profile
        r = self.root()
        os.close(r.fd)
        r.fd = os.open(self.d, cgroupfs.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        self.assertEqual(sorted(n for n, _dir, _ino in r.entries("")), sorted(os.listdir(self.d)))
        with mock.patch.object(cgroupfs, "writable_tree", lambda: r):
            self.assertEqual(profile._live_cgroups(fresh=True).get(self.ino("system.slice", "arx.service")),
                             "system.slice/arx.service")
            self.assertEqual(selfprotect.cg_path_of_id(self.ino("system.slice", "arx.service")), "system.slice/arx.service")
            self.assertIsNone(selfprotect._cg_unlisted())

    def test_a_mount_higher_up_the_way(self):
        r = self.root(["system.slice"])
        with self.assertRaises(cgroupfs.ViewError):
            r.read("system.slice/arx.service/cgroup.procs")
        with self.assertRaises(cgroupfs.ViewError):
            r.stat("system.slice/arx.service")

    def test_a_root_that_cannot_be_listed_is_said(self):
        """Abierta pero sin poder listarla, no es «no corre nada»: el guardián lo dice una vez."""
        from arx.modules import profile, sweepcache
        r = self.root()

        def broken(rel):
            raise OSError(errno.EBADF, "Bad file descriptor")
        self.addCleanup(selfprotect._cgroot.update, dict(selfprotect._cgroot))
        self.addCleanup(sweepcache.end_sweep)
        with mock.patch.object(cgroupfs, "writable_tree", lambda: r), mock.patch.object(r, "_dir", broken), \
                mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(selfprotect.os, "geteuid", lambda: 0):
            sweepcache.begin_sweep()
            self.assertEqual(profile._live_cgroups(), {})
            selfprotect._cgroot["told"] = None
            said = selfprotect.cg_tree_findings()
            self.assertEqual(len(said), 1)
            self.assertIn("Bad file descriptor", said[0]["detail"])
            self.assertEqual(selfprotect.cg_tree_findings(), [])
        with mock.patch.object(cgroupfs, "writable_tree", lambda: r):
            self.assertTrue(profile._live_cgroups())   # el fallo no se quedó en la memoria del barrido

    def test_a_mount_on_a_file(self):
        r = self.root(["system.slice/arx.service/cgroup.kill"])
        with self.assertRaises(cgroupfs.ViewError):
            r.stat("system.slice/arx.service/cgroup.kill")
        with self.assertRaises(cgroupfs.ViewError):
            r.read("system.slice/arx.service/cgroup.kill")

    def test_another_filesystem_on_the_way(self):
        r = self.root()
        r.dev += 1   # lo que se abre no es del sistema de ficheros de la raíz
        for read in (lambda: r.read("system.slice/arx.service/cgroup.procs"),
                     lambda: r.stat("system.slice/arx.service"), lambda: r.listdir("system.slice")):
            with self.assertRaises(cgroupfs.ViewError):
                read()

    def test_without_the_mount_of_a_descriptor_it_cannot_be_checked(self):
        p = mock.patch.object(cgroupfs, "mount_points", lambda: None)   # ni por mountinfo (en Linux, el de este equipo)
        p.start()
        self.addCleanup(p.stop)
        r = self.root(ids=False)
        self.assertEqual((r.how, r.checkable()), ("path", False))
        self.assertEqual(r.read("system.slice/arx.service/cgroup.procs"), b"10\n")   # se lee, pero sin comprobar
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertFalse(selfprotect._cgfiles_view["verified"])

    def test_the_view_says_it(self):
        r = self.root(["system.slice/arx.service"])
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        self.assertEqual((selfprotect._cgfiles_view["units"], selfprotect._cgfiles_view["verified"]),
                         (("arx-gate.service",), True))

    def test_the_mount_of_a_descriptor(self):
        if not sys.platform.startswith("linux"):
            self.assertIsNone(cgroupfs.mnt_id(0))
            return
        fd = os.open(self.d, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertIsInstance(cgroupfs.mnt_id(fd), int)


class Openat2Flags(unittest.TestCase):
    """rev-cgvista v1 y v2: las banderas de openat2 que hacen el trabajo, tal cual van al núcleo."""

    def test_the_resolve_flags(self):
        self.assertEqual((cgroupfs.RESOLVE_NO_XDEV, cgroupfs.RESOLVE_NO_MAGICLINKS, cgroupfs.RESOLVE_NO_SYMLINKS,
                          cgroupfs.RESOLVE_BENEATH), (0x01, 0x02, 0x04, 0x08))   # include/uapi/linux/openat2.h
        self.assertEqual(cgroupfs.RESOLVE, 0x0F)

    def test_what_goes_to_the_kernel(self):
        got = []

        class Lib:
            def syscall(self, nr, dirfd, path, how, size):
                got.append((nr.value, bytes(how.raw[:size.value])))
                return 7
        with mock.patch.object(cgroupfs.sys, "platform", "linux"), mock.patch.object(cgroupfs, "_lib", Lib):
            self.assertEqual(cgroupfs.openat2(3, "system.slice", os.O_RDONLY), 7)
        nr, how = got[0]
        self.assertEqual(nr, cgroupfs.SYS_OPENAT2)
        flags, mode, resolve = struct.unpack("<QQQ", how)
        self.assertEqual((flags & os.O_RDONLY, mode), (os.O_RDONLY, 0))
        self.assertTrue(resolve & 0x01 and resolve & 0x08, "sin cruzar montajes y sin salir de la raíz")


class TheOptionsOfTheSuperblock(_Tree):
    """rev-cgvista3: las opciones del cgroup2 montado salen de mountinfo; reponerlas es fspick + fsconfig, y solo lo hace
    el guardián (test_0112_cgcopia lo fija; test_0112_cgvista3, cuándo)."""

    def mountinfo(self, opts):
        info = os.path.join(self.d, "mountinfo")
        with open(info, "w") as f:
            f.write("25 1 0:23 / /sys rw,nosuid - sysfs sysfs rw\n")
            if opts is not None:
                f.write(f"30 25 0:27 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 {opts}\n")
        return mock.patch.object(cgroupfs, "MOUNTINFOS", (info,))

    def test_the_global_options(self):
        """Todas las del superbloque, sin lista cerrada, menos rw y las que pone un LSM (rev-cgvista3; Rocky 9 añade
        seclabel)."""
        with self.mountinfo("rw,nsdelegate,memory_recursiveprot,seclabel,favordynmods,memory_nueva,"
                            "context=system_u:object_r:cgroup_t:s0"):
            self.assertEqual(cgroupfs.cgroup2_options(),
                             ["nsdelegate", "memory_recursiveprot", "favordynmods", "memory_nueva"])
            self.assertEqual(cgroupfs.cgroup2_mount()[0], "/sys/fs/cgroup")
        with self.mountinfo(None):
            self.assertIsNone(cgroupfs.cgroup2_options())

    def test_a_read_only_superblock_is_not_a_read_only_mount(self):
        """«ro» tras el « - » es el árbol entero; antes, solo ese montaje (el bind de un contenedor)."""
        with self.mountinfo("ro,nsdelegate"):
            self.assertEqual(cgroupfs.cgroup2_options(), ["ro", "nsdelegate"])
        info = os.path.join(self.d, "bind")
        with open(info, "w") as f:
            f.write("30 25 0:27 / /sys/fs/cgroup ro,nosuid - cgroup2 cgroup2 rw,nsdelegate\n")
        self.assertEqual(cgroupfs.cgroup2_options((info,)), ["nsdelegate"])
        self.assertEqual(cgroupfs.cgroup2_mounts(info), {"/sys/fs/cgroup": True})

    def test_an_option_with_a_value_goes_as_a_string(self):
        got = []

        def sc(nr, *args):
            if nr == cgroupfs.SYS_FSPICK:
                return 7
            got.append((args[1].value, args[2].value if args[2] is not None else None,
                        args[3].value if args[3] is not None else None))
            return 0
        with mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "close") as close:
            cgroupfs._reconfigure(["nsdelegate", "clave=valor"], "/sys/fs/cgroup")
        close.assert_called_once_with(7)
        self.assertEqual(got, [(cgroupfs.FSCONFIG_SET_FLAG, b"rw", None),          # sin decirlo, uno ro sigue ro
                               (cgroupfs.FSCONFIG_SET_FLAG, b"nsdelegate", None),
                               (cgroupfs.FSCONFIG_SET_STRING, b"clave", b"valor"),
                               (cgroupfs.FSCONFIG_CMD_RECONFIGURE, None, None)])

    def test_they_are_put_back_where_cgroup2_is_mounted(self):
        """En un híbrido, en unified/ (el punto de montaje de mountinfo), y se vuelven a leer; sin cgroup2, nada."""
        picked = []

        def sc(nr, *args):
            if nr == cgroupfs.SYS_FSPICK:
                picked.append(args[1].value)
                return 43
            return 0
        with mock.patch.object(cgroupfs, "cgroup2_mount", lambda paths=None: ("/sys/fs/cgroup/unified", [])), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]), \
                mock.patch.object(cgroupfs, "_syscall", sc), mock.patch.object(cgroupfs.os, "close", lambda fd: None):
            self.assertEqual(cgroupfs.restore_options(["nsdelegate"]), ["nsdelegate"])
        self.assertEqual(picked, [b"/sys/fs/cgroup/unified"])
        with mock.patch.object(cgroupfs, "cgroup2_mount", lambda paths=None: None), \
                mock.patch.object(cgroupfs, "_syscall", side_effect=AssertionError("reconfiguró sin cgroup2")):
            self.assertIsNone(cgroupfs.restore_options(["nsdelegate"]))


class WhatTheGateProtects(_Tree):
    def test_the_same_inodes_as_before(self):
        got = selfprotect._arx_cgfiles(self.sl)
        self.assertEqual(got[self.ino("system.slice", "arx.service")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "cgroup.kill")], bpflsm.ROLE_GUARD)
        self.assertEqual(got[self.ino("system.slice", "arx.service", "memory.max")], bpflsm.ROLE_LIMITS)
        self.assertNotIn(self.ino("system.slice", "arx.service", "cgroup.procs"), got)
        self.assertEqual(selfprotect._cgfiles_view["units"], ("arx.service", "arx-gate.service"))

    def test_members_and_tree_from_the_root(self):
        self.assertEqual(selfprotect._cgroup_members("arx.service", self.sl), [10])
        tree = selfprotect._cgroup_tree("arx.service", self.sl)
        self.assertEqual(list(tree.values()), [[10]])
        self.assertTrue(list(tree)[0].endswith("system.slice/arx.service"))

    def test_the_birth_of_the_unit_from_the_root(self):
        os.utime(os.path.join(self.sl, "arx.service"), ns=(5_000_000_000, 5_000_000_000))
        with mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", os.path.join(self.d, "none")):
            self.assertEqual(selfprotect._cgroup_born("arx.service"), 5.0)

    def test_the_birth_comes_from_the_opened_root_not_from_the_path(self):
        """Lo que hay en la ruta (aquí, otro árbol) no cuenta: la hora sale de la raíz abierta."""
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        os.makedirs(os.path.join(other, "system.slice", "arx.service"))
        os.utime(os.path.join(other, "system.slice", "arx.service"), ns=(7_000_000_000, 7_000_000_000))
        os.utime(os.path.join(self.sl, "arx.service"), ns=(5_000_000_000, 5_000_000_000))
        r = cgroupfs.Root(other, magic=None)
        self.addCleanup(r.close)
        with mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_cg_root", lambda: r):
            self.assertEqual(selfprotect._cgroup_born("arx.service"), 7.0)

    def test_the_root_of_the_real_tree_is_opened_once(self):
        opened = []

        class R:
            def __init__(self, path, magic=cgroupfs.CGROUP2_SUPER_MAGIC, clone=False):
                opened.append((path, clone))
                self.path, self.fd, self.how = path, 3, "open_tree"
        selfprotect._cgroot.update(root=None, why=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None})
        with mock.patch.object(cgroupfs, "Root", R):
            self.assertIs(selfprotect._cg_root(), selfprotect._cg_root())
        self.assertEqual(opened, [(selfprotect.CGROUP_ROOT, True)])      # su copia separada


class TheRootIsOpenedAgain(unittest.TestCase):
    """rev-cgvista2 (2): sin montaje propio, se vuelve a intentar cada CGROOT_RETRY_S; con él, no."""

    def setUp(self):
        selfprotect._cgroot.update(root=None, why=None, kind=None, at=None)
        self.addCleanup(selfprotect._cgroot.update, {"root": None, "why": None, "kind": None, "at": None})
        self.made = []

    def root(self, hows):
        it = iter(hows)

        def make(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC, clone=False):
            r = mock.Mock(path=path, fd=3, how=next(it))
            self.made.append(r)
            return r
        return mock.patch.object(cgroupfs, "Root", make)

    def test_until_it_has_its_own_mount(self):
        t = [100.0]
        with self.root(["path", "open_tree"]), mock.patch.object(selfprotect.time, "monotonic", lambda: t[0]):
            first = selfprotect._cg_root()
            self.assertEqual(first.how, "path")
            t[0] += selfprotect.CGROOT_RETRY_S - 1
            self.assertIs(selfprotect._cg_root(), first)          # aún no
            t[0] += 2
            second = selfprotect._cg_root()
        self.assertEqual(second.how, "open_tree")
        first.close.assert_not_called()            # retirada, no cerrada: otro hilo puede estar usándola
        self.assertIn(first, selfprotect._cgroot.get("retired") or [])

    def test_not_with_its_own_mount(self):
        t = [100.0]
        with self.root(["open_tree"]), mock.patch.object(selfprotect.time, "monotonic", lambda: t[0]):
            r = selfprotect._cg_root()
            t[0] += 10 * selfprotect.CGROOT_RETRY_S
            self.assertIs(selfprotect._cg_root(), r)
        self.assertEqual(len(self.made), 1)

    def test_where_it_does_not_apply(self):
        def none(path, magic=cgroupfs.CGROUP2_SUPER_MAGIC, clone=False):
            raise cgroupfs.ViewError(18, "not cgroup2", path)
        with mock.patch.object(cgroupfs, "Root", none), mock.patch.object(selfprotect, "cg_kind", lambda: "v1"):
            self.assertIsNone(selfprotect._cg_root())
        self.assertEqual(selfprotect._cgroot["kind"], "v1")

    def test_the_kinds(self):
        real = os.stat

        def ns(ino):
            def stat(path, *a, **k):
                if path in ("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"):   # pid 1, en el mismo
                    return os.stat_result((0, ino, 0, 0, 0, 0, 0, 0, 0, 0))
                return real(path, *a, **k)
            return mock.patch.object(selfprotect.os, "stat", stat)
        with ns(4026532111):
            self.assertEqual(selfprotect.cg_kind(), "ns")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: None), \
                mock.patch.object(selfprotect, "_cg2_ever", lambda path="/proc/self/cgroup": False):
            self.assertEqual(selfprotect.cg_kind(), "v1")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: None), \
                mock.patch.object(selfprotect, "_cg2_ever", lambda path="/proc/self/cgroup": True):
            self.assertIsNone(selfprotect.cg_kind(), "cgroup2 montado antes en este arranque y quitado: no es v1")
        with ns(selfprotect.INIT_CGROUP_NS), mock.patch.object(selfprotect.sys, "platform", "linux"), \
                mock.patch.object(cgroupfs, "cgroup2_options", lambda paths=None: ["nsdelegate"]):
            self.assertIsNone(selfprotect.cg_kind())

    def test_doctor_says_it_in_a_container(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "cg_kind", lambda: "ns"), \
                mock.patch.object(doctor, "_baseline_sealed", return_value=False), \
                mock.patch.object(doctor, "_run", lambda argv, *a, **k: (0, "yes\n")):
            got = doctor.check_host({"now": None, "cfg": {}})
        self.assertIn("en un espacio de cgroups", got["detail"])


def _is_open(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True


class WhatIsWatchedForMounts(_Tree):
    def test_the_root_and_system_slice(self):
        """rev-cgvista v24: sobre qué no se monta: la raíz de cgroup2 y system.slice."""
        with mock.patch.object(selfprotect, "CGROUP", self.sl):
            got = selfprotect.cg_mount_points()
        self.assertEqual(got, {self.ino(): bpflsm.ROLE_SLICE_LIMITS, self.ino("system.slice"): bpflsm.ROLE_SLICE_LIMITS})

    def test_from_pid_1_and_arx(self):
        """rev-cgvista v25: desde dónde se mira: el espacio de montajes de pid 1 y los de Arx."""
        real, files = os.open, {}
        for name in ("host", "unit", "child"):
            files[name] = os.path.join(self.sl, "ns-" + name)
            with open(files[name], "w", encoding="utf-8"):
                pass
        ns = {"/proc/1/ns/mnt": "host", "/proc/500/ns/mnt": "unit", "/proc/600/ns/mnt": "host",
              "/proc/700/ns/mnt": "child"}
        opened = []

        def opens(path, *a, **k):
            if isinstance(path, str) and path in ns:
                opened.append(real(files[ns[path]], os.O_RDONLY))
                return opened[-1]
            return real(path, *a, **k)
        with mock.patch.object(selfprotect.os, "open", opens):
            got = selfprotect.mount_namespaces({500: bpflsm.ROLE_GUARD, 600: bpflsm.ROLE_GATE,
                                                700: bpflsm.ROLE_CHILD})
        # pid 1 primero; un hijo de Arx no cuenta; el repetido, cerrado, y los demás, abiertos
        self.assertEqual(list(got), [os.stat(files["host"]).st_ino, os.stat(files["unit"]).st_ino])
        self.assertEqual(list(got.values()), opened[:2])
        self.assertEqual(len(opened), 3)
        with self.assertRaises(OSError):
            os.fstat(opened[2])
        for fd in got.values():
            os.close(fd)


class AUnitIsSeenByItsOwnDirectory(_Tree):
    def test_not_by_one_inside(self):
        """rev-cgvista v27: una unidad está «vista» si se ve su directorio, no por uno de dentro."""
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        real_stat = cgroupfs.Root.stat

        def stat(self, rel):
            if rel.rstrip("/").endswith("system.slice/arx.service"):
                raise cgroupfs.ViewError(18, "a mount on the way", rel)
            return real_stat(self, rel)
        with mock.patch.object(cgroupfs.Root, "stat", stat):
            selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "core": ()})
        self.assertEqual(selfprotect._cgfiles_view["units"], ("arx-gate.service",))


class NothingIsRemovedWithAViewThatCannotBeChecked(_Tree):
    def sg(self, cgfiles):
        calls = {"del": [], "upd": []}
        fake = mock.Mock(cgfiles=dict(cgfiles), files_fd=1, cgcore=set())
        with mock.patch.object(bpflsm, "map_delete", lambda fd, key: calls["del"].append(struct.unpack("<Q", key)[0])), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls["upd"].append(struct.unpack("<Q", k)[0])):
            yield fake, calls

    def test_keep_adds_and_does_not_remove(self):
        for fake, calls in self.sg({1: 1, 2: 2}):
            bpflsm.SelfGuard.protect_files(fake, {3: 1}, keep=True)
            self.assertEqual(calls["del"], [])
            self.assertEqual(sorted(fake.cgfiles), [1, 2, 3])
        for fake, calls in self.sg({1: 1, 2: 2}):
            bpflsm.SelfGuard.protect_files(fake, {3: 1})                  # con una vista buena: exactamente esos
            self.assertEqual(sorted(calls["del"]), [1, 2])

    def test_keep_does_not_trim_what_matters(self):
        """rev-cgvista N1: con más de MAX_SELF, lo de cada unidad (lo de antes, con keep, también) va primero; de lo
        demás, lo de ahora y lo más reciente de antes."""
        n = bpflsm.MAX_SELF
        for fake, calls in self.sg({}):
            bpflsm.SelfGuard.protect_files(fake, {1: 1, 2: 1, **{100 + i: 1 for i in range(10)}}, core={1, 2})
            self.assertEqual(fake.cgcore, {1, 2})
            # la unidad tapada (1 y 2 ya no se ven) y sus cgroups de dentro que se recrean sin parar
            bpflsm.SelfGuard.protect_files(fake, {10_000 + i: 1 for i in range(n)}, keep=True, core=set())
            self.assertIn(1, fake.cgfiles)
            self.assertIn(2, fake.cgfiles)
            self.assertEqual(len(fake.cgfiles), n)
            self.assertEqual(fake.cgcore, {1, 2})
        for fake, calls in self.sg({}):   # sin keep, también: lo de la unidad antes que lo de dentro
            bpflsm.SelfGuard.protect_files(fake, {**{10_000 + i: 1 for i in range(n)}, 1: 1}, core={1})
            self.assertIn(1, fake.cgfiles)
            self.assertEqual(len(fake.cgfiles), n)

    def test_what_matters_is_said_by_the_view(self):
        os.makedirs(os.path.join(self.sl, "arx.service", "sub"))
        open(os.path.join(self.sl, "arx.service", "sub", "cgroup.kill"), "w").close()
        for name in ("cgroup.kill", "cgroup.freeze"):
            open(os.path.join(self.sl, name), "w").close()
        selfprotect._arx_cgfiles(self.sl)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "core": ()})
        core = set(selfprotect._cgfiles_view["core"])
        for parts in (("system.slice", "arx.service"), ("system.slice", "arx.service", "cgroup.kill"),
                      ("system.slice", "cgroup.kill")):
            self.assertIn(self.ino(*parts), core, parts)
        self.assertNotIn(self.ino("system.slice", "arx.service", "sub"), core)
        self.assertNotIn(self.ino("system.slice", "arx.service", "sub", "cgroup.kill"), core)

    def test_the_gate_passes_what_matters(self):
        k = selfprotect.Keeper({})
        got = []
        k.sg = mock.Mock(mounts_guarded=[], protect_files=lambda files, keep=False, core=(): got.append(set(core)))
        selfprotect._cgfiles_view.update(core=(7,))
        self.addCleanup(selfprotect._cgfiles_view.update, {"core": ()})
        with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {7: 1}), \
                mock.patch.object(selfprotect, "cgfiles_complete", lambda: True):
            k._sync_cgfiles({})
        self.assertEqual(got, [{7}])

    def test_the_mounts_are_said_to_the_kernel(self):
        """rev-cgvista v26: con el programa de montaje cargado, cada repaso le dice sobre qué y desde dónde."""
        k = selfprotect.Keeper({})
        said = []
        k.sg = mock.Mock(mounts_guarded=["mount"], protect_files=lambda files, keep=False, core=(): None,
                         protect_mounts=lambda inodes, ns: said.append((dict(inodes), list(ns))))
        with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {}), \
                mock.patch.object(selfprotect, "cgfiles_complete", lambda: True), \
                mock.patch.object(selfprotect, "cg_mount_points", lambda: {5: 2}), \
                mock.patch.object(selfprotect, "mount_namespaces", lambda procs: {41: os.dup(0)}):
            k._sync_cgfiles({})
        self.addCleanup(os.close, k._mntns_held[41])
        self.assertEqual(said, [({5: 2}, [41])])

    def test_a_mount_namespace_is_held_while_it_is_in_the_map(self):
        """El número de un espacio de montajes que se fue es del siguiente que se crea: abierto hasta quitarlo."""
        k = selfprotect.Keeper({})
        is_open = []
        k.sg = mock.Mock(mounts_guarded=["mount"], protect_files=lambda files, keep=False, core=(): None,
                         protect_mounts=lambda inodes, ns: is_open.append([_is_open(f) for f in fds]))
        fds = [os.dup(0) for _ in range(3)]
        rounds = [{41: fds[0]}, {42: fds[1]}, {43: fds[2]}]
        with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {}), \
                mock.patch.object(selfprotect, "cgfiles_complete", lambda: True), \
                mock.patch.object(selfprotect, "cg_mount_points", lambda: {5: 2}), \
                mock.patch.object(selfprotect, "mount_namespaces", lambda procs: rounds.pop(0)):
            k._sync_cgfiles({})
            k._sync_cgfiles({})                # al decirle el 42 al mapa, el 41 sigue abierto; después, ya no
            self.assertEqual(is_open, [[True, True, True], [True, True, True]])
            self.assertEqual([_is_open(f) for f in fds], [False, True, True])
            k.sg.protect_mounts = mock.Mock(side_effect=OSError(28, "map"))
            with self.assertRaises(OSError):
                k._sync_cgfiles({})            # el mapa se queda como estaba: también lo abierto
        self.assertEqual([_is_open(f) for f in fds], [False, True, False])
        os.close(fds[1])

    def complete(self, view, active):
        selfprotect._cgfiles_view.update(view)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_systemd_show",
                               lambda unit, props: {"ActiveState": "active" if unit in active else "inactive",
                                                    "MainPID": "0"}):
            return selfprotect.cgfiles_complete()

    def test_when_the_view_is_complete(self):
        both = ("arx.service", "arx-gate.service")
        self.assertTrue(self.complete({"units": both, "verified": True, "real": True}, both))
        self.assertFalse(self.complete({"units": both, "verified": False, "real": True}, both))   # sin openat2
        self.assertFalse(self.complete({"units": ("arx-gate.service",), "verified": True, "real": True}, both))
        self.assertTrue(self.complete({"units": ("arx-gate.service",), "verified": True, "real": True},
                                      ("arx-gate.service",)))               # el guardián parado: no falta
        self.assertTrue(self.complete({"units": (), "verified": False, "real": False}, both))   # un árbol de prueba

    def test_the_gate_keeps_with_an_incomplete_view(self):
        k = selfprotect.Keeper({})
        calls = []
        k.sg = mock.Mock(mounts_guarded=[], protect_files=lambda files, keep=False, core=(): calls.append(keep))
        for complete in (True, False):
            with mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: {1: 1}), \
                    mock.patch.object(selfprotect, "cgfiles_complete", lambda c=complete: c):
                k._sync_cgfiles({})
        self.assertEqual(calls, [False, True])

    def blind(self, view, active, rounds=1):
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update({"members": {}, "how": None, "kind": None, **view})
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False, "why": None,
                                                           "members": {}, "how": None, "kind": None})
        with mock.patch.object(selfprotect, "_systemd_show",
                               lambda unit, props: {"ActiveState": "active" if unit in active else "inactive"}):
            for i in range(rounds):
                k._cgview_event(True, now=100.0 + i)
        return [e for e in k.events if e["action"] == "self_cgroup_blind"]

    def test_no_critical_where_it_does_not_apply(self):
        """rev-cgvista2 (3): cgroup v1 sin la jerarquía unificada, o dentro de un espacio de cgroups (un contenedor)."""
        both = ("arx.service", "arx-gate.service")
        for kind in ("v1", "ns"):
            self.assertEqual(self.blind({"units": (), "verified": False, "real": True, "why": "x", "kind": kind},
                                        both, rounds=3), [], kind)
        self.assertEqual(len(self.blind({"units": (), "verified": False, "real": True, "why": "x"}, both)), 1)

    def test_a_unit_directory_its_process_is_not_in(self):
        """rev-cgvista2 (2): el cgroup que se ve como el de la unidad tiene que tener dentro su proceso principal (el
        núcleo escribe cgroup.procs: otro cgroup montado encima no lo trae)."""
        both = ("arx.service", "arx-gate.service")
        me = os.getpid()
        show = {"arx.service": {"ActiveState": "active", "MainPID": "500"},
                "arx-gate.service": {"ActiveState": "active", "MainPID": str(me)}}

        def blind(members, rounds=1):
            k = selfprotect.Keeper({})
            selfprotect._cgfiles_view.update(units=both, verified=True, real=True, why=None, how="open_tree",
                                             members=members, kind=None)
            self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "members": {}, "real": False})
            with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: show.get(unit, {})), \
                    mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: int(show[unit]["MainPID"])):
                for _ in range(rounds):
                    k._cgview_blind()
            return [e["missing"] for e in k.events if e["action"] == "self_cgroup_blind"]
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (500,)}), [])
        self.assertEqual(blind({"arx-gate.service": (4242,), "arx.service": (500,)}), [["arx-gate.service"]])
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (600,)}, rounds=1), [])
        self.assertEqual(blind({"arx-gate.service": (me,), "arx.service": (600,)}, rounds=2), [["arx.service"]])

    def test_without_its_own_cgroup_critical_at_once(self):
        """rev-cgvista C3: el gate sin su propio cgroup (o sin la raíz de cgroup2), en crítico y en el primer repaso."""
        both = ("arx.service", "arx-gate.service")
        ev = self.blind({"units": ("arx.service",), "verified": True, "real": True, "why": None}, both)
        self.assertEqual([e["missing"] for e in ev], [["arx-gate.service"]])
        f = selfprotect.findings(ev)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("no ve el cgroup de arx-gate.service", f["detail"])
        ev = self.blind({"units": (), "verified": False, "real": True, "why": "/sys/fs/cgroup: not cgroup2"}, both)
        self.assertEqual(ev[0]["missing"], ["arx-gate.service", "cgroup2"])

    def test_without_the_guardians_in_two_views_in_a_row(self):
        both = ("arx.service", "arx-gate.service")
        view = {"units": ("arx-gate.service",), "verified": True, "real": True, "why": None}
        self.assertEqual(self.blind(view, both, rounds=1), [])               # un reinicio del guardián
        self.assertEqual([e["missing"] for e in self.blind(view, both, rounds=3)], [["arx.service"]])   # una vez
        self.assertEqual(self.blind(view, ("arx-gate.service",), rounds=3), [])   # el guardián parado: no falta

    def test_a_test_tree_is_never_blind(self):
        self.assertEqual(self.blind({"units": (), "verified": False, "real": False, "why": "x"},
                                    ("arx.service", "arx-gate.service"), rounds=3), [])

    def test_said_once_when_it_lasts(self):
        k = selfprotect.Keeper({})
        selfprotect._cgfiles_view.update(units=("arx-gate.service",), verified=True, real=True)
        self.addCleanup(selfprotect._cgfiles_view.update, {"units": (), "verified": False, "real": False})
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            k._cgview_event(True, now=100.0)
            k._cgview_event(True, now=100.0 + selfprotect.CGVIEW_TELL_S - 1)
            self.assertEqual([e for e in k.events if e["action"] == "self_cgroup_view"], [])
            k._cgview_event(True, now=100.0 + selfprotect.CGVIEW_TELL_S + 1)
            k._cgview_event(True, now=100.0 + 2 * selfprotect.CGVIEW_TELL_S)
        ev = [e for e in k.events if e["action"] == "self_cgroup_view"]
        self.assertEqual([e["missing"] for e in ev], [["arx-dnsearly.service", "arx.service"]])
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "high")
        k._cgview_event(False, now=500.0)
        self.assertFalse(k._cgview["told"])                                 # vuelve a estar bien: otro episodio


OFF = {"p_dentry": 8, "d_inode": 48, "nsproxy": 100, "mnt_ns": 16, "mntns_inum": 8, "i_sb": 40, "s_magic": 96,
       "i_ino": 64, "p_mnt": 0, "mnt_flags": 16}
MAPS = {"protect": 3, "state": 4, "tries": 5, "files": 6, "mnts": 7, "mntns": 8}
KEYS = {"protect": 4, "state": 4, "tries": 4, "files": 8, "mnts": 8, "mntns": 4}
UNIT_DIR, ROOT_DIR, OTHER, HOST_NS, UNIT_NS = 7001, 7100, 9999, 4026531841, 4026532999
GUARD, ROOT = 500, 4242


class TheMountProgram(unittest.TestCase):
    def kernel(self, pid, ino=UNIT_DIR, magic=bpflsm.CGROUP2_MAGIC, ns=HOST_NS, arg=1, nsproxy=True, flags=None,
               ro=False):
        tables = {"protect": {struct.pack("<I", GUARD): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "files": {struct.pack("<Q", UNIT_DIR): struct.pack("<I", bpflsm.ROLE_GUARD)},
                  "mnts": {struct.pack("<Q", ROOT_DIR): struct.pack("<I", bpflsm.ROLE_SLICE_LIMITS)},
                  "mntns": {struct.pack("<I", HOST_NS): struct.pack("<I", 1)},
                  "state": {struct.pack("<I", 0): struct.pack("<QQ", 0, 0)}}
        task, nsp, mntns = 0x6000, 0x6100, 0x6200
        vm = ByteVM(MAPS, tables, KEYS, pid, task=[task])
        base = vm.helper
        vm.helper = lambda n, r: (NOW if n == bpflsm.HELPER_KTIME else
                                  task if n == bpflsm.HELPER_CURRENT_TASK_BTF else base(n, r))
        ctx, path, dentry, inode, sb = 0x1000, 0x1800, 0x2000, 0x3000, 0x4000
        vm.put(task + OFF["nsproxy"], 8, nsp if nsproxy else 0)
        vm.put(nsp + OFF["mnt_ns"], 8, mntns)
        vm.put(mntns + OFF["mntns_inum"], 4, ns)
        vm.put(ctx + 8 * arg, 8, path)
        vm.put(path + OFF["p_dentry"], 8, dentry)
        vm.put(dentry + OFF["d_inode"], 8, inode)
        vm.put(inode + OFF["i_sb"], 8, sb)
        vm.put(inode + OFF["i_ino"], 8, ino)
        vm.put(sb + OFF["s_magic"], 8, magic)
        mnt = 0x5000
        vm.put(path + OFF["p_mnt"], 8, mnt)
        vm.put(mnt + OFF["mnt_flags"], 4, bpflsm.MNT_READONLY if ro else 0)
        if flags is not None:
            vm.put(ctx + 8 * 3, 8, flags)
        code = bpflsm.mount_program(OFF, *(MAPS[k] for k in ("protect", "state", "tries", "files", "mnts", "mntns")),
                                    arg, 3 if flags is not None else None)
        return run_prog(code, ctx, vm), tables

    def test_root_cannot_mount_over_the_unit_or_the_tree(self):
        self.assertEqual(self.kernel(ROOT)[0], "deny")
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR)[0], "deny")
        self.assertIn(bpflsm.try_key(ROOT, bpflsm.MOUNT_MARK), self.kernel(ROOT)[1].get("tries", {}))

    def test_it_is_said_as_a_mount(self):
        """Lo que se anota es un montaje (MOUNT_MARK), no un fichero de control (CG_MARK)."""
        code = bpflsm.mount_program(OFF, 3, 4, 5, 6, 7, 8, 1)
        marks = {imm for op, regs, _o, imm in (struct.unpack_from("<BBhi", code, k) for k in range(0, len(code), 8))
                 if op == 0xB7 and regs & 0xF == 7}
        self.assertEqual(marks, {bpflsm.MOUNT_MARK})
        f = selfprotect.findings([{"at": 0, "action": "self_denied", "sender": ROOT, "comm": "mount", "uid": 0,
                                   "sig": bpflsm.MOUNT_MARK, "n": 1, "target": UNIT_DIR}])
        self.assertIn("montar algo encima del árbol de cgroups de Arx", f[0]["detail"])
        self.assertEqual(f[0]["sev"], "crit")

    def test_what_puts_nothing_on_top_goes_through(self):
        """rev-cgvista2 (4): un cambio de propagación y, desde el espacio de montajes de una unidad que se prepara, un
        remontaje de las banderas de un montaje (lo que hace systemd al poner de solo lectura lo que cuelga de /sys)."""
        B = bpflsm
        self.assertEqual(self.kernel(ROOT, flags=1 << 18)[0], "allow")                       # MS_PRIVATE
        self.assertEqual(self.kernel(ROOT, flags=(1 << 20) | (1 << 14))[0], "allow")         # MS_SHARED|MS_REC
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, flags=1 << 18)[0], "allow")
        for ns in (UNIT_NS,):
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY, ro=True)[0], "allow")
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0], "allow")
            self.assertEqual(self.kernel(ROOT, ns=ns, flags=B.MS_REMOUNT | B.MS_BIND)[0], "allow")       # sigue rw
            self.assertEqual(self.kernel(ROOT, ns=ns, ino=ROOT_DIR, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0],
                             "allow")

    def test_a_remount_in_the_space_of_pid_1_or_of_arx(self):
        """rev-cgvista3 (3a): en el espacio de montajes de pid 1 (o en los de Arx), un remontaje de las banderas va a
        las reglas de siempre: poner de solo lectura /sys/fs/cgroup deja a systemd sin cgroups."""
        B = bpflsm
        for flags in (B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY, B.MS_REMOUNT | B.MS_BIND):
            self.assertEqual(self.kernel(ROOT, ns=HOST_NS, flags=flags)[0], "deny", flags)
            self.assertEqual(self.kernel(ROOT, ns=HOST_NS, ino=ROOT_DIR, flags=flags)[0], "deny", flags)
        self.assertEqual(self.kernel(1, ns=HOST_NS, ino=ROOT_DIR, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0],
                         "allow")                                                            # pid 1, como siempre
        self.assertEqual(self.kernel(GUARD, ns=HOST_NS, flags=B.MS_REMOUNT | B.MS_BIND | B.MS_RDONLY)[0], "allow")

    def test_what_still_does_not(self):
        B = bpflsm
        self.assertEqual(self.kernel(ROOT, ns=UNIT_NS, flags=B.MS_REMOUNT | B.MS_BIND, ro=True)[0], "deny")   # quitar ro
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, flags=B.MS_REMOUNT)[0], "deny")   # las opciones de cgroup2
        self.assertEqual(self.kernel(ROOT, flags=B.MS_BIND)[0], "deny")
        self.assertEqual(self.kernel(ROOT, flags=B.MS_BIND | (1 << 18))[0], "deny")         # bind (y propagación)
        self.assertEqual(self.kernel(ROOT, flags=0)[0], "deny")                            # uno nuevo
        self.assertEqual(self.kernel(ROOT, flags=0x2000)[0], "deny")                       # MS_MOVE
        self.assertEqual(self.kernel(1, ino=ROOT_DIR, flags=B.MS_REMOUNT)[0], "allow")     # pid 1, como siempre

    def test_both_hooks_by_the_position_of_the_target(self):
        for arg in (0, 1):
            self.assertEqual(self.kernel(ROOT, arg=arg)[0], "deny", arg)

    def test_what_is_allowed(self):
        self.assertEqual(self.kernel(GUARD)[0], "allow")                     # Arx
        self.assertEqual(self.kernel(1, ino=ROOT_DIR)[0], "allow")           # pid 1, con el rol que puede tocar
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, ns=UNIT_NS)[0], "allow")   # una unidad que se prepara
        self.assertEqual(self.kernel(ROOT, ns=UNIT_NS)[0], "deny")           # lo de una unidad de Arx: desde ninguno
        self.assertEqual(self.kernel(ROOT, ino=OTHER)[0], "allow")
        self.assertEqual(self.kernel(ROOT, magic=0xEF53)[0], "allow")
        self.assertEqual(self.kernel(ROOT, ino=ROOT_DIR, nsproxy=False)[0], "allow")   # una tarea que sale
        self.assertEqual(self.kernel(ROOT, nsproxy=False)[0], "deny")


NOW = 5_000_000_000


class TheGateLoadsIt(unittest.TestCase):
    BASE = {"kill": 1, "ptrace": 2, "open": 3, "tgid": 2000, "f_mode": 20, "f_inode": 32, "i_sb": 40, "i_ino": 64,
            "s_magic": 96, "s_dev": 16, **{k: 8 for k in bpflsm.MOUNT_KEYS}}

    def guard(self, off):
        loaded = []
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 100), \
                mock.patch.object(bpflsm, "prog_load", lambda code, hook, name: (loaded.append((name, hook)) or 200,
                                                                                   "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 300):
            g = bpflsm.SelfGuard(f.name)
        return g, loaded

    def test_with_both_hooks(self):
        g, loaded = self.guard({**self.BASE, "mount": 11, "mount_arg": 1, "move_mount": 12, "move_mount_arg": 1})
        self.assertIn((b"arx_self_mount", 11), loaded)
        self.assertIn((b"arx_self_move_m", 12), loaded)
        self.assertEqual(g.mounts_guarded, ["mount", "move_mount"])

    def test_without_them_the_rest_goes_on(self):
        g, loaded = self.guard({**self.BASE, "mount": None, "mount_arg": None, "move_mount": None,
                                "move_mount_arg": None})
        self.assertEqual(g.mounts_guarded, [])
        self.assertIsNone(g.mnts_fd)
        self.assertFalse(g.remount_guarded)

    def test_the_remount_of_the_superblock(self):
        """rev-cgvista3 (3b): con sb_remount, su programa, con el s_dev del cgroup2 del sistema."""
        devs = []
        real = bpflsm.remount_program

        def prog(off, p, s, t, arg, dev=None, ring=None):
            devs.append((arg, dev))
            return real(off, p, s, t, arg, dev, ring)
        with mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: 27), \
                mock.patch.object(bpflsm, "remount_program", prog):
            g, loaded = self.guard({**self.BASE, "mount": None, "mount_arg": None, "move_mount": None,
                                    "move_mount_arg": None, "sb_remount": 13, "sb_remount_arg": 0})
        self.assertIn((b"arx_self_remnt", 13), loaded)
        self.assertTrue(g.remount_guarded)
        self.assertEqual(devs, [(0, 27)])
        g, loaded = self.guard({**self.BASE, "sb_remount": 13, "sb_remount_arg": None})
        self.assertFalse(g.remount_guarded)
        self.assertNotIn(b"arx_self_remnt", [n for n, _h in loaded])

    def test_the_rest_goes_on_if_the_kernel_says_no(self):
        def load(code, hook, name):
            if name == b"arx_self_remnt":
                raise bpflsm.BpfError("EINVAL")
            return 200, ""
        with tempfile.NamedTemporaryFile() as f, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda btf: {**self.BASE, "sb_remount": 13,
                                                                        "sb_remount_arg": 0}), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: 100), \
                mock.patch.object(bpflsm, "prog_load", load), mock.patch.object(bpflsm, "attach", lambda fd: 300), \
                mock.patch.object(cgroupfs, "cgroup2_dev", lambda paths=None: None):
            g = bpflsm.SelfGuard(f.name)
        self.assertFalse(g.remount_guarded)

    def test_the_maps_follow_what_the_gate_says(self):
        g, _loaded = self.guard({**self.BASE, "mount": 11, "mount_arg": 1, "move_mount": None,
                                 "move_mount_arg": None})
        ops = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: ops.append(("+", fd, k))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: ops.append(("-", fd, k))):
            g.protect_mounts({ROOT_DIR: 2}, [HOST_NS])
            g.protect_mounts({ROOT_DIR: 2}, [HOST_NS, UNIT_NS])
            g.protect_mounts({}, [UNIT_NS])
        self.assertEqual([o[0] for o in ops], ["+", "+", "+", "-", "-"])


class WhereTheTargetIs(unittest.TestCase):
    def btf(self, mount_params, move_params, remount_params=None):
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        ptr = b.add("", 2, 0, u64)
        b.struct_("task_struct", 4096, [("tgid", u64, 2000 * 8), ("nsproxy", ptr, 1500 * 8)])
        b.struct_("file", 256, [("f_mode", u64, 20 * 8), ("f_inode", ptr, 32 * 8)])
        b.struct_("inode", 256, [("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
        b.struct_("super_block", 256, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
        b.struct_("dentry", 256, [("d_inode", ptr, 48 * 8)])
        b.struct_("path", 16, [("mnt", ptr, 0), ("dentry", ptr, 8 * 8)])
        b.struct_("nsproxy", 64, [("mnt_ns", ptr, 24 * 8)])
        b.struct_("ns_common", 24, [("inum", u64, 16 * 8)])
        nsc = b.n
        b.struct_("mnt_namespace", 256, [("ns", nsc, 0)])
        for name in bpflsm.SELF_HOOKS:
            b.add(name, 12, 0, b.add("", 13, 0, 0))
        hooks = [("bpf_lsm_sb_mount", mount_params), ("bpf_lsm_move_mount", move_params)]
        if remount_params is not None:
            hooks.append(("bpf_lsm_sb_remount", remount_params))
        for hook, params in hooks:
            proto = b.add("", 13, len(params), 0, b"".join(struct.pack("<II", b.s(p), ptr) for p in params))
            b.add(hook, 12, 0, proto)
        return bpflsm.BTF(b.blob())

    def test_from_the_names_of_the_btf(self):
        off = bpflsm.self_offsets(self.btf(["dev_name", "path", "type", "flags", "data"], ["from_path", "to_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (1, 1))
        self.assertEqual((off["mount_flags_arg"], off["move_mount_flags_arg"]), (3, None))
        self.assertEqual((off["p_dentry"], off["nsproxy"], off["mnt_ns"], off["mntns_inum"]), (8, 1500, 24, 16))
        off = bpflsm.self_offsets(self.btf(["path", "dev_name"], ["to_path", "from_path"]))
        self.assertEqual((off["mount_arg"], off["move_mount_arg"]), (0, 0))
        self.assertIsNone(off["sb_remount"])

    def test_the_remount_of_the_superblock(self):
        """rev-cgvista3 (3b): sb_remount(sb, mnt_opts), por el nombre de su BTF; sin él, nada."""
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["sb", "mnt_opts"]))
        self.assertIsNotNone(off["sb_remount"])
        self.assertEqual(off["sb_remount_arg"], 0)
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["mnt_opts", "sb"]))
        self.assertEqual(off["sb_remount_arg"], 1)
        off = bpflsm.self_offsets(self.btf(["dev_name", "path"], ["from_path", "to_path"], ["x"]))
        self.assertIsNone(off["sb_remount_arg"])


class TheGateAndTheGuardianGoThroughTheRoot(_Tree):
    """selfprotect._cg_*: lo del árbol de verdad, desde la raíz abierta (un montaje encima de una carpeta no se lee
    como si fuera la de debajo); las escrituras, por la copia de escritura del guardián si la tiene."""

    def real(self, mounted=()):
        other = {os.stat(os.path.join(self.d, m)).st_ino for m in mounted}
        p = mock.patch.object(cgroupfs, "mnt_id", lambda fd: 2 if os.fstat(fd).st_ino in other else 1)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(cgroupfs.Root, "_probe", lambda self: False):
            r = cgroupfs.Root(self.d, magic=None)
        self.addCleanup(r.close)
        for q in (mock.patch.object(selfprotect, "CGROUP_ROOT", self.d), mock.patch.object(selfprotect, "_cg_root",
                                                                                           lambda: r)):
            q.start()
            self.addCleanup(q.stop)
        return r

    def test_what_is_covered_is_not_read(self):
        self.real(["system.slice/arx.service"])
        covered = os.path.join(self.sl, "arx.service", "cgroup.procs")
        for read in (lambda: selfprotect._cg_text(covered), lambda: selfprotect._cg_stat(covered)):
            with self.assertRaises(cgroupfs.ViewError):
                read()
        self.assertFalse(selfprotect._cg_exists(covered))
        self.assertEqual(selfprotect._cg_text(os.path.join(self.sl, "arx-gate.service", "cgroup.procs")), "10\n")
        with mock.patch.object(selfprotect, "CGROUP", self.sl), mock.patch.object(selfprotect, "LEGACY_CGROUP", self.sl):
            self.assertEqual(selfprotect._unit_procs("arx.service"), False)

    def test_writes_by_the_writable_copy(self):
        self.real()
        got = []

        class W:
            path = self.d

            def open(self, rel, flags):
                got.append((rel, flags))
                return os.open(os.devnull, os.O_WRONLY)
        with mock.patch.object(cgroupfs, "writable_tree", lambda: W()):
            selfprotect._cg_put(os.path.join(self.sl, "arx.service", "cgroup.kill"), "1")
        self.assertEqual(got, [("system.slice/arx.service/cgroup.kill", os.O_WRONLY | os.O_TRUNC)])
        with mock.patch.object(cgroupfs, "writable_tree", lambda: None):   # sin ella, la raíz abierta
            selfprotect._cg_put(os.path.join(self.sl, "arx.service", "memory.max"), "max")
        with open(os.path.join(self.sl, "arx.service", "memory.max")) as f:
            self.assertEqual(f.read(), "max")

    def test_a_cgroup_is_removed_from_the_root(self):
        self.real()
        os.makedirs(os.path.join(self.sl, "arx.service", "x"))
        selfprotect._cg_rmdir(os.path.join(self.sl, "arx.service", "x"))
        self.assertFalse(os.path.exists(os.path.join(self.sl, "arx.service", "x")))

    def test_without_the_root_nothing_by_the_path(self):
        with mock.patch.object(selfprotect, "_cg_root", lambda: None):
            with self.assertRaises(OSError):
                selfprotect._cg_text("/sys/fs/cgroup/cgroup.controllers")


class WhoTouchesTheTreeByItsPath(unittest.TestCase):
    """Guardianas: lo que Arx lee o escribe del árbol de cgroups va por su copia (cgroupfs; en selfprotect, _cg_view y
    los _cg_*): un montaje encima de una ruta no cambia lo que ve.

    1. Cada mención de la ruta (un literal, una constante que la lleva, su importación o un atributo con su nombre), en
       una lista cerrada por módulo y función, con su motivo: da igual cómo se llame después a ficheros.
    2. Además, el análisis del flujo (scan_by_path): ninguna llamada a ficheros con la ruta, salvo las de la lista."""

    CONST = "define la ruta del árbol"
    COPY = "la ruta solo va a la copia del árbol (selfprotect._cg_*, _cg_view, cg_path_of_id)"
    TEXT = "la ruta en un texto (un aviso o una unidad de systemd): no se abre"
    OPEN = "abre la copia: cgroupfs.Root comprueba el tipo (cgroup2, o v1 para la jerarquía systemd), la raíz y PID 1"
    VIEW = "pasa de la ruta a la copia del árbol"
    MOUNTINFO = "compara puntos de montaje de mountinfo: no se abre nada"
    NAME = "calcula la ruta de un cgroup (su nombre), que después se lee de la copia"
    LIMITFILES = "la copia de escritura del gate (LimitFiles, sobre cgroupfs.Root)"
    FREEZER = "la copia del árbol (cg_tree_dir, /proc/self/fd/N); un árbol de prueba, donde está"
    WATCH = "inotify: solo despierta antes; lo que cuenta se lee de la copia"
    VIRTUAL = "los sistemas de ficheros virtuales, por su dispositivo: no se lee nada de dentro"
    BASE = "la raíz de un montaje de la tabla, comprobada por su identificador; quien lee el árbol usa la copia"
    DOCTOR = "doctor: si hay cgroup2 montado (informativo)"

    MENTIONS = {
        ("modules/beacon.py", "kube_root"): COPY,
        ("modules/boxident.py", "_first"): COPY,
        ("modules/bpfasks.py", "find_boxes"): COPY,
        ("modules/bpflsm.py", "<module>"): CONST,
        ("modules/bpflsm.py", "cgroup_id"): COPY,
        ("modules/cgnames.py", "<module>"): CONST,
        ("modules/cgnames.py", "_Watch.add"): WATCH,
        ("modules/cgnames.py", "_Watch.born"): COPY,
        ("modules/cgnames.py", "_dirs"): COPY,
        ("modules/cgnames.py", "_prune"): COPY,
        ("modules/collect.py", "_cgroup"): COPY,
        ("modules/collect.py", "_serves"): COPY,
        ("modules/coreguard.py", "_box_with"): COPY,
        ("modules/containers.py", "<module>"): CONST,
        ("modules/containers.py", "delegated"): COPY,
        ("modules/ctrescape.py", "<module>"): CONST,
        ("modules/ctrescape.py", "_cgroup_has_own_mnt"): COPY,
        ("modules/ctrescape.py", "_cgroup_id"): COPY,
        ("modules/ctrescape.py", "cgroup_path_of"): COPY,
        ("modules/dnsasked.py", "Asked.watch"): COPY,
        ("modules/dnsearly.py", "is_dns_watch"): NAME,
        ("modules/dnsowner.py", "_cgroup_ids"): COPY,
        ("modules/dnsowner.py", "_newborn"): COPY,
        ("modules/dnsowner.py", "_scopes"): COPY,
        ("modules/doctor.py", "<module>"): CONST,
        ("modules/doctor.py", "check_host"): DOCTOR,
        ("modules/egress.py", "oldest_start"): COPY,
        ("modules/execwatch.py", "_service_of"): COPY,
        ("modules/exfil.py", "<module>"): CONST,
        ("modules/exfil.py", "cgroup_ino"): COPY,
        ("modules/flowwatch.py", "_cgroup_path"): COPY,
        ("modules/fusefence.py", "<module>"): BASE,
        ("modules/fusefence.py", "_base"): BASE,
        ("modules/gate.py", "Gate._kernel_users"): COPY,
        ("modules/gate.py", "Gate.bpf_sync"): COPY,
        ("modules/gate.py", "HeldSliceLimits.__init__"): LIMITFILES,
        ("modules/gate.py", "_cgroup_names"): COPY,
        ("modules/gate.py", "bpf_env"): COPY,
        ("modules/gate.py", "keep_own_limits"): COPY,
        ("modules/gate.py", "open_limit_files"): LIMITFILES,
        ("modules/gate.py", "service_cgroups"): COPY,
        ("modules/gate.py", "own_cgroups"): COPY,
        ("modules/gate.py", "_box_settled"): COPY,
        ("modules/gate.py", "throttle_mark"): COPY,
        ("modules/gate.py", "unit_text"): TEXT,
        ("modules/gate.py", "user_cgroups"): COPY,
        ("modules/gaterelay.py", "Hold.guard_cgroup"): COPY,
        ("modules/guard.py", "_gate_admins_compute"): COPY,
        ("modules/kept.py", "newest_cgroup"): COPY,
        ("modules/custody.py", "<module>"): CONST,
        ("modules/custody.py", "Desk._watched"): COPY,
        ("modules/custodyroom.py", "own_cgroup"): NAME,
        ("modules/kbrake.py", "_cg_has_procs"): COPY,
        ("modules/kcover.py", "_units_matching"): COPY,
        ("modules/kguard.py", "<module>"): WATCH,
        ("modules/kguard.py", "Accounts.__init__"): COPY,
        ("modules/kguard.py", "SliceWatch.__init__"): WATCH,
        ("modules/kguard.py", "SliceWatch._add"): WATCH,
        ("modules/knownunits.py", "<module>"): CONST,
        ("modules/knownunits.py", "Units._cg_base"): COPY,
        ("modules/knownunits.py", "Units._inside"): COPY,
        ("modules/knownunits.py", "Units._prune.walk"): COPY,
        ("modules/knownunits.py", "Units._walk"): COPY,
        ("modules/knownunits.py", "Units.handle"): COPY,
        ("modules/kshield.py", "deep_levels"): COPY,
        ("modules/kshield.py", "pod_levels"): COPY,
        ("modules/landlock.py", "_unit_pids"): COPY,
        ("modules/lastknown.py", "session_gids"): COPY,
        ("modules/life.py", "memory_kills"): COPY,
        ("modules/mac.py", "<module>"): CONST,
        ("modules/maintenance.py", "<module>"): CONST,
        ("modules/maintenance.py", "MaintenanceProcess._reap"): COPY,
        ("modules/maintenance.py", "_kill_cgroup"): COPY,
        ("modules/modguard.py", "session_uid"): COPY,
        ("modules/modguard.py", "unit_of"): COPY,
        ("modules/netcover.py", "unified_cgroups"): COPY,
        ("modules/ownmark.py", "<module>"): CONST,
        ("modules/ownmark.py", "start"): COPY,
        ("modules/portwatch.py", "_from_bind"): COPY,
        ("modules/pressure.py", "<module>"): CONST,
        ("modules/pressure.py", "_leaves"): COPY,
        ("modules/pressure.py", "_read_stat"): COPY,
        ("modules/pressure.py", "_unreclaimable"): COPY,
        ("modules/privwatch.py", "kernel_state.gone"): COPY,
        ("modules/profile.py", "<module>"): CONST,
        ("modules/profile.py", "_cgroup_exists"): COPY,
        ("modules/profile.py", "_cgroup_id"): COPY,
        ("modules/profile.py", "_cgroup_pids"): COPY,
        ("modules/profile.py", "_live_cgroups.read"): COPY,
        ("modules/profile.py", "_package_transaction"): COPY,
        ("modules/ransomware.py", "Watch._requester_key"): COPY,
        ("modules/recon.py", "<module>"): CONST,
        ("modules/recon.py", "_services_signature"): COPY,
        ("modules/response/actuators.py", "_throttle"): COPY,
        ("modules/response/_base.py", "<module>"): CONST,
        ("modules/response/confinement.py", "_can_confine"): COPY,
        ("modules/response/confinement.py", "_restore_confinements"): COPY,
        ("modules/response/confinement.py", "_ssh_templates"): COPY,
        ("modules/response/freezer.py", "<module>"): CONST,
        ("modules/tpmlock.py", "<module>"): CONST,
        ("modules/tpmlock.py", "_cg_root"): OPEN,
        ("modules/users.py", "_enabled_units"): COPY,
        ("modules/response/freezer.py", "_cgfs"): FREEZER,
        ("modules/response/intents.py", "_cgroup_in_set"): COPY,
        ("modules/response/nft.py", "_confined_cgroups"): COPY,
        ("modules/rootcheck.py", "<module>"): CONST,
        ("modules/rootcheck.py", "cgroup_pids"): COPY,
        ("modules/rootcheck.py", "check_processes"): COPY,
        ("modules/safepath.py", "<module>"): VIRTUAL,
        ("modules/safepath.py", "virtual_fs"): VIRTUAL,
        ("modules/selfprotect.py", "<module>"): CONST,
        ("modules/selfprotect.py", "Keeper._pass_on"): NAME,
        ("modules/selfprotect.py", "Keeper._sync_cgfiles"): COPY,
        ("modules/selfprotect.py", "Keeper._take_own_links"): COPY,
        ("modules/selfprotect.py", "Keeper.set_kernel_state"): COPY,
        ("modules/selfprotect.py", "_arx_cgfiles"): COPY,
        ("modules/selfprotect.py", "_at_unified"): VIEW,
        ("modules/selfprotect.py", "UnitView.look"): COPY,
        ("modules/selfprotect.py", "_cg_at"): VIEW,
        ("modules/selfprotect.py", "_cg_other_root"): OPEN,
        ("modules/selfprotect.py", "_cg_unlisted"): COPY,
        ("modules/selfprotect.py", "_cg_view"): VIEW,
        ("modules/selfprotect.py", "_cgroup_id"): COPY,
        ("modules/selfprotect.py", "_cgroup_inodes"): COPY,
        ("modules/selfprotect.py", "_cgroup_members"): COPY,
        ("modules/selfprotect.py", "_cgroup_tree"): COPY,
        ("modules/selfprotect.py", "_guard_running"): COPY,
        ("modules/selfprotect.py", "_open_cg_root"): OPEN,
        ("modules/selfprotect.py", "_own_limit"): COPY,
        ("modules/selfprotect.py", "_procs_of"): COPY,
        ("modules/selfprotect.py", "_slice_thaw"): COPY,
        ("modules/selfprotect.py", "_slices_above"): COPY,
        ("modules/selfprotect.py", "_still_the_gate"): NAME,
        ("modules/selfprotect.py", "_left_unit"): NAME,
        ("modules/selfprotect.py", "_unit_cgroup"): NAME,
        ("modules/selfprotect.py", "_unit_limit"): COPY,
        ("modules/selfprotect.py", "_unit_procs"): COPY,
        ("modules/selfprotect.py", "_unit_root"): NAME,
        ("modules/selfprotect.py", "arx_cgfiles"): COPY,
        ("modules/selfprotect.py", "arx_procs"): COPY,
        ("modules/selfprotect.py", "capless_main_pid"): NAME,
        ("modules/selfprotect.py", "cg_is_unified"): COPY,
        ("modules/selfprotect.py", "cg_mount_points"): COPY,
        ("modules/selfprotect.py", "cg_mounts_watch"): MOUNTINFO,
        ("modules/selfprotect.py", "_cg2_expected"): MOUNTINFO,
        ("modules/selfprotect.py", "cg_path_of_id"): COPY,
        ("modules/selfprotect.py", "findings"): TEXT,
        ("modules/selfprotect.py", "in_unit_cgroup"): NAME,
        ("modules/selfprotect.py", "is_service_now"): NAME,
        ("modules/selfprotect.py", "keep_slices"): COPY,
        ("modules/selfprotect.py", "unit_gone"): COPY,
        ("modules/sensors.py", "<module>"): CONST,
        ("modules/sensors.py", "_cgroup_rate"): COPY,
        ("modules/service.py", "<module>"): CONST,
        ("modules/service.py", "_stop_empty_slices"): COPY,
        ("modules/service.py", "unit_text"): TEXT,
        ("modules/smbprobe.py", "_cgid"): COPY,
        ("modules/tablestate.py", "_passes"): COPY,
        ("modules/vitals.py", "<module>"): CONST,
        ("modules/vitals.py", "_caps_above"): COPY,
        ("modules/vitals.py", "own_cgroup"): NAME,
        ("modules/vitals.py", "unit_memory"): COPY,
    }

    BY_THE_PATH = {
        "modules/doctor.py": DOCTOR,
        "modules/safepath.py": VIRTUAL,
    }

    def setUp(self):
        self.src = Path(__file__).resolve().parent.parent / "src" / "arx"

    def test_every_mention_of_the_tree_is_listed(self):
        got = set(mentions_of_the_tree(self.src))
        self.assertEqual(sorted(got - set(self.MENTIONS)), [], "una mención nueva: a la lista con su motivo")
        self.assertEqual(sorted(set(self.MENTIONS) - got), [], "una que ya no está: fuera de la lista")

    def test_nothing_reads_it_by_its_path(self):
        got = scan_by_path(self.src)
        self.assertEqual(sorted(got), sorted(self.BY_THE_PATH),
                         {m: v for m, v in got.items() if m not in self.BY_THE_PATH})

    def sample(self, files: dict) -> Path:
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for name, text in files.items():
            (d / name).write_text(textwrap.dedent(text), encoding="utf-8")
        return d

    def test_what_counts_as_a_mention(self):
        d = self.sample({"uno.py": """
            import os as _os
            ROOT = "/sys/fs/cgroup"
            BASE = ROOT
            PATHS = {"a": "/sys/fs/cgroup/a"}

            def by_alias(u):
                return _os.stat(BASE + u)

            class K:
                def __init__(self):
                    self.base = ROOT

            def split():
                return _os.path.join("/sys/fs", "cgroup")

            def summed():
                return "/sys" + "/fs/cgroup"

            def formatted(u):
                return "{r}/{u}".format(r=ROOT, u=u)

            def lam():
                return lambda u: open(ROOT + u)

            def clean(p):
                return open(p)

            def documented():
                \"\"\"Lee /sys/fs/cgroup.\"\"\"
                return 1
            """, "dos.py": """
            import uno

            def imported():
                from uno import ROOT
                return ROOT

            def attribute():
                return uno.BASE
            """})
        got = mentions_of_the_tree(d)
        self.assertEqual(sorted(f for m, f in got if m == "uno.py"),
                         ["<module>", "K.__init__", "by_alias", "formatted", "lam", "split", "summed"])
        self.assertEqual(sorted(f for m, f in got if m == "dos.py"), ["attribute", "imported"])

    def test_what_the_flow_counts_as_by_its_path(self):
        d = self.sample({"uno.py": """
            import os
            ROOT = "/sys/fs/cgroup"

            def literal():
                return open("/sys/fs/cgroup/x/cgroup.procs")

            def constant(u):
                p = os.path.join(ROOT, u)
                return os.stat(p)

            def default(root="/sys/fs/cgroup"):
                return os.listdir(root)

            def where(u):
                return f"{ROOT}/{u}"

            def produced(u):
                return os.path.isdir(where(u))

            def clean(p):
                return open(p)

            def given(root):
                return os.listdir(root)

            def caller():
                return given(ROOT)
            """, "dos.py": """
            import os
            import uno

            def other(u):
                return os.stat(uno.where(u))

            def its_constant():
                return os.listdir(uno.ROOT)
            """})
        got = scan_by_path(d)
        self.assertEqual(sorted(f for _l, f in got["uno.py"]), ["caller", "constant", "default", "literal", "produced"])
        self.assertEqual(sorted(f for _l, f in got["dos.py"]), ["its_constant", "other"])


if __name__ == "__main__":
    unittest.main()
