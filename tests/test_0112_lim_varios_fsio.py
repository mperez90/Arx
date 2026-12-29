"""0.1.2 · revisión L4 (A1): la E/S sobre rutas que puede influir un usuario va por `fusefence.safe_open` y por un
trabajador desechable con plazo (fsworker), nunca en un hilo de Arx.

- Una prueba de código exige que los módulos que leen ficheros elegidos por otros (ai/fingerprint, ai/tools,
  provenance, sandbox, admins, execcaps) no llamen al sistema de ficheros directamente fuera de una lista cerrada de
  funciones que solo leen /proc o la configuración del sistema (cada una con su porqué).
- safe_open resuelve tramo a tramo: un enlace simbólico o un enlace mágico de /proc hacia un FUSE que no es de fiar no
  se cruza (con el montaje sustituido; el lab lo hace con un FUSE de verdad).
- El trabajador que no contesta se tira, el montaje en el que dijo que entraba (por su mnt_id) se marca,
  se dice en el acto y los demás hilos no esperan detrás.
"""
import ast
import json
import os
import re
import shutil
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fsworker, fusefence, safepath  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
RAW = {"open", "io.open", "os.open", "os.stat", "os.lstat", "os.listdir", "os.scandir", "os.walk", "os.access",
       "os.readlink", "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.getsize",
       "os.path.getmtime", "os.path.realpath", "glob.glob", "shutil.copy", "shutil.copy2", "shutil.copyfile",
       "pathlib.Path", "os.getxattr", "os.listxattr", "os.path.lexists", "os.statvfs",   # ronda 2 (N8)
       "arx.modules.statsig.settling_at"}   # hace el os.stat de la ruta que recibe: cuenta como lectura directa
GUARDED = ("ai/fingerprint.py", "ai/tools.py", "modules/provenance.py", "modules/sandbox.py", "modules/admins.py",
           "modules/execcaps.py")
# (módulo, función) → por qué puede leer directamente: /proc del proceso (sin enlaces mágicos que se sigan) o ficheros
# del sistema que solo escribe root. Cualquier otra llamada directa hace fallar la prueba.
ALLOWED = {
    ("ai/tools.py", "_proc_read"): "/proc/<pid>/{stat,cgroup,cmdline}",
    ("ai/tools.py", "_exe"): "readlink de /proc/<pid>/exe (no sigue el enlace)",
    ("ai/tools.py", "process"): "stat de /proc/<pid> (procfs)",
    ("ai/tools.py", "process_tree"): "listdir de /proc",
    ("ai/tools.py", "_cgroup_of"): "/proc/<pid>/cgroup",
    ("modules/provenance.py", "_apt_generation_now"): "listas de apt y dpkg (root)",
    ("modules/provenance.py", "_journal_open"): "/var/lib/dpkg/updates (root)",
    ("modules/provenance.py", "available"): "/var/lib/dpkg/info (root)",
    ("modules/provenance.py", "_with_arch"): "/var/lib/dpkg/info (root)",
    ("modules/provenance.py", "verify_package_why"): "md5sums de dpkg (root)",
    ("modules/provenance.py", "expected_digests"): "md5sums de dpkg (root); el fichero, quien pregunta (por fsworker)",
    ("modules/provenance.py", "_trusted_yes_urls"): "/etc/apt (root)",
    ("modules/provenance.py", "unit_of"): "/proc/<pid>/cgroup",
    ("modules/provenance.py", "system_root"): "/proc/1/cgroup",
    ("modules/provenance.py", "_risky_dropins"): "drop-ins de systemd (root)",
    ("modules/provenance.py", "_exe"): "readlink de /proc/<pid>/exe (no sigue el enlace)",
    ("modules/provenance.py", "_argv"): "/proc/<pid>/cmdline",
    ("modules/provenance.py", "_script"): "readlink de /proc/<pid>/cwd (no sigue el enlace); el guion va por fsworker",
    ("modules/provenance.py", "_user_of"): "stat de /proc/<pid> (procfs)",
    ("modules/provenance.py", "_ppid"): "/proc/<pid>/stat",
    ("modules/provenance.py", "_login_user"): "/proc/<pid>/loginuid",
    ("modules/provenance.py", "_seal_generation"): "stat de pkgseal.json, en el estado de Arx (root; L3-1)",
    ("modules/admins.py", "_stat_sig"): "sudoers, doas.conf, PAM (root)",
    ("modules/admins.py", "signature"): "sudoers.d (root)",
    ("modules/admins.py", "pam_wheel_groups"): "/etc/pam.d (root)",
    ("modules/admins.py", "_doas_rules"): "doas.conf (root)",
    ("modules/admins.py", "_includes"): "lo que sudoers incluye (@include, #includedir: root)",
    ("modules/admins.py", "network_sources"): "/etc/nsswitch.conf (root)",
    ("modules/admins.py", "_sudo_files"): "sudoers.d (root)",
    ("modules/admins.py", "_sudo_elsewhere"): "/etc/sudo.conf y las reglas de otro sudo (root)",
    ("modules/admins.py", "sudo_may_name"): "sudoers, sudoers.d y lo que incluyen (root)",
    ("modules/execcaps.py", "_man_text"): "páginas de manual del sistema (root)",
    ("modules/execcaps.py", "systemd_version"): "bibliotecas de systemd (root)",
}


def _name(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _name(n.value)
        return b and f"{b}.{n.attr}"
    return None


def raw_calls(rel: str) -> list[tuple[str, int, str]]:
    with open(os.path.join(SRC, rel), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    out, alias = [], {}
    for n in ast.walk(tree):   # `import glob as _glob`, `from os import stat`, `from os import path as p`…
        if isinstance(n, ast.Import):
            alias.update({a.asname: a.name for a in n.names if a.asname})
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            alias.update({a.asname or a.name: f"{n.module}.{a.name}" for a in n.names})

    def norm(name):
        if not name:
            return name
        head, _, rest = name.partition(".")
        head = alias.get(head, head)
        return f"{head}.{rest}" if rest else head

    def visit(node, fn):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(ch, ch.name if not fn else fn)
                continue
            if isinstance(ch, ast.Call) and norm(_name(ch.func)) in RAW:
                out.append((fn, ch.lineno, norm(_name(ch.func))))
            visit(ch, fn)
    visit(tree, "")
    return out


FOLLOW = {"open", "io.open", "os.open", "os.stat", "os.listdir", "os.scandir", "os.walk", "os.path.exists",
          "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.path.getmtime", "os.access", "os.statvfs",
          "os.getxattr", "os.listxattr", "os.path.realpath", "shutil.copyfile", "shutil.copy2", "os.chdir"}


def _text(node) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp):
        return _text(node.left) + _text(node.right)
    return "{}"


# Lo que se abre o se mira por /proc/<pid>/{root,cwd,exe,fd,map_files}. Entra donde diga ese proceso (quizá su FUSE):
# va por fusefence (safe_open, safe_stat, proc_stat, proc_open) o por fsworker. (módulo, función) → por qué ella no
MAY_FOLLOW = {
    ("modules/fusefence.py", "stat_proc_exe"): "O_PATH (no pregunta); el os.stat, solo donde no existe O_PATH",
    ("modules/fusefence.py", "safe_open"): "es quien mira: O_PATH y el montaje antes; el os.stat, sin O_PATH",
    ("modules/fusefence.py", "resolve"): "la raíz y la carpeta de donde se parte, con O_PATH, y su montaje antes que nada",
    ("modules/fusefence.py", "safe_stat"): "por safe_open; el os.stat, solo donde no existe O_PATH",
    ("modules/exeid.py", "_shipped"): "O_PATH, y de ahí solo su montaje: no pregunta",
    ("modules/zonewalk.py", "open_root"): "la raíz de un contenedor, con O_PATH, y su montaje antes que nada",
    ("modules/modguard.py", "running_exe"): "O_PATH, y su montaje antes que nada",
    ("modules/peerid.py", "_sockprotoname"): "O_PATH, y su montaje antes que nada; lo demás, por ese descriptor",
    ("modules/safepath.py", "open_in_root"): "la raíz, con O_PATH; quien la pasa la miró antes (_foreign_fuse)",
}
BUILTIN = {m for t in (list, dict, set, str) for m in dir(t)}     # x.append(…) no es el append de ningún módulo
MAGIC = re.compile(r"(?:/proc|\{\})/\{\}/(?:task/\{\}/)?(root|cwd|exe|fd/|map_files/)(.*)", re.S)
LINK_ONLY = {"os.readlink", "os.lstat", "os.path.lexists", "os.path.islink"}   # no siguen el último tramo


def _texts(node, env, depth=0) -> set[str]:
    """Los textos que puede valer una expresión, con {} en lo que no se sabe: las variables de la función (`env`), cada
    una con todo lo que se le asigna, se siguen."""
    if depth > 6:
        return {"{}"}
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) else {"{}"}
    if isinstance(node, ast.FormattedValue):
        return _texts(node.value, env, depth + 1)
    if isinstance(node, ast.Name) and env.get(node.id):
        rest = {k: v for k, v in env.items() if k != node.id}
        return set().union(*(_texts(v, rest, depth + 1) for v in env[node.id]))
    if isinstance(node, ast.IfExp):
        return _texts(node.body, env, depth + 1) | _texts(node.orelse, env, depth + 1)
    if isinstance(node, ast.BoolOp):
        return set().union(*(_texts(v, env, depth + 1) for v in node.values))
    parts, sep = None, ""
    if isinstance(node, ast.JoinedStr):
        parts = node.values
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = (node.left, node.right)
    elif isinstance(node, ast.Call) and _name(node.func) == "os.path.join":
        parts, sep = node.args, "/"
    elif isinstance(node, ast.Call) and _name(node.func) in ("str", "os.fsencode", "os.fspath") and node.args:
        return _texts(node.args[0], env, depth + 1)
    if not parts:
        return {"{}"}
    out = {None}
    for v in parts:
        out = {t if a is None else a + sep + t for a in out for t in _texts(v, env, depth + 1)}
        if len(out) > 64:
            return {"{}"}
    return out


def _assigned(fn, consts: dict) -> dict:
    env = {k: list(v) for k, v in consts.items()}
    for n in ast.walk(fn):
        pairs = []
        if isinstance(n, ast.Assign):
            for t in n.targets:
                same = isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple) and len(t.elts) == len(n.value.elts)
                pairs += zip(t.elts, n.value.elts) if same else [(t, n.value)]
        elif isinstance(n, (ast.For, ast.comprehension)):
            it = n.iter.elt if isinstance(n.iter, (ast.ListComp, ast.GeneratorExp)) else None
            pairs = [(n.target, v) for v in (getattr(n.iter, "elts", None) or ([it] if it is not None else []))]
        for t, v in pairs:
            if isinstance(t, ast.Name):
                env.setdefault(t.id, []).append(v)
    for t, vs in env.items():     # x = [f"…{n}" for n in …], y luego `for y in x`: cada uno, lo de la lista
        vs = [v.value if isinstance(v, ast.Subscript) else v for v in vs]     # […][:9]
        env[t] = [v.elt if isinstance(v, (ast.ListComp, ast.GeneratorExp)) else v for v in vs]
    for n in ast.walk(fn):
        if isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name) \
                and isinstance(n.iter, (ast.Name, ast.Subscript)):
            src = n.iter.value if isinstance(n.iter, ast.Subscript) else n.iter
            if isinstance(src, ast.Name) and src.id in env and src.id != n.target.id:
                env.setdefault(n.target.id, []).extend(env[src.id])
    return env


def magic_calls(trees: dict[str, ast.AST]) -> list[tuple[str, str, int, str]]:
    """(módulo, función, línea, llamada) de cada llamada al sistema de ficheros que sigue un enlace de otro proceso, con
    la ruta construida ahí, en una variable de la función o en quien la llama."""
    calls, sinks = [], {}
    own, up = set(), {}      # (módulo, dentro de qué función o None, nombre) de cada una; y dentro de cuál está cada una
    for rel, tree in trees.items():
        consts = {t.id: [n.value] for n in tree.body if isinstance(n, ast.Assign) for t in n.targets
                  if isinstance(t, ast.Name)}
        fns = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        inner = {id(x): fn for fn in fns for x in ast.walk(fn)}     # la más interna
        methods = {id(fn) for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for fn in c.body}
        up.update({id(x): id(fn) for fn in fns for x in ast.walk(fn) if x is not fn and isinstance(x, type(fn))})
        own |= {(rel, up.get(id(fn)), fn.name) for fn in fns if id(fn) not in methods}
        for fn in fns:
            env = _assigned(fn, consts)
            calls += [(rel, fn, env, n) for n in ast.walk(fn) if isinstance(n, ast.Call) and inner[id(n)] is fn]

    def follows(n) -> str | None:
        for f in (n.func.values if isinstance(n.func, ast.BoolOp) else [n.func]):
            if _name(f) in FOLLOW | LINK_ONLY:
                return _name(f)
        return None

    def magic(arg, env, call) -> bool:
        for t in _texts(arg, env):
            m = MAGIC.search(t)
            if m and not (call in LINK_ONLY and "/" not in m.group(2) and (m.group(1) != "root" or not m.group(2))):
                return True
        return False
    def param(fn, env, arg) -> int | None:
        """El número del parámetro de `fn` que se pasa tal cual, sin cambiarlo."""
        params = [a.arg for a in fn.args.args]
        if not isinstance(arg, ast.Name) or arg.id not in params or env.get(arg.id):
            return None
        return params.index(arg.id) - (params[:1] == ["self"])

    def reached(n, rel, fn):
        """Lo que sigue quien se llama aquí: con el nombre a secas y una función así a la vista (de este módulo, o de dentro
        de las que contienen la llamada), es esa y no la de otro."""
        name, here = (_name(n.func) or "").rsplit(".", 1)[-1], None
        if isinstance(n.func, ast.Name):
            seen = [id(fn)]
            while seen[-1] is not None:
                seen.append(up.get(seen[-1]))
            here = rel if any((rel, at, name) in own for at in seen) else None
        return [(n.args[i], call, where) for home, i, call, *where in (() if name in BUILTIN else sinks.get(name, ()))
                if 0 <= i < len(n.args) and here in (None, home)]
    bad = []
    for rel, fn, env, n in calls:
        call = follows(n)
        if call is not None and n.args:
            if (i := param(fn, env, n.args[0])) is not None:
                sinks.setdefault(fn.name, set()).add((rel, i, call, rel, fn.name))
            if magic(n.args[0], env, call):
                bad.append((rel, fn.name, n.lineno, call))
    size = -1
    while size != sum(map(len, sinks.values())):     # el que pasa su parámetro a otro que acaba siguiéndolo, también
        size = sum(map(len, sinks.values()))
        for rel, fn, env, n in calls:
            for arg, call, where in reached(n, rel, fn):
                if (i := param(fn, env, arg)) is not None:
                    sinks.setdefault(fn.name, set()).add((rel, i, call, *where))
    for rel, fn, env, n in calls:
        for arg, call, where in reached(n, rel, fn):
            if magic(arg, env, call):
                bad.append((*where, n.lineno, f"{call} (desde {rel} {fn.name})"))
    return sorted(set(bad))


class NoMagicLinkIsFollowedInArx(unittest.TestCase):
    def test_no_module_follows_another_process_root_cwd_exe_or_fd_in_its_own_threads(self):
        """Revisión L4 ronda 2 (N8): en TODO el código, seguir /proc/<pid>/root, cwd, exe, fd/N o map_files (stat, open,
        realpath, isdir…) entra en el sistema de ficheros de otro proceso (quizá su FUSE): va por fsworker o fusefence.
        readlink y lstat no siguen el último tramo y valen."""
        trees = {}
        for base, _d, files in os.walk(SRC):
            for name in files:
                if name.endswith(".py"):
                    path = os.path.join(base, name)
                    with open(path, encoding="utf-8") as f:
                        trees[os.path.relpath(path, SRC)] = ast.parse(f.read())
        found = magic_calls(trees)
        self.assertEqual([x for x in found if x[:2] not in MAY_FOLLOW], [])
        self.assertEqual(set(MAY_FOLLOW) - {x[:2] for x in found}, set(), "quita de MAY_FOLLOW lo que ya no hace falta")

    def test_it_sees_the_path_wherever_it_is_built(self):
        code = """
P = "/proc"
def direct(pid): os.stat(f"/proc/{pid}/root/etc")
def named(pid):
    where = f"{P}/{pid}/exe"
    os.stat(where)
def in_parts(pid):
    base = "/proc/" + str(pid)
    open(os.path.join(base, "cwd", "x"))
def looped(pid):
    for n in ("root", "ns"): os.listdir(f"/proc/{pid}/{n}")
def listed(pid):
    fds = [f"/proc/{pid}/fd/{n}" for n in (1, 2)][:9]
    for fd in fds: os.stat(fd)
def chosen(pid, stat=None): (stat or os.stat)(f"/proc/{pid}/map_files/{pid}")
def reads(path):
    with open(path) as f: return f
def through(path, n): return reads(path)
def caller(pid): return through(f"/proc/{pid}/root/etc/passwd", 1)
def other(pid): return mod.helper(f"/proc/{pid}/exe")
def helper(path): return os.readlink(path)
def mine(pid): return helper(f"/proc/{pid}/exe")
def nests(pid):
    def away(path): return os.readlink(path)
    def deeper(): return away(f"/proc/{pid}/exe")
    return away(f"/proc/{pid}/exe"), deeper()
def outside(pid): return away(f"/proc/{pid}/exe")
def below(pid): os.lstat(f"/proc/{pid}/root/etc")
def fine(pid):
    os.readlink(f"/proc/{pid}/exe"); os.readlink(f"/proc/{pid}/fd/{pid}"); os.lstat(f"/proc/{pid}/root")
    open(f"/proc/{pid}/status"); os.listdir(f"/proc/{pid}/fd"); os.stat(f"/proc/{pid}/ns/mnt"); os.stat("/proc/1/root/")
    reads(f"/proc/{pid}/cmdline")
"""
        # las que se llaman como las de aquí, y no son esas (`away`, solo dentro de `nests`)
        there = "def helper(path): return os.stat(path)\ndef away(path): return os.stat(path)"
        self.assertEqual([(fn, how.partition(" (")[2]) for _r, fn, _l, how in
                          magic_calls({"x.py": ast.parse(code), "y.py": ast.parse(there)})],
                         [(n, "") for n in ("below", "chosen", "direct", "in_parts", "listed", "looped", "named")]
                         + [("reads", "desde x.py caller)"), ("away", "desde x.py outside)"), ("helper", "desde x.py other)")])


class OnlyThroughTheWorkerTests(unittest.TestCase):
    def test_no_direct_filesystem_call_outside_the_closed_list(self):
        bad = [f"{rel}:{line} {fn or '<módulo>'} → {call}" for rel in GUARDED for fn, line, call in raw_calls(rel)
               if (rel, fn) not in ALLOWED]
        self.assertEqual(bad, [], "lee directamente una ruta que puede elegir otro: usa fsworker/fusefence.safe_open")

    def test_the_closed_list_has_no_dead_entries(self):
        live = {(rel, fn) for rel in GUARDED for fn, _l, _c in raw_calls(rel)}
        self.assertEqual(sorted(set(ALLOWED) - live), [], "quita de ALLOWED lo que ya no lee directamente")

    def test_allowed_functions_only_take_proc_or_system_paths(self):
        """Las funciones de la lista no reciben rutas libres: sus llamadas directas llevan una ruta fija, de /proc o de
        una constante del módulo (nunca un parámetro que venga de fuera tal cual)."""
        for rel in ("ai/tools.py", "modules/provenance.py"):
            with open(os.path.join(SRC, rel), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and (rel, n.name) in ALLOWED):
                params = {a.arg for a in fn.args.args} - {"pid", "leaf", "limit", "pkg"}
                for call in (c for c in ast.walk(fn) if isinstance(c, ast.Call) and _name(c.func) in RAW and c.args):
                    used = {n.id for n in ast.walk(call.args[0]) if isinstance(n, ast.Name)}
                    self.assertFalse(used & params, f"{rel}:{call.lineno} {fn.name} abre un parámetro libre")

    def test_the_worker_opens_only_through_safe_open(self):
        calls = [c for _fn, _l, c in raw_calls("modules/fsworker.py") if c in ("open", "os.open", "os.stat", "os.lstat")]
        self.assertEqual(calls, [])


@unittest.skipUnless(getattr(os, "O_PATH", 0) and os.path.exists("/proc/self/fdinfo"), "Linux (O_PATH, fdinfo)")
class SafeOpenTests(unittest.TestCase):
    """El montaje «que no es de fiar» se sustituye: cualquier descriptor cuya ruta real cae bajo `fuse`."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.fuse = os.path.join(self.tmp, "fuse")
        os.makedirs(os.path.join(self.fuse, "d"))
        with open(os.path.join(self.fuse, "d", "payload"), "w") as f:
            f.write("x")
        with open(os.path.join(self.tmp, "ok"), "w") as f:
            f.write("ok")
        self.touched = []

        def risky(fd, pid=None):
            real = os.readlink(f"/proc/self/fd/{fd}")
            self.touched.append(real)
            return real == self.fuse or real.startswith(self.fuse + "/")
        number = fusefence.mnt_id

        def mnt(fd, proc=None):       # el montaje de mentira tiene su propio número, como uno de verdad
            real = os.readlink(f"/proc/self/fd/{fd}")
            return -9 if real == self.fuse or real.startswith(self.fuse + "/") else number(fd, proc)
        for p in (mock.patch.object(fusefence, "fd_risky", side_effect=risky), mock.patch.object(fusefence, "mnt_id", mnt)):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_plain_file_opens(self):
        fd = fusefence.safe_open(os.path.join(self.tmp, "ok"))
        self.assertIsNotNone(fd)
        self.assertEqual(os.read(fd, 9), b"ok")
        os.close(fd)

    def test_symlink_into_the_mount_is_not_crossed(self):
        lnk = os.path.join(self.tmp, "evil")
        os.symlink(os.path.join(self.fuse, "d", "payload"), lnk)
        self.assertIsNone(fusefence.safe_open(lnk))
        self.assertIsNone(fusefence.safe_stat(lnk))
        # nunca se buscó un nombre DENTRO del montaje: se paró en su raíz
        self.assertFalse(any(t.startswith(self.fuse + "/") for t in self.touched), self.touched)

    def test_relative_symlink_and_dotdot(self):
        os.symlink("../fuse/d", os.path.join(self.tmp, "sub-link"))
        os.makedirs(os.path.join(self.tmp, "a"))
        self.assertIsNone(fusefence.safe_open(os.path.join(self.tmp, "a", "..", "sub-link", "payload")))

    def test_a_mount_already_looked_at_is_not_asked_again(self):
        """Lo que sigue en el montaje de la raíz o en el de su carpeta no se vuelve a mirar; lo que cruza a otro, sí."""
        os.makedirs(os.path.join(self.tmp, "a", "b", "c"))
        got = fusefence.resolve(self.tmp, "a/b/c")
        os.close(got[0])
        self.assertEqual(self.touched, [self.tmp])
        del self.touched[:]
        real, sub = fusefence.mnt_id, os.path.join(self.tmp, "a", "b")

        def mnt(fd, proc=None):
            at = os.readlink(f"/proc/self/fd/{fd}")
            return -7 if at == sub or at.startswith(sub + "/") else real(fd)
        with mock.patch.object(fusefence, "mnt_id", mnt):
            os.close(fusefence.resolve(self.tmp, "a/b/c")[0])
            self.assertEqual(self.touched, [self.tmp, sub])
            del self.touched[:]
            os.close(fusefence.resolve(self.tmp, "a/b/c/../../../ok")[0])
            self.assertEqual(self.touched, [self.tmp, sub])       # de vuelta al de la raíz, que sigue abierta
        with mock.patch.object(fusefence, "mnt_id", lambda fd, proc=None: None):
            del self.touched[:]
            os.close(fusefence.resolve(self.tmp, "a/b")[0])
            self.assertEqual(self.touched, [self.tmp, os.path.join(self.tmp, "a"), sub])     # sin número, cada tramo

    def test_magic_link_into_the_mount_is_not_reopened(self):
        pfd = os.open(os.path.join(self.fuse, "d", "payload"), os.O_PATH)
        try:
            self.assertIsNone(fusefence.safe_open(f"/proc/self/fd/{pfd}"))
            self.assertIsNone(fusefence.safe_open(f"/proc/{os.getpid()}/fd/{pfd}"))
        finally:
            os.close(pfd)

    def test_is_it_one_of_these_files(self):
        ok, payload = os.path.join(self.tmp, "ok"), os.path.join(self.fuse, "d", "payload")
        ids = {(st.st_dev, st.st_ino) for st in map(os.stat, (ok, payload))}
        self.assertTrue(fusefence.is_one_of(ok, ids))
        self.assertFalse(fusefence.is_one_of(self.tmp, ids))
        # el montaje de mentira no sale en la tabla: tramo a tramo, como un montaje que no es de fiar
        with mock.patch.object(fusefence, "_direct", lambda *a: fusefence._SLOW):
            self.assertFalse(fusefence.is_one_of(payload, ids))
        for path, want in ((ok, True), (payload, False)):
            pfd = os.open(path, os.O_PATH)
            self.addCleanup(os.close, pfd)
            for who in ("self", os.getpid()):
                self.assertIs(fusefence.is_one_of(f"/proc/{who}/fd/{pfd}", ids), want, path)

    def test_symlink_loop_and_no_follow(self):
        a, b = os.path.join(self.tmp, "la"), os.path.join(self.tmp, "lb")
        os.symlink(b, a)
        os.symlink(a, b)
        self.assertIsNone(fusefence.safe_open(a))
        os.symlink(os.path.join(self.tmp, "ok"), os.path.join(self.tmp, "lok"))
        self.assertIsNone(fusefence.safe_open(os.path.join(self.tmp, "lok"), follow=False))
        fd = fusefence.safe_open(os.path.join(self.tmp, "lok"))
        self.assertIsNotNone(fd)
        os.close(fd)

    def test_devices_are_never_opened_for_reading(self):
        self.assertIsNone(fusefence.safe_open("/dev/null"))

    def test_inside_another_root_links_and_dotdot_stay_there(self):
        """/proc/<pid>/root/…: como lo ve ese proceso; un enlace absoluto o un «..» no salen a la raíz del host."""
        r = os.path.join(self.tmp, "r")
        os.makedirs(os.path.join(r, "usr", "bin"))
        for name, text in (("usr/bin/tool", "inner"), ("ok", "inner ok")):
            with open(os.path.join(r, name), "w", newline="\n") as f:
                f.write(text)
        os.symlink("/usr/bin", os.path.join(r, "bin"))
        os.symlink("../../../../../ok", os.path.join(r, "usr", "up"))
        os.symlink(self.fuse, os.path.join(r, "out"))
        os.symlink("/usr/bin/../../../ok", os.path.join(r, "usr", "bin", "far"))

        def read(rest):
            with mock.patch.object(fusefence, "_inside", lambda path: (r, os.getpid(), rest)):
                with fusefence.proc_open("/proc/7/root/" + rest) as f:
                    return f.read()
        self.assertEqual([read(x) for x in ("bin/tool", "usr/up", "bin/far", "../../ok", "usr/../../ok")],
                         [b"inner"] + [b"inner ok"] * 4)
        with self.assertRaises(FileNotFoundError):
            read("out/d/payload")     # ese destino es del host: en su raíz no existe
        me = f"/proc/{os.getpid()}/root"
        self.assertEqual(fusefence.proc_stat(me + os.path.join(self.tmp, "ok")).st_ino,
                         os.stat(os.path.join(self.tmp, "ok")).st_ino)
        self.assertEqual(fusefence.proc_stat(me).st_ino, os.stat("/").st_ino)
        self.assertTrue(safepath.gone_as(me, self.tmp + "/none"))
        self.assertFalse(safepath.gone_as(me, self.fuse + "/d/none"))        # no se le pregunta: no se sabe
        with self.assertRaises(PermissionError):
            fusefence.proc_stat(me + self.fuse + "/d/payload")

    def test_callers_through_the_worker_answer_unknown(self):
        from arx.modules import admins, sandbox
        lnk = os.path.join(self.tmp, "evil")
        os.symlink(os.path.join(self.fuse, "d", "payload"), lnk)
        with mock.patch.object(fsworker, "INPROC", True):
            self.assertIsNone(fsworker.stat(lnk))
            self.assertIsNone(fsworker.file_hash(lnk))
            self.assertEqual(sandbox.analyze(lnk).get("verdict"), "unknown")
            self.assertTrue(admins._others_can_write(lnk))   # no se puede probar que no: cuenta como reescribible


class OfAnotherProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_root_of_another_process_is_told_apart(self):
        for path, want in (("/proc/12/root/usr/bin/x", ("/proc/12/root", 12, "usr/bin/x")),
                           ("/proc/12/root/root/x", ("/proc/12/root", 12, "root/x")),
                           ("/proc/self/root/x", None), ("/proc/12/root", None), ("/proc/12/cwd/root/x", None),
                           ("/proc/12", None),
                           ("/srv/12/root/x", None)):
            self.assertEqual(fusefence._inside(path), want, path)

    def test_like_stat_and_open_with_the_same_errors(self):
        path = os.path.join(self.tmp, "x")
        with open(path, "wb") as f:
            f.write(b"abc")
        self.assertEqual(fusefence.proc_stat(path).st_ino, os.stat(path).st_ino)
        self.assertEqual(fusefence.proc_stat(self.tmp + "/").st_ino, os.stat(self.tmp).st_ino)
        with fusefence.proc_open(path) as f:
            self.assertEqual((f.read(2), f.read()), (b"ab", b"c"))
        for call in (fusefence.proc_stat, fusefence.proc_open):
            with self.assertRaises(FileNotFoundError) as e:
                call(path + "-no")
            self.assertEqual(e.exception.filename, path + "-no")
            for why in ("risky", "error", "guarded"):     # existe, o no se sabe: nunca «no está»
                with mock.patch.object(fusefence, "safe_open", lambda *a, **k: fusefence._no(why)), \
                        mock.patch.object(fusefence, "safe_stat", lambda *a, **k: fusefence._no(why)), \
                        self.assertRaises(PermissionError):
                    call(path)

    def test_the_mount_of_a_container_does_not_reread_the_whole_table(self):
        """El montaje de un descriptor en otro espacio de montajes sale de la tabla de ese proceso, sin releer la de
        Arx; el de uno recién hecho en el de Arx, de la suya."""
        line = "{} 1 0:{} / {} rw - {} src rw\n"
        for pid, ns, table in (("self", "a", line.format(21, 5, "/", "ext4")),
                               ("7", "b", line.format(900, 5, "/no", "ext4") + line.format(9, 5, "/", "ext4")
                                + line.format(90, 6, "/m", "fuse.x")),
                               ("8", "a", line.format(21, 5, "/", "ext4") + line.format(33, 7, "/new", "tmpfs"))):
            os.makedirs(os.path.join(self.tmp, pid, "ns"))
            os.makedirs(os.path.join(self.tmp, pid, "fdinfo"))
            os.symlink(f"mnt:[{ns}]", os.path.join(self.tmp, pid, "ns", "mnt"))
            with open(os.path.join(self.tmp, pid, "mountinfo"), "w", newline="\n") as f:
                f.write(table)
        for fd, mnt in ((3, 21), (4, 90), (5, 33), (6, 9), (7, 99)):
            with open(os.path.join(self.tmp, "self", "fdinfo", str(fd)), "w", newline="\n") as f:
                f.write(f"pos:\t0\nflags:\t0\nmnt_id:\t{mnt}\n")
        again = []
        with mock.patch.object(fusefence, "PROC", self.tmp), \
                mock.patch.object(fusefence, "invalidate", lambda: again.append(1)):
            fusefence._cache["now"] = {**fusefence._cache["now"], "at": None}
            self.addCleanup(fusefence.invalidate)
            got = {(fd, pid): fusefence.mount_of_fd(fd, pid) for fd, pid in ((3, 7), (4, 7), (6, 7))}
            self.assertEqual(again, [])
            self.assertEqual([(m["point"], m.get("foreign_ns")) for m in got.values()],
                             [("/", None), ("/m", True), ("/", True)])
            self.assertTrue(fusefence.fd_risky(4, 7))      # un FUSE de otro espacio de montajes no es de fiar
            self.assertFalse(fusefence.fd_risky(6, 7))
            self.assertIsNone(fusefence.mount_of_fd(7, 7))
            self.assertTrue(fusefence.fd_risky(7, 7))      # en ninguna tabla: no se puede probar que sí
            again.clear()
            self.assertEqual(fusefence.mount_of_fd(5, 8)["point"], "/new")     # mismo espacio: primero la de Arx
            self.assertEqual(again, [1])


FAKE = textwrap.dedent("""
    import json, sys, time
    out = sys.stdout.buffer
    for line in sys.stdin.buffer:
        req = json.loads(line)
        out.write(b"A " + req["path"].encode() + b"\\n")
        local = "local" in req["path"]
        out.write(b"M " + json.dumps({"id": 778 if local else 777, "dev": 4242, "point": "/srv/rootfuse",
                                      "fstype": "ext4" if local else "fuse.x"}).encode() + b"\\n")
        out.flush()
        if "beat" in req["path"]:   # lento pero vivo: latidos durante 1,6 s y después contesta
            for _ in range(8):
                time.sleep(0.2)
                out.write(b"H \\n")
                out.flush()
        elif "hang" in req["path"]:
            time.sleep(3600)
        if req.get("hung"):
            req["path"] = req["path"] + "|hung=" + json.dumps(req["hung"])
        body = json.dumps({"meta": {"ok": req["path"]}, "len": 0}).encode()
        out.write(b"R " + len(body).to_bytes(4, "big") + body)
        out.flush()
""")


class WorkerDeadlineTests(unittest.TestCase):
    def setUp(self):
        import subprocess
        self.spawned = []

        def spawn():
            p = subprocess.Popen([sys.executable, "-c", FAKE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 bufsize=0)
            self.spawned.append(p)
            return p
        self.noted = []
        for p in (mock.patch.object(fsworker, "_spawn", side_effect=spawn),
                  mock.patch.object(fsworker, "_idle", []),
                  mock.patch.object(sys, "platform", "linux"),
                  mock.patch.object(fusefence, "mount_by_id",
                                    side_effect=lambda i: {"id": i, "dev": 4242, "point": "/srv/rootfuse",
                                                           "fstype": "fuse.x" if i == 777 else "ext4", "opts": "",
                                                           "super": "user_id=0"} if i in (777, 778) else None),
                  mock.patch.object(fusefence, "risky", side_effect=lambda p: {"point": "/hung"}
                                    if str(p).startswith("/hung/") else None),
                  mock.patch.object(fusefence, "note_hung", side_effect=lambda pt, **kw: self.noted.append((pt, kw))),
                  mock.patch.object(fsworker, "_note", side_effect=lambda at, m: self.noted.append(("note", at)))):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for p in self.spawned:
            if p.poll() is None:
                p.kill()
            p.wait(5)
            for f in (p.stdin, p.stdout):
                try:
                    f.close()
                except (OSError, ValueError):
                    pass

    def test_an_answer_reuses_the_worker(self):
        self.assertEqual(fsworker.call({"op": "stat", "path": "/a"}), ({"ok": "/a"}, b""))
        self.assertEqual(fsworker.call({"op": "stat", "path": "/b"}), ({"ok": "/b"}, b""))
        self.assertEqual(len(self.spawned), 1)

    def test_a_silent_worker_is_discarded_and_its_mount_is_fenced_by_mnt_id(self):
        t0 = time.monotonic()
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/home/u/link-to/hang"}, deadline_s=0.5))
        self.assertLess(time.monotonic() - t0, 3)
        # el montaje es el que dijo el trabajador (por su mnt_id), no el del texto de la ruta (/home)
        self.assertEqual(self.noted[0], ("/srv/rootfuse", {"dev": 4242}))
        self.assertEqual(self.noted[1], ("note", "/home/u/link-to/hang"))
        self.spawned[0].wait(5)   # se mató
        self.assertEqual(fsworker.call({"op": "stat", "path": "/c"}), ({"ok": "/c"}, b""))
        self.assertEqual(len(self.spawned), 2)

    def test_n1_slow_but_alive_is_not_hung(self):
        """Revisión ronda 2 (N1): los latidos renuevan el plazo; solo se tira lo que deja de darlos."""
        t0 = time.monotonic()
        meta, _ = fsworker.call({"op": "hash", "path": "/data/beat"}, deadline_s=0.5)
        self.assertTrue(meta["ok"].startswith("/data/beat"))
        self.assertGreater(time.monotonic() - t0, 1.2)
        self.assertEqual(self.noted, [])

    def test_n1_a_local_filesystem_is_never_marked(self):
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/tmp/local-hang"}, deadline_s=0.5))
        self.assertEqual(self.noted, [], "un disco local (o un disperso enorme en /tmp) nunca deja /tmp fuera")

    def test_n7_nothing_is_sent_to_a_hung_mount_and_the_worker_knows_the_hung_ones(self):
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/hung/x"}))
        self.assertEqual(self.spawned, [], "ni se lanzó un trabajador")
        with mock.patch.object(fusefence, "hung_list", return_value=[["/srv/nfs", 77, 10.0]]):
            meta, _ = fsworker.call({"op": "stat", "path": "/data/x"})
        self.assertIn('"/srv/nfs"', meta["ok"])

    def test_other_threads_do_not_wait_behind_a_silent_worker(self):
        hung = threading.Thread(target=lambda: fsworker.call({"op": "stat", "path": "/hang"}, deadline_s=3))
        hung.start()
        time.sleep(0.3)
        t0 = time.monotonic()
        self.assertEqual(fsworker.call({"op": "stat", "path": "/d"}), ({"ok": "/d"}, b""))
        self.assertLess(time.monotonic() - t0, 1.5)
        hung.join(5)


class WorkerProtocolTests(unittest.TestCase):
    """El trabajador de verdad (otro proceso), sobre un fichero normal."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.f = os.path.join(self.tmp, "f")
        with open(self.f, "wb") as f:
            f.write(b"\x7fELF" + b"a" * 5000 + b"END")
        env = mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"})
        env.start()
        self.addCleanup(env.stop)
        idle = mock.patch.object(fsworker, "_idle", [])
        idle.start()
        self.addCleanup(idle.stop)

    def tearDown(self):
        for p in fsworker._idle:
            p.kill()
            p.wait(5)
            p.stdin.close()
            p.stdout.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stat_hash_sample_read(self):
        import hashlib
        st = fsworker.stat(self.f)
        self.assertEqual(st["size"], 5007)
        with open(self.f, "rb") as f:
            data = f.read()
        self.assertEqual(fsworker.file_hash(self.f)["hex"], hashlib.sha256(data).hexdigest())
        self.assertTrue(fsworker.file_hash(self.f, limit=10)["too_big"])
        meta, raw = fsworker.sample(self.f, 4, 3)
        self.assertEqual(raw, b"\x7fELFEND")
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())
        meta, raw = fsworker.read(self.f, 4)
        self.assertEqual(raw, b"\x7fELF")
        self.assertIsNone(fsworker.stat(self.f + ".nope"))
        big = os.path.join(self.tmp, "sparse")   # revisión ronda 2 (N1): 200 GiB dispersos, al momento y sin huella
        with open(big, "wb") as fh:
            fh.write(b"\x7fELF" + b"\0" * 60)
            fh.truncate(200 << 30)
            fh.seek((200 << 30) - 3)
            fh.write(b"END")
        t0 = time.monotonic()
        meta, raw = fsworker.sample(big, 64, 3)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIsNone(meta["sha256"])
        self.assertEqual(meta["size"], 200 << 30)
        self.assertTrue(raw.endswith(b"END"))
        self.assertTrue(fsworker.file_hash(big)["too_big"])
        chain = fsworker.chain(self.f)
        self.assertIn("/", [e[0] for e in chain])
        self.assertIn(os.path.realpath(self.tmp), [e[0] for e in chain])   # también la ruta real
        self.assertEqual(json.loads(json.dumps(chain))[0][1]["size"], 5007)


if __name__ == "__main__":
    unittest.main()
