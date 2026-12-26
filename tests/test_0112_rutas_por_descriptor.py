"""Una ruta que puede cambiar otro se mira y se usa por el mismo descriptor (0.1.2). Tres reglas, leídas del código:

  · lo que hay dentro de la raíz de un proceso (/proc/<pid>/root/…) se abre con safepath (open_in_root, stat_as): sus
    enlaces se resuelven en su raíz y no en la de Arx;
  · lo que se sabe de una ruta (su paquete, si sigue como se instaló) solo se dice de un proceso después de ver que corre
    ese fichero (exeid);
  · en un directorio de una cuenta, crear, mover y borrar van con el descriptor del directorio (safepath, dir_fd).

Lo que no las sigue está en una lista cerrada, cada uno con su porqué."""
import ast
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src", "arx")

ROOT = re.compile(r"(?:/proc|\{[^{}]*proc[^{}]*\})/\{[^{}]*\}/root(?![\w])", re.I)
ONLY = re.compile(r"f'(?:/proc|\{[^{}]*\})/\{[^{}]*\}/root/?'")         # la propia raíz, no algo de dentro
EXE = re.compile(r"\}/exe\b|/self/exe\b|\b_?exe(?:_of|_link|_path)?\(|\bexe\b|_exe\b|\bexe_")
LOOKS = {"os.stat", "os.listdir", "os.scandir", "os.open", "os.readlink", "os.walk", "os.access", "open", "os.path.realpath",
         "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.path.getmtime", "glob.glob",
         "os.statvfs", "os.getxattr", "Path"}
VERDICTS = {"verify_file", "package_of", "owner_of", "owner", "trusted_file", "intact"}
SEEN = {"exeid", "_same_file"}
CHANGES = {"os.unlink", "os.remove", "os.rename", "os.replace", "os.rmdir", "os.mkdir", "os.makedirs", "os.symlink", "os.link",
           "os.chmod", "os.chown", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.rmtree"}
# los que ponen o quitan algo en el directorio de una cuenta o de una web
IN_HOMES = ("modules/ransomcanary.py", "modules/canaryecho.py", "modules/ransomware.py", "modules/webroots.py",
            "modules/webrce.py", "modules/response/quarantine.py", "modules/response/actuators.py")

INSIDE: dict = {}
OF_A_PROCESS = {
    ("modules/guard.py", "_closed_listeners"): "el proceso ya cerró: no queda qué mirar",
    ("modules/kcover.py", "_executor_file"): "la ruta que apuntó el núcleo de uno que pudo ejecutar ya otra cosa; de quién es el "
                                             "proceso responde systemd (_opened_by_pid1)",
    ("modules/kshield.py", "engine_runtimes"): "mira ficheros de este servidor y guarda la clave de cada uno, no de un proceso",
    ("modules/kshield.py", "set_suid_pairs"): "la clave se calcula ahora del fichero de esa ruta, y el núcleo compara por ella",
    ("modules/landlock.py", "_package_legit"): "el programa que declara la unidad, no un proceso",
    ("modules/pkgtx.py", "tool"): "lo que apuntó auditd de un proceso que ya acabó",
    ("modules/procid.py", "_judge_pid"): "compara aquí mismo el inodo que corre con el de la ruta",
    ("modules/procid.py", "shared"): "si el nombre es de un programa que usan muchos: solo sirve para no actuar",
    ("modules/ransomware.py", "_git_ended"): "un git que ya acabó; al arrancar, observe_exec comprobó que era el fichero de "
                                             "esa ruta (exeid.SAME)",
    ("modules/vitals.py", "kubelet_package_file"): "una ruta; del proceso responde _real_kubelet",
}
CHANGED_BY_PATH = {
    ("modules/canaryecho.py", "_reset_for_clone"): "el estado de Arx",
    ("modules/response/quarantine.py", "_make_room"): "el almacén de la cuarentena, solo de root",
    ("modules/response/quarantine.py", "_keep"): "el almacén de la cuarentena, solo de root",
    ("modules/response/quarantine.py", "_overmount"): "/run/arx, solo de root",
    ("modules/response/quarantine.py", "forget_quarantined"): "el almacén de la cuarentena, solo de root",
    ("modules/response/quarantine.py", "restore_quarantined"): "el almacén de la cuarentena, solo de root",
    ("modules/response/quarantine.py", "_drop_empty_quarantine"): "el almacén de la cuarentena, solo de root",
}


def trees():
    for folder, _dirs, files in sorted(os.walk(SRC)):
        for name in sorted(files):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8", newline="\n") as f:
                    yield os.path.relpath(path, SRC), ast.parse(f.read())


def functions(tree):
    """Cada función de nivel superior o método, con todo lo que lleva dentro; y el módulo, con lo demás."""
    todo, rest = [tree], []
    while todo:
        for node in ast.iter_child_nodes(todo.pop()):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node.name, node
            elif isinstance(node, ast.ClassDef):
                todo.append(node)
            else:
                rest.append(node)
    yield "<módulo>", ast.Module(body=[n for n in rest if isinstance(n, ast.stmt)], type_ignores=[])


def name_of(call) -> str:
    return ast.unparse(call.func) if isinstance(call, ast.Call) else ""


def tainted(fn, pattern) -> set[str]:
    """Las variables de esa función que salen de una expresión que casa, y las que salen de ellas."""
    names, more = set(), True
    pairs = [(t, n.value) for n in ast.walk(fn) if isinstance(n, ast.Assign) for t in n.targets]
    pairs += [(n.target, n.value) for n in ast.walk(fn) if isinstance(n, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign)) and n.value]
    pairs += [(n.target, n.iter) for n in ast.walk(fn) if isinstance(n, (ast.For, ast.comprehension))]
    while more:
        more = False
        for target, value in pairs:
            if touches(value, pattern, names):
                new = {x.id for x in ast.walk(target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)} - names
                names, more = names | new, more or bool(new)
    return names


def touches(node, pattern, names) -> bool:
    return bool(pattern.search(ast.unparse(node))) or any(isinstance(x, ast.Name) and x.id in names for x in ast.walk(node))


def inside_a_root(tree):
    for where, fn in functions(tree):
        names = tainted(fn, ROOT)
        for c in ast.walk(fn):
            if isinstance(c, ast.Call) and name_of(c) in LOOKS and c.args and touches(c.args[0], ROOT, names) \
                    and not ONLY.fullmatch(ast.unparse(c.args[0])) and not any(
                    k.arg == "follow_symlinks" and ast.unparse(k.value) == "False" for k in c.keywords):
                yield where, c.lineno, ast.unparse(c)


def of_a_process(tree):
    for where, fn in functions(tree):
        if any(isinstance(x, (ast.Name, ast.Attribute)) and ast.unparse(x).split(".")[0] in SEEN for x in ast.walk(fn)):
            continue
        names = tainted(fn, EXE)
        for c in ast.walk(fn):
            if isinstance(c, ast.Call) and name_of(c).split(".")[-1] in VERDICTS and c.args and touches(c.args[0], EXE, names):
                yield where, c.lineno, ast.unparse(c)


def by_its_path(tree):
    for where, fn in functions(tree):
        for c in ast.walk(fn):
            if not isinstance(c, ast.Call) or any("dir_fd" in (k.arg or "") for k in c.keywords):
                continue
            what, text = name_of(c), ast.unparse(c)
            mode = next((ast.unparse(a) for a in [*c.args[1:2], *(k.value for k in c.keywords if k.arg == "mode")]), "")
            if what in CHANGES or (what == "os.open" and "O_CREAT" in text) or (what == "open" and re.search("[wax+]", mode)):
                yield where, c.lineno, text


class EveryPathByItsDescriptor(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.trees = dict(trees())

    def check(self, rule, allowed, only=None):
        found = [(rel, *got) for rel, tree in self.trees.items() if only is None or rel in only for got in rule(tree)]
        self.assertEqual([f"{rel}:{line} {where}: {text[:120]}" for rel, where, line, text in found if (rel, where) not in allowed],
                         [], rule.__name__)
        self.assertEqual(sorted(set(allowed) - {f[:2] for f in found}), [], "ya no hace falta en la lista")

    def test_what_is_inside_the_root_of_a_process(self):
        self.check(inside_a_root, INSIDE)

    def test_what_is_known_of_a_path_before_it_is_said_of_a_process(self):
        self.check(of_a_process, OF_A_PROCESS)

    def test_what_is_put_or_taken_away_in_a_home(self):
        self.assertEqual(sorted(set(IN_HOMES) - set(self.trees)), [])
        self.check(by_its_path, CHANGED_BY_PATH, IN_HOMES)

    def test_the_rules_see_what_they_are_for(self):
        def found(rule, body):
            return [got[2] for got in rule(ast.parse("def f(pid, proc, path, d):\n" + "".join(f"    {x}\n" for x in body)))]
        for body in (['return os.stat(f"{proc}/{pid}/root{path}")'], ['return open(f"/proc/{pid}/root/etc/passwd")'],
                     ['a = f"{proc}/{pid}/root" + path', 'return os.path.realpath(a)'],
                     ['a = f"/proc/{pid}/root"', 'b = os.path.join(a, path)', 'return os.listdir(b)'],
                     ['for x in [f"/proc/{pid}/root/{n}" for n in path]:', '    os.path.exists(x)']):
            self.assertEqual(len(found(inside_a_root, body)), 1, body)
        for body in (['return os.stat(f"{proc}/{pid}/root{path}", follow_symlinks=False)'], ['return os.stat(f"/proc/{pid}/root/")'],
                     ['return os.stat(f"{proc}/{pid}/exe")'], ['return safepath.stat_as(f"{proc}/{pid}/root", path)'],
                     ['return os.stat(f"/home/{pid}/root/x")']):
            self.assertEqual(found(inside_a_root, body), [], body)
        for body in (['exe = os.readlink(f"/proc/{pid}/exe")', 'return provenance.verify_file(exe)'],
                     ['a = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")', 'b = a', 'return package_of(b)'],
                     ['return procid.trusted_file(_exe(pid))'], ['return provenance.intact(ev["exe"], "p")'],
                     ['if (a := _exe_of(pid)):', '    return pkgdb.owner(a)']):
            self.assertEqual(len(found(of_a_process, body)), 1, body)
        for body in (['exe = os.readlink(f"/proc/{pid}/exe")', 'return not exeid.another(pid, exe) and package_of(exe)'],
                     ['return provenance.package_of(path)'], ['exe = _exe(pid)', 'return len(exe)'],
                     ['exe = _exe(pid)', 'return _same_file(exe, pid, proc) and package_of(exe)']):
            self.assertEqual(found(of_a_process, body), [], body)
        for body in (['os.unlink(os.path.join(d, "x"))'], ['os.open(path, os.O_CREAT | os.O_EXCL)'], ['open(path, "w")'],
                     ['open(path, mode="ab")'], ['os.replace(path, d)'], ['shutil.move(path, d)']):
            self.assertEqual(len(found(by_its_path, body)), 1, body)
        for body in (['os.unlink("x", dir_fd=d)'], ['os.open(path, os.O_RDONLY)'], ['open(path)'], ['open(path, "rb")'],
                     ['os.rename("a", "b", src_dir_fd=d, dst_dir_fd=d)'], ['safepath.unlink(path, expect=d)']):
            self.assertEqual(found(by_its_path, body), [], body)


if __name__ == "__main__":
    unittest.main()
