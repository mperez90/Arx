"""Los programas y mapas BPF del guardián se crean dentro de selfprotect.creating_bpf, para que el gate los cuente como de
Arx desde el principio (0.1.2). Se lee del código: toda creación va dentro, o está en una de estas listas cerradas, cada una
con lo que la hace valer, que también se comprueba:

  · LAS LLAMADAS: las que piden al núcleo un objeto; cuenta el sitio donde se usan;
  · DEL GATE: las clases que solo construye el gate (o el relevo de una actualización);
  · LA ENVUELVE QUIEN LLAMA: todas sus llamadas están dentro."""
import ast
import contextlib
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src", "arx")
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import bpflsm, kshield, piprun, selfprotect, webopen  # noqa: E402

CALLS = {("modules/bpflsm.py", "map_create"), ("modules/bpflsm.py", "prog_load"), ("modules/bpflsm.py", "_prog_load"),
         ("modules/bpflsm.py", "_prog_try"), ("modules/bpflsm.py", "btf_load"),
         ("modules/bpflsm.py", "sec_map_create"),      # los árboles: un mapa del conjunto, con su tipo
         ("modules/bpflsm.py", "attach"), ("modules/bpflsm.py", "inode_storage_create"),
         ("modules/kshield.py", "_raw_load"), ("modules/kshield.py", "_raw_attach"), ("modules/ownmark.py", "_link"),
         ("modules/sysctlguard.py", "load"), ("modules/sysctlguard.py", "attach")}
ONLY_OF_ITS_MODULE = {"attach", "_link", "load"}     # nombres de muchos: cuentan solo si se sabe de qué módulo son
OF_THE_GATE = {
    ("modules/bpflsm.py", "Enforcer"), ("modules/bpflsm.py", "SelfGuard"), ("modules/bpflsm.py", "SecretGuard"),
    ("modules/bindtrace.py", "BindTrace"), ("modules/execscript.py", "Scripts"), ("modules/execscript.py", "Kept"),
    ("modules/unithome.py", "Homes"), ("modules/kbrake.py", "Brake"), ("modules/kept.py", "Book"),
    ("modules/kept.py", "open_book"),            # lo llama gate._open_kept, antes de cargar nada
    ("modules/kguard.py", "SessionMaps"), ("modules/kguard.py", "KernelCover"), ("modules/kshield.py", "ValuableBrake"),
    ("modules/kshield.py", "Lineage"), ("modules/kshield.py", "ShieldMaps"), ("modules/modguard.py", "ModGuard"),
    ("modules/readerlog.py", "ReaderLog"), ("modules/selfprotect.py", "Keeper"), ("modules/gate.py", "Gate"),
    ("modules/sysctlguard.py", "SysctlGuard"), ("modules/sealedcopy.py", "Answers"),
    ("modules/dnsasked.py", "Asked"), ("modules/procguard.py", "ProcGuard"),
    ("modules/unitprogs.py", "Programs"), ("modules/resumeguard.py", "Still"), ("modules/rushguard.py", "Burst"),
    ("modules/custodybook.py", "Book"),
}
ONLY_INHERITED = {("modules/execscript.py", "Kept")}  # la base de Scripts y de Homes: nadie la construye
NOT_BUILDING = {"selfprotect.Keeper._mine"}          # se le pregunta a la clase, sin construirla
WHERE_THE_GATE_STARTS = {"modules/gate.py", "modules/gaterelay.py"}
BY_THE_CALLER = {("modules/ownmark.py", "start"), ("modules/ownmark.py", "Grants"), ("modules/smbprobe.py", "_attach"),
                 ("modules/bpflsm.py", "set_shape_why"),         # pinroot: selfprotect._set_shape_why, dentro
                 ("modules/bpflsm.py", "_known_programs"),
                 ("modules/smbprobe.py", "_hook_ptrace"), ("modules/smbprobe.py", "_hook_task_free"),
                 ("modules/sysctlguard.py", "new_value_number"),  # prime y _open_to_all, dentro
                 ("modules/sysctlguard.py", "prime"),            # de SecretGuard, al crear el conjunto o arreglarlo
                 ("modules/bpflsm.py", "Cg2Watch"), ("modules/bpfring.py", "Ring"), ("modules/bpfring.py", "urgent"),
                 *(("modules/origin.py", n) for n in ("_raw", "_iter_link", "_load_exec", "_load_fork", "_load_files",
                                                      "_load_closed", "_fentry_resets", "_kprobe_resets", "_load_listen",
                                                      "_listen_ring"))}
THROUGH = {("modules/sysctlguard.py", "prime"),
           ("modules/ownmark.py", "start"), ("modules/bpfring.py", "urgent"),     # no crean ellas: lo que llaman
           ("modules/origin.py", "_load_listen"), ("modules/origin.py", "_listen_ring"),
           ("modules/tpmlock.py", "_leave_read")}
# las órdenes de bpf(2) que no crean nada; cualquier otra cuenta como creación
LOOKING = {"BPF_MAP_LOOKUP_ELEM", "BPF_MAP_UPDATE_ELEM", "BPF_MAP_DELETE_ELEM", "BPF_MAP_GET_NEXT_KEY", "BPF_MAP_FREEZE",
           "BPF_OBJ_PIN", "BPF_OBJ_GET", "BPF_OBJ_GET_INFO_BY_FD", "BPF_PROG_GET_NEXT_ID", "BPF_PROG_GET_FD_BY_ID",
           "BPF_MAP_GET_FD_BY_ID", "BPF_LINK_GET_FD_BY_ID", "BPF_PROG_QUERY", "BPF_TASK_FD_QUERY",
           "BPF_LINK_GET_NEXT_ID", "BPF_ITER_CREATE", "BPF_MAP_LOOKUP_AND_DELETE_ELEM", "BPF_PROG_DETACH", "BPF_LINK_DETACH",
           "EXIT_CMD"}                 # la contesta el conjunto (sec_claim_program), no el núcleo
SYSCALLS = {"_sys", "_bpf", "_elem"}
# quien conoce el número de bpf(2): por aquí pasa toda petición al núcleo
NUMBER = {("modules/bpflsm.py", ""), ("modules/bpflsm.py", "_sys"), ("modules/bpflsm.py", "next_id"),
          ("modules/bpflsm.py", "available"),
          ("modules/hookmode.py", "_look"),       # ¿se conoce su número en esta arquitectura?
          ("modules/rootcheck.py", ""), ("modules/rootcheck.py", "_bpf"),
          ("modules/uprobes.py", "_bpf"), ("modules/selfprotect.py", "probe_outsider")}
# Lo de la unidad temprana del TPM: corre una vez por arranque, antes que cualquier gate; no hay a quién presentarse.
BEFORE_THE_GATE = {("modules/tpmlock.py", "_guard"), ("modules/tpmlock.py", "sysctl_guard"),
                   ("modules/tpmlock.py", "leave"), ("modules/tpmlock.py", "_leave_read")}
EARLY_UNIT = ("modules/tpmlock.py", "run_unit")
# lo que el gate deja con las mismas funciones para el que le sigue en un reinicio suave
LEFT_BY_THE_GATE = ("modules/selfprotect.py", ("Keeper", "_half_to_next"))


def sources():
    for folder, _dirs, files in sorted(os.walk(SRC)):
        for name in sorted(files):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8", newline="\n") as f:
                    yield os.path.relpath(path, SRC).replace(os.sep, "/"), f.read()


class Module:
    """Cada llamada de un fichero: [(dónde, a qué, su primer argumento, ¿dentro de creating_bpf?)]. `a qué` es (fichero,
    nombre) si se sabe de qué módulo de Arx es, y (None, nombre) si no."""

    def __init__(self, rel, text):
        self.rel, tree = rel, ast.parse(text)
        self.known: dict = {}
        self.own = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("arx"):
                base = (n.module + ".").removeprefix("arx.").replace(".", "/")
                for a in n.names:
                    self.known[a.asname or a.name] = (base + a.name + ".py", (base[:-1] + ".py", a.name))
        self.calls: list = []
        self.numbers: set = set()
        self._walk(tree, (), False)

    def _what(self, f):
        names = []
        while isinstance(f, ast.Attribute):
            names.append(f.attr)
            f = f.value
        if not isinstance(f, ast.Name):
            return [(None, names[0])] if names else []
        names.append(f.id)
        names.reverse()
        if names[0] in self.known:
            mod, single = self.known[names[0]]
            return [(mod, names[1]), (None, names[-1])] if len(names) > 1 else [single]
        if names[0] in self.own:
            return [(self.rel, names[0])]
        return [(None, names[-1])]

    def _walk(self, node, at, inside):
        for c in ast.iter_child_nodes(node):
            where, now = at, inside
            if isinstance(c, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
                where, now = (*at, c.name), False           # lo de dentro corre cuando se llame, no aquí
            if isinstance(c, ast.With) and any(isinstance(i.context_expr, ast.Call) and
                                               selfprotect_call(i.context_expr) for i in c.items):
                now = True
            if isinstance(c, ast.Call) and ast.unparse(c.func) not in NOT_BUILDING:
                first = ast.unparse(c.args[0]).split(".")[-1] if c.args else ""
                self.calls += [(where, what, first, inside) for what in self._what(c.func)]
            if "SYS_BPF" in (getattr(c, "id", ""), getattr(c, "attr", "")):
                self.numbers.add((self.rel, where[0] if where else ""))
            self._walk(c, where, now)


def selfprotect_call(call):
    return ast.unparse(call.func) in ("selfprotect.creating_bpf", "creating_bpf")


def creates(what, first):
    """¿Esa llamada crea algo en el núcleo?"""
    if what[1] in SYSCALLS:
        return bool(first) and first not in LOOKING
    # por el nombre, venga de donde venga, salvo los que son de muchos
    return what in CALLS or what[1] in {n for _m, n in CALLS} - ONLY_OF_ITS_MODULE


def outside(modules):
    """[(fichero, función)] que crean fuera de creating_bpf y no están en ninguna lista."""
    out = set()
    for m in modules:
        for where, what, first, inside in m.calls:
            top = (m.rel, where[0] if where else "")
            if creates(what, first) and not inside and top not in CALLS | OF_THE_GATE | BY_THE_CALLER | BEFORE_THE_GATE and \
                    not (top == ("modules/bpflsm.py", "_elem") and first == "cmd"):
                out.add((m.rel, ".".join(where)))
    return out


class WhereItIsCreated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules = [Module(rel, text) for rel, text in sources()]

    def test_all_of_it_inside_or_in_a_list(self):
        self.assertEqual(outside(self.modules), set())

    def test_the_lists_have_nothing_left_over(self):
        makers = {(m.rel, where[0] if where else "") for m in self.modules for where, what, first, _in in m.calls
                  if creates(what, first)}
        built = {what for m in self.modules for _w, what, _f, _i in m.calls}
        self.assertEqual((CALLS | BY_THE_CALLER | BEFORE_THE_GATE) - makers - THROUGH, set())
        self.assertEqual(OF_THE_GATE - built, ONLY_INHERITED)
        from arx.modules import execscript, unithome
        self.assertEqual({c.__name__ for c in execscript.Kept.__subclasses__()},
                         {execscript.Scripts.__name__, unithome.Homes.__name__})
        self.assertEqual({n for m in self.modules for n in m.numbers}, NUMBER)

    def test_those_of_the_gate_are_built_by_the_gate(self):
        for m in self.modules:
            for where, what, _first, _inside in m.calls:
                if what in OF_THE_GATE and m.rel not in WHERE_THE_GATE_STARTS:
                    self.assertIn((m.rel, where[0] if where else ""), OF_THE_GATE, (m.rel, where, what))

    def test_those_wrapped_by_the_caller(self):
        for target in sorted(BY_THE_CALLER):
            calls = [((m.rel, where[0] if where else ""), inside) for m in self.modules
                     for where, what, _first, inside in m.calls if what == target]
            self.assertTrue(calls, target)
            for top, inside in calls:
                self.assertTrue(inside or top in BY_THE_CALLER | OF_THE_GATE, (target, top))

    def test_those_of_the_early_unit_are_built_only_by_it(self):
        left = []
        for m in self.modules:
            for where, what, _first, _inside in m.calls:
                if what in BEFORE_THE_GATE:
                    if (m.rel, tuple(where)) == LEFT_BY_THE_GATE:
                        left.append(what[1])
                        continue
                    self.assertIn((m.rel, where[0] if where else ""), BEFORE_THE_GATE | {EARLY_UNIT}, (m.rel, where, what))
        self.assertEqual(sorted(left), ["leave", "sysctl_guard"])


class HowItIsRead(unittest.TestCase):
    def seen(self, body, rel="modules/other.py", head="from arx.modules import bpflsm as b, kshield, selfprotect\n"):
        return outside([Module(rel, head + body)])

    def test_inside_and_outside(self):
        one = "def start():\n    with selfprotect.creating_bpf():\n        fd = {}\n    return fd\n"
        for call in ("b.map_create(4, 4, 1, b'x')", "b.prog_load(code, 0)[0]", "b.attach(3)", "kshield._raw_load(c, b'x')",
                     "kshield._raw_attach(3, 'tp')", "b._sys(b.BPF_MAP_CREATE, a)", "b._sys(BPF_BTF_LOAD, a)", "b._sys(5, a)"):
            self.assertEqual(self.seen(one.format(call)), set(), call)
            self.assertEqual(self.seen(f"def start():\n    return {call}\n"), {("modules/other.py", "start")}, call)
            self.assertEqual(self.seen(f"X = {call}\n"), {("modules/other.py", "")}, call)
        self.assertEqual(self.seen("def look():\n    return b._sys(b.BPF_OBJ_GET, a), thing.attach(3), _sys()\n"), set())

    def test_what_runs_later_is_not_inside(self):
        later = "def start():\n    with selfprotect.creating_bpf():\n        def later():\n            b.map_create(4, 4, 1, b'x')\n"
        self.assertEqual(self.seen(later), {("modules/other.py", "start.later")})
        other = "def start():\n    with lock():\n        b.map_create(4, 4, 1, b'x')\n"
        self.assertEqual(self.seen(other), {("modules/other.py", "start")})

    def test_a_name_brought_from_its_module(self):
        head = "from arx.modules.bpflsm import attach as hook, map_create\n"
        for call in ("hook(3)", "map_create(4, 4, 1, b'x')"):
            self.assertEqual(self.seen(f"def start():\n    {call}\n", head=head), {("modules/other.py", "start")}, call)


class WhatTheGuardianLoads(unittest.TestCase):
    """Los dos que carga al empezar: todo, entre que lo dice al gate y que termina."""

    def order(self, module):
        log = []

        @contextlib.contextmanager
        def creating():
            log.append("[")
            try:
                yield True
            finally:
                log.append("]")

        def step(name, out):
            return lambda *a, **k: log.append(name) or out
        with mock.patch.object(selfprotect, "creating_bpf", creating), mock.patch.object(module.sys, "platform", "linux"), \
                mock.patch.object(module, "offsets", lambda: {"func": 9}), mock.patch.object(module, "program", lambda *a: b""), \
                mock.patch.object(bpflsm, "map_create", step("map", 21)), \
                mock.patch.object(bpflsm, "prog_load", step("prog", (22, ""))), \
                mock.patch.object(bpflsm, "attach", step("link", 23)), \
                mock.patch.object(kshield, "_raw_load", step("prog", 22)), \
                mock.patch.object(kshield, "_raw_attach", step("link", 23)), \
                mock.patch.object(module.os, "close", lambda fd: None):
            self.assertTrue(module.start())
            self.assertTrue(module.start())                     # ya está: no vuelve a decirlo
        return log

    def test_the_arguments_of_a_python(self):
        piprun.reset()
        self.addCleanup(piprun._kernel.update, fds={}, mode=None, why=None, tries=0)
        self.assertEqual(self.order(piprun), ["[", "map", "prog", "link", "]"])

    def test_who_opens_a_web_log(self):
        with mock.patch.dict(webopen._state, {"mode": None}):
            self.assertEqual(self.order(webopen), ["[", "map", "map", "map", "prog", "link", "]"])


if __name__ == "__main__":
    unittest.main()
