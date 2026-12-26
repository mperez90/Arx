"""Ninguna prueba deja cambiadas variables ARX_* de os.environ al acabar.

Varias pruebas ponían ARX_STATE_DIR, ARX_CONFIG_DIR u otras ARX_* en os.environ y no las devolvían: la prueba siguiente
del mismo proceso heredaba un directorio que la anterior ya había borrado (así fallaba T6 de lim_confianza_revision3
al correr su fichero solo, y bpf_alcance). Esta prueba recorre tests/ por AST y falla si aparece una escritura así
(os.environ["ARX_X"] = …, os.environ.update({"ARX_X": …}), os.environ.setdefault("ARX_X", …)) que nadie devuelve.

Quitar una (os.environ.pop, del) también cuenta como cambio. Se da por devuelta si:
  · va dentro de un `with mock.patch.dict(os.environ…)`;
  · en su función hay un addCleanup/addClassCleanup con el .stop de un patch.dict(os.environ…) de esa función, algo
    que nombra os.environ (os.environ.pop, .update, una lambda) o una función anidada que lo toca;
  · su clase define tearDown/tearDownClass (o el módulo tearDownModule) que toca os.environ, o para un patch.dict
    del módulo;
  · es ARX_LANG = "es" (la convención del idioma de las pruebas, antes de importar arx: vale lo mismo para todas).

Lo de siempre para aislar una prueba:
    env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d})
    env.start()
    self.addCleanup(env.stop)
Corre con:  python -m unittest discover -s tests
"""
import ast
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Lo que aún no cumple y otra rama arregla (dejar aquí el motivo; quitarlo cuando llegue)
EXCEPTIONS: dict[str, str] = {}
# El entorno por defecto de las pruebas de este proceso: lo pone a propósito al importarse (ver su docstring)
PROCESS_DEFAULT_FILE = "test_0000_entorno.py"


def _is_environ(node) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ" and isinstance(node.value, ast.Name) \
            and node.value.id == "os":
        return True
    return isinstance(node, ast.Constant) and node.value == "os.environ"


def _keys(node) -> list:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Dict):
        return [k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
    return []


def _arx(keys) -> list:
    return [k for k in keys if isinstance(k, str) and k.startswith("ARX_")]


def _loop_keys(node, parents) -> list:
    """Si la clave es la variable de un `for` que recorre una lista literal (for k, sub in (("ARX_X", "s"), …)), las
    ARX_* de esa lista."""
    if not isinstance(node, ast.Name):
        return []
    p = parents.get(node)
    while p is not None:
        if isinstance(p, ast.For):
            names = {n.id for n in ast.walk(p.target) if isinstance(n, ast.Name)}
            if node.id in names and isinstance(p.iter, (ast.Tuple, ast.List, ast.Set)):
                return sorted({c.value for c in ast.walk(p.iter) if isinstance(c, ast.Constant)
                               and isinstance(c.value, str) and c.value.startswith("ARX_")})
        if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            return []
        p = parents.get(p)
    return []


def _writes(tree):
    """(nodo, claves ARX_*) de cada escritura en os.environ."""
    parents = _parents(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            subs = []
            for t in node.targets:
                subs += t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t]
            keys = []
            for t in subs:
                if isinstance(t, ast.Subscript) and _is_environ(t.value):
                    keys += _arx(_keys(t.slice)) or _loop_keys(t.slice, parents)
            if keys:
                yield node, keys
        elif isinstance(node, ast.Delete):
            keys = []
            for t in node.targets:
                if isinstance(t, ast.Subscript) and _is_environ(t.value):
                    keys += _arx(_keys(t.slice)) or _loop_keys(t.slice, parents)
            if keys:
                yield node, keys
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_environ(node.func.value) \
                and node.func.attr in ("update", "setdefault", "pop"):
            keys = _arx(_keys(node.args[0]) if node.args else []) + _arx([kw.arg for kw in node.keywords])
            if node.func.attr == "pop" and not keys and node.args:
                keys = _loop_keys(node.args[0], parents)
            if keys:
                yield node, keys


def _is_patch_dict_environ(call) -> bool:
    """mock.patch.dict(os.environ, …) / patch.dict(os.environ) / mock.patch.dict("os.environ", …)."""
    if not isinstance(call, ast.Call) or not call.args:
        return False
    f = call.func
    name = ast.unparse(f)
    return name.endswith("patch.dict") and _is_environ(call.args[0])


def _touches_environ(node) -> bool:
    return any(_is_environ(n) for n in ast.walk(node))


def _parents(tree) -> dict:
    out = {}
    for p in ast.walk(tree):
        for c in ast.iter_child_nodes(p):
            out[c] = p
    return out


ALL = "*"
# Las que test_0000_entorno.py (o scripts/run_tests.py) ponen para todo el proceso: devolverlas es dejarlas como
# estaban, no quitarlas
PROCESS_DEFAULT = ("ARX_STATE_DIR", "ARX_CONFIG_DIR")


def _cleanup_keys(a, patchers, restorers) -> set:
    """Qué claves devuelve ese argumento de addCleanup: ALL (todo el entorno) o las que nombra."""
    if isinstance(a, ast.Attribute) and a.attr == "stop" and isinstance(a.value, ast.Name) and a.value.id in patchers:
        return {ALL}
    if isinstance(a, ast.Name) and a.id in restorers:
        return {ALL}
    if _is_patch_dict_environ(a):
        return {ALL}
    if isinstance(a, ast.Attribute) and _is_environ(a.value):
        return {ALL} if a.attr in ("update", "clear") else set()      # pop / __setitem__: la clave va aparte
    if isinstance(a, ast.Lambda) and _touches_environ(a):
        keys = {c.value for c in ast.walk(a) if isinstance(c, ast.Constant) and isinstance(c.value, str)
                and c.value.startswith("ARX_")}
        return keys or {ALL}
    return set()


def _restored_keys(fn) -> set:
    """Las claves que la función devuelve al acabar la prueba (ALL: todas): un addCleanup (o addClassCleanup) con el
    .stop de un patch.dict(os.environ…) de la función, os.environ.update/clear, una lambda o una función anidada que
    toca os.environ, o os.environ.pop / os.environ.__setitem__ con la clave."""
    patchers, restorers = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and _is_patch_dict_environ(n.value):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    patchers.add(t.id)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not fn and _touches_environ(n):
            restorers.add(n.name)
    out: set = set()
    for n in ast.walk(fn):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("addCleanup", "addClassCleanup", "enterContext", "enterClassContext")):
            continue
        if not n.args:
            continue
        first = n.args[0]
        out |= _cleanup_keys(first, patchers, restorers)
        if isinstance(first, ast.Attribute) and _is_environ(first.value) and first.attr in ("pop", "__setitem__") \
                and len(n.args) > 1:
            keys = set(_arx(_keys(n.args[1])))
            if first.attr == "pop":
                keys -= set(PROCESS_DEFAULT)    # tienen valor por defecto (test_0000_entorno): pop lo borraría
            out |= keys
    return out


def _restores_in(fn, keys) -> bool:
    got = _restored_keys(fn)
    return ALL in got or set(keys) <= got


def _is_lang_es(node, keys) -> bool:
    """La convención del idioma de las pruebas: ARX_LANG = "es" (o setdefault), vale lo mismo para todas."""
    if keys != ["ARX_LANG"]:
        return False
    if isinstance(node, ast.Assign):
        return isinstance(node.value, ast.Constant) and node.value.value == "es"
    if isinstance(node, ast.Call) and node.func.attr == "setdefault" and len(node.args) == 2:
        return isinstance(node.args[1], ast.Constant) and node.args[1].value == "es"
    return False


def _is_cleanup_fn(fn, parents) -> bool:
    """¿Esa función anidada se registra con addCleanup/addClassCleanup en la función que la contiene?"""
    outer = parents.get(fn)
    while outer is not None and not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
        outer = parents.get(outer)
    if outer is None:
        return False
    for n in ast.walk(outer):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in ("addCleanup", "addClassCleanup") \
                and any(isinstance(a, ast.Name) and a.id == fn.name for a in n.args):
            return True
    return False


def _torn_down_keys(fn) -> set:
    """Las claves que devuelve un tearDown*: ALL si usa os.environ entero (update, clear, un bucle por variable) o
    las ARX_* que nombra con pop / del / asignación."""
    if not _touches_environ(fn):
        return set()
    named = {c.value for c in ast.walk(fn) if isinstance(c, ast.Constant) and isinstance(c.value, str)
             and c.value.startswith("ARX_")}
    return named or {ALL}


def _class_tears_down(cls, keys) -> bool:
    got = set()
    for n in cls.body:
        if isinstance(n, ast.FunctionDef) and n.name in ("tearDown", "tearDownClass"):
            got |= _torn_down_keys(n)
    return ALL in got or (bool(got) and set(keys) <= got)


def _module_tears_down(tree) -> bool:
    """¿El módulo devuelve os.environ en tearDownModule? (lo toca, o para un patch.dict(os.environ…) del módulo)"""
    patchers = {t.id for n in tree.body if isinstance(n, ast.Assign) and _is_patch_dict_environ(n.value)
                for t in n.targets if isinstance(t, ast.Name)}
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name == "tearDownModule":
            if _touches_environ(n):
                return True
            for c in ast.walk(n):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "stop" \
                        and isinstance(c.func.value, ast.Name) and c.func.value.id in patchers:
                    return True
    return False


def unrestored(src: str) -> list:
    """[(línea, claves, ámbito)] de las escrituras ARX_* de ese código que nadie devuelve."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    parents = _parents(tree)
    out = []
    for node, keys in _writes(tree):
        fn = cls = None
        inside_with = False
        p = parents.get(node)
        while p is not None:
            if isinstance(p, (ast.With, ast.AsyncWith)) and any(_is_patch_dict_environ(i.context_expr)
                                                                for i in p.items):
                inside_with = True
            if fn is None and isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = p
            if isinstance(p, ast.ClassDef):
                cls = p
                break
            p = parents.get(p)
        if inside_with or _is_lang_es(node, keys):
            continue
        if fn is None and cls is None:
            if _module_tears_down(tree):
                continue
            out.append((node.lineno, keys, "<module>"))
            continue
        if fn is not None and cls is None and fn.name == "setUpModule" and _module_tears_down(tree):
            continue
        if fn is not None and _restores_in(fn, keys):
            continue
        if fn is not None and _is_cleanup_fn(fn, parents):
            continue                    # es la propia restauración (una función que se registra con addCleanup)
        if fn is not None and fn.name in ("tearDown", "tearDownClass", "tearDownModule"):
            continue                    # también: lo que se hace al recoger
        if cls is not None and _class_tears_down(cls, keys):
            continue
        out.append((node.lineno, keys, (cls.name + "." if cls else "") + (fn.name if fn else "<class>")))
    return out


def _bad(src: str) -> list:
    return sorted((line, keys) for line, keys, _where in unrestored(src))


class TheDetector(unittest.TestCase):
    """Lo que marca y lo que no."""

    def test_a_bare_assignment_in_setup_is_marked(self):
        src = ("import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_STATE_DIR'] = '/x'\n")
        self.assertEqual(_bad(src), [(4, ["ARX_STATE_DIR"])])

    def test_update_setdefault_and_module_level_too(self):
        src = ("import os\nos.environ['ARX_PIDFD'] = '0'\nclass T:\n    def setUp(self):\n"
               "        os.environ.update({'ARX_CONFIG_DIR': '/c', 'HOME': '/h'})\n"
               "        os.environ.setdefault('ARX_RUN_DIR', '/r')\n")
        self.assertEqual([k for _l, k in _bad(src)], [["ARX_PIDFD"], ["ARX_CONFIG_DIR"], ["ARX_RUN_DIR"]])

    def test_a_cleanup_that_gives_back_another_key_does_not_count(self):
        """test_030_witness: addCleanup(os.environ.pop, "ARX_WITNESS_DIR") devolvía esa y no ARX_STATE_DIR."""
        src = ("import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_STATE_DIR'] = '/x'\n"
               "        os.environ['ARX_WITNESS_DIR'] = '/w'\n"
               "        self.addCleanup(os.environ.pop, 'ARX_WITNESS_DIR', None)\n")
        self.assertEqual(_bad(src), [(4, ["ARX_STATE_DIR"])])

    def test_popping_a_variable_with_a_process_default_does_not_give_it_back(self):
        """ARX_STATE_DIR y ARX_CONFIG_DIR tienen valor por defecto de proceso (test_0000_entorno): quitarlas al acabar
        lo borra, y la prueba siguiente que no se aísla caía en ~/.arx."""
        src = ("import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_STATE_DIR'] = '/x'\n"
               "        self.addCleanup(os.environ.pop, 'ARX_STATE_DIR', None)\n")
        self.assertEqual(_bad(src), [(4, ["ARX_STATE_DIR"])])

    def test_removing_one_is_a_change_too(self):
        src = ("import os\nclass T:\n    def test_x(self):\n        os.environ.pop('ARX_STATE_DIR', None)\n"
               "    def test_y(self):\n        del os.environ['ARX_CONFIG_DIR']\n")
        self.assertEqual(_bad(src), [(4, ["ARX_STATE_DIR"]), (6, ["ARX_CONFIG_DIR"])])

    def test_a_tuple_assignment_is_marked(self):
        src = ("import os\nclass T:\n    def setUp(self):\n"
               "        os.environ['ARX_STATE_DIR'], os.environ['ARX_CONFIG_DIR'] = '/s', '/c'\n")
        self.assertEqual(_bad(src), [(4, ["ARX_STATE_DIR", "ARX_CONFIG_DIR"])])

    def test_a_key_taken_from_a_literal_loop_is_marked(self):
        """lim_confianza_testigo: for k, sub in (("ARX_STATE_DIR", "s"), …): os.environ[k] = …"""
        src = ("import os\nclass T:\n    def setUp(self):\n"
               "        for k, sub in (('ARX_STATE_DIR', 's'), ('ARX_CONFIG_DIR', 'c')):\n"
               "            os.environ[k] = sub\n")
        self.assertEqual(_bad(src), [(5, ["ARX_CONFIG_DIR", "ARX_STATE_DIR"])])

    def test_a_helper_without_cleanup_is_marked(self):
        src = "import os\ndef _isolate():\n    os.environ['ARX_STATE_DIR'] = '/x'\n"
        self.assertEqual(len(_bad(src)), 1)

    def test_what_is_given_back_is_not_marked(self):
        ok = [
            # dentro de un with patch.dict
            "import os\nfrom unittest import mock\nclass T:\n    def test_x(self):\n"
            "        with mock.patch.dict(os.environ):\n            os.environ['ARX_STATE_DIR'] = '/x'\n",
            # patch.dict arrancado y parado en un addCleanup
            "import os\nfrom unittest import mock\nclass T:\n    def setUp(self):\n"
            "        env = mock.patch.dict(os.environ)\n        env.start()\n        self.addCleanup(env.stop)\n"
            "        os.environ['ARX_STATE_DIR'] = '/x'\n",
            # un addCleanup que quita una variable sin valor por defecto de proceso
            "import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_WITNESS_DIR'] = '/x'\n"
            "        self.addCleanup(os.environ.pop, 'ARX_WITNESS_DIR', None)\n",
            # una función anidada que lo devuelve
            "import os\ndef reset(test):\n    old = os.environ.get('ARX_STATE_DIR')\n"
            "    os.environ['ARX_STATE_DIR'] = '/x'\n    def restore():\n        os.environ['ARX_STATE_DIR'] = old\n"
            "    test.addCleanup(restore)\n",
            # el tearDown de la clase
            "import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_STATE_DIR'] = '/x'\n"
            "    def tearDown(self):\n        os.environ.pop('ARX_STATE_DIR', None)\n",
            # nivel de módulo, con un patch.dict del módulo que para tearDownModule
            "import os\nfrom unittest import mock\n_E = mock.patch.dict(os.environ)\n_E.start()\n"
            "os.environ['ARX_STATE_DIR'] = '/x'\ndef tearDownModule():\n    _E.stop()\n",
            # setUpModule con su tearDownModule
            "import os\ndef setUpModule():\n    os.environ['ARX_STATE_DIR'] = '/x'\n"
            "def tearDownModule():\n    os.environ.pop('ARX_STATE_DIR', None)\n",
            # la convención del idioma
            "import os\nos.environ['ARX_LANG'] = 'es'\nos.environ.setdefault('ARX_LANG', 'es')\n",
            # lo que no es ARX_*
            "import os\nclass T:\n    def setUp(self):\n        os.environ['HOME'] = '/x'\n",
        ]
        for src in ok:
            self.assertEqual(_bad(src), [], src)


class TheSuite(unittest.TestCase):
    def test_no_test_leaves_arx_variables_changed(self):
        bad = []
        for path in sorted(HERE.glob("*.py")):
            if path.name in EXCEPTIONS or path.name == PROCESS_DEFAULT_FILE:
                continue
            for line, keys, where in unrestored(path.read_text(encoding="utf-8")):
                bad.append(f"{path.name}:{line} {','.join(keys)} ({where})")
        self.assertEqual(bad, [], "estas pruebas cambian variables ARX_* de os.environ y no las devuelven; "
                                  "usa mock.patch.dict(os.environ, {…}) con start() y addCleanup(stop)")

    def test_no_default_is_a_new_temporary_directory(self):
        """setdefault("ARX_…", mkdtemp()) crea la carpeta aunque la variable ya esté puesta, y nadie la borra."""
        again = re.compile(r"os\.environ\.setdefault\([^\n]*mkd" + "temp")
        bad = [p.name for p in sorted(HERE.glob("*.py")) if again.search(p.read_text(encoding="utf-8"))]
        self.assertEqual(bad, [])

    def test_the_exceptions_still_exist(self):
        """Una excepción que ya no hace falta (el fichero se fue) se quita de la lista."""
        for name in EXCEPTIONS:
            self.assertTrue((HERE / name).exists(), name)


if __name__ == "__main__":
    unittest.main()
