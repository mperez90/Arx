"""Ninguna prueba deja cambiadas variables ARX_* de os.environ al acabar.

Varias pruebas ponían ARX_STATE_DIR, ARX_CONFIG_DIR u otras ARX_* en os.environ y no las devolvían: la prueba siguiente
del mismo proceso heredaba un directorio que la anterior ya había borrado (así fallaba T6 de lim_confianza_revision3
al correr su fichero solo, y bpf_alcance). Esta prueba recorre tests/ por AST y falla si aparece una escritura así
(os.environ["ARX_X"] = …, os.environ.update({"ARX_X": …}), os.environ.setdefault("ARX_X", …)) que nadie devuelve.

Se da por devuelta si:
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
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Lo que aún no cumple y otra rama arregla (dejar aquí el motivo; quitarlo cuando llegue)
EXCEPTIONS = {
    "_cuentas_fake.py": "lo arregla la rama de gatepin (dev/0.1.2-gatepin)",
    "test_0112_bpf_alcance.py": "lo arregla la rama de gatepin (dev/0.1.2-gatepin)",
}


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


def _writes(tree):
    """(nodo, claves ARX_*) de cada escritura en os.environ."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Subscript) and _is_environ(t.value) and _arx(_keys(t.slice)):
                    yield node, _arx(_keys(t.slice))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_environ(node.func.value) \
                and node.func.attr in ("update", "setdefault"):
            keys = _arx(_keys(node.args[0]) if node.args else []) + _arx([kw.arg for kw in node.keywords])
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


def _restores_in(fn, before_line: int) -> bool:
    """¿En la función hay algo que devuelva os.environ al acabar la prueba? Un addCleanup (o addClassCleanup) con:
    el .stop de un patch.dict(os.environ…) de la función, algo que nombra os.environ, o una función anidada que lo
    toca."""
    patchers, restorers = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and _is_patch_dict_environ(n.value):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    patchers.add(t.id)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not fn and _touches_environ(n):
            restorers.add(n.name)
    for n in ast.walk(fn):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("addCleanup", "addClassCleanup", "enterContext", "enterClassContext")):
            continue
        args = n.args + [kw.value for kw in n.keywords]
        for a in args:
            if _touches_environ(a) or _is_patch_dict_environ(a):
                return True
            if isinstance(a, ast.Attribute) and a.attr == "stop" and isinstance(a.value, ast.Name) \
                    and a.value.id in patchers:
                return True
            if isinstance(a, ast.Name) and a.id in restorers:
                return True
    return False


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


def _class_tears_down(cls) -> bool:
    for n in cls.body:
        if isinstance(n, ast.FunctionDef) and n.name in ("tearDown", "tearDownClass") and _touches_environ(n):
            return True
    return False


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
        if fn is not None and _restores_in(fn, node.lineno):
            continue
        if fn is not None and _is_cleanup_fn(fn, parents):
            continue                    # es la propia restauración (una función que se registra con addCleanup)
        if cls is not None and _class_tears_down(cls):
            continue
        out.append((node.lineno, keys, (cls.name + "." if cls else "") + (fn.name if fn else "<class>")))
    return out


def _bad(src: str) -> list:
    return [(line, keys) for line, keys, _where in unrestored(src)]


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
            # un addCleanup que nombra os.environ
            "import os\nclass T:\n    def setUp(self):\n        os.environ['ARX_STATE_DIR'] = '/x'\n"
            "        self.addCleanup(os.environ.pop, 'ARX_STATE_DIR', None)\n",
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
            if path.name in EXCEPTIONS:
                continue
            for line, keys, where in unrestored(path.read_text(encoding="utf-8")):
                bad.append(f"{path.name}:{line} {','.join(keys)} ({where})")
        self.assertEqual(bad, [], "estas pruebas cambian variables ARX_* de os.environ y no las devuelven; "
                                  "usa mock.patch.dict(os.environ, {…}) con start() y addCleanup(stop)")

    def test_the_exceptions_still_exist(self):
        """Una excepción que ya no hace falta (el fichero se fue) se quita de la lista."""
        for name in EXCEPTIONS:
            self.assertTrue((HERE / name).exists(), name)


if __name__ == "__main__":
    unittest.main()
