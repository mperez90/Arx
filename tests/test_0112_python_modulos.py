"""Lo que Python puede cargar del directorio de un guion (0.1.2): todo lo que se importa, lo pida quien lo pida, los metadatos
de paquetes y el bytecode guardado que no sale de su fuente. Con los nombres de los directorios de órdenes tal como los deja
la distribución (tests/data/python-dirs-*.json: nombre, tipo y a dónde apunta cada enlace)."""
import glob
import hashlib
import importlib.util
import inspect
import json
import marshal
import os
import py_compile
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import fsworker, fusefence, pycache, secretreads  # noqa: E402

SOURCE = b'''"""Un modulo."""
import os
K = {"a", ("b", 2), 3.5, 2j, None, 10 ** 30, -7}
def f(a, *b, c=1, **k):
    "doc"
    x = [y for y in b if y in {"uno", "dos", "tres"}]
    assert a, "mal"
    return lambda: (x, a, "texto", "ma\xc3\xb1ana", b"bytes", ...)
class C:
    def m(self):
        try:
            return self.n
        except AttributeError:
            return os.sep
'''


class _Tree(unittest.TestCase):
    """Un directorio con un guion."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.d = os.path.join(self.root, "c")
        self.put("c/copia.py")
        p = mock.patch.object(fsworker, "INPROC", True)
        p.start()
        self.addCleanup(p.stop)

    def put(self, *names, code=None):
        for name in names:
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"# {name}\n" if code is None else code)

    def near(self, script="c/copia.py", limit=100):
        self.whole = got = fsworker.modules(os.path.join(self.root, script), limit)
        return [os.path.relpath(m[0], self.d) for m in got] if isinstance(got, list) else got


class WhatCounts(_Tree):
    def test_alone_nothing(self):
        self.put("c/copia.sh", "c/nota.txt", "c/copia.py.bak", "c/no-vale.py", "c/.oculto.py", "c/python3.13/x.py", "c/datos/a.csv",
                 "c/fotos.zip", "c/x-y/z.py", "c/dir.py/z.py", "c/paq/z.egg", "c/__pycache__")
        self.assertEqual(self.near(), [])

    def test_everything_that_can_be_imported(self):
        self.put("c/a.py", "c/ld.so", "c/b.pyc", "c/ext.cpython-313-x86_64-linux-gnu.so", "c/paq/__init__.py", "c/paq/x.py",
                 "c/paq/nota.txt", "c/paq/sub/z.py", "c/suelto/hondo/mas/y.py", "c/suelto/nota.txt")
        self.assertEqual(self.near(), ["a.py", "b.pyc", "ext.cpython-313-x86_64-linux-gnu.so", "ld.so", "paq/__init__.py",
                                       "paq/sub/z.py", "paq/x.py", "suelto/hondo/mas/y.py"])
        st = os.stat(os.path.join(self.d, "a.py"))
        self.assertEqual(self.whole[0], [os.path.join(self.d, "a.py"), [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                                                        st.st_ctime_ns], hashlib.sha256(b"# c/a.py\n").hexdigest()])

    def test_what_says_what_to_load(self):
        self.put("c/uno-1.dist-info/METADATA", "c/dos-1.egg-info", "c/paq/tres-1.dist-info/entry_points.txt")
        self.assertEqual(self.near(), ["dos-1.egg-info"])
        self.put("c/uno-1.dist-info/entry_points.txt", "c/cuatro.egg-info/entry_points.txt", "c/cuatro.egg-info/PKG-INFO")
        self.assertEqual(self.near(), ["cuatro.egg-info/entry_points.txt", "dos-1.egg-info", "uno-1.dist-info/entry_points.txt"])
        self.put("c/z.egg/EGG-INFO/entry_points.txt", "c/z.egg/zeta/__init__.py", "c/y.egg")
        self.assertEqual(self.near()[-3:], ["y.egg", "z.egg/EGG-INFO/entry_points.txt", "z.egg/zeta/__init__.py"])
        self.put("c/x.egg-link")
        self.near()
        self.assertIn([os.path.join(self.d, "x.egg-link"), None, None], self.whole)       # lleva a otro directorio

    def test_the_folder_of_the_real_file(self):
        self.put("c/a.py", "otro/b.py")
        os.symlink(os.path.join(self.d, "copia.py"), os.path.join(self.root, "otro", "lanza"))
        self.assertEqual(self.near("otro/lanza"), ["a.py"])
        self.assertIsNone(self.near("no-esta.py"))

    def test_links(self):
        os.symlink("/no/esta.py", os.path.join(self.d, "roto.py"))
        os.symlink(self.d, os.path.join(self.d, "vuelta"))
        self.put("c/paq/__init__.py", "lib/os.py")
        os.symlink(os.path.join(self.d, "paq"), os.path.join(self.d, "paq", "otra"))
        self.assertEqual(self.near(), ["paq/__init__.py"])
        os.symlink(os.path.join(self.root, "lib", "os.py"), os.path.join(self.d, "enlace.py"))
        self.assertEqual(self.near(), ["enlace.py", "paq/__init__.py"])
        self.assertEqual(self.whole[0][2], hashlib.sha256(b"# lib/os.py\n").hexdigest())

    def test_how_many(self):
        self.put(*(f"c/m{i}.py" for i in range(20)))
        self.assertEqual(len(self.near(limit=20)), 20)
        self.assertIs(self.near(limit=19), False)
        with mock.patch.object(fsworker, "NAMES_CAP", 20):
            self.assertIs(self.near(), False)
        with mock.patch.object(fsworker, "NAMES_CAP", 21):
            self.assertEqual(len(self.near()), 20)
            self.put(*(f"c/__pycache__/x{i}.txt" for i in range(21)))
            self.assertEqual(self.near(), False)                   # con él dentro son 22
        with mock.patch.object(fsworker, "NAMES_CAP", 30):
            self.assertEqual(len(self.near()), 20)
            self.put(*(f"c/__pycache__/y{i}.txt" for i in range(9)))
            self.assertEqual(len(self.near()), 20)
            self.put("c/__pycache__/otro.txt")
            self.assertIs(self.near(), False)
            shutil.rmtree(os.path.join(self.d, "__pycache__"))
            self.put(*(f"c/z.egg-info/{i}.txt" for i in range(30)))
            self.assertEqual(len(self.near()), 20)
            self.put("c/z.egg-info/otro.txt")
            self.assertIs(self.near(), False)

    def test_how_long(self):
        self.put(*(f"c/m{i}.py" for i in range(20)))
        clock = iter(range(0, 10 ** 6))
        with mock.patch.object(fsworker.time, "monotonic", lambda: float(next(clock))):
            self.assertIs(self.near(), False)
        os.mkdir(os.path.join(self.d, "__pycache__"))
        self.put(*(f"c/__pycache__/m{i}.cpython-313.pyc" for i in range(20)))
        names = fsworker._names(self.d)
        self.assertEqual(len(fsworker._caches(self.d, names, fsworker.time.monotonic() + 60)), 20)
        self.assertIsNone(fsworker._caches(self.d, names, fsworker.time.monotonic() - 1))
        with mock.patch.object(fsworker, "_caches", return_value=None):
            self.assertIs(self.near(), False)

    def test_what_does_not_let_itself_be_read_is_said(self):
        self.put("c/paq/sub/x.py", "c/a.py", "c/__pycache__/a.cpython-313.pyc", "c/z.dist-info/entry_points.txt")
        opened, looked, names = fusefence.safe_open, fusefence.safe_stat, fsworker._names
        for name in ("paq", "paq/sub", "a.py", "__pycache__", "__pycache__/a.cpython-313.pyc", "z.dist-info",
                     "z.dist-info/entry_points.txt"):
            path = os.path.join(self.d, name)
            no = lambda: fusefence._no("risky")  # noqa: E731
            with mock.patch.multiple(fusefence, safe_open=lambda p, *a, **k: no() if p == path else opened(p, *a, **k),
                                     safe_stat=lambda p, follow=True: no() if p == path else looked(p, follow=follow)):
                self.near()
            self.assertIn([path, None, None], self.whole, name)
        self.put("c/nota.txt")                                     # lo que no se importa da igual que no se deje mirar
        note = os.path.join(self.d, "nota.txt")
        with mock.patch.object(fusefence, "safe_stat", lambda p, follow=True: fusefence._no("risky") if p == note
                               else looked(p, follow=follow)):
            self.assertNotIn("nota.txt", self.near())
        with mock.patch.object(fsworker, "_module", lambda p: [p, None, None]):                    # ya no se deja leer
            self.near()
        self.assertEqual({m[2] for m in self.whole}, {None})
        path = os.path.join(self.d, "paq", "sub")
        with mock.patch.object(fsworker, "_names", lambda p: None if p == path else names(p)):     # se ve, y no se lista
            self.near()
        self.assertIn([path, None, None], self.whole)
        with mock.patch.object(fsworker, "_names", lambda p: None):
            self.assertIsNone(self.near())


class AtThatMoment(_Tree):
    """Un resumen de cómo está lo que un guion puede cargar, para saber después si sigue igual."""

    def photo(self, limit=100, script="c/copia.py"):
        return fsworker.photo(os.path.join(self.root, script), "python", [], limit)

    def test_it_changes_with_what_can_be_imported(self):
        self.put("c/a.py", "c/paq/b.py")
        seen = [self.photo()]
        self.assertEqual((self.photo(), len(seen[0])), (seen[0], 32))
        self.put("c/log.txt", "c/paq/datos.csv", "c/__pycache__/a.cpython-313.pyc", "c/paq/__pycache__/b.cpython-313.pyc")
        self.assertEqual(self.photo(), seen[0])                    # lo que no se importa, y el bytecode guardado
        self.put("c/paq/nuevo.py")
        seen.append(self.photo())
        os.unlink(os.path.join(self.d, "paq", "nuevo.py"))
        self.assertEqual(self.photo(), seen[0])
        self.put("c/a.py", code="otro = 1\n")
        seen.append(self.photo())
        self.put("c/copia.py", code="import a\n")
        seen.append(self.photo())
        os.rename(os.path.join(self.d, "a.py"), os.path.join(self.d, "c.py"))
        seen.append(self.photo())
        self.assertEqual(len(set(seen)), 5)

    def test_what_cannot_be_said(self):
        self.put(*(f"c/m{i}.py" for i in range(5)))
        self.assertIs(self.photo(limit=5), False)
        self.assertIsInstance(self.photo(limit=6), str)
        self.assertIsNone(self.photo(script="no/esta.py"))


class TheBytecodePythonKept(_Tree):
    """Python carga __pycache__/a.….pyc en lugar de a.py si la cabecera casa; cuenta el que no sale de a.py."""

    def setUp(self):
        super().setUp()
        self.put("c/a.py", code=SOURCE.decode())
        self.a = os.path.join(self.d, "a.py")

    def compile(self, path=None, optimize=0):
        return py_compile.compile(path or self.a, doraise=True, optimize=optimize)

    def test_the_one_it_wrote_after_that_moment_counts(self):
        path = self.compile()
        at = os.stat(path).st_ctime
        for since, want in ((0.0, ["a.py"]), (at + 5, ["a.py"]), (at - 5, ["__pycache__/" + os.path.basename(path), "a.py"])):
            got = fsworker.modules(os.path.join(self.d, "copia.py"), 100, 9.0, since)
            self.assertEqual([os.path.relpath(m[0], self.d) for m in got], want, since)

    def test_the_one_python_writes_does_not_count(self):
        for level in (0, 1, 2):
            self.compile(optimize=level)
        self.compile(os.path.join(self.d, "copia.py"))
        self.assertEqual(len(os.listdir(os.path.join(self.d, "__pycache__"))), 4)
        self.assertEqual(self.near(), ["a.py"])
        os.utime(self.a, (1, 1))                                   # otra fecha, y lo vuelve a escribir
        self.compile()
        self.assertEqual(self.near(), ["a.py"])

    def test_one_that_is_not_of_its_source_counts(self):
        at = os.path.relpath(self.compile(), self.d)
        code = compile("x = 1\n", self.a, "exec")
        with open(os.path.join(self.d, at), "r+b") as f:
            head = f.read(16)
            f.seek(16)
            f.truncate()
            f.write(marshal.dumps(code))
        self.assertEqual(self.near(), [at, "a.py"])
        digest = self.whole[0][2]
        self.assertEqual(digest, pycache.digest(TheComparison.HEAD + marshal.dumps(code)))
        with open(os.path.join(self.d, at), "r+b") as f:
            f.write(head[:8] + b"\1\2\3\4" + head[12:])
        self.near()
        self.assertEqual(self.whole[0][2], digest, "la fecha de la cabecera no cambia lo que es")
        with mock.patch.object(fsworker, "_module", lambda p: [p, None, None]):                    # se leyó, y ya no
            self.near()
        self.assertEqual(self.whole[0][1:], [None, None])

    def test_one_of_another_python_counts(self):
        cache = self.compile()
        other = os.path.join(self.d, "__pycache__", "a.cpython-39.pyc")
        with open(cache, "rb") as f:
            data = f.read()
        with open(other, "wb") as f:
            f.write(b"\x61\x0d\r\n" + data[4:])
        self.assertEqual(self.near(), ["__pycache__/a.cpython-39.pyc", "a.py"])

    def test_of_a_python_nobody_knows_yet(self):
        """No se sabe si sale de su fuente: cuenta, por el fichero entero, y se dice que no se sabe."""
        at = os.path.relpath(self.compile(), self.d)
        with open(os.path.join(self.d, at), "rb") as f:
            data = f.read()
        self.assertEqual(self.near(), ["a.py"])
        with mock.patch.object(pycache, "_CODE", ()):
            self.assertEqual(self.near(), [at, "a.py"])
            self.assertEqual(self.whole[0][2], fsworker.UNKNOWN + hashlib.sha256(data).hexdigest())
            self.assertEqual(self.whole[1][2], hashlib.sha256(SOURCE).hexdigest())
            with mock.patch.object(fsworker, "_module", lambda p: [p, None, None]):
                self.near()
            self.assertEqual(self.whole[0][1:], [None, None], "el que no se deja leer sigue sin resumen")

    def test_without_its_source_python_does_not_look_at_it(self):
        self.put("c/__pycache__/b.cpython-313.pyc", "c/__pycache__/nota.txt", "c/__pycache__/a.py")
        self.assertEqual(self.near(), ["a.py"])

    def test_in_the_packages_too(self):
        self.put("c/paq/sub/m.py", code="x = 1\n")
        self.put("c/paq/sub/__pycache__/m.cpython-313.pyc", code="otra cosa")
        self.assertEqual(self.near(), ["a.py", "paq/sub/__pycache__/m.cpython-313.pyc", "paq/sub/m.py"])

    def test_each_one_is_read_once(self):
        self.compile()
        digest, asked = pycache.digest, []
        with mock.patch.object(pycache, "digest", lambda data: asked.append(data) or digest(data)):
            self.assertEqual(self.near(), ["a.py"])
            self.assertEqual((len(asked), len(set(asked))), (2, 2))            # el suyo, y el que sale de su fuente
            asked.clear()
            with mock.patch.object(pycache, "compiled_from", return_value=False):
                self.near()
            self.assertEqual(len(asked), 1)
            asked.clear()                                                      # uno que no se entiende, ni se compila su fuente
            with open(self.compile(), "r+b") as f:
                f.truncate(pycache.HEAD + 9)
            self.assertEqual((len(self.near()), len(asked)), (2, 1))

    def test_one_too_long_is_not_compared(self):
        at = os.path.relpath(self.compile(), self.d)
        with open(os.path.join(self.d, at), "rb") as f:
            data = f.read()
        for cap in (len(data) - 1, len(data)):
            with mock.patch.object(fsworker, "SOURCE_CAP", 10), mock.patch.object(fsworker, "CACHE_CAP", cap):
                self.assertEqual(self.near(), [at, "a.py"])
            # el que no cabe, por el fichero entero
            self.assertEqual(self.whole[0][2], pycache.digest(data) if cap == len(data) else hashlib.sha256(data).hexdigest())
        with open(os.path.join(self.d, at), "wb") as f:            # ni el que no se entiende
            f.write(data[:-5])
        self.near()
        self.assertEqual(self.whole[0][2], hashlib.sha256(data[:-5]).hexdigest())
        self.put("c/a.py", code="x = 1\n" + "# largo\n" * 200)
        self.compile()
        with mock.patch.object(fsworker, "SOURCE_CAP", 1000):      # solo la fuente pasa
            self.assertEqual(self.near(), [at, "a.py"])
        self.assertTrue(self.whole[0][2])

    def test_in_the_worker(self):
        """La misma respuesta en el proceso aparte."""
        self.compile()
        with mock.patch.object(fsworker, "INPROC", False), mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"}):
            self.assertEqual(self.near(), ["a.py"])
            self.put("c/b.py")
            self.assertIs(self.near(limit=1), False)

    def test_a_process_of_its_own_each_time(self):
        self.put("c/a.py")
        made, spawn = [], fsworker._spawn
        with mock.patch.object(fsworker, "INPROC", False), mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"}), \
             mock.patch.object(fsworker, "_idle", []) as idle, \
             mock.patch.object(fsworker, "_spawn", lambda: made.append(spawn()) or made[-1]):
            fsworker.stat(self.d)                                  # uno que ya hizo otra cosa no le vale
            self.addCleanup(made[0].stdout.close)
            self.addCleanup(made[0].stdin.close)
            self.addCleanup(made[0].wait)
            self.addCleanup(made[0].kill)
            for n in (2, 3):
                self.assertEqual(self.near(), ["a.py"])
                self.assertEqual((len(made), idle), (n, [made[0]]))
                self.assertEqual(made[-1].wait(10), -9)            # y no queda para nadie más
            with mock.patch.object(fsworker, "NO_PROCESSES", True):
                self.assertIsNone(fsworker.modules(os.path.join(self.d, "copia.py"), 100))
            self.assertEqual(len(made), 3)

    def test_the_most_it_can_have(self):
        import resource
        for system, calls in (("linux", 1), ("darwin", 0)):
            with mock.patch.object(sys, "platform", system), mock.patch.object(resource, "setrlimit") as put, \
                 mock.patch.object(fsworker, "_do", return_value=({}, b"1000 5 5 1 0 5 0\n")):
                fsworker._bounded(7)
            self.assertEqual(put.call_count, calls)
            if calls:
                put.assert_called_once_with(resource.RLIMIT_AS, (1000 * resource.getpagesize() + 7,) * 2)

    @unittest.skipUnless(sys.platform.startswith("linux"), "RLIMIT_AS solo cuenta en Linux")
    def test_with_so_much_memory_and_no_more(self):
        """Una fuente que pide mucha más memoria que un módulo de verdad: no se compara, y cuenta lo que lleva su bytecode."""
        self.put("c/a.py", code="0;" * ((fsworker.SOURCE_CAP - 2) // 2))
        subprocess.run([sys.executable, "-c", "import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)",
                        os.path.join(self.d, "a.py")], check=True, timeout=120)
        self.put("c/b.py", code=SOURCE.decode())
        py_compile.compile(os.path.join(self.d, "b.py"), doraise=True)
        self.assertEqual(self.near(), ["a.py", "b.py"])            # sin tope, es el de su fuente
        with mock.patch.object(fsworker, "INPROC", False):
            got = self.near()
        self.assertEqual([p.split("/")[0] for p in got], ["__pycache__", "a.py", "b.py"])
        self.assertTrue(all(m[1] and m[2] for m in self.whole))

    def test_only_for_so_long(self):
        self.put("c/a.py")
        self.assertEqual(fsworker.modules(os.path.join(self.d, "copia.py"), 100, 0.0), False)
        self.assertEqual(len(fsworker.modules(os.path.join(self.d, "copia.py"), 100, 9.0)), 1)
        with mock.patch.object(fsworker, "WALK_S", 0.0):           # nunca más que esto, le quede lo que le quede
            self.assertEqual(fsworker.modules(os.path.join(self.d, "copia.py"), 100, 9.0), False)


class AZipNextToIt(_Tree):
    def test_python_does_not_look_inside(self):
        """Con el Python de verdad: un zip al lado del guion no se busca, tampoco si se llama como el módulo."""
        import zipfile
        for name in ("dentro.zip", "todo.zip", "python313.zip", "dentro", "copia.zip"):
            with zipfile.ZipFile(os.path.join(self.d, name), "w") as z:
                z.writestr("dentro.py", "print('cargado')\n")
        self.put("c/copia.py", code="import sys\nsys.path += sys.argv[1:]\nimport dentro\n")

        def run(*args):
            p = subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=60, cwd=self.d)
            return p.stdout.strip() or p.stderr.strip().split("\n")[-1]
        script, no = os.path.join(self.d, "copia.py"), "ModuleNotFoundError: No module named 'dentro'"
        for flags in ((), ("-I",), ("-P",) if sys.version_info >= (3, 11) else ("-E",)):
            self.assertEqual(run(*flags, script), no, flags)
            self.assertEqual(run(*flags, script, os.path.join(self.d, "todo.zip")), "cargado", flags)   # el zip vale
        self.assertEqual(self.near(), [])


class TheComparison(unittest.TestCase):
    """pycache: campo a campo, leyendo el bytecode como datos."""
    HEAD = importlib.util.MAGIC_NUMBER + bytes(12)

    def same(self, code, name="a.cpython-313.pyc", source=SOURCE):
        return pycache.compiled_from(source, self.HEAD + (code if isinstance(code, bytes) else marshal.dumps(code)), name)

    def setUp(self):
        self.code = compile(SOURCE, "/otra/ruta.py", "exec", dont_inherit=True, optimize=0)

    def test_it_is_the_one_of_its_source(self):
        self.assertTrue(self.same(self.code))
        for level in (1, 2):
            code = compile(SOURCE, "a.py", "exec", dont_inherit=True, optimize=level)
            self.assertTrue(self.same(code, f"a.cpython-313.opt-{level}.pyc"))
            self.assertFalse(self.same(code))
        self.assertTrue(self.same(marshal.dumps(self.code, 2)), "sin referencias dentro")
        self.assertTrue(self.same(marshal.dumps(self.code) + b"cola"))

    def test_every_field_counts(self):
        change = {"co_code": self.code.co_code + self.code.co_code[-2:], "co_stacksize": self.code.co_stacksize + 1,
                  "co_flags": self.code.co_flags | 0x20, "co_name": "otro", "co_firstlineno": 9, "co_argcount": 0,
                  "co_consts": (*self.code.co_consts, 1), "co_names": (*self.code.co_names, "x")}
        if sys.version_info >= (3, 11):
            change |= {"co_qualname": "otro", "co_exceptiontable": b"\0", "co_linetable": b"\0"}
        for k, v in change.items():
            if k != "co_argcount":
                self.assertFalse(self.same(self.code.replace(**{k: v})), k)
        inner = next(i for i, c in enumerate(self.code.co_consts) if inspect.iscode(c) and c.co_name == "f")
        f = self.code.co_consts[inner]
        for kw in ({"co_stacksize": f.co_stacksize + 1}, {"co_consts": tuple("otro" if c == "mal" else c for c in f.co_consts)},
                   {"co_varnames": tuple("z" if n == "k" else n for n in f.co_varnames)}):
            consts = list(self.code.co_consts)
            consts[inner] = f.replace(**kw)
            self.assertFalse(self.same(self.code.replace(co_consts=tuple(consts))), kw)
        for a, b in (("1", "True"), ("0.0", "-0.0"), ("'a'", "b'a'"), ("(1,)", "(1.0,)"), ("70000", "70001"), ("{1} == x", "{2} == x"),
                     ("10 ** 20", "10 ** 20 + 1"), ("None", "..."), ("b'ab'", "b'ac'"), ("1.5", "2.5"), ("1.5j", "2.5j"),
                     ("-10 ** 20", "10 ** 20"), ("'é'", "'Ã©'")):
            code = compile(f"x = {a}\n", "x", "exec", dont_inherit=True, optimize=0)
            self.assertTrue(self.same(code, source=f"x = {a}\n".encode()))
            self.assertFalse(self.same(code, source=f"x = {b}\n".encode()), (a, b))

    def test_the_order_of_a_set_does_not_count(self):
        """Cambia de un proceso a otro."""
        source = "def f(x):\n    return x in {('a', 'b'), ('c', 'd'), 'e', 'f', 'g', 7}\n"
        for seed in range(1, 6):
            got = subprocess.run([sys.executable, "-I", "-c", "import marshal, sys\nsys.stdout.buffer.write(marshal.dumps("
                                  f"compile({source!r}, 'x', 'exec', dont_inherit=True, optimize=0)))"],
                                 capture_output=True, env={**os.environ, "PYTHONHASHSEED": str(seed)}, timeout=60)
            self.assertTrue(self.same(got.stdout, source=source.encode()), seed)
            self.assertEqual(pycache.digest(self.HEAD + got.stdout),
                             pycache.digest(self.HEAD + marshal.dumps(compile(source, "y", "exec", dont_inherit=True, optimize=0))))

    def test_what_is_not_bytecode(self):
        good = marshal.dumps(self.code)
        num = lambda n: struct.pack("<i", n)  # noqa: E731
        for bad in (b"", b"\0", b"?", b"c", b"x" * 99, good[:-9], good[:40], b"r" + num(5), b")\2\xf3" + num(1) + b"ar" + num(-1), b"s" + num(-1),
                    b"s" + num(5) + b"ab", b"(" + num(2 ** 31 - 1), b"(" + num(-4), b"<" + num(-1), b")\1" * 100_000,
                    b"l" + num(-2 ** 31), b"R\0", b"{0", b"\xa9\1r" + num(0), b")\2\xcer" + num(0)):
            self.assertIsNone(pycache.digest(self.HEAD + bad), bad[:12])
            self.assertFalse(self.same(bad), bad[:12])
        self.assertIsNone(pycache.digest(b"\1\2\r\n" + bytes(12) + good), "de una versión que no se conoce")
        self.assertFalse(self.same(b"N"))
        with mock.patch.object(pycache, "compile", create=True) as asked:      # de otra versión, ni se compila
            for magic in (b"\0\0\r\n", b"\x61\x0d\r\n"):
                self.assertIsNone(pycache.compiled_from(SOURCE, magic + bytes(12) + good, "a.cpython-313.pyc"))
        asked.assert_not_called()
        for source in (b"print 'dos'\n", b"\xff\xfe", b"\0"):
            self.assertFalse(self.same(self.code, source=source))

    def test_without_a_word_of_the_compiler(self):
        import warnings
        source = b"x = '\\d'\n"
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            code = compile(source, "x", "exec", dont_inherit=True, optimize=0)
            del seen[:]
            self.assertTrue(self.same(code, source=source))
        self.assertEqual(seen, [])

    def test_what_it_is_and_not_how_it_was_written(self):
        num = lambda n: struct.pack("<i", n)  # noqa: E731
        of = lambda raw: pycache.digest(self.HEAD + raw)  # noqa: E731
        ab = b"(" + num(2) + b"s" + num(1) + b"a" + b"s" + num(1) + b"a"
        for same in (b")\2" + b"s" + num(1) + b"a" + b"s" + num(1) + b"a", b")\2\xf3" + num(1) + b"a" + b"r" + num(0),
                     b"\xa9\2\xf3" + num(1) + b"a" + b"r" + num(1), ab + b"cola"):
            self.assertEqual(of(same), of(ab), same)
        # a None y a los demás de los que solo hay uno Python no les guarda sitio
        self.assertEqual(of(b")\3\xce\xf3" + num(1) + b"ar" + num(0)), of(b")\3Ns" + num(1) + b"as" + num(1) + b"a"))
        for text in (b"t", b"u", b"a", b"A"):
            self.assertEqual(of(text + num(2) + b"ab"), of(b"z\2ab"))
        self.assertEqual(of(b"z\2\xc3\xa9"), of("u\4\0\0\0Ã©".encode()))        # letra a letra, no UTF-8
        self.assertNotEqual(of(b"z\2\xc3\xa9"), of(b"u" + num(2) + b"\xc3\xa9"))
        self.assertNotEqual(of(b"[" + num(1) + b"N"), of(b")\1N"))
        self.assertNotEqual(of(b")\2NT"), of(b")\2TN"))
        big = [of(b"l" + num(n) + d) for n, d in ((2, b"\1\0\2\0"), (2, b"\1\0\3\0"), (-2, b"\1\0\2\0"))]
        self.assertEqual((len(set(big)), None in big), (3, False))
        self.assertEqual(of(b"<" + num(2) + b"NT"), of(b"<" + num(2) + b"TN"))
        self.assertNotEqual(of(b"<" + num(2) + b"NT"), of(b">" + num(2) + b"NT"))
        self.assertNotEqual(of(b"N"), pycache.digest(b"\x61\x0d\r\n" + bytes(12) + b"N"), "la versión cuenta")
        # algo que se dobla en cada paso cuesta lo que mide
        nest = b"\xa9\2" * 60 + b"NN" + b"".join(b"r" + num(i) for i in range(59, 0, -1))
        self.assertTrue(of(b"<" + num(1) + nest))

    def test_the_versions_whose_bytecode_is_known(self):
        """Lo que lleva un objeto de código cambió en 3.11; los de cada versión que se conoce."""
        nums, objs = [struct.pack("<i", i) for i in range(6)], [b"z\1" + bytes([97 + i]) for i in range(10)]
        old = b"c" + b"".join(nums) + b"".join(objs[:8]) + nums[1] + objs[9]
        new = b"c" + b"".join(nums[:5]) + b"".join(objs[:8]) + nums[1] + b"".join(objs[8:])
        for magic, good, bad in ((3413, old, new), (3425, old, new), (3439, old, new), (3495, new, old), (3531, new, old),
                                 (3571, new, old), (3627, new, old), (3650, new, old), (3666, new, old), (3699, new, old)):
            head = struct.pack("<H", magic) + b"\r\n" + bytes(12)
            self.assertTrue(pycache.digest(head + good), magic)
            self.assertIsNone(pycache.digest(head + bad), magic)
            other = good.replace(objs[6 if magic < 3450 else 5], b"z\1!")
            self.assertEqual(pycache.digest(head + good), pycache.digest(head + other), "la ruta no cuenta")
            for part in (nums[1], objs[0], objs[7]):
                self.assertNotEqual(pycache.digest(head + good), pycache.digest(head + good.replace(part, part[:-1] + b"!")), part)
            self.assertTrue(pycache.known(head))
        for magic in (0, 3379, 3399, 3700, 9999):
            head = struct.pack("<H", magic) + b"\r\n" + bytes(12)
            self.assertFalse(pycache.known(head), magic)
            for code in (old, new):
                self.assertIsNone(pycache.digest(head + code), magic)
        self.assertIs(self.same(self.code), True)
        with mock.patch.object(pycache, "_CODE", ()):              # ni la de este Python: no se sabe si es el mismo
            self.assertIsNone(self.same(self.code))
            self.assertIsNone(pycache.compiled_from(SOURCE, self.HEAD + marshal.dumps(self.code), "a.pyc", "ya resumido"))
        self.assertTrue(pycache.known(self.HEAD), "la de este Python")

    def test_so_many_parts_and_no_more(self):
        of = lambda n: pycache.digest(self.HEAD + b"<" + struct.pack("<i", n) + b"N" * n)  # noqa: E731
        self.assertTrue(of(pycache.MOST - 1))
        self.assertIsNone(of(pycache.MOST))
        refs = lambda n: b"(" + struct.pack("<i", n) + b"\xe9" + struct.pack("<i", 7) + (b"r" + bytes(4)) * (n - 1)  # noqa: E731
        self.assertTrue(pycache.digest(self.HEAD + refs(pycache.MOST - 1)))
        self.assertIsNone(pycache.digest(self.HEAD + refs(pycache.MOST)))

    def test_all_of_it_says_the_same_path(self):
        """Python la cambia al cargarlo solo donde pone la del módulo."""
        raw, path = marshal.dumps(self.code, 2), b"/otra/ruta.py"  # sin referencias: la dice cada función
        n = raw.count(path)
        parts = lambda c: 1 + sum(parts(k) for k in c.co_consts if hasattr(k, "co_code"))  # noqa: E731
        self.assertEqual(n, parts(self.code))  # antes de Python 3.12 la lista por comprensión es una más
        self.assertGreaterEqual(n, 5)
        self.assertTrue(self.same(raw))
        self.assertTrue(self.same(raw.replace(path, b"/otra/sitio.p")))
        for i in range(n):
            cut = raw.split(path)
            one = path.join(cut[:i + 1]) + b"/otra/sitio.p" + path.join(cut[i + 1:])
            self.assertIsNone(pycache.digest(self.HEAD + one), i)
            self.assertFalse(self.same(one), i)

    def test_with_real_modules(self):
        for mod in (json.decoder, textwrap, tempfile, glob, inspect):
            with open(mod.__file__, "rb") as f:
                source = f.read()
            code = marshal.dumps(compile(source, mod.__file__, "exec", dont_inherit=True, optimize=0))
            self.assertTrue(self.same(code, source=source), mod.__name__)
            self.assertFalse(self.same(code, source=source + b"\nx = 1\n"), mod.__name__)


class WhatPythonRunsByItself(_Tree):
    def test_a_link_too(self):
        """El sitecustomize.py de Debian es un enlace; safe_stat, sin seguirlo, no lo mira (y dice por qué)."""
        d = os.path.join(self.root, "lib", "python3.13")
        self.put("lib/python3.13/usercustomize.py", "lib/python3.13/otro.py", "etc/sitio.py", "lib/python3.13/dist-packages/b.pth")
        self.put("etc/a.pth", code="import a\n")
        link = {os.path.join(d, "sitecustomize.py"): os.path.join(self.root, "etc", "sitio.py"),
                os.path.join(d, "dist-packages", "a.pth"): os.path.join(self.root, "etc", "a.pth")}
        for at, to in link.items():
            os.symlink(to, at)
        looked = fusefence.safe_stat
        no = lambda: fusefence._no("link")  # noqa: E731
        with mock.patch.object(fusefence, "safe_stat", lambda p, follow=True: no() if p in link and not follow else
                               looked(p, follow=follow)), \
                mock.patch.object(secretreads, "_lib_dirs", lambda *a: [d, d + "/dist-packages"]):
            self.assertEqual(secretreads._site_code("/usr/bin/python3.13", None, 0),
                             sorted([*link, os.path.join(d, "usercustomize.py")]))
            self.assertEqual(fsworker.glob(d + "/no*.py"), [])


class TheFoldersOfADistribution(_Tree):
    """Con los nombres de verdad: lo único que se puede importar de donde están las órdenes es el enlace de libc6."""

    def lay(self, path):
        with open(path, encoding="utf-8", newline="\n") as f:
            dirs = json.load(f)
        for d in ("/usr/bin", "/usr/sbin"):
            os.makedirs(self.root + d, exist_ok=True)
            for name, kind, *to in dirs.get(d) or ():
                at, end = os.path.join(self.root + d, name), None
                if os.path.lexists(at):
                    continue               # aquí las mayúsculas pueden no contar
                if kind == "l":
                    end = self.root + os.path.normpath(os.path.join(d, to[0]))
                    os.symlink(end, at)
                elif kind == "d":
                    os.makedirs(at)
                else:
                    open(at, "wb").close()
                if ".so" in name and end and not os.path.lexists(end):
                    os.makedirs(os.path.dirname(end), exist_ok=True)
                    open(end, "wb").close()
        self.d = self.root + "/usr/bin"
        return dirs

    def test_a_backup_program_of_each(self):
        found = sorted(glob.glob(os.path.join(HERE, "data", "python-dirs-*.json")))
        self.assertTrue(found)
        for path in found:
            with self.subTest(os.path.basename(path)):
                shutil.rmtree(self.root + "/usr", True)
                self.assertGreater(len(self.lay(path)["/usr/bin"]), 300)
                self.put("usr/bin/copia-nueva", "usr/sbin/copia-nueva")
                self.assertLessEqual(set(self.near("usr/bin/copia-nueva")), {"ld.so"})
                self.assertLessEqual({os.path.basename(n) for n in self.near("usr/sbin/copia-nueva")}, {"ld.so"})
                self.put("usr/bin/borg.py")
                self.assertIn("borg.py", self.near("usr/bin/copia-nueva"))


if __name__ == "__main__":
    unittest.main()
