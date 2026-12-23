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
            self.near()
        self.assertFalse([m for m in self.whole if m[2] is None])
        path = os.path.join(self.d, "paq", "sub")
        with mock.patch.object(fsworker, "_names", lambda p: None if p == path else names(p)):     # se ve, y no se lista
            self.near()
        self.assertIn([path, None, None], self.whole)
        with mock.patch.object(fsworker, "_names", lambda p: None):
            self.assertIsNone(self.near())


class TheBytecodePythonKept(_Tree):
    """Python carga __pycache__/a.….pyc en lugar de a.py si la cabecera casa; cuenta el que no sale de a.py."""

    def setUp(self):
        super().setUp()
        self.put("c/a.py", code=SOURCE.decode())
        self.a = os.path.join(self.d, "a.py")

    def compile(self, path=None, optimize=0):
        return py_compile.compile(path or self.a, doraise=True, optimize=optimize)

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
        self.assertEqual(digest, hashlib.sha256(marshal.dumps(code)).hexdigest())
        with open(os.path.join(self.d, at), "r+b") as f:
            f.write(head[:8] + b"\1\2\3\4" + head[12:])
        self.near()
        self.assertEqual(self.whole[0][2], digest, "la fecha de la cabecera no cambia lo que es")

    def test_one_of_another_python_counts(self):
        cache = self.compile()
        other = os.path.join(self.d, "__pycache__", "a.cpython-39.pyc")
        with open(cache, "rb") as f:
            data = f.read()
        with open(other, "wb") as f:
            f.write(b"\x61\x0d\r\n" + data[4:])
        self.assertEqual(self.near(), ["__pycache__/a.cpython-39.pyc", "a.py"])

    def test_without_its_source_python_does_not_look_at_it(self):
        self.put("c/__pycache__/b.cpython-313.pyc", "c/__pycache__/nota.txt", "c/__pycache__/a.py")
        self.assertEqual(self.near(), ["a.py"])

    def test_in_the_packages_too(self):
        self.put("c/paq/sub/m.py", code="x = 1\n")
        self.put("c/paq/sub/__pycache__/m.cpython-313.pyc", code="otra cosa")
        self.assertEqual(self.near(), ["a.py", "paq/sub/__pycache__/m.cpython-313.pyc", "paq/sub/m.py"])

    def test_one_too_long_is_not_compared(self):
        at = os.path.relpath(self.compile(), self.d)
        with mock.patch.object(fsworker, "SOURCE_CAP", 300):       # menos que la fuente y que su bytecode
            self.near()
        self.assertEqual([m[2] for m in self.whole if m[0].endswith(at)], [None])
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
        self.addCleanup(lambda: [fsworker._idle.pop().kill() for _ in range(len(fsworker._idle))])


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
                     ("10 ** 20", "10 ** 20 + 1"), ("None", "...")):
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

    def test_what_is_not_bytecode(self):
        good = marshal.dumps(self.code)
        for bad in (b"", b"\0", b"N", b"c", b"x" * 99, good[:-9], good[:40], b"r" + struct.pack("<i", 5), b"\xa8r\0\0\0\0",
                    b"s" + struct.pack("<i", -1), b"(" + struct.pack("<i", 2 ** 31 - 1), b"(" + struct.pack("<i", -4),
                    b")\1" * 100_000, b"l" + struct.pack("<i", -2 ** 31), b"R\0"):
            self.assertFalse(self.same(bad), bad[:12])
        # un conjunto de pares de pares…: lo que se recorre tiene un tope
        nest = b"\xa9\x02" + b"z\1a" * 2
        for i in range(60):
            nest = b"\xa9\x02" + nest + b"r" + struct.pack("<i", 60 - i)
        self.assertFalse(self.same(b"<" + struct.pack("<i", 1) + nest))
        self.assertFalse(pycache.compiled_from(SOURCE, b"\0\0\r\n" + bytes(12) + good, "a.cpython-313.pyc"))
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
