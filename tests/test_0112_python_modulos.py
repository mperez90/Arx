"""Lo que un guion de Python carga de su propio directorio (0.1.2): lo que importa, lo que se llama como una biblioteca, y
todo cuando no se sabe qué importa. Con los nombres de /usr/bin y de las bibliotecas tal como los deja la distribución
(tests/data/python-dirs-*.json: nombre, tipo y a dónde apunta cada enlace)."""
import glob
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import fsworker, fusefence, pyimports  # noqa: E402

# lo que setuptools escribe en /usr/bin para un paquete con puntos de entrada (el de borg en Debian 13)
WRAPPER = b"""#!/usr/bin/python3
# EASY-INSTALL-ENTRY-SCRIPT: 'borgbackup==1.4.0','console_scripts','borg'
import re
import sys

# for compatibility with easy_install; see #2198
__requires__ = 'borgbackup==1.4.0'

try:
    from importlib.metadata import distribution
except ImportError:
    try:
        from importlib_metadata import distribution
    except ImportError:
        from pkg_resources import load_entry_point


def importlib_load_entry_point(spec, group, name):
    dist_name, _, _ = spec.partition('==')
    matches = (
        entry_point
        for entry_point in distribution(dist_name).entry_points
        if entry_point.group == group and entry_point.name == name
    )
    return next(matches).load()


globals().setdefault('load_entry_point', importlib_load_entry_point)


if __name__ == '__main__':
    sys.argv[0] = re.sub(r'(-script\\.pyw?|\\.exe)?$', '', sys.argv[0])
    sys.exit(load_entry_point('borgbackup==1.4.0', 'console_scripts', 'borg')())
"""


class WhatAFileAsksFor(unittest.TestCase):
    def names(self, code):
        return set(pyimports.wanted(code.encode()).names)

    def test_the_first_part_of_each_import(self):
        self.assertEqual(self.names("import a, b.c as d\nfrom e.f import g\ndef h():\n  try:\n    import i\n  except E: pass\n"
                                    "from . import no\nfrom .no import x\nfrom .. import no\n"), {"a", "b", "e", "i"})
        self.assertEqual(self.names("x = 1\n"), set())

    def test_by_a_name_that_is_not_written(self):
        for code in ("import importlib\nimportlib.import_module(x)", "from importlib import import_module", "import importlib as i",
                     "import importlib.util", "from importlib.machinery import SourceFileLoader", "import importlib\nf(importlib)",
                     "from importlib import *", "import importlib.metadata\nimportlib.reload(x)", "__import__(x)", "exec(x)",
                     "eval(x)", "import runpy", "from runpy import run_path", "import pkgutil", "import imp", "import ctypes",
                     "from cffi import FFI", "import builtins", "import sys\nsys.path.insert(0, x)", "from sys import path",
                     "from sys import *", "import site", "f = __import__", "import zipimport"):
            self.assertTrue(pyimports.wanted(code.encode()).dynamic, code)
        for code in ("import importlib.metadata", "from importlib.metadata import distribution", "import importlib.resources as r",
                     "from importlib import metadata, resources", "import importlib\nimportlib.metadata.version(x)",
                     "import os\nos.execvp(x, y)\nos.path.join(a)", "import sys\nsys.argv", "from sys import argv", "db.exec(x)",
                     "x = 'importlib exec eval'", "import re\nre.compile(x)", "from importlib.abc import Loader"):
            self.assertFalse(pyimports.wanted(code.encode()).dynamic, code)

    def test_entry_points(self):
        for code in ("import importlib.metadata", "from importlib.metadata import distribution", "from importlib import metadata",
                     "import importlib_metadata", "from pkg_resources import load_entry_point"):
            self.assertTrue(pyimports.wanted(code.encode()).entry, code)
        for code in ("import importlib.resources", "import metadata", "from importlib import resources"):
            self.assertFalse(pyimports.wanted(code.encode()).entry, code)
        got = pyimports.wanted(WRAPPER)
        self.assertEqual((got.dynamic, got.entry), (False, True))
        self.assertEqual(got.names, {"re", "sys", "importlib", "importlib_metadata", "pkg_resources"})

    def test_what_does_not_read_as_python(self):
        import warnings
        for code in (b"print 'dos'\n", b"def (:\n", b"\x00", b"\xff\xfe", b"#coding: no-existe\nx=1", b"(" * 5000,
                     b"-" * 200_000 + b"1"):
            self.assertIsNone(pyimports.wanted(code), code[:20])
        self.assertEqual(pyimports.wanted("# -*- coding: latin-1 -*-\nimport a\nx = '\xe1'\n".encode("latin-1")).names, {"a"})
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            self.assertEqual(pyimports.wanted(b"import a\nx = '\\d'\n").names, {"a"})
        self.assertEqual(seen, [])


class _Tree(unittest.TestCase):
    """Un directorio con un guion, y una biblioteca aparte."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.d, self.lib = os.path.join(self.root, "c"), os.path.join(self.root, "lib")
        self.put("lib/os.py", "lib/json/__init__.py", "lib/_bz2.cpython-313-aarch64-linux-gnu.so", "lib/LICENSE.txt")
        p = mock.patch.object(fsworker, "INPROC", True)
        p.start()
        self.addCleanup(p.stop)

    def put(self, *names, code=None):
        for name in names:
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"# {name}\n" if code is None else code)

    def near(self, code=None, script="c/copia.py", limit=100, libs=None):
        if code is not None:
            self.put(script, code=code)
        got = fsworker.modules(os.path.join(self.root, script), [self.lib] if libs is None else libs, limit)
        self.whole = got
        return None if got is None else [os.path.relpath(m[0], self.d) for m in got]


class WhatCounts(_Tree):
    def test_nothing_that_it_does_not_load(self):
        self.put("c/a.py", "c/ld.so", "c/b.pyc", "c/paq/__init__.py", "c/datos/x.py")
        self.assertEqual(self.near("import re\nimport os\n"), [])
        before = self.whole
        self.put("c/a.py", "c/nuevo.py", code="x = 2\n")
        self.assertEqual(self.near(), before)

    def test_what_it_imports_itself_or_through_another(self):
        self.put("c/a.py", code="import b\n")
        self.put("c/b.py", code="from paq.x import y\n")
        self.put("c/paq/__init__.py", "c/paq/x.py", "c/paq/sub/z.py", "c/otro.py", "c/paq/nota.txt", "c/paq/__pycache__/x.py")
        self.assertEqual(self.near("import a\n"), ["a.py", "b.py", "paq/__init__.py", "paq/sub/z.py", "paq/x.py"])
        st = os.stat(os.path.join(self.d, "a.py"))
        self.assertEqual(self.whole[0], [os.path.join(self.d, "a.py"), [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                                                        st.st_ctime_ns], hashlib.sha256(b"import b\n").hexdigest()])
        self.put("c/paq/x.py", code="import otro\n")                 # lo que importa un módulo de un paquete, también
        self.assertIn("otro.py", self.near())

    def test_a_folder_without_init_is_imported_by_its_name(self):
        self.put("c/datos/x.py", "c/json/x.py")
        self.assertEqual(self.near("import datos.x\nimport json\n"), ["datos/x.py"])       # json, la de la biblioteca
        self.put("c/hondo/mas/y.py")
        self.assertEqual(self.near("import hondo.mas.y\n"), ["hondo/mas/y.py"], "sin nada suyo en el primer nivel")

    def test_what_is_called_like_a_library_whoever_imports_it(self):
        self.put("c/os.py", code="import resto\n")
        self.put("c/resto.py", "c/json/__init__.py", "c/_bz2.so", "c/LICENSE.py", "c/libre.py")
        self.assertEqual(self.near("x = 1\n", libs=[self.lib, "/no/esta"]),
                         ["LICENSE.py", "_bz2.so", "json/__init__.py", "libre.py", "os.py", "resto.py"])   # _bz2.so es opaco
        os.unlink(os.path.join(self.d, "_bz2.so"))
        self.assertEqual(self.near(), ["json/__init__.py", "os.py", "resto.py"])
        with mock.patch.object(fsworker, "_glob", lambda pat, limit: [self.lib] if pat == "/x/python3*" else []):
            self.assertEqual(self.near(libs=["/x/python3*"]), ["json/__init__.py", "os.py", "resto.py"])

    def test_everything_when_it_is_not_known(self):
        self.put("c/a.py", "c/ld.so", "c/b.pyc", "c/paq/__init__.py", "c/datos/x.py", "c/json/x.py", "c/vacio/nota.txt",
                 "c/no-vale.py", "c/.oculto.py", "c/nota.txt", "c/hondo/mas/y.py", "c/__pycache__/a.cpython-313.pyc")
        want = ["a.py", "b.pyc", "datos/x.py", "ld.so", "paq/__init__.py"]
        for name, code in (("dinámico", "exec(x)\n"), ("ilegible", "print 'dos'\n")):
            self.assertEqual(self.near(code), want, name)
        self.assertEqual(self.near("x = 1\n", libs=[]), sorted([*want, "json/x.py"]), "sin su biblioteca")
        self.assertEqual(self.near(libs=["/no/esta"]), sorted([*want, "json/x.py"]))
        self.put("c/a.py", code="import runpy\n")
        self.assertEqual(self.near("import a\n"), want, "por otro que importa")
        self.put("c/a.py", code="x = 1\n")
        self.assertEqual(self.near("import ld\n"), want, "compilado")
        self.assertEqual(self.near("import b\n"), want, "un .pyc suelto")
        self.put("c/b.py", code="x = 1\n")
        self.assertEqual(self.near("import b\n"), ["b.py", "b.pyc"], "el .pyc junto a su .py")
        with mock.patch.object(fsworker, "SOURCE_CAP", 5):
            self.assertIn("datos/x.py", self.near("import re  # largo\n"))

    def test_entry_points_next_to_it(self):
        self.put("c/a.py")
        self.assertEqual(self.near(WRAPPER.decode()), [])
        self.put("c/borg-1.dist-info/METADATA", "c/borg-1.dist-info/entry_points.txt")
        self.assertEqual(self.near(), ["a.py", "borg-1.dist-info/entry_points.txt"])
        self.assertEqual(self.near("import re\n"), [], "quien no los usa")
        shutil.rmtree(os.path.join(self.d, "borg-1.dist-info"))
        self.put("c/x.egg-link")
        self.assertEqual(self.near(WRAPPER.decode()), ["a.py", "x.egg-link"])
        os.unlink(os.path.join(self.d, "x.egg-link"))
        self.put("c/y.egg/EGG-INFO/entry_points.txt")
        self.near()
        self.assertIn([os.path.join(self.d, "y.egg"), None, None], self.whole)       # no se mira por dentro: no se sabe

    def test_the_folder_of_the_real_file(self):
        self.put("c/a.py", "otro/a.py")
        self.near("import a\n")
        os.symlink(os.path.join(self.d, "copia.py"), os.path.join(self.root, "otro", "lanza"))
        self.assertEqual(self.near(script="otro/lanza"), ["a.py"])
        self.assertIsNone(self.near(script="no-esta.py"))

    def test_a_script_that_lives_in_a_library(self):
        """El de /usr/bin/pdb3 es un enlace a la biblioteca estándar: sus vecinos son ella, no la tapan."""
        self.put("lib/pdb.py", code="import os\n")
        self.assertEqual(self.near(script="lib/pdb.py"), ["../lib/os.py"])

    def test_links(self):
        os.makedirs(self.d)
        os.symlink("/no/esta.py", os.path.join(self.d, "roto.py"))
        os.symlink(self.d, os.path.join(self.d, "vuelta"))
        self.put("c/paq/__init__.py", "c/z.py")
        os.symlink(os.path.join(self.d, "paq"), os.path.join(self.d, "paq", "otra"))
        self.assertEqual(self.near("import roto, vuelta, paq\n"), ["paq/__init__.py"])
        self.assertEqual(self.near("exec(x)\n"), ["paq/__init__.py", "z.py"])
        os.symlink(os.path.join(self.root, "lib", "os.py"), os.path.join(self.d, "enlace.py"))
        self.assertEqual(self.near("import enlace\n"), ["enlace.py"])
        self.assertEqual(self.whole[0][2], hashlib.sha256(b"# lib/os.py\n").hexdigest())

    def test_how_many(self):
        self.put(*(f"c/m{i}.py" for i in range(40)), "c/paq/__init__.py", "c/paq/x.py")
        self.assertEqual(self.near("import m1\n", limit=1), ["m1.py"], "los que no carga no cuentan")
        self.assertEqual(len(self.near("import m1, m2\n", limit=2)), 2)
        self.assertIsNone(self.near("import m1, m2, m3\n", limit=2))
        self.assertIsNone(self.near("import paq\n", limit=1))
        self.put(*(f"c/ancho/d{i}/nota.txt" for i in range(30)), "c/ancho/__init__.py")
        self.assertIsNone(self.near("import ancho\n", limit=20), "directorios sin nada que cargar: también son trabajo")
        self.assertEqual(self.near("import ancho\n", limit=40), ["ancho/__init__.py"])
        shutil.rmtree(os.path.join(self.d, "ancho"))
        self.assertIsNone(self.near("exec(x)\n", limit=41))
        self.assertEqual(len(self.near("exec(x)\n", limit=42)), 42)

    def test_what_does_not_let_itself_be_read_is_said(self):
        self.put("c/paq/__init__.py", "c/paq/sub/x.py", "c/a.py")
        self.near("import paq\n")
        opened, looked = fusefence.safe_open, fusefence.safe_stat

        def shut(name):
            path = os.path.join(self.d, name)
            no = lambda: fusefence._no("risky")  # noqa: E731
            return mock.patch.multiple(
                fusefence, safe_open=lambda p, *a, **k: no() if p == path else opened(p, *a, **k),
                safe_stat=lambda p, follow=True: no() if p == path else looked(p, follow=follow))
        for name in ("paq", "paq/sub", "paq/__init__.py"):
            with shut(name):
                self.near()
                self.assertIn([os.path.join(self.d, name), None, None], self.whole, name)
        with shut("a.py"):
            self.assertEqual(self.near("import paq\n"), ["paq/__init__.py", "paq/sub/x.py"])
            self.near("import a\n")
            self.assertIn([os.path.join(self.d, "a.py"), None, None], self.whole)
        with mock.patch.object(fsworker, "_names", lambda p: None):
            self.assertIsNone(self.near())
        names, sub = fsworker._names, os.path.join(self.d, "paq", "sub")
        with mock.patch.object(fsworker, "_names", lambda p: None if p == sub else names(p)):       # se ve, y no se lista
            self.near("import paq\n")
        self.assertIn([sub, None, None], self.whole)

    def test_what_is_too_long_to_be_read(self):
        """No se analiza, y su resumen es el del fichero entero."""
        self.put("c/a.py", code="import b\n" + "# largo\n" * 20)
        self.put("c/b.py", "c/otro.py")
        whole = hashlib.sha256(b"import b\n" + b"# largo\n" * 20).hexdigest()
        self.assertEqual(self.near("import a\n"), ["a.py", "b.py"])
        with mock.patch.object(fsworker, "SOURCE_CAP", 40):
            self.assertEqual(self.near(), ["a.py", "b.py", "otro.py"])
            self.assertEqual(self.whole[0][2], whole)
            self.put("c/a.py", "c/copia.py", code="x = 1\n" + "# largo\n" * 20)
            self.assertEqual(self.near(), ["a.py", "b.py", "otro.py"], "el propio guion")


class TheFoldersOfADistribution(_Tree):
    """Con los nombres de verdad: ningún guion de /usr/bin cuenta con lo que otro paquete dejó ahí."""

    def lay(self, path):
        """El árbol de un fichero de nombres, con cada fichero vacío y cada enlace apuntando dentro del árbol."""
        with open(path, encoding="utf-8", newline="\n") as f:
            dirs = json.load(f)
        for d, names in dirs.items():
            os.makedirs(self.root + d, exist_ok=True)
            for name, kind, *to in names:
                at = os.path.join(self.root + d, name)
                if os.path.lexists(at):
                    continue
                if kind == "l":
                    end = self.root + os.path.normpath(os.path.join(d, to[0]))
                    os.symlink(end, at)
                    if ".so" in name and not os.path.lexists(end):
                        os.makedirs(os.path.dirname(end), exist_ok=True)
                        open(end, "wb").close()
                elif kind == "d":
                    os.makedirs(at)
                else:
                    open(at, "wb").close()
        self.d = self.root + "/usr/bin"
        return dirs, [self.root + d for d in dirs if "/python" in d]

    def test_a_backup_program_of_each(self):
        found = sorted(glob.glob(os.path.join(HERE, "data", "python-dirs-*.json")))
        self.assertTrue(found)
        for path in found:
            with self.subTest(os.path.basename(path)):
                shutil.rmtree(self.root + "/usr", True)
                dirs, libs = self.lay(path)
                self.assertGreater(len(dirs["/usr/bin"]), 300)
                self.assertGreaterEqual(len(libs), 3)
                for name in ("usr/bin/borg", "usr/bin/copia-nueva", "usr/sbin/copia-nueva"):
                    if os.path.lexists(os.path.join(self.root, name)):
                        os.unlink(os.path.join(self.root, name))
                    self.assertEqual(self.near(WRAPPER.decode(), script=name, libs=libs), [], name)
                installed = {n[0] for d in dirs for n in dirs[d] if d.endswith("-packages")}
                self.put("usr/bin/borg.py", "usr/bin/metadata.py", "usr/bin/json.py", "usr/bin/otro_paquete.py")
                self.assertEqual(self.near(script="usr/bin/borg", libs=libs), ["borg.py"] * ("borg" in installed) + ["json.py"])


if __name__ == "__main__":
    unittest.main()
