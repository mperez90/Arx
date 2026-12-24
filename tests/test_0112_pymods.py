"""Los módulos que Python carga de sus directorios y que no puso un paquete (0.1.2): se dicen una vez, agrupados por
instalación, y no lo que instaló un paquete ni el bytecode que Python guarda de sus fuentes."""
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx import config  # noqa: E402
from arx.modules import baseline, fsworker, pkgdb, pkgtx, provenance, pycache, pymods, response  # noqa: E402
from arx.modules.response import policy  # noqa: E402


class _Host(unittest.TestCase):
    """Un servidor con la biblioteca de un Python, el directorio de los paquetes y el de pip."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.std, self.dist, self.pip = (os.path.join(self.root, d) for d in ("lib/python3.13", "lib/python3/dist-packages",
                                                                              "local/lib/python3.13/dist-packages"))
        self.packages, self.touched, self.tx = {}, set(), {}
        self.sets, self.accepted, self.records = {}, [], []
        self.where = {self.std: "system", self.dist: "system", self.pip: "system"}
        for d in self.where:
            os.makedirs(d)
        self.put(self.std + "/json/__init__.py", self.std + "/os.py", pkg="libpython")
        self.put(self.dist + "/apt/__init__.py", self.dist + "/six.py", pkg="python3-apt")
        state = tempfile.mkdtemp(dir=self.root)
        self.now = [time.time() + 3600]
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": state, "ARX_LOG_DIR": state}),
                  mock.patch.object(fsworker, "INPROC", True),
                  mock.patch.object(pymods, "interpreters", lambda: {}),
                  mock.patch.object(pymods, "places", lambda _pythons: dict(self.where)),
                  mock.patch.object(pkgdb, "owners", lambda ps: {p: self.owner(p) for p in ps}),
                  mock.patch.object(pkgdb, "owner", self.owner),
                  mock.patch.object(provenance, "intact", self.intact),
                  mock.patch.object(provenance, "_md5sums_files", lambda pkg: [] if pkg == "sin-sumas" else ["x"]),
                  mock.patch.object(pkgtx, "transaction", lambda pkg, ts: self.tx.get(pkg)),
                  mock.patch.object(policy, "_package_manager_running", lambda: self.busy),
                  mock.patch.object(baseline, "adopt_items", lambda key, items: self.sets.setdefault(key, {})),
                  mock.patch.object(baseline, "accept", self.accept),
                  mock.patch.object(response, "record", self.records.append)):
            p.start()
            self.addCleanup(p.stop)
        self.busy = False
        pymods.reset()
        self.addCleanup(pymods.reset)

    def owner(self, path):
        return next((pkg for p, pkg in self.packages.items() if path == p or p.startswith(path + "/")), None)

    def intact(self, path, pkg):
        return None if pkg == "sin-sumas" else path not in self.touched

    def accept(self, key, item):
        self.sets.setdefault(key, {})[item] = 1
        self.accepted.append(item)
        return True

    def put(self, *paths, code="x = 1\n", pkg=None):
        for path in paths:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(code)
            if pkg:
                self.packages[path] = pkg

    def install(self, name, ver, d=None, **files):
        """Como pip: los ficheros, y su RECORD al final."""
        d = d or self.pip
        rows = []
        for rel, code in (files or {f"{name}/__init__.py": f"v = {ver!r}\n", f"{name}/core.py": "y = 2\n"}).items():
            self.put(f"{d}/{rel}", code=code)
            sha = base64.urlsafe_b64encode(hashlib.sha256(code.encode()).digest()).rstrip(b"=").decode()
            rows.append(f"{rel},sha256={sha},{len(code)}")
        self.put(f"{d}/{name}-{ver}.dist-info/RECORD", code="\n".join([*rows, f"{name}-{ver}.dist-info/RECORD,,"]) + "\n")

    def look(self, **kw):
        half = pymods.look(self.sets, now=self.now[0], **kw)
        self.half = half
        known = pymods._known(self.sets)
        return [f for f in pymods._state["open"] if f["item"] not in known]

    def sealed(self):
        """La base ya se selló con lo que hay: lo que no es de un paquete se dice, y desde ahora, lo que cambie."""
        got = self.look()
        self.assertEqual([f["sev"] for f in got if f["sev"] != "info"], [])
        self.assertEqual(self.look(), [])


class WhatChanges(_Host):
    def test_what_was_there_is_normal_and_it_is_said_once(self):
        self.put(self.pip + "/mio.py", self.pip + "/lib/a.py")
        self.assertEqual(self.look(learning=True), [])
        self.assertNotIn(pymods.SET, self.sets)
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["info"])
        self.assertIn(f"{self.pip}/lib, {self.pip}/mio.py", got[0]["detail"])
        self.assertNotIn("apt", got[0]["detail"])
        self.assertIn(pymods.SET, self.sets)
        self.assertEqual(self.look(), [])

    def test_a_file_that_no_package_put_there(self):
        self.sealed()
        self.put(self.dist + "/nuevo.py")
        got = self.look()
        self.assertEqual([(f["sev"], f["kind"], f["set"]) for f in got], [("high", "python_module_new", "python_modules")])
        self.assertIn(f"código de Python nuevo o cambiado en {self.dist}: nuevo.py", got[0]["detail"])
        self.assertEqual(self.look(), got, "sigue ahí hasta que se acepta, y es el mismo aviso")
        self.accept(pymods.SET, got[0]["item"])
        self.assertEqual(self.look(), [])
        os.utime(self.dist + "/nuevo.py")
        self.assertEqual(self.look(), [], "el mismo contenido, tocado")
        self.put(self.dist + "/nuevo.py", code="x = 2\n")
        again = self.look()
        self.assertEqual([f["sev"] for f in again], ["high"])
        self.assertNotEqual(again[0]["item"], got[0]["item"])

    def test_every_way_of_adding_one(self):
        self.sealed()
        for rel in ("json/extra.py", "json/__init__.cpython-313-x86_64-linux-gnu.so", "nuevo/__init__.py", "espacio/dentro/m.py",
                    "suelto.pyc", "numpy.libs/libx-1.2.so"):
            with self.subTest(rel):
                self.put(f"{self.std}/{rel}")
                got = self.look()
                self.assertEqual([f["sev"] for f in got], ["high"])
                self.assertIn(rel, got[0]["detail"])
                os.unlink(f"{self.std}/{rel}")
                self.assertEqual(self.look(), [], "se quitó")
        for rel in ("nota.txt", "no-se-importa.py", "json/datos.json", "con.punto/m.py", "site-packages/m.py"):
            self.put(f"{self.std}/{rel}")
            self.assertEqual(self.look(), [], rel)

    def test_the_file_of_a_package_changed_by_hand(self):
        self.sealed()
        self.put(self.dist + "/six.py", code="x = 'otra'\n")
        self.touched.add(self.dist + "/six.py")
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn("De un paquete, y no como lo instaló: " + self.dist + "/six.py", got[0]["why"])
        self.put(self.dist + "/six.py")                            # como estaba
        self.touched.clear()
        self.assertEqual(self.look(), [])

    def test_a_package_that_is_updated_says_nothing(self):
        self.sealed()
        self.put(self.dist + "/six.py", code="v = 2\n", pkg="python3-apt")
        self.put(self.dist + "/otro/__init__.py", pkg="python3-otro")
        py_compile.compile(self.dist + "/six.py", doraise=True)
        self.assertEqual(self.look(), [])
        self.put(self.dist + "/viejo.py", pkg="sin-sumas")         # de uno que no trae resúmenes, si nació al instalarlo
        self.assertEqual([f["sev"] for f in self.look()], ["high"])
        self.tx["sin-sumas"] = {"t0": 1}
        self.put(self.dist + "/viejo.py", pkg="sin-sumas")
        self.assertEqual(self.look(), [])

    def test_a_link_counts_for_where_it_leads(self):
        self.sealed()
        self.put(self.root + "/share/x.py", pkg="python3-x")
        self.put(self.root + "/tmp/y.py")
        os.symlink(self.root + "/share/x.py", self.dist + "/x.py")
        self.assertEqual(self.look(), [])
        os.symlink(self.root + "/tmp", self.dist + "/y")
        got = self.look()
        self.assertIn("y/y.py", got[0]["detail"])
        self.accept(pymods.SET, got[0]["item"])
        os.symlink("/no/esta", self.dist + "/roto.py")
        self.assertEqual(self.look(), [])

    def test_the_name_of_another_module(self):
        self.sealed()
        self.put(self.pip + "/six.py")
        got = self.look()
        self.assertIn(f"Se llama igual que {self.dist}/six.py, que es de un paquete", got[0]["why"])

    def test_a_zip_or_a_file_that_changes_where_python_looks(self):
        extra = [self.root + "/lib/python313.zip", self.root + "/bin/pyvenv.cfg"]
        self.where.update(dict.fromkeys(extra, "system"))
        self.sealed()
        for path in extra:
            self.put(path)
            got = self.look()
            self.assertEqual([f["sev"] for f in got], ["high"], path)
            self.assertIn(path, got[0]["detail"])
            os.unlink(path)

    def test_what_integrity_already_tells(self):
        self.sealed()
        self.put(self.pip + "/x.pth", self.pip + "/sitecustomize.py", self.std + "/usercustomize.py")
        self.assertEqual(self.look(), [])
        self.put(self.pip + "/sitecustomize/__init__.py", self.pip + "/paq/sitecustomize.py")
        self.assertEqual(len(self.look()), 1)


class WhatPipInstalls(_Host):
    def test_once_for_all_of_it(self):
        self.sealed()
        for name in ("flask", "jinja2", "click"):
            self.install(name, "3.0")
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertIn(f"paquetes de Python instalados con pip en {self.pip} después de sellar la línea base: "
                      "click 3.0, flask 3.0, jinja2 3.0", got[0]["detail"])
        self.assertEqual(self.look(), got)
        self.accept(pymods.SET, got[0]["item"])
        self.assertEqual(self.look(), [])
        shutil.rmtree(self.pip + "/flask")
        shutil.rmtree(self.pip + "/flask-3.0.dist-info")
        self.assertEqual(self.look(), [])
        self.install("flask", "3.0")                               # la misma, otra vez: ya se aceptó
        self.assertEqual(self.look(), [])
        shutil.rmtree(self.pip + "/flask-3.0.dist-info")
        self.install("flask", "3.1")
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertIn(": flask 3.1", got[0]["detail"])

    def test_what_does_not_match_what_it_wrote_down(self):
        self.sealed()
        self.install("flask", "3.0")
        self.put(self.pip + "/flask/core.py", code="y = 3\n")
        self.put(self.pip + "/flask/extra.py")
        got = sorted(self.look(), key=lambda f: f["sev"])
        self.assertEqual([f["sev"] for f in got], ["high", "med"])
        self.assertIn("flask/core.py, flask/extra.py", got[0]["detail"])
        self.assertIn(": flask 3.0", got[1]["detail"])

    def test_while_it_installs(self):
        """Sin el RECORD, que se escribe al final, todavía no se juzga; y no se espera para siempre."""
        self.sealed()
        self.put(self.pip + "/flask/__init__.py")
        self.now[0] = time.time() + 5
        self.assertEqual(self.look(), [])
        self.assertTrue(self.half)
        self.now[0] = time.time() + 3600
        self.busy = True                                           # o un gestor de paquetes a medias
        self.assertEqual(self.look(), [])
        self.assertTrue(self.half)
        with mock.patch.object(pymods, "WAIT_MAX_S", 0.0):
            self.assertEqual([f["sev"] for f in self.look()], ["high"])
        self.assertFalse(self.half)

    def test_while_the_baseline_matures(self):
        self.sealed()
        self.install("flask", "3.0")
        self.put(self.pip + "/suelto.py")
        got = self.look(maturing=True)
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn("flask==3.0@", self.accepted[0])
        self.assertEqual([r["kind"] for r in self.records], ["adopted_while_maturing"])

    def test_many_are_said_in_parts(self):
        self.sealed()
        for i in range(5):
            self.install(f"p{i}", "1")
        with mock.patch.object(pymods, "TOGETHER", 3), mock.patch.object(pymods, "NAMED", 2):
            got = self.look()
        self.assertEqual([len(f["item"].split(",")) for f in got], [3, 2])
        self.assertIn(": p0 1, p1 1 y 1 más", got[0]["detail"])


class TheBytecode(_Host):
    def kept(self, path):
        return py_compile.compile(path, doraise=True)

    def test_what_python_writes_says_nothing(self):
        self.sealed()
        self.kept(self.dist + "/six.py")
        self.kept(self.std + "/json/__init__.py")
        self.put(self.std + "/__pycache__/sin_fuente.cpython-313.pyc")
        self.assertEqual(self.look(), [])

    def test_what_is_not_of_its_source(self):
        self.put(self.root + "/otra.py", code="x = 'otra cosa'\n")
        self.sealed()
        at = self.kept(self.dist + "/six.py")
        shutil.copy(self.kept(self.root + "/otra.py"), at)
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn(f"bytecode de Python guardado que no es lo que sale de compilar su fuente: {at}", got[0]["detail"])
        self.kept(self.dist + "/six.py")
        self.assertEqual(self.look(), [], "Python lo escribió otra vez")

    def test_of_a_python_that_is_not_known(self):
        self.sealed()
        self.kept(self.dist + "/six.py")
        with mock.patch.object(pycache, "_CODE", ()):
            got = self.look()
        self.assertEqual([f["sev"] for f in got], ["low"])
        self.assertIn("que Arx no puede comparar con su fuente", got[0]["detail"])
        self.accept(pymods.SET, got[0]["item"])
        self.kept(self.std + "/os.py")
        self.tx["libpython"] = {"t0": 1}                           # lo escribió la instalación del paquete de su fuente
        with mock.patch.object(pycache, "_CODE", ()):
            self.assertEqual(self.look(), [])

    def test_of_another_python_of_this_server(self):
        """Lo compila él, sin ejecutarlo."""
        source, cache = b"import os\nK = {'a', ('b', 2)}\n", None
        by = fsworker._Compiler(sys.executable, b"\x01\x02\r\n")
        self.addCleanup(by.close)
        code = by.compile(source, 0)
        cache = b"\x01\x02\r\n" + bytes(12) + code
        same = lambda src, data=cache, name="a.cpython-399.pyc", **kw: pycache.compiled_from(src, data, name, **kw)  # noqa: E731
        with mock.patch.object(pycache, "known", lambda _c: True), \
                mock.patch.object(pycache, "_CODE", ((0, 9999, 5, "ooooo-oonoo"),)) if sys.version_info >= (3, 11) else \
                contextlib.nullcontext():
            self.assertIs(same(source, by=by), True)
            self.assertIs(same(source + b"x = 1\n", by=by), False)
            self.assertIs(same(b"print 'no'\n", by=by), False)
            self.assertIsNone(same(source))
            self.assertIsNone(same(source, by=mock.Mock(magic=b"otra")))
            self.assertIs(same(source, by=by), True, "sigue contestando")
            by.close()
            self.assertIs(same(source, by=by), False)
        self.assertEqual(pycache.level("a.cpython-313.opt-2.pyc"), 2)

    def test_the_worker_says_the_same(self):
        at, src = self.kept(self.dist + "/six.py"), self.dist + "/six.py"
        other = os.path.join(os.path.dirname(at), "apt.pyc")
        shutil.copy(at, other)
        self.put(self.dist + "/apt.py", code="z = 9\n")
        pairs = [[at, src], [other, self.dist + "/apt.py"], [at, self.root + "/no"]]
        magic = importlib.util.MAGIC_NUMBER.hex()
        here = fsworker.kept(pairs, None, magic, 9.0)
        self.assertEqual([k[0] for k in here], [True, False, None])
        self.assertEqual(here[0][1][1], os.stat(at).st_ino)
        with mock.patch.object(fsworker, "INPROC", False), mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"}):
            self.assertEqual(fsworker.kept(pairs, None, magic, 9.0), here)
            self.assertEqual(fsworker.tree(self.dist), (lambda: fsworker._tree(self.dist, None, 99))())
        self.assertEqual(len(fsworker.kept(pairs, None, magic, 0.0)), 1, "siempre uno, para acabar algún día")
        with mock.patch.object(fsworker, "KEPT_SOURCE", 2):
            self.assertIsNone(fsworker.kept(pairs[:1], None, magic, 9.0)[0][0])


class TheTree(_Host):
    def test_a_file_a_mark(self):
        got = fsworker.tree(self.std)
        self.assertEqual(sorted(got), ["json", "os.py"])
        self.assertEqual({len(v) for v in got.values()}, {fsworker.MARK})
        files = fsworker.tree(self.std, only="json")["json"]
        self.assertEqual([f[3] for f in files], [got["json"]])
        self.assertEqual(files[0][:2], [self.std + "/json/__init__.py"] * 2)
        self.assertEqual(fsworker.tree(self.root + "/no/esta"), {})
        self.assertIs(fsworker.tree(self.std, limit=1), False)
        os.utime(self.std + "/os.py", (5, 5))
        self.assertNotEqual(fsworker.tree(self.std)["os.py"], got["os.py"])
        self.assertEqual(fsworker.tree(self.std)["json"], got["json"])

    @unittest.skipIf(os.geteuid() == 0, "root lo lista todo")
    def test_what_cannot_be_listed_is_not_nothing(self):
        self.put(self.std + "/cerrado/m.py")
        before = fsworker.tree(self.std)["cerrado"]
        os.chmod(self.std + "/cerrado", 0)
        self.addCleanup(os.chmod, self.std + "/cerrado", 0o755)
        self.assertNotIn(fsworker.tree(self.std)["cerrado"], ("", before))
        os.chmod(self.std, 0)
        self.addCleanup(os.chmod, self.std, 0o755)
        self.assertIsNone(fsworker.tree(self.std))


class WhereItLooks(_Host):
    def test_the_real_ones_of_this_python(self):
        said = pymods._ask(sys.executable)
        self.assertEqual(said["magic"], importlib.util.MAGIC_NUMBER.hex())
        self.assertIn(os.path.dirname(os.path.realpath(json.__file__)), {os.path.join(os.path.realpath(p), "json")
                                                                         for p in said["path"]})
        self.assertTrue(set(said["site"]) <= set(said["path"]))
        with mock.patch.object(pymods.runcmd, "run", return_value=mock.Mock(stdout="nada")):
            self.assertIsNone(pymods._ask(sys.executable))

    def test_only_a_python_of_a_package_is_asked(self):
        from arx.modules import procid
        exe = self.root + "/usr/bin/python3.13"
        self.put(exe, pkg="python3.13")
        os.symlink("python3.13", self.root + "/usr/bin/python3")
        self.put(self.root + "/usr/bin/python3-config", self.root + "/usr/bin/python3.9-dbg")
        asked = []
        with mock.patch.object(pymods, "_WHERE", (self.root + "/usr/bin/",)), \
                mock.patch.object(procid, "trusted_file", lambda p: p), \
                mock.patch.object(pymods, "_ask", lambda p: asked.append(p) or {"path": ["/a"], "site": [], "magic": "aa"}):
            got = REAL_INTERPRETERS()
            self.assertEqual((list(got), got[exe]["path"], asked), ([exe], ["/a"], [exe]))
            self.assertEqual(got[exe]["steers"], sorted([exe + "._pth", self.root + "/usr/bin/python3._pth",
                                                         self.root + "/usr/bin/pyvenv.cfg", self.root + "/usr/pyvenv.cfg"]))
            REAL_INTERPRETERS()
            self.assertEqual(asked, [exe], "no cambió: no se le pregunta otra vez")
            self.put(self.root + "/usr/bin/pyvenv.cfg")            # le cambia dónde busca: no se lanza
            self.assertEqual((REAL_INTERPRETERS()[exe]["path"], asked), ([], [exe]))
            os.unlink(self.root + "/usr/bin/pyvenv.cfg")
            self.assertEqual((REAL_INTERPRETERS()[exe]["path"], len(asked)), (["/a"], 2))
            self.touched.add(exe)
            self.put(exe, code="otro")
            self.assertEqual((REAL_INTERPRETERS()[exe]["path"], len(asked)), ([], 2))

    def test_the_places_of_each(self):
        venv = self.root + "/opt/app/venv"
        site = venv + "/lib/python3.13/site-packages"
        self.put(site + "/m.py", self.root + "/opt/linked/n.py")
        self.put(self.pip + "/x.pth", code=f"# nota\nimport sys\n{self.root}/opt/linked\nno/esta\n")
        pythons = {"/usr/bin/python3.13": {"path": [self.std, self.pip], "site": [self.pip], "magic": "", "steers": []}}
        with mock.patch.object(pymods, "_running", lambda: {("/usr/bin/python3.13", venv + "/bin/python", 0)}):
            got = REAL_PLACES(pythons)
        self.assertEqual({p: k for p, k in got.items() if p.startswith(self.root)},
                         {self.std: "system", self.pip: "system", site: "program", venv + "/lib/python3.13": "program",
                          self.root + "/opt/linked": "program"})

    def test_a_program_that_appears_is_normal_and_then_what_changes_is_told(self):
        self.sealed()
        venv = self.root + "/opt/venv/lib/python3.13/site-packages"
        self.install("flask", "3.0", d=venv)
        self.where[venv] = "program"
        self.assertEqual([f["sev"] for f in self.look()], ["info"])
        del self.where[venv]                                       # ahora no corre, y se sigue mirando
        self.put(venv + "/flask/otro.py")
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])

    def test_who_runs_python(self):
        from arx.modules import containers, privwatch
        proc = self.root + "/proc"
        for pid, exe, argv0 in ((1, "/usr/bin/python3.13", "/opt/v/bin/python"), (2, "/usr/bin/python3.13", "python3"),
                                (3, "/usr/bin/bash", "bash"), (4, "/opt/c/bin/python3.12", "bin/python3.12"),
                                (5, "/usr/bin/python3.13", "/x")):
            os.makedirs(f"{proc}/{pid}")
            os.symlink(exe, f"{proc}/{pid}/exe")
            os.symlink("/opt/c", f"{proc}/{pid}/cwd")
            with open(f"{proc}/{pid}/cmdline", "wb") as f:
                f.write(argv0.encode() + b"\0-m\0x\0")
        uid = os.getuid()
        with mock.patch.object(privwatch, "_loginuid", lambda pid, proc=None: 1000 if pid == 2 else None), \
                mock.patch.object(containers, "of_process", lambda pid: {"id": "x"} if pid == 5 else None):
            got = pymods._running(proc)
        want = {("/usr/bin/python3.13", "/opt/v/bin/python", uid), ("/opt/c/bin/python3.12", "/opt/c/bin/python3.12", uid)}
        self.assertEqual(got, want | ({("/usr/bin/python3.13", None, 0)} if uid == 0 else set()))


class HowItGoes(_Host):
    def test_what_does_not_fit_in_a_turn_goes_on_in_the_next(self):
        self.sealed()
        self.put(*(f"{self.pip}/m{i}.py" for i in range(4)))
        real, left = fsworker.file_hash, [2]

        def slow(path, *a, **kw):
            left[0] -= 1
            return real(path, *a, **kw)
        with mock.patch.object(fsworker, "file_hash", slow), \
                mock.patch.object(pymods.time, "monotonic", lambda: 0.0 if left[0] > 0 else 1e6):
            pymods.look(self.sets, now=self.now[0])
        self.assertEqual(self.look()[0]["sev"], "high")
        self.assertFalse(self.half)
        self.assertEqual(self.look()[0]["paths"][0], self.pip + "/m0.py")

    def test_too_many(self):
        self.sealed()
        with mock.patch.object(pymods, "FILES_MAX", 1):
            got = self.look()
        self.assertEqual({(f["sev"], f["item"].split("|")[0]) for f in got}, {("low", "crowd")})
        self.put(self.pip + "/paq/a.py", self.pip + "/paq/b.py")
        with mock.patch.object(pymods, "ENTRY_MAX", 1):
            got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])

    def test_what_it_knew_is_gone(self):
        self.put(self.pip + "/mio.py")
        self.sealed()
        os.unlink(pymods._store())
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertIn("Lo que Arx sabía de ellos ya no estaba", got[0]["why"])

    def test_the_sweep(self):
        from arx.modules import sensors
        base = {"meta": {"sealed": True}}
        self.sealed()
        self.put(self.pip + "/nuevo.py")
        with mock.patch.object(sensors, "_is_root", lambda: False):
            self.assertEqual(pymods.sweep(base, self.sets), [])
            self.assertFalse(pymods._state["running"])
        with mock.patch.object(sensors, "_is_root", lambda: True), mock.patch.object(baseline, "in_maturation", lambda b: False), \
                mock.patch.object(pymods, "QUIET_S", 0.0):
            self.assertEqual(pymods.sweep(base, self.sets), [])    # se mira aparte
            for _ in range(200):
                if not pymods._state["running"]:
                    break
                time.sleep(0.05)
            got = pymods.sweep(base, self.sets)
            self.assertEqual([f["sev"] for f in got], ["high"])
            self.assertNotIn("paths", got[0])
            self.assertFalse(pymods._state["running"], "hasta dentro de un rato no toca")
            pymods.reset()
            pymods._state["next"] = 1e12
            self.assertEqual(pymods.sweep(base, self.sets), got, "tras reiniciar, lo que estaba sin aceptar")
            self.accept(pymods.SET, got[0]["item"])
            self.assertEqual(pymods.sweep(base, self.sets), [])

    def test_a_package_manager_that_does_not_answer(self):
        with mock.patch.object(pymods, "look", side_effect=pkgdb.NoAnswer("ocupado")):
            pymods._go({}, False, False)
        self.assertLess(pymods._state["next"] - time.monotonic(), pymods.AGAIN_S + 1)
        with mock.patch.object(pymods, "look", return_value=False):
            pymods._go({}, False, False)
        self.assertGreater(pymods._state["next"] - time.monotonic(), pymods.EVERY_S - 5)

    def test_it_can_be_accepted(self):
        self.assertIn("python_module_new", __import__("arx.kinds", fromlist=["x"]).FINDING_KINDS)
        with open(baseline.__file__, encoding="utf-8", newline="\n") as f:
            self.assertIn('"python_modules"', f.read())


REAL_INTERPRETERS, REAL_PLACES = pymods.interpreters, pymods.places

if __name__ == "__main__":
    unittest.main()
