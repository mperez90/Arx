"""Los módulos que Python carga de sus directorios y que no puso un paquete (0.1.2): se dicen una vez, agrupados por
instalación, y no lo que instaló un paquete ni el bytecode que Python guarda de sus fuentes."""
import base64
import hashlib
import importlib.util
import json
import os
import py_compile
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import baseline, fsworker, pkgdb, pkgtx, piprun, provenance, pycache, pymods, response  # noqa: E402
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
        self.now, self.runs, self.n = [None], [], 0
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": state, "ARX_LOG_DIR": state}),
                  mock.patch.object(fsworker, "INPROC", True),
                  mock.patch.object(pymods, "QUIET_S", 0.0),
                  mock.patch.object(pymods.piprun, "runs", lambda: list(self.runs)),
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
        return None if pkg in ("sin-sumas", "con-sumas") else path not in self.touched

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

    def ran(self, exe="/usr/bin/pip3", born=1.0):
        """Se vio correr ese instalador."""
        self.runs.append([time.time(), exe, born])

    def later(self):
        """Pasó el rato en que aún puede estar instalando."""
        self.runs.clear()
        with open(pymods._store(), encoding="utf-8", newline="\n") as f:
            saved = json.load(f)
        with open(pymods._store(), "w", encoding="utf-8", newline="\n") as f:
            json.dump({**saved, "runs": []}, f)

    def install(self, name, ver, d=None, seen=True, **files):
        """Como pip: los ficheros, y su RECORD al final."""
        d = d or self.pip
        if seen:
            self.ran()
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
        time.sleep(0.02)                                           # la fecha de un fichero va a saltos de unos milisegundos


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

    def test_the_file_of_a_package_that_pip_wrote_over(self):
        self.sealed()
        self.touched.add(self.dist + "/six.py")
        self.install("six", "2", d=self.dist, **{"six.py": "v = 2\n"})
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn("De un paquete, y no como lo instaló: " + self.dist + "/six.py", got[0]["why"])

    def test_what_was_accepted_is_not_kept_open(self):
        self.sealed()
        with mock.patch.object(pymods, "SUMS_MAX", 0):             # sin sitio para recordar su contenido
            self.put(self.pip + "/mio.py")
            self.accept(pymods.SET, self.look()[0]["item"])
            os.utime(self.pip + "/mio.py")
            self.look()
            self.assertEqual(pymods._state["open"], [])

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
        self.tx["con-sumas"] = {"t0": 1}                           # uno que los trae, y de ese fichero no lo sabe decir
        self.put(self.dist + "/raro.py", pkg="con-sumas")
        self.assertEqual([f["sev"] for f in self.look()], ["high"])

    def test_a_directory_that_a_python_of_the_system_begins_to_look_in(self):
        """Lo que aparece con un Python nuevo del sistema no se da por normal: se mira."""
        self.sealed()
        new = self.root + "/lib/python3.14"
        self.where[new] = "system"
        self.put(new + "/os.py", pkg="libpython3.14")
        self.assertEqual(self.look(), [])
        other = self.root + "/lib/python3.15"
        self.where[other] = "system"
        self.put(other + "/mio.py")
        self.assertEqual([f["sev"] for f in self.look()], ["high"])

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
        got = self.look()
        self.assertEqual(len(got), 1)
        self.assertIn("paq/sitecustomize.py, sitecustomize/__init__.py", got[0]["detail"])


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

    def test_when_not_every_list_can_be_read(self):
        self.sealed()
        self.install("flask", "3.0")
        real, cut = fsworker.glob_all, fsworker.Hits()
        cut.cut = True
        for some in (None, cut):
            with mock.patch.object(fsworker, "glob_all",
                                   lambda pat, *a, some=some, **kw: some if "dist-info" in pat else real(pat, *a, **kw)):
                self.assertEqual((self.look(), self.half), ([], True))
        got = self.look()                                          # en la siguiente vuelta, lo mismo que sin ese corte
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertIn(": flask 3.0", got[0]["detail"])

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
        quiet = mock.patch.object(pymods, "QUIET_S", 60.0)
        quiet.start()
        self.addCleanup(quiet.stop)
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
        self.later()
        self.install("click", "8.1", seen=False)
        self.assertEqual([f["sev"] for f in self.look(maturing=True)], ["high", "high"], "no se vio a pip")
        self.assertEqual(len(self.accepted), 1)

    def test_that_pip_ran_is_seen_not_read(self):
        """El RECORD lo puede escribir quien pone los ficheros."""
        self.sealed()
        self.install("flask", "3.0", seen=False)
        got = self.look()
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn(f"paquetes de Python en {self.pip} que dicen que los instaló pip, y Arx no lo vio correr: flask 3.0",
                      got[0]["detail"])
        self.accept(pymods.SET, got[0]["item"])
        self.assertEqual(self.look(), [])
        self.install("click", "8.1")
        self.install("jinja2", "3.1")
        self.assertEqual([(f["sev"], ": click 8.1, jinja2 3.1" in f["detail"]) for f in self.look()], [("med", True)])

    def test_with_which_arguments_a_python_started(self):
        """Los que dio el núcleo en su exec; ni lo que diga /proc después, ni lo que no se vio, cuentan."""
        self.sealed()
        exe = self.root + "/python3.13"
        self.put(exe, pkg="python3")
        for given, sev in (((time.time(), ["-c", "pass"]), "high"), (None, "high"),
                           ((time.time(), ["-m", "pip", "install", "x"]), "med")):
            with self.subTest(given):
                piprun.reset()
                self.later()
                with mock.patch.object(piprun, "_given", lambda pid, path, given=given: given if path == exe else None):
                    piprun.note(os.getpid(), exe)
                    piprun.on_exec(os.getpid())
                    ran = RUNS()
                self.assertEqual(len(ran), int(sev == "med"))
                self.runs += ran
                name = f"paq{self.n}"
                self.n += 1
                self.install(name, "1", seen=False)
                self.assertEqual({f["sev"] for f in self.look() if name in f["detail"]}, {sev})
        with open(piprun.__file__, encoding="utf-8", newline="\n") as f:
            self.assertNotIn("cmdline", f.read())

    def test_it_says_when_it_does_not_see_them(self):
        self.sealed()
        self.install("flask", "3.0", seen=False)
        with mock.patch.object(piprun, "blind", lambda: "EPERM"):
            self.assertIn("no ve aquí con qué argumentos arranca cada Python (EPERM)", self.look()[0]["why"])
        self.install("click", "8", seen=False)
        with mock.patch.object(piprun, "blind", lambda: None):
            self.assertNotIn("con qué argumentos", self.look()[-1]["why"])

    def test_when_it_ran(self):
        for at, sev in ((-5, "med"), (-1700, "med"), (-2000, "high"), (30, "high")):
            with self.subTest(at):
                self.setUp()
                self.sealed()
                self.runs.append([time.time() + at, "/usr/bin/pip3", 1.0])
                self.install("flask", "3.0", seen=False)
                self.assertEqual([f["sev"] for f in self.look()], [sev])

    def test_which_installer(self):
        """El de un paquete, el que ya estaba, o el que puso una instalación que se vio."""
        self.sealed()
        mine = self.root + "/bin/pip"
        self.put(mine, code="# otro\n")
        self.ran(mine, os.stat(mine).st_ctime)
        self.install("flask", "1", seen=False)
        self.assertEqual([f["sev"] for f in self.look()], ["high"], "un fichero cualquiera que se llama pip")
        self.packages[mine] = "python3-pip"
        self.install("flask", "2", seen=False)
        self.assertEqual(sorted(f["sev"] for f in self.look()), ["high", "med"])
        self.touched.add(mine)
        self.install("flask", "3", seen=False)
        self.assertEqual(self.look()[-1]["sev"], "high", "de un paquete, y cambiado")

    def test_an_installer_that_pip_updated(self):
        self.sealed()
        self.ran()
        self.install("pip", "25.0", seen=False, **{"pip/__init__.py": "v = 25\n", "../../../bin/pip": "# pip 25\n"})
        self.assertEqual([f["sev"] for f in self.look()], ["med"])
        self.later()
        exe = os.path.normpath(self.pip + "/../../../bin/pip")
        self.ran(exe, os.stat(exe).st_ctime)
        self.install("flask", "3.0", seen=False)
        self.assertEqual([f["sev"] for f in self.look()], ["med", "med"])
        self.put(exe, code="# otra cosa\n")
        self.later()
        self.ran(exe, os.stat(exe).st_ctime)
        self.install("click", "8.1", seen=False)
        self.assertEqual([f["sev"] for f in self.look()], ["med", "med", "high"], "no es como lo dejó pip")

    def test_an_installer_from_an_installation_that_was_not_seen(self):
        self.sealed()
        self.install("pip", "25.0", seen=False, **{"pip/__init__.py": "v = 25\n", "../../../bin/pip": "# pip 25\n"})
        first = self.look()
        self.assertEqual([f["sev"] for f in first], ["high"])
        exe = os.path.normpath(self.pip + "/../../../bin/pip")
        self.ran(exe, os.stat(exe).st_ctime)
        self.install("flask", "3.0", seen=False)
        self.assertEqual([f["sev"] for f in self.look()], ["high", "high"])
        self.accept(pymods.SET, first[0]["item"])                  # y si se acepta, vale
        self.install("click", "8.1", seen=False)
        self.assertEqual([f["sev"] for f in self.look()], ["high", "med"])

    def test_the_same_content_is_not_a_change(self):
        """Cambiar el dueño o los permisos de todo, o volver a copiarlo, no cambia lo que se carga."""
        self.install("flask", "3.0", seen=False)
        self.put(self.pip + "/mio.py", self.pip + "/grande/a.py")
        self.sealed()
        self.assertFalse(self.half)

        def again():
            for at, _dirs, files in os.walk(self.pip):
                for name in files:
                    shutil.copy(f"{at}/{name}", self.root + "/copia")
                    os.replace(self.root + "/copia", f"{at}/{name}")
        again()
        self.assertEqual(self.look(), [])
        self.install("click", "8.1")
        self.put(self.pip + "/otro.py")
        got = self.look()
        self.assertEqual(sorted(f["sev"] for f in got), ["high", "med"])
        again()
        self.assertEqual(sorted(f["item"] for f in self.look()), sorted(f["item"] for f in got), "sigue sin aceptarse")
        for f in got:
            self.accept(pymods.SET, f["item"])
        self.assertEqual(self.look(), [])
        self.put(self.pip + "/nuevo.py")
        self.accept(pymods.SET, self.look()[0]["item"])
        again()
        self.assertEqual(self.look(), [], "lo que había y lo que se aceptó, cada cosa por su lado")
        self.put(self.pip + "/mio.py", code="x = 'otra'\n")
        self.assertEqual([f["sev"] for f in self.look()], ["high"])
        self.assertIn("mio.py", self.look()[0]["detail"])

    def test_a_list_from_before_the_baseline(self):
        """El RECORD ya estaba al sellar, aunque no se recuerde su contenido."""
        self.install("flask", "3.0", seen=False)
        with mock.patch.object(pymods, "SUMS_MAX", 0):
            self.sealed()
            os.utime(self.pip + "/flask/core.py")
            self.assertEqual([f["sev"] for f in self.look()], ["med"])

    def test_a_list_written_after_is_not_from_before(self):
        self.install("flask", "3.0")
        rec = self.pip + "/flask-3.0.dist-info/RECORD"
        for began, there in ((time.time() - 100, False), (time.time() + 1, True)):
            sums = {}
            self.assertIs(pymods._learn(self.pip, fsworker.tree(self.pip), sums, began, "", time.monotonic() + 60), True)
            self.assertEqual(rec in sums, there)
        self.put(self.pip + "/mio.py", self.pip + "/otro.py")
        tree, sums = fsworker.tree(self.pip), {}
        time.sleep(0.02)
        self.put(self.pip + "/mio.py", code="x = 2\n")             # cambió después de darse por normal
        pymods._learn(self.pip, tree, sums, time.time(), "", time.monotonic() + 60)
        self.assertEqual([p for p in sums if p.endswith(".py")], [self.pip + "/otro.py"])

    def test_what_changes_while_it_is_read(self):
        self.sealed()
        self.put(self.pip + "/mio.py")
        real = fsworker.file_hash

        def moved(path, *a, **kw):
            got = real(path, *a, **kw)
            return {**got, "st": {**got["st"], "ctime_ns": got["st"]["ctime_ns"] + 1}}
        with mock.patch.object(fsworker, "file_hash", moved):
            self.assertEqual(self.look(), [])
            self.assertTrue(self.half)
        self.assertEqual([f["sev"] for f in self.look()], ["high"])

    def test_what_was_installed_while_it_was_being_learned(self):
        self.put(self.pip + "/mio.py")
        with mock.patch.object(pymods, "_learn", lambda d, tree, sums, began, done, until: done):
            self.look()
            self.assertTrue(self.half)
        time.sleep(0.02)
        self.install("flask", "3.0", seen=False)
        self.put(self.pip + "/mio.py", code="x = 2\n")
        got = self.look()
        self.assertFalse(self.half)
        self.assertEqual([f["sev"] for f in got], ["high", "high"])
        os.utime(self.pip + "/mio.py")
        os.utime(self.pip + "/flask/core.py")
        self.assertEqual(sorted({f["sev"] for f in self.look()}), ["high"])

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
        at = self.kept(self.dist + "/six.py")
        with mock.patch.object(pycache, "_CODE", ()):
            got = self.look()
            self.assertEqual([f["sev"] for f in got], ["med"])
            self.assertIn(f"bytecode de Python guardado que Arx no puede comparar con su fuente: {at}", got[0]["detail"])
            self.accept(pymods.SET, got[0]["item"])
            os.utime(at)
            self.assertEqual(self.look(), [], "el mismo")
            with open(at, "ab") as f:
                f.write(b"mas")
            self.assertEqual([f["sev"] for f in self.look()], ["med"], "y otro, se vuelve a decir")
            os.unlink(at)
            self.kept(self.std + "/os.py")
            self.tx["libpython"] = {"t0": 1}                       # lo escribió la instalación del paquete de su fuente
            self.assertEqual(self.look(), [])
            self.packages[at] = "python3-apt"                      # el de un paquete, y no como lo dejó
            self.kept(self.dist + "/six.py")
            self.touched.add(at)
            self.assertEqual([f["sev"] for f in self.look()], ["high"])

    def test_of_another_version_with_what_was_installed(self):
        """Se dice con la instalación, o con el fichero, de los que es."""
        self.sealed()
        self.install("flask", "3.0")
        self.put(self.pip + "/suelto.py")
        for rel in ("/flask/core.py", "/flask/__init__.py", "/suelto.py"):
            self.kept(self.pip + rel)
        with mock.patch.object(pycache, "_CODE", ()):
            got = {f["sev"]: f for f in self.look()}
            self.assertEqual(sorted(got), ["high", "med"])
            self.assertIn("2 de sus ficheros compilados (.pyc) son de otra versión de Python", got["med"]["why"])
            self.assertIn("1 de sus ficheros compilados (.pyc) son de otra versión de Python", got["high"]["why"])
            for f in got.values():
                self.accept(pymods.SET, f["item"])
            for at, _dirs, files in os.walk(self.pip):
                for name in files:
                    os.utime(f"{at}/{name}")
            self.assertEqual(self.look(), [])
            for rel in ("/flask/core.py", "/flask/__init__.py"):       # la misma instalación, con otro bytecode
                os.utime(self.pip + rel)
            with open(pycache_of(self.pip + "/flask/core.py"), "ab") as f:
                f.write(b"mas")
            got = self.look()
            self.assertEqual([f["sev"] for f in got], ["med"])
            self.assertIn("flask/__pycache__/core", got[0]["detail"])
            self.accept(pymods.SET, got[0]["item"])
            with open(self.pip + "/flask-3.0.dist-info/RECORD", "a", encoding="utf-8", newline="\n") as f:
                f.write("flask-3.0.dist-info/INSTALLER,,\n")         # la lista, escrita otra vez, con los mismos ficheros
            for rel in ("/flask/core.py", "/flask/__init__.py"):
                os.utime(self.pip + rel)
            with open(pycache_of(self.pip + "/flask/core.py"), "ab") as f:
                f.write(b"mas")
            got = self.look()
            self.assertEqual([(f["sev"], "flask/__pycache__/core" in f["detail"]) for f in got], [("med", True)])

    def test_what_there_was_no_time_for(self):
        """Lo que el trabajador no llegó a comparar se queda para la vuelta siguiente."""
        self.sealed()
        self.kept(self.dist + "/six.py")
        with mock.patch.object(fsworker, "kept", lambda pairs, _s: []):
            self.assertEqual(self.look(), [])
            self.assertTrue(self.half)
        self.assertEqual(self.look(), [])
        self.assertFalse(self.half)
        at = pycache_of(self.dist + "/six.py")
        real = fsworker.kept

        def moved(pairs, seconds):
            return [[ok, [*st[:4], st[4] + 1]] for ok, st in real(pairs, seconds)]
        os.utime(at)
        with mock.patch.object(fsworker, "kept", moved):           # cambió mientras se comparaba
            self.assertEqual(self.look(), [])
            self.assertTrue(self.half)

    def test_the_worker_says_the_same(self):
        at, src = self.kept(self.dist + "/six.py"), self.dist + "/six.py"
        other = os.path.join(os.path.dirname(at), "apt.pyc")
        shutil.copy(at, other)
        self.put(self.dist + "/apt.py", code="z = 9\n")
        pairs = [[at, src], [other, self.dist + "/apt.py"], [at, self.root + "/no"]]
        here = fsworker.kept(pairs, 9.0)
        self.assertEqual([k[0] for k in here], [True, False, None])
        self.assertEqual(here[0][1][1], os.stat(at).st_ino)
        with mock.patch.object(fsworker, "INPROC", False), mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"}):
            self.assertEqual(fsworker.kept(pairs, 9.0), here)
            self.assertEqual(fsworker.tree(self.dist), (lambda: fsworker._tree(self.dist, None, 99))())
        self.assertEqual(len(fsworker.kept(pairs, 0.0)), 1, "siempre uno, para acabar algún día")
        with mock.patch.object(fsworker, "KEPT_SOURCE", 2):
            self.assertIsNone(fsworker.kept(pairs[:1], 9.0)[0][0])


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
        before = fsworker.tree(self.std)["os.py"]                  # otro fichero, con el tamaño y la fecha del de antes
        self.put(self.root + "/otro", code="y = 2\n")
        os.utime(self.root + "/otro", (5, 5))
        os.replace(self.root + "/otro", self.std + "/os.py")
        self.assertNotEqual(fsworker.tree(self.std)["os.py"], before)

    def test_a_link_that_goes_round(self):
        os.symlink(".", self.std + "/json/otra")
        self.assertEqual(len(fsworker.tree(self.std)["json"]), fsworker.MARK, "cada fichero, una vez")
        with open(self.root + "/x", "w", encoding="utf-8", newline="\n"):
            pass
        os.symlink(self.root + "/x", self.std + "/json/enlace.py")
        before = fsworker.tree(self.std)["json"]
        os.unlink(self.std + "/json/enlace.py")
        os.symlink("../../../x", self.std + "/json/enlace.py")
        self.assertNotEqual(fsworker.tree(self.std)["json"], before, "el enlace, y no solo a dónde lleva")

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
    def test_the_pythons_of_the_system(self):
        """Los que hay en los directorios de órdenes, los pusiera quien los pusiera, y sin ejecutar ninguno."""
        exe = self.root + "/usr/bin/python3.13"
        self.put(exe, self.root + "/usr/bin/python3.14t", self.root + "/usr/bin/python3-config",
                 self.root + "/usr/bin/python3.9-dbg", self.root + "/opt/py/bin/python3.12")
        os.symlink("python3.13", self.root + "/usr/bin/python3")
        os.symlink("../../opt/py/bin/python3.12", self.root + "/usr/bin/python3.12")
        with mock.patch.object(pymods, "_WHERE", (self.root + "/usr/bin/",)):
            got = REAL_INTERPRETERS()
        self.assertEqual(got, {exe: [self.root + "/usr/bin/python3", exe],
                               self.root + "/usr/bin/python3.14t": [self.root + "/usr/bin/python3.14t"],
                               self.root + "/opt/py/bin/python3.12": [self.root + "/usr/bin/python3.12"]})
        with open(pymods.__file__, encoding="utf-8", newline="\n") as f:
            code = f.read()
        for way in ("runcmd", "subprocess", "os.system", "Popen", "os.exec", "posix_spawn"):
            self.assertNotIn(way, code)

    def test_what_changes_where_it_looks(self):
        """pyvenv.cfg y ._pth, leídos como texto."""
        at = self.root + "/opt/v"
        exe = at + "/bin/python3"                                  # una copia, sin la versión en el nombre
        self.put(exe)
        dirs, steers = pymods.search(exe, [], 0)
        self.assertIn(at + "/lib/python3*/site-packages", dirs)
        self.assertIn(at + "/bin/pyvenv.cfg", steers)
        self.assertIn(at + "/pyvenv.cfg", steers)
        self.put(at + "/pyvenv.cfg", code=f"Home = {self.root}/py/bin\nversion_info = 3.12.4.final.0\n")
        dirs, _steers = pymods.search(exe, [], 0)
        for d in (at + "/lib/python3.12/site-packages", self.root + "/py/lib/python3.12",
                  self.root + "/py/lib/python3.12/lib-dynload", self.root + "/py/lib64/python312.zip",
                  at + "/bin/lib/python3.12", "/usr/local/lib/python3.12/dist-packages"):
            self.assertIn(d, dirs)
        self.assertNotIn(at + "/lib/python3*", dirs)
        self.put(exe + "._pth", code="# nota\nlib.zip\nimport site\n/srv/mas\n")
        dirs, _steers = pymods.search(exe, [], 0)
        self.assertEqual(dirs[:2], [at + "/bin/lib.zip", "/srv/mas"])
        dirs, _steers = pymods.search("/usr/bin/python3.13t", [], 0)
        for d in ("/usr/lib/python313t.zip", "/usr/lib64/python3.13t/site-packages"):
            self.assertIn(d, dirs)

    def test_the_places_of_each(self):
        venv = self.root + "/opt/app/venv"
        site = venv + "/lib/python3.13/site-packages"
        self.put(site + "/m.py", self.root + "/opt/linked/n.py", self.root + "/py/lib/python3.12/site-packages/z.py")
        self.put(site + "/x.pth", code=f"# nota\nimport sys\n{self.root}/opt/linked\nno/esta\n")
        self.put(site + "/import sys/a.py", site + "/# nota/b.py")     # ni un comentario ni una orden son una ruta
        pythons = {self.root + "/py/bin/python3": []}
        with mock.patch.object(pymods, "_running", lambda: {("/usr/bin/python3.13", venv + "/bin/python", 0)}):
            got = REAL_PLACES(pythons)
        there = {p: k for p, k in got.items() if p.startswith(self.root) and os.path.exists(p)}
        self.assertEqual(there, {self.root + "/py/lib/python3.12": "system", site: "program",
                                 self.root + "/py/lib/python3.12/site-packages": "system",
                                 venv + "/lib/python3.13": "program", self.root + "/opt/linked": "program"})
        for p, kind in ((venv + "/pyvenv.cfg", "program"), (venv + "/lib/python3.13/dist-packages", "program"),
                        ("/usr/lib/python313.zip", "program"), (self.root + "/py/bin/python3._pth", "system")):
            self.assertEqual(got.get(p), kind, "aunque aún no exista")

    def test_the_ones_of_root_first(self):
        """Con más sitios de los que caben, los que faltan son de otras cuentas, y se dice."""
        mine, other = self.root + "/z/bin/python3.13", self.root + "/a/bin/python3.13"
        with mock.patch.object(pymods, "_running", lambda: {(other, None, 33), (mine, None, 0)}):
            REAL_PLACES({})
            self.assertFalse(pymods._state["crowded"])
            with mock.patch.object(pymods, "DIRS_MAX", 8):
                got = REAL_PLACES({})
            self.assertTrue(pymods._state["crowded"])
            self.assertIn(self.root + "/z/lib/python3.13", got)
            self.assertNotIn(self.root + "/a/lib/python3.13", got)
            site = self.root + "/z/lib/python3.13/site-packages"
            self.put(site + "/x.pth", code="".join(f"no/{i}\n" for i in range(pymods.DIRS_MAX + 1)))
            REAL_PLACES({})
            self.assertTrue(pymods._state["crowded"], "un .pth con demasiadas líneas")

    def test_a_program_that_is_gone(self):
        self.sealed()
        venv = self.root + "/opt/venv/lib/python3.13"
        self.put(venv + "/site-packages/m.py")
        self.where[venv + "/site-packages"] = "program"
        self.look()
        del self.where[venv + "/site-packages"]
        self.look()
        self.assertIn(venv + "/site-packages", json.load(open(pymods._store()))["dirs"])
        shutil.rmtree(self.root + "/opt/venv")
        self.look()
        saved = json.load(open(pymods._store()))
        self.assertNotIn(venv + "/site-packages", saved["dirs"])
        self.assertNotIn(venv + "/site-packages", saved["taken"])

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
        with mock.patch.dict(pymods._state, crowded=True):
            self.assertEqual([(f["sev"], f["item"]) for f in self.look()], [("low", "crowd|dirs")])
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


def pycache_of(source):
    return importlib.util.cache_from_source(source)


REAL_INTERPRETERS, REAL_PLACES, RUNS = pymods.interpreters, pymods.places, piprun.runs

if __name__ == "__main__":
    unittest.main()
