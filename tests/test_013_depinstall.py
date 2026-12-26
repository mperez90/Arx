"""Arx 0.1.3 · depinstall: qué se reconoce como una instalación de dependencias y qué es normal en ella.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import baseline, born, depinstall  # noqa: E402

SEALED = {"meta": {"sealed": True}}


def event(what, *ids, ns=1):
    body = struct.pack("=IIII", 1, 1, 0, 0) + struct.pack("=HH", 0, 0) + struct.pack("=IIQ", what, 0, ns)
    body = body[:20] + struct.pack("=IIQ", what, 0, ns) + struct.pack(f"={len(ids)}I", *ids)
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


class Host(unittest.TestCase):
    """Un /proc de mentira: cada proceso se crea con su aviso de nacimiento, su orden, su entorno y su directorio."""

    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc)
        for p in (mock.patch.object(depinstall, "PROC", self.proc), mock.patch.object(born, "PROC", self.proc),
                  mock.patch.object(depinstall, "_arm"), mock.patch.object(depinstall, "_boxed", lambda pid: pid in self.boxed),
                  mock.patch.object(baseline, "adopt_items"),
                  mock.patch.object(baseline, "update_items", lambda key, add=(), remove=(): self.known.update(add))):
            p.start()
            self.addCleanup(p.stop)
        self.boxed, self.known, self.t = set(), set(), time.time()
        self.clean()
        self.addCleanup(self.clean)

    def clean(self):
        depinstall._trees.clear()
        depinstall._done.clear()
        depinstall._conns.clear()
        with born._lock:
            born._alive.clear()
            born._gone.clear()

    def run_(self, pid, parent, argv, cwd="/srv/app", env=None, exe=None):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d, exist_ok=True)
        files = {"comm": os.path.basename(argv[0])[:15] + "\n", "cmdline": "\0".join(argv) + "\0",
                 "environ": "\0".join(f"{k}={v}" for k, v in (env or {}).items()),
                 "stat": f"{pid} (x) S " + " ".join(["0"] * 18) + f" {pid} 0"}
        for name, text in files.items():
            with open(os.path.join(d, name), "w", newline="\n") as f:
                f.write(text)
        for name, to in (("cwd", cwd), ("exe", exe or argv[0])):
            if os.path.lexists(os.path.join(d, name)):
                os.unlink(os.path.join(d, name))
            os.symlink(to, os.path.join(d, name))
        if pid not in born._alive:
            born.feed(event(born.PROC_EVENT_FORK, parent, parent, pid, pid))
        born.feed(event(born.PROC_EVENT_EXEC, pid, pid))
        depinstall.observe_exec(pid)

    def end(self, pid):
        shutil.rmtree(os.path.join(self.proc, str(pid)))
        born.feed(event(born.PROC_EVENT_EXIT, pid, pid))
        depinstall.observe_exit(pid)

    def sweep(self, base=SEALED):
        return depinstall.sweep(base, {depinstall.SET: dict.fromkeys(self.known, 1)})


class Ordenes(unittest.TestCase):
    def test_que_orden_instala(self):
        for line, tool, install in (
                ("node /usr/bin/npm ci", "npm", True), ("/usr/bin/env node /usr/bin/npm install left-pad", "npm", True),
                ("npm --prefix web ci", "npm", True), ("npm run build", "npm", False), ("npm start", "npm", False),
                ("node /usr/lib/node_modules/npm/bin/npx-cli.js tsc", "npx", False), ("yarn", "yarn", True),
                ("node /x/yarn-1.22.22.js --frozen-lockfile", "yarn", True), ("yarn --version", "yarn", False),
                ("node /x/pnpm.cjs install", "pnpm", True), ("/usr/bin/python3 /usr/bin/pip install -r r.txt", "pip", True),
                ("python3 -m pip install x", "pip", True), ("python3 -I -m pip list", "pip", False),
                ("uv pip install flask", "uv", True), ("uv run pytest", "uv", False), ("uv tool install ruff", "uv", True),
                ("php /usr/local/bin/composer install", "composer", True), ("composer r monolog/monolog", "composer", True),
                ("ruby /usr/bin/bundle exec puma", "bundle", False), ("bundle", "bundle", True), ("gem install rails", "gem", True),
                ("cargo build --release", "cargo", True), ("cargo run", "cargo", False)):
            got = depinstall.classify(line.split(" "))
            self.assertEqual(got[:2] if got else None, (tool, install), line)
        for line in ("node server.js", "python3 manage.py install", "python3 -c print(1)", "php artisan install", "ruby app.rb", ""):
            self.assertIsNone(depinstall.classify(line.split(" ")), line)

    def test_el_paquete(self):
        for args, want in (
                (("npm", "sh", {"npm_lifecycle_event": "postinstall", "npm_package_name": "esbuild", "npm_package_version": "0.2"}, "/"),
                 (True, "esbuild 0.2")),
                (("npm", "sh", {"npm_lifecycle_event": "install"}, "/srv/a/node_modules/@x/y/build"), (True, "@x/y")),
                (("npm", "sh", {"npm_lifecycle_event": "build", "npm_package_name": "web"}, "/"), (False, "")),
                (("pip", "python3", {}, "/tmp/pip-install-ab1_/lxml_" + "0a" * 16), (True, "lxml")),
                (("pip", "python3", {}, "/srv/app"), (False, "")),
                (("uv", "python3", {}, "/root/.cache/uv/sdists-v9/pypi/lxml/5.3.0/xyz/src"), (True, "lxml 5.3.0")),
                (("cargo", "build-script-bu", {"CARGO_PKG_NAME": "ring", "CARGO_PKG_VERSION": "0.17"}, "/"), (True, "ring 0.17")),
                (("gem", "ruby3.1", {}, "/var/lib/gems/3.1.0/gems/nokogiri-1.16.0/ext"), (True, "nokogiri 1.16.0")),
                (("composer", "php", {}, "/srv/a/vendor/acme/tool"), (True, "acme/tool"))):
            self.assertEqual(depinstall.package(*args), want)

    def test_los_destinos_de_siempre(self):
        for name in ("npmjs.org", "files.pythonhosted.org", "github.com", "objects.githubusercontent.com", "nodejs.org"):
            self.assertTrue(depinstall.usual(name))
        self.assertFalse(depinstall.usual("notgithub.com"))
        self.assertEqual(depinstall._urls(["curl", "-sL", "https://u:p@Example.org/x", "http://10.0.0.1/", "http://192.0.2.1/"]),
                         {"example.org"})


class Normal(Host):
    def test_npm_ci_con_compilacion_nativa(self):
        env = {"npm_lifecycle_event": "install", "npm_package_name": "bcrypt", "npm_package_version": "5.1.1"}
        self.run_(10, 1, ["npm", "ci"])
        self.assertFalse(depinstall.opened(10, "/root/.npmrc"))
        self.assertFalse(depinstall.opened(10, "/srv/app/.npmrc"))
        self.run_(11, 10, ["git", "ls-remote", "x"])
        self.assertFalse(depinstall.opened(11, "/root/.git-credentials"))
        self.run_(12, 11, ["ssh", "git@github.com"])
        self.assertFalse(depinstall.opened(12, "/root/.ssh/id_ed25519"))
        self.run_(13, 10, ["sh", "-c", "node-gyp rebuild"], cwd="/srv/app/node_modules/bcrypt", env=env)
        self.run_(14, 13, ["node", "/usr/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js", "rebuild"], env=env)
        depinstall.connected(14, "nodejs.org", self.t)
        self.run_(15, 14, ["make"], env=env)
        self.assertFalse(depinstall.wrote(15, "/srv/app/node_modules/bcrypt/build", "Makefile"))
        self.assertFalse(depinstall.opened(14, "/srv/app/.env"))
        self.assertEqual(born.tag_of(15)["pkg"], "bcrypt 5.1.1")
        for pid in (15, 14, 13, 12, 11, 10):
            self.end(pid)
        self.assertEqual(self.sweep(), [])

    def test_pip_install_con_ruedas(self):
        self.run_(20, 1, ["/usr/bin/python3", "/usr/bin/pip", "install", "-r", "requirements.txt"])
        for f in ("/root/.netrc", "/root/.pypirc", "/root/.git-credentials"):
            self.assertFalse(depinstall.opened(20, f))
        self.run_(21, 20, ["/usr/bin/python3", "/usr/lib/python3/_in_process.py", "build_wheel"],
                  cwd="/tmp/pip-install-x1/lxml_" + "0" * 32)
        self.assertTrue(born.tag_of(21)["script"])
        self.assertEqual(self.sweep(), [])

    def test_el_programa_del_proyecto_no_es_una_instalacion(self):
        self.run_(30, 1, ["npm", "start"])
        self.run_(31, 30, ["node", "server.js"], env={"npm_lifecycle_event": "start", "npm_package_name": "web"})
        self.assertFalse(depinstall.opened(31, "/root/.aws/credentials"))
        self.assertFalse(depinstall.live())
        depinstall.on_conn(0, "8.8.8.8", 443)
        self.assertFalse(depinstall._conns)

    def test_un_contenedor_de_construccion_no_se_sigue(self):
        self.boxed.add(40)
        self.run_(40, 1, ["npm", "ci"])
        self.assertFalse(depinstall._trees)

    def test_el_gestor_del_sistema_tiene_su_detector(self):
        self.run_(50, 1, ["pip", "install", "x"])
        self.run_(51, 50, ["apt-get", "install", "gcc"])
        self.run_(52, 51, ["sh", "postinst"])
        self.assertIsNone(born.tag_of(52))

    def test_sin_instalacion_solo_se_lee_el_nombre(self):
        with mock.patch.object(depinstall, "_argv") as argv:
            self.run_(60, 1, ["bash", "-c", "true"])
            argv.assert_not_called()

    def test_un_destino_nuevo_se_dice_una_vez(self):
        self.run_(70, 1, ["npm", "ci"])
        self.run_(71, 70, ["node", "install.js"], env={"npm_lifecycle_event": "install", "npm_package_name": "sharpish"})
        depinstall.connected(71, "example.net", self.t)
        out = self.sweep()
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("low", "dep_install_dest")])
        self.assertIn("sharpish", out[0]["detail"])
        self.assertEqual(self.sweep(), [])

    def test_una_direccion_sin_nombre_no_se_dice(self):
        self.run_(70, 1, ["npm", "ci"])
        self.run_(71, 70, ["node", "install.js"], env={"npm_lifecycle_event": "install", "npm_package_name": "sharpish"})
        depinstall.connected(71, "104.16.2.34", self.t)
        self.assertEqual(self.sweep(), [])

    def test_en_el_aprendizaje_los_destinos_se_adoptan(self):
        self.run_(70, 1, ["npm", "ci"])
        depinstall.connected(70, "example.net", self.t)
        self.assertEqual(self.sweep({"meta": {}}), [])
        self.assertIn("dest|npm|example.net", self.known)

    def test_se_deja_de_mirar_al_acabar(self):
        self.run_(80, 1, ["npm", "ci"])
        self.end(80)
        self.assertTrue(depinstall.live())
        depinstall.expire(time.time() + depinstall.TAIL_S + 1)
        self.assertFalse(depinstall._trees)

    def test_la_etiqueta_no_pasa_a_quien_reutiliza_el_pid(self):
        self.run_(90, 1, ["npm", "ci"])
        born.lost()
        with mock.patch.object(born, "_start_ticks", lambda *a: 12345):
            self.assertIsNone(born.tag_of(90))


class Sitios(unittest.TestCase):
    def test_lo_que_arranca_solo(self):
        for d, n in (("/etc/cron.d", "x"), ("/root", ".bashrc"), ("/home/ana/.ssh", "authorized_keys"),
                     ("/home/ana/.config/systemd/user", "a.service"), ("/etc", "ld.so.preload")):
            self.assertTrue(depinstall._starts(d, n), (d, n))
        for d, n in (("/root", ".npmrc"), ("/home/ana/.ssh", "known_hosts"), ("/home/ana/app", ".profile"), ("/etc", "hosts"),
                     ("/etc/cron.d", ".#x")):
            self.assertFalse(depinstall._starts(d, n), (d, n))

    def test_lo_que_es_del_proyecto(self):
        for path, cwd, want in (("/srv/app/.env", "/srv/app", True), ("/srv/app/.env", "/srv/app/web", True),
                                ("/root/.npmrc", "/root/app", False), ("/home/ana/.env", "/home/ana/app", False),
                                ("/home/ana/otro/.env", "/home/ana", False), ("/home/ana/.env", "/home/ana", True),
                                ("/srv/app/.aws/credentials", "/srv/app", False)):
            self.assertEqual(depinstall._of_the_project(path, depinstall.family(path), cwd), want, (path, cwd))


if __name__ == "__main__":
    unittest.main()
