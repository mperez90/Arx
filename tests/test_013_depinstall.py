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


class LoSuyo(Host):
    """Lo que una instalación lee o visita porque el proyecto o la herramienta son así."""

    def releases(self):
        top = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, top)
        here = os.path.join(top, "releases", "7")
        os.makedirs(here)
        os.makedirs(os.path.join(top, "shared"))
        for n in (".env", "other.env"):
            open(os.path.join(top, "shared", n), "w", newline="\n").close()
        return top, here

    def test_the_settings_that_the_releases_share(self):
        top, here = self.releases()
        os.symlink("../../shared/.env", os.path.join(here, ".env"))
        at = time.time() + 1
        self.assertTrue(depinstall._of_the_project(top + "/shared/.env", "env", here, at))
        self.assertFalse(depinstall._of_the_project(top + "/other/.env", "env", here, at))
        self.assertFalse(depinstall._of_the_project(top + "/shared/.env", "env", top + "/releases", at))

    def test_a_link_made_during_the_install_does_not_count(self):
        top, here = self.releases()
        before = time.time() - 5
        os.symlink(top + "/shared/.env", os.path.join(here, ".env"))
        self.assertFalse(depinstall._of_the_project(top + "/shared/.env", "env", here, before))
        os.unlink(os.path.join(here, ".env"))
        os.symlink(".env", os.path.join(here, ".env"))
        self.assertEqual(depinstall._through_links(os.path.join(here, ".env"), time.time() + 1), "")

    CLOUDS = (("/root/.config/gcloud/application_default_credentials.json", "us-python.pkg.dev"),
              ("/root/.aws/credentials", "acme-1.d.codeartifact.eu-west-1.amazonaws.com"))

    def pip(self, pid=10):
        self.run_(pid, 1, ["/usr/bin/python3", "/usr/bin/pip", "install", "-r", "r.txt"])

    def kinds(self):
        return [(f["kind"], f["sev"]) for f in self.sweep()]

    def test_the_registry_of_a_cloud(self):
        for cred, dest in self.CLOUDS:
            self.clean()
            self.known.clear()
            self.pip()
            depinstall.opened(10, cred)
            self.assertEqual(self.kinds(), [])
            depinstall.connected(10, dest, time.time())
            self.assertEqual(self.kinds(), [("dep_install_dest", "low")])
            self.end(10)
            self.assertEqual(self.kinds(), [])

    def test_the_credential_of_a_cloud_for_nothing_or_for_another_place(self):
        for cred, dest in self.CLOUDS:
            self.clean()
            self.pip()
            depinstall.opened(10, cred)
            self.end(10)
            self.assertEqual(self.kinds(), [("dep_install_secrets", "med")])
            for more in ((), (dest,)):
                self.clean()
                self.pip()
                depinstall.opened(10, cred)
                for d in (*more, "files.example.net"):
                    depinstall.connected(10, d, time.time())
                self.assertEqual(self.kinds(), [("dep_install_secrets", "high")])

    def test_where_the_registry_of_a_cloud_keeps_its_files(self):
        cred, registry = self.CLOUDS[1]
        for bucket, want in (("assets-438097961670-eu-west-1.s3.eu-west-1.amazonaws.com", [("dep_install_dest", "low")]),
                             ("assets-123456789012-eu-west-1.s3.eu-west-1.amazonaws.com", [("dep_install_secrets", "high")]),
                             ("assets-438097961670-us-east-1.s3.us-east-1.amazonaws.com", [("dep_install_secrets", "high")]),
                             ("assets-438097961670-eu-west-1.s3.us-east-1.amazonaws.com", [("dep_install_secrets", "high")]),
                             ("x.assets-438097961670-eu-west-1.s3.eu-west-1.amazonaws.com", [("dep_install_secrets", "high")])):
            self.clean()
            self.known.clear()
            self.pip()
            depinstall.opened(10, cred)
            for d in (registry, bucket):
                depinstall.connected(10, d, time.time())
            self.assertEqual(sorted(set(self.kinds())), want, bucket)
            self.end(10)

    def test_a_package_does_not_need_it(self):
        self.pip()
        self.run_(11, 10, ["/usr/bin/python3", "setup.py"], cwd="/tmp/pip-install-ab1_/lxml_" + "0a" * 16)
        depinstall.opened(11, self.CLOUDS[1][0])
        self.assertEqual(self.kinds(), [("dep_install_secrets", "med")])
        depinstall.connected(11, self.CLOUDS[1][1], time.time())
        self.assertEqual(self.kinds(), [("dep_install_secrets", "high")])


class LasConexiones(Host):
    def test_what_waits_is_looked_up_at_once(self):
        self.run_(10, 1, ["/usr/bin/python3", "/usr/bin/pip", "install", "x"])
        os.mkdir(os.path.join(self.proc, "10", "fd"))
        os.symlink("socket:[77]", os.path.join(self.proc, "10", "fd", "5"))
        table = [{"dst": f"9.9.{i // 250}.{i % 250 + 1}", "dport": 443, "inode": 70 + i} for i in range(300)]
        for s in table:
            depinstall._conns.append((s["dst"], 443, self.t))
        depinstall._worker["rest"] = 0.0
        self.addCleanup(depinstall._worker.update, rest=0.0)
        with mock.patch("arx.modules.flowwatch.dump_tcp", return_value=table) as dump, \
                mock.patch("arx.modules.beacon._dest_name", lambda ip: "files.example.net" if ip == "9.9.0.8" else "other.example.net"):
            depinstall._drain_conns()
            self.assertEqual(dump.call_count, 1)
            self.assertFalse(depinstall._conns)
            depinstall._worker["rest"] = time.monotonic() + 60
            depinstall._conns.append(("9.9.0.8", 443, self.t))
            depinstall._drain_conns()
            self.assertEqual((dump.call_count, len(depinstall._conns)), (1, 1))
            self.assertLessEqual(depinstall._nap(), 500)
        ev = next(iter(depinstall._trees.values()))["ev"]
        self.assertEqual([list(e["dest"]) for e in ev.values()], [["files.example.net"]])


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


class LoQueSeDice(unittest.TestCase):
    def test_something_that_starts_by_itself(self):
        """Un paquete no tiene por qué dejar nada que arranque solo; con un destino nuevo, más grave."""
        ev = {"tool": "npm", "cred": {}, "start": {"/home/ana/.config/systemd/user/x.service": 10.0}, "dest": {}, "net": {},
              "pid": 12, "script": True}
        for dest, sev in (({}, "med"), ({"files.example.net": 11.0}, "high")):
            out, _learn = depinstall.judge({"cwd": "/srv/tienda", "end": None}, "x 1.0.1", {**ev, "dest": dest}, set(), 12.0)
            self.assertEqual([(f["kind"], f["sev"]) for f in out], [("dep_install_persist", sev)])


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


class Order(unittest.TestCase):
    def test_the_end_of_a_session_is_noted_before_the_slow_work_of_an_install(self):
        from arx.modules import execwatch, procring, sessexec, weblog
        with mock.patch.object(procring, "observe_exit"), mock.patch.object(weblog, "observe_exit"), \
                mock.patch.object(sessexec, "observe_exit") as noted, \
                mock.patch.object(depinstall, "observe_exit", side_effect=RuntimeError) as slow:
            execwatch._observe(execwatch.PROC_EVENT_EXIT, 4242, 0)
        noted.assert_called_once_with(4242, 0)
        slow.assert_called_once_with(4242)


if __name__ == "__main__":
    unittest.main()
