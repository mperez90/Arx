"""0.1.3: lo que un paquete firmado hace al instalarse es un incidente; lo que no cuadra avisa por separado."""
import copy
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from arx.modules import guard, intrusion, pkgaccounts, pkgdb, pkgstory, pkgtx, procring, provenance, users  # noqa: E402

PASSWD = "root:x:0:0:root:/root:/bin/bash\nmpz:x:1000:1000::/home/mpz:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
GROUP = "root:x:0:\nsudo:x:27:mpz\nadm:x:4:\nssl-cert:x:110:\nwww-data:x:33:\nmpz:x:1000:\n"
SHADOW = "root:*:1::::::\nmpz:$6$a:1::::::\nwww-data:*:1::::::\n"
GSHADOW = "root:*::\nsudo:*::mpz\nadm:*::\nssl-cert:!::\nwww-data:*::\nmpz:!::\n"
NEW = {"/etc/passwd": "redis:x:111:112::/var/lib/redis:/usr/sbin/nologin\n", "/etc/group": "redis:x:112:\n",
       "/etc/shadow": "redis:!:1::::::\n", "/etc/gshadow": "redis:!::\n"}


HARM = pkgstory._harm


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.tmp.name, "ARX_STATE_DIR": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        for m in (pkgaccounts, pkgstory):
            m.clear()
            self.addCleanup(m.clear)
        self.files = {"/etc/passwd": PASSWD, "/etc/group": GROUP, "/etc/shadow": SHADOW, "/etc/gshadow": GSHADOW}
        self.patch(pkgaccounts, "_read", lambda p: self.files.get(p, ""))
        self.patch(pkgaccounts, "_signature", lambda: [hash(str(self.files))])
        self.patch(pkgaccounts, "_power_groups", lambda: {"sudo", "adm", "root", "docker"})
        from arx.modules import doors, pkgdb
        self.patch(pkgdb, "backend", lambda: "dpkg")   # el del ejemplo, no el del host que pasa la prueba
        self.patch(doors, "shadow_marks", lambda: {f[0]: "local:" + f[1] for f in
                                                  (x.split(":") for x in self.files["/etc/shadow"].splitlines())})

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def add(self, **over):
        for path, line in {**NEW, **{f"/etc/{k}": v for k, v in over.items()}}.items():
            self.files[path] = self.files.get(path, "") + line


class Accounts(Base):
    def change(self):
        return pkgaccounts.delta(self.before, pkgaccounts.snapshot(), 1000, {"sudo", "adm", "root", "docker"})

    def setUp(self):
        super().setUp()
        self.before = pkgaccounts.snapshot()

    def test_system_account(self):
        self.add()
        self.assertEqual(list(self.change()), ["redis"])

    def test_added_to_a_plain_group(self):
        self.add()
        self.files["/etc/group"] = self.files["/etc/group"].replace("ssl-cert:x:110:", "ssl-cert:x:110:redis")
        self.assertEqual(list(self.change()), ["redis"])

    def test_nothing_new(self):
        self.assertEqual(self.change(), {})

    def with_shell(self):
        home = os.path.join(self.tmp.name, "home")
        os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
        self.patch(users, "sshd_settings", lambda root="": None)
        self.patch(users, "key_files", lambda acc, sshd: [os.path.join(acc["home"], ".ssh", "authorized_keys")])
        self.scope = {"everyone": False, "unknown": False, "users": set(), "groups": set(), "uids": set(), "gids": set()}
        self.patch(users, "sudo_scope", lambda root="": self.scope)
        self.patch(users, "_doas_paths", lambda name, groups, root: [])
        self.add(passwd=f"redis:x:111:112::{home}:/bin/bash\n")
        return os.path.join(home, ".ssh", "authorized_keys")

    def test_a_shell_with_nothing_to_use_it(self):
        self.with_shell()
        made = self.change()
        self.assertEqual(list(made), ["redis"])
        self.assertTrue(pkgaccounts.bare("redis", self.files["/etc/passwd"].splitlines()[-1]))
        self.assertEqual(pkgaccounts.shell_of(self.files["/etc/passwd"].splitlines()[-1]), "/bin/bash")

    def test_a_shell_with_something_to_use_it(self):
        keys = self.with_shell()
        line = self.files["/etc/passwd"].splitlines()[-1]
        def key():
            Path(keys).write_text("ssh-ed25519 AAAA x\n")
        def link():
            os.unlink(keys)
            os.symlink("/dev/null", keys)
        for name, change in (("llave", key), ("enlace", link),
                             ("sudo por nombre", lambda: (os.unlink(keys), self.scope["users"].add("redis"))),
                             ("sudo por grupo", lambda: (self.scope["users"].clear(), self.scope["groups"].add("redis"))),
                             ("sudo sin entender", lambda: (self.scope["groups"].clear(), self.scope.update(unknown=True))),
                             ("sudo ilegible", lambda: self.patch(users, "sudo_scope", lambda root="": None))):
            with self.subTest(name):
                change()
                self.assertIsNone(self.change())
                self.assertFalse(pkgaccounts.bare("redis", line))

    def test_a_shell_and_a_password_or_a_power_group(self):
        self.with_shell()
        saved = dict(self.files)
        for path, a, b in (("/etc/shadow", "redis:!:", "redis:$6$x:"), ("/etc/group", "sudo:x:27:mpz", "sudo:x:27:mpz,redis"),
                           ("/etc/passwd", "redis:x:111:", "redis:x:0:"), ("/etc/passwd", ":/bin/bash\n", ":/opt/sh\n")):
            with self.subTest(b):
                self.files[path] = (b if path == "/etc/passwd" and a[0] == ":" else "").join(
                    self.files[path].rsplit(a, 1)) if a[0] == ":" else self.files[path].replace(a, b)
                self.assertIsNone(self.change())
                self.files = dict(saved)

    def test_one_field_that_does_not_match(self):
        saved = dict(self.files)
        self.patch(users, "sshd_settings", lambda root="": None)
        self.patch(users, "sudo_scope", lambda root="": None)   # sin poder saber sus privilegios, un intérprete no vale
        for name, over in {
            "shell": {"passwd": "redis:x:111:112::/var/lib/redis:/bin/bash\n"},
            "shell vacía": {"passwd": "redis:x:111:112::/var/lib/redis:\n"},
            "uid 0": {"passwd": "redis:x:0:112::/var/lib/redis:/usr/sbin/nologin\n"},
            "uid 00": {"passwd": "redis:x:00:112::/var/lib/redis:/usr/sbin/nologin\n"},
            "uid repetido": {"passwd": "redis:x:33:112::/var/lib/redis:/usr/sbin/nologin\n"},
            "uid de persona": {"passwd": "redis:x:1001:112::/var/lib/redis:/usr/sbin/nologin\n"},
            "grupo primario con poder": {"passwd": "redis:x:111:27::/var/lib/redis:/usr/sbin/nologin\n"},
            "contraseña en passwd": {"passwd": "redis::111:112::/var/lib/redis:/usr/sbin/nologin\n"},
            "sin bloquear": {"shadow": "redis:$6$x:1::::::\n"},
            "contraseña vacía": {"shadow": "redis::1::::::\n"},
            "grupo con poder": {"group": "docker:x:112:\n"},
            "grupo nuevo con una persona": {"group": "redis:x:112:mpz\n"},
            "gid repetido": {"group": "redis:x:112:\nother:x:27:\n"},
            "grupo con contraseña": {"gshadow": "redis:$6$x::\n"},
            "administrador del grupo": {"gshadow": "redis:!:mpz:\n"},
        }.items():
            with self.subTest(name):
                self.files = dict(saved)
                self.add(**over)
                self.assertIsNotNone(pkgaccounts.snapshot())
                self.assertIsNone(self.change())

    def test_what_was_there_changed(self):
        for name, path, a, b in (("miembro de sudo", "/etc/group", "sudo:x:27:mpz", "sudo:x:27:mpz,redis"),
                                 ("otra persona en un grupo", "/etc/group", "ssl-cert:x:110:", "ssl-cert:x:110:mpz"),
                                 ("shell", "/etc/passwd", "/var/www:/usr/sbin/nologin", "/var/www:/bin/bash"),
                                 ("contraseña", "/etc/shadow", "mpz:$6$a", "mpz:$6$b"),
                                 ("cuenta desbloqueada", "/etc/shadow", "www-data:*", "www-data:$6$c"),
                                 ("cuenta quitada", "/etc/passwd", PASSWD.splitlines()[2] + "\n", "")):
            with self.subTest(name):
                saved = dict(self.files)
                self.add()
                self.files[path] = self.files[path].replace(a, b)
                self.assertIsNone(self.change())
                self.files = saved


class World(Base):
    def setUp(self):
        super().setUp()
        self.windows = {}
        self.patch(pkgtx, "windows", lambda: copy.deepcopy(self.windows))   # como pkgtx: otro objeto si cambió algo
        self.patch(pkgtx, "_deferred", [])
        self.patch(pkgtx, "_load_deferred", lambda: None)
        from arx.modules.response import policy
        self.patch(policy, "_package_manager_running", lambda *a: False)
        self.patch(intrusion, "_name_of_uid", lambda u: {"1000": "mpz"}.get(str(u)))
        self.actors = {}
        self.patch(intrusion, "load", lambda: {"actors": self.actors, "contained": []})


class Adopt(World):
    def test_without_a_reference_nothing_is_explained(self):
        self.add()
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"]))

    def test_explained_and_kept(self):
        pkgaccounts.advance()
        self.add()
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"]))
        pkgaccounts.clear()   # otro arranque
        self.assertIn("redis", pkgaccounts.made())

    def test_somebody_else_wrote_at_the_same_time(self):
        pkgaccounts.advance()
        self.add()
        pkgaccounts.taint()
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"]))

    def test_the_reference_waits_for_the_transaction(self):
        pkgaccounts.advance()
        self.add()
        self.windows = {"redis-server": [{"t0": time.time() - 5, "t1": None, "ver": "1", "kind": "install"}]}
        pkgaccounts.advance()
        self.assertNotIn("redis", pkgaccounts._load()["ref"]["passwd"])
        self.windows = {}
        pkgaccounts.advance()
        self.assertIn("redis", pkgaccounts._load()["ref"]["passwd"])

    def test_an_account_that_was_removed_is_forgotten(self):
        pkgaccounts.advance()
        pkgaccounts._load()["made"] = {"gone": {"line": "gone:x:1", "at": time.time(), "packages": ["p"], "auids": []}}
        pkgaccounts._load()["sig"] = None
        pkgaccounts.advance()
        self.assertEqual(pkgaccounts.made(), {})

    def test_whoever_asked_has_an_open_story(self):
        pkgaccounts.advance()
        self.add()
        from datetime import datetime, timezone
        sig = {"cls": intrusion.PERSIST, "at": datetime.now(timezone.utc).isoformat()}
        self.actors = {"mpz": {"signals": [{**sig, "cls": intrusion.ACCESS}]}}
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"]))
        self.actors = {"mpz": {"signals": [sig]}}
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"]))
        self.actors = {"other": {"contained_at": "x"}}
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"]))
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["4294967295"]))   # sin saber quién


class Quit(World):
    """La cuenta que borra el guion de un paquete al purgarlo."""

    def setUp(self):
        super().setUp()
        self.add()
        pkgaccounts.advance()

    def drop(self, name="redis"):
        for p in self.files:
            self.files[p] = "".join(x for x in self.files[p].splitlines(True) if not x.startswith(name + ":"))

    def test_explained(self):
        self.drop()
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"]))   # no se estaba quitando nada
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
        pkgaccounts.clear()
        self.assertEqual(pkgaccounts.gone()["redis"]["line"], NEW["/etc/passwd"].strip())

    def test_one_that_never_reached_the_reference(self):
        self.files["/etc/passwd"] += "mosq:x:112:112::/:/usr/sbin/nologin\n"
        self.files["/etc/shadow"] += "mosq:!:1::::::\n"
        self.assertTrue(pkgaccounts.adopt(["mosquitto"], ["1000"]))
        self.drop("mosq")
        self.assertTrue(pkgaccounts.adopt(["mosquitto"], ["1000"], quits=True))
        self.assertEqual(list(pkgaccounts.gone()), ["mosq"])

    def test_installed_again_is_born_again(self):
        before = dict(self.files)
        for again in range(2):
            self.drop()
            self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
            self.assertEqual((list(pkgaccounts.made()), list(pkgaccounts.gone())), ([], ["redis"]))
            self.files.update(before)
            at = time.time()
            self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"]))
            self.assertEqual((list(pkgaccounts.made()), list(pkgaccounts.gone())), (["redis"], []))
            self.assertGreaterEqual(pkgaccounts.made()["redis"]["at"], at)

    def test_forgotten_when_it_is_back(self):
        before = dict(self.files)
        self.drop()
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
        self.files.clear()
        self.files.update(before, **{"/etc/subuid": "mpz:1:1\n"})
        pkgaccounts.advance()
        self.assertEqual(pkgaccounts.gone(), {})

    def test_what_does_not_match(self):
        def edit(path, a, b):
            self.assertIn(a, self.files[path])
            self.files[path] = self.files[path].replace(a, b)
        good = dict(self.files)
        for name, change in {
                "una persona": lambda: self.drop("mpz"),
                "además, otra contraseña": lambda: edit("/etc/shadow", "$6$a", "$6$b"),
                "además, alguien en sudo": lambda: edit("/etc/group", "sudo:x:27:mpz", "sudo:x:27:mpz,www-data"),
                "además, otro uid": lambda: edit("/etc/passwd", "www-data:x:33", "www-data:x:0"),
                "queda su contraseña": lambda: self.files.update({"/etc/shadow": good["/etc/shadow"]}),
                "un grupo con poder": lambda: self.drop("adm"),
                "el grupo de otra cuenta": lambda: edit("/etc/group", "www-data:x:33:\n", "")}.items():
            with self.subTest(name):
                self.files.clear()
                self.files.update(good)
                self.drop()
                change()
                self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
        self.assertEqual(pkgaccounts.gone(), {})

    def test_one_that_could_do_things(self):
        for path, a, b in (("/etc/group", "sudo:x:27:mpz", "sudo:x:27:mpz,redis"), ("/etc/shadow", "redis:!:", "redis:$6$z:")):
            with self.subTest(path):
                good = dict(self.files)
                self.files[path] = self.files[path].replace(a, b)
                pkgaccounts.advance()
                self.drop()
                self.files["/etc/group"] = self.files["/etc/group"].replace(",redis", "")
                self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
                self.files.update(good)

    def test_somebody_else_or_an_open_story(self):
        self.drop()
        self.actors = {"mpz": {"contained_at": "x"}}
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))
        self.actors = {}
        pkgaccounts.taint()
        self.assertFalse(pkgaccounts.adopt(["redis-server"], ["1000"], quits=True))


class StoryBase(World):
    def setUp(self):
        super().setUp()
        from arx.modules import baseline, burst, provenance
        now = time.time()
        self.windows = {"redis-server": [{"t0": now - 60, "t1": now - 50, "ver": "5:7.0.15-1", "kind": "install"}]}
        self.accepted = []
        self.owner = {"/usr/bin/no-host-redis": "redis-server", "/usr/bin/dash": "dash", "/usr/bin/other": "other"}
        self.strict = {}
        self.port = ("ok", {"exes": ["/usr/bin/no-host-redis"], "units": ["redis-server.service"]})
        self.patch(baseline, "accept", lambda k, i: self.accepted.append((k, i)) or True)
        self.patch(baseline, "in_maturation", lambda b: False)
        self.patch(burst, "forget", lambda p: None)
        self.patch(provenance, "package_of", lambda p: self.owner.get(p))
        self.patch(guard, "_pkg_file_strict", lambda p: self.strict.get(p, "ok"))
        self.patch(guard, "_unit_files", lambda u: ("/usr/lib/systemd/system/" + u, []))
        self.owner["/usr/lib/systemd/system/redis-server.service"] = "redis-server"
        self.patch(guard, "_exec_entries", lambda u: [("/usr/bin/no-host-redis", [])])
        self.patch(guard, "_unit_env_files", lambda u: [])
        self.patch(pkgstory, "_port", lambda t, p: self.port)
        self.patch(pkgstory, "_harm", lambda e, f: False)
        self.patch(pkgstory, "_requester", lambda r: (["mpz"], "mpz"))
        self.patch(procring, "ran", lambda exe, since: False)
        self.base = {"meta": {"sealed": "x"}}

    @staticmethod
    def service(name="redis-server.service"):
        return {"kind": "services", "set": "services", "item": name, "sev": "med", "detail": "s", "target": {}}

    @staticmethod
    def listen(item="tcp 6379 local"):
        proto, port, exposed = item.split()
        return {"kind": "listen_ports", "set": "listen_ports", "item": item, "sev": "high", "detail": "p",
                "target": {"proto": proto, "port": int(port), "exposed": exposed}}

    def sweep(self, *findings):
        out = pkgstory.absorb([dict(f) for f in findings], self.base)
        pkgstory.told()
        return out


class Story(StoryBase):
    def test_one_incident(self):
        out = self.sweep(self.service(), self.listen())
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_installed", "low")])
        self.assertIn("se instaló redis-server 7.0.15-1 (repositorio firmado; apt, lanzado por mpz)", out[0]["detail"])
        self.assertIn("servicio redis-server, puerto local 6379", out[0]["detail"])
        self.assertEqual(self.sweep(self.listen()), [])       # y no se repite
        self.assertEqual(self.accepted, [("services", "redis-server.service")])
        self.assertIsNone(intrusion.signal_of(out[0]) if hasattr(intrusion, "signal_of") else None)

    def test_the_other_manager(self):
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "backend", lambda: "rpm"):
            out = self.sweep(self.service())
        self.assertIn("(repositorio firmado; dnf, lanzado por mpz)", out[0]["detail"])

    def test_open_to_the_network(self):
        out = self.sweep(self.service(), self.listen("tcp 6379 all"))
        self.assertEqual(out[0]["sev"], "med")
        self.assertTrue(out[0]["detail"].startswith("queda abierto a la red el puerto 6379"))

    def test_remote_access_open_to_the_network(self):
        self.windows = {"dropbear": self.windows["redis-server"]}
        self.owner = {k: "dropbear" for k in self.owner}
        self.assertEqual(self.sweep(self.service(), self.listen("tcp 22 all"))[0]["sev"], "high")

    def test_a_later_port_updates_the_same_incident(self):
        a = self.sweep(self.service())[0]
        b = self.sweep(self.listen("tcp 6379 all"))[0]
        self.assertEqual(a["fp_key"], b["fp_key"])
        self.assertEqual(b["burst"]["phase"], "escalated")

    def test_what_does_not_match_alerts_on_its_own(self):
        for name, change in {"fichero cambiado": lambda: self.strict.update({"/usr/bin/no-host-redis": "no"}),
                             "unidad de otro": lambda: self.owner.update(
                                 {"/usr/lib/systemd/system/redis-server.service": "other"}),
                             "sin dueño": lambda: self.owner.clear(),
                             "sin instalación": lambda: self.windows.clear()}.items():
            with self.subTest(name):
                owner, strict, windows = dict(self.owner), dict(self.strict), dict(self.windows)
                change()
                self.assertEqual([f["kind"] for f in self.sweep(self.service())], ["services"])
                self.owner, self.strict, self.windows = owner, strict, windows
        self.assertEqual(self.accepted, [])

    def test_a_port_of_something_else(self):
        self.port = ("no", {})
        self.assertEqual([f["kind"] for f in self.sweep(self.listen())], ["listen_ports"])

    def test_what_arx_adds_to_a_unit_does_not_change_whose_it_is(self):
        """crio.service confinado y vuelto a arrancar: el añadido es de Arx, y su puerto local sigue siendo el de siempre."""
        from arx.modules import integrity
        from arx.modules.response import confinement
        unit = "redis-server.service"
        real, written, owner = os.lstat, {}, [0]
        self.patch(os, "lstat", lambda p, **kw: os.stat_result((*(st := real(p, **kw))[:4], owner[0], *st[5:])))
        self.patch(confinement, "_SYSTEMD_DIR", self.tmp.name)
        self.patch(confinement.runcmd, "run", lambda *a, **kw: None)
        self.patch(integrity, "place_own", lambda path, text: (Path(path).write_text(text), written.update({path: text})))
        for new in (True, False):
            with mock.patch.object(confinement, "_systemd_nftset", lambda new=new: new):
                confinement._pin_confinement(unit, "system.slice/" + unit, "confined2")
        self.assertEqual(len(written), 2)
        for path, text in written.items():
            self.strict[path] = "no"      # no es de ningún paquete
            os.chmod(path, 0o644)
            self.patch(guard, "_unit_files", lambda u, path=path: ("/usr/lib/systemd/system/" + u, [path]))
            self.assertEqual(pkgstory._unit(unit, {"redis-server"}), "ok", path)
            owner[0] = 1000
            self.assertEqual(pkgstory._unit(unit, {"redis-server"}), "no", path)
            owner[0] = 0
            for other in (text + "ExecStart=/opt/x\n", text.replace("# Arx", "# arx"), "[Service]\nExecStart=/opt/x\n"):
                Path(path).write_text(other)
                self.assertEqual(pkgstory._unit(unit, {"redis-server"}), "no", other)

    def test_a_known_port_that_changes_hands(self):
        self.sweep(self.listen())
        self.port = ("ok", {"exes": ["/usr/bin/other"], "units": ["redis-server.service"]})
        self.windows = {}
        self.assertEqual([f["kind"] for f in self.sweep(self.listen())], ["listen_ports"])

    def test_a_port_it_already_knew_counts_in_the_new_install(self):
        self.sweep(self.listen())
        pkgstory._load()["runs"].clear()
        self.assertIn("puerto local 6379", self.sweep(self.listen())[0]["detail"])

    def test_a_file_being_placed_waits(self):
        now = time.time()
        path = os.path.join(self.tmp.name, "exim4.dpkg-new")
        Path(path).write_text("x")
        run = {"t0": now - 5, "t1": None}
        self.assertTrue(pkgstory._half_placed(path, run, now))
        self.assertTrue(pkgstory._half_placed(os.path.join(self.tmp.name, "gone.dpkg-new"), {**run, "t1": now}, now))
        self.assertFalse(pkgstory._half_placed(path[:-9], run, now))
        self.assertFalse(pkgstory._half_placed(path, {**run, "t1": now - 60}, now))
        self.assertFalse(pkgstory._half_placed(path, {**run, "t0": now + 60}, now))   # ya estaba

    def test_undecided_waits(self):
        self.strict["/usr/bin/no-host-redis"] = "pending"
        self.assertTrue(self.sweep(self.service())[0]["postponed"])

    def test_open_story_joins_nothing(self):
        self.actors = {"mpz": {"contained_at": "x"}}
        self.assertEqual([f["kind"] for f in self.sweep(self.service())], ["services"])

    def test_programs_the_install_ran(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/dash", "sev": "low", "target": {}}
        self.assertEqual(self.sweep(f), [f])
        with mock.patch.object(procring, "ran", lambda exe, since: True):
            self.assertEqual(self.sweep(f), [])
        self.assertEqual(self.accepted, [])   # es de otro paquete: no pasa a la base

    def test_the_processes_a_service_starts_from_itself(self):
        from arx.modules import provenance, response
        judged = []
        self.patch(response, "_pids_for_exe", lambda exe: [100, 101, 102])
        self.patch(provenance, "_ppid", lambda p: {100: 1, 101: 100, 102: 77}[p])
        self.patch(provenance, "harm_signals", lambda exe, pids, f: judged.append(pids) or [])
        for exe, pids in (("/usr/lib/postgresql/16/bin/postgres", [100, 102]),     # el que lanzó otro se juzga
                          ("/usr/bin/python3.12", [100, 101, 102]), ("/bin/bash", [100, 101, 102])):
            HARM(exe, {})
            self.assertEqual(judged.pop(), pids, exe)

    def test_the_account(self):
        self.windows, windows = {}, self.windows
        pkgaccounts.advance()
        self.windows = windows
        self.add()
        new = {"kind": "account_new", "sev": "info", "detail": "a", "target": {"user": "redis", "uid": 111}}
        self.assertEqual([f["kind"] for f in self.sweep(new)], ["account_new"])   # nadie probó de quién es
        self.assertTrue(pkgaccounts.adopt(["redis-server"], ["1000"]))
        out = self.sweep(new)
        self.assertEqual([f["kind"] for f in out], ["package_installed"])
        self.assertIn("cuenta de sistema redis (sin acceso)", out[0]["detail"])
        self.assertEqual([f["kind"] for f in self.sweep({**new, "target": {"user": "redis", "uid": 5}})], ["account_new"])

    def test_the_account_while_the_transaction_is_open(self):
        self.windows, windows = {}, self.windows
        pkgaccounts.advance()
        self.windows = {"redis-server": [{**windows["redis-server"][0], "t1": None}]}
        self.add()
        new = {"kind": "account_new", "sev": "info", "detail": "a", "target": {"user": "redis", "uid": 111}}
        with mock.patch.object(pkgtx, "_end", lambda w: w["t1"]):
            self.assertEqual(self.sweep(new), [])
            self.assertEqual(len(pkgstory._load()["held"]), 1)
        self.windows = {}
        self.assertEqual([f["kind"] for f in self.sweep()], ["account_new"])   # nadie la explicó: sale


    def test_the_account_with_a_shell(self):
        line = "redis:x:111:112::/var/lib/redis:/bin/bash"
        self.patch(pkgaccounts, "made", lambda: {"redis": {"line": line, "at": time.time() - 45, "auids": [],
                                                          "packages": ["redis-server"]}})
        bare = [False]
        self.patch(pkgaccounts, "bare", lambda name, made: bare[0])
        new = {"kind": "account_new", "sev": "low", "detail": "a", "target": {"user": "redis", "uid": 111}}
        self.assertEqual([f["kind"] for f in self.sweep(new)], ["account_new"])
        bare[0] = True
        out = self.sweep(new)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_installed", "low")])
        self.assertIn("cuenta de sistema redis (con shell /bin/bash, pero sin contraseña ni llaves", out[0]["detail"])
        self.assertNotIn("sin acceso", out[0]["detail"])

    def test_it_grows_in_the_same_entry_without_a_second_notice(self):
        self.patch(pkgstory, "SETTLE_S", 5)
        a = self.sweep(self.service())[0]
        t1 = self.windows["redis-server"][0]["t1"]
        self.windows["redis-server"].append({"t0": t1 + 15, "t1": t1 + 17, "ver": "5:7.0.15-1", "kind": "trigproc"})
        b = self.sweep(self.listen())[0]
        self.assertEqual((a["fp_key"], "burst" in a), (b["fp_key"], False))
        self.assertEqual((b["burst"]["phase"], b["burst"]["n"]), ("update", 2))
        self.assertIn("puerto local 6379", b["detail"])
        self.assertEqual(self.sweep(self.service(), self.listen()), [])   # nada que no se hubiera dicho
        c = self.sweep(self.listen("tcp 6380 all"))[0]
        self.assertEqual((c["burst"]["phase"], c["sev"]), ("escalated", "med"))

    def test_another_install_is_another_entry(self):
        a = self.sweep(self.service())[0]
        now = time.time()
        self.windows["mosquitto"] = [{"t0": now - 20, "t1": now - 19, "ver": "2", "kind": "install"}]
        self.owner["/usr/lib/systemd/system/mosquitto.service"] = self.owner["/usr/bin/no-host-redis"] = "mosquitto"
        self.patch(pkgstory, "RUN_GAP_S", 10)
        self.patch(pkgstory, "SETTLE_S", 5)
        b = self.sweep(self.service("mosquitto.service"))
        self.assertEqual([f["kind"] for f in b], ["package_installed"])
        self.assertNotEqual(a["fp_key"], b[0]["fp_key"])

    def test_installed_again_tells_once(self):
        now = time.time()
        self.windows["redis-server"].insert(0, {"t0": now - 900, "t1": now - 890, "ver": "5:7.0.15-1", "kind": "install"})
        self.patch(pkgaccounts, "made", lambda: {"redis": {"line": "redis:x:108:", "at": now - 45, "auids": [],
                                                          "packages": ["redis-server"]}})
        out = self.sweep()
        self.assertEqual(len(out), 1)
        self.assertIn("cuenta de sistema redis", out[0]["detail"])

    def test_the_package_that_was_asked_for_goes_first(self):
        now = time.time()
        w = dict(self.windows["redis-server"][0])
        self.windows.update({"libatomic1": [w], "redis-tools": [w]})
        history = os.path.join(self.tmp.name, "history.log")
        day = lambda t: time.strftime("%Y-%m-%d  %H:%M:%S", time.localtime(t))  # noqa: E731
        Path(history).write_text(
            f"Start-Date: {day(now - 61)}\nCommandline: apt-get install redis-server\nRequested-By: mpz (1000)\n"
            "Install: redis-server:arm64 (5:7.0.15-1), libatomic1:arm64 (14.2, automatic), redis-tools:arm64 (7, "
            f"automatic)\nEnd-Date: {day(now - 49)}\n")
        self.patch(pkgstory, "APT_HISTORY", history)
        run = pkgstory.installs(now)[0]
        self.assertEqual(pkgstory._apt_entry(run), (["mpz"], {"redis-server"}))
        self.assertEqual(pkgstory._named(run, {"accounts": ["redis"]})[0], "redis-server")
        Path(history).write_text(Path(history).read_text().partition("End-Date")[0])   # apt aún no ha terminado
        self.assertEqual(pkgstory._apt_entry(run), (["mpz"], {"redis-server"}))
        self.assertEqual(pkgstory._apt_entry({**run, "t0": now - 90}), ([], set()))

    def test_an_environment_file_the_package_wrote(self):
        path, inside = os.path.join(self.tmp.name, "exim4"), [True]
        self.patch(pkgtx, "transaction", lambda p, at, pids=None: {"t0": 1} if inside[0] else None)
        real = os.lstat
        root = lambda p, **k: mock.Mock(st_mode=real(p).st_mode, st_uid=0, st_ctime=1.0, st_size=9)  # noqa: E731

        def made(text):
            Path(path).write_text(text)
            os.chmod(path, 0o644)
            with mock.patch.object(pkgstory.os, "lstat", root):
                return pkgstory._made_env(path, {"exim4-config"})
        good = "# nota\n\nEXIMSERVICE='-bdf -q30m'\nEX4DEF_VERSION=''\n"
        self.assertTrue(made(good))
        for text in ("EXIMSERVICE='-C /tmp/x'\n", "LD_AUDIT=x\n", "PATH=x\n", "PYTHONPATH=x\n", "# a\rA=/x\n", "A='b\n"):
            self.assertFalse(made(text), text)
        inside[0] = False
        self.assertFalse(made(good))
        self.assertFalse(pkgstory._made_env(path, {"exim4-config"}))   # (no es de root)

    def test_a_program_named_without_its_folder(self):
        unit, seen = "x.service", []
        self.patch(guard, "_unit_files", lambda u: ("/usr/lib/systemd/system/" + u, []))
        self.patch(guard, "_exec_entries", lambda u: [("kill", ["kill", "-HUP", "$MAINPID"])])
        self.patch(pkgstory, "_file", lambda p, k: "ok")
        self.patch(pkgstory, "_program", lambda p, k: seen.append(p) or "ok")
        self.patch(pkgstory.shutil, "which", lambda n, path=None: "/usr/bin/" + n)
        self.assertEqual((pkgstory._unit(unit, {"x"}), seen), ("ok", ["/usr/bin/kill"]))

    def test_a_program_that_is_a_link(self):
        real, link = os.path.join(self.tmp.name, "redis-check-rdb"), os.path.join(self.tmp.name, "redis-server")
        Path(real).write_text("x")
        os.symlink(real, link)
        real = os.path.realpath(link)
        self.owner.update({real: "redis-tools", link: "redis-tools"})
        inside, made = [True], os.stat(real).st_ctime
        self.patch(pkgtx, "transaction", lambda n, ts: {} if inside[0] is True or inside[0] == ts else None)
        self.assertEqual(pkgstory._program(link, {"redis-tools"}), "ok")
        # la unidad de otro paquete lo ejecuta: vale como cualquier programa intacto de un paquete, si no se cambió después
        self.assertEqual(pkgstory._program(link, {"other"}), "ok")
        self.patch(pkgstory, "LINK_LAID_S", -1.0)
        self.assertEqual(pkgstory._program(link, {"other"}), "no")
        self.strict[real] = "no"
        self.assertEqual(pkgstory._program(link, {"redis-tools"}), "no")
        self.strict.clear()
        self.owner[real] = "bash"                  # lleva a un fichero de otro paquete
        self.assertEqual(pkgstory._program(link, {"redis-tools"}), "no")
        self.owner[real], lstat, later = "redis-tools", os.lstat, [0]
        self.patch(pkgstory, "LINK_LAID_S", 600.0)
        self.patch(pkgstory.os, "lstat", lambda p, **k: mock.Mock(st_ctime=made + later[0], st_mode=lstat(p).st_mode)
                   if p == link else lstat(p, **k))
        for txn, after, verdict in ((made, 5, "no"),       # el fichero es de la instalación, y el enlace se cambió después
                                    (made + 5, 5, "ok"),
                                    (False, 5, "ok"),      # ninguno de los dos lo es (un sistema restaurado): intacto y suyo
                                    (False, 3600, "no")):
            inside[0], later[0] = txn, after
            with self.subTest(txn=txn, after=after):
                self.assertEqual(pkgstory._program(link, {"redis-tools"}), verdict)
        self.strict[real], later[0] = "no", 5
        self.assertEqual(pkgstory._program(link, {"redis-tools"}), "no")

    def test_a_service_from_an_init_script(self):
        from arx.modules import provenance
        script, runs, intact = "/etc/init.d/exim4", ["/etc/init.d/exim4"], [True]
        self.owner[script] = "exim4-base"
        self.patch(guard, "_unit_files", lambda u: ("/run/systemd/generator.late/" + u, []))
        self.patch(guard, "_exec_entries", lambda u: [(p, [p, "start"]) for p in runs])
        self.patch(provenance, "conffile_intact", lambda p, k: intact[0])
        self.patch(provenance, "signed_origin", lambda p, installed_only=False: (True, ""))
        self.assertEqual(pkgstory._unit("exim4.service", {"exim4-base"}), "ok")
        self.assertEqual(pkgstory._unit("exim4.service", {"other"}), "no")
        self.assertEqual(pkgstory._unit("exim5.service", {"exim4-base"}), "no")
        intact[0] = False
        self.assertEqual(pkgstory._unit("exim4.service", {"exim4-base"}), "no")
        intact[0] = True
        runs.append("/usr/bin/other")
        self.assertEqual(pkgstory._unit("exim4.service", {"exim4-base"}), "no")


class TwoListenersOnOnePort(unittest.TestCase):
    """El 68: el cliente DHCP del sistema en su interfaz y el servicio recién instalado en todas."""
    PORTS = [{"proto": "udp", "local": "192.168.5.15%eth0:68", "exposed": "iface", "process": 'users:(("net",pid=416,fd=3))'},
             {"proto": "udp", "local": "0.0.0.0:68", "exposed": "all", "process": 'users:(("charon",pid=9001,fd=4))'}]

    def test_each_scope_has_its_own_listener(self):
        from arx.modules import provenance, recon
        with mock.patch.object(recon, "collect_ports", lambda: self.PORTS):
            self.assertEqual(provenance._listener_pids("udp", 68, "all"), [9001])
            self.assertEqual(provenance._listener_pids("udp", 68, "iface"), [416])
            self.assertEqual(provenance._listener_pids("udp", 68), [416, 9001])
            self.assertEqual(provenance._listener_pids("udp", 68, "local"), [416, 9001])    # cambió entretanto: todos

    def test_the_one_of_the_package_is_the_one_that_counts(self):
        from arx.modules import containers, exeid, recon, sensors
        units = {"416": "systemd-networkd.service", "9001": "strongswan.service"}
        with mock.patch.object(recon, "collect_ports", lambda: self.PORTS), \
                mock.patch.object(containers, "of_pid", lambda p: None), \
                mock.patch.object(exeid, "another", lambda pid, exe: False), \
                mock.patch.object(sensors, "_unit_of_pid", units.get), \
                mock.patch.object(os, "readlink", lambda p, **kw: "/usr/sbin/" + p.split("/")[2]), \
                mock.patch.object(pkgstory, "_file", lambda exe, pkgs: "ok" if exe.endswith("9001") else "no"), \
                mock.patch.object(pkgstory, "_unit", lambda u, pkgs: "ok" if u == "strongswan.service" else "no"):
            for exposed, verdict in (("all", "ok"), ("iface", "no")):
                got = pkgstory._port({"proto": "udp", "port": 68, "exposed": exposed}, {"charon-systemd"})
                self.assertEqual(got[0], verdict)


class Runs(StoryBase):
    """Qué acciones son la misma instalación, y cuándo y cómo se cuenta."""

    def act(self, name, kind, at, took=2, **over):
        self.windows.setdefault(name, []).append({"t0": at, "t1": at + took, "ver": "1", "kind": kind, **over})

    def setUp(self):
        super().setUp()
        self.now = float(int(time.time()))
        self.windows = {}

    def history(self, *entries):
        day = lambda t: time.strftime("%Y-%m-%d  %H:%M:%S", time.localtime(t))  # noqa: E731
        path = os.path.join(self.tmp.name, "history.log")
        Path(path).write_text("".join(
            f"\nStart-Date: {day(a)}\nCommandline: apt-get install {name}\n" +
            (f"Requested-By: {by} (1000)\n" if by else "") + f"Install: {name}:arm64 (1)\nEnd-Date: {day(b)}\n"
            for a, b, name, by in entries))
        self.patch(pkgstory, "APT_HISTORY", path)

    def test_what_another_package_triggers_does_not_lengthen_it(self):
        self.act("redis-server", "install", self.now - 100)
        self.act("man-db", "trigproc", self.now - 90, 40)
        self.act("mosquitto", "install", self.now - 40)
        self.assertEqual([list(r["packages"]) for r in pkgstory.installs(self.now)], [["redis-server"], ["mosquitto"]])
        self.assertEqual(pkgstory.installs(self.now)[0]["t1"], self.now - 98)

    def test_removed_in_between_is_another_one(self):
        self.act("redis-server", "install", self.now - 100)
        self.act("redis-server", "remove", self.now - 95, 1, ver="<none>")
        self.act("redis-server", "install", self.now - 90)
        self.assertEqual(len(pkgstory.installs(self.now)), 2)
        self.patch(pkgstory, "_installed", lambda n: True)
        self.assertEqual([list(r["packages"]) for r in pkgstory.removals(self.now)], [["redis-server"]])
        self.windows["redis-server"].pop()
        self.assertEqual(pkgstory.removals(self.now), [])   # la retirada que no llegó a hacerse

    def test_a_removal_that_was_not_finished_is_not_one(self):
        self.patch(pkgstory, "_installed", lambda n: True)
        for left in ({"t1": None}, {"cut": True}):
            self.windows = {}
            self.act("auditd", "remove", self.now - 100, ver="<none>", **left)
            self.act("auditd", "upgrade", self.now - 60, ver="2", old="1")
            with self.subTest(left):
                self.assertEqual([r["packages"] for r in pkgstory.removals(self.now) if r["t1"] is not None], [])

    def test_the_log_of_apt_is_read_once(self):
        for i in range(30):
            self.act(f"p{i}", "upgrade", self.now - 100 + i, 1, ver="2", old="1")
        with mock.patch.object(pkgstory, "_apt_log", return_value=[]) as read:
            self.assertEqual(len(pkgstory.installs(self.now)[0]["packages"]), 30)
        self.assertEqual(read.call_count, 1)

    def test_another_person_is_another_one(self):
        self.history((self.now - 101, self.now - 97, "redis-server", "mpz"), (self.now - 91, self.now - 87, "nmap", "ana"))
        self.act("redis-server", "install", self.now - 100)
        self.act("nmap", "install", self.now - 90)
        runs = pkgstory.installs(self.now)
        self.assertEqual([(list(r["packages"]), pkgstory._apt_entry(r)) for r in runs],
                         [(["redis-server"], (["mpz"], {"redis-server"})), (["nmap"], (["ana"], {"nmap"}))])
        self.history((self.now - 101, self.now - 97, "redis-server", "mpz"), (self.now - 91, self.now - 87, "nmap", "mpz"))
        self.assertEqual(len(pkgstory.installs(self.now)), 1)
        self.windows = {}
        self.act("redis-server", "install", self.now - 100, pid=1, auid="1000")
        self.act("nmap", "install", self.now - 90, pid=2, auid="1001")
        self.assertEqual(len(pkgstory.installs(self.now)), 2)

    def test_one_that_was_cut_is_told_without_waiting_for_its_deadline(self):
        self.act("redis-server", "install", self.now - 80, t1=None, seen=self.now - 60)
        self.assertEqual([f["kind"] for f in self.sweep(self.service())], ["package_installed"])
        found = pkgtx._parse([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) + " " + text for t, text in (
            (self.now - 90, "install redis-server:arm64 <none> 1"), (self.now - 85, "status unpacked redis-server:arm64 1"),
            (self.now - 10, "startup archives unpack"))])
        self.windows = found
        self.assertEqual(pkgstory.installs(self.now)[0]["quiet"], self.now - 85)

    def test_an_update_says_so(self):
        self.act("redis-server", "upgrade", self.now - 60, ver="2", old="1")
        self.assertIn("se actualizó redis-server 2", self.sweep(self.service())[0]["detail"])
        self.windows, pkgstory._load()["runs"] = {}, {}
        self.act("redis-server", "upgrade", self.now - 60, ver="2", old="2")
        self.assertIn("se instaló redis-server 2", self.sweep(self.service())[0]["detail"])

    def test_another_version_in_the_same_run_is_told(self):
        self.act("redis-server", "install", self.now - 80)
        self.assertEqual(len(self.sweep(self.service())), 1)
        self.act("redis-server", "upgrade", self.now - 60, ver="2", old="1")
        out = self.sweep()
        self.assertEqual([f["burst"]["phase"] for f in out], ["update"])
        self.assertIn("redis-server 2", out[0]["detail"])

    def test_it_counts_as_told_once_registered(self):
        self.act("redis-server", "install", self.now - 80)
        first = pkgstory.absorb([self.service()], self.base)
        pkgstory.clear()                                      # se paró antes de registrarlo
        again = pkgstory.absorb([], self.base)
        self.assertEqual([f["fp_key"] for f in again], [f["fp_key"] for f in first])
        self.assertNotIn("burst", again[0])
        pkgstory.told({again[0]["fp_key"]})                   # no se pudo registrar
        self.assertEqual(len(pkgstory.absorb([], self.base)), 1)
        pkgstory.told()
        pkgstory.clear()
        self.assertEqual(pkgstory.absorb([], self.base), [])

    def test_what_waits_survives_a_sweep_that_fails(self):
        f = {"kind": "account_new", "sev": "low", "detail": "x", "target": {"user": "redis", "uid": 111}}
        self.act("redis-server", "install", self.now - 10)
        self.patch(pkgaccounts, "waiting", lambda: True)
        self.assertEqual(self.sweep(f), [])
        with mock.patch.object(pkgstory, "_note_owners", side_effect=OSError("x")), self.assertRaises(OSError):
            self.sweep()
        pkgstory.clear()
        self.assertEqual([h["f"]["kind"] for h in pkgstory._load()["held"]], ["account_new"])

    def test_an_environment_file_without_an_answer_waits(self):
        from arx.modules import provenance
        env = os.path.join(self.tmp.name, "redis")
        Path(env).write_text("A=1\n")
        self.strict[env] = "no"
        self.patch(guard, "_unit_env_files", lambda u: [env])

        def owner(path):
            if path == env:
                raise provenance.NoAnswer("x")
            return self.owner.get(path)
        self.patch(provenance, "package_of", owner)
        self.assertEqual(pkgstory._unit("redis-server.service", {"redis-server": "1"}), "pending")


UNIX = """Name: Unix authentication
Default: yes
Priority: 256
Password-Type: Primary
Password:
\t[success=end default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt
Password-Initial:
\t[success=end default=ignore]\tpam_unix.so obscure yescrypt
Session-Type: Additional
Session:
\trequired\tpam_unix.so
"""
QUALITY = """Name: Pwquality password strength checking
Default: yes
Priority: 1024
Conflicts: cracklib
Password-Type: Primary
Password:
\trequisite\t\t\tpam_pwquality.so retry=3
"""
HOMES = """Name: Create home directory on login
Default: no
Priority: 0
Session-Type: Additional
Session-Interactive-Only: yes
Session:
\toptional\t\t\tpam_mkhomedir.so
"""
COMMON = """# /etc/pam.d/common-{kind}
# here are the per-package modules (the "Primary" block)
{primary}
# here's the fallback if no module succeeds
{kind}\trequisite\t\t\tpam_deny.so
{kind}\trequired\t\t\tpam_permit.so
# and here are more per-package modules (the "Additional" block)
{more}
# end of pam-auth-update config
"""
PLAIN = "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt"
STRONG = "password\trequisite\t\t\tpam_pwquality.so retry=3\n" \
         "password\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt"


class WhereNamesAreLookedUp(StoryBase):
    """/etc/nsswitch.conf y los servicios de nombres que trae un paquete."""

    BEFORE = "# comentario\npasswd:  files systemd\nhosts:   files dns\nnetgroup: nis\n"
    AFTER = BEFORE.replace("files dns", "files mdns4_minimal [NOTFOUND=return] dns")

    def setUp(self):
        super().setUp()
        from arx.modules import baseline, integrity, nssorder
        root = os.path.realpath(self.tmp.name)
        self.libs = root + "/lib"
        os.makedirs(self.libs)
        self.file = root + "/nsswitch.conf"
        self.patch(nssorder, "PATH", self.file)
        self.patch(nssorder, "FOLDERS", (self.libs,))
        self.patch(pkgstory, "SETTLE_S", 0)
        self.quit = set()
        self.patch(pkgstory, "_installed", lambda n: n not in self.quit)
        self.patch(baseline, "adopt_integrity_files", lambda new, drop=(): None)
        Path(self.file).write_text(self.BEFORE)
        self.known = lambda: self.base.setdefault("integrity_files", {}).update(
            {self.file: integrity.state(self.file, "nss")})
        self.known()
        now = time.time()
        self.one = {"libnss-mdns": [{"t0": now - 60, "t1": now - 50, "ver": "0.15.1", "kind": "install"}]}

    def library(self, service, package):
        path = f"{self.libs}/libnss_{service}.so.2"
        Path(path).write_text("x")
        self.owner[path] = package
        return path

    def change(self, text):
        Path(self.file).write_text(text)
        return [f for f in self.sweep({"kind": "integrity", "sev": "high", "detail": "línea nueva",
                                       "target": {"file": "nss", "path": self.file}}) if not f.get("postponed")]

    def test_the_service_of_a_package_is_part_of_its_installation(self):
        self.library("mdns4_minimal", "libnss-mdns")
        self.windows = self.one
        out = self.change(self.AFTER)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_installed", "low")])
        self.assertIn(f"su servicio en dónde se buscan los nombres ({self.file})", out[0]["detail"])
        self.assertIn("mdns4_minimal", " ".join(self.base["integrity_files"][self.file]["canon"]))

    def test_a_line_that_was_not_there_looks_in_the_files(self):
        self.library("sss", "libnss-mdns")
        self.windows = self.one
        self.assertEqual([f["kind"] for f in self.change(self.BEFORE + "sudoers: files sss\n")], ["package_installed"])

    def test_anything_else_in_it_is_told(self):
        self.library("mdns4_minimal", "libnss-mdns")
        self.library("other", "another")
        self.windows = self.one
        for text in (self.AFTER.replace("files systemd", "systemd files"), self.AFTER.replace("files systemd", "files"),
                     self.AFTER.replace("files systemd", "files other"), self.AFTER.replace("files systemd", "files none"),
                     self.BEFORE.replace("files dns", "mdns4_minimal files dns"),
                     self.BEFORE.replace("files dns", "files mdns4_minimal [SUCCESS=return] dns"),
                     self.BEFORE.replace("files dns", "files mdns4_minimal"),
                     self.AFTER.replace("nis", "nis [NOTFOUND=return]"), self.AFTER + "hosts: dns\n", self.AFTER + "x y\n",
                     self.BEFORE + "sudoers: sss files\n", self.AFTER.replace("netgroup: nis\n", "")):
            out = self.change(text)
            self.assertEqual([f["kind"] for f in out], ["integrity"], text)

    def test_only_with_every_library_signed_and_from_the_package(self):
        path = self.library("mdns4_minimal", "libnss-mdns")
        self.windows = self.one
        self.strict[path] = "no"
        self.assertEqual([f["kind"] for f in self.change(self.AFTER)], ["integrity"])
        self.strict[path] = "ok"
        self.owner[path] = "another"
        self.assertEqual([f["kind"] for f in self.change(self.AFTER)], ["integrity"])
        self.owner.pop(path)
        self.assertEqual([f["kind"] for f in self.change(self.AFTER)], ["integrity"])

    def test_without_a_transaction_it_is_told(self):
        self.library("mdns4_minimal", "libnss-mdns")
        self.assertEqual([f["kind"] for f in self.change(self.AFTER)], ["integrity"])

    def test_it_goes_away_with_its_package(self):
        from arx.modules import pkgdb
        path = self.library("mdns4_minimal", "libnss-mdns")
        self.patch(pkgdb, "owners", lambda paths: {p: self.owner[p] for p in paths if p in self.owner})
        self.patch(pkgdb, "generation", lambda: "g1")
        Path(self.file).write_text(self.AFTER)
        self.known()
        self.sweep()
        self.assertEqual(pkgstory._load()["own"].get(path), "libnss-mdns")
        now = time.time()
        self.windows = {"libnss-mdns": [{"t0": now - 60, "t1": now - 50, "ver": "0.15.1", "kind": "remove"}]}
        self.quit = {"libnss-mdns"}
        self.assertEqual([f["kind"] for f in self.change(self.BEFORE)], ["integrity"], "la biblioteca sigue ahí")
        os.unlink(path)
        out = self.change(self.BEFORE)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_removed", "low")])
        self.assertIn(self.file, out[0]["detail"])
        self.assertNotIn("mdns", " ".join(self.base["integrity_files"][self.file]["canon"]))


class SignIn(StoryBase):
    """Los `common-*` de PAM que un paquete hace rehacer: se aceptan si dicen justo lo que toca."""

    def setUp(self):
        super().setUp()
        from arx.modules import baseline, pamgen
        root = os.path.realpath(self.tmp.name)
        for name in ("pam.d", "pam-configs", "pam"):
            os.makedirs(os.path.join(root, name))
        self.patch(pamgen, "PAMD", root + "/pam.d")
        self.patch(pamgen, "PROFILES", root + "/pam-configs")
        self.patch(pamgen, "TEMPLATES", root + "/pam")
        self.patch(pkgstory, "SETTLE_S", 0)
        self.patch(pkgstory, "_installed", lambda n: n not in self.quit)
        self.adopted, self.quit = {}, set()
        self.patch(baseline, "adopt_integrity_files", lambda new, drop=(): self.adopted.update(new))
        self.file = root + "/pam.d/common-password"
        self.profile("unix", UNIX, "libpam-runtime")
        for kind in ("password", "session"):
            Path(f"{root}/pam/common-{kind}").write_text(COMMON.format(kind=kind, primary="$x", more="$y"))
        self.module = "/usr/lib/no-host-has-this/security/pam_pwquality.so"
        now = time.time()
        self.one = {"libpam-pwquality": [{"t0": now - 60, "t1": now - 50, "ver": "1.4.5", "kind": "install"}]}

    def profile(self, name, text, package):
        from arx.modules import pamgen
        path = f"{pamgen.PROFILES}/{name}"
        Path(path).write_text(text)
        self.owner[path] = package
        return path

    def write(self, primary, more="", path=None, **extra):
        text = COMMON.format(kind=os.path.basename(path or self.file).removeprefix("common-"), primary=primary, more=more)
        for a, b in extra.items():
            text = text.replace(a, b)
        Path(path or self.file).write_text(text)

    def known(self, path=None):
        from arx.modules import integrity
        path = path or self.file
        self.base.setdefault("integrity_files", {})[path] = integrity.state(path, "pam")

    def change(self, path=None, **more):
        return {"kind": "integrity", "sev": "med", "detail": "cambió", "target": {"file": "pam", "path": path or self.file},
                **more}

    def quality(self):
        self.profile("pwquality", QUALITY, "libpam-pwquality")
        self.windows = self.one

    def kinds(self, *findings):
        return [f["kind"] for f in self.sweep(*(findings or (self.change(),))) if not f.get("postponed")]

    def test_installing_a_module_is_part_of_its_installation(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        out = self.sweep(self.change())
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_installed", "low")])
        self.assertIn("su módulo en cómo entran las cuentas", out[0]["detail"])
        self.assertIn(self.file, self.adopted)
        self.assertEqual(self.base["integrity_files"][self.file]["canon"], self.adopted[self.file]["canon"])

    def test_one_more_line_is_told(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        for extra in ("password\tsufficient\tpam_permit.so\n" + STRONG, STRONG + "\npassword\toptional\tpam_exec.so /x",
                      STRONG.replace("retry=3", "retry=3 debug"), STRONG.replace("success=1", "success=2"),
                      STRONG.splitlines()[1] + "\n" + STRONG.splitlines()[0]):
            self.write(extra)
            self.assertEqual(self.kinds(), ["integrity"], extra)
        self.write(STRONG, **{"password\trequisite\t\t\tpam_deny.so": "password\trequired\tpam_permit.so"})
        self.assertEqual(self.kinds(), ["integrity"])
        self.write(STRONG, more="password\toptional\tpam_gnome_keyring.so")
        self.assertEqual(self.kinds(), ["integrity"])
        self.assertEqual(self.adopted, {})

    def test_the_mode_of_the_file_is_not_the_package_s(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        os.chmod(self.file, 0o666)
        self.assertEqual(self.kinds(), ["integrity"])

    def test_the_profile_has_to_be_the_package_s(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        path = self.profile("pwquality", QUALITY, "libpam-pwquality")
        self.strict[path] = "no"
        self.assertEqual(self.kinds(), ["integrity"])
        self.strict[path] = "pending"
        self.assertEqual(self.kinds(), [])
        self.owner[path] = "otro"
        self.strict[path] = "ok"
        self.assertEqual(self.kinds(), ["integrity"])

    def test_it_waits_for_the_transaction(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        self.one["libpam-pwquality"][0].update(t1=None)
        from arx.modules.response import policy
        self.patch(policy, "_package_manager_running", lambda *a: True)
        self.patch(pkgtx, "_running", {**pkgtx._running, "at": -1e9})
        self.assertEqual(self.kinds(), [])
        self.assertEqual(self.adopted, {})
        self.write("password\tsufficient\tpam_permit.so")
        self.assertEqual(self.kinds(), ["integrity"])

    def test_it_waits_for_the_package_manager_to_answer(self):
        from arx.modules import pamgen, provenance
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        explain = pamgen.explain

        def silent(*a):
            raise provenance.NoAnswer("dpkg-query")
        self.patch(pamgen, "explain", silent)
        self.assertEqual(self.kinds(), [])
        self.assertEqual(self.adopted, {})
        self.patch(pamgen, "explain", explain)
        self.assertEqual(self.kinds(), ["package_installed"])

    def test_the_options_of_the_administrator_stay(self):
        mine = PLAIN.replace("obscure ", "") + " minlen=12"
        self.write(mine)
        self.known()
        self.quality()
        self.write(STRONG.replace("obscure ", "") + " minlen=12")
        self.assertEqual(self.kinds(), ["package_installed"])

    def test_losing_an_option_is_told(self):
        self.write(PLAIN + " minlen=12")
        self.known()
        self.quality()
        self.write(STRONG)
        self.assertEqual(self.kinds(), ["integrity"])

    def test_a_profile_that_is_off_by_default(self):
        from arx.modules import pamgen
        path = pamgen.PAMD + "/common-session"
        self.profile("mkhomedir", HOMES, "libpam-modules-extra")
        line, unix = "session\toptional\t\t\tpam_mkhomedir.so", "session\trequired\tpam_unix.so"
        only = "session\t[default=1]\t\t\tpam_permit.so"
        self.write(only, unix, path)
        self.known(path)
        now = time.time()
        self.windows = {"libpam-modules-extra": [{"t0": now - 60, "t1": now - 50, "ver": "1", "kind": "install"}]}
        self.write(only, unix + "\n" + line, path)
        self.assertEqual(self.kinds(self.change(path)), ["integrity"])

    def test_no_main_module_left_is_always_told(self):
        self.write(PLAIN)
        self.known()
        now = time.time()
        self.windows = {"libpam-runtime": [{"t0": now - 60, "t1": now - 50, "ver": "<none>", "kind": "remove"}]}
        self.quit = {"libpam-runtime"}
        self.write("password\t[default=1]\t\t\tpam_permit.so")
        self.assertIn("integrity", self.kinds())

    def quitting(self):
        now = time.time()
        self.quality()
        self.write(STRONG)
        self.known()
        pkgstory._load()["own"][self.module] = "libpam-pwquality"
        self.patch(pkgdb, "generation", lambda *_a: "g1")       # con gestor de paquetes, los dueños se rehacen
        self.patch(pkgdb, "owners", lambda _paths: {})
        os.unlink(f"{os.path.dirname(os.path.dirname(self.file))}/pam-configs/pwquality")
        self.quit = {"libpam-pwquality"}
        self.windows = {"libpam-pwquality": [{"t0": now - 60, "t1": now - 50, "ver": "<none>", "kind": "remove"}]}

    def test_removing_the_module_takes_its_line(self):
        self.quitting()
        self.write(PLAIN)
        out = self.sweep(self.change())
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_removed", "low")])
        self.assertIn("su módulo en cómo entran las cuentas", out[0]["detail"])
        self.assertIn(self.file, self.adopted)

    def test_whose_module_it_was_is_kept_until_its_line_is_judged(self):
        """Con un gestor de paquetes que contesta, los dueños se rehacen; y el fichero común se puede juzgar un barrido
        después que el módulo, cuando este ya no se vigila."""
        self.quitting()
        self.write(PLAIN)
        gone = {"kind": "integrity", "sev": "high", "fp_key": f"integrity|{self.module}", "detail": "falta",
                "target": {"file": "pam", "path": self.module}}
        self.base["integrity_files"][self.module] = "h"
        with mock.patch.object(provenance, "package_of", side_effect=provenance.NoAnswer("ocupado")):
            self.assertEqual([f.get("postponed") for f in self.sweep(gone, self.change())
                              if f["kind"] == "integrity"], [True])
        self.assertNotIn(self.module, self.base["integrity_files"])
        self.assertEqual(self.kinds(), ["package_removed"])

    def test_whose_module_it_was_is_forgotten_after_the_removal(self):
        self.quitting()
        pkgstory._note_owners(self.base, time.time(), pkgstory.removals(time.time()))
        self.assertIn(self.module, pkgstory._load()["own"])
        self.patch(pkgdb, "generation", lambda *_a: "g2")
        pkgstory._note_owners(self.base, time.time(), [])
        self.assertNotIn(self.module, pkgstory._load()["own"])

    def test_a_line_of_somebody_else_does_not_go_with_it(self):
        self.quitting()
        self.write("password\trequired\tpam_faillock.so\n" + STRONG)
        self.known()
        self.write(PLAIN)
        self.assertEqual(self.kinds(), ["integrity"])

    def test_an_installation_does_not_turn_a_module_off(self):
        self.quality()
        self.write(STRONG)
        self.known()
        self.write(PLAIN)
        self.assertEqual(self.kinds(), ["integrity"])

    def test_a_new_version_of_the_profile(self):
        self.write(PLAIN.replace("yescrypt", "sha512"))
        self.known()
        now = time.time()
        self.windows = {"libpam-runtime": [{"t0": now - 60, "t1": now - 50, "ver": "2", "kind": "upgrade"}]}
        self.write(PLAIN)
        self.assertEqual(self.kinds(), ["package_installed"])

    def test_the_account_with_an_open_story(self):
        self.write(PLAIN)
        self.known()
        self.quality()
        self.write(STRONG)
        self.patch(pkgstory, "_barred", lambda run, blocked: True)
        self.assertEqual(self.kinds(), ["integrity"])


class Removed(Story):
    """Quitar un paquete: una entrada con lo que se fue con él."""

    def setUp(self):
        super().setUp()
        from arx.modules import baseline, pkgdb
        now = time.time()
        self.dropped, self.there, self.gen = [], set(), 1
        self.patch(baseline, "adopt_integrity_files", lambda new, drop=(): self.dropped.extend(drop))
        self.patch(pkgstory, "_installed", lambda n: n in self.there)
        self.patch(pkgdb, "generation", lambda: self.gen)
        self.patch(pkgdb, "owners", lambda paths: {p: "redis-server:arm64" for p in paths if "redis" in p})
        self.patch(pkgstory, "SETTLE_S", 5)
        self.dir = os.path.join(os.path.realpath(self.tmp.name), "logrotate.d")
        self.wants = os.path.join(os.path.realpath(self.tmp.name), "multi-user.target.wants")
        os.makedirs(self.dir)
        os.makedirs(self.wants)
        self.conf, self.mine = os.path.join(self.dir, "redis-server"), os.path.join(self.dir, "propio")
        self.link = os.path.join(self.wants, "redis-server.service")
        Path(self.conf).write_text("x")
        Path(self.mine).write_text("x")
        os.symlink(self.conf, self.link)
        self.base["integrity_files"] = {p: "h" for p in (self.conf, self.mine, self.link, "/etc/passwd")}
        self.windows = {}
        self.sweep()                                              # con el paquete puesto se apunta de quién es cada uno
        self.gone = {"redis-server": [{"t0": now - 60, "t1": now - 50, "ver": "<none>", "kind": "remove"},
                                      {"t0": now - 50, "t1": now - 49, "ver": "<none>", "kind": "purge"}]}

    @staticmethod
    def missing(path, sev="low"):
        return {"kind": "integrity", "sev": sev, "detail": "falta", "target": {"path": path}}

    def remove(self):
        for p in (self.conf, self.link, self.mine):
            os.unlink(p)
        self.windows, self.gen = self.gone, 2

    def test_one_incident(self):
        self.remove()
        out = self.sweep(self.missing(self.conf), self.missing(self.link))
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_removed", "low")])
        self.assertIn("se quitó redis-server", out[0]["detail"])
        self.assertIn("lanzado por mpz", out[0]["detail"])
        self.assertIn("servicio redis-server", out[0]["detail"])
        self.assertEqual(sorted(self.dropped), sorted([self.conf, self.link]))
        self.assertNotIn(self.conf, self.base["integrity_files"])
        self.assertEqual(self.sweep(), [])

    def test_what_was_not_of_the_package_alerts(self):
        self.remove()
        out = self.sweep(self.missing(self.conf), self.missing(self.mine), self.missing("/etc/passwd"))
        self.assertEqual([(f["kind"], (f["target"].get("path"))) for f in out if f["kind"] == "integrity"],
                         [("integrity", self.mine), ("integrity", "/etc/passwd")])

    def test_what_alerts_as_always(self):
        self.remove()
        for name, change in (("sigue instalado", lambda: self.there.add("redis-server")),
                             ("historia abierta", lambda: (self.there.clear(),
                                                           self.actors.update(mpz={"contained_at": "x"}))),
                             ("nadie lo quitó", lambda: (self.actors.clear(), self.gone.clear())),):
            with self.subTest(name):
                change()
                self.assertEqual([f["kind"] for f in self.sweep(self.missing(self.conf))], ["integrity"])
        self.assertEqual(self.dropped, [])

    def test_a_file_that_is_there_or_a_serious_one(self):
        self.remove()
        self.assertEqual([f["kind"] for f in self.sweep(self.missing(self.conf, "high"))], ["integrity"])
        Path(self.conf).write_text("otro")
        self.assertEqual([f["kind"] for f in self.sweep(self.missing(self.conf))], ["integrity"])

    def test_what_a_package_takes_whole_with_it(self):
        self.remove()
        for group, sev in (("pam", "high"), ("pam_modules", "med"), ("systemd", "med")):
            with self.subTest(group):
                self.base["integrity_files"][self.conf] = "h"
                f = self.missing(self.conf, sev)
                f["target"]["file"] = group
                self.assertNotIn("integrity", [x["kind"] for x in self.sweep(f)])
        self.assertEqual(self.dropped, [self.conf] * 3)

    def test_what_other_services_use_or_of_another_kind_alerts(self):
        self.remove()
        own = pkgstory._load()["own"]
        for name, group in (("common-auth", "pam"), ("system-auth", "pam"), ("password-auth", "pam"), ("other", "pam"),
                            ("postlogin", "pam"), ("redis-server", "sudoers"), ("redis-server", None)):
            with self.subTest(name, group=group):
                path = os.path.join(self.dir, name)
                own[path] = "redis-server"
                f = self.missing(path, "high")
                f["target"]["file"] = group
                self.assertIn("integrity", [x["kind"] for x in self.sweep(f)])
        self.assertEqual(self.dropped, [])

    def account(self, line="redis:x:111:112::/var/lib/redis:/usr/sbin/nologin", left=("redis",)):
        """El barrido en el que se ve que ya no está la cuenta del paquete."""
        from arx.modules import cfgsem, integrity
        pkgaccounts._load()["gone"] = {n: {"line": line, "at": time.time(), "packages": ["redis-server"],
                                           "auids": ["1000"]} for n in left}
        row = {"ok": True, "mode": 0o644, "uid": 0, "gid": 0, "size": 1}
        self.base["integrity_files"]["/etc/passwd"] = dict(row)
        self.patch(integrity, "state", lambda p, g: dict(row, new=1))
        self.patch(integrity, "_parsed", lambda s: PASSWD if s.get("new") else PASSWD + NEW["/etc/passwd"])
        self.patch(cfgsem, "classify", lambda g, a, b: cfgsem.Change(
            "med", "x", removed=sorted(set(a.splitlines()) - set(b.splitlines()))))
        return self.sweep(self.missing("/etc/passwd", "med"),
                          {"kind": "auditd", "sev": "info", "detail": "x",
                           "target": {"packages": ["redis-server"], "accounts": True}})

    def test_the_account_its_script_removes(self):
        self.remove()
        out = self.account()
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_removed", "low")])
        self.assertIn("cuenta de sistema redis", out[0]["detail"])
        self.assertEqual(self.sweep(), [])

    def test_an_account_nobody_explained(self):
        self.remove()
        self.assertEqual([f["kind"] for f in self.account(left=())], ["auditd", "integrity"][::-1])

    def test_another_line_than_the_one_removed(self):
        self.remove()
        self.assertIn("integrity", [f["kind"] for f in self.account(line="redis:x:112:112::/:/usr/sbin/nologin")])

    def test_it_waits_while_it_is_open(self):
        self.remove()
        self.windows = {"redis-server": [{**self.gone["redis-server"][0], "t1": None}]}
        with mock.patch.object(pkgtx, "_end", lambda w: w["t1"]):
            self.assertEqual([f.get("postponed") for f in self.sweep(self.missing(self.conf))], [True])

    def test_its_account_is_told_though_it_is_back(self):
        now = time.time()
        gone = {"redis": {"line": "redis:x:111:", "at": now - 55, "auids": [], "packages": ["redis-server"]}}
        self.windows = self.gone
        with mock.patch.object(pkgaccounts, "gone", lambda: gone), mock.patch.object(pkgstory, "SETTLE_S", 300):
            self.assertEqual(self.sweep(), [])
        out = self.sweep()                                    # y ya no consta como quitada
        self.assertEqual([f["target"]["accounts"] for f in out], [["redis"]])

    def test_nothing_watched_nothing_said(self):
        self.windows = {"libatomic1": self.gone["redis-server"]}
        self.assertEqual(self.sweep(), [])

    def test_a_protector(self):
        self.windows = {"fail2ban": self.gone["redis-server"]}
        out = self.sweep()
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("package_removed", "med")])
        self.assertIn("fail2ban protege o registra", out[0]["why"])

    def test_its_ports(self):
        pkgstory._load()["ports"]["tcp 6379 local"] = {"packages": ["redis-server"], "units": ["redis-server.service"]}
        self.windows = self.gone
        with mock.patch.object(guard, "_unit_files", lambda u: (self.dir, [])):
            self.assertEqual(self.sweep(), [])                   # su unidad aún está
        with mock.patch.object(guard, "_unit_files", lambda u: ("", [])):
            out = self.sweep()
        self.assertIn("puerto", out[0]["detail"])
        self.assertEqual(pkgstory._load()["ports"], {})

    def test_a_port_opened_later_is_of_the_next_removal(self):
        now, ports = time.time(), pkgstory._load()["ports"]
        ports["tcp 6379 local"] = {"packages": ["redis-server"], "units": ["redis-server.service"], "at": now - 45}
        self.windows = {"redis-server": [{"t0": now - 60, "t1": now - 50, "ver": "<none>", "kind": "remove"},
                                         {"t0": now - 48, "t1": now - 46, "ver": "1", "kind": "install"},
                                         {"t0": now - 40, "t1": now - 38, "ver": "<none>", "kind": "remove"}]}
        with mock.patch.object(guard, "_unit_files", lambda u: ("", [])):
            out = [f for f in self.sweep() if f["kind"] == "package_removed"]
        self.assertEqual([f["target"]["ports"] for f in out], [["tcp 6379 local"]])
        first, second = pkgstory.removals(now)
        self.assertFalse(pkgstory._load()["runs"].get(first["key"], {}).get("ports"))
        self.assertTrue(pkgstory._load()["runs"][second["key"]]["ports"])

    def test_the_words_of_the_command(self):
        now = time.time()
        day = lambda t: time.strftime("%Y-%m-%d  %H:%M:%S", time.localtime(t))  # noqa: E731
        history = os.path.join(self.tmp.name, "history.log")
        Path(history).write_text(f"Start-Date: {day(now - 61)}\nCommandline: apt-get -y purge redis-server:arm64\n"
                                 f"Requested-By: mpz (1000)\nPurge: redis-server:arm64 (7)\nEnd-Date: {day(now - 48)}\n")
        self.patch(pkgstory, "APT_HISTORY", history)
        self.windows = self.gone
        run = pkgstory.removals(now)[0]
        who, names = pkgstory._apt_entry(run)
        self.assertEqual(who, ["mpz"])
        self.assertIn("redis-server", names)


for _n in [n for n in dir(Story) if n.startswith("test_") and n not in Removed.__dict__]:
    setattr(Removed, _n, None)   # (solo comparte la preparación)


class StrictFile(unittest.TestCase):
    """`guard._pkg_file_strict`: el contenido lo prueba md5sums o, en un conffile, el estado de dpkg."""

    def ask(self, intact, conffile, signed=True, state="done"):
        from arx.modules import provenance, snapwrote, trust
        asked = []
        with mock.patch.object(snapwrote, "program", lambda p: False), \
                mock.patch.object(provenance, "package_of", lambda p: "mariadb-server"), \
                mock.patch.object(provenance, "intact", lambda p, k: intact), \
                mock.patch.object(provenance, "conffile_intact", lambda p, k: asked.append(p) or conffile), \
                mock.patch.object(provenance, "signed_origin", lambda p, installed_only=False: (signed, "")), \
                mock.patch.object(trust, "assess_async", lambda p: {"state": state, "trusted": True}):
            return guard._pkg_file_strict("/etc/mysql/debian-start"), len(asked)

    def test_what_proves_the_content(self):
        for args, want in (((True, None), ("ok", 0)), ((False, True), ("no", 0)), ((None, True), ("ok", 1)),
                           ((None, False), ("no", 1)), ((None, None), ("no", 1)), ((None, True, False), ("no", 1)),
                           ((None, True, True, "pending"), ("pending", 1))):
            with self.subTest(args):
                self.assertEqual(self.ask(*args), want)


class AccountTool(Base):
    """Qué escrituras de las cuentas atribuye `pkgtx` al script de un paquete."""

    def judge(self, exe="/usr/sbin/useradd", files=("/etc/passwd", "/etc/passwd.12"), lineage=True, signed=True,
              tool=True, settling=False, **window):
        w = {"t0": 90.0, "t1": 110.0, "ver": "1", "kind": "configure", **window}
        checker = mock.Mock(**{"dpkg_ok.return_value": True, "tool.return_value": tool, "owner.return_value": None,
                               "signed.return_value": signed, "was_signed.return_value": signed, "settling.return_value": settling})
        sc = {"success": "yes", "exe": exe, "uid": "0", "euid": "0", "auid": "1000", "ses": "3", "pid": "77"}
        with mock.patch.object(pkgtx, "facts", lambda r: {"sc": sc, "paths": [], "at": 100.0}), \
                mock.patch.object(pkgtx, "_files", lambda f: list(files)), \
                mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "transaction", lambda n, at, **k: w if window.get("found", True) else None), \
                mock.patch.object(pkgtx, "_lineage", lambda sc, at: {"package": "redis-server"} if lineage else None):
            return pkgtx._judge([], checker)

    def test_explained(self):
        state, v = self.judge()
        self.assertEqual((state, v["accounts"], v["auid"], v["packages"]), ("explained", True, "1000", ["redis-server"]))
        self.assertEqual(v["files"], ["/etc/passwd"])

    def test_the_account_a_purge_removes(self):
        state, v = self.judge(exe="/usr/sbin/userdel", kind="purge")
        self.assertEqual((state, v["accounts"], v["quits"]), ("explained", True, True))
        self.assertFalse(self.judge(exe="/usr/sbin/userdel")[1]["quits"])   # al configurarse no se quita nada
        self.assertEqual(self.judge(exe="/usr/sbin/userdel", kind="purge", lineage=False)[0], "unexplained")

    def test_where_a_removed_package_came_from(self):
        from arx.modules import pkgseal
        w = {"ver": "2", "kind": "purge", "arch": "arm64"}
        good = {"ver": "2", "lvl": "signed"}
        for name, store, listed, want in (
                ("se comprobó", {"pkgs": {"p:arm64": good}}, False, True),
                ("se recuerda", {"left": {"p:arm64": {"ver": "2", "signed": True}}}, False, True),
                ("sin tiempo a comprobarlo", {"pkgs": {"p:arm64": {"ver": "2", "lvl": "pending"}}}, True, True),
                ("nadie lo sirve", {}, False, False), ("no se sabe", {}, None, False),
                ("otra versión", {"left": {"p:arm64": {"ver": "1", "signed": True}}}, False, False),
                ("suelto", {"pkgs": {"p:arm64": {"ver": "2", "lvl": "local"}}}, True, False),
                ("cambiado", {"pkgs": {"p:arm64": {**good, "bad": {"kind": "tamper"}}}}, True, False),
                ("con otros guiones", {"pkgs": {"p:arm64": {**good, "scr_bad": {"names": ["postrm"]}}}}, True, False)):
            with self.subTest(name), mock.patch.object(pkgseal, "load", lambda s=store: s), \
                    mock.patch.object(pkgseal, "bound", lambda s=None: "ok"), \
                    mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                    mock.patch.object(users, "_in_lists", lambda st, r=listed: r):
                self.assertIs(pkgtx.Checker().was_signed("p", w), want)
        with mock.patch.object(pkgseal, "load", lambda: {"pkgs": {"p:arm64": good}}), \
                mock.patch.object(pkgseal, "bound", lambda s=None: "tampered"):
            self.assertFalse(pkgtx.Checker().was_signed("p", w))

    def test_a_signature_apt_does_not_see_yet(self):
        self.assertEqual(self.judge(signed=False, settling=True)[0], "pending")
        self.assertEqual(self.judge(signed=False)[0], "unexplained")
        self.assertEqual(self.judge(signed=False, settling=True, kind="purge")[0], "unexplained")
        from arx.modules import pkgseal
        w = {"t0": 90.0, "t1": 110.0, "ver": "1", "kind": "configure", "arch": "arm64"}
        for name, now, listed, origin, over, want in (
                ("recién puesto", 112.0, True, None, {}, True), ("pasó el rato", 141.0, True, None, {}, False),
                ("nadie lo sirve", 112.0, False, None, {}, False), ("no se sabe", 112.0, None, None, {}, False),
                ("no es el firmado", 112.0, True, "mismatch", {}, False), ("suelto", 112.0, True, "local", {}, False),
                ("abierta", 112.0, True, None, {"t1": None}, False), ("sin arquitectura", 112.0, True, None, {"arch": ""}, False),
                ("reloj atrás", 100.0, True, None, {}, False)):
            with self.subTest(name), mock.patch.object(pkgtx.time, "time", lambda n=now: n), \
                    mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                    mock.patch.object(pkgseal, "origin", lambda p, o=origin: o), \
                    mock.patch.object(users, "_in_lists", lambda st, r=listed: r):
                self.assertIs(pkgtx.Checker().settling("p", {**w, **over}), want)

    def test_the_log_says_the_architecture(self):
        ws = pkgtx._parse(["2026-12-26 16:00:00 startup packages configure",
                           "2026-12-26 16:00:00 configure redis-tools:arm64 1 <none>"])
        self.assertEqual(ws["redis-tools"][0]["arch"], "arm64")

    def test_apt_while_dpkg_writes(self):
        from arx.modules import pkgseal, provenance
        table = ("p:\n  Installed: {i}\n  Candidate: 1\n  Version table:\n {m} 1 500\n"
                 "        500 http://ports.ubuntu.com/ubuntu-ports noble/main arm64 Packages\n")
        gone, here = table.format(i="(none)", m="   "), table.format(i="1", m="***")
        local = here.replace("500 http://ports.ubuntu.com/ubuntu-ports noble/main arm64 Packages", "100 /var/lib/dpkg/status")
        journal = os.path.join(self.tmp.name, "updates")
        os.makedirs(journal)
        with mock.patch.object(provenance, "DPKG_JOURNAL", journal), mock.patch.object(pkgseal, "origin", lambda p: None), \
                mock.patch.object(provenance.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(provenance.pkgdb, "NO_PROCESSES", False), \
                mock.patch.object(provenance, "_from_the_start", lambda p: False), \
                mock.patch.object(provenance, "_trusted_yes_urls", lambda: []), \
                mock.patch.object(provenance, "_cached", lambda k, fn: fn()), \
                mock.patch.object(provenance, "_q", lambda *a, **k: out):
            out = gone
            self.assertFalse(provenance.signed_origin("p", installed_only=True)[0])
            Path(journal, "0001").write_text("")
            with self.assertRaises(provenance.NoAnswer):
                provenance.signed_origin("p", installed_only=True)
            out = here
            self.assertTrue(provenance.signed_origin("p", installed_only=True)[0])
            out = local
            self.assertFalse(provenance.signed_origin("p", installed_only=True)[0])

    def test_the_open_transaction_waits(self):
        self.assertNotIn(self.judge(t1=None)[0], ("explained", "unexplained"))

    def test_one_thing_that_does_not_match(self):
        for name, over in {"sin ascendencia": {"lineage": False}, "paquete sin firmar": {"signed": False},
                           "herramienta cambiada": {"tool": False}, "otro programa": {"exe": "/usr/bin/tee"},
                           "sin transacción": {"found": False}, "cortada": {"cut": True},
                           "otro fichero": {"files": ("/etc/passwd", "/etc/sudoers.d/x")},
                           "nombre parecido": {"files": ("/etc/passwd.d/x",)}}.items():
            with self.subTest(name):
                self.assertEqual(self.judge(**over)[0], "unexplained")


class AliasLink(Base):
    def check(self, name="redis.service", alias="redis.service", owner_of_name=None, sub="", inside=True):
        lib, etc = os.path.join(self.tmp.name, "lib"), os.path.join(self.tmp.name, "etc")
        unit, link = os.path.join(lib, "redis-server.service"), os.path.join(etc, sub, name)
        os.makedirs(lib, exist_ok=True)
        os.makedirs(os.path.dirname(link), exist_ok=True)
        Path(unit).write_text(f"[Service]\nExecStart=/usr/bin/no-host-redis\n[Install]\nAlias={alias}\n")
        if not os.path.lexists(link):
            os.symlink(unit, link)
        from arx.modules import provenance
        w = {"t0": 0.0, "t1": None, "ver": "1", "kind": "configure"}
        with mock.patch.object(guard, "_ALIAS_DIR", etc), mock.patch.object(provenance, "intact", lambda p, k: True), \
                mock.patch.object(pkgtx, "verified_owner", lambda p: "redis-server" if p == unit else owner_of_name), \
                mock.patch.object(pkgtx, "transaction", lambda n, ts: w if inside else None):
            return guard._package_enabled(link, {"link": unit, "mode": 0o777, "uid": 0, "gid": 0})

    def test_alias(self):
        self.assertTrue(self.check())
        self.assertFalse(self.check(alias="other.service"))
        self.assertFalse(self.check(name="redis.socket", alias="redis.socket"))
        self.assertFalse(self.check(owner_of_name="ssh"))
        self.assertFalse(self.check(sub="x"))
        self.assertFalse(self.check(inside=False))


class KeptPackages(unittest.TestCase):
    """La lista de lo que `apt autoremove` conserva (postgresql escribe la suya) no es un cambio que avisar."""
    PG = 'APT\n{\n  NeverAutoRemove\n  {\n    "^postgresql.*-16";\n  };\n};\n'

    @staticmethod
    def _change(before, after):
        from arx.modules import cfgsem
        return cfgsem.classify("apt_conf", *(None if t is None else cfgsem.apt_conf(t) for t in (before, after)))

    def test_the_kept_list_alone_is_quiet(self):
        self.assertIsNone(self._change(None, self.PG))
        self.assertIsNone(self._change(self.PG, None))
        self.assertIsNone(self._change(None, 'APT::NeverAutoRemove:: "x";\n'))

    def test_anything_else_with_it_still_warns(self):
        for extra, sev in (('DPkg::Post-Invoke {"true";};\n', "crit"), ('#include "/srv/x";\n', "crit"),
                           ('Dir::Bin::dpkg "/srv/x";\n', "crit"), ('APT::Periodic::Enable "0";\n', "low"),
                           ('APT::NeverAutoRemoveX "1";\n', "low"), ("#clear APT::NeverAutoRemove;\n", "low")):
            with self.subTest(extra):
                self.assertEqual(self._change(None, self.PG + extra).sev, sev)

if __name__ == "__main__":
    unittest.main()
