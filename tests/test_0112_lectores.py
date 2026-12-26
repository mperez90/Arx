"""Qué programa tropieza con lo que solo lee el gate, y cuándo se dice (0.1.2): una copia de seguridad se reconoce por su
guion, su paquete y lo que carga, no por el intérprete que la corre; quien la aceptó no vuelve a oír de ella mientras no
cambie.

Los procesos, los ficheros y los paquetes son de mentira; nada de esto lee ningún secreto.
"""
import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import config, obstime  # noqa: E402
from arx.modules import (  # noqa: E402
    baseline, execscript, exeid, fsworker, fusefence, kshield, pkgdb, provenance, secretreads, selfprotect,
)

DAY = 86400.0
T0 = 1_000_000.0
PY, PERL, SH, BASH = "/usr/bin/python3.13", "/usr/bin/perl", "/usr/bin/dash", "/usr/bin/bash"
JAVA = "/usr/lib/jvm/java-21/bin/java"
CONF = "/etc/rsnapshot.conf"


def key(path):
    return hashlib.sha256(path.encode()).digest()[:24]


class TheCommandLine(unittest.TestCase):
    """Qué corre un proceso, por su línea de órdenes."""

    def p(self, line, exe=PY, cwd="/srv"):
        return secretreads.parse(exe, line.split(" "), cwd)

    def test_a_script_is_its_file(self):
        for exe, line in ((PY, "python3 /usr/bin/borg create r::x /var"), (PERL, "perl -w /usr/bin/borg daily"),
                          (PERL, "perl -wT -CSDA /usr/bin/borg"), (SH, "sh /usr/bin/borg"),
                          (SH, "sh -eu -o pipefail /usr/bin/borg"), (BASH, "bash -l -- /usr/bin/borg"),
                          ("/usr/libexec/platform-python3.9", "platform-python -s -E /usr/bin/borg"),
                          ("/usr/bin/ruby3.3", "ruby -W0 /usr/bin/borg"), ("/usr/bin/node", "node /usr/bin/borg"),
                          ("/usr/bin/php8.3", "php -f /usr/bin/borg"), ("/usr/bin/lua5.4", "lua /usr/bin/borg")):
            got = self.p(line, exe)
            self.assertEqual(got.get("script"), "/usr/bin/borg", line)
            self.assertNotIn("code", got, line)
        self.assertEqual(self.p("mono --debug /opt/d/Duplicati.exe", "/usr/bin/mono-sgen")["script"],
                         "/opt/d/Duplicati.exe")
        for line in ("dotnet /opt/d/Duplicati.dll", "dotnet exec /opt/d/Duplicati.dll"):
            self.assertEqual(self.p(line, "/usr/share/dotnet/dotnet").get("script"), "/opt/d/Duplicati.dll", line)

    def test_a_program_is_itself(self):
        self.assertEqual(self.p("restic backup /", "/usr/bin/restic"), {})

    def test_a_relative_script_is_taken_from_where_it_runs(self):
        self.assertEqual(self.p("bash ./diaria.sh", BASH, "/srv/copias")["script"], "/srv/copias/diaria.sh")
        self.assertNotIn("script", self.p("bash ./diaria.sh", BASH, None))
        for path in ("/dev/fd/63", "/proc/self/fd/3", "-", "/x/../dev/stdin", "/" + "a" * 400):
            self.assertNotIn("script", self.p("bash " + path, BASH), path)

    def test_code_on_the_command_line_is_no_script(self):
        for exe, line in ((PY, "python3 -c x /usr/bin/borg"), (PY, "python3 -Im borg"), (PY, "python3 -cx"),
                          (PERL, "perl -ne x /usr/bin/borg"), (PERL, "perl -E x"), (BASH, "bash -ec x /usr/bin/borg"),
                          ("/usr/bin/ruby", "ruby -ne x"), ("/usr/bin/node", "node -e x"),
                          ("/usr/bin/node", "node --eval=x"), ("/usr/bin/php", "php -r x"),
                          ("/usr/bin/lua5.4", "lua -e x")):
            got = self.p(line, exe)
            self.assertTrue(got.get("inline"), line)
            self.assertNotIn("script", got, line)

    def test_what_is_not_known_is_not_guessed(self):
        for exe, line in ((PY, "python3"), (PY, "python3 --nueva /usr/bin/borg"), (BASH, "-bash"),
                          (BASH, "bash --rcfile /x /usr/bin/borg"), ("/usr/bin/perl", "perl -x/tmp /usr/bin/borg"),
                          ("/usr/bin/dotnet", "dotnet run"), ("/usr/bin/mono", "mono /opt/guion")):
            got = self.p(line, exe)
            self.assertFalse(got.get("script") or got.get("inline"), line)

    def test_options_that_load_code_of_others(self):
        for exe, line, code in (
                (PERL, "perl -I /opt/l /usr/bin/borg", {"-I": "/opt/l"}), (PERL, "perl -I/opt/l /usr/bin/borg",
                                                                          {"-I": "/opt/l"}),
                (PERL, "perl -MFoo -MBar /usr/bin/borg", {"-M": "Foo,Bar"}), (PERL, "perl -mFoo /usr/bin/borg",
                                                                              {"-m": "Foo"}),
                (PY, "python3 -W ignore::a.B /usr/bin/borg", {"-W": "ignore::a.B"}),
                (PY, "python3 -X presite=a /usr/bin/borg", {"-X": "presite=a"}),
                ("/usr/bin/ruby", "ruby -r foo /usr/bin/borg", {"-r": "foo"}),
                ("/usr/bin/node", "node --require /opt/x.js /usr/bin/borg", {"--require": "/opt/x.js"}),
                ("/usr/bin/node", "node --import=/opt/x.js /usr/bin/borg", {"--import": "/opt/x.js"}),
                ("/usr/bin/php", "php -d auto_prepend_file=/x /usr/bin/borg", {"-d": "auto_prepend_file=/x"}),
                ("/usr/bin/lua5.4", "lua -l foo /usr/bin/borg", {"-l": "foo"})):
            got = self.p(line, exe)
            self.assertEqual((got.get("script"), got.get("code")), ("/usr/bin/borg", code), line)
        for line in ("python3 -W ignore /usr/bin/borg", "python3 -W ignore::DeprecationWarning /usr/bin/borg",
                     "python3 -W ignore:hola.adios:UserWarning:a.b:7 /usr/bin/borg",
                     "python3 -X utf8 -X dev /usr/bin/borg"):
            self.assertNotIn("code", self.p(line), line)

    def test_programs_that_run_anything(self):
        for exe in ("/usr/lib64/ld-linux-x86-64.so.2", "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
                    "/usr/bin/mawk", "/usr/bin/gawk", "/usr/bin/gdb", "/usr/bin/expect", "/usr/bin/qemu-aarch64-static"):
            self.assertEqual(self.p("x /usr/bin/borg", exe), {"lang": "any"}, exe)

    def test_java_is_its_jar(self):
        got = self.p("java -Xmx512m -Dlog=/tmp/x -jar /opt/a/agent.jar -v", JAVA)
        self.assertEqual((got["script"], "code" in got, "main" in got), ("/opt/a/agent.jar", False, False))
        got = self.p("java -cp /opt/a/a.jar:/opt/a/b.jar com.x.Main", JAVA)
        self.assertEqual((got["script"], got["jars"], got["main"]), ("/opt/a/a.jar", ["/opt/a/b.jar"], "com.x.Main"))
        got = self.p("java -Djava.library.path=/opt/n -jar /opt/a/agent.jar", JAVA)
        self.assertEqual(got["code"], {"-Djava.library.path": "/opt/n"})
        for line in ("java -version", "java -javaagent:/tmp/x.jar -jar /opt/a.jar", "java -cp /opt/a.jar",
                     "java Main", "java @/tmp/args", "java -XX:OnError=x -jar /opt/a.jar", "java -jar"):
            self.assertNotIn("script", self.p(line, JAVA), line)

    def test_the_files_it_is_given(self):
        got = self.p("perl /usr/bin/rsnapshot -c my.conf --config=/etc/a.conf --x=/etc/b -f/etc/c /var/lib -v alpha", PERL,
                     "/srv")["files"]
        self.assertEqual(got, [["c", "/srv/my.conf"], ["c", "/etc/a.conf"], ["p", "/etc/b"], ["c", "/etc/c"],
                               ["p", "/var/lib"]])
        self.assertEqual(self.p("sh /usr/bin/borg -c 5", SH)["files"], [["p", "/srv/5"]])     # un número no es un fichero


class Processes:
    """Un árbol de procesos: pid → (arg_start, ejecutable, argumentos, entorno). Los guiones se ejecutaron por su ruta: el
    núcleo apuntó cuál es cada uno (`said`)."""

    def __init__(self, test, tree):
        self.tree, self.langs = tree, {}
        scripts = {}
        for _at, exe, line, *_env in tree.values():
            argv = line.split(" ")
            script = secretreads.parse(exe, argv).get("script")
            if script:
                opts = " ".join(argv[1:argv.index(script)]) if script in argv else ""
                scripts[script] = [exe, *([opts] if opts else [])]
        self.scripts = mock.Mock()
        self.scripts.name = lambda said: next((s for s in scripts if key(s) == said["key"]), None)
        self.first = scripts               # su primera línea: el intérprete y sus opciones
        st = contextlib.ExitStack()
        test.addCleanup(st.close)

        def env(pid, lang=None):
            self.langs[pid] = lang
            return dict(tree[pid][3]) if len(tree[pid]) > 3 else {}
        for p in (mock.patch.object(execscript, "is_it", lambda path, said: key(path) == said["key"]),
                  mock.patch.object(execscript, "shebang", lambda path: self.first.get(path, [])),
                  mock.patch.object(kshield, "boottime_ns", lambda: 10 ** 12),
                  mock.patch.object(secretreads, "_image", lambda pid: tree[pid][0] if pid in tree else None),
                  mock.patch.object(secretreads, "_fixed", lambda pid, args: False),
                  mock.patch.object(secretreads, "_env", env),
                  mock.patch.object(secretreads.os, "readlink", lambda p: "/srv"),
                  mock.patch.object(secretreads.os, "listdir", mock.Mock(side_effect=OSError)),
                  mock.patch.object(selfprotect, "_exe_argv",
                                    lambda pid: (tree[pid][1], tree[pid][2].split(" ")) if pid in tree else None),
                  mock.patch.object(selfprotect, "_exe_ident", lambda pid, exe: [1, exe])):
            st.enter_context(p)

    def said(self, pid, flags=0):
        """Lo que apuntó el núcleo del guion de ese proceso; None si no corre ninguno."""
        _at, exe, line, *_env = self.tree.get(pid, (0, "", ""))
        script = secretreads.parse(exe, line.split(" ")).get("script")
        return {"key": key(script), "gen": 0, "flags": flags, "at": 0} if script else None

    def record(self, pid, **k):
        exe = self.tree[pid][1] if pid in self.tree else "/usr/bin/x"
        rec = {"pid": pid, "exe": key(exe), "args": pid * 10, "comm": os.path.basename(exe)[:15], "birth": 0,
               "script": self.said(pid), "above": (), **k}
        return {**rec, "above": [(p, p * 10, self.said(p)) for p in rec["above"]]}


class WhoWasIt(unittest.TestCase):
    """Lo que se mira de un proceso, a partir de lo que apuntó el núcleo."""

    def look(self, tree, pid=100, above=(), args=None, comm=None):
        self.seen = Processes(self, tree)
        return secretreads.look(self.seen.record(pid, above=above, **({"args": args} if args is not None else {}),
                                                 **({"comm": comm} if comm else {})), self.seen.scripts)

    def test_the_program_and_its_script(self):
        got = self.look({100: (1000, PY, "/usr/bin/python3 /usr/bin/borg create", {"PYTHONPATH": "/x"})}, comm="borg")
        self.assertEqual((got["exe"], got["script"], got["env"], got["argv0"], got["cwd"]),
                         (PY, "/usr/bin/borg", {"PYTHONPATH": "/x"}, "/usr/bin/python3", "/srv"))
        self.assertEqual(got["kexe"], key(PY).hex())
        self.assertFalse({"by", "odd", "gone"} & set(got))

    def test_another_image_is_not_looked_at(self):
        """Con otros argumentos en otro sitio, el proceso hizo exec después: lo que se ve no es quien lo intentó."""
        for tree in ({}, {100: (2000, "/usr/bin/restic", "restic backup")}):
            got = self.look(tree, args=1000)
            self.assertEqual((got.get("gone"), got.get("exe")), (True, None))

    def test_one_that_changes_while_it_is_looked_at(self):
        tree = {100: (1000, "/usr/bin/restic", "restic backup")}
        rec = Processes(self, tree).record(100, exe=key("/usr/bin/cat"), comm="cat")
        seen = iter([1000, 2000, 2000, 2000])
        with mock.patch.object(secretreads, "_image", lambda pid: next(seen)):
            got = secretreads.look(rec)
        self.assertTrue(got["gone"])
        self.assertNotIn("exe", got)

    def test_a_name_that_does_not_match_is_said(self):
        self.assertTrue(self.look({100: (1000, "/usr/bin/restic", "restic backup")}, comm="otro")["odd"])
        self.assertNotIn("odd", self.look({100: (1000, "/usr/bin/restic", "/usr/bin/r backup")}, comm="r"))

    def test_the_name_of_one_of_its_threads(self):
        with mock.patch.object(secretreads.os, "listdir", lambda p: ["100", "101"]), \
                mock.patch("builtins.open", lambda p, *a, **k: io.BytesIO(b"hilo\n" if "/101/" in p else b"x\n")):
            self.assertTrue(secretreads._named(100, "hilo", ("restic",)))
            self.assertFalse(secretreads._named(100, "nadie", ("restic",)))

    TREE = {90: (900, PERL, "perl /usr/bin/rsnapshot daily"), 95: (950, SH, "sh -c x"),
            100: (1000, "/usr/bin/cp", "cp -al a b")}

    def test_a_command_belongs_to_the_script_that_runs_it(self):
        got = self.look(self.TREE, above=(95, 90))
        self.assertEqual((got["by"]["script"], got["by"]["exe"], got["by"]["exe_id"]),
                         ("/usr/bin/rsnapshot", PERL, [1, PERL]))
        # y la propia shell de un -c, que abre ella misma el fichero
        self.assertEqual(self.look(self.TREE, 95, above=(90,))["by"]["script"], "/usr/bin/rsnapshot")

    def test_whether_python_looks_next_to_it(self):
        for line, alone in (("python3 -I /root/copia.py", True), ("python3 /root/copia.py", None)):
            self.assertEqual(self.look({100: (1000, PY, line)}, comm="copia.py").get("alone"), alone)
            got = self.look({100: (1000, "/usr/bin/cp", "cp a b"), 95: (950, PY, line)}, above=(95,))
            self.assertEqual((got["by"]["script"], got["by"].get("alone"), got.get("alone")), ("/root/copia.py", alone, None))

    def test_what_was_around_its_script_at_that_moment(self):
        asked = []
        with mock.patch.object(fsworker, "photo", lambda *a: asked.append(a) or "f1"), \
                mock.patch.object(secretreads, "_photos", {"at": 0.0, "spent": 0.0}):
            got = self.look({100: (1000, PY, "python3 /root/copia.py")}, comm="copia.py")
            self.assertEqual((got["photo"], asked), ("f1", [("/root/copia.py", "python", [], secretreads.MAX_MODULES)]))
            got = self.look({100: (1000, "/usr/bin/cp", "cp a b"), 95: (950, "/usr/bin/node", "node /root/copia.js")}, above=(95,))
            self.assertEqual((got["by"]["photo"], "photo" in got), ("f1", False))
            self.assertEqual(asked[1:], [("/root/copia.js", "node", secretreads._node_homes("/usr/bin/node", None),
                                          secretreads.MAX_NODE)])
            for exe, line in ((PY, "python3 -I /root/copia.py"), (PERL, "perl /root/copia.pl"), (PY, "python3 -c x")):
                self.assertNotIn("photo", self.look({100: (1000, exe, line)}))
            clock = iter([0.0, 5.0, 6.0, 61.0, 61.0])                   # la primera costó más de lo que hay por minuto
            with mock.patch.object(secretreads.time, "monotonic", lambda: next(clock)):
                secretreads._photos.update(at=-100.0)
                p = {"script": "/root/copia.py", "lang": "python"}
                self.assertEqual([secretreads._photo(p, 0) for _ in range(3)], [{"photo": "f1"}, {"photo": None}, {"photo": "f1"}])

    def test_even_when_the_command_is_gone(self):
        tree = {k: v for k, v in self.TREE.items() if k != 100}
        got = self.look(tree, above=(95, 90), args=1000, comm="cp")
        self.assertEqual((got["gone"], got["by"]["script"]), (True, "/usr/bin/rsnapshot"))

    def test_the_environment_is_read_as_its_interpreter_does(self):
        self.look({100: (1000, PY, "python3 /usr/bin/borg")})
        self.assertEqual(self.seen.langs, {100: "python"})
        self.look({100: (1000, "/usr/bin/cp", "cp a b"), 95: (950, PERL, "perl /root/copia.pl")}, above=(95,))
        self.assertEqual(self.seen.langs, {100: None, 95: "perl"})

    def test_through_what_only_runs_another(self):
        for exe, line in (("/usr/bin/nice", "nice cp"), ("/usr/bin/timeout", "timeout 5 cp"), ("/usr/bin/cp", "cp x"),
                          ("/usr/bin/sudo", "sudo cp"), (BASH, "bash /usr/bin/zgrep x")):
            got = self.look({**self.TREE, 95: (950, exe, line)}, above=(95, 90))
            self.assertEqual(got.get("by", {}).get("script"), "/usr/bin/rsnapshot", line)

    def test_what_cuts_the_way(self):
        for name, there in (("una consola", (950, BASH, "-bash")), ("un programa cualquiera", (950, "/usr/bin/mc", "mc")),
                            ("código en la línea", (950, PY, "python3 -c x")), ("ya es otro", (7, SH, "sh -c x")),
                            ("uno que se llama igual en otro sitio", (950, "/tmp/nice", "nice cp"))):
            self.assertNotIn("by", self.look({**self.TREE, 95: there}, above=(95, 90)), name)
        # un Python que espera órdenes y lanza otro: quien está delante es quien escribe, no el guion de más arriba
        self.assertNotIn("by", self.look({**self.TREE, 95: (950, PY, "python3"), 100: (1000, PY, "python3 -c x")},
                                         above=(95, 90)))
        self.assertNotIn("by", self.look(self.TREE, above=(0, 90)))

    def test_with_fixed_addresses_nobody_is_named(self):
        seen = Processes(self, self.TREE)
        with mock.patch.object(secretreads, "_fixed", lambda pid, args: pid == 95):
            self.assertNotIn("by", secretreads.look(seen.record(100, above=(95, 90)), seen.scripts))
        with mock.patch.object(secretreads, "_fixed", lambda pid, args: pid == 100):
            got = secretreads.look(seen.record(100), seen.scripts)
        self.assertEqual((got.get("gone"), got.get("exe")), (True, None))

    def exec_(self, line, script, head, flags=0, exe=PY, name=None, comm=None, **k):
        """Un proceso con esa línea de órdenes, del que el núcleo apuntó en su exec ese guion (con esa primera línea)."""
        seen = Processes(self, {100: (1000, exe, line)})
        seen.first[script] = head
        seen.scripts.name = lambda said: name or script
        said = {"key": key(script), "gen": 0, "flags": flags, "at": 0}
        return secretreads.look(seen.record(100, script=said, comm=comm or os.path.basename(script)[:15], **k), seen.scripts)

    def test_the_script_is_the_one_of_its_exec(self):
        """Lo que diga su línea de órdenes no cambia cuál es; lo que se le dio, con otra línea que la suya, no se sabe."""
        got = self.exec_("python3 /srv/copia.py /datos", "/srv/copia.py", [PY])
        self.assertEqual((got["script"], got["told"]["key"], got["told"]["same"]), ("/srv/copia.py", key("/srv/copia.py").hex(), True))
        self.assertNotIn("odd", got)
        for line in ("python3 /srv/otra.py", "python3 -m http.server", "python3"):
            got = self.exec_(line, "/srv/copia.py", [PY])
            self.assertEqual((got.get("script"), got["told"]["same"]), ("/srv/copia.py", True), line)
        got = self.exec_("python3 copia.py", "/srv/copia.py", [PY], name="./copia.py")
        self.assertEqual(got["script"], "/srv/copia.py", "se ejecutó desde su directorio")

    def test_the_options_of_its_first_line(self):
        self.assertTrue(self.exec_("python3 -I /srv/copia.py", "/srv/copia.py", [PY, "-I"])["alone"])
        self.assertNotIn("alone", self.exec_("python3 -I /srv/copia.py", "/srv/copia.py", [PY]), "eso no lo dice su fichero")

    def test_a_script_that_is_not_known_is_nobody(self):
        """Su intérprete es otro guion, su fichero no tiene primera línea, o no es de un lenguaje que se conozca."""
        for head, flags in (([PY], execscript.CHAIN), ([], 0), (["/opt/raro"], 0)):
            exe = PY if head != ["/opt/raro"] else "/opt/raro"
            got = self.exec_("x", "/srv/copia.py", head, flags, exe=exe)
            self.assertTrue(got.get("odd"), (head, flags))
            self.assertNotIn("told", got)

    def test_a_script_whose_interpreter_is_another(self):
        """El núcleo dijo cuál se ejecutó primero, no todo lo que corre: ni es él ni es quien lanzó a otro."""
        said = {"key": key("/srv/copia.py"), "gen": 0, "flags": 0, "at": 0}
        Processes(self, {}).first["/srv/copia.py"] = [PY]
        scripts = mock.Mock(**{"name.return_value": "/srv/copia.py"})
        line = (PY, ["python3", "/srv/copia.py"], "/")
        self.assertEqual(secretreads._attested(line, said, scripts)["script"], "/srv/copia.py")
        for flags in (execscript.CHAIN, execscript.CHAIN | execscript.VIA, execscript.SEED, execscript.SEED | execscript.VIA):
            self.assertIsNone(secretreads._attested(line, {**said, "flags": flags}, scripts), flags)

    def test_what_was_running_before_is_only_what_its_command_line_says(self):
        got = self.exec_("python3 /srv/copia.py", "/srv/copia.py", [PY], execscript.SEED)
        self.assertEqual((got["script"], got["before"]), ("/srv/copia.py", True))
        self.assertNotIn("told", got)
        self.assertNotIn("odd", got)
        got = self.exec_("java -jar /srv/copia.jar", "/srv/copia.sh", [BASH], execscript.SEED | execscript.VIA, exe=JAVA, comm="java")
        self.assertNotIn("told", got)
        self.assertNotIn("by", got, "ni lo que lanzó uno de esos")

    def test_through_env_it_is_that_script(self):
        got = self.exec_("python3 /srv/copia.py", "/srv/copia.py", ["/usr/bin/env", "python3"], execscript.VIA)
        self.assertEqual((got["script"], got["told"]["same"], "by" in got), ("/srv/copia.py", True, False))
        got = self.exec_("python3 /srv/otra.py", "/srv/copia.py", ["/usr/bin/env", "python3"], execscript.VIA)
        self.assertNotIn("told", got, "corre otro, a mano")
        self.assertNotIn("by", got)

    def test_what_a_script_became(self):
        """El `exec java -jar …` de una shell: el programa es java, y quien lo lanzó, el guion que ya no está."""
        got = self.exec_("java -jar /srv/copia.jar", "/srv/copia.sh", [BASH], execscript.VIA, exe=JAVA, comm="java")
        self.assertEqual((got["exe"], got["script"]), (JAVA, "/srv/copia.jar"))
        by = got["by"]
        self.assertEqual((by["script"], by["lang"], by["via"], by["told"]["same"], by["env"]),
                         ("/srv/copia.sh", "sh", True, True, {}))
        self.assertNotIn("odd", got)
        self.assertNotIn("by", self.exec_("cat /x", "/usr/bin/zgrep", [BASH], execscript.VIA, exe="/usr/bin/cat"),
                         "un guion del sistema que lee lo que se le diga")

    def test_a_kernel_that_does_not_say_which_script(self):
        seen = Processes(self, {100: (1000, PY, "python3 /srv/copia.py")})
        got = secretreads.look(seen.record(100, script=None, comm="copia.py"))
        self.assertTrue(got["mute"])
        self.assertNotIn("told", got)
        self.assertNotIn("mute", secretreads.look(seen.record(100, script=None, comm="copia.py"), seen.scripts))

    def test_only_what_reads_what_it_is_told_belongs_to_another(self):
        got = self.look({**self.TREE, 100: (1000, PERL, "perl /root/copia.pl")}, above=(95, 90), comm="copia.pl")
        self.assertNotIn("by", got)
        got = self.look({**self.TREE, 100: (1000, SH, "sh /usr/bin/zgrep x")}, above=(95, 90), comm="zgrep")
        self.assertEqual(got["by"]["script"], "/usr/bin/rsnapshot")

    def test_where_the_arguments_start(self):
        stat = b"100 (a b) c) S 1 " + b" ".join(str(i).encode() for i in range(5, 53)) + b"\n"
        with mock.patch("builtins.open", lambda p, *a, **k: io.BytesIO(stat)):
            self.assertEqual(secretreads._image(100), 48)         # el campo 48 de stat
        with mock.patch("builtins.open", mock.Mock(side_effect=OSError)):
            self.assertIsNone(secretreads._image(100))

    def test_with_fixed_addresses_it_proves_nothing(self):
        def there(aslr, pers):
            def op(p, *a, **k):
                if p.endswith("personality") and pers is None:
                    raise PermissionError
                return io.BytesIO(aslr if "randomize" in p else pers)
            return op
        for aslr, pers, args, fixed in ((b"2\n", b"00000000\n", 5, False), (b"0\n", b"00000000\n", 5, True),
                                        (b"2\n", b"00040000\n", 5, True), (b"2\n", None, 0x7FFFFFFFE000, True),
                                        (b"2\n", None, 0x7FFC00000000, False)):
            with mock.patch("builtins.open", there(aslr, pers)):
                self.assertEqual(secretreads._fixed(100, args), fixed, (aslr, pers, args))

    def test_the_environment_that_loads_code(self):
        raw = b"PATH=/x\0LD_PRELOAD=/a.so\0TAR_OPTIONS=--to-command=x\0BASH_FUNC_ls%%=() { x; }\0PYTHONPATH=\0"
        with mock.patch("builtins.open", lambda p, *a, **k: io.BytesIO(raw)):
            self.assertEqual(sorted(secretreads._env(100)), ["BASH_FUNC_ls%%", "LD_PRELOAD", "TAR_OPTIONS"])

    def loads(self, lang, **env):
        raw = b"\0".join(f"{k}={v}".encode() for k, v in env.items())
        with mock.patch("builtins.open", lambda p, *a, **k: io.BytesIO(raw)):
            return sorted(secretreads._env(100, lang))

    def test_the_variables_of_each_interpreter(self):
        for name in ("PYTHONWARNINGS", "PYTHONUSERBASE", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "GCONV_PATH",
                     "SASL_PATH", "GIO_EXTRA_MODULES", "GTK_MODULES", "QT_PLUGIN_PATH", "KRB5_CONFIG", "ODBCSYSINI",
                     "LD_LIBRARY_PATH", "LD_OTRA", "OPENSSL_OTRA", "CLASSPATH", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT"):
            for lang in (None, "sh", "python"):
                self.assertEqual(self.loads(lang, **{name: "a.b/c"}), [name], lang)
        # las que no se conocen, en su intérprete; en otro programa no hacen nada
        for lang, name in (("sh", "BASH_LOADABLES_PATH"), ("sh", "ZDOTDIR"), ("sh", "FPATH"), ("python", "PYTHONOTRA"),
                           ("python", "PYTHONBREAKPOINT"), ("python", "PYTHON_PRESITE"), ("perl", "PERL5OTRA"),
                           ("perl", "PERLIO"), ("ruby", "GEM_PATH"), ("ruby", "BUNDLE_GEMFILE"), ("ruby", "RUBYPATH"),
                           ("java", "JAVA_OTRA"), ("java", "JAVA_HOME_OTRA"), ("java", "_JAVA_OTRA"), ("java", "JDK_OTRA"),
                           ("node", "NODE_COMPILE_CACHE"), ("php", "PHP_OTRA"), ("lua", "LUA_CPATH_5_4"),
                           ("tcl", "TCLLIBPATH"), ("mono", "MONO_OTRA"), ("dotnet", "DOTNET_ROOT"),
                           ("dotnet", "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES")):
            self.assertEqual(self.loads(lang, **{name: "/opt/x"}), [name], name)
            self.assertEqual(self.loads(None, **{name: "/opt/x"}), [], name)
            self.assertEqual(self.loads("tcl" if lang != "tcl" else "lua", **{name: "/opt/x"}), [], name)

    def test_the_ones_that_load_nothing(self):
        for lang, names in ((None, "LD_BIND_NOW LD_DEBUG OPENSSL_ia32cap OPENSSL_FORCE_FIPS_MODE HOME PATH LANG"),
                            ("sh", "BASH_COMPAT BASH_XTRACEFD"),
                            ("python", "PYTHONUNBUFFERED PYTHONIOENCODING PYTHONDONTWRITEBYTECODE PYTHONUTF8 PYTHONHASHSEED "
                                       "PYTHONNOUSERSITE PYTHON_VERSION PYTHON_PIP_VERSION PYTHON_GET_PIP_URL PYTHON_COLORS"),
                            ("perl", "PERL_UNICODE PERL_MM_OPT PERL_LOCAL_LIB_ROOT"), ("ruby", "RUBY_GC_HEAP_INIT_SLOTS"),
                            ("java", "JAVA_HOME JAVA_OPTS JDK_HOME"), ("node", "NODE_ENV NODE_EXTRA_CA_CERTS"),
                            ("php", "PHP_INI_DIR"), ("dotnet", "DOTNET_NOLOGO DOTNET_CLI_HOME ASPNETCORE_URLS"),
                            ("mono", "MONO_GC_PARAMS")):
            self.assertEqual(self.loads(lang, **dict.fromkeys(names.split(), "1")), [], lang)
        for value, there in (("ignore", []), ("ignore,error::UserWarning", []), ("default:hola", []),
                             ("ignore::a.B", ["PYTHONWARNINGS"]), ("ignore,error::a.B", ["PYTHONWARNINGS"])):
            self.assertEqual(self.loads("python", PYTHONWARNINGS=value), there, value)

    def test_an_environment_that_is_not_seen_whole_does_not_count(self):
        def unseen(op):
            with mock.patch("builtins.open", op):
                got = secretreads._env(100, "python")
            return secretreads._values(got, "/") is None and bool(got)
        self.assertTrue(unseen(mock.Mock(side_effect=PermissionError)))
        self.assertTrue(unseen(lambda p, *a, **k: io.BytesIO(b"A=" + b"x" * secretreads.MAX_ENV)))
        many = b"\0".join(b"BASH_FUNC_f%d%%%%=() { :; }" % i for i in range(secretreads.MAX_FILES + 1))
        self.assertTrue(unseen(lambda p, *a, **k: io.BytesIO(many)))
        self.assertFalse(unseen(lambda p, *a, **k: io.BytesIO(b"A=" + b"x" * 300000)))


def _fresh(module):
    """Ese módulo, cargado otra vez: sin lo que _Server cambia en el de siempre."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("sr_" + module.__name__.rsplit(".", 1)[-1], module.__file__)
    out = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(out)
    return out


class _Server(unittest.TestCase):
    """Un servidor con su estado, sus paquetes (ruta → paquete) y sus ficheros (ruta → contenido)."""

    def setUp(self):
        import shutil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.packages = {"/usr/bin/borg": "borgbackup", "/usr/bin/rsnapshot": "rsnapshot", "/usr/bin/restic": "restic",
                         "/usr/bin/rsync": "rsync", "/usr/bin/cat": "coreutils", "/usr/bin/cp": "coreutils",
                         "/usr/bin/tar": "tar", "/usr/bin/lynis": "lynis", PY: "python3.13", PERL: "perl-base",
                         SH: "dash", BASH: "bash", JAVA: "openjdk", "/opt/pkg/agent.jar": "agent",
                         "/usr/bin/zgrep": "gzip"}
        self.versions, self.content = dict.fromkeys(self.packages.values(), "1.0"), {}
        self.broken, self.signed, self.same, self.answers = set(), True, True, True
        self.sets, self.stat, self.others, self.sites = {}, {}, set(), []
        self.near, self.asked = {}, []     # guion → lo que Python puede cargar de su directorio; y por quién se preguntó
        self.conf = set()                  # ficheros de configuración de un paquete
        self.links = {}                    # enlace → adónde lleva (los de la máquina donde corre la prueba no cuentan)
        self.now = ("e", 0.0)

        def package_of(path):
            if not self.answers:
                raise provenance.NoAnswer("dpkg")
            return self.packages.get(path)

        def stat(path, **k):
            if path in self.stat:
                got = self.stat[path]
                return got and {"dev": 1, "ino": 5, "size": 1, "mtime_ns": 1, "ctime_ns": 1, "mode": 0o100644, **got}
            return {"dev": 1, "ino": 5, "size": 1, "mtime_ns": 1, "ctime_ns": 1,
                    "mode": 0o040755 if path.endswith("/") or "." not in os.path.basename(path) and path not in
                    self.packages and path not in self.content else 0o100644}

        def chain(path):
            uid = 1000 if any(path == o or path.startswith(o + "/") for o in self.others) else 0
            return [("/", {"uid": 0, "mode": 0o040755}, None), (path, {"uid": uid, "mode": 0o100644}, None)]
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(d, "c")}),
                  mock.patch.object(provenance, "available", lambda: True),
                  mock.patch.object(provenance, "package_of", package_of),
                  # de un enlace, el gestor de paquetes no guarda resumen
                  mock.patch.object(provenance, "intact", lambda path, pkg: None if path in self.links or path in self.conf
                                    else path not in self.broken),
                  mock.patch.object(provenance, "conffile_intact", lambda path, pkg: path not in self.broken
                                    if path in self.conf else None),
                  mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (self.signed, "x")),
                  mock.patch.object(pkgdb, "owners", lambda paths: {p: package_of(p) for p in paths}),
                  mock.patch.object(pkgdb, "version_of", lambda pkg: self.versions.get(pkg)),
                  mock.patch.object(selfprotect, "_same_exe", lambda path, ident: self.same),
                  mock.patch.object(kshield, "exe_key_of", lambda path, *a: key(path) if path not in self.others
                                    and self.stat.get(path, 1) is not None else None),
                  mock.patch.object(fusefence, "risky", lambda path: None),
                  mock.patch.object(secretreads.os.path, "realpath", self.real),
                  mock.patch.object(obstime, "now", lambda *a: self.now),
                  mock.patch.object(secretreads, "_asked", {"at": 0.0, "n": -10_000_000, "spent": 0.0}),
                  mock.patch.object(secretreads.time, "monotonic", lambda: 1.0),
                  mock.patch.object(secretreads, "_site_code", lambda *a: list(self.sites)),
                  mock.patch.object(fsworker, "stat", stat), mock.patch.object(fsworker, "chain", chain),
                  mock.patch.object(fsworker, "realpath", self.real),
                  mock.patch.object(fsworker, "modules", lambda script, limit, seconds, since: (
                      self.asked.append(script), self.near.get(script, []))[1]),
                  mock.patch.object(fsworker, "node_modules", lambda script, homes, limit, seconds: (
                      self.asked.append((script, homes, limit)), self.near.get(script, []))[1]),
                  mock.patch.object(fsworker, "file_hash", lambda path, *a, **k: {
                      "hex": self.content[path] * 64} if path in self.content else None),
                  mock.patch.object(baseline, "load", lambda *a, **k: {"sets": self.sets})):
            st.enter_context(p)
        os.makedirs(config.state_dir(), exist_ok=True)

    def real(self, path, **_k):
        return self.links.get(path, path)

    def ev(self, exe, script=None, at=T0, sig=253, **k):
        return {"action": "self_denied", "sender": 4242, "comm": os.path.basename(script or exe)[:15], "exe": exe,
                "kexe": key(exe).hex() if exe else None, "uid": 0, "sig": sig, "n": 3, "target": 99, "at": at,
                "tried": at, "born": at - 60, "codes": sig == 253, **({"lang": secretreads._lang(exe)} if exe else {}),
                **({"script": script, "told": self.told(script)} if script else {}), **k}

    def by(self, script="/usr/bin/rsnapshot", exe=PERL, **k):
        return {"exe": exe, "exe_id": [1, 2], "script": script, "lang": secretreads._lang(exe), "cwd": "/srv",
                "told": self.told(script), **k}

    def told(self, script):
        """Lo que apuntó el núcleo al ejecutarlo: es ese fichero."""
        return {"key": key(script).hex(), "at": T0 - 60, "same": True}

    def said(self, e):
        got = selfprotect.findings([e])
        self.assertLessEqual(len(got), 1)
        return got[0] if got else None

    def later(self, days):
        self.now = ("e", days * DAY)

    def accept(self, f):
        self.sets.setdefault(f["set"], {})[f["item"]] = {}
        return True

    def nobody(self, e, name=None):
        f = self.said(e)
        self.assertEqual((f["sev"], f["kind"], "set" in f), ("crit", "self_tamper", False), name)
        return f


class APackagedTool(_Server):
    def test_high_with_its_line_whatever_runs_it(self):
        for exe, script, pkg, line in (
                (PY, "/usr/bin/borg", "borgbackup", "--exclude {}"),
                (PERL, "/usr/bin/rsnapshot", "rsnapshot", "exclude\tgate-totp.json"),
                ("/usr/bin/restic", None, "restic", "--exclude {}")):
            f = self.said(self.ev(exe, script))
            self.assertEqual((f["sev"], f["kind"], f["set"]), ("high", "self_secrets_read", "secret_readers"), exe)
            self.assertEqual(f["item"], f"{script or exe}|{pkg}=1.0|gate-totp.json")
            self.assertIn(line.format(config.state_dir() / "gate-totp.json"), f["why"])
            self.assertIn("arx accept", f["why"])
            self.assertEqual(f["target"]["package"], pkg)

    def test_a_weekly_reminder_by_the_time_arx_has_seen(self):
        keys = []
        for d in (0, 1, 6, 7, 13, 14):
            self.later(d)
            keys.append(self.said(self.ev(PY, "/usr/bin/borg", at=T0 + 900 * d * DAY))["fp_key"])   # la pared, loca
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(keys[0], keys[2])
        self.assertEqual(keys[3], keys[4])
        self.assertEqual(len(set(keys)), 3)
        self.now = ("otra", 5.0)                                   # otra cuenta del tiempo: se empieza de nuevo
        self.assertNotIn(self.said(self.ev(PY, "/usr/bin/borg"))["fp_key"], keys)

    def test_without_a_time_of_its_own_it_is_told(self):
        self.now = None
        with mock.patch.object(secretreads.time, "time", lambda: 50 * DAY):
            self.assertIn("self_secrets_read", self.said(self.ev(PY, "/usr/bin/borg"))["fp_key"])

    def test_accepted_it_is_only_counted(self):
        f = self.said(self.ev(PY, "/usr/bin/borg", at=1000.0))
        self.accept(f)
        for d in range(1, 30):
            self.later(d)
            self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg", at=1000.0 + d * DAY)), d)
        self.assertEqual(secretreads.summary(), [{"path": "/usr/bin/borg", "n": 90, "last": 1000.0 + 29 * DAY}])
        self.assertIn("/usr/bin/borg (90 vez/veces, la última el 1970-01-30)", secretreads.summary_line())
        self.assertIsNotNone(self.said(self.ev(PERL, "/usr/bin/rsnapshot")))        # solo ese programa
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"secrets": "kernel", "secrets_pinned": True}):
            got = doctor.check_gate_secrets({})
        self.assertEqual(got["status"], doctor.OK)
        self.assertIn(secretreads.summary_line(), got["detail"])

    def test_a_new_version_is_told_again(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.versions["borgbackup"] = "1.1"
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/borg|borgbackup=1.1|gate-totp.json"))

    def test_not_as_its_package_left_it_is_critical(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.content.update({"/usr/bin/borg": "a", PY: "b"})
        for name, broken, signed in (("el guion", "/usr/bin/borg", True), ("su intérprete", PY, True), ("nadie", "", False)):
            self.broken, self.signed = {broken}, signed
            f = self.said(self.ev(PY, "/usr/bin/borg"))
            self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"), name)
        self.broken, self.signed = set(), True
        self.packages.pop(PY)                                     # su intérprete, sin paquete
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual(f["sev"], "crit")
        self.assertIn(f"|{PY}#{'b' * 16}|", f["item"])            # y su resumen va en el elemento

    def test_any_other_packaged_program_is_high_with_the_files(self):
        self.packages["/usr/libexec/copias"] = "copias"
        self.versions["copias"] = "2"
        f = self.said(self.ev("/usr/libexec/copias"))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/libexec/copias|copias=2|gate-totp.json"))
        self.assertIn(str(config.state_dir() / "gate-totp.json"), f["why"])
        self.assertIn("copias", f["detail"])

    def test_while_the_package_manager_does_not_answer(self):
        """Lo ya comprobado vale mientras nada de ello cambie; lo demás va como quien no se reconoce."""
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        kept = secretreads._load()["/usr/bin/borg|borgbackup=1.0|gate-totp.json"]
        self.assertEqual(kept["pkg"], "borgbackup")
        self.answers = False
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg")))
        self.sets.clear()                                                          # sin aceptar: con su paquete
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual((f["sev"], f["target"]["package"]), ("high", "borgbackup"))
        self.nobody(self.ev(PY, "/usr/bin/borg", sig=251), "el otro fichero no se vio")
        for path in ("/usr/bin/borg", PY):
            self.stat[path] = {"ino": 6}                                           # otro
            self.nobody(self.ev(PY, "/usr/bin/borg"), path)
            self.stat.clear()
        self.nobody(self.ev(PY, "/usr/bin/borg", env={"PYTHONPATH": "/opt/l"}))
        self.nobody(self.ev(PERL, "/usr/bin/rsnapshot"), "nunca visto")
        self.nobody(self.ev("/usr/bin/cp", by=self.by("/usr/bin/borg", PY)), "ni una orden suya")


class WhatTheKernelSaw(_Server):
    """Quién es lo dice la clave que apuntó el núcleo; sin ella, o si no cuadra, no se reconoce a nadie."""

    def test_the_executable_is_the_one_the_kernel_saw(self):
        self.accept(self.said(self.ev("/usr/bin/restic")))
        self.nobody(self.ev("/usr/bin/restic", kexe=key("/tmp/x").hex()))
        self.nobody(self.ev("/usr/bin/restic", kexe=None))
        self.nobody(self.ev("/usr/bin/restic", odd=True))
        with mock.patch.object(fusefence, "risky", lambda path: "fuse"):
            self.nobody(self.ev("/usr/bin/restic"))

    def test_one_that_is_gone(self):
        """De un proceso que ya no está se sabe el ejecutable (por su clave, si es el de una orden), no su guion."""
        gone = {"exe": None, "gone": True, "lang": None}
        f = self.nobody({**self.ev("/usr/bin/restic"), **gone})
        self.assertEqual(f["sev"], "crit")
        f = self.said({**self.ev("/usr/bin/cp", by=self.by("/root/copia.sh", BASH)), **gone})
        self.assertNotIn("set", f)                                 # sin contenido que resumir
        self.content["/root/copia.sh"] = "c"
        f = self.said({**self.ev("/usr/bin/cp", by=self.by("/root/copia.sh", BASH)), **gone})
        self.assertTrue(f["item"].startswith("/root/copia.sh|"), f["item"])
        # la orden, donde está de verdad (Ubuntu enlaza /usr/bin/cp a la suya)
        self.links["/usr/bin/cp"] = "/usr/lib/cargo/bin/coreutils/cp"
        self.packages["/usr/lib/cargo/bin/coreutils/cp"] = self.packages.pop("/usr/bin/cp")
        with mock.patch.object(kshield, "exe_key_of", lambda path, *a: key(self.links.get(path, path))):
            f = self.said({**self.ev("/usr/lib/cargo/bin/coreutils/cp", by=self.by("/root/copia.sh", BASH)), **gone})
        self.assertTrue(f["item"].startswith("/root/copia.sh|"), f)
        self.assertIn("|cp|", f["item"])
        self.nobody({**self.ev(PY), **gone})

    def test_a_script_that_is_no_longer_the_one_that_ran(self):
        """El núcleo apuntó cuál era en el exec: si en su ruta hay otro, solo lo sigue siendo si se actualizó su paquete."""
        e, since = {**self.ev(PY, "/usr/bin/borg")}, []
        e["told"] = {**e["told"], "key": key("otro").hex()}
        updated = lambda pkg, at: since.append((pkg, at)) or self.updated  # noqa: E731
        with mock.patch.object(exeid, "changed_since", updated):
            self.updated = False
            self.nobody(e)
            self.updated = True
            f = self.said(e)
            self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/borg|borgbackup=1.0|gate-totp.json"))
            self.assertEqual(since, [("borgbackup", T0 - 60)] * 2)
            self.packages["/root/copia.py"], self.content["/root/copia.py"] = None, "c"               # sin paquete, nunca
            e = self.ev(PY, "/root/copia.py")
            self.assertIn("item", self.said(e))
            self.nobody({**e, "told": {**e["told"], "key": key("otro").hex()}})

    def test_what_only_its_command_line_says(self):
        """`python3 /ruta`: nadie más dice que sea ese guion. Se dice cuál parece, y no se puede aceptar."""
        for script, tool in (("/usr/bin/borg", "borg"), ("/root/copia.py", None)):
            self.content[script] = "c"
            e = {k: v for k, v in self.ev(PY, script).items() if k != "told"}
            f = self.said(e)
            self.assertEqual((f["sev"], f["kind"], "set" in f), ("high", "self_secrets_read", False), script)
            self.assertIn(script, f["detail"])
            self.assertIn("por su ruta", f["why"])
            self.assertNotEqual(self.said({**e, "uid": 5})["fp_key"], f["fp_key"])
            # donde el núcleo no lo dice de ninguno, no se manda hacer lo que no sirve
            mute = self.said({**e, "mute": True})["why"]
            self.assertNotIn("por su ruta", mute)
            self.assertIn("arx doctor", mute)
            before = self.said({**e, "before": True})              # corría desde antes que Arx: tampoco, hasta que se reinicie
            self.assertNotIn("set", before)
            self.assertIn("reinícialo y acepta el aviso siguiente", before["why"])
            self.nobody({**e, "code": {"-c": "/tmp/x.py"}}, "con código de otro")
            self.others.add(script)
            self.nobody(e, "que otro puede escribir")
            self.others.clear()
        # lo que lanzó un guion que sí se sabe, es de ese guion
        e = {k: v for k, v in self.ev(PY, "/root/copia.py", by=self.by("/root/copia.sh", BASH)).items() if k != "told"}
        self.content["/root/copia.sh"] = "s"
        self.assertTrue(self.said(e)["item"].startswith("/root/copia.sh|"))

    def test_two_unknown_programs_are_two_alerts(self):
        a, b, c = (self.nobody({**self.ev(x), "exe": None, "gone": True, "lang": None})
                   for x in ("/usr/bin/cat", "/tmp/x", "/usr/bin/cat"))
        self.assertNotEqual(a["fp_key"], b["fp_key"])
        self.assertEqual(a["fp_key"], c["fp_key"])
        same = [self.nobody({**self.ev(""), "exe": None, "comm": n}) for n in ("uno", "dos")]
        self.assertNotEqual(same[0]["fp_key"], same[1]["fp_key"])

    def test_only_so_many_are_recognised_in_a_minute(self):
        with mock.patch.object(secretreads, "_asked", {"at": 0.0, "n": 0, "spent": 0.0}):
            got = [secretreads._in_time(1.0) for _ in range(secretreads.PER_MINUTE + 5)]
            self.assertEqual(got.count(True), secretreads.PER_MINUTE)
            self.assertTrue(secretreads._in_time(61.5))
            secretreads._asked.update(at=1.0, n=secretreads.PER_MINUTE)
            self.nobody(self.ev("/usr/bin/restic"))                # de más: como quien no se reconoce, nunca callado

    def test_and_only_so_long_is_spent_on_it(self):
        clock = {"t": 100.0}

        def slow(e):
            clock["t"] += secretreads.SPEND_S / 2 + 0.5
            return secretreads._nobody()
        with mock.patch.object(secretreads, "_asked", {"at": 0.0, "n": 0, "spent": 0.0}), \
             mock.patch.object(secretreads.time, "monotonic", lambda: clock["t"]), \
             mock.patch.object(secretreads, "identify", side_effect=slow) as who:
            for _ in range(5):
                self.nobody(self.ev("/usr/bin/restic"))
            self.assertEqual(who.call_count, 2)                    # los demás van como los que no se reconocen
            clock["t"] += 60
            self.nobody(self.ev("/usr/bin/restic"))
            self.assertEqual(who.call_count, 3)


class WhatReadsWhateverItIsTold(_Server):
    """cat, cp, rsync, tar…: cuenta el guion que lo lanza, con esa orden."""

    def test_alone_it_is_critical_each_day_and_cannot_be_accepted(self):
        for exe in ("/usr/bin/cat", "/usr/bin/rsync", "/usr/bin/tar", "/bin/cat", "/usr/lib/git-core/git",
                    "/usr/libexec/openssh/sftp-server"):
            self.packages.setdefault(exe, "x")
            with mock.patch.object(secretreads.os.path, "lexists", lambda p: p == "/usr/bin/git"):
                a, b, c = (self.nobody(self.ev(exe, at=at), exe) for at in (T0, T0 + 9000, T0 + DAY))
            self.assertEqual(a["fp_key"], b["fp_key"])
            self.assertNotEqual(a["fp_key"], c["fp_key"])
        self.assertIn("--exclude=gate-totp.json", self.said(self.ev("/usr/bin/tar"))["why"])
        self.assertIn("guion", self.said(self.ev("/usr/bin/tar"))["why"])

    def test_with_its_script_it_is_the_script_and_the_command(self):
        for cmd in ("cp", "rsync"):
            f = self.said(self.ev(f"/usr/bin/{cmd}", by=self.by()))
            self.assertEqual((f["sev"], f["item"]), ("high", f"/usr/bin/rsnapshot|rsnapshot=1.0|{cmd}|gate-totp.json"))
            self.assertIn(CONF, f["why"])

    def test_accepting_one_accepts_no_other(self):
        self.content.update({"/root/copia.sh": "c", "/root/otra.sh": "d"})
        f = self.said(self.ev("/usr/bin/rsync", by=self.by("/root/copia.sh", BASH)))
        self.assertEqual((f["sev"], f["item"]), ("crit", f"/root/copia.sh|sha256:{'c' * 32}|rsync|gate-totp.json"))
        self.accept(f)
        self.assertIsNone(self.said(self.ev("/usr/bin/rsync", by=self.by("/root/copia.sh", BASH))))
        self.nobody(self.ev("/usr/bin/rsync"), "a mano")
        for e in (self.ev("/usr/bin/rsync", by=self.by("/root/otra.sh", BASH)),
                  self.ev("/usr/bin/cp", by=self.by("/root/copia.sh", BASH)),
                  self.ev("/usr/bin/rsync", sig=251, by=self.by("/root/copia.sh", BASH))):
            self.assertIsNotNone(self.said(e))
        self.content["/root/copia.sh"] = "e"
        self.assertEqual(self.said(self.ev("/usr/bin/rsync", by=self.by("/root/copia.sh", BASH)))["sev"], "crit")

    def test_the_interpreter_of_the_script_has_to_be_that_one(self):
        self.same = False
        self.nobody(self.ev("/usr/bin/cp", by=self.by()))

    def test_a_script_of_the_system_that_reads_what_it_is_told(self):
        self.nobody(self.ev(SH, "/usr/bin/zgrep"))
        f = self.said(self.ev(SH, "/usr/bin/zgrep", by=self.by()))
        self.assertEqual(f["item"], "/usr/bin/rsnapshot|rsnapshot=1.0|zgrep|gate-totp.json")

    def test_the_configuration_has_to_be_of_root(self):
        """Lo que lanza un guion lo manda su configuración: si es de otro, no es cosa del guion."""
        def run(files):
            return self.said(self.ev("/usr/bin/rsync", by=self.by(files=files)))
        f = run([["c", "/root/mi.conf"]])
        self.assertEqual(f["item"], "/usr/bin/rsnapshot|rsnapshot=1.0|rsync|/root/mi.conf|gate-totp.json")
        self.accept(f)
        self.assertIsNone(run([["c", "/root/mi.conf"]]))
        self.assertIsNotNone(run([["c", "/root/otra.conf"]]))
        self.others = {"/home/ana"}
        self.assertNotIn("set", run([["c", "/home/ana/r.conf"]]))
        self.assertNotIn("set", run([["p", "/home/ana/lista.txt"]]))
        self.assertIn("set", run([["p", "/home/ana"]]))             # el directorio que copia, no lo que le manda
        self.others = {CONF}
        self.assertNotIn("set", run([]))                            # la de siempre, aunque no se la nombren
        self.others = set()
        self.assertNotIn("set", run([["c", None]]))
        self.assertNotIn("set", run([["p", f"/etc/{i}.x"] for i in range(secretreads.MAX_FILES + 1)]))
        self.stat["/root/mi.conf"] = {"ctime_ns": int((T0 + 1) * 1e9)}
        self.assertNotIn("set", run([["c", "/root/mi.conf"]]))      # cambió después
        self.stat["/root/mi.conf"] = None
        self.assertNotIn("set", run([["c", "/root/mi.conf"]]))      # ya no está
        # el guion que lo abre él mismo es el guion, copie lo que copie
        self.assertEqual(self.said(self.ev(PERL, "/usr/bin/rsnapshot", files=[["c", "/home/ana/r.conf"]]))["sev"], "high")


class CodeOfOthers(_Server):
    """Lo que carga código de otro forma parte de quién es: nunca pasa por su paquete, y solo se acepta si es de root."""

    def test_it_is_not_that_tool(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.content.update({"/usr/bin/borg": "a", "/opt/l.so": "f"})
        for kw, tail in (({"env": {"LD_PRELOAD": "/opt/l.so"}}, f"|LD_PRELOAD=/opt/l.so#{'f' * 16}|"),
                         ({"env": {"PYTHONPATH": "/opt/mod"}}, "|PYTHONPATH=/opt/mod"),
                         ({"code": {"-W": "ignore::a.B"}}, "|-W=ignore::a.B|")):
            f = self.said(self.ev(PY, "/usr/bin/borg", **kw))
            self.assertEqual(f["sev"], "crit", kw)
            self.assertIn(tail, f["item"])
            self.assertIn("Corre con código de otros", f["why"])

    def test_what_someone_else_can_change_is_nobody(self):
        self.content.update({"/usr/bin/borg": "a", "/opt/l.so": "f"})
        self.others = {"/tmp"}
        for code in ({"PYTHONPATH": "/tmp/x"}, {"PYTHONPATH": "/opt/a:/tmp/x"}, {"PYTHONPATH": "rel"},
                     {"LD_PRELOAD": "/tmp/l.so"}, {"PERL5OPT": "-I/tmp/x"}, {"JAVA_TOOL_OPTIONS": "-javaagent:/tmp/a.jar"},
                     {"PYTHONPATH": "/opt/" + "a" * 300}, {"LD_PRELOAD": ":".join(["/opt/l.so"] * 25)},
                     {"LD_PRELOAD": "/opt/sin-resumen.so"}):
            for cwd in (None, "/srv"):
                if cwd is None or "rel" not in code.values():
                    self.nobody(self.ev(PY, "/usr/bin/borg", env=code, cwd=cwd), code)
        self.others = {"/srv"}
        self.nobody(self.ev(PY, "/usr/bin/borg", env={"PYTHONPATH": "rel"}, cwd="/srv"))
        self.nobody(self.ev(PY, "/usr/bin/borg", env={"PYTHONPATH": "/opt/a:"}, cwd="/srv"), "vacío: donde está")

    def test_the_one_of_the_script_that_ran_the_command(self):
        self.content["/usr/bin/rsnapshot"] = "r"
        f = self.said(self.ev("/usr/bin/rsync", by=self.by(env={"PERL5LIB": "/opt/p"})))
        self.assertEqual(f["sev"], "crit")
        self.assertIn("PERL5LIB=/opt/p", f["item"])
        f = self.said(self.ev("/usr/bin/rsync", env={"LD_LIBRARY_PATH": "/opt/p"}, by=self.by()))
        self.assertIn("LD_LIBRARY_PATH=/opt/p", f["item"])

    def test_what_python_runs_at_start_without_being_told(self):
        self.content.update({"/usr/bin/borg": "a", "/usr/lib/python3/dist-packages/a.pth": "p"})
        self.sites = ["/usr/lib/python3/dist-packages/a.pth"]
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual(f["sev"], "crit")
        self.assertIn("a.pth", f["item"])
        self.assertIn("a.pth", f["why"])
        self.packages[self.sites[0]] = "borgbackup"                # el de un paquete firmado, sin cambios
        self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg"))["sev"], "high")

    def test_where_python_looks(self):
        tree = {"/usr/lib/python3/dist-packages/x.pth": b"import otro\n", "/usr/lib/python3.13/sitecustomize.py": b"",
                "/usr/lib/python3/dist-packages/y.pth": b"/opt/otra\n", "/home/ana/.local/lib/python3.13/site-packages/z.pth":
                b"\timport\tz\n", "/opt/venv/lib/python3.13/site-packages/v.pth": b"import v\n"}
        import fnmatch
        mod = _fresh(secretreads)
        pw = mock.Mock(pw_dir="/home/ana")
        with mock.patch.object(fsworker, "glob", lambda pat, n=256: [p for p in sorted(tree) if fnmatch.fnmatch(p, pat)
                                                                 and p.count("/") == pat.count("/")]), \
                mock.patch.object(fsworker, "read", lambda p, n: (None, tree[p])), mock.patch("pwd.getpwuid", lambda u: pw):
            got = mod._site_code(PY, "/opt/venv/bin/python3", 1003)
        self.assertEqual(got, sorted(p for p in tree if not p.endswith("y.pth")))


class TheModulesNextToAScript(_Server):
    """Los módulos que Python busca junto al guion cuentan como parte de él."""

    def mod(self, path, sha="1" * 64, at=1):
        return [path, [1, 7, 10, at, at], sha]

    def test_a_script_of_yours(self):
        self.content["/opt/c/copia.py"] = "c"
        alone = self.said(self.ev(PY, "/opt/c/copia.py"))
        self.assertNotIn("de su alrededor", alone["why"])
        self.near["/opt/c/copia.py"] = [self.mod("/opt/c/a.py"), self.mod("/opt/c/b.py")]
        f = self.said(self.ev(PY, "/opt/c/copia.py"))
        self.assertIn("Los módulos que puede cargar de su alrededor (2) cuentan como parte de él", f["why"])
        self.assertIn("ponlo en un directorio para él solo", f["why"])
        self.assertNotEqual(f["item"], alone["item"])
        self.accept(f)
        self.assertIsNone(self.said(self.ev(PY, "/opt/c/copia.py")))
        for changed in ([self.mod("/opt/c/a.py")], [self.mod("/opt/c/a.py"), self.mod("/opt/c/b.py", "2" * 64)],
                        [self.mod("/opt/c/a.py"), self.mod("/opt/c/d.py")]):
            self.near["/opt/c/copia.py"] = changed
            f = self.said(self.ev(PY, "/opt/c/copia.py"))
            self.assertEqual(f["sev"], "crit", changed)
            self.assertIn("set", f)
        self.near["/opt/c/copia.py"] = [self.mod("/opt/c/a.py"), self.mod("/opt/c/b.py", at=2)]
        self.assertIsNone(self.said(self.ev(PY, "/opt/c/copia.py")), "el mismo contenido, tocado")

    def test_bytecode_of_a_python_arx_does_not_know(self):
        """No se da por bueno: cuenta como está, se dice que no se sabe, y si cambia se vuelve a decir."""
        self.content["/opt/c/copia.py"] = "c"
        kept = "/opt/c/__pycache__/a.cpython-399.pyc"
        self.near["/opt/c/copia.py"] = [self.mod("/opt/c/a.py")]
        self.assertNotIn("no conoce", self.said(self.ev(PY, "/opt/c/copia.py"))["why"])
        self.near["/opt/c/copia.py"] = [self.mod(kept, fsworker.UNKNOWN + "1" * 64), self.mod("/opt/c/a.py")]
        f = self.said(self.ev(PY, "/opt/c/copia.py"))
        self.assertEqual(f["sev"], "crit")
        self.assertIn("1 de los ficheros que tiene al lado son bytecode de una versión de Python que Arx no conoce", f["why"])
        self.accept(f)
        self.assertIsNone(self.said(self.ev(PY, "/opt/c/copia.py")))
        self.near["/opt/c/copia.py"][0] = self.mod(kept, fsworker.UNKNOWN + "2" * 64)
        self.assertEqual(self.said(self.ev(PY, "/opt/c/copia.py"))["sev"], "crit")

    def test_a_script_of_a_package(self):
        self.packages["/usr/bin/otro.py"] = "otro"
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/otro.py")]
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg")))
        self.content["/usr/bin/borg"] = "b"
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/otro.py"), self.mod("/usr/bin/os.py")]
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual((f["sev"], "=1.0" in f["item"]), ("crit", False))
        self.assertIn("Corre con código de otros: /usr/bin/os.py", f["why"])
        self.assertNotIn("de su alrededor", f["why"])

    def test_what_a_package_put_next_to_it_does_not_count(self):
        """Ni al ponerlo, ni al cambiarlo una actualización: lo comprueba el gestor de paquetes."""
        self.content["/opt/c/copia"] = "c"
        alone = self.said(self.ev(PY, "/opt/c/copia"))
        self.packages["/usr/bin/otro.py"] = "otro"
        for mod in (self.mod("/usr/bin/otro.py"), self.mod("/usr/bin/otro.py", "2" * 64, at=int((T0 + 5) * 1e9)),
                    ["/usr/bin/otro.py", None, None]):
            self.near["/opt/c/copia"] = self.near["/usr/bin/borg"] = [mod]
            f = self.said(self.ev(PY, "/opt/c/copia"))
            self.assertEqual((f["item"], f["why"]), (alone["item"], alone["why"]))
            self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg"))["sev"], "high")
        self.broken.add("/usr/bin/otro.py")
        self.near["/opt/c/copia"] = [self.mod("/usr/bin/otro.py")]
        self.assertNotEqual(self.said(self.ev(PY, "/opt/c/copia"))["item"], alone["item"])

    def test_a_file_of_settings_that_a_package_put_there(self):
        """El sitecustomize.py de Debian es un enlace a un fichero de configuración."""
        link, conf = "/usr/lib/python3.13/sitecustomize.py", "/etc/python3.13/sitecustomize.py"
        self.packages.update({link: "libpython3.13-minimal", conf: "libpython3.13-minimal"})
        self.links[link], self.sites = conf, [link]
        self.conf.add(conf)
        self.content["/usr/bin/borg"] = "b"
        self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg"))["sev"], "high")
        self.assertEqual((secretreads._signed(link), secretreads._signed(conf)), ("libpython3.13-minimal",) * 2)
        self.broken.add(conf)
        self.content[link] = "x"
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual(f["sev"], "crit")
        self.assertIn("Corre con código de otros: " + link, f["why"])

    def test_a_link_that_a_package_put_there(self):
        """Vale por el paquete que lo puso y por el fichero al que lleva: los dos firmados y como se instalaron."""
        end = "/usr/lib/ld-linux-aarch64.so.1"
        self.links["/usr/bin/ld.so"] = end
        self.packages.update({"/usr/bin/ld.so": "libc-bin", end: "libc6"})
        self.content["/usr/bin/borg"] = "b"
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/ld.so")]
        sev = lambda: self.said(self.ev(PY, "/usr/bin/borg"))["sev"]  # noqa: E731
        self.assertEqual(sev(), "high")
        self.assertEqual(secretreads._signed("/usr/bin/ld.so"), "libc6")
        for name, change in (("un enlace de nadie", lambda: self.packages.pop("/usr/bin/ld.so")),
                             ("a un fichero de nadie", lambda: self.packages.pop(end)),
                             ("a uno cambiado", lambda: self.broken.add(end)),
                             ("a nada", lambda: self.links.update({"/usr/bin/ld.so": None}))):
            packages, links = dict(self.packages), dict(self.links)
            change()
            self.assertEqual(sev(), "crit", name)
            self.packages.clear()
            self.packages.update(packages)
            self.links.clear()
            self.links.update(links)
            self.broken.clear()
        with mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (pkg != "libc6", "x")):
            self.assertIsNone(secretreads._signed("/usr/bin/ld.so"))
        with mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (pkg != "libc-bin", "x")):
            self.assertIsNone(secretreads._signed("/usr/bin/ld.so"))

    def test_only_if_python_looks_there(self):
        """Con -I o con -P (Fedora y Rocky lo ponen en sus guiones) el directorio del guion no entra en su lista."""
        self.content["/root/copia.py"] = "c"
        self.near["/usr/bin/borg"] = self.near["/root/copia.py"] = [self.mod("/usr/bin/a.py")]
        for alone in (False, True):
            self.asked.clear()
            here, by = {"alone": True} if alone else {}, self.by("/root/copia.py", PY, **({"alone": True} if alone else {}))
            f = self.said(self.ev(PY, "/usr/bin/borg", **here))
            self.assertEqual(f["sev"], "high" if alone else "crit")
            self.assertEqual("de su alrededor" in self.said(self.ev("/usr/bin/rsync", by=by))["why"], not alone)
            self.assertEqual(self.asked, [] if alone else ["/usr/bin/borg", "/root/copia.py"])
        for opts, alone in (("-I", True), ("-P", True), ("-sP", True), ("-Es", False), ("-u", False), ("-EIu", True)):
            got = secretreads.parse(PY, ["python3", opts, "/root/copia.py", "-P"])
            self.assertEqual((got["script"], got.get("alone", False)), ("/root/copia.py", alone), opts)
        self.assertNotIn("alone", secretreads.parse(PY, ["python3", "/root/copia.py", "-I"]))
        self.assertNotIn("alone", secretreads.parse(PERL, ["perl", "-wT", "/root/copia.pl"]))
        self.assertNotIn("alone", secretreads.parse(BASH, ["bash", "-P", "/root/copia.sh"]))

    def test_too_many_to_compare(self):
        self.content["/root/copia.py"] = "c"
        self.near["/root/copia.py"] = False
        f = self.nobody(self.ev(PY, "/root/copia.py"))
        self.assertIn("Dice que fue /root/copia.py, y a su alrededor hay más módulos de los que Arx compara", f["why"])
        self.near["/root/copia.py"] = None
        self.assertNotIn("a su alrededor", self.nobody(self.ev(PY, "/root/copia.py"))["why"])
        self.near["/root/copia.py"] = [self.mod(f"/root/m{i}.py") for i in range(5)]
        with mock.patch.object(pkgdb, "owners", return_value={}) as asked:
            self.assertIn("item", self.said(self.ev(PY, "/root/copia.py")))
        asked.assert_called_once_with([f"/root/m{i}.py" for i in range(5)])                         # todos de una vez
        clock = iter(range(0, 10 ** 6, 4))
        with mock.patch.object(secretreads.time, "monotonic", lambda: float(next(clock))):         # cuatro segundos cada uno
            self.assertIn("a su alrededor hay más módulos", self.nobody(self.ev(PY, "/root/copia.py"))["why"])

    def test_it_is_as_it_was_at_that_moment(self):
        self.content["/root/copia.py"] = "c"
        self.accept(self.said(self.ev(PY, "/root/copia.py")))
        now = {"photo": "f1"}
        with mock.patch.object(fsworker, "photo", lambda *a: now["photo"]):
            self.assertIsNone(self.said(self.ev(PY, "/root/copia.py", photo="f1")))
            for then in ("f2", None, False):
                f = self.nobody(self.ev(PY, "/root/copia.py", photo=then))
                self.assertIn("Dice que fue /root/copia.py, y lo que puede cargar de su alrededor no está como", f["why"], then)
            now["photo"] = None                                              # ahora no se deja mirar
            self.nobody(self.ev(PY, "/root/copia.py", photo="f1"))
            self.nobody(self.ev(PY, "/root/copia.py", photo=None))
            now["photo"] = "f1"
            self.nobody(self.ev("/usr/bin/rsync", by=self.by("/root/copia.py", PY, photo="f2")))
            self.assertIn("item", self.said(self.ev("/usr/bin/rsync", by=self.by("/root/copia.py", PY, photo="f1"))))
        self.near["/root/copia.py"] = [self.mod("/root/a.py", at=int((T0 + 1) * 1e9))]
        self.assertIn("no está como en ese momento", self.nobody(self.ev(PY, "/root/copia.py"))["why"])

    def test_with_what_is_left_of_the_minute(self):
        self.content["/root/copia.py"], self.near["/root/copia.py"] = "c", [self.mod("/root/a.py"), self.mod("/root/b.py")]
        given = []
        with mock.patch.object(fsworker, "modules", lambda s, n, left, since: given.append(left) or self.near[s]):
            for spent in (0.0, 15.0, 100.0):
                secretreads._asked["spent"] = spent
                secretreads.identify(self.ev(PY, "/root/copia.py"))
            self.assertEqual(given, [secretreads.SPEND_S, secretreads.SPEND_S - 15.0, 1.0])
            clock = iter(range(0, 10 ** 6))
            for spent, most, crowd in ((0.0, 10.0, None), (secretreads.SPEND_S - 2.0, 10.0, "/root/copia.py"),
                                       (0.0, 1.5, "/root/copia.py")):
                secretreads._asked["spent"] = spent
                with mock.patch.object(secretreads.time, "monotonic", lambda: float(next(clock))), \
                     mock.patch.object(secretreads, "NEAR_S", most):
                    self.assertEqual(secretreads.identify(self.ev(PY, "/root/copia.py")).get("crowd"), crowd)

    def test_the_script_that_ran_the_command(self):
        self.content["/root/copia.py"] = "c"
        run = lambda: self.said(self.ev("/usr/bin/rsync", by=self.by("/root/copia.py", PY)))  # noqa: E731
        before = run()["item"]
        self.near["/root/copia.py"] = [self.mod("/root/a.py")]
        self.assertNotEqual(run()["item"], before)
        # y el de la orden que lanzó, si también es de Python
        self.content["/usr/bin/copiar"], self.packages["/usr/bin/copiar"] = "x", "copiar"
        run = lambda: self.said(self.ev(PY, "/usr/bin/copiar", by=self.by("/root/copia.sh", BASH)))  # noqa: E731
        self.content["/root/copia.sh"] = "s"
        before = run()["item"]
        self.near["/usr/bin/copiar"] = [self.mod("/usr/bin/a.py")]
        self.assertNotEqual(run()["item"], before)

    def test_other_languages_do_not_look_there(self):
        self.near["/usr/bin/rsnapshot"] = [self.mod("/usr/bin/a.py")]
        self.assertEqual(self.said(self.ev(PERL, "/usr/bin/rsnapshot"))["sev"], "high")

    def test_without_knowing_them_it_is_nobody(self):
        self.content["/usr/bin/borg"] = "b"
        for unknown in (None, [["/usr/bin/otro.py", None, None]], [self.mod("/usr/bin/a.py"), ["/usr/bin/b", [1] * 5, None]]):
            self.near["/usr/bin/borg"] = unknown
            self.nobody(self.ev(PY, "/usr/bin/borg"), unknown)
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/a.py", at=int((T0 - 1) * 1e9))]
        self.assertIn("set", self.said(self.ev(PY, "/usr/bin/borg")))
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/a.py", at=int((T0 + 1) * 1e9))]
        self.nobody(self.ev(PY, "/usr/bin/borg"), "cambió después")

    def test_while_the_package_manager_does_not_answer(self):
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/a.py")]
        self.packages["/usr/bin/a.py"] = "otro"
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.answers = False
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg")))
        self.near["/usr/bin/borg"] = [self.mod("/usr/bin/a.py", "3" * 64)]
        self.nobody(self.ev(PY, "/usr/bin/borg"))


class AnInterpreterElsewhere(_Server):
    """El cargador dinámico no es nadie; un agente en Java es su .jar."""

    def test_the_loader_is_nobody(self):
        ld = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        self.packages[ld] = "libc6"
        self.nobody(self.ev(ld))
        self.content["/root/copia.sh"] = "c"
        f = self.said(self.ev(ld, by=self.by("/root/copia.sh", BASH)))
        self.assertIn("/root/copia.sh|", f["item"])

    def test_java_is_its_jar_and_its_package(self):
        self.nobody(self.ev(JAVA))
        f = self.said(self.ev(JAVA, "/opt/pkg/agent.jar"))
        self.assertEqual((f["sev"], f["item"]), ("high", "/opt/pkg/agent.jar|agent=1.0|gate-totp.json"))
        self.content.update({"/opt/pkg/agent.jar": "a", "/opt/otro/b.jar": "b"})
        f = self.said(self.ev(JAVA, "/opt/pkg/agent.jar", jars=["/opt/otro/b.jar"], main="com.x.Main"))
        self.assertEqual(f["sev"], "crit")                         # uno de sus .jar no es de ese paquete
        self.assertIn("|com.x.Main|", f["item"])
        self.assertIn(f"/opt/otro/b.jar#{'b' * 16}", f["item"])


class WithoutAPackage(_Server):
    def setUp(self):
        super().setUp()
        self.content["/opt/copias/borg"] = "a"

    def test_critical_once_and_again_only_if_it_changes(self):
        got = []
        for d in (0, 1, 8, 90):
            self.later(d)
            got.append(self.said(self.ev(PY, "/opt/copias/borg", at=T0 + d * DAY)))
        self.assertEqual({(f["sev"], f["kind"]) for f in got}, {("crit", "self_tamper")})
        self.assertEqual(len({f["fp_key"] for f in got}), 1)
        self.assertIn("/opt/copias/borg", got[0]["why"])
        self.assertIn("--exclude", got[0]["why"])
        self.content["/opt/copias/borg"] = "b"
        self.assertNotEqual(self.said(self.ev(PY, "/opt/copias/borg"))["fp_key"], got[0]["fp_key"])

    def test_accepted_until_it_changes(self):
        self.accept(self.said(self.ev(PY, "/opt/copias/borg")))
        self.assertIsNone(self.said(self.ev(PY, "/opt/copias/borg")))
        self.content["/opt/copias/borg"] = "b"
        self.assertEqual(self.said(self.ev(PY, "/opt/copias/borg"))["sev"], "crit")

    def test_what_cannot_be_recognised_cannot_be_accepted(self):
        self.content["/opt/venv/bin/python3"] = "d"
        for e in (self.ev(PY), self.ev(BASH), self.ev("/opt/venv/bin/python3"), self.ev("/root/no-esta"),
                  self.ev(PY, inline=True), self.ev("")):
            self.nobody(e, e["exe"])


class TheKeysOfArx(_Server):
    """Se acepta para los secretos de los códigos; una llave propia de Arx, para nadie."""

    def test_nobody_is_accepted_for_them(self):
        for name in ("gate-totp.json", "tpm-auth.key"):
            open(config.state_dir() / name, "w").close()
        f = self.said(self.ev("/usr/bin/restic"))
        self.assertIn("gate-totp.json", f["detail"])
        self.accept(f)
        self.assertIsNone(self.said(self.ev("/usr/bin/restic")))
        f = self.said(self.ev("/usr/bin/restic", sig=251))
        self.assertEqual((f["sev"], "set" in f, "item" in f), ("high", False, False))
        self.assertIn("tpm-auth.key", f["detail"])
        self.assertNotIn("arx accept", f["why"])
        self.assertIn("--exclude", f["why"])
        self.sets["secret_readers"]["/usr/bin/restic|restic=1.0|tpm-auth.key"] = {}   # ni aunque esté en la lista
        self.assertIsNotNone(self.said(self.ev("/usr/bin/restic", sig=251)))
        self.assertIn("TPM", self.said(self.ev("/usr/bin/cat", sig=251))["detail"])
        self.content["/opt/x"] = "a"
        self.assertNotIn("arx accept", self.said(self.ev("/opt/x", sig=251))["why"])
        self.assertEqual([x["path"] for x in secretreads.summary()], ["/usr/bin/restic", "/usr/bin/restic"])


class TheKeysArxSignsWith(_Server):
    """Las llaves con las que firma Arx (gatesign) van como sus otras llaves: el aviso dice cuál, y una copia de seguridad
    firmada es alta y con su línea."""

    def setUp(self):
        super().setUp()
        self.ino = {}
        for name in ("gate-totp.json", "tpm-auth.key", "node.key", "witness.key"):
            open(config.state_dir() / name, "w").close()
            self.ino[name] = os.stat(config.state_dir() / name).st_ino

    def on(self, name, exe="/usr/bin/restic", **k):
        return self.said({**self.ev(exe, codes=False), "target": self.ino.get(name, 1), **k})

    def test_a_signed_tool_is_high_and_told_what_to_exclude(self):
        f = self.on("node.key")
        self.assertEqual((f["sev"], f["kind"], "set" in f), ("high", "self_secrets_read", False))
        self.assertIn("/node.key", f["detail"])
        for name in self.ino:
            self.assertIn(f"/{name}", f["why"])
        self.assertNotIn("arx accept", f["why"])

    def test_anyone_else_is_critical_one_for_the_program_with_every_key(self):
        """FP (copias): uno por programa, con todo lo que quiso leer, también de una vez."""
        got = [self.on(name, "/usr/bin/cat") for name in ("node.key", "witness.key", "tpm-auth.key")]
        self.assertEqual([f["sev"] for f in got], ["crit"] * 3)
        self.assertIn("llave de firma de Arx node.key", got[0]["detail"])
        self.assertIn("llave de firma de Arx witness.key", got[1]["detail"])
        self.assertIn("TPM", got[2]["detail"])
        self.assertIn("firma Arx", got[0]["why"])
        self.assertEqual(len({f["fp_key"] for f in got}), 1)                  # el mismo programa: un solo aviso
        self.assertNotIn("códigos", got[0]["detail"] + got[0]["why"])
        batch = [{**self.ev("/usr/bin/cat", codes=False), "target": self.ino[n]}
                 for n in ("node.key", "witness.key", "tpm-auth.key")] + [self.ev("/usr/bin/cat")]
        one = selfprotect.findings(batch)
        self.assertEqual(len(one), 1)
        for n in ("node.key", "witness.key", "tpm-auth.key", "gate-totp.json"):
            self.assertIn(n, one[0]["detail"])
        self.assertIn("12 vez/veces", one[0]["detail"])                       # 3 de cada uno
        self.assertIn("llaves con las que firma Arx", one[0]["why"])

    def test_the_gate_hands_a_whole_batch_over_together(self):
        """FP (copias, en el campo): el gate repartía sus eventos de uno en uno y el último tapaba a los demás."""
        from arx.modules import gate
        batch = [self.ev("/usr/bin/restic")] + [{**self.ev("/usr/bin/restic", codes=False), "target": self.ino[n]}
                                                 for n in ("node.key", "witness.key")]
        got = [f for f in gate.findings(batch) if f["kind"] in ("self_secrets_read", "self_tamper")]
        self.assertEqual(len(got), 1)
        for n in ("gate-totp.json", "node.key", "witness.key"):
            self.assertIn(n, got[0]["detail"])

    def test_one_process_is_recognised_once_for_all_its_tries(self):
        """FP (borg, en el campo): un intento que se quedó sin reconocer (el presupuesto del minuto) es del mismo
        programa que otro del mismo proceso: no un crítico aparte."""
        turns = iter([True] + [False] * 20)
        batch = [self.ev("/usr/bin/restic")] + [{**self.ev("/usr/bin/restic", codes=False), "target": self.ino[n]}
                                                 for n in ("node.key", "witness.key")]
        with mock.patch.object(secretreads, "_in_time", lambda now=None: next(turns)):
            got = selfprotect.findings(batch)
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("self_secrets_read", "high")])
        self.assertIn("witness.key", got[0]["detail"])

    def test_what_it_hits_on_another_day_is_still_the_same_alert(self):
        """El recordatorio es del programa: lo primero que se le vio, quisiera lo que quisiera leer."""
        first = self.said(self.ev("/usr/bin/restic"))
        self.later(3)
        again = self.on("node.key")
        self.assertEqual(again["fp_key"], first["fp_key"])

    def test_another_file_of_the_same_program_is_told_again_with_all_of_them(self):
        """El mismo aviso, dicho otra vez con todos los nombres; con los mismos ficheros, uno solo."""
        from arx.modules import response
        for exe in ("/usr/bin/restic", "/usr/bin/x-de-nadie"):
            with self.subTest(exe=exe):
                first = response.handle(self.on("node.key", exe))
                self.assertTrue(first["new"])
                self.assertFalse(response.handle(self.on("node.key", exe)).get("renotify"))
                other = self.on("witness.key", exe)
                again = response.handle(other)
                self.assertEqual((again["fp"], again["new"], again.get("renotify")), (first["fp"], False, "files"))
                for name in ("node.key", "witness.key"):
                    self.assertIn(name, again["detail"])
                    self.assertFalse(response.handle(self.on(name, exe)).get("renotify"), name)

    def test_an_alert_kept_without_its_list_of_files_is_not_told_again(self):
        """La lista no estaba en lo guardado antes: los nombra el detalle, con la ruta o sin ella."""
        from arx.modules.response import decide
        f = {"kind": "self_secrets_read", "detail": "x", "target": {"files": ["/var/lib/arx/node.key"]}}
        for detail, again in (("quiso leer node.key (2 veces)", False), ("leer /var/lib/arx/node.key.", False),
                              ("leer node.key.", False), ("leer node.key.new", True), ("leer other-node.key", True)):
            with self.subTest(detail=detail):
                out = {"new": False}
                self.assertEqual(decide._more_files(f, {"detail": detail}, out), again)
                self.assertEqual(out.get("renotify"), "files" if again else None)

    def test_the_tries_on_one_file_add_up(self):
        for exe in ("/usr/bin/restic", "/usr/bin/x-de-nadie"):
            e = {**self.ev(exe, codes=False), "target": self.ino["node.key"], "n": 2}
            got = selfprotect.findings([dict(e) for _ in range(3)])
            self.assertEqual(len(got), 1)
            self.assertIn("6 ", got[0]["detail"], exe)
            self.assertIn("node.key", got[0]["detail"])

    def test_a_backup_tool_is_one_alert_with_all_it_hit_and_excludes_them_all(self):
        """FP (copias): borg, restic o rsnapshot que tropiezan con los códigos y con las llaves de una vez: un aviso,
        con todos, sin «arx accept» (con una llave de Arx no vale) y la línea que excluye toda la lista del núcleo,
        también lo que aún no está en el disco."""
        batch = [self.ev("/usr/bin/restic")] + [{**self.ev("/usr/bin/restic", codes=False), "target": self.ino[n]}
                                                 for n in ("node.key", "witness.key")]
        got = selfprotect.findings(batch)
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("self_secrets_read", "high")])
        for n in ("gate-totp.json", "node.key", "witness.key"):
            self.assertIn(n, got[0]["detail"])
        self.assertNotIn("arx accept", got[0]["why"])
        self.assertEqual(got[0].get("set"), "secret_readers")                 # lo de los códigos se puede aceptar
        from arx import statefile
        for e in statefile._ENTRIES:
            if e.kernel_guarded:
                self.assertIn("/" + e.name.replace("{}", "*"), got[0]["why"], e.name)   # logchain.*, node.x25519…
        later = [{**self.ev("/usr/bin/restic", codes=False), "target": self.ino["node.key"]}, self.ev("/usr/bin/restic")]
        merged = selfprotect.findings(later)                                   # las llaves primero: se acepta igual
        self.assertEqual((len(merged), merged[0].get("set")), (1, "secret_readers"))
        self.assertTrue(merged[0]["item"].endswith("|gate-totp.json"))
        for tool in ("borg", "restic", "rsnapshot"):
            line = secretreads.exclusion(tool, secretreads.guarded_files())
            for e in statefile._ENTRIES:
                if e.kernel_guarded:
                    self.assertIn(e.name.replace("{}", "*"), line, (tool, e.name))

    def test_the_gate_says_which_when_it_was_written_again(self):
        f = self.on("ya-no-esta", "/usr/bin/cat", file="logchain.key")
        self.assertIn("llave de firma de Arx logchain.key", f["detail"])
        f = self.on("ya-no-esta", "/usr/bin/cat", file="otra-cosa")
        self.assertIn("una de las llaves con las que firma Arx", f["detail"])
        self.assertNotIn("otra-cosa", str(f))
        f = self.on("ya-no-esta", file=None)
        self.assertEqual(f["sev"], "high")
        self.assertIn("una llave de Arx", f["detail"])

    def test_from_a_gate_that_does_not_say_the_class(self):
        e = self.ev("/usr/bin/cat")
        del e["codes"]
        self.assertIn("node.key", self.said({**e, "target": self.ino["node.key"]})["detail"])
        self.assertIn("códigos", self.said({**e, "target": self.ino["gate-totp.json"]})["detail"])
        self.assertIn("códigos", self.said({**e, "target": 1})["detail"])


class AcceptingIt(_Server):
    def test_accept_forgets_the_reminders_of_that_program_only(self):
        from arx.modules import response
        from arx.modules.response import tier2
        own = self.said(self.ev(PY, "/usr/bin/borg"))
        self.later(8)
        week = self.said(self.ev(PY, "/usr/bin/borg"))
        other = self.said(self.ev("/usr/bin/restic"))
        store = {"f1": {**own}, "f2": {**week}, "f3": {**other}}
        forgotten = []
        with mock.patch.object(tier2.findings_store, "load_findings", lambda *a: dict(store)), \
                mock.patch.object(tier2, "forget", lambda fp, *a: forgotten.append(fp)), \
                mock.patch.object(tier2._base, "record", lambda *a, **k: None), \
                mock.patch.object(baseline, "accept", lambda key, item: self.accept({"set": key, "item": item})):
            out = response.accept("f1")
        self.assertIsNotNone(out)
        self.assertEqual(sorted(set(forgotten)), ["f1", "f2"])
        self.later(20)
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg")))
        self.assertIsNotNone(self.said(self.ev("/usr/bin/restic")))

    def test_the_set_is_one_a_person_can_accept(self):
        saved = {}
        with mock.patch.object(baseline, "load", lambda *a, **k: {"sets": {}, "meta": {}}), \
                mock.patch.object(baseline, "save", lambda b, *a, **k: saved.update(b) or True):
            self.assertTrue(baseline.accept(secretreads.SET, "/usr/bin/borg|borgbackup=1.0|gate-totp.json"))
        self.assertIn("/usr/bin/borg|borgbackup=1.0|gate-totp.json", saved["sets"][secretreads.SET])


class TheExclusionLines(unittest.TestCase):
    F = ["/var/lib/arx/gate-totp.json", "/var/lib/arx/tpm-auth.key"]

    def test_each_tool_has_its_own(self):
        x = secretreads.exclusion
        self.assertEqual(x("restic", self.F),
                         "--exclude /var/lib/arx/gate-totp.json --exclude /var/lib/arx/tpm-auth.key")
        self.assertEqual(x("tar", self.F[:1]), "--exclude=gate-totp.json")
        self.assertEqual(x("rclone", self.F[:1]), "--exclude gate-totp.json")
        self.assertEqual(x("clamscan", self.F[:1]), r"--exclude='^/var/lib/arx/gate-totp\.json$'")
        self.assertEqual(x("aide", self.F[:1]), r"!/var/lib/arx/gate-totp\.json$   (aide.conf)")
        self.assertIn("exclude_patterns", x("borgmatic", self.F))
        self.assertEqual(x("kopia", self.F).count(" && "), 1)

    def test_a_name_others_use_goes_with_its_directory(self):
        x, f = secretreads.exclusion, ["/var/lib/arx/node.key"]
        self.assertEqual(x("tar", f), "--exclude=arx/node.key")
        self.assertEqual(x("rclone", f), "--exclude arx/node.key")
        self.assertEqual(x("zip", f), "-x '*/arx/node.key'")
        self.assertEqual(x("7z", f), "'-xr!ar?/node.key'")
        self.assertEqual(x("kopia", f), "kopia policy set --global --add-ignore '**/arx/node.key'")
        self.assertTrue(x("rsnapshot", f).startswith("exclude\tarx/node.key"))
        self.assertEqual(x("restic", f), "--exclude /var/lib/arx/node.key")
        self.assertEqual(x("tar", ["/var/lib/arx/gate-totp.json.locked-arx-sec-7"]),
                         "--exclude=gate-totp.json.locked-arx-sec-7")

    def test_the_tools_here_skip_those_and_nothing_else(self):
        """Con las herramientas que haya en esta máquina: se saltan los de Arx, y el node.key de otro programa entra."""
        import shlex
        import shutil
        import subprocess
        arx = ["gate-totp.json", "tpm-auth.key", "node.key", "logchain.key"]
        kept = {"arx/baseline.json", "otro/node.key", "otro/logchain.key"}
        ran = 0
        for tool in ("rsync", "tar", "zip", "7z", "7zz", "rclone"):
            if not shutil.which(tool):
                continue
            with tempfile.TemporaryDirectory() as d:
                lib, out = os.path.join(d, "var", "lib"), os.path.join(d, "out")
                for f in [f"arx/{n}" for n in arx] + sorted(kept):
                    os.makedirs(os.path.dirname(os.path.join(lib, f)), exist_ok=True)
                    with open(os.path.join(lib, f), "w", encoding="utf-8", newline="\n") as fh:
                        fh.write("x\n")
                skip = shlex.split(secretreads.exclusion(tool, [f"/var/lib/arx/{n}" for n in arx]))
                made = os.path.join(d, "copia." + {"zip": "zip"}.get(tool, "tar"))
                run = {"rsync": [["rsync", "-a", *skip, lib + "/", out]],
                       "rclone": [["rclone", "copy", *skip, lib, out]],
                       "tar": [["tar", "-cf", made, *skip, "-C", d, "var"]],
                       "zip": [["zip", "-qr", made, "var", *skip]]}.get(tool) or [[tool, "a", "-ttar", made, *skip, "var"]]
                for cmd in run:
                    subprocess.run(cmd, cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=60, env={**os.environ, "COPYFILE_DISABLE": "1"})
                if tool not in ("rsync", "rclone"):
                    os.makedirs(out)
                    shutil.unpack_archive(made, out)
                    out = os.path.join(out, "var", "lib")
                got = {os.path.relpath(os.path.join(r, n), out) for r, _d, ns in os.walk(out) for n in ns}
                self.assertEqual(got, kept, tool)
                ran += 1
        if not ran:
            self.skipTest("ninguna de esas herramientas")

    def test_the_files_when_it_is_not_known(self):
        self.assertEqual(secretreads.exclusion(None, self.F), ", ".join(self.F))
        self.assertEqual(secretreads.exclusion("veeamagent", self.F), ", ".join(self.F))

    def test_every_line_is_of_a_known_tool(self):
        self.assertEqual((set(secretreads._ARGS) | set(secretreads._LINES)) - secretreads.TOOLS, set())
        self.assertFalse(set(secretreads._ARGS) & set(secretreads._LINES))
        self.assertEqual(secretreads.COPIERS - secretreads.TOOLS, set())


class WhatIsRemembered(_Server):
    def fill(self, n, at=T0):
        for i in range(n):
            self.content[f"/opt/p{i}"] = "a"
            self.said(self.ev(f"/opt/p{i}", at=at + i))

    def test_the_ones_that_tried_last(self):
        self.fill(secretreads.KEEP + 5)
        got = secretreads._load()
        self.assertEqual(len(got), secretreads.KEEP)
        self.assertEqual({k.split("|")[0] for k in got}, {f"/opt/p{i}" for i in range(5, secretreads.KEEP + 5)})
        self.said(self.ev("/opt/p5", at=T0 + 500))                  # vuelve: ya no es el que hace más tiempo
        self.said(self.ev("/usr/bin/restic", at=T0 + 501))
        paths = {k.split("|")[0] for k in secretreads._load()}
        self.assertIn("/opt/p5", paths)
        self.assertNotIn("/opt/p6", paths)

    def test_what_was_accepted_goes_last(self):
        self.accept(self.said(self.ev("/usr/bin/restic", at=T0 - 9)))
        self.fill(secretreads.KEEP + 5)
        self.assertIn("/usr/bin/restic", {k.split("|")[0] for k in secretreads._load()})

    def test_one_that_was_forgotten_is_told_again(self):
        first = self.said(self.ev(PY, "/usr/bin/borg"))["fp_key"]
        self.later(3)
        self.fill(secretreads.KEEP, at=T0 + 10)
        self.assertNotIn("/usr/bin/borg", {k.split("|")[0] for k in secretreads._load()})
        self.later(8)
        self.assertNotEqual(self.said(self.ev(PY, "/usr/bin/borg", at=T0 + 900))["fp_key"], first)

    def test_a_broken_record_starts_again(self):
        for text in ("[]", '{"readers": 3}', '{"readers": {"x": 1}}', "no"):
            with open(config.state_dir() / secretreads.STORE, "w", encoding="utf-8") as f:
                f.write(text)
            self.assertEqual(secretreads._load(), {})
            self.assertEqual(self.said(self.ev("/usr/bin/restic"))["sev"], "high")


if __name__ == "__main__":
    unittest.main()
