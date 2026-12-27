"""0.1.3: lo que hacen los guiones del paquete en cada operación: la lista de ficheros es de la operación que la escribió, el
gancho de dpkg espera una sola vez, y dnf5 recibe las acciones que su versión entiende."""
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "src")]

from arx.modules import doctor, upgrade_permit as up  # noqa: E402
from test_0112_preinst import deb_script, read  # noqa: E402

SHA = 'f="$1"; exec "$REAL_PY" -c "import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+\'  -\')"'


class _Sh(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for s in ("bin", "run/arx", "etc", "proc"):
            os.makedirs(os.path.join(self.d, s))
        self.tool("sha256sum", SHA)
        self.tool("logger", ":")

    def path(self, rel):
        return os.path.join(self.d, rel)

    def write(self, rel, text):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def read(self, rel):
        with open(self.path(rel), encoding="utf-8", newline="\n") as f:
            return f.read()

    def tool(self, name, body):
        self.write("bin/" + name, "#!/bin/sh\n" + body + "\n")
        os.chmod(self.path("bin/" + name), 0o755)

    def sh(self, text, *args, **env):
        self.write("script", text)
        cmd = ["/bin/sh", self.path("script"), *args]
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              env={"PATH": self.path("bin") + ":/usr/bin:/bin", "REAL_PY": sys.executable, **env}) as p:
            try:
                out, err = p.communicate(timeout=60)
            except subprocess.TimeoutExpired:   # what it was waiting for, before it goes
                ps = subprocess.run(["ps", "-eo", "pid,ppid,stat,etime,wchan,args"], capture_output=True, text=True)
                p.kill()
                self.fail(f"{args}: pid {p.pid} (state {p.poll()}) did not end in 60 s\n{ps.stdout[-6000:]}")
        return subprocess.CompletedProcess(cmd, p.returncode, out, err)

    def stat(self, pid, ppid=1, born=7, comm="dpkg"):
        """/proc/PID/stat, con un nombre con espacios y paréntesis, y su comm."""
        f = [str(pid), "(a b) c)", "S", str(ppid)] + ["0"] * 17 + [str(born)] + ["0"] * 5
        self.write(f"proc/{pid}/stat", " ".join(f) + "\n")
        self.write(f"proc/{pid}/comm", comm + "\n")


class TheListOfOneOperation(_Sh):
    """postrm «upgrade»: compara con la lista solo si es de esta versión y de este dpkg (aquí, esta prueba)."""

    def setUp(self):
        super().setUp()
        self.pid = os.getpid()
        self.list = f"run/arx/package-files.{self.pid}"
        self.stat(self.pid)
        self.write("root/usr/bin/arx", "new\n")
        self.write("root/usr/lib/arx/x", "x\n")

    def sums(self, ver="0.1.4", pid=None, born=7, **files):
        want = {"usr/bin/arx": "new\n", "usr/lib/arx/x": "x\n", **{k.replace("__", "/"): v for k, v in files.items()}}
        self.write(self.list, f"# {ver} {pid or self.pid} {born}\n" + "".join(
            f"{hashlib.sha256(b.encode()).hexdigest()}  {n}\n" for n, b in want.items()))

    def postrm(self, *args, **env):
        text = deb_script("postrm")
        for a, b in (('"/$f"', f'"{self.d}/root/$f"'), ("/run/", self.path("run/")), ("/proc/", self.path("proc/")),
                     ("/etc/", self.path("etc/")), ("/var/lib/", self.path("var/lib/"))):
            text = text.replace(a, b)
        return self.sh(text, *(args or ("upgrade", "0.1.4")), DPKG_ADMINDIR=self.path("dpkg"), **env)

    def test_the_files_of_the_package_go_on_and_the_list_goes(self):
        self.sums()
        r = self.postrm()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.path(self.list)))

    def test_a_different_file_is_refused_in_any_language(self):
        self.sums(usr__lib__arx__x="other\n")
        for lang in ("C", "es_ES.UTF-8"):
            r = self.postrm(LANG=lang, LC_ALL=lang)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("usr/lib/arx/x", r.stderr)
            self.assertNotIn("usr/bin/arx", r.stderr)

    def test_without_the_program_it_is_refused(self):
        self.sums()
        os.unlink(self.path("root/usr/bin/arx"))
        self.assertEqual(self.postrm().returncode, 1)

    def test_a_file_that_dpkg_did_not_put_is_not_a_difference(self):
        self.sums(usr__share__doc__arx="doc\n")
        self.assertEqual(self.postrm().returncode, 0)

    def test_the_list_of_another_operation_does_not_count(self):
        for other in ({"ver": "0.1.5"}, {"born": 8}, {"pid": 4242}):
            self.sums(usr__bin__arx="other\n", **other)
            r = self.postrm()
            self.assertEqual(r.returncode, 0, (other, r.stderr))
            self.assertFalse(os.path.exists(self.path(self.list)))

    def test_failed_upgrade_names_the_new_version_last(self):
        self.sums(usr__bin__arx="other\n")
        self.assertEqual(self.postrm("failed-upgrade", "0.1.3", "0.1.4").returncode, 1)
        self.assertEqual(self.postrm("failed-upgrade", "0.1.3", "0.1.5").returncode, 0)

    def test_an_aborted_one_leaves_no_list(self):
        self.sums()
        self.postrm("abort-upgrade", "0.1.3")
        self.assertFalse(os.path.exists(self.path(self.list)))


class TheDpkgHook(_Sh):
    """dpkg-guard: las listas de un dpkg que ya no corre se van, y Arx se espera una vez por transacción."""

    def setUp(self):
        super().setUp()
        self.pid = os.getpid()
        self.stat(self.pid, ppid=900)
        self.stat(900, comm="apt-get", born=5)
        self.write("info/tool.prerm", "x")
        self.write("run/arx/pkg-scripts.stamp", "")
        os.utime(self.path("run/arx/pkg-scripts.stamp"), (1, 1))
        self.tool("arx", 'echo "$*" >> "%s"; exit "${RC:-0}"' % self.path("calls"))
        self.tool("timeout", 'echo "timeout $*" >> "%s"; shift 3; "$@"' % self.path("timeouts"))
        self.tool("find", 'case "$*" in *cnewer*) echo x ;; *) exec /usr/bin/find "$@" ;; esac')

    def guard(self, **env):
        text = read("packaging/dpkg-guard")
        for a, b in (("/usr/bin/arx", self.path("bin/arx")), ("/run/arx", self.path("run/arx")),
                     ("/proc/", self.path("proc/")), ("/var/lib/dpkg/info", self.path("info")),
                     ("/etc/arx", self.path("etc")), ("/var/lib/arx", self.path("var")),
                     ("/sys/kernel/security/lsm", self.path("lsm"))):
            text = text.replace(a, b)
        r = self.sh(text, DPKG_HOOK_ACTION="configure", **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return self.read("calls").split("\n").count("authorize-upgrade --check scripts")

    def test_no_answer_is_waited_for_once(self):
        self.assertEqual([self.guard(RC="124") for _ in range(3)], [1, 1, 1])
        self.assertIn("timeout -k 1 5 ", self.read("timeouts"))
        self.stat(900, comm="apt-get", born=6)           # otra orden: se le vuelve a preguntar
        self.assertEqual(self.guard(RC="124"), 2)

    def test_the_gate_looks_at_each_dpkg_before_it_starts(self):
        def steps():
            return self.read("calls").split("\n").count("authorize-upgrade --check step")
        self.write("lsm", "lockdown,capability,bpf")
        self.guard()
        self.assertEqual(steps(), 0)                     # sin el gate no se pregunta
        d = tempfile.mkdtemp(dir="/tmp")                 # una ruta corta: la de un socket tiene un tope
        self.addCleanup(shutil.rmtree, d, True)
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        s.bind(d + "/s")
        os.rename(d + "/s", self.path("run/arx/gate.sock"))
        for n in (1, 2):                                 # también en un `dpkg --configure`
            self.guard()
            self.assertEqual(steps(), n)
        self.write("lsm", "lockdown,capability")
        self.guard()
        self.assertEqual(steps(), 2)
        self.write("lsm", "lockdown,capability,bpf")
        self.guard(RC="124")                             # no contestó: en esta transacción, no más
        asked = steps()
        self.guard(RC="124")
        self.assertEqual(steps(), asked)

    def test_an_answer_does_not_stop_the_next_question(self):
        self.assertEqual([self.guard() for _ in range(2)], [1, 2])

    def test_the_lists_of_a_dpkg_that_ended_go(self):
        me = f"run/arx/package-files.{self.pid}"
        for rel, head in ((me, f"# 1 {self.pid} 7"), ("run/arx/package-files.77", "# 1 77 7"),
                          ("run/arx/package-files.900", "# 1 900 4"), ("run/arx/package-files", "aa  usr/bin/arx")):
            self.write(rel, head + "\n")
        self.guard()
        left = [n for n in os.listdir(self.path("run/arx")) if n.startswith("package-files")]
        self.assertEqual(left, [os.path.basename(me)])


class Dnf5Actions(_Sh):
    OUT = "actions.d/arx.actions"

    def setUp(self):
        super().setUp()
        os.makedirs(self.path("actions.d"))
        shutil.copy(os.path.join(ROOT, "packaging/dnf5-arx.actions"), self.path("tpl"))
        self.tool("rpm", 'case "$1" in -q) [ -n "$HAVE" ] || { echo "no esta"; exit 1; }; printf "%s\\n" $HAVE ;;\n'
                  '--eval) echo "$2" | "$REAL_PY" -c \'import re,sys\n'
                  'a, b = [[int(x) for x in v.split(".")] for v in re.findall(r"\\x27([0-9.]+)\\x27", sys.stdin.read())]\n'
                  'print((a > b) - (a < b))\' ;; esac')

    def go(self, have):
        text = read("packaging/dnf5-actions").replace("/usr/lib/arx/dnf5-arx.actions", self.path("tpl")) \
            .replace("/etc/dnf/libdnf5-plugins/actions.d", self.path("actions.d"))
        r = self.sh(text, HAVE=have)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual([n for n in os.listdir(self.path("actions.d")) if n != "arx.actions"], [])
        return self.read(self.OUT) if os.path.exists(self.path(self.OUT)) else None

    def test_each_version_gets_what_it_understands(self):
        tpl = self.read("tpl")
        self.assertIn("raise_error=1", tpl)
        for have, strict in (("5.2.10.0", False), ("5.2.11.0", True), ("5.2.10.0 5.2.11.0", False), ("5.4.0", True),
                             ("5.1.17", False)):
            got = self.go(have)
            body = got.split("\n", 1)[1]
            self.assertEqual(body, tpl if strict else tpl.replace(" raise_error=1", ""), have)
            self.assertTrue(got.split("\n", 1)[0].endswith(hashlib.sha256(body.encode()).hexdigest()))
        self.assertIsNone(self.go(""))

    def test_it_is_asked_again_when_the_transaction_ends(self):
        """%triggerpostun corre con la versión que sale todavía en la base de rpm: el estado final, al acabar."""
        spec = read("packaging/build-rpm.sh")
        self.assertNotIn("%triggerpostun -- libdnf5-plugin-actions", spec)
        for name in ("%transfiletriggerin", "%transfiletriggerpostun"):
            body = spec.split("\n" + name + " -- ", 1)[1].split("\nexit 0", 1)[0]
            self.assertIn("/usr/lib64/libdnf5/plugins/actions.so", body.split("\n", 1)[0])
            self.assertIn("&& /usr/lib/arx/dnf5-actions", body)
        self.assertEqual(self.go("5.2.6.2 5.2.17.0").count("raise_error"), 0)       # a mitad
        self.assertEqual(self.go("5.2.17.0").count("raise_error"), 1)               # al acabar

    def test_a_file_changed_by_hand_stays(self):
        self.go("5.2.11.0")
        with open(self.path(self.OUT), "a", encoding="utf-8") as f:
            f.write("# mine\n")
        before = self.read(self.OUT)
        for have in ("5.2.10.0", "5.4.0", ""):
            self.assertEqual(self.go(have), before)


class DoctorDnf5(unittest.TestCase):
    def ask(self, text, rc=0):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "arx.actions")
        if text is not None:
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
        with mock.patch.object(doctor, "DNF5", d), mock.patch.object(doctor, "DNF5_ACTIONS", p), \
                mock.patch.object(doctor.runcmd, "tool", lambda n: "/x/" + n), \
                mock.patch.object(doctor, "_run", lambda *a, **k: (rc, "")):
            return doctor.check_dnf5({})

    def test_what_is_missing_is_said(self):
        self.assertEqual(self.ask("a raise_error=1:x\n")["status"], doctor.OK)
        for text, fix in (("a:x\n", "upgrade"), (None, "install")):
            c = self.ask(text)
            self.assertEqual(c["status"], doctor.WARN)
            self.assertIn(fix, str(c))
        self.assertEqual(self.ask(None, rc=1)["status"], doctor.OK)       # Arx no es de un .rpm


class PackagesOpenAbove(unittest.TestCase):
    """asking_packages: el paquete que tiene abierto quien instala, sea el programa que sea."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.up = {os.getppid(): 900, 900: 800, 800: 1}
        from arx.modules import selfprotect
        for p in (mock.patch.object(selfprotect, "_stat", lambda pid: (self.up.get(pid, 0), 1)),
                  mock.patch.object(selfprotect, "arx_package_file", lambda t: "/arx-" in t),
                  mock.patch.object(up, "snapshot", lambda p: mock.Mock(path=p)),
                  mock.patch.object(up, "_package_version", lambda p, run: p.partition("arx-")[2] or None)):
            p.start()
            self.addCleanup(p.stop)

    def fds(self, pid, *targets):
        os.makedirs(os.path.join(self.d, str(pid), "fd"), exist_ok=True)
        for i, t in enumerate(targets):
            os.symlink(t, os.path.join(self.d, str(pid), "fd", str(i)))

    def test_the_nearest_with_one_is_the_answer(self):
        self.fds(os.getppid(), "/dev/null", "pipe:[1]")
        self.fds(900, "/c/other.rpm", "/c/arx-0.1.4")
        self.fds(800, "/c/arx-0.1.1")
        self.assertEqual(up.asking_packages(self.d), [("/c/arx-0.1.4", "0.1.4")])

    def test_none_is_nothing_and_an_unreadable_one_is_an_error(self):
        self.assertEqual(up.asking_packages(self.d), [])
        self.fds(900, "/c/arx-")
        with self.assertRaises(ValueError):
            up.asking_packages(self.d)

    def test_the_managers_of_dnf(self):
        for p in ("/usr/bin/dnf4", "/usr/bin/dnf-automatic"):
            self.assertIn(p, up.MANAGER_SCRIPTS)
        self.assertIn("/usr/bin/dnf5daemon-server", up.MANAGER_BINS)


if __name__ == "__main__":
    unittest.main()
