"""0.1.3 · de dónde viene cada cosa, preguntado a ESTE núcleo (origin y authorwatch).

La CI lo corre como root en varios núcleos (scripts/ci-root-vm.sh y .github/workflows/kernels.yml): que los programas entran
lo comprueba test_0112_nucleo_carga_root; aquí, que lo que cuentan es lo que pasó."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import authorwatch, bindtrace, bpflsm, bpfring, flowwatch, integrity, origin, sensors  # noqa: E402


def _ready() -> bool:
    return sys.platform.startswith("linux") and os.geteuid() == 0 and os.path.exists(bpflsm.BTF_PATH)


def port_of(s) -> int:
    return s.getsockname()[1]


@unittest.skipUnless(_ready(), "pide root y el BTF del núcleo")
class Counted(unittest.TestCase):
    parts: tuple = ("exec", "fork", "listen", "files")

    def setUp(self):
        self.addCleanup(bpfring.close)           # es de todo el proceso: después de quien escribe en él
        self.addCleanup(origin.stop)
        self.assertTrue(origin.start(self.parts), origin.status())
        st = origin.status()
        for part in self.parts:
            self.assertTrue(origin.watching(part), f"{part}: {st}")
        bindtrace.LISTENS.clear()


class WhatRan(Counted):
    def test_the_arguments_and_the_parent_of_a_program_that_ends_at_once(self):
        p = subprocess.Popen(["/bin/sh", "-c", "exit 0", "uno", "dos tres", ""])
        p.wait()
        origin.pump()
        got = origin.execs_of(p.pid)
        self.assertEqual(len(got), 1, got)
        e = got[0]
        self.assertEqual(e["argv"], ["/bin/sh", "-c", "exit 0", "uno", "dos tres", ""])
        self.assertEqual((e["ppid"], e["uid"], e["path"], e["cut"], e["script"]), (os.getpid(), 0, "/bin/sh", False, False))
        self.assertEqual(e["parent_start"], authorwatch._birth(os.getpid()))
        self.assertLess(e["ago_s"], 30)
        self.assertEqual(origin.execs_of(p.pid, e["start"] + 1), [])          # el mismo pid, otro proceso

    def test_who_it_was_after_it_ended(self):
        """Lo que había en ese número a la hora de un mensaje suyo, con el proceso ya terminado."""
        for _ in range(20):
            before = time.monotonic_ns()
            p = subprocess.Popen(["/bin/sh", "-c", "exit 0"])
            p.wait()
            self.assertEqual(origin.ran_by(p.pid, time.monotonic_ns()), os.path.realpath("/bin/sh"))
            self.assertIsNone(origin.ran_by(p.pid, before))

    def test_the_clock_of_the_dates_of_the_files(self):
        """Con lo ejecutado y con quien nace va también el reloj con el que se fechan los cambios."""
        self.assertNotIn("dates", origin.status())
        blank = 0
        with tempfile.TemporaryDirectory(prefix="arx-origen-", dir="/var/tmp") as d:
            for n in range(20):
                before = origin.dates_now()
                p = subprocess.Popen(["/bin/cp", "/etc/hostname", os.path.join(d, "f")])
                p.wait()
                changed = os.stat(os.path.join(d, "f")).st_ctime_ns - origin.dates_offset()
                origin.pump()
                for e in (origin.execs_of(p.pid)[-1], origin.born_of(p.pid)):
                    if not e["coarse"]:                                    # justo cuando el núcleo lo movía
                        blank += 1
                        continue
                    self.assertLessEqual(before, e["coarse"])
                    self.assertLessEqual(e["coarse"], min(e["ktime"], changed))
        self.assertLess(blank, 5)

    def test_long_arguments_are_cut_and_it_says_so(self):
        p = subprocess.Popen(["/bin/true", "a" * 3000, "fin"])
        p.wait()
        origin.pump()
        e = origin.execs_of(p.pid)[-1]
        self.assertTrue(e["cut"])
        self.assertLessEqual(sum(len(a) + 1 for a in e["argv"]), origin.ARGS + 1)
        self.assertEqual(e["argv"][1][:50], "a" * 50)

    def test_a_script_is_told_with_its_interpreter(self):
        with tempfile.TemporaryDirectory(prefix="arx-origen-", dir="/var/tmp") as d:
            path = os.path.join(d, "guion")
            with open(path, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(path, 0o755)
            p = subprocess.Popen([path, "x"])
            p.wait()
            origin.pump()
            e = origin.execs_of(p.pid)[-1]
            self.assertTrue(e["script"])
            self.assertEqual((e["path"], e["argv"][1:]), ("/bin/sh", [path, "x"]))

    def test_who_ran_nothing_of_its_own_has_the_program_of_its_creator(self):
        p = subprocess.Popen(["/bin/sh", "-c", "( read x < /proc/self/stat; echo $x ); wait; exit 0"], stdout=subprocess.PIPE)
        pid = int(p.communicate()[0].split()[0])
        origin.pump()
        self.assertNotEqual(pid, p.pid)
        self.assertEqual(origin.execs_of(pid), [])
        born = origin.born_of(pid)
        self.assertIsNotNone(born)
        self.assertEqual(born["uid"], 0)
        self.assertEqual(origin.program_of(pid, born["start"], time.monotonic_ns()), os.path.realpath("/bin/sh"))

    def test_with_nobody_reading_the_lost_are_counted_and_nothing_waits(self):
        n = 6000
        # una copia de argumentos larga llena antes el anillo
        with origin._lock:
            t0 = time.monotonic()
            subprocess.run(["/bin/sh", "-c", f"i=0; while [ $i -lt {n} ]; do /bin/true {'z' * 400}; i=$((i+1)); done"], check=True,
                           timeout=300)
            took = time.monotonic() - t0
        origin.pump()
        lost = origin.lost()
        self.assertTrue(0 < lost < n, lost)
        self.assertEqual(origin.status()["lost"], lost)
        p = subprocess.Popen(["/bin/true", "sigue"])
        p.wait()
        origin.pump()
        self.assertEqual(origin.execs_of(p.pid)[-1]["argv"], ["/bin/true", "sigue"])
        self.assertLess(took, 240)


class WhoListens(Counted):
    def test_who_opened_it_and_who_holds_it(self):
        for fam, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with self.subTest(host=host), socket.socket(fam) as s:
                s.bind((host, 0))
                s.listen()
                inode = os.fstat(s.fileno()).st_ino
                origin.pump()
                by = bindtrace.LISTENS.opener(inode)
                self.assertEqual((by["pid"], by["uid"], by["family"]), (os.getpid(), 0, "ipv6" if ":" in host else "ipv4"))
                self.assertEqual(by["start"], authorwatch._birth(os.getpid()))
                self.assertEqual(bindtrace.LISTENS.on_port(port_of(s))["pid"], os.getpid())
                self.assertEqual(origin.owners([inode]), {inode: [{"pid": os.getpid(), "start": by["start"]}]})
        self.assertEqual(origin.owners([1]), {})

    def test_a_socket_that_went_to_another_process(self):
        code = ("import os,socket\ns=socket.create_server(('127.0.0.1',0))\nos.set_inheritable(s.fileno(),True)\n"
                "if os.fork(): os._exit(0)\n"
                "os.execvp('sh',['sh','-c','echo $$; read x; exit 0'])")
        p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        holder = int(p.stdout.readline())
        p.wait()
        origin.pump()
        rec = next(x for x in bindtrace.LISTENS.by_inode.values() if x["pid"] == p.pid)
        self.assertEqual([o["pid"] for o in origin.owners([rec["inode"]])[rec["inode"]]], [holder])
        p.stdin.close()

    def test_one_that_opens_and_closes_between_two_looks(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = port_of(s)
            time.sleep(0.1)
        origin.pump()
        gone = [g for g in bindtrace.LISTENS.closed() if g["port"] == port]
        self.assertEqual(len(gone), 1)
        self.assertEqual((gone[0]["pid"], gone[0]["addr"]), (os.getpid(), "127.0.0.1"))
        self.assertGreaterEqual(gone[0]["lasted_s"], 0.09)
        self.assertEqual(bindtrace.LISTENS.closed(), [])


class ClosedPorts(unittest.TestCase):
    """Cada forma de contarlos, en este núcleo; la que le toca y las de reserva."""

    def count(self):
        self.addCleanup(origin.stop)
        self.assertTrue(origin.start(("closed",)), origin.status())
        free = []
        for _ in range(3):
            with socket.create_server(("127.0.0.1", 0)) as s:
                free.append(port_of(s))
        for host in ("127.0.0.1", "::1"):
            for port in free:
                with self.assertRaises(OSError):
                    socket.create_connection((host, port), 2).close()
        with socket.create_server(("127.0.0.1", 0)) as s:                 # uno abierto no cuenta
            socket.create_connection(("127.0.0.1", port_of(s)), 2).close()
            opened = port_of(s)
        got = origin.closed_ports()
        for host in ("127.0.0.1", "::1"):
            self.assertLessEqual(set(free), got[host])
            self.assertNotIn(opened, got[host])
        self.assertEqual(origin.closed_ports(), {})                       # solo lo nuevo
        via = origin.status()["closed"]
        origin.stop_closed()
        self.assertFalse(origin.watching("closed"))
        return via

    @unittest.skipUnless(_ready(), "pide root y el BTF del núcleo")
    def test_the_one_of_this_kernel(self):
        self.assertIn(self.count(), ("tracepoint", "fentry", "kprobe"))

    @unittest.skipUnless(_ready(), "pide root y el BTF del núcleo")
    def test_with_a_kprobe(self):
        with mock.patch.object(origin, "_tp_args", lambda *a: 0), \
                mock.patch.object(origin, "_fentry_resets", side_effect=OSError("no")):
            self.assertEqual(self.count(), "kprobe")


class OpenConnections(unittest.TestCase):
    @unittest.skipUnless(_ready(), "pide root")
    def test_they_are_closed_and_it_is_checked(self):
        if not flowwatch.can_close():
            self.assertIs(flowwatch.can_close(), False)                   # este núcleo no sabe, y lo dice
            return
        with socket.create_server(("127.0.0.1", 0)) as s:
            pairs = []
            for _ in range(4):
                c = socket.create_connection(("127.0.0.1", port_of(s)), 2)
                pairs.append((c, s.accept()[0]))
            self.assertEqual(flowwatch.cut_peer("127.0.0.1", port_of(s)), (4, 0))
            self.assertEqual(flowwatch.cut_peer("127.0.0.1", port_of(s)), (0, 0))
            for c, a in pairs:
                with self.assertRaises(OSError):
                    a.send(b"x")
                    a.recv(1)
                    a.send(b"x")
                c.close()
                a.close()


@unittest.skipUnless(_ready(), "pide root")
class WhoWroteIt(Counted):
    parts = ("exec", "fork")

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory(prefix="arx-origen-", dir="/var/tmp")
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.file = os.path.join(d.name, "conf")
        self.tree = os.path.join(d.name, "tree")
        os.mkdir(self.tree)
        with open(self.file, "w", encoding="utf-8") as f:
            f.write("a\n")
        self.book = {}
        for p in (mock.patch.object(authorwatch, "_targets", lambda: (frozenset([self.file]), (self.tree,), [self.dir, self.tree])),
                  mock.patch.object(authorwatch, "auditd_leads", lambda: False),
                  mock.patch.object(sensors, "_writers_load", lambda: self.book),
                  mock.patch.object(sensors, "_writers_save", lambda: None)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(authorwatch.stop)
        if not authorwatch.start():
            self.assertLess(running(), (5, 9))
            self.skipTest("fanotify con el nombre del fichero: Linux 5.9")

    def sh(self, what):
        """Lo hace un nieto: lo que lanza Arx directamente es de Arx."""
        subprocess.run(["/bin/sh", "-c", f"( {what} ) & wait"], check=True, timeout=30)
        time.sleep(0.2)
        authorwatch.poll()

    def last(self, path):
        self.assertIn(path, self.book)
        return self.book[path][-1]

    def test_who_of_each_way_of_changing_a_file(self):
        cp, mv, rm, sed = (os.path.realpath(p) for p in ("/bin/cp", "/bin/mv", "/bin/rm", "/bin/sed"))
        for what, exe in ((f"echo x >> {self.file}; true", "/bin/sh"), (f"cp /etc/hostname {self.file}; true", cp),
                          (f"sed -i s/a/b/ {self.file}; true", sed),
                          (f"echo 1 > {self.dir}/otro; mv {self.dir}/otro {self.file}; true", mv), (f"rm {self.file}; true", rm)):
            with self.subTest(what=what):
                self.sh(what)
                w = self.last(self.file)
                self.assertEqual(os.path.realpath(w["exe"]), os.path.realpath(exe), w)
                self.assertEqual((w["uid"], w["via"]), ("0", "fanotify"))
        self.assertEqual(w["op"], "delete")
        self.assertIn(os.path.basename(rm), integrity.who(w))

    def test_who_without_the_clock_of_the_dates(self):
        """Los mismos programas como se cargan donde el núcleo no les da ese reloj."""
        origin.stop()
        with mock.patch.object(origin, "_with_dates", lambda load: load(None)):
            self.assertTrue(origin.start(self.parts), origin.status())
        for _ in range(10):
            self.sh(f"cp /etc/hostname {self.file}; true")
            w = self.last(self.file)
            self.assertEqual(w["exe"], os.path.realpath("/bin/cp"), w)
            self.assertIn(w.get("or_exe"), (None, os.path.realpath("/bin/sh")), w)
            self.assertEqual({e["coarse"] for e in origin.execs_of(int(w["pid"]))}, {0})

    def test_a_program_that_already_ended_has_the_name_of_its_file(self):
        """Lanzado por un enlace: se dice el fichero, como en /proc mientras vivía."""
        real, link = os.path.join(self.dir, "borra"), os.path.join(self.dir, "enlace")
        shutil.copy2("/bin/rm", real)
        os.symlink(real, link)
        self.sh(f"{link} {self.file}; true")
        w = self.last(self.file)
        self.assertEqual((w["exe"], w["op"]), (real, "delete"), w)

    def test_a_folder_that_is_new_and_one_nobody_asked_for(self):
        self.sh(f"mkdir -p {self.tree}/a/b; echo q > {self.tree}/a/b/f; echo no > {self.dir}/nada; true")
        self.sh(f"echo q >> {self.tree}/a/b/f; true")
        self.assertEqual(os.path.realpath(self.last(f"{self.tree}/a/b/f")["exe"]), os.path.realpath("/bin/sh"))
        self.assertNotIn(f"{self.dir}/nada", self.book)

    def test_what_arx_writes_is_not_told(self):
        with open(self.file, "a", encoding="utf-8") as f:
            f.write("propio\n")
        subprocess.run(["/bin/cp", "/etc/hostname", self.file], check=True)
        time.sleep(0.2)
        authorwatch.poll()
        self.assertEqual(self.book, {})

    def test_too_many_changes_are_counted_and_nothing_waits(self):
        """El núcleo guarda hasta su tope de avisos y dice que hubo más."""
        try:
            with open("/proc/sys/fs/fanotify/max_queued_events", encoding="ascii") as f:
                limit = int(f.read())
        except FileNotFoundError:
            limit = 16384                                                 # antes de Linux 5.13, fijo
        n = limit + 2000                                                  # lo de un mismo fichero va en un solo aviso
        code = (f"import os\nfor i in range({n}):\n os.close(os.open('{self.tree}/r%d' % i, os.O_CREAT | os.O_WRONLY))\n"
                f" os.chmod('{self.tree}/r%d' % i, 0o600)")
        with authorwatch._lock:                                           # el que lee, parado
            subprocess.run(["/bin/sh", "-c", f"( {sys.executable} -c \"{code}\" ) & wait"], check=True, timeout=120)
        for _ in range(20):
            authorwatch.poll()
        st = authorwatch.status()
        self.assertGreater(st["overflow"], 0, st)
        self.sh(f"echo x >> {self.file}; true")                           # y sigue
        self.assertEqual(self.last(self.file)["op"], "write")

    def test_no_descriptor_of_a_process_stays_open(self):
        for _ in range(5):
            self.sh(f"echo x >> {self.file}; true")
        held = []
        for fd in os.listdir("/proc/self/fd"):
            try:
                held.append(os.readlink(f"/proc/self/fd/{fd}"))
            except OSError:
                pass
        self.assertEqual([h for h in held if "pidfd" in h], [])


def running() -> tuple[int, int]:
    return tuple(int(n) for n in os.uname().release.split("-")[0].split(".")[:2])


if __name__ == "__main__":
    unittest.main()
