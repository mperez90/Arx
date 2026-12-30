"""0.1.2 · un contenedor legítimo arranca con Arx negando (--enforce), en ESTE núcleo.

runc y crun ejecutan una copia de sí mismos desde un fichero en memoria sellado cuando no pueden montar (sin root, o dentro
de un contenedor). El escudo la reconoce por su contenido: lo resume el núcleo (bpf_ima_file_hash, Linux 5.18) o la compara
el gate mientras la llamada se repite (sealedcopy). Aquí corre lo que hay: el camino de este núcleo y, además, el del gate en
todos. La CI lo hace como root en cada núcleo de la matriz (.github/workflows/kernels.yml), con la cuenta arxlimk."""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import json  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import statistics  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import kguard, kshield  # noqa: E402
from test_0112_lim_kernel_root import USER, _ready, loginuid  # noqa: E402

ENFORCED = kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS
STATS = "/proc/sys/kernel/bpf_stats_enabled"
USERNS = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
REFUSED = 101                                  # 100 + EPERM
TIMES = 5
# un runtime que se ejecuta desde su copia, como runc: con {change} y {seal}, lo que la prueba cambie de ella
RUNTIME = """
import fcntl, os, sys, time
data = bytearray(open(sys.executable, "rb").read())
{change}
fd = os.memfd_create("self", 2)
os.write(fd, data)
{seal}
t0 = time.monotonic()
pid = os.fork()
if pid == 0:
    try:
        os.execv("/proc/self/fd/%d" % fd, ["x", "-I", "-S", "-c", "print('dentro', flush=True)"])
    except OSError as e:
        os._exit(100 + e.errno)
_, st = os.waitpid(pid, 0)
print("segundos", time.monotonic() - t0, flush=True)
sys.exit(os.waitstatus_to_exitcode(st))
"""
SEAL = "fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)"            # F_ADD_SEALS: SHRINK, GROW, WRITE


def write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def read(path: str) -> str:
    with open(path, encoding="utf-8", newline="\n") as f:
        return f.read()


def service(*argv: str, uid: str | None = None) -> tuple[int, str, float]:
    """Como un servicio de systemd: sin sesión, igual que lo que lanza containerd. (salida, texto, segundos)"""
    t0 = time.monotonic()
    r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", *([f"--uid={uid}"] if uid else []), *argv],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr, time.monotonic() - t0


class Containers:
    """Un contenedor de verdad con cada runtime que hay: como root y sin él, y con Docker si está."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="arx-copia-", dir="/var/tmp")
        os.chmod(self.dir, 0o755)
        up, work = (os.path.join(self.dir, d) for d in ("up", "work"))
        self.root = os.path.join(self.dir, "rootfs")
        for d in (up, work, self.root):
            os.mkdir(d)
        subprocess.run(["mount", "-t", "overlay", "ov", "-o", f"lowerdir=/,upperdir={up},workdir={work}", self.root],
                       check=True)
        self.restrict = read(USERNS) if os.path.exists(USERNS) else None
        if self.restrict is not None:              # (Ubuntu: un espacio de nombres sin root, sin perfil de AppArmor)
            write(USERNS, "0")
        self.runtimes = [p for p in map(shutil.which, ("runc", "crun")) if p]
        self.n = 0
        self.cases = [(rt, uid) for rt in self.runtimes for uid in (None, USER)]
        for rt, uid in self.cases:
            self._bundle(rt, uid)
        if shutil.which("docker") and os.path.exists("/bin/busybox"):
            subprocess.run("tar -C / -c bin/busybox | docker import - arx-copia", shell=True, check=True,
                           capture_output=True, timeout=120)
            self.cases.append(("docker", None))

    def _where(self, rt: str, uid: str | None) -> str:
        return os.path.join(self.dir, f"{os.path.basename(rt)}-{uid or 'root'}")

    def _bundle(self, rt: str, uid: str | None) -> None:
        at = self._where(rt, uid)
        os.mkdir(at)
        shutil.chown(at, uid or "root")
        os.symlink(self.root, os.path.join(at, "rootfs"))
        cmd = ["runuser", "-u", uid, "--", rt, "spec", "--rootless"] if uid else [rt, "spec"]
        subprocess.run(cmd, cwd=at, check=True, capture_output=True, timeout=60)
        path = os.path.join(at, "config.json")
        spec = json.loads(read(path))
        spec["process"].update(terminal=False, args=["/bin/sh", "-c", "echo dentro"], cwd="/")
        spec["root"] = {"path": self.root, "readonly": True}
        write(path, json.dumps(spec))

    def run(self, rt: str, uid: str | None) -> tuple[int, str, float]:
        self.n += 1
        name = f"arx-copia-{os.getpid()}-{self.n}"
        if rt == "docker":
            return service("docker", "run", "--rm", "--network=none", "--name", name, "arx-copia", "/bin/busybox", "echo", "dentro")
        at = self._where(rt, uid)
        extra = ["--cgroup-manager=disabled"] if uid and rt.endswith("crun") else []
        return service(rt, "--root", os.path.join(at, "state"), *extra, "run", "--bundle", at, name, uid=uid)

    def close(self) -> None:
        if self.restrict is not None:
            write(USERNS, self.restrict)
        subprocess.run(["umount", "-l", self.root], check=False)
        shutil.rmtree(self.dir, True)
        if ("docker", None) in self.cases:
            subprocess.run(["docker", "rmi", "-f", "arx-copia"], check=False, capture_output=True, timeout=60)


@unittest.skipUnless(_ready(), f"root en Linux con bpf en lsm=, BTF, una sesión con loginuid y la cuenta {USER}")
class AsThisKernelDoes(unittest.TestCase):
    """Como lo carga Arx en este núcleo."""

    @classmethod
    def loading(cls):
        return contextlib.nullcontext()

    @classmethod
    def setUpClass(cls):
        cls.closing = contextlib.ExitStack()
        try:
            cls._start()
        except BaseException:
            cls.closing.close()
            raise

    @classmethod
    def _start(cls):
        cls.box = Containers()
        cls.closing.callback(cls.box.close)
        cls.before = {case: [cls.box.run(*case) for _ in range(TIMES)] for case in cls.box.cases}       # sin Arx
        cls.runtime = next(p for p in ("/usr/local/sbin/crun", "/usr/local/sbin/youki", "/usr/local/sbin/runsc")
                           if not os.path.exists(p))
        shutil.copy(os.path.realpath(sys.executable), cls.runtime)
        cls.closing.callback(os.unlink, cls.runtime)
        os.chmod(cls.runtime, 0o755)
        lin = cls.closing.enter_context(contextlib.closing(kshield.Lineage()))
        with cls.loading():
            cls.kc = cls.closing.enter_context(contextlib.closing(kguard.KernelCover(lineage=lin)))
        cls.kc.set_mounted(kguard.mounted_devs())
        with mock.patch.object(kshield, "verified_files", side_effect=frozenset):      # este, como si fuera de un paquete
            cls.kc.shield.refresh()
        cls.kc.maps.set_accounts({0: 1}, {loginuid()})
        cls.kc.set_policy(ENFORCED)
        cls.hashed = getattr(cls.kc, "sleepable", {}).get("memexec", False)
        stats = read(STATS)
        write(STATS, "1")
        cls.closing.callback(write, STATS, stats)

    @classmethod
    def tearDownClass(cls):
        cls.closing.close()

    def setUp(self):
        self.kc.drain()
        self.asked = self.kc.copies.asked

    def refused(self) -> list[tuple]:
        time.sleep(0.3)
        return [(e["hook"], e["class"], e["comm"]) for e in self.kc.drain() if e["denied"]]

    def copy(self, change: str = "", seal: str = SEAL, how=None) -> tuple[int, str, float]:
        """El runtime de la prueba ejecuta su copia: (salida, texto, segundos desde que la ejecuta)."""
        rc, out, _s = (how or service)(self.runtime, "-c", RUNTIME.format(change=change, seal=seal))
        took = [ln.split()[1] for ln in out.splitlines() if ln.startswith("segundos ")]
        return rc, out, float(took[0]) if took else -1.0

    def times_run(self) -> int:
        """Las veces que ha corrido memexec (con kernel.bpf_stats_enabled)."""
        fd = next(fd for name, fd, *_ in self.kc.links if name == "memexec")
        return next(int(ln.split()[1]) for ln in read(f"/proc/self/fdinfo/{fd}").splitlines() if ln.startswith("run_cnt"))

    @staticmethod
    def session(*argv):
        """Desde la sesión de la prueba, de una cuenta que aquí no administra."""
        t0 = time.monotonic()
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout + r.stderr, time.monotonic() - t0

    def say(self, what: str) -> None:
        print(f"núcleo {platform.release()} · {'lo resume el núcleo' if self.hashed else 'lo compara el gate'}: {what}",
              file=sys.stderr)

    def test_its_own_copy_runs(self):
        for how in (service, self.session):
            n = self.times_run()
            rc, out, took = self.copy(how=how)
            n = self.times_run() - n
            self.assertEqual((rc, "dentro" in out, self.refused()), (0, True, []), out)
            self.say(f"copia sellada de {os.path.getsize(self.runtime) >> 20} MB, {how.__name__}: {took * 1000:.0f} ms, "
                     f"memexec corrió {n} veces")
            self.assertLess(took, 2)
        self.assertEqual(self.kc.copies.asked - self.asked, 0 if self.hashed else 2)

    def test_any_other_does_not(self):
        for what in ({"change": "data[-1] ^= 1"}, {"change": "data += b'x'"}, {"seal": ""},
                     {"seal": SEAL.replace(" | 0x8", "")}):
            rc, out, _took = self.copy(**what)
            self.assertEqual((rc, "dentro" in out), (REFUSED, False), (what, out))
            self.assertIn(("memexec", "service"), [x[:2] for x in self.refused()], what)

    def test_nobody_answers(self):
        """Se espera dos segundos como mucho, y ninguno si quien contesta no late: después, la política."""
        if self.hashed:
            self.assertEqual(self.copy()[0], 0)               # aquí nadie pregunta: no depende del gate
            return
        copies = self.kc.copies
        copies.answer = lambda: copies.questions() and None
        self.addCleanup(lambda: (time.sleep(1), self.assertEqual(self.copy()[0], 0)))      # y al volver, arranca
        self.addCleanup(copies.__dict__.pop, "answer", None)
        rc, out, took = self.copy()
        self.say(f"sin respuesta: negado a los {took:.2f} s")
        self.assertEqual((rc, "dentro" in out), (REFUSED, False), out)
        self.assertTrue(1.5 <= took <= 3, took)
        copies.beat = lambda: None
        self.addCleanup(copies.__dict__.pop, "beat", None)
        time.sleep(kshield.COPY_WAIT_NS / 1e9 + 0.5)
        rc, out, took = self.copy()
        self.say(f"sin latido: negado a los {took * 1000:.0f} ms")
        self.assertEqual((rc, "dentro" in out), (REFUSED, False), out)
        self.assertLess(took, 1)

    def test_a_stop_someone_else_sends_holds(self):
        """La llamada se repite con una parada que se retira; la que manda otro mientras tanto se queda, hasta que él la retire."""
        if self.hashed:
            self.skipTest("aquí no se espera a nadie")
        copies, held = self.kc.copies, []
        copies.answer = lambda: held.extend(copies.questions())
        self.addCleanup(copies.__dict__.pop, "answer", None)
        run = subprocess.Popen([self.runtime, "-c", RUNTIME.format(change="", seal=SEAL)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(run.communicate)
        self.addCleanup(run.kill)
        end = time.monotonic() + 5
        while not held and time.monotonic() < end:
            time.sleep(0.005)
        pid, ino, rest = held[0]
        self.addCleanup(lambda: os.path.exists(f"/proc/{pid}") and os.kill(pid, signal.SIGKILL))
        self.assertNotIn(self.state(pid), "Tt")
        for _ in range(5):              # la que llega justo mientras el programa retira la suya se va con ella: se vuelve a mandar
            os.kill(pid, signal.SIGSTOP)
            time.sleep(0.05)
            if self.state(pid) == "T":
                break
        seen = set()
        for _ in range(100):
            seen.add(self.state(pid))
            time.sleep(0.005)
        self.assertEqual(seen, {"T"})
        self.assertTrue(copies.judge([pid, rest & 0xFFFFFFFF], ino, rest >> 32))
        time.sleep(0.1)
        self.assertEqual((self.state(pid), run.poll()), ("T", None))       # contestada, y sigue parado
        os.kill(pid, signal.SIGCONT)
        out = run.communicate(timeout=10)[0]
        self.assertEqual((run.returncode, "dentro" in out), (0, True), out)
        self.say("parado por otro mientras esperaba: siguió parado, y al retirarlo arrancó")

    @staticmethod
    def state(pid: int) -> str:
        return read(f"/proc/{pid}/stat").rpartition(")")[2].split()[0]

    def test_a_container_starts(self):
        self.assertTrue(self.box.runtimes, "ni runc ni crun: la CI los instala (scripts/ci-root-vm.sh)")
        for rt, uid in self.box.cases:
            with self.subTest(runtime=rt, uid=uid or "root"):
                before = self.before[rt, uid]
                self.assertEqual({(rc, "dentro" in out) for rc, out, _s in before}, {(0, True)}, before[0][1])
                asked = self.kc.copies.asked
                got = [self.box.run(rt, uid) for _ in range(TIMES)]
                self.assertEqual({(rc, "dentro" in out) for rc, out, _s in got}, {(0, True)}, (got[0][1], self.refused()))
                self.assertEqual(self.refused(), [])
                asked = self.kc.copies.asked - asked
                was, now = (statistics.median(s for *_x, s in runs) * 1000 for runs in (before, got))
                self.say(f"{os.path.basename(rt)} {uid or 'root'}: {was:.0f} ms sin Arx, {now:.0f} ms con él; "
                         f"{asked} preguntas en {TIMES} contenedores")
                if rt.endswith("/runc") and uid and not self.hashed:
                    self.assertEqual(asked, TIMES)            # sin root, runc siempre ejecuta su copia


class AskingTheGate(AsThisKernelDoes):
    """Y con lo que hace un núcleo que no resume ficheros, en cualquiera."""

    @classmethod
    def loading(cls):
        return mock.patch.object(kshield, "SLEEPABLE", ())

    @classmethod
    def _start(cls):
        super()._start()
        assert not cls.hashed


if __name__ == "__main__":
    unittest.main()
