"""0.1.2 · núcleos: lo que Arx le pide al núcleo mientras trabaja contesta igual en ESTE núcleo.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml), y en la Debian 13
del trabajo root:
  · los avisos del conector de procesos en el exec de un programa set-uid: su orden y cuánto pasa entre ellos, con la
    máquina quieta, con los procesadores ocupados y con el disco ocupado y la caché vacía; y que privwatch, con ellos, sabe
    por qué es root ese proceso;
  · el contenido de un programa en la memoria y en su disco, en cada sistema de ficheros del que arrancan estas
    distribuciones, y lo que hace el gate con él;
  · los descriptores que se cogen a otro proceso, también cuando lo que hay en ellos lo sirve un programa que no contesta;
  · el cgroup de la sesión, con cgroup2 solo o con el árbol híbrido.
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import mmap  # noqa: E402
import platform  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402
import statistics  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src")
sys.path[:0] = [SRC, HERE]

from arx.modules import execfanwatch, fanfd, gate, peerid, privcontent, privgate, privwatch, statsig  # noqa: E402

USER = "arxlimk"
READY = "import time; print('ya', flush=True); time.sleep(60)"
PAGE = 4096
MKFS = {"ext4": (64, ["mkfs.ext4", "-q", "-F"], "loop"), "xfs": (320, ["mkfs.xfs", "-q", "-f"], "loop"),
        "btrfs": (256, ["mkfs.btrfs", "-q", "-f"], "loop,nodatasum")}


def _ready() -> bool:
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or not os.path.exists("/dev/fuse"):
        return False
    try:
        pwd.getpwnam(USER)
    except KeyError:
        return False
    return True


def said(text: str) -> None:
    print(f"núcleo {platform.release()}: {text}", file=sys.stderr, flush=True)


def as_user(argv, **kw):
    who = pwd.getpwnam(USER)
    return subprocess.Popen(argv, user=who.pw_uid, group=who.pw_gid, extra_groups=[], cwd="/", **kw)


def sh(*argv):
    r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise AssertionError(f"{' '.join(argv)}: {r.returncode} {r.stderr[-600:]}")
    return r.stdout


def ended(p):
    if p.poll() is None:
        p.kill()
    p.wait(60)


@unittest.skipUnless(_ready(), "root en Linux, FUSE y la cuenta de pruebas")
class TheNoticesOfAnExec(unittest.TestCase):
    """El cambio de credenciales de un set-uid y el fin de su exec son dos avisos seguidos de ese proceso."""

    def setUp(self):
        self.uid = pwd.getpwnam(USER).pw_uid

    def program(self, source, mode):
        path = f"/usr/local/bin/arx-uso-{os.path.basename(source)}-{mode:o}"
        shutil.copy(source, path)
        self.addCleanup(os.unlink, path)
        os.chown(path, 0, 0)
        os.chmod(path, mode)
        return path

    def notices(self, sock, path):
        """Lo que dice el conector de un proceso que ejecuta ese programa, desde que nace hasta que termina."""
        p = as_user([path, "passwd", "root"], stdout=subprocess.DEVNULL)
        self.assertEqual(p.wait(120), 0)
        out, end = [], time.monotonic() + 60
        while time.monotonic() < end:
            for what, a, b, c, d, ts in privwatch.parse(sock.recv(1 << 16)):
                if b == p.pid and what != privwatch.PROC_EVENT_FORK:
                    out.append((what, a, c, d, ts))
                    if what == privwatch.PROC_EVENT_EXIT:
                        return p.pid, out
        self.fail("no llegó el aviso de que terminó")

    def gaps(self, runs, before=lambda: None):
        """Los milisegundos entre el aviso del uid y el del exec, en cada ejecución; y que entre los dos no hay otra cosa."""
        out = []
        with contextlib.closing(privwatch._subscribe()) as sock:
            sock.settimeout(30)
            for mode, between in ((0o4755, []), (0o6755, [privwatch.PROC_EVENT_GID])):
                path = self.program(shutil.which("getent"), mode)
                for _ in range(runs):
                    before()
                    pid, got = self.notices(sock, path)
                    (up,) = [i for i, (what, _a, real, eff, _ts) in enumerate(got)
                             if what == privwatch.PROC_EVENT_UID and (real, eff) == (self.uid, 0)]
                    done = next(i for i in range(up, len(got)) if got[i][0] == privwatch.PROC_EVENT_EXEC)
                    self.assertEqual([x[0] for x in got[up + 1:done]], between, got)
                    self.assertEqual({x[1] for x in got[up:done + 1]}, {pid}, "el hilo que lidera")
                    self.assertTrue(privwatch._exec_shape((self.uid, 0), got[up][1], pid, None))
                    out.append((got[done][4] - got[up][4]) / 1e6)
                self.doCleanups()
        return out

    def test_the_order_and_what_goes_by_between_them(self):
        res = {"quieto": self.gaps(20)}
        hogs = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(4 * (os.cpu_count() or 1))]
        try:
            res["procesadores ocupados"] = self.gaps(20)
        finally:
            for p in hogs:
                ended(p)
        big = tempfile.mkdtemp(dir="/var/tmp")

        def cold():
            with open("/proc/sys/vm/drop_caches", "w", encoding="ascii") as f:
                f.write("3")
        disk = subprocess.Popen(["sh", "-c", f"while :; do dd if=/dev/zero of={big}/x bs=1M count=256 conv=fsync 2>/dev/null; done"],
                                start_new_session=True)
        try:
            res["disco ocupado y caché vacía"] = self.gaps(8, cold)
        finally:
            os.killpg(disk.pid, signal.SIGKILL)
            disk.wait(60)
            shutil.rmtree(big, True)
        for how, ms in res.items():
            said(f"del cambio de uid al fin del exec, {how}: {statistics.median(ms):.2f} ms, y como mucho {max(ms):.2f} ({len(ms)})")

    def test_privwatch_knows_why_it_is_root(self):
        path = self.program(os.path.realpath(sys.executable), 0o4755)
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.start()
        privwatch.set_known(suid=[path])
        privwatch.set_admins({0}, nonadmins={self.uid})
        sock, stop = privwatch._subscribe(), threading.Event()
        self.addCleanup(sock.close)
        t = threading.Thread(target=privwatch._read_loop, args=(sock, False, stop.is_set), daemon=True)
        t.start()
        self.addCleanup(t.join, 30)
        self.addCleanup(subprocess.run, ["/bin/sh", "-c", ":"])      # un aviso, para que mire si tiene que parar
        self.addCleanup(stop.set)
        for _ in range(10):
            p = as_user([path, "-I", "-S", "-c", "import time; print('ya', flush=True); time.sleep(60)"], stdout=subprocess.PIPE)
            try:
                self.assertEqual(p.stdout.readline(), b"ya\n")
                why, end = None, time.monotonic() + 20
                while why is None and time.monotonic() < end:
                    time.sleep(0.05)
                    why = privwatch.justification(p.pid)
                self.assertIsNotNone(why)
                self.assertEqual((why["why"], why["exe"], why["uid"], why["pid"]), ("learned", path, self.uid, p.pid))
                self.assertNotIn(p.pid, privwatch._await)
                self.assertEqual([f for f in privwatch.take() if (f.get("target") or {}).get("pid") == p.pid], [])
            finally:
                ended(p)
                p.stdout.close()

    def test_read_late_it_is_the_same_reason(self):
        """Varios exec seguidos en un mismo proceso, y el lector siempre por detrás: `sh -c "exec sudo …"`, un programa
        que pone la orden en su lugar, como doas, y uno que pone a otro que también los da, como `doas su -`."""
        gives = self.program(os.path.realpath(sys.executable), 0o4755)
        places = self.program(shutil.which("ionice"), 0o4755)      # `env` puede no correr con otro nombre
        root_and_then = (f"import os; os.setresuid(0, 0, 0); os.execv('{places}', ['{places}', '-c', '3', "
                         f"'{sys.executable}', '-I', '-S', '-c', bytes.fromhex('{READY.encode().hex()}').decode()])")
        chains = {"uno detrás de otro": (gives, f'exec {gives} -I -S -c "{READY}"'),
                  "la orden en su lugar": (places, f'exec {places} -c 3 {sys.executable} -I -S -c "{READY}"'),
                  "otro que los da en su lugar": (gives, f'exec {gives} -I -S -c "{root_and_then}"')}
        self.behind(chains, (0.0, 0.004, 0.02, 0.1), gives, places)

    def test_read_late_without_knowing_what_was_opened(self):
        """Sin los avisos de fanotify: se dice, y no se para a nadie."""
        places = self.program(shutil.which("ionice"), 0o4755)
        chains = {"la orden en su lugar": (places, f'exec {places} -c 3 {sys.executable} -I -S -c "{READY}"')}
        self.behind(chains, (0.02, 0.1), places, fan=False)

    def behind(self, chains, lates, *known, fan=True):
        for late in lates:
            privwatch.reset()
            privcontent.reset()
            if fan:
                self.assertIn(execfanwatch.start("/"), ("full", "partial"))
            privwatch.start()
            privwatch.set_known(suid=known)
            privwatch.set_admins({0}, nonadmins={self.uid})
            stop = threading.Event()
            with contextlib.closing(privwatch._subscribe()) as sock:
                class Behind:
                    """El mismo conector, que no entrega nada hasta que tiene esos segundos."""
                    def recv(self, size):
                        data = sock.recv(size)
                        for *_what, ts in privwatch.parse(data)[-1:]:
                            time.sleep(max(0.0, ts / 1e9 + late - time.monotonic()))
                        return data

                    def __getattr__(self, name):
                        return getattr(sock, name)
                t = threading.Thread(target=privwatch._read_loop, args=(Behind(), False, stop.is_set), daemon=True)
                t.start()
                try:
                    for how, (path, order) in chains.items():
                        for _ in range(6):
                            with self.subTest(how, late=late):
                                self.one_of(path, order, fan)
                finally:
                    stop.set()
                    subprocess.run(["/bin/sh", "-c", ":"])
                    t.join(30)
                    execfanwatch.stop()
                    privwatch.reset()
                    privcontent.reset()

    def one_of(self, path, order, fan):
        p = as_user(["/bin/sh", "-c", order], stdout=subprocess.PIPE)
        try:
            self.assertEqual(p.stdout.readline(), b"ya\n")
            why, end = None, time.monotonic() + 20
            while why is None and time.monotonic() < end:
                time.sleep(0.02)
                why = privwatch.justification(p.pid)
            self.assertIsNotNone(why)
            time.sleep(0 if fan else 0.05)              # la razón se apunta antes que el hallazgo
            found = [f for f in privwatch.take() if (f.get("target") or {}).get("pid") == p.pid]
            if fan:
                self.assertEqual((why["why"], why["exe"], why["uid"], found), ("learned", path, self.uid, []))
            else:
                self.assertEqual((why["why"], why["uid"]), ("unseen", self.uid))
                self.assertEqual([(f["sev"], f["target"]["via"], f["target"]["stopped"]) for f in found],
                                 [("high", "unseen", False)])
        finally:
            ended(p)
            p.stdout.close()

    def test_what_is_mounted_is_watched_at_once(self):
        top = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, top, True)
        self.assertIn(execfanwatch.start("/"), ("full", "partial"))
        self.addCleanup(execfanwatch.stop)
        self.assertFalse(execfanwatch.missed(time.monotonic(), privwatch.SYSTEM_DIRS))
        for _ in range(2):
            subprocess.run(["mount", "-t", "tmpfs", "arx-uso", top], check=True)
            try:
                before, end = time.monotonic(), time.monotonic() + 10
                while execfanwatch.missed(time.monotonic(), (top + "/",)) and time.monotonic() < end:
                    time.sleep(0.02)
                self.assertFalse(execfanwatch.missed(time.monotonic(), (top + "/",)))
                self.assertTrue(execfanwatch.missed(before - 1, (top + "/",)))
            finally:
                subprocess.run(["umount", top], check=True)

    def test_the_cgroup_of_this_session(self):
        """De ahí sale quién administra: con cgroup2 solo y con el árbol híbrido, la de una sesión es la misma."""
        self.assertRegex(privwatch._cgroup(os.getpid()), privwatch._SESSION_SCOPE)
        self.assertFalse(privwatch._in_container(os.getpid(), "/proc"))


@unittest.skipUnless(_ready(), "root en Linux, FUSE y la cuenta de pruebas")
class AProgramInMemoryAndOnItsDisk(unittest.TestCase):
    """Un programa cuyo disco cambia por debajo del sistema de ficheros: lo que hay en la caché es lo de antes."""

    def disk(self, kind):
        tmp = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o755)
        self.image, self.top = f"{tmp}/disco", f"{tmp}/montado"
        size, mkfs, opts = MKFS[kind]
        os.mkdir(self.top)
        with open(self.image, "wb") as f:
            f.truncate(size << 20)
        sh(*mkfs, self.image)
        sh("mount", "-o", opts, self.image, self.top)
        self.addCleanup(sh, "umount", self.top)

    def program(self):
        """Un set-uid de root que acaba en una página que no está en ningún otro sitio de su disco."""
        path, self.old, self.new = f"{self.top}/prog", os.urandom(PAGE), os.urandom(PAGE)
        with open(shutil.which("getent"), "rb") as f:
            body = f.read()
        self.body = body + b"\0" * (-len(body) % PAGE)
        with open(path, "wb") as f:
            f.write(self.body + self.old)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path, 0o4755)
        sh("sync")
        with open(self.image, "rb") as f, mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) as m:
            self.at = m.find(self.old)
            self.assertGreater(self.at, 0)
            self.assertEqual(m.find(self.old, self.at + 1), -1)
        return path

    def on_disk(self, page):
        fd = os.open(self.image, os.O_WRONLY)
        try:
            self.assertEqual(os.pwrite(fd, page, self.at), PAGE)
            os.fsync(fd)
        finally:
            os.close(fd)

    def sha(self, page):
        return hashlib.sha256(self.body + page).hexdigest()

    @contextlib.contextmanager
    def in_use(self, path):
        """Alguien tiene cargada esa página: no sale de la caché."""
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) as m:
            self.assertEqual(len(m[-PAGE:]), PAGE)
            yield

    def kinds(self):
        """Los que se pueden hacer aquí, y siempre ext4 y el de la raíz de esta máquina."""
        root = sh("stat", "-f", "-c", "%T", "/").strip().replace("ext2/ext3", "ext4")
        must = {"ext4", root} & set(MKFS)
        got = [k for k, (_mb, argv, _o) in MKFS.items() if shutil.which(argv[0])]
        self.assertLessEqual(must, set(got))
        return got, must

    def each(self, check):
        got, must = self.kinds()
        ran = []
        for kind in got:
            with self.subTest(kind):
                try:
                    self.disk(kind)
                except AssertionError:
                    if kind in must:
                        raise
                    continue                       # este núcleo no trae ese sistema de ficheros
                check(kind, self.program())
                ran.append(kind)
            self.doCleanups()
        said(f"{self._testMethodName}: {', '.join(ran)}")

    def test_what_each_one_says(self):
        self.each(self.what_it_says)

    def what_it_says(self, kind, path):
        def on(page):
            """Lo que dice el disco: sin poder leerlo sin la caché (btrfs), nada; nunca lo de la caché."""
            return (self.sha(page), None) if kind == "btrfs" else (self.sha(page),)
        fd = os.open(path, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            self.assertEqual(privcontent.digest(fd)["sha256"], self.sha(self.old))
            self.assertIn(privcontent.disk_digest(fd, st.st_size), on(self.old))
            self.on_disk(self.new)
            self.assertEqual(privcontent.digest(fd)["sha256"], self.sha(self.old), "en la caché, el de antes")
            self.assertIn(privcontent.disk_digest(fd, st.st_size), on(self.new))
            with self.in_use(path):
                self.assertFalse(privcontent.evict(fd, st.st_size))
                self.assertEqual(privcontent.compare(fd, st, self.sha(self.new)), ("memory", self.sha(self.old)))
            self.assertEqual(privcontent.compare(fd, st, self.sha(self.new)), ("clean", self.sha(self.old)))
            self.assertEqual(privcontent.compare(fd, st, self.sha(self.new)), ("ok", self.sha(self.new)))
        finally:
            os.close(fd)

    def runs(self, path, root=False):
        """¿Lo dejó correr el gate?"""
        argv = [path, "passwd", "root"]
        try:
            p = subprocess.Popen(argv, stdout=subprocess.DEVNULL) if root else as_user(argv, stdout=subprocess.DEVNULL)
        except PermissionError:
            return False
        self.assertEqual(p.wait(60), 0)
        return True

    def test_the_gate_lets_run_what_was_checked(self):
        self.each(self.what_the_gate_does)

    def what_the_gate_does(self, _kind, path):
        # como el gate en marcha: lo que lanza el proceso que da los permisos no espera al suyo con el GIL cogido
        for name in ("_USE_POSIX_SPAWN", "_USE_VFORK"):      # el segundo no está en todas las versiones (3.14)
            if hasattr(subprocess, name):
                self.addCleanup(setattr, subprocess, name, getattr(subprocess, name))
            else:
                self.addCleanup(vars(subprocess).pop, name, None)
        gate._no_gil_holding_spawn()
        # aquí se mira el contenido, no lo que tarda el disco
        m = mock.patch.object(privgate, "DEADLINE_S", 60.0)
        m.start()
        self.addCleanup(m.stop)
        time.sleep(2.2)                                      # su firma ya distingue esta versión de otra (statsig)
        with mock.patch.object(gate, "_state_path", lambda: os.path.join(os.path.dirname(self.image), "gate.json")):
            g = gate.Gate({}, mode="prevent")
        g.fd = g.libc.fanotify_init(gate.FAN_CLASS_CONTENT | gate.FAN_CLOEXEC | gate.FAN_NONBLOCK, os.O_RDONLY)
        self.assertGreaterEqual(g.fd, 0)
        g.keeper = types.SimpleNamespace(privileged={path: (statsig.stamp(os.stat(path)), self.sha(self.new))})
        stop, late = threading.Event(), threading.Timer(90, fanfd.retire, (g.fd,))      # nadie se queda esperando

        def loop():
            while not stop.is_set():
                g.loop_once()
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        late.daemon = True
        late.start()
        try:
            self.on_disk(self.new)
            self.assertEqual(g.mark_privileged(), 1, g.failed)
            with self.in_use(path):
                self.assertEqual([self.runs(path), self.runs(path, root=True)], [False, False])
            self.assertEqual([self.runs(path), self.runs(path, root=True), self.runs(path)], [True] * 3)
            rows = [r for r in g.queue if r.get("action") == "content_changed"]
            self.assertEqual([(r["clean"], r["denied"]) for r in rows], [(False, 1), (False, 1), (True, 0)])
            self.assertEqual({(r["path"], r["sha256"], r["expected"]) for r in rows},
                             {(path, self.sha(self.old), self.sha(self.new))})
            self.assertEqual((g.privcheck.counts["checked"], g.privcheck.counts["load"]), (5, 0))
        finally:
            stop.set()
            late.cancel()
            fanfd.retire(g.fd)
            t.join(30)
            if g.privcheck is not None:
                g.privcheck.close()
            fanfd.release(g.fd)


# Un sistema de ficheros con un fichero, «f», servido por este programa: contesta a todo menos al aviso de que alguien
# cerró un descriptor.
SERVED = r"""
import ctypes, os, struct, sys
fd = os.open("/dev/fuse", os.O_RDWR)
opts = f"fd={fd},rootmode=40000,user_id=0,group_id=0".encode()
if ctypes.CDLL(None, use_errno=True).mount(b"arx-uso", os.fsencode(sys.argv[1]), b"fuse", 0, opts):
    sys.exit(f"mount: {ctypes.get_errno()}")
def attr(n):
    return struct.pack("<6Q10I", n, 1, 1, 0, 0, 0, 0, 0, 0, 0o40755 if n == 1 else 0o100644, 1, 0, 0, 0, 4096, 0)
print("ya", flush=True)
while True:
    try:
        req = os.read(fd, 1 << 20)
    except OSError:
        break
    size, op, uniq, node = struct.unpack_from("<IIQQ", req)
    body, err = b"", 0
    if op in (2, 25, 36, 42):       # FORGET, FLUSH, INTERRUPT, BATCH_FORGET
        continue
    if op == 26:                    # INIT
        body = struct.pack("<4I2H2I2H8I", 7, 31, 0, 0, 12, 9, 65536, 1, 16, 0, *([0] * 8))
    elif op == 1:                   # LOOKUP
        body = struct.pack("<4Q2I", 2, 1, 60, 60, 0, 0) + attr(2)
    elif op == 3:                   # GETATTR
        body = struct.pack("<QII", 60, 0, 0) + attr(node)
    elif op in (14, 27):            # OPEN, OPENDIR
        body = struct.pack("<QII", 1, 0, 0)
    elif op not in (18, 29):        # RELEASE, RELEASEDIR
        err = 38
    os.write(fd, struct.pack("<IiQ", 16 + len(body), -err, uniq) + body)
"""
# Tiene un socket en el 51 y ese fichero en el 50.
HOLDS = r"""
import os, socket, sys, time
a, b = socket.socketpair()
os.dup2(os.open(sys.argv[1], os.O_RDWR), 50)
os.dup2(a.fileno(), 51)
print("ya", flush=True)
time.sleep(600)
"""
# Coge los dos al proceso que se le dice, y sigue.
TAKES = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
from arx.modules import peerid
pid = int(sys.argv[2])
fd = os.pidfd_open(pid)
with peerid._Taker(fd, (pid, "1")) as take:
    os.close(take(51))
    assert take(50) is None
assert peerid._stuck
print("ya", flush=True)
time.sleep(600)
"""


@unittest.skipUnless(_ready(), "root en Linux, FUSE y la cuenta de pruebas")
class WhatIsTakenFromAnotherProcess(unittest.TestCase):
    """Lo que hay en el descriptor de otro proceso lo elige él. Si cerrarlo es una petición a un programa que no contesta,
    espera un hilo aparte: ni quien preguntaba, ni lo demás que tiene abierto."""

    def script(self, code, *args, **kw):
        p = subprocess.Popen([sys.executable, "-c", code, *args], stdout=subprocess.PIPE, **kw)
        self.addCleanup(p.stdout.close)
        self.addCleanup(ended, p)
        self.assertEqual(p.stdout.readline(), b"ya\n")
        return p

    def setUp(self):
        self.top = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(os.rmdir, self.top)
        self.addCleanup(subprocess.run, ["umount", "-l", self.top], stderr=subprocess.DEVNULL)
        self.server = subprocess.Popen([sys.executable, "-c", SERVED, self.top], stdout=subprocess.PIPE)
        self.addCleanup(self.server.stdout.close)
        self.addCleanup(ended, self.server)
        self.assertEqual(self.server.stdout.readline(), b"ya\n")
        self.holder = self.script(HOLDS, f"{self.top}/f")
        # primero el que sirve: al terminar, los que esperan vuelven. Y nadie espera más que esto
        self.addCleanup(ended, self.server)
        late = threading.Timer(120, self.server.kill)
        late.daemon = True
        late.start()
        self.addCleanup(late.cancel)

    def test_only_a_thread_apart_waits(self):
        pidfd = os.pidfd_open(self.holder.pid)
        self.addCleanup(os.close, pidfd)
        who = (self.holder.pid, peerid._born(self.holder.pid))
        with mock.patch.dict(peerid._stuck, clear=True):
            for n in range(peerid.STUCK_EACH):
                self.assertFalse(peerid._hands_off(who), n)
                began = time.monotonic()
                with peerid._Taker(pidfd, who) as take:
                    d = take(51)
                    self.assertTrue(peerid._is_socket(d))
                    os.close(d)
                    self.assertIsNone(take(50))
                    with self.assertRaises(peerid._NotTaken):
                        take(51)
                took = time.monotonic() - began
                self.assertLess(took, 20)
            said(f"un descriptor de un FUSE que no contesta: {took * 1000:.0f} ms, y lo espera un hilo aparte")
            self.assertTrue(peerid._hands_off(who))
            self.assertEqual(peerid.unlike(time.monotonic() + peerid.TOLD_S), [who])
            here = []
            for fd in os.listdir("/proc/self/fd"):
                with contextlib.suppress(OSError):
                    here.append(os.readlink(f"/proc/self/fd/{fd}"))
            self.assertEqual([x for x in here if x.startswith(self.top)], [])
            threads = [t.thread for t in peerid._stuck[who]]
            ended(self.server)
            for t in threads:
                t.join(30)
            self.assertFalse(peerid._hands_off(who))
            self.assertEqual(peerid._stuck, {})

    def test_if_the_process_ends_the_rest_of_what_it_had_open_is_let_go(self):
        r, w = os.pipe()
        try:
            p = self.script(TAKES, SRC, str(self.holder.pid), pass_fds=[w])
        finally:
            os.close(w)
        self.addCleanup(os.close, r)
        self.addCleanup(self.server.kill)                    # antes que a esperar por él
        p.kill()
        os.set_blocking(r, False)
        end = time.monotonic() + 30
        while (got := self.read(r)) is None and time.monotonic() < end:
            time.sleep(0.01)
        self.assertEqual(got, b"", "su tabla se cerró entera")
        self.assertIsNone(p.poll(), "el hilo aparte sigue esperando")
        ended(self.server)
        self.assertEqual(p.wait(30), -signal.SIGKILL)

    @staticmethod
    def read(fd):
        try:
            return os.read(fd, 1)
        except BlockingIOError:
            return None

    def test_an_ordinary_connection_is_recognised(self):
        """El camino entero, con otro proceso y contra este núcleo."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with socket.socket(socket.AF_UNIX) as srv:
            srv.bind(f"{tmp}/s")
            srv.listen(1)
            code = ("import socket, sys, time; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
                    "print('ya', flush=True); time.sleep(600)")
            p = self.script(code, f"{tmp}/s")
            conn, _ = srv.accept()
            with conn:
                fd = os.pidfd_open(p.pid)
                try:
                    ms = []
                    for _ in range(50):
                        began = time.perf_counter()
                        self.assertIsNone(peerid.holds(conn, fd, cloexec=True))
                        ms.append((time.perf_counter() - began) * 1000)
                    other = os.pidfd_open(self.holder.pid)
                    try:
                        self.assertEqual(peerid.holds(conn, other), "does not hold it")
                    finally:
                        os.close(other)
                finally:
                    os.close(fd)
        said(f"quién está al otro lado de una conexión: {statistics.median(ms):.2f} ms, y como mucho {max(ms):.2f}")


if __name__ == "__main__":
    unittest.main()
