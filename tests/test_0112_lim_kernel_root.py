"""0.1.2 · lim-kernel (pista L1): lo que solo se prueba como root en Linux con el LSM bpf activo y BTF.

Se salta en la CI (no es root) y fuera de Linux. Se corre en una VM propia (Debian 13 trae `bpf` en `lsm=`):

    sudo useradd -m arxlimk || true            # una cuenta sin administración para las pruebas
    sudo python3 -m unittest tests/test_0112_lim_kernel_root.py -v

Contra el núcleo de verdad (el verificador carga cada programa; nada simulado salvo donde se dice):
  · L1-1: un memfd ejecutado (execve de /proc/self/fd/N), el mismo con MFD_NOEXEC_SEAL corrido por `ld.so` (lo que
    vm.memfd_noexec=2 no para), un O_TMPFILE de /dev/shm y la escritura en /proc/self/mem (DDexec) se niegan a la
    sesión de quien no administra y pasan apuntados para quien administra; un memfd compartido y ejecutable (el doble
    mapeo de un JIT, el de UPX) pasa sin más; la excepción de runc: un memfd SELLADO con el contenido de un runtime
    verificado pasa, sin sellar o con otro contenido no.
  · L1-2: /proc/kcore, /dev/mem, leer un fichero de swap y cargar un programa BPF que lee memoria del núcleo, negados a
    quien no administra.
  · L1-3/L1-4: una credencial de root que no viene de ningún camino legítimo (se simula escribiendo en el mapa del
    núcleo una identidad legítima que no es root para un proceso root: lo que vería tras un DirtyCred) se niega al
    abrir y al hacer fork; los caminos legítimos (su, setresuid, bajar a una cuenta, un fork de root) no; un set-uid de
    root que proyecta una biblioteca de la cuenta (la forma de PwnKit, Looney Tunables y sudo -R) se niega.
  · L1-5: un `ssh-agent -a <ruta cualquiera>` de otra cuenta se reconoce como agente al conectarse.
  · L1-8/L1-9: la marca de retención la heredan hijo y nieto de un doble fork; un proceso que ejecutó en otro espacio
    de pids y vuelve al del host con nsenter queda apuntado como escapado.
Requisitos: root, Linux, BTF, `bpf` en /sys/kernel/security/lsm, setcap, ssh-agent, nsenter/unshare, mkswap/swapon y
una sesión con loginuid (ssh o consola).
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

USER = "arxlimk"


def _ready() -> bool:
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        with open("/sys/kernel/security/lsm") as f:
            lsm = f.read()
        with open("/proc/self/loginuid") as f:
            lu = int(f.read())
    except (OSError, ValueError):
        return False
    import pwd
    try:
        pwd.getpwnam(USER)
    except KeyError:
        return False
    return "bpf" in lsm.split(",") and os.path.exists("/sys/kernel/btf/vmlinux") and lu != 4294967295


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)


def loginuid() -> int:
    with open("/proc/self/loginuid") as f:
        return int(f.read())


def as_user(py: str) -> str:
    """La orden que corre ese Python como la cuenta de pruebas (el loginuid sigue siendo el de la sesión)."""
    return f"su {USER} -s /bin/sh -c {shlex_quote(sys.executable + ' -c ' + shlex_quote(py))}"


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


MEMFD_EXEC = """
import os, sys
fd = os.memfd_create("payload", {flags})
os.write(fd, open({src!r}, "rb").read())
{seal}
pid = os.fork()
if pid == 0:
    try:
        os.execv("/proc/self/fd/%d" % fd, ["payload"])
    except OSError as e:
        os._exit(100 + e.errno)
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
"""
LDSO = "/lib/ld-linux-aarch64.so.1" if os.uname().machine == "aarch64" else "/lib64/ld-linux-x86-64.so.2"
LDSO_MEMFD = """
import os, subprocess, sys
fd = os.memfd_create("payload", {flags})
os.write(fd, open("/usr/bin/true", "rb").read())
r = subprocess.run([{ldso!r}, "/proc/self/fd/%d" % fd], pass_fds=(fd,))
sys.exit(r.returncode)
"""
SHARED_EXEC = """
import mmap, os
fd = os.memfd_create("jit", 0)
os.ftruncate(fd, 4096)
m = mmap.mmap(fd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_EXEC)
m.close()
"""
SELFMEM = """
import os, sys
try:
    f = os.open("/proc/self/mem", os.O_RDWR)
except OSError as e:
    sys.exit(e.errno)
os.close(f)
"""
# revisión de L1 (#6): la memoria propia por la ruta de OTRO hilo del mismo proceso
SELFMEM_THREAD = """
import os, sys, threading, time
t = threading.Thread(target=time.sleep, args=(5,), daemon=True)
t.start()
time.sleep(0.2)
tid = [x for x in os.listdir("/proc/self/task") if x != str(os.getpid())][0]
try:
    f = os.open("/proc/%d/task/%s/mem" % (os.getpid(), tid), os.O_RDWR)
except OSError as e:
    sys.exit(e.errno)
os.close(f)
"""


@unittest.skipUnless(_ready(), "root en Linux con bpf en lsm=, BTF, una sesión con loginuid y la cuenta "
                               f"{USER} (ver la cabecera)")
class Shield(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from arx.modules import kguard, kshield
        cls.kguard, cls.ks = kguard, kshield
        cls.lin = kshield.Lineage()
        cls.kc = kguard.KernelCover(lineage=cls.lin)
        cls.kc.set_mounted(kguard.mounted_devs())
        cls.kc.shield.refresh()
        cls.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS)
        cls.tmp = tempfile.mkdtemp(prefix="arx-limk-")
        os.chmod(cls.tmp, 0o755)

    @classmethod
    def tearDownClass(cls):
        cls.kc.close()
        cls.lin.close()
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.kc.drain()

    def as_admin(self, yes: bool):
        lu = loginuid()
        slices = self.kguard.Accounts(judge=lambda uid: None).slices()
        self.kc.maps.set_accounts({0: 1, lu: slices.get(lu, 1)} if yes else {0: 1}, set() if yes else {lu})

    def events(self, *hooks) -> list[dict]:
        time.sleep(0.2)
        return [e for e in self.kc.drain() if not hooks or e["hook"] in hooks]

    # ── L1-1 ─────────────────────────────────────────────────────────────────
    def test_all_load(self):
        want = {"memexec", "mmapx", "memopen", "credexec", "memdev", "trk_exec", "agent_listen"}
        self.assertTrue(want <= set(self.kc.loaded), self.kc.why)
        self.assertTrue(self.lin.loaded.get("fork") and self.lin.loaded.get("exec"), self.lin.why)

    def test_links_verified_and_the_canary_refused(self):
        """Revisión de L1 (punto 5a): cada enlace con su programa y su huella; el canario de credforge se niega."""
        v = self.kc.verify()
        self.assertEqual((v["ok"], v["bad"]), (v["total"], []))
        self.assertGreater(v["total"], 10)
        self.assertTrue(getattr(self.kc, "armed", False))
        self.assertIs(self.ks.canary(self.lin), True)
        self.assertEqual(self.kc.missing(), {})

    def test_memfd_exec_refused_to_a_nonadmin_session(self):
        py = MEMFD_EXEC.format(flags=0, src="/usr/bin/true", seal="")
        self.as_admin(False)
        rc, out = sh(as_user(py))
        self.assertEqual(rc, 101, out)                          # 100 + EPERM
        ev = self.events("memexec")
        self.assertTrue(ev and ev[0]["denied"] and ev[0]["class"] == "nonadmin", ev)
        self.assertTrue(ev[0]["comm2"].startswith("memfd:payload"), ev)
        self.as_admin(True)
        rc, out = sh(as_user(py))
        self.assertEqual(rc, 0, out)
        ev = self.events("memexec")
        self.assertTrue(ev and not ev[0]["denied"] and ev[0]["class"] == "admin", ev)

    def test_ldso_runs_a_noexec_sealed_memfd_and_is_refused(self):
        """vm.memfd_noexec=2 obliga a MFD_NOEXEC_SEAL: execve falla, pero ld.so /proc/self/fd/N lo corre (medido). El
        mapeo privado y ejecutable de un fichero anónimo se niega igual."""
        py = LDSO_MEMFD.format(flags=0x8, ldso=LDSO)            # MFD_NOEXEC_SEAL
        self.as_admin(True)
        self.assertEqual(sh(as_user(py))[0], 0)                 # sin negar: corre (la grieta existe)
        self.events()
        self.as_admin(False)
        rc, out = sh(as_user(py))
        self.assertNotEqual(rc, 0, out)
        ev = self.events("memmap")
        self.assertTrue(ev and ev[0]["denied"], ev)

    def test_shared_executable_memfd_is_a_jit_and_passes(self):
        self.as_admin(False)
        rc, out = sh(as_user(SHARED_EXEC))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.events("memmap", "memexec"), [])

    def test_otmpfile_in_dev_shm_is_anonymous(self):
        py = """
import os, sys
fd = os.open("/dev/shm", os.O_TMPFILE | os.O_RDWR, 0o755)
os.write(fd, open("/usr/bin/true", "rb").read())
ro = os.open("/proc/self/fd/%d" % fd, os.O_RDONLY)
os.close(fd)
pid = os.fork()
if pid == 0:
    try:
        os.execv("/proc/self/fd/%d" % ro, ["x"])
    except OSError as e:
        os._exit(100 + e.errno)
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
"""
        self.as_admin(False)
        rc, out = sh(as_user(py))
        self.assertEqual(rc, 101, out)
        self.assertTrue(self.events("memexec"))

    def test_runc_exception_only_sealed_and_byte_identical(self):
        free = [p for p in ("/usr/local/sbin/crun", "/usr/local/sbin/youki", "/usr/local/sbin/runsc")
                if not os.path.exists(p)]
        if not free:
            self.skipTest("sin un nombre de runtime libre para la prueba")
        rt, made = free[0], True
        shutil.copy("/usr/bin/true", rt)        # un «runtime» que sale con 0
        os.chmod(rt, 0o755)
        try:
            self.kc.shield.refresh()
            self.as_admin(False)
            seal = "import fcntl; fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)"   # F_ADD_SEALS: SHRINK|GROW|WRITE
            ok = MEMFD_EXEC.format(flags=0x2, src=rt, seal=seal)            # MFD_ALLOW_SEALING
            self.assertEqual(sh(as_user(ok))[0], 0, self.events())
            unsealed = MEMFD_EXEC.format(flags=0x2, src=rt, seal="")
            self.assertEqual(sh(as_user(unsealed))[0], 101)
            other = MEMFD_EXEC.format(flags=0x2, src="/usr/bin/false", seal=seal)
            self.assertEqual(sh(as_user(other))[0], 101)
        finally:
            if made:
                os.unlink(rt)
            self.kc.shield.refresh()

    def test_a_runtime_outside_the_usual_dirs(self):
        """Revisión de L1 (#3): un runc donde lo pone rke2 (/var/lib/rancher/rke2/bin) entra por su resumen al
        refrescar; otro runtime en una ruta que nadie conoce se aprende al reejecutarse desde su copia sellada: la
        primera vez se niega pero no se para, la siguiente pasa."""
        d = "/var/lib/rancher/rke2/bin"
        made = not os.path.exists(d)
        os.makedirs(d, exist_ok=True)
        rt = os.path.join(d, "runc")
        shutil.copy("/usr/bin/true", rt)
        os.chmod(rt, 0o755)
        try:
            self.kc.shield.refresh()
            self.as_admin(False)
            seal = "import fcntl; fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)"
            self.assertEqual(sh(as_user(MEMFD_EXEC.format(flags=0x2, src=rt, seal=seal)))[0], 0, self.events())
        finally:
            os.unlink(rt)
            if made:
                shutil.rmtree("/var/lib/rancher", True)
        odd = tempfile.mkdtemp(dir="/opt")
        os.chmod(odd, 0o755)
        rtpy = os.path.join(odd, "oddruntime")
        shutil.copy(sys.executable, rtpy)
        code = ("import fcntl, os, sys\nfd = os.memfd_create('self', 2)\nos.write(fd, open(sys.executable, 'rb').read())\n"
                "fcntl.fcntl(fd, 1033, 14)\npid = os.fork()\nif pid == 0:\n    try:\n"
                "        os.execv('/proc/self/fd/%d' % fd, ['x', '-c', 'pass'])\n    except OSError as e:\n"
                "        os._exit(100 + e.errno)\n_, st = os.waitpid(pid, 0)\nimport time; time.sleep(2)\n"
                "sys.exit(os.waitstatus_to_exitcode(st))\n")
        try:
            self.kc.shield.refresh()
            self.as_admin(False)
            # el hijo muere al fallar el exec; el padre (que tiene la copia) sigue vivo un momento, como `runc create`
            p = subprocess.Popen(["su", USER, "-s", "/bin/sh", "-c", rtpy + " -c " + shlex_quote(code)])
            time.sleep(0.6)
            ev = [self.kguard.act(e) for e in self.events("memexec")]
            self.assertEqual(p.wait(30), 101)
            self.assertTrue(ev and ev[0].get("self_clone"), ev)
            self.assertFalse(self.kguard.should_stop(ev[0]))
            self.kc.shield.add_hash(bytes.fromhex(ev[0]["self_clone"]))   # lo que hace el gate al verlo
            self.assertEqual(sh(f"su {USER} -s /bin/sh -c {shlex_quote(rtpy + ' -c ' + shlex_quote(code))}")[0], 0)
        finally:
            shutil.rmtree(odd, True)

    def test_selfmem_write_refused(self):
        self.as_admin(False)
        rc, out = sh(as_user(SELFMEM))
        self.assertEqual(rc, 1, out)                             # EPERM
        ev = self.events("selfmem")
        self.assertTrue(ev and ev[0]["denied"], ev)
        rc, out = sh(as_user(SELFMEM_THREAD))                    # por la ruta de otro hilo (#6)
        self.assertEqual(rc, 1, out)
        self.assertTrue(self.events("selfmem"))
        reading = "import os; os.close(os.open('/proc/self/mem', os.O_RDONLY))"
        self.assertEqual(sh(as_user(reading))[0], 0)
        self.as_admin(True)
        self.assertEqual(sh(as_user(SELFMEM))[0], 0)

    # ── L1-2 ─────────────────────────────────────────────────────────────────
    def test_kcore_and_devmem(self):
        self.as_admin(False)
        rc, out = sh(f"{sys.executable} -c \"open('/proc/kcore','rb').close()\"")
        self.assertNotEqual(rc, 0, out)
        ev = self.events("memdev")
        self.assertTrue(ev and ev[0]["denied"], ev)
        if os.path.exists("/dev/mem"):
            rc, out = sh(f"{sys.executable} -c \"open('/dev/mem','rb').close()\"")
            self.assertNotEqual(rc, 0, out)
        self.as_admin(True)
        self.assertEqual(sh(f"{sys.executable} -c \"open('/proc/kcore','rb').close()\"")[0], 0)

    def test_bpf_reading_kernel_memory_refused(self):
        py = r"""
import sys
sys.path.insert(0, %r)
from arx.modules import bpflsm as b
prog = b.assemble([b.mov_reg(1, 10), b.add_imm(1, -8), b.mov_imm(2, 8), b.mov_imm(3, 0), b.call(113),
                   b.mov_imm(0, 0), b.exit_()])
import ctypes
ibuf = ctypes.create_string_buffer(prog, len(prog)); lic = ctypes.create_string_buffer(b"GPL")
a = b._attr([(0, "I", 17), (4, "I", len(prog) // 8), (8, "Q", ctypes.addressof(ibuf)), (16, "Q", ctypes.addressof(lic))])
try:
    b._sys(5, a)
except b.BpfError as e:
    sys.exit(3)
""" % os.path.join(os.path.dirname(__file__), "..", "src")
        self.as_admin(False)
        rc, out = sh(f"{sys.executable} -c {shlex_quote(py)}")
        self.assertEqual(rc, 3, out)
        self.assertTrue([e for e in self.events("memdev") if e["denied"]])
        self.as_admin(True)
        self.assertEqual(sh(f"{sys.executable} -c {shlex_quote(py)}")[0], 0)

    def test_bpf_loaders_among_services(self):
        """Revisión de L1 (#4): un servicio que carga BPF que lee el núcleo desde un programa que no es de root (o vive
        en /tmp) se niega siempre; uno del sistema solo se apunta, y con --enforce y la base madura se niega lo no
        aprendido del host salvo su excepción (lo que manda `arx accept` o la maduración)."""
        loader = ("import sys, ctypes\nsys.path.insert(0, %r)\nfrom arx.modules import bpflsm as b\n"
                  "prog = b.assemble([b.mov_reg(1, 10), b.add_imm(1, -8), b.mov_imm(2, 8), b.mov_imm(3, 0), "
                  "b.call(113), b.mov_imm(0, 0), b.exit_()])\n"
                  "ibuf = ctypes.create_string_buffer(prog, len(prog)); lic = ctypes.create_string_buffer(b'GPL')\n"
                  "a = b._attr([(0, 'I', 17), (4, 'I', len(prog) // 8), (8, 'Q', ctypes.addressof(ibuf)), "
                  "(16, 'Q', ctypes.addressof(lic))])\ntry:\n    b._sys(5, a); print('LOADED')\n"
                  "except b.BpfError:\n    print('REFUSED')\n") % os.path.join(os.path.dirname(__file__), "..", "src")

        def as_service(exe):
            r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", exe, "-c", loader], capture_output=True,
                               text=True, timeout=60)
            return r.stdout + r.stderr
        tmp_py = "/tmp/arx-limk-loader"
        shutil.copy(sys.executable, tmp_py)
        try:
            self.assertIn("REFUSED", as_service(tmp_py))                 # copia en /tmp (tmpfs): inequívoco
            self.assertIn("LOADED", as_service(sys.executable))          # programa del sistema: se apunta
            self.kc.set_shield_flags(True, False)                        # --enforce y la base madura
            self.assertIn("REFUSED", as_service(sys.executable))
            self.kc.shield.refresh({os.path.realpath(sys.executable): self.ks.X_BPFREAD})
            self.assertIn("LOADED", as_service(sys.executable))          # aprendido o aceptado
        finally:
            self.kc.set_shield_flags(False, False)
            self.kc.shield.refresh()
            os.unlink(tmp_py)

    def test_an_accepted_setuid_library_pair(self):
        """Revisión de L1 (#9): un par (set-uid, biblioteca) aceptado deja pasar justo esa biblioteca a ese set-uid."""
        import glob
        import pwd
        suid = "/usr/local/bin/arx-limk-pairsuid"
        shutil.copy(sys.executable, suid)
        os.chmod(suid, 0o4755)
        lib = sorted(glob.glob("/usr/lib/*-linux-gnu/libm.so.6") + glob.glob("/lib64/libm.so.6"))[0]
        mine = os.path.join(self.tmp, "libpair.so")
        shutil.copy(lib, mine)
        os.chown(mine, pwd.getpwnam(USER).pw_uid, -1)
        load = f"su {USER} -s /bin/sh -c \"{suid} -c 'import ctypes; ctypes.CDLL(\\\"{{}}\\\")'\""
        try:
            self.as_admin(True)
            self.assertNotEqual(sh(load.format(mine))[0], 0)
            ev = self.kc.drain()
            ev = [e for e in ev if e["hook"] == "suidmap"]
            self.assertTrue(ev and ev[0].get("lib_key"), ev)
            self.kc.shield.set_suid_pairs([f"{suid}|{ev[0]['lib_key']}"])
            self.assertEqual(sh(load.format(mine))[0], 0)
        finally:
            self.kc.shield.set_suid_pairs([])
            os.unlink(suid)

    def test_reading_a_swap_file(self):
        swap = "/var/tmp/arx-limk-swapfile"           # en disco: un tmpfs no admite swap
        if sh(f"dd if=/dev/zero of={swap} bs=1M count=16 status=none && chmod 600 {swap} && mkswap {swap} && "
              f"swapon {swap}")[0] != 0:
            self.skipTest("no se pudo activar un swap de prueba")
        try:
            self.as_admin(False)
            rc, out = sh(f"{sys.executable} -c \"open({swap!r},'rb').read(16)\"")
            self.assertNotEqual(rc, 0, out)
            ev = self.events("swapread")
            self.assertTrue(ev and ev[0]["denied"], ev)
            self.as_admin(True)
            self.assertEqual(sh(f"{sys.executable} -c \"open({swap!r},'rb').read(16)\"")[0], 0)
        finally:
            sh(f"swapoff {swap}")
            os.unlink(swap)

    # ── L1-3 / L1-4 ─────────────────────────────────────────────────────────
    def test_forged_root_credential_refused(self):
        """Lo que vería el núcleo tras un DirtyCred: un proceso root cuya identidad legítima no es root. Se escribe esa
        identidad en el mapa (simulación del estado tras el exploit; la comprobación es la de verdad)."""
        self.as_admin(True)
        p = subprocess.Popen([sys.executable, "-c", "import os, sys, time\nsys.stdin.readline()\n"
                              "try:\n    open('/etc/hostname').read()\nexcept OSError:\n    sys.exit(7)\n"],
                             stdin=subprocess.PIPE)
        try:
            time.sleep(0.3)
            self.ks_bump(p.pid, rootish=False, euid=1000)
            p.stdin.write(b"go\n")
            p.stdin.flush()
            self.assertEqual(p.wait(10), 7)
            ev = self.events("credforge")
            self.assertTrue(ev and ev[0]["denied"] and ev[0]["b"] == 1000, ev)
        finally:
            if p.poll() is None:
                p.kill()

    def ks_bump(self, pid: int, rootish: bool, euid: int):
        from arx.modules import bpflsm as b
        b.map_update(self.lin.credexp_fd, struct.pack("<I", pid), struct.pack("<II", 1 if rootish else 0, euid))

    def test_legitimate_credential_paths_are_quiet(self):
        self.as_admin(False)
        cmds = [f"su {USER} -s /bin/sh -c id",                               # root → cuenta (bajar)
                f"{sys.executable} -c 'import os; os.setresuid(1000,1000,0); os.setresuid(0,0,0)'",
                f"su {USER} -s /bin/sh -c 'su --help >/dev/null'",           # exec de un set-uid
                "sh -c 'sh -c true & wait'",                                 # forks de root
                "id; cat /etc/shadow >/dev/null"]
        for c in cmds:
            self.assertEqual(sh(c)[0], 0, c)
        self.assertEqual(self.events("credforge"), [])

    def test_setuid_program_mapping_user_code_refused(self):
        """Un set-uid de root (una copia de python con 4755) que corre para la cuenta de pruebas y carga una biblioteca
        que esa cuenta puede escribir (PwnKit, Looney Tunables, sudo -R): el núcleo niega el mapeo."""
        import glob
        suid = "/usr/local/bin/arx-limk-pysuid"
        shutil.copy(sys.executable, suid)
        os.chmod(suid, 0o4755)
        lib = sorted(glob.glob("/usr/lib/*-linux-gnu/libm.so.6") + glob.glob("/lib64/libm.so.6"))[0]
        mine = os.path.join(self.tmp, "libevil.so")
        shutil.copy(lib, mine)
        import pwd
        os.chown(mine, pwd.getpwnam(USER).pw_uid, -1)
        try:
            self.as_admin(True)
            load = f"su {USER} -s /bin/sh -c \"{suid} -c 'import ctypes; ctypes.CDLL(\\\"{{}}\\\")'\""
            rc, out = sh(load.format(mine))
            self.assertNotEqual(rc, 0, out)
            ev = self.events("suidmap")
            self.assertTrue(ev and ev[0]["denied"], ev)
            self.assertEqual(sh(load.format(lib))[0], 0)             # la de root, del sistema, sí
        finally:
            os.unlink(suid)

    def test_setuid_programs_run_during_the_load_are_not_forged(self):
        """Revisión de L1 (#1): set-uid lanzados mientras cargan el linaje y la cobertura (el hueco entre el fork y los
        rastreadores) no quedan con una identidad legítima no root: credforge no se arma hasta tener sus rastreadores."""
        suid = "/usr/local/bin/arx-limk-winsuid"
        out = tempfile.mkdtemp(dir="/var/tmp")
        os.chmod(out, 0o777)
        shutil.copy(sys.executable, suid)
        os.chmod(suid, 0o4755)
        child = os.path.join(out, "child.py")
        with open(child, "w") as f:
            f.write("import os, time\ntime.sleep(4)\ntry:\n    open('/etc/hostname').read(); r = 'ok'\n"
                    "except OSError as e:\n    r = 'err%d' % e.errno\n"
                    f"open('{out}/r%d' % os.getpid(), 'w').write(r)\n")
        os.chmod(child, 0o644)
        self.as_admin(True)   # cargar programas que leen el núcleo: la sesión de la prueba administra (memdev)
        try:
            loop = subprocess.Popen(["su", USER, "-s", "/bin/sh", "-c",
                                     f"for i in $(seq 1 150); do {suid} {child} & sleep 0.01; done; wait"])
            time.sleep(0.3)
            lin = self.ks.Lineage()
            kc = self.kguard.KernelCover(lineage=lin)
            kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS)
            loop.wait(120)
            time.sleep(5)
            res = []
            for f in os.listdir(out):
                if f.startswith("r"):
                    with open(os.path.join(out, f)) as fh:
                        res.append(fh.read())
            forged = [e for e in kc.drain() if e["hook"] == "credforge"]
            kc.close()
            lin.close()
            self.assertTrue(res and set(res) == {"ok"}, res)
            self.assertEqual(forged, [])
        finally:
            os.unlink(suid)
            shutil.rmtree(out, True)

    def test_without_its_trackers_credforge_is_not_armed(self):
        """Revisión de L1 (#2): si el seguimiento del exec no carga, credforge no se arma (y lo dice): un set-uid
        legítimo (passwd -S) no se niega."""
        from unittest import mock
        self.as_admin(True)   # cargar programas que leen el núcleo: la sesión de la prueba administra (memdev)
        lin = self.ks.Lineage()
        with mock.patch.object(self.ks, "track_exec_program", lambda off, fds: b"\xff" + b"\0" * 7):
            kc = self.kguard.KernelCover(lineage=lin)
        try:
            kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS)
            self.assertNotIn("trk_exec", kc.loaded)
            self.assertIn("trk_exec", kc.why.get("credforge", ""))
            self.assertEqual(lin.load_ns, 0)
            self.assertEqual(sh(f"su {USER} -s /bin/sh -c 'passwd -S {USER}'")[0], 0)
            time.sleep(0.2)
            self.assertEqual([e for e in kc.drain() if e["hook"] == "credforge"], [])
        finally:
            kc.close()
            lin.close()

    def test_memopen_loads_without_the_lineage(self):
        """Revisión de L1 (#5): sin linaje, memopen carga sin credforge (antes: «unreachable insn»)."""
        self.as_admin(True)
        kc = self.kguard.KernelCover(hooks=["memopen"])
        try:
            self.assertIn("memopen", kc.loaded, kc.why)
        finally:
            kc.close()

    def test_memory_of_a_victim_launched_from_a_parent_with_a_longer_name(self):
        """Revisión de L1 (punto 6): en 5.14 el nombre del proceso no se rellena de ceros tras el exec; una víctima
        lanzada desde un padre de nombre más largo dejaba restos tras el NUL y su clave no casaba."""
        d = tempfile.mkdtemp(prefix="arx-limk-long-")
        self.addCleanup(shutil.rmtree, d, True)
        vault = os.path.join(d, "vault")
        parent = os.path.join(d, "averylongparent")
        shutil.copy(sys.executable, vault)
        shutil.copy(sys.executable, parent)
        code = "import time; time.sleep(60)"
        p = subprocess.Popen([parent, "-c", f"import os; os.execv({vault!r}, [{vault!r}, '-c', {code!r}])"])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        time.sleep(0.5)
        with open(f"/proc/{p.pid}/comm") as f:
            self.assertEqual(f.read().strip(), "vault")
        self.as_admin(False)
        self.kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS + self.kguard.STRICT_HOOKS)
        try:
            rc, out = sh(f"{sys.executable} -c \"open('/proc/{p.pid}/mem','rb')\"")
            self.assertNotEqual(rc, 0, out)
            ev = [e for e in self.events() if e["hook"] == "ptrace"]
            self.assertTrue(ev and ev[0]["denied"] and ev[0]["comm2"] == "vault", ev)
        finally:
            self.kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS)

    # ── L1-5 ─────────────────────────────────────────────────────────────────
    def test_agent_with_any_path_is_recognised(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        os.chmod(d, 0o777)
        path = os.path.join(d, "not-an-agent-name")
        rc, out = sh(f"su {USER} -s /bin/sh -c 'ssh-agent -a {path} >/dev/null'")
        self.assertEqual(rc, 0, out)
        try:
            time.sleep(0.3)
            self.as_admin(False)
            s = socket.socket(socket.AF_UNIX)
            s.connect(path)
            s.close()
            ev = self.events("agent")
            self.assertTrue(ev, ev)
        finally:
            sh(f"pkill -u {USER} ssh-agent")

    # ── L1-8 / L1-9 ─────────────────────────────────────────────────────────
    def test_hold_mark_inherited_by_a_double_fork(self):
        p = subprocess.Popen(["sh", "-c", "read x; (sleep 30 &) ; sleep 30"], stdin=subprocess.PIPE)
        try:
            time.sleep(0.2)
            hid = self.lin.hold_mark([(p.pid, 0)])
            p.stdin.write(b"go\n")
            p.stdin.flush()
            time.sleep(0.5)
            fam = {pid for pid, _b in self.lin.hold_family(hid)}
            orphans = [int(x) for x in sh("pgrep -P 1 -x sleep")[1].split()]
            self.assertTrue(p.pid in fam and any(o in fam for o in orphans), (fam, orphans))
        finally:
            p.kill()
            sh("pkill -f 'sleep 30'")

    def test_escape_back_to_the_host_is_recorded(self):
        """Un «contenedor» con el espacio de pids del host (hostPID) y su propia raíz (un overlay sobre /, como una
        imagen): lo que ejecuta dentro recibe la marca; `nsenter -t 1 -m` hacia una orden del host es el escape."""
        base = tempfile.mkdtemp(dir=self.tmp)
        root, up, work = (os.path.join(base, n) for n in ("root", "up", "work"))
        for d in (root, up, work):
            os.mkdir(d)
        try:
            rc, out = sh(f"unshare -m sh -c 'mount -t overlay ov -o lowerdir=/,upperdir={up},workdir={work} {root} && "
                         f"mount -t proc proc {root}/proc && chroot {root} /bin/sh -c "
                         f"\"/bin/true; nsenter -t 1 -m -- /bin/true\"'")
            self.assertEqual(rc, 0, out)
            time.sleep(0.2)
            esc = self.lin.escapes()
            self.assertTrue(esc and esc[0]["full"], esc)
            # dentro de su raíz, nada
            sh(f"unshare -m sh -c 'mount -t overlay ov -o lowerdir=/,upperdir={up},workdir={work} {root} && "
               f"chroot {root} /bin/sh -c /bin/true'")
            time.sleep(0.2)
            self.assertEqual(self.lin.escapes(), [])
        finally:
            shutil.rmtree(base, True)

    def test_arx_inside_a_container_with_its_own_pid_namespace_marks_nothing(self):
        """Revisión de L1 (lab systemd de CI): el linaje cargado desde un espacio de pids propio (Arx dentro de un
        contenedor) no marca ni da escapes de los procesos de su contenedor, y no retiene por pid (serían de otros)."""
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
        code = ("import os, sys, subprocess, time, json\n"
                f"sys.path.insert(0, {src!r})\n"
                "from arx.modules import kshield\n"
                "lin = kshield.Lineage()\n"
                "for _ in range(3):\n"
                "    subprocess.run(['/bin/sh', '-c', '/bin/true; /bin/true'])\n"
                "time.sleep(0.2)\n"
                "print(json.dumps({'nested': lin.nested, 'esc': lin.escapes(), 'marks': len(lin.contained()),\n"
                "                  'hold': lin.hold_mark([(os.getpid(), 0)]), 'why': sorted(lin.why)}))\n"
                "lin.close()\n")
        rc, out = sh(f"unshare --pid --fork --mount-proc {sys.executable} -I -c {shlex_quote(code)}")
        self.assertEqual(rc, 0, out)
        got = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(got, {"nested": True, "esc": [], "marks": 0, "hold": 0, "why": ["containers"]})


if __name__ == "__main__":
    unittest.main()
