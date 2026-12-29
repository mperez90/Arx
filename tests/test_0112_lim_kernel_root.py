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

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

USER = "arxlimk"


def _ready() -> bool:
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        with open("/proc/self/loginuid") as f:
            lu = int(f.read())
    except (OSError, ValueError):
        return False
    import pwd
    try:
        pwd.getpwnam(USER)
    except KeyError:
        return False
    from arx.modules import hookmode
    return hookmode.decides() and lu != 4294967295


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)


def loginuid() -> int:
    with open("/proc/self/loginuid") as f:
        return int(f.read())


def as_user(py: str, exe: str = sys.executable) -> str:
    """La orden que corre ese Python como la cuenta de pruebas (el loginuid sigue siendo el de la sesión)."""
    return f"su {USER} -s /bin/sh -c {shlex_quote(exe + ' -c ' + shlex_quote(py))}"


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
        os.execv("/proc/self/fd/%d" % fd, ["payload", "-c", "0"])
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
        try:
            cls.kc = kguard.KernelCover(lineage=cls.lin)
        except kshield.b.BpfError as e:
            cls.lin.close()
            raise unittest.SkipTest(f"este núcleo no engancha programas LSM ({e}): arm64 antes de 6.4") from None
        cls.kc.set_mounted(kguard.mounted_devs())
        cls.kc.shield.refresh()
        cls.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS)
        cls.kc.keep_answering()                 # como el gate: el hilo que compara las copias que el núcleo no resume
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
        shutil.copy(sys.executable, rt)         # un «runtime» que ejecuta una copia de sí mismo, como los de verdad
        os.chmod(rt, 0o755)
        from unittest import mock
        try:
            self.as_admin(False)
            seal = "import fcntl; fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)"   # F_ADD_SEALS: SHRINK|GROW|WRITE
            ok = MEMFD_EXEC.format(flags=0x2, src=rt, seal=seal)            # MFD_ALLOW_SEALING
            # verificación de 5e578fe: por su nombre solo, no (una copia cualquiera llamada crun)
            self.kc.shield.refresh()
            self.assertEqual(sh(as_user(ok, rt))[0], 101)
            # el de un paquete, verificado: su copia sellada pasa
            with mock.patch.object(self.ks, "verified_files", side_effect=lambda paths: frozenset(paths)):
                self.kc.shield.refresh()
            self.assertEqual(sh(as_user(ok, rt))[0], 0, self.events())
            unsealed = MEMFD_EXEC.format(flags=0x2, src=rt, seal="")
            self.assertEqual(sh(as_user(unsealed, rt))[0], 101)
            other = MEMFD_EXEC.format(flags=0x2, src="/usr/bin/false", seal=seal)
            self.assertEqual(sh(as_user(other, rt))[0], 101)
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
        shutil.copy(sys.executable, rt)
        os.chmod(rt, 0o755)
        engine = "/usr/local/sbin/rke2"          # rke2 instalado por su script: de root, sin paquete
        made_engine = not os.path.exists(engine)
        if made_engine:
            shutil.copy("/usr/bin/sleep", engine)
            os.chmod(engine, 0o755)
        seal = "import fcntl; fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)"
        run = as_user(MEMFD_EXEC.format(flags=0x2, src=rt, seal=seal), rt)
        eng = None
        try:
            self.as_admin(False)
            # verificación de dd5b203: sin su motor en marcha, el runc de su directorio de datos no vale de serie
            self.kc.shield.refresh()
            self.assertEqual(sh(run)[0], 101)
            # con rke2 en marcha (de root, nadie más puede reescribirlo) y su runc en su directorio de datos, sí
            eng = subprocess.Popen([engine, "60"])
            time.sleep(0.2)
            self.kc.shield.refresh()
            self.assertEqual(sh(run)[0], 0, self.events())
        finally:
            if eng is not None:
                eng.kill()
                eng.wait()
            os.unlink(rt)
            if made_engine:
                os.unlink(engine)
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
            if self.kguard.hookmode.sleepable():            # con el resumen le basta al núcleo, si lo calcula él
                self.assertEqual(sh(f"su {USER} -s /bin/sh -c {shlex_quote(rtpy + ' -c ' + shlex_quote(code))}")[0], 0)
            # verificación de dd5b203: y su programa por su clave, que el gate guarda: tras reiniciar el gate (mapas
            # nuevos, sin el resumen añadido) sigue valiendo
            self.assertEqual(ev[0].get("self_clone_exe"), os.path.realpath(rtpy))
            self.assertTrue(self.kc.shield.learn_runtime(ev[0]["self_clone_exe"]))
            saved = dict(self.kc.shield.learned_rt)
            self.kc.shield.set_hashes(set())                    # como un gate recién arrancado
            self.kc.shield.learned_rt = saved                   # lo que lee de su estado
            self.kc.shield._rt_sig = None
            self.kc.shield.refresh()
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
        # una copia que no es de root (en /usr/local/bin: con SELinux, un servicio no ejecuta nada de /tmp)
        import pwd
        tmp_py = "/usr/local/bin/arx-limk-loader"
        shutil.copy(sys.executable, tmp_py)
        os.chown(tmp_py, pwd.getpwnam(USER).pw_uid, -1)
        try:
            self.assertIn("REFUSED", as_service(tmp_py))                 # un programa que no es de root: inequívoco
            self.assertIn("LOADED", as_service(sys.executable))          # programa del sistema: se apunta
            self.kc.set_shield_flags(True, False)                        # --enforce y la base madura
            self.assertIn("REFUSED", as_service(sys.executable))
            self.kc.shield.refresh({os.path.realpath(sys.executable): self.ks.X_BPFREAD})
            self.assertIn("LOADED", as_service(sys.executable))          # aprendido o aceptado
            # verificación de 5e578fe: la excepción no vale para una sesión que no administra
            self.as_admin(False)
            r = subprocess.run([sys.executable, "-c", loader], capture_output=True, text=True, timeout=60)
            self.as_admin(True)
            self.assertIn("REFUSED", r.stdout + r.stderr)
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

    def test_a_setuid_mapping_code_through_an_idmapped_mount(self):
        """Revisión de L1 (#16): una biblioteca de root en el disco que un montaje idmapped enseña como del usuario (y que
        él puede escribir por ahí) es código escribible por alguien que no es root para un set-uid."""
        import glob
        import pwd
        if sh("mount --help | grep -q -- --map-users")[0] != 0:
            self.skipTest("util-linux sin --map-users (< 2.39)")
        uid = pwd.getpwnam(USER).pw_uid
        base = "/var/lib/arx-limk-id"                      # en el disco raíz: /tmp va con nosuid (ya cuenta como del usuario)
        src, mnt = os.path.join(base, "src"), os.path.join(base, "mnt")
        os.makedirs(src, exist_ok=True)
        os.makedirs(mnt, exist_ok=True)
        lib = sorted(glob.glob("/usr/lib/*-linux-gnu/libm.so.6") + glob.glob("/lib64/libm.so.6"))[0]
        shutil.copy(lib, os.path.join(src, "libid.so"))
        os.chmod(os.path.join(src, "libid.so"), 0o644)
        if sh(f"mount --bind --map-users 0:{uid}:1 --map-groups 0:{uid}:1 {src} {mnt}")[0] != 0:
            self.skipTest("este sistema de ficheros no admite montajes idmapped")
        suid = "/usr/local/bin/arx-limk-idsuid"
        shutil.copy(sys.executable, suid)
        os.chmod(suid, 0o4755)
        try:
            self.assertEqual(os.stat(os.path.join(mnt, "libid.so")).st_uid, uid)
            self.assertEqual(os.stat(os.path.join(src, "libid.so")).st_uid, 0)
            self.as_admin(True)
            self.kc.drain()
            load = f"su {USER} -s /bin/sh -c \"{suid} -c 'import ctypes; ctypes.CDLL(\\\"{{}}\\\")'\""
            self.assertEqual(sh(load.format(os.path.join(src, "libid.so")))[0], 0)   # el mismo, sin idmap: de root
            self.assertNotEqual(sh(load.format(os.path.join(mnt, "libid.so")))[0], 0)
            ev = [e for e in self.kc.drain() if e["hook"] == "suidmap"]
            self.assertTrue(ev and ev[0]["denied"], ev)
        finally:
            sh(f"umount {mnt}")
            os.unlink(suid)
            shutil.rmtree(base, True)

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
            # un set-uid de root que lee /etc/shadow como el usuario: passwd -S en Debian; en la familia RHEL solo root
            # puede pedir passwd -S, y chage es set-uid de root (en Debian es set-gid shadow)
            cmd = f"passwd -S {USER}" if os.path.exists("/etc/debian_version") else f"chage -l {USER}"
            self.assertEqual(sh(f"su {USER} -s /bin/sh -c '{cmd}'")[0], 0)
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

    SETUID_CHILD = ("import os, sys\nprint('r', flush=True)\nsys.stdin.readline()\n"
                    "try:\n    os.setuid(65534); print('set', flush=True)\n"
                    "except PermissionError:\n    print('eperm', flush=True)\n"
                    "try:\n    os.close(os.open('/etc/hostname', os.O_RDONLY)); print('open', flush=True)\n"
                    "except PermissionError:\n    print('denied', flush=True)\n"
                    "sys.stdin.readline()\n")

    def _setuid_child(self, deny: bool):
        """(lo que dice el hijo, su identidad legítima en el linaje). Con `deny`, otro programa LSM en task_fix_setuid
        niega el setuid DESPUÉS de los de Arx (la cola de programas de un gancho corre del último enganchado al primero:
        se engancha antes un linaje y una cobertura nuevos), como set_cred_ucounts o un LSM detrás."""
        b = self.ks.b
        p = subprocess.Popen([sys.executable, "-I", "-c", self.SETUID_CHILD], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        fds, lin, kc = [], self.lin, None
        try:
            self.assertEqual(p.stdout.readline().strip(), "r")
            if deny:
                m = b.map_create(4, 4, 8, b"arx_t_sfail")
                fds.append(m)
                b.map_update(m, struct.pack("<I", p.pid), struct.pack("<I", 1))
                prog = b.assemble([b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -4),
                                   b.ld_map_fd(1, m), b.mov_reg(2, 10), b.add_imm(2, -4),
                                   b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
                                   b.mov_imm(0, -b.EPERM), b.exit_(), "allow", b.mov_imm(0, 0), b.exit_()])
                fd, _log = b.prog_load(prog, self.kc.off["func_ids"]["bpf_lsm_task_fix_setuid"], b"arx_t_sfail")
                fds += [fd, b.attach(fd)]
                self.as_admin(True)
                lin = self.ks.Lineage()
                kc = self.kguard.KernelCover(lineage=lin)
                kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS)
            p.stdin.write("go\n")
            p.stdin.flush()
            got = [p.stdout.readline().strip(), p.stdout.readline().strip()]
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, lin.credexp_fd, struct.pack("<I", p.pid), b"\0" * 8)
            forged = [e for e in (kc.drain() if kc is not None else []) if e["hook"] == "credforge"]
            return got, (struct.unpack("<II", raw) if raw else None), forged
        finally:
            if kc is not None:
                kc.close()
                lin.close()
            for fd in reversed(fds):
                os.close(fd)
            p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()

    def test_a_setuid_that_fails_after_the_hook_keeps_its_identity(self):
        """Revisión de L1 (#15): el gancho deja pasar setuid(65534) y luego falla; el proceso sigue siendo root y su
        identidad legítima también (antes quedaba «65534» y credforge le negaba todo)."""
        self.assertIn("trk_commit", self.kc.loaded, self.kc.why)
        got, legit, forged = self._setuid_child(deny=True)
        self.assertEqual(got, ["eperm", "open"])
        self.assertEqual(forged, [])
        self.assertTrue(legit is None or legit[0] & 1, legit)        # rootish (o sin entrada: TOFU)

    def test_a_setuid_that_applies_moves_the_identity_at_commit(self):
        """Revisión de L1 (#15): el setuid que sí se aplica pasa a la identidad legítima al aplicarse (commit_creds)."""
        got, legit, _forged = self._setuid_child(deny=False)
        self.assertEqual(got, ["set", "open"])                       # /etc/hostname es legible para nobody
        self.assertEqual(legit, (0, 65534))

    def test_a_real_runc_starts_a_container_from_a_session_that_does_not_administer(self):
        """Revisión de L1 (pruebas que faltaban): un runc de verdad (el que haya: se protege con una copia sellada en
        memoria o con overlayfs según su versión) arranca un contenedor aunque la sesión no administre, sin negaciones."""
        import json
        runc = next((p for p in ("/usr/local/bin/runc", "/usr/bin/runc", "/usr/sbin/runc") if os.path.exists(p)), None)
        if runc is None:
            self.skipTest("sin runc")
        bundle = tempfile.mkdtemp(dir="/var/tmp")
        root, up, work = (os.path.join(bundle, n) for n in ("rootfs", "up", "work"))
        for d in (root, up, work):
            os.mkdir(d)
        name = f"arx-limk-{os.getpid()}"
        try:
            self.assertEqual(sh(f"mount -t overlay ov -o lowerdir=/,upperdir={up},workdir={work} {root}")[0], 0)
            self.assertEqual(sh(f"cd {bundle} && {runc} spec")[0], 0)
            with open(os.path.join(bundle, "config.json")) as f:
                spec = json.load(f)
            spec["process"].update(terminal=False, args=["/bin/sh", "-c", "/bin/true && echo inside"])
            spec["root"] = {"path": "rootfs", "readonly": False}
            with open(os.path.join(bundle, "config.json"), "w") as f:
                json.dump(spec, f)
            self.as_admin(False)
            self.kc.drain()
            rc, out = sh(f"cd {bundle} && {runc} run {name}", timeout=60)
            self.assertEqual((rc, "inside" in out), (0, True), out)
            denied = [e for e in self.events("memexec", "memmap") if e["denied"]]
            self.assertEqual(denied, [])
        finally:
            self.as_admin(True)
            sh(f"{runc} delete -f {name} 2>/dev/null; umount -l {root}")
            shutil.rmtree(bundle, True)

    def test_a_service_running_from_memory_or_writing_its_own_memory_is_refused(self):
        """Revisión de L1 (pruebas que faltaban, clase servicio): un servicio (systemd-run, sin sesión) que ejecuta un
        memfd o escribe su /proc/self/mem se niega."""
        py = MEMFD_EXEC.format(flags=0, src="/usr/bin/true", seal="")

        def as_service(code):
            r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", sys.executable, "-c", code],
                               capture_output=True, text=True, timeout=60)
            return r.returncode
        self.assertNotEqual(as_service(py), 0)
        ev = [e for e in self.events("memexec") if e["denied"]]
        self.assertTrue(ev and ev[0]["class"] == "service", ev)
        self.assertNotEqual(as_service(SELFMEM), 0)
        ev = [e for e in self.events("selfmem") if e["denied"]]
        self.assertTrue(ev and ev[0]["class"] == "service", ev)

    def test_the_kernel_takes_every_program_of_the_tree_brake(self):
        b, said, load = self.ks.b, {}, self.ks.b.prog_load

        def noted(code, tid, name, *rest, **kw):
            try:
                return load(code, tid, name, *rest, **kw)
            except b.BpfError as e:
                said[name.decode()] = f"{len(code) // 8} instrucciones · {str(e)[:300]}\n… {e.verifier_log[-5000:]}"
                raise
        with mock.patch.object(b, "prog_load", noted):
            try:
                self.ks.ValuableBrake(self.kc.off, self.kc.shield.fds_dict()["arxid"],
                                      self.kc.shield.fds_dict().get("exempt")).close()
            except b.BpfError as e:
                said.setdefault("?", str(e))
        self.assertEqual(said, {}, "\n\n".join(f"── {k}: {v}" for k, v in said.items()))

    def test_a_valuable_tree_brakes_a_wiper(self):
        """Revisión de L1 (punto 5c): en un árbol valioso, una cuenta borra, renombra o trunca como mucho `budget`
        ficheros por ventana; fuera del árbol, nada; pasada la ventana, otra tanda."""
        import pwd
        uid = pwd.getpwnam(USER).pw_uid
        tree, other = "/var/lib/arx-limk-valuable", "/var/lib/arx-limk-other"
        old = time.time() - 3600
        for d in (tree, other):
            shutil.rmtree(d, True)
            os.makedirs(os.path.join(d, "sub"))
            for i in range(40):
                p = os.path.join(d, "sub", f"f{i:02d}")
                with open(p, "w") as f:
                    f.write("datos\n")
                os.utime(p, (old, old))                                   # con datos y de hace una hora
            sh(f"chown -R {uid} {d}")
        open(os.path.join(tree, "sub", "empty"), "w").close()
        sh(f"chown {uid} {tree}/sub/empty")
        try:
            got = self.kc.set_valuable([tree], budget=10, window_s=4)
            self.assertEqual(list(got), [tree], self.kc.why.get("valuable"))
            # lo vacío y lo recién creado no cuentan: un temporal, lo que se está creando
            self.assertEqual(sh(f"su {USER} -s /bin/sh -c 'echo nuevo > {tree}/sub/fresh'")[0], 0)
            self.assertEqual(sh(f"su {USER} -s /bin/sh -c 'rm -f {tree}/sub/empty {tree}/sub/fresh'")[0], 0)
            sh(f"su {USER} -s /bin/sh -c 'rm -f {tree}/sub/f* {other}/sub/f*'")
            self.assertEqual(len(os.listdir(os.path.join(tree, "sub"))), 30)
            self.assertEqual(os.listdir(os.path.join(other, "sub")), [])
            att = self.kc.valuable_attempts()
            self.assertTrue(att and att[0]["uid"] == uid and att[0]["tree"] == tree and att[0]["n"] >= 1, att)
            rc, _out = sh(f"su {USER} -s /bin/sh -c 'mv {tree}/sub/f39 {tree}/sub/g39'")
            self.assertNotEqual(rc, 0)                                    # renombrar también cuenta
            time.sleep(4.5)
            sh(f"su {USER} -s /bin/sh -c 'rm -f {tree}/sub/f*'")
            self.assertEqual(len(os.listdir(os.path.join(tree, "sub"))), 20)   # otra tanda tras la ventana
        finally:
            self.kc.set_valuable([], 0, 0)
            shutil.rmtree(tree, True)
            shutil.rmtree(other, True)

    def test_a_setuid_run_from_a_thread_keeps_its_identity(self):
        """Verificación de 5e578fe (ALTA 2, regresión del #14): un set-uid ejecutado desde un hilo que no es el principal
        (Go y Rust con syscall.Exec) conserva la identidad que le dio el exec; antes la del hilo viejo la pisaba."""
        prog, argv = (("/usr/bin/passwd", ["passwd", "-S", USER]) if os.path.exists("/etc/debian_version")
                      else ("/usr/bin/chage", ["chage", "-l", USER]))
        script = os.path.join(self.tmp, "thread_exec.py")
        with open(script, "w") as f:
            f.write("import os, threading\n"
                    f"t = threading.Thread(target=lambda: os.execv({prog!r}, {argv!r}))\n"
                    "t.start()\nt.join()\n")
        os.chmod(script, 0o644)
        self.as_admin(True)
        self.kc.drain()
        rc, out = sh(f"su {USER} -s /bin/sh -c '{sys.executable} {script}'")
        self.assertEqual(rc, 0, out)
        self.assertEqual([e for e in self.events("credforge")], [])

    def test_own_pid_namespace_on_the_hosts_root_is_not_a_container(self):
        """Revisión de L1 (#11): un espacio de pids propio sobre la raíz del host (PrivatePIDs= de systemd, unshare -p,
        bwrap) no recibe la marca de contenedor ni su segundo exec es un escape."""
        self.lin.escapes()
        before = {c["pid"] for c in self.lin.contained()}
        rc, out = sh("unshare --pid --fork --mount-proc sh -c '/bin/true; /bin/true; /bin/true'")
        self.assertEqual(rc, 0, out)
        time.sleep(0.2)
        self.assertEqual(self.lin.escapes(), [])
        self.assertEqual({c["pid"] for c in self.lin.contained()} - before, set())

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
        self.assertEqual(got, {"nested": True, "esc": [], "marks": 0, "hold": 0,
                               "why": ["containers", "homes", "scripts"]})


PIN_BASE = "/sys/fs/bpf/arx-limk-test"
SEEDED = """
import ctypes, os, sys
print("r", flush=True)
sys.stdin.readline()
fd = os.open("/proc/1/ns/mnt", os.O_RDONLY)
if hasattr(os, "setns"):
    os.setns(fd, os.CLONE_NEWNS)
else:   # Python < 3.12
    ctypes.CDLL(None, use_errno=True).setns(fd, 0x00020000)
os.execv("/bin/true", ["true"])
"""


@unittest.skipUnless(_ready() and os.path.isdir("/sys/fs/bpf"), "root en Linux con bpf en lsm=, BTF y bpffs")
class Pins(unittest.TestCase):
    """Revisión de L1 (#11): el linaje clavado en bpffs sobrevive al reinicio del gate sin hueco, protegido mientras el
    gate vive; con mapas nuevos, lo que ya corría en un contenedor se marca desde /proc."""

    @classmethod
    def setUpClass(cls):
        from arx.modules import kguard, kshield
        cls.kguard, cls.ks = kguard, kshield
        cls.tmp = tempfile.mkdtemp(prefix="arx-limk-pins-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.ks.PinStore(base=PIN_BASE, create=False).clear()
        self.addCleanup(lambda: self.ks.PinStore(base=PIN_BASE, create=False).clear())

    def start(self):
        st = self.ks.PinStore(base=PIN_BASE)
        self.assertTrue(st.ok)
        lin = self.ks.Lineage(store=st)
        try:
            kc = self.kguard.KernelCover(lineage=lin)
        except self.ks.b.BpfError as e:
            lin.close()
            self.skipTest(f"este núcleo no engancha programas LSM ({e})")
        kc.shield.refresh()
        return st, lin, kc

    def credexp_has(self, lin, pid: int) -> bool:
        return self.ks.b._elem(self.ks.b.BPF_MAP_LOOKUP_ELEM, lin.credexp_fd, struct.pack("<I", pid),
                               b"\0" * 8) is not None

    def test_a_restart_of_the_gate_leaves_no_gap(self):
        st, lin1, kc1 = self.start()
        self.assertTrue(lin1.pinned and not lin1.reused, lin1.why)
        self.assertTrue(kc1.armed and not getattr(kc1, "continued", False))
        self.assertEqual(kc1.pinned_trk, set(self.ks.TRACKER_LINKS))
        armed_at = lin1.load_ns
        kc1.close()
        lin1.close()                                           # el gate se para: lo clavado sigue
        p = subprocess.Popen(["sleep", "30"])                  # nace mientras no hay gate
        try:
            time.sleep(0.2)
            lin2 = self.ks.Lineage(store=st)
            kc2 = self.kguard.KernelCover(lineage=lin2)
            try:
                self.assertTrue(lin2.reused and lin2.continuous, (lin2.reused, lin2.prev_links))
                self.assertTrue(self.credexp_has(lin2, p.pid))  # el fork clavado lo apuntó sin gate
                self.assertTrue(kc2.armed and kc2.continued)
                self.assertEqual(lin2.load_ns, armed_at)        # armado desde la primera vez, sin TOFU nuevo
                kc2.shield.refresh()
                kc2.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.SHIELD_HOOKS)
                self.assertIs(self.ks.canary(lin2), True)       # y credforge sigue negando
                # comprobado el gate (aquí, este proceso), su guarda está puesta, desde el principio o ahora; mientras
                # vive, quien no es Arx no lo quita ni toma sus mapas
                kc2.retry_pin_guard()
                self.assertLessEqual(set(self.ks.PIN_GUARD), set(kc2.loaded), kc2.why)
                other = subprocess.run([sys.executable, "-c", self.NOT_ARX.format(base=PIN_BASE)], capture_output=True,
                                       text=True, timeout=60, env={**os.environ, "PYTHONPATH": SRC})
                self.assertEqual(other.returncode, 0, other.stderr)
                got = json.loads(other.stdout)
                self.assertEqual((got["unlink"], got["rename"], got["get"]), (errno.EPERM, errno.EPERM, None))
                self.assertIn(got["pid"], [a["pid"] for a in kc2.pin_attempts()])
                fd = st.get("credexp")                          # y Arx sí
                self.assertIsNotNone(fd)
                os.close(fd)
            finally:
                kc2.close()
                lin2.close()
        finally:
            p.kill()
            p.wait()

    NOT_ARX = """
import json, os
from arx.modules import kshield
got = {{"pid": os.getpid(), "unlink": 0, "rename": 0}}
for what, do in (("unlink", lambda: os.unlink("{base}/credexp")),
                 ("rename", lambda: os.rename("{base}/trk_exec", "{base}/x"))):
    try:
        do()
    except OSError as e:
        got[what] = e.errno
got["get"] = kshield.PinStore(base="{base}", create=False).get("credexp")
print(json.dumps(got))
"""

    def test_the_lineage_alone_survives_a_restart(self):
        """Sin el LSM bpf (o sin poder enganchar sus programas: arm64 antes de 6.4), el linaje solo son tracepoints: sus
        mapas y enlaces clavados también siguen apuntando mientras el gate no está."""
        st = self.ks.PinStore(base=PIN_BASE)
        lin1 = self.ks.Lineage(store=st)
        self.assertTrue(lin1.pinned, lin1.why)
        armed_at = lin1.arm()
        lin1.close()
        p = subprocess.Popen(["sleep", "30"])
        try:
            time.sleep(0.2)
            lin2 = self.ks.Lineage(store=st)
            try:
                self.assertTrue(lin2.reused and lin2.continuous)
                self.assertEqual(lin2.armed_ns(), armed_at)
                self.assertTrue(self.credexp_has(lin2, p.pid))
            finally:
                lin2.close()
        finally:
            p.kill()
            p.wait()

    UNIT_PROBE = """
import json, sys
sys.path.insert(0, {src!r})
from arx.modules import kguard, kshield
st = kshield.PinStore(base={base!r})
lin = kshield.Lineage(store=st)
out = {{"ok": st.ok, "pinned": lin.pinned, "reused": lin.reused, "continuous": lin.continuous, "why": lin.why}}
try:
    kc = kguard.KernelCover(lineage=lin)
    kc.shield.refresh()
    kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS)
    out.update(armed=bool(getattr(kc, "armed", False)), continued=bool(getattr(kc, "continued", False)),
               trk=sorted(kc.pinned_trk), canary=kshield.canary(lin))
    kc.close()
except Exception as e:
    out["kc"] = repr(e)
lin.close()
import os
out["ro"] = {{}}
for p in ("/sys", "/sys/kernel", "/sys/kernel/debug", "/sys/kernel/tracing", "/sys/module", "/sys/power", "/sys/devices",
          "/sys/firmware", "/sys/fs/cgroup", "/proc/sys", "/sys/fs/bpf"):
    try:
        out["ro"][p] = bool(os.statvfs(p).f_flag & os.ST_RDONLY)
    except OSError:
        out["ro"][p] = None
print(json.dumps(out))
"""

    def _as_gate_unit(self, base: str, unit_text: str | None = None) -> dict:
        """El sondeo corre con el mismo aislamiento que la UNIDAD REAL del gate (sus directivas de [Service], de
        gate.unit_text), como servicio transitorio de systemd."""
        from arx.modules import gate
        text = unit_text or gate.unit_text("/bin/true")
        keep = ("ProtectSystem", "ReadOnlyPaths", "InaccessiblePaths", "ReadWritePaths", "ProtectHome",
                "NoNewPrivileges", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
                "ProtectControlGroups", "ProtectClock", "ProtectHostname", "RestrictAddressFamilies",
                "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
                "SystemCallArchitectures", "CapabilityBoundingSet", "TasksMax", "MemoryMax")
        props = []
        for line in text.split("[Service]", 1)[1].split("[Install]", 1)[0].splitlines():
            k, _, v = line.partition("=")
            if k in keep:
                props += ["-p", f"{k}={v}"]
        os.makedirs("/var/lib/arx", exist_ok=True)
        probe = os.path.join(self.tmp, "unit_probe.py")
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
        with open(probe, "w") as f:
            f.write(self.UNIT_PROBE.format(src=os.path.realpath(src), base=base))
        os.chmod(probe, 0o644)
        r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", *props, sys.executable, "-I", probe],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_the_real_gate_unit_pins_and_continues(self):
        """Verificación de 5e578fe (ALTA 1): con el aislamiento de la unidad real del gate (antes, ProtectKernelTunables
        dejaba /sys/fs/bpf de solo lectura aunque estuviera en ReadWritePaths: nada se clavaba, sin aviso), el linaje se
        clava, credforge niega su canario y un segundo arranque sigue sin hueco."""
        self.tmp = tempfile.mkdtemp(prefix="arx-limk-unit-")
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        first = self._as_gate_unit(PIN_BASE)
        self.assertTrue(first["ok"] and first["pinned"] and not first["reused"], first)
        # verificación de dd5b203: todo /sys (también debugfs y tracefs, que en systemd 257 quedaban de escritura) y
        # /proc/sys de solo lectura; bpffs, de escritura
        ro = first["ro"]
        self.assertEqual({p: v for p, v in ro.items() if p != "/sys/fs/bpf" and v is False}, {}, ro)
        self.assertIs(ro["/sys/fs/bpf"], False)
        self.assertTrue(first.get("armed") and first.get("canary") is True, first)
        second = self._as_gate_unit(PIN_BASE)
        self.assertTrue(second["reused"] and second["continuous"] and second.get("continued"), second)
        self.assertIs(second.get("canary"), True)

    def test_without_its_pinned_trackers_credforge_starts_afresh(self):
        st, lin1, kc1 = self.start()
        armed_at = lin1.load_ns
        kc1.close()
        lin1.close()
        st.drop("trk_setuid")                                  # un rastreador se soltó mientras no estaba
        time.sleep(0.05)
        lin2 = self.ks.Lineage(store=st)
        kc2 = self.kguard.KernelCover(lineage=lin2)
        try:
            self.assertTrue(lin2.reused)
            self.assertTrue(kc2.armed and not getattr(kc2, "continued", False))
            self.assertGreater(lin2.load_ns, armed_at)
        finally:
            kc2.close()
            lin2.close()

    def test_a_fresh_lineage_marks_what_already_runs_in_a_container(self):
        """Un proceso de un «contenedor» (raíz overlay) que ya corría al cargar y no ejecuta nada dentro después: se
        siembra desde /proc y su salida al host (setns al montaje de pid 1 y exec) es un escape."""
        base = tempfile.mkdtemp(dir=self.tmp)
        root, up, work = (os.path.join(base, n) for n in ("root", "up", "work"))
        for d in (root, up, work):
            os.mkdir(d)
        script = os.path.join(up, "seeded.py")
        with open(script, "w") as f:
            f.write(SEEDED)
        p = subprocess.Popen(["unshare", "-m", "sh", "-c",
                              f"mount -t overlay ov -o lowerdir=/,upperdir={up},workdir={work} {root} && "
                              f"mount -t proc proc {root}/proc && exec chroot {root} {sys.executable} -I /seeded.py"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(p.stdout.readline().strip(), b"r")
            st = self.ks.PinStore(base=PIN_BASE)
            lin = self.ks.Lineage(store=st)
            try:
                self.assertGreaterEqual(lin.seeded, 1)
                marked = {c["pid"] for c in lin.contained()}
                self.assertIn(p.pid, marked)
                p.stdin.write(b"go\n")
                p.stdin.flush()
                p.wait(10)
                time.sleep(0.2)
                esc = lin.escapes()
                self.assertTrue(any(e["pid"] == p.pid and e["full"] for e in esc), esc)
            finally:
                lin.close()
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()
            sh(f"umount -l {root}/proc {root} 2>/dev/null")
            shutil.rmtree(base, True)


if __name__ == "__main__":
    unittest.main()
