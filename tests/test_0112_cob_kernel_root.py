"""0.1.2 · cobertura-kernel: lo que solo se prueba como root en Linux con el LSM bpf activo y BTF.

Se salta en la CI (no es root) y fuera de Linux. Lo corre el integrador en el lab de campo (Debian 13 y Rocky 9 traen
`bpf` en `lsm=`; Ubuntu 24.04 necesita `lsm=…,bpf` en el arranque), uno a uno:

    sudo useradd -m arxcobk || true            # una cuenta sin administración para las pruebas
    sudo python3 -m unittest tests/test_0112_cob_kernel_root.py -v

Lo que prueba, contra el núcleo de verdad (el verificador carga cada programa; nada simulado):
  · kguard: los cinco ganchos cargan y se enganchan; con la sesión que lanza la prueba como «no administra», el núcleo
    niega setuid(0) con cap_setuid (H1), abrir /proc/<sshd>/mem (H5), abrir un disco montado para escribir (H7) y
    conectarse al agente de SSH de otra cuenta (H5); userns_create se apunta (si el núcleo tiene el gancho, ≥ 6.1). Como
    administrador, todo pasa y queda apuntado. Leer un disco montado no se toca.
  · modguard: una carga de BPF (un filtro de socket de dos instrucciones) se niega desde la sesión de quien no
    administra y se apunta desde la de quien administra.
  · privwatch: el conector de procesos de verdad; una copia de python con cap_setuid+ep que hace setuid(0) desde la
    cuenta sin administración sale como escalada sin razón y queda PARADA (estado T) en menos de 10 ms.
  · ransomware: el grupo de borrados con FID se crea (≥ 5.1) y parse_fid lee los eventos de un `rm` de verdad.
Requisitos: root, Linux, /sys/kernel/btf/vmlinux, `bpf` en /sys/kernel/security/lsm, setcap (libcap2-bin / libcap),
python3 en /usr/bin, una sesión con loginuid (ssh o consola: `cat /proc/self/loginuid` distinto de 4294967295).
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

USER = "arxcobk"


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
    return "bpf" in lsm.split(",") and os.path.exists("/sys/kernel/btf/vmlinux") and lu != 4294967295 \
        and bool(shutil.which("setcap"))


# Un contenedor sin privilegios a mano (lo que hace `unshare --user --map-users=0:100000:65536 --setuid 0`, que solo
# existe desde util-linux 2.38; RHEL 9 trae 2.37): el hijo crea su espacio de nombres de usuario, el padre (root en el
# inicial) escribe sus mapas 0 → 100000, y el hijo pasa a ser su root (kuid 100000) y ejecuta el código de argv[1]
USERNS_HELPER = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
r, w = os.pipe()
r2, w2 = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    os.close(w2)
    if libc.unshare(0x10000000) != 0:
        os._exit(90)
    os.write(w, b"x")
    os.read(r2, 1)
    os.setgid(0)
    os.setuid(0)
    os.execvp("python3", ["python3", "-c", sys.argv[1]])
os.close(w)
os.close(r2)
os.read(r, 1)
for name, value in (("uid_map", "0 100000 65536"), ("setgroups", "allow"), ("gid_map", "0 100000 65536")):
    with open("/proc/%d/%s" % (pid, name), "w") as f:
        f.write(value)
os.write(w2, b"x")
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
"""


def run_maybe_stopped(argv: list[str], timeout: float = 20.0) -> tuple[str, bool]:
    """(salida, ¿lo paró el núcleo?). Sin el gancho task_fix_setgroups (RHEL 9, Ubuntu 22.04) kguard no niega setgroups:
    lo para con SIGSTOP al volver de la llamada (fentry de commit_creds). Un proceso parado no termina: se mira su estado
    y se mata."""
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + timeout
    stopped = False
    while time.monotonic() < deadline and p.poll() is None:
        try:
            with open(f"/proc/{p.pid}/stat") as f:
                if f.read().rsplit(")", 1)[1].split()[0] == "T":
                    stopped = True
                    break
        except OSError:
            pass
        time.sleep(0.05)
    if p.poll() is None:
        p.kill()
    out, _ = p.communicate(timeout=10)
    return out, stopped


def sh(cmd: str) -> tuple[int, str]:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr)


def loginuid() -> int:
    with open("/proc/self/loginuid") as f:
        return int(f.read())


@unittest.skipUnless(_ready(), "root en Linux con bpf en lsm=, BTF, setcap, una sesión con loginuid y la cuenta "
                               f"{USER} (ver la cabecera)")
class KernelCover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from arx.modules import kguard
        cls.kguard = kguard
        cls.kc = kguard.KernelCover()
        cls.kc.set_mounted(kguard.mounted_devs())
        cls.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.STRICT_HOOKS)
        cls.pycap = "/usr/local/bin/arx-cobk-pycap"
        shutil.copy("/usr/bin/python3", cls.pycap)
        sh(f"setcap cap_setuid+ep {cls.pycap}")

    @classmethod
    def tearDownClass(cls):
        cls.kc.close()
        for p in (cls.pycap,):
            try:
                os.unlink(p)
            except OSError:
                pass

    def setUp(self):
        self.kc.drain()

    def as_admin(self, yes: bool):
        """La sesión de la prueba, comprobada como administradora (dentro de su user-<uid>.slice) o como que no."""
        lu = loginuid()
        slices = self.kguard.Accounts(judge=lambda uid: None).slices()
        self.kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.STRICT_HOOKS)
        self.kc.maps.set_accounts({0: 1, lu: slices.get(lu, 1)} if yes else {0: 1}, set() if yes else {lu})

    def events(self) -> list[dict]:
        time.sleep(0.2)
        return self.kc.drain()

    def test_all_hooks_load(self):
        self.assertTrue({"setuid", "ptrace", "blk", "agent"} <= set(self.kc.loaded), self.kc.why)

    def test_setuid_with_an_abused_capability(self):
        cmd = f"su {USER} -s /bin/sh -c \"{self.pycap} -c 'import os; os.setuid(0)'\""
        self.as_admin(False)
        rc, out = sh(cmd)
        self.assertNotEqual(rc, 0, out)
        ev = [e for e in self.events() if e["hook"] == "setuid"]
        self.assertTrue(ev and ev[0]["denied"])
        self.as_admin(True)
        self.assertEqual(sh(cmd)[0], 0)
        ev = [e for e in self.events() if e["hook"] == "setuid"]
        self.assertTrue(ev and not ev[0]["denied"] and ev[0]["class"] == "admin")
        # volver a root con el uid guardado 0 ni se apunta
        self.assertEqual(sh("python3 -c 'import os; os.setresuid(1000,1000,0); os.setresuid(0,0,0)'")[0], 0)
        self.assertEqual([e for e in self.events() if e["hook"] == "setuid"], [])

    def test_a_learned_file_capability_is_let_through(self):
        """Bloque 7 (O7): el mismo setuid(0) con cap_setuid, desde quien no administra, pasa si el gate puso ese
        programa en el mapa de fcaps aprendidas (lo comprueba él mismo en el atributo); se apunta como fcap."""
        cmd = f"su {USER} -s /bin/sh -c \"{self.pycap} -c 'import os; os.setuid(0)'\""
        self.as_admin(False)
        keys = self.kguard.fcap_keys([self.pycap])
        self.assertEqual(len(keys), 1)
        self.kc.maps.set_fcaps(keys)
        try:
            rc, out = sh(cmd)
            self.assertEqual(rc, 0, out)
            ev = [e for e in self.events() if e["hook"] == "setuid"]
            self.assertTrue(ev and not ev[0]["denied"] and ev[0].get("fcap"), ev)
            self.assertEqual(self.kguard.findings([{**ev[0], "action": "kcover"}]), [])
        finally:
            self.kc.maps.set_fcaps(())
        self.assertNotEqual(sh(cmd)[0], 0)                       # fuera del mapa: negado otra vez
        self.assertTrue([e for e in self.events() if e["hook"] == "setuid" and e["denied"]])

    def test_the_variant_without_the_login_session_only_records(self):
        """S20: un núcleo sin bpf_get_current_task_btf (< 5.11), simulado quitando el campo: todo carga «nolu», nada
        niega aunque la política diga «enforce», y lo apuntado lo dice."""
        real = self.kguard.offsets

        def no_loginuid(btf):
            off = real(btf)
            off["loginuid"] = None
            return off
        from unittest import mock
        with mock.patch.object(self.kguard, "offsets", no_loginuid):
            kc = self.kguard.KernelCover(hooks=["setuid", "ptrace"])
        self.addCleanup(kc.close)
        self.assertEqual(set(kc.modes.values()), {"nolu"})
        kc.set_policy(self.kguard.CREDENTIAL_HOOKS + self.kguard.STRICT_HOOKS)
        self.assertEqual(kc.enforcing, set())
        self.kc.set_policy(())                     # el de la clase, que no niegue en esta prueba
        cmd = f"su {USER} -s /bin/sh -c \"{self.pycap} -c 'import os; os.setuid(0)'\""
        self.assertEqual(sh(cmd)[0], 0)
        time.sleep(0.2)
        ev = [e for e in kc.drain() if e["hook"] == "setuid"]
        self.assertTrue(ev and not ev[0]["denied"] and ev[0]["mode"] == "nolu", ev)
        self.assertFalse(self.kguard.should_stop(ev[0]))

    def _scope_id(self) -> int:
        cg = open("/proc/self/cgroup").read().strip().split("::", 1)[1].strip("/")
        parts = cg.split("/")
        return os.stat("/sys/fs/cgroup/" + "/".join(parts[:3])).st_ino

    def test_an_authenticated_su_session_is_an_administrators(self):
        """Tercera ronda (S6/O1): la sesión que se hizo root con un su/sudo autenticado es de administración ANTES de
        mirar la lista de «no administra»: un Debian sin sudo se administra con `su -`."""
        cmd = f"su {USER} -s /bin/sh -c \"{self.pycap} -c 'import os; os.setuid(0)'\""
        self.as_admin(False)
        self.kc.maps.set_sessions({self._scope_id()})
        try:
            rc, out = sh(cmd)
            self.assertEqual(rc, 0, out)
            ev = [e for e in self.events() if e["hook"] == "setuid"]
            self.assertTrue(ev and ev[0]["class"] == "admin" and not ev[0]["denied"], ev)
        finally:
            self.kc.maps.set_sessions(set())
        self.assertNotEqual(sh(cmd)[0], 0)                       # sin la sesión de su: no administra, negado

    def test_a_loginuid_nobody_knows_outside_its_slice_is_a_service(self):
        """S5: un servicio que escribe un loginuid cualquiera (1, o un uid que no existe) no pasa a «desconocido»."""
        import pwd
        uid = pwd.getpwnam(USER).pw_uid
        child = ("import ctypes, os\n"
                 "libc = ctypes.CDLL(None, use_errno=True)\n"
                 "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]\n"
                 "class D(ctypes.Structure): _fields_ = [('e', ctypes.c_uint32), ('p', ctypes.c_uint32), "
                 "('i', ctypes.c_uint32)]\n"
                 "open('/proc/self/loginuid', 'w').write('4000000')\n"
                 f"libc.prctl(8, 1, 0, 0, 0); os.setresgid({uid}, {uid}, {uid}); os.setresuid({uid}, {uid}, {uid})\n"
                 "h = H(0x20080522, 0); d = (D * 2)(); d[0].e = d[0].p = 1 << 7\n"
                 "assert libc.capset(ctypes.byref(h), d) == 0\n"
                 "try:\n    os.setuid(0); print('OK')\nexcept OSError as e:\n    print('EPERM')\n")
        self.as_admin(False)
        self.kc.maps.set_slices(self.kguard.Accounts(judge=lambda u: None).slices())
        r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", "python3", "-c", child], capture_output=True,
                           text=True, timeout=60)
        self.assertIn("EPERM", r.stdout + r.stderr)
        ev = [e for e in self.events() if e["hook"] == "setuid"]
        self.assertTrue(ev and ev[0]["class"] == "service" and ev[0]["denied"], ev)

    def test_groups_in_containers_and_only_sensitive_ones(self):
        """Punto 3 (O-N1): dentro de un contenedor sin privilegios (unshare -U, su root es el kuid 100000) setgroups y
        setgid ya no son candidatos; en el espacio de nombres inicial, con CAP_SETGID, un grupo cualquiera (mpm-itk) o
        setgroups([]) (krb5_child) pasan, y disk se niega a quien no administra."""
        import grp
        import pwd
        self.as_admin(False)
        inner = ("import os\n"
                 "for name, fn in (('setgroups', lambda: os.setgroups([])), ('setgid', lambda: os.setgid(33))):\n"
                 "    try:\n        fn(); print(name, 'ok')\n    except OSError as e:\n        print(name, 'EPERM')\n")
        r = subprocess.run([sys.executable, "-c", USERNS_HELPER, inner], capture_output=True, text=True, timeout=60)
        self.assertIn("setgroups ok", r.stdout, r.stdout + r.stderr)
        self.assertIn("setgid ok", r.stdout, r.stdout + r.stderr)
        self.assertEqual([e for e in self.events() if e["hook"] in ("setgid", "setgroups")], [])
        uid = pwd.getpwnam(USER).pw_uid
        disk = grp.getgrnam("disk").gr_gid
        child = ("import ctypes, os\n"
                 "libc = ctypes.CDLL(None, use_errno=True)\n"
                 "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]\n"
                 "class D(ctypes.Structure): _fields_ = [('e', ctypes.c_uint32), ('p', ctypes.c_uint32), "
                 "('i', ctypes.c_uint32)]\n"
                 f"libc.prctl(8, 1, 0, 0, 0); os.setresgid({uid}, {uid}, {uid}); os.setresuid({uid}, {uid}, {uid})\n"
                 "h = H(0x20080522, 0); d = (D * 2)(); d[0].e = d[0].p = 1 << 6\n"
                 "assert libc.capset(ctypes.byref(h), d) == 0\n"
                 f"for name, fn in (('gid33', lambda: os.setgid(33)), ('none', lambda: os.setgroups([])), "
                 f"('disk', lambda: os.setgroups([{disk}]))):\n"
                 "    try:\n        fn(); print(name, 'ok')\n    except OSError as e:\n        print(name, 'EPERM')\n")
        out, stopped = run_maybe_stopped(["python3", "-u", "-c", child])
        self.assertIn("gid33 ok", out)
        self.assertIn("none ok", out)
        ev = [e for e in self.events() if e["hook"] in ("setgid", "setgroups")]
        if "setgroups" in getattr(self.kc, "fentry", ()):   # sin task_fix_setgroups: parado antes de usar el grupo
            self.assertTrue(stopped and "disk" not in out, out)
            self.assertEqual([(e["hook"], e.get("kstopped")) for e in ev], [("setgroups", True)], ev)
        else:
            self.assertIn("disk EPERM", out)
            self.assertEqual([(e["hook"], e["denied"]) for e in ev], [("setgroups", True)], ev)

    def test_memory_of_a_victim_through_another_thread(self):
        """S19: la víctima por el nombre del proceso: el /proc/<pid>/task/<tid>/mem de un hilo con otro nombre (los
        «gdbus»/«gmain» de polkitd) también se niega. La víctima es una copia de python llamada vault con un hilo
        renombrado."""
        d = tempfile.mkdtemp(prefix="arx-s19-")
        self.addCleanup(shutil.rmtree, d, True)
        vault = os.path.join(d, "vault")
        shutil.copy("/usr/bin/python3", vault)
        code = ("import ctypes, threading, time\n"
                "def w():\n    ctypes.CDLL(None).prctl(15, b'gdbus', 0, 0, 0); time.sleep(60)\n"
                "threading.Thread(target=w, daemon=True).start(); time.sleep(60)\n")
        p = subprocess.Popen([vault, "-c", code])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        time.sleep(0.5)
        tids = [t for t in os.listdir(f"/proc/{p.pid}/task") if t != str(p.pid)]
        self.assertTrue(tids)
        with open(f"/proc/{p.pid}/task/{tids[0]}/comm") as f:
            self.assertEqual(f.read().strip(), "gdbus")
        self.as_admin(False)
        rc, out = sh(f"python3 -c \"open('/proc/{p.pid}/task/{tids[0]}/mem','rb')\"")
        self.assertNotEqual(rc, 0, out)
        ev = [e for e in self.events() if e["hook"] == "ptrace"]
        self.assertTrue(ev and ev[0]["denied"] and ev[0]["comm2"] == "vault", ev)

    def test_if_the_verifier_refuses_the_fcap_exemption_it_loads_without_it(self):
        """Punto 10 (O7): si el verificador rechaza mm->exe_file, los ganchos de credenciales cargan con la sesión de
        inicio y sin la exención (siguen negando), y el estado dice esa causa, no «sin sesión de inicio»."""
        real = self.kguard.offsets

        def broken(btf):
            off = real(btf)
            off["exe_file"] = 3   # un desplazamiento que el verificador no acepta
            return off
        from unittest import mock
        with mock.patch.object(self.kguard, "offsets", broken):
            kc = self.kguard.KernelCover(hooks=["setuid"])
        self.addCleanup(kc.close)
        self.assertEqual(kc.modes.get("setuid"), "full")
        self.assertIn("capacidades de fichero", kc.why.get("setuid", ""))
        kc.set_policy(self.kguard.CREDENTIAL_HOOKS)
        self.assertEqual(kc.enforcing, {"setuid"})

    def test_more_than_32_groups_hide_nothing(self):
        """Verificación final (N1): el núcleo ordena la lista de grupos; con 32 gid bajos delante, shadow (42) quedaba
        sin leer. Con más de 32 grupos, setgroups es candidato: se niega a quien no administra."""
        import pwd
        uid = pwd.getpwnam(USER).pw_uid
        # el grupo sensible más alto de ESTE host (shadow, 42, en Debian; en la familia RHEL no existe shadow:
        # /etc/shadow es root:root 0000, y queda wheel o disk). Con 32 gid no sensibles delante son 33: más de 32
        sens = set(self.kguard.sensitive_gids())
        shadow = max(g for g in sens if g != 0)
        low = [g for g in range(1, 4000) if g not in sens][:32]
        child = ("import ctypes, os, sys\n"
                 "libc = ctypes.CDLL(None, use_errno=True)\n"
                 "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]\n"
                 "class D(ctypes.Structure): _fields_ = [('e', ctypes.c_uint32), ('p', ctypes.c_uint32), "
                 "('i', ctypes.c_uint32)]\n"
                 f"libc.prctl(8, 1, 0, 0, 0); os.setresgid({uid}, {uid}, {uid}); os.setgroups([]); "
                 f"os.setresuid({uid}, {uid}, {uid})\n"
                 "h = H(0x20080522, 0); d = (D * 2)(); d[0].e = d[0].p = 1 << 6\n"
                 "assert libc.capset(ctypes.byref(h), d) == 0\n"
                 f"groups = {low + [shadow]}\n"
                 "try:\n    os.setgroups(groups); print('OK')\nexcept OSError:\n    print('EPERM')\n")
        self.as_admin(False)
        out, stopped = run_maybe_stopped(["python3", "-u", "-c", child])
        ev = [e for e in self.events() if e["hook"] == "setgroups"]
        if "setgroups" in getattr(self.kc, "fentry", ()):   # sin task_fix_setgroups: parado antes de usar el grupo
            self.assertTrue(stopped and "OK" not in out, out)
            self.assertTrue(ev and ev[0].get("kstopped"), ev)
        else:
            self.assertIn("EPERM", out)
            self.assertTrue(ev and ev[0]["denied"], ev)
        self.assertEqual(self.kguard.findings([{**ev[0], "action": "kcover"}])[0]["target"].get("too_many_groups"),
                         True)

    def test_memory_of_sshd(self):
        rc, pid = sh("pgrep -o -x sshd || pgrep -o sshd")
        if rc != 0:
            self.skipTest("sin sshd")
        pid = pid.split()[0]
        self.as_admin(False)
        rc, out = sh(f"python3 -c \"open('/proc/{pid}/mem','rb')\"")
        self.assertNotEqual(rc, 0, out)
        ev = [e for e in self.events() if e["hook"] == "ptrace"]
        self.assertTrue(ev and ev[0]["denied"] and ev[0]["comm2"].startswith("sshd"))
        rc, out = sh(f"python3 -c \"open('/proc/{pid}/status','rb').read()\"")   # leer su estado no se toca
        self.assertEqual(rc, 0, out)

    def test_a_mounted_disk_for_writing(self):
        dev = next((f"/dev/{d}" for d in ("vda", "sda", "nvme0n1", "xvda") if os.path.exists(f"/dev/{d}")), None)
        if not dev:
            self.skipTest("sin disco conocido")
        self.as_admin(False)
        rc, out = sh(f"python3 -c \"open('{dev}','r+b')\"")   # se abre sin escribir: nada se toca aunque pasara
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(sh(f"python3 -c \"open('{dev}','rb').read(512)\"")[0], 0)
        ev = [e for e in self.events() if e["hook"] == "blk"]
        self.assertTrue(ev and ev[0]["denied"])

    def test_another_persons_ssh_agent(self):
        d = tempfile.mkdtemp(prefix="ssh-", dir="/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        shutil.chown(d, USER)
        path = f"{d}/agent.4242"
        sh(f"su {USER} -s /bin/sh -c 'ssh-agent -a {path} >/dev/null'")
        self.addCleanup(sh, f"pkill -u {USER} ssh-agent")
        time.sleep(0.3)
        self.as_admin(False)
        s = socket.socket(socket.AF_UNIX)
        with self.assertRaises(OSError):
            s.connect(path)
        s.close()
        # el propio dueño, en su sesión (su loginuid), sí
        import pwd
        owner = pwd.getpwnam(USER).pw_uid
        pid = os.fork()
        if pid == 0:
            try:
                with open("/proc/self/loginuid", "w") as fh:
                    fh.write(str(owner))
                os.setresuid(owner, owner, owner)
                c = socket.socket(socket.AF_UNIX)
                c.connect(path)
                os._exit(0)
            except OSError:
                os._exit(1)
        _, st = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(st), 0)
        ev = [e for e in self.events() if e["hook"] == "agent"]
        self.assertTrue(ev and ev[0]["denied"])
        # verificación final (N2): root de esa sesión que se pone el uid del dueño y conecta tampoco pasa (antes del chown: después, el permiso del fichero ya lo impide)
        pid = os.fork()
        if pid == 0:
            try:
                os.setresuid(owner, owner, owner)
                c = socket.socket(socket.AF_UNIX)
                c.connect(path)
                os._exit(0)
            except OSError:
                os._exit(1)
        _, st = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(st), 1)
        ev = [e for e in self.events() if e["hook"] == "agent"]
        self.assertTrue(ev and ev[0]["denied"], ev)
        # S-N2: un chown del socket (a root, o a quien conecta) no cambia de quién es el agente (sk_peer_cred)
        os.chown(path, 0, 0)
        s = socket.socket(socket.AF_UNIX)
        with self.assertRaises(OSError):
            s.connect(path)
        s.close()
        ev = [e for e in self.events() if e["hook"] == "agent"]
        self.assertTrue(ev and ev[0]["denied"], ev)
        # O2: otro socket de esa cuenta, con un nombre que no es de agente (aunque su inodo coincida), no se toca
        other = f"{d}/bus"
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(other)
        srv.listen()
        self.addCleanup(srv.close)
        shutil.chown(other, USER)
        s2 = socket.socket(socket.AF_UNIX)
        s2.connect(other)
        s2.close()
        self.assertEqual([e for e in self.events() if e["hook"] == "agent"], [])

    def test_a_flood_of_user_namespaces_does_not_sweep_the_log(self):
        """S17: 2100 espacios de nombres de usuario seguidos ya no se llevan lo apuntado de los demás ganchos."""
        if "userns" not in self.kc.loaded:
            self.skipTest("núcleo sin userns_create (< 6.1)")
        self.as_admin(True)
        cmd = f"su {USER} -s /bin/sh -c \"{self.pycap} -c 'import os; os.setuid(0)'\""
        self.assertEqual(sh(cmd)[0], 0)                                   # apuntado (de quien administra)
        flood = ("import os\nfor i in range(2100):\n    p = os.fork()\n    if p == 0:\n        "
                 "os.unshare(os.CLONE_NEWUSER)\n        os._exit(0)\n    os.waitpid(p, 0)\n")
        d = tempfile.mkdtemp(prefix="arx-flood-", dir="/var/tmp")   # legible por la cuenta de pruebas (TMPDIR no)
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o755)
        script = os.path.join(d, "flood.py")
        with open(script, "w") as f:
            f.write(flood)
        os.chmod(script, 0o644)
        rc, out = sh(f"su {USER} -s /bin/sh -c 'python3 {script}'")
        self.assertEqual(rc, 0, out)
        got = self.events()
        self.assertTrue([e for e in got if e["hook"] == "setuid"], "lo apuntado antes se perdió")
        uns = [e for e in got if e["hook"] == "userns"]
        self.assertEqual(len(uns), 1)                                    # una entrada por cuenta
        self.assertGreaterEqual(uns[0]["n"], 2100)
        import pwd
        self.assertEqual(uns[0]["uid"], pwd.getpwnam(USER).pw_uid)

    def test_user_namespaces_are_recorded(self):
        if "userns" not in self.kc.loaded:
            self.skipTest("núcleo sin userns_create (< 6.1)")
        sh(f"su {USER} -s /bin/sh -c 'unshare -U true'")
        self.assertTrue([e for e in self.events() if e["hook"] == "userns" and not e["denied"]])


@unittest.skipUnless(_ready(), "root en Linux con bpf en lsm= y BTF")
class BpfLoads(unittest.TestCase):
    def test_a_bpf_program_from_a_session_that_does_not_administer(self):
        import ctypes

        from arx.modules import bpflsm as b
        from arx.modules import kguard, modguard
        maps = kguard.SessionMaps()
        self.addCleanup(maps.close)
        mg = modguard.ModGuard(maps=maps)
        self.addCleanup(mg.close)
        if not mg.bpf_loads:
            self.skipTest("sin bpf_get_current_task_btf")

        def load():
            insns = b.mov_imm(0, 0) + b.exit_()
            ibuf, lic = ctypes.create_string_buffer(insns, len(insns)), ctypes.create_string_buffer(b"GPL")
            a = b._attr([(0, "I", 1), (4, "I", 2), (8, "Q", ctypes.addressof(ibuf)), (16, "Q", ctypes.addressof(lic))])
            try:
                os.close(b._sys(b.BPF_PROG_LOAD, a))
                return True
            except b.BpfError:
                return False

        def mine():      # otros procesos de la máquina también cargan: el apunte de este
            return next(r for r in mg.loads() if r["kind"] == "bpf_load" and r["pid"] == os.getpid())
        lu = loginuid()
        mg.maps.set_accounts({0: 1}, {lu})
        mg.set(True, modguard.user_slice_id(), 0)
        mg.loads()                                       # la del segundo programa del propio ModGuard, ya con el primero puesto
        self.assertFalse(load())
        from arx.modules import kshield
        self.assertTrue(mg.off["who"], "el verificador no aceptó leer quién hace la carga")
        raw, = (v for k, v in b.map_items(mg.loads_fd, 8, modguard.LOADS_VALUE).items() if k[:4] == struct.pack("<I", os.getpid()))
        self.assertEqual(raw[modguard.L_EXE:modguard.L_EXE + 24], kshield.exe_key_of(sys.executable))
        with open("/proc/self/cgroup", encoding="ascii", newline="\n") as f:
            own = f.read().split("::", 1)[1].strip().lstrip("/")
        self.assertEqual(struct.unpack_from("<QQ", raw, modguard.L_PPID), (os.getppid(), b.cgroup_id(own)))
        rec = mine()
        self.assertEqual(rec["decision"], "denied")
        self.assertNotIn("manager", rec)
        slices = kguard.Accounts(judge=lambda uid: None).slices()
        mg.maps.set_accounts({0: 1, lu: slices.get(lu, 1)}, set())
        self.assertTrue(load())
        self.assertEqual(mine()["decision"], "admin")
        mg.maps.set_accounts({0: 1}, set(), slices)   # desconocida, dentro de su slice: solo se apunta
        self.assertTrue(load())
        self.assertEqual(mine()["decision"], "unknown")
        mg.maps.set_slices({})                          # sin su slice (S5): un servicio
        self.assertTrue(load())
        self.assertEqual(mine()["class"], "service")

    def test_what_the_kernel_does_not_grant_is_not_recorded(self):
        """bpfgrant: la petición de una cuenta sin capacidades (la que hace su systemd al arrancar) la contesta el
        núcleo; la de root, desde la misma sesión, la decide y la apunta Arx."""
        from arx.modules import bpflsm as b
        from arx.modules import kguard, modguard
        with open("/proc/sys/kernel/unprivileged_bpf_disabled", encoding="ascii") as f:
            if f.read().strip() == "0":
                self.skipTest("este núcleo deja cargar a cualquiera")
        maps = kguard.SessionMaps()
        self.addCleanup(maps.close)
        mg = modguard.ModGuard(maps=maps)
        self.addCleanup(mg.close)
        if mg.grant is None:
            self.skipTest("sin el gancho de la carga concedida")
        mg.maps.set_accounts({0: 1}, {loginuid()})
        mg.set(True, modguard.user_slice_id(), 0)
        mg.loads()                                       # la del segundo programa del propio ModGuard, ya con el primero puesto
        code = ("import ctypes, os, sys; sys.path.insert(0, %r)\n"
                "from arx.modules import bpflsm as b, ftguard\n"
                "i = b.mov_imm(0, 1) + b.exit_(); ib = ctypes.create_string_buffer(i, len(i))\n"
                "l = ctypes.create_string_buffer(b'GPL')\n"
                "a = b._attr([(0, 'I', 8), (4, 'I', 2), (8, 'Q', ctypes.addressof(ib)), (16, 'Q', ctypes.addressof(l))])\n"
                "if len(sys.argv) > 1: os.setgroups([]); os.setgid(65534); os.setuid(65534)\n"
                "try: b._sys(b.BPF_PROG_LOAD, a); print('ok')\n"
                "except b.BpfError as e: print(e.errno)\n") % os.path.join(os.path.dirname(__file__), "..", "src")
        for args, want in ((["x"], []), ([], [("denied", 8, 2)])):
            with self.subTest(args=args):
                out = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=60)
                self.assertEqual(out.stdout.strip(), str(b.EPERM), out.stderr)
                self.assertEqual([(e["decision"], e["prog_type"], e["insns"]) for e in mg.loads()], want)


@unittest.skipUnless(_ready(), "root en Linux, setcap y la cuenta de pruebas")
class Connector(unittest.TestCase):
    """privwatch con el conector de procesos de verdad: una escalada por una capacidad abusada, parada al momento."""
    # el directo; en dos pasos por el uid guardado (S1); setfsuid(0) (S1); en el hijo de un fork (S2)
    WAYS = {"directa": "import os, time; os.setuid(0); time.sleep(30)",
            "por el guardado": "import os, time; os.setresuid(-1, -1, 0); time.sleep(0.05); os.setuid(0); time.sleep(30)",
            "por el de ficheros": "import ctypes, time; ctypes.CDLL(None).setfsuid(0); time.sleep(30)",
            "en un hijo": "import os, time\nif os.fork() == 0: os.setuid(0)\ntime.sleep(30)"}
    ROUNDS = 5
    TOP_MS = 10

    def test_an_escalation_is_stopped_at_once(self):
        """De cada manera, varias veces. Lo que pasa del cambio a la parada lleva también lo que el sistema tarde en dar el
        aviso y el procesador: se mira en la mejor. Lo que gasta Arx en decidir no depende de eso, y se mira en todas,
        la primera incluida."""
        import pwd

        from arx.modules import execwatch, privwatch, procsig
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch.start()
        privwatch.set_admins({0}, nonadmins={pwd.getpwnam(USER).pw_uid})
        sock = execwatch._subscribe()
        self.addCleanup(sock.close)
        stop, send = threading.Event(), procsig.send
        turns, sent = [], []              # cada aviso leído: [cuándo, el procesador de ese hilo, cuándo acabó con él]

        def told(*a, **kw):
            done = send(*a, **kw)
            if threading.current_thread() is t:
                sent.append((time.monotonic_ns(), time.thread_time_ns()))
            return done

        def spent(latency_ms):
            """Del cambio a la parada: lo que ese hilo estuvo con un aviso, este o los de delante, y su procesador."""
            at, cpu = sent[0]
            since = at - latency_ms * 1e6
            busy = [x for x in turns if x[0] <= at and (x[2] or at) >= since]
            return sum(min(x[2] or at, at) - max(x[0], since) for x in busy) / 1e6, (cpu - busy[0][1]) / 1e6

        def listen():
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    data = sock.recv(1 << 16)
                except OSError:
                    continue
                turns.append([time.monotonic_ns(), time.thread_time_ns(), None])
                privwatch.feed(data, enforce=True)
                turns[-1][2] = time.monotonic_ns()
        t = threading.Thread(target=listen, daemon=True)
        seen = mock.patch.object(procsig, "send", told)
        seen.start()
        self.addCleanup(seen.stop)
        t.start()
        self.addCleanup(t.join, 30)
        self.addCleanup(stop.set)
        pycap = "/usr/local/bin/arx-cobk-pycap2"
        shutil.copy("/usr/bin/python3", pycap)
        self.addCleanup(os.unlink, pycap)
        sh(f"setcap cap_setuid+ep {pycap}")
        took = {}
        for way, code in self.WAYS.items():
            for _ in range(self.ROUNDS):
                privwatch.take()
                sent.clear()
                p = subprocess.Popen(["su", USER, "-s", "/bin/sh", "-c", f"exec {pycap} -c '{code}'"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                deadline = time.monotonic() + 10
                got = []
                while time.monotonic() < deadline and not got:
                    time.sleep(0.05)
                    got = [f for f in privwatch.take() if f["kind"] == "uid_elevation"]
                try:
                    self.assertTrue(got, f"sin aviso de escalada: {way}")
                    f = got[0]
                    self.assertTrue(f["target"]["stopped"], way)
                    with open(f"/proc/{f['target']['pid']}/stat") as fh:
                        self.assertEqual(fh.read().rsplit(")", 1)[1].split()[0], "T", way)
                    self.assertEqual(f["target"]["user"], USER)
                    took.setdefault(way, []).append((f["target"]["latency_ms"], *spent(f["target"]["latency_ms"])))
                finally:
                    sh(f"pkill -9 -f '{pycap} -c'")
                    p.kill()
                    p.wait()
        for way, all_ in took.items():
            print(f"núcleo {os.uname().release}: escalada {way}, ms hasta la parada (de ellos, en Arx; de procesador): "
                  + ", ".join(f"{a:.1f} ({b:.1f}; {c:.1f})" for a, b, c in all_), file=sys.stderr, flush=True)
        for way, all_ in took.items():
            self.assertLess(min(a for a, _, _ in all_), self.TOP_MS, (way, all_))
            self.assertLess(max(c for _, _, c in all_), self.TOP_MS, (way, all_))


@unittest.skipUnless(_ready(), "root en Linux")
class DeleteGroup(unittest.TestCase):
    def test_fid_events_of_a_real_rm(self):
        import ctypes

        from arx.modules import ransomware as r
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        fd = libc.fanotify_init(r.FAN_CLASS_NOTIF | r.FAN_NONBLOCK | r.FAN_REPORT_DIR_FID | r.FAN_REPORT_NAME,
                                os.O_RDONLY)
        if fd < 0:
            fd = libc.fanotify_init(r.FAN_CLASS_NOTIF | r.FAN_NONBLOCK | r.FAN_REPORT_FID, os.O_RDONLY)
        self.assertGreaterEqual(fd, 0)
        self.addCleanup(os.close, fd)
        d = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        self.assertEqual(libc.fanotify_mark(fd, r.FAN_MARK_ADD | r.FAN_MARK_FILESYSTEM, r.FAN_DELETE, r.AT_FDCWD,
                                            d.encode()), 0)
        for i in range(5):
            open(f"{d}/f{i}", "w").close()
        p = subprocess.run(["rm", "-f"] + [f"{d}/f{i}" for i in range(5)])
        self.assertEqual(p.returncode, 0)
        time.sleep(0.2)
        got = r.parse_fid(os.read(fd, 65536))
        self.assertGreaterEqual(len(got), 5)
        self.assertTrue(all(m & r.FAN_DELETE and k for m, _p, k, _n in got))
        self.assertEqual(len({k for _m, _p, k, _n in got}), 1)   # el mismo directorio
        _ = struct


if __name__ == "__main__":
    unittest.main()
