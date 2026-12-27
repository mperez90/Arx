"""Revisión 0.1.2 · gatefix3: arx-gate no lanza procesos, nunca.

Un hijo del gate que abre un fichero que el gate retiene, o que se queda a medias mientras el gate muere, es como se
colgaba; y cada proceso es superficie. Lo que antes lanzaba (`zpool status` para los discos de ZFS, `dpkg-query -S`
para saber si un programa es de un paquete) ahora no: los discos de ZFS se los pasa el guardián por su canal, y el
dueño de un programa sale de las listas de dpkg leídas en Python. Y una red de seguridad: crear un proceso desde el gate
falla con EPERM y se dice. El lab (lab/gate-restart-lab.sh) mira que el gate no tenga ningún hijo, también al cargar un
módulo.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-gatefix3-")
__import__("atexit").register(shutil.rmtree, _TMP, True)
# El estado y la configuración de este módulo, solo mientras corren sus pruebas (setUpModule y tearDownModule): unittest importa todos
# los módulos antes de correr ninguno, y lo puesto aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import kcover, kguard, pkgdb, selfprotect  # noqa: E402

ZFS_MOUNTINFO = ("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                 "40 22 0:52 / /tank rw,noatime - zfs tank rw,xattr\n")


class NeverAProcess(unittest.TestCase):
    def test_the_gate_refuses_every_way_to_start_a_process_and_says_where(self):
        """En otro intérprete (la red de seguridad cambia subprocess y os para todo el proceso)."""
        code = """
import os, subprocess, sys
sys.path.insert(0, %r)
os.environ["ARX_LANG"] = "en"
from arx.modules import gate, pkgdb
gate._forbid_processes()
assert pkgdb.NO_PROCESSES
def run():
    subprocess.run(["true"])
for attempt in (run, run,
                lambda: os.fork(),
                lambda: os.system("true"),
                lambda: os.posix_spawn("/bin/true", ["true"], dict(os.environ))):
    try:
        attempt()
        print("RAN")
    except PermissionError:
        print("REFUSED")
""" % SRC
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual([x for x in lines if x in ("RAN", "REFUSED")], ["REFUSED"] * 5)
        notes = [x for x in lines if "never runs processes" in x]
        self.assertEqual(len(notes), 4, notes)            # una vez por sitio: los dos subprocess.run son la misma línea
        self.assertIn("<string>:", notes[0])

    def test_zfs_disks_come_from_the_guard_not_from_zpool(self):
        with mock.patch.object(kguard, "_zfs_devices", side_effect=AssertionError("zpool desde el gate")), \
                mock.patch.object(kguard, "_rdev", lambda path: (8, 16) if path == "/dev/sdb" else None), \
                mock.patch.object(kguard, "_btrfs_devices", lambda sys_root: []):
            got = kguard.mounted_devs(ZFS_MOUNTINFO, sys_root=_TMP, swaps="Filename\n", zfs_devices=["/dev/sdb"])
        self.assertIn(kguard.kernel_dev(8, 16) | kguard.DEV_BLK << 32, got)
        self.assertTrue(kguard.zfs_mounted(ZFS_MOUNTINFO))
        self.assertFalse(kguard.zfs_mounted("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"))

    def test_the_gate_takes_the_zfs_disks_from_the_guard_state(self):
        import stat as st
        k = selfprotect.Keeper({})
        k._kc_at = {"mounted": 123.0}
        k.maps = None
        blocks = {"/dev/sdb", "/dev/disk/by-id/ata-X"}

        def fake_stat(path, *a, **kw):
            mode = st.S_IFBLK if path in blocks else st.S_IFREG
            return os.stat_result((mode | 0o600, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(k, "_session_maps", lambda: None), mock.patch.object(selfprotect.os, "stat", fake_stat):
            k.set_kernel_state([], [], zfs=["/dev/sdb", "/dev/disk/by-id/ata-X", "../etc/passwd", 7, "/dev/x\0y",
                                            "/dev/../etc/shadow", "/dev//sdb", "/dev/null-but-a-file"])
        self.assertEqual(k.zfs_devices, ["/dev/disk/by-id/ata-X", "/dev/sdb"])   # normalizadas y de bloques
        self.assertEqual(k._kc_at["mounted"], -1e9)        # se vuelven a mirar los montados en la vuelta siguiente
        self.assertEqual(k._zfs_now(), ["/dev/disk/by-id/ata-X", "/dev/sdb"])
        k.zfs_at -= kguard.TOLD_TTL_S + 1                  # sin noticias del guardián: caduca
        self.assertEqual(k._zfs_now(), [])

    def test_the_guard_sends_the_zfs_disks(self):
        sent = []
        saved = dict(kcover._state)
        self.addCleanup(lambda: (kcover._state.clear(), kcover._state.update(saved)))
        kcover._state.update(admins=None, sent=None, sent_at=None)
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": [], "fcaps": []}), \
                mock.patch.object(kguard, "zfs_mounted", lambda mountinfo=None: True), \
                mock.patch.object(kguard, "_zfs_devices", lambda: ["/dev/sdb"]), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: sent.append(req) or {"ok": True}):
            kcover._send_state(100.0)
        self.assertEqual(sent[0]["zfs"], ["/dev/sdb"])


class OwnersWithoutDpkgQuery(unittest.TestCase):
    """En el gate, el dueño de un programa sale de /var/lib/dpkg/info/*.list (sin `dpkg-query -S`)."""

    def setUp(self):
        self.info = tempfile.mkdtemp(dir=_TMP)
        for name, files in (("coreutils.list", ["/.", "/usr/bin/cat", "/usr/bin/ls"]),
                            ("libc6:arm64.list", ["/usr/lib/aarch64-linux-gnu/libc.so.6"])):
            with open(os.path.join(self.info, name), "w") as f:
                f.write("\n".join(files) + "\n")
        for name, value in (("INFO_DIR", self.info), ("NO_PROCESSES", True)):
            p = mock.patch.object(pkgdb, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(pkgdb, "_q", side_effect=AssertionError("dpkg-query desde el gate"))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(pkgdb, "backend", lambda: "dpkg")
        p.start()
        self.addCleanup(p.stop)
        pkgdb.clear()
        self.addCleanup(pkgdb.clear)
        pkgdb._list_scans.clear()
        self.addCleanup(pkgdb._list_scans.clear)

    def test_owners_from_the_lists(self):
        got = pkgdb._search_lists(["/usr/bin/cat", "/usr/lib/aarch64-linux-gnu/libc.so.6", "/tmp/x"])
        self.assertEqual(got, {"/usr/bin/cat": "coreutils", "/usr/lib/aarch64-linux-gnu/libc.so.6": "libc6:arm64"})
        with mock.patch.object(pkgdb, "generation", lambda: None):
            self.assertEqual(pkgdb.owners(["/usr/bin/ls", "/opt/evil"]), {"/usr/bin/ls": "coreutils",
                                                                         "/opt/evil": None})

    def test_only_newline_separates_paths_and_scans_are_capped(self):
        with open(os.path.join(self.info, "trick.list"), "w") as f:
            f.write("/usr/bin/evil\x1c/usr/bin/cat\n")         # splitlines lo partiría en dos rutas
        pkgdb._list_scans.clear()
        got = pkgdb._search_lists(["/usr/bin/evil", "/usr/bin/cat"])
        self.assertNotIn("/usr/bin/evil", got)
        self.assertEqual(got["/usr/bin/cat"], "coreutils")
        for _ in range(pkgdb.LIST_SCANS_PER_MIN - 1):
            pkgdb._search_lists(["/usr/bin/ls"])
        with self.assertRaises(pkgdb.NoAnswer):                    # el tope por minuto: NoAnswer, no «de nadie»
            pkgdb._search_lists(["/usr/bin/ls"])
        pkgdb._list_scans.clear()

    def test_an_unreadable_list_is_no_answer_never_no_package(self):
        os.chmod(self.info, 0)
        self.addCleanup(os.chmod, self.info, 0o755)
        if os.access(self.info, os.R_OK):   # root lo lee igual
            self.skipTest("como root, el directorio se lee igual")
        with self.assertRaises(pkgdb.NoAnswer):
            pkgdb._search_lists(["/usr/bin/cat"])


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()


CHILD = r"""
import ctypes, os, socket, subprocess, sys, threading, time
sys.path.insert(0, %(src)r)
os.environ["ARX_LANG"] = "en"
from arx.modules import gate
python = %(python)s
if python:
    gate._forbid_processes()
if not gate._seccomp_no_processes():
    print("NOSECCOMP", gate._seccomp_state["why"]); sys.exit(0)
out = {}
# antes del filtro no había hilos; uno nuevo ya nace con él (TSYNC y herencia), y los hilos funcionan
res = []
ts = [threading.Thread(target=lambda: res.append(threading.get_native_id())) for _ in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]
out["threads"] = len(set(res)) == 8
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(4) as ex:
    out["pool"] = sorted(ex.map(lambda x: x * 2, range(6))) == [0, 2, 4, 6, 8, 10]
def blocked(fn):
    try:
        r = fn()
        return r not in (0, None) and r != b"x\n"   # system() devuelve -1 si no puede crear el proceso
    except OSError:
        return True
out["fork"] = blocked(lambda: os.fork() and 0)
out["subprocess"] = blocked(lambda: subprocess.run(["true"]).returncode)
out["libc_system"] = blocked(lambda: ctypes.CDLL(None).system(b"true"))
def mp():
    import multiprocessing as m
    p = m.get_context("spawn").Process(target=print); p.start(); p.join(); return p.exitcode
out["multiprocessing"] = blocked(mp)
# gatefix5: ni engancharse a otro proceso ni leer o escribir su memoria (sin el filtro: ESRCH / 0)
calls = gate.SECCOMP_ABIS[gate._seccomp_state["abi"]][2]
lc = ctypes.CDLL(None, use_errno=True); lc.syscall.restype = ctypes.c_long
def eperm(rc):
    return rc == -1 and ctypes.get_errno() == 1
out["ptrace"] = eperm(lc.syscall(calls["ptrace"], 3, os.getpid(), 0, 0))            # PTRACE_PEEKUSER
out["process_vm_readv"] = eperm(lc.syscall(calls["process_vm_readv"], os.getpid(), None, 0, None, 0, 0))
out["process_vm_writev"] = eperm(lc.syscall(calls["process_vm_writev"], os.getpid(), None, 0, None, 0, 0))
out["log_flag"] = gate._seccomp_state["log"]
# lo que el gate sí usa: datagramas a un socket unix (sd_notify) y el bus del sistema (D-Bus)
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
a.send(b"WATCHDOG=1"); out["sd_notify"] = b.recv(64) == b"WATCHDOG=1"
bus = "/run/dbus/system_bus_socket"
if os.path.exists(bus):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5); s.connect(bus)
    s.sendall(b"\0AUTH EXTERNAL " + str(os.getuid()).encode().hex().encode() + b"\r\n")
    out["dbus"] = s.recv(256).startswith(b"OK ")
status = open("/proc/self/status").read()
out["all_threads_filtered"] = all("Seccomp:\t2" in open("/proc/self/task/%%s/status" %% t).read()
                                  for t in os.listdir("/proc/self/task"))
print("RESULT", " ".join("%%s=%%s" %% kv for kv in sorted(out.items())))
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "seccomp es de Linux")
class KernelBarrier(unittest.TestCase):
    """gatefix4: la red es BARRERA. El filtro seccomp (TSYNC) niega fork, vfork, execve, execveat y clone sin
    CLONE_THREAD, y clone3 con ENOSYS; los hilos (glibc vuelve a clone), sd_notify y D-Bus siguen. En otro
    intérprete: el filtro no se quita."""

    def run_child(self, python: bool) -> dict:
        r = subprocess.run([sys.executable, "-c", CHILD % {"src": SRC, "python": python}], capture_output=True,
                           text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        if "NOSECCOMP" in r.stdout:
            self.skipTest("sin seccomp aquí: " + r.stdout.strip())
        line = next(x for x in r.stdout.splitlines() if x.startswith("RESULT"))
        return dict(kv.split("=") for kv in line.split()[1:])

    def test_the_kernel_stops_every_new_process_even_without_the_python_net(self):
        got = self.run_child(python=False)
        self.assertTrue(all(v == "True" for v in got.values()), got)

    def test_with_both_nets(self):
        got = self.run_child(python=True)
        self.assertTrue(all(v == "True" for v in got.values()), got)


class SeccompProgram(unittest.TestCase):
    def test_programs_jump_only_forward_and_end_in_returns(self):
        import struct as st
        from arx.modules import gate
        for abi in ("x86_64", "aarch64", "i386", "arm", "ppc64le", "s390x", "riscv64"):
            prog = gate.seccomp_program(abi)
            ins = [st.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
            for i, (code, jt, jf, _k) in enumerate(ins):
                if code & 0x07 == 0x05:   # BPF_JMP
                    self.assertLess(i + 1 + max(jt, jf), len(ins))
            self.assertEqual(ins[-1][0], 0x06)
            self.assertIn((0x06, 0, 0, 0x00050000 | 38), ins)     # ENOSYS de Linux para clone3
            self.assertEqual(ins[1][3], gate.SECCOMP_ABIS[abi][0])  # la ABI, lo primero
            denied = {k for code, _jt, _jf, k in ins if code == 0x15}
            for call in ("execve", "ptrace", "process_vm_readv", "process_vm_writev"):
                self.assertIn(gate.SECCOMP_ABIS[abi][2][call], denied, (abi, call))
        self.assertIsNone(gate.seccomp_program("mips"))

    def test_the_abi_is_the_interpreters_not_the_kernels(self):
        """gatefix5: un Python de 32 bits sobre un núcleo de 64 llama con los números de su ABI; con el filtro de la
        otra, todo daría EPERM. Por su cabecera ELF, contrastada con sys.maxsize y el núcleo; si no casa, ninguna."""
        import struct as st
        from arx.modules import gate
        d = tempfile.mkdtemp(dir=_TMP)

        def elf(bits, machine):
            p = os.path.join(d, f"py{bits}-{machine}")
            with open(p, "wb") as f:
                # e_ident (16), e_type (2), e_machine (2)
                f.write(b"\x7fELF" + bytes([1 if bits == 32 else 2, 1]) + b"\0" * 10 + st.pack("<HH", 2, machine))
            return p
        big, small = 2 ** 63 - 1, 2 ** 31 - 1
        cases = [((64, 62), big, "x86_64", "x86_64"), ((64, 183), big, "aarch64", "aarch64"),
                 ((32, 3), small, "x86_64", "i386"), ((32, 3), small, "i686", "i386"),
                 ((32, 40), small, "aarch64", "arm"), ((32, 40), small, "armv7l", "arm"),
                 ((32, 62), small, "x86_64", None),            # x32: no se conoce
                 ((64, 62), small, "x86_64", None),            # ELF y sys.maxsize no casan
                 ((64, 183), big, "x86_64", None),             # un aarch64 sobre un núcleo x86_64 (qemu-user)
                 ((64, 8), big, "mips64", None)]
        for (bits, machine), maxsize, kernel, want in cases:
            abi, why = gate.interpreter_abi(elf(bits, machine), maxsize=maxsize, machine=kernel)
            self.assertEqual(abi, want, (bits, machine, kernel, why))
            if want is None:
                self.assertTrue(why)
        self.assertEqual(gate.interpreter_abi(os.path.join(d, "nada"))[0], None)
