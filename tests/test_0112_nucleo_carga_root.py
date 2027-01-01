"""0.1.2 · núcleos: cada programa que Arx carga en el núcleo entra y se engancha en ESTE núcleo.

La CI lo corre como root en varios núcleos recientes (scripts/ci-root-vm.sh y .github/workflows/kernels.yml). Cada cargador
se construye entero, como lo construye Arx, y lo que se le pide al núcleo se compara con la lista de sus programas, que
sale de las tablas del propio módulo. Falla, con el motivo del núcleo y el registro del verificador, si un programa no
entra, si no se engancha, si no se llegó a pedir (el núcleo no tiene su gancho) o si entró una variante de reserva porque
rechazó la primera. Lo que solo tienen los núcleos desde una versión está en SINCE, con su porqué: un núcleo más viejo puede
no traerlo, no rechazarlo. Y de cada núcleo se pide exactamente la variante que le toca (los que resumen un fichero, 5.18).

La lista de cargadores (COVERED) la comprueba una guardiana que lee el código, también sin root."""
import os

os.environ["ARX_LANG"] = "es"

import collections  # noqa: E402
import contextlib  # noqa: E402
import ctypes  # noqa: E402
import importlib  # noqa: E402
import inspect  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import platform  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

import test_0112_crear_en_el_nucleo as made  # noqa: E402
from arx import cgroupfs, config  # noqa: E402
from arx.modules import (bindtrace, bpflsm, bpfring, cryptprobe, custodybook, dnsasked, kbrake, keepguard, kguard, kshield, landtrace, modguard, origin,  # noqa: E402
                         hookmode, ownmark, piprun, procguard, readerlog, resumeguard, rushguard, smbprobe, sysctlguard, tpmlock,
                         unitchain, webopen)

PINS = "/sys/fs/bpf/arx-load-test"
CGROUP2 = next((p for p in ("/sys/fs/cgroup/unified", "/sys/fs/cgroup") if os.path.isdir(p)), None)     # híbrido o solo él
LOG_SHOWN = 6000                     # del registro del verificador, lo último: ahí está el motivo
COST_MAX = 500_000                   # de las instrucciones que el verificador recorre como mucho (un millón), la mitad

# (fichero, lo que carga) → la prueba que lo construye
COVERED = {
    ("modules/bpflsm.py", "Enforcer"): "test_enforcer",
    ("modules/bpflsm.py", "SelfGuard"): "test_self_guard",
    ("modules/procguard.py", "ProcGuard"): "test_self_guard",
    ("modules/bpflsm.py", "SecretGuard"): "test_secret_guard",
    ("modules/bpflsm.py", "Cg2Watch"): "test_cg2_watch",
    ("modules/bpflsm.py", "_known_programs"): "test_secret_guard",   # los mismos SEC_PROGRAMS, para comparar sus tags
    ("modules/kshield.py", "Lineage"): "test_lineage_and_cover",
    ("modules/execscript.py", "Scripts"): "test_lineage_and_cover",
    ("modules/execscript.py", "Kept"): "test_lineage_and_cover",             # lo que cargan Scripts y unithome.Homes
    ("modules/unithome.py", "Homes"): "test_lineage_and_cover",              # los de unitchain, que van a ganchos del LSM
    ("modules/kguard.py", "KernelCover"): "test_lineage_and_cover",
    ("modules/kshield.py", "ValuableBrake"): "test_tree_brake",
    ("modules/modguard.py", "ModGuard"): "test_module_guard",
    ("modules/kbrake.py", "Brake"): "test_brake",
    ("modules/resumeguard.py", "Still"): "test_still",
    ("modules/rushguard.py", "Burst"): "test_burst",
    ("modules/landtrace.py", "Trace"): "test_landlock_trace",
    ("modules/bindtrace.py", "BindTrace"): "test_bind_trace",
    ("modules/dnsasked.py", "Asked"): "test_dns_asked",
    ("modules/readerlog.py", "ReaderLog"): "test_reader_log",
    ("modules/ownmark.py", "Grants"): "test_own_mark",
    ("modules/sysctlguard.py", "new_value_number"): "test_sysctl_guard",
    ("modules/webopen.py", "start"): "test_web_open",
    ("modules/piprun.py", "start"): "test_pip_run",
    ("modules/origin.py", "_raw"): "test_origin",
    ("modules/origin.py", "_load_files"): "test_origin",
    ("modules/origin.py", "_fentry_resets"): "test_closed_ports",
    ("modules/origin.py", "_kprobe_resets"): "test_closed_ports",
    ("modules/smbprobe.py", "_attach"): "test_smb_probe",
    ("modules/smbprobe.py", "_hook_ptrace"): "test_smb_probe",
    ("modules/smbprobe.py", "_hook_task_free"): "test_smb_probe",
    ("modules/tpmlock.py", "_guard"): "test_tpm_once",
    ("modules/cryptprobe.py", "_load"): "test_crypt_probe",
    ("modules/custodybook.py", "Book"): "test_custody_book",
}
# programa → (el núcleo que lo trae seguro, por qué uno más viejo no lo tiene o no toma su primera variante)
SINCE = {
    "arx_kc_setgroups": ((6, 0), "el gancho task_fix_setgroups; antes, arx_kc_sgroups_f en su lugar"),
    "arx_kc_userns": ((6, 1), "el gancho userns_create"),
    "arx_vt_ftruncate": ((6, 2), "el gancho file_truncate"),
    "arx_brk_ftruncate": ((6, 2), "el gancho file_truncate"),
    "arx_self_tpmf": ((6, 2), "el gancho file_truncate"),
    "arx_tree_ftrunc": ((6, 2), "el gancho file_truncate"),
    "arx_ks_exe_acl": ((6, 2), "el gancho inode_set_acl; antes, una ACL entra por setxattr"),
    "arx_ks_exe_rmac": ((6, 2), "el gancho inode_remove_acl; antes, una ACL se quita por removexattr"),
    "arx_vt_ioctl32": ((6, 8), "el gancho file_ioctl_compat"),
    "arx_sec_ioctl32": ((6, 8), "el gancho file_ioctl_compat"),
}


def running() -> tuple[int, int]:
    return tuple(int(n) for n in platform.release().split("-")[0].split(".")[:2])


def older(name: str, kernel: tuple[int, int] | None = None) -> bool:
    """¿Es ese programa de los que este núcleo puede no tener, por viejo?"""
    since = {n[:15]: v for n, (v, _why) in SINCE.items()}.get(name[:15])
    return since is not None and (kernel or running()) < since


def unexpected(why: dict, *heads: str) -> dict:
    """De lo que el propio cargador dice que le falta, lo que en este núcleo no tiene que faltar."""
    return {k: v for k, v in why.items() if not any(older(h + k) for h in heads)}


def _ready() -> bool:
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or not os.path.exists(bpflsm.BTF_PATH):
        return False
    return hookmode.decides()


def swaps(*names: str) -> tuple:
    """Los programas que solo hacen falta donde el núcleo no llama dos veces por un intercambio de nombres."""
    return names if hookmode.mode() == hookmode.FMODRET else ()


class Asked:
    """Un programa pedido al núcleo: su nombre, cuántas instrucciones, cuántas recorrió el verificador para decidirlo
    (None: no lo dijo), si entró y, si no, el motivo y el registro."""

    def __init__(self, name: str, insns: int, error=None):
        self.name, self.insns, self.error, self.attached, self.cost = name, insns, error, False, None


class Watch:
    """Lo que se le pide al núcleo mientras se construye un cargador, y qué contestó."""

    def __init__(self):
        self.asked: list[Asked] = []
        self.by_fd: dict[int, Asked] = {}
        self.cost: int | None = None

    def counting(self, real):
        """En la carga sin registro, el de lo que le costó (BPF_LOG_STATS), que no se lo encarece."""
        def ask(cmd, attr):
            if cmd != bpflsm.BPF_PROG_LOAD or struct.unpack_from("<I", attr, 24)[0]:
                return real(cmd, attr)
            log, a = ctypes.create_string_buffer(1 << 16), bytearray(attr)
            struct.pack_into("<IIQ", a, 24, bpflsm.BPF_LOG_STATS, len(log), ctypes.addressof(log))
            self.cost = None
            try:
                return real(cmd, bytes(a))
            finally:
                if said := re.search(rb"processed (\d+) insns", log.value):
                    self.cost = int(said[1])
        return ask

    def loading(self, real):
        sig = inspect.signature(real)

        def load(*args, **kw):
            given = sig.bind(*args, **kw)
            given.apply_defaults()
            one = Asked(bytes(given.arguments["name"])[:15].decode(), len(given.arguments["insns"]) // 8)
            self.asked.append(one)
            try:
                got = real(*args, **kw)
            except bpflsm.BpfError as e:
                one.error = e
                raise
            finally:
                one.cost, self.cost = self.cost, None
            self.by_fd[got[0] if isinstance(got, tuple) else got] = one
            return got
        return load

    def attaching(self, real, at: int = 0):
        def hook(*args):
            one = self.by_fd.get(args[at])
            try:
                link = real(*args)
            except OSError as e:
                if one is not None:
                    one.error = e
                raise
            if one is not None:
                one.attached = True
            return link
        return hook

    @contextlib.contextmanager
    def on(self):
        with contextlib.ExitStack() as st:
            # (_raw_load pide por prog_load)
            for mod, name, how in ((bpflsm, "_sys", self.counting), (bpflsm, "prog_load", self.loading), (bpflsm, "attach", self.attaching),
                                   (kshield, "_raw_attach", self.attaching), (ownmark, "_link", self.attaching),
                                   (origin, "_iter_link", self.attaching),
                                   (origin, "_kprobe", lambda real: self.attaching(real, at=1)),
                                   (sysctlguard, "attach", lambda real: self.attaching(real, at=1))):
                st.enter_context(mock.patch.object(mod, name, how(getattr(mod, name))))
            yield self

    def wrong(self, want, kernel: tuple[int, int] | None = None) -> list[str]:
        """Lo que no es como tiene que ser en ese núcleo (el que corre), programa a programa."""
        want = collections.Counter(n[:15] for n in want)
        out = [f"{n}: se cargó y no está en la lista de esta prueba" for n in
               sorted({a.name for a in self.asked} - set(want))]
        for name, n in sorted(want.items()):
            tries = [a for a in self.asked if a.name == name]
            for a in tries:
                if a.error is not None:
                    log = getattr(a.error, "verifier_log", "")[-LOG_SHOWN:]
                    out.append(f"{name} ({a.insns} instrucciones): el núcleo no lo aceptó: {a.error}\n{log}")
                elif (a.cost or 0) > COST_MAX:
                    out.append(f"{name} ({a.insns} instrucciones): el verificador recorre {a.cost} para aceptarlo: un "
                               "cambio pequeño lo dejaría fuera")
            good = sum(a.attached for a in tries)
            if good < n and (tries or not older(name, kernel)):
                out.append(f"{name}: " + ("no se pidió al núcleo" if not tries else
                                          f"enganchados {good} de {n}, con {len(tries)} intentos"))
        return out


class TheReport(unittest.TestCase):
    """Watch, con un núcleo de mentira: qué cuenta como mal y que el motivo sale entero."""

    def run_with(self, want, refuse=(), detach=(), names=("arx_one", "arx_two"), kernel=(6, 12)):
        w = Watch()
        fds = iter(range(1000, 2000))
        given = {}

        def prog_load(insns, attach_btf_id, name=b"arx_gate_tmpfs", flags=0, prog_type=None, attach_type=None):
            if name.decode() in refuse:
                raise bpflsm.verifier_error(bpflsm.BpfError(13, "Permission denied"),
                                            b"0: R1=ctx()\nR2 invalid mem access 'untrusted_ptr_or_null_'\n"
                                            b"processed 3 insns (limit 1000000)\n")
            fd = next(fds)
            given[fd] = name.decode()
            return fd, ""

        def attach(fd):
            if given[fd] in detach:
                raise bpflsm.BpfError(22, "Invalid argument")
            return next(fds)
        with mock.patch.object(bpflsm, "prog_load", prog_load), mock.patch.object(bpflsm, "attach", attach), w.on():
            for n in names:
                with contextlib.suppress(bpflsm.BpfError):
                    bpflsm.attach(bpflsm.prog_load(b"\0" * 16, 7, n.encode())[0])
        return w.wrong(want, kernel)

    def test_all_in(self):
        self.assertEqual(self.run_with(["arx_one", "arx_two"]), [])

    def test_refused_says_why(self):
        got = self.run_with(["arx_one", "arx_two"], refuse=("arx_two",))
        self.assertEqual(len(got), 2, got)
        self.assertIn("arx_two (2 instrucciones)", got[0])
        self.assertIn("R2 invalid mem access 'untrusted_ptr_or_null_'", got[0].split("\n", 1)[0])
        self.assertIn("0: R1=ctx()", got[0].split("\n", 1)[1])
        self.assertIn("enganchados 0 de 1", got[1])

    def test_refused_first_and_then_in_is_said_too(self):
        with mock.patch.object(bpflsm, "verifier_error", side_effect=[bpflsm.BpfError(13, "una vez")]):
            seen = []

            def once(name):
                seen.append(name)
                return len(seen) == 1
            refuse = mock.MagicMock(__contains__=lambda _s, n: once(n))
            got = self.run_with(["arx_one"], refuse=refuse, names=("arx_one", "arx_one"))
        self.assertEqual(len(got), 1, got)
        self.assertIn("una vez", got[0])
        for kernel in ((6, 0), (6, 1)):              # que un núcleo viejo no tenga su gancho no es que lo rechace
            with self.subTest(kernel=kernel), mock.patch.dict(SINCE, {"arx_one": ((6, 1), "su porqué")}), \
                    mock.patch.object(bpflsm, "verifier_error", side_effect=[bpflsm.BpfError(13, "una vez")]):
                seen.clear()
                got = self.run_with(["arx_one"], refuse=refuse, names=("arx_one", "arx_one"), kernel=kernel)
                self.assertEqual(len(got), 1, got)

    def test_in_but_not_attached(self):
        got = self.run_with(["arx_one", "arx_two"], detach=("arx_one",))
        self.assertEqual(len(got), 2, got)
        self.assertIn("Invalid argument", got[0])
        self.assertIn("arx_one: enganchados 0 de 1", got[1])

    def test_too_dear_for_the_verifier(self):
        """Lo que recorrió sale de su registro, sin pedir el paso a paso; uno rechazado dice su motivo, no lo que costó."""
        levels = []

        def ask(cmd, attr):
            if cmd != bpflsm.BPF_PROG_LOAD:                  # qué programa es: aquí no hay ninguno
                raise bpflsm.BpfError(9, "")
            level, size, ptr = struct.unpack_from("<IIQ", attr, 24)
            levels.append(level)
            said = f"{'back-edge' + chr(10) if refused else ''}processed {cost} insns (limit 1000000) max_states 3\n".encode()
            ctypes.memmove(ptr, said + b"\0", min(size, len(said) + 1))
            if refused:
                raise bpflsm.BpfError(7, "Argument list too long")
            return 9
        for cost, refused, said in ((COST_MAX, False, []), (COST_MAX + 1, False, [f"recorre {COST_MAX + 1} para"]),
                                    (COST_MAX + 1, True, ["back-edge"])):
            w = Watch()
            with self.subTest(cost=cost, refused=refused), mock.patch.object(bpflsm, "_sys", ask), \
                    mock.patch.object(bpflsm, "attach", lambda fd: 10), w.on():
                with contextlib.suppress(bpflsm.BpfError):
                    bpflsm.attach(bpflsm.prog_load(b"\0" * 16, 7, b"arx_one")[0])
                got = w.wrong(["arx_one"])
                self.assertEqual([x for x in said if x not in "".join(got)], [], got)
                self.assertEqual((len(got), w.asked[0].cost), (len(said) + refused, cost))
        self.assertEqual(levels, [bpflsm.BPF_LOG_STATS] * 3 + [1])

    def test_not_asked_and_not_listed(self):
        self.assertEqual(self.run_with(["arx_one", "arx_three"]),
                         ["arx_two: se cargó y no está en la lista de esta prueba", "arx_three: no se pidió al núcleo"])
        self.assertEqual(self.run_with(["arx_one", "arx_one", "arx_two"]),
                         ["arx_one: enganchados 1 de 2, con 1 intentos"])

    def test_what_an_older_kernel_does_not_have(self):
        with mock.patch.dict(SINCE, {"arx_three": ((6, 1), "su gancho"), "arx_two": ((6, 1), "su gancho")}):
            want = ["arx_one", "arx_two", "arx_three"]
            self.assertEqual(self.run_with(want, kernel=(5, 15)), [])                  # tenerlo tampoco es un fallo
            self.assertEqual(self.run_with(want, kernel=(6, 1)), ["arx_three: no se pidió al núcleo"])
            self.assertEqual(len(self.run_with(want, refuse=("arx_two",), kernel=(5, 15))), 2)      # lo tiene y no lo acepta
            with mock.patch(f"{__name__}.running", lambda: (5, 15)):
                self.assertEqual(unexpected({"two": "x", "four": "y"}, "arx_"), {"four": "y"})


@unittest.skipUnless(_ready(), "pide root y un núcleo que deje decidir a los programas (hookmode)")
class ThePinnedSet(unittest.TestCase):
    """El conjunto de códigos, fijado de verdad en bpffs."""

    def test_it_keeps_the_name_it_was_given(self):
        """Fijado con el nombre que el gate anotó antes: secret_sets lo lista y el gate siguiente lo adopta entero."""
        name = bpflsm.new_set_name()
        g = bpflsm.SecretGuard.create((os.getpid(), kshield.start_ticks(os.getpid())), name=name)
        try:
            self.assertEqual(os.path.basename(g.path), name)
            self.assertIn(g.path, bpflsm.secret_sets())
            again = bpflsm.SecretGuard.adopt(g.path, g.ids)
            try:
                self.assertEqual(again.ids, g.ids)
            finally:
                again.close()
        finally:
            g.unpin()
        self.assertNotIn(name, [os.path.basename(p) for p in bpflsm.secret_sets()])

    def test_the_copy_of_its_mount_in_another_namespace(self):
        """Quitar la copia del bpffs en el espacio de montajes de un proceso se deja y no llega al del servidor; quitar el
        del servidor, desde ahí o desde fuera, se niega y se apunta. Esta prueba es el gate; los demás no están."""
        mounted = bpflsm.bpffs_mount_id(bpflsm.pin_root(), os.stat(bpflsm.pin_root()).st_dev)
        self.assertNotEqual(mounted, bpflsm.MOUNT_UNKNOWN)
        g = bpflsm.SecretGuard.create((os.getpid(), kshield.start_ticks(os.getpid())), name=bpflsm.new_set_name())
        umount, seen = ["umount", bpflsm.pin_root()], {}

        def run(*cmd):
            got = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            noted = [a for a in bpflsm.drain_tries(g.fds["tries"], seen)[0] if a["sig"] == bpflsm.PIN_MARK]
            self.assertTrue(os.path.isfile(os.path.join(g.path, "who")), f"{cmd}: el conjunto sigue fijado")
            return got.returncode, noted, got.stderr
        try:
            whole = bpflsm.file_key(bpflsm.kernel_dev(os.stat(g.path).st_dev), 0)
            pins = bpflsm.map_items(g.fds["pins"], 16, 4, bpflsm.MAX_PINS)
            self.assertEqual(pins[whole], struct.pack("<I", mounted))
            for how in ("slave", "private"):
                code, noted, err = run("unshare", "-m", "--propagation", how, *umount)
                self.assertEqual((code, noted), (0, []), (how, err))
            # systemd con PrivateNetwork=yes: un /sys nuevo, sin el heredado
            code, noted, err = run("systemd-run", "--quiet", "--wait", "-p", "PrivateNetwork=yes", "true")
            self.assertEqual((code, noted), (0, []), err)
            for cmd in (umount, ["unshare", "-m", "--propagation", "unchanged", *umount]):
                code, noted, err = run(*cmd)
                self.assertNotEqual(code, 0, cmd)
                self.assertTrue(noted, (cmd, err))
            # testigo: sin saber cuál es el del servidor, tampoco se quita la copia; el repaso del gate lo vuelve a poner
            bpflsm.map_update(g.fds["pins"], whole, struct.pack("<I", bpflsm.MOUNT_UNKNOWN))
            code, noted, err = run("unshare", "-m", "--propagation", "slave", *umount)
            self.assertNotEqual(code, 0)
            self.assertTrue(noted, err)
            version = subprocess.run(["systemctl", "--version"], capture_output=True, text=True, timeout=30).stdout.split()
            if len(version) > 1 and version[1].isdigit() and int(version[1]) >= 257:
                # testigo: desde systemd 257, ese servicio de verdad quita la copia que hereda
                self.assertTrue(run("systemd-run", "--quiet", "--wait", "-p", "PrivateNetwork=yes", "true")[1])
            self.assertEqual(g.hold_mount(), mounted)
            self.assertEqual(run("unshare", "-m", "--propagation", "slave", *umount)[:2], (0, []))
        finally:
            g.unpin()


# El gate de la prueba, en su propio proceso: hace el conjunto, registra al guardián que se le dice y cierra el directorio
GATE = """
import json, os, sys
from arx.modules import bpflsm, kshield
where, name, guard = sys.argv[1], sys.argv[2], (int(sys.argv[3]), bpflsm.ROLE_GUARD, int(sys.argv[4]))
me = (os.getpid(), kshield.start_ticks(os.getpid()))
hooked, attach = [], bpflsm.attach
def after(fd):
    hooked.append(g_who())
    return attach(fd)
made, create = {}, bpflsm.sec_map_create
def noted(key):
    made[key] = create(key)
    return made[key]
def g_who():
    mine = bpflsm.who_key(me[0], bpflsm.ROLE_GATE, me[1])
    return mine in bpflsm.map_items(made["who"], 16, 4, bpflsm.MAX_WHO) and \\
        mine in bpflsm.map_items(made["lead"], 4, 16, 2).values()
bpflsm.attach, bpflsm.sec_map_create = after, noted
g = bpflsm.SecretGuard.create(me, name=name)
g.set_who({(me[0], bpflsm.ROLE_GATE, me[1]), guard})
fd = os.open(where, os.O_RDONLY | os.O_DIRECTORY)
dev = bpflsm.super_dev_of(fd)
g.set_roots([(os.fstat(fd).st_ino, bpflsm.kernel_dev(os.fstat(fd).st_dev) if dev is None else dev, bpflsm.TREE_ROOT)])
print(json.dumps({"path": g.path, "ids": g.ids, "hooked": [len(hooked), all(hooked)]}), flush=True)
sys.stdin.read()
"""


@unittest.skipUnless(_ready(), "pide root y un núcleo que deje decidir a los programas (hookmode)")
class TheHandover(unittest.TestCase):
    """Los árboles de Arx sin gate, entre uno y otro: el guardián registrado escribe lo suyo; los demás, no."""

    def with_leave(self, g, where, name):
        """Otro proceso borra `name` con una autorización de una vez de `g`: su código de salida."""
        p = subprocess.Popen([sys.executable, "-I", "-c", "import os, sys; sys.stdin.read(1); os.unlink(sys.argv[1])",
                              os.path.join(where, name)], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
        fd = os.open(where, os.O_RDONLY | os.O_DIRECTORY)
        try:
            g.allow_once(p.pid, kshield.start_ticks(p.pid), os.fstat(fd).st_ino, bpflsm.kernel_dev_of(fd), name,
                         time.monotonic_ns() + 30 * 10**9)
        finally:
            os.close(fd)
            p.communicate(b"x", timeout=60)
        return p.returncode

    def test_the_guardian_works_while_there_is_no_gate(self):
        me, name = (os.getpid(), kshield.start_ticks(os.getpid())), bpflsm.new_set_name()
        where = tempfile.mkdtemp(prefix="arx-trees-", dir="/var/tmp")
        self.addCleanup(shutil.rmtree, where, True)
        for i in range(60):
            with open(os.path.join(where, f"f{i}"), "w", encoding="ascii") as f:
                f.write("x")
        left = iter(range(60))

        def other(*cmd):                     # uno cualquiera de root: ni gate ni guardián
            return subprocess.run([*cmd, os.path.join(where, f"f{next(left)}")], capture_output=True, timeout=60).returncode

        def mine():
            os.unlink(os.path.join(where, f"f{next(left)}"))
            at = os.path.join(where, f"f{next(left)}")
            os.rename(at, at + ".new")
        gate = subprocess.Popen([sys.executable, "-W", "ignore", "-c", GATE, where, name, *map(str, me)], text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
        self.addCleanup(gate.stdout.close)
        self.addCleanup(gate.stdin.close)
        g = None
        try:
            got = json.loads(gate.stdout.readline())
            self.assertTrue(got["hooked"][0] and got["hooked"][1], "registrado antes de enganchar el primero")
            self.assertNotEqual(other("rm", "-f"), 0, "con el gate vivo")
            mine()
            gate.kill()
            gate.wait(60)
            g = bpflsm.SecretGuard.adopt(got["path"], got["ids"])          # el guardián lo sujeta, como hand_set
            at = struct.pack("<I", bpflsm.LEFT_AT)
            for _ in range(100):                                           # el núcleo apunta su muerte al soltar la tarea
                if at in bpflsm.map_items(g.fds["left"], 4, 8, 4):
                    break
                time.sleep(0.1)
            else:
                self.fail("la muerte del gate no quedó apuntada")
            for _ in range(5):
                self.assertNotEqual(other("rm", "-f"), 0, "sin gate, a los demás")
                mine()
            # el gate siguiente: antes de estar en `who`, cerrado también para él; lo ve sin tocar lo que no se deja leer
            self.assertTrue(bpflsm.trees_closed_to(got["path"], (1, 1)))
            seen = [a for a in bpflsm.drain_tries(g.fds["tries"], {})[0] if a["sender"] == me[0]]
            self.assertEqual(seen, [], "nada negado al guardián")
            # registrado por quien se lo pasa (hand_set) y sin adoptarlo aún, los programas siguen contando con el que se fue:
            # una autorización de este no la miran. En cuanto lo adopta, sí, sin esperar a su vuelta
            self.assertNotEqual(self.with_leave(g, where, f"f{next(left)}"), 0, "todavía cuenta el anterior")
            bpflsm.map_update(g.fds["who"], bpflsm.who_key(me[0], bpflsm.ROLE_GATE, me[1]), struct.pack("<I", 1))
            self.assertFalse(g.leads())
            self.assertNotEqual(self.with_leave(g, where, f"f{next(left)}"), 0, "registrado y sin adoptar")
            new = bpflsm.SecretGuard.adopt(got["path"], got["ids"])
            try:
                self.assertTrue(new.leads())
                self.assertEqual(self.with_leave(new, where, f"f{next(left)}"), 0, "recién adoptado")
                self.assertNotEqual(other("rm", "-f"), 0, "sin autorización, no")
            finally:
                new.close()
            g.set_who({(*me[:1], bpflsm.ROLE_GATE, me[1])})
            self.assertFalse(bpflsm.trees_closed_to(got["path"], me))
            self.assertNotEqual(other("rm", "-f"), 0, "con el gate siguiente registrado")
            mine()
        finally:
            gate.kill()
            gate.wait(60)
            if g is not None:
                g.set_who({(me[0], bpflsm.ROLE_GATE, me[1])})
                g.unpin()


# Además de la que tiene cada uno: los de custodybook que solo se ponen con algo en un btrfs.
BESIDES = {"test_custody_book_of_a_btrfs_disk", "test_custody_book_on_btrfs"}


class TheList(unittest.TestCase):
    """Todo lo que carga programas en el código está en COVERED, y cada uno con una prueba que existe."""

    def loaders(self):
        out = set()
        for rel, text in made.sources():
            m = made.Module(rel, text)
            for where, what, first, _inside in m.calls:
                top = (rel, where[0] if where else "")
                if (what[1] in ("prog_load", "_raw_load") or first == "BPF_PROG_LOAD") and top not in made.CALLS:
                    out.add(top)
        return out

    def test_every_loader_is_here(self):
        self.assertEqual(self.loaders(), set(COVERED))

    def test_each_has_its_test(self):
        for name in set(COVERED.values()):
            self.assertTrue(callable(getattr(EveryProgram, name, None)), name)
        self.assertEqual({n for n in dir(EveryProgram) if n.startswith("test_")}, set(COVERED.values()) | BESIDES)


class TheCi(unittest.TestCase):
    """Dónde corre: en cada imagen de la matriz, que el guion conoce, con su suma; y la release lo espera."""

    @classmethod
    def setUpClass(cls):
        def read(rel):
            with open(os.path.join(HERE, "..", rel), encoding="utf-8", newline="\n") as f:
                return f.read()
        cls.ci, cls.kernels, cls.vm = (read(p) for p in (".github/workflows/ci.yml", ".github/workflows/kernels.yml",
                                                         "scripts/ci-root-vm.sh"))

    def images(self):
        return re.search(r"(?m)^        image: \[([^]]+)\]$", self.kernels)[1].split(", ")

    def test_every_image_is_known_and_has_its_sum(self):
        cases = self.vm.split("\ncase $image in\n", 1)[1].split("\nesac\n", 1)[0].split(";;")
        known = {}
        for c in cases[:-1]:
            names, body = c.split(")\n", 1)
            known.update({n.strip(): body for n in names.split("|") if n.strip() != "*"})
        self.assertIn("ubuntu-22.04-hybrid", known)
        self.assertEqual(sorted(self.images()), sorted(known))
        self.assertLessEqual({"debian-13", "debian-sid", "ubuntu-26.04", "fedora"}, set(known))
        for name, body in known.items():
            kind, digest = re.search(r"SUM=(sha\d+):([0-9a-f]+)\n", body).groups()
            self.assertEqual(len(digest) * 4, int(kind[3:]), name)
            self.assertNotRegex(body, r"latest|current|http:")
        self.assertIn('sum" -c --quiet -', self.vm)

    def test_the_newest_kernel_is_the_one_that_runs(self):
        update = self.vm.index("full-upgrade")
        reboot = self.vm.index("systemctl reboot")
        witness = self.vm.index("sort -V | tail -1")
        self.assertLess(update, reboot)
        self.assertLess(reboot, witness)
        self.assertLess(witness, self.vm.index("scripts/run_tests.py $args"))

    def test_the_whole_list_runs_in_both_modes(self):
        """Sin bpf en lsm= y con él: en cada vuelta, el núcleo arrancado así y el modo comprobado antes de las pruebas."""
        order = [self.vm.index(x) for x in ('\n  lsm_is "$without"\n', "\nwitness fmodret\n", "\nbattery fmodret\n",
                                            '\nlsm_is "$with"\n', "\nwitness lsm\n", "\nbattery lsm\n", '\nexit "$rc"\n')]
        self.assertEqual(order, sorted(order))
        self.assertEqual((self.vm.count("scripts/run_tests.py"), self.vm.count("scripts/run_tests.py $args")), (1, 1))

    def test_the_flow(self):
        step = self.kernels.replace(" \\\n", " ")      # la orden, en una sola línea
        for what in ("nucleo_carga", "copia_sellada"):
            self.assertRegex(step, rf"ci-root-vm\.sh \"\$IMAGE\" \"\$RUNNER_TEMP/kernel-vm\" -v .*-k 'test_0112_{what}_root\.\*'")
            self.assertIn(f"tests/test_0112_{what}_root.py", self.kernels)
        self.assertIn("fail-fast: false", self.kernels)
        self.assertRegex(self.kernels, r"(?m)^  schedule:\n    - cron: ")
        paths = re.findall(r"(?m)^      - (\S+)$", self.kernels.split("    paths:\n", 1)[1].split("\n\n", 1)[0])
        self.assertLessEqual({f"src/arx/{rel}" for rel, _what in COVERED}, set(paths))      # lo que toca un cargador
        for rel in paths:
            self.assertTrue(os.path.isfile(os.path.join(HERE, "..", rel)), rel)
        chosen = re.findall(r" -k '([^']+)'", self.kernels)
        self.assertIn("test_0112_nucleo_uso_root.*", chosen)
        self.assertLessEqual({f"src/arx/modules/{m}.py" for m in ("peerid", "privcontent", "privgate", "privwatch")}, set(paths))
        for one in chosen:                   # cada una existe: un nombre viejo no correría nada
            name, _, rest = one.partition(".")
            self.assertTrue(os.path.isfile(os.path.join(HERE, name + ".py")), one)
            if rest != "*":
                cls, _, test = rest.partition(".")
                klass = getattr(importlib.import_module(name), cls)
                self.assertTrue(test == "*" or callable(getattr(klass, test)), one)
        when = self.ci.split("\n  kernels:\n", 1)[1].split("\n    uses:", 1)[0]
        for where in ("github.ref_type == 'tag'", "startsWith(github.ref_name, 'release/')", "== 'workflow_dispatch'"):
            self.assertIn(where, when)
        self.assertIn("    uses: ./.github/workflows/kernels.yml\n", self.ci)
        self.assertRegex(self.ci, r'ci-root-vm\.sh debian-13 "\$RUNNER_TEMP/root-vm"')
        for job in ("release", "repos"):
            needs = re.search(r"(?m)^    needs: \[(.*)\]$", self.ci.split(f"\n  {job}:\n", 1)[1])[1].split(", ")
            self.assertIn("kernels", needs, job)
            self.assertIn("root", needs, job)
        self.assertIn("needs.kernels.result == 'success'", self.ci)


def early_pins(test) -> dict:
    """Los nombres de arx-tpm-lock en un directorio de bpffs de la prueba (quitado al acabar)."""
    d = tempfile.mkdtemp(prefix="arx-tpm-", dir=bpflsm.PIN_ROOT)

    def clean():
        for n in os.listdir(d):
            os.unlink(os.path.join(d, n))
        os.rmdir(d)
    test.addCleanup(clean)
    pin = os.path.join(d, "half")
    return {"PIN": pin, "PROG_PIN": pin + "-prog", "LINK_PIN": pin + "-link", "COUNT_PIN": pin + "-count",
            "SYSCTL_PIN": pin + "-sysctl"}


def once_denies_the_second(test, lsm: bool) -> None:
    """La guarda de verdad sobre un mapa de verdad: la primera apertura pasa, la segunda da EPERM."""
    import errno as _errno
    names = early_pins(test)
    real = bpflsm.lsm_list
    with mock.patch.multiple(tpmlock, **{k: v for k, v in names.items() if k != "SYSCTL_PIN"}), \
            mock.patch.object(bpflsm, "lsm_list", (lambda path=None: real(path)) if lsm else (lambda path=None: [])):
        fd = bpflsm.map_create(4, tpmlock.VALUE, 1, tpmlock.MAP_NAME, kind=bpflsm.BPF_MAP_TYPE_ARRAY)
        try:
            test.assertTrue(tpmlock._guard(fd), "la guarda no se puso")
            bpflsm.obj_pin(fd, names["PIN"])
        finally:
            os.close(fd)
        os.close(bpflsm.obj_get(names["PIN"]))
        with test.assertRaises(OSError) as got:
            os.close(bpflsm.obj_get(names["PIN"]))
        test.assertEqual(got.exception.errno, _errno.EPERM)


@unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
                     and os.path.exists(bpflsm.BTF_PATH) and "bpf" not in bpflsm.lsm_list(),
                     "pide root y un núcleo sin bpf en lsm=")
class TheEarlyGuardWithoutTheLsm(unittest.TestCase):
    """Sin bpf en lsm= (Ubuntu de serie): la guarda de arx-tpm-lock va por BPF_MODIFY_RETURN y niega de verdad."""

    def test_it_loads_and_denies(self):
        once_denies_the_second(self, lsm=False)


@unittest.skipUnless(_ready(), "pide root y un núcleo que deje decidir a los programas (hookmode)")
class EveryProgram(unittest.TestCase):
    """Cada cargador, entero, en este núcleo."""

    @contextlib.contextmanager
    def every(self, *want):
        """Lo que se cargue dentro es exactamente `want`, y todo entró a la primera y se enganchó."""
        w = Watch()
        error = None
        with w.on():
            try:
                yield w
            except (OSError, ValueError, AssertionError) as e:
                error = e
        wrong = w.wrong(want)
        if error is not None:
            wrong.append(f"{type(error).__name__}: {str(error)[:600]}")
        if wrong:
            self.fail(f"Linux {platform.release()} ({platform.machine()}):\n" + "\n\n".join(wrong))
        costs = sorted({f"{a.name} ({a.cost})" for a in w.asked})
        print(f"núcleo {platform.release()}: {', '.join(costs)}", file=sys.stderr)

    def closing(self, thing):
        self.addCleanup(thing.close)
        return thing

    def setUp(self):
        # sin bpf en lsm=, cada prueba que vuelve a mirar el modo deja su programa de comprobación abierto un rato
        # (PROBE_KEEP_S); aquí nadie lo lista, y todos a la vez pasan del tope de descriptores de un módulo
        keep = mock.patch.object(hookmode, "PROBE_KEEP_S", 0.0)
        keep.start()
        self.addCleanup(keep.stop)

    def test_enforcer(self):
        """La subida por las carpetas, en el bucle más hondo que se pide; y con lo que mira de más en un disco btrfs, lo
        tenga este núcleo dentro o en un módulo (lo lee con probe_read_kernel: al verificador le da igual dónde esté)."""
        here = bpflsm.offsets
        for btrfs in (None, {"btrfs_vfs_inode": 376, "btrfs_root": 0, "btrfs_anon_dev": 864}):
            with self.subTest(btrfs=bool(btrfs)), self.every("arx_gate_tmpfs"), \
                    mock.patch.object(bpflsm, "offsets", lambda btf, x=btrfs: {**here(btf), "btrfs": x}):
                en = self.closing(bpflsm.Enforcer())
                self.assertEqual((en.walk_mode, en.walk_depth), ("loop", bpflsm.ZONE_LOOP_DEPTH))

    def test_self_guard(self):
        want = ["arx_self_kill", "arx_self_trace", "arx_self_cgf", "arx_self_own", "arx_self_tpm", "arx_self_tpmw",
                "arx_self_mkdir", "arx_self_attr", *(f"arx_self_{k[:6]}" for k in bpflsm.MOUNT_HOOKS),
                "arx_self_remnt",          # rev-cgvista3 (3b): el remontaje del superbloque de cgroup2 (sb_remount)
                "arx_self_cg2op",          # cgvista4: un montaje nuevo de cgroup2, tras get_tree (sb_set_mnt_opts)
                "arx_self_cg2mn",          # cgvista4: y por mount(2), antes (sb_mount con el tipo «cgroup2»)
                *(n.decode() for _h, _p, n in bpflsm.TRUNCATE_PROGRAMS),
                *(n.decode() for _h, _b, n in bpflsm.STRICT_WRITE_PROGRAMS), *(f"arx_self_{n[:6]}" for n in procguard.HOOKS)]
        with self.every(*want):
            sg = self.closing(bpflsm.SelfGuard())
            self.assertEqual(sg.procguard.missing, {})
            sg.strict_writes(True)
            self.addCleanup(sg.strict_writes, False)

    def test_cg2_watch(self):
        """cgvista4: el aviso del guardián, en los mismos ganchos de cgroup2 que el gate, a su ringbuf urgente."""
        ring, _disp = bpfring.urgent()
        self.assertIsNotNone(ring, bpfring.why())
        self.addCleanup(bpfring.close)
        with self.every("arx_cg2_watch", "arx_cg2_watch"):
            w = self.closing(bpflsm.Cg2Watch((ring.fd, ring.lost_fd)))
            self.assertEqual(w.hooks, ["sb_set_mnt_opts", "sb_remount"])

    def test_secret_guard(self):
        me = (os.getpid(), kshield.start_ticks(os.getpid()))
        with open(bpflsm.BTF_PATH, "rb") as f:
            off = bpflsm.sec_offsets(bpflsm.BTF(f.read()))
        # keepguard.LAZY se carga con la primera raíz de btrfs, donde el núcleo tiene btrfs; los demás, siempre
        with self.every("arx_reference", *(k.decode() for h, _l, _b, k in bpflsm.SEC_PROGRAMS
                                           if h != keepguard.LAZY or off.get(h) is not None)) as w:
            guard = self.closing(bpflsm.SecretGuard.create(me, pin=False))
            guard.set_keep([(256, 1, 256)])
            for a in w.asked:                # el de referencia solo se carga: con él se aprende el número (sysctlguard.prime)
                a.attached |= a.name == "arx_reference"

    def test_lineage_and_cover(self):
        clear = kshield.PinStore(base=PINS, create=False).clear
        clear()
        self.addCleanup(clear)
        store = kshield.PinStore(base=PINS)
        self.assertTrue(store.ok, "sin bpffs en /sys/fs/bpf")
        hooks = [f"arx_kc_{h}" for h in kguard.HOOKS]
        if older("arx_kc_setgroups"):
            hooks[hooks.index("arx_kc_setgroups")] = "arx_kc_sgroups_f"
        want = ["arx_ks_fork", "arx_ks_exit", "arx_ks_exec", "arx_scr_check", "arx_scr_fork", "arx_scr_exec",
                "arx_scr_free", "arx_uh_fork", "arx_uh_exec", "arx_uh_free",
                *(f"arx_{n}" for n in unitchain.LINKS), *hooks, "arx_ks_trk_exec", "arx_ks_trk_setuid",
                "arx_ks_trkcomm", "arx_ks_agent_listen", "arx_ks_agent_accept", "arx_ks_agent_free",
                "arx_ks_exe_attr", "arx_ks_exe_xattr", "arx_ks_exe_rmxatt", "arx_ks_exe_acl",
                "arx_ks_exe_rmac", "arx_ks_script_l", "arx_ks_link_tex",
                *(f"arx_ks_{n}" for n in kshield.PIN_GUARD)]
        with open(bpflsm.BTF_PATH, "rb") as f:
            hashes = "BPF_FUNC_ima_file_hash" in kshield.enum_values(bpflsm.BTF(f.read()), "bpf_func_id")
        self.assertTrue(hashes or running() < (5, 18), "este núcleo tendría que saber resumir un fichero")
        with self.every(*want):
            lin = self.closing(kshield.Lineage(store=store))
            kc = self.closing(kguard.KernelCover(lineage=lin))
            kc.shield.refresh()              # quién es Arx: aquí, este proceso; sin él, la guarda de lo clavado espera
            kc.retry_pin_guard()
            self.assertEqual(lin.why, {})
            self.assertEqual(set(kc.why), {h for h in kguard.HOOKS if older(f"arx_kc_{h}")}, kc.why)
            hashes = hashes and hookmode.sleepable()
            self.assertEqual((kc.sleepable, kc.retried), ({"memexec": hashes, "mmapx": hashes}, {}))
            self.assertTrue(kc.copies.alive())
            self.assertEqual(kc.verify()["bad"], [])
            self.unit_of_what_systemd_starts(lin.homes)

    def unit_of_what_systemd_starts(self, homes):
        """Lo que apunta unithome, en este núcleo y con este systemd: el cgroup de la unidad, y cuándo empezó."""
        unit = f"arx-load-{os.getpid()}.service"
        subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={unit}", "sleep", "60"], check=True, timeout=30)
        self.addCleanup(subprocess.run, ["systemctl", "stop", unit], timeout=30)
        path, end, got = f"/system.slice/{unit}", time.monotonic() + 15, None
        while time.monotonic() < end and not (got and got["home"] == bpflsm.cgroup_id(path) != 0):
            time.sleep(0.1)
            with open(f"{CGROUP2}{path}/cgroup.procs", encoding="ascii", newline="\n") as f:
                pids = [int(x) for x in f.read().split()]
            got = homes.of(pids[0]) if pids else None
        self.assertTrue(got and got["home"] == bpflsm.cgroup_id(path) != 0, got)
        self.assertGreater(got["launch"], 0)
        self.assertEqual(homes.lost(), 0)

    def test_tree_brake(self):
        want = [*(f"arx_{n}" for n in kshield.valuable_hooks()), "arx_vt_mkdir", "arx_vt_mkwrite", "arx_vt_kill",
                "arx_vt_ptrace"]
        with open(bpflsm.BTF_PATH, "rb") as f:
            off = kguard.offsets(bpflsm.BTF(f.read()))
        with self.every(*want):
            sh = kshield.ShieldMaps()
            self.addCleanup(bpflsm.close_fds, sh.fds)
            vb = self.closing(kshield.ValuableBrake(off, sh.fds_dict()["arxid"], sh.fds_dict().get("exempt")))
            self.assertEqual((unexpected(vb.why, "arx_"), vb.__dict__.get("plain", {})), ({}, {}))

    def test_module_guard(self):
        want = ("arx_mod_read", "arx_mod_load", "arx_mod_grant", "arx_mod_bpf", "arx_mod_kexmem", "arx_mod_request")
        with self.every(*want):
            maps = kguard.SessionMaps()
            self.addCleanup(bpflsm.close_fds, maps.fds)
            mg = self.closing(modguard.ModGuard(maps=maps))
            self.assertEqual((mg.bpf_loads, mg.who_why, mg.kdump_why, mg.requests_why), (True, None, None, None))
            self.assertIsNotNone(mg.grant)
        me = {(os.getpid(), kshield.start_ticks(os.getpid()))}
        mg.close()
        with self.every(*want[:4]):                                         # el de los primeros segundos: lo que decide
            self.closing(modguard.ModGuard(maps=maps, provisional=me))

    def test_brake(self):
        with self.every(*(f"arx_brk_{h}" for h in kbrake.HOOKS)):
            br = self.closing(kbrake.Brake())
            for hook, fd in zip(br.hooks, br.progs):
                if hook not in br.links:     # el de cada escritura se engancha solo con alguien congelado
                    os.close(bpflsm.attach(fd))

    def test_still(self):
        self.addCleanup(bpfring.close)      # el anillo del proceso, que Still abre si no lo estaba
        with self.every("arx_still_kill", "arx_still_sigio", "arx_still_trace", "arx_still_told"):
            still = self.closing(resumeguard.Still(lambda pid, birth: None))
            self.assertEqual((still.missing, still.told, sorted(still.links)), ([], None, ["kill", "sigio", "told", "trace"]))

    def test_burst(self):
        want = (*(f"arx_burst_{h[:5]}" for h in rushguard.HOOKS), *swaps("arx_burst_swap"))
        with self.every(*want):
            burst = self.closing(rushguard.Burst())
            self.assertEqual(len(burst.links), len(want))

    def test_landlock_trace(self):
        with open(bpflsm.BTF_PATH, "rb") as f:
            hooks = landtrace.targets(bpflsm.BTF(f.read()))
        self.assertTrue({"file_open", "path_mknod", "path_rename"} <= set(hooks), sorted(hooks))
        real = bpflsm.BTF.find
        for hidden in ((), ("hook_file_open",), tuple("hook_" + h for h in hooks)):     # en el BTF, o por quien los llama
            apart = [h for h, (_tid, _params, caller) in hooks.items() if caller or "hook_" + h in hidden]
            names = [landtrace.prog_name(h).decode() for h in hooks] + [landtrace.prog_name(h, "lr").decode() for h in apart]
            with self.subTest(hidden=len(hidden)), self.every(*names), \
                    mock.patch.object(bpflsm.BTF, "find", lambda btf, kind, name: None if name in hidden else real(btf, kind, name)):
                trace = self.closing(landtrace.Trace("arx.service"))
                self.assertEqual(len(trace.links), len(names))

    def test_bind_trace(self):
        with self.every("arx_bind"):
            self.closing(bindtrace.BindTrace())

    def test_origin(self):
        self.addCleanup(bpfring.close)           # el anillo de avisos es de todo el proceso: después de quien escribe en él
        self.addCleanup(origin.stop)
        with self.every("arx_exec", "arx_fork", "arx_listen", "arx_files"):
            origin.start()
            self.assertEqual(origin.status(), dict.fromkeys(("exec", "fork", "listen", "files"), "on"))

    def test_closed_ports(self):
        """Con lo que este núcleo tenga: el tracepoint que lo dice todo (6.10), o las dos funciones que mandan el RST; y con
        un kprobe en ellas, que es lo que queda donde no hay fentry."""
        self.addCleanup(origin.stop)
        whole = origin._tp_args(origin._btf(), "tcp_send_reset") >= 3
        with self.every(*["arx_closed"] * (1 if whole else 2)):
            self.assertTrue(origin.start(("closed",)), origin.status())
            self.assertEqual(origin.status()["closed"], "tracepoint" if whole else "fentry")
        for reserve, off in (("fentry", ()), ("kprobe", ("_fentry_resets",))):
            if reserve == "fentry" and platform.machine() == "aarch64" and running() < (6, 0):
                continue
            origin.stop()
            with contextlib.ExitStack() as st:
                st.enter_context(mock.patch.object(origin, "_tp_args", lambda *a: 0))
                for name in off:
                    st.enter_context(mock.patch.object(origin, name, side_effect=OSError("no")))
                with self.every(*["arx_closed"] * 2):
                    self.assertTrue(origin.start(("closed",)), origin.status())
                    self.assertEqual(origin.status()["closed"], reserve)

    def test_dns_asked(self):
        box = "docker-" + os.urandom(32).hex() + ".scope"
        os.mkdir(os.path.join(CGROUP2, box))
        self.addCleanup(os.rmdir, os.path.join(CGROUP2, box))
        with self.every("arx_dnsasked", "arx_dnsbox_out", "arx_dnsbox_in"):
            got = self.closing(dnsasked.Asked())
            self.assertEqual((got.watch([box]), got.why), ([box], {}))

    def test_reader_log(self):
        sg = self.closing(bpflsm.SelfGuard())
        lin = self.closing(kshield.Lineage())
        self.assertIsNotNone(lin.scripts, lin.why)
        with self.every("arx_who_open"):
            rl = self.closing(readerlog.ReaderLog(sg.protect_fd, scripts=lin.scripts))
            self.assertTrue(rl.attach("prueba"))
            self.assertIsNotNone(rl.ring_fd)

    def test_own_mark(self):
        cg = tempfile.mkdtemp(prefix="arx-load-", dir=CGROUP2)
        self.addCleanup(os.rmdir, cg)
        with self.every(*(n.decode() for n in ownmark.NAMES.values())):
            self.closing(ownmark.Grants(cg, 0x41525800))
        self.over_loopback()

    def over_loopback(self):
        """Dentro del cgroup y por `lo`: un socket apuntado habla con uno sin marca; uno marcado sin apuntar, con nadie."""
        cg = tempfile.mkdtemp(prefix="arx-load-", dir=CGROUP2)
        self.addCleanup(os.rmdir, cg)
        mark = 0x41525800
        gr = self.closing(ownmark.Grants(cg, mark))
        go, there = os.pipe(), os.pipe()
        child = os.fork()
        if child == 0:
            try:
                os.read(go[0], 1)
                said = ""
                for granted in (True, False):
                    srv = socket.create_server(("127.0.0.1", 0))
                    srv.settimeout(1.5)
                    s = socket.socket()
                    s.settimeout(1.5)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
                    if granted:
                        gr.grant(ownmark.cookie_of(s))
                    try:
                        s.connect(srv.getsockname())
                        c, _ = srv.accept()
                        c.settimeout(1.5)
                        s.sendall(b"a")
                        c.sendall(c.recv(1))
                        said += "1" if s.recv(1) == b"a" else "0"
                    except OSError:
                        said += "0"
                os.write(there[1], said.encode())
            finally:
                os._exit(0)
        with open(os.path.join(cg, "cgroup.procs"), "w") as f:
            f.write(str(child))
        os.write(go[1], b"x")
        os.waitpid(child, 0)
        said = os.read(there[0], 8)
        for fd in (*go, *there):
            os.close(fd)
        self.assertEqual(said, b"10")

    def test_sysctl_guard(self):
        """En un cgroup vacío (decide sobre lo que haya en él): con sus propios mapas y después con los de un conjunto."""
        cg = tempfile.mkdtemp(prefix="arx-load-", dir=CGROUP2)
        self.addCleanup(os.rmdir, cg)
        root = cgroupfs.Root(cg, magic=None)
        self.addCleanup(root.close)
        sec = self.closing(bpflsm.SecretGuard.create((os.getpid(), kshield.start_ticks(os.getpid())), pin=False))
        g = sysctlguard.SysctlGuard(root=lambda: root)
        self.addCleanup(g.leave)
        # el número lo dice un programa LSM: sin «bpf» entre los LSM del arranque se carga y no corre, y no se sabe. Donde
        # corre, el conjunto ya lo aprendió al crearse
        judged = hookmode.decides()
        with self.every("arx_sysctl", "arx_sysctl", *([] if judged else ["arx_reference"])) as w:
            g.round()
            self.assertEqual((g.state, g.why), ("on", None))
            g.round(True, sec)
            self.assertEqual((g.state, g.why, g.sec is sec, g._known is sec), ("on", None, True, judged))
            for a in w.asked:                # el de referencia solo se carga: se mira cómo queda
                a.attached |= a.name == "arx_reference"

    def test_tpm_once(self):
        """arx-tpm-lock: la guarda de una sola apertura entra, se engancha y deja abrir su mapa UNA vez, por el gancho LSM
        y por BPF_MODIFY_RETURN sobre security_bpf_map (el de los núcleos sin bpf en lsm=; aquí, forzado); y el
        programa de sysctl del gate, el mismo que ella pone en la raíz, en un cgroup vacío."""
        for lsm in (True, False):
            with self.subTest(lsm=lsm), self.every("arx_tpm_once"):
                once_denies_the_second(self, lsm)
        cg = tempfile.mkdtemp(prefix="arx-load-", dir=CGROUP2)
        self.addCleanup(os.rmdir, cg)
        pin = early_pins(self)["SYSCTL_PIN"]
        with self.every("arx_sysctl"), mock.patch.object(tpmlock, "_cg_root", lambda: cgroupfs.Root(cg, magic=None)), \
                mock.patch.object(tpmlock, "SYSCTL_PIN", pin):
            self.assertTrue(tpmlock.sysctl_guard())
            self.assertTrue(tpmlock.sysctl_held(None))
            self.assertTrue(tpmlock.release_sysctl(None))
            self.assertFalse(os.path.lexists(pin))

    def test_web_open(self):
        with mock.patch.dict(webopen._state), self.every("arx_web_open"):
            self.assertTrue(webopen.start(), webopen._state["why"])
            bpflsm.close_fds([webopen._state[k] for k in ("prog", "dirs", "openers", "roots")], [webopen._state["link"]])

    def test_pip_run(self):
        with mock.patch.dict(piprun._kernel, mode="off", tries=0, fds={}), self.every("arx_py_exec"):
            self.assertTrue(piprun.start(), piprun.blind())
            piprun.stop()

    def test_smb_probe(self):
        """Las sondas, en una copia de la libc que nadie más carga (no salta ninguna), con un proceso cualquiera como si
        fuera el smbd principal: los programas y sus enganches son los de siempre."""
        tmp = tempfile.mkdtemp(prefix="arx-load-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with open("/proc/self/maps", encoding="utf-8", newline="\n") as f:
            libc = next(ln.split()[-1] for ln in f if ln.rstrip().endswith("/libc.so.6"))
        lib = shutil.copy(libc, os.path.join(tmp, "copia.so"))
        off = smbprobe.elf_symbol_offset(lib, "getpid")
        self.assertIsNotNone(off)
        p = subprocess.Popen(["sleep", "120"])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.addCleanup(smbprobe._close)
        with mock.patch.object(smbprobe, "locate", return_value=(lib, off, os.stat(lib).st_ino, lib)), \
                mock.patch.object(smbprobe, "samba_version", return_value=smbprobe.LAYOUT_KNOWN[1]), \
                mock.patch.object(smbprobe, "seccomp_test", return_value=("ok", {})), \
                mock.patch.object(config, "state_dir", return_value=pathlib.Path(tmp)), \
                mock.patch.object(config, "run_dir", return_value=pathlib.Path(tmp)), \
                self.every("arx_smb_ptrace", "arx_smb_free", "arx_smb_peer", "arx_smb_fail") as w:
            on = smbprobe._attach(p.pid, smbprobe.RC_OFF[platform.machine()])
            live = smbprobe._live
            for a in w.asked:                # las dos sondas se enganchan por perf, no por un enlace de BPF
                a.attached |= on and a.name in ("arx_smb_fail", *(("arx_smb_peer",) if live["eperf"] is not None else ()))
            self.assertEqual((on, live["mode"], live["hook_why"], live["free_why"]), (True, "address", None, None),
                             live.get("hook_detail"))

    def test_crypt_probe(self):
        """El programa, y si el sistema trae libcrypt, su sonda puesta: lo que devuelve a otro proceso queda resumido."""
        tmp = tempfile.mkdtemp(prefix="arx-load-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(cryptprobe.close)
        with mock.patch.object(config, "state_dir", return_value=pathlib.Path(tmp)), self.every("arx_crypt") as w:
            libs = cryptprobe.libraries()
            if libs and cryptprobe._safe(libs[0][0], cryptprobe.offsets(libs[0][0])[0])[0] is None:
                self.assertTrue(cryptprobe.ensure(0.0), cryptprobe.status())
                self.assertEqual(cryptprobe.lost(), 0)
            else:                                # sin biblioteca (una imagen mínima) o sin poder engancharla: el programa
                self.assertIsNotNone(cryptprobe._load())
            for a in w.asked:                    # se engancha por perf, no por un enlace de BPF
                a.attached = True

    def test_custody_book(self):
        """Con una carpeta y un lector: los programas entran, deciden sobre lo suyo y al soltarla se abre como antes."""
        there = tempfile.mkdtemp(prefix="arx-load-", dir="/srv")          # /run y /tmp no pueden ir a custodia
        self.addCleanup(shutil.rmtree, there, True)
        fd = os.open(there, os.O_PATH)
        self.addCleanup(os.close, fd)
        if custodybook._fs_of(fd) is None or custodybook._on_btrfs(fd):      # en un btrfs, test_custody_book_on_btrfs
            subprocess.run(["mount", "-t", "tmpfs", "tmpfs", there], check=True, capture_output=True)
            self.addCleanup(subprocess.run, ["umount", there], capture_output=True)
        one = os.path.join(there, "uno")
        pathlib.Path(one).write_text("a", encoding="utf-8")
        cg = tempfile.mkdtemp(prefix="arx-load-", dir=CGROUP2)
        self.addCleanup(os.rmdir, cg)
        st = os.stat(there)
        book = custodybook.Book()
        self.addCleanup(book.release)
        with self.every(*("arx_c_" + h[-9:] for h in (*custodybook.HOOKS, custodybook.ENTER_HOOK))):
            self.assertIsNone(book.ready())
            book.set_roots([custodybook.Root(1, st.st_dev, st.st_ino, there)])
            book.set_readers({os.stat(cg).st_ino: {1}})
        self.assertEqual((book.active(), book.absent()), (True, {}))
        with self.assertRaises(PermissionError):
            open(one, "rb")
        book.release()
        self.assertEqual((book.active(), pathlib.Path(one).read_text(encoding="utf-8")), (False, "a"))

    def test_custody_book_of_a_btrfs_disk(self):
        """Los programas que solo se ponen con algo en un btrfs: entran en este núcleo, tenga o no ese sistema de ficheros."""
        there = tempfile.mkdtemp(prefix="arx-load-", dir="/srv")
        self.addCleanup(shutil.rmtree, there, True)
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", there], check=True, capture_output=True)
        self.addCleanup(subprocess.run, ["umount", there], capture_output=True)
        st = os.stat(there)
        book = custodybook.Book()
        self.addCleanup(book.release)
        book.set_roots([custodybook.Root(1, st.st_dev, st.st_ino, there)])
        has = book._offsets()["hooks"]
        hooks = [h for h in custodybook.DISK_HOOKS if has[h] is not None]
        self.assertIn("file_ioctl", hooks)
        with self.every(*("arx_c_" + h[-9:] for h in hooks)):
            book._engage(tuple(hooks))
        self.assertTrue(set(hooks) <= set(book.links))

    @unittest.skipUnless(shutil.which("mkfs.btrfs") and os.path.exists("/dev/loop-control"), "pide btrfs-progs y un bucle")
    def test_custody_book_on_btrfs(self):
        """Una carpeta de un subvolumen y su instantánea: cerradas las dos, y el resto del disco como estaba."""
        tmp = tempfile.mkdtemp(prefix="arx-load-", dir="/var/tmp")
        self.addCleanup(shutil.rmtree, tmp, True)
        img, at = os.path.join(tmp, "img"), os.path.join(tmp, "mnt")
        os.mkdir(at)
        with open(img, "wb") as f:
            f.truncate(256 << 20)

        def sh(*argv):
            subprocess.run(argv, check=True, capture_output=True, timeout=60)
        sh("mkfs.btrfs", "-q", img)
        try:
            sh("mount", "-o", "loop", img, at)
        except subprocess.CalledProcessError as e:
            self.skipTest(f"este núcleo no monta btrfs: {e.stderr!r}")
        self.addCleanup(subprocess.run, ["umount", at], capture_output=True)
        sh("btrfs", "subvolume", "create", at + "/a")
        os.mkdir(at + "/a/c")
        for name in ("a/c/uno", "a/dos"):
            pathlib.Path(at, name).write_text("a", encoding="utf-8")
        sh("btrfs", "subvolume", "snapshot", "-r", at + "/a", at + "/s")
        st = os.stat(at + "/a/c")
        book = custodybook.Book()
        self.addCleanup(book.release)
        book.set_roots([custodybook.Root(1, st.st_dev, st.st_ino, at + "/a/c")])
        self.assertEqual((book.active(), book.absent()), (True, {}))
        for name in ("a/c/uno", "s/c/uno"):
            with self.assertRaises(PermissionError):
                open(os.path.join(at, name), "rb")
        for name in ("a/dos", "s/dos"):
            self.assertEqual(pathlib.Path(at, name).read_text(encoding="utf-8"), "a")
        with self.assertRaises(subprocess.CalledProcessError):
            sh("btrfs", "subvolume", "list", at)
        sh("btrfs", "filesystem", "df", at)
        book.release()
        self.assertEqual(pathlib.Path(at, "s/c/uno").read_text(encoding="utf-8"), "a")
        sh("btrfs", "subvolume", "list", at)


if __name__ == "__main__":
    unittest.main()
