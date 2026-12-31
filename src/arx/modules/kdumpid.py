"""Arx · kdumpid: el kernel de volcado del kdump de la distribución, reconocido por su identidad (0.1.2, en arx-gate)

Con la autoprotección puesta, un kernel para kexec pide la ventana de una cuenta a todos. El kernel de volcado que el
kdump de la distribución carga al arrancar pasa sin ella si Arx lo reconoce. Después, en el mismo arranque, pasa ese
mismo, y otro cuando la distribución trae una versión más nueva de sus paquetes (`Watch._again`). Lo que se comprueba, con `kexec` esperando en su primera lectura (un grupo de fanotify de permiso propio, en su propio hilo):

  · quién: el kexec de su paquete, intacto, sin nadie enganchado y sin nada en memoria que no sea de un paquete; bajo el
    proceso que PID 1 lanzó para la unidad de kdump (MainPID o ControlPID), con cada eslabón de un paquete, la unidad de
    su paquete (o avalada) y la orden que dice la unidad;
  · qué: el kernel en marcha, o el que nombra la configuración de kdump, tal como lo instaló su paquete; el initramfs
    que generó la herramienta de la distribución (su huella se sella al generarse); y la configuración avalada;
  · cómo: argumentos que se conocen; y en la línea de órdenes del kernel de volcado, nada que cambie quién arranca en él
    salvo lo que ya dicen la de este arranque, la configuración avalada o el propio programa de kdump.

Mientras tanto nadie puede escribir en el kernel ni en el initramfs (una lease de lectura). Con todo, el gate le da al
núcleo la identidad de ese proceso y los inodos de los dos ficheros, por unos segundos (modguard.kdump_allow). Si algo no
cuadra, o si no dio tiempo, `kexec` sigue y el núcleo niega la carga, y el aviso dice por qué (`why`).

El initramfs: cuando la herramienta de la distribución lo escribe (kdumpctl y dracut, o kdump-tools e
initramfs-tools; desde la unidad, desde el gestor de paquetes o desde la sesión que abrió la ventana), con sus programas
como los instaló su paquete, su huella queda en el estado sellado del gate. La configuración: lo que cambia con la ventana
abierta queda avalado y se dice con su nombre; lo demás, con `arx protect modules unlock --kdump`.
"""
from __future__ import annotations

import collections
import ctypes
import fcntl
import functools
import hashlib
import os
import re
import select
import shlex
import stat as stat_mod
import struct
import threading
import time

from arx import fswalk
from arx.modules import bpflsm as b, fanfd, vitals

UNITS = ("kdump.service", "kdump-tools.service")
UNIT_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system")
KEXECS = ("/usr/sbin/kexec", "/sbin/kexec", "/usr/bin/kexec")
WATCH_DIRS = ("/boot", "/var/lib/kdump")
MODULES = "/lib/modules"
# lo que escribe quien administra y decide qué se carga o cómo se genera el initramfs
CONF = ("/etc/kdump.conf", "/etc/sysconfig/kdump", "/etc/default/kdump-tools", "/etc/kdump", "/etc/init.d/kdump-tools",
        "/etc/kernel/postinst.d/kdump-tools", "/etc/dracut.conf", "/etc/dracut.conf.d", "/etc/initramfs-tools")
LOAD_CONF = CONF[:6]
GENERATORS = ("/usr/lib/dracut", "/usr/share/initramfs-tools", "/usr/lib/kdump")
# el programa que genera el initramfs de volcado: uno de estos, en la cadena de quien lo escribe
TOOLS = ("kdumpctl", "mkdumprd", "kdump-config", "kdump-tools")
PROGRAMS = ("/usr/bin/kdumpctl", "/usr/sbin/mkdumprd", "/usr/sbin/kdump-config")
PACKAGERS = ("dpkg", "rpm", "dnf", "dnf-3", "dnf5", "yum")
SHELLS = ("sh", "bash", "dash", "ksh", "zsh", "busybox")
SYSTEM_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/lib/dracut")
BAD_ENV = re.compile(r"^(LD_[A-Z_]+|BASH_ENV|ENV|BASH_FUNC_.*|SHELLOPTS|BASHOPTS|PERL5(LIB|OPT)|PYTHON[A-Z]+)=")
# de dónde toma sus partes quien genera el initramfs; él las exporta a los suyos, así que solo cuentan en quien lo lanza
PARTS_ENV = re.compile(r"^(dracut[a-z_]*|DRACUT_[A-Z_]+|(MKINITRAMFS|CONF)DIR)=")
# los argumentos de kexec que se conocen: los que van solos y los que llevan valor
FLAGS = {"-p", "--load-panic", "-s", "--kexec-file-syscall", "-c", "--kexec-syscall", "-a", "--kexec-syscall-auto",
         "-d", "--debug", "--args-linux", "--reuse-cmdline", "--elf32-core-headers", "--elf64-core-headers", "--noefi",
         "--no-checks", "--hotplug", "--dt-no-old-root"}
VALUED = {"--command-line", "--append", "--initrd", "--ramdisk", "--dtb"}
# palabras de la línea de órdenes del kernel de volcado que cambian quién arranca en él
STEERS = re.compile(r"^(init|rdinit|rd\.break|rd\.shell|systemd\.unit|rd\.systemd\.unit|systemd\.debug[-_]shell|"
                    r"systemd\.wants|rd\.systemd\.wants|systemd\.run|root|rootflags|module\.sig_enforce|lsm|security)(=|$)")
FAN_CLASS_CONTENT, FAN_CLOEXEC, FAN_NONBLOCK = 0x4, 0x1, 0x2
FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_ONLYDIR = 0x1, 0x2, 0x8
FAN_OPEN_PERM, FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD = 0x00010000, 0x00000008, 0x08000000
FAN_ALLOW = 0x01
_META = struct.Struct("=IBBHQii")
_RESPONSE = struct.Struct("=iI")
F_SETSIG = 10
SIGURG = 23                 # de una lease que alguien rompe: una señal que por defecto no hace nada
HOLD_S = 20.0               # lo que espera, como mucho, el kexec que se comprueba
WHO_S = 2.0                 # y quien abre un initramfs, a que se apunte quién es
ALLOW_S = 10.0              # lo que dura su identidad en el núcleo
PROVE_S = 1800.0            # lo que se espera a saber si los paquetes nuevos de kdump son los de la distribución
NOTE_S = 60.0               # recién empezado a mirar
REFUSED_S = 120.0
KNOWN_MAX, CONF_MAX, CHAIN_MAX, WRITERS_MAX, EDITIONS_MAX = 32, 400, 24, 256, 4
EARLY_MAX = 4               # los intentos de su guion en un arranque: kexec, y kexec con la otra llamada
RETRIES = 60                # y las veces que se vuelve a mirar quién generó un initramfs, si no se pudo saber (cada 5 s)
HASH_MAX = 1 << 30
INITRD_NAME = re.compile(r"\.?initr(d|amfs)", re.I)       # al principio de su nombre


class Refused(Exception):
    """Por qué no se reconoció: un código (modguard.KDUMP_WHY lo pone en palabras) y de qué se trata."""

    def __init__(self, code: str, what: str = ""):
        super().__init__(f"{code}: {what}")
        self.code, self.what = code, what


# ── /proc ────────────────────────────────────────────────────────────────────
def _raw(path: str, limit: int = 1 << 20) -> bytes:
    with open(path, "rb") as f:
        return f.read(limit)


def _stat(pid: int) -> tuple[int, int] | None:
    """(su padre, su comienzo en ticks), o None si ya no está."""
    try:
        f = _raw(f"/proc/{int(pid)}/stat", 4096).rsplit(b")", 1)[1].split()
        return int(f[1]), int(f[19])
    except (OSError, IndexError, ValueError):
        return None


def _exe_id(pid: int) -> tuple[int, int] | None:
    from arx.modules import fusefence
    st = fusefence.stat_proc_exe(pid)
    return (st.st_dev, st.st_ino) if st is not None else None


def script_of(exe: str, argv: list[str], cwd: str) -> str | None:
    """El fichero que corre un intérprete, según su orden; «» si corre código que no es de un fichero, y None si `exe` no
    es un intérprete. Solo texto: si ese fichero es lo que dice ser, lo comprueba quien pregunta."""
    from arx.modules import provenance
    name = os.path.basename(exe)
    if not provenance._INTERPRETER_RE.match(name):
        return None
    for a in argv[1:]:
        if a.startswith("-") and a != "-":
            inline = "c" in a[1:] if name in SHELLS and not a.startswith("--") else \
                a in ("-m", "-c", "-e", "-E", "--eval", "-r")
            if inline:
                return ""
            continue
        return os.path.normpath(os.path.join(cwd, a)) if a != "-" else ""
    return ""


def _link(pid: int) -> dict | None:
    """Un eslabón: quién es, qué ejecuta, con qué orden, qué script, de qué sesión y si su entorno es el de siempre."""
    from arx.modules import opwrites
    st = _stat(pid)
    if st is None:
        return None
    try:
        exe, ident = os.readlink(f"/proc/{pid}/exe"), _exe_id(pid)
        argv = _raw(f"/proc/{pid}/cmdline").decode("utf-8", "surrogateescape").split("\0")[:-1]
        env = _raw(f"/proc/{pid}/environ").decode("utf-8", "surrogateescape").split("\0")
        ns, cwd = os.stat(f"/proc/{pid}/ns/mnt").st_ino, os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return None
    path = next((x[5:] for x in env if x.startswith("PATH=")), "")
    return {"pid": pid, "ppid": st[0], "start": st[1], "exe": exe, "id": ident, "argv": argv, "ns": ns,
            "script": script_of(exe, argv, cwd), "ses": opwrites.audit_ids(pid),
            "env": next((x.split("=", 1)[0] for x in env if BAD_ENV.match(x)), None),
            "parts": next((x.split("=", 1)[0] for x in env if PARTS_ENV.match(x)), None),
            "path": [d for d in path.split(":") if d.rstrip("/") not in SYSTEM_PATH]}


def chain(pid: int) -> list[dict]:
    """Quien corre y sus antepasados, hasta el que lanzó PID 1 (este incluido). [] si alguno se fue mientras se leían."""
    out, cur = [], pid
    for _ in range(CHAIN_MAX):
        link = _link(cur)
        if link is None:
            return []
        out.append(link)
        if link["ppid"] <= 1:
            return out if link["ppid"] == 1 else []
        cur = link["ppid"]
    return []


def _tracer(pid: int) -> int:
    for line in _raw(f"/proc/{pid}/status", 65536).split(b"\n"):
        if line.startswith(b"TracerPid:"):
            return int(line.split()[1])
    return -1


def _mapped(pid: int) -> list[str]:
    """Los ficheros que tiene en memoria como código. Refused con código que no es de un fichero."""
    out = []
    for line in _raw(f"/proc/{pid}/maps", 1 << 22).decode("utf-8", "surrogateescape").split("\n"):
        f = line.split(None, 5)
        if len(f) < 5 or "x" not in f[1]:
            continue
        name = f[5] if len(f) > 5 else ""
        if name in ("[vdso]", "[vsyscall]", "[sigpage]", "[vectors]"):
            continue
        if not name.startswith("/") or name.endswith(" (deleted)"):
            raise Refused("maps", name or "?")
        out.append(name)
    return list(dict.fromkeys(out))


# ── ficheros ─────────────────────────────────────────────────────────────────
def digest(path_or_fd) -> str | None:
    """El sha256 de un fichero normal, por su ruta o por un descriptor abierto."""
    fd = path_or_fd if isinstance(path_or_fd, int) else -1
    try:
        if fd < 0:
            fd = os.open(path_or_fd, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        if not stat_mod.S_ISREG(os.fstat(fd).st_mode):
            return None
        h, off = hashlib.sha256(), 0
        while off < HASH_MAX:
            chunk = os.pread(fd, 1 << 20, off)
            if not chunk:
                return h.hexdigest()
            h.update(chunk)
            off += len(chunk)
        return None
    except OSError:
        return None
    finally:
        if fd >= 0 and fd is not path_or_fd:
            os.close(fd)


def _walk(paths) -> list[str]:
    """Los ficheros normales de esas rutas (de un directorio, todos los de dentro), hasta CONF_MAX por ruta."""
    out = []
    for p in paths:
        if os.path.isdir(p):
            got = []
            for base, dirs, names in fswalk.tree(p):
                dirs.sort()
                got += [os.path.join(base, n) for n in sorted(names)]
                if len(got) >= 40 * CONF_MAX:
                    break
            out += got
        elif os.path.lexists(p):
            out.append(p)
    return out


def _conffile_ok(path: str, pkg: str) -> bool:
    """¿Un fichero de configuración es el que trajo su paquete? Del estado de dpkg, si es el que Arx selló."""
    from arx.modules import pkgdb, pkgseal, provenance
    if pkgdb.backend() == "rpm" or pkgseal.conffiles_ok(pkg) is False:
        return False
    conf = (pkgseal._status_for(pkg) or {}).get("conffiles") or {}
    want = next((conf[v] for v in pkgdb.names(path, pkg) if v in conf), None)
    want = want.split()[0] if isinstance(want, str) and want.split() else want
    return bool(want) and provenance._md5_file(path) == want


def packaged(paths) -> dict[str, bool]:
    """{ruta: ¿es de un paquete y está como lo instaló?}, con una sola pregunta por todos los dueños."""
    from arx.modules import pkgdb, provenance
    paths = list(dict.fromkeys(paths))
    try:
        owners = pkgdb.owners(paths)
    except provenance.NoAnswer:
        return {p: False for p in paths}
    out = {}
    for p in paths:
        pkg = owners.get(p)
        out[p] = bool(pkg) and (provenance.intact(p, pkg) is True or _conffile_ok(p, pkg))
    return out


def ids_of(pkgs) -> dict[str, str]:
    """{paquete: «versión huella»}: qué hay instalado ahora de cada uno, con la huella de su manifiesto. En rpm, nada:
    `packaged` solo da por bueno lo que describe una cabecera con la firma comprobada."""
    from arx.modules import aptchain, pkgdb, pkgseal
    if pkgdb.backend() == "rpm":
        return {}
    out = {}
    for pkg in pkgs:
        st = pkgseal._status_for(pkg) or {}
        data = aptchain.installed_md5sums(st["name"], st["arch"])[0] if st else None
        out[pkg] = f"{st.get('version') or '?'} {pkgseal._digest(data) or '?'}"
    return out


def owners_of(paths) -> set[str]:
    """Los paquetes de esas rutas. Refused si el gestor de paquetes no contesta: «de ninguno» no pediría nada."""
    from arx.modules import pkgdb, provenance
    try:
        return {p for p in pkgdb.owners(list(dict.fromkeys(paths))).values() if p}
    except provenance.NoAnswer:
        raise Refused("late") from None


def trust(ids: dict[str, str], accepted: dict[str, str]) -> tuple[list[str], list[str]]:
    """(los que no son ni de la distribución ni aceptados, los que aún no se saben) de esos paquetes tal como están
    instalados. Vale lo que Arx comprobó con la firma, lo que ya estaba cuando llegó y lo que aceptó una cuenta. El que
    Arx no pudo comprobar aún (no tiene su .deb) no se sabe: lo sigue intentando."""
    from arx.modules import pkgseal
    bad, unknown = [], []
    for pkg, now in sorted(ids.items()):
        if accepted.get(pkg) == now:
            continue
        rec, valid = pkgseal._judged(pkg)
        rec = rec or {}
        wrong = rec.get("bad") or {}
        unsure = wrong.get("kind") == "unverified"
        if not valid or (wrong and not unsure and wrong.get("md5") in (None, now.rpartition(" ")[2])):
            bad.append(pkg)
        elif unsure or f"{rec.get('ver')} {rec.get('md5') or '?'}" != now or rec.get("lvl") in (None, "pending"):
            unknown.append(pkg)
        elif rec["lvl"] not in ("signed", "launchpad", "tofu", "accepted"):
            bad.append(pkg)
    return bad, unknown


def replaced(ids: dict[str, str]) -> bool:
    """¿Alguno de esos paquetes ya no está como dice? Con dpkg a medias, o sin respuesta, no se sabe: no."""
    from arx.modules import pkgseal
    if pkgseal.dpkg_busy() or not pkgseal._status_cached():
        return False
    return any(now != ids[p] for p, now in ids_of(ids).items())


def edition() -> dict[str, str] | None:
    """{paquete: versión} de lo que carga el kernel de volcado (la unidad, kexec y los programas de kdump), según la base
    de paquetes. None si no se sabe, o con una transacción a medias."""
    from arx.modules import pkgdb, pkgseal, pkgver, rpmtrust
    rpm = pkgdb.backend() == "rpm"
    if not rpm and pkgseal.dpkg_busy():
        return None
    try:
        pkgs = owners_of(p for p in loader_files() if os.path.exists(p))
    except Refused:
        return None
    out = {}
    for pkg in pkgs:
        got = [h.evr() for h in rpmtrust._headers(pkg)] if rpm else [(pkgseal._status_for(pkg) or {}).get("version")]
        out[pkg] = max(got, key=functools.cmp_to_key(pkgver.rpm_cmp), default=None) if rpm else got[0]
    return out if out and all(out.values()) else None


def loader_files() -> list[str]:
    return [os.path.join(d, u) for d in UNIT_DIRS[:2] for u in UNITS] + list(KEXECS) + list(PROGRAMS)


def newer(now: dict[str, str], was: dict[str, str]) -> bool:
    """¿Una edición más nueva que otra? Ninguno de sus paquetes más viejo, y alguno más nuevo (o que no estaba)."""
    from arx.modules import pkgdb, pkgver
    got = [pkgver.compare(pkgdb.backend(), v, was[p]) if p in was else 1 for p, v in now.items()]
    return min(got) >= 0 and max(got) > 0


def signed(pkgs) -> bool:
    """¿La versión instalada de todos esos paquetes es la que firmó la distribución?"""
    from arx.modules import pkgdb, pkgseal, provenance
    if pkgdb.backend() == "rpm":
        return all(provenance.signed_origin(p, installed_only=True)[0] for p in pkgs)
    return all(pkgseal.origin(p) in ("signed", "launchpad") for p in pkgs)


def _half(*parts) -> bytes:
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8", "surrogateescape")).digest()[:16]


def edition_id(ed: dict[str, str] | None) -> bytes:
    """Los 16 bytes de una edición (ceros si no se sabe)."""
    return _half(*sorted(f"{p} {v}" for p, v in ed.items())) if ed else bytes(16)


def changes_of(unit: str) -> list[str]:
    """Lo que cambia una unidad, fuera de su paquete."""
    return [f"/etc/systemd/system/{unit}", f"/etc/systemd/system/{unit}.d", f"/run/systemd/system/{unit}.d"]


def conf_files(unit: str | None = None, generators: bool = False) -> list[str]:
    """Lo que decide qué carga kdump y no trae su paquete tal cual: su configuración y lo que cambia su unidad; con
    `generators`, también lo que entra en el initramfs que genera."""
    paths = _walk(CONF if generators else LOAD_CONF)
    for u in ([unit] if unit else UNITS):
        paths += _walk(changes_of(u))
    if generators:
        paths += _walk(GENERATORS)
    return paths


def unproven(paths) -> dict[str, str]:
    """{ruta: huella} de lo que no está como lo instaló su paquete (lo que hay que avalar)."""
    ok = packaged([p for p in paths if not os.path.islink(p)])
    out = {}
    for p in paths:
        if os.path.islink(p):
            try:
                out[p] = "-> " + os.readlink(p)
            except OSError:
                continue
        elif not ok.get(p):
            out[p] = digest(p) or "?"
    return dict(list(out.items())[:CONF_MAX])


# ── la orden ─────────────────────────────────────────────────────────────────
def parse(argv: list[str]) -> dict:
    """{kernel, initrd, dtb, cmdline} de una orden de kexec que carga el kernel de volcado; Refused con lo que no se
    conoce."""
    out, panic, rest = {"kernel": None, "initrd": None, "dtb": None, "cmdline": ""}, False, list(argv[1:])
    while rest:
        a = rest.pop(0)
        name, eq, value = a.partition("=")
        if a in FLAGS:
            panic = panic or a in ("-p", "--load-panic")
        elif re.fullmatch(r"-[pscad]{2,}", a):      # cortas juntas: -ps
            panic = panic or "p" in a
        elif name in VALUED:
            if not eq:
                if not rest:
                    raise Refused("option", a)
                value = rest.pop(0)
            key = {"--initrd": "initrd", "--ramdisk": "initrd", "--dtb": "dtb"}.get(name, "cmdline")
            if out[key]:
                raise Refused("option", name)
            out[key] = value
        elif a.startswith("-") or out["kernel"]:
            raise Refused("option", a[:80])
        else:
            out["kernel"] = a
    if not panic:
        raise Refused("option", "--load")
    for key in ("kernel", "initrd"):
        if not str(out[key] or "").startswith("/"):
            raise Refused("option", key)
    return out


def steering(cmdline: str, allowed: str) -> str | None:
    """La primera palabra de la línea de órdenes del kernel de volcado que cambia quién arranca en él y que no está en
    `allowed` (la de este arranque, la configuración avalada y los programas de kdump)."""
    words = set(re.split(r"[\s\"']+", allowed))
    return next((w for w in cmdline.split() if STEERS.match(w) and w.strip("\"'") not in words), None)


def exec_matches(argv: list[str], text: str) -> bool:
    """¿Es `argv` la orden de una línea Exec* de esa unidad? (con el intérprete del script delante)"""
    for m in re.finditer(r"^Exec(?:Start|StartPre|StartPost|Reload)\s*=\s*[-@:+!]*(.+)$", text, re.M):
        try:
            want = shlex.split(m.group(1))
        except ValueError:
            continue
        if not want:
            continue
        if argv == want or argv == [os.path.basename(want[0])] + want[1:]:
            return True
        lead = argv[:-len(want)]
        if lead and len(lead) <= 2 and argv[-len(want):] == want and re.fullmatch(r"(/usr)?/bin/[a-z]+", lead[0]):
            return True
    return False


def kernel_named(release: str, conf: dict[str, str]) -> bool:
    """¿Ese kernel es el que está en marcha, o el que nombra la configuración avalada de kdump?"""
    if release == os.uname().release:
        return True
    for path, text in conf.items():
        for m in re.finditer(r"^\s*(KDUMP_KERNELVER|KDUMP_KERNEL)\s*=\s*[\"']?([^\"'\s#]+)", text, re.M):
            if m.group(2) in (release, f"/boot/vmlinuz-{release}", f"{MODULES}/{release}/vmlinuz"):
                return True
    return False


def release_of(path: str) -> str | None:
    """La versión de un kernel por su sitio: /boot/vmlinuz-<versión> o /lib/modules/<versión>/vmlinuz."""
    m = re.fullmatch(r"/boot/vmlinu[xz]-([\w.+~-]+)", path) or \
        re.fullmatch(r"(?:/usr)?/lib/modules/([\w.+~-]+)/vmlinuz", path)
    return m.group(1) if m else None


def kernel_intact(path: str, release: str) -> bool:
    """¿El kernel está como lo instaló su paquete? En la familia de Red Hat el de /boot es una copia del de /lib/modules:
    vale si es igual a ese, y ese el del paquete."""
    if packaged([path]).get(path):
        return True
    base = f"{MODULES}/{release}/vmlinuz"
    return path != base and bool(packaged([base]).get(base)) and digest(path) is not None and digest(path) == digest(base)


def _file_id(fd: int) -> tuple[int, int]:
    st = os.fstat(fd)
    return st.st_ino, b.kernel_dev_of(fd, st.st_dev)


# ── quién lo mira ────────────────────────────────────────────────────────────
class Watch:
    """El grupo de fanotify, su hilo lector (contesta al momento a todos menos al kexec que se comprueba) y el que
    comprueba. `gate` da: `kdump_box()` (lo sellado; None si aún no se sabe, False si no se puede comprobar),
    `kdump_save(caja)`, `kdump_left()` (¿queda la vez de este arranque?; None si aún no se sabe), `kdump_mark()` (qué se
    cargó en él: 16 bytes de lo cargado y 16 de la versión de sus paquetes; False si no se sabe), `kdump_window()` ((cuenta, loginuid, sesión)
    de la ventana de módulos abierta, o None), `kdump_grant(…)`, `kdump_drop(…)`, `kdump_done(marca)`,
    `kdump_restart(unidad)`, `kdump_unproven(unidad, pid, paquetes, motivo)` y `kdump_event(acción, …)`."""

    def __init__(self, gate, dirs=WATCH_DIRS):
        self.gate, self.dirs = gate, dirs
        self.fd = -1
        self.pid = os.getpid()
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.jobs: collections.deque = collections.deque()
        self.wake = threading.Event()
        self.held: dict[tuple[int, int], dict] = {}       # (pid, comienzo) → el trabajo con sus descriptores retenidos
        self.settled: dict[tuple[int, int], float] = {}   # el que ya tiene respuesta: lo que abra después, al momento
        self.asking: collections.deque = collections.deque()    # quien abre un initramfs, hasta que se apunta quién es
        self.who_wake = threading.Event()
        self.refused: dict[int, tuple[str, str, float]] = {}
        self.loaded: dict[int, dict] = {}
        self.writers: collections.OrderedDict = collections.OrderedDict()     # quién abrió un initramfs, con su cadena
        self.writes: collections.OrderedDict = collections.OrderedDict()      # cuántas veces se terminó de escribir cada uno
        self.exes: dict[tuple[int, int], bytes] = {}      # el kexec del paquete: (dispositivo, inodo) → su clave en el núcleo
        self.exe_sig = None
        self.last_written: tuple[str, str] | None = None  # qué pasó con el último initramfs que se escribió
        self.snap: dict | None = None                     # la configuración al abrirse la ventana
        self.ready = threading.Event()                    # ya reconoce al de kdump, también al que estaba en marcha
        self.ready_at: float | None = None
        self.early_wait: dict[str, dict] = {}             # el servicio que cargó antes de tiempo, hasta reiniciarlo (early)
        self.retried: dict[str, int] = {}                 # y el kexec por el que ya se le reinició
        self.tried: dict[str, int] = {}                   # cuántas de sus cargas se dijeron así
        self.later: list[dict] = []                       # quien escribió un initramfs, para otra vuelta (_written)
        self.threads: list[threading.Thread] = []
        self.waiting: dict | None = None                  # los paquetes nuevos que corre kdump, hasta comprobar su firma
        self.refused_pkgs: set[str] = set()               # los que no eran de la distribución: --kdump los acepta también
        self.began = time.monotonic()
        self.why: str | None = None

    # ── el grupo ──
    def start(self) -> bool:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        fd = libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                                os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | getattr(os, "O_CLOEXEC", 0))
        if fd < 0:
            self.why = os.strerror(ctypes.get_errno())
            return False
        self.fd, self.libc = fd, libc
        for t, name in ((self._read_loop, "arx-kdump-read"), (self._who_loop, "arx-kdump-who"),
                        (self._work_loop, "arx-kdump")):
            th = threading.Thread(target=t, name=name, daemon=True)
            self.threads.append(th)
            th.start()
        if not self._mark_all():
            self.why = "/boot"
            self.stop()
            return False
        return True

    def _mark_all(self) -> bool:
        """Las marcas (otra vez en cada vuelta: un /boot montado después es otro directorio)."""
        marked = [d for d in self.dirs if self._mark(d, FAN_MARK_ONLYDIR, FAN_EVENT_ON_CHILD)]
        self._mark(f"{MODULES}/{os.uname().release}/vmlinuz", 0, 0)
        return bool(marked)

    def _mark(self, path: str, how: int, extra: int) -> bool:
        return self.libc.fanotify_mark(self.fd, FAN_MARK_ADD | how, FAN_OPEN_PERM | FAN_CLOSE_WRITE | extra, -100,
                                       os.fsencode(os.path.realpath(path))) == 0

    def stop(self) -> None:
        self.stop_ev.set()
        self.wake.set()
        self.who_wake.set()
        if self.fd >= 0:
            fanfd.retire(self.fd)     # el núcleo contesta por él lo pendiente; el número lo libera su lector

    def _allow(self, efd: int) -> None:
        try:
            os.write(self.fd, _RESPONSE.pack(efd, FAN_ALLOW))
        except OSError as e:
            vitals.swallowed("kdumpid.Watch._allow", e)
        finally:
            os.close(efd)

    # ── el lector: nunca espera por nada ──
    def _read_loop(self) -> None:
        fd = self.fd
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        try:
            while not self.stop_ev.is_set():
                got = poll.poll(500)
                self._overdue(time.monotonic())
                if not got:
                    continue
                try:
                    buf, emptied = fanfd.read(fd)
                except BlockingIOError:
                    continue
                if not buf:
                    if emptied:
                        break
                    continue          # un aviso que el núcleo no dio: detrás puede haber más
                off = 0
                while off + _META.size <= len(buf):
                    n, _v, _r, _ml, mask, efd, pid = _META.unpack_from(buf, off)
                    off += max(n, _META.size)
                    if efd >= 0:
                        self._event(mask, efd, pid)
        except Exception as e:  # noqa: BLE001 - sin lector, el grupo se suelta y nadie se queda esperando
            self.why = f"{type(e).__name__}: {e}"[:160]
            vitals.swallowed("kdumpid.Watch._read_loop", e)
        finally:
            if not self.stop_ev.is_set():
                self.stop_ev.set()
                fanfd.retire(fd)
            fanfd.release(fd)

    def _event(self, mask: int, efd: int, pid: int) -> None:
        if not mask & FAN_OPEN_PERM:
            if mask & FAN_CLOSE_WRITE and pid != self.pid and self._is_initrd(efd):
                st = os.fstat(efd)
                ino = (st.st_dev, st.st_ino)
                self.writes[ino] = self.writes.pop(ino, 0) + 1      # el último que escribió en él es el que cuenta
                while len(self.writes) > WRITERS_MAX:
                    self.writes.popitem(last=False)
                self._queue({"op": "written", "fd": efd, "pid": pid, "chain": self.writers.get(pid), "ino": ino,
                             "nth": self.writes[ino]})
            else:
                os.close(efd)
            return
        hold = False
        try:
            hold = pid != self.pid and self._opened(efd, pid)
        except Exception as e:  # noqa: BLE001
            vitals.swallowed("kdumpid.Watch._event", e)
        if not hold:
            self._allow(efd)

    @staticmethod
    def _is_initrd(efd: int) -> bool:
        try:
            return bool(INITRD_NAME.match(os.path.basename(os.readlink(f"/proc/self/fd/{efd}"))))
        except OSError:
            return False

    def _opened(self, efd: int, pid: int) -> bool:
        """True si la respuesta se queda para quien comprueba: lo abre el kexec del paquete y aún no tiene respuesta."""
        if _exe_id(pid) not in self.exes:
            if not self._is_initrd(efd):
                return False
            with self.lock:              # puede ser para escribirlo: quién es, ahora que aún está
                if len(self.asking) >= WRITERS_MAX:
                    return False
                self.asking.append({"pid": pid, "fd": efd, "at": time.monotonic()})
            self.who_wake.set()
            return True
        st = _stat(pid)
        if st is None:
            return False
        key = (pid, st[1])
        with self.lock:
            if key in self.settled:
                return False
            job = self.held.get(key)
            if job is None:
                job = self.held[key] = {"op": "load", "key": key, "fds": [], "at": time.monotonic()}
                self.jobs.append(job)
                self.wake.set()
            job["fds"].append(efd)
        return True

    def _who_loop(self) -> None:
        """Quién abre un initramfs, con su cadena: leer la orden y el entorno de otro proceso puede tardar lo que él
        quiera, así que no lo hace el lector. Pasado WHO_S, sigue sin apuntar."""
        while not self.stop_ev.is_set():
            self.who_wake.wait(5.0)
            self.who_wake.clear()
            while not self.stop_ev.is_set():
                with self.lock:
                    job = self.asking[0] if self.asking else None
                if job is None:
                    break
                try:
                    links = chain(job["pid"])
                except Exception as e:  # noqa: BLE001
                    links = []
                    vitals.swallowed("kdumpid.Watch._who_loop", e)
                with self.lock:
                    mine = job in self.asking
                    if mine:
                        self.asking.remove(job)
                        self.writers.pop(job["pid"], None)
                        self.writers[job["pid"]] = links
                        while len(self.writers) > WRITERS_MAX:
                            self.writers.popitem(last=False)
                if mine:
                    self._allow(job["fd"])
        with self.lock:
            left, self.asking = list(self.asking), collections.deque()
        for job in left:
            self._allow(job["fd"])

    def _queue(self, job: dict) -> None:
        with self.lock:
            if len(self.jobs) < WRITERS_MAX:
                self.jobs.append(job)
                self.wake.set()
                return
        if "fd" in job:
            os.close(job["fd"])

    def ask(self, op: str) -> None:
        """Para quien comprueba, sin esperar: «opened» y «closed» (la ventana) o «accept» (avalar lo que hay ahora)."""
        self._queue({"op": op})

    def _overdue(self, now: float) -> None:
        with self.lock:
            late = [k for k, j in self.held.items() if now - j["at"] > HOLD_S]
            asked = [j for j in self.asking if now - j["at"] > WHO_S]
            for j in asked:
                self.asking.remove(j)
                self.writers.pop(j["pid"], None)      # sin apuntar: lo de otro proceso con ese pid no vale
        for j in asked:
            self._allow(j["fd"])
        for key in late:
            self._refuse(key[0], "late", "")
            self._settle(key)

    def _settle(self, key: tuple[int, int]) -> bool:
        """Suelta lo que espera ese kexec. False si ya se había soltado (se acabó el plazo)."""
        now = time.monotonic()
        with self.lock:
            job = self.held.pop(key, None)
            self.settled = {k: at for k, at in self.settled.items() if now - at < REFUSED_S}
            self.settled[key] = now
        for efd in (job or {}).get("fds", ()):
            self._allow(efd)
        return job is not None

    def _refuse(self, pid: int, code: str, what: str) -> None:
        now = time.time()
        self.refused = {p: r for p, r in self.refused.items() if now - r[2] < REFUSED_S}
        self.refused[pid] = (code, what, now)

    def explain(self, pid: int) -> dict:
        """Lo que se sabe de lo que hizo ese kexec, para el aviso."""
        if pid in self.loaded:
            return dict(self.loaded.pop(pid))
        r = self.refused.get(pid)
        return {"why_not": r[0], "what": r[1]} if r else {}

    # ── el que comprueba ──
    def _work_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                self._mark_all()
                self.refresh_exes()
                self._adopt_first()
                self._note_edition()
                self._settle_known()
                self._follow()
                if not self.ready.is_set():
                    self._already()
            except Exception as e:  # noqa: BLE001
                vitals.swallowed("kdumpid.Watch._work_loop", e)
            if self.ready.is_set():
                self.wake.wait(5.0 if self.early_wait or self.later else 30.0)
            self.wake.clear()
            with self.lock:
                self.jobs.extend(self.later)
                self.later = []
            while not self.stop_ev.is_set():
                with self.lock:
                    job = self.jobs.popleft() if self.jobs else None
                if job is None:
                    break
                try:
                    {"load": self._load, "written": self._written, "accept": lambda _j: self.accept(),
                     "opened": lambda _j: self.window_opened(), "closed": lambda _j: self.window_closed()}[job["op"]](job)
                except Exception as e:  # noqa: BLE001
                    vitals.swallowed("kdumpid.Watch._work_loop", e)
                finally:
                    if job["op"] == "load":
                        self._settle(job["key"])
                    elif "fd" in job:
                        os.close(job["fd"])
            self._is_ready()
        for job in self.later:
            os.close(job["fd"])

    def _is_ready(self) -> None:
        if not self.ready.is_set():
            self.ready_at = time.monotonic()
            self.ready.set()

    def _already(self) -> None:
        """El kexec del paquete que ya estaba en marcha (kdump arranca a la vez que el gate): pudo abrir sus ficheros antes
        de las marcas, así que se comprueba igual, sin esperar a que abra otro."""
        for name in os.listdir("/proc"):
            if not name.isdigit() or _exe_id(int(name)) not in self.exes:
                continue
            st = _stat(int(name))
            if st is None:
                continue
            key = (int(name), st[1])
            with self.lock:
                if key not in self.settled and key not in self.held:
                    self.held[key] = {"op": "load", "key": key, "fds": [], "at": time.monotonic()}
                    self.jobs.append(self.held[key])

    def refresh_exes(self) -> None:
        """El kexec del paquete, si está como lo instaló: solo ese puede ser el de kdump."""
        paths = list(dict.fromkeys(os.path.realpath(p) for p in KEXECS if os.path.exists(p)))
        sig = [(p, *(lambda s: (s.st_dev, s.st_ino, s.st_mtime_ns, s.st_ctime_ns))(os.stat(p))) for p in paths]
        if sig == self.exe_sig and self.exes:
            return
        out = {}
        for p in paths:
            if not packaged([p]).get(p):
                continue
            fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
            try:
                st = os.fstat(fd)
                out[(st.st_dev, st.st_ino)] = b.file_key(b.kernel_dev_of(fd, st.st_dev), st.st_ino,
                                                         b.file_generation(fd))
            finally:
                os.close(fd)
        self.exes, self.exe_sig = out, sig

    def _load(self, job: dict) -> None:
        pid, start = job["key"]
        leases: list[int] = []
        try:
            plan = self.judge(pid, start, leases)
        except Refused as r:
            self._refuse(pid, r.code, r.what)      # el aviso sale de lo que niega el núcleo, con este porqué
            return
        except OSError as e:
            self._refuse(pid, "gone", e.strerror or "")
            return
        else:
            until = time.monotonic_ns() + int(ALLOW_S * 1e9)
            with self.lock:
                if job["key"] not in self.held:
                    return                 # se acabó el plazo: siguió sin identidad
            self.loaded[pid] = {"unit": plan["unit"], "kernel": plan["kernel"], "initrd": plan["initrd"],
                                "exe": plan["exe"]}
            self.gate.kdump_grant(pid, start, until, *plan["ids"], plan["window"], set(self.exes.values()))
            self._settle(job["key"])
            self._is_ready()
            try:
                self._until_done(pid, start, plan)
            finally:
                self.gate.kdump_drop(pid, start)
        finally:
            for fd in leases:
                os.close(fd)                 # y con él, su lease

    def _until_done(self, pid: int, start: int, plan: dict) -> None:
        end = time.monotonic() + ALLOW_S
        while time.monotonic() < end and not self.stop_ev.is_set():
            if (_stat(pid) or (0, None))[1] != start:
                break
            time.sleep(0.05)
        from arx.modules import modguard
        if modguard.crash_kernel()[0]:
            self._remember(plan["ed"])
            self.gate.kdump_done(plan["mark"])
        if plan["unleased"] and [digest(fd) for fd in plan["fds"]] != plan["digests"]:
            self.gate.kdump_event("self_kdump_swapped", unit=plan["unit"], kernel=plan["kernel"], initrd=plan["initrd"])

    def judge(self, pid: int, start: int, leases: list[int]) -> dict:
        """Todo lo que tiene que cumplir ese kexec. Refused con lo primero que falla."""
        window = self.gate.kdump_window()
        links = chain(pid)
        if not links or links[0]["start"] != start or links[0]["id"] not in self.exes:
            raise Refused("gone")
        if _tracer(pid) != 0:
            raise Refused("traced")
        unit, frag = self._unit_of(links)
        until = time.monotonic() + HOLD_S
        box = self._box(until)
        again = not window and not self._left(until)
        conf = self._conf_ok(unit, box, window)
        ok = packaged(_mapped(pid) + [x for ln in links[1:] for x in (ln["exe"], ln["script"]) if x])
        for path, good in ok.items():
            if not good and path not in conf:
                raise Refused("script" if path in [ln["script"] for ln in links] else "maps", path)
        for ln in links:
            if ln["env"]:
                raise Refused("env", ln["env"])
            if ln["script"] == "":
                raise Refused("script", ln["exe"])
            if ln["ns"] != os.stat("/proc/1/ns/mnt").st_ino:
                raise Refused("unit", "mnt")
        if not exec_matches(links[-1]["argv"], self._text(frag)):
            raise Refused("unitfile", " ".join(links[-1]["argv"])[:120])
        want = parse(links[0]["argv"])
        texts = {p: self._text(p) for p in conf if os.path.isfile(p)}
        texts.update({p: self._text(p) for p in _walk(LOAD_CONF)})
        if want["dtb"] and want["dtb"] not in "\n".join(texts.values()):
            raise Refused("option", "--dtb")
        scripts = "\n".join(self._text(ln["script"]) for ln in links if ln["script"])
        steer = steering(want["cmdline"], "\n".join([self._text("/proc/cmdline"), scripts, *texts.values()]))
        if steer:
            raise Refused("cmdline", steer[:80])
        kernel, initrd = os.path.realpath(want["kernel"]), os.path.realpath(want["initrd"])
        release = release_of(kernel)
        if release is None or not kernel_named(release, texts):
            raise Refused("kernel", kernel)
        fds, unleased = [], False
        for p in (kernel, initrd):
            fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            leases.append(fd)
            fds.append(fd)
            got = lease(fd)
            if got is False:
                raise Refused("writing", p)
            unleased = unleased or got is None
        if not kernel_intact(kernel, release):
            raise Refused("kernel_changed", kernel)
        sha = digest(fds[1])
        entry = (box.get("known") or {}).get(sha) if sha else None
        if entry is None:
            raise Refused("initrd", initrd)
        if not window:
            self._proved(unit, pid, ids_of(owners_of([p for p, good in ok.items() if good] + [frag, kernel])), box,
                         entry.get("pkgs"), initrd)
        ed, core = edition(), digest(fds[0])
        mark = _half(core, sha, digest(want["dtb"]) if want["dtb"] else "", want["cmdline"]) + edition_id(ed)
        if core is None:
            raise Refused("kernel_changed", kernel)
        if again:
            mark = self._again(unit, pid, mark, ed, box)
        if (_stat(pid) or (0, None))[1] != start or _tracer(pid) != 0:
            raise Refused("traced")
        return {"unit": unit, "exe": links[0]["exe"], "kernel": kernel, "initrd": initrd, "fds": fds,
                "ids": [_file_id(fd) for fd in fds], "window": bool(window) or again, "unleased": unleased,
                "digests": [core, sha] if unleased else [], "mark": mark, "ed": ed}

    def _proved(self, unit: str, pid: int, ids: dict, box: dict, fixed: dict | None = None, initrd: str = "") -> None:
        """Lo que corre ese kexec es de la distribución, o lo aceptó una cuenta. Lo recién instalado, que Arx aún comprueba,
        queda en `waiting`, y `_follow` reinicia el servicio cuando se sabe. `fixed`: los de cuando se generó el
        initramfs."""
        for some in (ids, fixed or {}):
            bad, unknown = trust(some, box.get("pkgs") or {})
            if bad:
                self.refused_pkgs.update(bad)
                raise Refused("unsigned", " ".join(bad))
            if unknown and some is fixed and replaced({p: fixed[p] for p in unknown}):
                raise Refused("old", initrd)
            if unknown:
                self._wait(unit, pid, ids, fixed, initrd)

    def _wait(self, unit: str, pid: int, pkgs, fixed: dict | None = None, initrd: str = ""):
        self.waiting = {"unit": unit, "pid": pid, "at": time.monotonic(), "pkgs": sorted(pkgs), "fixed": dict(fixed or {}),
                        "initrd": initrd}
        raise Refused("pending")

    def _again(self, unit: str, pid: int, mark: bytes, ed: dict | None, box: dict) -> bytes:
        """Otra carga en el mismo arranque, sin ventana. Pasa si es la misma (al reiniciar su servicio), si no se vio qué
        se cargó y los paquetes de kdump son los de entonces (una vez: desde ahí se sabe), o si la distribución los
        actualizó: una versión más nueva que la de la última carga y con su firma comprobada. Devuelve lo que hay que
        apuntar de ella."""
        last = self.gate.kdump_mark()
        if last is False:
            raise Refused("late")
        if last and last[:16] == mark[:16]:
            return mark if ed is not None else mark[:16] + last[16:]
        if ed is not None and last == bytes(16) + mark[16:]:     # cargó antes de que el gate mirase (_note_edition)
            return mark
        was = (box.get("eds") or {}).get(last[16:].hex()) if last else None
        if not was or (ed is not None and not newer(ed, was)):
            raise Refused("turn")
        if ed is None:
            self._wait(unit, pid, was)
        if not signed(ed):
            raise Refused("unsigned", " ".join(sorted(ed)))
        return mark

    def early(self, row: dict, code: str | None, first: float | None) -> bool:
        """¿El núcleo negó esa carga del servicio de kdump porque aquí aún no se podía comprobar? O fue antes de estar listo
        (`first`: cuándo la negó por primera vez, en el reloj de time.monotonic), o no dio tiempo. Ni se acepta ni se da
        por perdida: `_follow` reinicia su servicio cuando ya se puede, una sola vez, y entonces se comprueba entera.
        Vale para el servicio de la distribución y EARLY_MAX intentos; lo demás se dice como cualquier carga negada."""
        unit, pid = str(row.get("unit")), int(row["pid"])
        before = code in (None, "gone") and (self.ready_at is None or (first is not None and first < self.ready_at))
        if row.get("short") or not (before or (code == "late" and self.retried.get(unit, pid) == pid)):
            return False
        self.tried[unit] = self.tried.get(unit, 0) + 1
        if self.tried[unit] > EARLY_MAX:
            return False
        try:
            why = self._service(unit)
        except Exception as e:  # noqa: BLE001 - lo pregunta el gate: que se siga sin saber
            vitals.swallowed("kdumpid.Watch.early", e)
            why = Refused("late")
        if why is not None and why.code not in ("late", "state"):
            return False
        if unit not in self.retried and (self.waiting or {}).get("unit") != unit:
            self.retried[unit] = pid
            self.early_wait[unit] = {"unit": unit, "pid": pid, "at": time.monotonic()}
            self.wake.set()
        return why is None

    def _service(self, unit: str) -> Refused | None:
        """None si esa unidad es el servicio de kdump de este servidor, como en `judge`: cargada, con el fichero de un
        paquete de la distribución (o aceptado) o uno de /etc avalado, igual que lo que la cambia, y con la orden que dice
        ese fichero. Si aún no se sabe qué hay avalado, vale: se mira otra vez antes de reiniciarla. Si no, por qué."""
        from arx import sdbus
        got = sdbus.show(unit, ("LoadState", "FragmentPath", "DropInPaths", "ExecStart"))
        if got is None:
            return Refused("late")
        try:
            pkgs = owners_of([str(got.get("FragmentPath") or "")])     # si el sistema de paquetes no contesta, no se sabe
            frag = self._fragment(got)
        except Refused as r:
            return r
        if not frag:
            return Refused("unit", unit)
        for argv in re.findall(r"argv\[\]=(.*?) ; ", got.get("ExecStart") or ""):
            if not exec_matches(argv.split(), self._text(frag)):
                return Refused("unitfile", argv[:120])
        box, where = self.gate.kdump_box(), tuple(d + "/" for d in changes_of(unit))
        files = [frag, *(p for p in (got.get("DropInPaths") or "").split() if p.startswith(where))]
        news = {p: d for p, d in unproven(files).items() if not box or (box.get("conf") or {}).get(p) != d}
        if news and box is not None and box != {}:
            return Refused("conf", sorted(news)[0]) if box else Refused("state")
        bad = trust(ids_of(pkgs), box.get("pkgs") or {})[0] if box else []
        return Refused("unsigned", " ".join(bad)) if bad else None

    def coming(self) -> bool:
        """¿Va a reiniciar Arx el servicio de kdump en cuanto pueda?"""
        return any(not w.get("told") for w in (self.waiting, *list(self.early_wait.values())) if w)

    def _follow(self) -> None:
        """Lo que no se pudo comprobar todavía: los paquetes recién instalados que corre kdump, hasta saber si son los de la
        distribución, y lo que cargó antes de que se pudiera mirar (early). Pasado PROVE_S se dice, y se sigue mirando."""
        box = self.gate.kdump_box()
        for unit, wait in list(self.early_wait.items()):
            ready = self.ready.is_set() and (box is False or (box and self.gate.kdump_left() is not None))
            why = self._service(unit) if ready else Refused("late")
            if why is not None and why.code == "late":
                self._overdue_wait(wait, "", "late")
                continue
            del self.early_wait[unit]
            if why is None:
                self._restart(wait)
            else:
                self.gate.kdump_unproven(unit, wait["pid"], why.what, why.code)
        wait = self.waiting
        if wait is None or not box:
            return
        ed, (bad, unknown) = edition(), trust(ids_of(wait["pkgs"]), box.get("pkgs") or {})
        old = trust(wait["fixed"], box.get("pkgs") or {})
        bad, unknown = bad + old[0], unknown + old[1]
        if bad:
            self.waiting = None
            self.refused_pkgs.update(bad)
            self.gate.kdump_unproven(wait["unit"], wait["pid"], " ".join(bad), "unsigned")
        elif old[1] and replaced({p: wait["fixed"][p] for p in old[1]}):
            self.waiting = None
            self.gate.kdump_unproven(wait["unit"], wait["pid"], wait.get("initrd") or "", "old")
        elif ed is None or unknown:
            if self._overdue_wait(wait, " ".join(unknown or wait["pkgs"]), "unsigned"):
                self.refused_pkgs.update(unknown)
        else:
            self.waiting = None
            self._restart(wait)

    def _overdue_wait(self, wait: dict, what: str, why: str) -> bool:
        """Lleva PROVE_S sin saberse: se dice, una vez."""
        if wait.get("told") or time.monotonic() - wait["at"] < PROVE_S:
            return False
        wait["told"] = True
        self.gate.kdump_unproven(wait["unit"], wait["pid"], what, why)
        return True

    def _restart(self, wait: dict) -> None:
        if not self.gate.kdump_restart(wait["unit"]):
            self.gate.kdump_unproven(wait["unit"], wait["pid"], "", "restart")

    def _remember(self, ed: dict | None) -> None:
        """Las versiones con las que cargó, para saber si las siguientes son más nuevas (en el ancla solo cabe su huella)."""
        box = self.gate.kdump_box()
        if not ed or not isinstance(box, dict) or not box or edition_id(ed).hex() in (box.get("eds") or {}):
            return
        eds = list((box.get("eds") or {}).items())[1 - EDITIONS_MAX:]
        self.gate.kdump_save({**box, "eds": dict([*eds, (edition_id(ed).hex(), dict(ed))])})

    def _note_edition(self) -> None:
        """La versión de lo que cargó antes de que el gate mirase; solo recién empezado a mirar."""
        last = self.gate.kdump_mark()
        if last and last[16:] == bytes(16) and time.monotonic() - self.began < NOTE_S and (ed := edition()):
            self._remember(ed)
            self.gate.kdump_done(last[:16] + edition_id(ed))

    def _settle_known(self) -> None:
        """Los initramfs que generó la herramienta con paquetes sin comprobar aún: avalados cuando se sabe, o fuera."""
        box = self.gate.kdump_box()
        have = (box or {}).get("known") or {}
        if not any(e.get("pkgs") for e in have.values()):
            return
        out = {}
        for sha, e in have.items():
            bad, unknown = trust(e.get("pkgs") or {}, box.get("pkgs") or {})
            if not bad:                     # `old`: se actualizaron antes de comprobarlos; de esa versión ya no habrá prueba
                out[sha] = {k: v for k, v in e.items() if k not in ("pkgs", "old")} if not unknown else \
                    {**e, "old": True} if e.get("old") or replaced({p: e["pkgs"][p] for p in unknown}) else e
        if out != have:
            self.gate.kdump_save({**box, "known": out})

    @staticmethod
    def _text(path: str | None) -> str:
        try:
            return _raw(path, 1 << 20).decode("utf-8", "replace") if path else ""
        except OSError:
            return ""

    @staticmethod
    def _unit_of(links: list[dict]) -> tuple[str, str]:
        """(unidad de kdump, su fichero) si el primero de la cadena es el proceso que PID 1 lanzó para ella."""
        from arx import sdbus
        for unit in UNITS:
            got = sdbus.show(unit, ("LoadState", "MainPID", "ControlPID", "FragmentPath")) or {}
            if got.get("LoadState") == "loaded" and str(links[-1]["pid"]) in (str(got.get("MainPID")),
                                                                             str(got.get("ControlPID"))):
                return unit, Watch._fragment(got)
        raise Refused("unit", os.path.basename(links[-1]["exe"]))

    @staticmethod
    def _fragment(got: dict) -> str:
        """El fichero de una unidad cargada: el de su paquete, o uno de /etc (si está avalado lo dice _conf_ok). «» si no
        está cargada."""
        if got.get("LoadState") != "loaded":
            return ""
        frag = str(got.get("FragmentPath") or "")
        if not packaged([frag]).get(frag) and not frag.startswith("/etc/systemd/system/"):
            raise Refused("unitfile", frag)
        return frag

    def _box(self, until: float) -> dict:
        """Lo sellado, esperando a que se pueda comprobar (el TPM, al arrancar)."""
        while True:
            box = self.gate.kdump_box()
            if box is False:
                raise Refused("state")
            if box == {}:
                self.accept("first")
                box = self.gate.kdump_box()
            if box:
                return box
            if time.monotonic() >= until or self.stop_ev.wait(0.5):
                raise Refused("late" if box is None else "state")

    def _left(self, until: float) -> bool:
        """¿Queda la vez de este arranque? Esperando a que se sepa: al arrancar, el conjunto fijado puede no estar aún."""
        while (left := self.gate.kdump_left()) is None:
            if time.monotonic() >= until or self.stop_ev.wait(0.5):
                raise Refused("late")
        return left

    def _conf_ok(self, unit: str | None, box: dict, window, generators: bool = False) -> set[str]:
        """Lo que no está como lo trajo su paquete, si está avalado (o cambió dentro de la ventana). Refused si no."""
        sealed, found = box.get("conf") or {}, unproven(conf_files(unit, generators))
        news = {p: d for p, d in found.items() if sealed.get(p) != d}
        if news and window:
            news = self._took_in_window(news, sealed)
        if news:
            raise Refused("conf", sorted(news)[0])
        return set(found)

    # ── lo avalado ──
    def window_opened(self) -> None:
        """La configuración como está al abrirse la ventana: lo que cambie en ella queda avalado, lo de antes no."""
        self.snap = unproven(conf_files(None, True))

    def window_closed(self) -> None:
        box = self.gate.kdump_box()
        if isinstance(box, dict) and self.snap is not None:
            sealed, found = box.get("conf") or {}, unproven(conf_files(None, True))
            self._took_in_window({p: d for p, d in found.items() if sealed.get(p) != d}, sealed)
        self.snap = None

    def _took_in_window(self, news: dict, sealed: dict) -> dict:
        """Avala lo que cambió desde que se abrió la ventana; devuelve lo que ya estaba cambiado."""
        snap = self.snap
        if snap is None:
            return news
        mine = {p: d for p, d in news.items() if snap.get(p) == sealed.get(p)}
        if mine:
            self._seal(conf=mine, how="window")
        return {p: d for p, d in news.items() if p not in mine}

    def _seal(self, conf: dict | None = None, known: dict | None = None, how: str = "tool", tell: bool = True,
              pkgs: dict | None = None, pending: dict | None = None) -> None:
        """`pkgs`: paquetes que se aceptan como están. `pending`: los que aún se comprueban de quien generó `known`."""
        box = self.gate.kdump_box()
        box = dict(box) if isinstance(box, dict) else {"v": 1}
        now = int(time.time())
        have = dict(box.get("known") or {})
        for sha, path in (known or {}).items():
            have[sha] = {"at": now, "how": how, "path": path, **({"pkgs": pending} if pending else {})}
        box["known"] = dict(sorted(have.items(), key=lambda kv: kv[1]["at"])[-KNOWN_MAX:])
        box["conf"] = {p: d for p, d in {**(box.get("conf") or {}), **(conf or {})}.items() if os.path.lexists(p)}
        if pkgs:
            box["pkgs"] = dict([*(box.get("pkgs") or {}).items(), *pkgs.items()][-KNOWN_MAX:])
        self.gate.kdump_save(box)
        if tell:
            self.gate.kdump_event("self_kdump_sealed", how=how, files=sorted([*(conf or {}), *(known or {}).values()])[:8])

    def current_initrds(self) -> dict[str, str]:
        """{huella: ruta} de los initramfs de kdump que hay ahora."""
        out = {}
        for d in self.dirs:
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for n in names:
                p = os.path.join(d, n)
                if INITRD_NAME.match(n) and (d != "/boot" or "kdump" in n) and not os.path.islink(p):
                    sha = digest(p)
                    if sha:
                        out[sha] = p
        return out

    def _adopt_first(self) -> None:
        """La primera vez en este servidor: lo que hay de kdump queda avalado, y se dice."""
        if self.gate.kdump_box() == {}:
            self.accept("first")

    def accept(self, how: str = "account") -> list[str]:
        """Avala el initramfs, la configuración y los paquetes de kdump que hay ahora."""
        conf, known = unproven(conf_files(None, True)), self.current_initrds()
        here = [p for p in (*loader_files(), "/bin/sh", f"/boot/vmlinuz-{os.uname().release}") if os.path.exists(p)]
        try:
            pkgs = owners_of(here)
        except Refused:
            if how == "first":                  # otra vuelta: lo avalado la primera vez es para siempre
                raise
            pkgs = set()
        waiting = set((self.waiting or {}).get("pkgs") or ()) if how == "account" else set()
        self._seal(conf, known, how, pkgs=ids_of(pkgs | self.refused_pkgs | waiting))
        if waiting:
            self.waiting = {**self.waiting, "fixed": {}}       # el initramfs de ahora ya está avalado
        self.refused_pkgs = set()
        return sorted([*conf, *known.values()])

    def _written(self, job: dict) -> None:
        """Alguien terminó de escribir un initramfs: si fue la herramienta de la distribución, su huella queda avalada."""
        links, tries = job.get("chain") or chain(job["pid"]), job.get("tries", 0)
        window = job["window"] if tries else self.gate.kdump_window()        # la de cuando lo escribió
        try:
            pending = self.generated(links, self._box(time.monotonic() + (0 if tries else HOLD_S)), window)
        except Refused as r:
            self.last_written = (r.code, r.what)
            if r.code == "late" and tries < RETRIES:             # no se supo: en otra vuelta, con quien lo escribió
                self.later.append({**job, "chain": links, "fd": os.dup(job["fd"]), "tries": tries + 1, "window": window})
            return
        fd = os.open(f"/proc/self/fd/{job['fd']}", os.O_RDONLY | os.O_CLOEXEC)
        try:
            if lease(fd) is False:
                return                  # alguien lo tiene abierto para escribir: cuenta lo que deje al terminar
            sha = digest(fd)
            if sha and self.writes.get(job["ino"]) == job["nth"]:
                self._seal(known={sha: os.readlink(f"/proc/self/fd/{fd}")}, tell=False, pending=pending)
                self.last_written = ("sealed", sha)
        finally:
            os.close(fd)

    def generated(self, links: list[dict], box: dict, window=None) -> dict[str, str]:
        """¿Lo escribió la herramienta de la distribución, sin nada cambiado, y lanzada por quien puede? Refused si no.
        `window`: la que había al escribirlo. Devuelve los paquetes suyos que Arx aún comprueba."""
        at = next((i for i, ln in enumerate(links) if os.path.basename(ln["script"] or "") in TOOLS), None)
        if at is None:
            raise Refused("script")
        conf = self._conf_ok(None, box, window, generators=True)
        ours, by = links[:at + 1], []
        opt = next((a for a in ours[-1]["argv"][1:] if a.startswith("-") and a not in ("-f", "--force", "--norc")), None)
        if opt:
            raise Refused("option", opt[:80])          # lo que mkdumprd pasa tal cual a dracut
        its = bool(window) and ours[-1]["ses"] == tuple(window[1:3])       # sin sesión, None: no es la de nadie
        if not its:
            by = next((fs for ln in links[at + 1:] if ln["script"] != "" and
                       os.path.basename((fs := [ln["exe"], ln["script"]] if ln["script"] else [ln["exe"]])[-1]) in PACKAGERS
                       and all(packaged(fs).values())), [])
            if not by:                                 # su unidad: toda la cadena, y la orden que dice
                ours = links
                if not exec_matches(links[-1]["argv"], self._text(self._unit_of(links)[1])):
                    raise Refused("unitfile", " ".join(links[-1]["argv"])[:120])
        used = [x for ln in ours for x in (ln["exe"], ln["script"]) if x]
        for path, good in packaged(used).items():
            if not good and path not in conf:
                raise Refused("script", path)
        for ln in ours:
            if ln["env"] or ln["path"] or ln["script"] == "" or ln["ns"] != os.stat("/proc/1/ns/mnt").st_ino:
                raise Refused("env", ln["env"] or ln["exe"])
        parts = next((ln["parts"] for ln in ours[at:] if ln["parts"]), None)
        if parts:
            raise Refused("env", parts)
        if its:
            return {}
        ids = ids_of(owners_of([p for p in used if p not in conf] + by))
        bad, unknown = trust(ids, box.get("pkgs") or {})
        if bad:
            raise Refused("unsigned", " ".join(bad))
        return {p: ids[p] for p in unknown}


def lease(fd: int) -> bool | None:
    """Una lease de lectura: mientras dure, quien lo abra para escribir espera. False si alguien lo tiene ya abierto para
    escribir; None si este sistema de ficheros no las da."""
    import errno
    try:
        fcntl.fcntl(fd, F_SETSIG, SIGURG)
        fcntl.fcntl(fd, getattr(fcntl, "F_SETLEASE", 1024), fcntl.F_RDLCK)
        return True
    except OSError as e:
        return False if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES) else None


def present(size_path: str | None = None) -> bool:
    """¿Hay memoria reservada para un kernel de volcado y una unidad de kdump que lo cargue?"""
    from arx.modules import modguard
    reserved = modguard.crash_kernel()[1] if size_path is None else bool(size_path)
    return reserved and any(os.path.exists(f"{d}/{u}") for d in UNIT_DIRS for u in UNITS)


def unload_kexec() -> bool:
    """En el guardián: descarga el kernel preparado para kexec (no el de volcado). True si ya no hay ninguno."""
    from arx.modules import modguard
    calls = modguard.KEXEC_CALLS.get(os.uname().machine)
    if calls is None:
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    zero = ctypes.c_long(0)
    if libc.syscall(ctypes.c_long(calls[4]), ctypes.c_long(-1), ctypes.c_long(-1), zero, zero, ctypes.c_long(1)) != 0:
        libc.syscall(ctypes.c_long(calls[1]), zero, zero, zero, zero)      # KEXEC_FILE_UNLOAD no está: sin segmentos
    return modguard._first_line(modguard.KEXEC_LOADED) == "0"
