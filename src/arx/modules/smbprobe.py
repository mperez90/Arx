"""Arx · smbprobe — los rechazos de Samba, contados dentro de smbd (S4 de la cuarta revisión de detección).

El contador de rechazos de smbwatch mira, en nftables, el primer mensaje SMB2 de cada segmento TCP que sale de Samba.
Un cliente puede hacer que su rechazo salga detrás de otra respuesta en el mismo segmento (cierra su ventana de
recepción y manda un ECHO delante): ese rechazo no se ve. Aquí se cuentan donde nacen, sin depender de cómo viajen:

  · dos sondas de BPF (tipo kprobe; ensambladas aquí, sin libbpf ni clang, como bpflsm) en `auth_check_ntlm_password`,
    en la biblioteca de Samba que tiene cargada smbd. A la entrada, la dirección del cliente que Samba guardó en
    user_info; a la vuelta, si el NTSTATUS no es 0, +1 para (proceso, esa dirección), o para el proceso si no la hay.
    Cubre también SMB1 y `map to guest = bad password` (la contraseña se rechaza ahí, antes del invitado);
  · solo cuenta un hilo con uid real 0 cuyo nombre empieza por «smbd» (T1 de la quinta revisión) y, con BTF, cuyo
    ejecutable (task->mm->exe_file) es el de smbd (B1 de la sexta): la biblioteca la puede cargar cualquiera, y la
    sonda es del fichero, no del proceso. (Ponerla solo en el árbol del smbd principal, con pid e «inherit», no vale:
    el núcleo no sabe heredar una sonda de la PMU de uprobes y cada fork de smbd falla con EFAULT, comprobado en
    Debian 13: Samba dejaría de aceptar conexiones.) Lo que llega se comprueba además aquí:
    si el proceso sigue vivo, tiene que ser un smbd de verdad (su binario, uid real 0, hijo del smbd principal) y la
    dirección, la de uno de sus sockets a los puertos de Samba o (multicanal: un canal suyo que ya se cerró) una que
    completó una conexión TCP a Samba en la última hora (smbwatch: `smbc_peer`, lo que una dirección falsificada no
    hace); si ya salió, esto último. Los desplazamientos de las estructuras de Samba se dan por buenos en las versiones
    conocidas; en otra, cuando la dirección leída ha casado con los sockets de verdad (T2). Si no casa, por proceso;
  · por proceso (sin la dirección): la IP del otro extremo de sus sockets a Samba, solo si es una y Samba no tiene
    multicanal (T3: con él, un proceso atiende las conexiones de un cliente desde varias IP, también las ya cerradas);
    si no, se avisa sin bloquear.

No se pone nada que pueda parar a smbd ni a ningún otro proceso que cargue la biblioteca, como winbindd (T8, B2): ni
la sonda de vuelta con pila de sombra de usuario (CET en x86 antes de 6.11, GCS en arm64), ni en un núcleo x86 que la
devuelve con una llamada al sistema que un filtro de llamadas no deja hacer: eso se prueba de verdad en este núcleo,
con una copia de la biblioteca y un proceso aparte con ese filtro (una vez por arranque). Solo el
smbd de este sistema, de root, con bibliotecas de root (T5); uno en un contenedor no (T6). Si cambia la biblioteca, se
vuelve a poner en el barrido siguiente (T4). Lo que no se puede se dice en doctor y en `arx status` (T7).

Con el LSM bpf activo, un gancho en ptrace_access_check marca en el núcleo, en el mismo instante, al smbd principal o al
hijo suyo que alguien abre para cambiar su memoria (ptrace attach/seize, process_vm_writev, /proc/<pid>/mem): desde
ahí, sus rechazos y los de sus hijos no cuentan hasta que muera, y se avisa en alto. No se niega nada (gdb y strace
siguen sirviendo para el soporte). Así no queda ventana entre dos barridos para inyectar código y forjar.

El smbd principal entra en el mapa del núcleo (y sus hijos cuentan) solo si en cada barrido: su entorno no lleva
LD_PRELOAD, LD_LIBRARY_PATH ni LD_AUDIT; nadie lo traza (TracerPid 0); su ejecutable y todo lo ejecutable que tiene
cargado son ficheros intactos de paquetes verificados (pkgseal, también «local» intacto; la cabecera firmada en rpm)
o de la propia Samba si no es de paquete; no tiene memoria ejecutable anónima ni memfd; y (octava revisión) en sus
zonas de código con fichero smaps no da páginas anónimas (código reescrito por /proc/<pid>/mem o process_vm_writev),
salvo la que copia la propia sonda. Una biblioteca sustituida en disco que ya dio «ok» por su inodo (map_files) sigue
valiendo: tras actualizar glibc sin reiniciar smbd se sigue contando, con un aviso bajo. El hijo vivo que cuenta pasa
las mismas comprobaciones, y mientras no haya un principal admitido no cuenta nada de lo leído. El aviso
(smbd_untrusted) es alto por lo inyectado o cambiado, medio si su /proc no se puede leer (un perfil de AppArmor), bajo
por lo actualizado en disco e informativo por lo que aún no está verificado.
"""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import os
import platform
import re
import stat
import struct
import subprocess
import time

from arx import config, runcmd, stateseal
from arx.i18n import tr
from arx.modules import fusefence, statsig
from arx.statelock import serialized

SYMBOL = "auth_check_ntlm_password"
SYS_PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241, "arm64": 241, "riscv64": 241, "ppc64le": 319, "s390x": 331}
RC_OFF = {"x86_64": 80, "aarch64": 0, "arm64": 0}      # pt_regs: rax / regs[0] (lo que devuelve la función)
ARG2_OFF = {"x86_64": 96, "aarch64": 16, "arm64": 16}  # pt_regs: rdx / regs[2] (su tercer argumento: user_info)
HELPER_PROBE_READ_USER = 112
HELPER_PROBE_READ = 4    # Linux < 5.5: el de antes, que en x86_64 y arm64 también lee la memoria del proceso
HELPER_MAP_DELETE = 3
HELPER_CURRENT_TASK, HELPER_PROBE_READ_KERNEL = 35, 113
SMBD_COMM = 0x64626D73   # «smbd»: los 4 primeros bytes del nombre del hilo, en little endian
MAX_EXES = 16
TAINT_MAX = 4096   # se marca a todo destino de un ATTACH con uid real 0, no solo a smbd
PTRACE_HOOK = "bpf_lsm_ptrace_access_check"
TASK_FREE_HOOK = "bpf_lsm_task_free"   # rev-cierre-det10 (A1): la marca de un proceso sale al liberarse su tarea
OVER_MAX = 1024     # cgroups con marcas que no cupieron, a la vez; el barrido quita lo ya visto (LRU)
BPF_NOEXIST = 1
PTRACE_MODE_ATTACH = 0x02   # ptrace attach/seize, process_vm_readv/writev y abrir /proc/<pid>/mem (mm_access)
TRUST_ENV = (b"LD_PRELOAD", b"LD_LIBRARY_PATH", b"LD_AUDIT")
SPECIAL_MAPS = ("[vdso]", "[vsyscall]", "[uprobes]", "[vectors]", "[sigpage]")   # del núcleo, no código cargado
# pkgseal: lo que se puede comparar con lo sellado. «local» (un .deb sin índice firmado) intacto es lo mismo que «tofu»:
# lo que había cuando Arx lo selló (hallazgo 4 de la octava revisión)
TRUST_LEVELS = ("signed", "launchpad", "tofu", "accepted", "local")
QUIET = ("pending", "unproven")                               # aviso informativo: aún no se puede juzgar
OK_INODES_MAX = 1024
NR_URETPROBE = 335       # x86_64 (Linux 6.11+): la llamada al sistema con la que vuelve una sonda de vuelta
# Samba (auth/common_auth.h, lib/tsocket): auth_usersupplied_info.remote_host (+8) → tsocket_address.private_data (+16)
# → tsocket_address_bsd.u (+8): una sockaddr_in (familia, puerto, IPv4 en +4) o sockaddr_in6 (IPv6 en +8). Iguales en
# las versiones de LAYOUT_KNOWN (comprobado con sockets de verdad en 4.15, 4.22 y 4.24); en otra, se comprueban así
# antes de fiarse (T2)
UI_REMOTE, TA_PRIVATE, BSD_SOCKADDR = 8, 16, 8
LAYOUT_KNOWN = ((4, 15), (4, 24))
PROBATION_OK = 3       # versión no conocida: direcciones que casaron con un socket antes de fiarse de las demás
LAYOUT_BAD = 3         # direcciones que no casaron con los sockets de su proceso: los desplazamientos no valen
UPROBE_PMU = "/sys/bus/event_source/devices/uprobe"
PERF_FLAG_FD_CLOEXEC = 8
PERF_EVENT_IOC_ENABLE = 0x2400
PERF_EVENT_IOC_SET_BPF = 0x40042408
BPF_PROG_TYPE_KPROBE = 2
MAP_MAX = 16384
RETRY_S = 600
RETRY_IDLE_S = 60      # sin smbd en marcha: se mira otra vez al minuto
SHSTK_OK = (6, 11)     # x86: desde aquí el núcleo devuelve una sonda de vuelta en un proceso con pila de sombra
SECCOMP_OK = (6, 14)   # x86: la llamada al sistema con la que vuelve la sonda pasa los filtros de llamadas (antes, se
                       # prueba en este núcleo: puede venir con el arreglo o vivir aún con la trampa de int3)
STATE = "smbprobe.json"
PROC = "/proc"
SYSTEM_DIRS = ("/usr/", "/lib/", "/lib64/", "/opt/")
_live: dict = {"map": None, "prog": None, "perf": None, "peer": None, "ips": None, "eprog": None, "eperf": None,
               "exes": None, "exe_keys": set(), "mains": None, "main_keys": set(), "lineage": False,
               "trusted": None, "untrusted": {}, "trust_ms": None, "tainted": None, "ptrace_prog": None,
               "ptrace_link": None, "touched": {}, "hook_why": None, "ident": None, "ident_keys": set(),
               "over_lost": None, "over_seen": None, "over_any": None, "any_seen": 0, "over_at": {}, "overflowed": set(),
               "free_prog": None, "free_link": None, "own_sites": set(), "by_exe": {},
               "lib": None, "ino": None, "at": -1e9, "retry": RETRY_S, "why": None, "mode": None, "known": False}
_layout = {"ok": 0, "bad": 0}
_last: dict[int, int] = {}          # tgid → lo ya leído de su contador (por proceso)
_main: dict = {"pid": None, "start": None}
_libc = None

# Por qué no se cuenta dentro de smbd, o cómo (lo anota el guardián; lo leen doctor y `arx status`). Del fichero de
# estado solo salen el código y los datos: la plantilla es siempre un literal de aquí
def _v(a: dict, k: str) -> str:
    """Un dato del host en un texto: escapado (rev-deteccion10, 2: un nombre de proceso lo elige quien lo pone, también
    con saltos de línea) y acotado."""
    from arx.redact import printable
    return printable(str(a.get(k, "?")))[:160]


def _reason(a: dict) -> str:
    """Por qué no se pudo hacer la prueba del filtro de llamadas (hallazgo 3)."""
    r = a.get("reason")
    if r == "load":
        return tr("the test process could not load the copy of the library: a noexec mount or a missing dependency")
    if r == "prctl":
        return tr("the kernel did not let the test process set its system call filter")
    if r == "probe":
        return tr("the probe could not be put on the copy of the library: {error}", error=_v(a, "error"))
    if r == "code":
        return tr("the test process ended with code {code}", code=_v(a, "code"))
    return tr("the test process could not be started: {error}", error=_v(a, "error"))


WHY = {
    "no_uprobes": lambda a: tr("this kernel has no uprobes"),
    "no_smbd": lambda a: tr("smbd is not running"),
    "container": lambda a: tr("smbd runs in another mount namespace (a container): Arx attaches only to the smbd of "
                              "this system"),
    "no_symbol": lambda a: tr("no Samba library loaded by smbd exports {symbol}", symbol=_v(a, "symbol")),
    "untrusted": lambda a: tr("the Samba library smbd loads is not a root file in a system directory ({lib})",
                              lib=_v(a, "lib")),
    "shstk": lambda a: tr("smbd may run with a shadow stack and this kernel ({kernel}) cannot return from a probe in "
                          "such a process: Arx puts none there", kernel=_v(a, "kernel")),
    "seccomp": lambda a: tr("this kernel ({kernel}) returns from probes with a system call that a process with a "
                            "system call filter may not make (tested here): Arx puts none", kernel=_v(a, "kernel")),
    "seccomp_untested": lambda a: tr("it could not be tested whether this kernel ({kernel}) lets a process with a "
                                     "system call filter return from a probe ({reason}): Arx puts none until it can",
                                     kernel=_v(a, "kernel"), reason=_reason(a)),
    "attach": lambda a: tr("the probe could not be attached ({error})", error=_v(a, "error")),
}
MODE = {
    "address": lambda a: tr("each refusal by the address of its connection"),
    "probation": lambda a: tr("by the address of its connection once it matches the sockets of smbd (Samba "
                              "{version})", version=_v(a, "version")),
    "process": lambda a: tr("by the connection of each smbd process"),
}
MODE_WHY = {
    "nobtf": lambda a: tr("without BTF, a refusal counts only while its smbd is still alive with that connection"),
    "entry": lambda a: tr("this kernel cannot read the address inside smbd ({error})", error=_v(a, "error")),
    "layout": lambda a: tr("the address read inside smbd did not match its connections {n} times", n=_v(a, "n")),
}


def _sys():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
        _libc.ioctl.restype = ctypes.c_int
    return _libc


# ── el símbolo en la biblioteca de Samba ─────────────────────────────────────
def elf_symbol_offset(path: str, name: str = SYMBOL) -> int | None:
    """El desplazamiento EN EL FICHERO de una función definida y exportada (.dynsym) de un ELF64 little endian, o None."""
    try:
        with open(path, "rb") as f:
            data = f.read(64 * 1024 * 1024)
    except OSError:
        return None
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    try:
        e_phoff, e_shoff = struct.unpack_from("<QQ", data, 0x20)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 0x36)
        secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        want = name.encode()
        value = None
        for sh_name, sh_type, _f, _a, sh_offset, sh_size, sh_link, _i, _al, sh_entsize in secs:
            if sh_type != 11 or not sh_entsize:   # SHT_DYNSYM
                continue
            stroff = secs[sh_link][4]
            for k in range(sh_size // sh_entsize):
                st_name, st_info, _o, st_shndx, st_value, _sz = struct.unpack_from("<IBBHQQ", data,
                                                                                    sh_offset + k * sh_entsize)
                if st_shndx == 0 or (st_info & 0xF) != 2:   # definida y función
                    continue
                end = data.index(b"\0", stroff + st_name)
                if data[stroff + st_name:end] == want:
                    value = st_value
                    break
            if value is not None:
                break
        if value is None:
            return None
        for i in range(e_phnum):
            p_type, _flags, p_offset, p_vaddr, _pa, _fs, p_memsz, _al = struct.unpack_from(
                "<IIQQQQQQ", data, e_phoff + i * e_phentsize)
            if p_type == 1 and p_vaddr <= value < p_vaddr + p_memsz:   # PT_LOAD
                return value - p_vaddr + p_offset
    except (struct.error, IndexError, ValueError):
        return None
    return None


# ── el smbd de este sistema ───────────────────────────────────────────────────
def _status(pid: int) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k] = v.strip()
    except OSError:
        pass
    return out


def _real_uid(st: dict[str, str]) -> int | None:
    try:
        return int(st.get("Uid", "").split()[0])
    except (IndexError, ValueError):
        return None


def _alive(pid: int) -> bool:
    return os.path.exists(f"/proc/{pid}")


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def _start(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _host_ns(pid: int) -> bool:
    """¿Ve los ficheros de este sistema (el espacio de montajes de init)? Sin poder leerlo, sí (T6)."""
    try:
        return os.readlink(f"/proc/{pid}/ns/mnt") == os.readlink("/proc/1/ns/mnt")
    except OSError:
        return True


def _is_smbd(pid: int) -> bool:
    from arx.modules import sensors
    return _exe(pid) in sensors.SMBD_EXES and _real_uid(_status(pid)) == 0


def genuine(pid: int) -> bool:
    """¿Es un smbd hijo de verdad? Su binario, uid real 0, de este sistema, y su padre el smbd principal (T1)."""
    if not _is_smbd(pid) or not _host_ns(pid):
        return False
    try:
        ppid = int(_status(pid).get("PPid", "0"))
    except ValueError:
        return False
    if not (ppid > 1 and _is_smbd(ppid)):
        return False
    return _live.get("trusted") is None or ppid in _live["trusted"]   # el principal, admitido (_fill_mains)


def main_smbd() -> tuple[int | None, bool]:
    """(pid del smbd principal de este sistema, ¿hay un smbd en otro espacio de montajes?)."""
    from arx.modules import sensors
    pid = _main["pid"]
    if pid and _start(pid) == _main["start"] and _is_smbd(pid):
        return pid, False
    other = False
    _main.update(pid=None, start=None)
    try:
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
    except OSError:
        return None, False
    for p in pids:
        if _exe(p) not in sensors.SMBD_EXES:
            continue
        st = _status(p)
        if _real_uid(st) != 0:   # T5: un smbd que lanzó una cuenta (con sus bibliotecas) no es el de Samba
            continue
        if not _host_ns(p):
            other = True
            continue
        try:
            parent = int(st.get("PPid", "0"))
        except ValueError:
            continue
        if parent > 1 and _is_smbd(parent):
            continue
        _main.update(pid=p, start=_start(p))
        return p, False
    return None, other


def _root_dirs(d: str) -> bool:
    try:
        while True:
            ds = os.stat(d)
            if ds.st_uid != 0 or ds.st_mode & 0o022:
                return False
            if d == "/":
                return True
            d = os.path.dirname(d)
    except OSError:
        return False


def _root_file(path: str, st: os.stat_result | None = None) -> bool:
    """Un fichero normal de root, que solo root puede cambiar, en un directorio del sistema que solo root puede cambiar
    (T5). `st`: el de la biblioteca que de verdad está cargada (la sustituida en disco ya no está en su ruta)."""
    real = os.path.realpath(path)
    if not real.startswith(SYSTEM_DIRS):
        return False
    try:
        st = st or os.stat(real)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        return False
    return _root_dirs(os.path.dirname(real))


def mapped_libs(pid: int) -> list[tuple[str, str, int]]:
    """[(ruta para abrirla y poner la sonda, ruta que se ve en los mapas, inodo)] de las bibliotecas de Samba que tiene
    cargadas ese proceso, las de auth primero. Una sustituida en disco (« (deleted)») se abre por /proc/<pid>/map_files,
    que es la que de verdad usa ese proceso."""
    out: list[tuple[str, str, int]] = []
    seen: set[int] = set()
    zones: set[tuple] = set()      # otra zona de un fichero ya mirado (mismo dispositivo, inodo y ruta en el mapa)
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
            lines = f.read().split("\n")
    except OSError:
        return out
    for line in lines:
        p = line.split(None, 5)
        if len(p) < 6 or not p[5].startswith("/"):
            continue
        path = p[5]
        if (p[3], p[4], path) in zones:
            continue
        zone = p[3], p[4], path
        deleted = path.endswith(" (deleted)")
        path = path.removesuffix(" (deleted)")
        if ".so" not in os.path.basename(path) or "samba" not in path:
            continue
        where = f"/proc/{pid}/map_files/{p[0]}" if deleted else path
        try:
            st = fusefence.proc_stat(where)
        except OSError:
            continue
        zones.add(zone)
        if st.st_ino in seen:
            continue
        seen.add(st.st_ino)
        out.append((where, path, st.st_ino))
    out.sort(key=lambda e: "auth" not in os.path.basename(e[1]))
    return out


def _maps(pid: int) -> bytes:
    """El mapa de memoria de ese proceso, tal cual, o vacío si no se puede leer."""
    try:
        with open(f"{PROC}/{pid}/maps", "rb") as f:
            return f.read()
    except OSError:
        return b""


def _has_lib(raw: bytes, ino: int | None) -> bool:
    """¿Está ese inodo entre las bibliotecas de Samba de ese mapa? El inodo que da el núcleo es el de lo que está
    cargado, también si se sustituyó en disco. En un sistema de ficheros que ahí da otro número, no: lo dice mapped_libs."""
    at, want = raw.find(b" %d " % ino) if ino else -1, b" %d " % (ino or 0)
    while at >= 0:
        end = raw.find(b"\n", at)
        line = raw[raw.rfind(b"\n", 0, at) + 1:end if end >= 0 else len(raw)].split(None, 5)
        if len(line) == 6 and int(line[4]) == ino and b".so" in line[5] and b"samba" in line[5]:
            return True
        at = raw.find(want, at + 1)
    return False


def locate(pid: int | None = None) -> tuple:
    """(ruta, desplazamiento, inodo, ruta visible) de auth_check_ntlm_password en lo que carga el smbd principal, o
    (código de por qué no, sus datos)."""
    if pid is None:
        pid, other = main_smbd()
        if pid is None:
            return ("container" if other else "no_smbd"), {}
    untrusted = None
    for where, path, ino in mapped_libs(pid):
        off = elf_symbol_offset(where)
        if off is None:
            continue
        try:
            st = os.stat(where)
        except OSError:
            continue
        if not _root_file(path, st):
            untrusted = path
            continue
        return where, off, ino, path
    if untrusted:
        return "untrusted", {"lib": untrusted}
    return "no_symbol", {"symbol": SYMBOL}


def samba_version(pid: int | None, lib: str | None = None) -> tuple[int, int] | None:
    """(mayor, menor) de la Samba que corre: las versiones de los símbolos de su biblioteca (SAMBA_4.22.11_…) o, si no
    las lleva, lo que dice su smbd (`smbd -V`)."""
    if lib:
        try:
            with open(lib, "rb") as f:
                m = re.search(rb"SAMBA_(\d+)\.(\d+)\.\d+", f.read(64 * 1024 * 1024))
            if m:
                return int(m.group(1)), int(m.group(2))
        except OSError:
            pass
    exe = _exe(pid) if pid else None
    if exe:
        try:
            r = runcmd.run([exe, "-V"], capture_output=True, text=True, timeout=5, check=False)
            m = re.search(r"Version\s+(\d+)\.(\d+)\.", r.stdout or "")
            if m:
                return int(m.group(1)), int(m.group(2))
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _kernel() -> tuple[int, int]:
    m = re.match(r"(\d+)\.(\d+)", platform.release())
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


_flags: list = []


def _cpu_flags() -> set[str]:
    if not _flags:
        found: set[str] = set()
        try:
            with open("/proc/cpuinfo", encoding="ascii", errors="replace", newline="\n") as f:
                for line in f:
                    if line.startswith(("flags", "Features")):
                        found = set(line.partition(":")[2].split())
                        break
        except OSError:
            pass
        _flags.append(found)
    return _flags[0]


def risk(pid: int | None) -> str | None:
    """T8: ¿podría la sonda de vuelta parar a un proceso? La sonda es de la biblioteca: la ejecuta también winbindd o
    cualquiera que la cargue (B2 de la sexta revisión), así que se mira lo que vale para todos, el núcleo y la CPU. En
    x86, una pila de sombra de usuario (CET) en un núcleo que no sabe devolver la sonda con ella; en arm64, la suya
    (GCS). El filtro de llamadas al sistema lo prueba `seccomp_test` en este núcleo."""
    k = _kernel()
    if platform.machine() == "x86_64":
        st = _status(pid) if pid else {}
        if k < SHSTK_OK and ("shstk" in st.get("x86_Thread_features", "").split() or "user_shstk" in _cpu_flags()):
            return "shstk"
        return None
    if "gcs" in _cpu_flags():   # arm64: la sonda va a la primera instrucción (bti/paciasp), antes de firmar la vuelta
        return "shstk"
    return None


SECCOMP_TEST = r"""
import ctypes, struct, sys
try:
    f = ctypes.CDLL(sys.argv[1]).auth_check_ntlm_password
except (OSError, AttributeError):
    sys.exit(2)
f.restype, f.argtypes = ctypes.c_uint32, [ctypes.c_void_p] * 5
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
code = [(0x20, 0, 0, 0), (0x15, 0, 1, int(sys.argv[2])), (0x06, 0, 0, 0x80000000), (0x06, 0, 0, 0x7FFF0000)]
filt = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *c) for c in code))
prog = ctypes.create_string_buffer(struct.pack("<H6xQ", len(code), ctypes.addressof(filt)))
if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(22, 2, ctypes.addressof(prog), 0, 0) != 0:
    sys.exit(3)
f(None, None, None, None, None)
sys.stdout.write("ok\n")
"""


def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
            return f.read().strip()
    except OSError:
        return ""


KILLED = (-31, -4)   # SIGSYS (el filtro mata la llamada) o SIGILL (con ERRNO, el ud2 que la sigue en el trampolín)


def seccomp_test(lib: str, off: int) -> tuple[str, dict]:
    """B2: ¿vuelve la sonda de vuelta de un proceso con un filtro de llamadas al sistema que no deja hacer la llamada
    con la que vuelve (uretprobe, x86 6.11+)? Se prueba de verdad, en una copia de la biblioteca (un inodo que solo
    carga la prueba): un proceso aparte pone ese filtro y llama a la función. («ok», {}) si sigue vivo; («killed», {})
    si muere por SIGSYS o SIGILL: este núcleo pararía a winbindd o a cualquier smbd con un filtro así; («untested»,
    {"reason": código, …}) si la prueba no pudo hacerse (hallazgo 3 de la séptima revisión: no es lo mismo). Los dos
    primeros se guardan para este arranque; el tercero se vuelve a probar."""
    import shutil
    import sys
    import tempfile
    key = f"{_boot_id()}|{platform.release()}"
    old = status().get("seccomp_test") or {}
    if old.get("key") == key and old.get("result") in ("ok", "killed"):
        return old["result"], {}
    res, why, fd, d = "untested", {"reason": "launch"}, None, None
    try:
        d = tempfile.mkdtemp(prefix="smbprobe-", dir=str(config.state_dir()))
        copy = os.path.join(d, "lib.so")
        shutil.copyfile(lib, copy)
        fd = _perf_open(copy, off)
    except OSError as e:
        res, why = "untested", {"reason": "probe", "error": f"{type(e).__name__}: {str(e)[:80]}"}
    else:
        try:
            r = runcmd.run([sys.executable, "-I", "-c", SECCOMP_TEST, copy, str(NR_URETPROBE)], timeout=30,
                           capture_output=True, text=True, check=False)
            if r.returncode == 0 and "ok" in (r.stdout or ""):
                res, why = "ok", {}
            elif r.returncode in KILLED:
                res, why = "killed", {}
            elif r.returncode == 2:
                res, why = "untested", {"reason": "load"}
            elif r.returncode == 3:
                res, why = "untested", {"reason": "prctl"}
            else:
                res, why = "untested", {"reason": "code", "code": str(r.returncode)}
        except (OSError, subprocess.SubprocessError) as e:
            res, why = "untested", {"reason": "launch", "error": f"{type(e).__name__}: {str(e)[:80]}"}
    finally:
        if fd is not None:
            os.close(fd)
        if d:
            shutil.rmtree(d, ignore_errors=True)
    if res in ("ok", "killed"):
        st = status()
        st["seccomp_test"] = {"key": key, "result": res}
        try:
            config.write_json(config.state_dir() / STATE, st)
            stateseal.now()      # cuesta calcularlo: no se repite tras un corte
        except OSError:
            pass
    return res, why


# ── los programas ─────────────────────────────────────────────────────────────
def _count(b, map_fd: int, key_off: int, label: str) -> list:
    """+1 en map[clave en la pila, en r10+key_off] (lo crea a 1 si no está). Usa la pila en -64."""
    return [
        b.ld_map_fd(1, map_fd), b.mov_reg(2, 10), b.add_imm(2, key_off),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, label),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        ("ja", "out"),
        label,
        b.st_dw(10, -64, 1),
        b.ld_map_fd(1, map_fd), b.mov_reg(2, 10), b.add_imm(2, key_off),
        b.mov_reg(3, 10), b.add_imm(3, -64), b.mov_imm(4, 0),
        b.call(b.HELPER_MAP_UPDATE),
    ]


def exe_offsets() -> dict | None:
    """B1: lo que hace falta de ESTE núcleo (BTF) para leer el ejecutable de quien llama (task->mm->exe_file->f_inode:
    i_ino, i_sb->s_dev) y su linaje (real_parent, tgid, ptrace). None sin BTF."""
    from arx.modules import bpflsm
    try:
        with open(bpflsm.BTF_PATH, "rb") as f:
            btf = bpflsm.BTF(f.read())
    except (OSError, ValueError, struct.error):
        return None
    out = {"mm": btf.member("task_struct", "mm"), "exe_file": btf.member("mm_struct", "exe_file"),
           "f_inode": btf.member("file", "f_inode"), "i_ino": btf.member("inode", "i_ino"),
           "i_sb": btf.member("inode", "i_sb"), "s_dev": btf.member("super_block", "s_dev"),
           "real_parent": btf.member("task_struct", "real_parent"), "tgid": btf.member("task_struct", "tgid"),
           "ptrace": btf.member("task_struct", "ptrace")}
    if not all(isinstance(v, int) for v in out.values()):
        return None
    # la marca de «tocado» (rev-deteccion8, 1c): el proceso por su tgid y la hora de arranque de su líder
    lead = btf.member("task_struct", "group_leader")
    start = btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time")
    if isinstance(lead, int) and isinstance(start, int):
        out.update(group_leader=lead, start=start, ptrace_hook=btf.find(bpflsm.BTF.KIND_FUNC, PTRACE_HOOK))
        # rev-cierre-det10 (A1): el uid real del destino y el cgroup en que está; y lo muerto, fuera al liberarse
        more = {"real_cred": btf.member("task_struct", "real_cred"), "cred_uid": btf.member("cred", "uid"),
                "cgroups": btf.member("task_struct", "cgroups"), "dfl_cgrp": btf.member("css_set", "dfl_cgrp"),
                "kn": btf.member("cgroup", "kn"), "kn_id": btf.member("kernfs_node", "id"),
                "pid": btf.member("task_struct", "pid")}
        if all(isinstance(v, int) for v in more.values()):
            out.update(more, task_free_hook=btf.find(bpflsm.BTF.KIND_FUNC, TASK_FREE_HOOK))
        else:
            out["ptrace_hook"] = None   # sin saber de quién es el destino ni dónde está, el gancho no se pone
    return out


def _exe_is_smbd(b, off: dict, exes_fd: int, kread: int) -> list:
    """B1 (sexta revisión): sigue solo si el ejecutable de quien llama (task->mm->exe_file: inodo y dispositivo) es uno
    de los de smbd (`exes`). Un root ajeno que se llame «smbd…» no lo es. Usa la pila en [-112, -89)."""
    def rd(dst, size):
        return [b.mov_reg(1, 10), b.add_imm(1, dst), b.mov_imm(2, size), b.call(kread), ("jne_imm", 0, 0, "out")]

    def follow(field):   # [r10-112] = *([r10-112] + field)
        return [b.ldx_dw(3, 10, -112), ("jeq_imm", 3, 0, "out"), b.add_imm(3, off[field]), *rd(-112, 8)]
    return [
        b.call(HELPER_CURRENT_TASK), b.mov_reg(3, 0), b.add_imm(3, off["mm"]), *rd(-112, 8),
        *follow("exe_file"), *follow("f_inode"),
        b.ldx_dw(3, 10, -112), ("jeq_imm", 3, 0, "out"), b.add_imm(3, off["i_ino"]), *rd(-104, 8),
        *follow("i_sb"),
        b.ldx_dw(3, 10, -112), ("jeq_imm", 3, 0, "out"), b.add_imm(3, off["s_dev"]), *rd(-96, 4),
        b.st_w(10, -92, 0),
        b.ld_map_fd(1, exes_fd), b.mov_reg(2, 10), b.add_imm(2, -104),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"),
    ]


def _lineage_ok(b, off: dict, mains_fd: int, kread: int) -> list:
    """Hallazgo 2 (séptima revisión): sigue solo si quien llama no está bajo ptrace, su padre es el smbd principal (su
    tgid en `mains`) y ese padre tampoco está bajo ptrace. Un enlace duro, un bind o el binario de verdad con LD_PRELOAD
    no nacen del smbd principal; un hijo de verdad al que se le inyecta código, o un principal así, está bajo ptrace.
    Usa r9 y la pila en [-128, -113)."""
    def rd(dst, size):
        return [b.mov_reg(1, 10), b.add_imm(1, dst), b.mov_imm(2, size), b.call(kread), ("jne_imm", 0, 0, "out")]
    return [
        b.call(HELPER_CURRENT_TASK), b.mov_reg(9, 0),
        b.mov_reg(3, 9), b.add_imm(3, off["ptrace"]), *rd(-128, 4),
        b.ldx_w(2, 10, -128), ("jne32_imm", 2, 0, "out"),                 # quien llama, sin ptrace
        b.mov_reg(3, 9), b.add_imm(3, off["real_parent"]), *rd(-120, 8),
        b.ldx_dw(3, 10, -120), ("jeq_imm", 3, 0, "out"), b.add_imm(3, off["ptrace"]), *rd(-128, 4),
        b.ldx_w(2, 10, -128), ("jne32_imm", 2, 0, "out"),                 # su padre, sin ptrace
        b.ldx_dw(3, 10, -120), b.add_imm(3, off["tgid"]), *rd(-124, 4),
        b.ld_map_fd(1, mains_fd), b.mov_reg(2, 10), b.add_imm(2, -124),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"),             # y es el smbd principal
    ]


TAINT_VAL = 32   # quién (tgid), cómo (modo), su arranque (ticks) y su nombre (comm, 16 bytes)
OVER_VAL = 8     # over_lost[cgroup] y over_seen[cgroup]: marcas de ese cgroup que no cupieron, y las ya vistas
OVER_MAPS = ("over_lost", "over_seen", "over_any")


def ptrace_program(off: dict, tainted_fd: int, ident_fd: int | None = None, over_fds: tuple | None = None,
                   task_btf: bool = False) -> bytes:
    """1c: el gancho LSM ptrace_access_check. Por él pasan ptrace attach/seize, process_vm_readv/writev y la apertura
    de /proc/<pid>/mem. Todo destino en modo ATTACH con uid real 0 (rev-deteccion10, 4, y rev-cierre-det10, A1:
    cualquier proceso de root, sin depender de qué inodo es smbd; smbd y sus hijos lo son siempre) queda marcado en
    `tainted` en ese mismo instante, con clave (tgid, arranque de su líder en ticks) y quién (tgid, arranque y nombre)
    y cómo: si es o llega a ser un smbd, sus rechazos y los de sus hijos no cuentan hasta que muera. No niega nada: gdb
    y strace siguen funcionando, y se avisa.

    Lo que pide Arx no marca (rev-deteccion10, 1): quien accede está en `ident` por su identidad, el tgid y el arranque
    del guardián y del gate verificados (selfprotect.arx_identity), nunca por su cgroup ni sus hijos. Si el mapa está
    lleno y la marca no cabe (A1), sube over_lost[cgroup del destino]: lo de un cgroup que llena el mapa con sus propios
    procesos no toca la cuenta de smbd. `over_fds`: (over_lost, over_any); over_any[0] sube si ni eso cupo."""
    from arx.modules import bpflsm as b
    out = [
        b.mov_reg(6, 1),
        b.ldx_dw(7, 6, 0),                                     # el destino (task_struct)
        b.ldx_dw(2, 6, 8), b.and_imm(2, PTRACE_MODE_ATTACH),
        ("jeq_imm", 2, 0, "out"),                              # leer (ps, /proc/<pid>/maps): nada que marcar
        *b.current_ident(off, -72, task_btf=task_btf),         # quien accede: [-72] tgid, [-64] su arranque
    ]
    if ident_fd is not None:
        out += b.is_ident(ident_fd, -72, "out")                # Arx (el guardián o el gate, por identidad) no marca
    out += [
        b.ldx_dw(1, 7, off["real_cred"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_w(2, 1, off["cred_uid"]), ("jne32_imm", 2, 0, "out"),   # A1: solo destinos con uid real 0
        b.ldx_w(2, 7, off["tgid"]), b.stx_w(10, 2, -24), b.st_w(10, -20, 0),
        b.ldx_dw(3, 7, off["group_leader"]), ("jeq_imm", 3, 0, "out"),
        b.ldx_dw(2, 3, off["start"]), b.div_imm(2, b.NSEC_PER_TICK), b.stx_dw(10, 2, -16),
        b.ldx_w(2, 10, -72), b.stx_w(10, 2, -56),              # quién
        b.ldx_dw(2, 6, 8), b.stx_w(10, 2, -52),                # cómo
        b.ldx_dw(2, 10, -64), b.stx_dw(10, 2, -48),            # su arranque
        b.mov_reg(1, 10), b.add_imm(1, -40), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.ld_map_fd(1, tainted_fd), b.mov_reg(2, 10), b.add_imm(2, -24),
        b.mov_reg(3, 10), b.add_imm(3, -56), b.mov_imm(4, b.BPF_ANY),
        b.call(b.HELPER_MAP_UPDATE),
    ]
    if over_fds is not None:                                   # la marca no cupo: se apunta por el cgroup del destino
        lost, anyfd = over_fds

        def add_to(fd, key, done):   # +1 en fd[key] si está; si no, sigue
            return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, key), b.call(b.HELPER_MAP_LOOKUP),
                    ("jeq_imm", 0, 0, done), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "out")]
        out += [("jeq_imm", 0, 0, "out"),
                b.ldx_dw(1, 7, off["cgroups"]), ("jeq_imm", 1, 0, "any"),
                b.ldx_dw(1, 1, off["dfl_cgrp"]), ("jeq_imm", 1, 0, "any"),
                b.ldx_dw(1, 1, off["kn"]), ("jeq_imm", 1, 0, "any"),
                b.ldx_dw(1, 1, off["kn_id"]), b.stx_dw(10, 1, -96),       # [-96] el id del cgroup del destino
                *add_to(lost, -96, "new"),
                "new",
                b.st_dw(10, -104, 1),
                b.ld_map_fd(1, lost), b.mov_reg(2, 10), b.add_imm(2, -96),
                b.mov_reg(3, 10), b.add_imm(3, -104), b.mov_imm(4, BPF_NOEXIST),
                b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "out"),
                *add_to(lost, -96, "any"),                                 # otro lo puso a la vez
                "any",
                b.st_w(10, -84, 0), *add_to(anyfd, -84, "out")]
    return b.assemble(out + ["out", b.mov_imm(0, 0), b.exit_()])


def task_free_program(off: dict, tainted_fd: int) -> bytes:
    """rev-cierre-det10 (A1): el gancho LSM task_free. Al liberarse el líder de un grupo (su pid es su tgid), su marca
    sale del mapa en ese momento, sin esperar al barrido: quien llena el mapa con procesos que mueren no lo llena."""
    from arx.modules import bpflsm as b
    return b.assemble([
        b.ldx_dw(7, 1, 0),                                     # la tarea que se libera
        b.ldx_w(2, 7, off["pid"]), b.ldx_w(3, 7, off["tgid"]),
        ("jne_reg", 2, 3, "out"),                              # un hilo suelto: el proceso sigue
        b.stx_w(10, 3, -24), b.st_w(10, -20, 0),
        b.ldx_dw(2, 7, off["start"]), b.div_imm(2, b.NSEC_PER_TICK), b.stx_dw(10, 2, -16),
        b.ld_map_fd(1, tainted_fd), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(HELPER_MAP_DELETE),
        "out", b.mov_imm(0, 0), b.exit_(),
    ])


def _untainted(b, off: dict, tainted_fd: int, kread: int, over_fds: tuple | None = None) -> list:
    """1c: sigue solo si ni quien llama ni su padre están marcados como tocados (ptrace, process_vm_writev,
    /proc/<pid>/mem) desde que arrancaron y (rev-deteccion10, 3; rev-cierre-det10, A1) si en SU cgroup no hay marcas
    perdidas que el barrido aún no tiene en cuenta (over_lost[cgroup] != over_seen[cgroup]): entre la pérdida y el
    barrido no cuenta nadie de ese cgroup; lo que pierda otro cgroup no le toca. `over_fds`: (over_lost, over_seen).
    Usa r7, r9 y la pila en [-152, -129)."""
    def rd(dst, size):
        return [b.mov_reg(1, 10), b.add_imm(1, dst), b.mov_imm(2, size), b.call(kread), ("jne_imm", 0, 0, "out")]

    def lookup():
        return [b.ld_map_fd(1, tainted_fd), b.mov_reg(2, 10), b.add_imm(2, -144),
                b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "out")]

    def start_of(task_slot):   # [r10-136] = arranque del líder de la tarea en [task_slot], en ticks
        return [b.ldx_dw(3, 10, task_slot), b.add_imm(3, off["group_leader"]), *rd(-152, 8),
                b.ldx_dw(3, 10, -152), ("jeq_imm", 3, 0, "out"), b.add_imm(3, off["start"]), *rd(-136, 8),
                b.ldx_dw(2, 10, -136), b.div_imm(2, b.NSEC_PER_TICK), b.stx_dw(10, 2, -136)]
    return [
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -144), b.st_w(10, -140, 0),
        b.call(HELPER_CURRENT_TASK), b.stx_dw(10, 0, -152), b.mov_reg(9, 0),
        *start_of(-152), *lookup(),                                       # quien llama
        b.mov_reg(3, 9), b.add_imm(3, off["real_parent"]), *rd(-152, 8),
        b.ldx_dw(9, 10, -152), ("jeq_imm", 9, 0, "out"),
        b.mov_reg(3, 9), b.add_imm(3, off["tgid"]), *rd(-144, 4), b.st_w(10, -140, 0),
        b.stx_dw(10, 9, -152), *start_of(-152), *lookup(),                # y su padre
    ] + ([] if over_fds is None else [
        b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, -144),                # su cgroup
        b.ld_map_fd(1, over_fds[0]), b.mov_reg(2, 10), b.add_imm(2, -144),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "intact"), b.ldx_dw(7, 0, 0),
        b.ld_map_fd(1, over_fds[1]), b.mov_reg(2, 10), b.add_imm(2, -144),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.ldx_dw(2, 0, 0),
        ("jne_reg", 7, 2, "out"),                                         # marcas suyas perdidas sin barrer
        "intact",
    ])


def _only_smbd(b, off: dict | None = None, exes_fd: int | None = None,
               kread: int = HELPER_PROBE_READ_KERNEL, mains_fd: int | None = None,
               tainted_fd: int | None = None, over_fds: tuple | None = None) -> list:
    """T1: sigue solo un hilo con uid real 0 cuyo nombre empieza por «smbd» y, con BTF, cuyo ejecutable es el de smbd
    (B1). Otra cuenta que cargue la biblioteca y llame a la función no llega a los mapas, ni un root que solo se llame
    así; ni, con su linaje, lo que no nace del smbd principal o está bajo ptrace (hallazgo 2 de la séptima). Usa la
    pila en -80 (16 bytes) y en [-128, -89), y r9."""
    out = [
        b.call(b.HELPER_UID_GID), ("jne32_imm", 0, 0, "out"),
        b.mov_reg(1, 10), b.add_imm(1, -80), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        ("jne_imm", 0, 0, "out"),
        b.ldx_w(2, 10, -80), ("jne32_imm", 2, SMBD_COMM, "out"),
    ]
    if off is not None and exes_fd is not None:
        out += _exe_is_smbd(b, off, exes_fd, kread)
        if mains_fd is not None:
            out += _lineage_ok(b, off, mains_fd, kread)
        if tainted_fd is not None and "start" in off:
            out += _untainted(b, off, tainted_fd, kread, over_fds)
    return out


def entry_program(peer_fd: int, arg_off: int, helper: int = HELPER_PROBE_READ_USER, off: dict | None = None,
                  exes_fd: int | None = None, kread: int = HELPER_PROBE_READ_KERNEL,
                  mains_fd: int | None = None, tainted_fd: int | None = None, over_fds: tuple | None = None) -> bytes:
    """A la entrada: la dirección del cliente (user_info→remote_host→sockaddr) en peer[pid_tgid], como IPv6 (una IPv4,
    como ::ffff:a.b.c.d). Lo que no sea una sockaddr_in ni una sockaddr_in6 no se guarda."""
    from arx.modules import bpflsm as b

    def read(dst_off, size, src_reg_add):
        return [b.mov_reg(1, 10), b.add_imm(1, dst_off), b.mov_imm(2, size), b.add_imm(3, src_reg_add),
                b.call(helper), ("jne_imm", 0, 0, "out")]
    return b.assemble([
        b.mov_reg(6, 1),
        *_only_smbd(b, off, exes_fd, kread, mains_fd, tainted_fd, over_fds),
        b.ldx_dw(3, 6, arg_off),                       # user_info
        ("jeq_imm", 3, 0, "out"),
        *read(-8, 8, UI_REMOTE),                       # remote_host
        b.ldx_dw(3, 10, -8), ("jeq_imm", 3, 0, "out"),
        *read(-8, 8, TA_PRIVATE),                      # private_data (tsocket_address_bsd)
        b.ldx_dw(3, 10, -8), ("jeq_imm", 3, 0, "out"),
        *read(-32, 24, BSD_SOCKADDR),                  # la sockaddr: familia, puerto, dirección
        b.insn(0x69, 2, 10, -32),                      # familia (u16)
        ("jeq_imm", 2, 2, "v4"),
        ("jne_imm", 2, 10, "out"),
        b.ldx_dw(2, 10, -24), b.stx_dw(10, 2, -48),    # IPv6: sus 16 bytes
        b.ldx_dw(2, 10, -16), b.stx_dw(10, 2, -40),
        ("ja", "store"),
        "v4",
        b.st_dw(10, -48, 0),
        b.st_w(10, -40, 0xFFFF0000 - (1 << 32)),       # 00 00 ff ff
        b.ldx_w(2, 10, -28), b.stx_w(10, 2, -36),      # la IPv4
        "store",
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, -56),
        b.ld_map_fd(1, peer_fd), b.mov_reg(2, 10), b.add_imm(2, -56),
        b.mov_reg(3, 10), b.add_imm(3, -48), b.mov_imm(4, 0),
        b.call(b.HELPER_MAP_UPDATE),
        "out",
        b.mov_imm(0, 0),
        b.exit_(),
    ])


def program(map_fd: int, rc_off: int, peer_fd: int | None = None, ips_fd: int | None = None,
            off: dict | None = None, exes_fd: int | None = None, kread: int = HELPER_PROBE_READ_KERNEL,
            mains_fd: int | None = None, tainted_fd: int | None = None, over_fds: tuple | None = None) -> bytes:
    """A la vuelta: la dirección que guardó la entrada de este hilo sale del mapa (siempre: la llamada siguiente no la
    hereda). Si el NTSTATUS (32 bits bajos del registro de retorno) no es 0, +1 en ips[(tgid, dirección)] o, sin
    dirección, en map[tgid]."""
    from arx.modules import bpflsm as b
    parts = [
        b.mov_reg(6, 1), b.mov_imm(8, 0),
        b.st_dw(10, -24, 0), b.st_dw(10, -16, 0),
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, -8),
        b.rsh_imm(0, 32), b.stx_w(10, 0, -32), b.st_w(10, -28, 0), b.stx_w(10, 0, -36),
    ]
    if peer_fd is not None and ips_fd is not None:
        parts += [
            b.ld_map_fd(1, peer_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "nopeer"),
            b.ldx_dw(2, 0, 0), b.stx_dw(10, 2, -24),
            b.ldx_dw(2, 0, 8), b.stx_dw(10, 2, -16),
            b.mov_imm(8, 1),
            b.ld_map_fd(1, peer_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.call(HELPER_MAP_DELETE),
            "nopeer",
        ]
    parts += [*_only_smbd(b, off, exes_fd, kread, mains_fd, tainted_fd, over_fds), b.ldx_dw(7, 6, rc_off),
              ("jeq32_imm", 7, 0, "out")]
    if peer_fd is not None and ips_fd is not None:
        parts += [("jeq_imm", 8, 0, "bypid"), *_count(b, ips_fd, -32, "newip"), ("ja", "out"), "bypid"]
    parts += [*_count(b, map_fd, -36, "newpid"), "out", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(parts)


def _perf_open(lib: str, offset: int, ret: bool = True) -> int:
    with open(os.path.join(UPROBE_PMU, "type"), encoding="ascii", newline="\n") as f:
        pmu = int(f.read().strip())
    bit = 0
    try:
        with open(os.path.join(UPROBE_PMU, "format", "retprobe"), encoding="ascii", newline="\n") as f:
            m = re.match(r"config:(\d+)", f.read().strip())
            bit = int(m.group(1)) if m else 0
    except OSError:
        pass
    path = ctypes.create_string_buffer(lib.encode() + b"\0")
    attr = bytearray(128)
    struct.pack_into("<IIQ", attr, 0, pmu, 128, (1 << bit) if ret else 0)
    struct.pack_into("<QQ", attr, 56, ctypes.addressof(path), offset)
    buf = ctypes.create_string_buffer(bytes(attr), 128)
    libc = _sys()
    nr = SYS_PERF_EVENT_OPEN.get(platform.machine())
    if nr is None:
        raise OSError(0, f"perf_event_open number unknown for {platform.machine()}")
    fd = libc.syscall(ctypes.c_long(nr), buf, ctypes.c_int(-1), ctypes.c_int(0), ctypes.c_int(-1),
                      ctypes.c_ulong(PERF_FLAG_FD_CLOEXEC))
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(fd)


def _close_entry() -> None:
    for k in ("eperf", "eprog"):
        fd = _live.get(k)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        _live[k] = None


def _close() -> None:
    _close_entry()
    for k in ("ptrace_link", "ptrace_prog", "free_link", "free_prog", "perf", "prog", "map", "peer", "ips", "exes",
              "mains", "tainted", "ident", *OVER_MAPS):
        fd = _live.get(k)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        _live[k] = None
    _live.update(lib=None, ino=None, mode=None, exe_keys=set(), main_keys=set(), lineage=False, trusted=None,
                 untrusted={}, touched={}, ident_keys=set(), own_sites=set(), any_seen=0, over_at={})
    _last.clear()


@serialized("smbprobe")
def _note(active: bool, why: str | None, args: dict | None = None, lib: str | None = None, mode: str | None = None,
          mode_why: str | None = None, mode_args: dict | None = None) -> None:
    st = {"active": active, "why": why, "args": args or {}, "lib": lib, "mode": mode, "mode_why": mode_why,
          "mode_args": mode_args or {}, "at": int(time.time())}
    old = config.read_json(config.state_dir() / STATE, {}) or {}
    # lo demás del estado se queda: la prueba del filtro de este arranque, los inodos que dieron «ok», el coste, el
    # gancho de ptrace y lo que no se admite
    keep = {k: v for k, v in old.items() if k in ("seccomp_test", "ok_inodes", "trust_ms", "ptrace_hook", "untrusted")}
    if {k: old.get(k) for k in st if k != "at"} != {k: st[k] for k in st if k != "at"}:
        try:
            config.write_json(config.state_dir() / STATE, {**keep, **st})
        except OSError:
            pass


def _fail(code: str, args: dict | None = None, retry: float = RETRY_S) -> bool:
    _live.update(why=code, retry=retry)
    _note(False, code, args)
    return False


def ensure(now: float | None = None) -> bool:
    """Las sondas puestas en la biblioteca que usa el smbd de este sistema. Se quitan y se vuelven a poner en cuanto
    esa biblioteca cambia de inodo (T4), y se quitan si aparece algo que podría parar a smbd (T8). False si no hay."""
    mono = time.monotonic() if now is None else now
    if _live["perf"] is not None:
        pid, _other = main_smbd()
        why = risk(pid) if pid else None
        # T4: mientras el smbd principal tenga cargado el inodo sondeado (también el viejo, « (deleted)», hasta que se
        # reinicie tras actualizar Samba), sigue; si ya carga otro, se vuelve a poner ahora
        raw = _maps(pid) if pid else b""
        if why is None and (pid is None or _has_lib(raw, _live["ino"]) or _live["ino"] in {e[2] for e in mapped_libs(pid)}):
            if pid:
                _fill_exes(pid)   # tras actualizar Samba, el smbd nuevo es otro inodo: también cuenta
                _fill_mains(pid, {pid: raw})  # y tras reiniciarlo, otro pid principal
            return True
        _close()   # Samba se actualizó (los smbd nuevos cargan otro inodo) o smbd ya no es seguro de sondear
        if why:
            return _fail(why, {"kernel": platform.release()})
        _live["at"] = -1e9
    if mono - _live["at"] < _live["retry"]:
        return False
    _live["at"] = mono
    rc = RC_OFF.get(platform.machine())
    if rc is None or not os.path.isdir(UPROBE_PMU):
        return _fail("no_uprobes")
    pid, other = main_smbd()
    if pid is None:
        return _fail("container" if other else "no_smbd", retry=RETRY_IDLE_S)
    why = risk(pid)
    if why:
        return _fail(why, {"kernel": platform.release()})
    from arx.modules import selfprotect
    with selfprotect.creating_bpf():   # cargar lo que lee memoria del núcleo es solo de Arx: el gate, avisado antes
        return _attach(pid, rc)


def _attach(pid: int, rc: int) -> bool:
    where = locate(pid)
    if len(where) == 2:
        return _fail(where[0], where[1], retry=RETRY_IDLE_S if where[0] in ("no_smbd", "container") else RETRY_S)
    lib, off, ino, shown = where
    version = samba_version(pid, lib)
    known = version is not None and LAYOUT_KNOWN[0] <= version <= LAYOUT_KNOWN[1]
    from arx.modules import bpflsm
    libc = _sys()

    def hook(perf_fd, prog_fd):
        if libc.ioctl(ctypes.c_int(perf_fd), ctypes.c_ulong(PERF_EVENT_IOC_SET_BPF), ctypes.c_int(prog_fd)) < 0 or \
                libc.ioctl(ctypes.c_int(perf_fd), ctypes.c_ulong(PERF_EVENT_IOC_ENABLE), ctypes.c_int(0)) < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
    if platform.machine() == "x86_64" and _kernel() < SECCOMP_OK:
        res, why = seccomp_test(lib, off)
        if res == "killed":
            return _fail("seccomp", {"kernel": platform.release()})
        if res != "ok":   # no se pudo probar: tampoco se pone, y se dice tal cual
            return _fail("seccomp_untested", {"kernel": platform.release(), **why})
    exe_off = exe_offsets()
    entry_error = None

    def load(build, name):
        """El programa con los ayudantes de lectura de ahora y, si este núcleo no los tiene (< 5.5), con probe_read."""
        err = None
        for user, kern in ((HELPER_PROBE_READ_USER, HELPER_PROBE_READ_KERNEL), (HELPER_PROBE_READ, HELPER_PROBE_READ)):
            try:
                return bpflsm.prog_load(build(user, kern), 0, name, 0, prog_type=BPF_PROG_TYPE_KPROBE,
                                        attach_type=0, variant=b"" if user != kern else b"probe_read")[0]
            except bpflsm.BpfError as e:
                err = e
        raise err
    try:
        _live["map"] = bpflsm.map_create(4, 8, MAP_MAX, b"arx_smb_fail")
        _live["peer"] = bpflsm.map_create(8, 16, MAP_MAX, b"arx_smb_peer")
        _live["ips"] = bpflsm.map_create(24, 8, MAP_MAX, b"arx_smb_ips")
        if exe_off is not None:
            _live["exes"] = bpflsm.map_create(16, 4, MAX_EXES, b"arx_smb_exes")
            _live["mains"] = bpflsm.map_create(4, 4, MAX_EXES, b"arx_smb_mains")
            _fill_exes(pid)
        _fill_mains(pid)   # también sin BTF: lo que cuenta en espacio de usuario necesita un principal admitido
        exes, mains = _live["exes"], _live["mains"]
        tainted = _hook_ptrace(exe_off, mains, pid) if exe_off is not None else None
        over = (_live["over_lost"], _live["over_seen"]) if tainted is not None else None
        arg = ARG2_OFF.get(platform.machine())
        if arg is not None:   # la dirección del cliente, al entrar: sin carrera con un proceso que ya salió
            try:
                _live["eprog"] = load(lambda u, k: entry_program(_live["peer"], arg, u, exe_off, exes, k, mains,
                                                                 tainted, over), b"arx_smb_peer")
                _live["eperf"] = _perf_open(lib, off, ret=False)
                hook(_live["eperf"], _live["eprog"])
            except Exception as e:  # noqa: BLE001 - sin ella, por proceso
                entry_error = f"{type(e).__name__}: {str(e)[:80]}"
                _close_entry()
        with_peer = _live["eperf"] is not None
        _live["prog"] = load(lambda u, k: program(_live["map"], rc, _live["peer"] if with_peer else None,
                                                  _live["ips"] if with_peer else None, exe_off, exes, k, mains,
                                                  tainted, over), b"arx_smb_fail")
        _live["perf"] = _perf_open(lib, off)
        hook(_live["perf"], _live["prog"])
        try:   # rev-deteccion10 (5): el int3 de la sonda propia, en su sitio (dispositivo, inodo, desplazamiento)
            st_lib = os.stat(lib)
            _live["own_sites"] = {(st_lib.st_dev, st_lib.st_ino, off)}
        except OSError:
            _live["own_sites"] = set()
    except Exception as e:  # noqa: BLE001 - sin la sonda, el contador de nftables y la auditoría
        _close()
        return _fail("attach", {"error": f"{type(e).__name__}: {str(e)[:120]}"})
    _layout.update(ok=0, bad=0)
    mode = ("address" if known else "probation") if _live["eperf"] is not None else "process"
    vtext = ".".join(map(str, version)) if version else "?"
    _live.update(lib=lib, ino=ino, off=off, why=None, retry=RETRY_S, mode=mode, known=known, version=vtext,
                 lineage=exe_off is not None)
    _note(True, None, lib=shown, mode=mode, mode_why="entry" if entry_error else (None if exe_off else "nobtf"),
          mode_args={"error": entry_error, "version": vtext} if entry_error else {"version": vtext})
    st = status()
    st["ptrace_hook"] = {"on": _live.get("tainted") is not None, "why": _live.get("hook_why"),
                         "detail": _live.get("hook_detail")}
    try:
        config.write_json(config.state_dir() / STATE, st)
    except OSError:
        pass
    return True


def _fill_ident() -> set[tuple[int, int]]:
    """rev-deteccion10 (1): la identidad de Arx (el guardián y el gate verificados: tgid y arranque, nunca por cgroup ni
    sus hijos), en el mapa del gancho. Se rehace en cada barrido: un gate reiniciado es otro proceso."""
    from arx.modules import bpflsm, selfprotect, vitals
    try:
        want = selfprotect.known_identity()
    except Exception as e:  # noqa: BLE001 - sin identidad, nadie queda exento
        vitals.swallowed("smbprobe.ident", e)
        want = set()
    _live["ident_want"] = set(want)
    fd = _live.get("ident")
    if fd is not None:
        _live["ident_keys"] = bpflsm.sync_ident(fd, want, _live.get("ident_keys") or set())
    return set(want)


def _task_btf() -> bool:
    """¿Puede el gancho leer current por su puntero BTF (bpf_get_current_task_btf, Linux 5.11+)? Así no necesita
    probe_read_kernel, que el lockdown de confidencialidad quita."""
    return _kernel() >= (5, 11)


def _hook_ptrace(off: dict, mains_fd: int | None, pid: int | None = None) -> int | None:
    """1c: el gancho LSM de ptrace y su mapa de tocados (el fd del mapa), o None si este núcleo no lo deja (sin el
    LSM bpf activo, sin el gancho en su BTF): entonces se dice en status. `pid`: el smbd principal, cuyo cgroup entra ya
    en los mapas de desbordes (rev-cierre-det10, A1). Con el gancho de task_free, la marca de un proceso sale al
    liberarse; sin él, en el barrido. Las marcas del guardián anterior (A3) vuelven del registro de /run."""
    from arx.modules import bpflsm
    _live["hook_why"] = None
    if mains_fd is None or "start" not in off or not off.get("ptrace_hook"):
        _live["hook_why"] = "nohook"
        return None
    ok, why = bpflsm.available()
    if not ok:
        _live["hook_why"] = "nolsm"
        _live["hook_detail"] = why
        return None
    try:
        _live["tainted"] = bpflsm.map_create(16, TAINT_VAL, TAINT_MAX, b"arx_smb_taint")
        _live["ident"] = bpflsm.map_create(16, 4, bpflsm.IDENT_MAX, b"arx_smb_ident")
        _live["over_lost"] = bpflsm.map_create(8, OVER_VAL, OVER_MAX, b"arx_smb_olost")
        _live["over_seen"] = bpflsm.map_create(8, OVER_VAL, OVER_MAX, b"arx_smb_oseen")
        _live["over_any"] = bpflsm.map_create(4, 8, 1, b"arx_smb_oany", kind=2)   # BPF_MAP_TYPE_ARRAY
        _live.update(ident_keys=set(), any_seen=0, over_at={})   # rev-deteccion10 (3): mapas nuevos, de cero
        _fill_ident()
        _seed_over({c for c in (_cgid(p) for p in mains(pid)) if c})
        _restore_record()
        prog = None
        for btf in ((True, False) if _task_btf() else (False,)):
            try:
                prog, _ = bpflsm.prog_load(ptrace_program(off, _live["tainted"], _live["ident"],
                                                          (_live["over_lost"], _live["over_any"]), task_btf=btf),
                                           off["ptrace_hook"], b"arx_smb_ptrace")
                break
            except bpflsm.BpfError:
                if not btf:
                    raise
        _live["ptrace_prog"] = prog
        _live["ptrace_link"] = bpflsm.attach(_live["ptrace_prog"])
    except Exception as e:  # noqa: BLE001 - sin el gancho, como antes, y se dice
        for k in ("ptrace_link", "ptrace_prog", "tainted", "ident", *OVER_MAPS):
            if _live.get(k) is not None:
                try:
                    os.close(_live[k])
                except OSError:
                    pass
                _live[k] = None
        _live["hook_why"] = "attach"
        _live["hook_detail"] = f"{type(e).__name__}: {str(e)[:100]}"
        return None
    _hook_task_free(off)
    return _live["tainted"]


def _hook_task_free(off: dict) -> None:
    """A1: lo muerto sale del mapa al liberarse su tarea. Si el núcleo no tiene el gancho, lo quita el barrido."""
    from arx.modules import bpflsm, vitals
    if not off.get("task_free_hook"):
        _live["free_why"] = "nohook"
        return
    try:
        _live["free_prog"], _ = bpflsm.prog_load(task_free_program(off, _live["tainted"]), off["task_free_hook"],
                                                 b"arx_smb_free")
        _live["free_link"] = bpflsm.attach(_live["free_prog"])
        _live["free_why"] = None
    except Exception as e:  # noqa: BLE001 - sin él, el barrido quita lo muerto, como antes
        vitals.swallowed("smbprobe.task_free", e)
        for k in ("free_link", "free_prog"):
            if _live.get(k) is not None:
                try:
                    os.close(_live[k])
                except OSError:
                    pass
                _live[k] = None
        _live["free_why"] = "attach"


# ── los desbordes del mapa de tocados, por cgroup (rev-cierre-det10, A1) ─────────────────────────────────────────
def _cgid(pid: int | None) -> int | None:
    """El id del cgroup (v2) de un proceso: el inodo de su directorio, el mismo que da el núcleo (kn->id)."""
    if not pid:
        return None
    try:
        with open(f"{PROC}/{int(pid)}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            path = next((ln[3:] for ln in f.read(1 << 16).split("\n") if ln.startswith("0::")), None)
    except OSError:
        return None
    if path is None:
        return None
    from arx.modules import selfprotect
    try:   # desde la copia del árbol (la raíz de cgroup2, también la de unified/ en un híbrido)
        return selfprotect._cg_stat(selfprotect.CGROUP_ROOT + "/" + path.strip().lstrip("/")).st_ino
    except OSError:
        return None


def _cgroup_path(cgid: int) -> str:
    """La ruta de un cgroup por su id (para decir cuál llena el mapa); su número si ya no está."""
    from arx.modules import selfprotect
    got = selfprotect.cg_path_of_id(cgid, depth=7)
    return f"/{got}" if got else f"cgroup {cgid}"


def _seed_over(cgs: set[int]) -> None:
    """Los cgroups de smbd, en los dos mapas de desbordes desde ya (a 0): una marca suya que no quepa se apunta ahí,
    aunque los mapas se llenen de otros cgroups."""
    from arx.modules import bpflsm
    for fd in (_live.get("over_lost"), _live.get("over_seen")):
        if fd is None:
            continue
        for c in cgs:
            try:
                bpflsm._elem(bpflsm.BPF_MAP_UPDATE_ELEM, fd, struct.pack("<Q", c), struct.pack("<Q", 0), BPF_NOEXIST)
            except bpflsm.BpfError:
                pass            # ya estaba (con lo que lleve): no se toca


def _smbd_like(pid: int) -> bool:
    """¿Es ahora un smbd (o el `samba` de un controlador de dominio)? Por su ejecutable, también sustituido en disco."""
    exe = (_exe(pid) or "").removesuffix(" (deleted)")
    return os.path.basename(exe) in ("smbd", "samba")


def _accessor_exe(by: int, by_start: int) -> str | None:
    """El ejecutable de quien accedió (rev-deteccion10, 2): el nombre lo elige él, el ejecutable no. Se lee mientras
    vive (el mismo proceso: su arranque) y se recuerda; None si ya salió sin que se le viera."""
    seen = _live.setdefault("by_exe", {})
    k = (by, by_start)
    if k not in seen and _start(by) == str(by_start):
        exe = _exe(by)
        if exe:
            while len(seen) >= 256:
                seen.pop(next(iter(seen)))
            seen[k] = exe
    return seen.get(k)


def touched() -> dict[int, dict]:
    """{tgid: {"by", "by_start", "by_exe", "comm", "mode", "start"}} de los smbd vivos que el gancho de ptrace marcó.
    Sale del mapa lo de procesos que ya no existen (o cuyo pid es ahora otro proceso) y lo que hizo Arx: quien accedió
    es, por su tgid y su arranque, el guardián o el gate verificados (en el hueco de un reinicio del gate, aún no
    estaba en el mapa del gancho). Las marcas de otros procesos vivos se quedan (si luego es un smbd, ya está marcado),
    pero no se dicen."""
    from arx.modules import bpflsm
    out: dict[int, dict] = {}
    fd = _live.get("tainted")
    if fd is None:
        return out
    try:
        items = bpflsm.map_items(fd, 16, TAINT_VAL, limit=TAINT_MAX)
    except Exception:  # noqa: BLE001
        return out
    ident = _live.get("ident_want") or set()
    for key, val in items.items():
        tgid, _pad, start = struct.unpack("<IIQ", key)
        by, mode, by_start = struct.unpack_from("<IIQ", val)
        if _start(tgid) != str(start) or (by, by_start) in ident:
            bpflsm.map_delete(fd, key)
            continue
        if not _smbd_like(tgid):
            continue
        comm = val[16:32].split(b"\0", 1)[0].decode("utf-8", "replace")
        out[tgid] = {"by": str(by), "by_start": str(by_start), "by_exe": _accessor_exe(by, by_start) or "",
                     "comm": comm, "mode": str(mode), "start": str(start)}
    return out


def overflow() -> dict[int, tuple[int, int]]:
    """A1 (rev-cierre-det10): {cgroup: (marcas que no cupieron, las ya vistas)} de los cgroups con marcas perdidas, y
    en la clave 0 las que no cupieron ni en esos mapas (over_any, frente a lo ya visto)."""
    from arx.modules import bpflsm
    out: dict[int, tuple[int, int]] = {}
    lost_fd, seen_fd = _live.get("over_lost"), _live.get("over_seen")
    if lost_fd is None or seen_fd is None:
        return out
    try:
        lost = bpflsm.map_items(lost_fd, 8, OVER_VAL, limit=OVER_MAX)
        seen = bpflsm.map_items(seen_fd, 8, OVER_VAL, limit=OVER_MAX)
        anyv = bpflsm.map_items(_live["over_any"], 4, 8, limit=1).get(struct.pack("<I", 0)) \
            if _live.get("over_any") is not None else None
    except Exception:  # noqa: BLE001 - sin poder leerlos, no se da a nadie por perdido ni por limpio: se sigue
        return out
    for k, v in lost.items():
        cg = struct.unpack("<Q", k)[0]
        s = seen.get(k)
        out[cg] = (struct.unpack("<Q", v)[0], struct.unpack("<Q", s)[0] if s else 0)
    n_any = struct.unpack("<Q", anyv)[0] if anyv else 0
    if n_any:
        out[0] = (n_any, int(_live.get("any_seen") or 0))
    return out


def _ack_overflow(cg: int, n: int) -> None:
    """over_seen[cg] = n: las marcas perdidas de ese cgroup que el barrido ya tiene en cuenta (sus principales, fuera).
    Hasta aquí, nada de ese cgroup cuenta en el núcleo (_untainted)."""
    from arx.modules import bpflsm, vitals
    if cg == 0:
        _live["any_seen"] = n
        return
    fd = _live.get("over_seen")
    if fd is None:
        return
    try:
        bpflsm.map_update(fd, struct.pack("<Q", cg), struct.pack("<Q", n))
    except Exception as e:  # noqa: BLE001 - sin apuntarlo, el núcleo sigue sin contar ese cgroup: lo seguro
        vitals.swallowed("smbprobe.over_ack", e)


def _prune_over(keep: set[int], now: float) -> None:
    """LRU de los mapas de desbordes (A1): con más de 3/4 llenos, salen los cgroups ya vistos (perdidas = vistas) que
    no son de smbd, del más viejo al más nuevo. Lo de smbd no sale nunca: llenarlos no ciega."""
    from arx.modules import bpflsm
    over = overflow()
    at = _live.setdefault("over_at", {})
    for cg in over:
        at.setdefault(cg, now)
    if len(over) <= OVER_MAX * 3 // 4:
        return
    done = sorted((cg for cg, (lost, seen) in over.items() if cg and cg not in keep and lost == seen),
                  key=lambda c: at.get(c, 0))
    for cg in done[:len(over) - OVER_MAX // 2]:
        for fd in (_live.get("over_lost"), _live.get("over_seen")):
            if fd is not None:
                bpflsm.map_delete(fd, struct.pack("<Q", cg))
        at.pop(cg, None)


# ── las marcas, a salvo del reinicio del guardián (rev-cierre-det10, A3) ─────────────────────────────────────────
RECORD = "smbprobe-touched.json"


def _record_path():
    d = config.run_dir()
    return None if d is None else d / RECORD


def _record_digest(marks: list) -> str:
    return hashlib.sha256(repr(sorted(marks)).encode()).hexdigest()


RECORD_SEAL = "arx-smbprobe-record"   # rev-deteccion2 (bajo 1): la llave del MAC del resumen, sellada al TPM


def _seal_told(told: dict) -> dict:
    """El resumen del registro con su MAC (tpmseal.state_seal: la llave vive sellada al TPM, que el gate niega a quien
    no es Arx). Sin TPM, tal cual («plain» al abrirlo)."""
    from arx import tpmseal
    from arx.modules import vitals
    try:
        return tpmseal.state_seal(RECORD_SEAL, dict(told), nv=None)
    except Exception as e:  # noqa: BLE001 - sin el sello (el TPM no contestó): al reiniciar, no se sabe qué hubo
        vitals.swallowed("smbprobe.record_seal", e)
        return dict(told)


def _open_told(raw) -> tuple[str, dict]:
    """(veredicto de tpmseal.state_open, resumen sin el sello); («missing», {}) si no hay."""
    from arx import tpmseal
    if not isinstance(raw, dict) or not raw:
        return "missing", {}
    if "tpm" not in raw:   # sin sello: el de una versión de antes (nunca hubo llave para él) o se lo quitaron
        keyed = tpmseal._key_path(RECORD_SEAL).exists() or tpmseal._new_key_path(RECORD_SEAL).exists()
        return ("forged" if keyed else "unsealed"), dict(raw)
    try:
        return tpmseal.state_open(RECORD_SEAL, dict(raw))
    except Exception:  # noqa: BLE001 - sin poder comprobarlo, como el TPM que no contesta
        return "unavailable", {k: v for k, v in raw.items() if k != "tpm"}


@serialized("smbprobe")
def _save_record(marks: list) -> None:
    """Las marcas vivas de smbd, en /run (0600) y su resumen en el estado: un guardián nuevo (una actualización) las
    vuelve a poner en el mapa del gancho, comprobadas por tgid y arranque. Solo cuando cambian."""
    from arx.modules import vitals
    marks = sorted(marks)
    if _live.get("tainted") is None or marks == _live.get("record_marks"):
        return
    path = _record_path()
    if path is None:
        return
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_json(path, {"boot": _boot_id(), "marks": marks})
        os.chmod(path, 0o600)
        st = status()
        st["touched_record"] = _seal_told({"boot": _boot_id(), "n": len(marks), "sha": _record_digest(marks)})
        config.write_json(config.state_dir() / STATE, st)
        stateseal.now()          # antes de confirmar su llave
        if isinstance(st["touched_record"].get("tpm"), dict):
            from arx import tpmseal
            tpmseal.state_key_commit(RECORD_SEAL)
        _live["record_marks"] = marks
    except OSError as e:
        vitals.swallowed("smbprobe.record", e)


def _restore_record() -> None:
    """Al poner el gancho: las marcas del registro de /run cuyo proceso sigue vivo (mismo tgid y arranque) vuelven al
    mapa. Si el estado dice que en este arranque había un registro con marcas y ya no está o no casa, los principales
    vivos de ahora quedan como tocados (no se sabe qué se borró) hasta que se reinicien."""
    from arx.modules import bpflsm
    path = _record_path()
    rec = config.read_json(path, {}) if path is not None else {}
    marks = rec.get("marks") if isinstance(rec, dict) and rec.get("boot") == _boot_id() else None
    # rev-deteccion2 (bajo 1): el resumen va sellado (MAC con la llave del TPM). Reescrito o de otro estado sellado:
    # no se sabe qué se borró. Sin poder abrirlo (la llave perdida, el TPM que no contesta), cuenta como de este
    # arranque si el registro de /run (que el arranque vacía) sigue ahí o el resumen lo dice
    verdict, told = _open_told(status().get("touched_record"))
    same_boot = told.get("boot") == _boot_id() or bool(rec)
    if verdict in ("forged", "rolled_back") or (verdict in ("key_lost", "unavailable") and same_boot):
        _live["record_lost"] = True
        _live["record_marks"] = None
        return
    want = told.get("sha") if told.get("boot") == _boot_id() and told.get("n") else None
    good = isinstance(marks, list) and all(isinstance(m, list) and len(m) == 6 for m in marks) and \
        (want is None or _record_digest(marks) == want)
    if want and not good:
        _live["record_lost"] = True
    for m in marks if good else []:
        tgid, start, by, by_start, mode, comm = m
        if _start(int(tgid)) != str(start):
            continue
        val = struct.pack("<IIQ16s", int(by), int(mode), int(by_start), os.fsencode(str(comm))[:16])
        try:
            bpflsm.map_update(_live["tainted"], struct.pack("<IIQ", int(tgid), 0, int(start)), val)
        except bpflsm.BpfError:
            continue
    _live["record_marks"] = sorted(marks) if good else None


def exe_keys(pid: int | None) -> set[tuple[int, int]]:
    """{(inodo, dispositivo del núcleo)} de los ejecutables de smbd: los de siempre y el que corre ahora (aunque se haya
    sustituido en disco)."""
    from arx.modules import bpflsm, sensors
    out = set()
    for path in [p for p in sensors.SMBD_EXES if os.path.exists(p)] + ([f"/proc/{pid}/exe"] if pid else []):
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                out.add((st.st_ino, bpflsm.kernel_dev_of(fd, st.st_dev)))
        except OSError:
            pass
        finally:
            os.close(fd)
    return out


def _fill_exes(pid: int | None) -> None:
    from arx.modules import bpflsm
    if _live.get("exes") is None:
        return
    for ino, dev in exe_keys(pid) - _live["exe_keys"]:
        if len(_live["exe_keys"]) >= MAX_EXES:
            break
        try:
            bpflsm.map_update(_live["exes"], struct.pack("<QII", ino, dev, 0), struct.pack("<I", 1))
            _live["exe_keys"].add((ino, dev))
        except Exception:  # noqa: BLE001
            continue


def mains(pid: int | None) -> set[int]:
    """Los smbd de los que nacen los hijos que atienden a los clientes: el principal y, en un controlador de dominio (el
    principal es `samba`), los smbd que ese lanza."""
    if not pid:
        return set()
    out = {pid}
    if os.path.basename(_exe(pid) or "") == "samba":
        try:
            with open(f"/proc/{pid}/task/{pid}/children", encoding="ascii", newline="\n") as f:
                kids = [int(x) for x in f.read().split()]
        except (OSError, ValueError):
            kids = []
        out |= {k for k in kids if os.path.basename(_exe(k) or "") == "smbd" and _real_uid(_status(k)) == 0}
    return out


_verdicts: dict[str, tuple[tuple, str]] = {}   # ruta → (firma del fichero y del sello, veredicto)


def _sig(path: str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    seal = None
    try:
        seal = os.stat(config.state_dir() / "pkgseal.json").st_mtime_ns
    except (OSError, ValueError):
        pass
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, seal)


def file_verdicts(paths: list[str], own: str | None = None) -> dict[str, str]:
    """{ruta: «ok» | «unowned» | «changed» | «unsigned» | «pending» | «unproven»}: ¿es el fichero que trajo un paquete
    verificado (pkgseal en deb; la cabecera firmada en rpm)? `own`: el prefijo de una Samba que no es de paquete
    (/usr/local/samba): lo suyo vale si es de root en un directorio del sistema. Cada fichero se juzga una vez mientras
    no cambie él ni el sello."""
    from arx.modules import pkgdb, pkgseal, provenance
    out: dict[str, str] = {}
    todo = []
    for p in dict.fromkeys(paths):
        sig = _sig(p)
        hit = _verdicts.get(p)
        if sig is not None and hit and hit[0] == sig:
            out[p] = hit[1]
        else:
            todo.append((p, sig))
    if not todo:
        return out
    try:
        owners = pkgdb.owners([p for p, _s in todo])
    except Exception:  # noqa: BLE001 - sin respuesta de la base de paquetes: no se puede juzgar
        owners = None
    rpm = pkgdb.backend() == "rpm"
    for p, sig in todo:
        if owners is None:
            out[p] = "pending"
            continue
        pkg = owners.get(p)
        if not pkg:
            v = "ok" if own and os.path.realpath(p).startswith(os.path.realpath(own).rstrip("/") + "/") \
                and _root_file(p) else "unowned"
        else:
            lvl = None if rpm else pkgseal.level(pkg)
            if not rpm and lvl not in TRUST_LEVELS:
                v = "pending" if lvl in (None, "pending") else "unsigned"   # mismatch: la distribución firmó otro
            else:
                ok = provenance.intact(p, pkg)
                v = "ok" if ok is True else "changed" if ok is False else "unproven"
        out[p] = v
        if sig is not None and v != "pending":
            while len(_verdicts) > 2048:
                _verdicts.pop(next(iter(_verdicts)))
            _verdicts[p] = (sig, v)
        if v == "ok" and sig is not None:
            _remember_ok(p, sig)
    return out


# (dispositivo, inodo, tamaño, mtime) de lo que ya dio «ok» → {"t": cuándo se vio por última vez, "sha": su contenido
# (SHA-256), "ctime": el ctime con el que se comprobó ese contenido}: sigue valiendo «(deleted)».
# Novena revisión (6): con tamaño y mtime, un inodo liberado que el sistema de ficheros da a otro fichero no casa; y lo
# que no se ve en OK_INODES_TTL_S, sale. rev-deteccion10 (6): atado al contenido: al dar «ok» se guarda su SHA-256; la
# primera vez que se ve «(deleted)» se vuelve a calcular por lo que de verdad está cargado (map_files) y otra vez cada
# vez que cambie su ctime (escribir en el inodo y reponer el mtime cambia el ctime)
_ok_inodes: dict[tuple, dict] = {}
OK_INODES_TTL_S = 30 * 86400


def _sha256(path: str, sig: tuple | None = None) -> str | None:
    """El SHA-256 del fichero, o None si no se puede leer o (con `sig`) si cambió mientras se leía."""
    try:
        with fusefence.proc_open(path) as f:
            h = hashlib.sha256()
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
            st = os.fstat(f.fileno())
    except OSError:
        return None
    if sig is not None and (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) != tuple(sig[:5]):
        return None
    return h.hexdigest()


def _ok_load() -> None:
    if _ok_inodes:
        return
    now = time.time()
    for x in status().get("ok_inodes") or []:
        if isinstance(x, list) and len(x) == 7 and all(isinstance(v, (int, float)) for v in x[:5]) and \
                isinstance(x[5], str) and len(x[5]) == 64 and isinstance(x[6], int) and now - x[4] < OK_INODES_TTL_S:
            _ok_inodes[tuple(int(v) for v in x[:4])] = {"t": float(x[4]), "sha": x[5], "ctime": x[6]}


def _ok_save() -> None:
    st = status()
    st["ok_inodes"] = sorted([*k, int(e["t"]), e["sha"], int(e["ctime"])] for k, e in _ok_inodes.items())
    try:
        config.write_json(config.state_dir() / STATE, st)
    except OSError:
        pass


def _remember_ok(path: str, sig: tuple) -> None:
    """Hallazgo 2 (octava revisión): el inodo (con su tamaño y mtime) de un fichero que dio «ok», y su contenido. Si
    luego se sustituye en disco (una actualización sin reiniciar smbd), lo que smbd sigue teniendo cargado es ese mismo
    fichero, con ese mismo contenido."""
    _ok_load()
    now = time.time()
    key = (sig[0], sig[1], sig[2], sig[3])
    old = _ok_inodes.get(key)
    if old and old["ctime"] == sig[4]:
        known = now - old["t"] < 86400
        old["t"] = now
    else:
        sha = _sha256(path, sig)
        if sha is None:
            return
        _ok_inodes[key] = {"t": now, "sha": sha, "ctime": sig[4]}
        known = False
    for k in [k for k, e in _ok_inodes.items() if now - e["t"] >= OK_INODES_TTL_S]:
        del _ok_inodes[k]
    while len(_ok_inodes) > OK_INODES_MAX:
        _ok_inodes.pop(min(_ok_inodes, key=lambda k: _ok_inodes[k]["t"]))
    if not known:   # se guarda al aprenderlo y, como mucho, una vez al día por fichero
        _ok_save()


def _was_ok(path: str) -> bool:
    """¿Es (por /proc/<pid>/map_files o /proc/<pid>/exe) un fichero que ya dio «ok»: el mismo inodo, tamaño y mtime, y
    el mismo contenido (se vuelve a calcular si su ctime no es el de la última comprobación)?"""
    _ok_load()
    try:
        st = fusefence.proc_stat(path)
    except OSError:
        return False
    key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    e = _ok_inodes.get(key)
    if e is None:
        return False
    if e["ctime"] != st.st_ctime_ns:
        sha = _sha256(path)
        try:
            same = sha is not None and fusefence.proc_stat(path).st_ctime_ns == st.st_ctime_ns
        except OSError:
            same = False
        if not same or sha != e["sha"]:
            return False
        e["ctime"] = st.st_ctime_ns
        e["t"] = time.time()
        _ok_save()
    elif time.time() - e["t"] >= 86400:   # se sigue viendo: no caduca
        e["t"] = time.time()
        _ok_save()
    return True


BREAKPOINT = {"x86_64": (1, b"\xcc"), "aarch64": (4, struct.pack("<I", 0xD42000A0)),
              "arm64": (4, struct.pack("<I", 0xD42000A0))}   # int3, y el BRK de los uprobes de arm64


def _site_ok(key: tuple[int, int] | None, at: int, path: str | None = None, odd: list | None = None) -> bool:
    """rev-deteccion10 (5): ¿hay un uprobe registrado en ese byte (desplazamiento en el fichero)? Los de Arx, primero;
    después, los del sistema (uprobes.registered), y solo (rev-cierre-det10, A2) si ese byte es el inicio de una función
    del ELF o un sitio USDT: un uprobe registrado en medio de una instrucción no da por bueno su int3. Uno registrado
    que no es un inicio (bpftrace func+8, una biblioteca sin símbolos) va a `odd`: el aviso dice dónde está."""
    if key is None:
        return False
    if (*key, at) in (_live.get("own_sites") or set()):
        return True
    from arx.modules import cryptprobe, uprobes
    if cryptprobe.own_site(key, at):
        return True
    if path is None or not uprobes.registered(key[0], key[1], at):
        return False
    if at in uprobes.entry_points(path, key):
        return True
    if odd is not None:
        odd.append(at)
    return False


def _own(entries: int) -> int:
    """De una entrada de pagemap (o de varias, en un solo número), el bit 0 de cada página propia del proceso: presente
    (63) o en swap (62), y ni de un fichero ni compartida (61). Una copiada que se fue a swap sigue siendo suya."""
    return (entries >> 63 | entries >> 62) & ~(entries >> 61)


def only_breakpoints(pid: int, rng: str, lo: int, size: int, off: int, odd: list | None = None) -> bool:
    """Novena revisión (5): ¿las páginas propias (anónimas) de esa zona de código solo difieren del fichero en puntos
    de ruptura de un uprobe? Es lo que deja una sonda (la de Arx, o una de BPF ajena de observabilidad o seguridad en
    libc o libssl), no código reescrito. Se mira con pagemap qué páginas son anónimas y se compara cada una con la del
    fichero (por map_files: el inodo que de verdad está cargado). En x86 (rev-deteccion10, 5) un int3 solo vale donde
    hay un uprobe registrado (el byte exacto: un 0xCC en medio de una instrucción cambia un salto o un operando sin
    detenerse); en arm64, el BRK de los uprobes sustituye una instrucción entera y alineada. `odd`: si lo único que
    sobra son uprobes registrados que no están al inicio de una función, sus desplazamientos en el fichero (si hay
    además otra diferencia, vacío: es código reescrito)."""
    sites: list = []
    unit, pat = BREAKPOINT.get(platform.machine(), (0, b""))
    if not unit:
        return False
    try:
        st = fusefence.proc_stat(f"{PROC}/{pid}/map_files/{rng}")
        key = (st.st_dev, st.st_ino)
    except OSError:
        key = None
    page = os.sysconf("SC_PAGE_SIZE")
    try:
        with open(f"{PROC}/{pid}/pagemap", "rb") as f:
            f.seek((lo // page) * 8)
            raw = f.read((size // page) * 8)
    except (OSError, ValueError):
        return False
    anon = [lo + i * page for i in range(len(raw) // 8)
            if _own(struct.unpack_from("<Q", raw, i * 8)[0]) & 1]
    if not anon or len(anon) > 64:
        return False
    try:
        with open(f"{PROC}/{pid}/mem", "rb", buffering=0) as mem, \
                fusefence.proc_open(f"{PROC}/{pid}/map_files/{rng}") as fil:
            for addr in anon:
                mem.seek(addr)
                m = mem.read(page)
                fil.seek(off + (addr - lo))
                f_ = fil.read(page)
                if len(m) != page or len(f_) != page:
                    return False
                for i in (i for b in range(0, page, 256) if m[b:b + 256] != f_[b:b + 256]
                          for i in range(b, min(b + 256, page), unit)):
                    if m[i:i + unit] == f_[i:i + unit]:
                        continue
                    at = off + (addr - lo) + i
                    if m[i:i + unit] != pat:
                        return False
                    if unit == 1 and not _site_ok(key, at, f"{PROC}/{pid}/map_files/{rng}", sites):
                        if not sites or sites[-1] != at:   # un int3 sin uprobe registrado: reescrito
                            return False
    except OSError:
        return False
    if sites:
        if odd is not None:
            odd.extend(sites)
        return False
    return True


def _page_kb() -> int:
    try:
        return max(4, os.sysconf("SC_PAGE_SIZE") // 1024)
    except (ValueError, OSError):
        return 4


# Lo que ya se dio por bueno de un proceso: pid → (de qué dependía, hasta cuándo, el resultado). Mientras sus zonas de
# código, los ficheros de los que salen, el sello y la base de paquetes sean los mismos, la respuesta es la misma: el
# núcleo cambia el inodo o el ctime de lo que se toca, y nadie los puede devolver. Lo que cambia sin dejar esa señal (el
# entorno, quién lo traza y las páginas propias de su código) se mira en cada barrido. Entero, como mucho cada
# TRUST_FULL_S, y no todos los procesos a la vez.
_trusted: dict[int, tuple] = {}
TRUST_FULL_S = 300.0
_ones: dict[int, int] = {}


def _code_zones(raw: bytes) -> list[list[bytes]]:
    """Las líneas ejecutables de un mapa de memoria, partidas en sus campos."""
    out = []
    for line in raw.split(b"\n"):
        if b"x" in line[:60].partition(b" ")[2][:4]:
            out.append(line.split(None, 5))
    return out


def _env_and_tracer(pid: int) -> tuple[list[tuple[str, dict]], bool]:
    """(lo que no cumple de su entorno y de quién lo traza, ¿se pudo leer?)."""
    why: list[tuple[str, dict]] = []
    try:
        with open(f"{PROC}/{pid}/environ", "rb") as f:
            env = f.read(1 << 20).split(b"\0")
    except OSError as e:
        return [("unreadable", {"what": "environ", "error": e.strerror or type(e).__name__})], False
    for item in env:
        k, _, v = item.partition(b"=")
        if k in TRUST_ENV and v.strip():
            why.append(("env", {"var": k.decode("ascii", "replace")}))
    tracer = _status(pid).get("TracerPid", "0")
    if tracer != "0":
        why.append(("traced", {"tracer": tracer}))
    return why, True


def _own_pages(pid: int, zones: list[list[bytes]]) -> list[list[bytes]] | None:
    """Las zonas con páginas propias del proceso (anónimas, también las que están en swap): lo mismo que cuenta smaps,
    preguntado solo por el código. None si no se puede leer."""
    page, out = os.sysconf("SC_PAGE_SIZE"), []
    try:
        with open(f"{PROC}/{pid}/pagemap", "rb", buffering=0) as f:
            for z in zones:
                lo, hi = (int(x, 16) for x in z[0].split(b"-"))
                n = (hi - lo) // page
                raw = os.pread(f.fileno(), n * 8, lo // page * 8)
                if len(raw) != n * 8:
                    return None
                one = _ones.get(n)
                if one is None:
                    while len(_ones) > 512:
                        _ones.pop(next(iter(_ones)))
                    one = _ones[n] = int.from_bytes((b"\1" + b"\0" * 7) * n, "little")
                if _own(int.from_bytes(raw, "little")) & one:
                    out.append(z)
    except (OSError, ValueError):
        return None
    return out


def _trust_key(pid: int, zones: list[list[bytes]]) -> tuple | None:
    """De qué depende que ese proceso sea de fiar, o None si algo no se puede asegurar (entonces no se guarda nada)."""
    from arx.modules import pkgdb
    try:
        files, disk = {}, {}
        for z in zones:
            name = z[5] if len(z) > 5 else b""
            if name.startswith(b"/"):
                if name not in disk:      # una pregunta por fichero, no por zona
                    disk[name] = None if name.endswith(b" (deleted)") else fusefence.safe_stat(os.fsdecode(name))
                st = disk[name]
                # en esa ruta puede haber otro fichero (se cambió, o el proceso ve otra raíz): vale el que tiene en su mapa
                there = st is not None and st.st_ino == int(z[4])
                files[name, b"" if there else z[0]] = statsig.sig(
                    st if there else fusefence.proc_stat(f"{PROC}/{pid}/map_files/{z[0].decode()}"))
        exe, seal = fusefence.stat_proc_exe(pid), None
        if exe is None:
            return None
        try:
            seal = statsig.sig(os.stat(config.state_dir() / "pkgseal.json"))
        except FileNotFoundError:
            pass
        key = (_start(pid), _exe(pid), statsig.sig(exe), tuple(tuple(z) for z in zones), tuple(files.items()), seal,
               pkgdb.generation())
    except (OSError, ValueError):
        return None
    return None if None in (key[0], key[1], key[6]) or statsig.racy(key) else key


def proc_trust(pid: int, main: bool = True, raw: bytes | None = None) -> list[tuple[str, dict]]:
    """`_proc_trust`, sin repetir lo que no puede haber cambiado (`_trusted`). `raw`: su mapa, si se acaba de leer."""
    now = time.monotonic()
    zones = _code_zones(raw or _maps(pid))
    key = _trust_key(pid, zones) if zones else None
    hit = _trusted.get(pid)
    if key is not None and hit and hit[0] == key and now < hit[1] and _env_and_tracer(pid) == ([], True):
        own = _own_pages(pid, [z for z in zones if len(z) > 5 and z[5].startswith(b"/")])
        if own is not None and all(_only_breakpoints_in(pid, z) for z in own):
            return list(hit[2])
    _trusted.pop(pid, None)
    why = _proc_trust(pid, main)
    if key is not None and not blocking(why):
        while len(_trusted) > 256:
            _trusted.pop(next(iter(_trusted)))
        _trusted[pid] = (key, now + TRUST_FULL_S * (0.5 + pid % 16 / 32), tuple(why))
    return why


def _only_breakpoints_in(pid: int, z: list[bytes]) -> bool:
    lo, hi = (int(x, 16) for x in z[0].split(b"-"))
    return only_breakpoints(pid, z[0].decode(), lo, hi - lo, int(z[2], 16))


def _proc_trust(pid: int, main: bool = True) -> list[tuple[str, dict]]:
    """¿Se puede fiar de este smbd? [(código, datos)] de lo que no cumple; vacío si cumple. Su entorno sin LD_PRELOAD,
    LD_LIBRARY_PATH ni LD_AUDIT; nadie que lo traza (TracerPid 0); su ejecutable y todo lo ejecutable que tiene
    cargado, ficheros de paquetes verificados (o de la propia Samba si no es de paquete); sin memoria ejecutable
    anónima ni memfd; y (hallazgo 1 de la octava revisión) sin código reescrito en memoria: en una zona ejecutable con
    fichero, smaps no da páginas anónimas, salvo la que copia la propia sonda en la biblioteca sondeada. Un fichero
    sustituido en disco que ya dio «ok» por su inodo sigue valiendo («updated», no impide contar). `main`: el
    principal (o un hijo vivo, con las mismas comprobaciones)."""
    from arx.modules import exeid
    why, read = _env_and_tracer(pid)
    if not read:
        return why
    exe = _exe(pid) or ""
    try:
        with open(f"{PROC}/{pid}/smaps", encoding="utf-8", errors="replace", newline="\n") as f:
            lines = f.read().split("\n")
    except OSError as e:
        return why + [("unreadable", {"what": "smaps", "error": e.strerror or type(e).__name__})]
    files: list[str] = []
    other: set[str] = set()
    vma = None
    for line in lines + [""]:
        part = line.split(None, 5)
        is_head = len(part) >= 5 and "-" in part[0] and len(part[1]) == 4
        if not is_head:
            if vma is not None and line.startswith(("Anonymous:", "Swap:")):
                try:
                    vma["anon" if line[0] == "A" else "swap"] = int(line.split()[1])
                except (IndexError, ValueError):
                    pass
            if line:
                continue
        if vma is not None and vma["file"] and vma["swap"] and _own_pages(pid, [[vma["rng"].encode()]]):
            vma["anon"] += vma["swap"]    # en swap también las hay de memoria compartida: esas no son suyas
        if vma is not None and vma["file"] and vma["anon"]:   # el código de un fichero, con páginas propias
            # rev-deteccion10 (5): también la página de la sonda de Arx: su int3, en su sitio, y nada más
            odd: list = []
            if not only_breakpoints(pid, vma["rng"], vma["lo"], vma["size"], vma["off"], odd=odd):
                if odd:   # uprobes registrados fuera del inicio de una función: se dice dónde y qué hacer
                    why.append(("uprobe_mid", {"path": vma["path"], "at": f"0x{odd[0]:x}", "n": str(len(odd))}))
                else:
                    why.append(("rewritten", {"path": vma["path"], "kb": str(vma["anon"])}))
        vma = None
        if not is_head or "x" not in part[1]:
            continue
        path = part[5].strip() if len(part) > 5 else ""
        try:
            lo, hi = (int(x, 16) for x in part[0].split("-"))
            vma = {"file": False, "anon": 0, "swap": 0, "path": path, "ino": int(part[4]), "off": int(part[2], 16),
                   "size": hi - lo, "lo": lo, "rng": part[0]}
        except ValueError:
            vma = None
        if path in SPECIAL_MAPS:
            continue
        if not path or path.startswith("["):
            why.append(("anon_exec", {"range": part[0], "name": path or "-"}))
        elif path.startswith("/memfd:"):
            why.append(("memfd", {"path": path}))
        elif path.endswith(" (deleted)"):
            real = path.removesuffix(" (deleted)")
            code = "updated" if _was_ok(f"{PROC}/{pid}/map_files/{part[0]}") else "deleted"
            if (code, {"path": real}) not in why:
                why.append((code, {"path": real}))
            if vma is not None:
                vma["file"] = True
        else:
            if vma is not None:
                vma["file"] = True
            if exeid.swapped(f"{PROC}/{pid}/map_files/{part[0]}", path):
                other.add(path)            # lo que se sepa de esa ruta no es de lo que tiene cargado
            if path not in files:
                files.append(path)
    if exe.endswith(" (deleted)"):
        why.append(("updated" if _was_ok(f"{PROC}/{pid}/exe") else "deleted", {"path": exe.removesuffix(" (deleted)")}))
    elif exe and exe not in files:
        files.insert(0, exe)
    own = None
    if exe and not exe.endswith(" (deleted)"):
        from arx.modules import pkgdb
        if exeid.another(pid, exe, PROC):
            other.add(exe)
        try:
            if not pkgdb.owner(exe) and _root_file(exe):
                own = os.path.dirname(os.path.dirname(exe))   # /usr/local/samba/sbin/smbd → /usr/local/samba
        except Exception:  # noqa: BLE001
            own = None
    if own in ("/", "/usr", "/usr/local", "/opt"):
        own = None   # una Samba propia vive en su prefijo, no en todo /usr
    for path, v in {**dict.fromkeys(sorted(other), "other"),
                    **file_verdicts([p for p in files if p not in other], own)}.items():
        if v != "ok":
            why.append(("exe" if path == exe else "lib", {"path": path, "state": v}))
    return why


def main_trust(pid: int, raw: bytes | None = None) -> list[tuple[str, dict]]:
    """El smbd principal (hallazgo de la octava revisión): proc_trust del principal."""
    return proc_trust(pid, main=True) if raw is None else proc_trust(pid, main=True, raw=raw)


def blocking(why: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """Lo que impide admitirlo: todo menos «updated» (una biblioteca actualizada en disco que ya dio «ok»)."""
    return [(c, a) for c, a in why if c != "updated"]


def _fill_mains(pid: int | None, raws: dict[int, bytes] | None = None) -> None:
    """Los principales de verdad, en el mapa del núcleo: solo los que pasan main_trust (el resto, con su porqué, en
    _live["untrusted"], para el aviso, doctor y status)."""
    from arx.modules import bpflsm
    t0 = time.monotonic()
    now = time.time()
    cand = set(list(mains(pid))[:MAX_EXES])
    _fill_ident()
    cgs = {k: _cgid(k) for k in cand}
    smbd_cgs = {c for c in cgs.values() if c}
    _seed_over(smbd_cgs)
    _live["touched"] = touched()
    over = overflow()
    pending = {cg: (lost, seen) for cg, (lost, seen) in over.items() if lost > seen}
    # A1: una marca de un cgroup de smbd que no cupo: los principales de ese cgroup no son de fiar mientras vivan; lo
    # perdido de otro cgroup (quien llena el mapa con sus propios procesos) solo se avisa
    hit = {k for k, c in cgs.items() if c in pending}
    _live["overflowed"] = set(_live.get("overflowed") or set()) | {(k, _start(k)) for k in hit}
    _live["overflowed"] = {(k, st) for k, st in (_live.get("overflowed") or set()) if _start(k) == st}
    if _live.pop("record_lost", False):   # A3: el registro de antes del reinicio falta o no casa
        _live["record_suspect"] = {(k, _start(k)) for k in cand}
    _live["record_suspect"] = {(k, st) for k, st in (_live.get("record_suspect") or set()) if _start(k) == st}
    for cg, (lost, seen) in pending.items():
        if cg not in smbd_cgs:
            _note_filler(cg, lost - seen, now)
    seen = {k: (main_trust(k, raws[k]) if raws and k in raws else main_trust(k)) + ([("touched", {**_live["touched"][k], "role": "main"})] if k in _live["touched"] else [])
            + ([("overflow", {"n": str(pending.get(cgs.get(k), (0, 0))[0] or "?")})]
               if (k, _start(k)) in _live["overflowed"] else [])
            + ([("record", {})] if (k, _start(k)) in _live["record_suspect"] else []) for k in cand}
    bad = {k: why for k, why in seen.items() if why}
    want = {k for k in cand if not blocking(seen[k])}
    _live["trust_ms"] = round((time.monotonic() - t0) * 1000, 1)
    _live["trusted"], _live["untrusted"] = want, bad
    _note_trust({k: blocking(v) for k, v in bad.items() if blocking(v)}, _live["trust_ms"])
    if _live.get("mains") is None:
        return
    for k in _live["main_keys"] - want:
        bpflsm.map_delete(_live["mains"], struct.pack("<I", k))
        _live["main_keys"].discard(k)
    for k in want - _live["main_keys"]:
        try:
            bpflsm.map_update(_live["mains"], struct.pack("<I", k), struct.pack("<I", 1))
            _live["main_keys"].add(k)
        except Exception:  # noqa: BLE001
            continue
    for cg, (lost, _seen) in pending.items():   # con los principales de entonces ya fuera, el núcleo vuelve a contar
        _ack_overflow(cg, lost)
    _prune_over(smbd_cgs, now)
    _save_record([[t, int(a["start"]), int(a["by"]), int(a.get("by_start") or 0), int(a.get("mode") or 0),
                   str(a.get("comm") or "")] for t, a in _live["touched"].items()])


def _note_filler(cg: int, n: int, now: float) -> None:
    """A1: un cgroup que no es de smbd perdió marcas (llena el mapa de tocados con sus propios procesos): se avisa una
    vez por hora y cgroup, con su ruta. La cuenta de smbd no cambia."""
    told = _live.setdefault("fillers_told", {})
    for k in [k for k, t in told.items() if now - t > 3600]:
        del told[k]
    if cg in told:
        return
    while len(told) >= 64:
        told.pop(next(iter(told)))
    told[cg] = now
    _live.setdefault("fillers", []).append({"cg": cg, "path": _cgroup_path(cg) if cg else "", "n": n, "at": now})
    del _live["fillers"][:-16]


def _bucket(ms: float) -> float:
    """El coste, redondeado (lo que se guarda solo cambia cuando cambia de verdad)."""
    return int(round(ms) if ms < 10 else round(ms, -1) if ms < 100 else round(ms, -2))


def _note_trust(bad: dict, ms: float | None = None) -> None:
    st = status()
    # el tercero, por qué ese fichero no vale (solo exe y lib): lo que lee status sin volver a comprobarlo
    codes = sorted({(c, a.get("path") or a.get("var") or a.get("range") or a.get("what") or "",
                     str(a.get("state") or "")) for why in bad.values() for c, a in why})
    want = [list(x) if x[2] else list(x[:2]) for x in codes[:16]]
    cost = _bucket(ms) if ms is not None else st.get("trust_ms")
    if st.get("untrusted", []) != want or st.get("trust_ms") != cost:
        st["untrusted"], st["trust_ms"] = want, cost
        try:
            config.write_json(config.state_dir() / STATE, st)
        except OSError:
            pass


_SEV = ("info", "low", "med", "high")


def _sev_of(code: str, a: dict) -> str:
    if code == "updated":
        return "low"                       # hallazgo 2: actualizada en disco; sigue contando
    if code == "unreadable":
        return "med"                       # hallazgo 5: un perfil (AppArmor) que no deja leer su /proc
    if code in ("lib", "exe") and a.get("state") in QUIET:
        return "info"                      # hallazgo 3: aún sin verificar (tras actualizar)
    return "high"


TOUCH_CAP = 10        # avisos distintos de «tocado» de hijos por hora; más, en uno solo (con sus pids)
_touch_seen: dict[str, float] = {}
_touch_over: dict[str, tuple[float, int]] = {}   # fp → (cuándo, pid) de lo que pasó del tope en la última hora


def _fp_part(c: str, pid: int, a: dict) -> str:
    """Lo que distingue un aviso de otro (novena revisión, 2): un «tocado» lleva el proceso (tgid y arranque), si es el
    principal o un hijo, y quién lo tocó."""
    if c == "touched":
        return (f"touched:{a.get('role') or 'child'}:{pid}:{a.get('start') or _start(pid) or ''}:"
                f"{a.get('by') or ''}:{a.get('by_start') or ''}")
    return f"{c}:{a.get('path') or a.get('var') or a.get('what') or ''}"


def findings(now: float | None = None) -> list[dict]:
    """El aviso de un smbd (principal, o hijo vivo con rechazos) del que no se puede fiar: alto por lo inyectado o
    cambiado o tocado, medio si su /proc no se puede leer, bajo por una biblioteca actualizada en disco sin reiniciar
    smbd (que sigue contando) e informativo por lo que aún no está verificado. Los hijos «tocados» sin otro motivo,
    como mucho TOUCH_CAP por hora; los demás, en un solo aviso con sus pids. El principal, o un proceso con otros
    motivos, siempre con su aviso (rev-deteccion10, 2)."""
    now = time.time() if now is None else now
    out = []
    every = {**(_live.get("untrusted") or {}), **(_live.get("untrusted_kids") or {})}
    for k, a in (_live.get("touched") or {}).items():
        if k not in every:   # un hijo tocado: sus rechazos ya no llegan, pero se avisa
            every[k] = [("touched", {**a, "role": a.get("role") or "child"})]
    for k in [k for k, t in _touch_seen.items() if now - t > 3600]:
        del _touch_seen[k]
    for k in [k for k, (t, _p) in _touch_over.items() if now - t > 3600]:
        del _touch_over[k]
    for pid, why in sorted(every.items()):
        if not why:
            continue
        fp = "smbd_untrusted|" + "|".join(sorted({_fp_part(c, pid, a) for c, a in why}))
        child = all(c == "touched" and (a.get("role") or "child") == "child" for c, a in why)
        if child and fp not in _touch_seen:
            if len(_touch_seen) >= TOUCH_CAP:
                _touch_over.setdefault(fp, (now, pid))
                while len(_touch_over) > 4096:
                    _touch_over.pop(next(iter(_touch_over)))
                continue
            _touch_seen[fp] = now
        sev = max((_sev_of(c, a) for c, a in why), key=_SEV.index)
        shown = sorted(why, key=lambda x: -_SEV.index(_sev_of(*x)))[:6]
        text = "; ".join(trust_text(c, a) for c, a in shown)
        if sev == "low":
            detail = tr("smbd ({pid}) still uses libraries that were updated on disk: {why}", pid=pid, why=text)
            why_t = tr("it keeps counting Samba's refusals inside smbd; restarting smbd loads the new version")
        elif sev == "info":
            detail = tr("Samba's refusals are not counted inside smbd until Arx verifies the packages of what smbd "
                        "({pid}) loads: {why}", pid=pid, why=text)
            why_t = tr("after an update, the new libraries are verified against their signed packages first")
        elif sev == "med":
            detail = tr("Samba's refusals are not counted inside smbd: Arx cannot read what smbd ({pid}) loads: {why}",
                        pid=pid, why=text)
            why_t = tr("a security profile (such as AppArmor) for smbd that does not let root read its /proc")
        elif child:
            detail = tr("a child smbd ({pid}) was opened to read or change its memory: {why}", pid=pid, why=text)
            why_t = tr("code injected into the smbd that serves a connection could count refusals for anyone; its "
                       "refusals do not count while it lives")
        else:
            detail = tr("Samba's refusals are not counted inside smbd: its main process ({pid}) is not trusted: {why}",
                        pid=pid, why=text)
            why_t = tr("a main smbd started with an injected library, traced, or running code that is not from "
                       "its packages could make its children count refusals for anyone; restart smbd")
        out.append({"sev": sev, "kind": "smbd_untrusted", "detail": detail, "why": why_t,
                    "target": {"pid": pid, "exe": _exe(pid), "service": "smb"}, "fp_key": fp})
    if _touch_over:
        pids = sorted({p for _t, p in _touch_over.values()})
        listed = ", ".join(str(p) for p in pids[:24]) + (" …" if len(pids) > 24 else "")
        out.append({"sev": "high", "kind": "smbd_untrusted",
                    "detail": tr("{n} more child smbd processes were opened to read or change their memory in the last "
                                 "hour (besides {cap} already said): {pids}", n=len(_touch_over), cap=TOUCH_CAP,
                                 pids=listed),
                    "why": tr("so many in an hour is not someone looking at one process: restart smbd"),
                    "target": {"service": "smb", "pids": pids[:64]},
                    "fp_key": f"smbd_untrusted|touched-many|{int(now // 3600)}"})
    for e in _live.pop("fillers", None) or []:   # A1: quien llena el mapa de tocados, por su cgroup
        where = {"path": e["path"]} if e["cg"] else {}
        out.append({"sev": "med", "kind": "smbd_untrusted",
                    "detail": tr("the map of processes opened to read or change their memory is full of root processes "
                                 "of {path}: {n} of their marks did not fit; Samba's count does not change",
                                 path=_v(where, "path"), n=e["n"]) if e["cg"] else
                    tr("the map of processes opened to read or change their memory is full: {n} marks did not fit, "
                       "nor did their cgroups; Samba's count does not change", n=e["n"]),
                    "why": tr("something opened the memory of many root processes (ptrace or /proc/<pid>/mem), and "
                              "they are not smbd; look at what runs there"),
                    "target": {"service": "smb", "cgroup": e["path"]},
                    "fp_key": f"smbd_untrusted|filler|{e['cg']}|{int(e['at'] // 3600)}"})
    return out


def trust_text(code: str, a: dict) -> str:
    st = {"unowned": tr("it is not from any package"), "changed": tr("changed since its package installed it"),
          "unsigned": tr("its package does not match what its distribution signed"),
          "pending": tr("its package is not verified yet"), "unproven": tr("it cannot be proven intact"),
          "other": tr("what is loaded is not the file at that path")}
    if code == "env":
        return tr("started with {var} in its environment", var=_v(a, "var"))
    if code == "traced":
        return tr("traced by process {tracer}", tracer=_v(a, "tracer"))
    if code == "anon_exec":
        return tr("executable memory that is not a file ({range})", range=_v(a, "range"))
    if code == "memfd":
        return tr("code from a memory file ({path})", path=_v(a, "path"))
    if code == "deleted":
        return tr("uses a file replaced on disk that Arx had not verified ({path})", path=_v(a, "path"))
    if code == "updated":
        return tr("library updated on disk, restart smbd ({path})", path=_v(a, "path"))
    if code == "rewritten":
        return tr("its code in memory was rewritten ({path}, {kb} kB): restart smbd", path=_v(a, "path"),
                  kb=_v(a, "kb"))
    if code == "uprobe_mid":
        return tr("a uprobe registered at {at} of {path} ({n} in all) is not at the start of a function (bpftrace "
                  "func+N, or a library without symbols): Arx treats it as rewritten code. If it is your tracing, stop "
                  "it or place it at the start of the function, then restart smbd; if nobody here traces smbd, "
                  "investigate", at=_v(a, "at"), path=_v(a, "path"), n=_v(a, "n"))
    if code == "touched":
        who = tr("{comm} ({by}, {exe})", comm=_v(a, "comm"), by=_v(a, "by"),
                 exe=_v(a, "by_exe") if a.get("by_exe") else tr("it already exited"))
        if (a.get("role") or "child") == "child":
            return tr("{who} opened it to read or change its memory (ptrace, process_vm_writev or /proc/<pid>/mem): "
                      "its refusals do not count while it lives", who=who)
        return tr("{who} opened it to read or change its memory (ptrace, process_vm_writev or /proc/<pid>/mem): "
                  "nothing counts until smbd restarts", who=who)
    if code == "overflow":
        return tr("the map of touched smbd processes was full and {n} marks were lost: nothing counts until smbd "
                  "restarts", n=_v(a, "n"))
    if code == "record":
        return tr("the record of touched smbd processes from before Arx restarted is missing or does not match: "
                  "nothing counts until smbd restarts")
    if code == "exe":
        return tr("its executable {path}: {state}", path=_v(a, "path"), state=st.get(a.get("state"), "?"))
    if code == "lib":
        return tr("the library {path}: {state}", path=_v(a, "path"), state=st.get(a.get("state"), "?"))
    return tr("its {what} cannot be read ({error})", what=_v(a, "what"), error=_v(a, "error"))


def _to_process(n: int) -> None:
    """T2: las direcciones leídas no casan con los sockets: los desplazamientos no son los de esta Samba. Fuera la
    sonda de entrada; desde ahora, por proceso."""
    _close_entry()
    _live["mode"] = "process"
    _note(True, None, lib=_note_lib(), mode="process", mode_why="layout", mode_args={"n": n})


def _note_lib() -> str | None:
    return (config.read_json(config.state_dir() / STATE, {}) or {}).get("lib") or _live.get("lib")


# ── de cada proceso, sus clientes ─────────────────────────────────────────────
def _norm(ip: str | None) -> str | None:
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        return str(a.ipv4_mapped)
    return str(a)


def _table(pid: int, cache: dict) -> dict[str, tuple[int, str, str]]:
    """{inodo de socket: (puerto local, IP remota, estado)} de las conexiones TCP del espacio de red de ese proceso."""
    from arx.modules import recon
    try:
        ns = os.readlink(f"/proc/{pid}/ns/net")
    except OSError:
        ns = f"pid:{pid}"
    if ns in cache:
        return cache[ns]
    out: dict[str, tuple[int, str, str]] = {}
    for name in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{pid}/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) < 10:
                        continue
                    out[p[9]] = (int(p[1].rsplit(":", 1)[1], 16), _norm(recon._procfs_ip(p[2].rsplit(":", 1)[0])) or "",
                                 p[3])
        except (OSError, ValueError, IndexError):
            continue
    cache[ns] = out
    return out


def clients(pid: int, ports: set[int], cache: dict | None = None) -> set[str] | None:
    """Las IP del otro extremo de los sockets de ese proceso a los puertos de Samba (en cualquier estado menos LISTEN),
    o None si no se puede leer."""
    cache = {} if cache is None else cache
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return None
    inodes = set()
    for fd in fds:
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    table = _table(pid, cache)
    return {e[1] for ino in inodes if (e := table.get(ino)) and e[0] in ports and e[2] != "0A" and e[1]}


def _ip16(key: bytes) -> str | None:
    try:
        a = ipaddress.IPv6Address(key)
    except ValueError:
        return None
    return str(a.ipv4_mapped) if a.ipv4_mapped else str(a)


def verify(tgid: int, ip: str, ports: set[int], cache: dict) -> str:
    """De dónde viene un rechazo con dirección: «ok» (un smbd de verdad con un socket a esa IP ahora), «foreign» (un
    proceso que no es un smbd de verdad: no cuenta), «unmatched» (un smbd de verdad sin socket a esa IP: con multicanal,
    un canal suyo que ya se cerró, o una dirección mal leída) o «gone» (el proceso ya no está, o ya no tiene sockets a
    Samba). En los dos últimos decide si esa IP completó una conexión a Samba (smbwatch)."""
    if not _alive(tgid):
        return "gone"
    if not genuine(tgid):
        return "foreign"
    peers = clients(tgid, ports, cache)
    if not peers:
        return "gone"
    return "ok" if ip in peers else "unmatched"


def _internal(ip: str) -> bool:
    """Las redes que el núcleo no anota en `smbc_peer` (smbwatch.INTERNAL: no se bloquean)."""
    from arx.modules import smbwatch
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n) for n in smbwatch.INTERNAL[a.version])
    except (ValueError, KeyError):
        return True


def multichannel(conf: str | None = None) -> bool:
    """¿Puede un proceso smbd atender conexiones de un cliente desde varias IP? `server multi channel support` de
    [global]; sin ella, lo de serie: sí desde Samba 4.15 (o si no se sabe la versión)."""
    from arx.modules import smbwatch
    vals = smbwatch._global_values(smbwatch._read(conf or smbwatch.SMB_CONF) or "",
                                   re.compile(r"^(\s*server\s*multi\s*channel\s*support\s*=\s*)(.*?)\s*$", re.I))
    if vals:
        return vals[-1].strip().lower() in ("yes", "true", "1", "auto")
    v = str(_live.get("version") or "")
    m = re.match(r"(\d+)\.(\d+)", v)
    return not m or (int(m.group(1)), int(m.group(2))) >= (4, 15)


def take(ports: set[int], assured=None) -> tuple[dict[str, int], dict[str, int]]:
    """({ip: rechazos nuevos}, {«ip1,ip2»: rechazos que no se pueden atribuir a una sola IP}) desde la última lectura.
    `assured`: las IP que completaron una conexión a Samba en la última hora (una función, se llama solo si hace
    falta)."""
    from arx.modules import bpflsm
    if _live["map"] is None:
        return {}, {}
    out: dict[str, int] = {}
    shared: dict[str, int] = {}
    cache: dict = {}
    seen = multi = None
    kids: dict[int, bool] = {}
    _live["untrusted_kids"] = {}
    none_trusted = _live.get("trusted") is not None and not _live["trusted"]

    def kid_ok(tgid: int) -> bool:
        """Hallazgo 1b (octava revisión): el hijo vivo que cuenta, con las mismas comprobaciones que el principal (un
        módulo que solo cargan los hijos, código reescrito en uno de ellos)."""
        if tgid not in kids:
            why = blocking(proc_trust(tgid, main=False))
            kids[tgid] = not why
            if why:
                _live["untrusted_kids"][tgid] = why
        return kids[tgid]
    if _live["ips"] is not None:
        try:
            items = bpflsm.map_items(_live["ips"], 24, 8, limit=MAP_MAX)
        except Exception:  # noqa: BLE001
            items = {}
        for key, val in items.items():
            bpflsm.map_delete(_live["ips"], key)
            tgid, n, ip = struct.unpack_from("<I", key)[0], struct.unpack("<Q", val)[0], _ip16(key[8:24])
            if not ip or not n:
                continue
            if none_trusted:   # el principal no se admite ahora: nada de lo leído cuenta (hallazgo 1c)
                continue
            v = verify(tgid, ip, ports, cache)
            if v in ("ok", "unmatched") and not kid_ok(tgid):
                continue
            if v == "ok":
                _layout["ok"] += 1
                out[ip] = out.get(ip, 0) + int(n)
                continue
            if v == "foreign" or (v == "unmatched" and _internal(ip)):
                continue
            if seen is None:
                seen = set(assured() if callable(assured) else (assured or ()))
            if v == "unmatched":
                if multi is None:
                    multi = multichannel()
                if ip not in seen or not multi:   # sin multicanal, un smbd solo atiende su conexión: no es de verdad
                    _layout["bad"] += 1
                    continue
            # hallazgo 2 (séptima revisión): lo que ya no se puede mirar vivo, solo si el núcleo vio en ese instante un
            # smbd hijo del principal sin ptrace (con BTF); sin BTF, eso no se sabe y no cuenta
            if not _live.get("lineage") or ip not in seen:
                continue
            if _live.get("known") or _layout["ok"] >= PROBATION_OK:
                out[ip] = out.get(ip, 0) + int(n)
        if _layout["bad"] >= LAYOUT_BAD and _layout["bad"] > _layout["ok"] and _live["eperf"] is not None:
            _to_process(_layout["bad"])
    if _live["peer"] is not None:   # lo de hilos que ya no existen (una llamada que no volvió): fuera
        try:
            for key in bpflsm.map_items(_live["peer"], 8, 16, limit=MAP_MAX):
                if not _alive(struct.unpack('<Q', key)[0] >> 32):
                    bpflsm.map_delete(_live["peer"], key)
        except Exception:  # noqa: BLE001
            pass
    try:
        items = bpflsm.map_items(_live["map"], 4, 8, limit=MAP_MAX)
    except Exception:  # noqa: BLE001
        return out, shared
    for key, val in items.items():
        tgid, n = struct.unpack("<I", key)[0], struct.unpack("<Q", val)[0]
        new = n - _last.get(tgid, 0)
        if new > 0 and not none_trusted and genuine(tgid) and kid_ok(tgid):
            peers = clients(tgid, ports, cache) or set()
            if multi is None:
                multi = multichannel()
            if len(peers) == 1 and not multi:
                ip = next(iter(peers))
                out[ip] = out.get(ip, 0) + new
            elif peers:   # T3: con multicanal, el proceso atiende (o atendió) a varias IP: no se sabe cuál
                k = ",".join(sorted(peers)[:8])
                shared[k] = shared.get(k, 0) + new
        _last[tgid] = n
        if not _alive(tgid):
            bpflsm.map_delete(_live["map"], key)
            _last.pop(tgid, None)
    return out, shared


# ── lo que se cuenta ──────────────────────────────────────────────────────────
def status() -> dict:
    """Lo que anotó el guardián: {active, why, args, lib, mode, mode_why, mode_args, at}."""
    return config.read_json(config.state_dir() / STATE, {}) or {}


def _fmt(table: dict, code, args) -> str | None:
    fn = table.get(code) if isinstance(code, str) else None
    return fn(args if isinstance(args, dict) else {}) if fn else None


def why_text(st: dict | None = None) -> str:
    """Por qué no se cuenta dentro de smbd, traducido."""
    st = status() if st is None else st
    return _fmt(WHY, st.get("why"), st.get("args")) or tr("not yet")


def mode_text(st: dict | None = None) -> str:
    """Cómo se cuenta dentro de smbd, traducido (y por qué no por dirección, si es el caso; y si el smbd principal no
    se admite, que no cuenta y por qué)."""
    st = status() if st is None else st
    text = _fmt(MODE, st.get("mode"), st.get("mode_args")) or ""
    why = _fmt(MODE_WHY, st.get("mode_why"), st.get("mode_args"))
    text = f"{text} ({why})" if text and why else text
    hook = st.get("ptrace_hook") if isinstance(st.get("ptrace_hook"), dict) else {}
    if text and hook and not hook.get("on"):
        text += " · " + (tr("without the bpf LSM active, a change to smbd between two sweeps is not seen ({why})",
                            why=str(hook.get("detail") or hook.get("why") or "?")[:160]))
    if isinstance(st.get("trust_ms"), (int, float)) and text:
        text += " · " + tr("checking the main smbd takes {ms} ms per sweep", ms=st["trust_ms"])
    bad = [x for x in (st.get("untrusted") or []) if isinstance(x, list) and len(x) in (2, 3)
           and isinstance(x[0], str)]
    if bad:
        text += " · " + tr("nothing counts while the main smbd is not trusted: {why}",
                           why="; ".join(trust_text(c, {"path": d, "var": d, "range": d, "tracer": d, "what": d,
                                                        "state": (x[2:] or ["?"])[0], "kb": "?", "error": "?"})
                                         for x in bad[:4] for c, d in [x[:2]]))
    return text
