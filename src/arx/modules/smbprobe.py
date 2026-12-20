"""Arx · smbprobe — los rechazos de Samba, contados dentro de smbd (S4 de la cuarta revisión de detección).

El contador de rechazos de smbwatch mira, en nftables, el primer mensaje SMB2 de cada segmento TCP que sale de Samba.
Un cliente puede hacer que su rechazo salga detrás de otra respuesta en el mismo segmento (cierra su ventana de
recepción y manda un ECHO delante): ese rechazo no se ve. Aquí se cuentan donde nacen, sin depender de cómo viajen:

  · un uretprobe de BPF (tipo kprobe; ensamblado aquí, sin libbpf ni clang, como bpflsm) a la vuelta de
    `auth_check_ntlm_password`, en la biblioteca de Samba que la exporta (la que tiene cargada smbd): cada NTSTATUS
    distinto de 0 suma 1 en un mapa por proceso. Cubre también SMB1 y `map to guest = bad password` (la contraseña se
    rechaza ahí, antes de convertir la sesión en invitado);
  · cada conexión SMB la atiende un proceso smbd hijo: su IP es la del otro extremo de su socket a los puertos de
    Samba (/proc/<pid>/fd y /proc/net/tcp). El núcleo no deja a un cliente elegir el pid que le atiende.

Lo que se lee va a smbwatch, que decide con las mismas reglas que con el contador de nftables. Si el núcleo o la
biblioteca no lo permiten (sin uprobes, sin el símbolo), se dice en doctor y se ofrece la auditoría de Samba.
"""
from __future__ import annotations

import ctypes
import glob
import os
import platform
import re
import struct
import time

from arx import config

SYMBOL = "auth_check_ntlm_password"
SYS_PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241, "arm64": 241, "riscv64": 241, "ppc64le": 319, "s390x": 331}
RC_OFF = {"x86_64": 80, "aarch64": 0, "arm64": 0}      # pt_regs: rax / regs[0] (lo que devuelve la función)
ARG2_OFF = {"x86_64": 96, "aarch64": 16, "arm64": 16}  # pt_regs: rdx / regs[2] (su tercer argumento: user_info)
HELPER_PROBE_READ_USER = 112
# Samba (auth/common_auth.h, lib/tsocket): auth_usersupplied_info.remote_host (+8) → tsocket_address.private_data (+16)
# → tsocket_address_bsd.u (+8): una sockaddr_in (familia, puerto, IPv4 en +4) o sockaddr_in6 (IPv6 en +8). Comprobado en
# Samba 4.22 (Debian 13); si otra versión lo cambia, la familia no es 2 ni 10 y se cuenta por proceso
UI_REMOTE, TA_PRIVATE, BSD_SOCKADDR = 8, 16, 8
UPROBE_PMU = "/sys/bus/event_source/devices/uprobe"
PERF_FLAG_FD_CLOEXEC = 8
PERF_EVENT_IOC_ENABLE = 0x2400
PERF_EVENT_IOC_SET_BPF = 0x40042408
BPF_PROG_TYPE_KPROBE = 2
MAP_MAX = 16384
RETRY_S = 600
CHECK_S = 3600
STATE = "smbprobe.json"
LIB_DIRS = ("/usr/lib/*/samba", "/usr/lib/samba", "/usr/lib64/samba", "/usr/local/samba/lib", "/usr/lib/*", "/usr/lib64")
_live: dict = {"map": None, "prog": None, "perf": None, "peer": None, "ips": None, "eprog": None, "eperf": None,
               "lib": None, "ino": None, "at": -1e9, "checked": -1e9, "why": None}
_last: dict[int, int] = {}          # tgid → lo ya leído de su contador
_peer: dict[int, tuple] = {}        # tgid → (inicio del proceso, ip)
_libc = None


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


def _smbd_libs() -> list[str]:
    """Las bibliotecas de Samba que tiene cargadas smbd ahora (sus mapas), o las de los directorios de siempre."""
    from arx.modules import sensors
    out: list[str] = []
    for pid in (p for p in os.listdir("/proc") if p.isdigit()):
        try:
            if os.readlink(f"/proc/{pid}/exe") not in sensors.SMBD_EXES:
                continue
            with open(f"/proc/{pid}/maps", encoding="ascii", errors="replace", newline="\n") as f:
                for line in f:
                    path = line.split(None, 5)[-1].strip() if line.count(" ") >= 5 else ""
                    if path.startswith("/") and ".so" in path and "samba" in path and path not in out:
                        out.append(path)
        except OSError:
            continue
        if out:
            break
    if not out:
        for d in LIB_DIRS:
            out += sorted(p for p in glob.glob(os.path.join(d, "lib*auth*.so*")) if p not in out)
    return out


def locate() -> tuple[str, int] | None:
    """(biblioteca, desplazamiento) de auth_check_ntlm_password."""
    for lib in _smbd_libs():
        off = elf_symbol_offset(lib)
        if off is not None:
            return lib, off
    return None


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


def entry_program(peer_fd: int, arg_off: int) -> bytes:
    """A la entrada: la dirección del cliente (user_info→remote_host→sockaddr) en peer[tgid], como IPv6 (una IPv4, como
    ::ffff:a.b.c.d). Lo que no sea una sockaddr_in ni una sockaddr_in6 no se guarda."""
    from arx.modules import bpflsm as b

    def read(dst_off, size, src_reg_add):
        return [b.mov_reg(1, 10), b.add_imm(1, dst_off), b.mov_imm(2, size), b.add_imm(3, src_reg_add),
                b.call(HELPER_PROBE_READ_USER), ("jne_imm", 0, 0, "out")]
    return b.assemble([
        b.mov_reg(6, 1),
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
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -52),
        b.ld_map_fd(1, peer_fd), b.mov_reg(2, 10), b.add_imm(2, -52),
        b.mov_reg(3, 10), b.add_imm(3, -48), b.mov_imm(4, 0),
        b.call(b.HELPER_MAP_UPDATE),
        "out",
        b.mov_imm(0, 0),
        b.exit_(),
    ])


def program(map_fd: int, rc_off: int, peer_fd: int | None = None, ips_fd: int | None = None) -> bytes:
    """A la vuelta: si el NTSTATUS (32 bits bajos del registro de retorno) no es 0, +1 en ips[dirección del cliente]
    (la que guardó la entrada para este proceso) o, si no la hay, en map[tgid]."""
    from arx.modules import bpflsm as b
    parts = [
        b.mov_reg(6, 1),
        b.ldx_dw(7, 6, rc_off),
        ("jeq32_imm", 7, 0, "out"),
        b.call(b.HELPER_PID_TGID),
        b.rsh_imm(0, 32),
        b.stx_w(10, 0, -4),
    ]
    if peer_fd is not None and ips_fd is not None:
        parts += [
            b.ld_map_fd(1, peer_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "bypid"),
            b.ldx_dw(2, 0, 0), b.stx_dw(10, 2, -24),
            b.ldx_dw(2, 0, 8), b.stx_dw(10, 2, -16),
            *_count(b, ips_fd, -24, "newip"),
            ("ja", "out"),
            "bypid",
        ]
    parts += [*_count(b, map_fd, -4, "newpid"), "out", b.mov_imm(0, 0), b.exit_()]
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


def _close() -> None:
    for k in ("perf", "eperf", "prog", "eprog", "map", "peer", "ips"):
        fd = _live.get(k)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        _live[k] = None
    _last.clear()


def _note(active: bool, why: str | None, lib: str | None = None) -> None:
    st = {"active": active, "why": why, "lib": lib, "at": int(time.time())}
    old = config.read_json(config.state_dir() / STATE, {}) or {}
    if {k: old.get(k) for k in ("active", "why", "lib")} != {k: st[k] for k in ("active", "why", "lib")}:
        try:
            config.write_json(config.state_dir() / STATE, st)
        except OSError:
            pass


def ensure(now: float | None = None) -> bool:
    """El uretprobe puesto (y vuelto a poner si la biblioteca cambió de inodo). False si no se puede."""
    mono = time.monotonic() if now is None else now
    if _live["perf"] is not None:
        if mono - _live["checked"] < CHECK_S:
            return True
        _live["checked"] = mono
        try:
            if os.stat(_live["lib"]).st_ino == _live["ino"]:
                return True
        except OSError:
            pass
        _close()   # Samba se actualizó: la biblioteca de antes ya no es la que cargará smbd
    if mono - _live["at"] < RETRY_S:
        return False
    _live["at"] = mono
    rc = RC_OFF.get(platform.machine())
    if rc is None or not os.path.isdir(UPROBE_PMU):
        _live["why"] = "this kernel has no uprobes"
        _note(False, _live["why"])
        return False
    where = locate()
    if where is None:
        _live["why"] = f"no Samba library exports {SYMBOL}"
        _note(False, _live["why"])
        return False
    lib, off = where
    from arx.modules import bpflsm
    libc = _sys()

    def hook(perf_fd, prog_fd):
        if libc.ioctl(ctypes.c_int(perf_fd), ctypes.c_ulong(PERF_EVENT_IOC_SET_BPF), ctypes.c_int(prog_fd)) < 0 or \
                libc.ioctl(ctypes.c_int(perf_fd), ctypes.c_ulong(PERF_EVENT_IOC_ENABLE), ctypes.c_int(0)) < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
    try:
        _live["map"] = bpflsm.map_create(4, 8, MAP_MAX, b"arx_smb_fail")
        _live["peer"] = bpflsm.map_create(4, 16, MAP_MAX, b"arx_smb_peer")
        _live["ips"] = bpflsm.map_create(16, 8, MAP_MAX, b"arx_smb_ips")
        arg = ARG2_OFF.get(platform.machine())
        if arg is not None:   # la dirección del cliente, al entrar: sin carrera con un proceso que ya salió
            try:
                _live["eprog"], _ = bpflsm.prog_load(entry_program(_live["peer"], arg), 0, b"arx_smb_peer", 0,
                                                     prog_type=BPF_PROG_TYPE_KPROBE, attach_type=0)
                _live["eperf"] = _perf_open(lib, off, ret=False)
                hook(_live["eperf"], _live["eprog"])
            except Exception:  # noqa: BLE001 - sin ella, por proceso
                for k in ("eperf", "eprog"):
                    if _live[k] is not None:
                        os.close(_live[k])
                        _live[k] = None
        with_peer = _live["eperf"] is not None
        _live["prog"], _ = bpflsm.prog_load(program(_live["map"], rc, _live["peer"] if with_peer else None,
                                                    _live["ips"] if with_peer else None),
                                            0, b"arx_smb_fail", 0, prog_type=BPF_PROG_TYPE_KPROBE, attach_type=0)
        _live["perf"] = _perf_open(lib, off)
        hook(_live["perf"], _live["prog"])
    except Exception as e:  # noqa: BLE001 - sin el uprobe, el contador de nftables y la auditoría
        _close()
        _live["why"] = f"the uprobe could not be attached ({type(e).__name__}: {str(e)[:120]})"
        _note(False, _live["why"])
        return False
    _live.update(lib=lib, ino=os.stat(lib).st_ino, checked=mono, why=None)
    _note(True, None, lib)
    return True


# ── de cada proceso, su cliente ───────────────────────────────────────────────
def _socket_peers(ports: set[int]) -> dict[str, str]:
    """{inodo de socket: IP remota} de las conexiones TCP establecidas a los puertos de Samba."""
    from arx.modules import recon
    out: dict[str, str] = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name, encoding="ascii", errors="replace", newline="\n") as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) < 10 or p[3] != "01":   # ESTABLISHED
                        continue
                    lport = int(p[1].rsplit(":", 1)[1], 16)
                    if lport in ports:
                        out[p[9]] = recon._procfs_ip(p[2].rsplit(":", 1)[0])
        except (OSError, ValueError, IndexError):
            continue
    return out


def _start(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def peer_of(pid: int, peers: dict[str, str]) -> str | None:
    """La IP del cliente que atiende ese proceso smbd (la de su socket), o None."""
    start = _start(pid)
    hit = _peer.get(pid)
    if hit and hit[0] == start:
        return hit[1]
    ip = None
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                ip = peers.get(link[8:-1])
                if ip:
                    break
    except OSError:
        return None
    if ip and start:
        while len(_peer) > 4096:
            _peer.pop(next(iter(_peer)))
        _peer[pid] = (start, ip)
    return ip


def _ip16(key: bytes) -> str | None:
    import ipaddress
    try:
        a = ipaddress.IPv6Address(key)
    except ValueError:
        return None
    return str(a.ipv4_mapped) if a.ipv4_mapped else str(a)


def take(ports: set[int]) -> dict[str, int]:
    """{ip: rechazos nuevos desde la última lectura}: los que el núcleo atribuyó a su dirección (leída al entrar en la
    función) y, si no la tenía, los de cada proceso por su socket. Lo leído sale del mapa."""
    from arx.modules import bpflsm
    if _live["map"] is None:
        return {}
    out: dict[str, int] = {}
    if _live["ips"] is not None:
        try:
            for key, val in bpflsm.map_items(_live["ips"], 16, 8, limit=MAP_MAX).items():
                n = struct.unpack("<Q", val)[0]
                bpflsm.map_delete(_live["ips"], key)
                ip = _ip16(key)
                if ip and n:
                    out[ip] = out.get(ip, 0) + int(n)
        except Exception:  # noqa: BLE001
            pass
    if _live["peer"] is not None:   # las direcciones de procesos que ya no existen: fuera
        try:
            for key in bpflsm.map_items(_live["peer"], 4, 16, limit=MAP_MAX):
                if not os.path.exists(f"/proc/{struct.unpack('<I', key)[0]}"):
                    bpflsm.map_delete(_live["peer"], key)
        except Exception:  # noqa: BLE001
            pass
    try:
        items = bpflsm.map_items(_live["map"], 4, 8, limit=MAP_MAX)
    except Exception:  # noqa: BLE001
        return out
    peers = None
    for key, val in items.items():
        tgid, n = struct.unpack("<I", key)[0], struct.unpack("<Q", val)[0]
        new = n - _last.get(tgid, 0)
        if new > 0:
            if peers is None:
                peers = _socket_peers(ports)
            ip = peer_of(tgid, peers)
            if ip:
                out[ip] = out.get(ip, 0) + new
        _last[tgid] = n
        if not os.path.exists(f"/proc/{tgid}"):
            bpflsm.map_delete(_live["map"], key)
            _last.pop(tgid, None)
            _peer.pop(tgid, None)
    return out


def status() -> dict:
    """Lo que anotó el guardián: {active, why, lib, at} (para doctor)."""
    return config.read_json(config.state_dir() / STATE, {}) or {}
