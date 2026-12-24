"""Arx · peerid: quién está de verdad al otro lado de un socket unix (0.1.2 · V1).

El número de pid de SO_PEERCRED dice quién conectó, no quién tiene ahora el otro extremo: una conexión abierta y pasada a
otro proceso habla por quien herede después ese número, y root puede forzarlo. Para lo que solo puede pedir un proceso
concreto de Arx (el guardián, el ExecStopPost de su unidad, el relevo, otro gate), el gate comprueba en cada petición
que ese proceso tiene AHORA el otro extremo de esta conexión:

  1. la identidad es un pidfd: el de connect (SO_PEERPIDFD, núcleo ≥ 6.5) o, donde el núcleo no lo da, uno abierto al
     aceptar; nunca se vuelve a mirar el número;
  2. de la tabla de descriptores de ese proceso (pidfd_getfd, ≥ 5.6), el que es el otro extremo: su SO_COOKIE (64 bits, no
     se reutiliza) y sock_diag exacto en los dos sentidos, (mi inodo, mi cookie) → su inodo, y (su inodo, su cookie) → el
     mío. El número de inodo que da /proc solo sirve para elegir candidatos (32 bits, común a todas las familias);
  3. si se pide, que ese descriptor tenga close-on-exec (uno que pasó por un exec no lo lleva: «conectar, dejar una copia
     y hacer exec del programa bueno»);
  4. el mismo pidfd, vivo, de principio a fin.
Si falta algo (sin unix_diag, sin permiso de ptrace, un núcleo sin estas llamadas), no: se niega el papel y se dice el
motivo; nunca se vuelve al número.
"""
from __future__ import annotations

import ctypes
import errno
import os
import socket
import stat
import struct

SO_COOKIE = 57
SO_PEERPIDFD = 77
SYS_PIDFD_SEND_SIGNAL, SYS_PIDFD_OPEN, SYS_PIDFD_GETFD = 424, 434, 438     # los mismos en todas las arquitecturas
O_CLOEXEC_FLAG = 0o2000000
NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY = 4, 20
NLM_F_REQUEST = 1
UDIAG_SHOW_PEER, UNIX_DIAG_PEER = 0x04, 2
NLMSG_ERROR = 2
DIAG_TIMEOUT_S = 0.5
# el núcleo no tiene SO_PEERPIDFD (< 6.5): ENOPROTOOPT, EINVAL o EOPNOTSUPP (con sus números de Linux)
NO_PEERPIDFD = frozenset({errno.ENOPROTOOPT, errno.EINVAL, errno.EOPNOTSUPP, 92, 22, 95})
MAX_SCAN_FDS = 4096            # sin /proc (hidepid, ProtectProc): hasta aquí se miran los números de descriptor uno a uno
_libc: list = []


def _syscall():
    if not _libc:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.syscall.restype = ctypes.c_long
        _libc.append(lib)
    return _libc[0].syscall


class Unverifiable(Exception):
    """No se pudo comprobar (falta una pieza del núcleo, sin permiso): se niega el papel."""


def peer_pidfd(conn: socket.socket, pid: int | None) -> tuple[int | None, str | None]:
    """(pidfd del proceso al otro lado, por qué no). SO_PEERPIDFD donde el núcleo lo da; si no lo da (núcleo < 6.5),
    pidfd_open del pid de SO_PEERCRED al aceptar. Si lo da y falla (el que conectó ya no existe), ninguno: el número de
    pid es entonces de otro."""
    try:
        fd = conn.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
        if isinstance(fd, int) and fd >= 0:
            return fd, None
        return None, "peerpidfd"
    except OSError as e:
        if e.errno not in NO_PEERPIDFD:
            return None, f"peerpidfd: {errno.errorcode.get(e.errno, e.errno)}"
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None, "pid"
    from arx.modules import opwrites
    fd = opwrites._pidfd(pid)        # el pidfd del proceso, con lo mismo que el resto del gate
    if not isinstance(fd, int) or fd < 0:
        return None, "pidfd_open"
    return fd, None


def pidfd_pid(pidfd: int) -> int | None:
    """El pid del proceso de ese pidfd (su fdinfo); None si ya salió (-1) o no se puede leer."""
    try:
        with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Pid:"):
                    v = int(line.split()[1])
                    return v if v > 0 else None
    except (OSError, ValueError, IndexError):
        return None
    return None


def alive(pidfd: int) -> bool:
    """¿Sigue vivo el proceso de ese pidfd? (pidfd_send_signal con la señal 0)."""
    try:
        r = _syscall()(ctypes.c_long(SYS_PIDFD_SEND_SIGNAL), ctypes.c_int(pidfd), ctypes.c_int(0), None, ctypes.c_uint(0))
    except (OSError, AttributeError):
        return False
    return r == 0


def _getfd(pidfd: int, fd: int) -> int:
    r = _syscall()(ctypes.c_long(SYS_PIDFD_GETFD), ctypes.c_int(pidfd), ctypes.c_int(fd), ctypes.c_uint(0))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(r)


def cookie(fd: int) -> int | None:
    try:
        with socket.socket(fileno=os.dup(fd)) as s:
            return struct.unpack("=Q", s.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8))[0]
    except (OSError, struct.error, ValueError):
        return None


def diag_peer(ino: int, ck: int, timeout: float = DIAG_TIMEOUT_S) -> int | None:
    """El inodo del otro extremo del socket unix (ino, cookie), exacto (con la cookie: un socket con ese mismo número de
    inodo pero otro no casa). None si no existe o no casa. Unverifiable si sock_diag no contesta (sin unix_diag)."""
    if not ino or ino > 0xFFFFFFFF:
        return None
    req = struct.pack("=BBHIII", socket.AF_UNIX, 0, 0, 0xFFFFFFFF, ino, UDIAG_SHOW_PEER) + struct.pack("=Q", ck)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(timeout)
            nl.send(struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, 1, 0) + req)
            data = nl.recv(8192)
    except (OSError, ValueError, AttributeError) as e:
        raise Unverifiable(f"sock_diag: {e}") from None
    if len(data) < 20:
        raise Unverifiable("sock_diag: short")
    size, kind = struct.unpack_from("=IH", data, 0)
    if kind == NLMSG_ERROR:
        err = -struct.unpack_from("=i", data, 16)[0]
        if err in (errno.ENOENT, errno.ESTALE):
            return None                  # no existe, o con esa cookie no
        raise Unverifiable(f"sock_diag: {errno.errorcode.get(err, err)}")
    if kind != SOCK_DIAG_BY_FAMILY or size < 32 or size > len(data):
        raise Unverifiable("sock_diag: reply")
    got_ino = struct.unpack_from("=I", data, 20)[0]
    got_ck = struct.unpack_from("=Q", data, 24)[0]
    if got_ino != ino or got_ck != ck:
        return None
    off = 32
    while off + 4 <= size:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4 or off + alen > size:
            break
        if atype == UNIX_DIAG_PEER and alen >= 8:
            return struct.unpack_from("=I", data, off + 4)[0] or None
        off += (alen + 3) & ~3
    return None


def _cloexec(pid: int, fd: int) -> bool | None:
    """¿Ese descriptor del proceso lleva close-on-exec? (su fdinfo; None si no se puede leer)."""
    try:
        with open(f"/proc/{pid}/fdinfo/{fd}", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("flags:"):
                    return bool(int(line.split()[1], 8) & O_CLOEXEC_FLAG)
    except (OSError, ValueError, IndexError):
        return None
    return None


def _candidates(pid: int, want: int) -> list[int] | None:
    """Los números de descriptor del proceso que /proc dice que son «socket:[want]» (solo para elegir: lo que decide es
    la cookie). None si /proc no deja verlos (hidepid, ProtectProc): entonces se miran todos."""
    tag = f"socket:[{want}]"
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return None
    out = []
    for n in names:
        try:
            if os.readlink(f"/proc/{pid}/fd/{n}") == tag:
                out.append(int(n))
        except (OSError, ValueError):
            continue
    return out


def holds(conn: socket.socket, pidfd: int, cloexec: bool = False) -> str | None:
    """¿El proceso de `pidfd` tiene AHORA el otro extremo de `conn`? None si sí; si no, por qué. Unverifiable si falta
    con qué comprobarlo (quien llama niega el papel igual, y lo dice)."""
    pid = pidfd_pid(pidfd)
    if pid is None or not alive(pidfd):
        return "gone"
    try:
        st = os.fstat(conn.fileno())
    except OSError:
        return "conn"
    mine, my_ck = st.st_ino, cookie(conn.fileno())
    if my_ck is None:
        raise Unverifiable("SO_COOKIE")
    theirs = diag_peer(mine, my_ck)
    if not theirs:
        return "no peer"
    cands = _candidates(pid, theirs)
    numbers = cands if cands is not None else range(MAX_SCAN_FDS)
    for n in numbers:
        try:
            d = _getfd(pidfd, n)
        except OSError as e:
            if e.errno == errno.EBADF:
                continue
            if e.errno in (errno.EPERM, errno.EACCES):
                raise Unverifiable("pidfd_getfd: EPERM") from None
            if e.errno in (errno.ENOSYS,):
                raise Unverifiable("pidfd_getfd: ENOSYS") from None
            if e.errno == errno.ESRCH:
                return "gone"
            continue
        try:
            try:
                dst = os.fstat(d)
            except OSError:
                continue
            if not stat.S_ISSOCK(dst.st_mode) or dst.st_ino != theirs:
                continue
            ck = cookie(d)
            if ck is None or diag_peer(theirs, ck) != mine:
                continue
            if cloexec and _cloexec(pid, n) is not True:
                return "not close-on-exec"
            if pidfd_pid(pidfd) != pid or not alive(pidfd):
                return "gone"
            return None
        finally:
            os.close(d)
    return "does not hold it"


def available() -> str | None:
    """¿Tiene este núcleo con qué comprobarlo? None si sí; si no, la pieza que falta (para arx doctor)."""
    try:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as e:
        return f"socketpair: {e}"
    pidfd = None
    try:
        fd, why = peer_pidfd(a, os.getpid())
        if fd is None:
            return why
        pidfd = fd
        return holds(a, pidfd)
    except Unverifiable as e:
        return str(e)
    finally:
        for x in (a, b):
            x.close()
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass
