"""Arx · peerid: quién está de verdad al otro lado de un socket unix (0.1.2 · V1).

El número de pid de SO_PEERCRED dice quién conectó, no quién tiene ahora el otro extremo: una conexión abierta y pasada a
otro proceso no es la de ese proceso, y el número puede ser ya de otro. Para lo que solo puede pedir un proceso
concreto de Arx (el guardián, el ExecStopPost de su unidad, el relevo, otro gate), el gate comprueba en cada petición
que ese proceso tiene AHORA el otro extremo de esta conexión:

  1. la identidad es un pidfd: el de connect (SO_PEERPIDFD, núcleo ≥ 6.5) o, donde el núcleo no lo da, uno abierto al
     aceptar; nunca se vuelve a mirar el número;
  2. de la tabla de descriptores de ese proceso (pidfd_getfd, ≥ 5.6), el que es el otro extremo: su SO_COOKIE (64 bits, no
     se reutiliza) y sock_diag exacto en los dos sentidos, (mi inodo, mi cookie) → su inodo, y (su inodo, su cookie) → el
     mío. El número de inodo que da /proc solo sirve para elegir candidatos (32 bits, común a todas las familias);
  3. si se pide, que ese descriptor tenga close-on-exec (uno heredado a través de un exec no lo lleva);
  4. el mismo pidfd, vivo, de principio a fin.
Donde falta una pieza, otra forma de comprobar lo mismo, nunca el número:
  · sin permiso de ptrace para pidfd_getfd (kernel.yama.ptrace_scope=3, que lo niega también con CAP_SYS_PTRACE): la vía
    de solo lectura, que Yama no limita (holds_read_only): el descriptor de /proc/<pid>/fd es un socket unix
    (system.sockprotoname), sock_diag dice que solo hay un socket con ese inodo y que su par es el mío, y close-on-exec
    por fdinfo;
  · sin unix_diag (kernel.modules_disabled=1 sin el módulo cargado; el paquete lo carga y lo deja en modules-load.d): el
    eco (holds_by_echo): por cada socket del proceso conectado al del gate, se le coge (pidfd_getfd), se escribe por él un
    número al azar y se mira si llega por esta conexión; el que lo trae es el otro extremo;
  · y si tampoco eso se puede, los papeles que designa systemd (MainPID, ControlPID) valen con el pidfd vivo de connect
    (SO_PEERPIDFD), diciéndolo en arx doctor (lo decide selfprotect._conn_verified).
Si no queda ninguna, no: se niega el papel y se dice el motivo y la salida (reiniciar).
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
NLM_F_DUMP = 0x300
UDIAG_SHOW_PEER, UNIX_DIAG_PEER = 0x04, 2
NLMSG_ERROR, NLMSG_DONE = 2, 3
DIAG_TIMEOUT_S = 0.5
DIAG_DUMP_MAX = 1 << 22        # lo que se lee de un volcado de todos los sockets unix (la vía de solo lectura)
# una opción que el núcleo no tiene (< 6.5): ENOPROTOOPT (5.15, 6.1) u EOPNOTSUPP. Con SO_PEERPIDFD, el que conectó ya
# recogido da EINVAL (6.8, 6.12) o ESRCH (6.17): eso no es «no la tiene» (peerpidfd_supported lo mira en un par propio)
NO_OPTION = frozenset({errno.ENOPROTOOPT, errno.EOPNOTSUPP, 92, 95})
MAX_SCAN_FDS = 4096            # sin /proc (hidepid, ProtectProc): hasta aquí se miran los números de descriptor uno a uno
# los de Linux (este módulo solo corre ahí; en otra plataforma de pruebas los de `socket` son otros)
SO_TYPE, SO_ACCEPTCONN = 3, 30
MSG_PEEK, MSG_DONTWAIT, MSG_NOSIGNAL = 0x2, 0x40, 0x4000
ECHO_MARK = b"\0arx-echo\0"   # delante del número del eco: si llegara a otra conexión del mismo proceso, se quita
ECHO_LEN = 16
_libc: list = []
_kernel: dict = {}             # lo que este núcleo da, mirado una vez (peerpidfd_supported)


def _syscall():
    if not _libc:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.syscall.restype = ctypes.c_long
        _libc.append(lib)
    return _libc[0].syscall


class Unverifiable(Exception):
    """No se pudo comprobar (falta una pieza del núcleo, sin permiso): se niega el papel."""


def peerpidfd_supported() -> bool:
    """¿Da este núcleo SO_PEERPIDFD (≥ 6.5)? Mirado una vez, en un par propio (quien lo creó, este proceso, vive): una
    opción que no existe da ENOPROTOOPT; cualquier otra cosa es que la tiene."""
    if "peerpidfd" in _kernel:
        return _kernel["peerpidfd"]
    try:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        fd = a.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
        ok = True
        if isinstance(fd, int) and fd >= 0:
            os.close(fd)
    except OSError as e:
        ok = e.errno not in NO_OPTION
    finally:
        a.close()
        b.close()
    _kernel["peerpidfd"] = ok
    return ok


def peer_pidfd(conn: socket.socket, pid: int | None) -> tuple[int | None, str | None]:
    """(pidfd del proceso al otro lado, por qué no). SO_PEERPIDFD donde el núcleo lo da; si no lo da (núcleo < 6.5),
    pidfd_open del pid de SO_PEERCRED al aceptar. Si lo da y falla (el que conectó ya no existe: EINVAL en 6.8 y 6.12,
    ESRCH en 6.17), ninguno: el número de pid es entonces de otro."""
    try:
        fd = conn.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
        if isinstance(fd, int) and fd >= 0:
            return fd, None
        return None, "peerpidfd"
    except OSError as e:
        if e.errno not in NO_OPTION or peerpidfd_supported():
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


def diag_peer(ino: int, ck: int, timeout: float = DIAG_TIMEOUT_S, _probe: bool = True) -> int | None:
    """El inodo del otro extremo del socket unix (ino, cookie), exacto (con la cookie: un socket con ese mismo número de
    inodo pero otro no casa). None si no existe o no casa. Unverifiable si sock_diag no contesta, o si contesta ENOENT
    también para un socket propio recién hecho: sin unix_diag, __sock_diag_cmd da ENOENT y no EPROTONOSUPPORT
    (Unverifiable("unix_diag"))."""
    if not ino or ino > 0xFFFFFFFF:
        return None
    got = _diag_peer(ino, ck, timeout)
    if got is _ENOENT:
        if _probe and not _diag_answers(timeout):
            raise Unverifiable("unix_diag")
        return None
    return got


_ENOENT = object()


def _diag_answers(timeout: float = DIAG_TIMEOUT_S) -> bool:
    """¿Contesta sock_diag por los sockets unix? Se pregunta por uno propio recién hecho: con unix_diag, existe."""
    try:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        ck = cookie(a.fileno())
        if ck is None:
            return False
        return _diag_peer(os.fstat(a.fileno()).st_ino, ck, timeout) not in (_ENOENT, None)
    except (OSError, Unverifiable):
        return False
    finally:
        a.close()
        b.close()


def _diag_peer(ino: int, ck: int, timeout: float):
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
        if err == errno.ESTALE:
            return None                  # con esa cookie, no
        if err == errno.ENOENT:
            return _ENOENT               # no existe, o no hay unix_diag (diag_peer lo distingue)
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
                # Yama (ptrace_scope=3) niega PTRACE_MODE_ATTACH también con CAP_SYS_PTRACE: lo de solo lectura
                return holds_read_only(pidfd, pid, mine, theirs, cands, cloexec)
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


def _sockprotoname(pid: int, n: int) -> bytes | None:
    """El protocolo del socket de ese descriptor del proceso (el xattr system.sockprotoname de sockfs, como lsof):
    b"UNIX", b"UNIX-STREAM"… None si no se puede leer."""
    try:
        return bytes(os.getxattr(f"/proc/{pid}/fd/{n}", "system.sockprotoname")).rstrip(b"\0")
    except (OSError, AttributeError):
        return None


def _readlink_fd(pid: int, n: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/fd/{n}")
    except OSError:
        return None


def diag_all(timeout: float = DIAG_TIMEOUT_S) -> dict[int, list[int]]:
    """Todos los sockets unix que sabe sock_diag: {inodo: [inodo de su par, …]} (uno por socket con ese inodo).
    Unverifiable si no contesta."""
    req = struct.pack("=BBHIII", socket.AF_UNIX, 0, 0, 0xFFFFFFFF, 0, UDIAG_SHOW_PEER) + struct.pack("=Q", 0xFFFFFFFFFFFFFFFF)
    out: dict[int, list[int]] = {}
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(timeout)
            nl.send(struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 2, 0) + req)
            read = 0
            while read < DIAG_DUMP_MAX:
                data = nl.recv(65536)
                if not data:
                    raise Unverifiable("sock_diag: dump cut")
                read += len(data)
                off = 0
                while off + 16 <= len(data):
                    size, kind = struct.unpack_from("=IH", data, off)
                    if size < 16 or off + size > len(data):
                        raise Unverifiable("sock_diag: dump")
                    if kind == NLMSG_DONE:
                        return out
                    if kind == NLMSG_ERROR:
                        err = -struct.unpack_from("=i", data, off + 16)[0]
                        raise Unverifiable("unix_diag" if err == errno.ENOENT else
                                           f"sock_diag: {errno.errorcode.get(err, err)}")
                    if kind == SOCK_DIAG_BY_FAMILY and size >= 32:
                        ino = struct.unpack_from("=I", data, off + 20)[0]
                        peer, a = 0, off + 32
                        while a + 4 <= off + size:
                            alen, atype = struct.unpack_from("=HH", data, a)
                            if alen < 4 or a + alen > off + size:
                                break
                            if atype == UNIX_DIAG_PEER and alen >= 8:
                                peer = struct.unpack_from("=I", data, a + 4)[0]
                            a += (alen + 3) & ~3
                        out.setdefault(ino, []).append(peer)
                    off += (size + 3) & ~3
            raise Unverifiable("sock_diag: dump too big")
    except (OSError, ValueError, AttributeError) as e:
        raise Unverifiable(f"sock_diag: {e}") from None


def holds_read_only(pidfd: int, pid: int, mine: int, theirs: int, cands, cloexec: bool = False) -> str | None:
    """Lo de holds sin pidfd_getfd (kernel.yama.ptrace_scope=3), con lo que Yama no limita (PTRACE_MODE_READ): un
    descriptor del proceso que /proc dice que es «socket:[theirs]» y es un socket unix (system.sockprotoname), y en el
    volcado de sock_diag un solo socket con ese inodo, cuyo par es el mío (con la cookie, diag_peer ya dio que el par
    del mío es ese inodo). Close-on-exec por fdinfo. Sin /proc, no se puede (Unverifiable)."""
    if cands is None:
        raise Unverifiable("pidfd_getfd: EPERM, and /proc does not show its descriptors")
    tag = f"socket:[{theirs}]"
    for n in cands:
        if not (_sockprotoname(pid, n) or b"").startswith(b"UNIX"):
            continue
        socks = diag_all()
        if socks.get(theirs) != [mine]:
            return "does not hold it"     # otro socket con ese número, o su par ya no es el mío
        if _readlink_fd(pid, n) != tag:
            continue                      # ese descriptor cambió mientras se miraba
        if cloexec and _cloexec(pid, n) is not True:
            return "not close-on-exec"
        if pidfd_pid(pidfd) != pid or not alive(pidfd):
            return "gone"
        return None
    return "does not hold it"


def _socket_fds(pid: int) -> list[int] | None:
    """Los descriptores del proceso que son sockets (para el eco); None si /proc no deja verlos."""
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return None
    out = []
    for n in names:
        link = _readlink_fd(pid, int(n)) if n.isdigit() else None
        if link and link.startswith("socket:["):
            out.append(int(n))
    return sorted(out)


def strip_echo(data: bytes) -> bytes:
    """Lo que el eco de otra comprobación dejara delante de una petición del mismo proceso (ECHO_MARK y su número)."""
    while data.startswith(ECHO_MARK):
        data = data[len(ECHO_MARK) + ECHO_LEN:]
    return data


def holds_by_echo(conn: socket.socket, pidfd: int, cloexec: bool = False) -> str | None:
    """Lo de holds sin sock_diag (sin unix_diag): de los sockets del proceso, los unix del mismo tipo que esta conexión,
    conectados al socket del gate (su par se llama como el mío) y que no escuchan; por cada uno, cogido con
    pidfd_getfd, se escribe un número al azar (ECHO_MARK delante) y se mira si llega por esta conexión: el que lo trae
    es el otro extremo, y el número se lee aquí (nunca llega al proceso). Unverifiable sin pidfd_getfd."""
    pid = pidfd_pid(pidfd)
    if pid is None or not alive(pidfd):
        return "gone"
    try:
        me = conn.getsockname()
        kind = conn.getsockopt(socket.SOL_SOCKET, SO_TYPE)
    except OSError:
        return "conn"
    if not me:
        raise Unverifiable("echo: the gate's socket has no name")
    cands = _socket_fds(pid)
    numbers = cands if cands is not None else range(MAX_SCAN_FDS)
    for n in numbers:
        try:
            d = _getfd(pidfd, n)
        except OSError as e:
            if e.errno == errno.EBADF:
                continue
            if e.errno in (errno.EPERM, errno.EACCES):
                raise Unverifiable("pidfd_getfd: EPERM") from None
            if e.errno == errno.ENOSYS:
                raise Unverifiable("pidfd_getfd: ENOSYS") from None
            if e.errno == errno.ESRCH:
                return "gone"
            continue
        try:
            got = _echo_through(conn, d, me, kind)
        finally:
            os.close(d)
        if got is None:
            continue
        if not got:
            return "does not hold it"     # el número no llegó aquí: no se prueba otro (iría a otra conexión suya)
        if cloexec and _cloexec(pid, n) is not True:
            return "not close-on-exec"
        if pidfd_pid(pidfd) != pid or not alive(pidfd):
            return "gone"
        return None
    return "does not hold it"


def _echo_through(conn: socket.socket, d: int, me, kind: int) -> bool | None:
    """None si ese descriptor no es un candidato (otra familia, otro tipo, escucha o no está conectado al gate); si lo
    es, ¿el número escrito por él llegó por `conn`? (y se lee de `conn`)."""
    try:
        s = socket.socket(fileno=os.dup(d))
    except OSError:
        return None
    try:
        if s.family != socket.AF_UNIX or s.getsockopt(socket.SOL_SOCKET, SO_TYPE) != kind:
            return None
        try:
            if s.getsockopt(socket.SOL_SOCKET, SO_ACCEPTCONN):
                return None               # el que escucha (sin nombre de par: getpeername también lo descarta)
        except OSError:
            pass
        try:
            if s.getpeername() != me:
                return None
        except OSError:
            return None
        nonce = ECHO_MARK + os.urandom(ECHO_LEN)
        try:
            s.send(nonce, MSG_DONTWAIT | MSG_NOSIGNAL)
        except OSError:
            return None
        try:
            seen = conn.recv(65536, MSG_PEEK | MSG_DONTWAIT)
        except OSError:
            return False
        at = seen.find(nonce)
        if at < 0:
            return False
        try:
            conn.recv(at + len(nonce), MSG_DONTWAIT)   # lo de antes (si quedaba algo de la petición) y el número
        except OSError:
            pass
        return True
    finally:
        s.close()


def yama_scope() -> int | None:
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope", encoding="ascii", newline="\n") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def method() -> str:
    """Cómo se comprueba en este núcleo (para arx doctor): «exact» (pidfd_getfd, cookie y sock_diag), «read-only» (sin
    pidfd_getfd: ptrace_scope=3), «echo» (sin unix_diag) o «none» (ni lo uno ni lo otro)."""
    diag = _diag_answers()
    getfd = yama_scope() != 3
    if diag:
        return "exact" if getfd else "read-only"
    return "echo" if getfd else "none"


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
