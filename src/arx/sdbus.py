"""Arx · sdbus — preguntarle a systemd por una unidad sin lanzar ningún proceso (0.1.2, revisión de gatefix, punto 9).

El gate contesta a fanotify desde su hilo principal: si ese hilo lanza `systemctl show` (para saber quién es el
guardián) y el hijo abre algo que el propio gate retiene, cada uno espera al otro. Además, la revisión pidió que el gate
no tenga ningún proceso hijo. systemd atiende a root en su socket privado (/run/systemd/private) con D-Bus de igual a
igual, sin el demonio del bus: es lo que usa `systemctl` cuando corre como root. Esto es un cliente mínimo de ese
protocolo, solo con la biblioteca estándar:

  · autenticación EXTERNAL (el núcleo da el uid del socket), sin descriptores;
  · org.freedesktop.DBus.Properties: Get si de una interfaz (Unit, Service…) se quiere una propiedad y GetAll si se
    quieren varias; de la respuesta, a{sv}, solo se interpretan las pedidas;
  · el formato de D-Bus (little endian, alineación por tipo) para leer cualquier firma que systemd devuelva.

Devuelve las propiedades con los mismos nombres que `systemctl show`, como texto, para que quien llama no cambie: los
números como número, las listas de rutas separadas por espacios y las órdenes Exec* como `{ path=… ; argv[]=… ; ignore_errors=… ; pid=… ; }`.
Si algo falla (otro init, sin permiso, un systemd que contesta otra cosa), None: quien llama usa `systemctl show`.

Quién contesta: en el socket privado, el propio systemd. En cada conexión nueva, tras la autenticación, el extremo del
otro lado (su inodo, por sock_diag) tiene que estar entre los descriptores de PID 1 y en los de ningún otro proceso, y
haber entrado por el único socket en escucha de PID 1 que se llama /run/systemd/private. Quien no puede leer los
descriptores de PID 1 (el vigía del DNS) compara la identidad del socket del otro lado con la que el gate comprobó y
publicó en BUS_SEEN. Si no cuadra, la consulta no vale (None) y queda anotado (`foreign`) para el aviso. Comprobada,
la conexión se queda abierta para las consultas siguientes de este proceso (una sola, de una en una).

Verificación de 0c8abc4: lo que contesta el otro lado nunca cuelga a quien pregunta (en el gate, el hilo de la caché).
Una consulta tiene un plazo TOTAL (DEADLINE_S, con sus reintentos), no uno por lectura: un par que manda señales sin
parar o un byte cada medio segundo ya no la alarga sin fin. La línea de AUTH, como mucho AUTH_MAX bytes; un mensaje,
como mucho REPLY_MAX; la lectura es estricta: cada elemento de un array tiene que avanzar (un «a()» de longitud 8 eran
elementos de cero bytes, un bucle sin fin), nada se lee fuera del mensaje y el anidamiento tiene tope (D-Bus: 64).
"""
from __future__ import annotations

import contextlib
import functools
import os
import socket
import struct
import threading
import time

PRIVATE = "/run/systemd/private"
TIMEOUT_S = 0.8                # lo que se espera una respuesta en cada intento (la carrera de BEGIN: otro intento)
DEADLINE_S = 2.5               # lo que puede durar una consulta entera, con sus intentos
BEGIN_PAUSE_S = 0.02
HELD_AGAIN_S = (0.01, 0.02, 0.05, 0.1, 0.2)   # las pausas entre miradas a quién más tiene la conexión
TRIES = 3
AUTH_MAX = 512
REPLY_MAX = 1 << 20
LIST_MAX = 8 << 20             # la lista de unidades: unos 400 bytes cada una, y un nodo de contenedores tiene miles de montajes
MAX_DEPTH = 64
SIGNAL = 4                     # el tipo de mensaje de una señal
_ALIGN = {"y": 1, "b": 4, "n": 2, "q": 2, "i": 4, "u": 4, "x": 8, "t": 8, "d": 8, "s": 4, "o": 4, "g": 1, "h": 4,
          "a": 4, "(": 8, "{": 8, "v": 1}
_FIXED = {"y": ("<B", 1), "b": ("<I", 4), "n": ("<h", 2), "q": ("<H", 2), "i": ("<i", 4), "u": ("<I", 4),
          "x": ("<q", 8), "t": ("<Q", 8), "d": ("<d", 8), "h": ("<I", 4)}

_U32 = struct.Struct("<I")


class Error(Exception):
    pass


class Closed(Error):
    """systemd cerró la conexión sin contestar."""


class Foreign(Error):
    """Al otro lado del socket privado no está systemd."""


class Refused(Error):
    """systemd contestó con un error (la conexión sigue bien)."""


# ── el formato ───────────────────────────────────────────────────────────────
def _one_type(sig: str, i: int) -> int:
    """Dónde acaba el tipo completo que empieza en sig[i] (Error si no es un tipo completo y válido)."""
    if i >= len(sig):
        raise Error("signature")
    c = sig[i]
    if c == "a":
        return _one_type(sig, i + 1)
    if c in "({":
        close = ")" if c == "(" else "}"
        j, n = i + 1, 0
        while j < len(sig) and sig[j] != close:
            if c == "{" and n == 0 and sig[j] not in _FIXED and sig[j] not in "sog":
                raise Error("signature")       # la clave de un diccionario es un tipo básico
            j = _one_type(sig, j) + 1
            n += 1
        if j >= len(sig) or n == 0 or (c == "{" and n != 2):
            raise Error("signature")
        return j
    if c in _FIXED or c in "sogv":
        return i
    raise Error("signature")


@functools.lru_cache(maxsize=512)
def _types(sig: str) -> tuple[str, ...]:
    out, i = [], 0
    try:
        while i < len(sig):
            j = _one_type(sig, i)
            out.append(sig[i:j + 1])
            i = j + 1
    except (IndexError, RecursionError):
        raise Error("signature") from None
    return tuple(out)


class _Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.d, self.p, self.depth = data, pos, 0

    def align(self, n: int) -> None:
        self.p += (-self.p) % n
        self.need(0)

    def need(self, n: int) -> None:
        if n < 0 or self.p + n > len(self.d):
            raise Error("short")

    def read(self, t: str):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Error("too deep")
        try:
            return self._read(t)
        finally:
            self.depth -= 1

    def _read(self, t: str):
        c = t[0]
        if c not in _ALIGN:
            raise Error(f"type {t}")
        self.align(_ALIGN[c])
        if c in _FIXED:
            fmt, size = _FIXED[c]
            self.need(size)
            v = struct.unpack_from(fmt, self.d, self.p)[0]
            self.p += size
            return bool(v) if c == "b" else v
        if c in "so":
            self.need(4)
            n = struct.unpack_from("<I", self.d, self.p)[0]
            self.p += 4
            self.need(n + 1)
            v = self.d[self.p:self.p + n].decode("utf-8", "replace")
            self.p += n + 1
            return v
        if c == "g":
            self.need(1)
            n = self.d[self.p]
            self.p += 1
            self.need(n + 1)
            v = self.d[self.p:self.p + n].decode("ascii", "replace")
            self.p += n + 1
            return v
        if c == "v":
            sig = self.read("g")
            kinds = _types(sig)
            if len(kinds) != 1:
                raise Error("variant")
            return self.read(sig)
        if c == "a":
            self.need(4)
            n = struct.unpack_from("<I", self.d, self.p)[0]
            self.p += 4
            inner = t[1:]
            if _one_type(inner, 0) != len(inner) - 1:
                raise Error("array")
            self.align(_ALIGN[inner[0]])
            self.need(n)
            end = self.p + n
            out = []
            while self.p < end:
                before = self.p
                out.append(self.read(inner))
                if self.p <= before:          # elementos que no ocupan nada: un bucle sin fin
                    raise Error("empty element")
            if self.p != end:
                raise Error("array")
            if inner[0] == "{":
                return dict(out)
            return out
        if c in "({":
            if _one_type(t, 0) != len(t) - 1:
                raise Error("struct")
            return tuple(self.read(x) for x in _types(t[1:-1]))
        raise Error(f"type {t}")

    def skip(self, t: str) -> None:
        """Pasa por encima de un valor sin interpretarlo: un array, por lo que dice que mide. Los mismos límites que `read`:
        nada fuera del mensaje, y un tipo que no es válido no se salta."""
        c = t[0]
        size = _FIXED[c][1] if c in _FIXED else 0
        if size:
            self.p += (-self.p) % size + size
            self.need(0)
        elif c == "v":
            kinds = _types(self.read("g"))
            if len(kinds) != 1:
                raise Error("variant")
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise Error("too deep")
            self.skip(kinds[0])
            self.depth -= 1
        elif c == "a":
            self.p += (-self.p) % 4 + 4
            self.need(0)
            n = _U32.unpack_from(self.d, self.p - 4)[0]
            self.p += (-self.p) % _ALIGN[t[1]] + n
            self.need(0)
        elif c in "({":
            self.align(8)
            for x in _types(t[1:-1]):
                self.skip(x)
        else:
            self.read(t)

    def pick(self, names) -> dict:
        """De un a{sv}, solo esas claves: una unidad son cientos de propiedades y quien pregunta quiere tres."""
        self.align(4)
        self.need(4)
        n = _U32.unpack_from(self.d, self.p)[0]
        self.p += 4
        self.align(8)
        self.need(n)
        end, out = self.p + n, {}
        while self.p < end:
            self.align(8)
            key = self.read("s")
            if key in names:
                out[key] = self.read("v")
            else:
                self.skip("v")
        if self.p != end or end != len(self.d):
            raise Error("array")
        return out


class _Writer:
    def __init__(self):
        self.b = bytearray()

    def align(self, n: int) -> None:
        self.b += b"\0" * ((-len(self.b)) % n)

    def write(self, t: str, v) -> None:
        c = t[0]
        self.align(_ALIGN[c])
        if c in _FIXED:
            self.b += struct.pack(_FIXED[c][0], int(v))
        elif c in "so":
            raw = str(v).encode()
            self.b += struct.pack("<I", len(raw)) + raw + b"\0"
        elif c == "g":
            raw = str(v).encode()
            self.b += bytes([len(raw)]) + raw + b"\0"
        elif c == "v":
            sig, val = v
            self.write("g", sig)
            self.write(sig, val)
        elif c in "({":
            self.align(8)
            for x, y in zip(_types(t[1:-1]), v):
                self.write(x, y)
        elif c == "a":
            inner = t[1:]
            self.b += b"\0\0\0\0"
            at = len(self.b) - 4
            self.align(_ALIGN[inner[0]])
            start = len(self.b)
            for x in v:
                self.write(inner, x)
            struct.pack_into("<I", self.b, at, len(self.b) - start)
        else:
            raise Error(f"type {t}")


def _message(serial: int, path: str, iface: str, member: str, sig: str, args: list) -> bytes:
    body = _Writer()
    for t, v in zip(_types(sig), args):
        body.write(t, v)
    fields = [(1, ("o", path)), (2, ("s", iface)), (3, ("s", member)), (6, ("s", "org.freedesktop.systemd1"))]
    if sig:
        fields.append((8, ("g", sig)))
    h = _Writer()
    h.b += b"l" + bytes([1, 0, 1]) + struct.pack("<II", len(body.b), serial)
    h.write("a(yv)", fields)
    h.align(8)
    return bytes(h.b) + bytes(body.b)


# lo que quien sigue unas unidades quiere saber de las señales que pasan por la conexión (follow, heard)
_heard: dict = {"words": (), "last": None}


def follow(units) -> None:
    """Desde ahora se apunta si pasa una señal que nombra a una de esas unidades, o que systemd vuelve a leerlas todas.
    Las señales llegan por la conexión de este proceso, que por eso se conserva."""
    keep_open()
    _heard["words"] = (b"\0Reloading\0", *(unit_path(u).encode() + b"\0" for u in units))


def heard() -> object:
    """Una marca que es otra cada vez que pasa una, o que se corta la conexión por la que llegan: quien sigue las unidades guarda la
    última que vio y la compara."""
    return _heard["last"]


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline")
    return left


def _recv_message(s: socket.socket, deadline: float, most: int = REPLY_MAX) -> tuple[int, dict, bytes]:
    """(tipo, campos de cabecera, cuerpo) del siguiente mensaje."""
    head = _recv_exact(s, 16, deadline)
    if head[0:1] != b"l":
        raise Error("big endian")
    mtype = head[1]
    body_len, _serial, fields_len = struct.unpack_from("<III", head, 4)
    rest_len = fields_len + ((-(16 + fields_len)) % 8) + body_len
    if rest_len > most:
        raise Error("too big")
    data = head + _recv_exact(s, rest_len, deadline)
    if mtype == SIGNAL:                 # systemd manda a cada conexión las de todas las unidades: no se interpretan
        if any(word in data for word in _heard["words"]):
            _heard["last"] = object()
        return mtype, {}, b""
    r = _Reader(data, 12)
    fields = dict(r.read("a(yv)"))
    r.align(8)
    if r.p + body_len != len(data):
        raise Error("length")
    return mtype, fields, data[r.p:r.p + body_len]


def _recv_exact(s: socket.socket, n: int, deadline: float) -> bytes:
    out = b""
    while len(out) < n:
        s.settimeout(min(TIMEOUT_S, _left(deadline)))
        chunk = s.recv(min(n - len(out), 65536))
        if not chunk:
            raise Closed("closed")
        out += chunk
    return out


def unit_path(unit: str) -> str:
    """La ruta del objeto de una unidad (cada byte que no es letra ni cifra, «_xx»)."""
    out = []
    for i, ch in enumerate(unit.encode()):
        if (48 <= ch <= 57 and i > 0) or 65 <= ch <= 90 or 97 <= ch <= 122:
            out.append(chr(ch))
        else:
            out.append("_%02x" % ch)
    return "/org/freedesktop/systemd1/unit/" + "".join(out)


# ── lo que se pregunta ───────────────────────────────────────────────────────
def _peer_pid(s: socket.socket) -> int | None:
    """El pid del otro extremo (SO_PEERCRED, Linux); None donde no se puede saber."""
    opt = getattr(socket, "SO_PEERCRED", None)
    if opt is None:
        return None
    try:
        return struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, opt, struct.calcsize("3i")))[0]
    except (OSError, struct.error):
        return None


# ── quién está al otro lado del socket privado ───────────────────────────────
BUS_SEEN = "/run/arx/systemd-bus"   # la identidad del socket privado que el gate comprobó (la lee el vigía del DNS)
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST, NLM_F_DUMP = 1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
UDIAG_SHOW_NAME, UDIAG_SHOW_VFS, UDIAG_SHOW_PEER = 0x01, 0x02, 0x04
UNIX_DIAG_NAME, UNIX_DIAG_VFS, UNIX_DIAG_PEER = 0, 1, 2
TCP_LISTEN = 10
DUMP_MAX = 1 << 20                # lo más que se lee de un volcado de sock_diag
DIAG_TIMEOUT_S = 0.5
FOREIGN_KEEP_S = 600.0            # lo que cuenta un «no es systemd» para quien decide si puede preguntar de otro modo
CHANGING_KEEP_S = 5.0
_bus: dict = {"vfs": None, "foreign": None, "changing": None}


def _diag(ino: int, show: int, timeout: float = DIAG_TIMEOUT_S) -> dict[int, bytes] | None:
    """Los atributos que da sock_diag del socket unix con ese inodo (de esta red); None si no se pudo."""
    fam = getattr(socket, "AF_NETLINK", None)
    if fam is None or not ino or ino > 0xFFFFFFFF:
        return None
    req = struct.pack("=BBHIII2I", socket.AF_UNIX, 0, 0, 0xFFFFFFFF, ino, show, 0xFFFFFFFF, 0xFFFFFFFF)
    try:
        with socket.socket(fam, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.settimeout(max(0.01, min(DIAG_TIMEOUT_S, timeout)))
            nl.send(struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, 1, 0) + req)
            data = nl.recv(8192)
    except (OSError, ValueError):
        return None
    if len(data) < 32:
        return None
    size, kind = struct.unpack_from("=IH", data, 0)
    if kind != SOCK_DIAG_BY_FAMILY or not 32 <= size <= len(data) or struct.unpack_from("=I", data, 20)[0] != ino:
        return None
    attrs, off = {}, 32
    while off + 4 <= size:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4 or off + alen > size:
            break
        attrs[atype] = data[off + 4:off + alen]
        off += (alen + 3) & ~3
    return attrs


def _peer_inode(s: socket.socket, timeout: float = DIAG_TIMEOUT_S) -> int | None:
    """El inodo del socket del otro lado (sock_diag, UDIAG_SHOW_PEER)."""
    try:
        own = os.fstat(s.fileno()).st_ino
    except OSError:
        return None
    raw = (_diag(own, UDIAG_SHOW_PEER, timeout) or {}).get(UNIX_DIAG_PEER)
    peer = struct.unpack("=I", raw[:4])[0] if raw and len(raw) >= 4 else 0
    return peer or None


def _vfs_of(ino: int, timeout: float = DIAG_TIMEOUT_S) -> tuple[int, int] | None:
    """(inodo, dispositivo) del fichero del socket por el que se conectó el del otro lado: el extremo aceptado lleva la
    dirección del que escucha."""
    raw = (_diag(ino, UDIAG_SHOW_VFS, timeout) or {}).get(UNIX_DIAG_VFS)
    if not raw or len(raw) < 8:
        return None
    vino, vdev = struct.unpack("=II", raw[:8])
    return (vino, vdev) if vino else None


def _pid1_holds(ino: int, proc: str = "/proc") -> bool | None:
    """¿Ese socket es uno de los descriptores de PID 1? None si no se pueden leer: sin permiso de ptrace sobre PID 1, la
    lista de /proc/1/fd sí se ve (es de root) pero cada enlace da EACCES."""
    want = f"socket:[{ino}]"
    try:
        names = os.listdir(f"{proc}/1/fd")
    except OSError:
        return None
    for name in names:
        try:
            if os.readlink(f"{proc}/1/fd/{name}") == want:
                return True
        except PermissionError:
            return None
        except OSError:
            continue                    # cerrado entre medias
    return False


def _pid1_exact(s: socket.socket) -> bool | None:
    """¿PID 1 tiene AHORA el otro extremo de `s`? (peerid.holds con un pidfd de PID 1). None si no se puede saber. Solo
    leyendo: coger un descriptor de PID 1 pide el permiso de adjuntarse a él, que el gate no da a una orden mientras PID 1
    le guarda un valor (bpflsm.PID1_HOLDS)."""
    try:
        from arx.modules import peerid
    except ImportError:
        return None
    pidfd = None
    try:
        pidfd = os.pidfd_open(1) if hasattr(os, "pidfd_open") else None
        if pidfd is None:
            return None
        return peerid.holds(s, pidfd, reading=True) is None
    except (OSError, peerid.Unverifiable):
        return None
    finally:
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)


def _attrs(data: bytes, off: int, end: int) -> dict[int, bytes]:
    out = {}
    while off + 4 <= end:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4 or off + alen > end:
            break
        out[atype] = data[off + 4:off + alen]
        off += (alen + 3) & ~3
    return out


def _listeners(timeout: float = DIAG_TIMEOUT_S) -> list[tuple[int, str, tuple[int, int] | None]] | None:
    """(inodo, nombre, (inodo, dispositivo) de su fichero) de cada socket unix en escucha de esta red, por sock_diag en
    volcado; None si no se pudo leer entero."""
    fam = getattr(socket, "AF_NETLINK", None)
    if fam is None:
        return None
    req = struct.pack("=BBHIII2I", socket.AF_UNIX, 0, 0, 1 << TCP_LISTEN, 0, UDIAG_SHOW_NAME | UDIAG_SHOW_VFS,
                      0xFFFFFFFF, 0xFFFFFFFF)
    out, got, end = [], 0, time.monotonic() + max(0.01, timeout)
    try:
        with socket.socket(fam, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as nl:
            nl.send(struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 2, 0) + req)
            while True:
                nl.settimeout(max(0.01, end - time.monotonic()))
                data = nl.recv(65536)
                got += len(data)
                if not data or got > DUMP_MAX:
                    return None
                off = 0
                while off + 16 <= len(data):
                    size, kind = struct.unpack_from("=IH", data, off)
                    if size < 16 or off + size > len(data):
                        return None
                    if kind == NLMSG_DONE:
                        return out
                    if kind == NLMSG_ERROR:
                        return None
                    if kind == SOCK_DIAG_BY_FAMILY and size >= 32:
                        ino = struct.unpack_from("=I", data, off + 20)[0]
                        attrs = _attrs(data, off + 32, off + size)
                        raw = attrs.get(UNIX_DIAG_NAME, b"")
                        name = raw.split(b"\0", 1)[0].decode("utf-8", "replace") if raw[:1] != b"\0" else ""
                        vraw = attrs.get(UNIX_DIAG_VFS)
                        vfs = struct.unpack("=II", vraw[:8]) if vraw and len(vraw) >= 8 else None
                        out.append((ino, name, vfs))
                    off += (size + 3) & ~3
    except (OSError, ValueError, struct.error):
        return None


def _pid1_sockets(proc: str = "/proc") -> set[int] | None:
    """Los inodos de los sockets que PID 1 tiene abiertos; None si no se pueden leer."""
    out = set()
    try:
        names = os.listdir(f"{proc}/1/fd")
    except OSError:
        return None
    for name in names:
        try:
            target = os.readlink(f"{proc}/1/fd/{name}")
        except PermissionError:
            return None
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]") and target[8:-1].isdigit():
            out.add(int(target[8:-1]))
    return out


def _unique_listener(vfs: tuple[int, int], proc: str = "/proc", timeout: float = DIAG_TIMEOUT_S) -> bool | None:
    """¿Hay un único socket en escucha llamado PRIVATE entre los de PID 1, y es por el que entró la conexión (su
    fichero, `vfs`)? Un nombre así lo conserva el de systemd aunque lo muevan: otro con ese nombre da dos. None si no se
    pudo saber."""
    found = _listeners(timeout)
    mine = _pid1_sockets(proc)
    if found is None or mine is None:
        return None
    named = [v for ino, name, v in found if name == PRIVATE and ino in mine]
    if not named:
        return None
    return len(named) == 1 and named[0] == vfs


def _holders(ino: int, proc: str = "/proc") -> dict[tuple[str, str], bool] | None:
    """{(pid, arranque): si es hijo de PID 1} de los procesos, además de PID 1, que tienen ese socket. None si algún
    proceso no se deja leer."""
    want = f"socket:[{ino}]"
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit() and p != "1"]
    except OSError:
        return None
    out = {}
    for pid in pids:
        try:
            dfd = os.open(f"{proc}/{pid}/fd", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except PermissionError:
            return None
        except OSError:
            continue                    # terminó entre medias
        try:
            for name in os.listdir(dfd):
                try:
                    if os.readlink(name, dir_fd=dfd) != want:
                        continue
                except PermissionError:
                    return None
                except OSError:
                    continue
                parent, started = _parent_and_start(pid, proc)
                out[(pid, started)] = parent in ("1", "")   # sin padre: acabó entre medias
                break
        except OSError:
            continue
        finally:
            os.close(dfd)
    return out


def _parent_and_start(pid: str, proc: str = "/proc") -> tuple[str, str]:
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            rest = f.read(4096).rsplit(b")", 1)[1].split()
        return rest[1].decode("ascii"), rest[19].decode("ascii")
    except (OSError, IndexError, ValueError):
        return "", ""


def _is_pid1_itself(pid: str) -> bool:
    """¿Ese proceso es todavía systemd, con la misma memoria? (el hijo de posix_spawn hasta su exec)."""
    try:
        from arx.modules import heldfds
    except ImportError:
        return False
    return heldfds.same_memory(1, int(pid)) is True


def _held_elsewhere(ino: int, proc: str = "/proc", deadline: float | None = None) -> bool | None:
    """¿Tiene ese socket algún proceso además de PID 1? (quien contestara en lugar de systemd tendría que tener la
    conexión para leerla y escribirla). None si no se pudo saber.

    Cada vez que systemd lanza una unidad, su hijo tiene una copia de todos los descriptores de PID 1 hasta el exec
    (medido en systemd 257: hasta 3 ms). Por eso lo visto se mira otra vez, con pausas: vale que no lo tenga nadie en
    una mirada entera, y cuenta quien lo conserve en todas. Si en cada una lo tenía otro hijo de PID 1, no se sabe."""
    first, others, whole = None, False, False
    for pause in (0.0, *HELD_AGAIN_S):
        if pause:
            if deadline is not None and time.monotonic() + pause >= deadline:
                break
            time.sleep(pause)
        seen = _holders(ino, proc)
        if seen is None:
            return None
        if proc == "/proc":
            seen = {k: child for k, child in seen.items() if not (child and _is_pid1_itself(k[0]))}
        if not seen:
            return False
        others = others or not all(seen.values())
        first = set(seen) if first is None else first & set(seen)
    else:
        whole = True
    if others or (first and whole):
        return True
    _bus["changing"] = time.monotonic()
    return None


def _owner_ok(st) -> bool:
    """De root y sin escritura para nadie más."""
    return st.st_uid == 0 and not st.st_mode & 0o022


def published(path: str | None = None) -> tuple[int, int] | None:
    """La identidad que el gate comprobó (BUS_SEEN): de root, sin escritura para nadie más; None si no está."""
    import json
    path = path or BUS_SEEN
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _owner_ok(st) or st.st_size > 4096:
            return None
        got = json.loads(os.read(fd, 4096).decode("utf-8", "replace"))
        vfs = got.get("vfs") if isinstance(got, dict) else None
        if isinstance(vfs, list) and len(vfs) == 2 and all(isinstance(x, int) and x >= 0 for x in vfs):
            return (vfs[0], vfs[1])
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return None


def publish(path: str | None = None) -> bool:
    """En el gate: deja en BUS_SEEN la identidad que comprobó (si no está ya). True si está al día."""
    import json
    path = path or BUS_SEEN
    vfs = _bus["vfs"]
    if vfs is None:
        return False
    if published(path) == vfs:
        return True
    from arx import config
    try:
        config.write_file(path, json.dumps({"vfs": list(vfs), "at": time.time()}), 0o644)
        return True
    except OSError:
        return False


def _foreign(why: str, **extra) -> Foreign:
    _bus["foreign"] = {"at": time.time(), "mono": time.monotonic(), "why": why, **extra}
    return Foreign(why)


def foreign(within: float = FOREIGN_KEEP_S) -> dict | None:
    """El último «al otro lado no está systemd», si fue en los últimos `within` segundos."""
    f = _bus["foreign"]
    if not f or time.monotonic() - f["mono"] > within:
        return None
    return dict(f)


def unsettled(within: float = CHANGING_KEEP_S) -> bool:
    """¿Se vio hace nada la conexión en hijos de PID 1, cada vez en otro? No se acusa a nadie, pero lo que contestara
    `systemctl` por el mismo socket tampoco vale."""
    at = _bus["changing"]
    return at is not None and time.monotonic() - at <= within


def verified() -> tuple[int, int] | None:
    """La identidad del socket privado comprobada en este proceso (por los descriptores de PID 1)."""
    return _bus["vfs"]


def path_identity(path: str | None = None) -> tuple[int, int] | None:
    """(inodo, dispositivo con la codificación del núcleo, la de sock_diag) del fichero que hay ahora en PRIVATE."""
    try:
        st = os.stat(path or PRIVATE)
    except OSError:
        return None
    return st.st_ino, (os.major(st.st_dev) << 20) | os.minor(st.st_dev)


def _check_peer(s: socket.socket, deadline: float | None = None, proc: str = "/proc") -> None:
    """Que quien contesta en el socket privado sea systemd. Con permiso sobre PID 1: el extremo del otro lado es suyo y
    de nadie más, y entró por su único socket en escucha llamado PRIVATE (las dos cosas, en cada conexión nueva: la
    conexión comprobada se conserva, así que es un volcado de sock_diag por conexión). Sin él: el socket es el que el
    gate comprobó. Si no se puede saber, Error; si no lo es, Foreign."""
    deadline = time.monotonic() + DEADLINE_S if deadline is None else deadline
    peer = _peer_inode(s, _left(deadline))
    if peer is None:
        raise Error("diag")
    held = _pid1_holds(peer, proc)
    if held and proc == "/proc":
        # V1 (peerid): el número de inodo que da /proc no identifica un socket (32 bits, común a todas las familias):
        # que lo que tiene PID 1 sea un socket unix, y en sock_diag uno solo con ese número cuyo par es el nuestro (con
        # la cookie del nuestro). Sin con qué, lo de antes
        exact = _pid1_exact(s)
        if exact is not None:
            held = exact
    if held is False:
        raise _foreign("not_pid1", peer=peer)
    vfs = _vfs_of(peer, _left(deadline))
    if held:
        if vfs is None:
            raise Error("diag")
        unique = _unique_listener(vfs, proc, _left(deadline))
        if unique is None:
            raise Error("unverified")
        if not unique:
            raise _foreign("listener", peer=peer)
        other = _held_elsewhere(peer, proc, deadline)
        if other is None:
            raise Error("unverified")
        if other:
            raise _foreign("held_elsewhere", peer=peer)
        _bus["vfs"] = vfs
        return
    want = published()
    if want is None or vfs is None:
        raise Error("unverified")
    if vfs != want:
        raise _foreign("not_verified", peer=peer)


def _connect(path: str, deadline: float) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(min(TIMEOUT_S, _left(deadline)))
        s.connect(path)
        if path == PRIVATE and _peer_pid(s) != 1:
            raise _foreign("peer_pid")
        s.sendall(b"\0AUTH EXTERNAL " + str(os.geteuid()).encode().hex().encode() + b"\r\n")
        line = b""
        while not line.endswith(b"\r\n"):
            if len(line) > AUTH_MAX:
                raise Error("auth")
            s.settimeout(min(TIMEOUT_S, _left(deadline)))
            chunk = s.recv(AUTH_MAX + 1 - len(line))
            if not chunk:
                raise Error("auth")
            line += chunk
        if not line.startswith(b"OK ") or len(line) > AUTH_MAX:
            raise Error("auth")
        if path == PRIVATE:
            _check_peer(s, deadline)   # tras el OK: quien contesta ya aceptó la conexión (su extremo está en sus descriptores)
        s.sendall(b"BEGIN\r\n")
        # medido en systemd 257: si el primer mensaje llega con BEGIN o justo detrás, a veces no contesta nunca (3 de 10
        # llamadas); con una pausa breve, todas. Y si aun así no contesta, `show` lo intenta otra vez con otra conexión
        time.sleep(min(BEGIN_PAUSE_S, _left(deadline)))
    except BaseException:
        s.close()
        raise
    return s


# systemd manda todas sus señales a quien esté en su socket privado, las pida o no, y guarda en PID 1 las que no se leen:
# la conexión solo se conserva en el proceso que dice que va a seguir preguntando (keep_open), y no si deja de hacerlo
REST_S = 60.0
_live: dict = {"s": None, "serial": 0, "pid": None, "path": None, "keep": None, "used": 0.0}
_live_lock = threading.Lock()


def keep_open() -> None:
    """Este proceso pregunta a systemd a menudo: su conexión comprobada se conserva de una consulta a otra. Un hijo suyo
    lo dice por su cuenta."""
    _live["keep"] = os.getpid()


def rest(after: float = REST_S) -> None:
    """Cierra la conexión conservada si hace `after` segundos que nadie pregunta por ella. Si está en uso, nada."""
    if _live["s"] is None or not _live_lock.acquire(blocking=False):
        return
    try:
        if time.monotonic() - _live["used"] >= after:
            _drop_live()
    finally:
        _live_lock.release()


def _drop_live() -> None:
    s, _live["s"] = _live["s"], None
    _where.clear()                     # otra conexión puede ser otra versión de systemd
    _heard["last"] = object()          # lo que hubiera en camino por ella ya no llega
    if s is not None:
        try:
            s.close()
        except OSError:
            pass


def forget_connection() -> None:
    """Cierra la conexión comprobada (la siguiente consulta abre otra y la vuelve a comprobar)."""
    with _live_lock:
        _drop_live()


@contextlib.contextmanager
def _session(path: str, deadline: float):
    """(socket, siguiente número de serie) para una consulta. En PRIVATE, la conexión ya comprobada de este proceso (o
    una nueva, que se comprueba); cualquier fallo que no sea un error de systemd la cierra, y también el final de la
    consulta si el proceso no la conserva (keep_open). Si otro hilo la está usando, o en otra ruta, una conexión para
    esta consulta."""
    if path != PRIVATE or not _live_lock.acquire(blocking=False):
        # otra ruta, o la conexión de este proceso ocupada por otro hilo (quien decide una parada no espera a nadie):
        # una conexión para esta consulta, comprobada igual
        with _connect(path, deadline) as s:
            n = [0]

            def nxt() -> int:
                n[0] += 1
                return n[0]
            yield s, nxt
        return
    try:
        if _live["s"] is not None and _live["pid"] != os.getpid():
            _live["s"] = None           # heredada de un fork: no es de este proceso
        if _live["s"] is not None and _live["path"] != path:
            _drop_live()
        if _live["s"] is None:
            _live.update(s=_connect(path, deadline), serial=0, pid=os.getpid(), path=path)

        def nxt() -> int:
            _live["serial"] = (_live["serial"] % 0xFFFFFFF0) + 1
            return _live["serial"]
        try:
            yield _live["s"], nxt
        except Refused:
            raise
        except BaseException:
            _drop_live()
            raise
        finally:
            _live["used"] = time.monotonic()
            if _live["keep"] != os.getpid():
                _drop_live()
    finally:
        _live_lock.release()


def _fetch(s: socket.socket, nxt, deadline: float, wants) -> list:
    """Lo que contesta systemd a [(objeto, interfaz, propiedades)], todo en una ida y vuelta: un diccionario con las que haya
    de esas propiedades, o el error (Refused) que dio. De una sola propiedad se pide esa; de varias, la interfaz entera,
    para que todas sean del mismo instante."""
    wants = [(obj, iface, tuple(names)) for obj, iface, names in wants]
    serials = {nxt(): k for k in range(len(wants))}
    msgs = [_get_message(obj, iface, names[0]) if len(names) == 1 else _all_message(obj, iface) for obj, iface, names in wants]
    s.settimeout(min(TIMEOUT_S, _left(deadline)))
    s.sendall(b"".join(m[:8] + _U32.pack(n) + m[12:] for n, m in zip(serials, msgs)))
    out: list = [None] * len(wants)
    left = set(serials)
    while left:
        mtype, fields, body = _recv_message(s, deadline)   # el plazo es de la consulta: un río de señales no la alarga
        n = fields.get(5)
        if n not in left:
            continue                    # una señal u otra cosa: no es nuestra respuesta
        k = serials[n]
        names = wants[k][2]
        one = len(names) == 1
        if mtype == 3:
            out[k] = Refused(str(fields.get(4) or "error"))
        elif mtype != 2 or fields.get(8) != ("v" if one else "a{sv}"):
            raise Error("reply")
        else:
            out[k] = {names[0]: _Reader(body).read("v")} if one else _Reader(body).pick(names)
        left.discard(n)
    return out


def _get_all(s: socket.socket, nxt, path: str, iface: str, names, deadline: float) -> dict:
    """De la interfaz entera de un objeto, esas propiedades (Refused si systemd dice que no)."""
    names = tuple(names)
    got = _fetch(s, nxt, deadline, [(path, iface, names if len(names) != 1 else names * 2)])[0]
    if isinstance(got, Refused):
        raise got
    return got


def _text(name: str, v) -> str:
    """Como lo escribe `systemctl show`."""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return v
    if isinstance(v, list) and v and all(isinstance(x, int) for x in v) and name in ("InvocationID",):
        return bytes(v).hex()
    if isinstance(v, list) and name.startswith("Exec"):
        parts = []
        for e in v:
            if isinstance(e, tuple) and len(e) >= 2 and isinstance(e[1], list):
                # a(sasbttttuii), en el orden y con los nombres de `systemctl show`: quien lee una forma lee la otra
                skip = f" ignore_errors={'yes' if e[2] else 'no'} ;" if len(e) > 2 and isinstance(e[2], bool) else ""
                pid = f" pid={e[7]} ;" if len(e) > 7 and isinstance(e[7], int) else ""
                parts.append("{ path=%s ; argv[]=%s ;%s%s }" % (e[0], " ".join(str(a) for a in e[1]), skip, pid))
        return " ".join(parts)
    if isinstance(v, list):
        return " ".join(str(x) for x in v if not isinstance(x, (list, tuple, dict)))
    return ""


# la interfaz del tipo de unidad, por su sufijo: ahí viven las propiedades de recursos (MemoryHigh, TasksMax…) y las
# propias del tipo (MainPID en Service, Listen en Socket). Revisión R1 de rendimiento: preguntar siempre por Service
# dejaba sin respuesta a un slice (system.slice: sus topes están en …systemd1.Slice)
_TYPE_IFACES = {"service": "Service", "slice": "Slice", "scope": "Scope", "socket": "Socket", "mount": "Mount",
                "swap": "Swap", "timer": "Timer", "path": "Path", "automount": "Automount", "device": "Device",
                "target": "Target"}


def type_iface(unit: str) -> str:
    """«arx.service» → org.freedesktop.systemd1.Service; «system.slice» → …Slice (sin sufijo conocido, Service)."""
    kind = unit.rsplit(".", 1)[-1] if "." in unit else ""
    return "org.freedesktop.systemd1." + _TYPE_IFACES.get(kind, "Service")


UNIT_IFACE = "org.freedesktop.systemd1.Unit"
_where: dict = {}              # (socket, interfaz del tipo, propiedad) → la interfaz que la tiene, o "" si ninguna; vale para una conexión


def _show_once(units: tuple[str, ...], props: tuple[str, ...], path: str, deadline: float) -> dict:
    out = {}
    with _session(path, deadline) as (s, nxt):
        rows = [(unit, unit_path(unit), type_iface(unit)) for unit in units]
        wants, of = [], []
        for unit, obj, kind in rows:
            at = [_where.get((path, kind, p)) for p in props]
            for iface in (UNIT_IFACE, kind) if None not in at else ():
                names = tuple(p for p, w in zip(props, at) if w == iface)
                if names:
                    wants.append((obj, iface, names))
                    of.append(unit)
            if None not in at:
                out[unit] = {}
        for unit, (_obj, _iface, names), got in zip(of, wants, _fetch(s, nxt, deadline, wants)):
            if isinstance(got, Refused) or len(got) != len(set(names)):
                out[unit] = None        # ya no es como era: se mira otra vez dónde está cada una
            elif out[unit] is not None:
                out[unit].update(got)
        for unit, obj, kind in rows:
            if out.get(unit) is not None:
                continue
            here = _get_all(s, nxt, obj, UNIT_IFACE, props, deadline)
            there: dict = {}
            rest = [p for p in props if p not in here]
            _where.update({(path, kind, p): UNIT_IFACE for p in here})
            if rest:
                try:
                    there = _get_all(s, nxt, obj, kind, rest, deadline)
                    _where.update({(path, kind, p): kind if p in there else "" for p in rest})
                except Refused:
                    pass
            out[unit] = {**there, **here}
    return {unit: {p: _text(p, out[unit][p]) for p in props if p in out[unit]} for unit in units}


def _tries(once):
    """Lo que devuelva `once(deadline)`, con sus intentos y todo dentro de DEADLINE_S; None si no se pudo."""
    deadline = time.monotonic() + DEADLINE_S
    for _ in range(TRIES):
        try:
            return once(deadline)
        except (TimeoutError, socket.timeout, Closed, ConnectionError):
            if time.monotonic() >= deadline:
                return None
            continue                    # la carrera de BEGIN (o una conexión cortada): otra conexión
        except (OSError, ValueError, IndexError, KeyError, TypeError, struct.error, RecursionError, Error):
            return None
    return None


def show_many(units, props: tuple[str, ...], path: str = PRIVATE) -> dict | None:
    """{unidad: {propiedad: texto}} de varias unidades por una sola conexión (la caché del gate); None si no se pudo."""
    units = tuple(units)
    return _tries(lambda deadline: _show_once(units, props, path, deadline))


PROPERTIES = "org.freedesktop.DBus.Properties"


@functools.lru_cache(maxsize=64)
def _all_message(obj: str, iface: str) -> bytes:
    return _message(0, obj, PROPERTIES, "GetAll", "s", [iface])


@functools.lru_cache(maxsize=256)
def _get_message(obj: str, iface: str, name: str) -> bytes:
    return _message(0, obj, PROPERTIES, "Get", "ss", [iface, name])


def ask(questions, path: str = PRIVATE) -> list | None:
    """El valor de unas propiedades sueltas, [(objeto, interfaz, propiedad)], en una sola ida y vuelta: en ese orden, None
    la que systemd no tenga. None si no se pudo preguntar. Pedirle a systemd una unidad entera son cientos de propiedades,
    y algunas las calcula en ese momento; tres sueltas no cuestan nada, ni aquí ni allí."""
    questions = tuple(questions)

    def once(deadline: float) -> list:
        with _session(path, deadline) as (s, nxt):
            serials = [nxt() for _ in questions]
            s.settimeout(min(TIMEOUT_S, _left(deadline)))
            s.sendall(b"".join(m[:8] + struct.pack("<I", n) + m[12:]
                               for n, m in zip(serials, (_get_message(*q) for q in questions))))
            got: dict = {}
            while len(got) < len(serials):
                mtype, fields, body = _recv_message(s, deadline)
                n = fields.get(5)
                if n not in serials:
                    continue                # una señal u otra cosa: no es nuestra respuesta
                if mtype != 3 and (mtype != 2 or fields.get(8) != "v"):
                    raise Error("reply")
                got[n] = None if mtype == 3 else _Reader(body).read("v")
            return [got[n] for n in serials]
    return _tries(once)


def show_raw(units, props: tuple[str, ...], iface: str = "org.freedesktop.systemd1.Unit",
             path: str = PRIVATE) -> dict | None:
    """{unidad: {propiedad: valor tal cual}} de una interfaz de systemd (p. ej. Socket: `Listen`, a(ss)), por una sola
    conexión; una unidad sin esa interfaz (o que no existe) no sale. None si no se pudo preguntar."""
    units = tuple(units)

    def once(deadline: float) -> dict:
        out = {}
        with _session(path, deadline) as (s, nxt):
            for unit in units:
                try:
                    got = _get_all(s, nxt, unit_path(unit), iface, props, deadline)
                except Refused:
                    continue
                out[unit] = {p: got[p] for p in props if p in got}
        return out
    return _tries(once)


MANAGER = ("/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")


def _call_once(path: str, deadline: float, obj: str, iface: str, member: str, sig: str, args: list, reply: str,
               most: int = REPLY_MAX):
    with _session(path, deadline) as (s, nxt):
        serial = nxt()
        s.settimeout(min(TIMEOUT_S, _left(deadline)))
        s.sendall(_message(serial, obj, iface, member, sig, args))
        while True:
            mtype, fields, body = _recv_message(s, deadline, most)
            if fields.get(5) != serial:
                continue                    # una señal u otra cosa: no es nuestra respuesta
            if mtype == 3:
                raise Refused(str(fields.get(4) or "error"))
            if mtype != 2 or fields.get(8) != reply:
                raise Error("reply")
            return _Reader(body).read(reply)


def _call(obj: str, iface: str, member: str, sig: str, args: list, reply: str, path: str = PRIVATE, most: int = REPLY_MAX):
    """Una llamada a systemd con el mismo plazo total y los mismos reintentos que `show_many`; None si no se pudo."""
    return _tries(lambda deadline: _call_once(path, deadline, obj, iface, member, sig, args, reply, most))


def list_jobs(path: str = PRIVATE, ids: bool = False) -> list[tuple] | None:
    """Los trabajos pendientes de systemd, [(unidad, tipo)] (lo que dice `systemctl list-jobs`), o con `ids`
    [(id, unidad, tipo)], sin lanzar ningún proceso; None si no se pudo."""
    got = _call(*MANAGER, "ListJobs", "", [], "a(usssoo)", path=path)
    if not isinstance(got, list):
        return None
    rows = [j for j in got if isinstance(j, tuple) and len(j) >= 3]
    if ids:
        return [(int(j[0]), str(j[1]), str(j[2])) for j in rows]
    return [(str(j[1]), str(j[2])) for j in rows]


def list_units(patterns, path: str = PRIVATE) -> list[str] | None:
    """Las unidades que systemd tiene cargadas con un nombre de esos (`*.service`…), en marcha o no; None si no se pudo.
    Una consulta por nombre, cada una con su plazo."""
    out: list[str] = []
    for p in patterns:
        got = _call(*MANAGER, "ListUnitsByPatterns", "asas", [[], [p]], "a(ssssssouso)", path=path, most=LIST_MAX)
        if not isinstance(got, list):
            return None
        out += [str(u[0]) for u in got if isinstance(u, tuple) and u]
    return out


def system_state(path: str = PRIVATE) -> str | None:
    """El estado del gestor (SystemState: running, degraded, stopping…); None si no se pudo."""
    got = _call(MANAGER[0], PROPERTIES, "Get", "ss", [MANAGER[1], "SystemState"], "v",
                path=path)
    return got if isinstance(got, str) else None


def manager_property(name: str, path: str = PRIVATE):
    """Una propiedad del gestor (p. ej. SoftRebootsCount); None si no se pudo o no la tiene."""
    return _call(MANAGER[0], PROPERTIES, "Get", "ss", [MANAGER[1], name], "v", path=path)


SOFT_REBOOT_SYSTEMD = 254     # la primera versión de systemd con soft-reboot


def soft_reboots() -> int | None:
    """Qué vuelta del espacio de usuario es esta, dentro del mismo arranque del núcleo: 0 la primera, y otro número
    tras cada soft-reboot. Solo sirve para comparar si dos momentos son de la misma. systemd la cuenta desde la 256
    (SoftRebootsCount); la 254 y la 255 hacen soft-reboot y no lo cuentan, pero PID 1 conserva cuándo se llegó por
    última vez a soft-reboot.target, también tras recargar o volver a ejecutarse: ese momento, en milisegundos, es el
    número. Llegar a él sin que sysinit.target se haya parado nunca en este arranque no es un soft-reboot. None si
    systemd no contesta."""
    import re
    soft = manager_property("SoftRebootsCount")
    if isinstance(soft, int) and not isinstance(soft, bool):
        return soft & 0xFFFFFFFF
    m = re.match(r"v?(\d+)", str(manager_property("Version") or ""))
    if m is None:
        return None
    if int(m.group(1)) < SOFT_REBOOT_SYSTEMD:
        return 0
    of = "org.freedesktop.systemd1.Unit"
    got = ask([(unit_path("soft-reboot.target"), of, "ActiveEnterTimestampMonotonic"),
               (unit_path("sysinit.target"), of, "InactiveEnterTimestampMonotonic")])
    if not got or not all(isinstance(v, int) for v in got):
        return None
    reached, stopped = got
    return (reached // 1000) % 0xFFFFFFFF + 1 if reached and stopped else 0


def stop_unit(unit: str, mode: str = "replace", path: str = PRIVATE) -> bool:
    """Para una unidad (StopUnit), sin lanzar ningún proceso. True si systemd aceptó el trabajo."""
    return isinstance(_call(*MANAGER, "StopUnit", "ss", [unit, mode], "o", path=path), str)


def start_unit(unit: str, mode: str = "replace", path: str = PRIVATE) -> bool:
    """Arranca una unidad (StartUnit), sin lanzar ningún proceso. True si systemd aceptó el trabajo."""
    return isinstance(_call(*MANAGER, "StartUnit", "ss", [unit, mode], "o", path=path), str)


def start_transient(unit: str, props, mode: str = "fail", path: str = PRIVATE) -> bool:
    """A unit that exists only while it runs (StartTransientUnit), without launching any process. `props`: pairs
    (property, (signature, value)). True if systemd took the job."""
    return isinstance(_call(*MANAGER, "StartTransientUnit", "ssa(sv)a(sa(sv))",
                            [unit, mode, [(k, v) for k, v in props], []], "o", path=path), str)


def restart_unit(unit: str, mode: str = "replace", path: str = PRIVATE) -> bool:
    """Reinicia una unidad (RestartUnit), sin lanzar ningún proceso. True si systemd aceptó el trabajo."""
    return isinstance(_call(*MANAGER, "RestartUnit", "ss", [unit, mode], "o", path=path), str)


def sysinit_active(path: str = PRIVATE) -> bool | None:
    """¿Está sysinit.target en marcha? Solo entonces arrancar un servicio con las dependencias por defecto (también por
    activación de D-Bus, p. ej. timedatectl → systemd-timedated) no arrastra nada más. Tras un apagado cancelado después
    de pararlo, no lo está: arrancar uno lo volvería a arrancar, con local-fs.target (y, con un montaje que no puede
    volver, el modo de emergencia). None si no se pudo saber."""
    got = show("sysinit.target", ("ActiveState",), path)
    if not got or not got.get("ActiveState"):
        return None
    return got["ActiveState"] == "active"


def show(unit: str, props: tuple[str, ...], path: str = PRIVATE) -> dict | None:
    """{propiedad: texto} de esas propiedades de la unidad, sin lanzar ningún proceso; None si no se pudo."""
    got = show_many((unit,), props, path)
    return None if got is None else got.get(unit, {})
