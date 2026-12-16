"""Arx · sdbus — preguntarle a systemd por una unidad sin lanzar ningún proceso (0.1.2, revisión de gatefix, punto 9).

El gate contesta a fanotify desde su hilo principal: si ese hilo lanza `systemctl show` (para saber quién es el
guardián) y el hijo abre algo que el propio gate retiene, cada uno espera al otro. Además, la revisión pidió que el gate
no tenga ningún proceso hijo. systemd atiende a root en su socket privado (/run/systemd/private) con D-Bus de igual a
igual, sin el demonio del bus: es lo que usa `systemctl` cuando corre como root. Esto es un cliente mínimo de ese
protocolo, solo con la biblioteca estándar:

  · autenticación EXTERNAL (el núcleo da el uid del socket), sin descriptores;
  · una llamada org.freedesktop.DBus.Properties.GetAll por interfaz (Unit y Service) y la respuesta, a{sv};
  · el formato de D-Bus (little endian, alineación por tipo) para leer cualquier firma que systemd devuelva.

Devuelve las propiedades con los mismos nombres que `systemctl show`, como texto, para que quien llama no cambie: los
números como número, las listas de rutas separadas por espacios y las órdenes Exec* como `{ path=… ; argv[]=… }`.
Si algo falla (otro init, sin permiso, un systemd que contesta otra cosa), None: quien llama usa `systemctl show`.

Quién contesta: en el socket privado, el propio systemd. Tras conectar, el extremo del otro lado (su inodo, por
sock_diag) tiene que estar entre los descriptores de PID 1; quien no puede leerlos (el vigía del DNS) compara la
identidad del socket del otro lado con la que el gate comprobó y publicó en BUS_SEEN. Si no cuadra, la consulta no
vale (None) y queda anotado (`foreign`) para el aviso.

Verificación de 0c8abc4: lo que contesta el otro lado nunca cuelga a quien pregunta (en el gate, el hilo de la caché).
Una consulta tiene un plazo TOTAL (DEADLINE_S, con sus reintentos), no uno por lectura: un par que manda señales sin
parar o un byte cada medio segundo ya no la alarga sin fin. La línea de AUTH, como mucho AUTH_MAX bytes; un mensaje,
como mucho REPLY_MAX; la lectura es estricta: cada elemento de un array tiene que avanzar (un «a()» de longitud 8 eran
elementos de cero bytes, un bucle sin fin), nada se lee fuera del mensaje y el anidamiento tiene tope (D-Bus: 64).
"""
from __future__ import annotations

import os
import socket
import struct
import time

PRIVATE = "/run/systemd/private"
TIMEOUT_S = 0.8                # lo que se espera una respuesta en cada intento (la carrera de BEGIN: otro intento)
DEADLINE_S = 2.5               # lo que puede durar una consulta entera, con sus intentos
BEGIN_PAUSE_S = 0.02
TRIES = 3
AUTH_MAX = 512
REPLY_MAX = 1 << 20
MAX_DEPTH = 64
_ALIGN = {"y": 1, "b": 4, "n": 2, "q": 2, "i": 4, "u": 4, "x": 8, "t": 8, "d": 8, "s": 4, "o": 4, "g": 1, "h": 4,
          "a": 4, "(": 8, "{": 8, "v": 1}
_FIXED = {"y": ("<B", 1), "b": ("<I", 4), "n": ("<h", 2), "q": ("<H", 2), "i": ("<i", 4), "u": ("<I", 4),
          "x": ("<q", 8), "t": ("<Q", 8), "d": ("<d", 8), "h": ("<I", 4)}


class Error(Exception):
    pass


class Closed(Error):
    """systemd cerró la conexión sin contestar."""


class Foreign(Error):
    """Al otro lado del socket privado no está systemd."""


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


def _types(sig: str) -> list[str]:
    out, i = [], 0
    try:
        while i < len(sig):
            j = _one_type(sig, i)
            out.append(sig[i:j + 1])
            i = j + 1
    except (IndexError, RecursionError):
        raise Error("signature") from None
    return out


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


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline")
    return left


def _recv_message(s: socket.socket, deadline: float) -> tuple[int, dict, bytes]:
    """(tipo, campos de cabecera, cuerpo) del siguiente mensaje."""
    head = _recv_exact(s, 16, deadline)
    if head[0:1] != b"l":
        raise Error("big endian")
    mtype = head[1]
    body_len, _serial, fields_len = struct.unpack_from("<III", head, 4)
    rest_len = fields_len + ((-(16 + fields_len)) % 8) + body_len
    if rest_len > REPLY_MAX:
        raise Error("too big")
    data = head + _recv_exact(s, rest_len, deadline)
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
NLM_F_REQUEST = 1
UDIAG_SHOW_VFS, UDIAG_SHOW_PEER = 0x02, 0x04
UNIX_DIAG_VFS, UNIX_DIAG_PEER = 1, 2
DIAG_TIMEOUT_S = 0.5
FOREIGN_KEEP_S = 600.0            # lo que cuenta un «no es systemd» para quien decide si puede preguntar de otro modo
_bus: dict = {"vfs": None, "foreign": None}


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
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
        try:
            os.write(fd, json.dumps({"vfs": list(vfs), "at": time.time()}).encode())
        finally:
            os.close(fd)
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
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


def verified() -> tuple[int, int] | None:
    """La identidad del socket privado comprobada en este proceso (por los descriptores de PID 1)."""
    return _bus["vfs"]


def _check_peer(s: socket.socket, deadline: float | None = None, proc: str = "/proc") -> None:
    """Que quien contesta en el socket privado sea systemd: el extremo del otro lado es de PID 1 (o, sin poder leer
    sus descriptores, el socket es el que el gate comprobó). Si no se puede saber, Error; si no lo es, Foreign."""
    deadline = time.monotonic() + DEADLINE_S if deadline is None else deadline
    peer = _peer_inode(s, _left(deadline))
    if peer is None:
        raise Error("diag")
    held = _pid1_holds(peer, proc)
    if held is False:
        raise _foreign("not_pid1", peer=peer)
    vfs = _vfs_of(peer, _left(deadline))
    if held:
        if vfs is not None:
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


def _get_all(s: socket.socket, serial: int, path: str, iface: str, deadline: float) -> dict:
    s.settimeout(min(TIMEOUT_S, _left(deadline)))
    s.sendall(_message(serial, path, "org.freedesktop.DBus.Properties", "GetAll", "s", [iface]))
    while True:
        mtype, fields, body = _recv_message(s, deadline)   # el plazo es de la consulta: un río de señales no la alarga
        if fields.get(5) != serial:
            continue                    # una señal u otra cosa: no es nuestra respuesta
        if mtype == 3:
            raise Error(str(fields.get(4) or "error"))
        if mtype != 2 or fields.get(8) != "a{sv}":
            raise Error("reply")
        got = _Reader(body).read("a{sv}")
        if not isinstance(got, dict):
            raise Error("reply")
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
                parts.append("{ path=%s ; argv[]=%s ; }" % (e[0], " ".join(str(a) for a in e[1])))
        return " ".join(parts)
    if isinstance(v, list):
        return " ".join(str(x) for x in v if not isinstance(x, (list, tuple, dict)))
    return ""


def _show_once(units: tuple[str, ...], props: tuple[str, ...], path: str, deadline: float) -> dict:
    out = {}
    with _connect(path, deadline) as s:
        serial = 0
        for unit in units:
            obj = unit_path(unit)
            serial += 1
            got = _get_all(s, serial, obj, "org.freedesktop.systemd1.Unit", deadline)
            if any(p not in got for p in props):
                serial += 1
                try:
                    got = {**_get_all(s, serial, obj, "org.freedesktop.systemd1.Service", deadline), **got}
                except Error:
                    pass
            out[unit] = {p: _text(p, got[p]) for p in props if p in got}
    return out


def show_many(units, props: tuple[str, ...], path: str = PRIVATE) -> dict | None:
    """{unidad: {propiedad: texto}} de varias unidades por una sola conexión (la caché del gate); None si no se pudo.
    Todo dentro de DEADLINE_S, con los reintentos."""
    units = tuple(units)
    deadline = time.monotonic() + DEADLINE_S
    for _ in range(TRIES):
        try:
            return _show_once(units, props, path, deadline)
        except (TimeoutError, socket.timeout, Closed, ConnectionError):
            if time.monotonic() >= deadline:
                return None
            continue                    # la carrera de BEGIN (o una conexión cortada): otra conexión
        except (OSError, ValueError, IndexError, KeyError, TypeError, struct.error, RecursionError, Error):
            return None
    return None


MANAGER = ("/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")


def _call_once(path: str, deadline: float, obj: str, iface: str, member: str, sig: str, args: list, reply: str):
    with _connect(path, deadline) as s:
        s.settimeout(min(TIMEOUT_S, _left(deadline)))
        s.sendall(_message(1, obj, iface, member, sig, args))
        while True:
            mtype, fields, body = _recv_message(s, deadline)
            if fields.get(5) != 1:
                continue                    # una señal u otra cosa: no es nuestra respuesta
            if mtype == 3:
                raise Error(str(fields.get(4) or "error"))
            if mtype != 2 or fields.get(8) != reply:
                raise Error("reply")
            return _Reader(body).read(reply)


def _call(obj: str, iface: str, member: str, sig: str, args: list, reply: str, path: str = PRIVATE):
    """Una llamada a systemd con el mismo plazo total y los mismos reintentos que `show_many`; None si no se pudo."""
    deadline = time.monotonic() + DEADLINE_S
    for _ in range(TRIES):
        try:
            return _call_once(path, deadline, obj, iface, member, sig, args, reply)
        except (TimeoutError, socket.timeout, Closed, ConnectionError):
            if time.monotonic() >= deadline:
                return None
            continue
        except (OSError, ValueError, IndexError, KeyError, TypeError, struct.error, RecursionError, Error):
            return None
    return None


def list_jobs(path: str = PRIVATE) -> list[tuple[str, str]] | None:
    """Los trabajos pendientes de systemd, [(unidad, tipo)] (lo que dice `systemctl list-jobs`), sin lanzar ningún
    proceso; None si no se pudo."""
    got = _call(*MANAGER, "ListJobs", "", [], "a(usssoo)", path=path)
    if not isinstance(got, list):
        return None
    return [(str(j[1]), str(j[2])) for j in got if isinstance(j, tuple) and len(j) >= 3]


def system_state(path: str = PRIVATE) -> str | None:
    """El estado del gestor (SystemState: running, degraded, stopping…); None si no se pudo."""
    got = _call(MANAGER[0], "org.freedesktop.DBus.Properties", "Get", "ss", [MANAGER[1], "SystemState"], "v",
                path=path)
    return got if isinstance(got, str) else None


def start_unit(unit: str, mode: str = "replace", path: str = PRIVATE) -> bool:
    """Arranca una unidad (StartUnit), sin lanzar ningún proceso. True si systemd aceptó el trabajo."""
    return isinstance(_call(*MANAGER, "StartUnit", "ss", [unit, mode], "o", path=path), str)


def show(unit: str, props: tuple[str, ...], path: str = PRIVATE) -> dict | None:
    """{propiedad: texto} de esas propiedades de la unidad, sin lanzar ningún proceso; None si no se pudo."""
    got = show_many((unit,), props, path)
    return None if got is None else got.get(unit, {})
