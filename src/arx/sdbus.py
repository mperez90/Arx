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
"""
from __future__ import annotations

import os
import socket
import struct
import time

PRIVATE = "/run/systemd/private"
TIMEOUT_S = 1.0
BEGIN_PAUSE_S = 0.02
TRIES = 3
_ALIGN = {"y": 1, "b": 4, "n": 2, "q": 2, "i": 4, "u": 4, "x": 8, "t": 8, "d": 8, "s": 4, "o": 4, "g": 1, "h": 4,
          "a": 4, "(": 8, "{": 8, "v": 1}
_FIXED = {"y": ("<B", 1), "b": ("<I", 4), "n": ("<h", 2), "q": ("<H", 2), "i": ("<i", 4), "u": ("<I", 4),
          "x": ("<q", 8), "t": ("<Q", 8), "d": ("<d", 8), "h": ("<I", 4)}


class Error(Exception):
    pass


class Closed(Error):
    """systemd cerró la conexión sin contestar."""


# ── el formato ───────────────────────────────────────────────────────────────
def _one_type(sig: str, i: int) -> int:
    """Dónde acaba el tipo completo que empieza en sig[i]."""
    c = sig[i]
    if c == "a":
        return _one_type(sig, i + 1)
    if c in "({":
        close = ")" if c == "(" else "}"
        j = i + 1
        while sig[j] != close:
            j = _one_type(sig, j) + 1
        return j
    return i


def _types(sig: str) -> list[str]:
    out, i = [], 0
    while i < len(sig):
        j = _one_type(sig, i)
        out.append(sig[i:j + 1])
        i = j + 1
    return out


class _Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.d, self.p = data, pos

    def align(self, n: int) -> None:
        self.p += (-self.p) % n

    def read(self, t: str):
        c = t[0]
        self.align(_ALIGN[c])
        if c in _FIXED:
            fmt, size = _FIXED[c]
            v = struct.unpack_from(fmt, self.d, self.p)[0]
            self.p += size
            return bool(v) if c == "b" else v
        if c in "so":
            n = struct.unpack_from("<I", self.d, self.p)[0]
            self.p += 4
            v = self.d[self.p:self.p + n].decode("utf-8", "replace")
            self.p += n + 1
            return v
        if c == "g":
            n = self.d[self.p]
            self.p += 1
            v = self.d[self.p:self.p + n].decode("ascii", "replace")
            self.p += n + 1
            return v
        if c == "v":
            sig = self.read("g")
            return self.read(sig) if len(_types(sig)) == 1 else tuple(self.read(x) for x in _types(sig))
        if c == "a":
            n = struct.unpack_from("<I", self.d, self.p)[0]
            self.p += 4
            inner = t[1:]
            self.align(_ALIGN[inner[0]])
            end = self.p + n
            out = []
            while self.p < end:
                out.append(self.read(inner))
            if inner[0] == "{":
                return dict(out)
            return out
        if c in "({":
            self.align(8)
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


def _recv_message(s: socket.socket) -> tuple[int, dict, bytes]:
    """(tipo, campos de cabecera, cuerpo) del siguiente mensaje."""
    head = _recv_exact(s, 16)
    if head[0:1] != b"l":
        raise Error("big endian")
    mtype = head[1]
    body_len, _serial, fields_len = struct.unpack_from("<III", head, 4)
    rest_len = fields_len + ((-(16 + fields_len)) % 8) + body_len
    if rest_len > (64 << 20):
        raise Error("too big")
    data = head + _recv_exact(s, rest_len)
    r = _Reader(data, 12)
    fields = dict(r.read("a(yv)"))
    r.align(8)
    return mtype, fields, data[r.p:r.p + body_len]


def _recv_exact(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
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
def _connect(path: str) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT_S)
    s.connect(path)
    s.sendall(b"\0AUTH EXTERNAL " + str(os.geteuid()).encode().hex().encode() + b"\r\n")
    line = b""
    while not line.endswith(b"\r\n"):
        chunk = s.recv(256)
        if not chunk:
            raise Error("auth")
        line += chunk
    if not line.startswith(b"OK "):
        raise Error("auth")
    s.sendall(b"BEGIN\r\n")
    # medido en systemd 257: si el primer mensaje llega con BEGIN o justo detrás, a veces no contesta nunca (3 de 10
    # llamadas); con una pausa breve, todas. Y si aun así no contesta, `show` lo intenta otra vez con otra conexión
    time.sleep(BEGIN_PAUSE_S)
    return s


def _get_all(s: socket.socket, serial: int, path: str, iface: str) -> dict:
    s.sendall(_message(serial, path, "org.freedesktop.DBus.Properties", "GetAll", "s", [iface]))
    while True:
        mtype, fields, body = _recv_message(s)
        if fields.get(5) != serial:
            continue                    # una señal u otra cosa: no es nuestra respuesta
        if mtype == 3:
            raise Error(str(fields.get(4) or "error"))
        if mtype != 2:
            raise Error("reply")
        return _Reader(body).read("a{sv}")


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


def _show_once(unit: str, props: tuple[str, ...], path: str) -> dict:
    with _connect(path) as s:
        obj = unit_path(unit)
        got = _get_all(s, 1, obj, "org.freedesktop.systemd1.Unit")
        if any(p not in got for p in props):
            try:
                got = {**_get_all(s, 2, obj, "org.freedesktop.systemd1.Service"), **got}
            except Error:
                pass
    return {p: _text(p, got[p]) for p in props if p in got}


def show(unit: str, props: tuple[str, ...], path: str = PRIVATE) -> dict | None:
    """{propiedad: texto} de esas propiedades de la unidad, sin lanzar ningún proceso; None si no se pudo."""
    for _ in range(TRIES):
        try:
            return _show_once(unit, props, path)
        except (TimeoutError, socket.timeout, Closed, ConnectionError):
            continue                    # la carrera de BEGIN (o una conexión cortada): otra conexión
        except (OSError, ValueError, IndexError, KeyError, struct.error, Error):
            return None
    return None
