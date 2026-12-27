"""Arx · filecopy: un fichero copiado entero por descriptor, con sus huecos y sus atributos.

- El contenido (`data`): los huecos de un fichero disperso siguen siendo huecos en la copia, o una imagen de disco
  casi vacía ocuparía todo su tamaño al devolverla.
- Los atributos (`read`, `put`): la ACL, la etiqueta de SELinux y los demás security/user/trusted. Lo que no se pueda
  poner se devuelve por su nombre, para decirlo: nunca impide devolver el fichero."""

from __future__ import annotations

import base64
import errno
import json
import os
import struct

STEP = 1 << 20
BLOCK = 4096
MAX = 64 << 10                   # atributos de un fichero, empaquetados
SMALL = 1024                     # lo que se guarda siempre, haya o no presupuesto: una ACL o una etiqueta
ACL = "system.posix_acl_access"
_ZERO = bytes(STEP)
_NEVER = {"security.capability"}            # como setuid: un permiso no vuelve de una copia; se dice
_SILENT = {"security.evm"}                  # la firma la calcula el núcleo para el fichero nuevo


# ── contenido ────────────────────────────────────────────────────────────────
def _write(dst: int, buf, pos: int) -> None:
    view = memoryview(buf)
    while view:
        n = os.pwrite(dst, view, pos)
        view, pos = view[n:], pos + n


def _write_thin(dst: int, buf: bytes, pos: int) -> None:
    """Sin escribir los bloques de ceros: en un fichero nuevo, lo que no se escribe es un hueco y se lee igual."""
    if buf == _ZERO[:len(buf)]:
        return
    start = None
    for off in range(0, len(buf), BLOCK):
        part = buf[off:off + BLOCK]
        if part == _ZERO[:len(part)]:
            if start is not None:
                _write(dst, buf[start:off], pos + start)
                start = None
        elif start is None:
            start = off
    if start is not None:
        _write(dst, buf[start:] if start else buf, pos + start)


def _next_data(src: int, pos: int) -> int | None:
    """Dónde sigue habiendo datos; None si ya no hay. Quien no sabe de huecos contesta que ahí mismo."""
    try:
        return max(pos, os.lseek(src, pos, os.SEEK_DATA))
    except OSError as e:
        return None if e.errno == errno.ENXIO else pos
    except AttributeError:
        return pos


def data(src: int, dst: int, still: bool = False, late=None) -> bool:
    """El contenido de `src` en `dst`, que está vacío. `still`: el origen no cambia (una instantánea, una copia de Arx) y se
    puede preguntar dónde tiene los huecos; de un fichero vivo, algún sistema da por hueco lo recién escrito, así que se
    lee entero. False si `late()` lo cortó."""
    st = os.fstat(src)
    thin = st.st_blocks * 512 < st.st_size
    pos = 0
    while True:
        if late is not None and late():
            return False
        if still and thin:
            at = _next_data(src, pos)
            if at is None:
                pos = max(pos, st.st_size)
                break
            pos = at
        buf = os.pread(src, STEP, pos)
        if not buf:
            break
        (_write_thin if thin else _write)(dst, buf, pos)
        pos += len(buf)
    if thin:
        os.ftruncate(dst, pos)
    return True


# ── atributos ────────────────────────────────────────────────────────────────
def read(fd: int) -> dict[str, bytes | None]:
    """Los atributos extendidos de un fichero abierto; None, el valor de uno que está y no se pudo leer."""
    out: dict[str, bytes | None] = {}
    try:
        names = os.listxattr(fd)
    except (AttributeError, OSError):
        return out
    for n in names:
        try:
            out[n] = os.getxattr(fd, n)
        except OSError as e:
            if e.errno != errno.ENODATA:
                out[n] = None
    return out


def _dump(attrs: dict) -> str:
    return json.dumps({n: None if v is None else base64.b64encode(v).decode("ascii") for n, v in sorted(attrs.items())},
                      separators=(",", ":"))


def packed(attrs: dict, most: int = MAX) -> str:
    """En texto, para guardarlos; «» si no hay. Si no caben, se quedan sin valor (con su nombre, para decirlo al devolver) los
    más grandes de user.*, luego los de trusted.* y luego los demás."""
    if not attrs:
        return ""
    attrs, text = dict(attrs), _dump(attrs)
    order = sorted((n for n, v in attrs.items() if v is not None),
                   key=lambda n: (0 if n.startswith("user.") else 1 if n.startswith("trusted.") else 2, -len(attrs[n])))
    for n in order:
        if len(text) <= most:
            break
        attrs[n] = None
        text = _dump(attrs)
    return text


def within(text: str, most: int) -> str:
    """Lo ya empaquetado, recortado a lo que queda de presupuesto; lo pequeño entra siempre."""
    most = max(most, SMALL)
    return text if len(text) <= most else packed(unpacked(text), most)


def partial(text: str | None) -> bool:
    """¿Falta algo de lo que tenía? No se supo, no se pudo leer o no cupo."""
    return text is None or ("null" in text and None in unpacked(text).values())


def unpacked(text: str) -> dict[str, bytes | None]:
    try:
        return {str(n): None if v is None else base64.b64decode(v) for n, v in json.loads(text).items()} if text else {}
    except (ValueError, TypeError, AttributeError):
        return {}


def put(fd: int, attrs: dict) -> list[str]:
    """Los deja como en `attrs`. Devuelve los que no se pudieron poner."""
    left: list[str] = []
    now = read(fd)
    if ACL in now and ACL not in attrs:                 # la heredó de la carpeta: el original no la tenía
        try:
            os.removexattr(fd, ACL)
        except (AttributeError, OSError):
            left.append(ACL)
    for n, v in sorted(attrs.items()):
        if n in _SILENT or (v is not None and now.get(n) == v):
            continue
        if v is None or n in _NEVER:
            left.append(n)
            continue
        try:
            os.setxattr(fd, n, v)
        except (AttributeError, OSError):
            left.append(n)
    return left


def plain_mode(mode: int, acl: bytes | None) -> int:
    """El modo de un fichero cuya ACL no se pudo poner: con ella, los bits de grupo son su máscara (lo más que da a
    cualquiera de la lista), y sin ella se los llevaría el grupo entero."""
    group = mask = None
    try:
        for off in range(4, len(acl or b"") - 7, 8):
            tag, perm, _who = struct.unpack_from("<HHI", acl, off)
            group, mask = (perm if tag == 0x04 else group), (perm if tag == 0x10 else mask)
    except struct.error:
        pass
    group = 0 if group is None else group
    return (mode & ~0o070) | ((group & (7 if mask is None else mask) & 7) << 3)
