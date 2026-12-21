"""Arx · selinux: lo poco que Arx necesita de SELinux, sin libselinux de Python (W9, 0.1.0)

- El modo (/sys/fs/selinux/enforce): enforcing, permissive o disabled. Pasar de enforcing a permissive con
  `setenforce 0` es lo primero que hace quien quiere que la política no le estorbe.
- La etiqueta de un fichero (xattr security.selinux), para respaldarla y ponerla al restaurar: un /etc/shadow que
  vuelve del vault como etc_t en vez de shadow_t deja sin login a todo el que entra con contraseña (chkpwd_t no
  lo puede leer).
- La etiqueta que la política da a una ruta (selabel_lookup de libselinux, por ctypes; lo que hace matchpathcon), para
  lo que respaldó una versión que no guardaba la etiqueta.

Las etiquetas que se leen se validan (forma usuario:rol:tipo[:rango], ASCII): un xattr no es texto de fiar.
"""
from __future__ import annotations

import ctypes
import os
import re

FS = "/sys/fs/selinux"
XATTR = "security.selinux"
MAX_LABEL = 255
_LABEL_RE = re.compile(r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+(:[A-Za-z0-9_.,:-]+)?")  # entera (fullmatch)
SELABEL_CTX_FILE = 0


def mode() -> str:
    """«enforcing», «permissive» o «disabled» (sin selinuxfs: el kernel no lo tiene o arrancó sin él)."""
    try:
        with open(f"{FS}/enforce", encoding="ascii", newline="\n") as f:
            value = f.read().strip()
    except OSError:
        return "disabled"
    return "enforcing" if value == "1" else "permissive"


def enabled() -> bool:
    return mode() != "disabled"


def valid(label) -> bool:
    return isinstance(label, str) and 0 < len(label) <= MAX_LABEL and bool(_LABEL_RE.fullmatch(label))


def label_of(target, follow: bool = False) -> str | None:
    """La etiqueta de una ruta (sin seguir el último enlace) o de un descriptor; None si no hay o no es válida."""
    try:
        raw = os.getxattr(target, XATTR) if isinstance(target, int) else \
            os.getxattr(target, XATTR, follow_symlinks=follow)
    except (OSError, AttributeError):  # sin xattr (macOS no tiene os.getxattr), sin etiqueta o sin SELinux
        return None
    text = raw.rstrip(b"\0").decode("ascii", "replace")
    return text if valid(text) else None


def set_label(fd: int, label: str) -> bool:
    """Pone la etiqueta sobre el propio descriptor (nunca por ruta). False si no es válida o no se pudo."""
    if not valid(label):
        return False
    try:
        os.setxattr(fd, XATTR, label.encode("ascii") + b"\0")
        return True
    except (OSError, AttributeError):
        return False


_lib: list = []


def _libselinux():
    if not _lib:
        try:
            lib = ctypes.CDLL("libselinux.so.1", use_errno=True)
            lib.selabel_open.restype = ctypes.c_void_p
            lib.selabel_open.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
            lib.selabel_lookup.restype = ctypes.c_int
            lib.selabel_lookup.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p,
                                           ctypes.c_int]
            lib.selabel_close.restype = None
            lib.selabel_close.argtypes = [ctypes.c_void_p]
            lib.freecon.restype = None
            lib.freecon.argtypes = [ctypes.c_void_p]
        except (OSError, AttributeError):
            lib = None
        _lib.append(lib)
    return _lib[0]


def default_label(path: str, file_mode: int) -> str | None:
    """La etiqueta que la política da a `path` para un fichero de ese tipo (`file_mode` con sus bits S_IF*), o None."""
    if not enabled() or not path.startswith("/"):
        return None
    lib = _libselinux()
    if lib is None:
        return None
    handle = lib.selabel_open(SELABEL_CTX_FILE, None, 0)
    if not handle:
        return None
    try:
        con = ctypes.c_void_p()
        if lib.selabel_lookup(handle, ctypes.byref(con), os.fsencode(path), int(file_mode)) != 0 or not con.value:
            return None
        try:
            text = ctypes.string_at(con.value).decode("ascii", "replace")
        finally:
            lib.freecon(con)
        return text if valid(text) else None
    finally:
        lib.selabel_close(handle)
