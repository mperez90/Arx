"""Arx · safepath: tocar como root una ruta por la que puede pasar un usuario, sin seguir sus enlaces

Arx escribe, devuelve y borra ficheros como root en sitios donde también escribe otro: el ~/.bashrc o las unidades de
systemd de un usuario, la raíz de una web que escribe www-data. Entre comprobar y escribir, ese otro puede cambiar un
directorio o el propio fichero por un enlace a /etc/shadow, y root escribiría (o daría permisos, o borraría) allí.

`open_parent` recorre la ruta desde «/» componente a componente con O_NOFOLLOW y devuelve el directorio padre ya
abierto: lo que se haga después es relativo a ese descriptor (openat, unlinkat, fchmod) y un cambio posterior no lo
redirige. Un enlace solo se sigue si es de root y vive en un directorio de root que nadie más puede escribir: así
siguen valiendo /bin → usr/bin (merged-usr) o /etc/alternatives, y nunca uno que haya puesto un usuario.
"""
from __future__ import annotations

import os
import stat

MAX_LINKS = 40
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def open_parent(path: str) -> tuple[int, str] | None:
    """(fd del directorio padre, nombre final) de una ruta absoluta, o None si pasa por un enlace que no es de fiar,
    por algo que no es un directorio, o no existe. El que llama cierra el fd."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    links = 0
    try:
        fd = os.open("/", _DIR)
    except OSError:
        return None
    i = 0
    while i < len(parts) - 1:
        name = parts[i]
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except OSError:
            os.close(fd)
            return None
        if stat.S_ISLNK(st.st_mode):
            here = os.fstat(fd)
            if st.st_uid != 0 or here.st_uid != 0 or here.st_mode & 0o022 or links >= MAX_LINKS:
                os.close(fd)
                return None  # un enlace que un usuario pudo poner (o cambiar): no se sigue
            try:
                target = os.readlink(name, dir_fd=fd)
            except OSError:
                os.close(fd)
                return None
            links += 1
            base = "/" + "/".join(parts[:i])
            parts = [p for p in os.path.normpath(os.path.join(base, target)).split("/") if p] + parts[i + 1:]
            if not parts or any(p in (".", "..") for p in parts):
                os.close(fd)
                return None
            os.close(fd)
            try:
                fd = os.open("/", _DIR)
            except OSError:
                return None
            i = 0
            continue
        try:
            nxt = os.open(name, _DIR | NOFOLLOW, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nxt
        i += 1
    return fd, parts[-1]


def write_file(path: str, data, mode: int, exclusive: bool = False) -> bool:
    """Escribe `data` (bytes, o un fichero abierto que se copia por bloques) en `path` (creándolo; con `exclusive`, solo si no existe) y le pone `mode` sobre el propio
    descriptor. False si la ruta no es de fiar o no se pudo. Nunca sigue un enlace en el último componente."""
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        # O_NONBLOCK: una FIFO puesta ahí no deja a root esperando para siempre
        flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | NOFOLLOW | (os.O_EXCL if exclusive else os.O_TRUNC)
        try:
            fd = os.open(name, flags, 0o600, dir_fd=dfd)
        except OSError:
            return False
        with os.fdopen(fd, "wb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return False
            if isinstance(data, (bytes, bytearray)):
                f.write(data)
            else:
                import shutil
                shutil.copyfileobj(data, f)
            os.fchmod(f.fileno(), mode & 0o777)
        return True
    finally:
        os.close(dfd)


def unlink(path: str) -> bool:
    """Borra `path` (el último componente tal cual, aunque sea un enlace) sin seguir enlaces por el camino."""
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        os.unlink(name, dir_fd=dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)
