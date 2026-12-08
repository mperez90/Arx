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


def _apply(fd: int, mode: int, owner: tuple[int, int] | None, label: str | None) -> bool:
    """Dueño, modo y etiqueta SELinux sobre el propio descriptor. El modo va después del dueño (chown quita setuid y
    setgid) y nunca lleva bits especiales: lo que Arx devuelve a su sitio no da privilegios. False solo si la etiqueta
    no se pudo poner (el contenido sí quedó)."""
    if owner is not None:
        os.fchown(fd, int(owner[0]), int(owner[1]))
    os.fchmod(fd, mode & 0o777)
    if label:
        from arx.modules import selinux
        return selinux.set_label(fd, label)
    return True


def _write(fd: int, data) -> None:
    if isinstance(data, (bytes, bytearray)):
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    else:
        while chunk := data.read(1 << 20):
            view = memoryview(chunk)
            while view:
                view = view[os.write(fd, view):]


def write_file(path: str, data, mode: int, exclusive: bool = False, owner: tuple[int, int] | None = None,
               label: str | None = None) -> bool:
    """Escribe `data` (bytes, o un fichero abierto que se copia por bloques) en `path` (creándolo; con `exclusive`,
    solo si no existe) y le pone `mode` (y, si se dan, dueño y etiqueta SELinux) sobre el propio descriptor. False si
    la ruta no es de fiar o no se pudo. Nunca sigue un enlace en el último componente."""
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
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            if label:  # la etiqueta antes que el contenido: nunca hay un instante con el contenido y otra etiqueta
                from arx.modules import selinux
                selinux.set_label(fd, label)
            _write(fd, data)
            _apply(fd, mode, owner, None)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def replace_file(path: str, data, mode: int, owner: tuple[int, int] | None = None,
                 label: str | None = None) -> str:
    """Sustituye `path` de golpe: escribe un temporal en el mismo directorio (sin seguir enlaces, O_EXCL), le pone
    contenido, dueño, modo y etiqueta SELinux, lo lleva al disco y lo renombra encima. Nunca hay un instante sin el
    fichero ni con medio contenido o la etiqueta equivocada (un /etc/shadow sin shadow_t deja sin login); lo que
    hubiera ahí (también un enlace que alguien puso) se sustituye, no se sigue; y un enlace duro que el atacante
    tuviera al inodo viejo deja de ser este fichero.

    «ok», «label» (sustituido, pero la etiqueta no se pudo poner), «unsafe» (la ruta pasa por un enlace que no es de
    fiar) o «error»."""
    import secrets
    hit = open_parent(path)
    if hit is None:
        return "unsafe"
    dfd, name = hit
    tmp = f".arx-restore-{secrets.token_hex(8)}"  # corto: el nombre original puede llenar los 255 bytes
    try:
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | NOFOLLOW, 0o600, dir_fd=dfd)
        except OSError:
            return "error"
        placed = False
        try:
            label_ok = True
            if label:
                from arx.modules import selinux
                label_ok = selinux.set_label(fd, label)
            _write(fd, data)
            _apply(fd, mode, owner, None)
            os.fsync(fd)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    return "error"  # un directorio en su sitio: no se toca
            except FileNotFoundError:
                pass
            os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            placed = True
            try:
                os.fsync(dfd)
            except OSError:
                pass
            return "ok" if label_ok else "label"
        except OSError:
            return "error"
        finally:
            os.close(fd)
            if not placed:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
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
