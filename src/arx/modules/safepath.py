"""Arx · safepath: tocar como root una ruta por la que puede pasar un usuario, sin seguir sus enlaces

Arx escribe, devuelve y borra ficheros como root en sitios donde también escribe otro: el ~/.bashrc o las unidades de
systemd de un usuario, la raíz de una web que escribe www-data. Entre comprobar y escribir, ese otro puede cambiar un
directorio o el propio fichero por un enlace a /etc/shadow, y root escribiría (o daría permisos, o borraría) allí.

`open_parent` recorre la ruta desde «/» componente a componente con O_NOFOLLOW y devuelve el directorio padre ya
abierto: lo que se haga después es relativo a ese descriptor (openat, unlinkat, fchmod) y un cambio posterior no lo
redirige. Un enlace solo se sigue si es de root y vive en un directorio de root que nadie más puede escribir: así
siguen valiendo /bin → usr/bin (merged-usr) o /etc/alternatives, y nunca uno que haya puesto un usuario.

Leer es igual de delicado (revisión 0.1.2, 03-H4): `open()` de una ruta que puede tocar otro sigue sus enlaces, se queda
esperando en un FIFO para siempre y, si la ruta acaba en un dispositivo, el propio `open()` ya tiene efecto (abrir
/dev/watchdog lo arma; cerrarlo sin la «V» reinicia la máquina). `open_regular` da un descriptor de lectura de un fichero
REGULAR sin abrir de verdad nada más: primero O_PATH (no llama al driver ni espera a nadie), `fstat` (solo S_ISREG, y el
mismo dev/ino que esperaba quien llama) y solo entonces se reabre ese mismo inodo por /proc/self/fd/N. En kernels
≥ 5.6 la resolución la hace `openat2` con RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_BENEATH (todo el camino en el
núcleo, de una vez); donde no existe (o un seccomp la niega) se degrada al recorrido de `open_parent`.

0.1.2 · límites (L4-7): una ruta que pasa por un FUSE de un usuario (con `user_allow_other`) no se recorre ni se abre:
detrás de cada búsqueda de nombre hay un demonio del usuario que puede no contestar nunca (el hilo de Arx se queda dentro
para siempre) o inventarse lo que quiera. Se mira antes de tocar nada (`fusefence.risky`, por la tabla de montajes) y,
para lo que llega por un enlace mágico de /proc, por el montaje del descriptor O_PATH (`fusefence.fd_risky`) antes de
su `fstat`.
"""
from __future__ import annotations

import contextlib
import errno
import os
import platform
import re
import stat
import struct
import sys
from arx import textio

MAX_LINKS = 40
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def open_parent(path: str) -> tuple[int, str] | None:
    """(fd del directorio padre, nombre final) de una ruta absoluta, o None si pasa por un enlace que no es de fiar,
    por algo que no es un directorio, o no existe. El que llama cierra el fd."""
    if not isinstance(path, str) or not path.startswith("/") or _fuse_risky(path):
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
            if not parts or any(p in (".", "..") for p in parts) or _fuse_risky("/" + "/".join(parts)):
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


def _set_caps(target, caps: bytes | None) -> None:
    """security.capability, si la había (necesita CAP_SETFCAP: root). Va lo último: un chown la borraría."""
    if caps and hasattr(os, "setxattr"):
        try:
            os.setxattr(target, "security.capability", caps)
        except OSError:
            pass


def _fd_path(dirfd: int, name: str) -> str:
    """La ruta de `dirfd/name` (lo que dice /proc/self/fd del directorio), o `name` si no se puede saber."""
    try:
        return os.path.join(os.readlink(f"/proc/self/fd/{dirfd}"), name)
    except OSError:
        return name


def _may_write(path: str, dirfd: int | None = None) -> bool:
    """Lo que se escribe por aquí va relativo a un descriptor de directorio, que la barrera no ve por ruta: se mira
    aquí (config.write_check), antes con la ruta y, ya abierto, con el descriptor del directorio."""
    from arx import config
    try:
        config.write_check(path, dirfd)
    except OSError:
        return False
    return True


def create(path: str, data, mode: int, owner: tuple[int, int] | None = None,
           label: str | None = None, caps: bytes | None = None) -> None:
    """Crea `path` (solo si no existe: para sustituir, `put`) con `data` (bytes, o un fichero abierto que se copia por bloques) y le
    pone `mode` (y, si se dan, dueño y etiqueta SELinux) sobre el propio descriptor. Vuelve cuando ya está entero en el disco, con
    su nombre; si no se pudo lanza (UnsafePath si la ruta no es de fiar) y no queda nada a medias. Nunca sigue un enlace en el
    último componente."""
    from arx import config
    config.write_check(path)
    dfd, name = _parent_for(path)
    try:
        config.write_check(path, dfd)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            with or_gone(dfd, name):
                if label:  # la etiqueta antes que el contenido: nunca hay un instante con el contenido y otra etiqueta
                    from arx.modules import selinux
                    selinux.set_label(fd, label)
                _write(fd, data)
                _apply(fd, mode, owner, None)
                _set_caps(fd, caps)
                os.fsync(fd)
                config.sync_dirfd(dfd)
        finally:
            os.close(fd)
    except OSError as e:
        raise config.about(e, path)
    finally:
        os.close(dfd)


class UnsafePath(OSError):
    """La ruta pasa por un enlace que no es de fiar."""


def _parent_for(path: str) -> tuple[int, str]:
    """`open_parent`, para quien tiene que decir por qué no: lanza."""
    hit = open_parent(path)
    if hit is None:
        if not os.path.isdir(os.path.dirname(path)):
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.path.dirname(path))
        raise UnsafePath(errno.ELOOP, "the path goes through a link that is not trusted", path)
    return hit


@contextlib.contextmanager
def or_gone(dfd: int, name: str):
    """Lo que se crea en la carpeta de otro (un cebo, un fichero que vuelve): si el bloque no lo termina, el fichero a medias se
    quita."""
    try:
        yield
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=dfd)
        raise


def unit_folder(path: str) -> None:
    """El directorio de los drop-ins de una unidad de Arx, creado si falta y en 0755 como los demás de systemd: lo que deja
    makedirs depende de la umask de quien da la orden, y el que ya estaba conserva el modo con que se creó."""
    os.makedirs(path, mode=0o755, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | NOFOLLOW)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o755:
            with contextlib.suppress(OSError):       # el drop-in importa más que el modo de su directorio
                os.fchmod(fd, 0o755)
    finally:
        os.close(fd)


def replace_file(path: str, data, mode: int, owner: tuple[int, int] | None = None,
                 label: str | None = None) -> str:
    """Sustituye `path` de golpe: escribe un temporal en el mismo directorio (sin seguir enlaces, O_EXCL), le pone
    contenido, dueño, modo y etiqueta SELinux, lo lleva al disco y lo renombra encima. Nunca hay un instante sin el
    fichero ni con medio contenido o la etiqueta equivocada (un /etc/shadow sin shadow_t deja sin login); lo que
    hubiera ahí (también un enlace que alguien puso) se sustituye, no se sigue; y un enlace duro que el atacante
    tuviera al inodo viejo deja de ser este fichero.

    «ok», «label» (sustituido, pero la etiqueta no se pudo poner), «unsafe» (la ruta pasa por un enlace que no es de
    fiar) o «error»."""
    try:
        return "ok" if put(path, data, mode, owner, label) else "label"
    except (UnsafePath, FileNotFoundError):   # sin directorio donde ponerlo, tampoco hay ruta de fiar
        return "unsafe"
    except OSError:
        return "error"


def put(path: str, data, mode: int, owner: tuple[int, int] | None = None, label: str | None = None) -> bool:
    """Lo mismo que `replace_file`, para quien tiene que decir por qué no pudo: lanza el OSError de lo que falló (sin sitio, un
    error del disco), con el fichero de antes entero en su sitio, y no da por puesto lo que no llegó al disco con su nombre
    (`config.NotDurable`: el fichero ya es el nuevo).
    Devuelve si quedó con su etiqueta."""
    try:
        return _put(path, data, mode, owner, label)
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    return _put(path, data, mode, owner, label, beside=True)   # el sitio de los temporales está en otro montaje


def _temp_place(path: str) -> int | None:
    """El directorio donde nace el temporal de `path`, abierto, si no es el suyo: en un árbol de Arx, su .arx-tmp (de ahí
    solo sale por el rename); el de un drop-in de una unidad de Arx, el directorio de las unidades."""
    from arx.modules import treeops
    try:
        tdir = treeops.tmp_dir(path)
        if tdir is not None:
            return os.open(tdir, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        if treeops.unit_path(path) and not treeops.unit_dir(os.path.dirname(path)):
            return _parent_for(os.path.dirname(os.path.abspath(path)))[0]
    except OSError:
        pass
    return None


def _put(path: str, data, mode: int, owner, label, beside: bool = False) -> bool:
    import secrets

    from arx import config
    config.write_check(path)
    dfd, name = _parent_for(path)
    tmp = f".arx-restore-{secrets.token_hex(8)}"  # corto: el nombre original puede llenar los 255 bytes
    from arx.modules import treeops
    place = None if beside else _temp_place(path)
    tdfd = dfd if place is None else place
    unit = treeops.unit_path(path)
    try:
        config.write_check(path, dfd)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | NOFOLLOW, 0o600, dir_fd=tdfd)
        placed = False
        try:
            data, label_ok = data.encode("utf-8") if isinstance(data, str) else data, True
            if label:
                from arx.modules import selinux
                label_ok = selinux.set_label(fd, label)
            _write(fd, data)
            _apply(fd, mode, owner, None)
            os.fsync(fd)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), path)  # un directorio en su sitio: no se toca
            except FileNotFoundError:
                pass
            if unit:   # el gate lee el temporal ya cerrado: nadie puede tenerlo abierto para escribir
                os.close(fd)
                fd = -1
                parent = os.path.dirname(os.path.abspath(path))
                where = parent if tdfd == dfd else os.path.dirname(parent)
                treeops.replace(path, os.path.join(where, tmp), data,
                                lambda: os.rename(tmp, name, src_dir_fd=tdfd, dst_dir_fd=dfd))
            else:
                os.rename(tmp, name, src_dir_fd=tdfd, dst_dir_fd=dfd)
            placed = True
            try:
                config.sync_dirfd(dfd)
            except OSError as e:
                config.say_unwritten(path, e)
                raise config.not_durable(path, e) from e
            config._note_written(path)
            return label_ok
        finally:
            if fd >= 0:
                os.close(fd)
            if not placed:
                try:
                    os.unlink(tmp, dir_fd=tdfd)
                except OSError:
                    pass
    except OSError as e:
        raise config.about(e, path)
    finally:
        if tdfd != dfd:
            os.close(tdfd)
        os.close(dfd)


def replace_link(path: str, target: str, owner: tuple[int, int] | None = None) -> str:
    """Sustituye `path` de golpe por el enlace `path` → `target` (un enlace de root que se respaldó como tal, p. ej.
    /etc/pam.d/system-auth de authselect): enlace temporal en el mismo directorio y rename encima. «ok», «unsafe» o
    «error», como `replace_file`."""
    import secrets
    if not _may_write(path):
        return "error"
    hit = open_parent(path)
    if hit is None:
        return "unsafe"
    dfd, name = hit
    if not _may_write(path, dfd):
        os.close(dfd)
        return "error"
    tmp = f".arx-restore-{secrets.token_hex(8)}"
    try:
        try:
            os.symlink(target, tmp, dir_fd=dfd)
        except OSError:
            return "error"
        try:
            if owner is not None:
                try:
                    os.chown(tmp, int(owner[0]), int(owner[1]), dir_fd=dfd, follow_symlinks=False)
                except PermissionError:
                    if os.geteuid() == 0:
                        raise
            try:
                if stat.S_ISDIR(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
                    raise IsADirectoryError(name)
            except FileNotFoundError:
                pass
            os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            return "ok"
        except OSError:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
            return "error"
    finally:
        os.close(dfd)


def unlink(path: str, expect: tuple[int, int] | None = None) -> bool:
    """Borra `path` (el último componente tal cual, aunque sea un enlace) sin seguir enlaces por el camino. Con `expect`
    (dev, ino), solo si ese nombre sigue siendo ESE inodo: lo que se copió como evidencia es lo que sale de su sitio, no
    lo que alguien puso en su lugar entre medias (revisión 0.1.2, 03-H4)."""
    if not _may_write(path):
        return False
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    if not _may_write(path, dfd):
        os.close(dfd)
        return False
    try:
        if expect is not None:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (st.st_dev, st.st_ino) != tuple(expect):
                return False
        os.unlink(name, dir_fd=dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


# ── leer sin abrir de verdad lo que no es un fichero (revisión 0.1.2, 03-H4) ──────────────────────────────────────
O_PATH = getattr(os, "O_PATH", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
READ = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0) | CLOEXEC
# include/uapi/linux/openat2.h
RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08
# openat2 (Linux 5.6) tiene el mismo número en la tabla unificada de todas las arquitecturas que Arx soporta (desde la
# 5.1 las llamadas nuevas se numeran igual); alpha y mips lo desplazan: ahí, el recorrido de siempre.
_OPENAT2_NR = {m: 437 for m in ("x86_64", "amd64", "aarch64", "arm64", "i386", "i486", "i586", "i686", "armv6l",
                                "armv7l", "armv8l", "ppc64", "ppc64le", "s390x", "riscv64", "loongarch64")}
_openat2: dict = {"call": None, "why": None}   # se resuelve una vez; lo que el núcleo no tiene no se vuelve a pedir
_WALK = object()   # «openat2 no decide: resuélvelo con el recorrido»


def openat2_status() -> dict:
    """{'mode': 'openat2'|'walk', 'reason': por qué no hay openat2 (vacío si lo hay)} (para `arx doctor`)."""
    call = _openat2_call()
    return {"mode": "openat2" if call else "walk", "reason": "" if call else str(_openat2["why"] or "")}


def _openat2_call():
    """La llamada openat2 por ctypes (glibc no la envuelve: `syscall(SYS_openat2, dirfd, path, &how, sizeof how)`), o
    None si aquí no existe."""
    if _openat2["call"] is not None or _openat2["why"] is not None:
        return _openat2["call"]
    if not sys.platform.startswith("linux") or not O_PATH:
        _openat2["why"] = "not Linux"
        return None
    if os.environ.get("ARX_OPENAT2") == "0":
        _openat2["why"] = "ARX_OPENAT2=0"
        return None
    nr = _OPENAT2_NR.get(platform.machine())
    if nr is None:
        _openat2["why"] = f"no known openat2 number on {platform.machine()}"
        return None
    try:
        import ctypes

        class OpenHow(ctypes.Structure):   # struct open_how: tres __u64 (OPEN_HOW_SIZE_VER0 = 24)
            _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]

        libc = ctypes.CDLL(None, use_errno=True)
        syscall = libc.syscall
        syscall.restype = ctypes.c_long
        number, size, hows = ctypes.c_long(nr), ctypes.c_size_t(ctypes.sizeof(OpenHow)), {}
    except (OSError, AttributeError, ImportError) as e:
        _openat2["why"] = f"no syscall(): {e}"
        return None

    def call(dirfd: int, rel: bytes, flags: int, resolve: int) -> int:
        how = hows.get((flags, resolve))
        if how is None:   # unas pocas combinaciones, y el núcleo solo las lee: se hacen una vez
            how = hows[(flags, resolve)] = OpenHow(flags, 0, resolve)
        r = syscall(number, ctypes.c_int(dirfd), ctypes.c_char_p(rel), ctypes.byref(how), size)
        if r < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return int(r)

    _openat2["call"] = call
    return call


def no_openat2(e: OSError) -> None:
    """Aquí el núcleo no tiene openat2 (o se la niegan): no se vuelve a pedir."""
    _openat2["call"], _openat2["why"] = None, f"openat2 failed: {os.strerror(e.errno)}"


def _path_fd(dirfd: int, rel: str, beneath: bool):
    """Un descriptor O_PATH del último tramo de `rel` (relativo a `dirfd`), resuelto en el núcleo sin seguir ningún
    enlace (ni mágico) y sin salir de `dirfd`. _WALK si openat2 no puede decidir (no existe, un seccomp la niega, o el
    camino pasa por un enlace que quizá sea de fiar); None si no existe."""
    call = _openat2_call()
    if call is None:
        return _WALK
    resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH
    try:
        return call(dirfd, os.fsencode(rel), O_PATH | NOFOLLOW | CLOEXEC, resolve)
    except OSError as e:
        if e.errno in (errno.ENOSYS, errno.EPERM, errno.EINVAL, errno.E2BIG):
            no_openat2(e)
            return _WALK
        if e.errno == errno.ELOOP and not beneath:
            return _WALK   # un enlace en medio: el recorrido decide si es de los de root que se siguen
        if e.errno == errno.EAGAIN:
            return _WALK   # «..» en carrera: el núcleo pide reintentar; el recorrido no usa «..»
        return None


_shm_mnt: list = []


def _mnt_id(fd: int) -> int | None:
    return textio.mnt_id(f"/proc/self/fdinfo/{fd}")


def _is_memfd(fd: int) -> bool:
    """¿Está en el montaje interno de shmem (el de los memfd)? Por su mnt_id, comparado con el de un memfd propio: no se
    puede falsificar con un nombre (un FUSE en otro espacio de montaje puede llamarse «/memfd:…»)."""
    if not hasattr(os, "memfd_create"):
        return False
    if not _shm_mnt:
        try:
            probe = os.memfd_create("arx-shm-probe")
        except OSError:
            return False
        try:
            _shm_mnt.append(_mnt_id(probe))
        finally:
            os.close(probe)
    mid = _mnt_id(fd)
    return mid is not None and mid == _shm_mnt[0]


def _fuse_risky(path: str) -> bool:
    """L4-7: ¿pasa por un FUSE de un usuario (o por uno que ya dejó colgado a Arx)? Sin tocar la ruta."""
    from arx.modules import fusefence
    return fusefence.risky(path) is not None


def _fd_fuse_risky(fd: int, pid: int | None = None) -> bool:
    from arx.modules import fusefence
    return fusefence.fd_risky(fd, pid)


def _parts(path: str) -> list[str] | None:
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path or _fuse_risky(path):
        return None
    parts = [p for p in path.split("/") if p]
    return parts if parts and not any(p in (".", "..") for p in parts) else None


def _walk_beneath(rootfd: int, parts: list[str]) -> tuple[int, str] | None:
    """(fd del directorio, último nombre) bajo `rootfd` sin seguir NINGÚN enlace (el respaldo de RESOLVE_BENEATH)."""
    flags = _DIR | NOFOLLOW | CLOEXEC
    try:
        fd = os.dup(rootfd)
    except OSError:
        return None
    for name in parts[:-1]:
        try:
            nxt = os.open(name, flags, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nxt
    return fd, parts[-1]


def open_dir(path: str) -> int | None:
    """Un directorio, abierto por el recorrido de `open_parent` (solo enlaces de root en directorios de root)."""
    hit = open_parent(path)
    if hit is None:
        return None
    dfd, name = hit
    try:
        return os.open(name, _DIR | NOFOLLOW | CLOEXEC, dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)


def _trusted_target(path: str) -> str | None:
    """Adónde apunta el enlace del último tramo de `path`, solo si es un enlace de root (o de quien corre Arx) en un
    directorio de root que nadie más puede escribir (la regla de `open_parent`). None si no lo es."""
    hit = open_parent(path)
    if hit is None:
        return None
    dfd, name = hit
    try:
        lst = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        here = os.fstat(dfd)
        trusted = (0, os.geteuid())
        if not stat.S_ISLNK(lst.st_mode) or lst.st_uid not in trusted or here.st_uid not in trusted \
                or here.st_mode & 0o022:
            return None
        target = os.readlink(name, dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)
    return os.path.normpath(os.path.join(os.path.dirname(path), target))


def _last_fd(path: str, parts: list[str], beneath: str | None, strict: bool):
    """O_PATH del último tramo (o, sin O_PATH, (fd de su directorio, nombre)): ver `open_regular`."""
    if beneath is not None:
        root = beneath.rstrip("/") or "/"
        rparts = _parts(root) if root != "/" else []
        if rparts is None or parts[:len(rparts)] != rparts or len(parts) <= len(rparts):
            return None
        rootfd = open_dir(root) if root != "/" else os.open("/", _DIR | CLOEXEC)
        if rootfd is None:
            return None
        inner = parts[len(rparts):]
        try:
            if O_PATH:
                got = _path_fd(rootfd, "/".join(inner), beneath=True)
                if got is not _WALK:
                    return got
            hit = _walk_beneath(rootfd, inner)
        finally:
            os.close(rootfd)
    elif not strict:
        # lo que se observa (la integridad de un ~/.bashrc): los directorios, como los resuelve el núcleo (un ~/.config
        # que es un enlace del propio usuario sigue siendo su configuración); el último tramo, nunca
        parent = "/" + "/".join(parts[:-1])
        if _untrusted_fuse_present():
            parent = _resolve_dirs_safely(parent)   # L4-7: un enlace del usuario hacia su FUSE no se cruza
            if parent is None:
                return None
        try:
            dfd = os.open(parent, _DIR | CLOEXEC)
        except OSError:
            return None
        hit = (dfd, parts[-1])
    else:
        if O_PATH:
            try:
                rootfd = os.open("/", _DIR | CLOEXEC)
            except OSError:
                return None
            try:
                got = _path_fd(rootfd, "/".join(parts), beneath=False)
            finally:
                os.close(rootfd)
            if got is not _WALK:
                return got
        hit = open_parent(path)
    if hit is None:
        return None
    dfd, name = hit
    if not O_PATH:
        return hit   # sin O_PATH (fuera de Linux): quien llama mira y abre por el directorio
    try:
        return os.open(name, O_PATH | NOFOLLOW | CLOEXEC, dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)


def _untrusted_fuse_present() -> bool:
    from arx.modules import fusefence
    return bool(fusefence.untrusted_mounts())


def _resolve_dirs_safely(path: str) -> str | None:
    """La ruta real de un directorio siguiendo los enlaces a mano y mirando, ANTES de tocar cada tramo, que no esté en
    un FUSE que no es de fiar (L4-7): `os.open` los seguiría en el núcleo y un `~/.config` del usuario que apunta a su
    FUSE haría entrar a root (y quedarse esperando). Sin `realpath`, que hace lstat del propio punto de montaje."""
    parts, done, links = [p for p in path.split("/") if p], "", 0
    while parts:
        name = parts.pop(0)
        if name in ("", "."):
            continue
        if name == "..":
            done = os.path.dirname(done) if done else ""
            continue
        cand = f"{done}/{name}"
        if _fuse_risky(cand):
            return None
        try:
            st = os.lstat(cand)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            links += 1
            if links > MAX_LINKS:
                return None
            try:
                target = os.readlink(cand)
            except OSError:
                return None
            parts = [p for p in target.split("/") if p] + parts
            if target.startswith("/"):
                done = ""
            continue
        done = cand
    return done or "/"


def _proc_fd_reopen(pfd: int) -> int | None:
    from arx.modules import fusefence
    try:
        return fusefence.quiet(os.open(f"/proc/self/fd/{pfd}", READ))
    except OSError:
        return None


def open_regular(path: str, expect: tuple[int, int] | None = None, beneath: str | None = None,
                 strict: bool = True, trusted_link: bool = False,
                 _depth: int = 0) -> tuple[int, os.stat_result] | None:
    """(fd de solo lectura, stat) de un fichero REGULAR en `path`, o None. El que llama cierra el fd.

    Nunca abre de verdad otra cosa que un fichero regular (ni un FIFO que lo deje esperando, ni un dispositivo que
    reaccione al abrirlo) y nunca sigue un enlace en el último tramo. Con `strict` (por defecto), tampoco en medio salvo
    los de root en directorios de root (`open_parent`): es lo que se va a mover, borrar o restaurar. Sin `strict`, los
    directorios del camino los resuelve el núcleo (lo que solo se observa). `beneath`: la ruta no sale de ese
    directorio (una raíz web, la capa de un contenedor), y ahí no se sigue ningún enlace. `expect` (dev, ino): tiene que
    ser ese inodo (el programa que corre). `trusted_link`: un enlace del último tramo se sigue si es de root en un
    directorio de root (la copia de seguridad de lo vigilado, la huella). Nunca uno de /proc, /sys y demás sistemas de
    ficheros virtuales (`virtual_fs`)."""
    parts = _parts(path)
    if parts is None:
        return None
    got = _last_fd(path, parts, beneath, strict)
    if got is None:
        return None
    if isinstance(got, tuple):   # sin O_PATH: mirar sin abrir, abrir sin seguir y comprobar que es lo mismo
        dfd, name = got
        try:
            lst = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISLNK(lst.st_mode) and trusted_link and beneath is None:
                target = _trusted_target(path) if _depth < MAX_LINKS else None
                return open_regular(target, expect=expect, strict=strict, trusted_link=True,
                                    _depth=_depth + 1) if target else None
            if not stat.S_ISREG(lst.st_mode) or virtual_fs(lst) \
                    or (expect is not None and (lst.st_dev, lst.st_ino) != tuple(expect)):
                return None
            fd = os.open(name, READ | NOFOLLOW, dir_fd=dfd)
        except OSError:
            return None
        finally:
            os.close(dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino) or virtual_fd(fd):
            os.close(fd)
            return None
        return fd, st
    pfd = got
    try:
        is_link = stat.S_ISLNK(os.fstat(pfd).st_mode)
    except OSError:
        os.close(pfd)
        return None
    if is_link and trusted_link and beneath is None:
        os.close(pfd)
        # revisión de la pista: `_depth` iba por posición en el sitio de otro argumento y MAX_LINKS nunca paraba un bucle
        # de enlaces de root (RecursionError en `learn --seal`)
        target = _trusted_target(path) if _depth < MAX_LINKS else None
        return open_regular(target, expect=expect, strict=strict, trusted_link=True,
                            _depth=_depth + 1) if target else None
    return _reopen_checked(pfd, expect)


def _reopen_checked(pfd: int, expect: tuple[int, int] | None = None,
                    pid: int | None = None) -> tuple[int, os.stat_result] | None:
    """De un O_PATH a un descriptor de lectura del MISMO inodo (por /proc/self/fd: el enlace mágico apunta a él, no a la
    ruta), solo si es un fichero regular de un sistema de ficheros de verdad y, si se da, el inodo esperado. Cierra
    `pfd`."""
    try:
        # L4-7: antes del fstat, que en un FUSE ya es una petición a su demonio. Un memfd (lim-kernel: la única copia del
        # programa que el núcleo negó) vive en el montaje interno de shmem, que no sale en ninguna tabla de montajes y
        # fusefence lo daría por sospechoso; su ruta es «/memfd:…», que ningún FUSE de un usuario puede tener (un punto de
        # montaje en / es de root)
        if _fd_fuse_risky(pfd, pid) and not _is_memfd(pfd):
            return None
        pst = os.fstat(pfd)
        if not stat.S_ISREG(pst.st_mode) or virtual_fd(pfd) \
                or (expect is not None and (pst.st_dev, pst.st_ino) != tuple(expect)):
            return None
        fd = _proc_fd_reopen(pfd)
    except OSError:
        return None
    finally:
        os.close(pfd)
    if fd is None:
        return None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (pst.st_dev, pst.st_ino):
        os.close(fd)
        return None
    return fd, st


_MAGIC = ("/proc/self/fd/", "/dev/fd/")


def open_source(source: str) -> tuple[int, os.stat_result] | None:
    """(fd, stat) de lo que hay detrás de un enlace mágico de /proc (`/proc/<pid>/exe`, `/proc/self/fd/N`,
    `/dev/fd/N`): el inodo exacto que ejecuta un proceso o que ya tiene abierto Arx, aunque su ruta ya no exista o sea
    otra cosa. Se sigue el enlace mágico, pero con O_PATH: si detrás no hay un fichero regular, no se abre."""
    import re
    # 0.1.2 · lim-kernel: también /proc/<pid>/fd/N (el memfd que un proceso intentó ejecutar y el núcleo negó: la
    # única copia del programa está en ese descriptor)
    if not isinstance(source, str) or not (re.fullmatch(r"/proc/\d+/exe", source)
                                           or re.fullmatch(r"(?:/proc/self/fd|/dev/fd|/proc/\d+/fd)/\d+", source)):
        return None
    if not O_PATH:   # fuera de Linux: /dev/fd/N de un descriptor propio, o nada
        if not source.startswith(_MAGIC):
            return None
        try:
            fd = os.open(source, READ)
        except OSError:
            return None
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        return fd, st
    try:
        pfd = os.open(source, O_PATH | CLOEXEC)
    except OSError:
        return None
    m = re.fullmatch(r"/proc/(\d+)/exe", source)
    return _reopen_checked(pfd, pid=int(m.group(1)) if m else None)


# Revisión de la pista (TOCTOU/kernel, punto 4): un fichero de /proc o /sys es «regular» para fstat, pero leerlo tiene
# efectos (/proc/kmsg consume el registro del núcleo, /proc/sysrq-trigger da EIO y tumbaba el barrido). Lo que Arx lee
# como root de una ruta que puede tocar otro nunca está en un sistema de ficheros virtual: se reconoce por su st_dev.
_VIRTUAL_MOUNTS = ("/proc", "/sys", "/sys/kernel/debug", "/sys/kernel/tracing", "/sys/kernel/security",
                   "/sys/fs/cgroup", "/sys/fs/bpf", "/sys/fs/pstore", "/sys/kernel/config", "/sys/firmware/efi/efivars",
                   "/dev/mqueue")
_virtual: dict = {"devs": None, "fstatfs": None}
# f_type de statfs(2) (include/uapi/linux/magic.h): lo que no es un sistema de ficheros de verdad
_VIRTUAL_MAGIC = frozenset({
    0x9FA0,        # proc
    0x62656572,    # sysfs
    0x64626720,    # debugfs
    0x74726163,    # tracefs
    0x73636673,    # securityfs
    0x63677270,    # cgroup2
    0x0027E0EB,    # cgroup (v1)
    0xCAFE4A11,    # bpf
    0x6165676C,    # pstore
    0x62656570,    # configfs
    0xDE5E81E4,    # efivarfs
    0x19800202,    # mqueue
    0x42494E4D,    # binfmt_misc
    0xF97CFF8C,    # selinuxfs
    0x43415D53,    # smackfs
    0x65735543,    # fusectl
    0x6E736673,    # nsfs
    0x00001CD1,    # devpts
    # verificación final (N3), comprobados en las fuentes del núcleo: include/uapi/linux/magic.h (autofs, xenfs,
    # resctrl, apparmorfs), fs/nfsd/nfsctl.c, net/sunrpc/rpc_pipe.c, drivers/usb/gadget/function/f_fs.c y
    # fs/ocfs2/dlmfs/userdlm.h
    0x6E667364,    # nfsd (/proc/fs/nfsd)
    0x67596969,    # rpc_pipefs (RPCAUTH_GSSMAGIC)
    0x5A3C69F0,    # apparmorfs (AAFS_MAGIC)
    0x07655821,    # resctrl (RDTGROUP_SUPER_MAGIC)
    0x00000187,    # autofs (AUTOFS_SUPER_MAGIC)
    0xABBA1974,    # xenfs (XENFS_SUPER_MAGIC)
    0x0A647361,    # functionfs (FUNCTIONFS_MAGIC)
    0x76A9F425,    # ocfs2_dlmfs (DLMFS_MAGIC)
})


def _f_type_from(raw: bytes, machine: str, order: str = sys.byteorder, long_size: int | None = None) -> int:
    """f_type de una `struct statfs` en bruto. Es el primer campo en todas las arquitecturas de Linux, pero no siempre
    del mismo tipo: un long casi en todas (4 u 8 bytes), y un unsigned int en s390 y s390x (big-endian: leído como
    long daba f_bsize y /proc nunca se reconocía). Se lee con su anchura y el orden de bytes de la máquina."""
    if long_size is None:
        long_size = struct.calcsize("l")
    width = 4 if machine.startswith("s390") else long_size
    return int.from_bytes(raw[:width], order) & 0xFFFFFFFF


def _fs_type(fd: int) -> int | None:
    """El f_type de fstatfs(2) de `fd` (por ctypes: os.fstatvfs no lo da), o None fuera de Linux o si falla. Es el
    primer campo de struct statfs en todas las arquitecturas de Linux; su tipo, en `_f_type_from`."""
    if not sys.platform.startswith("linux"):
        return None
    fn = _virtual["fstatfs"]
    if fn is None:
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            raw = libc.fstatfs
            raw.argtypes = [ctypes.c_int, ctypes.c_void_p]
            raw.restype = ctypes.c_int

            machine = platform.machine()

            def fn(fd_: int) -> int | None:
                buf = ctypes.create_string_buffer(512)
                if raw(fd_, buf) != 0:
                    return None
                return _f_type_from(buf.raw, machine)
        except (OSError, AttributeError, ImportError):
            fn = False
        _virtual["fstatfs"] = fn
    return fn(fd) if fn else None


def virtual_fd(fd: int) -> bool:
    """¿Está `fd` en /proc, /sys o un sistema de ficheros parecido? Por su f_type (revisión de la pista, S-C): así
    también OTRA instancia de proc o sysfs (la de un contenedor, la de un `unshare --mount-proc`), que no tiene el
    st_dev de las del host. Sin fstatfs, por el st_dev de los montajes del host."""
    kind = _fs_type(fd)
    if kind is not None:
        return kind in _VIRTUAL_MAGIC
    try:
        return virtual_fs(os.fstat(fd))
    except OSError:
        return True


def virtual_fs(st) -> bool:
    devs = _virtual["devs"]
    if devs is None:
        devs = set()
        for m in _VIRTUAL_MOUNTS:
            try:
                devs.add(os.stat(m).st_dev)
            except OSError:
                continue
        _virtual["devs"] = devs
    return st.st_dev in devs


def read_link(path: str) -> tuple[str, os.stat_result] | None:
    """(destino, lstat) si el último tramo de `path` es un enlace simbólico, leído por el descriptor de su directorio
    (sin enlaces de usuario por el camino). Su destino nunca se abre."""
    hit = open_parent(path)
    if hit is None:
        return None
    dfd, name = hit
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISLNK(st.st_mode):
            return None
        return os.readlink(name, dir_fd=dfd), st
    except OSError:
        return None
    finally:
        os.close(dfd)


def make_link(path: str, target: str, owner: tuple[int, int] | None = None) -> bool:
    """Crea el enlace `path` → `target` (solo si no existe nada con ese nombre) sin seguir enlaces por el camino, con su
    dueño de antes. Lo que devuelve `arx restore` de un enlace puesto en cuarentena."""
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        os.symlink(target, name, dir_fd=dfd)
        if owner is not None:
            try:
                os.chown(name, int(owner[0]), int(owner[1]), dir_fd=dfd, follow_symlinks=False)
            except OSError:
                pass
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


def hide_in_place(path: str, expect: tuple[int, int]) -> str | None:
    """Aparta `path` en su mismo directorio con un nombre que sus lectores ignoran, si sigue siendo el inodo `expect`.
    El nombre empieza por «.», lleva «.» y acaba en «~»: cron de Debian ignora los que llevan «.» y cronie los que
    empiezan por «.» (cron.d), sudo los que llevan «.» o acaban en «~» (sudoers.d), /etc/profile solo lee *.sh, y
    systemd, udev o modprobe solo sus sufijos. Devuelve la ruta nueva, o None."""
    import secrets
    hit = open_parent(path)
    if hit is None:
        return None
    dfd, name = hit
    hidden = f".{name[:180]}.arx-{secrets.token_hex(4)}~"
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if (st.st_dev, st.st_ino) != tuple(expect):
            return None
        os.rename(name, hidden, src_dir_fd=dfd, dst_dir_fd=dfd)
        return os.path.join(os.path.dirname(path), hidden)
    except OSError:
        return None
    finally:
        os.close(dfd)


def rename_back(hidden: str, path: str, expect: tuple[int, int]) -> bool:
    """Devuelve a su nombre lo que `hide_in_place` apartó: si `path` no existe y `hidden` sigue siendo ese inodo."""
    if os.path.dirname(hidden) != os.path.dirname(path):
        return False
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        st = os.stat(os.path.basename(hidden), dir_fd=dfd, follow_symlinks=False)
        if (st.st_dev, st.st_ino) != tuple(expect):
            return False
        try:
            os.stat(name, dir_fd=dfd, follow_symlinks=False)
            return False   # alguien ocupó ese nombre: no se pisa
        except FileNotFoundError:
            pass
        os.rename(os.path.basename(hidden), name, src_dir_fd=dfd, dst_dir_fd=dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


_RENAME_NOREPLACE = 1
_libc = {"h": None}


def rename_noreplace(src_dirfd: int, src_name: str, dst_dirfd: int, dst_name: str) -> None:
    """Revisión L4 (B2): un `rename` que NUNCA pisa lo que haya en el destino (renameat2 con RENAME_NOREPLACE; sin él,
    link + unlink, que tampoco pisa). Lanza OSError (EEXIST si ya hay algo; EXDEV entre montajes)."""
    import ctypes
    if sys.platform.startswith("linux"):
        if _libc["h"] is None:   # los símbolos del intérprete (dlopen(NULL)): sin find_library, que lanza ldconfig -p
            _libc["h"] = ctypes.CDLL(None, use_errno=True)
        fn = getattr(_libc["h"], "renameat2", None)
        if fn is not None:
            if fn(src_dirfd, os.fsencode(src_name), dst_dirfd, os.fsencode(dst_name), _RENAME_NOREPLACE) == 0:
                return
            err = ctypes.get_errno()
            if err not in (errno.ENOSYS, errno.EINVAL):
                raise OSError(err, os.strerror(err))
    os.link(src_name, dst_name, src_dir_fd=src_dirfd, dst_dir_fd=dst_dirfd, follow_symlinks=False)
    os.unlink(src_name, dir_fd=src_dirfd)


def move_out(path: str, expect: tuple[int, int], dst_dirfd: int, dst_name: str) -> str:
    """Mueve el nombre `path` (sin enlaces de usuario por el camino) a `dst_dirfd/dst_name`, solo si es el inodo
    `expect`, con un `rename` (mismo montaje: sin copiar nada). «ok», «xdev» (otro montaje: hay que probar otra cosa) o
    «fail». Si entre mirar y mover alguien cambió el nombre por otro inodo, lo movido vuelve a su sitio y es «fail»
    (0.1.2 · límites, L4-6)."""
    if not _may_write(path) or not _may_write(_fd_path(dst_dirfd, dst_name)):
        return "fail"
    hit = open_parent(path)
    if hit is None:
        return "fail"
    dfd, name = hit
    if not _may_write(path, dfd):
        os.close(dfd)
        return "fail"
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(expect):
            return "fail"
        try:
            rename_noreplace(dfd, name, dst_dirfd, dst_name)
        except OSError as e:
            return "xdev" if e.errno == errno.EXDEV else "fail"
        got = os.stat(dst_name, dir_fd=dst_dirfd, follow_symlinks=False)
        if (got.st_dev, got.st_ino) != tuple(expect):   # se cambió en la carrera: lo de otro vuelve a su sitio
            try:
                os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                os.rename(dst_name, name, src_dir_fd=dst_dirfd, dst_dir_fd=dfd)
            return "fail"
        return "ok"
    except OSError:
        return "fail"
    finally:
        os.close(dfd)


def move_back(src_dirfd: int, src_name: str, path: str, expect: tuple[int, int]) -> bool:
    """Devuelve a `path` lo que `move_out` apartó: si `path` no existe (nunca se pisa) y lo apartado sigue siendo ese
    inodo; el camino de `path`, sin enlaces de usuario."""
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        st = os.stat(src_name, dir_fd=src_dirfd, follow_symlinks=False)
        if (st.st_dev, st.st_ino) != tuple(expect):
            return False
        rename_noreplace(src_dirfd, src_name, dfd, name)   # si alguien ocupó ese nombre, EEXIST: no se pisa
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


def link_existing(src: str, dst: str, expect: tuple[int, int]) -> bool:
    """Un nombre nuevo `dst` para el inodo que hoy es `src`, solo si `src` sigue siendo ese inodo `expect` y `dst` no
    existe; los dos sin enlaces de usuario por el camino. Lo que devuelve a su sitio un nombre que Arx quitó."""
    hs, hd = open_parent(src), open_parent(dst)
    try:
        if hs is None or hd is None:
            return False
        (sfd, sname), (dfd, dname) = hs, hd
        st = os.stat(sname, dir_fd=sfd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(expect):
            return False
        os.link(sname, dname, src_dir_fd=sfd, dst_dir_fd=dfd, follow_symlinks=False)
        return True
    except OSError:
        return False
    finally:
        for h in (hs, hd):
            if h is not None:
                os.close(h[0])


def chmod_inode(path: str, expect: tuple[int, int], mode: int, owner: tuple[int, int] | None = None,
                caps: bytes | None = None) -> bool:
    """Dueño y modo de `path` solo si sigue siendo el inodo `expect` (dev, ino) y un fichero regular, sin seguir enlaces
    y sin abrirlo para leer (un fichero sin permisos: lo que `arx restore` devuelve a uno neutralizado). El dueño va
    antes que el modo (chown quita setuid y setgid)."""
    hit = open_parent(path)
    if hit is None:
        return False
    dfd, name = hit
    try:
        if O_PATH:
            pfd = os.open(name, O_PATH | NOFOLLOW | CLOEXEC, dir_fd=dfd)
            try:
                st = os.fstat(pfd)
                if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(expect):
                    return False
                magic = f"/proc/self/fd/{pfd}"   # el inodo de ese descriptor, no la ruta
                if owner is not None:
                    _chown_soft(magic, owner)
                os.chmod(magic, mode & 0o7777)
                _set_caps(magic, caps)
                return True
            finally:
                os.close(pfd)
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(expect):
            return False
        if owner is not None:
            try:
                os.chown(name, int(owner[0]), int(owner[1]), dir_fd=dfd, follow_symlinks=False)
            except PermissionError:
                if os.geteuid() == 0:
                    raise
        os.chmod(name, mode & 0o7777, dir_fd=dfd, follow_symlinks=False)
        if caps:
            fd = os.open(name, READ | NOFOLLOW, dir_fd=dfd)
            try:
                _set_caps(fd, caps)
            finally:
                os.close(fd)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        os.close(dfd)


def _chown_soft(path: str, owner: tuple[int, int]) -> None:
    """chown que, sin ser root, no puede dar el fichero a otro: sin root solo se prueba (las pruebas no son root)."""
    try:
        os.chown(path, int(owner[0]), int(owner[1]))
    except PermissionError:
        if os.geteuid() == 0:
            raise


RESOLVE_IN_ROOT = 0x10


def open_in_root(rootdir: str, path: str) -> tuple[int, os.stat_result] | None:
    """(fd, stat) de `path` tal como lo ve un proceso cuya raíz es `rootdir` (`/proc/<pid>/root`, la de un
    contenedor): con openat2 y RESOLVE_IN_ROOT, un enlace absoluto de dentro (`/tmp/x → /etc`) se resuelve dentro de
    esa raíz y nunca en la del host; sin openat2, no se sigue ningún enlace. Último tramo y fichero, como
    `open_regular`."""
    parts = _parts(path)
    if parts is None or not O_PATH or _foreign_fuse(rootdir, path):
        return None
    try:
        rfd = os.open(rootdir, O_PATH | _DIR | CLOEXEC)   # el enlace mágico de /proc/<pid>/root sí se sigue
    except OSError:
        return None
    try:
        call = _openat2_call()
        if call is not None:
            try:
                return _reopen_checked(call(rfd, os.fsencode("/".join(parts)), O_PATH | NOFOLLOW | CLOEXEC,
                                            RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS))
            except OSError as e:
                if e.errno not in (errno.ENOSYS, errno.EPERM, errno.EINVAL, errno.E2BIG):
                    return None
        hit = _walk_beneath(rfd, parts)
        if hit is None:
            return None
        dfd, name = hit
        try:
            pfd = os.open(name, O_PATH | NOFOLLOW | CLOEXEC, dir_fd=dfd)
        except OSError:
            return None
        finally:
            os.close(dfd)
        return _reopen_checked(pfd)
    finally:
        os.close(rfd)


def stat_as(rootdir: str, name: str, start: str | None = None) -> tuple[os.stat_result, str | None] | None:
    """(stat, ruta de verdad dentro de esa raíz) de `name` tal como lo resuelve un proceso cuya raíz es `rootdir`
    (/proc/<pid>/root), desde `start` si es una ruta relativa (/proc/<pid>/cwd, /proc/<pid>/fd/N): un enlace absoluto
    empieza en esa raíz y no en la del host, y `..` no sale de ella. Tramo a tramo, por descriptores: vale en cualquier
    núcleo. La ruta es None si se partió de `start`. None si no está o no se puede mirar (fusefence.resolve)."""
    from arx.modules import fusefence
    m = re.match(r"/proc/(\d+)/", rootdir)
    got = fusefence.resolve(rootdir, name, start, pid=int(m.group(1)) if m else None)
    if got is None:
        return None
    fd, st, real = got
    if fd is not None:
        os.close(fd)
    return st, None if real is None else "/" + "/".join(real)


def gone_as(rootdir: str, name: str) -> bool:
    """¿No hay nada en esa ruta, tal como la ve un proceso cuya raíz es `rootdir`? De lo que sirve el FUSE de una cuenta
    no se sabe, y no se le pregunta: no."""
    from arx.modules import fusefence
    return stat_as(rootdir, name) is None and fusefence.last_why() != "risky"


def _foreign_fuse(rootdir: str, path: str) -> bool:
    """L4-7: ¿pasa `path`, visto desde la raíz de otro proceso, por un FUSE de SU espacio de montajes? (fuse-overlayfs
    de un contenedor sin root, un FUSE montado dentro de un espacio de usuario: el demonio es de esa cuenta.)"""
    import re
    from arx.modules import fusefence
    m = re.fullmatch(r"/proc/(\d+)/root/?", rootdir or "")
    if not m:
        return False
    try:
        with open(f"/proc/{m.group(1)}/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            mounts = fusefence.parse(f.read(4 << 20))
    except OSError:
        return False
    norm = os.path.normpath("/" + path.lstrip("/"))
    return any(fusefence.is_fuse(x) and fusefence.under(norm, x["point"]) for x in mounts)


def read_fd(fd: int, limit: int) -> bytes:
    """Hasta `limit` bytes desde el principio (pread: no mueve la posición de quien lo abrió)."""
    out, off = [], 0
    while off < limit:
        chunk = os.pread(fd, min(1 << 20, limit - off), off)
        if not chunk:
            break
        out.append(chunk)
        off += len(chunk)
    return b"".join(out)


def read_regular(path: str, limit: int, **kw) -> tuple[bytes, os.stat_result] | None:
    """(los primeros `limit` bytes, stat) de un fichero regular (`open_regular`), o None."""
    got = open_regular(path, **kw)
    if got is None:
        return None
    fd, st = got
    try:
        return read_fd(fd, limit), st
    except OSError:
        return None
    finally:
        os.close(fd)
