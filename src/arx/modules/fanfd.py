"""Arx · fanfd — leer un grupo de fanotify sin gastar los descriptores del proceso, y soltarlo sin dejar libre su número.

Cada aviso que se lee trae abierto el fichero del que habla: una lectura de 64 KiB son hasta 2.730 descriptores de golpe. Si
no quedan, el núcleo no puede crear el del aviso siguiente y niega él mismo ese permiso. `read` pide, cada vez, solo los que
caben dejando una reserva para lo demás que abre el proceso: el resto sigue en la cola del núcleo hasta la lectura siguiente.
La cuenta es una para todos los lectores del proceso: lo que uno está leyendo ya no lo puede pedir otro.

Cerrar el fd de un grupo desde otro hilo libera su número, y el siguiente `fanotify_init` de otro módulo lo recibe.
El hilo lector del grupo viejo, que aún tiene ese número (dentro de `poll`, o entre `poll` y `read`), leería
entonces los permisos del grupo nuevo, no los reconocería como suyos y no los contestaría: quien abrió el fichero
se queda esperando, y cada respuesta posterior con ese mismo número libera a uno y deja colgado al siguiente.
Pasó en la CI (0.0.9.1): sin conector netlink, `execwatch` para `execfanwatch` y `filewatch` arranca justo
después con el mismo número; el lector viejo se llevó el permiso de `/etc/sudoers` y el barrido esperó 35-77 s.

`retire` pone /dev/null en ese número con `dup2`, que es atómico: el kernel suelta el grupo y contesta por
nosotros todo lo pendiente, pero el número sigue ocupado y un lector rezagado solo lee fin de fichero. El número lo
libera `release`, y solo lo llama quien lee el grupo, al salir.
"""
from __future__ import annotations

import ctypes
import errno
import os
import threading
import time

READ_MAX = 64 * 1024
EVENT_BYTES = 24              # lo que ocupa un aviso, y cada uno trae un descriptor
PIDFD_EVENT = {"fds": 2, "size": 32}   # con FAN_REPORT_PIDFD: 8 bytes más, y otro descriptor
NOTICES = 256                 # avisos por lectura en un grupo que solo informa: nadie espera su respuesta
RESERVE = 128                 # descriptores que quedan para lo demás del proceso
COUNT_EVERY_S = 0.25          # cada cuánto se cuentan los abiertos si sobran; si no, en cada lectura
SLACK = 4096                  # una lectura que deja sitio para otro aviso vació la cola
FDS = "/proc/self/fd"
AT_FDCWD = -100
MARK_REMOVE, ACCESS = 0x2, 0x1  # FAN_MARK_REMOVE, FAN_ACCESS
_free: dict = {"at": float("-inf"), "n": 0, "taking": 0}   # taking: los que pueden traer las lecturas en marcha
_lock = threading.Lock()


def _open_now() -> int:
    n = os.stat(FDS).st_size      # el número de descriptores abiertos (desde 6.2; antes, 0)
    return n if n > 0 else len(os.listdir(FDS))


def room(now: float | None = None, fds: int = 1, size: int = EVENT_BYTES, events: int | None = None) -> int:
    """Cuántos bytes de avisos se pueden leer ahora: al menos uno, para que la cola avance, y como mucho READ_MAX.
    Cada aviso ocupa `size` bytes y trae `fds` descriptores; nunca más de `events` avisos."""
    import resource
    now = time.monotonic() if now is None else now
    most = READ_MAX // EVENT_BYTES
    if _free["n"] < 2 * most or not 0 <= now - _free["at"] < COUNT_EVERY_S:
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        try:
            used = 0 if soft == resource.RLIM_INFINITY else _open_now()
        except OSError:           # sin /proc que lo diga, como si la mitad estuviera en uso
            used = soft // 2
        _free.update(at=now, n=2 * most if soft == resource.RLIM_INFINITY else soft - used - RESERVE)
    fit = min(READ_MAX // size, (_free["n"] - _free["taking"]) // fds)
    return size * max(1, fit if events is None else min(fit, events))


def read(fd: int, fds: int = 1, size: int = EVENT_BYTES, events: int | None = None,
         least: int = 0) -> tuple[bytes, bool]:
    """(los avisos que hay, si con ellos quedó vacía la cola). Lanza el OSError de la lectura, salvo el
    EPERM, que da (b"", False): el núcleo quitó ese aviso y detrás puede haber más. `least`: los bytes que pide como poco, donde un aviso puede ocupar más que `size` (los que traen un nombre)."""
    with _lock:
        want = max(least, room(None, fds, size, events))
        taking = want // size * fds
        _free["taking"] += taking
    data, denied = b"", False
    try:
        data = os.read(fd, want)      # sin el cerrojo: un grupo que espera no detiene a los demás lectores
    except PermissionError:
        denied = True                 # el aviso de un fichero que no se puede abrir: el núcleo ya lo quitó de la cola
    finally:
        with _lock:
            _free["taking"] -= taking
            _free["n"] -= -(-len(data) // size) * fds
    return data, not denied and len(data) <= want - min(SLACK, want // 2)


def held(libc, fd: int, how: int, path: str) -> bool:
    """¿Sigue puesta la marca del grupo `fd` en `path`? El núcleo quita las de un disco al desmontarlo, también si se vuelve a
    montar en el mismo sitio. `how`: las opciones con las que se puso, sin FAN_MARK_ADD. Se pregunta quitando de ella un aviso
    que ningún grupo de Arx pide (FAN_ACCESS): con la marca no cambia nada y sin ella contesta ENOENT."""
    ctypes.set_errno(0)
    return libc.fanotify_mark(fd, MARK_REMOVE | how, ACCESS, AT_FDCWD, os.fsencode(path)) == 0 \
        or ctypes.get_errno() != errno.ENOENT


def retire(fd: int) -> None:
    """Suelta el grupo de `fd` sin liberar el número (ver el módulo)."""
    try:
        null = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        null = -1
    if null >= 0:
        try:
            os.dup2(null, fd, inheritable=False)
            return
        except OSError:
            pass
        finally:
            os.close(null)
    try:
        os.close(fd)  # sin /dev/null: mejor soltar el grupo (y lo pendiente) que dejarlo retenido
    except OSError:
        pass


def release(fd: int) -> None:
    """Libera el número que `retire` dejó ocupado. Solo el lector del grupo, cuando ya no va a usarlo."""
    try:
        os.close(fd)
    except OSError:
        pass
