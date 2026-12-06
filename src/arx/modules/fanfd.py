"""Arx · fanfd — soltar un grupo de fanotify sin dejar libre su número de descriptor.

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

import os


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
