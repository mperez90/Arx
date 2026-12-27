"""Arx mira y gobierna el servidor entero, también cuando lo llama quien corre apartado de él.

rpm (4.20, con el complemento `unshare`) corre los guiones de los paquetes en un espacio de red propio y con un /tmp y un
/home privados. Desde ahí el núcleo no enseña los sockets de PID 1, así que Arx no puede comprobar con quién habla en el bus
de systemd, y lo que quite de /home no es lo del servidor. Lo primero que hace cualquier orden de Arx como root es ponerse
en los espacios de PID 1: el de red siempre, y el de ficheros solo si lo llama el guion de su paquete (las unidades de Arx
tienen el suyo a propósito). Si no se puede, sigue donde estaba, como hasta ahora."""
from __future__ import annotations

import os
import sys

NEWNS, NEWNET = 0x00020000, 0x40000000        # de <linux/sched.h>


def from_package() -> bool:
    """¿Lo llama el guion de su paquete? dpkg exporta DPKG_MAINTSCRIPT_NAME; los del rpm ponen ARX_PKG_SCRIPT."""
    return bool(os.environ.get("DPKG_MAINTSCRIPT_NAME") or os.environ.get("ARX_PKG_SCRIPT"))


def _same_root() -> bool:
    """¿La raíz de este proceso es la de PID 1? En la de otro sistema (`rpm --root`, un chroot) no se sale de ella."""
    mine, init = os.stat("/"), os.stat("/proc/1/root/")
    return (mine.st_dev, mine.st_ino) == (init.st_dev, init.st_ino)


def _enter(name: str, flag: int) -> bool:
    """Entra en ese espacio de PID 1, si no es ya el suyo."""
    if os.readlink(f"/proc/self/ns/{name}") == os.readlink(f"/proc/1/ns/{name}"):
        return False
    import ctypes
    fd = os.open(f"/proc/1/ns/{name}", os.O_RDONLY | os.O_CLOEXEC)
    try:
        return ctypes.CDLL(None, use_errno=True).setns(fd, flag) == 0
    finally:
        os.close(fd)


def join() -> list[str]:
    """Los espacios de PID 1 en los que ha entrado este proceso. Antes de abrir nada y de tener más hilos."""
    got: list[str] = []
    try:
        if not sys.platform.startswith("linux") or os.geteuid() != 0 or not _same_root():
            return got
    except OSError:
        return got
    for name, flag in (("net", NEWNET), *((("mnt", NEWNS),) if from_package() else ())):
        try:
            if _enter(name, flag):
                got.append(name)
        except (OSError, AttributeError, ImportError):   # un Python sin ctypes: se queda en los suyos
            continue
    return got
