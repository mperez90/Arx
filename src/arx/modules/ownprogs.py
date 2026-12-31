"""Los programas BPF que cargó Arx, reconocidos por su identidad entre todos sus procesos.

El gate publica los suyos (IDS_FILE), también mientras los carga. Los demás procesos de Arx también cargan: el guardián, un
`arx guard` en marcha en otro servicio, una orden suelta. Cada uno apunta aquí lo que carga, al cargarlo: el id, el
instante en que lo cargó el núcleo (bpf_prog_info.load_time) y el arranque. Los tres juntos no los repite ningún otro
programa; el nombre no cuenta, porque lo elige quien carga. El fichero vive en el estado de Arx, donde solo escribe Arx.

Quien carga retiene el cerrojo mientras carga y apunta, y quien pregunta lo toma para leer: un programa que ya se ve
en el núcleo, o está apuntado, o quien pregunta espera a que lo esté.
"""
from __future__ import annotations

import contextlib
import errno
import os
import struct
import time

from arx import config

FILE = "arx-own-programs.json"
LOCK = "own_programs"
IDS_FILE = "arx-bpf-ids.json"  # lo escribe selfprotect
PUBLISH_EVERY_S = 60.0
WAIT_S = 2.0                 # al cerrojo, como mucho: cargar una protección no espera más por apuntarla
SETTLE_S = 3.0               # lo que se espera, como mucho, a que un gate que está cargando publique los suyos
NOTED_S = 0.5                # de cargar un programa a verlo en la lista, con el gate sin nada más que cargar
BPF_PROG_GET_FD_BY_ID = 13
_checked: set[tuple[str, int, int]] = set()     # (arranque, id, instante) que este proceso ya comprobó
_waited: set[int] = set()                       # por los que ya se esperó al gate (settled)


def boot_id() -> str:
    from arx import obstime
    return obstime._readings()[2]


def identity(fd: int) -> tuple[int, int]:
    """(id, instante de carga) del programa abierto en `fd`."""
    from arx.modules import bpflsm
    raw = bpflsm.obj_info(fd)
    return struct.unpack_from("<I", raw, 4)[0], struct.unpack_from("<Q", raw, 40)[0]


def _still(prog: int, when: int) -> bool | None:
    """¿El programa `prog` de ahora es el que se cargó en `when`? None: el sistema no deja pedirlo."""
    from arx.modules import bpflsm
    try:
        fd = bpflsm._sys(BPF_PROG_GET_FD_BY_ID, bpflsm._attr([(0, "I", prog)]))
    except OSError as e:
        return None if e.errno in (errno.EPERM, errno.EACCES) else False
    except AttributeError:                       # un sistema sin bpf(2)
        return False
    try:
        return identity(fd) == (prog, when)
    except OSError:
        return False
    finally:
        os.close(fd)


def published() -> set[int]:
    """Los que publicó el gate en este arranque. Aquí, y no en selfprotect, porque lo pregunta también quien arranca con la
    máquina y no carga ese módulo."""
    path = config.state_dir() / IDS_FILE
    d = config.read_json(path, {})
    if isinstance(d, list):
        # un gate de la versión anterior, que sigue hasta su relevo, publica la lista sola: vale mientras la renueve
        try:
            age = time.time() - os.stat(path).st_mtime
        except OSError:
            return set()
        d = {"boot": boot_id(), "ids": d} if 0 <= age < min(2 * PUBLISH_EVERY_S, time.monotonic()) else {}
    if not isinstance(d, dict) or d.get("boot") != boot_id():     # los de otro arranque son ya otros programas
        return set()
    try:
        return {int(i) for i in d.get("ids") or ()}
    except (TypeError, ValueError):
        return set()


def _here(prog: int, when: int) -> bool:
    """¿Sigue siendo de Arx el programa `prog` que se apuntó en `when`? Los que publica el gate los tiene él delante y el
    núcleo no los da a quien no es el servicio: no se piden. La lista se lee justo antes de pedir cada uno: el gate la
    escribe antes de que el núcleo empiece a guardarlos (ModGuard.tell)."""
    return prog in published() or _still(prog, when) is not False


def _read(boot: str) -> dict[int, int]:
    d = config.read_json(config.state_dir() / FILE, {})
    if not isinstance(d, dict) or d.get("boot") != boot or not isinstance(d.get("programs"), dict):
        return {}
    try:
        return {int(p): int(w) for p, w in d["programs"].items()}
    except (TypeError, ValueError):
        return {}


@contextlib.contextmanager
def _held():
    """El cerrojo, si se puede en WAIT_S; si no, se sigue sin él."""
    with contextlib.ExitStack() as stack:
        with contextlib.suppress(OSError, config.LockTimeout):
            stack.enter_context(config.locked(LOCK, timeout=WAIT_S))
        yield


@contextlib.contextmanager
def loading():
    """Mientras un proceso de Arx carga un programa: da la función que apunta el que quedó en un descriptor. El gate no
    toma el cerrojo: publica los suyos según los carga."""
    from arx.modules import bpflsm, pkgdb

    def seen(fd: int) -> None:
        with contextlib.suppress(OSError, AttributeError, struct.error):
            prog, when = identity(fd)
            if prog <= 0:                        # the kernel numbers programs from 1
                return
            bpflsm.loaded.add(prog)
            if not pkgdb.NO_PROCESSES:
                _write(prog, when)
            else:                                # el guardián puede estar mirando mientras el gate arranca
                from arx.modules import selfprotect
                selfprotect.publish_loaded()

    with contextlib.nullcontext() if pkgdb.NO_PROCESSES else _held():
        yield seen


def _write(prog: int, when: int) -> None:
    boot = boot_id()
    mine = {p: w for p, w in _read(boot).items() if _here(p, w)}
    mine[prog] = when
    config.write_json(config.state_dir() / FILE, {"boot": boot, "programs": {str(p): w for p, w in sorted(mine.items())}})


def settled(unknown: set[int]) -> set[int]:
    """De esos programas, que no se conocían al empezar a mirar, los que son de Arx: la lista se vuelve a leer, y si el
    gate la acaba de escribir (está cargando los suyos), se le espera hasta SETTLE_S; si no, lo que tarda en apuntar uno
    recién cargado. Por cada programa se espera una vez; leer la lista, siempre."""
    from arx.modules import selfprotect
    mine = selfprotect.arx_bpf_ids() & unknown
    if unknown <= _waited:
        return mine
    if len(_waited) > 4096:
        _waited.clear()
    _waited.update(unknown)
    start = time.monotonic()
    while mine != unknown:
        spent = time.monotonic() - start
        if spent >= SETTLE_S or spent >= NOTED_S and not selfprotect.gate_publishing():
            break
        time.sleep(0.2)
        mine = selfprotect.arx_bpf_ids() & unknown
    return mine


def known() -> set[int]:
    """Los que siguen en el núcleo de los que apuntó cualquier proceso de Arx en este arranque, siga vivo o no."""
    boot = boot_id()
    with _held():
        wrote = _read(boot)
    out = set()
    for prog, when in wrote.items():
        if (boot, prog, when) not in _checked:
            if not _here(prog, when):
                continue
            _checked.add((boot, prog, when))
        out.add(prog)
    return out
