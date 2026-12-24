"""0.1.2 · los árboles de Arx: los sitios de Arx que guarda el núcleo, y borrar en ellos.

Los árboles de Arx (su configuración, su estado y su programa) y sus unidades de systemd los guarda el núcleo (sus
programas, en el conjunto fijado del gate): nadie quita, vacía ni escribe in situ lo que hay dentro, salvo el gate, el
guardián y la transacción verificada del paquete. Root reemplaza lo que juzgan los sellos (un temporal y un
rename encima), no lo quita. Los temporales de un árbol nacen en su `.arx-tmp` (TMP_NAME): ahí se borra sin pedir
nada, y ahí no entra nada de fuera (ni por rename ni por link), así que lo que se borra ahí solo puede ser un temporal.

Todo borrado de Arx en esos sitios pasa por `remove`/`rmdir`/`rmtree` (lo exige la guardiana de
tests/test_0112_arboles_guardiana.py): directo si el núcleo lo deja (el gate, el guardián, sin sus programas
cargados). Si lo niega (EPERM), la orden se lo pide al gate (op «tree_remove») con su pase: el gate, si vale, le
deja en el núcleo una autorización de una vez para ESE nombre en ESE directorio y para ESE proceso, y la orden lo
vuelve a intentar. (El gate no escribe fuera de /var/lib/arx: no borra por nadie.)
"""
from __future__ import annotations

import errno
import os
from pathlib import Path

from arx import config

PKG_DIR = "/usr/lib/arx"
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/etc/systemd/system.control",
             "/run/systemd/system.control")
UNIT_PREFIX = "arx"
TMP_NAME = ".arx-tmp"
# clase (a): lo que no tiene copia sellada (el almacén del gate, el registro y las llaves): en el estado, por el
# principio del nombre. Nadie lo quita, lo reemplaza ni lo vacía por una orden; solo el gate y el guardián. El registro
# lo alarga cualquiera (al final, en su sitio); apartarlo (la rotación), solo el guardián. Lo que escriben también las
# órdenes (gate_state.json, witness_state.json y witness_pause.json, logchain.json, logchain-keysteps.json) no es de
# esta clase: lo juzgan sus sellos y su cadena
STORE_PREFIXES = ("gate-auth.json", "gate-totp.", "gate-seen.json", ".gate-", "gate_events", "gate_files.jsonl",
                  "incidents", "logchain-certs", "logchain.key", "logchain.sign", "node.key", "node.x25519",
                  "witness.key")
STORE_SUFFIXES = (".tpmkey",)


def trees() -> tuple[str, ...]:
    """Las raíces de los árboles de Arx (resueltas: un enlace no las mueve a otro sitio)."""
    return tuple(dict.fromkeys(os.path.realpath(str(p)) for p in (config.config_dir(), config.state_dir(), PKG_DIR)))


def _real(path) -> str:
    """La ruta resuelta salvo el último componente (borrar un enlace borra el enlace, no lo que apunta)."""
    p = os.path.abspath(str(path))
    return os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))


def tree_of(path) -> str | None:
    """La raíz del árbol de Arx en que está `path` (o la propia raíz), o None."""
    p = _real(path)
    for root in trees():
        if p == root or p.startswith(root.rstrip("/") + "/"):
            return root
    return None


def unit_path(path) -> bool:
    """¿Es una unidad de Arx o algo de su directorio de drop-ins, en un directorio de unidades de systemd?"""
    p = _real(path)
    dirs = {os.path.realpath(d) for d in UNIT_DIRS}
    parent, name = os.path.split(p)
    if parent in dirs:
        return name.startswith(UNIT_PREFIX)
    grand, dname = os.path.split(parent)
    return grand in dirs and dname.startswith(UNIT_PREFIX) and dname.endswith(".d")


def protected(path) -> bool:
    return tree_of(path) is not None or unit_path(path)


def store_class(path) -> bool:
    """¿Es de la clase (a) (sin copia sellada: lo del gate y el registro)? Lo que está directamente en el estado."""
    p = _real(path)
    parent, name = os.path.split(p)
    if parent != os.path.realpath(str(config.state_dir())):
        return False
    return name.startswith(STORE_PREFIXES) or name.endswith(STORE_SUFFIXES)


def tmp_dir(path) -> Path | None:
    """El directorio de temporales del árbol de `path` (creado 0700 si falta), o None fuera de los árboles."""
    root = tree_of(path)
    if root is None:
        return None
    d = Path(root) / TMP_NAME
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return None
    return d


def temp_for(path, name: str) -> Path:
    """Dónde va el temporal `name` de una escritura de `path`: en el `.arx-tmp` de su árbol, si está en uno (borrarlo
    ahí no pide nada); si no, junto a él, como siempre. Un árbol cuyo `.arx-tmp` no se puede crear, también junto a él."""
    d = tmp_dir(path)
    return (d if d is not None else Path(str(path)).parent) / name


def in_tmp(path) -> bool:
    p = _real(path)
    root = tree_of(p)
    return root is not None and os.path.dirname(p) == os.path.join(root, TMP_NAME)


def _ask_gate(op: str, path: str) -> bool:
    """¿Deja el gate borrar eso a este proceso? (una autorización de una vez en el núcleo)"""
    from arx import accounts
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "tree_remove", "what": op, "path": path,
                              "grant": (accounts._GATE or {}).get("grant")}) or {}
    return bool(r.get("ok"))


def _again(fn, p: str, op: str, denied: OSError) -> bool:
    """Lo que el núcleo negó: con la autorización del gate, una vez más. Sin ella, el error de siempre (EPERM)."""
    if not _ask_gate(op, _real(p)):
        raise denied
    fn(p)
    return True


def remove(path, missing_ok: bool = True) -> bool:
    """Borra un fichero (o un enlace) de un sitio de Arx. True si se borró; False si no estaba (con `missing_ok`) o el
    gate no lo hizo. Lo que el núcleo niega a este proceso se le pide al gate."""
    p = str(path)
    try:
        os.unlink(p)
        return True
    except FileNotFoundError:
        if missing_ok:
            return False
        raise
    except PermissionError as e:
        if e.errno != errno.EPERM or not protected(p):
            raise
        denied = e
    return _again(os.unlink, p, "unlink", denied)


def rmdir(path, missing_ok: bool = False) -> bool:
    """Quita un directorio vacío de un sitio de Arx (como `remove`; como os.rmdir, falla si no está, salvo con
    `missing_ok`)."""
    p = str(path)
    try:
        os.rmdir(p)
        return True
    except FileNotFoundError:
        if missing_ok:
            return False
        raise
    except PermissionError as e:
        if e.errno != errno.EPERM or not protected(p):
            raise
        denied = e
    return _again(os.rmdir, p, "rmdir", denied)


def rmtree(path, ignore_errors: bool = False) -> bool:
    """Quita un directorio entero de un sitio de Arx, de abajo arriba, sin seguir enlaces. True si no queda. Con
    `ignore_errors`, lo que no se pudo quitar se queda y no es un error (como shutil.rmtree)."""
    if ignore_errors:
        try:
            return rmtree(path)
        except OSError:
            return not os.path.lexists(str(path))
    p = str(path)
    if not os.path.lexists(p):
        return True
    if not os.path.isdir(p) or os.path.islink(p):
        return remove(p)
    for dirpath, dirnames, filenames in os.walk(p, topdown=False, followlinks=False):
        for name in filenames:
            remove(os.path.join(dirpath, name))
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                remove(full)
            else:
                rmdir(full, missing_ok=True)
    rmdir(p, missing_ok=True)
    return not os.path.lexists(p)
