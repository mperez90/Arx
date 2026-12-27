"""0.1.2 · los árboles de Arx: los sitios de Arx que guarda el núcleo, y borrar en ellos.

Los árboles de Arx (su configuración, su estado y su programa) y sus unidades de systemd los guarda el núcleo (sus
programas, en el conjunto fijado del gate): nadie quita, vacía ni escribe in situ lo que hay dentro, salvo el gate, el
guardián y la transacción verificada del paquete. Root reemplaza lo que juzgan los sellos (un temporal y un
rename encima), no lo quita. Los temporales de un árbol nacen en su `.arx-tmp` (TMP_NAME): ahí se borra sin pedir
nada, y ahí no entra nada de fuera (ni por rename ni por link), así que lo que se borra ahí solo puede ser un temporal.

Todo borrado de Arx en esos sitios pasa por `remove`/`rmdir`/`rmtree` (lo exige la guardiana de
tests/test_0112_arboles_guardiana.py), y toda unidad de Arx que se escribe, por `safepath.put`. El gate, el guardián y
quien no tiene gate lo hacen directamente. Una orden se lo pide ANTES al gate (op «tree_remove» o «tree_replace», con su
pase) y no toca nada si dice que no: el gate, si vale, le deja en el núcleo una autorización de una vez para ESE nombre
en ESE directorio, ESE proceso y, si lo reemplaza, ESE contenido. (El gate no escribe fuera de /var/lib/arx: no borra ni
escribe por nadie.)
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import threading
import time
from pathlib import Path

from arx import config
from arx.i18n import tr

PKG_DIR = "/usr/lib/arx"
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/etc/systemd/system.control",
             "/run/systemd/system.control")
UNIT_PREFIXES = ("arx.", "arx-")     # los mismos que el programa del núcleo (bpflsm.TREE_UNIT_PREFIXES)
WAIT_S = 15.0        # el gate aún comprueba a quien pregunta: lo que espera la orden, como mucho
BACK_S = 45.0        # con el gate reiniciándose y los árboles cerrados a este proceso: lo que se le espera, como mucho
BACK_AGAIN_S = 120.0  # y si no volvió, lo que tarda este proceso en volver a esperarlo
AGAIN = 3         # cuántas veces más se pide y se intenta lo que el núcleo negó con la autorización dada (_with_leave)
TMP_NAME = ".arx-tmp"
# clase (a): lo que no tiene copia sellada (el almacén del gate, el registro y las llaves): en el estado, por el
# principio del nombre. Nadie lo quita, lo reemplaza ni lo vacía por una orden; solo el gate y el guardián. El registro
# lo alarga cualquiera (al final, en su sitio); apartarlo (la rotación), solo el guardián. Lo que escriben también las
# órdenes (gate_state.json, witness_state.json y witness_pause.json, logchain.json, logchain-keysteps.json,
# logchain-pieces.json) no es de esta clase: lo juzgan sus sellos y su cadena
STORE_PREFIXES = ("gate-auth.json", "gate-totp.", "gate-seen.json", ".gate-", "gate_events", "gate_files.jsonl",
                  "incidents", "logchain-certs", "logchain.key", "logchain.sign", "logchain.tree",
                  "node.key", "node.x25519", "witness.key")
STORE_SUFFIXES = (".tpmkey",)


def trees() -> tuple[str, ...]:
    """Las raíces de los árboles de Arx (resueltas: un enlace no las mueve a otro sitio). Preguntarlo no crea ninguna,
    y una que falta (un montaje que se fue) no impide escribir en otro sitio."""
    return tuple(dict.fromkeys(os.path.realpath(str(p)) for p in (config.standing_config_dir(),
                                                                  config.standing_state_dir(), PKG_DIR)))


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


def unit_dir(path) -> bool:
    """¿Es un directorio de unidades de systemd?"""
    return os.path.realpath(str(path)) in {os.path.realpath(d) for d in UNIT_DIRS}


def unit_path(path) -> bool:
    """¿Es una unidad de Arx o algo de su directorio de drop-ins, en un directorio de unidades de systemd?"""
    p = _real(path)
    dirs = {os.path.realpath(d) for d in UNIT_DIRS}
    parent, name = os.path.split(p)
    if parent in dirs:
        return name.startswith(UNIT_PREFIXES)
    grand, dname = os.path.split(parent)
    return grand in dirs and dname.startswith(UNIT_PREFIXES) and dname.endswith(".d")


def protected(path) -> bool:
    return tree_of(path) is not None or unit_path(path)


def store_class(path) -> bool:
    """¿Es de la clase (a) (sin copia sellada: lo del gate y el registro)? Lo que está directamente en el estado."""
    p = _real(path)
    parent, name = os.path.split(p)
    if parent != os.path.realpath(str(config.standing_state_dir())):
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


def make_temps() -> None:
    """Los `.arx-tmp` de la configuración y del estado, antes de que haga falta el primero: los programas del núcleo solo
    toman por bueno el que ya conocían cuando llega la escritura, y el gate, que se lo dice, no puede crear el de /etc."""
    for root in (config.standing_config_dir(), config.standing_state_dir()):
        tmp_dir(Path(root) / TMP_NAME)


def temp_for(path, name: str) -> Path:
    """Dónde va el temporal `name` de una escritura de `path`: en el `.arx-tmp` de su árbol, si está en uno (borrarlo
    ahí no pide nada); si no, junto a él, como siempre. Un árbol cuyo `.arx-tmp` no se puede crear, también junto a él."""
    d = tmp_dir(path)
    return (d if d is not None else Path(str(path)).parent) / name


def in_tmp(path) -> bool:
    p = _real(path)
    root = tree_of(p)
    return root is not None and os.path.dirname(p) == os.path.join(root, TMP_NAME)


class Refused(PermissionError):
    """El gate no lo autorizó, y no se ha tocado nada. Lleva el porqué y cómo seguir."""

    def __init__(self, path: str, why: str | None):
        text = {"path": tr("Arx's gate never lets an order do that there"),
                "wait": tr("Arx's gate is still checking the program that asks: run the same order again in a minute")}.get(
            str(why), tr("Arx's gate did not authorize it: it needs an Arx account (run it again and authorize it, or open "
                         "the window first:  sudo arx protect unlock)"))
        super().__init__(errno.EPERM, text, path)
        self.why = why


_no_back: list = [None]    # cuándo se dejó de esperar al gate en este proceso (monotonic)
_known = [0]      # el proceso (su pid) al que el gate ya dio por el guardián: el núcleo le deja sin pedir nada
_left = [0]       # el proceso (su pid) que se quitó de los conjuntos porque se va (leaving): pide como cualquiera
_turn = threading.Lock()   # lo que el guardián quita o pone sin pedirlo, y su registro que se va: uno detrás de otro
LEAVE_WAIT_S = 2.0


def leaving() -> None:
    """En el guardián que se va, antes de quitar su registro de los conjuntos: desde aquí el núcleo ya no le deja nada por ser
    quien es. Lo que sus hilos estaban quitando o escribiendo termina antes; lo siguiente se pide al gate, y sin su permiso ni
    se intenta (lo que quede lo recoge el guardián siguiente); lo que ninguna orden escribe, tampoco (left_to_the_next)."""
    got = _turn.acquire(timeout=LEAVE_WAIT_S)
    try:
        _known[0], _left[0] = 0, os.getpid()
    finally:
        if got:
            _turn.release()
    config.settle_writes(LEAVE_WAIT_S)


def left_to_the_next(path) -> bool:
    """¿Es algo que solo escriben el gate y el guardián, y este era el guardián y ya se quitó de los conjuntos (leaving)? Con
    los árboles cerrados el núcleo se lo negaría: lo escribe el guardián siguiente."""
    return _left[0] == os.getpid() and store_class(path) and _shut()


def _direct() -> bool:
    """¿Lo hace este proceso sin pedírselo a nadie? El gate y su relevo (no se preguntan a sí mismos), quien no es root,
    donde no hay gate y el guardián que el gate ya tiene en sus mapas."""
    from arx.modules import bpflsm, selfprotect
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or _known[0] == os.getpid():
        return True
    if not os.path.exists(selfprotect.SOCK) and not bpflsm.secret_sets():
        return True      # no hay gate; con un conjunto fijado, puede estar volviendo (_awaited)
    if any(map(selfprotect.in_own_unit, ("arx-gate.service", "arx-gate-relay.service"))):
        return True
    if _left[0] != os.getpid() and selfprotect.known_to_gate(0.0) is True:   # None fuera del guardián, sin preguntar nada
        with _turn:        # si se fue mientras se miraba (leaving), ya no
            if _left[0] != os.getpid():
                _known[0] = os.getpid()
                return True
    return False


def _shut() -> bool:
    """¿Cierra los árboles a este proceso algún conjunto fijado?"""
    from arx.modules import bpflsm, selfprotect
    st = selfprotect._stat(os.getpid())
    roles = (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_RELAY)
    return st is not None and any(bpflsm.trees_closed_to(p, (os.getpid(), st[1]), roles) for p in bpflsm.secret_sets())


def _awaited() -> bool:
    """El gate no contesta: ¿hay que esperarlo? Solo si algún conjunto fijado cierra los árboles a este proceso (lo que
    intentara ahora se le negaría) y systemd tiene su unidad en marcha, parándose o arrancando. Parado del todo (arx gate
    off, quitar o cambiar el paquete) no se espera a nadie."""
    from arx.modules import selfprotect
    if _left[0] == os.getpid() or (_no_back[0] is not None and time.monotonic() - _no_back[0] < BACK_AGAIN_S):
        return False       # (el que se va no espera a nadie)
    try:
        return _shut() and selfprotect._systemd_show("arx-gate.service", ("ActiveState",)).get("ActiveState") in (
            "active", "activating", "reloading", "deactivating")
    except OSError:
        return False


def may_tidy() -> bool:
    """¿Puede este proceso ordenar el estado (rotar un registro, quitar lo recogido) sin que nadie se lo pida? El guardián;
    una orden de root solo donde nada lo guarda (ni gate ni programas clavados). Quien no es root no llega al de verdad. El
    guardián que ya dejó su registro (leaving), no: lo ordena el siguiente."""
    if _left[0] == os.getpid():
        return False
    if config.in_service() or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return True
    from arx.modules import bpflsm, selfprotect
    if os.path.exists(selfprotect.SOCK):
        return False
    try:
        return not any(n.startswith(bpflsm.PIN_PREFIX) for n in os.listdir(bpflsm.PIN_ROOT)) and \
            not bpflsm._rc1_set(os.path.join(bpflsm.PIN_ROOT, bpflsm.RC1_SET_NAME))
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _ask_gate(req: dict) -> str | None:
    """La autorización del gate para `req`: None si la hay o si no hace falta (nadie lo guarda); si no, por qué no. Un gate
    que no contesta y se está reiniciando con los árboles cerrados (_awaited) se espera hasta BACK_S y se le vuelve a
    pedir; si no vuelve, se intenta y el error lo ve quien llamó."""
    from arx import accounts
    from arx.modules import selfprotect
    req = {**req, "grant": (accounts._GATE or {}).get("grant")}
    start = time.monotonic()
    until, back = start + WAIT_S, start + BACK_S
    while True:
        r = selfprotect.ask_gate(req)
        why = None if not isinstance(r, dict) or r.get("ok") else str(r.get("why"))
        # el que arranca contesta antes de tener su conjunto («set»); el de antes sigue cerrando los árboles
        if (not isinstance(r, dict) or (why or "").startswith("set")) and _awaited():
            if time.monotonic() < back:
                time.sleep(0.5)
                until = time.monotonic() + WAIT_S
                continue
            _no_back[0] = time.monotonic()
        if why != "wait" or time.monotonic() >= until:
            if why in ("grant", "path", "wait"):
                return why
            if _left[0] == os.getpid() and not (isinstance(r, dict) and r.get("ok")) and _shut():
                return "wait"      # el que se va no intenta lo que sabe que se le niega
            return None            # «set», «op»: nada lo guarda en el núcleo
        time.sleep(0.5)


def _ask_first(what: str, p: str) -> bool:
    """Antes de borrar `p`: la autorización, si hace falta (True si se pidió). Lanza Refused, sin haberlo tocado, si el gate
    dice que no."""
    if not protected(p) or in_tmp(p) or not os.path.lexists(p) or _direct():
        return False
    why = _ask_gate({"op": "tree_remove", "what": what, "path": _real(p)})
    if why:
        raise Refused(p, why)
    return True


def _with_leave(ask, do) -> None:
    """Pide la autorización (`ask`: True si hizo falta) y lo hace. Si entre la respuesta y el hecho cambió el gate, la que dio
    el de antes ya no vale y el núcleo lo niega: se pide otra vez, hasta AGAIN veces, y luego el error lo ve quien llamó."""
    for left in range(AGAIN, -1, -1):
        left_then = _left[0]
        asked = ask()
        try:
            if asked:
                return do()
            with _turn:
                if _left[0] == left_then:
                    return do()
            asked = ask()       # se fue entre medias: ya no lo hace sin pedirlo
            return do()
        except PermissionError as e:
            if not asked or not left or e.errno != errno.EPERM or not _awaited():
                raise
        time.sleep(0.5)


def replace(path: str, tmp: str, data: bytes, do) -> None:
    """Pone (`do`, el rename) el temporal `tmp` (ya escrito y cerrado) como la unidad de Arx `path`, con la autorización para
    ese nombre y ese contenido. Lanza Refused si el gate dice que no."""
    _with_leave(lambda: before_replace(path, tmp, data), do)


def before_replace(path: str, tmp: str, data: bytes) -> bool:
    """La autorización para poner `tmp` como `path` (replace). True si hizo falta pedirla. Lanza Refused si el gate dice
    que no."""
    if _direct():
        return False
    why = _ask_gate({"op": "tree_replace", "path": _real(path), "tmp": _real(tmp), "sha256": hashlib.sha256(data).hexdigest()})
    if why:
        raise Refused(path, why)
    return True


def remove(path, missing_ok: bool = True, do=None) -> bool:
    """Borra (con `do`, si se da: quien lo hace con su propio cerrojo tomado solo un instante) un fichero (o un enlace) de un sitio
    de Arx. True si se borró; False si no estaba (con `missing_ok`). Si el gate no lo autoriza, Refused."""
    p = str(path)
    try:
        _with_leave(lambda: _ask_first("unlink", p), do or (lambda: os.unlink(p)))
        return True
    except FileNotFoundError:
        if missing_ok:
            return False
        raise


def rmdir(path, missing_ok: bool = False) -> bool:
    """Quita un directorio vacío de un sitio de Arx (como `remove`; como os.rmdir, falla si no está, salvo con
    `missing_ok`)."""
    p = str(path)
    if not _empty(p):   # uno con algo dentro falla igual, y su autorización se quedaría sin gastar
        raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), p)
    try:
        _with_leave(lambda: _ask_first("rmdir", p), lambda: os.rmdir(p))
        return True
    except FileNotFoundError:
        if missing_ok:
            return False
        raise


def _empty(p: str) -> bool:
    try:
        if not stat.S_ISDIR(os.lstat(p).st_mode):
            return True      # lo que falle, lo dice rmdir
        with os.scandir(p) as it:
            return next(it, None) is None
    except OSError:
        return True


def rmtree(path, ignore_errors: bool = False, each=None) -> bool:
    """Quita un directorio entero de un sitio de Arx, de abajo arriba, sin seguir enlaces. True si no queda. Con
    `ignore_errors`, lo que no se pudo quitar se queda y no es un error (como shutil.rmtree). `each`: se llama con la
    ruta de cada fichero justo antes de quitarlo."""
    from arx import fswalk
    p = str(path)

    def gone_one(f):
        if each is not None:
            each(f)
        remove(f, missing_ok=False)
    # sin recursión y con la memoria acotada (fswalk): una copia con la forma de un árbol hondo no la agota
    gone = fswalk.rmtree(p, unlink=gone_one, rmdir=lambda d: rmdir(d))
    if not gone and not ignore_errors:
        raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), p)
    return gone
