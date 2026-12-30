"""Arx · pkgdb: lo que dpkg sabe, preguntado una vez por cambio (B78)

Cada pregunta a dpkg abre un scope de systemd (el aislamiento del OOM de rc1, ver `maintenance`). Antes, cada
barrido de 30 s volvía a pedir el inventario completo y a preguntar por cada fichero: ~490 scopes/h, ~1.000
líneas/h de journal y un 2 % de CPU en un host en reposo. Aquí hay una sola puerta:

  · `generation()`: la identidad de la base de dpkg. Cambia cuando dpkg termina una transacción
    (`status` se reemplaza), mientras corre una (`updates/` tiene su diario) o cuando cambian los desvíos.
  · `versions()`: UN `dpkg-query -W` por generación, con paquete, arquitectura, versión y paquete fuente.
  · `owners(rutas)`: `dpkg-query -S` por lotes (una llamada para todas las rutas), en caché por generación.

Reglas que no se negocian:
  · Una falta de respuesta (`NoAnswer`) sube a quien preguntó y no se guarda nunca: un `{}` o un «de ningún
    paquete» inventado se leería como «nada cambió» y callaría una actualización o una librería inyectada.
  · La generación se lee ANTES de preguntar. Si dpkg cambia mientras tanto, el dato queda guardado bajo la
    generación vieja y la siguiente consulta lo renueva: nunca se guarda un dato viejo bajo una generación nueva.
  · Sin generación (no hay `status`, no se puede leer `updates/`) no se guarda nada: se pregunta cada vez.

El que ejecuta es `provenance._q`, por `maintenance`: mismo aislamiento, mismo `NoAnswer`.

W9 (0.1.0): en un host rpm (EL9/EL10, Fedora, Amazon Linux 2023) las mismas preguntas las contesta `rpmdb`, que lee
`rpmdb.sqlite` directamente (sin procesos): misma API, misma caché por generación, mismo `NoAnswer`.
"""
from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import NamedTuple

from arx.modules import maintenance, statsig
from arx.textio import textlines

STATUS = "/var/lib/dpkg/status"
UPDATES = "/var/lib/dpkg/updates"
DIVERSIONS = "/var/lib/dpkg/diversions"

NoAnswer = maintenance.NoAnswer

_FORMAT = "-f=${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\n"
INVENTORY_TIMEOUT_S = 30
SEARCH_TIMEOUT_S = 30
BATCH_PATHS = 200            # rutas por `dpkg-query -S`: el coste es recorrer las listas de dpkg, no cuántas se piden
BATCH_BYTES = 64 * 1024      # y el argv, lejos del límite del sistema
MAX_PATH = 4096
CACHE_MAX = 4096             # rutas en caché por generación
WARM_MAX = 512               # las usadas en la generación anterior se renuevan en la misma llamada que la primera

# Revisión 0.1.2 (gatefix3): arx-gate no lanza procesos. Con NO_PROCESSES (lo pone el gate al arrancar), el dueño de
# una ruta en un host dpkg sale de las listas de ficheros de dpkg (/var/lib/dpkg/info/*.list), leídas directamente,
# en vez de `dpkg-query -S` (que además abre un scope de systemd). Misma caché por generación, mismo NoAnswer.
NO_PROCESSES = False
INFO_DIR = "/var/lib/dpkg/info"
FEW_PATHS = 16               # hasta estas, cada lista se busca por bytes; con más sale a cuenta partirla en líneas
LIST_SCANS_PER_MIN = 6       # recorridos de las listas como mucho por minuto (lo pedido ya va en caché por generación)
_list_scans: list[float] = []

# dpkg-query -S imprime los desvíos como «diversion by X from: ruta»; no dicen quién es el dueño
_DIVERSION = ("diversion by", "local diversion")


class Package(NamedTuple):
    name: str
    arch: str
    version: str
    source: str
    source_version: str


class Inventory:
    """Los paquetes de una generación de dpkg. Se busca por `nombre:arq` o por `nombre`.

    Un nombre sin arquitectura que está instalado en varias (multiarch) se resuelve al primero que lista dpkg,
    como siempre hizo el inventario de versiones; quien necesite otro pide `nombre:arq`."""

    def __init__(self, generation: str | None, rows: list[Package]):
        self.generation = generation
        self.entries: tuple[Package, ...] = tuple(rows)
        by_key: dict[str, Package] = {}
        for pkg in rows:
            by_key[f"{pkg.name}:{pkg.arch}"] = pkg
            by_key.setdefault(pkg.name, pkg)
        self._by_key = by_key
        self.by_key: Mapping[str, Package] = MappingProxyType(by_key)
        self.versions: Mapping[str, str] = MappingProxyType({k: p.version for k, p in by_key.items()})

    def get(self, pkg: str) -> Package | None:
        found = self._by_key.get(pkg)
        if found is None:
            name, _, arch = pkg.partition(":")
            if arch == "any":  # `dpkg-query -W nombre:any`
                found = self._by_key.get(name)
        return found

    def __len__(self) -> int:
        return len(self.entries)


_lock = threading.Lock()                 # estado compartido: el inventario y la caché de dueños
_inventory_flight = threading.Lock()     # un solo `dpkg-query -W` a la vez: los demás esperan su resultado
_inventory: Inventory | None = None
_owner_gen: str | None = None
_owner_cache: "OrderedDict[str, str | None]" = OrderedDict()


def backend() -> str:
    """Qué base de paquetes tiene este host: «dpkg», «rpm» (rpmdb.sqlite) o «none». Por lo que hay, no por el nombre
    de la distribución."""
    if os.path.exists(STATUS):
        return "dpkg"
    from arx.modules import rpmdb
    if rpmdb.db_path():
        return "rpm"
    return "none"


def _rpm():
    from arx.modules import rpmdb
    return rpmdb


def _rpm_source(srpm: str, name: str, evr: str) -> tuple[str, str]:
    """«openssh-8.7p1-38.el9.src.rpm» → («openssh», «8.7p1-38.el9»)."""
    base = srpm[:-len(".src.rpm")] if srpm.endswith(".src.rpm") else srpm
    parts = base.rsplit("-", 2)
    if len(parts) == 3 and parts[0]:
        return parts[0], f"{parts[1]}-{parts[2]}"
    return name, evr


def clear() -> None:
    """Olvida todo lo guardado (las pruebas, y quien sepa que dpkg cambió sin dejar rastro)."""
    global _inventory, _owner_gen
    with _lock:
        _inventory, _owner_gen = None, None
        _owner_cache.clear()


def _q(argv: list[str], timeout: int, ok: tuple = (0,)) -> str | None:
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    return provenance._q(argv, timeout=timeout, strict=True, ok=ok)


# ── la identidad de la base de dpkg ──────────────────────────────────────────
def generation() -> str | None:
    """Identidad de la base de paquetes, o None si no se puede asegurar (entonces nada se guarda).

    En un host rpm, la de rpmdb.sqlite y su diario WAL."""
    if backend() == "rpm":
        return _rpm().generation()
    return _dpkg_generation()


def generation_paths() -> list[str]:
    """Los ficheros de los que sale `generation()` en un host dpkg."""
    return [str(STATUS), str(UPDATES), str(DIVERSIONS)]


def _dpkg_generation() -> str | None:
    """Identidad de la base de dpkg, o None si no se puede asegurar (entonces nada se guarda).

    `status`: inodo, tamaño y `mtime_ns` (dpkg lo reemplaza entero, y un `touch` también se nota). `updates/`:
    el diario de una transacción en curso o interrumpida, con tamaño y fecha de cada entrada. `diversions`:
    `dpkg-divert` cambia quién es dueño de una ruta sin tocar `status`."""
    try:
        st = statsig.stamp(os.stat(STATUS))
    except OSError:
        return None
    if st is None:  # dpkg acaba de escribir: hasta que se asiente no hay generación (nada se guarda)
        return None
    parts = [f"s{st}"]
    try:
        with os.scandir(UPDATES) as entries:
            journal = []
            for entry in entries:
                try:
                    es = statsig.stamp(entry.stat(follow_symlinks=False))
                    if es is None:
                        return None
                    journal.append(f"{entry.name}:{es}")
                except OSError:  # desapareció entre listar y mirar: la transacción acaba de terminar
                    journal.append(entry.name)
    except FileNotFoundError:
        journal = []
    except OSError:
        return None
    parts.append("u" + ",".join(sorted(journal)))
    try:
        ds = statsig.stamp(os.stat(DIVERSIONS))
    except OSError:
        ds = "-"
    if ds is None:
        return None
    parts.append(f"d{ds}")
    return "|".join(parts)


# ── versiones ────────────────────────────────────────────────────────────────
def _parse_inventory(out: str) -> list[Package]:
    """Las filas del inventario. Una que no tiene la forma pedida (otro número de campos, o sin nombre) no es de un
    paquete raro: la respuesta entera no es la de esa consulta, y es NoAnswer."""
    rows = []
    for line in textlines(out):
        if not line.strip(" "):
            continue
        f = line.split("\t")
        if len(f) != 5 or not f[0]:
            raise NoAnswer("dpkg-query: the answer does not have the format asked for")
        if f[2]:  # sin versión no hay nada que comparar (como antes)
            rows.append(Package(f[0], f[1], f[2], f[3] or f[0], f[4] or f[2]))
    return rows


def _nothing_installed() -> bool:
    """La base de dpkg está vacía de verdad (un host rpm con dpkg instalado, una raíz recién hecha)."""
    try:
        return os.stat(STATUS).st_size == 0
    except FileNotFoundError:
        return True
    except OSError:
        return False


def versions() -> Inventory:
    """El inventario de esta generación de dpkg: un `dpkg-query -W` por cambio, compartido por todos.
    Sin respuesta de dpkg lanza NoAnswer (nunca un inventario vacío que se leería como «nada cambió»)."""
    global _inventory
    gen = generation()
    with _lock:
        if gen is not None and _inventory is not None and _inventory.generation == gen:
            return _inventory
    with _inventory_flight:
        with _lock:  # quien esperaba la ranura encuentra ya el resultado de otro
            if gen is not None and _inventory is not None and _inventory.generation == gen:
                return _inventory
        if backend() == "rpm":
            rpmdb = _rpm()
            db = rpmdb.db()
            try:
                rows = [Package(n, a, evr, *_rpm_source(src, n, evr)) for n, a, evr, src in db.packages()]
            except rpmdb.NoAnswer as e:
                raise NoAnswer(str(e)) from e
            inv = Inventory(gen, rows)
        else:
            out = _q(["dpkg-query", "-W", _FORMAT], INVENTORY_TIMEOUT_S)
            # en un host dpkg, no poder ejecutar la consulta no es «sin paquetes», tampoco mientras su base se asienta
            if out is None and (gen is not None or not _nothing_installed()):
                raise NoAnswer("dpkg-query: could not run")
            rows = _parse_inventory(out or "")
            if not rows and not _nothing_installed():
                raise NoAnswer("dpkg-query: an empty inventory, and dpkg has packages")
            inv = Inventory(gen, rows)
        if gen is not None:  # sin generación (no es un host dpkg) se pregunta cada vez y no se guarda
            with _lock:
                _inventory = inv
        return inv


def installed_versions() -> Mapping[str, str]:
    """{`paquete:arq` y `paquete`: versión} de todo lo instalado (lectura: no se puede modificar)."""
    return versions().versions


def lookup(pkg: str) -> Package | None:
    """El paquete instalado (`nginx` o `libc6:arm64`), o None si dpkg no lo conoce."""
    return versions().get(pkg)


def version_of(pkg: str) -> str | None:
    found = lookup(pkg)
    return found.version if found else None


def installed_at(pkg: str) -> float | None:
    """Cuándo se instaló lo que hay ahora de ese paquete: en dpkg, la fecha de su lista de ficheros (la reescribe en cada
    instalación); en rpm, el INSTALLTIME de su cabecera. None si no consta."""
    if backend() == "rpm":
        from arx.modules import rpmtrust
        at = rpmtrust.installed_at(pkg)
        return at.timestamp() if at else None
    found = lookup(pkg)
    base = pkg.partition(":")[0]
    names = [f"{base}:{found.arch}.list", f"{base}.list"] if found else [f"{pkg}.list"]
    for name in names:
        try:
            return os.stat(os.path.join(INFO_DIR, name)).st_mtime
        except OSError:
            continue
    return None


# ── dueños de ficheros ───────────────────────────────────────────────────────
def variants(path: str) -> list[str]:
    """La misma ruta antes y después de la fusión de /usr: dpkg puede conocer cualquiera."""
    out = [path]
    real = os.path.realpath(path)
    if real != path:
        out.append(real)
    for p in list(out):
        for short in ("/bin/", "/sbin/", "/lib/", "/lib64/"):
            if p.startswith("/usr" + short):
                out.append(p[4:])
            elif p.startswith(short):
                out.append("/usr" + p)
    return list(dict.fromkeys(out))


# dpkg-divert: el fichero de un paquete puede estar en el disco con otro nombre. Las listas y los md5sums lo siguen
# nombrando con el original, y el nombre original lo ocupa el paquete que pidió el desvío. dpkg compara el nombre tal
# cual viene en el paquete (un desvío de /bin/x no vale para /usr/bin/x), y aquí igual.
_div_cache: dict = {"sig": None, "map": {}}


def parse_diversions(text: str) -> dict[str, tuple[str, str]]:
    """{ruta original: (dónde queda, paquete que la desvió; «:» = a mano)}: el fichero de dpkg son tríos de líneas."""
    lines = textlines(text)
    return {lines[i]: (lines[i + 1], lines[i + 2]) for i in range(0, len(lines) - 2, 3)}


def _diversions_sig():
    try:
        return (DIVERSIONS, statsig.sig(os.stat(DIVERSIONS)))
    except OSError:
        return (DIVERSIONS, None)


def diversions() -> dict[str, tuple[str, str]]:
    """Los desvíos de este host (ninguno en rpm, que no los tiene). NoAnswer si el fichero está y no se puede leer."""
    sig = _diversions_sig()
    with _lock:
        if sig == _div_cache["sig"] and sig[1] is not None:
            return _div_cache["map"]
    if backend() == "rpm":
        return {}
    try:
        with open(DIVERSIONS, "rb") as f:
            found = parse_diversions(f.read().decode("utf-8", "surrogateescape"))
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise NoAnswer(f"{DIVERSIONS}: {e.strerror}") from e
    if sig[1] is not None and not statsig.racy(sig):
        with _lock:
            _div_cache.update(sig=sig, map=found)
    return found


def _same_package(a: str, b: str) -> bool:
    return a.partition(":")[0] == b.partition(":")[0]


def _lists(pkg: str, name: str) -> bool:
    """¿Trae ese paquete un fichero con ese nombre? De su lista, sin procesos. Sin lista (un paquete a medias), no."""
    try:
        files = [n for n in os.listdir(INFO_DIR) if n.endswith(".list") and _same_package(n[:-5], pkg)]
    except OSError:
        return False
    for n in files:
        try:
            with open(os.path.join(INFO_DIR, n), "rb") as fh:
                if name in fh.read().decode("utf-8", "surrogateescape").split("\n"):
                    return True
        except OSError:
            continue
    return False


def _there(path: str) -> bool:
    return os.path.lexists(path)


def moved(name: str, to: str, by: str, there=None, lists=None) -> bool:
    """¿Ha apartado ya ese desvío el fichero? `dpkg-divert` sin `--rename` solo lo apunta: el fichero sigue en su sitio
    hasta que dpkg vuelve a instalar el paquete. Está apartado si hay algo en el destino, o si el nombre original lo ocupa
    ya el fichero del paquete que lo desvió."""
    return (there or _there)(to) or (by != ":" and (lists or _lists)(by, name))


def listed(path: str) -> list[tuple[str, str | None, str | None]]:
    """Con qué nombres puede traer un paquete el fichero que hay en `path`: [(nombre, solo este paquete, todos menos
    este)], el más probable primero. Sin desvíos, las variantes de la ruta y cualquier paquete."""
    div = diversions()
    if not div:
        return [(v, None, None) for v in variants(path)]
    back = {to: orig for orig, (to, _by) in div.items()}
    out: list[tuple[str, str | None, str | None]] = []
    for v in variants(path):
        if v in back:                                    # lo apartó un desvío: su dueño lo llama por el original
            out.append((back[v], None, div[back[v]][1]))
        out.append((v, div[v][1], None) if v in div and moved(v, *div[v]) else (v, None, None))
    return out


def _fits(pkg: str, only: str | None, but: str | None) -> bool:
    return (only is None or _same_package(pkg, only)) and (but is None or not _same_package(pkg, but))


def names(path: str, pkg: str) -> list[str]:
    """Cómo puede venir en las listas de `pkg` (su `.list`, sus md5sums, sus conffiles) el fichero que hay en `path`."""
    return list(dict.fromkeys(n for n, only, but in listed(path) if _fits(pkg, only, but)))


def placed(name: str, pkg: str, div: Mapping[str, tuple[str, str]] | None = None, there=None, lists=None) -> str:
    """Dónde está en el disco el fichero que `pkg` lista como `name`: ahí, o adonde lo apartó el desvío de otro. `there`
    y `lists`, para mirarlo en otra raíz o en otro disco."""
    to = (diversions() if div is None else div).get(name)
    return name if to is None or _same_package(pkg, to[1]) or not moved(name, *to, there, lists) else to[0]


def _pick(path_names: list[tuple[str, str | None, str | None]], found: Mapping[str, list[str]]) -> str | None:
    return next((p for n, only, but in path_names for p in found.get(n, ()) if _fits(p, only, but)), None)


def owners_in_lists(paths: Iterable[str]) -> dict[str, str | None]:
    """Como `owners`, de las listas de dpkg en una pasada, sin procesos y sin caché."""
    asked = {p: listed(p) for p in dict.fromkeys(paths)}
    found = _list_owners(sorted({n for ns in asked.values() for n, _o, _b in ns}))
    return {p: _pick(ns, found) for p, ns in asked.items()}


def _askable(path) -> bool:
    """Solo rutas absolutas y sanas: `dpkg-query -S` toma patrones y busca por subcadena lo que no empieza por `/`;
    nada de eso se puede dejar a un nombre de fichero que elige quien lo crea."""
    return isinstance(path, str) and path.startswith("/") and len(path) <= MAX_PATH \
        and "\n" not in path and "\0" not in path


def _batches(paths: list[str]) -> Iterable[list[str]]:
    batch, size = [], 0
    for p in paths:
        if batch and (len(batch) >= BATCH_PATHS or size + len(p) > BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(p)
        size += len(p) + 1
    if batch:
        yield batch


def _search(paths: list[str], dpkg_host: bool, **once) -> dict[str, list[str]]:
    """{ruta: paquetes que la listan} de las que dpkg conoce, de una llamada por lote. NoAnswer si dpkg no contesta. En un host rpm,
    por el índice de nombres de fichero de rpmdb.sqlite (sin procesos)."""
    if backend() == "rpm":
        rpmdb = _rpm()
        try:
            got = rpmdb.db().owners(paths)
        except rpmdb.NoAnswer as e:
            raise NoAnswer(str(e)) from e
        return {p: [n] for p, n in got.items() if n}
    if NO_PROCESSES:
        return _list_owners(paths, **once)
    here = _search_here(paths) if dpkg_host else None
    if here is not None:
        return here
    found: dict[str, list[str]] = {}
    wanted = set(paths)
    for batch in _batches(paths):
        out = _q(["dpkg-query", "-S", *batch], SEARCH_TIMEOUT_S, ok=(0, 1))  # 1: alguna de ningún paquete
        if out is None and dpkg_host:  # no poder ejecutarlo no es «de ningún paquete»: se guardaría días
            raise NoAnswer("dpkg-query: could not run")
        for line in textlines((out or "")):
            if line.startswith(_DIVERSION):
                continue
            pkgs, sep, f = line.partition(": ")
            f = f.strip()
            if sep and f in wanted and f not in found:
                found[f] = [p.strip() for p in pkgs.split(",")]
    return found


def _search_here(paths: list[str]) -> dict[str, list[str]] | None:
    """Lo que contestaría `dpkg-query -S`, de las mismas listas que lee él y sin lanzarlo: cada pregunta suelta abría una
    unidad de systemd. Un dueño solo vale si dpkg lo tiene en su base (una lista suelta en la carpeta no hace dueño a
    nadie). None si algo no se puede leer o no cuadra: entonces se pregunta a dpkg, como siempre."""
    if os.path.dirname(INFO_DIR) != os.path.dirname(STATUS):   # las listas de otra base no contestan por esta
        return None
    try:
        found = _scan_lists(paths, INFO_DIR)
        known = versions() if found else None
    except NoAnswer:
        return None
    if known is not None and any(known.get(p) is None for pkgs in found.values() for p in pkgs):
        return None
    return found


def _search_lists(paths: list[str], info_dir: str | None = None) -> dict[str, str]:
    """{ruta: el primer paquete que la lista}, sin mirar los desvíos (`owners_in_lists` los mira)."""
    return {p: pkgs[0] for p, pkgs in _list_owners(paths, info_dir).items()}


def _list_owners(paths: list[str], info_dir: str | None = None, once: bool = False) -> dict[str, list[str]]:
    """{ruta: paquetes que la listan} leyendo las listas de ficheros de dpkg, sin procesos (arx-gate). El paquete, como
    lo dice `dpkg-query -S` («nginx» o «libc6:arm64»). Una lista que no se puede leer es NoAnswer, nunca «de ningún
    paquete». `once`: una pregunta de quien junta todas las suyas en una (earlyunits), fuera del tope por minuto."""
    info_dir = INFO_DIR if info_dir is None else info_dir
    now = time.monotonic()   # el tope de recorridos, solo para quien no puede lanzar dpkg (arx-gate)
    _list_scans[:] = [t for t in _list_scans if 0 <= now - t < 60]
    if not once and len(_list_scans) >= LIST_SCANS_PER_MIN:   # muchas rutas nuevas seguidas: no se recorre el disco sin fin
        raise NoAnswer("dpkg lists: too many scans this minute")
    if not once:
        _list_scans.append(now)
    return _scan_lists(paths, info_dir)


def _scan_lists(paths: list[str], info_dir: str) -> dict[str, list[str]]:
    """El recorrido de las listas. Unas pocas rutas se buscan enteras en cada una, sin partirla en líneas."""
    wanted: set[str] = set(paths)
    found: dict[str, list[str]] = {}
    shared = wanted & diversions().keys()   # un nombre desviado lo listan dos paquetes: hacen falta los dos
    try:
        lists = sorted(n for n in os.listdir(info_dir) if n.endswith(".list"))
    except OSError as e:
        raise NoAnswer(f"{info_dir}: {e.strerror}") from e
    few = [(p, b"\n%b\n" % p.encode("utf-8", "surrogateescape")) for p in sorted(wanted)] \
        if len(wanted) <= FEW_PATHS else None
    for name in lists:
        try:
            with open(os.path.join(info_dir, name), "rb") as f:
                raw = f.read()
        except OSError as e:
            raise NoAnswer(f"{name}: {e.strerror}") from e
        if few is not None:
            raw = b"\n%b\n" % raw
            lines = [p for p, line in few if line in raw]
        else:
            lines = raw.decode("utf-8", "surrogateescape").split("\n")
        for line in lines:   # solo «\n» separa (splitlines también parte por \x1c, \x85, \u2028…)
            if line in wanted and (line in shared or line not in found):
                found.setdefault(line, []).append(name[:-len(".list")])
        if not shared and len(found) == len(wanted):
            break
    return found


def owners(paths: Iterable[str], once: bool = False) -> dict[str, str | None]:
    """{ruta: paquete dueño, o None si no es de ninguno}. Una llamada a dpkg para todas las que no estén ya en
    caché; la caché vale hasta el siguiente cambio de dpkg. NoAnswer si dpkg no contesta (y no se guarda nada
    de lo que faltó: un «no hay respuesta» no es «no es de ningún paquete»). `once`: ver _list_owners."""
    global _owner_gen
    result: dict[str, str | None] = {}
    todo: list[str] = []
    for p in dict.fromkeys(paths):
        if _askable(p):
            todo.append(p)
        else:
            result[p] = None
    if not todo:
        return result
    gen = generation()
    refresh: list[str] = []
    with _lock:
        if gen is None:
            _owner_cache.clear()
            _owner_gen = None
        elif _owner_gen != gen:  # dpkg cambió: lo de antes ya no vale, pero se vuelve a preguntar junto
            refresh = list(_owner_cache)[-WARM_MAX:]
            _owner_cache.clear()
            _owner_gen = gen
        for p in todo:
            if p in _owner_cache:
                _owner_cache.move_to_end(p)
                result[p] = _owner_cache[p]
    missing = [p for p in todo if p not in result]
    if not missing:
        return result
    # las rutas se piden con sus variantes (fusión de /usr, desvíos) y se queda con la primera que dpkg conozca
    asked = {p: listed(p) for p in missing}
    warm = [r for r in refresh if _askable(r) and r not in asked]
    for r in warm:
        asked[r] = listed(r)
    query = list(dict.fromkeys(n for ns in asked.values() for n, _o, _b in ns))
    found = _search(query, gen is not None, **({"once": True} if once else {}))  # NoAnswer sube: nada se guarda
    resolved = {p: _pick(ns, found) for p, ns in asked.items()}
    with _lock:
        if gen is not None and _owner_gen == gen:  # nadie rotó la caché a otra generación mientras tanto
            for p, owner in resolved.items():
                _owner_cache[p] = owner
            while len(_owner_cache) > CACHE_MAX:
                _owner_cache.popitem(last=False)
    for p in missing:
        result[p] = resolved[p]
    return result


def owner(path: str) -> str | None:
    return owners([path])[path]


def kept_owner(path: str) -> tuple[str | None] | None:
    """(dueño,) si ya se preguntó por esa ruta y dpkg no ha cambiado desde entonces; None si habría que preguntarlo."""
    gen = generation()
    with _lock:
        return (_owner_cache[path],) if gen is not None and _owner_gen == gen and path in _owner_cache else None

