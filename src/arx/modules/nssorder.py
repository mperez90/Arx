"""Qué servicios pone o quita un paquete en /etc/nsswitch.conf.

El fichero no es de ningún paquete: el guion de instalación de los que traen un servicio de nombres (libnss-mdns,
libnss-sss…) lo añade a su línea, y lo borra al quitarlos. El cambio es suyo si lo único distinto son servicios cuya
biblioteca (libnss_NOMBRE.so.2) trae un paquete de la transacción: el resto de cada línea sigue igual y en el mismo orden,
y nada se pone delante de los ficheros del propio equipo.

Aquí solo se compara. Quién firma las bibliotecas y cuándo se da por bueno lo decide pkgstory."""
from __future__ import annotations

import glob
import os
import re

from arx.modules import cfgsem

PATH = "/etc/nsswitch.conf"
FOLDERS = ("/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib/*-linux-gnu*", "/usr/lib/*-linux-gnu*",
           "/usr/local/lib", "/usr/local/lib64", "/usr/local/lib/*-linux-gnu*")
OWN = ("files", "compat")           # los ficheros del propio equipo
ACTIONS = ("[NOTFOUND=return]", "[!UNAVAIL=return]")
_ROW = re.compile(r"^([a-z_]+)\s*:\s*(.*)$")
_WORD = re.compile(r"\[[^]]*\]|[^\s\[\]]+")
_NAME = re.compile(r"^[A-Za-z0-9_]{1,40}$")


def _rows(lines) -> dict[str, list[tuple[str, tuple]]] | None:
    """{base: [(servicio, acciones)…]}, o None si hay algo que no se sabe leer o repetido."""
    out: dict[str, list[tuple[str, tuple]]] = {}
    for line in lines:
        m = _ROW.match(line.partition("#")[0].strip())
        if not m or m[1] in out or _WORD.sub("", m[2]).strip():
            return None
        row: list[tuple[str, tuple]] = []
        for word in _WORD.findall(m[2]):
            if not word.startswith("["):
                row.append((word, ()))
            elif row:
                row[-1] = (row[-1][0], (*row[-1][1], " ".join(word[1:-1].split())))
            else:
                return None
        if len({s for s, _a in row}) != len(row):
            return None
        out[m[1]] = row
    return out


def names(lines) -> set[str]:
    """Los servicios que se nombran en esas líneas."""
    return {s for row in (_rows(lines) or {}).values() for s, _a in row if _NAME.match(s)}


def libraries(service: str) -> list[str]:
    """Dónde está su biblioteca: todas, porque no se sabe cuál cargará cada programa."""
    if not _NAME.match(service):
        return []
    return sorted({os.path.join(os.path.realpath(d), os.path.basename(p))
                   for f in FOLDERS for p in glob.glob(f"{f}/libnss_{service}.so.2") for d in (os.path.dirname(p),)})


def _moves(was: list, now: list) -> tuple[set[str], set[str]] | None:
    """(servicios puestos, servicios quitados) en una línea, o None si cambió algo más."""
    had, have = {s for s, _a in was}, {s for s, _a in now}
    put, taken = have - had, had - have
    if [x for x in now if x[0] not in put] != [x for x in was if x[0] not in taken]:
        return None
    own = [i for i, (s, _a) in enumerate(now) if s in OWN]
    for i, (service, actions) in enumerate(now):
        if service in put and (own and i < own[0] or any(f"[{a}]" not in ACTIONS for a in actions)):
            return None
    return put, taken


def explain(before, text: str, owner, touched: set[str], quit_: set[str],
            kept: dict[str, str]) -> tuple[list[str], set[str]] | None:
    """(bibliotecas que tienen que venir firmadas, paquetes que lo cambiaron), o None si no es solo eso. `before`: las
    líneas de antes; `owner(ruta)`: su paquete; `touched`: los de la transacción; `quit_`: los que se quitan;
    `kept`: {ruta: paquete} de las bibliotecas mientras estaban."""
    was, now = _rows(before), _rows(cfgsem.lines(text).canon)
    if was is None or now is None:
        return None
    signed: list[str] = []
    packages: set[str] = set()
    for base in was.keys() | now.keys():
        # Una base sin línea busca en los ficheros: es lo mismo que escribirlo.
        moved = _moves(was.get(base, [("files", ())]), now.get(base, [("files", ())]))
        if moved is None:
            return None
        put, taken = moved
        for service in put:
            found = libraries(service)
            who = {owner(p) for p in found}
            if not found or None in who or not who <= touched:
                return None
            signed += found
            packages |= who
        for service in taken:
            who = {pkg for p, pkg in kept.items() if p.endswith(f"/libnss_{service}.so.2")}
            if libraries(service) or not who or not who <= quit_:
                return None
            packages |= who
    return sorted(set(signed)), packages
