"""Los `/etc/pam.d/common-*` que escribe pam-auth-update, calculados otra vez a partir de los perfiles instalados.

En Debian y Ubuntu, un paquete que trae un módulo de PAM deja un perfil en /usr/share/pam-configs y pide a
pam-auth-update que rehaga esos ficheros. No son de ningún paquete ni tienen huella con que compararlos, así que se
genera lo que tendría que haber escrito: si el fichero dice exactamente eso, con los perfiles que ya estaban activos y los
de los paquetes de la transacción, el cambio es suyo. Da igual quién lo escribiera: cuenta el contenido.

Aquí solo se calcula. Quién firma los perfiles y cuándo se da por bueno lo decide pkgstory."""
from __future__ import annotations

import itertools
import os
import re

from arx.textio import textlines

PAMD = "/etc/pam.d"
PROFILES = "/usr/share/pam-configs"
TEMPLATES = "/usr/share/pam"
TYPES = ("auth", "account", "password", "session", "session-noninteractive")
BLOCKS = (("Primary", '# here are the per-package modules (the "Primary" block)',
           "# here's the fallback if no module succeeds"),
          ("Additional", '# and here are more per-package modules (the "Additional" block)',
           "# end of pam-auth-update config"))
MAX_PROFILES = 200
MAX_CHOICES = 6      # perfiles de la transacción que pueden estar o no: 2^6 combinaciones
_FIELD = re.compile(r"^(\S+):\s+(.*?)\s*$", re.S)
_MODULE = re.compile(r"^((?:\[[^]]+\]|\w+)\s+\S+)\s*(.*)$")
_LINE = re.compile(r"^(-?\w+)\s+(\[[^]]*\]|\S+)\s+(\S+)\s*(.*)$")
_NOBODY = "[default=1] pam_permit.so"    # lo que escribe si no hay ningún módulo principal


def kind_of(path: str) -> str | None:
    """El tipo («auth», «password»…) si es uno de los ficheros que genera, o None."""
    folder, _, name = path.rpartition("/")
    kind = name.removeprefix("common-")
    return kind if folder == PAMD and name != kind and kind in TYPES else None


def _text(path: str) -> str | None:
    from arx.modules import integrity
    _meta, data = integrity._read_safely(path)
    return None if data is None else data.decode("utf-8", errors="replace")


def _canon(text: str) -> list[str]:
    from arx.modules import cfgsem
    return list(cfgsem.lines(text).canon)


def _key(line: str) -> tuple | None:
    """(tipo, control sin los saltos numerados, módulo): la misma línea aunque cambien sus opciones o su sitio."""
    m = _LINE.match(line)
    return m and (m[1], re.sub(r"=\d+", "=N", " ".join(m[2].split())), m[3])


def _opts(line: str) -> tuple:
    m = _LINE.match(line)
    return tuple(m[4].split()) if m else ()


class Profile:
    def __init__(self, name: str, path: str, text: str):
        self.name, self.path = name, path
        f: dict[str, str] = {}
        field = None
        for raw in textlines(text, keepends=True):
            if m := _FIELD.match(raw):
                field = m[1].removesuffix("-Final")
                f[field] = m[2]
            elif field is not None and raw.strip():
                f[field] = (f[field] + "\n" + raw.strip()).lstrip()
        if f.get("Session-Interactive-Only", "") != "yes":
            for tail in ("-Type", "", "-Initial"):
                if "Session" + tail in f:
                    f["Session-noninteractive" + tail] = f["Session" + tail]
        self.fields = f
        prio = re.match(r"\s*(-?\d+)", f.get("Priority", ""))
        self.priority = int(prio[1]) if prio else 0
        self.default = f.get("Default", "") == "yes"

    def block(self, kind: str) -> str:
        return self.fields.get(kind.capitalize() + "-Type", "")

    def lines(self, kind: str, first: bool) -> list[str]:
        name = kind.capitalize()
        text = self.fields.get(name + "-Initial") if first else None
        return [x for x in (text if text is not None else self.fields.get(name, "")).split("\n") if x]


def profiles() -> list[Profile]:
    """Los perfiles instalados, en el orden en que los escribe."""
    try:
        names = sorted(os.listdir(PROFILES), reverse=True)
    except OSError:
        return []
    out = []
    for name in names[:MAX_PROFILES]:
        if name.startswith(".") or name.endswith("~") or (name.startswith("#") and name.endswith("#")):
            continue
        if (text := _text(f"{PROFILES}/{name}")) is not None:
            out.append(Profile(name, f"{PROFILES}/{name}", text))
    return sorted(out, key=lambda p: -p.priority)     # (estable: a igual prioridad, el nombre al revés)


def _write(line: str, kind: str, jump: int, diffs: dict) -> str | None:
    m = _MODULE.match(line)
    if not m:
        return None
    head = f"{kind.partition('-')[0]} " + m[1].replace("end", str(jump))
    key = _key(" ".join(head.split()))
    add, remove = diffs.get(key, ((), ()))
    opts = [o for o in m[2].split() if o not in remove]
    return " ".join([*head.split(), *opts, *sorted(o for o in add if o not in opts)])


def _blocks(kind: str, active: list[Profile], diffs: dict) -> dict[str, list[tuple[str, Profile | None]]] | None:
    """{bloque: [(línea, perfil)]} con estos perfiles activos."""
    out = {}
    for block, _start, _end in BLOCKS:
        rows = [(p, x) for i, p in enumerate(p for p in active if p.block(kind) == block)
                for x in p.lines(kind, i == 0)]
        jump = len(rows) - (block == "Additional")
        made = [(_write(x, kind, jump - i, diffs), p) for i, (p, x) in enumerate(rows)]
        if any(line is None for line, _p in made):
            return None
        if block == "Primary" and not rows:
            made = [(f"{kind.partition('-')[0]} {_NOBODY}", None)]
        out[block] = made
    return out


def _parts(text: str) -> list[tuple[str | None, list[str]]] | None:
    """El fichero en trozos: (bloque o None, sus líneas con efecto). None si no tiene las marcas de pam-auth-update."""
    out: list[tuple[str | None, list[str]]] = [(None, [])]
    waiting = list(BLOCKS)
    end = None
    for raw in textlines(text):
        if end is not None and raw.startswith(end):
            out.append((None, []))
            end = None
        elif end is None and waiting and raw.startswith(waiting[0][1]):
            block, _start, end = waiting.pop(0)
            out.append((block, []))
        out[-1][1].append(raw)
    if waiting or end is not None:
        return None
    return [(b, _canon("\n".join(rows))) for b, rows in out]


def _diffs(kind: str, was: list[str], known: list[Profile]) -> dict:
    """Las opciones que el administrador añadió o quitó en cada línea, que pam-auth-update conserva."""
    base: dict[tuple, list[tuple]] = {}
    for p in known:
        for first in (True, False):
            for x in p.lines(kind, first):
                if (line := _write(x, kind, 1, {})) is not None:
                    base.setdefault(_key(line), []).append(_opts(line))
    out = {}
    for line in was:
        have = _opts(line)
        if choices := base.get(_key(line)):
            pairs = [(tuple(o for o in have if o not in c), tuple(o for o in c if o not in have)) for c in choices]
            if any(best := min(pairs, key=lambda d: len(d[0]) + len(d[1]))):
                out[_key(line)] = best
    return out


def explain(path: str, was: list[str], text: str, owner, touched, gone, modules) -> tuple[list[str], set[str]] | None:
    """Si `text` es lo que pam-auth-update escribe donde estaban las líneas `was` tras una transacción de paquetes:
    (ficheros que lo prueban y tienen que estar firmados, paquetes que lo cambiaron). None si no lo es.

    `owner(ruta)`: el paquete de un perfil. `touched`: los paquetes de la transacción; `gone`: los que se quitan.
    `modules`: {módulo de PAM: paquete} de esos paquetes, también los que ya no están en el disco."""
    kind, parts = kind_of(path), _parts(text)
    if kind is None or parts is None:
        return None
    known = [p for p in profiles() if p.block(kind) and p.lines(kind, False)]
    before = {_key(x) for x in was}
    owners = {p.name: owner(p.path) for p in known}

    def keys(p: Profile, first: bool) -> set:
        return {_key(_write(x, kind, 1, {}) or "") for x in p.lines(kind, first)}
    on = {p.name for p in known if keys(p, False) <= before or keys(p, True) <= before}
    mine = {n for n, pkg in owners.items() if pkg in touched}
    fixed = {n for n in on if owners[n] not in gone}
    free = sorted((mine & (on | {p.name for p in known if p.default})) - fixed)
    choices = itertools.product((True, False), repeat=len(free)) if len(free) <= MAX_CHOICES else \
        [(v,) * len(free) for v in (True, False)]
    changed = _diffs(kind, was, known)
    theirs = {k for p in known if p.name in mine for first in (True, False) for k in keys(p, first)}
    plans = [changed]
    if theirs & set(changed):       # un perfil que cambia de versión se escribe sin arreglo a lo que había
        plans.append({k: v for k, v in changed.items() if k not in theirs})
    now = [x for b, rows in parts if b for x in rows]
    for choice, diffs in itertools.product(list(choices), plans):
        active = fixed | {n for n, yes in zip(free, choice) if yes}
        made = _blocks(kind, [p for p in known if p.name in active], diffs)
        if made and [line for b, _rows in parts if b for line, _p in made[b]] == now:
            return _proof(kind, was, parts, made, known, owners, modules, gone)
    return None


def _proof(kind, was, parts, made, known, owners, modules, gone) -> tuple[list[str], set[str]] | None:
    """Con el contenido ya comprobado: qué cambió de verdad y quién lo explica."""
    def same(line: str) -> tuple:
        return _key(line), _opts(line)
    old = [same(x) for x in was]
    whole = [x for _b, rows in parts for x in rows]
    new = [same(x) for x in whole]
    nobody = same(f"{kind.partition('-')[0]} {_NOBODY}")
    if nobody in new and nobody not in old:         # se quedó sin ningún módulo principal: eso se mira siempre
        return None
    moved = [x for x in old if x in new and x != nobody] != [x for x in new if x in old and x != nobody]
    signed: list[str] = []
    packages: set[str] = set()
    for line, p in (row for rows in made.values() for row in rows):
        if p is not None and (moved or same(line) not in old):
            if p.path not in signed:
                signed.append(p.path)
            if same(line) not in old and owners[p.name]:
                packages.add(owners[p.name])
    outside = [x for b, rows in parts if not b for x in rows]
    if moved or any(same(x) not in old for x in outside):
        template = f"{TEMPLATES}/common-{kind}"
        ships = _text(template)
        if ships is None or any(same(x) not in old and x not in _canon(ships) for x in outside):
            return None
        signed.append(template)
    left = {k for k, _o in new}
    for line, (key, _o) in zip(was, old):
        if key in left or (key, _o) == nobody:
            continue
        by = next((owners[p.name] for p in known if owners[p.name] in gone and any(
            _key(_write(x, kind, 1, {}) or "") == key for first in (True, False) for x in p.lines(kind, first))), None)
        by = by or (key and modules.get(os.path.basename(key[2])))
        if not by:
            return None
        packages.add(by)
    return signed, packages
