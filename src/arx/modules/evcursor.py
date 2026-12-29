"""Arx · evcursor: por dónde va el guardián en un registro que otro proceso alarga y rota (los sucesos del gate).

Leer y dar por atendido son dos pasos. `take` entrega lo nuevo y apunta la entrega; `done`, al terminar el barrido con
todo atendido, mueve el cursor. Un barrido cortado (el proceso termina) o que falla (`again`) lo vuelve a recibir: repetir
una nota no cuesta nada, porque un hallazgo se reconoce por su huella. Tras TRIES_MAX entregas sin confirmar se sigue
desde donde acabó la primera, para que una nota que rompe el barrido no pare las siguientes.

La rotación deja lo anterior en «.1»: si el cursor estaba ahí, primero se termina ese fichero. Un fichero se reconoce por
su inodo, su tamaño y los últimos bytes ya leídos (el inodo solo no basta: se reutiliza).

Aquí no se escribe nada: el estado lo guarda quien llama, bajo su cerrojo y con el valor que se le devuelve.
"""
from __future__ import annotations

import hashlib
import json
import os

from arx.i18n import tr

TRIES_MAX = 3
TAIL = 64                    # los bytes de antes del cursor que lo identifican
OLD_LIMIT = 4 << 20          # de lo ya rotado se lee más de una vez: la rotación siguiente se lo lleva


def _open(path: str):
    try:
        return open(path, "rb")
    except (FileNotFoundError, NotADirectoryError):
        return None


def _tail(f, off: int) -> str:
    f.seek(max(0, off - TAIL))
    return hashlib.blake2s(f.read(min(off, TAIL)), digest_size=8).hexdigest()


def _is_at(f, pos: dict) -> bool:
    """¿Es este el fichero de la posición? Las de una versión anterior no llevan `tail`: el inodo y el tamaño."""
    if f is None:
        return False
    st = os.fstat(f.fileno())
    return st.st_ino == pos["ino"] and pos["off"] <= st.st_size and (not pos.get("tail") or _tail(f, pos["off"]) == pos["tail"])


def _mark(f) -> list[int] | None:
    if f is None:
        return None
    st = os.fstat(f.fileno())
    return [st.st_ino, st.st_size]


def _position(rec) -> dict | None:
    """La posición de un cursor guardado, o None si no hay ninguna que valga."""
    if not isinstance(rec, dict):
        return None
    ino, off, old = rec.get("ino"), rec.get("off"), rec.get("old")
    if not isinstance(ino, int) or not isinstance(off, int) or off < 0:
        return None
    return {"ino": ino, "off": off, "tail": rec.get("tail") if isinstance(rec.get("tail"), str) else "",
            "old": old if isinstance(old, list) else None}


def _lines(f, off: int, limit: int) -> tuple[list[dict], int, bool]:
    """(lo leído, dónde acaba, si llegó al final). Solo líneas completas; una más larga que `limit` se salta."""
    f.seek(off)
    data = f.read(limit)
    end = data.rfind(b"\n") + 1
    if not end and len(data) == limit:
        end = limit
    out = []
    for raw in data[:end].split(b"\n"):
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out, off + end, len(data) < limit


class Reader:
    """La lectura de un registro en este proceso."""

    def __init__(self):
        self._given = None       # (ruta, la posición guardada de la que se partió, hasta dónde se ha entregado)

    def take(self, path, cur, limit: int = 1 << 20) -> tuple[list[dict], dict | None]:
        """Lo nuevo desde `cur` (el cursor guardado) y, si hay que guardar que se ha entregado, el cursor con esa nota.
        Dentro del mismo proceso, otra llamada sigue donde acabó la anterior."""
        path = str(path)
        base, given = _position(cur), self._given
        tries, past = (cur.get("tries"), _position(cur.get("past"))) if isinstance(cur, dict) else (0, None)
        tries = tries if isinstance(tries, int) and tries > 0 else 0
        going_on = given is not None and given[:2] == (path, base)
        start = given[2] if going_on else base
        if not going_on:
            self._given = None
            if tries >= TRIES_MAX and past is not None:
                start = base = past
                tries, past = 0, None
        main, old = _open(path), _open(path + ".1")
        try:
            if main is not None and old is not None and os.path.sameopenfile(main.fileno(), old.fileno()):
                old.close()          # rotado entre las dos aperturas: es el mismo
                old = None
            events, end, lost = self._read(main, old, start, limit)
        finally:
            for f in (main, old):
                if f is not None:
                    f.close()
        if end is None or end == start:
            return [], None
        self._given = (path, base, end)
        if going_on:
            return events, None
        if lost and not tries:       # una vez, no en cada entrega de lo mismo
            print(tr("  ⚠ {file}: it was rotated twice before it was read; some of its notes were not read.",
                     file=os.path.basename(path)))
        if base is None:             # la primera vez: el cursor empieza en lo leído, y su principio es no tener ninguno
            return events, {"tries": tries + 1, "past": past or end}
        return events, {**base, "tries": tries + 1, "past": past or end}

    @staticmethod
    def _read(main, old, start, limit: int) -> tuple[list[dict], dict | None, bool]:
        lost, from_old, from_main = False, None, 0
        if start is not None:
            if _is_at(main, start):
                from_main = start["off"]
            elif _is_at(old, start):
                from_old = start["off"]
            else:                    # ni uno ni otro: lo rotado, entero, si no es lo que ya había entonces
                seen = _mark(old) == start["old"]
                lost, from_old = not seen, None if seen or old is None else 0
        events, end = [], None
        if from_old is not None:
            events, off, whole = _lines(old, from_old, max(limit, OLD_LIMIT))
            if not whole or main is None:
                return events, {"ino": os.fstat(old.fileno()).st_ino, "off": off, "tail": _tail(old, off), "old": None}, lost
        if main is not None:
            more, off, _whole = _lines(main, from_main, limit)
            events += more
            if off or start is not None:
                end = {"ino": os.fstat(main.fileno()).st_ino, "off": off, "tail": _tail(main, off) if off else "",
                       "old": _mark(old)}
                if from_main and off == from_main:
                    end = start      # nada nuevo
        return events, end, lost

    def done(self, cur) -> dict | None:
        """Lo entregado está atendido: el cursor que hay que guardar, o None si otro proceso ya lo movió."""
        given, self._given = self._given, None
        if given is None:
            return None
        now = _position(cur)
        past = _position(cur.get("past")) if now and isinstance(cur, dict) else None
        if now == given[1] or (past is not None and past == given[1]):
            return given[2]
        return None

    def again(self) -> None:
        """Lo entregado no se pudo atender: la próxima vez se entrega de nuevo."""
        self._given = None
