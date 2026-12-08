"""Arx · logcursor — leer el registro de incidentes por cursor, sin perder ni repetir líneas.

Lo usan quienes sacan el registro del host: el testigo (W8) y los exportadores (W11). Cada uno guarda dónde se quedó
(offset, número de línea de la cadena, su id, el inodo del fichero y el hash de la última línea enviada) y, antes de
leer, lo revisa contra el fichero: si se recortó, se sustituyó o lo que hay antes del cursor ya no es lo que se envió
(recortado y vuelto a crecer), lo busca de nuevo por número de línea de la cadena (logchain).

Las líneas sin sellar (la cadena falló al escribirlas) viajan con la sellada que las ata: un lote nunca termina en una
línea sin sellar, que la siguiente aún puede reescribir en su lugar.
"""
from __future__ import annotations

import hashlib
import os

from arx.modules import logchain

MAX_BATCH_LINES = 200
MAX_BATCH_BYTES = 256 * 1024


def seq_of(raw: bytes) -> tuple[str | None, int | None]:
    """(id de la cadena, número de línea) de una línea sellada; (None, None) si no lo está."""
    obj = logchain.parse(raw)
    c = (obj or {}).get(logchain.FIELD)
    if isinstance(c, dict) and isinstance(c.get("seq"), int):
        return c.get("id"), c["seq"]
    return None, None


def locate(path, chain_id: str | None, after_seq: int | None) -> tuple[int, bool]:
    """Dónde empieza lo que aún no se ha enviado: justo tras la línea `after_seq` de esta cadena; si ya no está
    (recortado, sustituido), en la primera línea de esta cadena con un número mayor, o en el principio de la cadena
    actual si empezó de nuevo. Devuelve (offset, si encontró exactamente esa línea y la siguiente es la que toca)."""
    off, after, first_newer, current_start = 0, None, None, None
    cur_id, next_seq = None, None
    try:
        with open(path, "rb") as f:
            for raw in f:
                line = raw.rstrip(b"\n")
                obj = logchain.parse(line)
                c = (obj or {}).get(logchain.FIELD)
                if isinstance(c, dict) and "id" in c:
                    cur_id, current_start = c["id"], off
                if isinstance(c, dict) and isinstance(c.get("seq"), int) and cur_id == chain_id:
                    if c["seq"] == after_seq:
                        after, next_seq = off + len(raw), None
                    elif after is not None and next_seq is None:
                        next_seq = c["seq"]   # lo que sigue a esa línea: si no es la siguiente, faltan líneas
                    elif after_seq is not None and c["seq"] > after_seq and first_newer is None and after is None:
                        first_newer = off
                off += len(raw)
    except FileNotFoundError:
        return 0, False
    if cur_id == chain_id and after is not None:
        return after, next_seq in (None, after_seq + 1)
    if cur_id == chain_id and first_newer is not None:
        return first_newer, False
    return (current_start if current_start is not None else off), False


def read_batch(path, offset: int, max_lines: int = MAX_BATCH_LINES,
               max_bytes: int = MAX_BATCH_BYTES) -> tuple[list[str], int, int | None, int]:
    """Líneas completas desde `offset`, hasta la última sellada (lo sin sellar viaja con la sellada que lo ata).
    Devuelve (líneas, offset nuevo, último seq, líneas sin sellar que quedan esperando)."""
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(max_bytes + logchain.MAX_LINE)
    except FileNotFoundError:
        return [], offset, None, 0
    lines, pos, cut, last_seq = [], 0, 0, None
    pending: list[str] = []
    while len(lines) + len(pending) < max_lines:
        nl = data.find(b"\n", pos)
        if nl < 0:
            break
        raw = data[pos:nl]
        pos = nl + 1
        text = raw.decode("utf-8", "surrogateescape").encode("utf-8", "backslashreplace").decode("utf-8")
        _cid, seq = seq_of(raw)
        pending.append(text)
        if seq is not None:
            lines += pending
            pending = []
            cut, last_seq = pos, seq
            if cut >= max_bytes:
                break
    return lines, offset + cut, last_seq, len(pending)


def line_before(path, off: int) -> bytes | None:
    """La línea completa que acaba justo en `off` (sin su salto), o None si en `off` no acaba ninguna."""
    if off <= 0:
        return b""
    with open(path, "rb") as f:
        start = max(0, off - logchain.MAX_LINE)
        f.seek(start)
        data = f.read(off - start)
    if not data.endswith(b"\n"):
        return None
    body = data[:-1]
    cut = body.rfind(b"\n")
    return body[cut + 1:] if cut >= 0 or start == 0 else None


def tail_hash(raw: bytes | None) -> str | None:
    return hashlib.sha256(raw).hexdigest()[:32] if raw is not None else None


def end_position(path) -> dict:
    """Un cursor que empieza al final de lo que hay ahora (un destino nuevo no recibe el historial entero)."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return {"offset": 0, "seq": None, "id": None, "ino": None, "tail": None}
    off = st.st_size
    raw = line_before(path, off)
    cid, seq = seq_of(raw) if raw else (None, None)
    if seq is None:   # el final no es una línea sellada: se empieza por la última que lo esté
        cid, seq = logchain.head().get("id"), logchain.head().get("seq")
    return {"offset": off, "seq": seq, "id": cid, "ino": st.st_ino, "tail": tail_hash(raw)}


def revalidate(saved: dict, path) -> dict:
    """El cursor guardado, revisado contra el fichero. Devuelve {offset, seq, id, ino}."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return {"offset": 0, "seq": saved.get("seq"), "id": saved.get("id")}
    off = int(saved.get("offset") or 0)
    if off > st.st_size or saved.get("ino") not in (None, st.st_ino) or (
            saved.get("tail") and tail_hash(line_before(path, off)) != saved["tail"]):
        off = locate(path, saved.get("id"), saved.get("seq"))[0]
    return {"offset": off, "seq": saved.get("seq"), "id": saved.get("id"), "ino": st.st_ino}
