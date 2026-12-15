"""Arx · logcursor — leer el registro de incidentes por cursor, sin perder ni repetir líneas.

Lo usan quienes sacan el registro del host: el testigo (W8) y los exportadores (W11). Cada uno guarda dónde se quedó
(offset, número de línea de la cadena, su id, el inodo del fichero y el hash de la última línea enviada) y, antes de
leer, lo revisa contra el fichero: si se recortó, se sustituyó o lo que hay antes del cursor ya no es lo que se envió
(recortado y vuelto a crecer), lo busca de nuevo por número de línea de la cadena (logchain).

Las líneas sin sellar (la cadena falló al escribirlas) viajan con la sellada que las ata: un lote nunca termina en una
línea sin sellar, que la siguiente aún puede reescribir en su lugar.

Rotación (revisión 0.1.2, 04-M9): si el fichero cambió porque se apartó (logchain.rotated_files), el cursor sigue en el
apartado hasta su final (`revalidate` devuelve su ruta en "path") y luego pasa al principio del actual, que continúa la
cadena: ni se pierde ni se repite nada. Los que solo quieren lo último (`recent`) leen desde el final con `pread`, sin
cargar el fichero entero (con 100.000 líneas eran ~140 MB por lectura con MemoryMax=512M).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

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
                elif cur_id is None and isinstance(c, dict) and isinstance(c.get("cont"), dict):
                    cur_id = c["cont"].get("id")   # un fichero que continúa la cadena desde un apartado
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


def _scan(path, chain_id: str | None, after_seq: int | None) -> dict:
    """En un fichero: dónde acaba la línea `after_seq` de la cadena y qué sigue; o la primera con un número mayor."""
    out = {"after": None, "next": None, "newer_off": None, "newer_seq": None, "size": 0}
    cur_id, off = None, 0
    try:
        with open(path, "rb") as f:
            for raw in f:
                obj = logchain.parse(raw.rstrip(b"\n"))
                c = (obj or {}).get(logchain.FIELD)
                if isinstance(c, dict) and "id" in c:
                    cur_id = c["id"]
                elif cur_id is None and isinstance(c, dict) and isinstance(c.get("cont"), dict):
                    cur_id = c["cont"].get("id")
                if isinstance(c, dict) and isinstance(c.get("seq"), int) and cur_id == chain_id:
                    if c["seq"] == after_seq:
                        out["after"], out["next"] = off + len(raw), None
                    elif out["after"] is not None and out["next"] is None:
                        out["next"] = c["seq"]
                    elif after_seq is not None and c["seq"] > after_seq and out["newer_off"] is None \
                            and out["after"] is None:
                        out["newer_off"], out["newer_seq"] = off, c["seq"]
                off += len(raw)
    except OSError:
        pass
    out["size"] = off
    return out


def locate_any(path, chain_id: str | None, after_seq: int | None) -> tuple[Path, int, bool, int]:
    """Como `locate`, en todos los ficheros (los apartados por la rotación, por la cadena, y el actual). Devuelve
    (fichero, offset, exacto, líneas perdidas): si la línea pedida ya no está en ninguno (la retención la borró), el
    primer sitio con algo posterior y cuántas líneas de la cadena faltan hasta ahí (revisión R9: nunca un salto en
    silencio)."""
    path = Path(path)
    files = [*logchain.rotated_files(path), path]
    newer = None
    for i, f in enumerate(files):
        r = _scan(f, chain_id, after_seq)
        if r["after"] is not None:
            if r["after"] >= r["size"] and i + 1 < len(files):   # era la última de ese fichero: lo que sigue, en el siguiente
                return files[i + 1], 0, True, 0
            return f, r["after"], r["next"] in (None, (after_seq or 0) + 1), 0
        if newer is None and r["newer_off"] is not None:
            newer = (f, r["newer_off"], r["newer_seq"])
    if newer is not None:
        lost = max(0, int(newer[2]) - int(after_seq) - 1) if after_seq is not None else 0
        return newer[0], newer[1], False, lost
    off, exact = locate(path, chain_id, after_seq)
    return path, off, exact, 0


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


def _rotated_with(path, ino) -> Path | None:
    for p in logchain.rotated_files(path):
        try:
            if os.stat(p).st_ino == ino:
                return p
        except OSError:
            continue
    return None


def _continues(path, rotated: Path) -> bool:
    """¿La primera línea de `path` continúa la cadena desde ese apartado?"""
    try:
        with open(path, "rb") as f:
            first = f.readline(logchain.MAX_LINE).rstrip(b"\n")
    except OSError:
        return False
    chain = (logchain.parse(first) or {}).get(logchain.FIELD)
    cont = chain.get("cont") if isinstance(chain, dict) else None
    return isinstance(cont, dict) and cont.get("file") == rotated.name


def _next_of(path, rotated: Path) -> Path | None:
    """El fichero que sigue a un apartado: el que empiece continuándolo (por la cadena, no por el nombre: R5)."""
    for p in [*logchain.rotated_files(path), Path(path)]:
        if p != rotated and _continues(p, rotated):
            return p
    return None


def revalidate(saved: dict, path) -> dict:
    """El cursor guardado, revisado contra el fichero. Devuelve {offset, seq, id, ino} y, si lo que falta por leer está
    en un fichero apartado por la rotación, "path" con su ruta (quien lee lo usa en vez del actual)."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return {"offset": 0, "seq": saved.get("seq"), "id": saved.get("id")}
    off = int(saved.get("offset") or 0)
    if saved.get("ino") not in (None, st.st_ino):
        rotated = _rotated_with(path, saved["ino"])
        if rotated is not None:
            try:
                rsize = os.stat(rotated).st_size
            except OSError:
                rsize = -1
            same = not saved.get("tail") or tail_hash(line_before(rotated, off)) == saved["tail"]
            if 0 <= off < rsize and same:
                return {"offset": off, "seq": saved.get("seq"), "id": saved.get("id"), "ino": saved["ino"],
                        "path": str(rotated)}
            nxt = _next_of(path, rotated) if off >= rsize >= 0 and same else None
            if nxt is not None and Path(nxt) == Path(path):
                return {"offset": 0, "seq": saved.get("seq"), "id": saved.get("id"), "ino": st.st_ino}
            if nxt is not None:   # acabado ese apartado: el siguiente apartado, desde su principio
                try:
                    nino = os.stat(nxt).st_ino
                except OSError:
                    nino = None
                if nino is not None:
                    return {"offset": 0, "seq": saved.get("seq"), "id": saved.get("id"), "ino": nino,
                            "path": str(nxt)}
    if off > st.st_size or saved.get("ino") not in (None, st.st_ino) or (
            saved.get("tail") and tail_hash(line_before(path, off)) != saved["tail"]):
        # el fichero del cursor ya no está (la retención lo borró) o no es el que era: se busca en todos, por la
        # cadena, y si falta algo se dice cuánto (R9)
        where, off, _exact, lost = locate_any(path, saved.get("id"), saved.get("seq"))
        out = {"offset": off, "seq": saved.get("seq"), "id": saved.get("id")}
        if lost:
            out["gap"] = lost
        if Path(where) != Path(path):
            try:
                out.update(ino=os.stat(where).st_ino, path=str(where))
                return out
            except OSError:
                pass
        out["ino"] = st.st_ino
        return out
    return {"offset": off, "seq": saved.get("seq"), "id": saved.get("id"), "ino": st.st_ino}


# ── lo último, desde el final (04-M9) ────────────────────────────────────────
READ_BLOCK = 64 * 1024


def iter_back(path, block: int = READ_BLOCK):
    """Las líneas completas de `path`, de la última a la primera (sin el salto), leyendo hacia atrás con `pread`. Lo que
    hay tras el último salto (una línea a medio escribir) no sale; una línea de más de logchain.MAX_LINE se salta."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        pos = os.fstat(fd).st_size
        left = b""          # el trozo de la izquierda que aún no tiene su salto delante
        drop_right = True   # lo que queda tras el salto más a la derecha no es una línea entera
        while pos > 0:
            n = min(block, pos)
            pos -= n
            data = os.pread(fd, n, pos) + left
            parts = data.split(b"\n")
            left = parts[0]
            rest = parts[1:]
            if drop_right:
                if not rest:
                    if len(left) > logchain.MAX_LINE:
                        left = b""   # una línea enorme: se salta entera (memoria acotada)
                    continue
                rest = rest[:-1]
                drop_right = False
            for raw in reversed(rest):
                yield raw
            if len(left) > logchain.MAX_LINE:
                left, drop_right = b"", True
        if left and not drop_right:
            yield left
    finally:
        os.close(fd)


def iter_back_all(path):
    """Como `iter_back`, y al acabar el actual, los apartados por la rotación, del más nuevo al más viejo."""
    yield from iter_back(path)
    for p in reversed(logchain.rotated_files(path)):
        yield from iter_back(p)


def recent(path, n: int | None = None, since: str | None = None, history: bool = True) -> list[dict]:
    """Los incidentes del final del registro, del más viejo al más nuevo: los `n` últimos y/o los de `at` ≥ `since`
    (texto ISO: se compara como fecha). Se para en cuanto tiene lo pedido; una línea escrita tarde por el disco lleno
    (`late`) no corta la búsqueda por su fecha."""
    from datetime import datetime, timezone
    cut = None
    if since is not None:
        try:
            cut = datetime.fromisoformat(str(since))
            cut = cut if cut.tzinfo else cut.replace(tzinfo=timezone.utc)
        except ValueError:
            cut = None
    out: list[dict] = []
    for raw in (iter_back_all(path) if history else iter_back(path)):
        if n is not None and len(out) >= n:
            break
        try:
            e = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        if cut is not None:
            try:
                at = datetime.fromisoformat(str(e.get("at")))
                at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
            except ValueError:
                at = None
            if at is not None and at < cut:
                if e.get("late"):
                    continue
                break
        out.append(e)
    out.reverse()
    return out


def older_than(path, since: str) -> bool:
    """¿Hay algún incidente anterior a `since` (en el actual o en lo apartado)? Para «cuántos días cubre el registro»."""
    from datetime import datetime, timezone
    try:
        cut = datetime.fromisoformat(str(since))
        cut = cut if cut.tzinfo else cut.replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    for p in [*logchain.rotated_files(path), Path(path)]:
        try:
            with open(p, "rb") as f:
                for raw in f:
                    try:
                        e = json.loads(raw)
                        at = datetime.fromisoformat(str(e.get("at")))
                    except (ValueError, AttributeError):
                        continue
                    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
                    return at < cut
        except OSError:
            continue
    return False
