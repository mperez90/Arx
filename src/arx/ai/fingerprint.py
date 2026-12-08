"""Arx · ai.fingerprint: la huella de un comportamiento (W0 → fase 2)

La huella de un hallazgo (`response.fingerprint`) identifica una AMENAZA para no repetir su aviso. Esta identifica
un COMPORTAMIENTO para recordar decisiones: «el usuario revirtió esto», «el modelo ya juzgó esto». Debe cambiar si
cambia lo que importa (otro binario aunque tenga la misma ruta, otro origen, otro destino) y no por lo que no
importa (otro pid, otra hora).

Partes, según el tipo:
  · el programa: su ruta y el sha256 de su contenido, leído del propio proceso (/proc/<pid>/exe) cuando vive, o del
    fichero sin seguir enlaces; en caché por identidad (dispositivo, inodo, tamaño, mtime);
  · la unidad de systemd o la imagen del contenedor;
  · el usuario y el origen (la IP de quien entra o ataca);
  · el destino (IP:puerto de una salida o de un canal);
  · el fichero tocado y su hash (integridad, webshell, SUID…);
  · la forma de los argumentos (números y hex normalizados), si el hallazgo los trae.
"""
from __future__ import annotations

import hashlib
import json
import os

from arx.modules import statsig
import re
import stat

HASH_MAX_BYTES = 64 * 1024 * 1024   # más grande no se hashea: la huella usa entonces el tamaño
_CACHE_MAX = 4096
_hash_cache: dict[tuple, str] = {}
_UNIT_RE = re.compile(r"(?:^|/)([A-Za-z0-9@_.:\\-]{1,200}\.service)(?:/|$)")
_NUM_RE = re.compile(r"\b(?:0x[0-9a-f]+|\d+)\b", re.I)
_HEX_RE = re.compile(r"\b[0-9a-f]{12,}\b", re.I)


def _hash_fd(fd: int) -> str | None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        return None
    key = statsig.sig(st)  # con ctime y sin fiarse de lo recién cambiado: si no, reescribir con el mismo tamaño y
    hit = None if statsig.racy(key) else _hash_cache.get(key)  # devolver el mtime heredaba un veredicto ajeno
    if hit:
        return hit
    if st.st_size > HASH_MAX_BYTES:
        digest = f"size:{st.st_size}"
    else:
        h = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
        digest = h.hexdigest()
    if not statsig.racy(key):
        if len(_hash_cache) >= _CACHE_MAX:
            _hash_cache.pop(next(iter(_hash_cache)))
        _hash_cache[key] = digest
    return digest


def content_hash(path: str | None = None, pids=()) -> str | None:
    """sha256 del programa: del propio proceso si vive (lo que corre de verdad, aunque se haya borrado o cambiado
    en disco), si no del fichero sin seguir enlaces. None si no se puede leer."""
    for pid in pids or ():
        if not isinstance(pid, int) or pid <= 0:
            continue
        try:
            fd = os.open(f"/proc/{pid}/exe", os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
        except OSError:
            continue
        try:
            return _hash_fd(fd)
        except OSError:
            continue
        finally:
            os.close(fd)
    if not path or not path.startswith("/"):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        return _hash_fd(fd)
    except OSError:
        return None
    finally:
        os.close(fd)


def argv_shape(argv) -> str | None:
    if not isinstance(argv, (list, tuple)) or not argv:
        return None
    text = " ".join(str(a) for a in argv[:8])[:300]
    return _NUM_RE.sub("N", _HEX_RE.sub("H", text))


def _unit(t: dict) -> str | None:
    if t.get("unit"):
        return str(t["unit"])
    m = _UNIT_RE.search(str(t.get("cgroup") or ""))
    return m.group(1) if m else None


def _pids(t: dict) -> list[int]:
    out = [p for p in (t.get("pids") or []) if isinstance(p, int)]
    if isinstance(t.get("pid"), int):
        out.append(t["pid"])
    return out


def parts_of(finding: dict) -> dict:
    """Las partes de la huella de un hallazgo (sin pids ni horas)."""
    kind = str(finding.get("kind") or "")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    parts: dict = {"kind": kind}
    exe = t.get("exe") or (finding.get("item") if kind in ("executables", "processes") else None)
    if isinstance(exe, str) and exe:
        parts["exe"] = exe
        parts["exe_sha256"] = content_hash(exe if exe.startswith("/") and not t.get("container") else None,
                                           _pids(t))
    if (unit := _unit(t)):
        parts["unit"] = unit
    box = t.get("container") if isinstance(t.get("container"), dict) else None
    if t.get("image") or (box and box.get("image")):
        parts["image"] = str(t.get("image") or box.get("image"))
    elif box:
        parts["container"] = f"{box.get('runtime')}:{str(box.get('id'))[:12]}"
    user = t.get("user")
    if isinstance(user, str) and user:
        name, _, origin = user.partition("@")
        parts["user"] = name
        if origin:
            parts["origin"] = origin
    if kind in ("reverse_shell",) or (t.get("ip") and t.get("port") and kind not in ("port_scan", "auth_bruteforce")):
        if t.get("ip"):
            parts["dest"] = f"{t.get('ip')}:{t.get('port')}"
    elif t.get("ip"):
        parts["origin"] = str(t["ip"])
    access = t.get("access") if isinstance(t.get("access"), dict) else {}
    if access.get("fingerprint"):
        parts["key"] = str(access["fingerprint"])
    path = t.get("path")
    if isinstance(path, str) and path and kind not in ("executables", "processes"):
        parts["path"] = path
        parts["path_sha256"] = content_hash(path)
    if kind == "integrity" and finding.get("item"):
        parts["item"] = str(finding["item"])
    if t.get("module"):
        parts["module"] = str(t["module"])
    if (shape := argv_shape(t.get("argv"))):
        parts["argv"] = shape
    if kind == "listen_ports" and finding.get("item"):
        parts["listen"] = str(finding["item"])
    return {k: v for k, v in parts.items() if v not in (None, "")}


def fp_of(parts: dict) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def behavior(finding: dict) -> dict:
    """{"fp": 16 hex, "parts": {...}}."""
    parts = parts_of(finding)
    return {"fp": fp_of(parts), "parts": parts}


def behavior_of(finding: dict) -> dict:
    """La de `behavior`, calculada una vez por hallazgo y guardada en él (`bfp` y `bfp_parts`): el aviso, sus botones
    y el incidente del registro llevan la MISMA huella, la que se vio con el proceso vivo. Rehecha más tarde desde el
    registro saldría otra (sin el hash del ejecutable que ya no corre) y la excepción aprendida no casaría nunca."""
    parts = finding.get("bfp_parts")
    if finding.get("bfp") and isinstance(parts, dict):
        return {"fp": finding["bfp"], "parts": parts}
    beh = behavior(finding)
    finding["bfp"], finding["bfp_parts"] = beh["fp"], beh["parts"]
    return beh


def of(finding: dict) -> str:
    """La huella, calculada una vez por hallazgo (se guarda en `finding["bfp"]`)."""
    return behavior_of(finding)["fp"]
