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

from arx.modules import statsig
import re
import stat
from arx import redact

HASH_MAX_BYTES = 64 * 1024 * 1024   # más grande no se hashea: la huella usa entonces el tamaño
_CACHE_MAX = 4096
_hash_cache: dict[tuple, str] = {}
_UNIT_RE = re.compile(r"(?:^|/)([A-Za-z0-9@_.:\\-]{1,200}\.service)(?:/|$)")
_NUM_RE = re.compile(r"\b(?:0x[0-9a-f]+|\d+)\b", re.I)
_HEX_RE = re.compile(r"\b[0-9a-f]{12,}\b", re.I)


def _hash_path(path: str, follow: bool) -> str | None:
    """El sha256 de lo que hay en `path`, leído por el trabajador desechable (revisión L4, A1: nunca en un hilo de Arx;
    dentro, sin llegar al demonio de un FUSE de usuario). Con caché por su firma (ctime incluida)."""
    from arx.modules import fsworker
    st = fsworker.stat(path, follow=follow)
    if not st or not stat.S_ISREG(st["mode"]):
        return None
    key = (st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"])
    racy = st["ctime_ns"] >= statsig._clock() - statsig.RACY_NS   # lo recién cambiado no se guarda (statsig)
    hit = None if racy else _hash_cache.get(key)
    if hit:
        return hit
    if st["size"] > HASH_MAX_BYTES:
        digest = f"size:{st['size']}"
    else:
        got = fsworker.file_hash(path, "sha256", limit=HASH_MAX_BYTES, follow=follow)
        if not got or not got.get("hex"):
            return None
        digest = got["hex"]
    if not racy:
        if len(_hash_cache) >= _CACHE_MAX:
            _hash_cache.pop(next(iter(_hash_cache)))
        _hash_cache[key] = digest
    return digest


def content_hash(path: str | None = None, pids=()) -> str | None:
    """sha256 del programa: del propio proceso si vive (lo que corre de verdad, aunque se haya borrado o cambiado
    en disco), si no del fichero sin seguir enlaces. None si no se puede leer."""
    for pid in pids or ():
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            continue
        got = _hash_path(f"/proc/{pid}/exe", follow=True)
        if got:
            return got
    if not path or not path.startswith("/"):
        return None
    return _hash_path(path, follow=False)


def argv_shape(argv) -> str | None:
    if not isinstance(argv, (list, tuple)) or not argv:
        return None
    text = redact.cut(" ".join(str(a) for a in argv[:8]), 300)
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
        # 0.1.3 (B57): en un contenedor de sistema (Incus, LXC) la ruta es la de dentro, y el contenedor va en el hallazgo:
        # el mismo programa en dos contenedores son dos decisiones
        said = finding.get("container") if kind in ("executables", "processes") and not t.get("container") else None
        if isinstance(said, dict) and said.get("name"):
            parts["box"] = str(said["name"])
        inside = t.get("container") or parts.get("box")
        parts["exe_sha256"] = content_hash(exe if exe.startswith("/") and not inside else None, _pids(t))
    if (unit := _unit(t)):
        parts["unit"] = unit
    box = t.get("container") if isinstance(t.get("container"), dict) else None
    if t.get("image") or (box and box.get("image")):
        parts["image"] = str(t.get("image") or box.get("image"))
    elif box:
        parts["container"] = f"{box.get('runtime')}:{redact.cut(box.get('id'), 12)}"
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
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False).encode("utf-8", "backslashreplace")).hexdigest()[:16]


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
