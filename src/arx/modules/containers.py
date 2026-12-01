"""¿Es de un contenedor? Atribución de un proceso a su contenedor Docker, solo leyendo /proc y el estado de dockerd.

Un puerto nuevo en un servidor con Docker es casi siempre un despliegue (`docker run -p`, `compose up`): lo abre
`docker-proxy`, hijo de dockerd, o un proceso del propio contenedor si usa la red del host. Tratarlo como un programa
que abre un puerto por su cuenta (alto, y bloquearlo) era el falso positivo principal de un host Docker (laboratorio de
campo, 2026-11-30). Con la atribución, el hallazgo dice qué contenedor y qué imagen, y se avisa sin bloquear.

La atribución exige las dos mitades: el proceso es de Docker (docker-proxy hijo de un dockerd de docker.service, o un
proceso dentro del cgroup de un contenedor) Y ese contenedor existe en el estado de dockerd. Si falta una, None: el
hallazgo sigue como antes. Nada aquí llama al daemon ni ejecuta nada; las lecturas están acotadas.

Fuera de alcance por ahora: Podman, Docker rootless y Kubernetes (se tratan como cualquier proceso).
"""
from __future__ import annotations

import json
import os
import re

from arx import redact

PROC_ROOT = "/proc"
DOCKER_ROOT = "/var/lib/docker/containers"
CONFIG_MAX_BYTES = 1 << 20   # un config.v2.json normal son unos KB; más es raro y no se lee entero
CONTAINERS_MAX = 512          # cuántos contenedores se miran como mucho por búsqueda
_CG_RE = re.compile(r"(?:/docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_DOCKERD_CG_RE = re.compile(r"(?:^|/)docker\.service(?:/|$)")
_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_cache: dict[str, tuple[tuple, dict | None]] = {}  # id → (firma del fichero, resumen)


def _read(path: str, limit: int = 65536) -> str | None:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _cgroup(pid: int) -> str:
    return _read(f"{PROC_ROOT}/{pid}/cgroup") or ""


def _cmdline(pid: int) -> list[str]:
    raw = _read(f"{PROC_ROOT}/{pid}/cmdline") or ""
    return [a for a in raw.split("\0") if a]


def _ppid(pid: int) -> int | None:
    stat = _read(f"{PROC_ROOT}/{pid}/stat") or ""
    try:
        return int(stat[stat.rindex(")") + 2:].split()[1])
    except (ValueError, IndexError):
        return None


def _summary(cid: str) -> dict | None:
    """Nombre, imagen y red de un contenedor, de su config.v2.json (escrito por dockerd, legible solo por root)."""
    if not _ID_RE.match(cid):
        return None
    path = os.path.join(DOCKER_ROOT, cid, "config.v2.json")
    try:
        st = os.stat(path)
    except OSError:
        return None
    sig = (st.st_ino, st.st_size, st.st_mtime_ns)
    hit = _cache.get(cid)
    if hit and hit[0] == sig:
        return hit[1]
    out = None
    if st.st_size <= CONFIG_MAX_BYTES:
        try:
            c = json.loads(_read(path, CONFIG_MAX_BYTES) or "")
        except ValueError:
            c = None
        if isinstance(c, dict):
            cfg = c.get("Config") if isinstance(c.get("Config"), dict) else {}
            host = c.get("HostConfig") if isinstance(c.get("HostConfig"), dict) else {}
            nets = (c.get("NetworkSettings") or {}).get("Networks") if isinstance(c.get("NetworkSettings"), dict) else {}
            ips = sorted({str(n.get("IPAddress")) for n in (nets or {}).values()
                          if isinstance(n, dict) and n.get("IPAddress")})
            out = {"id": cid[:12],
                   "name": redact.printable(str(c.get("Name") or "").lstrip("/"))[:64],
                   "image": redact.printable(str(cfg.get("Image") or ""))[:128],
                   "ips": ips,
                   "host_network": str(host.get("NetworkMode") or "") == "host",
                   "privileged": bool(host.get("Privileged"))}
    if len(_cache) >= CONTAINERS_MAX:
        _cache.pop(next(iter(_cache)))
    _cache[cid] = (sig, out)
    return out


def _by_ip(ip: str) -> dict | None:
    try:
        ids = os.listdir(DOCKER_ROOT)[:CONTAINERS_MAX]
    except OSError:
        return None
    for cid in ids:
        s = _summary(cid)
        if s and ip in s["ips"]:
            return s
    return None


def _arg(argv: list[str], name: str) -> str | None:
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def of_pid(pid: int) -> dict | None:
    """El contenedor al que pertenece este proceso que escucha, o None si no se puede probar."""
    m = _CG_RE.search(_cgroup(pid))
    if m:  # un proceso dentro del contenedor (red del host): su cgroup lo dice
        s = _summary(m.group(1))
        return {**s, "via": "cgroup"} if s else None
    argv = _cmdline(pid)
    if not argv or os.path.basename(argv[0]) != "docker-proxy":
        return None
    parent = _ppid(pid)  # docker-proxy lo lanza dockerd: un docker-proxy suelto no prueba nada
    if not parent or not _DOCKERD_CG_RE.search(_cgroup(parent)):
        return None
    ip = _arg(argv, "-container-ip")
    s = _by_ip(ip) if ip else None
    return {**s, "via": "docker-proxy"} if s else None


def of_pids(pids: list[int]) -> dict | None:
    """Si TODOS los que escuchan son del mismo contenedor, ese contenedor; si no, None (no se atribuye a medias)."""
    found = [of_pid(p) for p in pids]
    if not found or any(c is None for c in found):
        return None
    ids = {c["id"] for c in found}
    return found[0] if len(ids) == 1 else None


def describe(c: dict) -> str:
    return f"{c.get('name') or c.get('id')} ({c.get('image') or '?'})"
