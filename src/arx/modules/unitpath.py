"""Arx · unitpath — de qué servicio del sistema es un cgroup, cuelgue del slice que cuelgue (0.1.2).

systemd pone cada servicio en `<slice>/…/<nombre>.service`: casi todos en system.slice, las instancias de una plantilla en
su propio slice dentro de él, y los que tienen `Slice=` en el suyo (web.slice/app.service). El servicio es el primer
`.service` de una ruta que hasta ahí son solo slices; lo que cree dentro es suyo, se llame como se llame.

Lo que cuelga de user.slice es de una cuenta (su gestor de usuario y sus unidades), nunca un servicio del sistema. En un
sistema dentro de otro (LXC, nspawn) manda el system.slice de dentro.

Solo mira el texto de la ruta: lo usa el gate con la apertura de un fichero esperando.
"""
from __future__ import annotations

import re

_UNIT_RE = re.compile(r"[A-Za-z0-9@_.:\\-]{1,200}\.service")
_INNER_RE = re.compile(r"^((?:.+/)?system\.slice/(?:[A-Za-z0-9_.:\\-]{1,200}\.slice/)?"
                       r"([A-Za-z0-9@_.:\\-]{1,200}\.service))(?:/.*)?$")
ACCOUNTS = "user.slice"
MACHINES = "machine.slice"


def service(cg: str | None) -> tuple[str, str] | None:
    """(ruta del cgroup de la unidad, unidad) del servicio del sistema de ese cgroup; None si no es de ninguno."""
    parts = (cg or "").strip("/").split("/")
    if parts[0] == ACCOUNTS:
        return None
    if parts[0] != MACHINES:
        for i, part in enumerate(parts):
            if part.endswith(".slice"):
                continue
            if _UNIT_RE.fullmatch(part):
                return "/".join(parts[:i + 1]), part
            break
    m = _INNER_RE.match("/".join(parts))
    return (m.group(1), m.group(2)) if m else None


def apart(cg: str | None) -> bool:
    """¿Es de un servicio que no está en system.slice, ni en un slice de los suyos?"""
    got = service(cg)
    return bool(got) and not _INNER_RE.match(got[0])


def on_host(path: str) -> bool:
    """¿Es una unidad de este sistema, y no de otro que corre dentro (LXC, nspawn, un contenedor)? Hasta ella solo hay slices.
    Si Arx corre dentro de uno y ve las rutas de fuera, este sistema es el suyo."""
    from arx.modules import containers
    own = containers.own_root()
    if own and path.startswith(own + "/"):
        path = path[len(own) + 1:]
    above = path.split("/")[:-1]
    return all(p.endswith(".slice") for p in above) and (not above or above[0] not in (ACCOUNTS, MACHINES))


def label(path: str) -> str:
    """Cómo se llama en un aviso y en una regla: por su nombre si es de este sistema, y si no por su ruta entera."""
    return path.rsplit("/", 1)[-1] if on_host(path) else path


def named(rule: str, path: str) -> bool:
    """¿La unidad que nombra esa regla es la de este cgroup? Un nombre es de este sistema; una ruta, la de esa unidad."""
    rule = str(rule).strip("/")
    return rule == (path if "/" in rule else label(path))


def running(root: str, levels=(2, 3)) -> list[tuple[str, str]]:
    """[(ruta, unidad)] de los servicios en marcha en esos niveles del árbol de cgroups; primero los de system.slice.
    Desde la raíz abierta del árbol (selfprotect._cg_view): un montaje encima de una carpeta no cambia lo que hay."""
    from arx.modules import selfprotect
    out: list[tuple[str, str]] = []
    with selfprotect._cg_view(root) as (r, base, _real):
        if r is None:
            return out

        def walk(rel: str, level: int) -> None:
            try:
                names = sorted(n for n, _isdir in r.listdir(selfprotect._rel(base, rel)))
            except OSError:   # terminó entre medias
                return
            if not rel:
                names.sort(key=lambda n: n != "system.slice")
            for name in names:
                path = f"{rel}/{name}" if rel else name
                if name.endswith(".slice"):
                    if level < max(levels) and path not in (ACCOUNTS, MACHINES):
                        walk(path, level + 1)
                elif level in levels and _UNIT_RE.fullmatch(name):
                    out.append((path, name))
        walk("", 1)
    return out
