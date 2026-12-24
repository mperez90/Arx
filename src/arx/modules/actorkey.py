"""Arx · actorkey — de quién es un proceso, con una sola regla en todo Arx (0.1.2).

Quién responde de lo que hace un proceso lo dice el núcleo, por este orden:
  · la cuenta desde la que se hizo root sin razón (`origin`, privwatch);
  · la porción de cgroups de una cuenta (`user.slice/user-N.slice`): sus sesiones, su `systemd-run --user`, sus
    contenedores sin root. Nadie más puede meter ahí un proceso;
  · el contenedor (los que lleva root);
  · la cuenta con la que se entró (`loginuid`): sobrevive a sudo y a su, y es la dueña de sus tareas de cron y de `at`;
  · la cuenta del proceso (su uid real): la web de un sitio, un servicio con `User=`;
  · la unidad del sistema, si corre como root. Las de `systemd-run` cuentan como una, y las de una plantilla
    (`x@1`, `x@2`…) también.

Solo mira texto y dos ficheros de /proc: lo usan la respuesta (response.actors) y el gate, con un exec esperando.
"""
from __future__ import annotations

import re

USER, BOX, UNIT = "user", "container", "unit"
UNKNOWN = ("?", None)
LOGINUID_UNSET = 0xFFFFFFFF
USER_SLICE = re.compile(r"^user\.slice/user-(\d+)\.slice(?=/|$)")
_TRANSIENT = re.compile(r"^run-[\w-]+\.(?:service|scope)$")


def unit_name(name: str) -> str:
    """Una unidad por lo que es: lanzar más instancias de una plantilla, o más con `systemd-run`, no hace otras."""
    return "run-*" if _TRANSIENT.match(name) else re.sub(r"@[^@]*(\.\w+)$", r"@\1", name)


def slice_uid(cgroup: str | None) -> int | None:
    m = USER_SLICE.match(cgroup or "")
    return int(m.group(1)) if m else None


def whose(uid: int | None, cgroup: str | None, loginuid: int | None = None, origin=None, box: str | None = None,
          unit: str | None = None) -> tuple:
    """(tipo, quién): («user», uid o nombre), («container», id), («unit», nombre), o UNKNOWN si no se pudo leer. `cgroup`,
    desde la raíz de este sistema."""
    if uid is None:
        return UNKNOWN
    if uid == 0 and origin:
        return USER, origin
    if (n := slice_uid(cgroup)) is not None:
        return USER, n
    if box:
        return BOX, box
    if loginuid:   # 0 (root entró) no: lo de root es su unidad o root
        return USER, loginuid
    if uid:
        return USER, uid
    return (UNIT, unit_name(unit)) if unit else (USER, 0)


def status_uid(pid: int) -> int | None:
    """El uid real. No el dueño de /proc/<pid>: un proceso que se declara no volcable lo pone a nombre de root."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            return next((int(line.split()[1]) for line in f if line.startswith("Uid:")), None)
    except (OSError, ValueError, IndexError):
        return None


def loginuid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/loginuid", encoding="ascii", newline="\n") as f:
            lu = int(f.read().strip())
    except (OSError, ValueError):
        return None
    return None if lu == LOGINUID_UNSET else lu
