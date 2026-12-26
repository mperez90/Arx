"""Arx · unitcheck — ¿lanza una unidad de Arx el código de Arx, tal cual? (0.1.2, arxid)

Una unidad puede cambiar qué código corre sin tocar su orden: con el entorno, con los ficheros que monta encima, con la
raíz o la cuenta que usa. Aquí se leen la unidad y todos sus drop-ins (también los de cualquier servicio, service.d) y cada
directiva tiene que ser una de dos cosas: la que puso Arx, literal, o una de la lista corta de las que no deciden qué
código corre. Lo que no está en la lista se dice con su nombre y su fichero.

Lo que un administrador ajusta de verdad en un servicio está en la lista: topes, prioridades, orden de arranque,
reinicios, plazos, más aislamiento, el registro y el proxy.
"""
from __future__ import annotations

import os
import re
import shlex
import stat

from arx.textio import textlines

FILE_MAX = 256 << 10
FILES_MAX = 64
# Por familias, y por qué no deciden qué código corre:
_HARMLESS = re.compile("^(?:" + "|".join((
    # topes y reparto de recursos: cuánto puede gastar
    r"(?:Startup)?(?:CPU|IO|BlockIO|Memory|Tasks|Allowed)[A-Za-z]*", r"Limit[A-Z]+", r"OOM[A-Za-z]+", r"ManagedOOM[A-Za-z]+",
    r"IPAccounting", r"DefaultMemory[A-Za-z]+", r"EffectiveMemory[A-Za-z]+",
    # prioridades: cuándo le toca
    r"Nice", r"IOScheduling[A-Za-z]+", r"NUMA[A-Za-z]+",
    # orden y dependencias: cuándo arranca y con qué otras unidades
    r"After|Before|Wants|Requires|Requisite|BindsTo|PartOf|Upholds|Conflicts|(?:Requires|Wants)MountsFor",
    r"Condition[A-Za-z]+|Assert[A-Za-z]+", r"DefaultDependencies|IgnoreOnIsolate|StopWhenUnneeded|CollectMode",
    r"RefuseManual(?:Start|Stop)", r"OnFailure|OnSuccess|OnFailureJobMode",
    # reinicios y plazos: qué hace systemd cuando termina o tarda
    r"Restart[A-Za-z]*", r"StartLimit[A-Za-z]+", r"Timeout[A-Za-z]+", r"JobTimeout[A-Za-z]+", r"RuntimeMaxSec",
    r"RuntimeRandomizedExtraSec", r"WatchdogSec", r"SuccessExitStatus", r"KillMode|[A-Za-z]*KillSignal|SendSIG[A-Z]+",
    # más aislamiento: quitan permisos o vistas, no ponen otro fichero en el sitio de uno
    r"NoNewPrivileges", r"Protect[A-Za-z]+", r"ProcSubset", r"Private(?:Devices|IPC|Mounts|Network|Tmp)", r"Restrict[A-Za-z]+",
    r"SystemCall(?:Filter|Architectures|ErrorNumber|Log)", r"LockPersonality|MemoryDenyWriteExecute|KeyringMode",
    r"CapabilityBoundingSet", r"(?:ReadOnly|ReadWrite|Inaccessible)Paths", r"UMask", r"IPAddress(?:Allow|Deny)",
    r"SocketBind(?:Allow|Deny)", r"Device(?:Allow|Policy)", r"UnsetEnvironment",
    # credenciales y registro: datos que Arx no carga como código
    r"(?:Load|Import|Set)Credential(?:Encrypted)?", r"Log[A-Z][A-Za-z]+", r"Syslog[A-Z][A-Za-z]+",
    r"Standard(?:Output|Error)",
    # texto
    r"Description|Documentation|X-[A-Za-z0-9-]+",
)) + ")$")
# De ellas, las que le quitan a un servicio algo que Arx usa para ver o para parar: la red, las capacidades, las llamadas
# al núcleo, los dispositivos y las vistas de /proc, /sys, /home y /tmp
_CUTS = re.compile("^(?:" + "|".join((
    r"IPAddressDeny|SocketBindDeny", r"Restrict(?:AddressFamilies|NetworkInterfaces|Namespaces|FileSystems|SUIDSGID)",
    r"SystemCall(?:Filter|Architectures)", r"CapabilityBoundingSet", r"Private(?:Devices|IPC|Mounts|Network|Tmp)",
    r"Protect(?:System|Home|Proc|Clock|ControlGroups|Kernel[A-Za-z]+)", r"ProcSubset", r"(?:ReadOnly|Inaccessible)Paths",
    r"Device(?:Allow|Policy)", r"MemoryDenyWriteExecute",
)) + ")$")
# …y los valores con los que no quitan nada (los que pone, por ejemplo, el arranque de un contenedor de sistema)
_LOOSE = frozenset({"", "\0", "0", "n", "no", "f", "false", "off", "all", "default", "auto", "native", "~"})
# de Environment=, solo el proxy, con el nombre exacto
PROXY = frozenset(n for p in ("http", "https", "ftp", "all", "no") for n in (f"{p}_proxy", f"{p}_proxy".upper()))


def directives(text: str) -> list[tuple[str, str, str]]:
    """[(sección, directiva, valor)] como las lee systemd: comentarios, líneas continuadas con «\\» y espacios."""
    out, section, held = [], "", ""
    for raw in textlines(text):
        line = raw.strip()
        if line[:1] in ("#", ";"):
            continue                       # también en medio de una línea continuada
        line = held + line
        if line.endswith("\\") and not line.endswith("\\\\"):
            held = line[:-1] + " "
            continue
        held = ""
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif line:
            key, eq, value = line.partition("=")
            out.append((section, key.strip(), " ".join(value.split()) if eq else "\0"))
    if held.strip():
        out.append((section, held.strip(), "\0"))
    return out


def _variables(value: str) -> list[str] | None:
    try:
        return [w.partition("=")[0] for w in shlex.split(value)]
    except ValueError:
        return None


def decides_code(section: str, key: str, value: str) -> str | None:
    """Lo que hay que decir de una directiva que puede decidir qué código corre; None si no puede."""
    if section == "Install" or section.startswith("X-") or (value == "" and not key.startswith("Exec")):
        return None                        # vacía: vuelve a lo de systemd
    if value == "\0":
        return f"a line systemd does not understand: {key[:60]}"
    if key == "Environment":
        bad = [n for n in _variables(value) or ["?"] if n not in PROXY]
        return "Environment=" + ", ".join(bad[:4])[:80] if bad else None
    return None if _HARMLESS.match(key) else f"{key}="


def read(path: str) -> str | None:
    """Un fichero de unidad (regular, con tope); None si no se puede leer entero."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = f.read(FILE_MAX + 1)
    return raw.decode("utf-8", "replace") if len(raw) <= FILE_MAX else None


UNREADABLE = "it cannot be read"


def foreign(paths: list[str], own: list[str], command_ok=lambda words: False) -> list[str]:
    """[«directiva (fichero)»] de lo que decide qué código corre y Arx no puso. `own`: los textos que Arx pone para esa
    unidad; `command_ok(palabras)`: ¿es esa la orden de la unidad? (ExecStart, con cualquiera de las formas de Arx)."""
    mine = {d for text in own for d in directives(text)}
    out = []
    for path in paths[:FILES_MAX]:
        text = read(path)
        if text is None:
            out.append(f"{UNREADABLE} ({path})")
            continue
        for section, key, value in directives(text):
            if (section, key, value) in mine or (key == "ExecStart" and value and command_ok(value.split())):
                continue
            what = decides_code(section, key, value)
            if what is not None:
                out.append(f"{what} ({path})")
    if len(paths) > FILES_MAX:
        out.append(f"more than {FILES_MAX} files")
    return out


def takes_away(paths: list[str]) -> list[str]:
    """[«directiva= (fichero)»] de lo que esos drop-ins, en su orden, le quitan a la unidad (_CUTS), si no viene de los
    propios de Arx (arx*.d): de esos se encarga quien los repone."""
    last: dict[str, str] = {}
    for path in paths[:FILES_MAX]:
        for _section, key, value in directives(read(path) or ""):
            if _CUTS.match(key):
                last.pop(key, None)
                if value.lower() not in _LOOSE:
                    last[key] = path
    return [f"{key}= ({path})" for key, path in last.items()
            if not os.path.basename(os.path.dirname(path)).startswith("arx")]
