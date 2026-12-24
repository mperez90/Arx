"""Arx · binfmt — ¿arranca el sistema los programas de Arx tal cual, o con un intérprete registrado? (0.1.2, arxid)

binfmt_misc deja registrar un intérprete para los ficheros que empiezan de una forma o llevan una extensión (qemu para
binarios de otra arquitectura, Java, Wine). Lo que registra vale para todo el sistema y va por delante del formato normal.
Si una de esas reglas casa con algo de lo que arranca a Arx (`env`, Python, la shell o el propio `arx`), su intérprete se
ejecuta en lugar de lo que dice la unidad. Se mira al arrancar y en cada comprobación de Arx, y se avisa en alto.

Se lee de un montaje propio, que no se ve en ninguna parte: lo que haya montado encima de /proc/sys/fs/binfmt_misc no
cuenta. Las reglas de siempre (otra arquitectura, .jar, .exe) no casan con nada de Arx.
"""
from __future__ import annotations

import contextlib
import ctypes
import os
import re
import shutil
import sys

from arx.modules import vitals
from arx.textio import textlines, textread

NAME = "binfmt_misc"
WHERE = "/proc/sys/fs/binfmt_misc"
SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 430, 431, 432      # los mismos números en todas las arquitecturas (Linux 5.2)
FSCONFIG_CMD_CREATE = 6
CLOEXEC = 1                                               # FSOPEN_CLOEXEC y FSMOUNT_CLOEXEC
READ_ONLY = 0x1 | 0x2 | 0x4 | 0x8                         # MOUNT_ATTR_RDONLY, NOSUID, NODEV, NOEXEC
HEAD = 256                                                # lo que el núcleo lee del fichero para decidir (BINPRM_BUF_SIZE)
RULES_MAX = 512
_PLAIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,79}")


def _listed(path: str = "/proc/filesystems") -> bool:
    """¿Tiene el núcleo binfmt_misc cargado? Sin él no hay reglas, y preguntar por él lo cargaría."""
    try:
        return any(line.split()[-1:] == [NAME] for line in textlines(textread(path)))
    except OSError:
        return False


def _own_mount() -> int:
    """Un descriptor de su raíz, en un montaje suelto (nadie más lo ve). OSError si el núcleo no puede."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def call(nr: int, *args) -> int:
        got = libc.syscall(ctypes.c_long(nr), *args)
        if got < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return int(got)
    fs = call(SYS_FSOPEN, ctypes.c_char_p(NAME.encode()), ctypes.c_uint(CLOEXEC))
    try:
        call(SYS_FSCONFIG, ctypes.c_int(fs), ctypes.c_uint(FSCONFIG_CMD_CREATE), None, None, ctypes.c_int(0))
        return call(SYS_FSMOUNT, ctypes.c_int(fs), ctypes.c_uint(CLOEXEC), ctypes.c_uint(READ_ONLY))
    finally:
        os.close(fs)


def _mounted(path: str = "/proc/self/mountinfo") -> bool:
    """¿Está montado en su sitio? (mirarlo sin más haría que systemd lo montara)"""
    try:
        lines = textlines(textread(path))
    except OSError:
        return False
    last = [ln for ln in lines if ln.split(" ")[4:5] == [WHERE]]
    return bool(last) and last[-1].partition(" - ")[2].split(" ")[0] == NAME


def _open() -> int | None:
    try:
        return _own_mount()
    except OSError as e:
        vitals.swallowed("binfmt._open", e)
    if not _mounted():
        return None
    return os.open(WHERE, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


def parse(name: str, text: str) -> dict | None:
    """Una regla activa: {name, interpreter, offset, magic, mask, extension}. None si está apagada o no se entiende."""
    lines = textlines(text)
    if lines[:1] != ["enabled"]:
        return None
    rule = {"name": name, "interpreter": "?", "offset": 0, "magic": None, "mask": None, "extension": None}
    try:
        for line in lines[1:]:
            key, _, val = line.partition(" ")
            if key == "interpreter":
                rule[key] = val
            elif key == "offset":
                rule[key] = int(val)
            elif key in ("magic", "mask"):
                rule[key] = bytes.fromhex(val)
            elif key == "extension":
                rule[key] = val.removeprefix(".")
    except ValueError:
        return None
    return rule if rule["magic"] or rule["extension"] else None


def rules() -> list[dict]:
    """Las reglas activas. Ninguna si binfmt_misc no está cargado o está apagado entero."""
    if not _listed():
        return []
    fd = _open()
    if fd is None:
        return []
    try:
        def text(name: str) -> str:
            f = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
            with os.fdopen(f, "rb") as h:
                return h.read(4096).decode("utf-8", "replace")
        if text("status").strip() != "enabled":
            return []
        out = []
        for name in sorted(set(os.listdir(fd)) - {"register", "status"})[:RULES_MAX]:
            with contextlib.suppress(FileNotFoundError):      # la acaban de quitar
                rule = parse(name, text(name))
                if rule is not None:
                    out.append(rule)
        return out
    finally:
        os.close(fd)


def matches(rule: dict, path: str, head: bytes) -> bool:
    """¿Ejecutaría el núcleo ese fichero con la regla? (check_file, fs/binfmt_misc.c)"""
    if rule["magic"] is None:
        return "." in path and path.rsplit(".", 1)[1] == rule["extension"]
    at = head.ljust(HEAD, b"\0")[rule["offset"]:rule["offset"] + len(rule["magic"])]
    mask = rule["mask"] or b"\xff" * len(rule["magic"])
    return len(at) == len(rule["magic"]) == len(mask) and \
        all((a ^ m) & k == 0 for a, m, k in zip(at, rule["magic"], mask))


UNIT_PATH_ENV = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"      # el de las unidades de systemd


def _launched(words: list[str]) -> list[str | None]:
    """Los ficheros que ejecuta una orden: el primero y, si es `env`, el que busca."""
    if words and os.path.basename(words[0]) == "env":
        return [words[0], *(shutil.which(w, path=UNIT_PATH_ENV) for w in words[1:2])]
    return [w if os.path.isabs(w) else shutil.which(w, path=UNIT_PATH_ENV) for w in words[:1]]


def _by_its_units() -> list[str | None]:
    """Lo que ejecutan las órdenes de las unidades de Arx instaladas y la primera línea de cada script que lancen."""
    from arx.modules import dnsearly, gate, service, unitcheck
    out: list[str | None] = []
    for unit in (service.UNIT_PATH, gate.UNIT_PATH, dnsearly.UNIT_PATH):
        for _section, key, value in unitcheck.directives(unitcheck.read(unit) or ""):
            if key.startswith("Exec") and value.strip("\0"):
                out += _launched(value.lstrip("@-:+!|").split())
    return out


def _script_of(path: str) -> list[str | None]:
    """Con lo que se ejecuta un script, por su primera línea (#!)."""
    try:
        with open(path, "rb") as f:
            head = f.read(HEAD)
    except OSError as e:
        vitals.swallowed("binfmt._script_of", e)
        return []
    line = head.split(b"\n", 1)[0]
    return _launched(os.fsdecode(line[2:]).split()) if line.startswith(b"#!") else []


def starters() -> list[str]:
    """Lo que el núcleo ejecuta para arrancar a Arx: lo que dicen sus unidades y su orden, el intérprete con el que corre
    este proceso, y los de siempre; por el nombre con que se lanza y por el fichero que es."""
    arx = shutil.which("arx", path=UNIT_PATH_ENV)
    names = ["/usr/bin/env", shutil.which("python3", path=UNIT_PATH_ENV), "/bin/sh", arx, sys.executable, *_by_its_units()]
    for n in [n for n in dict.fromkeys(names) if n and os.path.isfile(n)]:
        names += _script_of(n)
    out = []
    for n in names:
        for p in (n, os.path.realpath(n)) if n else ():
            if p not in out and os.path.isfile(p):
                out.append(p)
    return out


def taken() -> list[tuple[dict, str]]:
    """(regla, fichero) de cada regla que se pondría en lugar de algo que arranca a Arx."""
    active = rules()
    if not active:
        return []
    heads = {}
    for p in starters():
        try:
            with open(p, "rb") as f:
                heads[p] = f.read(HEAD)
        except OSError as e:
            vitals.swallowed("binfmt.taken", e)
    out = []
    for rule in active:
        hit = next((p for p, head in heads.items() if matches(rule, p, head)), None)
        if hit is not None:
            out.append((rule, hit))
    return out


def findings() -> list[dict]:
    from arx.i18n import tr
    from arx.redact import printable
    return [{"sev": "high", "kind": "self_tamper",
             "detail": tr("the system runs {path}, which starts Arx, through another program: {interpreter} (binfmt_misc "
                          "rule {name})", path=path, interpreter=printable(rule["interpreter"])[:200],
                          name=printable(rule["name"])[:80]),
             "why": tr("such a rule applies to the whole system: that program runs in place of Arx's own at its next start"),
             "fix": f"echo -1 | sudo tee {WHERE}/{rule['name']}" if _PLAIN.fullmatch(rule["name"]) else f"ls -lb {WHERE}",
             "fp_key": f"self_tamper|binfmt|{rule['name'][:80]}|{rule['interpreter'][:200]}"}
            for rule, path in taken()]
