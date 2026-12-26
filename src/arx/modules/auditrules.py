"""Arx · auditrules — cada regla de auditd que Arx deja en /etc/audit/rules.d carga en ESTA máquina.

augenrules junta los ficheros de /etc/audit/rules.d y los carga al arrancar. Con audit 4 (Debian 13, Fedora 40, RHEL
10), auditd.service lleva Requires=audit-rules.service: una sola regla que no carga hace salir a augenrules con 1, y
auditd no arranca (la directiva -c deja cargar las demás, pero no cambia la salida). Por eso Arx comprueba cada regla
antes de escribirla, contra el núcleo y el audit de esta máquina:
  · cada llamada al sistema (-S), por la arquitectura de la regla: lo que dice `ausyscall` para esa ABI (la libaudit
    con la que se cargarán) y, sin él, la tabla genérica del núcleo (arm64 y riscv64 no tienen open, chmod, …);
  · la carpeta de cada ruta (-w, -F path=): sin ella, la regla no carga;
  · que el texto sea una línea limpia.
La que no pasa no se escribe y se dice (doctor, y el aviso de que se reescribió el fichero). Lo que era válido y deja de
serlo (una carpeta borrada, un núcleo o un audit nuevos) se vuelve a mirar en cada barrido.
"""
from __future__ import annotations

import os
import platform
import subprocess
import time

from arx import runcmd

# (b64, b32) por máquina: los nombres que entiende ausyscall
ABI = {"x86_64": ("x86_64", "i386"), "aarch64": ("aarch64", "arm"), "arm64": ("aarch64", "arm"),
       "riscv64": ("riscv64", None), "loongarch64": ("loongarch64", None), "ppc64le": ("ppc64le", "ppc"),
       "s390x": ("s390x", "s390")}
# la tabla genérica de llamadas del núcleo (asm-generic, la de arm64, riscv64 y loongarch64): sin las de antes de *at
GENERIC_ABIS = ("aarch64", "riscv64", "loongarch64")
GENERIC_MISSING = frozenset({"open", "creat", "chmod", "chown", "lchown", "link", "unlink", "mkdir", "rmdir", "rename",
                             "symlink", "readlink", "stat", "lstat", "access", "mknod", "utime", "utimes", "futimesat",
                             "pipe", "poll", "select", "dup2", "fork", "vfork", "epoll_create", "epoll_wait",
                             "inotify_init", "eventfd", "signalfd", "getdents", "time", "alarm", "pause", "uselib",
                             "ustat", "sysfs", "getpgrp", "creat", "umount", "_sysctl", "send", "recv", "socketcall",
                             "ipc", "stime", "sigaction", "sigprocmask", "signal", "ugetrlimit", "mmap2", "fstat64",
                             "stat64", "lstat64"})
KNOWN_TTL_S = 3600.0
UNSURE_TTL_S = 30.0       # lo que no se supo (ausyscall no contestó a tiempo): la tabla, y se vuelve a preguntar pronto
STAMP_TTL_S = 5.0         # el sello (núcleo y ausyscall), una vez por pasada
_known: dict = {}   # (llamada o ABI, ABI, sello) → (cuándo, existe, cuánto vale)
_stamp_at: list = []


def machine() -> str:
    return platform.machine()


def abi_of(arch: str, mach: str | None = None) -> str | None:
    """La ABI de ausyscall para la arquitectura de una regla (b64/b32) en esta máquina; None si no tiene esa ABI."""
    pair = ABI.get(mach or machine())
    if pair is None:
        return (mach or machine()) if arch == "b64" else None
    return pair[0] if arch == "b64" else pair[1]


def _stamp(now: float) -> tuple:
    """Lo que, si cambia, invalida lo sabido: el núcleo que corre y el ausyscall (el paquete de audit). Una vez por
    pasada (STAMP_TTL_S): una pasada mira cientos de llamadas."""
    if _stamp_at and 0 <= now - _stamp_at[0] < STAMP_TTL_S:
        return _stamp_at[1]
    exe = runcmd.tool("ausyscall")
    try:
        st = os.stat(exe) if exe else None
    except OSError:
        st = None
    val = (platform.release(), exe, st.st_mtime_ns if st else None, st.st_size if st else None)
    _stamp_at[:] = [now, val]
    return val


def _number(abi: str, name: str) -> str | None:
    """El número de esa llamada en esa ABI según ausyscall: «» si no la conoce (o no conoce la ABI); None si no se pudo
    saber (no está, no contestó a tiempo, no se pudo lanzar)."""
    exe = runcmd.tool("ausyscall")
    if not exe:
        return None
    try:
        r = runcmd.run([exe, abi, name, "--exact"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    out = str(r.stdout or "").strip()
    return out if r.returncode == 0 and out.isdigit() else ""


def _remember(key: tuple, now: float, got, ttl: float):
    while len(_known) >= 1024:
        _known.pop(next(iter(_known)))
    _known[key] = (now, got, ttl)
    return got


def _recall(key: tuple, now: float):
    hit = _known.get(key)
    return hit[1] if hit is not None and 0 <= now - hit[0] < hit[2] else _MISS


_MISS = object()


def abi_known(abi: str, now: float | None = None) -> bool | None:
    """¿Conoce ausyscall (la libaudit con la que se cargarán las reglas) esa ABI? None si no se sabe."""
    now = time.monotonic() if now is None else now
    key = ("", abi, _stamp(now))
    got = _recall(key, now)
    if got is not _MISS:
        return got
    n = _number(abi, "openat")   # openat existe en todas: si no la resuelve, no conoce esa ABI
    return _remember(key, now, None if n is None else bool(n), UNSURE_TTL_S if n is None else KNOWN_TTL_S)


def syscall_exists(name: str, arch: str, mach: str | None = None, now: float | None = None) -> bool:
    """¿Existe esa llamada para una regla de esa arquitectura (b64/b32) en esta máquina? Lo que dice ausyscall para
    esa ABI; si no se sabe (no está, no conoce la ABI o no contestó), la tabla genérica del núcleo, y lo no sabido se
    vuelve a preguntar pronto."""
    abi = abi_of(arch, mach)
    if abi is None:
        return False
    if name == "all" or name.isdigit():
        return True
    now = time.monotonic() if now is None else now
    key = (name, abi, _stamp(now))
    got = _recall(key, now)
    if got is not _MISS:
        return got
    sure = None
    if mach is None or mach == machine():
        if abi_known(abi, now):
            n = _number(abi, name)
            sure = None if n is None else bool(n)
    if sure is not None:
        return _remember(key, now, sure, KNOWN_TTL_S)
    return _remember(key, now, not (abi in GENERIC_ABIS and name in GENERIC_MISSING), UNSURE_TTL_S)


def _folder(path: str) -> str:
    return os.path.dirname(path.rstrip("/")) or "/"


def rule_problem(rule: list[str], mach: str | None = None) -> tuple | None:
    """Por qué esta regla no cargaría aquí, o None: («text»,), («syscall», llamada, ABI), («arch», arch) o
    («folder», ruta)."""
    if not rule or not all(a and a.isprintable() and not any(c.isspace() for c in a) for a in rule):
        return ("text",)
    if rule[0] == "-w":
        path = rule[1] if len(rule) > 1 else ""
        return None if os.path.isdir(_folder(path)) else ("folder", path)
    if rule[0] not in ("-a", "-A"):
        return None
    fields = [v for k, v in zip(rule, rule[1:]) if k == "-F"]
    arch = next((v[5:] for v in fields if v.startswith("arch=")), None)
    if arch is not None and abi_of(arch, mach) is None:
        return ("arch", arch)
    if arch == "b32" and (mach is None or mach == machine()) and abi_known(abi_of("b32", mach)) is False and \
            abi_known(abi_of("b64", mach)) is True:
        return ("arch", arch)   # una libaudit sin la ABI de 32 bits: auditctl tampoco traduce arch=b32
    for k, v in zip(rule, rule[1:]):
        if k == "-S":
            for sc in v.split(","):   # auditctl también admite «-S a,b», números y «all»
                if not syscall_exists(sc, arch or "b64", mach):
                    return ("syscall", sc, abi_of(arch or "b64", mach))
    for v in fields:
        if v.startswith("path=") and not os.path.isdir(_folder(v[5:])):
            return ("folder", v[5:])
        if v.startswith("dir=") and not os.path.isdir(v[4:]):   # dir=: la carpeta misma (-w de una carpeta)
            return ("folder", v[4:])
    return None


def parse(line: str) -> list[str] | None:
    """Una regla de un fichero de rules.d (-w, -a o -A), en sus palabras; None si es otra cosa (comentario, -c, -e…)."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    words = s.split()
    return words if words[0] in ("-w", "-a", "-A") else None


def file_problems(path: str, mach: str | None = None) -> list[tuple[int, list[str], tuple]]:
    """[(línea, regla, problema)] de las reglas de ese fichero que no cargarían aquí."""
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return []
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        rule = parse(line)
        if rule is None:
            continue
        p = rule_problem(rule, mach)
        if p is not None:
            out.append((n, rule, p))
    return out


def problem_text(p: tuple) -> str:
    from arx.i18n import tr
    if p[0] == "syscall":
        return tr("the system call {sc} does not exist for {abi} here", sc=p[1], abi=p[2] or "?")
    if p[0] == "arch":
        return tr("this machine has no {arch} system calls", arch=p[1])
    if p[0] == "folder":
        return tr("the folder of {path} does not exist", path=p[1])
    return tr("it is not one clean line of text")
