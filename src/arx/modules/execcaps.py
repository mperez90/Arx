"""Arx · execcaps: qué puede hacer un programa cuando lo ejecuta root, sacado del propio host (revisión L4, licencia).

Para decidir si una concesión de sudo o doas equivale a root (admins.grant_is_root) hace falta saber qué hace el
programa con sus argumentos: ¿ejecuta otros programas? ¿carga bibliotecas? ¿tiene un modo interactivo con escape a
shell, un paginador o un editor? ¿escribe donde se le diga? Arx no lleva ninguna lista de terceros: lo pregunta al host,
sin ejecutar nunca el programa (ejecutarlo como root para pedirle --help sería darle root a quien lo puso ahí):

  1. sus importaciones dinámicas (la tabla .dynsym del ELF): exec*, system, popen, posix_spawn → «exec»; dlopen →
     «load»;
  2. su página de manual (man1/man8, comprimida o no): un escape a shell («!command», «shell escape», «subshell») →
     «interactive»; un paginador o un editor ($PAGER, $EDITOR, $VISUAL; --no-pager) → «pager» / «editor» y «env»;
     opciones que ejecutan (-exec, --exec, --command, «execute a command») → «exec»; un fichero de salida
     (--output, -o FILE, of=, «write to FILE») → «write»; la paginación segura de systemd (SYSTEMD_PAGERSECURE) →
     «pagersecure»;
  3. un script (#!) hereda lo de su intérprete, y un intérprete con argumentos libres es una shell («exec»).
Si existe `execcaps_data.py` (una lista curada en sala limpia por otra pista: CAPS nombre → categorías de {exec, write,
read, load, env}, EVIDENCE nombre → cita), se suma. Sin él, basta lo del host.

Lo que se lee (el ELF, la página) va por el trabajador desechable (fsworker): la ruta sale de sudoers, pero el fichero
puede estar en un sitio que escribe otro.
"""
from __future__ import annotations

import gzip
import lzma
import bz2
import os
import re
import struct
import time

MAN_DIRS = ("/usr/share/man", "/usr/local/share/man", "/usr/man")
ELF_MAX = 64 << 20
TTL_S = 600.0
_EXEC_SYMS = frozenset({"execve", "execv", "execvp", "execvpe", "execl", "execlp", "execle", "fexecve", "execveat",
                        "system", "popen", "posix_spawn", "posix_spawnp", "wordexp"})
_LOAD_SYMS = frozenset({"dlopen", "dlmopen"})
# un programa de pantalla completa (terminfo/curses) que además ejecuta otros: tiene órdenes interactivas, y con ellas
# una salida aunque la regla fije sus argumentos (less, vim, nano…). Lo dice el binario aunque no haya páginas de
# manual (las imágenes mínimas no las instalan)
_TTY_SYMS = frozenset({"tgetent", "setupterm", "initscr", "newterm", "tigetstr", "tgetstr"})
_WRITE_SYMS = frozenset({"rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat", "chown",
                         "fchownat", "lchown", "chmod", "fchmodat", "truncate",
                         "ftruncate", "unlink", "unlinkat", "mknod", "mknodat"})
_MAN = {
    "interactive": re.compile(r"(?m)(?:^|\s)!\s*(?:\\f[IRB])?(?:command|cmd|shell)\b|(?i:\bshell escape\b|escape to "
                              r"(?:a |the )?shell|spawns? (?:a |an interactive )?shell|run (?:a |an )?(?:interactive )?"
                              r"shell)"),
    "pager": re.compile(r"(?:\$|\b)(?:SYSTEMD_|MAN|GIT_)?PAGER\b|--no-?pager\b|\bpager\b"),
    "editor": re.compile(r"(?:\$|\b)(?:VISUAL|EDITOR)\b|\btext editor\b"),
    "exec": re.compile(r"(?i)(?:^|[\s,(\"])\\?-\\?-?exec(?:dir)?\b|--command\b|execute (?:a|any|arbitrary) "
                       r"(?:command|program|shell)|run (?:a|any|arbitrary) (?:shell )?command|\bsystem\(\)|"
                       # una opción cuyo valor es una orden o un programa (--modprobe=command, --rsh=COMMAND…)
                       r"ADDING INSPECT Entries|"   # top: entradas «pipe» que ejecutan una orden (su documentación)
                       r"(?:^|[\s\"]|\\f[BIR])\\?-\\?-[a-z][a-z\\-]*(?:=|[ \t]+)(?:\\f[IBPR])*(?:command|program|prog)\b"),
    "write": re.compile(r"(?i)\boutput file|--output[= ](?:\\f[IB])?file\b|\bof=|(?:^|\s)\\?-o \\f[IB]file|"
                        r"write[sn]? (?:\w+ ){0,3}to (?:a |the |each )?(?:\\f[IB])?file|to each (?:\\f[IB])?file"),
    "pagersecure": re.compile(r"SYSTEMD_PAGERSECURE|LESSSECURE"),
    # carga código que elige quien lo ejecuta (una biblioteca PKCS#11, un módulo, un plugin)
    "load": re.compile(r"(?i)\bPKCS#?11\b[^.\n]{0,40}\blibrary\b|\bload(?:s|ing)? (?:a |an |the )?(?:\w+ )?"
                       r"(?:module|library|plugin|shared object)s? (?:from|named|specified|given)\b"),
    # lee su configuración o sus recetas del directorio actual (Makefile, .git/config, package.json…): con sudo, el
    # directorio lo elige quien lo ejecuta
    "cwd": re.compile(r"\b(?:reads?|looks? for|searches? for)\b[^.\n]{0,60}\b[Mm]akefiles?\b|\.git/config|\$GIT_DIR\b|\bpackage\.json\b|(?i:(?:configuration|config|rc|"
                      r"recipe|build) files?[^.\n]{0,80}\bcurrent (?:working )?directory|\bcurrent (?:working )?"
                      r"directory[^.\n]{0,40}\b(?:configuration|config|rc|recipe|build) files?)"),
}
_cache: dict[str, tuple] = {}


def _undefined_symbols(raw: bytes) -> set[str] | None:
    """Los símbolos que el ELF importa (indefinidos en .dynsym). None si no es un ELF que se entienda."""
    if raw[:4] != b"\x7fELF" or len(raw) < 64:
        return None
    cls, data = raw[4], raw[5]
    if cls not in (1, 2) or data not in (1, 2):
        return None
    e = "<" if data == 1 else ">"
    if cls == 2:
        shoff, = struct.unpack_from(e + "Q", raw, 0x28)
        shentsize, shnum, = struct.unpack_from(e + "HH", raw, 0x3A)
    else:
        shoff, = struct.unpack_from(e + "I", raw, 0x20)
        shentsize, shnum = struct.unpack_from(e + "HH", raw, 0x2E)
    if not shoff or shoff + shentsize * shnum > len(raw) or shnum > 4096:
        return None
    secs = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if cls == 2:
            _n, typ, _f, _a, sh_off, sh_size, link, _i, _al, entsize = struct.unpack_from(e + "IIQQQQIIQQ", raw, off)
        else:
            _n, typ, _f, _a, sh_off, sh_size, link, _i, _al, entsize = struct.unpack_from(e + "IIIIIIIIII", raw, off)
        secs.append((typ, sh_off, sh_size, link, entsize))
    out: set[str] = set()
    for typ, off, size, link, entsize in secs:
        if typ != 11 or link >= len(secs):   # SHT_DYNSYM
            continue
        _t, soff, ssize, _l, _e = secs[link]
        strtab = raw[soff:soff + ssize]
        step = entsize or (24 if cls == 2 else 16)
        for k in range(off, min(off + size, len(raw)) - step + 1, step):
            if cls == 2:
                name, _info, _other, shndx = struct.unpack_from(e + "IBBH", raw, k)
            else:
                name, = struct.unpack_from(e + "I", raw, k)
                shndx, = struct.unpack_from(e + "H", raw, k + 14)
            if shndx == 0 and name and name < len(strtab):
                end = strtab.find(b"\0", name)
                out.add(strtab[name:end if end >= 0 else None].decode("ascii", "replace").split("@")[0])
    return out


def _man_text(name: str) -> str:
    """El texto de la página de manual de `name` (sección 1 u 8), o "". Las páginas son de root, del sistema."""
    for base in MAN_DIRS:
        for sect in ("man1", "man8", "man6"):
            for ext in ("", ".gz", ".xz", ".bz2"):
                for num in ("1", "8", "6"):
                    p = os.path.join(base, sect, f"{name}.{num}{ext}")
                    try:
                        with open(p, "rb") as f:
                            raw = f.read(4 << 20)
                    except OSError:
                        continue
                    try:
                        raw = gzip.decompress(raw) if ext == ".gz" else lzma.decompress(raw) if ext == ".xz" \
                            else bz2.decompress(raw) if ext == ".bz2" else raw
                    except (OSError, EOFError, lzma.LZMAError, ValueError):
                        continue
                    return raw.decode("utf-8", "replace").replace("\\-", "-")
    return ""


def _curated(name: str) -> tuple[set[str], str | None]:
    """Lo que diga `execcaps_data` (si existe: lo construye otra pista en sala limpia)."""
    try:
        from arx.modules import execcaps_data   # type: ignore[attr-defined]
    except ImportError:
        return set(), None
    caps = getattr(execcaps_data, "CAPS", {}) or {}
    ev = getattr(execcaps_data, "EVIDENCE", {}) or {}
    return set(caps.get(name, ())), ev.get(name)


def caps(path: str, name: str | None = None) -> set[str]:
    """Las capacidades del programa en `path` (ver arriba). Con caché por su firma."""
    from arx.modules import fsworker
    name = name or os.path.basename(path)
    st = fsworker.stat(path)
    key = (st or {}).get("ino"), (st or {}).get("mtime_ns"), (st or {}).get("size")
    hit = _cache.get(path)
    if hit and hit[0] == key and time.monotonic() - hit[1] < TTL_S:
        return set(hit[2])
    out: set[str] = set()
    elf: set[str] = set()
    if st:
        got = fsworker.read(path, ELF_MAX)
        raw = got[1] if got else b""
        if raw[:2] == b"#!":   # un script: su intérprete
            interp = raw[2:raw.find(b"\n") if b"\n" in raw[:256] else 256].decode("latin-1", "replace").split()
            if interp:
                prog = interp[1] if os.path.basename(interp[0]) == "env" and len(interp) > 1 else interp[0]
                out |= {"exec", "interpreter"} | caps(prog) if prog.startswith("/") else {"exec", "interpreter"}
        else:
            syms = _undefined_symbols(raw)
            if syms:
                elf |= {"exec"} if syms & _EXEC_SYMS else set()
                out |= {"interactive"} if syms & _EXEC_SYMS and syms & _TTY_SYMS else set()
                elf |= {"load"} if syms & _LOAD_SYMS else set()
                elf |= {"write"} if syms & _WRITE_SYMS else set()
    text = _man_text(name)
    for cap, rx in _MAN.items():
        if text and rx.search(text):
            out.add(cap)
    # revisión L4 ronda 2 (N5): lo que importa el binario solo cuenta si no hay documentación: con su página de
    # manual (o la lista de sala limpia), manda lo que documenta como opción (ps importa execvp y no tiene salida)
    extra, _evidence = _curated(name)
    if not text and not extra:
        out |= elf
    out |= extra
    if len(_cache) > 1024:
        _cache.clear()
    _cache[path] = (key, time.monotonic(), frozenset(out))
    return out


_systemd: dict = {"v": None}


def systemd_version() -> int | None:
    """La versión de systemd del host (su biblioteca compartida o `systemctl --version`)."""
    if _systemd["v"] is not None:
        return _systemd["v"] or None
    v = 0
    import glob
    for p in glob.glob("/usr/lib/systemd/libsystemd-shared-*.so") + glob.glob("/lib/systemd/libsystemd-shared-*.so") \
            + glob.glob("/usr/lib/*/systemd/libsystemd-shared-*.so"):
        m = re.search(r"libsystemd-shared-(\d+)", p)
        if m:
            v = max(v, int(m.group(1)))
    _systemd["v"] = v
    return v or None
