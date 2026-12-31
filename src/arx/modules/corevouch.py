"""Quién es de un paquete comprobado, para los programas de coreguard.

Un hilo del gate mira tres cosas y se las da a CoreGuard, que las escribe en los mapas:

  - Programs: durante la primera semana, los ejecutables de este servidor que son de un paquete firmado y están sin tocar: las
    herramientas de siempre, los de las unidades instaladas (y los demás de sus paquetes) y los de los servicios en marcha. Lo que
    haga un servicio con uno de ellos se deja pasar y queda apuntado. El que cambia deja de estarlo hasta que se comprueba otra vez.
  - Scripts: durante esa semana, el proceso principal de cada servicio cuyo programa es un guion de un paquete comprobado. Vale para
    ese proceso (su pid y cuándo empezó), no para otros del mismo intérprete.
  - Installs: mientras un gestor de paquetes instala paquetes firmados por un repositorio de este servidor, ese proceso y lo que
    cuelga de él. Lo que haga se apunta y sale en un solo informe al acabar; y los ejecutables que cambian en esa instalación
    conservan lo que tenían, si son los que trae el paquete.

Sin un gestor de paquetes en marcha, cada vuelta son unos `stat` y una lectura de /proc/locks."""
from __future__ import annotations

import contextlib
import os
import re
import select
import shlex
import struct
import threading
import time

from arx import fswalk
from arx.modules import coreguard as cg, vitals
from arx.pkgstep import ASKED_S

IDLE_S = 15                     # en reposo, cada cuánto se mira por si se perdió algún aviso (Wake)
TICK_S, FAST_S = 0.5, 0.05      # con algo entre manos, cada cuánto se da una vuelta; y al que coge el cerrojo de los paquetes, cada
SOON_S = 1                      # cuánto se le busca: mientras lo tiene y este rato tras un aviso
ROUND_S = 10                    # cada cuánto se miran los procesos de los servicios
LIST_S = 600                    # cada cuánto se rehace la lista de ejecutables
AGAIN_S = 60                    # lo que aún no se sabía de un fichero, cuándo se vuelve a mirar
SPEND_S = 0.1                   # en cada vuelta, el tiempo que se dedica a comprobar ficheros
FIRST_S = 0.5                   # y mientras no se ha mirado la lista entera: tras un arranque los servicios empiezan enseguida
MAX_PROGRAMS = 2048
MAX_EXTRA = MAX_STEPS = 256
REST_S = 3                      # sin gestor ni cerrojo este tiempo: la instalación acabó
CARRY_S = 3600
FRESH_S = 3600                  # los .deb descargados hace menos se comprueban antes de que dpkg los pida
MAX_DEBS = 400
MAX_ASKED = 64
ONE = struct.pack("<I", 1)

TOOLS = ("dmidecode", "lvm", "dmsetup", "dmeventd", "grub-probe", "grub-install", "grub-bios-setup", "grub-mount", "grub2-probe",
         "grub2-install", "grub2-bios-setup", "grub2-mount", "makedumpfile", "blkid", "multipath", "multipathd", "mdadm", "smartctl",
         "kexec", "kmod", "bpftool", "swapon", "swapoff", "mkswap", "losetup", "e2fsck", "fsck.ext4", "fsck.xfs", "xfs_repair",
         "fsck.fat", "btrfs", "cryptsetup", "parted", "sfdisk", "fdisk", "os-prober")
_BIN = re.compile(r"/(usr/)?(local/)?(s?bin|lib|lib64|libexec)/")
_NOT_BIN = re.compile(r"\.(so(\.[0-9.]+)?|ko(\.\w+)?|a|o|py|pyc|mod|h|pl|pm|sh|conf|service|rules)$")
LOADS = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT", "PERL5DB",
         "BASH_ENV", "ENV", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS")       # con lo que un intérprete o el cargador ejecuta algo más
_PLAIN = frozenset({"-u", "-s", "-E", "-I", "-B", "-Es", "-sE", "-sP", "-P", "-O", "-OO", "-T", "-w"})
_SHELLS = ("sh", "bash", "dash")        # ahí -e solo dice que se pare en el primer error
_CONF_NAME = re.compile(r"[A-Za-z0-9_-]+")
SYSTEM_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin")

DPKG = ("/usr/bin/dpkg",)
RPMS = ("/usr/bin/rpm", "/usr/bin/dnf5", "/usr/bin/microdnf")
RPM_SCRIPTS = ("/usr/bin/dnf", "/usr/bin/dnf-3", "/usr/bin/dnf4", "/usr/bin/yum", "/usr/bin/dnf-automatic")
FRONTEND = "/var/lib/dpkg/lock-frontend"
DEB_CONF = ("/etc/dpkg/dpkg.cfg", "/etc/dpkg/dpkg.cfg.d")
RPM_CONF = ("/etc/rpm", "/etc/dnf/plugins/post-transaction-actions.d", "/etc/dnf/plugins/pre-transaction-actions.d",
            "/etc/dnf/libdnf5-plugins/actions.d")
RPM_CACHES = ("/var/cache/dnf", "/var/cache/libdnf5", "/var/cache/yum")
# las opciones que ejecutan otra cosa, o que instalan en otro sitio
DEB_OPTIONS = ("pre-invoke", "post-invoke", "status-logger", "root", "instdir", "admindir", "force-script-chrootless")
RPM_OPTIONS = ("--nogpgcheck", "--no-gpgchecks", "--setopt", "--installroot", "--repofrompath", "-c", "--config", "--root", "--dbpath",
               "--define", "-D", "-E", "--eval", "--macros", "--rcfile", "--nosignature", "--nodigest", "--pipe", "--load", "--undefine",
               "--relocate", "--prefix", "--use-host-config")
# lo que pone el paquete de Arx en la configuración de dpkg (packaging/build-deb.sh)
OWN_CONF = "/etc/dpkg/dpkg.cfg.d/arx"
OWN_LINES = ("pre-invoke=test ! -x /usr/lib/arx/dpkg-guard || /usr/lib/arx/dpkg-guard",
             "post-invoke=test ! -x /usr/bin/arx || ! { test -e /dev/tpmrm0 || test -e /dev/tpm0; } || "
             "timeout -k 5 130 /usr/bin/arx protect tpm-sync || true")


class Refused(Exception):
    """Esa instalación no se deja pasar entera: por qué."""


class Unknown(Exception):
    """Todavía no se sabe: se mira otra vez en la vuelta siguiente."""


# ── de un proceso ────────────────────────────────────────────────────────────
def _stat(proc: str, pid) -> tuple[int, int] | None:
    """(su padre, cuándo empezó en ticks)."""
    rest = cg._text(f"{proc}/{pid}/stat").rpartition(")")[2].split()
    try:
        return int(rest[1]), int(rest[19])
    except (ValueError, IndexError):
        return None


def _words(path: str, most: int = 1 << 20) -> list[str]:
    """Lo que hay en un cmdline o en un environ."""
    with open(path, "rb") as f:
        raw = f.read(most)
    return [os.fsdecode(w) for w in raw.removesuffix(b"\0").split(b"\0")] if raw else []


def _exe(proc: str, pid) -> str | None:
    try:
        return os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


def _root(proc: str, pid) -> bool:
    """¿Corre como root, en el sistema y no en un contenedor?"""
    uids = next((ln.split()[1:] for ln in cg._text(f"{proc}/{pid}/status").split("\n") if ln.startswith("Uid:")), [])
    return bool(uids) and set(uids) == {"0"} and cg._with_us(str(pid), proc)


def climb(pid: int, proc: str = "/proc"):
    """(pid, cuándo empezó) de ese proceso y de sus padres, los que sube el programa del núcleo."""
    for _ in range(cg.CLIMB + 1):
        got = _stat(proc, pid)
        if got is None:
            return
        yield pid, got[1]
        if (pid := got[0]) <= 1:
            return


def _environ(proc: str, pid) -> dict[str, str]:
    return {k: v for k, eq, v in (w.partition("=") for w in _words(f"{proc}/{pid}/environ")) if eq}


def _clean(env: dict[str, str]) -> None:
    """Refused si ese entorno carga algo más en los programas que se lancen, o pone delante otro con el nombre de uno del sistema."""
    if bad := next((k for k in env if k in (*LOADS, "DPKG_ROOT", "DPKG_ADMINDIR") or k.startswith("BASH_FUNC_")), None):
        raise Refused(f"environment: {bad}")
    names: set[str] | None = None
    for d in env.get("PATH", "").split(":"):
        if d in ("/usr/bin", "/usr/sbin"):
            return
        if d in SYSTEM_PATH:
            continue
        if not d.startswith("/"):
            raise Refused("environment: PATH")
        if names is None:
            names = {n for s in ("/usr/bin", "/usr/sbin") for n in _names(s)}
        if names & set(_names(d)):
            raise Refused(f"environment: PATH, {d}")


def _names(d: str) -> list[str]:
    try:
        return sorted(os.listdir(d))
    except OSError:
        return []


def _ident(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _opened(link: str) -> tuple[int, int] | None:
    """Lo mismo, de lo que tiene abierto otro proceso."""
    from arx.modules import fusefence
    try:
        st = fusefence.proc_stat(link)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _sig(path: str) -> tuple | None:
    from arx.modules import statsig
    return statsig.settling_at(path)


def _same(was: tuple | None, now: tuple | None) -> bool:
    """¿El mismo fichero, con el mismo contenido? (asentado o no: la última marca de statsig.settling)"""
    return was is not None and now is not None and was[:5] == now[:5]


def _elf(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


# ── los ejecutables ──────────────────────────────────────────────────────────
def _exec_program(value: str) -> str | None:
    """El programa de una línea Exec*=."""
    value = value.strip().lstrip("@-:+!|")
    first = value.split(None, 1)[0].strip("\"'") if value else ""
    if not first or "%" in first or "$" in first:
        return None
    return first if first.startswith("/") else _tool(first)


def _tool(name: str) -> str | None:
    from arx.modules import kshield
    return next((p for d in kshield.TOOL_DIRS if os.path.isfile(p := f"{d}/{name}")), None)


def unit_programs(dirs=None) -> tuple[list[str], list[str]]:
    """(las unidades instaladas, los programas que lanzan)."""
    from arx.modules import heldfds
    files, programs = [], []
    for _unit, path in heldfds._unit_files(heldfds.UNIT_DIRS if dirs is None else dirs):
        files.append(os.path.realpath(path))
        for ln in cg._text(path).split("\n"):
            if ln.startswith("Exec") and "=" in ln and (p := _exec_program(ln.partition("=")[2])):
                programs.append(p)
    return list(dict.fromkeys(files)), list(dict.fromkeys(programs))


def package_programs(pkg: str) -> list[str]:
    """Los ejecutables que trae un paquete instalado."""
    from arx.modules import knownunits, pkgdb, provenance, rpmtrust
    if pkgdb.backend() == "rpm":
        names = [knownunits._placed(f.path.lstrip("/")) for h in rpmtrust._headers(pkg) for f in h.files()
                 if f.mode & 0o170000 == 0o100000 and f.mode & 0o111 and f.state == 0]
    else:
        names = [knownunits._placed(ln[34:]) for path in provenance._md5sums_files(pkg) for ln in cg._text(path).split("\n")
                 if len(ln) > 34 and _BIN.match("/" + ln[34:])]
    return [p for p in dict.fromkeys(names) if _BIN.match(p) and not _NOT_BIN.search(p) and os.access(p, os.X_OK)]


class Programs:
    """Los ejecutables comprobados de la primera semana."""

    def __init__(self):
        self.extra: set[str] = set()            # los que un servicio usó sin estar en la lista: comprobados, para la próxima vez
        self.running: set[str] = set()
        self.known: dict[str, list] = {}        # {ruta: [firma, ¿de un paquete y sin tocar?, cuándo se miró, su clave]}
        self.todo: list[str] = []
        self.ask: list[str] = []                # de estos, el dueño se pregunta de una vez, antes de mirarlos
        self.listed = float("-inf")
        self.over = 0                           # cuántos no cupieron
        self.done = False                       # ¿se ha mirado la lista entera alguna vez?
        self.fresh = False

    def paths(self) -> list[str]:
        from arx.modules import pkgdb, rawdisk
        files, named = unit_programs()
        owned = [p for pkg in dict.fromkeys(filter(None, pkgdb.owners(files).values())) for p in package_programs(pkg)]
        out = dict.fromkeys(os.path.realpath(p) for p in (
            *filter(None, map(_tool, TOOLS)), *sorted(self.extra), *named, *sorted(self.running), *owned))
        return [p for p in out if not rawdisk.generic(p)]

    def add(self, exe: str) -> None:
        if exe not in self.extra and len(self.extra) < MAX_EXTRA:
            self.extra.add(exe)
            self.listed = float("-inf")

    def relist(self, now: float) -> None:
        if now - self.listed < LIST_S:
            return
        from arx.modules import pkgdb
        try:
            got = self.paths()
        except pkgdb.NoAnswer:                  # dpkg a medias: con la lista de antes, y en un minuto otra vez
            self.listed = now - LIST_S + AGAIN_S
            return
        self.listed, self.over = now, max(0, len(got) - MAX_PROGRAMS)
        got = got[:MAX_PROGRAMS]
        self.known = {p: self.known[p] for p in got if p in self.known}
        self.todo = [p for p in got if p not in self.known]
        self.ask = list(self.todo)
        self.fresh = True

    def again(self) -> None:
        """Acabó una instalación: la lista, otra vez, y los que entonces no eran de nadie."""
        self.known = {p: was for p, was in self.known.items() if was[1]}
        self.listed = float("-inf")

    def look(self, now: float) -> None:
        """Una vuelta: las firmas de los comprobados y, con el tiempo que haya, los que faltan."""
        for p, was in self.known.items():
            sig = _sig(p)
            if sig == was[0] and (was[1] is not None or now - was[2] < AGAIN_S):
                continue
            if not _same(was[0], sig):
                was[1] = False                  # ya no es el que se comprobó
            if p not in self.todo:
                self.todo.append(p)
                self.ask.append(p)
        self.owners()
        until = time.monotonic() + (SPEND_S if self.done else FIRST_S)
        while self.todo and time.monotonic() < until:
            p = self.todo.pop(0)
            self.known[p] = self.check(p, now)
        self.done |= self.fresh and not self.todo

    def owners(self) -> None:
        """Un recorrido de las listas de paquetes para todos, y no uno por cada uno: en el gate caben pocos por minuto."""
        from arx.modules import pkgdb
        ask, self.ask = self.ask, []
        if not ask:
            return
        try:
            pkgdb.owners(dict.fromkeys(q for p in ask for q in (os.path.realpath(p), p)))
        except pkgdb.NoAnswer:                  # al mirar cada uno se sabrá que aún no se sabe
            pass

    @staticmethod
    def check(path: str, now: float) -> list:
        from arx.modules import rawdisk, tpmusers
        sig = _sig(path)                        # antes de leer lo que se decide con ella
        if sig is None or rawdisk.generic(path) or not _elf(path):
            return [sig, False, now, None]
        good, key = tpmusers.verdict(path), cg.file_ids([path]).get(path)
        if not _same(sig, _sig(path)) or key is None:
            good = None                         # cambió mientras se miraba
        return [sig, good, now, key]

    def keys(self) -> dict[bytes, int]:
        return {k: cg.VOUCHED for _sig_, good, _at, k in self.known.values() if good and k is not None}


# ── los guiones ──────────────────────────────────────────────────────────────
def script_of(path: str, argv: list[str]) -> str | None:
    """El guion que ejecuta esa orden de una unidad: ella misma, si no es un binario, o lo primero que se le da al intérprete."""
    from arx.modules import rawdisk
    if not rawdisk.generic(path):
        return path
    return next((a for a in argv[1:] if a.startswith("/")), None) if _plain(path, argv) else None


def _plain(exe: str, argv: list[str]) -> bool:
    """¿Lo primero que hay tras las opciones de ese intérprete es un fichero, y ninguna de ellas trae más código?"""
    for a in argv[1:]:
        if a.startswith("/"):
            return True
        if a not in _PLAIN and not (a == "-e" and os.path.basename(os.path.realpath(exe)) in _SHELLS):
            return False
    return False


_EXEC = re.compile(r"\{ path=(.*?) ; argv\[\]=(.*?) ;")


class Scripts:
    """El proceso principal de cada servicio con intérprete cuyo guion es de un paquete comprobado."""

    def __init__(self, proc: str = "/proc"):
        self.proc = proc
        self.seen: dict[tuple[int, int], bool] = {}

    def look(self) -> set[str]:
        """Una ronda. Devuelve los ejecutables de los servicios en marcha."""
        from arx.modules import provenance, rawdisk
        alive, exes = set(), set()
        for name in _names(self.proc):
            if not name.isdigit() or (st := _stat(self.proc, name)) is None or st[0] != 1:
                continue
            at = int(name), st[1]
            alive.add(at)
            if at in self.seen or (exe := _exe(self.proc, name)) is None:
                continue
            unit = provenance.unit_of(at[0])
            if unit is None or cg._text(f"{self.proc}/{name}/loginuid").strip() not in ("", cg.NO_LOGIN) or \
                    not cg._with_us(name, self.proc):
                self.seen[at] = False
            elif not rawdisk.generic(exe):
                exes.add(exe)
                self.seen[at] = False
            else:
                try:
                    good = self.checked(at[0], unit[1], exe)
                except (OSError, ValueError, Refused):
                    good = False
                if good is not None and _stat(self.proc, name) == st and _exe(self.proc, name) == exe:
                    self.seen[at] = good
        self.seen = {k: v for k, v in self.seen.items() if k in alive}
        return exes

    def checked(self, pid: int, unit: str, exe: str) -> bool | None:
        """¿Es el proceso principal de esa unidad, con un guion de paquete sin tocar? None: aún no se sabe."""
        from arx import sdbus
        from arx.modules import tpmusers
        got = sdbus.show(unit, ("MainPID", "ExecStart"))
        if got is None:
            return None
        if str(got.get("MainPID") or "0") != str(pid):
            return False
        has = _words(f"{self.proc}/{pid}/cmdline")
        _clean({**_environ(self.proc, pid), "PATH": "/usr/bin"})
        for path, line in _EXEC.findall(str(got.get("ExecStart") or "")):
            argv = shlex.split(line) if line.count('"') % 2 == 0 and line.count("'") % 2 == 0 else line.split()
            script = script_of(path, argv)
            if script is None or not _plain(exe, has) or next(a for a in has[1:] if a.startswith("/")) != script:
                continue
            said = [tpmusers.verdict(p) for p in (script, exe)]
            return True if all(v is True for v in said) else None if None in said and False not in said else False
        return False

    def pids(self) -> dict[bytes, bytes]:
        """Los que siguen siendo ese proceso."""
        return {cg.PROC.pack(pid, cg.SCRIPT, at): ONE for (pid, at), good in self.seen.items()
                if good and (st := _stat(self.proc, pid)) is not None and st[1] == at}


# ── las instalaciones ────────────────────────────────────────────────────────
def holders(locks=None, proc: str = "/proc") -> dict[int, str]:
    """{pid: el cerrojo} de quien tiene cogido para escribir uno de los de los paquetes."""
    from arx.modules.response import policy
    ids = {got[1]: (got, p) for p in (policy.PKG_LOCKS if locks is None else locks) if (got := _ident(p))}
    out = {}
    if not ids:
        return out
    for line in cg._text(f"{proc}/locks").split("\n"):
        m = re.search(r"\bWRITE\s+(\d+)\s+[0-9a-f]+:[0-9a-f]+:(\d+)\s", line)
        if m and int(m[2]) in ids and int(m[1]) not in out:
            # el dispositivo de /proc/locks no es el de stat en btrfs: se mira que lo tenga abierto
            got, path = ids[int(m[2])]
            if any(_opened(f"{proc}/{m[1]}/fd/{n}") == got for n in _names(f"{proc}/{m[1]}/fd")):
                out[int(m[1])] = path
    return out


def children(pid: int, proc: str = "/proc") -> list[int]:
    return [int(p) for p in cg._text(f"{proc}/{pid}/task/{pid}/children").split()]


def _of_package(path: str) -> bool:
    """¿Es ese fichero de configuración el que trajo un paquete firmado?"""
    from arx.modules import pkgdb, provenance, tpmusers
    try:
        pkg = pkgdb.owners([path]).get(path)
        if not pkg:
            return False
        if pkgdb.backend() != "rpm" and provenance.conffile_intact(path, pkg):
            if not (good := provenance.signed_origin(pkg, installed_only=True)[0]) and provenance.origin_unknown(pkg):
                raise Unknown(path)             # todavía no lo ha dicho el guardián (tpmusers.origins)
            return good
        return tpmusers.verdict(path) is True
    except pkgdb.NoAnswer:
        raise Unknown(path) from None


def deb_hooks(paths=DEB_CONF) -> list[str]:
    """Los ficheros de configuración que lee dpkg (en su carpeta, los que se llaman como él quiere) que lanzan algo o cambian
    dónde se instala, menos el de Arx."""
    home = [os.path.expanduser("~root/.dpkg.cfg")] if paths is DEB_CONF else []
    out = []
    for p in (*(f"{p}/{n}" if n else p for p in paths for n in (filter(_CONF_NAME.fullmatch, _names(p)) if os.path.isdir(p) else [""])),
              *home):
        lines = [ln.strip() for ln in cg._text(p).split("\n")]
        odd = [ln for ln in lines if re.split(r"[=\s]", ln, maxsplit=1)[0].removeprefix("--") in DEB_OPTIONS]
        if odd and not (p == OWN_CONF and set(odd) <= set(OWN_LINES)):
            out.append(p)
    return out


def deb_conf(paths=DEB_CONF, brought=None) -> None:
    """Refused si la configuración de dpkg lanza algo que no puso un paquete. `brought`: {ruta: digest} de lo que pone esta misma
    instalación, ya comprobado."""
    for p in deb_hooks(paths):
        if not _is(p, (brought or {}).get(p, "")) and not _of_package(p):
            raise Refused(f"configuration: {p}")


def rpm_conf(paths=RPM_CONF) -> None:
    """Lo mismo, de la de rpm y dnf."""
    for p in (*(f"{d}/{n}" for d in paths for n in _names(d)), *map(os.path.expanduser, ("~root/.rpmmacros", "~root/.config/rpm/macros"))):
        if os.path.isfile(p) and cg._text(p).strip() and not _of_package(p):
            raise Refused(f"configuration: {p}")


def deb_order(argv: list[str], cwd: str) -> tuple[str, list[str]]:
    """(«unpack», «install», «configure» u «other», los .deb) de una orden de dpkg."""
    kind, files, deep, rest = "other", [], False, list(argv[1:])
    while rest:
        a = rest.pop(0)
        name, eq, _value = a.removeprefix("--").partition("=")
        if a.startswith("--") and name in DEB_OPTIONS or a.startswith("--force-") and "script-chrootless" in a:
            raise Refused(f"option: {a}")
        if a in ("--status-fd", "--path-exclude", "--path-include", "--log", "--ignore-depends", "--abort-after") and not eq:
            rest = rest[1:]
        elif a in ("--unpack", "--install", "--configure"):
            kind = a[2:]
        elif a == "--recursive":
            deep = True
        elif a.startswith("-") and not a.startswith("--"):
            deep |= "R" in a
            kind = "install" if "i" in a[1:] and not a.startswith("-D") else kind
        elif not a.startswith("-"):
            files.append(a)
    if kind not in ("unpack", "install"):
        return kind, []
    out = []
    for f in (os.path.join(cwd, f) for f in files):
        if os.path.isdir(f) and deep:
            out += [os.path.join(d, n) for d, _dirs, names in fswalk.tree(f) for n in names if n.endswith(".deb")]
        else:
            out.append(f)
    return kind, [os.path.realpath(f) for f in dict.fromkeys(out)]


def _script_at(argv: list[str]) -> int | None:
    """En la orden de un intérprete, dónde está el guion, si es uno de los gestores del sistema."""
    at = next((n for n, a in enumerate(argv[1:4], 1) if a not in _PLAIN), None)
    if at is None or not argv[at].startswith("/") or (me := _ident(argv[at])) is None:
        return None
    return at if any(_ident(p) == me for p in RPM_SCRIPTS) else None


def rpm_order(argv: list[str], cwd: str) -> list[str]:
    """Los .rpm que nombra una orden de rpm o de dnf."""
    out = []
    for a in argv[1 if (at := _script_at(argv)) is None else at + 1:]:
        if a.partition("=")[0] in RPM_OPTIONS or a.startswith(("-D", "-E")) and len(a) > 2:
            raise Refused(f"option: {a}")
        if "://" in a:
            raise Refused(f"address: {a}")
        if a.endswith(".rpm") or a.startswith(("/", "./", "../")) and not a.startswith("-"):
            p = os.path.realpath(os.path.join(cwd, a))
            if a.endswith(".rpm") or os.path.isfile(p):
                out.append(p)
    return out


class Files:
    """Los paquetes ya comprobados: {ruta: (su firma, lo que trae)}; None: no lo firma ningún repositorio de este servidor."""

    def __init__(self):
        self.seen: dict[str, tuple] = {}
        self.signed: dict[tuple, dict] = {}     # {(paquete, arquitectura, versión): lo que trae} de los .deb firmados: apt los borra

    def debs(self, paths) -> None:
        """Unknown mientras Arx no haya fijado las llaves de los repositorios."""
        from arx.modules import aptchain, pkgseal
        new = {p: sig for p in paths if not _same(self.seen.get(p, (None,))[0], sig := _sig(p))}
        if new and not (certs := pkgseal.anchor_certs(pkgseal.load())):
            raise Unknown("no repository keys yet")
        got = {p: m for p in new if (m := aptchain.deb_manifest(p, False)) is not None}
        key = {p: (m.get("package"), m.get("architecture"), m.get("version")) for p, m in got.items()}
        signed = aptchain.signed_records(certs, set(key.values())) if got else {}
        for p, sig in new.items():
            good = p in got and any(r.get("sha256") == got[p]["sha256"] for r in signed.get(key[p], ()))
            self.keep(p, sig, got[p] if good else None)
            if good:
                self.signed[key[p]] = got[p]
                if len(self.signed) > 4 * MAX_DEBS:
                    self.signed.pop(next(iter(self.signed)))

    def rpms(self, paths) -> None:
        from arx.modules import rpmtrust
        for p in paths:
            sig = _sig(p)
            if not _same(self.seen.get(p, (None,))[0], sig):
                if not (certs := rpmtrust.repo_certs()):
                    raise Unknown("no repository keys yet")
                h = rpmtrust.file_verified(p, certs)
                self.keep(p, sig, None if h is None else {f.path: f.digest for f in h.files() if f.digest})

    def keep(self, path: str, sig, what) -> None:
        if len(self.seen) >= 4 * MAX_DEBS:
            self.seen.pop(next(iter(self.seen)))
        if _same(sig, _sig(path)):
            self.seen[path] = (sig, what)

    def get(self, path: str):
        """Lo que trae, si sigue siendo el que se comprobó. Refused si no lo firma nadie."""
        sig, what = self.seen.get(path, (None, None))
        if what is None or not _same(sig, _sig(path)):
            raise Refused(f"unsigned: {os.path.basename(path)}")
        return what


def deb_contents(m: dict) -> dict[str, str]:
    from arx.modules import knownunits
    return {knownunits._placed(f): md5 for f, md5 in {**m["md5sums"], **m["conffiles"]}.items()}


def again(began: float) -> float:
    """Cuándo repetir lo que se empezó en `began`: lo que cuesta no pasa de una parte de cada veinte."""
    now = time.monotonic()
    return now + max(TICK_S, 19 * (now - began))


class Install:
    """Un gestor de paquetes en marcha."""

    def __init__(self, pid: int, at: int, name: str):
        self.pid, self.at, self.name = pid, at, name
        self.files: list[str] = []
        self.why: str | None = None             # por qué no se deja pasar entero


class Installs:
    """Los gestores de paquetes que instalan ahora, y lo que hacen."""

    def __init__(self, tell=None, proc: str = "/proc", locks=None):
        self.proc, self.locks, self.tell = proc, locks, tell or (lambda *_a, **_k: None)
        self.files = Files()
        self.now: dict[tuple[int, int], Install] = {}
        self.adopted: set[tuple[int, int]] = set()      # los que ya estaban apuntados al arrancar este gate
        self.asked: set[tuple[int, int]] = set()        # los que avisaron de que van a empezar (Vouch.meet)
        self.busy = False                       # ¿tiene alguien uno de los cerrojos?
        self.ended: float | None = None
        self.steps: dict[tuple[str, str | None], bool | None] = {}
        self.packages: dict[str, None] = {}
        self.manager: tuple[str, int] | None = None
        self.contents: dict[str, str] = {}      # {ruta: su digest} de lo que ponen los paquetes de esta instalación
        self.warmed: list[str] = []
        self.warm_at = 0.0                      # no antes, según lo que costó la última vez
        self.later: dict[tuple[int, int], tuple[float, str, str]] = {}  # {gestor: (cuándo otra vez, su nombre, por qué)}
        self.unsure: set[tuple[str, str]] = set()
        self.lock = threading.Lock()            # `steps` y `asked`: los apunta otro hilo, y los cierra este
        self.vouched = lambda _path: False      # ¿es un fichero que esta misma instalación acaba de poner?

    def adopt(self, pids) -> None:
        """Los gestores que llevan los mapas (el gate anterior los comprobó), si siguen siendo el mismo proceso."""
        for key in pids:
            pid, kind, at = cg.PROC.unpack(key)
            if kind == cg.MANAGER and (st := _stat(self.proc, pid)) is not None and st[1] == at:
                self.adopted.add((pid, at))

    # -- quién es
    def candidates(self) -> list[int]:
        """Quien tiene un cerrojo, lo que lanza el que tiene el de apt (dpkg, desde antes de que coja el suyo) y los que avisaron."""
        held = holders(self.locks, self.proc)
        self.busy = bool(held)
        with self.lock:
            asked = [pid for pid, _at in self.asked]
        return list(dict.fromkeys([*held, *(c for pid in held for c in children(pid, self.proc)), *asked]))

    def kind(self, pid: int) -> tuple[str, str] | None:
        """(«deb» o «rpm», su nombre) si es uno de los gestores del sistema."""
        from arx.modules import fusefence
        try:
            st = fusefence.proc_stat(f"{self.proc}/{pid}/exe")
        except OSError:
            return None
        me = st.st_dev, st.st_ino
        for kind, paths in (("deb", DPKG), ("rpm", RPMS)):
            if found := next((p for p in paths if _ident(p) == me), None):
                return kind, os.path.basename(found)
        if not os.path.basename(_exe(self.proc, pid) or "").startswith(("python", "platform-python")):
            return None
        words = _words(f"{self.proc}/{pid}/cmdline")
        if (at := _script_at(words)) is None:
            return None
        return "rpm", next(os.path.basename(p) for p in RPM_SCRIPTS if _ident(p) == _ident(words[at]))

    def genuine(self, pid: int, name: str) -> None:
        from arx.modules import tpmusers
        for p in {f"/usr/bin/{name}", _exe(self.proc, pid) or ""}:
            if self.vouched(p):                 # el gestor, que se actualiza a sí mismo
                continue
            if (good := tpmusers.verdict(p)) is None:
                raise Unknown(p)
            if not good:
                raise Refused(f"program: {p}")

    # -- qué instala
    def check(self, i: Install, kind: str) -> None:
        """Pone en `i` sus paquetes, comprobados. Refused o Unknown si no se puede."""
        if not _root(self.proc, i.pid):
            raise Refused("not root")
        self.genuine(i.pid, i.name)
        _clean(_environ(self.proc, i.pid))
        argv, cwd = _words(f"{self.proc}/{i.pid}/cmdline"), os.readlink(f"{self.proc}/{i.pid}/cwd")
        (self.check_deb if kind == "deb" else self.check_rpm)(i, argv, cwd)

    def check_deb(self, i: Install, argv: list[str], cwd: str) -> None:
        from arx.modules import pkgseal
        kind, files = deb_order(argv, cwd)
        deb_conf(brought=self.contents)
        self.files.debs(files)
        for p in files:
            self.adds(i, p, deb_contents(self.files.get(p)))
        if kind in ("configure", "other", "install"):
            self.half_done(i, {self.files.get(p).get("package") for p in files})
        if (bad := pkgseal.scripts_before_transaction()):
            raise Refused(f"scripts: {bad[0].get('target') or ''}")

    def half_done(self, i: Install, coming: set[str]) -> None:
        """Lo que dpkg dejó desempaquetado: cada paquete, con los guiones de su .deb firmado."""
        from arx.modules import aptchain, pkgscripts, pkgseal
        left = pkgseal.read_status(None, states=("unpacked", "half-configured", "half-installed"))
        left = {k: s for k, s in left.items() if s["name"] not in coming}
        if not left:
            return
        want = {(s["name"], s["arch"], s["version"]) for s in left.values()}
        missing = tuple(f"{name}_" for name, _a, _v in want - set(self.files.signed))
        self.files.debs([f"{d}/{n}" for d in (aptchain.CACHE, str(pkgseal.spool_dir())) for n in _names(d)
                         if n.endswith(".deb") and n.startswith(missing)][:MAX_DEBS])
        there = pkgscripts.present(aptchain.DPKG_INFO)
        for s in left.values():
            if (m := self.files.signed.get((s["name"], s["arch"], s["version"]))) is None:
                raise Refused(f"unsigned: {s['name']}")
            if pkgscripts.differ(pkgscripts.installed(s["name"], s["arch"], there), m["scripts"]):
                raise Refused(f"scripts: {s['name']}")
            self.adds(i, None, deb_contents(m), s["name"])

    def check_rpm(self, i: Install, argv: list[str], cwd: str) -> None:
        rpm_conf()
        self.more_rpms(i, rpm_order(argv, cwd))

    def more_rpms(self, i: Install, paths=()) -> None:
        """Los de la orden, y los que tiene abiertos o descargados el gestor."""
        opened = []
        for n in _names(f"{self.proc}/{i.pid}/fd"):
            try:
                p = os.readlink(f"{self.proc}/{i.pid}/fd/{n}")
            except OSError:
                continue
            if p.endswith(".rpm"):
                opened.append(p)
        got = [p for p in dict.fromkeys((*paths, *opened, *fresh(RPM_CACHES, ".rpm"))) if p not in i.files]
        self.files.rpms(got)
        for p in got:
            named = p in paths or p in opened
            try:
                self.adds(i, p, self.files.get(p))
            except Refused:
                if named:                       # uno descargado antes y que no se instala ahora no cuenta
                    raise

    def adds(self, i: Install, path: str | None, contents: dict[str, str], name: str | None = None) -> None:
        if path is not None:
            i.files.append(path)
            m = self.files.seen[path][1]
            name = m.get("package") if isinstance(m, dict) and "md5sums" in m else os.path.basename(path).removesuffix(".rpm")
        self.packages[str(name)] = None
        self.contents.update(contents)

    # -- cada vuelta
    def find(self) -> None:
        """Los gestores nuevos."""
        for pid in self.candidates():
            if (st := _stat(self.proc, pid)) is None or (pid, st[1]) in self.now:
                continue
            began = time.monotonic()
            if began < self.later.get((pid, st[1]), (0.0,))[0] or (what := self.kind(pid)) is None:
                continue
            i, unsure = Install(pid, st[1], what[1]), None
            try:
                self.check(i, what[0])
            except Unknown as e:
                unsure = str(e)
            except (Refused, OSError, ValueError) as e:
                # el que ya comprobó el gate anterior sigue: a mitad de su instalación, el estado de dpkg ya es otro
                i.why = None if (pid, st[1]) in self.adopted else str(e) or type(e).__name__
            if _stat(self.proc, pid) != st or self.kind(pid) != what:
                continue                        # un hijo del gestor, que ya ejecuta otra cosa
            if unsure is not None and (pid, st[1]) not in self.adopted:
                self.later[pid, st[1]] = again(began), i.name, unsure
                continue
            self.now[pid, st[1]] = i
            self.manager = i.name, pid
            if i.why:
                self.tell("self_host_step", manager=i.name, pid=pid, refused=i.why[:200])

    def look(self, now: float) -> None:
        """Los que siguen, con sus paquetes; y si ya no hay ninguno, el informe."""
        with self.lock:
            asked = set(self.asked)
        for at in [at for at in {*self.now, *self.adopted, *self.later, *asked} if (st := _stat(self.proc, at[0])) is None or
                   st[1] != at[1]]:
            with self.lock:
                self.asked.discard(at)
            was = self.now.pop(at, None)
            self.adopted.discard(at)
            _when, name, why = self.later.pop(at, (0.0, "", ""))
            if why and was is None and (name, why) not in self.unsure:      # acabó sin que se pudiera comprobar
                self.unsure.add((name, why))
                self.tell("self_host_step", manager=name, pid=at[0], refused=f"not checked: {why}"[:200])
        if not (self.busy or self.later):
            self.unsure.clear()
        for i in self.now.values():
            if i.why:
                continue
            try:
                if i.name != "dpkg":
                    self.more_rpms(i)
                for p in i.files:
                    if os.path.exists(p):       # apt y dnf borran los suyos al acabar
                        self.files.get(p)
            except Unknown:
                continue
            except Refused as e:
                i.why = str(e)
                self.tell("self_host_step", manager=i.name, pid=i.pid, refused=i.why[:200])
        if self.now or self.busy:
            self.ended = None
        elif self.manager is None:
            return
        elif self.ended is None:
            self.ended = now
        elif now - self.ended >= REST_S:
            self.report()

    def report(self) -> None:
        with self.lock:
            steps, (name, pid), packages = self.steps, self.manager, list(self.packages)
            self.steps, self.packages, self.contents, self.manager, self.ended = {}, {}, {}, None, None
        if steps:
            self.tell("self_host_tx", manager=name, pid=pid, packages=packages,
                      done=[[code, exe, good] for (code, exe), good in steps.items()])

    def pids(self) -> dict[bytes, bytes]:
        good = {at for at, i in self.now.items() if i.why is None} | {at for at in self.adopted
                                                                     if at not in self.now or self.now[at].why is None}
        return {cg.PROC.pack(pid, cg.MANAGER, at): ONE for pid, at in good}

    def warm(self) -> None:
        """Mientras apt descarga: los .deb, comprobados antes de que dpkg los abra."""
        from arx.modules import aptchain
        if not self.busy:
            self.warmed = []
            return
        paths = [p for p in fresh((aptchain.CACHE,), ".deb") if not _same(self.files.seen.get(p, (None,))[0], _sig(p))]
        if paths and self.warmed != paths and (began := time.monotonic()) >= self.warm_at:
            self.warmed = paths                 # los que siguen cambiando, una vez por lista
            with contextlib.suppress(Unknown):
                self.files.debs(paths)
            self.warm_at = again(began)

    def count(self, a: dict) -> None:
        """Algo que se le dejó pasar a un gestor de paquetes."""
        from arx.modules import rawdisk, tpmusers
        code, exe = cg.NAMES.get(cg.code_of(int(a["target"])), "?"), a.get("exe")
        if (code, exe) in self.steps or len(self.steps) >= MAX_STEPS:
            return
        good = None if exe is None else not rawdisk.generic(exe) and tpmusers.verdict(exe) is not False
        i = next((i for at in climb(a["sender"], self.proc) if (i := self.now.get(at))), None)
        with self.lock:
            self.steps[code, exe] = good
            if i is not None:
                self.manager = i.name, i.pid
            elif self.manager is None:
                self.manager = "?", a["sender"]
            name, packages = self.manager[0], list(self.packages)[:32]
        self.tell("self_host_step", manager=name, pid=a["sender"], code=code, exe=exe, checked=good, packages=packages)

    def refused(self, pid: int) -> bool:
        """¿Cuelga de un gestor que instala algo que no se pudo comprobar?"""
        return any(i.why for at in climb(pid, self.proc) if (i := self.now.get(at)))


def fresh(dirs, end: str) -> list[str]:
    """Los paquetes descargados hace poco en esas carpetas."""
    out, since = [], time.time() - FRESH_S
    for d in dirs:
        for where, subs, names in fswalk.tree(d):
            subs[:] = [s for s in subs if s not in ("partial", "repodata", "solv")]
            for n in names:
                if n.endswith(end):
                    try:
                        st = os.stat(f"{where}/{n}")
                    except OSError:
                        continue
                    if max(st.st_ctime, st.st_mtime) >= since:
                        out.append(f"{where}/{n}")
    return sorted(out)[:MAX_DEBS]


class Carried:
    """Los ejecutables que cambia una instalación y son los que trae su paquete: conservan lo que tenían."""

    def __init__(self):
        self.now: dict[bytes, list] = {}        # {clave: [ruta de siempre, ruta de ahora, firma, bits, desde cuándo, digest]}
        self.tried: dict[str, tuple] = {}
        self.dirs: dict[str, tuple] = {}        # {carpeta: (su fecha, los que rpm está escribiendo en ella)}

    def news(self, path: str) -> list[str]:
        """Los nombres que lleva el fichero nuevo mientras se instala: el de dpkg, los de rpm y el suyo."""
        d, name = os.path.split(path)
        try:
            at = os.stat(d).st_mtime_ns
        except OSError:
            return []
        if self.dirs.get(d, (None,))[0] != at:
            self.dirs[d] = at, [n for n in _names(d) if ";" in n]
        return [f"{path}.dpkg-new", *(f"{d}/{n}" for n in self.dirs[d][1] if n.startswith(f"{name};")), path]

    def look(self, now: float, bits: dict[str, int], contents: dict[str, str], live: bool) -> None:
        """`bits`: {ruta: lo que tiene}, con la que se sabe dónde está el fichero de verdad."""
        for key, was in list(self.now.items()):
            path = was[0] if os.path.exists(was[0]) and _ident(was[0]) == was[2][:2] else was[1]
            sig = _sig(path)
            if now - was[4] > CARRY_S or sig is None or sig[:2] != was[2][:2] or \
                    not _same(was[2], sig) and not _is(path, was[5]):
                del self.now[key]
            else:
                was[1], was[2] = path, sig
        for path, has in bits.items():
            if not live or not has or path not in contents:
                continue
            for p in self.news(path):
                sig = _sig(p)
                if sig is None or _same(self.tried.get(p), sig):
                    continue
                self.tried[p] = sig
                if _is(p, contents[path]) and (key := cg.file_ids([p]).get(p)) and _same(sig, _sig(p)):
                    self.now[key] = [path, p, sig, has, now, contents[path]]
        if not live:
            self.tried.clear()
            self.dirs.clear()

    def keys(self) -> dict[bytes, int]:
        return {k: was[3] for k, was in self.now.items()}


_ALGOS = {32: "md5", 64: "sha256", 96: "sha384", 128: "sha512"}


def _is(path: str, digest: str) -> bool:
    from arx.modules import fsworker
    got = fsworker.file_hash(path, _ALGOS.get(len(digest), "sha256"), follow=False) or {}
    return bool(digest) and got.get("hex") == digest


# ── qué lo despierta ─────────────────────────────────────────────────────────
class Wake:
    """En reposo, el hilo duerme hasta que alguien abre un cerrojo de los paquetes o cambia uno de los ficheros comprobados
    (inotify), o hasta que se le llama. Donde no se puede vigilar alguno (`deaf`), una vuelta cada TICK_S."""

    def __init__(self, locks=None):
        self.locks, self.libc, self.fd = locks, None, None
        self.ends: tuple[int, int] | None = None
        self.marks: dict[str, tuple] = {}       # {ruta: (el fichero que había en ella, su marca)}
        self.deaf = True

    def open(self) -> bool:
        from arx.modules import events
        if self.ends is None:
            self.ends = os.pipe()
            for fd in self.ends:
                os.set_blocking(fd, False)
        if self.fd is None and (libc := events._libc()) is not None:
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            if fd >= 0:
                self.libc, self.fd, self.deaf = libc, fd, False
        return self.fd is not None

    def close(self) -> None:
        for fd in (*(self.ends or ()), *(() if self.fd is None else (self.fd,))):
            os.close(fd)
        self.ends, self.fd, self.marks, self.deaf = None, None, {}, True

    def call(self) -> None:
        """Desde otro hilo: hay algo que mirar ya."""
        if self.ends is not None:
            try:
                os.write(self.ends[1], b"x")
            except OSError:                     # lleno: ya tiene de sobra con qué despertarse
                pass

    def watch(self, files: dict[str, tuple | None]) -> None:
        """Los cerrojos y estos: {ruta: (dispositivo, inodo)}."""
        from arx.modules import events
        from arx.modules.response import policy
        if not self.open():
            return
        changed = events.IN_MODIFY | events.IN_CLOSE_WRITE | events.IN_ATTRIB | events.IN_DELETE_SELF | events.IN_MOVE_SELF
        want = {p: (i, changed) for p, i in files.items() if i is not None}
        for p in policy.PKG_LOCKS if self.locks is None else self.locks:
            if (i := _ident(p)) is not None:
                want[p] = i, events.IN_OPEN
            elif (i := _ident(d := os.path.dirname(p))) is not None:        # aún no lo creó nadie
                want[d] = i, events.IN_CREATE | events.IN_MOVED_TO | events.IN_ONLYDIR
        old = {self.marks.pop(p)[1] for p in list(self.marks) if p not in want or self.marks[p][0] != want[p][0]}
        for wd in old - {wd for _i, wd in self.marks.values()}:
            self.libc.inotify_rm_watch(self.fd, wd)
        for p, (i, mask) in want.items():
            if p not in self.marks and (wd := self.libc.inotify_add_watch(self.fd, os.fsencode(p), mask)) >= 0:
                self.marks[p] = i, wd
        self.deaf = len(self.marks) < len(want)

    def wait(self, seconds: float) -> bool:
        """¿Hubo algún aviso? Los de los ficheros solo se atienden en reposo: con algo entre manos ya se mira cada poco. Si se le
        llama, vuelve ya."""
        if self.ends is None:
            time.sleep(min(seconds, TICK_S))
            return False
        short = self.deaf or seconds <= TICK_S
        got = select.select([self.ends[0], *(() if short else (self.fd,))], [], [], min(seconds, TICK_S) if short else seconds)[0]
        for fd in got:
            try:
                while os.read(fd, 65536):
                    pass
            except BlockingIOError:
                pass
        return bool(got) and not short


# ── el hilo ──────────────────────────────────────────────────────────────────
class Vouch:
    """Lo que el gate sabe de los paquetes, al día en los mapas de coreguard."""

    def __init__(self, keeper, core, proc: str = "/proc"):
        self.keeper, self.core, self.proc = keeper, core, proc
        self.programs, self.scripts, self.carried = Programs(), Scripts(proc), Carried()
        self.installs = Installs(keeper._event, proc)
        self.installs.vouched = lambda p: any(k in self.carried.now for k in cg.file_ids([p]).values())
        self.during: dict[str, int] = {}        # {ruta: sus bits} de lo que había al empezar la instalación de ahora
        self.rounded = self.ticked = float("-inf")
        self.have: dict[bytes, int] | None = None       # lo que llevaba el mapa, hasta que se mire todo una vez
        self.started = False
        self.wake, self.soon = Wake(), float("-inf")
        self.met: set[tuple[int, int]] | None = None    # los gestores ya mirados, con su respuesta en los mapas; None: no hay mapas
        self.turn = threading.Condition()

    def ready(self) -> bool:
        """¿Hay mapas que llenar? La primera vez, lo que ya llevan."""
        with self.core.lock:
            if self.core.sec is None or self.core.base is None:
                return False
            if not self.started:
                self.have = {k: cg.VOUCHED for k, v in self.core.have["coreok"].items()
                             if struct.unpack("<I", v)[0] & cg.VOUCHED}
                self.installs.adopt(self.core.have["corepid"])
                self.started = True
        return True

    def step(self, now: float) -> float:
        """Una vuelta; cuánto se espera hasta la siguiente."""
        if not self.ready():
            self.answer(None)
            return IDLE_S
        self.installs.find()
        if now - self.ticked >= TICK_S or self.first():
            self.ticked = now
            self.tick(now)
        self.give()
        self.answer({*self.installs.now, *self.installs.later})
        if self.installs.busy or now < self.soon or self.first():
            return FAST_S
        return TICK_S if self.pending() else IDLE_S

    def meet(self, pid: int, limit: float = ASKED_S) -> bool:
        """Desde otro hilo: el gestor de paquetes que lanzó a ese proceso va a empezar. Vuelve cuando se le haya mirado y conste
        en los mapas, y dice si se hizo a tiempo."""
        who = next((at for at in climb(pid, self.proc) if self.installs.kind(at[0])), None)
        if who is None or self.met is None or not _root(self.proc, who[0]):
            return False
        with self.installs.lock:
            if len(self.installs.asked) >= MAX_ASKED:
                return False
            self.installs.asked.add(who)
        self.wake.call()
        with self.turn:
            self.turn.wait_for(lambda: self.met is None or who in self.met, limit)
            return who in (self.met or ())

    def answer(self, met) -> None:
        with self.turn:
            self.met = met
            self.turn.notify_all()

    def first(self) -> bool:
        """¿Queda por comprobar parte de la primera lista? Sin pausas, y cada vuelta da a los mapas lo que lleve."""
        return self.core.left() > 0 and self.programs.fresh and not self.programs.done

    def unseen(self) -> bool:
        """¿Falta por comprobar algún ejecutable, o por mirar por primera vez los procesos de los servicios?"""
        return not self.programs.done or bool(self.programs.todo) or self.rounded == float("-inf")

    def pending(self) -> bool:
        """¿Hay una instalación en marcha o algo sin comprobar?"""
        i = self.installs
        return bool(i.now or i.asked or i.adopted or i.later or i.manager or self.during) or \
            self.core.left() > 0 and self.unseen()

    def tick(self, now: float) -> None:
        self.installs.look(now)
        self.installs.warm()
        live = bool(self.installs.now) or self.installs.busy
        self.carry(now, live)
        if self.core.left():
            # Los procesos, con la lista ya comprobada: mirarlos lleva más que comprobarla entera.
            if self.programs.listed > float("-inf") and not self.programs.todo and now - self.rounded >= ROUND_S:
                self.rounded = now
                if new := self.scripts.look() - self.programs.running:
                    self.programs.running |= new
                    self.programs.listed = float("-inf")
            self.programs.relist(now)
            self.programs.look(now)
        elif self.programs.known or self.scripts.seen:
            self.programs, self.scripts = Programs(), Scripts(self.proc)
        self.wake.watch({**{p: was[0][:2] for p, was in self.programs.known.items() if was[1] and was[0]},
                         **{was[1]: was[2][:2] for was in self.carried.now.values() if was[2]}})

    def carry(self, now: float, live: bool) -> None:
        if live:
            for p, has in {**{p: cg.VOUCHED for p, was in self.programs.known.items() if was[1]}, **self.core.bits}.items():
                if p not in self.during:
                    good = (self.programs.known.get(p) or (None, None))[1]
                    self.during[p] = has | (cg.VOUCHED if good else 0)
        elif self.during:
            self.during = {}
            self.programs.again()
        if live or self.carried.now:
            self.carried.look(now, self.during, self.installs.contents, live)

    def give(self) -> None:
        """A los mapas, si cambió algo."""
        week = self.core.left() > 0
        vouched = self.programs.keys() if week else {}
        if self.have is not None:
            if week and self.unseen():
                vouched = {**self.have, **vouched}
            else:
                self.have = None
        pids = {**self.installs.pids(), **(self.scripts.pids() if week else {})}
        carried = self.carried.keys() if week else {k: v & ~cg.VOUCHED for k, v in self.carried.keys().items() if v & ~cg.VOUCHED}
        with self.core.lock:
            was = self.core.vouched, self.core.pids, self.core.carried
            self.core.vouched, self.core.pids, self.core.carried = vouched, pids, carried
            self.core.over = self.programs.over if week else 0
        if was != (vouched, pids, carried):
            self.keeper._core_window()

    # -- desde poll
    def told(self, a: dict, passed: bool) -> bool | None:
        """Lo que uno de los programas apuntó de alguien: True, ya está dicho; None, lo decide quien pregunta."""
        code = cg.code_of(int(a["target"]))
        if a.get("tx"):
            self.installs.count(a)
            if code == cg.MODULE:
                self.core.built()
            return True
        if not passed and self.installs.refused(a["sender"]):
            a["unsigned"] = True
        elif not passed and a.get("session") is False and not a.get("box") and self.core.flags().get(code, 0) & cg.VOUCH and \
                self.core.serves(code, a.get("exe")):
            self.programs.add(a["exe"])
            self.wake.call()
            a["checked"] = True
        return None

    def run(self, stop=None) -> None:
        self.wake.open()
        while not (stop is not None and stop.is_set()):
            wait = TICK_S
            try:
                wait = self.step(time.monotonic())
            except Exception as err:  # noqa: BLE001 - lo que llevan los mapas sigue puesto; en la vuelta siguiente, otra vez
                vitals.swallowed("corevouch.step", err)
            try:
                if self.wake.wait(wait):
                    self.soon = time.monotonic() + SOON_S
            except Exception as err:  # noqa: BLE001 - sin avisos se mira a cada vuelta: quien espera respuesta la tiene
                vitals.swallowed("corevouch.wait", err)
                time.sleep(TICK_S)
