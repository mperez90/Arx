"""Arx · earlyunits: de las unidades que arrancaron por primera vez antes que la lectura temprana de la mitad del TPM
(tpmlock), cuáles se explican solas.

Un disco nuevo en fstab, un snap al día o un servicio que trae un paquete también arrancan unidades nuevas. Se prueban aquí,
con lo que PID 1 tiene cargado y el fichero de cada una: un servicio, si su unidad es la de un paquete, tal como la instaló, o
la escribió un generador de systemd y solo ejecuta programas de systemd; un montaje, si no trae nada que ejecutar, no cae
encima de los programas del sistema y su ayudante es de un paquete. Lo que no se puede probar no se da por bueno; lo que no
se ha podido mirar (systemd o la base de paquetes sin contestar) se vuelve a mirar un momento y, si sigue así, tampoco, y se
dice aparte. Sin lanzar procesos: corre dentro del gate.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re
import stat
import time

from arx.modules import vitals

# lo que no ejecuta nada por sí mismo (lo que activa sale con su nombre)
QUIET = (".device", ".target", ".slice", ".scope", ".timer", ".path", ".automount")
PROPS = ("FragmentPath", "DropInPaths", "Where", "Type")
UNIT_MAX = 512 * 1024
PROGRAM_MAX = 64 * 1024 * 1024
GENERATED = ("/run/systemd/generator/", "/run/systemd/generator.early/", "/run/systemd/generator.late/")
# lo que cambia con qué entorno, con qué permisos o sobre qué ficheros se ejecuta algo; y lo que lo ejecuta
_AROUND = (r"(?:ExecSearchPath|Environment\w*|PassEnvironment|Root\w*|Bind(?!sTo\b)\w*|Mount(?:Images|APIVFS)|Extension\w*|"
           r"TemporaryFileSystem|User|Group|DynamicUser|WorkingDirectory|SupplementaryGroups|Ambient\w*|Capability\w*|"
           r"PAMName|Service|Sockets|OpenFile|(?:Load|Set|Import)Credential\w*)")
AROUND = re.compile(rf"^\s*{_AROUND}\s*=", re.M)
# lo que systemd escribe en sus propias unidades generadas (generator.c): credenciales con el nombre de su programa
OWN_CREDENTIALS = re.compile(r"^ImportCredential=(?:cryptsetup|fsck)\.\*$", re.M)
EXEC = re.compile(r"^\s*Exec(?!SearchPath)\w*[^\S\n]*=[^\S\n]*(.*)$", re.M)
_SYSTEMD = ("/usr/lib/systemd/", "/lib/systemd/", "/usr/bin/")
_SBIN = ("/usr/sbin/", "/sbin/", "/usr/bin/")
# lo que llaman las unidades que escriben los generadores de systemd (fstab, crypttab, veritytab, integritytab, gpt, zram)
RUNS = frozenset([d + "systemd-" + n for d in _SYSTEMD for n in (
    "cryptsetup", "veritysetup", "integritysetup", "fsck", "growfs", "makefs", "remount-fs", "hibernate-resume")]
    + [d + n for d in _SBIN for n in ("mkswap", "swapon", "mke2fs")]
    + ["/usr/lib/systemd/system-generators/zram-generator", "/lib/systemd/system-generators/zram-generator"])
# de un paquete, pero dan una consola de root o ponen encima de /usr y /etc lo que hay en otra carpeta: nunca se explican solas
OPENS = re.compile(r"^(?:debug-shell|emergency|rescue|breakpoint-\S+|systemd-(?:sysext|confext)\S*|"
                   r"dracut-(?:emergency|shutdown-onfailure))\.service$")
# la regla de udev de lvm2 lanza una unidad por grupo de volúmenes, que systemd olvida en cuanto acaba
LVM_UNIT = re.compile(r"^lvm-activate-(\S+)\.service$")
LVM_RULES = ("/usr/lib/udev/rules.d", "/lib/udev/rules.d")
LVM_OVER = ("/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d")
LVM_SEEN = ("/run/lvm/vgs_online", "/dev")
TRANSIENT = "/run/systemd/transient/"
HELPERS = ("/sbin", "/sbin/fs.d", "/sbin/fs")
RETRY_WAITS = (0.2, 0.5, 1.0)    # el gate aún no ha arrancado: poca espera
ROUNDS = 8                       # preguntas a la base de paquetes por vuelta: cada una lleva todo lo que falta
PROGRAMS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/run", "/proc", "/sys", "/dev",
            "/var/lib/arx")


class _Seen:
    """Lo que ya se sabe de los ficheros de una pasada: de qué paquete es cada uno y si es el que instaló."""

    def __init__(self):
        self.owner: dict = {}      # ruta real → su paquete, o None
        self.good: dict = {}       # ruta → True, False, o None (no se ha podido comprobar)
        self.want: set = set()     # de las que falta preguntar el paquete
        self.unsure = False        # la unidad que se mira ha dado con algo sin comprobar

    def ask(self) -> bool:
        """Pregunta junto lo que falta. ¿Contestó la base de paquetes?"""
        from arx.modules import pkgdb
        want, self.want = sorted(self.want), set()
        try:
            self.owner.update(pkgdb.owners(want, once=True))
        except (pkgdb.NoAnswer, OSError) as e:
            vitals.swallowed("earlyunits.ask", e)
            return False
        return True

    def again(self) -> None:
        self.good = {p: ok for p, ok in self.good.items() if ok is not None}


def look(units) -> tuple[set, set]:
    """(las de `units` que se explican solas, las que no se han podido comprobar)."""
    left, proven, seen = sorted(set(units)), set(), _Seen()
    for wait in (*RETRY_WAITS, None):
        if not left:
            break
        more, left = _look(left, seen)
        proven |= more
        if left and wait is not None:
            time.sleep(wait)
            seen.again()
    return proven, set(left)


def _look(units: list, seen: _Seen) -> tuple[set, list]:
    from arx import sdbus
    # la de la raíz de verdad: el initrd monta en /sysroot lo mismo que después está en su sitio
    asked = {u: _after_initrd(u) for u in units}
    shown = sdbus.show_many(sorted({*units, *asked.values()}), PROPS)
    if not isinstance(shown, dict):
        return set(), units
    out: set = set()
    for _round in range(ROUNDS):
        unsure = []
        for unit in units:
            seen.unsure = False
            try:
                got = shown.get(unit) or {}
                if not got.get("FragmentPath") and asked[unit] != unit:
                    got = shown.get(asked[unit]) or {}
                if _explained(unit, got, seen):
                    out.add(unit)
                elif seen.unsure:
                    unsure.append(unit)
            except Exception as e:  # noqa: BLE001 - lo que no se puede mirar no se da por bueno
                vitals.swallowed("earlyunits._look", e)
        units = unsure
        if not units or not seen.want or not seen.ask():
            break
    return out, units


def _after_initrd(unit: str) -> str:
    if unit == "sysroot.mount":
        return "-.mount"
    return unit[len("sysroot-"):] if unit.startswith("sysroot-") and unit.endswith(".mount") else unit


def _explained(unit: str, got: dict, seen: _Seen) -> bool:
    if OPENS.match(unit):
        return False
    kind = unit.rsplit(".", 1)[-1]
    frag, drops = got.get("FragmentPath") or "", (got.get("DropInPaths") or "").split()
    if kind not in ("service", "socket", "mount", "swap"):
        return False
    if not all(_plain(d, seen) for d in drops):
        return False
    if not frag:
        return kind in ("service", "socket") and not drops and (_of_dracut(unit, seen) or _of_lvm(unit, None, seen))
    if _arx_own(unit, frag) or _packaged(frag, seen):
        return True
    text = _read(frag)
    if text is None:
        return False
    if kind in ("mount", "swap"):
        return not _changes(text) and (kind == "swap" or _mount(got, text, seen))
    if frag == TRANSIENT + unit:
        return not drops and _of_lvm(unit, text, seen)
    return kind == "service" and frag.startswith(GENERATED) and _generated(text, seen)


def _changes(text: str) -> bool:
    return bool(AROUND.search(text) or EXEC.search(text))


def _plain(path: str, seen: _Seen) -> bool:
    """Un drop-in que no cambia qué se ejecuta, o el de un paquete, o el que escribió un generador con programas de systemd."""
    text = _read(path)
    if text is None:
        return False
    return not _changes(text) or _packaged(path, seen) or (path.startswith(GENERATED) and _generated(text, seen))


def _generated(text: str, seen: _Seen) -> bool:
    if AROUND.search(OWN_CREDENTIALS.sub("", text)) or "\\\n" in text:
        return False
    for line in EXEC.findall(text):
        words = line.strip().lstrip("@-:+!|").split()
        if words and (words[0] not in RUNS or not _packaged(words[0], seen)):
            return False
    return True


def _mount(got: dict, text: str, seen: _Seen) -> bool:
    where = got.get("Where") or ""
    if not where.startswith("/"):
        return False
    for w in {os.path.normpath(where), os.path.realpath(where)}:
        if any(w == p or w.startswith(p + "/") for p in PROGRAMS):
            return False
    kinds = {k.strip() for k in (got.get("Type") or "", *re.findall(r"^\s*Type\s*=(.*)$", text, re.M))}
    kinds = {t for k in kinds for t in k.split(",")} - {"", "auto", "none"}
    if any("/" in k for k in kinds):
        return False
    if kinds:
        names = {f"mount.{n}" for k in kinds for n in (k, k.split(".", 1)[0])}
        helpers = [os.path.join(d, n) for d in HELPERS for n in names]
    else:                                      # sin saber de qué tipo fue, cualquiera
        helpers = [p for d in HELPERS for p in glob.glob(glob.escape(d) + "/mount.*")]
    return _all_packaged([p for p in helpers if os.path.lexists(p)], seen)


def _of_dracut(unit: str, seen: _Seen) -> bool:
    """Una del initrd, que ya no está cargada: la que dracut mete en él, de su paquete."""
    if "/" in unit:
        return False
    names = {unit}
    if "@" in unit:
        names.add(unit.split("@", 1)[0] + "@." + unit.rsplit(".", 1)[-1])
    return any([_packaged(p, seen) for n in sorted(names)
                for p in glob.glob(f"/usr/lib/dracut/modules.d/*/{glob.escape(n)}")])


def _of_lvm(unit: str, text: str | None, seen: _Seen) -> bool:
    """La que lanza lvm2 al completarse un grupo de volúmenes: el grupo está, y la regla y lvm son los de su paquete. Si
    sigue cargada (`text`: falló o no ha acabado), solo ejecuta eso."""
    m = LVM_UNIT.match(unit)
    if not m:
        return False
    group = re.sub(r"\\x([0-9a-f]{2})", lambda h: chr(int(h[1], 16)), m[1])
    if group in (".", "..") or not re.fullmatch(r"[A-Za-z0-9+_.-]+", group):
        return False
    if not any(os.path.lexists(os.path.join(d, group)) for d in LVM_SEEN):
        return False
    lvm = [p for p in (d + "lvm" for d in _SBIN) if os.path.lexists(p)]
    if not lvm or not _all_packaged(lvm, seen):
        return False
    if text is not None:
        runs = [line.replace('"', "").split() for line in EXEC.findall(text)]
        if AROUND.search(text) or "\\\n" in text or \
                any(r and (r[0] not in lvm or r[1:2] != ["vgchange"] or r[-1] != group) for r in runs):
            return False
    return any(_lvm_rule(p, seen) for d in LVM_RULES for p in glob.glob(d + "/*lvm*.rules"))


def _lvm_rule(path: str, seen: _Seen) -> bool:
    """La regla del paquete que lanza esas unidades; una copia del administrador en su lugar, si las lanza igual."""
    def runs(p):
        return [line.strip() for line in (_read(p) or "").split("\n") if "lvm-activate-" in line and line.strip()[:1] != "#"]
    want = runs(path)
    if not want or not _packaged(path, seen):
        return False
    over = [p for p in (os.path.join(d, os.path.basename(path)) for d in LVM_OVER) if os.path.lexists(p)]
    return all(runs(p) == want for p in over)


def _arx_own(unit: str, frag: str) -> bool:
    """Una de Arx, tal como la escribió (con su huella guardada)."""
    if not unit.startswith("arx") or frag != f"/etc/systemd/system/{unit}":
        return False
    from arx.modules import service
    want = service.sealed_units().get(frag)
    return bool(want) and want == service._sha(frag)


def _read(path: str, limit: int = UNIT_MAX) -> str | None:
    data = _bytes(path, limit)
    return None if data is None else data.decode("utf-8", "replace").replace("\r", "\n").replace("\0", "\n")


def _bytes(path: str, limit: int) -> bytes | None:
    """Un fichero normal, sin esperar a nadie (una tubería o un dispositivo en su sitio no lo son)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        parts, left = [], limit + 1
        while left > 0 and (part := os.read(fd, min(left, 1 << 20))):
            parts.append(part)
            left -= len(part)
        return b"".join(parts) if left > 0 else None
    except OSError:
        return None
    finally:
        os.close(fd)


def _all_packaged(paths: list, seen: _Seen) -> bool:
    """Todos: se miran sin parar en el primero que falte, para preguntarlos juntos."""
    return all([_packaged(p, seen) for p in paths])


def _packaged(path: str, seen: _Seen) -> bool | None:
    """¿Es de un paquete y es el que instaló? Solo un sí probado; None si no se ha podido comprobar."""
    if path not in seen.good:
        real = os.path.realpath(path)
        if real not in seen.owner:
            seen.want.add(real)
            seen.unsure = True
            return None
        seen.good[path] = _as_installed(real, seen.owner[real])
    if seen.good[path] is None:
        seen.unsure = True
    return seen.good[path]


def _as_installed(real: str, pkg: str | None) -> bool | None:
    from arx.modules import pkgdb, pkgseal, provenance
    if not pkg:
        return False
    try:
        if pkgdb.backend() == "rpm":
            from arx.modules import rpmtrust
            return rpmtrust.intact(real, pkg, provenance._variants)
        want = provenance.expected_digests(real, pkg)
        if not want and pkgseal.judge()[1] == "tampered":     # with that seal no package can be judged: not known yet
            return None
    except (pkgdb.NoAnswer, OSError) as e:
        vitals.swallowed("earlyunits._as_installed", e)
        return None
    data = _bytes(real, PROGRAM_MAX) if want else None
    return data is not None and any(hashlib.new(algo, data, usedforsecurity=False).hexdigest() == digest for algo, digest in want)
