"""0.1.3 · lo que el núcleo da al leer los ficheros de los que depende quién entra y qué ejecuta root, frente al disco.

Lo que lee un proceso sale de la caché de páginas. privcontent comprueba ahí los programas que dan poderes cada vez que
se ejecutan; aquí, lo que se lee o se carga sin ejecutarse:

  · las cuentas y los permisos (passwd, shadow, group, sudoers, PAM, sshd, cron, el cargador, las llaves de quien
    administra): enteros en cada barrido, y también después de cada programa que da poderes;
  · las bibliotecas (las de los procesos de root, las de los programas que dan poderes, el cargador, PAM y NSS), y lo que
    systemd, cron y los paquetes ejecutan como root: por turnos, todas en ROUND_S; las del programa que se acaba de
    ejecutar, en cuanto termina la comprobación del propio programa;
  · los programas que tienen en marcha root y sus servicios, que son lo que más ocupa, y los guiones de los paquetes,
    que son cientos y solo corren al instalar: en PROGRAMS_S.

La firma del `stat` dice de qué versión es lo comprobado; nunca ahorra la lectura. Lo que sí ahorra: de un fichero ya
comprobado solo se leen los trozos que están en la caché (los demás vendrán del disco).

El juicio es el de privcontent: «ok», «memory» (la caché no da lo que hay en el disco), «package» (no es lo que instaló su
paquete), «disk» (lo mismo, pero ya se dijo), «wait» (se está cambiando) y «unread»; y «silent»: caché y disco dicen lo
mismo, distinto de lo comprobado, y el sistema de ficheros no apuntó ningún cambio. Una escritura normal cambia el ctime,
y leer con O_DIRECT lleva antes al disco lo que esté pendiente: nunca es «memory».

Todo corre en el hilo de privcontent, detrás de lo suyo: un disco lento no para al guardián.
"""
from __future__ import annotations

import base64
import difflib
import errno
import glob
import hashlib
import mmap
import os
import re
import stat
import struct
import sys
import threading
import time

from arx.i18n import tr
from arx.modules import privcontent as pc, statsig, vitals
from arx.textio import textlines

ROUND_S = 290.0            # lo más que pasa una biblioteca sin leerse
PROGRAMS_S = 1200.0        # y un programa de un servicio (dockerd solo, 65 MB)
LIST_S = 240.0             # cada cuánto se mira qué tienen cargado los procesos de root: lo nuevo se lee en el acto
UNITS_S = 1800.0           # y qué ejecutan systemd, cron y los paquetes
BLOCK = 64 << 10
FIRST_BYTES = 8 << 20      # lo mínimo por barrido, para que la primera vuelta (que resume entero cada fichero) no se alargue
GAP_S = 30.0               # lo que puede tardar el barrido siguiente
FILE_COST = 64 << 10       # lo que cuesta abrir uno, en bytes leídos
SWEEP_BYTES = 128 << 20    # y nunca más de esto en un barrido
ACCOUNT_MAX = 4 << 20
ACCOUNTS_MAX = 2048
FILES_MAX = 16384
AGAIN_S = 2.0              # tras un programa que da poderes: las cuentas, como mucho cada tanto…
LIBS_AGAIN_S = 10.0        # …y sus bibliotecas; lo que no toca aún se hace al cumplirse, no se salta
LINES_MAX = 20
SINCE_MAX = 8

ACCOUNT_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudo.conf",
                 "/etc/doas.conf", "/etc/pam.conf", "/etc/nsswitch.conf", "/etc/ld.so.preload", "/etc/ld.so.cache",
                 "/etc/ld.so.conf", "/etc/login.defs", "/etc/securetty", "/etc/ssh/sshd_config", "/etc/crontab",
                 "/etc/anacrontab")
ACCOUNT_DIRS = ("/etc/sudoers.d", "/etc/pam.d", "/usr/lib/pam.d", "/etc/ld.so.conf.d", "/etc/ssh/sshd_config.d",
                "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
                "/var/spool/cron", "/var/spool/cron/crontabs")
# lo demás que root ejecuta o que decide qué ejecuta (los grupos de integrity), por turnos
RUN_GROUPS = ("systemd", "rc_local", "rc_local_rhel", "shell_init", "shell_init_rhel", "motd", "udev", "kmod_conf",
              "apt_conf", "dnf_conf", "dnf_plugins", "audit_conf", "logrotate", "net_hooks", "initramfs")
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
             "/lib/systemd/system")
PKG_HOOKS = "/var/lib/dpkg/info"
HOOK_ENDS = (".preinst", ".postinst", ".prerm", ".postrm", ".config")
LIB_GLOBS = ("/lib/ld-*.so*", "/lib64/ld-*.so*", "/lib/*/ld-*.so*", "/usr/libexec/sudo/*.so", "/usr/lib/sudo/*.so")
LD_CACHE = "/etc/ld.so.cache"

ACCOUNT, LIBRARY, RUN = "account", "library", "run"
# donde solo root pone directorios: se abre sin mirar antes si hay un FUSE de un usuario en el camino
ROOTS_OWN = ("/etc/", "/usr/", "/lib", "/bin/", "/sbin/", "/run/systemd/", "/var/lib/dpkg/", "/var/spool/cron/")

_lock = threading.RLock()
_known: dict[str, dict] = {}       # quién es (ruta, o el objeto cargado) → lo comprobado de su versión
_by_id: dict[tuple, dict] = {}     # (dev, ino) → lo mismo, para quien pregunta con un `stat`
_files: dict[str, dict] = {}       # lo que va por turnos: {path, kind, via: (pid, rango) | None, pids, at, size, round}
_loaded: dict[int, tuple] = {}     # proceso de root → (cuándo nació y cuánto ocupa, lo que tiene cargado)
_twins: dict[tuple, float] = {}    # el mismo fichero visto desde varios contenedores se lee una vez por vuelta
_programs: dict[str, tuple] = {}   # programa → (su versión, la de ld.so.cache, sus bibliotecas)
_ran: dict[str, set] = {}          # programas ejecutados con las bibliotecas por mirar → sus procesos
_told: dict[str, tuple] = {}       # ruta → el contenido que ya se avisó
_libs_at: dict[str, float] = {}
_when: dict = {}
_admins: set[int] = {0}
_state: dict = {}


def _zero() -> None:
    _when.update(sweep=None, turn=None, listed=None, units=None, accounts_at=None, accounts=False, sig=None)
    _state.clear()
    _state.update(sweeps=0, bytes=0, last_bytes=0, checks=0, ok=0, memory=0, package=0, disk=0, wait=0, unread=0,
                  silent=0, cleaned=0, account_paths=[], units=[], late=0, last_ms=None)


_zero()


# ── leer ─────────────────────────────────────────────────────────────────────
def _count(n: int) -> None:
    _state["bytes"] += n
    _state["last_bytes"] += n


def from_cache(fd: int, limit: int) -> bytes | None:
    """El fichero entero como lo da el núcleo a cualquiera; None si no se puede leer o pasa del tope."""
    parts, off = [], 0
    try:
        while True:
            data = os.pread(fd, pc.CHUNK, off)
            if not data:
                break
            parts.append(data)
            off += len(data)
            if off > limit:
                return None
    except OSError:
        return None
    _count(off)
    return b"".join(parts)


def from_disk(fd: int, size: int) -> bytes | None:
    """El fichero entero, del disco (O_DIRECT); None donde el sistema de ficheros no lo garantiza."""
    parts: list[bytes] = []
    return b"".join(parts) if pc.disk_read(fd, size, lambda b: parts.append(bytes(b))) else None


def _fast(data) -> int | bytes:
    """El resumen de un trozo ya comprobado, para compararlo consigo mismo: con una clave que solo tiene este proceso."""
    return hash(data) if _KEYED else hashlib.blake2b(data, digest_size=16).digest()


_KEYED = sys.hash_info.algorithm.startswith("siphash") and bool(sys.flags.hash_randomization)
_buffer = mmap.mmap(-1, BLOCK)   # del hilo: leer siempre en el mismo sitio cuesta un tercio que pedir memoria cada vez


def _block(fd: int, i: int) -> memoryview:
    """El trozo `i` como lo da la caché; vale hasta el siguiente."""
    n = os.preadv(fd, [_buffer], i * BLOCK)
    _count(n)
    return memoryview(_buffer)[:n].toreadonly()


def _in_cache(fd: int, size: int) -> list[bool] | None:
    """Qué trozos tienen alguna página en la caché; None si no se puede saber, o si es uno solo y leerlo cuesta menos."""
    if size <= BLOCK:
        return None
    pages, per = pc.resident(fd, size), BLOCK // mmap.PAGESIZE
    if pages is None:
        return None
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)   # que leer un trozo no traiga los de al lado
    except (AttributeError, OSError):
        pass
    return [1 in pages[at:at + per] for at in range(0, len(pages), per)]


def _same_blocks(fd: int, size: int, blocks: list) -> bool | None:
    """¿Es lo que hay ahora en la caché lo comprobado? Solo los trozos con alguna página en ella. None: no se pudo leer."""
    there = _in_cache(fd, size)
    try:
        for i, want in enumerate(blocks):
            if (there is None or there[i]) and _fast(_block(fd, i)) != want:
                return False
    except OSError:
        return None
    return True


def _put_back(fd: int, there: list[bool] | None) -> None:
    """Fuera de la caché los trozos que ha traído la primera lectura: no se quita sitio a lo que usa el servidor, ni hay
    que leerlos en cada vuelta."""
    i = 0
    while there and i < len(there):
        j = i
        while j < len(there) and not there[j]:
            j += 1
        if j > i:
            try:
                os.posix_fadvise(fd, i * BLOCK, (j - i) * BLOCK, os.POSIX_FADV_DONTNEED)
            except (AttributeError, OSError):
                return
        i = j + 1


def _open(item: dict) -> int | None:
    from arx.modules import fusefence
    path = item["path"]
    if item.get("via"):
        pid, rng = item["via"]
        return fusefence.safe_open(f"/proc/{pid}/map_files/{rng}")
    if path.startswith(ROOTS_OWN):
        try:
            return os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except OSError as e:
            if e.errno != errno.ELOOP:
                return None
    return fusefence.safe_open(path)   # un enlace, o el directorio de una cuenta: sin esperar al demonio de un FUSE suyo


def _regular(path: str) -> tuple[str, os.stat_result] | None:
    """(la ruta sin enlaces, su stat) si es un fichero normal; con el mismo cuidado que `_open`."""
    from arx.modules import fusefence
    try:
        st = os.lstat(path) if path.startswith(ROOTS_OWN) else None
    except (OSError, ValueError):
        return None
    if st is None or stat.S_ISLNK(st.st_mode):
        st = fusefence.safe_stat(path)
    return (os.path.realpath(path), st) if st is not None and stat.S_ISREG(st.st_mode) else None


# ── el juicio ────────────────────────────────────────────────────────────────
def _look(fd: int, small: bool) -> tuple[dict | None, bytes | None, list | None]:
    """(resúmenes, contenido si es de los que se enseñan, resumen de cada trozo si no) de lo que da la caché, en una
    sola lectura."""
    if small:
        data = from_cache(fd, ACCOUNT_MAX)
        return (None, None, None) if data is None else ({"sha256": hashlib.sha256(data).hexdigest()}, data, None)
    sha, md5, blocks = hashlib.sha256(), hashlib.new("md5", usedforsecurity=False), []
    size = os.fstat(fd).st_size
    if size > pc.MAX_BYTES:
        return None, None, None
    there = _in_cache(fd, size)
    try:
        for i in range((size + BLOCK - 1) // BLOCK):
            data = _block(fd, i)
            sha.update(data)
            md5.update(data)
            blocks.append(_fast(data))
    except OSError:
        return None, None, None
    _put_back(fd, there)
    return {"sha256": sha.hexdigest(), "md5": md5.hexdigest()}, None, blocks


def _keep(key: str, st: os.stat_result, stamp: str | None, sha: str, how: str, blocks: list | None) -> None:
    now = time.time()
    # escrito hace un instante: quien lo tuviera abierto en memoria (mmap) puede cambiarlo aún con la misma fecha
    rec = {"stamp": stamp, "sha256": sha, "how": how, "good_at": now, "blocks": blocks,
           "fresh": now - st.st_ctime < pc.CHANGED_S, "id": (st.st_dev, st.st_ino)}
    if how == "package":
        from arx.modules import pkgdb
        rec["gen"] = pkgdb.generation()
    with _lock:
        old = _known.get(key)
        if old is not None and _by_id.get(old["id"]) is old:
            del _by_id[old["id"]]
        _known[key] = _by_id[rec["id"]] = rec


def _still(rec: dict, st: os.stat_result) -> None:
    """Se acaba de leer y es lo comprobado."""
    rec["good_at"] = time.time()
    rec["fresh"] = rec["fresh"] and rec["good_at"] - st.st_ctime < pc.CHANGED_S


def judge(fd: int, key: str, path: str, kind: str) -> dict:
    """{verdict, path, sha256, package, want, clean, lines} de lo que da ahora la caché de ese fichero abierto."""
    st = os.fstat(fd)
    stamp, known, small = statsig.stamp(st), _known.get(key), kind == ACCOUNT
    same = known is not None and stamp is not None and known["stamp"] == stamp
    out = {"path": path, "kind": kind, "since": known["good_at"] if known else None}
    _state["checks"] += 1
    if same and known["blocks"] is not None:
        fine = _same_blocks(fd, st.st_size, known["blocks"])
        if fine is not False:
            if fine:
                _still(known, st)
            return {**out, "verdict": "ok" if fine else "unread"}
    if not st.st_size:
        if not same:
            _keep(key, st, stamp, hashlib.sha256(b"").hexdigest(), "disk", None)
        return {**out, "verdict": "ok"}
    got, data, blocks = _look(fd, small)
    if got is None:
        return {**out, "verdict": "unread"}
    sha = got["sha256"]
    out["sha256"] = sha
    if known is not None and known["sha256"] == sha:   # lo comprobado, con la misma versión o con otra fecha
        if same and (small or known["blocks"] is not None):
            _still(known, st)
        else:
            _keep(key, st, stamp, sha, known["how"], blocks)
        return {**out, "verdict": "ok"}
    pkg, want = pc._reference(path, st) if kind == LIBRARY else (None, None)
    out["package"] = pkg
    if want and any(got.get(algo) == value for algo, value in want):
        _keep(key, st, stamp, sha, "package", blocks)
        return {**out, "verdict": "ok"}
    disk_data = from_disk(fd, st.st_size) if small else None
    disk = (hashlib.sha256(disk_data).hexdigest() if disk_data is not None else None) if small \
        else pc.disk_digest(fd, st.st_size)
    if disk is not None and disk != sha:
        # dos lecturas de instantes distintos: solo cuenta si nadie lo está escribiendo
        again = _look(fd, small)[0]
        if stamp is None or again is None or again["sha256"] != sha or not pc._unchanged(fd, st):
            return {**out, "verdict": "wait"}
        pc.evict(fd, st.st_size)
        now = _look(fd, small)[0]
        return {**out, "verdict": "memory", "want": disk, "clean": bool(now) and now["sha256"] == disk,
                "lines": changes(path, disk_data, data)}
    if disk is None:   # sin O_DIRECT: fuera de la caché y otra lectura, que si no quedó nada en ella es la del disco
        gone = pc.evict(fd, st.st_size)
        again, there, _b = _look(fd, small)
        if again is None or not pc._unchanged(fd, st):
            return {**out, "verdict": "wait"}
        if again["sha256"] != sha:
            if stamp is None:
                return {**out, "verdict": "wait"}
            return {**out, "verdict": "memory", "want": again["sha256"], "clean": True,
                    "lines": changes(path, there, data)}
        if gone:
            disk = sha
    if same and not known["fresh"]:
        if disk is None:   # no hay con qué comparar, o no sale de la caché: otro contenido y ningún cambio apuntado
            return {**out, "verdict": "memory", "want": known["sha256"], "clean": False}
        _keep(key, st, stamp, sha, "disk", blocks)
        return {**out, "verdict": "silent", "want": known["sha256"]}
    if want and pc._changing(st):
        return {**out, "verdict": "wait"}
    _keep(key, st, stamp, sha, "disk" if disk is not None else "seen", blocks)
    if not want:
        return {**out, "verdict": "ok"}
    # la primera vez que se mira ya era así: eso lo dicen memint (de lo cargado) y la revisión de cada hora
    return {**out, "verdict": "package" if known is not None else "disk"}


def packaged(st: os.stat_result) -> bool:
    """¿Se comprobó ya que esa versión de ese fichero es la de su paquete? Para memint: no lo lee otra vez."""
    with _lock:
        rec = _by_id.get((st.st_dev, st.st_ino))
    if rec is None or rec["how"] != "package" or rec["stamp"] is None or rec["stamp"] != statsig.stamp(st):
        return False
    from arx.modules import pkgdb
    return rec["gen"] is not None and rec["gen"] == pkgdb.generation()


# ── qué cambia ───────────────────────────────────────────────────────────────
def _rows(data: bytes) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in textlines(data.decode("utf-8", "replace")):
        if line.strip() and not line.startswith("#"):
            out.setdefault(line.partition(":")[0], line.split(":"))
    return out


_FIELDS = {"passwd": {2: "uid", 3: "gid", 5: "home", 6: "shell"}, "group": {2: "gid", 3: "members"},
           "gshadow": {2: "administrators", 3: "members"}, "shadow": {}}


def _account_changes(name: str, disk: bytes, seen: bytes) -> list[str]:
    old, new, out = _rows(disk), _rows(seen), []
    for who in dict.fromkeys((*old, *new)):
        a, b = old.get(who), new.get(who)
        if a == b:
            continue
        if a is None or b is None:
            ident = f" ({_FIELDS[name][2]} {(a or b)[2]})" if name in ("passwd", "group") and len(a or b) > 2 else ""
            out.append((tr("{name} added", name=who) if a is None else tr("{name} removed", name=who)) + ident)
            continue
        size = max(len(a), len(b))
        a, b = a + [""] * (size - len(a)), b + [""] * (size - len(b))
        for i in range(1, size):
            if a[i] == b[i]:
                continue
            field = _FIELDS[name].get(i)
            if i == 1:   # nunca el valor: es (o puede ser) el resumen de una contraseña
                out.append(tr("{name}: no password needed", name=who) if not b[i]
                           else tr("{name}: another password", name=who))
            elif field:
                out.append(f"{who}: {field} {a[i] or '-'} → {b[i] or '-'}")
            elif name == "shadow":
                out.append(tr("{name}: other password dates", name=who))
            else:
                out.append(tr("{name}: other details", name=who))
    return list(dict.fromkeys(out))


_KEY_RE = re.compile(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]{16,})\s*(.*)$")


def _key_line(line: str) -> str:
    m = _KEY_RE.search(line)
    if not m:
        return line
    try:
        print_ = base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2))).digest()).decode().rstrip("=")
    except ValueError:
        return line
    return " ".join(x for x in (line[:m.start(1)].strip(), m.group(1), f"SHA256:{print_}", m.group(3)) if x)


def changes(path: str, disk: bytes | None, seen: bytes | None) -> list[str]:
    """Qué dice la caché que no dice el disco: de las cuentas, qué campo; de lo demás, las líneas, sin secretos."""
    if disk is None or seen is None:
        return []
    from arx import redact
    name = os.path.basename(path)
    if name in _FIELDS:
        out = _account_changes(name, disk, seen)
    elif path == LD_CACHE:
        a, b = ld_cache(disk), ld_cache(seen)
        out = [f"{n}: {', '.join(a.get(n) or ['-'])} → {', '.join(b.get(n) or ['-'])}"
               for n in dict.fromkeys((*a, *b)) if a.get(n) != b.get(n)]
    else:
        old, new = (textlines(x.decode("utf-8", "replace")) for x in (disk, seen))
        if name.startswith("authorized_keys"):
            old, new = [_key_line(x) for x in old], [_key_line(x) for x in new]
        out = [x for x in difflib.unified_diff(old, new, lineterm="", n=0) if not x.startswith(("---", "+++", "@@"))]
    out = ["".join(c if c.isprintable() else "?" for c in redact.scrub(x))[:200] for x in out]
    return out if len(out) <= LINES_MAX else [*out[:LINES_MAX], tr("… ({n} more lines)", n=len(out) - LINES_MAX)]


def _since(at: float | None) -> list[str]:
    """Quién entró o se hizo root desde la última vez que el fichero estaba bien."""
    from arx.modules import privwatch, users
    at = at if at is not None else time.time() - 86400
    out: list[tuple[float, str]] = []
    for source in (lambda: users.journal_logins(1), users.wtmp_logins):
        try:
            found = source() or {}
        except Exception as _err:  # noqa: BLE001 - sin esa fuente, la otra
            vitals.swallowed("keptcontent._since", _err)
            continue
        for user, rows in found.items():
            for r in rows:
                if r["t"] >= at - 1:
                    out.append((r["t"], tr("{user} logged in from {origin}", user=user, origin=r["origin"])))
        if out:
            break
    with privwatch._lock:
        why = list(privwatch._why.values())
    for r in why:
        if r.get("at", 0) >= at - 1 and r.get("uid"):
            out.append((r["at"], tr("{user} became root with {exe}", user=r.get("user") or r["uid"],
                                    exe=r.get("exe") or "?")))
    out.sort()
    told = [f"{time.strftime('%H:%M:%S', time.localtime(t))} {what}" for t, what in out]
    return list(dict.fromkeys(told))[-SINCE_MAX:]


def finding(got: dict) -> dict:
    path, verdict, kind = got["path"], got["verdict"], got["kind"]
    if verdict == "package":
        return pc.finding(got)
    target = {"path": path, "package": got.get("package"), "sha256": got.get("sha256"), "how": verdict,
              "expected": got.get("want")}
    if verdict == "silent":
        detail = tr("{path} changed on the disk and the file system recorded no change", path=path)
    else:
        detail = tr("what the kernel gives to whoever reads {path} is not what is on the disk, and the file system "
                    "recorded no change", path=path)
        target["cleaned"] = bool(got.get("clean"))
    if got.get("lines"):
        detail += tr(" · what changes: {lines}", lines=" | ".join(got["lines"]))
        target["lines"] = got["lines"]
    if verdict == "memory":
        if got.get("clean"):
            detail += tr(" · Arx dropped it from memory and the kernel reads the one on the disk again")
        else:
            held = ", ".join(map(str, got.get("held") or [])) or "?"
            detail += tr(" · it is still in memory because a process has it loaded (pid {pids})", pids=held)
    if kind == ACCOUNT:
        who = got.get("who") or []
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(got["since"])) if got.get("since") else None
        target["since"], target["who"] = when, who
        if who:
            detail += tr(" · since it was last right ({when}): {who}", when=when or "?", who="; ".join(who))
        elif when:
            detail += tr(" · nobody logged in or became root since it was last right ({when})", when=when)
        why = tr("this file decides who gets in or who is root, and nobody changes it that way for a good reason. The "
                 "sessions opened meanwhile may not be who they say: end the ones you do not know, update the kernel "
                 "and reboot, and review what they did")
    elif kind == LIBRARY:
        why = tr("root's programs run the code of this file, and nobody changes it that way for a good reason: only a "
                 "kernel bug allows it. Update the kernel, reboot so that no process keeps it loaded, and check the "
                 "file with your package manager")
    else:
        why = tr("root runs this file or what it says, and nobody changes it that way for a good reason: only a kernel "
                 "bug allows it. Update the kernel and reboot, and check what ran as root meanwhile")
    return {"kind": "system_binary_modified", "sev": "crit", "detail": detail, "why": why, "target": target,
            "fp_key": f"system_binary_modified|{path}|memory"}


def _check(key: str, item: dict) -> dict | None:
    """Comprueba uno; None si ya no está."""
    fd = _open(item)
    if fd is None:
        return None
    path, kind = item["path"], item["kind"]
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if item.get("via"):   # de otra raíz: el mismo, desde cada contenedor
            twin, now = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns), time.monotonic()
            if now - _twins.get(twin, -ROUND_S) < ROUND_S / 2:
                return {"path": path, "kind": kind, "verdict": "ok"}
            _twins[twin] = now
        elif kind != ACCOUNT and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
            return {"path": path, "kind": kind, "verdict": "ok"}   # lo lee privcontent, en cada ejecución
        got = judge(fd, key, path, kind)
    finally:
        os.close(fd)
    verdict = got["verdict"]
    _state[verdict] += 1
    if verdict not in ("memory", "silent", "package"):
        if verdict == "ok":
            _told.pop(key, None)
        return got
    if _told.get(key) == (verdict, got.get("sha256")) and not got.get("clean"):
        return got   # ya se dijo de ese mismo contenido
    _told[key] = (verdict, got.get("sha256"))
    _state["cleaned"] += bool(got.get("clean"))
    if verdict == "memory" and not got.get("clean"):
        got["held"] = sorted(item.get("pids") or ())[:5]
    if kind == ACCOUNT:
        got["who"] = _since(got["since"])
    from arx.modules import privwatch
    privwatch._push(finding(got))
    return got


# ── qué se mira ──────────────────────────────────────────────────────────────
def _mtime(path: str) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _list_dir(d: str) -> list[str]:
    try:
        return sorted(e.path for e in os.scandir(d) if not e.name.startswith(".") and not e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def account_paths() -> list[str]:
    """Los ficheros de cuentas y permisos de ahora. Los que no existen también van: que aparezcan es otra versión."""
    from arx.modules import integrity, users
    out = [*ACCOUNT_FILES]
    for d in ACCOUNT_DIRS:
        out += _list_dir(d)
    out += users.sudoers_files() or []
    out += integrity._sshd_conf_files()
    pats = " ".join(v for k, v in integrity._directives(integrity.SSHD_CONFIG) if k == "authorizedkeysfile")
    homes = [{"name": p.pw_name, "uid": p.pw_uid, "home": p.pw_dir} for p in integrity.local_accounts()
             if p.pw_uid in _admins and p.pw_dir not in ("", "/", "/nonexistent")]
    for acc in homes:
        out += users.key_files(acc, {"authorizedkeysfile": pats} if pats else None)
    return list(dict.fromkeys(out))[:ACCOUNTS_MAX]


def _account_sig() -> tuple:
    return (*(_mtime(p) for p in (*ACCOUNT_DIRS, "/etc/passwd", "/etc/sudoers", "/etc/ssh/sshd_config")),
            tuple(sorted(_admins)))


def check_accounts() -> None:
    sig = _account_sig()
    if sig != _when["sig"] or not _state["account_paths"]:
        _state["account_paths"], _when["sig"] = account_paths(), sig
    for path in _state["account_paths"]:
        try:
            got = _check(path, {"path": path, "kind": ACCOUNT})
            if got is None:
                _known.pop(path, None)
            elif got["verdict"] == "wait":   # se estaba escribiendo: otra vez en cuanto se asiente
                _when["accounts"] = True
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            vitals.swallowed("keptcontent.check_accounts", _err)


def ld_cache(data: bytes) -> dict[str, list[str]]:
    """{nombre: [rutas]} de un ld.so.cache (el formato de glibc 2.2 en adelante, solo o detrás del antiguo)."""
    magic, out = b"glibc-ld.so.cache1.1", {}
    at = data.find(magic)
    if at < 0 or len(data) < at + 48:
        return out
    count = struct.unpack_from("=I", data, at + 20)[0]
    for i in range(min(count, (len(data) - at - 48) // 24)):
        _flags, k, v = struct.unpack_from("=III", data, at + 48 + 24 * i)
        name, path = (data[at + o:data.find(b"\0", at + o)].decode("utf-8", "replace") for o in (k, v))
        if path not in out.setdefault(name, []):
            out[name].append(path)
    return out


def elf_needs(read) -> tuple[str | None, list[str], list[str]]:
    """(cargador, bibliotecas que pide, directorios donde las busca) de un ELF. ValueError si no lo es."""
    head = read(0, 64)
    if len(head) < 52 or head[:4] != b"\x7fELF" or head[5] != 1:
        raise ValueError("not a little-endian ELF")
    wide = head[4] == 2
    phoff, = struct.unpack_from("<Q", head, 32) if wide else struct.unpack_from("<I", head, 28)
    phsize, phnum = struct.unpack_from("<HH", head, 54 if wide else 42)
    if phsize != (56 if wide else 32) or phnum > 128:
        raise ValueError("unsupported ELF")
    loads, dyn, interp = [], [], None
    for i in range(phnum):
        raw = read(phoff + i * phsize, phsize)
        if len(raw) < phsize:
            raise ValueError("truncated ELF")
        if wide:
            kind, _fl, off, va, _pa, fsz = struct.unpack_from("<IIQQQQ", raw)
        else:
            kind, off, va, _pa, fsz = struct.unpack_from("<IIIII", raw)
        if kind == 1:
            loads.append((va, off, fsz))
        elif kind == 2:
            table = read(off, min(fsz, 1 << 16))
            unit = 16 if wide else 8
            dyn = list(struct.iter_unpack("<qQ" if wide else "<iI", table[:len(table) - len(table) % unit]))
        elif kind == 3:
            interp = read(off, min(fsz, 4096)).split(b"\0")[0].decode("utf-8", "replace")
    strtab = next((v for t, v in dyn if t == 5), None)
    base = next((strtab - va + off for va, off, fsz in loads if strtab is not None and va <= strtab < va + fsz), None)
    if base is None:
        return interp, [], []

    def text(v: int) -> str:
        return read(base + v, 4096).split(b"\0")[0].decode("utf-8", "replace")
    needed, dirs = [], []
    for tag, value in dyn:
        if tag == 0:
            break
        if tag == 1:
            needed.append(text(value))
        elif tag in (15, 29):   # RPATH, RUNPATH
            dirs += [d for d in text(value).split(":") if d]
    return interp, needed, dirs


def _cache_now() -> tuple[str | None, dict[str, list[str]]]:
    try:
        with open(LD_CACHE, "rb") as f:
            stamp = statsig.stamp(os.fstat(f.fileno()))
            if stamp is not None and _state.get("ld_stamp") == stamp:
                return stamp, _state["ld"]
            table = ld_cache(f.read(ACCOUNT_MAX * 4))
    except (OSError, struct.error):
        return None, {}
    _state["ld_stamp"], _state["ld"] = stamp, table
    return stamp, table


def needs(path: str) -> list[str]:
    """Las bibliotecas que carga ese programa al arrancar (y las de ellas), y su cargador."""
    ld_stamp, table = _cache_now()
    st = pc._stat_at(path)
    if st is None:
        return []
    mark = (statsig.stamp(st), ld_stamp)
    hit = _programs.get(path)
    if hit is not None and None not in mark and hit[0] == mark:
        return hit[1]
    found, todo = {}, [path]
    while todo and len(found) < 512:
        cur = todo.pop()
        fd = _open({"path": cur})
        if fd is None:
            continue
        try:
            interp, names, dirs = elf_needs(lambda at, n: os.pread(fd, n, at))
        except (ValueError, struct.error, OSError, OverflowError):
            continue
        finally:
            os.close(fd)
        here = os.path.dirname(cur)
        for name in ([interp] if interp else []) + names:
            tries = [name] if name.startswith("/") else \
                [os.path.join(d.replace("${ORIGIN}", here).replace("$ORIGIN", here), name) for d in dirs] + \
                table.get(name, [])
            for lib in tries:
                there = _regular(lib)
                if there is not None and there[0] not in found:
                    found[there[0]] = True
                    todo.append(there[0])
    _programs[path] = (mark, list(found))
    while len(_programs) > 1024:
        _programs.pop(next(iter(_programs)))
    return list(found)


def loaded(pid: int) -> dict[str, dict]:
    """Lo que ese proceso tiene cargado como código, de sus ficheros: {quién es: {path, kind, via, pids, round}}."""
    from arx.modules import fusefence, memint, proctable
    out: dict[str, dict] = {}
    try:
        maps = memint.mappings(pid)
        root = fusefence.proc_stat(f"/proc/{pid}/root")
        host = os.stat("/")
    except (OSError, ValueError):
        return out
    exe = proctable.exe_link(pid)
    other = (root.st_dev, root.st_ino) != (host.st_dev, host.st_ino)
    for m in maps:
        if m.key is None or "x" not in m.perms or not m.path.startswith("/"):
            continue
        gone = m.path.endswith(" (deleted)")
        path, turn = m.path.removesuffix(" (deleted)"), PROGRAMS_S if m.path == exe else ROUND_S
        if other or gone:
            key = f"{m.key[0]}:{m.key[1]}|{path}"
            out.setdefault(key, {"path": path, "kind": LIBRARY, "via": (pid, f"{m.lo:x}-{m.hi:x}"), "pids": {pid},
                                 "round": turn})
        else:
            out.setdefault(path, {"path": path, "kind": LIBRARY, "via": None, "pids": {pid}, "round": turn})
    return out


_EXEC_RE = re.compile(r"^\s*Exec\w+\s*=\s*[-@:+!|]*(\S.*)$")
_WORD_RE = re.compile(r"(?:^|[\s\"'=;&|(])(/[\w./+@-]+)")


def _words(path: str, unit: bool) -> list[str]:
    fd = _open({"path": path})
    if fd is None:
        return []
    try:
        with os.fdopen(fd, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return []
    out = []
    for line in textlines(text):
        if unit:
            m = _EXEC_RE.match(line)
            line = m.group(1) if m else ""
        elif line.lstrip().startswith("#"):
            continue
        out += _WORD_RE.findall(line)
    return out


def run_paths() -> list[str]:
    """Lo que systemd, cron y los paquetes ejecutan como root, y los ficheros que lo dicen."""
    from arx.modules import integrity
    groups = integrity.groups()
    units = [p for d in UNIT_DIRS for p in _list_dir(d) if p.endswith(".service")]
    said = [p for g in RUN_GROUPS for p in groups.get(g) or ()]
    hooks = [p for p in _list_dir(PKG_HOOKS) if p.endswith(HOOK_ENDS)]
    programs = [w for p in dict.fromkeys(os.path.realpath(u) for u in (*units, *(groups.get("systemd") or ())))
                for w in _words(p, True)]
    crons = [p for d in ACCOUNT_DIRS if "cron" in d for p in _list_dir(d)] + ["/etc/crontab", "/etc/anacrontab"]
    programs += [w for p in crons for w in _words(p, False)]
    out: dict[str, None] = {}
    said_there = {*units, *said}
    for p in dict.fromkeys((*units, *said, *programs)):
        there = _regular(p)
        if there is None:
            continue
        real, st = there
        if real.startswith(("/proc/", "/sys/", "/dev/", "/run/user/")):
            continue
        # de lo que nombra una orden, lo que se ejecuta: no los registros ni los datos que se le pasan
        if p in said_there or st.st_mode & 0o111 or _starts(real, b"#!"):
            out[real] = None
    return [*out, *hooks]


def _starts(path: str, magic: bytes) -> bool:
    fd = _open({"path": path})
    if fd is None:
        return False
    try:
        return os.pread(fd, len(magic), 0) == magic
    except OSError:
        return False
    finally:
        os.close(fd)


def refresh(now: float) -> None:
    """La lista de lo que va por turnos."""
    from arx.modules import fusefence, integrity, kcover, proctable
    want: dict[str, dict] = {}

    again = _when["units"] is None or now - _when["units"] >= UNITS_S
    first = not _files
    alive = set(proctable.pids())
    for pid in [p for p in _loaded if again or p not in alive]:
        del _loaded[pid]
    for pid in sorted(alive):
        try:
            if os.stat(f"/proc/{pid}").st_uid != 0:
                continue
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
                fields = f.read().rpartition(")")[2].split()
            size = fields[19], fields[20]   # cuándo nació y su memoria virtual: cargar algo la cambia
        except (OSError, IndexError):
            continue
        if size[1] == "0":   # un hilo del núcleo
            continue
        if _loaded.get(pid, (None,))[0] != size:
            _loaded[pid] = size, loaded(pid)
        for key, item in _loaded[pid][1].items():
            have = want.get(key)
            if have is None:
                want[key] = {**item, "pids": {pid}}
            else:
                have["pids"].add(pid)
                have["round"] = min(have["round"], item["round"])
    if again:
        _when["units"] = now
        paths = run_paths()
        programs = [p for p in paths if not p.startswith(PKG_HOOKS) and _starts(p, b"\x7fELF")]
        elfs = set(programs)
        _state["units"] = [(p, LIBRARY if p in elfs else RUN, PROGRAMS_S if p in elfs or p.startswith(PKG_HOOKS) else ROUND_S)
                           for p in paths]
        privileged = [p for p in kcover.privileged_paths(_state.get("sets") or {}) if p.startswith("/")]
        _, table = _cache_now()
        nss = [p for name, ps in table.items() if name.startswith("libnss_") for p in ps]
        fixed = [*integrity._pam_modules(), *nss, *(p for g in LIB_GLOBS for p in glob.glob(g))]
        libs = {os.path.realpath(p) for p in fixed}
        for p in (*programs, *privileged, *sorted(libs)):
            libs.update(needs(p))
        _state["units"] += [(p, LIBRARY, ROUND_S) for p in sorted(libs)]
    for path, kind, turn in _state["units"]:
        have = want.setdefault(path, {"path": path, "kind": kind, "via": None, "pids": set(), "round": turn})
        have["round"] = min(have["round"], turn)
    accounts = set(_state["account_paths"])
    with _lock:
        for key in list(_files):
            if key not in want:
                _files.pop(key)
                _told.pop(key, None)
                if key not in accounts:
                    rec = _known.pop(key, None)
                    if rec is not None and _by_id.get(rec["id"]) is rec:
                        del _by_id[rec["id"]]
        for key, item in want.items():
            if key in accounts or (key not in _files and len(_files) >= FILES_MAX):
                continue
            old = _files.get(key)
            if old is None:
                try:
                    size = fusefence.proc_stat(f"/proc/{item['via'][0]}/map_files/{item['via'][1]}").st_size \
                        if item["via"] else os.stat(key).st_size if key.startswith(ROOTS_OWN) else \
                        fusefence.proc_stat(key).st_size
                except OSError:
                    continue
            # lo que aparece después se lee en el acto; lo del principio se reparte en su vuelta
            born = old["born"] if old else now if first else now - item["round"]
            _files[key] = {**item, "at": old["at"] if old else None, "born": born, "size": old["size"] if old else size}
    for twin in [t for t, at in _twins.items() if now - at > ROUND_S * 2]:
        del _twins[twin]


# ── los turnos ───────────────────────────────────────────────────────────────
def _batch(now: float, gap: float) -> list[str]:
    """Los que tocan en este barrido, por orden de vencimiento y cada turno por su cuenta. Lo que muchos vencen a la vez
    (los leyó una racha de programas) se adelanta: de cada tramo de la cola, la parte que cabe en el tiempo que le queda.
    Y como el próximo barrido puede tardar GAP_S aunque este haya venido seguido, lo que vencería antes se lee ya."""
    ahead, turns, out, all_used = max(gap, GAP_S), {}, [], 0
    with _lock:
        for key, f in _files.items():
            turns.setdefault(f["round"], []).append(((f["born"] if f["at"] is None else f["at"]) + f["round"], key))
        for _round, order in sorted(turns.items()):   # primero lo que menos puede esperar
            order.sort()
            need, total = 0.0, 0
            for due, key in order:
                total += _files[key]["size"] + FILE_COST
                left = due - now - ahead
                need = max(need, total if left <= 0 else total * gap / (left + gap))
            used = 0
            for _due, key in order:
                f = _files[key]
                cost = f["size"] + FILE_COST
                # uno grande entra si la mayor parte cabe; si no, espera a que le toque más (al vencer, `need` lo cubre)
                if all_used >= SWEEP_BYTES or (used + cost / 2 > need and (f["at"] is not None or all_used >= FIRST_BYTES)):
                    break
                out.append(key)
                used += cost
                all_used += cost
    return out


def _owners(items: list[dict]) -> None:
    """De qué paquete es cada uno de los que no se conocen, en una sola pregunta."""
    from arx.modules import pkgdb
    paths = [i["path"] for i in items if i["kind"] == LIBRARY and not i["via"] and i["path"] not in _known]
    if paths:
        try:
            pkgdb.owners(paths)
        except Exception as _err:  # noqa: BLE001 - sin respuesta ahora, cada uno preguntará por el suyo
            vitals.swallowed("keptcontent._owners", _err)


def _turn(keys: list[str], busy) -> list[str]:
    """Comprueba esos; devuelve los que quedan si hay algo más urgente (`busy`)."""
    _owners([_files[k] for k in keys if k in _files])
    for i, key in enumerate(keys):
        if busy():
            return keys[i:]
        item = _files.get(key)
        if item is None:
            continue
        try:
            got = _check(key, item)
            if got is None and item["via"]:
                _files.pop(key, None)   # el proceso ya no está; si otro lo tiene cargado, vuelve con la lista
                _loaded.pop(item["via"][0], None)
                continue
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            vitals.swallowed("keptcontent._turn", _err)
        rec = _known.get(key)
        item["at"] = time.monotonic()
        if rec is not None and rec["blocks"] is not None:
            item["size"] = len(rec["blocks"]) * BLOCK
    return []


def _ran_libs(now: float, busy) -> None:
    """Las bibliotecas de los programas que dan poderes que se acaban de ejecutar."""
    with _lock:
        programs = {p: set(pids) for p, pids in _ran.items()}
        _ran.clear()
    for i, (program, pids) in enumerate(programs.items()):
        items = {p: {"path": p, "kind": LIBRARY, "via": None, "pids": set()} for p in needs(program)}
        for pid in pids:
            for key, item in loaded(pid).items():
                items.setdefault(key, item)["pids"].add(pid)
        items.pop(program, None)
        for key, item in items.items():
            if busy():
                with _lock:
                    _when["libs"] = None
                    for p in list(programs)[i:]:
                        _ran.setdefault(p, set()).update(programs[p])
                return
            last = _libs_at.get(key)
            if last is not None and now - last < LIBS_AGAIN_S:
                continue
            _libs_at[key] = now
            try:
                _check(key, item)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("keptcontent._ran_libs", _err)
            if key in _files:
                _files[key]["at"] = now
    for key in [k for k, at in _libs_at.items() if now - at > LIBS_AGAIN_S * 6]:
        del _libs_at[key]


def ran(path: str, runs: list[dict]) -> None:
    """De privcontent: se ejecutó ese programa, que da poderes, y ya se comprobó."""
    with _lock:
        _when["accounts"] = True
        if len(_ran) < 256:
            pids = _ran.setdefault(path, set())
            if len(pids) < 16:
                pids.update(r["pid"] for r in runs[-4:])


def _accounts_due() -> float | None:
    if not _when["accounts"]:
        return None
    return 0.0 if _when["accounts_at"] is None else _when["accounts_at"] + AGAIN_S


def _libs_due() -> float | None:
    if not _ran:
        return None
    return 0.0 if _when.get("libs") is None else _when["libs"] + LIBS_AGAIN_S


def next_due() -> float | None:
    """Cuándo hay algo que hacer (reloj monótono); None si nada."""
    with _lock:
        if _when["sweep"] is not None or _when.get("left"):
            return 0.0
        return min((t for t in (_accounts_due(), _libs_due()) if t is not None), default=None)


def work(busy=lambda: False) -> None:
    """En el hilo de privcontent, con su cola vacía: lo que toque ahora."""
    try:
        _work(busy)
    except Exception as _err:  # noqa: BLE001 - lo de privcontent no se para por esto
        vitals.swallowed("keptcontent.work", _err)
        with _lock:
            _when["left"] = []
            _ran.clear()


def _work(busy) -> None:
    now = time.monotonic()
    with _lock:
        swept, _when["sweep"] = _when["sweep"], None
        due = _accounts_due()
        accounts = swept is not None or (due is not None and due <= now)
        if accounts:
            _when["accounts"], _when["accounts_at"] = False, now
        due = _libs_due()
        libs = due is not None and due <= now
        if libs:
            _when["libs"] = now
    if swept is not None:
        _state["sweeps"] += 1
        _state["last_bytes"] = 0
        _state["cpu0"] = time.thread_time()
    if accounts:
        check_accounts()
    if libs:
        _ran_libs(now, busy)
    left = _when.get("left") or []
    if swept is not None:
        if _when["listed"] is None or now - _when["listed"] >= LIST_S:
            _when["listed"] = now
            refresh(now)
        gap = 0.0 if _when["turn"] is None else now - _when["turn"]   # el primero empieza la vuelta: lo mínimo
        _when["turn"] = now
        left = list(dict.fromkeys((*left, *_batch(now, gap))))
    _when["left"] = _turn(left, busy) if left else []
    if swept is not None:
        _state["last_ms"] = round((time.thread_time() - _state["cpu0"]) * 1e3, 3)
        _state["cpu_ms"] = round(_state.get("cpu_ms", 0) + _state["last_ms"], 3)


def sweep(sets: dict | None = None, now: float | None = None, admins=None) -> list[dict]:
    """Desde el barrido del guardián: encarga la vuelta de este barrido. Los hallazgos llegan por privwatch."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return []
    if admins is None:
        from arx.modules import kcover
        admins = kcover._state.get("admins")
    with _lock:
        if admins:
            _admins.clear()
            _admins.update({0, *admins})
        _state["sets"] = sets or {}
        if _when["sweep"] is not None:
            _state["late"] += 1   # el anterior aún no ha empezado
        _when["sweep"] = time.monotonic() if now is None else now
    pc.wake()
    return []


def status() -> dict:
    with _lock:
        now = time.monotonic()
        ages = [f["at"] for f in _files.values()]

        def oldest(slow: bool) -> float:
            return round(max((now - f["at"] for f in _files.values() if f["at"] is not None
                              and (f["round"] > ROUND_S) is slow), default=0.0), 1)
        return {**{k: _state.get(k) for k in ("sweeps", "bytes", "last_bytes", "checks", "ok", "memory", "package", "disk",
                                              "wait", "unread", "silent", "cleaned", "late", "last_ms", "cpu_ms")},
                "accounts": len(_state["account_paths"]), "files": len(_files),
                "size": sum(f["size"] for f in _files.values()), "unseen": sum(a is None for a in ages),
                "oldest_s": oldest(False), "oldest_program_s": oldest(True)}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _lock:
        for kept in (_known, _by_id, _files, _loaded, _twins, _programs, _ran, _told, _libs_at, _when):
            kept.clear()
        _admins.clear()
        _admins.add(0)
        _zero()
