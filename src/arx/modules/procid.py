"""Arx · procid — quién es DE VERDAD un proceso que Arx nunca toca solo (revisión 0.1.2, 03-H1).

Hasta la 0.1.1.1 los demonios protegidos se reconocían por el nombre de su ejecutable (`sshd`, `auditd`, `python3`…), y
el nombre lo elige quien lo ejecuta: `cp cifrador /tmp/.x/sshd && /tmp/.x/sshd` no lo paraba el gate, `classify` lo
dejaba en Tier 0 («sshd nunca se congela») y `protected_reason` lo daba por «proceso crítico». Igual con un dropper
`/tmp/.x/bash`, que por «compartido» ni se copiaba como evidencia ni iba a la cuarentena.

Ahora el nombre solo dice QUÉ se protegería; que lo sea lo dice una identidad que un usuario sin root no puede fabricar:

  · el PID 1, siempre;
  · o un ejecutable que vive en un directorio del sistema (`/usr/sbin`, `/usr/lib`…), es de root y nadie más puede
    escribirlo, sin ningún tramo oculto, que no está borrado («(deleted)») y que es EL MISMO fichero que corre (mismo
    dispositivo e inodo que `/proc/<pid>/exe`: un contenedor que llama `/usr/sbin/sshd` a su binario no es el sshd del
    host), y además:
      - su paquete lo instaló y está intacto (`provenance`), o
      - no es de ningún paquete pero corre en la unidad del sistema que le corresponde (`system.slice/sshd.service`…);
    un fichero de paquete MODIFICADO nunca es protegido;
  · sin base de paquetes contra la que probarlo (o sin respuesta del gestor), basta lo anterior sin el paquete: no
    saberlo no puede dejar al administrador fuera de su servidor (como pide la doctrina), y lo que un
    usuario sin root controla (/tmp, /var/tmp, /dev/shm, $HOME, /run/user) ya no pasa nunca.

`shared_exe` usa la misma idea con menos exigencia: un programa «compartido» (una shell, un intérprete) solo lo es si
lo puso root donde solo root escribe. Lo que deja un usuario en su casa o en /tmp no se comparte con nadie.

Sin dependencias pesadas: el gate (otro proceso, con 100 ms por decisión) lo usa sin la prueba del paquete.
"""
from __future__ import annotations

import os
import re
import stat
from arx.textio import textlines

# Lo que se protegería por ser el servicio que mantiene el servidor accesible o a Arx con vista. OpenSSH ≥ 9.8 parte
# sshd en `sshd-session` (la sesión) y, desde la 10.0, `sshd-auth` (la autenticación): los tres son sshd.
DAEMON_NAMES = frozenset({"sshd", "sshd-session", "sshd-auth", "systemd", "init", "dbus-daemon", "dbus-broker",
                          "journald", "systemd-journald", "auditd", "falco", "osqueryd", "arx"})
# El intérprete de Arx y de media distribución (apt, unattended-upgrades, networkd-dispatcher): nunca se actúa sobre
# «todos los procesos de /usr/bin/python3.12». Solo para las acciones sobre un programa entero, no para una reverse
# shell (W3: al propio Arx se le reconoce por su pid y su cgroup, no por el intérprete).
INTERPRETER_RE = re.compile(r"^python3(?:\.\d{1,2})?$")
SYSTEM_DIRS = ("/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/",
               "/lib64/")
# Donde escribe un usuario sin root (o donde se monta lo de fuera): nada de aquí es protegido ni compartido
UNTRUSTED_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/", "/home/", "/root/", "/var/spool/",
                  "/var/mail/", "/mnt/", "/media/", "/proc/", "/memfd:")
TRUSTED_UIDS = frozenset({0})
PROC = "/proc"


def _clean(path: str) -> bool:
    """Absoluta, normalizada y sin ningún tramo oculto (`/usr/lib/.x/sshd` no es de nadie de fiar)."""
    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path or "\0" in path:
        return False
    return not any(part.startswith(".") for part in path.split("/") if part)


def trusted_file(path: str) -> os.stat_result | None:
    """El `lstat` del fichero si solo root pudo ponerlo ahí y nadie más puede reescribirlo; None si no. La ruta tiene
    que ser la real (sin enlaces): quien llama pasa la de `/proc/<pid>/exe` o la de `realpath`."""
    if not _clean(path) or path.endswith(" (deleted)") or path.startswith(UNTRUSTED_DIRS):
        return None
    from arx.modules import fusefence
    if fusefence.risky(path) is not None:
        return None   # 0.1.2 · límites (L4-7): ni el lstat, que en un FUSE de usuario ya es preguntarle (y esperar)
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in TRUSTED_UIDS or st.st_mode & 0o022:
        return None
    if st.st_dev in _fuse_devs():
        return None   # revisión (S, FUSE): un FUSE de un usuario (user_allow_other) puede declarar uid 0 (y por si
        #               apareció entre la tabla de fusefence y el lstat)
    # y el directorio que lo contiene, tampoco escribible por otros (un fichero de root en un directorio ajeno se cambia)
    try:
        dst = os.stat(os.path.dirname(path))
    except OSError:
        return None
    if dst.st_uid not in TRUSTED_UIDS or (dst.st_mode & 0o022 and not dst.st_mode & stat.S_ISVTX):
        return None
    return st


_fuse_cache: dict = {"at": None, "v": frozenset()}
FUSE_TTL_S = 30.0


def _fuse_devs() -> frozenset:
    """Los dispositivos (st_dev) de los montajes FUSE (fuse, fuseblk, fuse.*), de /proc/self/mountinfo."""
    import time
    now = time.monotonic()
    at = _fuse_cache["at"]
    if at is not None and 0 <= now - at < FUSE_TTL_S:
        return _fuse_cache["v"]
    devs = set()
    try:
        with open(f"{PROC}/self/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in textlines(f.read(1 << 20)):
                fields = line.split()
                try:
                    sep = fields.index("-")
                    major, minor = (int(x) for x in fields[2].split(":"))
                except (ValueError, IndexError):
                    continue
                if fields[sep + 1].startswith("fuse"):
                    devs.add(os.makedev(major, minor))
    except OSError:
        pass
    _fuse_cache.update(at=now, v=frozenset(devs))
    return _fuse_cache["v"]


def system_file(path: str) -> os.stat_result | None:
    """`trusted_file` y, además, en un directorio del sistema."""
    return trusted_file(path) if isinstance(path, str) and path.startswith(SYSTEM_DIRS) else None


def running_exe(pid) -> str | None:
    """La ruta real del ejecutable de un proceso tal como la da el kernel (con « (deleted)» si lo borraron)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    try:
        return os.readlink(f"{PROC}/{pid}/exe")
    except OSError:
        return None


def namespace_init(pid) -> bool:
    """¿Es el init de un espacio de pids hijo, el pid 1 de un contenedor visto desde fuera (`NSpid: 4321 1`)?"""
    st = _status(pid) if isinstance(pid, int) and not isinstance(pid, bool) and pid > 1 else None
    ns = (st or {}).get("nspid") or []
    return len(ns) > 1 and ns[-1] == 1


def same_mount_ns(pid) -> bool:
    """¿Ve el proceso los mismos ficheros que el pid 1 (el mismo espacio de montaje)? Verificación final E: el root de un
    contenedor sin userns con el sshd del host montado (el mismo inodo) tiene otro; si no se puede leer, no."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        return os.readlink(f"{PROC}/{pid}/ns/mnt") == os.readlink(f"{PROC}/1/ns/mnt")
    except OSError:
        return False


def started_at(pid) -> float | None:
    """Cuándo arrancó el proceso (segundos de época): el arranque del sistema (`btime` de /proc/stat) más su campo
    22 de /proc/<pid>/stat en tics de reloj. None si no se puede leer."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    try:
        with open(f"{PROC}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime "))
        with open(f"{PROC}/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            ticks = int(f.read().rsplit(")", 1)[1].split()[19])
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    return btime + ticks / max(1, hz or 100)


def births(path: str | None = None) -> int | None:
    """Los procesos e hilos que han nacido en este núcleo desde que arrancó (`processes` de /proc/stat): solo suma, y nadie lo
    escribe. Mientras sea el mismo número no ha nacido nadie. None si no se sabe."""
    try:
        with open(path or f"{PROC}/stat", "rb") as f:
            return next((int(ln.split()[1]) for ln in f if ln.startswith(b"processes ")), None)
    except (OSError, ValueError, IndexError):
        return None


def _same_inode(pid: int, st: os.stat_result) -> bool:
    """¿Lo que corre ese proceso es ESE fichero? `stat` de /proc/<pid>/exe sigue el enlace mágico al inodo real, que
    no depende del espacio de montajes del proceso (un contenedor) ni de lo que diga la ruta."""
    from arx.modules import fusefence
    run = fusefence.safe_stat(f"{PROC}/{pid}/exe")
    if run is None:
        return False   # L4-7: lo que corre desde un FUSE de usuario no se mira (ni se da por ese fichero)
    return (run.st_dev, run.st_ino) == (st.st_dev, st.st_ino)


def package_state(path: str) -> str | None:
    """«intact» (de un paquete, intacto), «foreign» (de ningún paquete), «modified» (cambiado desde que su paquete lo
    instaló) o None: no se puede probar (sin base de paquetes, sin respuesta del gestor, sin resumen guardado)."""
    try:
        from arx.modules import provenance, snapwrote
        if (seller := snapwrote.program(path, wait=False)) is None:
            return None
        if snapwrote.trusted(seller):
            return "intact"
        if not provenance.available():
            return None
        pkg = provenance.package_of(path)
    except Exception:  # noqa: BLE001 - pkgdb.NoAnswer y cualquier fallo del gestor: no se sabe
        return None
    if not pkg:
        return "foreign"
    try:
        ok = provenance.intact(path, pkg)
    except Exception:  # noqa: BLE001
        return None
    return None if ok is None else ("intact" if ok else "modified")


# La unidad del sistema en la que corre cada demonio protegido (O3: un sshd compilado en /usr/local/sbin, osqueryd en
# /opt/osquery/bin, corren en la suya; fuera de los directorios del sistema, solo eso los acredita)
_OWN_UNITS = {
    "sshd": r"(?:ssh|sshd)(?:@[^/]*)?", "sshd-session": r"(?:ssh|sshd)(?:@[^/]*)?", "sshd-auth": r"(?:ssh|sshd)(?:@[^/]*)?",
    "dbus-daemon": r"dbus(?:-broker)?", "dbus-broker": r"dbus(?:-broker)?",
    "journald": r"systemd-journald(?:@[^/]*)?", "systemd-journald": r"systemd-journald(?:@[^/]*)?",
    "auditd": r"auditd", "falco": r"falco(?:-[\w-]+)?", "osqueryd": r"osqueryd", "arx": r"arx(?:-[a-z]+)?",
}
# Las cuentas de sistema con las que corre un demonio que no es root (además de root)
DAEMON_ACCOUNTS = {"dbus-daemon": ("messagebus", "dbus"), "dbus-broker": ("messagebus", "dbus")}
SSHD_FAMILY = frozenset({"sshd", "sshd-session", "sshd-auth"})
SYS_UID_MAX = 999
MAX_CHAIN = 6
_KERNEL_MAPS = frozenset({"[vdso]", "[vsyscall]", "[vectors]", "[sigpage]", "[uprobes]"})
# Los demonios protegidos de verdad pero con su binario MODIFICADO dentro de su unidad (un sshd con parches HPN, un
# troyano): se protegen igual (nunca dejar fuera al operador) y se avisa alto. {ruta: {"name", "seen"}}
MODIFIED_SEEN: dict[str, dict] = {}


def _own_unit(pid, base: str) -> bool:
    """¿Corre ese proceso en la unidad del sistema que le corresponde a ese demonio?"""
    pattern = _OWN_UNITS.get(base)
    if not pattern or not isinstance(pid, int) or pid <= 1:
        return False
    try:
        from arx.modules import provenance
        unit = provenance.unit_of(pid)
    except Exception:  # noqa: BLE001
        return False
    return bool(unit and re.fullmatch(pattern + r"\.service", unit[1]))


def _status(pid: int) -> dict | None:
    """Uid (real, efectivo…), PPid y TracerPid de /proc/<pid>/status."""
    try:
        with open(f"{PROC}/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
            lines = textlines(f.read(16384))
    except OSError:
        return None
    out: dict = {}
    for line in lines:
        key, _, val = line.partition(":")
        if key == "Uid":
            out["uid"] = [int(x) for x in val.split()[:4] if x.isdigit()]
        elif key in ("PPid", "TracerPid") and val.strip().isdigit():
            out[key.lower()] = int(val.strip())
        elif key == "NSpid":
            out["nspid"] = [int(x) for x in val.split() if x.isdigit()]
    return out if len(out.get("uid") or []) >= 2 and "ppid" in out and "tracerpid" in out else None


def _replaced_ok(link: str, path: str, started: float | None, in_sysdir: bool = True) -> bool:
    """Revisión O1: un binario o una biblioteca «(deleted)» tras actualizar su paquete sin reiniciar el proceso. Vale si
    lo que corre (el inodo borrado, por `link`: /proc/<pid>/exe o /proc/<pid>/map_files/…) es de root y nadie más lo
    escribe, está en el mismo sistema de ficheros que el directorio de hoy de esa ruta (no un contenedor), la ruta existe
    hoy como fichero de fiar con el mismo nombre y el proceso arrancó antes que ese fichero nuevo."""
    new = system_file(path) if in_sysdir else trusted_file(path)
    return new is not None and _ours_then(link, path) and started is not None and started < new.st_ctime


def _removed_ok(link: str, path: str) -> bool:
    """Lo mismo, cuando en esa ruta ya no hay nada: su paquete se quitó con el proceso en marcha (lo dice exeid.replaced)."""
    from arx.modules import fusefence
    return _ours_then(link, path) and fusefence.safe_stat(path) is None and fusefence.last_why() == "missing"


def _ours_then(link: str, path: str) -> bool:
    """¿Es de root, sin que nadie más lo escriba, y del sistema de ficheros del directorio de esa ruta, lo que corre?"""
    from arx.modules import fusefence
    old = fusefence.safe_stat(link)
    if old is None or not stat.S_ISREG(old.st_mode) or old.st_uid not in TRUSTED_UIDS or old.st_mode & 0o022:
        return False
    try:
        return os.stat(os.path.dirname(path)).st_dev == old.st_dev
    except OSError:
        return False


def _user_place(path: str) -> bool:
    """¿Un fichero que puede haber puesto o cambiado un usuario sin privilegios? En sus sitios (/tmp, /home…), suyo o
    escribible por cualquiera (o su directorio), o en un FUSE."""
    if path.startswith(UNTRUSTED_DIRS) or any(part.startswith(".") for part in path.split("/") if part):
        return True
    try:
        st, dst = os.lstat(path), os.stat(os.path.dirname(path))
    except OSError:
        return False   # se juzga aparte (borrada tras una actualización)
    if st.st_uid not in TRUSTED_UIDS or st.st_mode & 0o002 or st.st_dev in _fuse_devs():
        return True
    return dst.st_uid not in TRUSTED_UIDS or bool(dst.st_mode & 0o002 and not dst.st_mode & stat.S_ISVTX)


def _maps_check(pid: int, started: float | None, strict: bool, ask: bool = False) -> tuple[bool, set[str]]:
    """(¿vale?, rarezas que se aceptan) de lo ejecutable del proceso.

    Estricto (una sesión de sshd con la cuenta de un usuario, revisión S2): todo fichero de fiar y nada anónimo.
    Tolerante (un demonio que corre como root o su cuenta de sistema, revisión S-N3/O-N1): un usuario sin root no puede
    meter código en él, y exigir lo estricto dejaba sin verificar a un sshd o un dbus legítimos con código anónimo
    (JIT, libffi), pila ejecutable (un módulo PAM o NSS de proveedor sin noexecstack: Ubuntu 22.04, RHEL 9, Debian 12)
    o un agente de ld.so.preload en un directorio escribible por su grupo, y con ellos todas las sesiones del admin. Se
    aceptan y se avisa; solo se rechaza lo que pudo poner un usuario sin privilegios y lo que viene de un memfd.

    En lo estricto, una biblioteca sustituida en marcha no vale si se sabe que no fue su paquete (exeid.replaced); con
    `ask` se pregunta, sin él vale lo ya preguntado."""
    from arx.modules import exeid
    try:
        with open(f"{PROC}/{pid}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except OSError:
        return False, set()
    notes: set[str] = set()
    judged: dict[str, bool] = {}
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) < 5 or "x" not in parts[1]:
            continue
        path = parts[5].strip() if len(parts) > 5 else ""
        if path in _KERNEL_MAPS:
            continue
        if path.startswith("/memfd:") or "memfd:" in path:
            # 0.1.2 · lim-kernel (L1-1): un memfd COMPARTIDO y ejecutable («r-xs») es el doble mapeo W^X de un JIT
            # (.NET 7+, libffi con SELinux) o el de UPX: legítimo y en un demonio de root no lo puede meter un usuario
            # sin privilegios. Un memfd PRIVADO y ejecutable («r-xp») es un programa cargado desde memoria (ld.so
            # /proc/self/fd/N), lo que kshield niega en el núcleo: inyectado, se mire como se mire.
            if not strict and len(parts[1]) > 3 and parts[1][3] == "s":
                notes.add("memfd_jit")
                continue
            return False, notes
        if not path.startswith("/"):
            if strict:
                return False, notes
            notes.add("anon_exec")   # JIT, trampolines, `[stack]` ejecutable
            continue
        if path not in judged:
            deleted = path.endswith(" (deleted)")
            real = path.removesuffix(" (deleted)")
            if deleted:
                lib = f"{PROC}/{pid}/map_files/{parts[0]}"
                ok = _replaced_ok(lib, real, started, in_sysdir=False)
                if ok and strict:
                    ok = exeid.replaced(lib, real, started, ask=ask) != exeid.OTHER
                judged[path] = ok or (not strict and not _user_place(real))
            elif strict:
                judged[path] = trusted_file(path) is not None
            else:
                judged[path] = not _user_place(path)
                if judged[path] and trusted_file(path) is None:
                    notes.add("group_writable")   # p. ej. un agente con su directorio escribible por su grupo
        if not judged[path]:
            return False, notes
    return True, notes


def _allowed_uids(base: str) -> set[int]:
    out = {0}
    import pwd
    for name in DAEMON_ACCOUNTS.get(base, ()):
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            continue
        if 0 < uid <= SYS_UID_MAX:
            out.add(uid)
    return out


def _tracer_uid(st: dict) -> int | None:
    tracer = st.get("tracerpid") or 0
    if not tracer:
        return None
    t = _status(tracer)
    return t["uid"][1] if t else -1


def trusted_tracer(st: dict) -> bool:
    """0.1.2 · lim-kernel (L1-10): ¿el depurador es de fiar? Root de verdad (uid real y efectivo 0) que no viene de una
    escalada sin razón (privwatch) y que no corre desde la sesión de quien no administra. Un `strace` del administrador
    sobre la sesión SSH de un usuario no se la quita mientras dura; el de un root que salió de un exploit, sí (podría
    meter código en ella y Arx la protegería)."""
    tracer = st.get("tracerpid") or 0
    if not tracer:
        return True
    t = _status(tracer)
    if t is None or t["uid"][0] != 0 or t["uid"][1] != 0:
        return False
    try:
        from arx.modules import privwatch
        if tracer in getattr(privwatch, "_marked", {}):
            return False
        cls = privwatch.session_class(tracer) if hasattr(privwatch, "session_class") else None
        if cls == "nonadmin":
            return False
    except Exception:  # noqa: BLE001 - sin privwatch (el gate): basta con que sea root de verdad
        pass
    return True


def _process_ok(pid: int, base: str, started: float | None, depth: int, path: str = "", ask: bool = False) -> bool:
    """Revisión S2 y S-N3/O-N1: el PROCESO, no solo su binario.

    · Con uid real y efectivo de root o de la cuenta de sistema del demonio (`systemd --user` no es systemd): vale,
      salvo un depurador que no sea root (un `strace` del admin, root, no le quita la protección: O-N7) o código que
      pudo poner un usuario sin privilegios; lo raro pero legítimo (código anónimo, pila ejecutable, una biblioteca de
      un directorio escribible por su grupo) se acepta y se avisa.
    · Una sesión de sshd con la cuenta de un usuario: solo como hijo DIRECTO del sshd de root verificado, sin depurador
      y con todo lo ejecutable de fiar (lo estricto)."""
    st = _status(pid)
    if st is None:
        return False
    allowed = _allowed_uids(base)
    if st["uid"][0] in allowed and st["uid"][1] in allowed:
        tracer = _tracer_uid(st)
        if tracer is not None and (tracer != 0 or not trusted_tracer(st)):
            return False
        ok, notes = _maps_check(pid, started, strict=False)
        if not ok:
            return False
        for what in sorted(notes | ({"root_tracer"} if tracer == 0 else set())):
            _note(path or base, base, what)
        return True
    # 0.1.2 · lim-kernel (L1-10): un depurador de fiar (el strace de root del administrador) no le quita la protección
    # a la sesión SSH de un usuario mientras dura; uno que no es root, o un root salido de una escalada, sí
    if base in SSHD_FAMILY and depth == 0 and st["ppid"] > 1 and trusted_tracer(st):
        parent = _status(st["ppid"])
        if parent is None or parent["uid"][0] != 0 or parent["uid"][1] != 0:
            return False
        ok, _notes = _maps_check(pid, started, strict=True, ask=ask)
        return ok and protected(None, st["ppid"], verify_package=False, _depth=depth + 1) in SSHD_FAMILY
    return False


def user_session(pid: int) -> bool:
    """Lo estricto de una sesión de sshd con la cuenta de un usuario, sea o no de un paquete su binario: sin depurador que no
    sea de fiar y con todo lo ejecutable de fiar."""
    st = _status(pid)
    return st is not None and trusted_tracer(st) and _maps_check(pid, started_at(pid), strict=True)[0]


def _note_modified(path: str, base: str) -> None:
    _note(path, base, "modified")


def _note(path: str, base: str, what: str) -> None:
    """Lo que se acepta en un demonio protegido pero hay que contarle a una persona: binario modificado (alto), código
    anónimo, una biblioteca de un directorio escribible por su grupo, un depurador de root (medio)."""
    import time
    key = path if what == "modified" else f"{path}|{what}"
    MODIFIED_SEEN[key] = {"name": base, "seen": time.time(), "what": what, "path": path}
    while len(MODIFIED_SEEN) > 64:
        MODIFIED_SEEN.pop(next(iter(MODIFIED_SEEN)))


def _judge_pid(pid: int, interpreters: bool, verify_package: bool, depth: int) -> str | None:
    real = running_exe(pid)
    if real is None:
        return None
    path = real.removesuffix(" (deleted)")
    base = os.path.basename(path)
    if not _name_matches(base, interpreters) or not _clean(path):
        return None
    if base == "systemd" or base == "init":
        return None   # el systemd de verdad es el PID 1 (ya contestado); `systemd --user` no lo es
    started = started_at(pid)
    own_unit = _own_unit(pid, base)
    if real.endswith(" (deleted)"):
        # O1: actualizado sin reiniciar. El binario de antes ya no está en la base, pero el gestor sabe si cambió su paquete
        from arx.modules import exeid
        link = f"{PROC}/{pid}/exe"
        if not _replaced_ok(link, path, started, in_sysdir=path.startswith(SYSTEM_DIRS) or not own_unit):
            return None
        by = exeid.replaced(link, path, started, ask=verify_package)
        if by == exeid.OTHER and own_unit:
            _note_modified(path, base)           # como uno cambiado a mano (abajo): protegido igual, y aviso alto
        elif by in (exeid.OTHER, exeid.FOREIGN) and not own_unit:
            return None
    else:
        st = trusted_file(path)
        if st is None or not (path.startswith(SYSTEM_DIRS) or own_unit) or not _same_inode(pid, st):
            return None   # O3: fuera de los directorios del sistema, solo en su propia unidad
        if verify_package:
            state = package_state(path)
            if state == "modified":
                if not own_unit:
                    return None   # un binario cambiado a mano, fuera de su unidad, no es el demonio que se protege
                _note_modified(path, base)   # en su unidad: protegido igual (nunca dejar fuera) y aviso alto
            elif state == "foreign" and not own_unit:
                return None   # de ningún paquete: solo si corre en la unidad del sistema que le toca
    if not _process_ok(pid, base, started, depth, path, ask=verify_package):
        return None
    return base


def _judge_path(path: str, interpreters: bool, verify_package: bool) -> str | None:
    if path.endswith(" (deleted)"):
        return None
    base = os.path.basename(path)
    if not _name_matches(base, interpreters) or system_file(path) is None:
        return None
    if verify_package and package_state(path) in ("modified", "foreign"):
        return None
    return base


def _name_matches(base: str, interpreters: bool) -> bool:
    return base in DAEMON_NAMES or (interpreters and bool(INTERPRETER_RE.match(base)))


def protected(exe: str | None = None, pid=None, interpreters: bool = False, verify_package: bool = True,
              _depth: int = 0) -> str | None:
    """El nombre del demonio protegido si este proceso (o este ejecutable, sin pid) lo es por una identidad
    verificable; None si no lo es, se llame como se llame.

    Con pid se juzga solo el PROCESO (S2, S-N1): su binario (de fiar, el mismo inodo, su paquete) y el propio proceso
    (_process_ok). Sin pid, la ruta (la usa protected_program, para las acciones sobre un programa entero, O4).

    `interpreters`: también python3/python3.X (acciones sobre un programa entero: suspender todos sus procesos,
    terminarlo). `verify_package`: con la prueba del paquete (el gate, con 100 ms por decisión, va sin ella)."""
    pid_ok = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
    if pid_ok and pid == 1:
        return os.path.basename(str(exe or "").removesuffix(" (deleted)")) or "init"
    if pid_ok:
        # revisión S-N1: con pid se juzga SOLO el proceso. Si ya no corre lo que se observó (cambió de programa, el pid
        # es de otro), no está protegido: la ruta se juzga solo para acciones sobre el programa entero
        # (response.protected_program)
        if isinstance(exe, str) and exe:
            running = running_exe(pid)
            asked = exe if exe.endswith(" (deleted)") else os.path.realpath(exe)
            if running is None or running.removesuffix(" (deleted)") != asked.removesuffix(" (deleted)"):
                return None
        return _judge_pid(pid, interpreters, verify_package, _depth)
    if not isinstance(exe, str) or not exe:
        return None
    return _judge_path(exe if exe.endswith(" (deleted)") else os.path.realpath(exe), interpreters, verify_package)


def shared(exe: str | None, names) -> bool:
    """¿Es un programa compartido (una shell, un intérprete, un demonio del sistema)? `names(base) -> bool` dice si el
    nombre lo es; además tiene que haberlo puesto root donde solo root escribe. Sin ruta absoluta no se puede probar:
    se trata como compartido (nunca se actúa sobre «todos los procesos» de algo que no se sabe qué es)."""
    exe = str(exe or "")
    base = os.path.basename(exe.removesuffix(" (deleted)"))
    if not names(base):
        return False
    if not exe.startswith("/"):
        return True
    if exe.endswith(" (deleted)"):
        return False
    return trusted_file(os.path.realpath(exe)) is not None
