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
    saberlo no puede dejar al administrador fuera de su servidor (falla abierto, como pide la doctrina), y lo que un
    usuario sin root controla (/tmp, /var/tmp, /dev/shm, $HOME, /run/user) ya no pasa nunca.

`shared_exe` usa la misma idea con menos exigencia: un programa «compartido» (una shell, un intérprete) solo lo es si
lo puso root donde solo root escribe. Lo que deja un usuario en su casa o en /tmp no se comparte con nadie.

Sin dependencias pesadas: el gate (otro proceso, con 100 ms por decisión) lo usa sin la prueba del paquete.
"""
from __future__ import annotations

import os
import re
import stat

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
# Unidades del sistema en las que corre de verdad un demonio protegido (para el que no es de ningún paquete)
_UNIT_RE = re.compile(r"^(?:ssh|sshd|dbus|dbus-broker|arx(?:-[a-z]+)?|polkit|auditd|falco|osqueryd|"
                      r"systemd-[\w-]+)\.service$")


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
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in TRUSTED_UIDS or st.st_mode & 0o022:
        return None
    # y el directorio que lo contiene, tampoco escribible por otros (un fichero de root en un directorio ajeno se cambia)
    try:
        dst = os.stat(os.path.dirname(path))
    except OSError:
        return None
    if dst.st_uid not in TRUSTED_UIDS or (dst.st_mode & 0o022 and not dst.st_mode & stat.S_ISVTX):
        return None
    return st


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


def started_at(pid) -> float | None:
    """Cuándo arrancó el proceso (segundos de época): el arranque del sistema (`btime` de /proc/stat) más su campo
    22 de /proc/<pid>/stat en tics de reloj. None si no se puede leer."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    try:
        with open(f"{PROC}/stat", encoding="ascii", errors="replace") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime "))
        with open(f"{PROC}/{pid}/stat", encoding="ascii", errors="replace") as f:
            ticks = int(f.read().rsplit(")", 1)[1].split()[19])
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    return btime + ticks / max(1, hz or 100)


def _same_inode(pid: int, st: os.stat_result) -> bool:
    """¿Lo que corre ese proceso es ESE fichero? `stat` de /proc/<pid>/exe sigue el enlace mágico al inodo real, que
    no depende del espacio de montajes del proceso (un contenedor) ni de lo que diga la ruta."""
    try:
        run = os.stat(f"{PROC}/{pid}/exe")
    except OSError:
        return False
    return (run.st_dev, run.st_ino) == (st.st_dev, st.st_ino)


def package_state(path: str) -> str | None:
    """«intact» (de un paquete, intacto), «foreign» (de ningún paquete), «modified» (cambiado desde que su paquete lo
    instaló) o None: no se puede probar (sin base de paquetes, sin respuesta del gestor, sin resumen guardado)."""
    try:
        from arx.modules import provenance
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


def _protected_unit(pid) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        from arx.modules import provenance
        unit = provenance.unit_of(pid)
    except Exception:  # noqa: BLE001
        return False
    return bool(unit and _UNIT_RE.match(unit[1]))


def _name_matches(base: str, interpreters: bool) -> bool:
    return base in DAEMON_NAMES or (interpreters and bool(INTERPRETER_RE.match(base)))


def protected(exe: str | None = None, pid=None, interpreters: bool = False, verify_package: bool = True) -> str | None:
    """El nombre del demonio protegido si este proceso (o este ejecutable, sin pid) lo es por una identidad
    verificable; None si no lo es, se llame como se llame.

    `interpreters`: también python3/python3.X (acciones sobre un programa entero: suspender todos sus procesos,
    terminarlo). `verify_package`: con la prueba del paquete (el gate, con 100 ms por decisión, va sin ella)."""
    pid_ok = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
    if pid_ok and pid == 1:
        return os.path.basename(str(exe or "").removesuffix(" (deleted)")) or "init"
    real = running_exe(pid) if pid_ok else None
    if real is None:
        if not isinstance(exe, str) or not exe:
            return None
        real = exe if exe.endswith(" (deleted)") else os.path.realpath(exe)
        pid_ok = False   # sin el ejecutable del proceso (murió, o no se puede leer): se juzga la ruta
    base = os.path.basename(real.removesuffix(" (deleted)"))
    if not _name_matches(base, interpreters):
        return None
    st = system_file(real)
    if st is None or (pid_ok and not _same_inode(pid, st)):
        return None
    if not verify_package:
        return base
    state = package_state(real)
    if state == "modified":
        return None   # un binario del sistema cambiado a mano no es el demonio que se protege
    if state == "foreign" and not (pid_ok and _protected_unit(pid)):
        return None   # de ningún paquete: solo si corre en la unidad del sistema que le toca
    return base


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
