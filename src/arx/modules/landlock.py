"""Arx · landlock — confinamiento aprendido para los servicios expuestos (0.1.2, revisión 0.1.2, 06-H10 c).

Landlock (Linux 5.13+) deja que un proceso SIN privilegios se ponga a sí mismo límites que el kernel aplica a él y a todo
lo que lance, para siempre: qué puede ejecutar y dónde puede escribir (ABI 1), mover y renombrar entre directorios
(ABI 2), truncar (ABI 3) y, desde Linux 6.7 (ABI 4), a qué puertos TCP puede conectar y en cuáles escuchar. Se apila
con AppArmor y SELinux y no necesita nada de ellos. Referencia: https://docs.kernel.org/userspace-api/landlock.html.

Arx ya sabe, de cada servicio que escucha en la red, lo que hace cuando nadie le ataca: qué programas lanza (perfil de
hijos), con qué puertos sale (perfil de red), en qué puertos escucha y dónde escribe (sus directorios declarados y lo
que tiene abierto para escribir). Con eso propone un ruleset y, si el dueño lo aprueba (`arx proposals apply
landlock:<unidad>`, con su cuenta), lo aplica un lanzador mínimo en un drop-in de `ExecStart=` (como `noexec.py`). Lo
que gana el servidor: un webshell o un RCE dentro de nginx/php-fpm ya no puede ejecutar `/bin/sh` ni un binario soltado
en /tmp, ni escribir fuera de los directorios de datos del servicio, ni abrir una reverse shell a un puerto que el
servicio nunca usó, ni escuchar en uno nuevo (bind shell).

Las lecturas se limitan a todo menos las casas de las personas que el servicio no usa (0.1.2); UDP (antes de la ABI 10)
y las direcciones IP los limita el perfil de salida de Arx para ese servicio (Landlock solo sabe de puertos). systemd
todavía no tiene una directiva para Landlock (`LandlockConfig=`, PR #39174, borrador sin fusionar a 2026-12): por eso el
lanzador.

El lanzador se escribe junto al drop-in (`/etc/systemd/system/<unidad>.d/arx-landlock.py`) y no depende de Arx: si Arx
se actualiza o se desinstala, el servicio sigue arrancando. Lleva la política dentro y hace solo esto: pregunta la ABI,
recorta lo que el kernel no conoce («best effort», como pide la documentación del kernel), crea el ruleset, añade las
reglas, pone `no_new_privs` si hace falta y `landlock_restrict_self`, y ejecuta el programa original. Si el kernel no
tiene Landlock (o está desactivado al arrancar), lo dice en el diario del servicio y arranca SIN confinar: el
servicio nunca se queda caído por esto (con aviso). Si aun así el servicio falla al arrancar tras
aplicarlo, Arx lo devuelve a como estaba y avisa (`sweep`).
"""
from __future__ import annotations

import ctypes
import errno
import os
import re
import struct
import subprocess
import sys
import time

from arx import runcmd
from arx.textio import kernel_set, textlines
from arx.statelock import serialized

DROPIN = "90-arx-landlock.conf"
LAUNCHER = "arx-landlock.py"
UNITS_DIR = "/etc/systemd/system"
_UNIT_RE = re.compile(r"^[A-Za-z0-9_.:\\-]{1,200}\.service$")     # sin plantillas (@): un drop-in por instancia
SKIP_UNITS = re.compile(r"^(ssh|sshd|arx|arx-.*|systemd-.*|dbus|cron|crond|atd|getty|serial-getty|docker|containerd|"
                        r"kubelet|crio|podman|libvirtd|snapd)\.service$")
# Revisión 0.1.2 (O6): un servidor de correo o una base de datos escriben donde su configuración diga (buzones,
# `secure_file_priv`, colas, tablespaces): lo que se ve en unos días no basta y romperlos cuesta datos. No se proponen.
NO_CONFINE = re.compile(r"^(?:postfix|master|exim4?|sendmail|opensmtpd|smtpd|dovecot|cyrus\S*|courier\S*|qmail\S*|"
                        r"zimbra\S*|mysqld?|mariadbd?|mariadb|postgres(?:ql)?\S*|postmaster|mongod|redis\S*|valkey\S*|"
                        r"memcached|elasticsearch|opensearch|cassandra|couchdb|clickhouse\S*|influxd|etcd)"
                        r"(?:@[^.]*)?(?:\.service)?$")
SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "busybox"})
INTERPRETERS = re.compile(r"^(?:python[0-9.]*|node|nodejs|ruby[0-9.]*|java|php[0-9.]*|php-fpm[0-9.]*|perl[0-9.]*|"
                          r"uwsgi|gunicorn|dotnet|beam\.smp|erl)$")
SYSTEM_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")

# ── el núcleo del lanzador ───────────────────────────────────────────────────
# Entre estas dos marcas, solo la biblioteca estándar y nada de Arx: es lo que se copia tal cual en el lanzador
# (`launcher_text`), que tiene que arrancar el servicio aunque Arx se actualice o se desinstale.
# >>> arx-landlock-core
SYS_CREATE, SYS_ADD, SYS_RESTRICT = 444, 445, 446      # iguales en x86_64 y aarch64 (asm-generic)
CREATE_VERSION = 1
RULE_PATH_BENEATH, RULE_NET_PORT = 1, 2
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_REMOVE_DIR, FS_REMOVE_FILE, FS_MAKE_CHAR, FS_MAKE_DIR = 1 << 4, 1 << 5, 1 << 6, 1 << 7
FS_MAKE_REG, FS_MAKE_SOCK, FS_MAKE_FIFO, FS_MAKE_BLOCK = 1 << 8, 1 << 9, 1 << 10, 1 << 11
FS_MAKE_SYM, FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 12, 1 << 13, 1 << 14, 1 << 15
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1
NET_BIND_UDP, NET_CONNECT_SEND_UDP = 1 << 2, 1 << 3     # ABI 10 (0.1.2 · lim-red, L2-4)
FILE_ONLY = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV   # lo que vale en una regla de fichero
PR_SET_NO_NEW_PRIVS = 38
O_PATH = getattr(os, "O_PATH", 0o10000000)
SYS_OPENAT2, RESOLVE_NO_SYMLINKS, AT_FDCWD = 437, 0x04, -100   # openat2 (5.6+), igual en x86_64 y aarch64


def ll_open(path, libc=None):
    """Un O_PATH de `path` SIN seguir ningún enlace (revisión 0.1.2, S6): Arx guardó la ruta ya resuelta, y si al
    arrancar algún componente es ahora un enlace (la cuenta del servicio cambió un directorio suyo por uno hacia /),
    no se concede nada sobre su destino: OSError. openat2 con RESOLVE_NO_SYMLINKS; sin él (antes de 5.6), componente a
    componente con O_NOFOLLOW."""
    if sys.platform.startswith("linux"):   # 437 es otra llamada en otros sistemas
        libc = libc or ll_libc()
        how = ctypes.create_string_buffer(struct.pack("=QQQ", O_PATH | os.O_CLOEXEC, 0, RESOLVE_NO_SYMLINKS), 24)
        fd = libc.syscall(ctypes.c_long(SYS_OPENAT2), ctypes.c_long(AT_FDCWD), ctypes.c_char_p(os.fsencode(path)), how,
                          ctypes.c_size_t(24))
        if fd >= 0:
            return int(fd)
        err = ctypes.get_errno()
        if err not in (errno.ENOSYS, errno.EPERM):   # EPERM: un seccomp que no conoce openat2
            raise OSError(err, os.strerror(err), path)
    if not path.startswith("/"):
        raise OSError(errno.EINVAL, "relative path", path)
    cur = os.open("/", O_PATH | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0))
    try:
        for part in [x for x in path.split("/") if x]:
            nxt = os.open(part, O_PATH | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0), dir_fd=cur)
            os.close(cur)
            cur = nxt
            if (os.fstat(cur).st_mode & 0o170000) == 0o120000:   # O_PATH|O_NOFOLLOW devuelve el propio enlace
                raise OSError(errno.ELOOP, "symlink in path", path)
        out, cur = cur, -1
        return out
    finally:
        if cur >= 0:
            os.close(cur)


def ll_fs_mask(abi):
    """Los derechos de ficheros que conoce cada ABI (1: los 13 básicos; 2: REFER; 3: TRUNCATE; 5: IOCTL_DEV)."""
    if abi < 1:
        return 0
    mask = (1 << 13) - 1
    if abi >= 2:
        mask |= FS_REFER
    if abi >= 3:
        mask |= FS_TRUNCATE
    if abi >= 5:
        mask |= FS_IOCTL_DEV
    return mask


def ll_libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def ll_abi(libc=None):
    """La ABI de Landlock de este kernel; 0 si no hay (ENOSYS: kernel sin Landlock; EOPNOTSUPP: desactivado al arrancar)."""
    if not sys.platform.startswith("linux"):
        return 0            # 444 es otra llamada en otros sistemas: ni se prueba
    libc = libc or ll_libc()
    r = libc.syscall(ctypes.c_long(SYS_CREATE), ctypes.c_void_p(None), ctypes.c_size_t(0),
                     ctypes.c_uint32(CREATE_VERSION))
    return int(r) if r > 0 else 0


def ll_plan(policy, abi):
    """(handled_fs, handled_net, tamaño del atributo, reglas [(tipo, ruta|puerto, derechos)]) que de verdad se pueden
    aplicar con esta ABI: lo que el kernel no conoce se recorta (si no, rechaza el ruleset entero)."""
    handled_fs = int(policy.get("handled_fs", 0)) & ll_fs_mask(abi)
    handled_net = (NET_BIND_TCP | NET_CONNECT_TCP) if abi >= 4 and policy.get("net") else 0
    # ABI 10: también UDP (bind y connect/send por puerto). El bind al puerto 0 es «cualquier efímero»: sin él, enviar
    # el primer datagrama (que autoasigna un puerto) se negaría
    udp = abi >= 10 and policy.get("net") and policy.get("udp_connect") is not None and not policy.get("_no_udp")
    if udp:
        handled_net |= NET_BIND_UDP | NET_CONNECT_SEND_UDP
    size = 8 if abi < 4 else 16
    rules = []
    for path, access in policy.get("paths") or []:
        allowed = int(access) & handled_fs
        if allowed:
            rules.append((RULE_PATH_BENEATH, path, allowed))
    if handled_net:
        for port in policy.get("bind") or []:
            rules.append((RULE_NET_PORT, int(port), NET_BIND_TCP))
        for port in policy.get("connect") or []:
            rules.append((RULE_NET_PORT, int(port), NET_CONNECT_TCP))
    if udp:
        for port in sorted({0, *[int(p) for p in policy.get("udp_bind") or []]}):
            rules.append((RULE_NET_PORT, port, NET_BIND_UDP))
        for port in policy.get("udp_connect") or []:
            rules.append((RULE_NET_PORT, int(port), NET_CONNECT_SEND_UDP))
    return handled_fs, handled_net, size, rules


def ll_restrict(policy, libc=None):
    """Confina a este proceso (y a lo que ejecute). (True, ABI) o (False, por qué)."""
    libc = libc or ll_libc()
    abi = ll_abi(libc)
    if abi < 1:
        return False, "landlock not available in this kernel (errno %d)" % ctypes.get_errno()
    handled_fs, handled_net, size, rules = ll_plan(policy, abi)
    if not handled_fs and not handled_net:
        return False, "nothing to restrict with ABI %d" % abi
    # 0.1.2 · lim-red (L2-4): el fichero de pid en un directorio que no se concede entero (/run): se crea vacío antes
    # de confinar y se concede SOLO ese fichero (una regla de Landlock se ata a un inodo que exista)
    for path in policy.get("touch") or []:
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
                             0o644))
        except OSError:
            pass
    attr = ctypes.create_string_buffer(struct.pack("=QQ", handled_fs, handled_net)[:size], size)
    rfd = libc.syscall(ctypes.c_long(SYS_CREATE), attr, ctypes.c_size_t(size), ctypes.c_uint32(0))
    if rfd < 0 and handled_net & (NET_BIND_UDP | NET_CONNECT_SEND_UDP) and not policy.get("_no_udp"):
        # un núcleo que dice ABI 10 pero no acepta los derechos UDP: sin UDP, lo demás igual (nunca sin confinar)
        return ll_restrict(dict(policy, _no_udp=True), libc)
    if rfd < 0:
        return False, "landlock_create_ruleset failed (errno %d)" % ctypes.get_errno()
    try:
        for kind, what, allowed in rules:
            if kind == RULE_PATH_BENEATH:
                try:
                    pfd = ll_open(what, libc)
                except OSError:
                    continue        # lo que no existe (o es ahora un enlace) no se concede: se niega, no se sigue
                try:
                    if not (os.fstat(pfd).st_mode & 0o170000) == 0o040000:   # no es un directorio
                        allowed &= FILE_ONLY
                    if not allowed:
                        continue
                    buf = ctypes.create_string_buffer(struct.pack("=Qi", allowed, pfd), 12)
                    if libc.syscall(ctypes.c_long(SYS_ADD), ctypes.c_long(rfd), ctypes.c_long(RULE_PATH_BENEATH), buf,
                                    ctypes.c_uint32(0)) < 0:
                        return False, "landlock_add_rule %s failed (errno %d)" % (what, ctypes.get_errno())
                finally:
                    os.close(pfd)
            else:
                buf = ctypes.create_string_buffer(struct.pack("=QQ", allowed, what), 16)
                if libc.syscall(ctypes.c_long(SYS_ADD), ctypes.c_long(rfd), ctypes.c_long(RULE_NET_PORT), buf,
                                ctypes.c_uint32(0)) < 0:
                    if ctypes.get_errno() == errno.EAFNOSUPPORT:
                        continue    # sin TCP/IP en este kernel: no hay nada que limitar ahí
                    return False, "landlock_add_rule port %d failed (errno %d)" % (what, ctypes.get_errno())
        # sin CAP_SYS_ADMIN, el kernel exige no_new_privs; con él, se pone igual si la política lo pide
        if policy.get("nnp", True) and libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False, "prctl(PR_SET_NO_NEW_PRIVS) failed (errno %d)" % ctypes.get_errno()
        # ABI 7+: LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON (1<<1): sin él, el núcleo no registra en la auditoría lo que
        # niega tras el execve del servicio, y esa auditoría es la única evidencia que Arx acepta para revertir (S1)
        flags = 2 if abi >= 7 else 0
        if libc.syscall(ctypes.c_long(SYS_RESTRICT), ctypes.c_long(rfd), ctypes.c_uint32(flags)) < 0:
            if not flags or libc.syscall(ctypes.c_long(SYS_RESTRICT), ctypes.c_long(rfd), ctypes.c_uint32(0)) < 0:
                return False, "landlock_restrict_self failed (errno %d)" % ctypes.get_errno()
    finally:
        os.close(rfd)
    return True, abi


def ll_which(prog, path=("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")):
    if "/" in prog:
        return prog
    for d in path:
        cand = os.path.join(d, prog)
        if os.access(cand, os.X_OK):
            return cand
    return prog


def ll_udp_selftest(policy, libc=None):
    """Revisión de lim-red: antes de confinar UDP (ABI 10+), un hijo se confina con la misma política y prueba a mandar
    un datagrama a un puerto permitido. Si eso falla, este núcleo no entiende los derechos UDP como se esperan: se
    confina sin ellos (nunca un servicio roto por eso)."""
    import socket as _s
    port = next((int(p) for p in policy.get("udp_connect") or [] if int(p) > 0), 53)
    try:
        pid = os.fork()
    except OSError:
        return False
    if pid == 0:   # pragma: no cover - en el hijo
        try:
            ok, _why = ll_restrict(dict(policy, handled_fs=0), libc)
            if not ok:
                os._exit(3)
            u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
            u.sendto(b"\0", ("127.0.0.1", port))
            os._exit(0)
        except PermissionError:
            os._exit(1)
        except BaseException:  # noqa: BLE001
            os._exit(2)
    _p, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


def ll_main(policy, argv):
    """El lanzador: `… -- programa args`. Confina y ejecuta; sin Landlock, avisa y ejecuta igual."""
    if "--" in argv:
        argv = argv[argv.index("--") + 1:]
    if not argv:
        sys.stderr.write("arx-landlock: no program to run\n")
        return 2
    if policy.get("udp_connect") is not None and ll_abi() >= 10 and not ll_udp_selftest(policy):
        sys.stderr.write("arx-landlock: %s: UDP rights did not pass the self-test; confining without them\n"
                         % policy.get("unit", "?"))
        policy = dict(policy, _no_udp=True)
    ok, why = ll_restrict(policy)
    if ok:
        sys.stderr.write("arx-landlock: %s confined by Landlock (ABI %d)\n" % (policy.get("unit", "?"), why))
    else:
        sys.stderr.write("arx-landlock: %s NOT confined: %s; starting it as before\n" % (policy.get("unit", "?"), why))
    sys.stderr.flush()
    prog = ll_which(argv[0])
    os.execv(prog, [argv[0]] + argv[1:])
# <<< arx-landlock-core


# ── la política, desde lo aprendido ──────────────────────────────────────────
WRITE_RIGHTS = (FS_WRITE_FILE | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SOCK
                | FS_MAKE_FIFO | FS_MAKE_SYM | FS_REFER | FS_TRUNCATE)
HANDLED = WRITE_RIGHTS | FS_EXECUTE | FS_MAKE_CHAR | FS_MAKE_BLOCK
SCRATCH = ("/tmp", "/var/tmp", "/dev/shm")
DEVICES = ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/console",
           "/dev/pts", "/dev/ptmx")   # /dev/kmsg no: un servicio confinado escribiría líneas «del núcleo» (S1)
# directorios demasiado amplios para concederlos enteros (`access_log /dev/stdout` daba todo /dev)
BROAD = frozenset({"/", "/dev", "/proc", "/sys", "/etc", "/usr", "/boot", "/var", "/run", "/home", "/root", "/lib",
                   "/lib64", "/bin", "/sbin", "/opt", "/srv", "/mnt", "/media"})


def _show(unit: str, props: tuple[str, ...]) -> dict[str, str]:
    try:
        r = runcmd.run(["systemctl", "show", unit, *(f"--property={p}" for p in props)], capture_output=True,
                           text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if r.returncode != 0:
        return {}
    return {k: v for k, _, v in (line.partition("=") for line in textlines(r.stdout)) if k}


def exec_start(unit: str) -> tuple[str, str] | None:
    """(prefijos, el ExecStart crudo) de la unidad, tal como lo escribió su autor (comillas y especificadores incluidos),
    o None si no se puede envolver: varios ExecStart, el prefijo «@» (otro argv[0]) o nada."""
    try:
        r = runcmd.run(["systemctl", "cat", unit], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return parse_exec_start(r.stdout)


def parse_exec_start(text: str) -> tuple[str, str] | None:
    current: list[str] = []
    section = ""
    lines = textlines(text)
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        while line.endswith("\\") and i + 1 < len(lines):   # continuación de línea
            i += 1
            line = line[:-1] + " " + lines[i].strip()
        i += 1
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        if section != "[Service]" or not line.startswith("ExecStart="):
            continue
        value = line[len("ExecStart="):].strip()
        if not value:
            current = []        # «ExecStart=» vacío: lo anterior se olvida (los drop-ins)
        else:
            current.append(value)
    if len(current) != 1:
        return None
    value = current[0]
    m = re.match(r"^([-+!:@]*)(.*)$", value)
    prefix, rest = m.group(1), m.group(2).strip()
    if "@" in prefix or not rest or LAUNCHER in rest:
        return None
    return prefix, rest


def _elf_interp(path: str) -> str | None:
    """El cargador (PT_INTERP) de un ELF: el kernel lo abre para ejecutar y Landlock pide EXECUTE también sobre él."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            if head[:4] != b"\x7fELF":
                return None
            is64, little = head[4] == 2, head[5] == 1
            e = "<" if little else ">"
            if is64:
                phoff, = struct.unpack_from(e + "Q", head, 32)
                phentsize, phnum = struct.unpack_from(e + "HH", head, 54)
            else:
                phoff, = struct.unpack_from(e + "I", head, 28)
                phentsize, phnum = struct.unpack_from(e + "HH", head, 42)
            for k in range(min(phnum, 64)):
                f.seek(phoff + k * phentsize)
                ph = f.read(phentsize)
                if struct.unpack_from(e + "I", ph, 0)[0] == 3:   # PT_INTERP
                    off, size = (struct.unpack_from(e + "QQ", ph, 8)[0], struct.unpack_from(e + "Q", ph, 32)[0]) \
                        if is64 else (struct.unpack_from(e + "I", ph, 4)[0], struct.unpack_from(e + "I", ph, 16)[0])
                    f.seek(off)
                    return f.read(min(size, 256)).split(b"\0", 1)[0].decode("utf-8", "replace") or None
    except (OSError, struct.error, IndexError):
        return None
    return None


def _executables(paths) -> list[str]:
    """Los programas y lo que el kernel abre para ejecutarlos: su cargador ELF o el intérprete de su shebang. Con su ruta
    canónica (revisión S6: el lanzador rechaza los enlaces simbólicos, y `/lib/ld-linux-*.so.1` lo es con /usr fusionado:
    sin el cargador, nada se ejecutaría)."""
    from arx.modules import execwatch
    out: list[str] = []

    def add(x):
        x = os.path.realpath(x)
        if x not in out:
            out.append(x)
    for p in paths:
        if not p or not str(p).startswith("/"):
            continue
        add(p)
        progs = [p] + sorted(execwatch._interpreters(p))   # un script: su intérprete (y lo que lanza env)
        for prog in progs:
            add(prog)
            interp = _elf_interp(prog)
            if interp:
                add(interp)
    return out


def _setid(paths) -> list[str]:
    """Programas con SUID o SGID: con no_new_privs dejarían de funcionar (postdrop de postfix, sudo)."""
    out = []
    for p in paths:
        try:
            if os.stat(p).st_mode & 0o6000:
                out.append(p)
        except OSError:
            continue
    return out


def _open_for_write(pids: list[int]) -> set[str]:
    """Directorios de lo que los procesos del servicio tienen abierto para escribir ahora (sus registros, su caché)."""
    out: set[str] = set()
    for pid in pids[:64]:
        try:
            fds = os.listdir(f"/proc/{pid}/fd")[:2048]
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
                if not target.startswith("/") or target.startswith(("/dev/", "/proc/", "/sys/")):
                    continue
                with open(f"/proc/{pid}/fdinfo/{fd}", encoding="ascii", errors="replace", newline="\n") as f:
                    flags = next((int(line.split()[1], 8) for line in f if line.startswith("flags:")), 0)
            except (OSError, ValueError, StopIteration):
                continue
            if flags & (os.O_WRONLY | os.O_RDWR):
                out.add(os.path.dirname(target.removesuffix(" (deleted)")))
    return out


_NGINX_DIRECTIVES = re.compile(r"^\s*(?:(?:client_body|proxy|fastcgi|uwsgi|scgi)_temp_path|pid|(?:access|error)_log)"
                               r"\s+([^\s;]+)", re.M)


def _nginx_writes(exe: str, run=None) -> set[str]:
    """Lo que nginx escribe según SU configuración (`nginx -T`): temporales de cuerpos y proxys, pid y registros; y
    los sitios de serie de Debian y RHEL. Sin esto, una subida grande o una respuesta en búfer daban 500 (O6)."""
    if os.path.basename(exe or "") not in ("nginx", "openresty"):
        return set()
    out = {d for d in ("/var/lib/nginx", "/var/cache/nginx", "/run/nginx", "/var/log/nginx") if os.path.isdir(d)}
    run = run or (lambda: runcmd.run([exe, "-T"], capture_output=True, text=True, timeout=15))
    try:
        r = run()
        text = (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return out
    for m in _NGINX_DIRECTIVES.finditer(text):
        v = m.group(1)
        if v.startswith("/") and not v.startswith(("/dev/", "/proc/")):   # /dev/stdout es un descriptor ya abierto
            out.add(v if m.group(0).lstrip().split()[0].endswith("_temp_path") else os.path.dirname(v))
    return out


def _nginx_pidfiles(exe: str, run=None) -> set[str]:
    """Los `pid` de la configuración efectiva de nginx (nginx -T, de root)."""
    if os.path.basename(exe) not in ("nginx", "openresty", "angie"):
        return set()
    run = run or (lambda: runcmd.run([exe, "-T"], capture_output=True, text=True, timeout=20))
    try:
        text = run().stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {m.group(1) for m in re.finditer(r"^\s*pid\s+(/[^\s;]+)", text, re.M)}


_PHP_INI = ("/etc/php/*/fpm/php.ini", "/etc/php/*/fpm/conf.d/*.ini", "/etc/php/*/fpm/pool.d/*.conf", "/etc/php.ini",
            "/etc/php.d/*.ini", "/etc/php-fpm.d/*.conf", "/etc/opt/remi/*/php.ini", "/etc/opt/remi/*/php-fpm.d/*.conf")
_PHP_KEYS = re.compile(r"^\s*(?:php_(?:admin_)?value\[)?(session\.save_path|upload_tmp_dir|sys_temp_dir)\]?\s*=\s*"
                       r"(?:\"([^\"\n]*)\"|([^\s;]*))", re.M)


def _php_writes(exe: str) -> set[str]:
    """`session.save_path`, `upload_tmp_dir` y `sys_temp_dir` de php-fpm (de su php.ini y de sus pools), y las
    sesiones de serie: sin ellos, nadie podía iniciar sesión en la web (O6)."""
    import glob
    if not re.match(r"^php-fpm[0-9.]*$", os.path.basename(exe or "")):
        return set()
    out = {d for d in ("/var/lib/php/sessions", "/var/lib/php/session", "/var/lib/php") if os.path.isdir(d)}
    for pattern in _PHP_INI:
        for path in sorted(glob.glob(pattern))[:200]:
            try:
                with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                    text = f.read(1 << 20)
            except OSError:
                continue
            for m in _PHP_KEYS.finditer(text):
                v = (m.group(2) if m.group(2) is not None else m.group(3) or "").strip().split(";")[-1]   # «N;/ruta»
                if v.startswith("/"):
                    out.add(v)
    return out


MAIL_SUBMIT = frozenset({"sendmail", "sendmail.postfix", "postdrop", "sendmail.sendmail", "exim", "exim4", "ssmtp",
                         "msmtp", "nullmailer-inject"})
MAIL_SPOOLS = ("/var/spool/postfix/maildrop", "/var/spool/clientmqueue", "/var/spool/exim4/input",
               "/var/spool/exim/input", "/var/spool/nullmailer/queue")


def _mail_writes(execs) -> set[str]:
    """Si el servicio manda correo (se le vio ejecutar sendmail o postdrop), la cola donde lo deja (O6: mail() de PHP)."""
    if not any(os.path.basename(str(e)) in MAIL_SUBMIT for e in execs or ()):
        return set()
    return {d for d in MAIL_SPOOLS if os.path.isdir(d)}


def _under(path: str, roots) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def _unit_pids(unit: str) -> list[int]:
    from arx.modules import response
    path = None
    try:
        with open(f"/proc/{_show(unit, ('MainPID',)).get('MainPID', '0')}/cgroup", encoding="utf-8", newline="\n") as f:
            for line in f:
                if line.startswith("0::"):
                    path = line.strip()[3:]
    except (OSError, ValueError):
        return []
    from arx.modules import selfprotect
    try:
        return [int(x) for x in selfprotect._cg_text(f"{response.CGROUP_FS}{path}/cgroup.procs", 1 << 16).split()[:256]
                if x.isdigit()]
    except (OSError, TypeError):
        return []


def _listen_ports(unit: str) -> list[int]:
    """Todos los puertos TCP en los que escucha el servicio (también solo en localhost)."""
    from arx.modules import portwatch, provenance
    out = set()
    try:
        listeners = portwatch.listening()
    except (OSError, AttributeError):
        return []
    for (_host, port, inode), _uid in listeners.items():
        owner = portwatch._owner(inode)
        if owner.get("pid") and (provenance.unit_of(owner["pid"]) or ("", ""))[1] == unit:
            out.add(int(port))
    return sorted(out)


def _egress_ports(unit: str) -> list[int] | None:
    """Los puertos TCP con los que el perfil de red aprendió que sale; None si aún no se ha observado lo bastante."""
    from arx.modules import profile
    subjects = (profile.load() or {}).get("subjects") or {}
    mine = [s for p, s in subjects.items() if isinstance(s, dict) and (s.get("unit") == unit or str(p).endswith("/" + unit))]
    if not mine or any(s.get("status") == "observing" for s in mine):
        return None
    out = set()
    for s in mine:
        for k in s.get("dest") or {}:
            proto, _net, port = (str(k).split("|") + ["", "", ""])[:3]
            if proto == "tcp" and port.isdigit():
                out.add(int(port))
    return sorted(out)


def _udp_egress_ports(unit: str) -> list[int]:
    """Los puertos UDP con los que el perfil de red aprendió que sale (ABI 10: Landlock también limita UDP)."""
    from arx.modules import profile
    subjects = (profile.load() or {}).get("subjects") or {}
    out = set()
    for p, s in subjects.items():
        if isinstance(s, dict) and (s.get("unit") == unit or str(p).endswith("/" + unit)):
            for k in s.get("dest") or {}:
                proto, _net, port = (str(k).split("|") + ["", "", ""])[:3]
                if proto == "udp" and port.isdigit():
                    out.add(int(port))
    return sorted(out)


def _egress_enforced(unit: str) -> bool:
    """¿Corta ya el perfil de salida de Arx (nftables, por cgroup) lo que esta unidad no aprendió? Eso limita UDP y las
    direcciones IP, lo que Landlock no limita (UDP antes de la ABI 10; IP en ninguna)."""
    from arx.modules import profile
    subjects = (profile.load() or {}).get("subjects") or {}
    mine = [s for p, s in subjects.items() if isinstance(s, dict) and (s.get("unit") == unit or str(p).endswith("/" + unit))]
    return bool(mine) and all(s.get("status") not in (None, "observing") and s.get("mode") != "observe" for s in mine)


HOME_ROOTS = ("/home", "/root")


def _account_home(path: str) -> str | None:
    """La casa de cuenta que contiene `path` (/home/<cuenta> o /root), o None."""
    real = os.path.normpath(path)   # lo que da /proc ya es la ruta real; sin realpath (en macOS /home es un enlace)
    if real == "/root" or real.startswith("/root/"):
        return "/root"
    parts = real.split("/")
    if len(parts) >= 3 and parts[1] == "home" and parts[2]:
        return "/home/" + parts[2]
    return None


def _used_paths(pids: list[int]) -> set[str]:
    """Lo que los procesos del servicio usan ahora: su cwd, su programa, lo que tienen abierto y lo que tienen mapeado."""
    out: set[str] = set()
    for pid in pids[:64]:
        for link in ("cwd", "exe"):
            try:
                out.add(os.readlink(f"/proc/{pid}/{link}").removesuffix(" (deleted)"))
            except OSError:
                pass
        try:
            for fd in os.listdir(f"/proc/{pid}/fd")[:2048]:
                try:
                    t = os.readlink(f"/proc/{pid}/fd/{fd}")
                except OSError:
                    continue
                if t.startswith("/"):
                    out.add(t.removesuffix(" (deleted)"))
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
                for line in textlines(f.read(1 << 20)):
                    part = line.split(None, 5)
                    if len(part) == 6 and part[5].startswith("/"):
                        out.add(part[5].removesuffix(" (deleted)"))
        except OSError:
            pass
    return out


def read_paths(extra=(), root: str = "/") -> list[str]:
    """0.1.2 · lim-red (L2-4): lo que el servicio puede LEER. Landlock solo permite (no resta), y sus reglas se atan al
    inodo al arrancar: una lista fichero a fichero de /etc se rompería con cada rename atómico de resolv.conf o
    ld.so.cache. Se permite cada entrada de primer nivel de `/` (inodos estables) MENOS /home y /root (las casas de las
    personas: claves, historiales, `.env`), y de esas, solo las casas de cuenta que el servicio usa de verdad (`extra`:
    su HOME, su cwd, su programa, lo que tiene abierto o mapeado, sus raíces web). /etc/shadow no hace falta restarlo:
    el permiso de siempre ya lo protege de un servicio que no es root."""
    out: set[str] = set()
    try:
        names = os.listdir(root)
    except OSError:
        names = []
    for name in names:
        p = os.path.join(root, name)
        if "/" + name in HOME_ROOTS or os.path.islink(p):
            continue   # los enlaces de /usr fusionado (/bin → usr/bin) los cubre su destino
        out.add("/" + name)
    for e in extra:
        if e and str(e).startswith("/"):
            h = _account_home(str(e))
            if h:
                out.add(h)
    return sorted(out)


def _local_listen_ports() -> list[int]:
    """Lo que escucha en este host (una base de datos local, un php-fpm por TCP): conectarse a eso es normal."""
    from arx.modules import portwatch
    try:
        return sorted({int(p) for (_h, p, _i), _u in portwatch.listening().items()})
    except (OSError, AttributeError):
        return []


def build_policy(unit: str) -> tuple[dict | None, str]:
    """(política, «») o (None, por qué no se propone)."""
    from arx.modules import noexec, webroots
    if not _UNIT_RE.match(unit) or SKIP_UNITS.match(unit) or NO_CONFINE.match(unit):
        return None, "not a unit Arx confines"
    execs = noexec._execs_of(unit)
    if execs is None:
        return None, "Arx has not observed it long enough to know what it runs"
    egress = _egress_ports(unit)
    if egress is None:
        return None, "its network behavior is still being learned"
    show = _show(unit, ("MainPID", "User", "StateDirectory", "LogsDirectory", "RuntimeDirectory", "CacheDirectory",
                        "ReadWritePaths", "PIDFile", "RootDirectory", "RootImage", "ExecStart"))
    if show.get("RootDirectory") or show.get("RootImage"):
        return None, "it runs in its own root directory"
    es = exec_start(unit)
    if es is None and os.path.exists(os.path.join(dropin_dir(unit), DROPIN)):
        es = package_exec_start(unit)   # ya confinado (L2-4: volver a aprender para ampliar): el de la unidad
    if es is None:
        return None, "its ExecStart cannot be wrapped (several commands, or the @ prefix)"
    main = re.search(r"path=(\S+)", show.get("ExecStart", ""))
    main_exe = main.group(1) if main else None
    if LAUNCHER in show.get("ExecStart", ""):
        # 0.1.2 · lim-red (L2-4, lo encontró el lab): ya confinado, ExecStart es el python del lanzador; la política
        # se volvía a aprender con python como programa (sin la configuración de nginx, sin sus programas)
        main_exe = _orig_exe(unit) or main_exe
    if main_exe and NO_CONFINE.match(os.path.basename(main_exe)):
        return None, "a mail or database server: what it writes cannot be learned safely"
    pids = _unit_pids(unit)
    writes = set(SCRATCH)
    for key, top in (("StateDirectory", "/var/lib"), ("LogsDirectory", "/var/log"), ("RuntimeDirectory", "/run"),
                     ("CacheDirectory", "/var/cache")):
        for d in (show.get(key) or "").split():
            writes.add(os.path.join(top, d))
    writes |= {p for p in (show.get("ReadWritePaths") or "").split() if p.startswith("/")}
    if show.get("PIDFile", "").startswith("/"):
        writes.add(os.path.dirname(show["PIDFile"]))
    writes |= _open_for_write(pids)
    writes |= _nginx_writes(main_exe or "") | _php_writes(main_exe or "") | _mail_writes(execs)
    # 0.1.2 · lim-red (L2-4, lo encontró el lab en Rocky 9): el fichero de pid en /run (PIDFile=/run/nginx.pid en
    # Debian y en RHEL) se quedaba sin conceder (/run es demasiado amplio) y nginx no arrancaba confinado. Ese fichero,
    # y solo él (el lanzador lo crea vacío antes de confinar)
    touch = set()
    for pf in [show.get("PIDFile", "")] + sorted(_nginx_pidfiles(main_exe or "")):
        if pf.startswith("/") and os.path.realpath(os.path.dirname(pf)) in BROAD:
            touch.add(os.path.normpath(pf))
    # los directorios de la web donde el servidor web ya escribe (subidas, cachés): donde tiene ficheros suyos
    try:
        from arx import config
        state = config.read_json(webroots._state_path(), {}) or {}
        web = webroots.named_uids()
        user_uid = None
        if show.get("User"):
            import pwd
            user_uid = pwd.getpwnam(show["User"]).pw_uid
        for s in state.values():
            for f, uid in (s.get("files") or {}).items() if isinstance(s, dict) else ():
                uid = uid[0] if isinstance(uid, list) and uid else uid   # [uid, inodo] desde 0.1.2
                if uid in web and (user_uid is None or uid == user_uid):
                    writes.add(os.path.dirname(f))
    except Exception:  # noqa: BLE001 - sin la web, lo demás
        pass
    # rutas resueltas aquí, por root: el lanzador las abre sin seguir enlaces (S6)
    writes = {os.path.realpath(w) for w in writes if w.startswith("/") and os.path.realpath(w) not in BROAD}
    execute = [os.path.realpath(e) for e in _executables([e for e in [main_exe, *execs] if e])]
    execute = list(dict.fromkeys(execute))
    if main_exe and _under(os.path.realpath(main_exe), writes):
        return None, "its own program lives where it may write: confining what it runs would mean nothing"
    # un programa aprendido dentro de lo escribible se podría sobrescribir y ejecutar: sin EXECUTE (S6)
    execute = [e for e in execute if not _under(e, writes)]
    as_root = show.get("User") in ("", "root", "0")
    if not as_root and _setid(execute):
        # sin root, Landlock exige no_new_privs, y con él un SUID/SGID que el servicio usa (postdrop, sendmail) fallaría
        return None, "it runs set-user or set-group programs and does not start as root"
    paths = [[p, int(WRITE_RIGHTS)] for p in sorted(writes)]
    paths += [[d, int(FS_WRITE_FILE | FS_TRUNCATE)] for d in DEVICES] + [["/proc", int(FS_WRITE_FILE)]]
    paths += [[e, int(FS_EXECUTE)] for e in execute]
    paths += [[t, int(FS_WRITE_FILE | FS_TRUNCATE)] for t in sorted(touch)]
    # 0.1.2 · lim-red (L2-4): las lecturas, fuera de las casas de las personas
    home = None
    if show.get("User"):
        try:
            import pwd
            home = pwd.getpwnam(show["User"]).pw_dir
        except KeyError:
            home = None
    used = _used_paths(pids) | writes | set(execute) | {x for x in (home, show.get("WorkingDirectory")) if x}
    try:   # las raíces web (en /home/<cuenta>/public_html en un alojamiento compartido)
        from arx import config as _config
        used |= {str(r) for r in (_config.read_json(webroots._state_path(), {}) or {})}
    except Exception:  # noqa: BLE001
        pass
    reads = read_paths(used)
    paths += [[r, int(FS_READ_FILE | FS_READ_DIR)] for r in reads]
    listen = _listen_ports(unit)
    connect = sorted(set(egress) | set(_local_listen_ports()) | {53})
    policy = {"v": 3, "unit": unit, "handled_fs": int(HANDLED | FS_READ_FILE | FS_READ_DIR), "paths": paths,
              "net": True, "bind": listen, "connect": connect, "nnp": not as_root, "at": int(time.time()),
              "udp_connect": sorted(set(_udp_egress_ports(unit)) | {53}), "udp_bind": [],
              "reads": reads, "egress_enforced": _egress_enforced(unit), "touch": sorted(touch),
              "shell": any(os.path.basename(e) in SHELLS for e in execute),
              "interpreter": bool(main_exe and INTERPRETERS.match(os.path.basename(main_exe)))}
    return policy, ""


# ── la propuesta, el lanzador y el drop-in ───────────────────────────────────
def dropin_dir(unit: str) -> str:
    return os.path.join(UNITS_DIR, f"{unit}.d")


def core_source() -> str | None:
    """El código del núcleo (entre sus marcas), del propio fuente de este módulo: también dentro del zipapp
    (zipimport sabe dar el fuente). None si no hay fuente (no se propone nada: el lanzador no se puede escribir)."""
    text = None
    loader = globals().get("__loader__")
    try:
        text = loader.get_source(__name__) if loader is not None and hasattr(loader, "get_source") else None
    except (ImportError, OSError):
        text = None
    if text is None:
        try:
            with open(__file__, encoding="utf-8", newline="\n") as f:
                text = f.read()
        except OSError:
            return None
    a, b = text.find("# >>> arx-landlock-core\n"), text.find("# <<< arx-landlock-core")
    return text[a:b] if 0 <= a < b else None


def launcher_text(policy: dict) -> str | None:
    core = core_source()
    if core is None:
        return None
    return ("# Arx: Landlock launcher for {unit}, approved by the operator. Undo: arx proposals revert landlock:{unit}\n"
            "# It does not depend on Arx: if Arx is removed, the service still starts.\n"
            "import ctypes\nimport errno\nimport os\nimport struct\nimport sys\n\n"
            "POLICY = {policy}\n\n{core}\n\nif __name__ == \"__main__\":\n    sys.exit(ll_main(POLICY, sys.argv[1:]))\n"
            ).format(unit=policy["unit"], policy=repr(dict(sorted(policy.items()))), core=core)


def dropin_text(unit: str, prefix: str, raw: str, python: str) -> str:
    launcher = os.path.join(dropin_dir(unit), LAUNCHER)
    return (f"# Arx: proposal approved by the operator. Undo it with: arx proposals revert landlock:{unit}\n"
            "[Service]\nExecStart=\n"
            f"ExecStart={prefix}{python} -I {launcher} -- {raw}\n")


def available() -> int:
    """La ABI de Landlock de este kernel (0 si no hay)."""
    try:
        return ll_abi()
    except (OSError, AttributeError):
        return 0


def _reverted() -> dict:
    from arx import config
    return (config.read_json(_state_path(), {}) or {}).get("reverted") or {}


MEMFD_SHIELD_HOOKS = ("memexec", "mmapx")   # kshield: ejecutar un fichero anónimo y proyectarlo como código (ld.so)


def memfd_shield(status: dict | None = None, lsms=None) -> str | None:
    """El estado del escudo del núcleo (kshield, LSM bpf) para el código que se carga en memoria (memfd): «armed», sus
    dos programas cargados y decidiendo; «observe», cargados y apuntando; «off», el núcleo tiene LSM bpf y el escudo no
    está cargado (o el gate no contesta); None, sin LSM bpf. `status`: el del gate (si no, se le pregunta); `lsms`: los
    LSM activos."""
    if lsms is None:
        from arx.modules import hookmode
        if not hookmode.decides() and not hookmode.unasked():
            return None
    elif "bpf" not in lsms:
        return None
    if status is None:
        try:
            from arx.modules import selfprotect
            status = selfprotect.gate_status(1.5)
        except Exception:  # noqa: BLE001 - sin gate, no se sabe: se dice lo de sin escudo
            status = None
    loaded, enforcing = set((status or {}).get("kcover") or []), set((status or {}).get("kcover_enforcing") or [])
    if not set(MEMFD_SHIELD_HOOKS) <= loaded:
        return "off"
    return "armed" if set(MEMFD_SHIELD_HOOKS) <= enforcing else "observe"


def proposal_text(unit: str, policy: dict, ports, abi: int, shield: str | None = None) -> tuple[str, str]:
    """(título, porqué) de una propuesta: lo que hace (revisión 0.1.2, O6/S6). `shield` (de memfd_shield): con un
    intérprete, lo que hace aquí el escudo del núcleo con el código cargado en memoria."""
    from arx.i18n import tr
    nexec = sum(1 for p in policy["paths"] if p[1] == FS_EXECUTE)
    net = tr("listen only on {b} and connect only to ports {c}", b=", ".join(map(str, policy["bind"])) or "—",
             c=", ".join(map(str, policy["connect"][:12]))) if abi >= 4 else \
        tr("network limits need Linux 6.7 or later (this kernel has Landlock ABI {abi})", abi=abi)
    title = tr("confine {unit} with Landlock to what it does: run only {n} known programs, write only in its own "
               "directories, {net}", unit=unit, n=nexec, net=net)
    stops = tr("drop and run a binary, write outside its data or open a reverse shell") if not policy.get("shell") \
        else tr("drop and run a binary or write outside its data")
    why = tr("it listens on the network (port {ports}): an exploit inside it could no longer {stops}.",
             ports=", ".join(str(p) for p in sorted(ports)), stops=stops)
    if policy.get("shell"):
        why += " " + tr("It uses a shell (PHP mail() does): the confinement allows one.")
    if policy.get("interpreter"):
        if shield == "armed":   # 0.1.2 · lim-kernel (L1-1): memexec y memmap
            why += " " + tr("It is an interpreter: Arx's kernel shield refuses to run code it loads into memory "
                            "(memfd) on this server.")
        elif shield == "observe":
            why += " " + tr("It is an interpreter: Arx's kernel shield records code it loads into memory (memfd), in "
                            "observe mode on this server; the memfd proposal covers it too.")
        elif shield == "off":
            why += " " + tr("It is an interpreter: code it loads into memory (memfd) is covered by the memfd proposal "
                            "and by Arx's kernel shield once it is loaded (arx doctor).")
        else:
            why += " " + tr("It is an interpreter: code it loads into memory (memfd) is covered by the memfd "
                            "proposal.")
    if policy.get("reads") is not None:   # 0.1.2 · lim-red (L2-4)
        why += " " + tr("Reads: everything except the homes of people (/home, /root), other than the ones it uses.")
    why += " " + (tr("UDP and IP addresses are limited by Arx's outbound profile of this service, already cutting.")
                  if policy.get("egress_enforced") else
                  tr("UDP (before Linux with Landlock ABI 10) and IP addresses are limited by Arx's outbound profile "
                     "of this service once it finishes learning; Landlock only knows ports."))
    why += " " + tr("It takes effect the next time it restarts. If it then fails to start, Arx never removes it on a "
                    "hunch: with the kernel's Landlock audit (Linux 6.15+) it removes it once; otherwise it runs a trial "
                    "start watched in the kernel and only widens it with what the package or root's configuration "
                    "declares")
    return title, why


MEMFD = "/proc/sys/vm/memfd_noexec"
MEMFD_DROPIN = "/etc/sysctl.d/90-arx-memfd.conf"
RUNTIMES = ("runc", "crun", "containerd", "dockerd", "podman", "crio", "kubelet", "youki",
            "incus", "incusd", "lxd", "lxc-start")


def memfd_proposal() -> dict | None:
    """vm.memfd_noexec=2 (Linux 6.3+): nadie puede ejecutar un memfd, la puerta que Landlock no cierra (S6, PoC: un
    binario copiado a un memfd y ejecutado por /proc/self/fd/N pasa). Solo sin runtimes de contenedores (runc ejecuta
    una copia de sí mismo desde un memfd) y si aún está en 0."""
    import shutil
    from arx.i18n import tr
    try:
        with open(MEMFD, encoding="ascii", newline="\n") as f:
            cur = f.read().strip()
    except OSError:
        return None
    if cur != "0" or os.path.exists(MEMFD_DROPIN) or any(shutil.which(r, path=runcmd.PKG_PATH + ":/snap/bin") for r in RUNTIMES):
        return None
    return {"id": "landlock-memfd", "kind": "posture",
            "title": tr("no program can run code from an anonymous memory file (vm.memfd_noexec = 2)"),
            "why": tr("running code from anonymous memory files is not something a server needs, and this closes it for "
                      "the whole host. No container runtime is installed here (they need it). If something of yours "
                      "stops starting, undo it")}


MEMFD_FILTER = "91-arx-memfd.conf"


def _systemd_version() -> int:
    try:
        r = runcmd.run(["systemctl", "--version"], capture_output=True, text=True, timeout=10)
        return int((r.stdout.split() or ["0", "0"])[1])
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError):
        return 0


def _main_exe(unit: str) -> str:
    m = re.search(r"path=(\S+)", _show(unit, ("ExecStart",)).get("ExecStart", ""))
    return m.group(1) if m else ""


def filter_proposals(units) -> list[dict]:
    """Ronda 3 (S6): donde no se puede proponer vm.memfd_noexec (Linux < 6.3, o un runtime de contenedores instalado),
    un filtro de llamadas al sistema por servicio: `SystemCallFilter=~memfd_create`. Solo para servicios que no son un
    intérprete (PHP, Python o Java usan memfd a veces) y con el primer arranque comprobado."""
    from arx.i18n import tr
    from arx import config
    if memfd_proposal() is not None or os.path.exists(MEMFD_DROPIN):
        return []
    try:
        with open(MEMFD, encoding="ascii", newline="\n") as f:
            if f.read().strip() == "2":
                return []
    except OSError:
        pass
    st = config.read_json(_state_path(), {}) or {}
    gone = st.get("filters_reverted") or {}
    out = []
    for unit in units:
        exe = os.path.basename(_main_exe(unit))
        if not exe or INTERPRETERS.match(exe) or SHELLS & {exe} or unit in gone or \
                os.path.exists(os.path.join(dropin_dir(unit), MEMFD_FILTER)):
            continue
        out.append({"id": f"memfd-filter:{unit}", "kind": "posture",
                    "title": tr("{unit} may not create anonymous memory files (SystemCallFilter=~memfd_create)",
                                unit=unit),
                    "why": tr("running code from anonymous memory files is not something this service needs; this "
                              "kernel cannot close it for the whole host (it needs Linux 6.3 and no container "
                              "runtime), so Arx proposes it per service. If its first start after applying fails "
                              "because of it (the kernel's audit says so), Arx removes it once")})
    return out


def proposals() -> list[dict]:
    """Una propuesta por servicio expuesto que Arx conoce lo bastante y que aún no está confinado (ni lo estuvo y se
    tuvo que quitar: eso lo decide el operador), y la de memfd."""
    from arx.modules import noexec
    abi = available()
    if abi < 1:
        return []
    out = []
    reverted = _reverted()
    shield = None
    for unit, ports in sorted(noexec.exposed_units().items()):
        if os.path.exists(os.path.join(dropin_dir(unit), DROPIN)) or unit in reverted:
            continue
        policy, _why = build_policy(unit)
        if not policy:
            continue
        if policy.get("interpreter") and shield is None:
            shield = memfd_shield() or "nolsm"   # una pregunta al gate por vuelta, solo si hace falta
        title, why = proposal_text(unit, policy, ports, abi, shield if shield != "nolsm" else None)
        out.append({"id": f"landlock:{unit}", "kind": "posture", "title": title, "why": why})
    m = memfd_proposal()
    if m and (out or applied()):
        out.append(m)
    confined = [p.removeprefix("landlock:") for p in applied() if p.startswith("landlock:")]
    out += filter_proposals(sorted(set(confined) | {p["id"].removeprefix("landlock:") for p in out
                                                    if p["id"].startswith("landlock:")}))
    return out


def applied() -> list[str]:
    try:
        dirs = [d for d in os.listdir(UNITS_DIR) if d.endswith(".service.d")]
    except OSError:
        dirs = []
    out = sorted(f"landlock:{d[:-2]}" for d in dirs if os.path.exists(os.path.join(UNITS_DIR, d, DROPIN)))
    out += sorted(f"memfd-filter:{d[:-2]}" for d in dirs if os.path.exists(os.path.join(UNITS_DIR, d, MEMFD_FILTER)))
    return out + (["landlock-memfd"] if os.path.exists(MEMFD_DROPIN) else [])


def _write(path: str, text: str, mode: int) -> None:
    from arx.modules import integrity
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    integrity.place_own(path, text, mode)   # un drop-in nuevo es persistencia vigilada: este lo aprobaste tú


def _int(v) -> int:
    try:
        return int(str(v or "0").strip())
    except ValueError:
        return 0


@serialized("landlock")
def apply(pid: str, python: str | None = None) -> str:
    import sys

    from arx.i18n import tr
    from arx.modules import noexec, response
    if pid == "landlock-memfd":
        return _memfd(True)
    if pid.startswith("memfd-filter:"):
        return _filter(pid.removeprefix("memfd-filter:"), True)
    unit = pid.removeprefix("landlock:")
    if not _UNIT_RE.match(unit) or SKIP_UNITS.match(unit):
        return tr("unknown proposal {pid}", pid=pid)
    if available() < 1:
        return tr("not applied: this kernel has no Landlock (Linux 5.13 or later, with landlock in the LSM list)")
    policy, why = build_policy(unit)
    if not policy:
        return tr("not applied: {why}", why=why)
    es = exec_start(unit)
    if es is None:
        return tr("not applied: {why}", why="ExecStart")
    python = python or sys.executable or "/usr/bin/python3"
    text = launcher_text(policy)
    if text is None:
        return tr("not applied: {why}", why="no source for the launcher")
    d = dropin_dir(unit)
    _write(os.path.join(d, LAUNCHER), text, 0o644)
    _write(os.path.join(d, DROPIN), dropin_text(unit, es[0], es[1], python), 0o644)
    r = noexec._systemctl("daemon-reload")
    shown = noexec._systemctl("show", "-p", "ExecStart", "--value", unit)
    if not (r and r.returncode == 0 and shown and LAUNCHER in shown.stdout):
        _remove(unit)
        return tr("not applied: systemd did not take it. It was left as it was")
    from arx import config
    st = config.read_json(_state_path(), {}) or {}
    now_show = _show(unit, ("InvocationID", "NRestarts"))
    st.setdefault("units", {})[unit] = {"invocation": now_show.get("InvocationID", ""), "at": int(time.time()),
                                        "nrestarts": _int(now_show.get("NRestarts")), "exec_start": list(es)}
    st.setdefault("reverted", {}).pop(unit, None)   # lo aplica el operador: vuelve a contar desde cero
    config.write_json(_state_path(), st)
    response.record({"kind": "proposal_applied", "detail": tr("Landlock for {unit}", unit=unit),
                     "result": os.path.join(d, DROPIN)})
    return tr("done: {unit} will run confined by Landlock from its next restart (systemctl restart {unit} when it "
              "suits you, then check it with systemctl status {unit}). If it fails to start, Arx tells you (and "
              "removes it by itself only with the kernel's Landlock audit, Linux 6.15+). Undo with:  arx proposals "
              "revert {pid}", unit=unit, pid=pid)


def _remove(unit: str) -> None:
    from arx.modules import integrity, noexec
    d = dropin_dir(unit)
    for name in (DROPIN, LAUNCHER):
        path = os.path.join(d, name)
        integrity.retire_own(path)
        try:
            os.unlink(path)
        except OSError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass
    noexec._systemctl("daemon-reload")


def _memfd(on: bool) -> str:
    from arx.i18n import tr
    from arx.modules import integrity, response
    if on:
        if not memfd_proposal():
            return tr("not applied: {why}", why="vm.memfd_noexec")
        text = "# Arx: proposal approved by the operator. Undo it with: arx proposals revert landlock-memfd\n" \
               "vm.memfd_noexec = 2\n"
        try:
            kernel_set(MEMFD, 2)
            _write(MEMFD_DROPIN, text, 0o644)
        except OSError:
            return tr("not applied: the kernel did not take {key} = {v}. It was left as it was", key="vm.memfd_noexec",
                      v="2")
        response.record({"kind": "proposal_applied", "detail": "vm.memfd_noexec = 2", "result": MEMFD_DROPIN})
        return tr("done: {key} = {v} now and after every reboot. Undo with:  arx proposals revert {pid}",
                  key="vm.memfd_noexec", v="2", pid="landlock-memfd")
    if not os.path.exists(MEMFD_DROPIN):
        return tr("proposal {pid} is not applied", pid="landlock-memfd")
    integrity.retire_own(MEMFD_DROPIN)
    try:
        os.unlink(MEMFD_DROPIN)
        kernel_set(MEMFD, 0)
    except OSError:
        pass
    response.record({"kind": "proposal_reverted", "detail": "vm.memfd_noexec = 0"})
    return tr("undone: {key} back to {v}", key="vm.memfd_noexec", v="0")


@serialized("landlock")
def _filter(unit: str, on: bool, auto: bool = False) -> str:
    """El drop-in del filtro de memfd_create (ronda 3, S6). Con systemd 247+, la llamada devuelve EPERM en vez de
    matar el proceso."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import integrity, noexec, response
    pid = f"memfd-filter:{unit}"
    path = os.path.join(dropin_dir(unit), MEMFD_FILTER)
    if not _UNIT_RE.match(unit):
        return tr("unknown proposal {pid}", pid=pid)
    st = config.read_json(_state_path(), {}) or {}
    if on:
        rule = "~memfd_create:EPERM" if _systemd_version() >= 247 else "~memfd_create"
        _write(path, f"# Arx: proposal approved by the operator. Undo it with: arx proposals revert {pid}\n"
                     f"[Service]\nSystemCallFilter={rule}\n", 0o644)
        r = noexec._systemctl("daemon-reload")
        if not (r and r.returncode == 0):
            integrity.retire_own(path)
            os.unlink(path)
            return tr("not applied: systemd did not take it. It was left as it was")
        show = _show(unit, ("InvocationID", "NRestarts"))
        st.setdefault("filters", {})[unit] = {"at": int(time.time()), "invocation": show.get("InvocationID", ""),
                                              "nrestarts": _int(show.get("NRestarts"))}
        st.setdefault("filters_reverted", {}).pop(unit, None)
        config.write_json(_state_path(), st)
        response.record({"kind": "proposal_applied", "detail": pid, "result": path})
        return tr("done: {unit} may not create memfd from its next restart (systemctl restart {unit}). If that first "
                  "start fails and the kernel shows the filter stopped it, Arx removes it; otherwise it tells you. Undo "
                  "with:  arx proposals revert {pid}", unit=unit, pid=pid)
    if not os.path.exists(path):
        return tr("proposal {pid} is not applied", pid=pid)
    integrity.retire_own(path)
    try:
        os.unlink(path)
    except OSError:
        pass
    noexec._systemctl("daemon-reload")
    st.get("filters", {}).pop(unit, None)
    if auto:
        st.setdefault("filters_reverted", {})[unit] = int(time.time())
    config.write_json(_state_path(), st)
    response.record({"kind": "proposal_reverted", "detail": pid, **({"result": "auto"} if auto else {})})
    return tr("undone: {pid} (from its next restart)", pid=pid)


_MEMFD_NR = {"x86_64": 319, "aarch64": 279, "arm64": 279, "i686": 356, "i386": 356, "armv7l": 385, "ppc64le": 360, "s390x": 350}
_SECCOMP_TYPES = ("SECCOMP", "1326", "UNKNOWN[1326]")


def seccomp_evidence(pids, start: float, end: float, records=None) -> bool:
    """¿Mató el filtro de seccomp a ESE proceso por memfd_create? El registro de auditoría SECCOMP (tipo 1326, solo lo
    emite el núcleo) con su pid y la llamada memfd_create, en su ventana. Verificación final (nuevo 5): ni un `kill -9`
    ni un fallo sin esa evidencia quitan el filtro (el mismo patrón que S1)."""
    import platform
    nr = _MEMFD_NR.get(platform.machine())
    pids = {str(int(p)) for p in pids if _int(p) > 1}
    if not nr or not pids:
        return False
    recs = audit_records(start, end) if records is None else records
    for t, _serial, body in recs:
        if t in _SECCOMP_TYPES:
            m, sc = re.search(r"\bpid=(\d+)", body), re.search(r"\bsyscall=(\d+)", body)
            if m and sc and m.group(1) in pids and int(sc.group(1)) == nr:
                return True
    return False


@serialized("landlock")
def filter_sweep(now_mono: float | None = None, records=None) -> list[dict]:
    """El primer arranque tras aplicar el filtro: si falla deprisa y el núcleo registró que el filtro mató a su proceso
    por memfd_create, se quita una vez (con aviso); sin esa evidencia, se avisa y decide el operador. Una
    vez que funcionó PROVEN_AFTER_S, ya no se quita solo."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import noexec
    st = config.read_json(_state_path(), {}) or {}
    out = []
    for unit, mark in list((st.get("filters") or {}).items()):
        if mark.get("proven"):
            continue
        show = _show(unit, ("ActiveState", "SubState", "InvocationID", "NRestarts", "ExecMainStartTimestampMonotonic",
                            "ExecMainExitTimestampMonotonic", "ActiveEnterTimestampMonotonic", "ExecMainPID",
                            "ExecMainCode", "ExecMainStatus"))
        if not show:
            continue
        mono = time.monotonic() if now_mono is None else now_mono
        if show.get("InvocationID") == mark.get("invocation"):
            continue   # aún no ha reiniciado: el filtro no está en vigor
        state, sub = show.get("ActiveState"), show.get("SubState")
        if state == "active" and sub == "running" and \
                mono - _int(show.get("ActiveEnterTimestampMonotonic")) / 1e6 >= PROVEN_AFTER_S:
            mark["proven"] = int(time.time())
            config.write_json(_state_path(), st)
            continue
        ran = (_int(show.get("ExecMainExitTimestampMonotonic")) - _int(show.get("ExecMainStartTimestampMonotonic"))) / 1e6
        if state == "failed" or (sub == "auto-restart" and 0 <= ran <= REVERT_WINDOW_S):
            wall = time.time() - (mono - _int(show.get("ExecMainStartTimestampMonotonic")) / 1e6)
            evidence = 0 <= ran <= REVERT_WINDOW_S and seccomp_evidence(
                [show.get("ExecMainPID")], wall - 2, wall + max(ran, 0) + 5, records)
            if not evidence:
                inv = show.get("InvocationID", "")
                if mark.get("told") != inv:
                    mark["told"] = inv
                    config.write_json(_state_path(), st)
                    out.append({"sev": "med", "kind": "landlock_suspect", "fp_key": f"memfd_filter_suspect|{unit}|{inv}",
                                "detail": tr("{unit} is failing with the memfd filter, with nothing showing that the "
                                             "filter caused it: the filter stays", unit=unit),
                                "why": tr("a kill -9 or a failure an intruder provokes would otherwise remove it. If the "
                                          "service needs memfd_create:  arx proposals revert memfd-filter:{unit}",
                                          unit=unit),
                                "target": {"unit": unit}})
                continue
            _filter(unit, False, auto=True)
            noexec._systemctl("reset-failed", unit)
            noexec._systemctl("restart", unit)
            out.append({"sev": "med", "kind": "landlock_reverted", "fp_key": f"memfd_filter_reverted|{unit}",
                        "detail": tr("{unit} did not start with the memfd filter: Arx removed the filter and started "
                                     "it again (its Landlock confinement stays)", unit=unit),
                        "why": tr("the service needs memfd_create; the filter is not proposed again for it"),
                        "target": {"unit": unit}})
    return out


def revert(pid: str) -> str:
    from arx.i18n import tr
    from arx.modules import response
    if pid == "landlock-memfd":
        return _memfd(False)
    if pid.startswith("memfd-filter:"):
        return _filter(pid.removeprefix("memfd-filter:"), False)
    unit = pid.removeprefix("landlock:")
    if not _UNIT_RE.match(unit) or not os.path.exists(os.path.join(dropin_dir(unit), DROPIN)):
        return tr("proposal {pid} is not applied", pid=pid)
    _remove(unit)
    response.record({"kind": "proposal_reverted", "detail": tr("Landlock for {unit}", unit=unit)})
    return tr("undone: Landlock for {unit} (from its next restart)", unit=unit)


CHECK_EVERY_S = 120
_check = {"at": -CHECK_EVERY_S}


def _state_path():
    from arx import config
    return config.state_dir() / "landlock.json"


REVERT_WINDOW_S = 120    # un fallo en los primeros 2 min de SU invocación puede ser de Landlock
PROVEN_AFTER_S = 600     # 10 min en marcha confinado: desde ahí ningún fallo lo quita solo


def _load_marks() -> dict:
    from arx import config
    st = config.read_json(_state_path(), {}) or {}
    if "units" not in st and any(str(k).endswith(".service") for k in st):   # el formato de antes: solo unidades
        st = {"units": {k: v for k, v in st.items() if str(k).endswith(".service")}, "reverted": {}}
    st.setdefault("units", {})
    st.setdefault("reverted", {})
    return st


def _journal(args: list[str]) -> str:
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-o", "cat", *args], capture_output=True, text=True,
                           timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout or ""


AUDIT_LOG = "/var/log/audit/audit.log"
_AUDIT_REC = re.compile(r"type=(\S+)\s+msg=audit\((\d+)(?:\.\d+)?:(\d+)\):\s*(.*)")
_ACCESS_TYPES = ("LANDLOCK_ACCESS", "1423", "UNKNOWN[1423]")
_DOMAIN_TYPES = ("LANDLOCK_DOMAIN", "1424", "UNKNOWN[1424]")


def audit_records(start: float, end: float, journal=None, log: str = AUDIT_LOG) -> list[tuple[str, str, str]]:
    """(tipo, serie, cuerpo) de los registros de auditoría del núcleo entre `start` y `end`: los de auditd y los que
    journald recibe por su transporte de auditoría. Ninguno lo puede escribir un servicio: los tipos 1423/1424 solo los
    emite el núcleo (un proceso solo puede mandar los de usuario, 1100-1199 y 2100-2999)."""
    out = []
    try:
        size = os.path.getsize(log)
        with open(log, "rb") as f:
            f.seek(max(0, size - (8 << 20)))
            for raw in textlines(f.read().decode("utf-8", "replace")):
                m = _AUDIT_REC.match(raw)
                if m and start <= int(m.group(2)) <= end:
                    out.append((m.group(1), m.group(3), m.group(4)))
    except OSError:
        pass
    journal = journal or _journal_json
    for e in journal(["_TRANSPORT=audit", "--since", f"@{int(start)}", "--until", f"@{int(end) + 1}", "-n", "5000"]):
        t = str(e.get("_AUDIT_TYPE_NAME") or e.get("_AUDIT_TYPE") or "")
        if t:
            out.append((t, str(e.get("_AUDIT_ID") or ""), str(e.get("MESSAGE") or "")))
    return out


def landlock_evidence(pids, start: float, end: float, abi: int | None = None, records=None) -> bool:
    """¿Negó Landlock algo a ESA invocación? Ronda 3 (S1): solo cuenta la auditoría del núcleo (ABI 7+, con el lanzador
    pidiendo LOG_NEW_EXEC_ON), y solo los registros de esos PID (el de la llamada, o el que creó el dominio: el lanzador
    es el proceso principal) dentro de su ventana. Nunca el diario ni los ficheros de registro del servicio: los escribe
    él, y un webshell que imprimía «Permission denied» y salía forzaba la reversión. Con ABI < 7: nunca."""
    abi = available() if abi is None else abi
    if abi < 7:
        return False
    pids = {str(int(p)) for p in pids if _int(p) > 1}
    if not pids:
        return False
    recs = audit_records(start, end) if records is None else records
    syscall_pid, accesses = {}, []
    for t, serial, body in recs:
        if t in ("SYSCALL", "1300"):
            m = re.search(r"\bpid=(\d+)", body)
            if m:
                syscall_pid[serial] = m.group(1)
        elif t in _ACCESS_TYPES and not _attacker_like(body):
            accesses.append(serial)
    # verificación final (nuevo 1): solo la llamada del PROPIO proceso principal. El dominio lo comparten los workers y
    # un webshell: cualquiera de ellos fabricaba el registro con un `exec /bin/sh` negado
    return any(syscall_pid.get(serial) in pids for serial in accesses)


_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")


def _attacker_like(body: str) -> bool:
    """Una negación de ejecución de una shell, un intérprete o algo de un temporal: lo que intenta un intruso, no lo que
    necesita el servicio para arrancar. No cuenta como evidencia."""
    if "fs.execute" not in body:
        return False
    m = re.search(r'\bpath="?([^"\s]+)', body)
    path = m.group(1) if m else ""
    base = os.path.basename(path)
    return path.startswith(_TEMP_PREFIXES) or base in SHELLS or bool(INTERPRETERS.match(base))


def _journal_json(args: list[str]) -> list[dict]:
    import json
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-o", "json", *args], capture_output=True, text=True,
                           timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for line in textlines((r.stdout or "")):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


# ── 0.1.2 · lim-red (L2-4): recuperación segura sin la auditoría de Landlock (Linux < 6.15) ─────────────────────
# Hasta ahora, con ABI < 7 un servicio que Landlock rompía tras una actualización quedaba caído hasta que actuara una
# persona: lo que el servicio imprime no prueba nada (un intruso imprime «Permission denied» y sale) y el núcleo no
# registraba las negaciones de Landlock. Pero el núcleo sí registra, con auditoría, CADA llamada que falla con EACCES,
# con su pid, su ruta o su puerto, y eso no lo escribe nadie más. Un arranque de prueba controlado por Arx:
#   1. una regla de auditoría temporal (EACCES de la cuenta del servicio) y el servicio arranca otra vez, tal cual;
#   2. de lo negado al proceso PRINCIPAL (ExecMainPID: los workers y un webshell no cuentan), fuera lo que negó SELinux
#      (su AVC va en el mismo evento) y lo que el permiso normal ya niega (se comprueba como la cuenta del servicio, sin
#      efectos: access(2) tras soltar privilegios en un hijo): lo que queda lo negó Landlock;
#   3. solo cuenta lo LEGITIMADO por algo que solo root escribe: la política vuelta a aprender ahora (la unidad, la
#      configuración de root del servicio, nginx -T) lo cubre, o es un fichero o directorio del paquete del propio
#      programa (dpkg/rpm). Entonces el confinamiento NO se quita: se amplía con eso y el servicio arranca.
# Una negación solo amplía la política si la legitima un fichero de root o del paquete, y eso solo cambia con root (una
# actualización, el administrador), el caso legítimo. Y nunca se quita nada: como mucho se añade lo que el paquete o
# root declararon. Una prueba por invocación fallida.
TRIAL_WAIT_S = 15
TRIAL_ROUNDS = 3
TRIAL_KEY = "arx-lltrial"
_SYSCALLS = {   # número → operación, por arquitectura (lo que puede negar Landlock al arrancar)
    "x86_64": {2: "open", 257: "open", 437: "open", 59: "exec", 322: "exec", 49: "bind", 42: "connect",
               83: "write", 258: "write", 87: "write", 263: "write", 82: "write", 264: "write", 316: "write",
               86: "write", 265: "write", 88: "write", 266: "write", 133: "write", 259: "write", 76: "write",
               77: "write"},
    "aarch64": {56: "open", 437: "open", 221: "exec", 281: "exec", 200: "bind", 203: "connect", 34: "write",
                35: "write", 38: "write", 276: "write", 37: "write", 36: "write", 33: "write", 45: "write",
                46: "write"},
}
_REC = re.compile(r"\b(\w+)=(\"[^\"]*\"|\S+)")


def _auditctl(args: list[str], run=None) -> bool:
    if run is None:
        if not runcmd.tool("auditctl"):
            return False
        run = lambda a: runcmd.run(["auditctl", *a], capture_output=True, text=True, timeout=15)  # noqa: E731
    try:
        r = run(args)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return getattr(r, "returncode", 1) == 0


def trial_denials(records, main_pid, machine: str | None = None, exes=()) -> list[dict]:
    """Lo negado con EACCES al proceso principal en el arranque de prueba, sin lo que negó SELinux. [{op, path|port}]
    El principal es ExecMainPID o, en un servicio Type=forking (nginx, apache), el proceso del ExecStart: hijo directo
    de systemd (ppid 1) con el programa de la unidad (`exes`). Los workers y un webshell son hijos del servicio."""
    import platform
    table = _SYSCALLS.get(machine or platform.machine(), {})
    by: dict[str, dict] = {}
    for t, serial, body in records:
        e = by.setdefault(serial, {"paths": [], "avc": False})
        kv = {k: v.strip('"') for k, v in _REC.findall(body)}
        if t in ("SYSCALL", "1300"):
            e["sc"] = kv
        elif t in ("PATH", "1302"):
            e["paths"].append(kv)
        elif t in ("CWD", "1307"):
            e["cwd"] = kv.get("cwd")
        elif t in ("SOCKADDR", "1306"):
            e["saddr"] = kv.get("saddr")
        elif t in ("AVC", "1400") or "avc:" in body:
            e["avc"] = True
    out = []
    for e in by.values():
        sc = e.get("sc") or {}
        main = str(sc.get("pid")) == str(main_pid) or (str(sc.get("ppid")) == "1" and sc.get("exe") in set(exes))
        if not main or sc.get("exit") not in ("-13", "-1", "-18", "EACCES(Permission", "EACCES", "EPERM(Operation",
                                              "EXDEV(Invalid") or e["avc"]:
            continue
        try:
            op = table.get(int(sc.get("syscall", "-1")), "other")
        except ValueError:
            op = "other"
        if op in ("bind", "connect"):
            port = None
            raw = e.get("saddr") or ""
            if len(raw) >= 8 and raw[:4] in ("0200", "0A00"):   # sockaddr_in / in6: familia (LE) y puerto (BE)
                port = int(raw[4:8], 16)
            out.append({"op": op, "port": port})
            continue
        if op == "open":
            try:
                flags = int(sc.get("a2", "0"), 16)
            except ValueError:
                flags = 0
            op = "write" if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC) else "read"
        names = [p for p in e["paths"] if p.get("name")]
        target = next((p for p in names if p.get("nametype") in ("CREATE", "DELETE", "NORMAL")), names[-1] if names else None)
        if not target:
            continue
        path = target["name"]
        if not path.startswith("/") and e.get("cwd"):
            path = os.path.normpath(os.path.join(e["cwd"], path))
        out.append({"op": op, "path": path, "create": target.get("nametype") in ("CREATE", "DELETE")})
    principals = {str(main_pid)} if main_pid and str(main_pid) != "0" else set()
    principals |= {str(e["sc"].get("pid")) for e in by.values()
                   if e.get("sc") and str(e["sc"].get("ppid")) == "1" and e["sc"].get("exe") in set(exes)}
    out += _landlock_records(records, exes, principals)
    seen, uniq = set(), []
    for d in out:
        k = (d["op"], d.get("path"), d.get("port"))
        if k not in seen:
            seen.add(k)
            uniq.append(d)
    return uniq[:64]


_BLOCKER_OP = (("fs.execute", "exec"), ("fs.read_file", "read"), ("fs.read_dir", "read"), ("net.bind", "bind"),
               ("net.connect", "connect"), ("fs.", "write"))


def _landlock_records(records, exes=(), pids=None) -> list[dict]:
    """Con ABI 7+, lo que registra el PROPIO Landlock (LANDLOCK_ACCESS, 1423) en los dominios que creó el lanzador de
    la unidad (LANDLOCK_DOMAIN «allocated», 1424, con el programa del lanzador o el de la unidad y, revisión ronda 2,
    creado por el proceso principal: `pids`, el ExecMainPID o el hijo de systemd de las llamadas registradas; otro
    proceso con el mismo programa no aporta nada). Es la negación de Landlock en persona: no hace falta comprobar el
    permiso normal. Lo legitimado se sigue exigiendo igual."""
    ours, access = set(), []
    for t, _serial, body in records:
        kv = {k: v.strip('"') for k, v in _REC.findall(body)}
        if t in _DOMAIN_TYPES and kv.get("status") == "allocated" and kv.get("exe") in set(exes) and \
                (pids is None or str(kv.get("pid")) in pids):
            ours.add(kv.get("domain"))
        elif t in _ACCESS_TYPES:
            access.append(kv)
    out = []
    for kv in access:
        if kv.get("domain") not in ours:
            continue
        blocker = kv.get("blockers", "").split(",")[0]
        op = next((o for prefix, o in _BLOCKER_OP if blocker.startswith(prefix)), None)
        if op in ("bind", "connect"):
            try:
                out.append({"op": op, "port": int(kv.get("dest") or kv.get("src") or 0) or None, "landlock": True,
                            **({"proto": "udp"} if "udp" in blocker else {})})
            except ValueError:
                continue
        elif op and kv.get("path", "").startswith("/"):
            out.append({"op": op, "path": kv["path"], "create": blocker in ("fs.make_reg", "fs.make_dir",
                                                                             "fs.remove_file", "fs.remove_dir"),
                        "landlock": True})
    return out


def dac_allows(path: str, op: str, uid: int, gid: int, groups=()) -> bool | None:
    """¿Lo dejaría el permiso normal a esa cuenta? En un hijo que suelta privilegios y pregunta access(2): sin efectos.
    None si no se puede saber."""
    if not hasattr(os, "fork"):
        return None
    target = path if os.path.exists(path) or op != "write" else os.path.dirname(path) or "/"
    mode = {"write": os.W_OK, "exec": os.X_OK, "read": os.R_OK}.get(op, os.R_OK)
    if op == "write" and target != path:
        mode = os.W_OK | os.X_OK
    try:
        pid = os.fork()
    except OSError:
        return None
    if pid == 0:   # pragma: no cover - en el hijo
        try:
            os.setgroups(list(groups))
            os.setgid(gid)
            os.setuid(uid)
            os._exit(0 if os.access(target, mode) else 1)
        except BaseException:  # noqa: BLE001
            os._exit(2)
    _p, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8
    return {0: True, 1: False}.get(code)


def _covers(policy: dict, d: dict) -> bool:
    """¿Lo cubre esta política? (una ruta con ese derecho, o un puerto)"""
    if d["op"] in ("bind", "connect"):   # revisión: TCP y UDP por separado (nginx con QUIC escucha el 443 en los dos)
        key = ("udp_" if d.get("proto") == "udp" else "") + d["op"]
        return d.get("port") in (policy.get(key) or [])
    right = {"write": FS_WRITE_FILE | FS_MAKE_REG, "exec": FS_EXECUTE, "read": FS_READ_FILE}.get(d["op"], 0)
    path = d["path"]
    for p, access in policy.get("paths") or []:
        if int(access) & right and (path == p or path.startswith(p.rstrip("/") + "/")):
            return True
    return False


def _package_legit(d: dict, main_exe: str, package_of=None) -> bool:
    """¿Es un fichero (o, al crear, un directorio) del mismo paquete que el programa del servicio? (dpkg/rpm: de root)"""
    if d["op"] not in ("write", "exec", "read") or not main_exe:
        return False
    if package_of is None:
        from arx.modules import provenance
        package_of = provenance.package_of
    try:
        mine = package_of(os.path.realpath(main_exe))
        what = d["path"] if not d.get("create") else os.path.dirname(d["path"])
        return bool(mine) and package_of(what) == mine
    except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, no se legitima nada
        return False


def heal_plan(denials: list[dict], old: dict, new: dict | None, main_exe: str, dac=None,
              package_of=None) -> tuple[list[dict], list[dict]]:
    """(lo legitimado que Landlock negó, lo demás que Landlock negó). `dac(d) -> bool|None`."""
    legit, rest = [], []
    # abrir para escribir o ejecutar puede pedir también leer, y el gancho no dice cuál faltó: se miran los dos
    reading = int(old.get("handled_fs", 0)) & FS_READ_FILE
    denials = [x for d in denials for x in ((d, dict(d, op="read")) if d.get("reads") and reading else (d,))]
    for d in denials:
        if d.get("unsure"):
            rest.append(d)     # no se sabe con seguridad qué ruta era: lo decide una persona
            continue
        if d["op"] not in ("bind", "connect") and not d.get("landlock"):
            if dac is not None and dac(d) is not True:
                continue   # lo niega el permiso normal (o no se sabe): no es de Landlock
        if _covers(old, d):
            continue       # ya estaba permitido: esa negación no es de esta política
        if (new and _covers(new, d)) or _package_legit(d, main_exe, package_of):
            legit.append(d)
        else:
            rest.append(d)
    return legit, rest


def _merged(old: dict, new: dict) -> dict:
    """Lo de antes MÁS lo vuelto a aprender: nunca se quita nada (con el servicio caído, lo que aprende de sus procesos
    —sus puertos en escucha, lo que tiene abierto— sale vacío; lo encontró el lab: nginx perdía su bind al 80)."""
    rights: dict[str, int] = {}
    for p, a in [*(old.get("paths") or []), *(new.get("paths") or [])]:
        rights[p] = rights.get(p, 0) | int(a)
    out = dict(old, **new)
    out["paths"] = [[p, a] for p, a in rights.items()]
    out["handled_fs"] = int(old.get("handled_fs", 0)) | int(new.get("handled_fs", 0))
    for k in ("bind", "connect", "udp_bind", "udp_connect", "touch", "reads"):
        if old.get(k) is not None or new.get(k) is not None:
            out[k] = sorted(set(old.get(k) or []) | set(new.get(k) or []))
    return out


def _covering(policy: dict, d: dict) -> list | None:
    """La regla de `policy` que cubre esa negación (la más estrecha), o None."""
    right = {"write": FS_WRITE_FILE | FS_MAKE_REG, "exec": FS_EXECUTE, "read": FS_READ_FILE}.get(d.get("op"), 0)
    best = None
    for p, access in policy.get("paths") or []:
        if int(access) & right and (d.get("path") == p or str(d.get("path", "")).startswith(p.rstrip("/") + "/")):
            if best is None or len(p) > len(best[0]):
                best = [p, int(access)]
    return best


def _widened(new: dict, legit: list[dict], learned: dict | None = None) -> dict:
    """Revisión #6: la política de ANTES (`new`) más exactamente lo legitimado: la regla de la política vuelta a
    aprender (`learned`) que cubre cada negación, o el fichero o el directorio del paquete. Lo demás que se aprendió de
    nuevo (las escrituras en las raíces web) no entra."""
    out = dict(new, paths=[list(p) for p in new.get("paths") or []])
    for d in legit:
        if _covers(out, d):
            continue
        if d["op"] in ("bind", "connect"):
            key = ("udp_" if d.get("proto") == "udp" else "") + d["op"]
            if d.get("port"):
                out[key] = sorted(set(out.get(key) or []) | {int(d["port"])})
            continue
        rule = _covering(learned, d) if learned else None
        if rule:
            out["paths"].append(rule)
            continue
        if d["op"] == "exec":
            out["paths"].append([d["path"], int(FS_EXECUTE)])
        elif d["op"] == "write":
            out["paths"].append([os.path.dirname(d["path"]) if d.get("create") or not os.path.isdir(d["path"])
                                 else d["path"], int(WRITE_RIGHTS)])
        elif d["op"] == "read":
            out["paths"].append([d["path"], int(FS_READ_FILE | FS_READ_DIR)])
    return out


class Measured(list):
    """Lo negado en una prueba que lo midió entero: vacía, Landlock no negó nada. `running`: el servicio arrancó."""
    running = False


def _trial(unit: str, show: dict, run=None, records=None, wait=time.sleep) -> list[dict] | None:
    """El arranque de prueba: reinicio y lectura de lo negado. None si no se pudo. Con el registro de Landlock (ABI 7+), por
    la auditoría del núcleo, con una regla temporal; sin él, por los propios ganchos de Landlock (landtrace), que no
    necesitan auditoría. Cada vía suple a la otra."""
    from arx.modules import auditnl, landtrace
    live = records is None and run is None
    trace = landtrace.start(unit) if live and available() < 7 else None
    if trace is not None:
        return _traced_trial(unit, trace, wait)
    if live and (auditnl.status() or {}).get("failure") == 2:
        # revisión (ronda 2): con «-f 2» un registro perdido es un pánico del núcleo; una prueba no lo arriesga
        trace = landtrace.start(unit)
        return None if trace is None else _traced_trial(unit, trace, wait)
    import pwd
    user = show.get("User") or "root"
    try:
        uid = pwd.getpwnam(user).pw_uid if not user.isdigit() else int(user)
    except KeyError:
        return None
    rule = ["-F", "arch=b64", "-S", "all", "-F", "exit=-EACCES", "-F", f"uid={uid}", "-F", "ppid=1", "-k", TRIAL_KEY]
    # 0.1.2 · lim-red (L2-4): la auditoría del núcleo por netlink (auditnl), sin auditd: la regla, encender la
    # auditoría si estaba apagada (y dejarla como estaba) y leer el multicast que también lee journald. auditctl y sus
    # ficheros quedan como otra vía, no como requisito
    via_nl = records is None and run is None and auditnl.available()
    data, reader, held = None, None, None
    datas: list = []
    if via_nl:
        auditnl.remove_key(TRIAL_KEY)   # lo que quedara de una prueba interrumpida
        auditnl.restore_held()
        # EACCES (lo de Landlock y del permiso normal), EPERM y EXDEV (REFER de Landlock), solo del principal (ppid 1);
        # con «-a task,never» (Fedora, Amazon Linux 2023), ese «never» fuera mientras dura la prueba (#7), y la
        # auditoría encendida si estaba apagada: las dos cosas apuntadas antes en disco
        datas = [auditnl.rule_data(uid, TRIAL_KEY, e) for e in (-13, -1, -18)]
        held = auditnl.hold(True)
        added = [d for d in datas if auditnl.rule(True, d)] if held is not None else []
        if held is None or len(added) < len(datas):
            for d in added:
                auditnl.rule(False, d)
            auditnl.release(held)
            via_nl = False
        else:
            data = datas
            reader = auditnl.Reader(TRIAL_KEY).__enter__()
    if not via_nl and records is None and not _auditctl(["-a", "always,exit", *rule], run):
        return None
    start = time.time()
    try:
        _start_once(unit, wait)
    finally:
        if via_nl:
            reader.__exit__(None, None, None)
            for d in data:
                auditnl.rule(False, d)
            auditnl.release(held)
        elif records is None:
            _auditctl(["-d", "always,exit", *rule], run)
    st = _show(unit, ("ActiveState", "SubState", "ExecMainPID"))
    if st.get("ActiveState") == "active" and st.get("SubState") == "running":
        return []   # arrancó: no era Landlock (o algo pasajero)
    if via_nl:
        recs = list(reader.records)
    else:
        recs = records if records is not None else [r for r in audit_records(start - 1, time.time() + 1)]
    return trial_denials(recs, st.get("ExecMainPID"), exes=_trial_exes(unit))


def _trial_exes(unit: str) -> set[str]:
    return {os.path.realpath(x) for x in (_orig_exe(unit), sys.executable, _launcher_python(unit)) if x}


def _start_once(unit: str, wait=time.sleep) -> None:
    """Lo reinicia y espera a ver en qué queda."""
    from arx.modules import noexec
    start = time.monotonic()
    # revisión #5: sin reset-failed (anularía StartLimitBurst: un bucle de reinicios con la venia de Arx)
    noexec._systemctl("restart", unit)
    for _ in range(int(TRIAL_WAIT_S / 0.5)):
        st = _show(unit, ("ActiveState", "SubState", "ExecMainPID", "ExecMainCode"))
        if st.get("ActiveState") in ("failed", "inactive") or st.get("SubState") in ("auto-restart", "running"):
            if st.get("SubState") != "running" or time.monotonic() - start > 3:
                break
        wait(0.5)


def _traced_trial(unit: str, trace, wait=time.sleep) -> list[dict] | None:
    """La prueba, con lo que negaron los ganchos de Landlock mientras duró. None si no se vio arrancar a nadie de la unidad o
    si se perdió algo y de lo que hay no sale nada."""
    from arx.modules import landtrace
    try:
        _start_once(unit, wait)
        records, lost, watched = trace.read()
    except (OSError, ValueError):
        return None
    finally:
        trace.close()
    st = _show(unit, ("ActiveState", "SubState", "ExecMainPID", "Delegate"))
    # en un grupo delegado, lo suyo puede estar en grupos de dentro, que no llevan el nombre de la unidad
    whole = watched > 0 and not lost and trace.grouped and st.get("Delegate") != "yes" and \
        available() <= landtrace.KNOWN_ABI
    if st.get("ActiveState") == "active" and st.get("SubState") == "running":
        if not whole or records:   # arrancó, pero algo se le negó o no se vio todo: no dice nada
            return []
        out = Measured()
        out.running = True
        return out
    exes = {landtrace.ident(x) for x in _trial_exes(unit)} - {None}
    found = landtrace.denials(records, st.get("ExecMainPID"), exes)
    if found:
        return found[:64]
    return Measured() if whole and not records else None


def _launcher_python(unit: str) -> str:
    """El python con que el drop-in de Arx arranca el lanzador de esta unidad."""
    try:
        with open(os.path.join(dropin_dir(unit), DROPIN), encoding="utf-8", newline="\n") as f:
            m = re.search(r"^ExecStart=[-+!:]*(\S+) -I ", f.read(), re.M)
    except OSError:
        return ""
    return m.group(1) if m else ""


def _orig_exe(unit: str) -> str:
    """El programa de la unidad SIN el lanzador (con el drop-in, ExecStart es el python del lanzador: legitimar por
    el paquete de python sería legitimar cualquier cosa de python)."""
    es = package_exec_start(unit)
    if not es:
        return ""
    import shlex
    try:
        prog = shlex.split(es[1])[0]
    except (ValueError, IndexError):
        return ""
    return os.path.realpath(ll_which(prog))


def _apply_policy(unit: str, policy: dict) -> bool:
    """Escribe el lanzador con esta política (el drop-in no cambia) y recarga systemd."""
    from arx.modules import noexec
    text = launcher_text(policy)
    if text is None:
        return False
    _write(os.path.join(dropin_dir(unit), LAUNCHER), text, 0o644)
    r = noexec._systemctl("daemon-reload")
    return bool(r and r.returncode == 0)


def sweep(now: float | None = None, journal=None) -> list[dict]:
    """Un servicio confinado que NO arranca por culpa de Landlock se devuelve a como estaba, una vez (con
    aviso). Revisión 0.1.2, S1: antes bastaba con que estuviera «failed», y un webshell con `kill -9 $MAINPID` le
    quitaba el confinamiento. Ahora hacen falta las cuatro cosas:
      · que falle (failed, o en bucle de Restart=: auto-restart o más reinicios que al aplicarlo) sin haber estado sano
        nunca PROVEN_AFTER_S seguidos confinado (lo que arrancó bien y cae después no es Landlock: es otra cosa);
      · que su programa terminara solo (ExecMainCode 1: exited), no por una señal ni un volcado;
      · que fallara en los primeros REVERT_WINDOW_S de esa invocación;
      · que el diario muestre la negación de Landlock (auditoría del núcleo con ABI 7+, o EACCES/EPERM tras el aviso
        del lanzador).
    Si falla sin esa evidencia, se avisa y se deja: lo decide el operador. Revertido una vez, no se vuelve a proponer."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import noexec, response
    now = time.monotonic() if now is None else now
    out: list[dict] = []
    if now - _check["at"] < CHECK_EVERY_S:
        return out
    _check["at"] = now
    units = [pid.removeprefix("landlock:") for pid in applied() if pid.startswith("landlock:")]
    if not units:
        return out
    st = _load_marks()
    dirty = False
    for unit in units:
        mark = st["units"].setdefault(unit, {"at": int(time.time()), "invocation": "", "nrestarts": 0})
        show = _show(unit, ("ActiveState", "SubState", "Result", "NRestarts", "InvocationID", "ExecMainCode", "ExecMainPID",
                            "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
                            "ActiveEnterTimestampMonotonic", "MainPID"))
        if not show:
            continue
        dirty |= _follow_exec_start(unit, mark)
        mono = time.monotonic()
        state, sub = show.get("ActiveState"), show.get("SubState")
        since_active = mono - _int(show.get("ActiveEnterTimestampMonotonic")) / 1e6
        if state == "active" and sub == "running" and since_active >= PROVEN_AFTER_S and not mark.get("proven"):
            mark["proven"] = int(time.time())
            dirty = True
        if state == "active" and sub == "running" and not mark.get("listened") and _listen_ports(unit):
            mark["listened"] = int(time.time())   # nuevo 1: una invocación confinada llegó a escuchar: arrancó sana
            dirty = True
        stale = _stale_binary(show.get("MainPID"))
        if stale and mark.get("stale_told") != show.get("InvocationID"):
            mark["stale_told"] = show.get("InvocationID")
            dirty = True
            out.append({"sev": "med", "kind": "landlock_stale", "fp_key": f"landlock_stale|{unit}",
                        "detail": tr("{unit} runs a program that was replaced on disk: its Landlock rules still point to "
                                     "the old one, so a hot upgrade (USR2) would be denied", unit=unit),
                        "why": tr("restart it so the confinement follows the new program:  systemctl restart {unit}",
                                  unit=unit),
                        "target": {"unit": unit}})
        ran = (_int(show.get("ExecMainExitTimestampMonotonic")) - _int(show.get("ExecMainStartTimestampMonotonic"))) / 1e6
        quick = 0 <= ran <= REVERT_WINDOW_S
        restarted = _int(show.get("NRestarts")) > _int(mark.get("nrestarts"))
        if _int(show.get("NRestarts")) != _int(mark.get("nrestarts")):
            mark["nrestarts"] = _int(show.get("NRestarts"))   # ronda 3 (O6): cada reinicio se mira una sola vez
            dirty = True
        # fallar al arrancar (failed, o reinicios automáticos de vidas cortas); un reinicio tras días funcionando, no
        failing = state == "failed" or ((sub == "auto-restart" or restarted) and quick)
        if not failing:
            continue
        inv = show.get("InvocationID", "")
        exited = show.get("ExecMainCode") == "1"
        abi = available()
        wall_start = time.time() - (mono - _int(show.get("ExecMainStartTimestampMonotonic")) / 1e6)
        landlock = (not mark.get("proven") and not mark.get("listened") and exited and quick and
                    landlock_evidence([show.get("ExecMainPID") or show.get("MainPID")], wall_start - 2,
                                      wall_start + max(ran, 0) + 5, abi, records=journal))
        if not landlock and exited and quick and not mark.get("proven") and not mark.get("listened") \
                and _trial_due(unit, mark, inv):
            # 0.1.2 · lim-red (L2-4): sin la auditoría de Landlock (ABI < 7, o con ella pero la auditoría del núcleo
            # apagada: entonces no hay registros), el arranque de prueba controlado por Arx, que la enciende un momento
            mark.update(trial=inv, trial_key=_policy_key(unit), trial_at=int(time.time()))
            dirty = True
            healed = _quiet_trial(unit, show)
            mark["trial_inv"] = _show(unit, ("InvocationID",)).get("InvocationID", "")   # la de la propia prueba
            mark.pop("cleared", None)
            if healed is not None and healed.get("kind") == "landlock_cleared":
                mark["cleared"] = mark["trial_key"]       # medido con esta política: no se repite la duda en cada reinicio
            if healed is not None:
                out.append(healed)
                if healed.get("kind") == "landlock_healed":
                    continue
        if not landlock:
            if mark.get("told") != inv and mark.get("cleared", "-") != _policy_key(unit):   # una vez por invocación: que lo mire una persona
                mark["told"] = inv
                dirty = True
                out.append({
                    "sev": "high", "kind": "landlock_suspect", "fp_key": f"landlock_suspect|{unit}|{inv}",
                    "detail": tr("{unit}, confined by Landlock, is failing ({state}, {result}), with nothing showing that "
                                 "Landlock caused it: the confinement stays", unit=unit, state=sub or state,
                                 result=show.get("Result") or "?"),
                    "why": (tr("Arx removes the confinement by itself only with the kernel's Landlock audit for that "
                               "very process (Linux 6.15+), never because of what the service prints. If it is "
                               "Landlock:  arx proposals revert landlock:{unit}", unit=unit) if abi >= 7 else
                            tr("Arx tries one start a day watching what Landlock denies, and only widens the "
                               "confinement with what the package or root's configuration declares; what the "
                               "service prints is not proof. Look at journalctl -u {unit}; if it is Landlock:  arx proposals revert "
                               "landlock:{unit}", unit=unit)),
                    "target": {"unit": unit, "result": show.get("Result"), "substate": sub}})
            continue
        _remove(unit)
        st["units"].pop(unit, None)
        st["reverted"][unit] = int(time.time())
        dirty = True
        noexec._systemctl("reset-failed", unit)
        started = noexec._systemctl("restart", unit)
        response.record({"kind": "proposal_reverted", "detail": tr("Landlock for {unit}", unit=unit),
                         "result": "auto"})
        out.append({
            "sev": "high", "kind": "landlock_reverted",
            "detail": tr("{unit} failed to start confined by Landlock: Arx removed the confinement and started it "
                         "again ({state})", unit=unit,
                         state=tr("running") if started and started.returncode == 0 else tr("still failing")),
            "why": tr("something it needs was not in what Arx learned (a program, a directory, a port): look at "
                      "journalctl -u {unit} for 'Permission denied' and propose it again later", unit=unit),
            "target": {"unit": unit}, "fp_key": f"landlock_reverted|{unit}"})
    if dirty:
        config.write_json(_state_path(), st)
    try:
        out += filter_sweep()
    except Exception:  # noqa: BLE001 - el filtro de memfd no deja sin mirar lo demás
        pass
    return out


def _policy_key(unit: str) -> str:
    import hashlib
    try:
        with open(os.path.join(dropin_dir(unit), LAUNCHER), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return ""


def _trial_due(unit: str, mark: dict, inv: str) -> bool:
    """Revisión #5: una prueba por unidad y versión de política (y como mucho una al día); nunca por la invocación que
    abrió la propia prueba, ni para un servicio de un solo disparo (se volvería a ejecutar)."""
    if inv and inv in (mark.get("trial"), mark.get("trial_inv")):
        return False
    if mark.get("trial_key") == _policy_key(unit) and time.time() - float(mark.get("trial_at") or 0) < 86400:
        return False
    if _show(unit, ("Type",)).get("Type") == "oneshot":
        return False
    return True


def _quiet_trial(unit: str, show: dict) -> dict | None:
    try:
        return trial_and_heal(unit, show)
    except Exception:  # noqa: BLE001 - la prueba nunca tumba el barrido: queda el aviso de siempre
        return None


def trial_and_heal(unit: str, show: dict, run=None, records=None, dac=None, package_of=None,
                   rebuild=None) -> dict | None:
    """La prueba y, si lo negado está legitimado, la ampliación. Un hallazgo (curado o con lo negado) o None."""
    import pwd

    from arx.i18n import tr
    from arx.modules import noexec, response
    denials = _trial(unit, show, run, records)
    if denials is None:
        return None
    if not denials and isinstance(denials, Measured):
        return _cleared(unit, denials.running)
    try:
        with open(os.path.join(dropin_dir(unit), LAUNCHER), encoding="utf-8", newline="\n") as f:
            m = re.search(r"^POLICY = (\{.*\})$", f.read(), re.M)
        import ast
        old = ast.literal_eval(m.group(1)) if m else {}
    except (OSError, ValueError, SyntaxError):
        old = {}
    new, _why = (rebuild or build_policy)(unit)
    if new:
        new = _merged(old, new)
    user = show.get("User") or "root"
    try:
        pw = pwd.getpwnam(user)
        creds = (pw.pw_uid, pw.pw_gid, os.getgrouplist(user, pw.pw_gid))
    except KeyError:
        creds = (0, 0, [])
    dac = dac or (lambda d: dac_allows(d["path"], d["op"], *creds))
    main_exe = _orig_exe(unit)
    legit, rest = heal_plan(denials, old, new, main_exe, dac, package_of)
    shown = ", ".join(f"{d['op']} {d.get('path') or d.get('port')}" for d in (legit + rest)[:6])
    if legit and new:
        policy = _widened(old or new, legit, new)
        if not _apply_policy(unit, policy):
            return None
        started = noexec._systemctl("restart", unit)
        for _round in range(TRIAL_ROUNDS - 1 if records is None else 0):
            # lo siguiente que necesite (un servicio se para en la primera negación): otra prueba, otra ampliación
            time.sleep(1.5)
            st = _show(unit, ("ActiveState", "SubState"))
            if st.get("ActiveState") == "active":
                break
            more = _trial(unit, show, run, None) or []
            more_legit, more_rest = heal_plan(more, policy, new, main_exe, dac, package_of)
            if not more_legit:
                rest += more_rest
                break
            legit += more_legit
            policy = _widened(policy, more_legit, new)
            if not _apply_policy(unit, policy):
                break
            started = noexec._systemctl("restart", unit)
        shown = ", ".join(f"{d['op']} {d.get('path') or d.get('port')}" for d in legit[:6])
        response.record({"kind": "landlock_healed", "detail": unit, "result": shown[:300]})
        return {"sev": "med", "kind": "landlock_healed", "fp_key": f"landlock_healed|{unit}|{shown[:80]}",
                "detail": tr("{unit} did not start confined: a trial start watched in the kernel showed Landlock "
                             "denied {what}, which its package or root's configuration declares. Arx widened the "
                             "confinement with exactly that (it stays confined) and started it again ({state})",
                             unit=unit, what=shown,
                             state=tr("running") if started and started.returncode == 0 else tr("still failing")),
                "why": tr("an update needed something new; nothing was removed from the confinement"),
                "target": {"unit": unit, "added": legit[:16]}}
    if rest or denials:
        return {"sev": "high", "kind": "landlock_suspect", "fp_key": f"landlock_trial|{unit}|{shown[:80]}",
                "detail": tr("{unit} does not start confined. A trial start watched in the kernel shows Landlock "
                             "denied: {what}; neither its package nor root's configuration declares it, so the "
                             "confinement stays", unit=unit, what=shown or "-"),
                "why": tr("an intruder with the service's account can make it fail and ask for anything, but not "
                          "make a package or root's configuration declare it. If it is legitimate:  arx proposals "
                          "revert landlock:{unit}", unit=unit),
                "target": {"unit": unit, "denied": (legit + rest)[:16]}}
    return None


def _cleared(unit: str, running: bool) -> dict:
    """La prueba midió lo que negaba Landlock y no negó nada: la causa es otra."""
    from arx.i18n import tr
    return {"sev": "med", "kind": "landlock_cleared", "fp_key": f"landlock_cleared|{unit}",
            "detail": (tr("{unit}, confined by Landlock, was failing. Arx started it once more while watching what "
                          "Landlock answers: it denied nothing, and the service is running", unit=unit) if running else
                       tr("{unit}, confined by Landlock, is failing for another reason: in a trial start, watched at "
                          "Landlock itself, Landlock denied nothing", unit=unit)),
            "why": tr("removing the confinement would not fix it. The service says why in:  journalctl -u {unit}",
                      unit=unit),
            "target": {"unit": unit, "running": running}}


def _stale_binary(main_pid) -> bool:
    try:
        return os.readlink(f"/proc/{int(main_pid)}/exe").endswith(" (deleted)") if _int(main_pid) > 1 else False
    except (OSError, ValueError):
        return False


def package_exec_start(unit: str, text: str | None = None) -> tuple[str, str] | None:
    """El ExecStart de la unidad SIN el drop-in de Arx (el del paquete, y lo que haya añadido el administrador)."""
    if text is None:
        try:
            r = runcmd.run(["systemctl", "cat", unit], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode != 0:
            return None
        text = r.stdout
    keep, skipping = [], False
    for line in textlines(text):
        if line.startswith("# /"):
            skipping = line.rstrip().endswith("/" + DROPIN)
        if not skipping:
            keep.append(line)
    return parse_exec_start("\n".join(keep))


def _follow_exec_start(unit: str, mark: dict, text: str | None = None) -> bool:
    """Si el paquete cambia su ExecStart (otra opción en una actualización), el drop-in lo sigue con la misma
    política: no es aflojar nada, y congelar el ExecStart viejo podía romper el servicio (O6)."""
    import sys

    from arx.modules import noexec, response
    cur = package_exec_start(unit, text)
    if not cur or not mark.get("exec_start") or list(cur) == list(mark["exec_start"]):
        return False
    dropin = os.path.join(dropin_dir(unit), DROPIN)
    try:
        with open(dropin, encoding="utf-8", newline="\n") as f:
            old = f.read()
    except OSError:
        return False
    m = re.search(r"^ExecStart=[-+!:]*(\S+) -I ", old, re.M)
    python = m.group(1) if m else (sys.executable or "/usr/bin/python3")
    _write(dropin, dropin_text(unit, cur[0], cur[1], python), 0o644)
    noexec._systemctl("daemon-reload")
    mark["exec_start"] = list(cur)
    response.record({"kind": "landlock_followed", "detail": unit, "result": cur[1][:200]})
    return True
