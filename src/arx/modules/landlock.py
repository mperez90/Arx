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

Lo que NO hace (dicho en la propuesta): las LECTURAS no se limitan (no se sabe todo lo que un servicio lee: limitarlas lo
rompería), ni UDP (hasta ABI 10), ni las direcciones IP (Landlock solo sabe de puertos), ni un `include()` de PHP de un
fichero subido (eso es leer). systemd todavía no tiene una directiva para Landlock (`LandlockConfig=`, PR #39174,
borrador sin fusionar a 2026-12): por eso el lanzador.

El lanzador se escribe junto al drop-in (`/etc/systemd/system/<unidad>.d/arx-landlock.py`) y no depende de Arx: si Arx
se actualiza o se desinstala, el servicio sigue arrancando. Lleva la política dentro y hace solo esto: pregunta la ABI,
recorta lo que el kernel no conoce («best effort», como pide la documentación del kernel), crea el ruleset, añade las
reglas, pone `no_new_privs` si hace falta y `landlock_restrict_self`, y ejecuta el programa original. Si el kernel no
tiene Landlock (o está desactivado al arrancar), lo dice en el diario del servicio y arranca SIN confinar: el
servicio nunca se queda caído por esto (falla abierto, con aviso). Si aun así el servicio falla al arrancar tras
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

DROPIN = "90-arx-landlock.conf"
LAUNCHER = "arx-landlock.py"
UNITS_DIR = "/etc/systemd/system"
_UNIT_RE = re.compile(r"^[A-Za-z0-9_.:\\-]{1,200}\.service$")     # sin plantillas (@): un drop-in por instancia
SKIP_UNITS = re.compile(r"^(ssh|sshd|arx|arx-.*|systemd-.*|dbus|cron|crond|atd|getty|serial-getty|docker|containerd|"
                        r"kubelet|crio|podman|libvirtd|snapd)\.service$")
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
FILE_ONLY = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV   # lo que vale en una regla de fichero
PR_SET_NO_NEW_PRIVS = 38
O_PATH = getattr(os, "O_PATH", 0o10000000)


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
    attr = ctypes.create_string_buffer(struct.pack("=QQ", handled_fs, handled_net)[:size], size)
    rfd = libc.syscall(ctypes.c_long(SYS_CREATE), attr, ctypes.c_size_t(size), ctypes.c_uint32(0))
    if rfd < 0:
        return False, "landlock_create_ruleset failed (errno %d)" % ctypes.get_errno()
    try:
        for kind, what, allowed in rules:
            if kind == RULE_PATH_BENEATH:
                try:
                    pfd = os.open(what, O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue        # lo que no existe en este arranque no hace falta permitirlo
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
        if libc.syscall(ctypes.c_long(SYS_RESTRICT), ctypes.c_long(rfd), ctypes.c_uint32(0)) < 0:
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


def ll_main(policy, argv):
    """El lanzador: `… -- programa args`. Confina y ejecuta; sin Landlock, avisa y ejecuta igual."""
    if "--" in argv:
        argv = argv[argv.index("--") + 1:]
    if not argv:
        sys.stderr.write("arx-landlock: no program to run\n")
        return 2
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
           "/dev/kmsg", "/dev/pts", "/dev/ptmx")


def _show(unit: str, props: tuple[str, ...]) -> dict[str, str]:
    try:
        r = subprocess.run(["systemctl", "show", unit, *(f"--property={p}" for p in props)], capture_output=True,
                           text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if r.returncode != 0:
        return {}
    return {k: v for k, _, v in (line.partition("=") for line in r.stdout.splitlines()) if k}


def exec_start(unit: str) -> tuple[str, str] | None:
    """(prefijos, el ExecStart crudo) de la unidad, tal como lo escribió su autor (comillas y especificadores incluidos),
    o None si no se puede envolver: varios ExecStart, el prefijo «@» (otro argv[0]) o nada."""
    try:
        r = subprocess.run(["systemctl", "cat", unit], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return parse_exec_start(r.stdout)


def parse_exec_start(text: str) -> tuple[str, str] | None:
    current: list[str] = []
    section = ""
    lines = text.splitlines()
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
    """Los programas y lo que el kernel abre para ejecutarlos: su cargador ELF o el intérprete de su shebang."""
    from arx.modules import execwatch
    out: list[str] = []
    for p in paths:
        if not p or not str(p).startswith("/") or p in out:
            continue
        out.append(p)
        progs = [p] + sorted(execwatch._interpreters(p))   # un script: su intérprete (y lo que lanza env)
        for prog in progs:
            if prog not in out:
                out.append(prog)
            interp = _elf_interp(prog)
            if interp and interp not in out:
                out.append(interp)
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
                with open(f"/proc/{pid}/fdinfo/{fd}", encoding="ascii", errors="replace") as f:
                    flags = next((int(line.split()[1], 8) for line in f if line.startswith("flags:")), 0)
            except (OSError, ValueError, StopIteration):
                continue
            if flags & (os.O_WRONLY | os.O_RDWR):
                out.add(os.path.dirname(target.removesuffix(" (deleted)")))
    return out


def _unit_pids(unit: str) -> list[int]:
    from arx.modules import response
    path = None
    try:
        for line in open(f"/proc/{_show(unit, ('MainPID',)).get('MainPID', '0')}/cgroup", encoding="utf-8"):
            if line.startswith("0::"):
                path = line.strip()[3:]
    except (OSError, ValueError):
        return []
    try:
        with open(f"{response.CGROUP_FS}{path}/cgroup.procs", encoding="ascii") as f:
            return [int(x) for x in f.read().split()[:256] if x.isdigit()]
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
    if not _UNIT_RE.match(unit) or SKIP_UNITS.match(unit):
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
    if es is None:
        return None, "its ExecStart cannot be wrapped (several commands, or the @ prefix)"
    main = re.search(r"path=(\S+)", show.get("ExecStart", ""))
    main_exe = main.group(1) if main else None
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
    # los directorios de la web donde el servidor web ya escribe (subidas, cachés): donde tiene ficheros suyos
    try:
        from arx import config
        state = config.read_json(webroots._state_path(), {}) or {}
        web = webroots._web_uids()
        user_uid = None
        if show.get("User"):
            import pwd
            user_uid = pwd.getpwnam(show["User"]).pw_uid
        for s in state.values():
            for f, uid in (s.get("files") or {}).items() if isinstance(s, dict) else ():
                if uid in web and (user_uid is None or uid == user_uid):
                    writes.add(os.path.dirname(f))
    except Exception:  # noqa: BLE001 - sin la web, lo demás
        pass
    execute = _executables([e for e in [main_exe, *execs] if e])
    as_root = show.get("User") in ("", "root", "0")
    if not as_root and _setid(execute):
        # sin root, Landlock exige no_new_privs, y con él un SUID/SGID que el servicio usa (postdrop, sendmail) fallaría
        return None, "it runs set-user or set-group programs and does not start as root"
    paths = [[p, int(WRITE_RIGHTS)] for p in sorted(w for w in writes if w.startswith("/") and w != "/")]
    paths += [[d, int(FS_WRITE_FILE | FS_TRUNCATE)] for d in DEVICES] + [["/proc", int(FS_WRITE_FILE)]]
    paths += [[e, int(FS_EXECUTE)] for e in execute]
    listen = _listen_ports(unit)
    connect = sorted(set(egress) | set(_local_listen_ports()) | {53})
    policy = {"v": 1, "unit": unit, "handled_fs": int(HANDLED), "paths": paths, "net": True, "bind": listen,
              "connect": connect, "nnp": not as_root, "at": int(time.time())}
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
            with open(__file__, encoding="utf-8") as f:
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


def proposals() -> list[dict]:
    """Una propuesta por servicio expuesto que Arx conoce lo bastante y que aún no está confinado."""
    from arx.i18n import tr
    from arx.modules import noexec
    abi = available()
    if abi < 1:
        return []
    out = []
    for unit, ports in sorted(noexec.exposed_units().items()):
        if os.path.exists(os.path.join(dropin_dir(unit), DROPIN)):
            continue
        policy, _why = build_policy(unit)
        if not policy:
            continue
        nexec = sum(1 for p in policy["paths"] if p[1] == FS_EXECUTE)
        net = tr("listen only on {b} and connect only to ports {c}", b=", ".join(map(str, policy["bind"])) or "—",
                 c=", ".join(map(str, policy["connect"][:12]))) if abi >= 4 else \
            tr("network limits need Linux 6.7 or later (this kernel has Landlock ABI {abi})", abi=abi)
        out.append({"id": f"landlock:{unit}", "kind": "posture",
                    "title": tr("confine {unit} with Landlock to what it does: run only {n} known programs, write only "
                                "in its own directories, {net}", unit=unit, n=nexec, net=net),
                    "why": tr("it listens on the network (port {ports}): a web shell or an exploit inside it could no "
                              "longer start a shell, drop and run a binary, write outside its data or open a reverse "
                              "shell. Reads are not limited. It takes effect the next time it restarts",
                              ports=", ".join(str(p) for p in sorted(ports)))})
    return out


def applied() -> list[str]:
    try:
        dirs = [d for d in os.listdir(UNITS_DIR) if d.endswith(".service.d")]
    except OSError:
        return []
    return sorted(f"landlock:{d[:-2]}" for d in dirs if os.path.exists(os.path.join(UNITS_DIR, d, DROPIN)))


def _write(path: str, text: str, mode: int) -> None:
    from arx.modules import integrity
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = f"{path}.arx-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    integrity.register_own(path, text)   # un drop-in nuevo es persistencia vigilada: este lo aprobaste tú


def apply(pid: str, python: str | None = None) -> str:
    import sys

    from arx.i18n import tr
    from arx.modules import noexec, response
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
    marks = config.read_json(_state_path(), {}) or {}
    marks[unit] = {"invocation": _show(unit, ("InvocationID",)).get("InvocationID", ""), "at": int(time.time())}
    config.write_json(_state_path(), marks)
    response.record({"kind": "proposal_applied", "detail": tr("Landlock for {unit}", unit=unit),
                     "result": os.path.join(d, DROPIN)})
    return tr("done: {unit} will run confined by Landlock from its next restart (systemctl restart {unit} when it "
              "suits you, then check it with systemctl status {unit}). If it fails to start, Arx puts it back and "
              "tells you. Undo with:  arx proposals revert {pid}", unit=unit, pid=pid)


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


def revert(pid: str) -> str:
    from arx.i18n import tr
    from arx.modules import response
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


def sweep(now: float | None = None) -> list[dict]:
    """Un servicio confinado que falla al arrancar se devuelve a como estaba (falla abierto, con aviso): el
    confinamiento nunca deja un servicio caído. Solo si falló en un arranque POSTERIOR a aplicarlo (su InvocationID ya
    no es el de entonces): un servicio que ya estaba caído no es cosa de Landlock."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import noexec, response
    now = time.monotonic() if now is None else now
    out: list[dict] = []
    if now - _check["at"] < CHECK_EVERY_S:
        return out
    _check["at"] = now
    units = [pid.removeprefix("landlock:") for pid in applied()]
    if not units:
        return out
    r = noexec._systemctl("is-failed", *units)   # una llamada para todos: una línea por unidad, en orden
    states = (r.stdout.split() if r else [])
    failed = [u for u, s in zip(units, states) if s == "failed"]
    marks = config.read_json(_state_path(), {}) or {}
    for unit in failed:
        current = _show(unit, ("InvocationID",)).get("InvocationID", "")
        if unit not in marks or current == marks[unit].get("invocation"):
            continue
        _remove(unit)
        marks.pop(unit, None)
        config.write_json(_state_path(), marks)
        noexec._systemctl("reset-failed", unit)
        started = noexec._systemctl("start", unit)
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
    return out
