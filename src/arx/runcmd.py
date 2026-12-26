"""Arx · runcmd: el sitio por el que Arx lanza un programa y espera a que termine (revisión 0.1.2, 05-B R5).

`run()` es `subprocess.run` con dos reglas:
  · el plazo es obligatorio, va por nombre (`timeout=`) y es un número: un programa que no contesta no deja a Arx
    esperando (tests/test_0112_refactors_runcmd.py lo comprueba en cada llamada);
  · `via="maintenance"` lo lanza en el scope de mantenimiento (`maintenance.run`: APT y dpkg fuera del presupuesto de
    memoria del guardián), como antes hacía la llamada directa a ese módulo.
  · un programa del sistema nombrado sin ruta (`["sudo", …]`, `["nft", …]`) se busca SOLO en SYSTEM_PATH, nunca en el
    PATH del proceso, y se lanza por esa ruta (`executable=`; el argv no cambia) con un entorno mínimo: PATH fijo y
    LC_ALL=C, nada más del proceso. Si quien llama da su `env`, se respeta con el PATH fijo. Si no está en ninguna de
    esas carpetas, falla como un programa que no está (FileNotFoundError). Revisión de 0.1.3 F1: en el servicio, el
    PATH de systemd pone /usr/local/sbin delante, y en Debian /usr/local es del grupo staff: un `sudo` dejado ahí lo
    habría ejecutado Arx como root. Con una ruta (sys.executable, /usr/bin/…) nada de esto cambia.
No cambia nada más: ni la entrada, ni los descriptores, ni lo que hace con un plazo vencido (lo de `subprocess.run`:
mata al hijo y lo recoge; o lo de `maintenance.run`). Llama a `subprocess.run` en cada llamada, no guarda una
referencia: así lo ve la barrera de procesos del gate (que no lanza ninguno) y lo sustituyen las pruebas.

Lo que vive más que una llamada (un seguidor del journal, un trabajador con tuberías, un hijo con límites) usa Popen en
su módulo; la misma prueba lleva la lista cerrada de esos sitios.
"""
from __future__ import annotations

import locale
import os
import re
import stat
import subprocess
import sys

from arx.textio import textlines


VIAS = ("direct", "maintenance")
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"   # donde están los programas del sistema (sin /usr/local ni el del proceso)


def tool(name: str) -> str | None:
    """La ruta absoluta del programa del sistema `name`, buscado solo en SYSTEM_PATH; None si no está. (Sin
    shutil.which: lo que una prueba ponga en su lugar no cambia qué se ejecuta.)"""
    if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
        return None
    for d in SYSTEM_PATH.split(":"):
        path = os.path.join(d, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def system_env(env: dict | None = None) -> dict:
    """El entorno de un programa del sistema: PATH fijo y LC_ALL=C, nada del proceso (ni LD_*, ni PYTHON*, ni el PATH
    del servicio). Con el `env` de quien llama, ese, con el PATH fijo (SYSTEM_PATH, o PKG_PATH si lo pidió:
    `admin_env`)."""
    if env is None:
        return {"PATH": SYSTEM_PATH, "LC_ALL": "C"}
    return {**env, "PATH": env["PATH"] if env.get("PATH") in (SYSTEM_PATH, PKG_PATH) else SYSTEM_PATH}


# ── el gestor de paquetes y lo que cambia el sistema ─────────────────────────
# Lo que Arx lanza para leer su salida va con LC_ALL=C y SYSTEM_PATH. Lo que cambia el sistema (apt-get, dpkg, dnf
# con sus scripts de mantenedor y ganchos, update-grub, grubby) va como lo lanzaría la propia distribución (un
# unattended-upgrades): el PATH por defecto de systemd para servicios y el idioma del sistema (los títulos del menú de
# GRUB salen en su idioma). Los dos, con el proxy que el sistema declara (no el del proceso): lo descargado lo avala la
# firma, no el camino.
PKG_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PROXY_NAMES = tuple(n for base in ("http_proxy", "https_proxy", "ftp_proxy", "no_proxy", "all_proxy")
                    for n in (base, base.upper()))
ENVIRONMENT_FILE = "/etc/environment"
LOCALE_FILES = ("/etc/default/locale", "/etc/locale.conf")
SYSTEMD_CONF = ("/etc/systemd/system.conf", "/run/systemd/system.conf.d", "/etc/systemd/system.conf.d",
                "/usr/lib/systemd/system.conf.d")


def _root_owned(st) -> bool:
    return st.st_uid == 0


def _open_trusted(path: str):
    """El fichero abierto (texto) si es un fichero normal de root que nadie más puede escribir; si no, None. Solo de un
    fichero así se toma el proxy o el idioma del sistema (lo de otro dueño o con escritura de grupo u otros se ignora:
    doctor lo dice, untrusted_env_files). B2 (rev-sudopath3): sin seguir enlaces (O_NOFOLLOW) y comprobado sobre el
    mismo descriptor que después se lee: nadie lo cambia entre mirar y leer."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not _root_owned(st) or st.st_mode & 0o022:
            os.close(fd)
            return None
        return os.fdopen(fd, encoding="utf-8", errors="replace", newline="\n")
    except OSError:
        os.close(fd)
        return None


def _trusted(path: str) -> bool:
    """¿Es de root y nadie más puede escribirlo (y no es un enlace)? Ver _open_trusted."""
    f = _open_trusted(path)
    if f is None:
        return False
    f.close()
    return True


def root_link(path: str) -> str | None:
    """R4 (rev-sudopath4): si `path` es un enlace y todo el camino al que lleva es solo de root (un /etc hecho de enlaces,
    como en NixOS), adónde lleva; si no, None. Arx no lo sigue igual (B2): esto es para decirlo bien."""
    if not os.path.islink(path):
        return None
    target = os.path.realpath(path)
    try:
        if not stat.S_ISREG(os.stat(target).st_mode):
            return None
    except OSError:
        return None
    return target if not chain_writers(target) else None


def untrusted_env_files() -> list[str]:
    """Los ficheros de donde Arx tomaría el proxy o el idioma del sistema y que ignora (no son de root, o el grupo u
    otros pueden escribirlos)."""
    out = []
    for path in (ENVIRONMENT_FILE, *LOCALE_FILES, *_systemd_conf_files()):
        if os.path.isfile(path) and not _trusted(path) and not _read_by_its_name(path):
            out.append(path)
    return out


def _read_by_its_name(path: str) -> bool:
    """/etc/default/locale es de serie un enlace a /etc/locale.conf (Debian 13, Ubuntu 24.04): lo que dice se lee por el
    otro nombre, así que no se ignora nada."""
    target = root_link(path) if path in LOCALE_FILES else None
    return target is not None and any(target == os.path.realpath(p) and _trusted(p) for p in LOCALE_FILES if p != path)


def _kv(path: str) -> dict:
    """KEY=valor de un fichero como /etc/environment o /etc/default/locale (comillas fuera, sin «export»); nada si no
    es de fiar (_trusted)."""
    out: dict[str, str] = {}
    f = _open_trusted(path)
    if f is None:
        return out
    try:
        with f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                key, eq, value = line.partition("=")
                key, value = key.strip(), value.strip()
                if eq and key.replace("_", "").isalnum():
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                        value = value[1:-1]
                    out[key] = value
    except OSError:
        pass
    return out


def _systemd_conf_files() -> list[str]:
    files = []
    for p in SYSTEMD_CONF:
        if os.path.isdir(p):
            try:
                files += [os.path.join(p, n) for n in sorted(os.listdir(p)) if n.endswith(".conf")]
            except OSError:
                pass
        elif os.path.isfile(p):
            files.append(p)
    return files


def _systemd_default_environment() -> dict:
    """Lo de DefaultEnvironment= de systemd (system.conf y sus .d), en el orden en que systemd lo lee; de cada fichero,
    solo si es de fiar (_trusted)."""
    import shlex
    out: dict[str, str] = {}
    for path in _systemd_conf_files():
        f = _open_trusted(path)
        if f is None:
            continue
        try:
            with f:
                text = f.read()
        except OSError:
            continue
        for line in textlines(text):
            key, eq, value = line.strip().partition("=")
            if not eq or key.strip() != "DefaultEnvironment":
                continue
            try:
                words = shlex.split(value)
            except ValueError:
                continue
            if not words:
                out.clear()   # «DefaultEnvironment=» vacío borra lo anterior
            for w in words:
                k, eq2, v = w.partition("=")
                if eq2:
                    out[k] = v
    return out


def system_proxy() -> dict:
    """Las variables de proxy que declara el sistema (/etc/environment y DefaultEnvironment de systemd), no las del
    proceso."""
    found = {**_kv(ENVIRONMENT_FILE), **_systemd_default_environment()}
    return {k: v for k, v in found.items() if k in PROXY_NAMES and v and "\0" not in v}


def system_locale() -> dict:
    """El idioma del sistema (LANG, LANGUAGE y LC_* de /etc/default/locale o /etc/locale.conf)."""
    for path in LOCALE_FILES:
        found = _kv(path)
        if found:
            return {k: v for k, v in found.items() if (k in ("LANG", "LANGUAGE") or k.startswith("LC_")) and v}
    return {}


def query_env(**extra) -> dict:
    """Para lo que Arx lee del gestor de paquetes (y que puede ir a la red): LC_ALL=C, SYSTEM_PATH y el proxy del
    sistema."""
    return {"PATH": SYSTEM_PATH, "LC_ALL": "C", **system_proxy(), **extra}


USR_LOCAL = ("/usr/local", "/usr/local/sbin", "/usr/local/bin")
USR_LOCAL_ENTRIES_MAX = 4000   # lo que se mira de dentro de /usr/local/{s,}bin (un lstat por entrada)
NSSWITCH = "/etc/nsswitch.conf"
GROUP_FILE, GSHADOW_FILE, PAM_GROUP_CONF = "/etc/group", "/etc/gshadow", "/etc/security/group.conf"
_LOCAL_NSS = ("files", "compat", "systemd", "altfiles")
# R1 (rev-sudopath5): con «systemd» en la línea group, los miembros que salen de userdb o de systemd-homed no están en
# gr_mem. Se mira si puede haberlos: registros de userdb del grupo (las carpetas de nss-systemd) y servicios de userdb
# que den cuentas (homed, o uno que no sea de systemd; Machine y DynamicUser no meten a nadie en un grupo como staff)
USERDB_DIRS = ("/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb")
USERDB_SERVICES = "/run/systemd/userdb"   # un socket por servicio de userdb
USERDB_RECORD_MAX = 65536


def _read_lines(path: str) -> list[str] | None:
    """Las líneas de un fichero; [] si no está; None si está y no se puede leer."""
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return textlines(f.read())
    except FileNotFoundError:
        return []
    except OSError:
        return None


def _userdb_group_record(path: str, name: str, gid: int | None) -> bool:
    """¿Este registro de userdb (<algo>.group) define el grupo, por nombre o por gid? Lo que no se pueda leer como un
    fichero normal y pequeño con JSON cuenta como que sí."""
    import json
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > USERDB_RECORD_MAX:
            return True
        rec = json.loads(os.read(fd, USERDB_RECORD_MAX + 1).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return True
    finally:
        os.close(fd)
    return not isinstance(rec, dict) or rec.get("groupName") == name or (gid is not None and rec.get("gid") == gid)


def _userdb_may_add(name: str, gid: int | None = None) -> bool:
    """R1 (rev-sudopath5): con systemd en la línea group de NSS, ¿puede haber miembros de `name` que no estén en
    /etc/group? Sí si userdb tiene un registro de pertenencia (<usuario>:<grupo>.membership) o el propio grupo
    (<grupo>.group, <gid>.group u otro .group con ese nombre o ese gid), si systemd-homed está en marcha (sus cuentas
    declaran sus grupos en un registro que no está en disco de forma legible) o si hay un servicio de userdb que no es
    de systemd. Lo que no se pueda listar cuenta como que sí."""
    try:
        services = os.listdir(USERDB_SERVICES)
    except (FileNotFoundError, NotADirectoryError):
        services = []
    except OSError:
        return True
    if any(s == "io.systemd.Home" or not s.startswith("io.systemd.") for s in services):
        return True
    for d in USERDB_DIRS:
        try:
            names = os.listdir(d)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        for n in names:
            if n.endswith(f":{name}.membership") or n in (f"{name}.group", f"{gid}.group"):
                return True
            if n.endswith(".group") and _userdb_group_record(os.path.join(d, n), name, gid):
                return True
    return False


def _group_list_complete(name: str, gid: int | None = None) -> bool:
    """Q2 (rev-sudopath3): ¿se sabe quién está en este grupo? Solo si la base «group» de NSS es local (sin LDAP, sssd
    ni NIS, que no enumeran; systemd solo si userdb y homed no pueden meter a nadie, R1 de rev-sudopath5), el grupo
    está en /etc/group, nadie entra en él con newgrp (sin contraseña de grupo en /etc/gshadow) y pam_group no lo da al
    entrar (/etc/security/group.conf). Lo que no se pueda leer cuenta como que no se sabe."""
    nss = _read_lines(NSSWITCH)
    if nss is None:
        return False
    line = next((ln.split("#", 1)[0] for ln in nss if ln.split("#", 1)[0].strip().startswith("group:")), "")
    sources = re.sub(r"\[[^\]]*\]", " ", line.split(":", 1)[1] if ":" in line else "").split() or ["files"]
    if any(s not in _LOCAL_NSS for s in sources):
        return False
    if "systemd" in sources and _userdb_may_add(name, gid):
        return False
    groups = _read_lines(GROUP_FILE)
    if not groups:
        return False
    if "compat" in sources and any(ln.startswith(("+", "-")) for ln in groups):
        return False                       # compat con «+»: entradas de NIS
    entry = next((ln.split(":") for ln in groups if ln.split(":", 1)[0] == name), None)
    if entry is None:
        return False
    shadow = _read_lines(GSHADOW_FILE)
    if shadow is None:
        return False
    sh = next((ln.split(":") for ln in shadow if ln.split(":", 1)[0] == name), None)
    pw = sh[1] if sh and len(sh) > 1 else (entry[1] if len(entry) > 1 and entry[1] != "x" else "")
    if pw and not pw.startswith(("!", "*")):
        return False                       # con contraseña de grupo: newgrp deja entrar a quien la sepa
    pam = _read_lines(PAM_GROUP_CONF)
    if pam is None:
        return False
    for ln in pam:
        ln = ln.split("#", 1)[0].strip()
        if ln and name in re.split(r"[\s,]+", ln.rsplit(";", 1)[-1].strip()):
            return False                   # pam_group lo da al entrar
    return True


def _group_members(gid: int) -> tuple[str, set]:
    """(nombre, miembros que no son root) de un grupo; {"?"} si no se puede saber que no tiene a nadie (Q2)."""
    import grp
    import pwd
    try:
        g = grp.getgrgid(gid)
        members = set(g.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == gid}
        name = g.gr_name
    except (KeyError, OSError):
        return str(gid), {"?"}
    members.discard("root")
    if not members and not _group_list_complete(name, gid):
        members = {"?"}
    return name, members


def mode_writers(path: str, st) -> list[str]:
    """Quién que no sea root puede escribir algo con ese stat: «path: uid N», «path: o+w», «path: g+w grupo (…)»."""
    out = []
    if st.st_uid != 0:
        out.append(f"{path}: uid {st.st_uid}")
    if st.st_mode & 0o002:
        out.append(f"{path}: o+w")
    if st.st_mode & 0o020:
        name, members = _group_members(st.st_gid)
        if members:
            out.append(f"{path}: g+w {name} ({', '.join(sorted(members)[:5])})")
    return out


def chain_writers(path: str, label: str | None = None) -> list[str]:
    """mode_writers de `path` y de cada carpeta de encima, hasta /: quien pueda escribir en una de ellas puede cambiarlo
    de sitio y poner otro en su lugar."""
    out, cur = [], os.path.abspath(path)
    while True:
        try:
            out += mode_writers(cur if label is None else f"{label} ({cur})", os.lstat(cur))
        except OSError:
            pass
        parent = os.path.dirname(cur)
        if parent == cur:
            return out
        cur = parent


def usr_local_writers() -> list[str]:
    """Quién que no sea root puede escribir en /usr/local, /usr/local/sbin o /usr/local/bin («dueño uid 1000», «grupo
    staff (ana)», «otros»), o en lo que hay dentro de las dos últimas (B3, rev-sudopath3: un fichero, o adónde lleva un
    enlace, con sus carpetas): con alguno, el gestor de paquetes no los lleva en su PATH (un programa de ahí lo
    ejecutaría un script de mantenedor como root). Un grupo con escritura solo no cuenta si se sabe que no tiene a nadie
    (Q2: _group_list_complete)."""
    out = []
    for d in USR_LOCAL:
        try:
            st = os.stat(d)
        except OSError:
            continue
        out += mode_writers(d, st)
    seen = 0
    for d in USR_LOCAL[1:]:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            seen += 1
            if seen > USR_LOCAL_ENTRIES_MAX:
                return out + [f"{d}: more than {USR_LOCAL_ENTRIES_MAX} entries (not all looked at)"]
            p = os.path.join(d, n)
            try:
                lst = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                target = os.path.realpath(p)
                if not target.startswith(tuple(x + "/" for x in USR_LOCAL[1:])):
                    out += chain_writers(target, label=f"{p} →")
                else:
                    try:
                        out += mode_writers(f"{p} → {target}", os.lstat(target))
                    except OSError:
                        pass
            else:
                out += mode_writers(p, lst)
    return out


def admin_env(**extra) -> dict:
    """Para lo que cambia el sistema (apt-get, dpkg, dnf, update-grub, grubby), como lo lanzaría la distribución:
    PKG_PATH (sus scripts y ganchos encuentran lo de /usr/local) si solo root puede escribir en /usr/local (si no, las
    carpetas del sistema, y doctor lo dice), el idioma del sistema, el proxy del sistema y sin preguntas
    (DEBIAN_FRONTEND, NEEDRESTART_MODE=l: needrestart solo lista; quien quiere reiniciar lo pide)."""
    path = SYSTEM_PATH if usr_local_writers() else PKG_PATH
    return {"PATH": path, **system_locale(), **system_proxy(), "DEBIAN_FRONTEND": "noninteractive",
            "NEEDRESTART_MODE": "l", **extra}


def prepare(argv, env: dict | None = None) -> tuple[str | None, dict | None]:
    """(executable, env) con que lanzar `argv`. Un nombre sin ruta: su ruta en SYSTEM_PATH (si no está, la de la primera
    carpeta, que falla como un programa que no está; nunca se busca en el PATH del proceso) y `system_env`. Con una ruta,
    (None, env): nada cambia."""
    if isinstance(argv, (list, tuple)) and argv and isinstance(argv[0], str) and argv[0] and "/" not in argv[0]:
        exe = tool(argv[0]) or os.path.join(SYSTEM_PATH.split(":", 1)[0], argv[0])
        return exe, system_env(env)
    return None, env


def replace_self() -> None:
    """Este mismo programa, con los mismos argumentos, en este mismo proceso (exec; no vuelve): el pid no cambia, y para
    systemd sigue siendo el proceso principal de la unidad. Lo usa el que esperaba a que el de antes se fuera
    (selfprotect.standby) para arrancar como él."""
    argv = list(getattr(sys, "orig_argv", None) or [sys.executable, *sys.argv])
    os.execv(sys.executable, argv)


def run(argv, *, timeout, via: str = "direct", **kw) -> subprocess.CompletedProcess:
    """`subprocess.run(argv, timeout=timeout, **kw)` (o `maintenance.run`), con las mismas excepciones."""
    if via not in VIAS:
        raise ValueError(f"runcmd: unknown via {via!r}")
    if timeout is None:
        raise TypeError("runcmd: timeout is required")
    kw["timeout"] = timeout
    if via == "maintenance":
        from arx.modules import maintenance
        return maintenance.run(argv, **kw)   # maintenance.Popen hace lo mismo con el nombre (también tras systemd-run)
    if "executable" not in kw:
        exe, env = prepare(argv, kw.get("env"))
        if exe is not None:
            kw["executable"], kw["env"] = exe, env
    text = None if "input" in kw else _text_mode(kw)   # lo que se le pasa (un guion de nft) lo escribió Arx
    if text is None:
        return subprocess.run(argv, **kw)
    enc, errs = text
    r = subprocess.run(argv, **kw)
    for name in ("stdout", "stderr"):
        val = getattr(r, name, None)
        if isinstance(val, (bytes, bytearray)):
            setattr(r, name, bytes(val).decode(enc, errs))
    return r


def _text_mode(kw: dict) -> tuple[str, str] | None:
    """N1 (revisión de detección): con `text=True`, subprocess convierte cada «\r» suelto de la salida en «\n», y la
    salida de un programa lleva lo que escribió otro (el nombre de un proceso, un cgroup, una línea de log). Se lee en
    bytes y se decodifica aquí, sin tocar los saltos de línea; quien la corta en líneas usa textio.textlines."""
    text = bool(kw.pop("text", False)) | bool(kw.pop("universal_newlines", False))
    enc, errs = kw.pop("encoding", None), kw.pop("errors", None)
    if not (text or enc or errs):
        return None
    return enc or locale.getpreferredencoding(False), errs or "strict"


def output(argv, *, timeout, via: str = "direct", strip: bool = False, need_binary: bool = False,
           errors: str = "replace", **kw) -> str | None:
    """La salida (texto; lo que no es UTF-8 se sustituye, `errors`) de una orden que terminó con 0; None si no está
    (`need_binary`), no se pudo lanzar, no terminó a tiempo o salió con otro código."""
    if need_binary and not (tool(argv[0]) if "/" not in str(argv[0]) else os.access(str(argv[0]), os.X_OK)):
        return None
    try:
        r = run(argv, timeout=timeout, via=via, capture_output=True, text=True, errors=errors, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() if strip else r.stdout
