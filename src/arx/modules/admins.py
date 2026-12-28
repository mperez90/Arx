"""Arx · admins — quién administra este servidor, decidido por cuenta (revisión 0.1.2, contención-identidad O2).

Antes se sacaba de `pwd.getpwall()` (que no enumera a los usuarios de sssd, FreeIPA o AD), con `sudo -l -U` solo para
las cuentas con uid ≥ 1000 y en la ruta caliente de cada decisión. Se quedaban fuera el administrador de AD con sudo
por un `%grupo`, la cuenta de automatización creada con `useradd -r` y NOPASSWD, quien administra con `su -` (el grupo
de pam_wheel) o con doas, y las cuentas de LDAP en sus primeros minutos. Y como «operador» es ahora una sesión de una
cuenta que administra (03-H9), dejarlos fuera los dejaba bloqueables desde su propia sesión.

Una sola implementación, para la respuesta y para la cobertura del kernel. Por cuenta, en este orden:

  1. uid 0;
  2. sus grupos (`os.getgrouplist`, que pregunta a NSS: también sssd/LDAP) contra sudo, wheel, admin y el grupo que
     exige `pam_wheel` en /etc/pam.d/su o su-l;
  3. `doas.conf` (`permit` a la cuenta o a uno de sus grupos);
  4. `sudo -n -l -U <cuenta>`, sin filtro de uid, con plazo.

El resultado se guarda por cuenta mientras no cambien sudoers, sudoers.d (y lo que incluyan), doas.conf, group, passwd,
pam.d/su, nsswitch.conf, sudo.conf, el nombre del host ni los registros de userdb. Con cuentas, grupos o reglas de sudo
que pueden cambiar sin tocar ningún fichero (un directorio en nsswitch.conf, systemd-homed), además ADMIN_TTL_S; con
todo local, ADMIN_LOCAL_TTL_S de respaldo: sin volver a `sudo -l` por cada cuenta cada pocos minutos. Sin
dependencias de response ni de guard.

`use_sudo=False` (revisión 0.1.2, gatefix: lo usa arx-gate) se queda en 1-3, sin lanzar ningún proceso: lo que solo
sabría `sudo -l` queda en None. El gate no puede preguntar a sudo: para leer sudoers (0440), sudo pasa a la cuenta 1
con setresuid(-1, 1, -1) (PERM_SUDOERS), y la unidad del gate no tiene CAP_SETUID en su CapabilityBoundingSet (medido
en Debian 13: «PERM_SUDOERS: setresuid(-1, 1, -1): Operation not permitted» y «unable to open /etc/sudoers: Operation
not permitted»; con CAP_SETUID funciona; NoNewPrivileges no influye siendo root). Dársela sería aflojar el gate, y el
gate no debe lanzar procesos: esa parte se la calcula el guardián y se la pasa por su socket (kguard.Accounts.tell).
0.1.3 (A39): sin sudo sí se sabe algo más, y hace falta en una instalación nueva, antes de que el guardián haya calculado
nada: a quién no puede nombrar ninguna regla (`sudo_may_name` lee sudoers). Si ninguna lo nombra, no administra; si alguna
podría, sigue en None. Lo que da cada regla lo dice sudo, no este módulo.

API: `account_is_admin(name, uid=None) -> True | False | None` (None: no se puede decidir), `admin_names()` (las
cuentas locales que administran) e `invalidate()`.
"""
from __future__ import annotations

import glob
import os
import re
import stat
import subprocess
import threading
import time

from arx import runcmd
from arx.modules import statsig
from arx.textio import textlines

ADMIN_GROUPS = ("sudo", "wheel", "admin")
PAM_SU = ("/etc/pam.d/su", "/etc/pam.d/su-l")
DOAS_CONF = ("/etc/doas.conf", "/usr/local/etc/doas.conf")
SUDOERS = ("/etc/sudoers",)
SUDOERS_D = ("/etc/sudoers.d",)
WATCHED = ("/etc/group", "/etc/passwd")
NSSWITCH = "/etc/nsswitch.conf"
USERDB = ("/etc/userdb", "/run/userdb")   # registros JSON de systemd-userdb (nss-systemd): también locales
SUDOERS_OTHER = ("/etc/sudoers-rs", "/usr/local/etc/sudoers")
SUDO_CONF = "/etc/sudo.conf"              # sudoers_file= puede llevar las reglas a otro sitio
HOSTNAME_FILES = ("/etc/hostname",)
ALTFILES = ("/usr/lib/passwd", "/usr/lib/group", "/lib/passwd", "/lib/group")   # libnss-altfiles
HOMED = "/run/systemd/userdb/io.systemd.Home"   # systemd-homed en marcha: sus cuentas cambian sin tocar un fichero
ADMIN_TTL_S = 600.0                       # con cuentas, grupos o sudo de un directorio (ver `network_sources`)
ADMIN_LOCAL_TTL_S = 3600.0                # con todo local: la firma decide, y esto como respaldo
# fuentes de NSS que se responden desde este host (lo demás puede cambiar sin tocar un fichero de aquí)
LOCAL_NSS = frozenset({"files", "compat", "systemd", "altfiles"})
NSS_DATABASES = ("passwd", "group", "initgroups", "sudoers")
SUDO_TIMEOUT_S = 5
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?$")
_lock = threading.Lock()
_cache: dict[str, tuple] = {}            # cuenta → (firma, monotonic, resultado, plazo)
_pending: set[str] = set()               # cuentas que se están preguntando en segundo plano


def _stat_sig(path: str):
    """Lo guardado con ella se decide otra vez cuando el fichero se asienta (statsig.settling)."""
    return statsig.settling_at(path)


_INCLUDE_RE = re.compile(r"^\s*[#@](include|includedir)\s+(\S+)")
_includes_seen: dict = {"sig": None, "paths": ()}
_nss_seen: dict = {"sig": None, "network": True, "systemd": False}
INCLUDE_DEPTH_MAX = 128    # como sudo
INCLUDE_FILES_MAX = 4096


def _includes(files: list[str]) -> tuple[str, ...]:
    """Lo que sudoers incluye fuera de sudoers.d (`@include`, `#includedir`, `%h` = el nombre del host), también lo que
    incluye lo incluido (hasta INCLUDE_DEPTH_MAX niveles): entra en la firma. Se relee si cambia cualquiera de los
    ficheros que ya se leyeron."""
    key = tuple((f, _stat_sig(f)) for f in files)
    prev = _includes_seen["sig"]
    if prev is not None and prev[0] == key and all(_stat_sig(p) == st for p, st in prev[1]):
        return _includes_seen["paths"]
    host = os.uname().nodename.split(".", 1)[0] if hasattr(os, "uname") else ""
    own = {os.path.normpath(d) for d in (*SUDOERS, *SUDOERS_D)}
    seen = {os.path.normpath(f) for f in files}
    out: list[str] = []
    unread = False
    queue = [(f, 0) for f in files]
    while queue and len(out) < INCLUDE_FILES_MAX:
        f, depth = queue.pop(0)
        if depth >= INCLUDE_DEPTH_MAX or os.path.isdir(f):
            continue
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                lines = textlines(fh.read(1 << 20))
        except FileNotFoundError:
            continue                 # no está: su firma lo dice, y si aparece se relee
        except OSError:
            unread = True            # está y no se puede leer: lo que incluya no se sabe, no se recuerda
            continue
        for line in lines:
            m = _INCLUDE_RE.match(line)
            if not m:
                continue
            path = m.group(2).strip('"').replace("%h", host)
            if not os.path.isabs(path):
                path = os.path.join(os.path.dirname(f), path)
            path = os.path.normpath(path)
            if path in own or path in seen:
                continue
            seen.add(path)
            out.append(path)
            if m.group(1) == "includedir":
                for e in sorted(glob.glob(os.path.join(path, "*"))):
                    if e not in seen:
                        seen.add(e)
                        out.append(e)
                        queue.append((e, depth + 1))
            else:
                queue.append((path, depth + 1))
    out = out[:INCLUDE_FILES_MAX]
    if unread:
        return tuple(out)
    _includes_seen.update(sig=(key, tuple((p, _stat_sig(p)) for p in out)), paths=tuple(out))
    return _includes_seen["paths"]


def network_sources(path: str | None = None) -> bool:
    """¿Cuentas, grupos o reglas de sudo pueden cambiar sin tocar un fichero de aquí? Un directorio (sss, ldap,
    winbind, nis…) o systemd-homed en marcha detrás de `systemd` (sus cuentas y sus grupos cambian con homectl). Sin
    nsswitch.conf legible, sí (lo prudente: la respuesta guardada caduca antes)."""
    path = path or NSSWITCH
    sig = (path, _stat_sig(path))
    if sig != _nss_seen["sig"]:
        network, systemd = True, False
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(65536)
            network = False
            for line in textlines(text):
                db, sep, rest = line.split("#", 1)[0].partition(":")
                if not sep or db.strip() not in NSS_DATABASES:
                    continue
                for src in re.sub(r"\[[^]]*\]", " ", rest).split():
                    systemd = systemd or src == "systemd"
                    if src not in LOCAL_NSS:
                        network = True
        except OSError:
            network = True
        _nss_seen.update(sig=sig, network=network, systemd=systemd)
    return bool(_nss_seen["network"] or (_nss_seen["systemd"] and os.path.exists(HOMED)))


def signature() -> tuple:
    """La firma de todo lo que decide quién administra: si cambia, nada de lo guardado vale. Con NSS local, aun así,
    la respuesta caduca en ADMIN_LOCAL_TTL_S (lo que la firma no recoja se ve en ese plazo)."""
    paths = [*SUDOERS, *PAM_SU, *DOAS_CONF, *WATCHED, NSSWITCH, SUDO_CONF, *SUDOERS_OTHER, *HOSTNAME_FILES, *ALTFILES, HOMED]
    sudoers = list(SUDOERS)
    for d in SUDOERS_D:
        paths.append(d)
        inside = sorted(glob.glob(os.path.join(d, "*")))
        paths += inside
        sudoers += inside
    for d in USERDB:   # los registros de systemd-userdb, cada uno (editarlo en su sitio no cambia el directorio)
        paths.append(d)
        paths += sorted(glob.glob(os.path.join(d, "*")))[:INCLUDE_FILES_MAX]
    paths += _includes(sudoers)
    host = os.uname().nodename if hasattr(os, "uname") else ""   # Host_Alias y %h
    return (("host", host), *((p, _stat_sig(p)) for p in paths))


def invalidate() -> None:
    with _lock:
        _cache.clear()


def _gid(name: str) -> int | None:
    import grp
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def pam_wheel_groups(paths=None) -> set[str]:
    """El grupo que exige pam_wheel para `su` (por defecto «wheel»), si hay una línea activa con él."""
    out: set[str] = set()
    for p in PAM_SU if paths is None else paths:
        try:
            with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = textlines(f.read(65536))
        except OSError:
            continue
        for line in lines:
            s = line.split("#", 1)[0].strip()
            if "pam_wheel.so" not in s:
                continue
            m = re.search(r"\bgroup=(\S+)", s)
            out.add(m.group(1) if m else "wheel")
    return out


# Lo que equivale a root (verificación S-N6): una concesión de sudo de TODO, o de una shell (con ella se hace todo). Un
# comando acotado (reiniciar nginx, una copia de seguridad) no hace administradora a una cuenta: si no, su sesión
# volvería a ser «operador» y protegería su IP y su /24 (03-H9).
SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "busybox", "su",
                    "sudo", "sudoedit", "env"})

# ── ¿equivale a root? (0.1.2 · límites, L4-5; revisión L4) ──────────────────────────────────────────────────────────
# Antes solo contaban ALL y una shell: quien administraba con `sudo vim`, `sudo less` o `sudo find` no contaba como
# operador, y su sesión no protegía su IP, aunque esas concesiones SON root. Se decide por lo que la concesión permite
# de verdad, sin ninguna lista de terceros: lo que el host dice del programa (execcaps: sus importaciones ELF y su página
# de manual, sin ejecutarlo nunca; más la lista curada en sala limpia si está) y las reglas de sudoers(5):
#   · sin argumentos en la regla (o con comodines, que casan con cualquier cosa, espacios incluidos), un programa que
#     ejecuta otros, carga bibliotecas o escribe ficheros donde se le diga, o un intérprete;
#   · con los argumentos fijados (o `""`), solo lo que escapa sin elegirlos: un escape a shell documentado («!orden»),
#     un editor o un paginador (salvo el paginador seguro de systemd ≥ 247 bajo sudo, LESSSECURE: revisión L4, M4), en
#     los verbos de systemd que paginan;
#   · NOEXEC (en Linux, un filtro seccomp) cierra lo que necesita ejecutar otro programa; escribir ficheros (un editor,
#     un programa con salida a fichero) sigue siendo root;
#   · el entorno: SETENV, `!env_reset`, `setenv` de doas o un `env_keep` de LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH y
#     compañía hacen root a cualquier programa dinámico (revisión L4, M5); PAGER/EDITOR, a los que los usan;
#   · un programa o un script que alguien que no es root puede reescribir (él o CUALQUIER antecesor) es root;
#   · un comodín en la RUTA del programa (`/usr/bin/*`, `vi*`, `/bin/*sh`) cuenta lo que pueda casar (revisión L4, M5);
#   · sudoedit edita como el usuario: solo es root sobre un fichero que da root (sudoers, passwd, cron, unidades…).
# Dirección de los errores: lo dudoso (expresiones regulares en los argumentos) cuenta como root; un comando acotado y
# sin capacidad de escape (reiniciar un servicio, una copia con argumentos fijos) no.
INTERPRETERS = frozenset({"python", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "tclsh", "wish", "Rscript",
                          "julia", "pwsh", "deno", "bun", "guile", "gawk", "awk", "mawk", "nawk", "expect", "java"})
# systemd: los verbos que muestran una lista (y por eso abren el paginador); los demás (start, restart…) no paginan
SYSTEMD_PAGING_VERBS = {"", "status", "show", "cat", "help", "list-units", "list-unit-files", "list-sockets",
                        "list-timers", "list-jobs", "list-dependencies", "list-machines", "list-automounts",
                        "list-paths", "show-environment", "edit", "user-status", "session-status", "seat-status",
                        "list-sessions", "list-users", "list-seats", "list-timezones", "list-locales"}
_NO_PAGER = {"--no-pager", "-P", "--nopager", "-f", "--follow"}
# las variables que, si llegan al programa, lo hacen ejecutar lo que quiera quien las pone
DANGEROUS_ENV = frozenset({"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
                           "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH",
                           "BASH_ENV", "ENV", "SHELLOPTS", "PS4", "GCONV_PATH", "GIT_EXEC_PATH", "*"})
PAGER_ENV = frozenset({"PAGER", "SYSTEMD_PAGER", "SYSTEMD_PAGERSECURE", "MANPAGER", "LESSOPEN", "LESSSECURE", "EDITOR",
                       "VISUAL", "SYSTEMD_EDITOR", "GIT_PAGER"})
# lo que, editado como root, da root (sudoedit)
ROOT_FILES = ("/etc/sudoers", "/etc/sudoers.d/*", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
              "/etc/crontab", "/etc/cron.*/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/anacrontab",
              "/etc/systemd/*", "/etc/systemd/*/*", "/lib/systemd/*/*", "/usr/lib/systemd/*/*", "/etc/ld.so.preload",
              "/etc/ld.so.conf", "/etc/ld.so.conf.d/*", "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc",
              "/etc/environment", "/etc/pam.d/*", "/etc/security/*", "/etc/ssh/*", "/root/*", "/root/.*",
              "/root/.ssh/*", "/etc/rc.local", "/etc/init.d/*", "/etc/update-motd.d/*", "/etc/apt/apt.conf.d/*",
              "/etc/doas.conf", "/etc/polkit-1/*", "/etc/polkit-1/*/*", "/etc/modprobe.d/*", "/etc/udev/rules.d/*",
              "/etc/logrotate.d/*", "/usr/local/bin/*", "/usr/local/sbin/*", "/usr/bin/*", "/usr/sbin/*", "/bin/*",
              "/sbin/*", "/etc/fstab", "/etc/exports", "/etc/hosts.equiv")
_WILDCARD = re.compile(r"(?<!\\)[*?\[]")


def _words(cmd: str) -> list[str]:
    """Los argumentos de un comando tal como los escribe sudoers (y `sudo -l`): separados por blancos sin escapar, con
    `\\,` `\\:` `\\=` `\\\\` y `\\ ` como caracteres."""
    out, cur, esc, any_ = [], [], False, False
    for ch in cmd:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc, any_ = True, True
        elif ch.isspace():
            if cur or any_:
                out.append("".join(cur))
            cur, any_ = [], False
        else:
            cur.append(ch)
            any_ = True
    if cur or any_:
        out.append("".join(cur))
    return out


def _program_name(path: str) -> str:
    """El nombre genérico: python3.11 → python, vim.basic → vim, perl5.36 → perl."""
    base = os.path.basename(path)
    for cand in (base, base.split(".")[0], re.sub(r"[0-9.]+$", "", base), re.sub(r"[0-9.]+$", "", base.split(".")[0])):
        if cand in SHELLS or cand in INTERPRETERS:
            return cand
    return base


def _others_can_write(path: str) -> bool:
    """¿Puede reescribir este fichero, o cualquier directorio por encima, alguien que no es root? Entonces la concesión
    es de lo que esa persona quiera poner ahí. Por el trabajador desechable (sin llegar al demonio de un FUSE de usuario:
    uno de esos lo controla su usuario, así que también cuenta)."""
    from arx.modules import fsworker, fusefence
    if fusefence.risky(path) is not None:
        return True
    chain = fsworker.chain(path)
    if not chain:
        return _unsure()   # ronda 2 (N4): no poder mirar no es «lo reescribe otro»; se vuelve a mirar pronto
    for i, entry in enumerate(chain):
        _p, st = entry[0], entry[1]
        why = entry[2] if len(entry) > 2 else None
        if st is None:
            if why == "risky":
                return True    # pasa por un FUSE de un usuario: lo que hay ahí lo decide él
            continue           # no existe: crearlo depende de los directorios de encima, que se miran igual
        sticky = bool(st["mode"] & stat.S_ISVTX)
        if st["uid"] not in TRUSTED_OWNERS or (st["mode"] & 0o022 and not (i > 0 and sticky)):
            return True
    return False


_doubt = threading.local()   # revisión L4 ronda 2 (N4): algo no se pudo mirar a tiempo (el trabajador no contestó)
DOUBT_RETRY_S = 30.0


def _unsure() -> bool:
    _doubt.v = True
    return False


TRUSTED_OWNERS = frozenset({0})   # quién, además de root, no cuenta como «otro» (las pruebas añaden la suya)


_DPKG_PROMPT_VERBS = frozenset({"upgrade", "dist-upgrade", "full-upgrade", "install", "reinstall", "safe-upgrade",
                                "-i", "--install", "--configure", "-a"})
VERB_PAGERS = {"apt": frozenset({"changelog"}), "apt-get": frozenset({"changelog"})}
_CWD_FIXED = frozenset({"-C", "--directory", "-f", "--file", "--makefile", "--git-dir", "--prefix"})


def _verb(args: list[str]) -> str:
    return next((a for a in args if not a.startswith("-")), "")


def _sudoedit_root(args: list[str]) -> bool:
    """sudoedit edita como el usuario y root escribe el resultado: solo da root sobre un fichero que da root."""
    import fnmatch
    from arx.modules import fsworker
    if not args:
        return True
    more = False
    for a in args:
        hits = fsworker.glob(a, 256) if _WILDCARD.search(a) and a.startswith("/") else []
        if hits is None:
            return _unsure()
        more = more or fsworker.was_cut(hits)
        cands = [a] + hits
        for c in cands:
            if any(fnmatch.fnmatchcase(c, pat) or fnmatch.fnmatchcase(pat, c) for pat in ROOT_FILES):
                return True
    return _unsure() if more else False      # más ficheros de los que se miran: no se sabe


def grant_is_root(cmd: str, *, noexec: bool = False, setenv: bool = False, env_keep: frozenset = frozenset(),
                  _depth: int = 0) -> bool:
    """¿La concesión `cmd` (ruta y argumentos, como en sudoers o en `sudo -l`) equivale a root? Ver arriba."""
    from arx.modules import execcaps
    words = _words(cmd.strip())
    if not words:
        return False
    first, args = words[0], words[1:]
    if first == "ALL":
        return True
    if env_keep & DANGEROUS_ENV:
        return True   # LD_PRELOAD y compañía: cualquier programa dinámico ejecuta lo que diga quien las pone
    if first.endswith("/") or (_WILDCARD.search(first) and _depth == 0):
        import fnmatch
        pat = first + "*" if first.endswith("/") else first
        if any(fnmatch.fnmatchcase(sh, os.path.basename(pat)) for sh in SHELLS | {"sudoedit"}):
            return True   # `/bin/*sh` casa con bash
        from arx.modules import fsworker
        hits = fsworker.glob(pat, 256)   # revisión L4 (A1): la carpeta puede ser de un usuario (o su FUSE)
        if hits is None:
            return _unsure()
        if any(grant_is_root(" ".join([h, *args]), noexec=noexec, setenv=setenv, env_keep=env_keep,
                             _depth=_depth + 1) for h in hits) or (not hits and _others_can_write(os.path.dirname(pat))):
            return True
        return _unsure() if fsworker.was_cut(hits) else False      # más órdenes de las que se miran: no se sabe
    name = _program_name(first)
    if name == "sudoedit":
        return _sudoedit_root(args)
    if name in SHELLS:
        return True
    if first.startswith("/") and _others_can_write(first):
        return True
    free = not args or any(_WILDCARD.search(a) for a in args) or any(a.startswith("^") and a.endswith("$")
                                                                     for a in args)
    if args == ['""']:
        args, free = [], False
    caps = execcaps.caps(first, name) if first.startswith("/") else set()
    if "interpreter" in caps and name not in INTERPRETERS:
        return free   # un guion con «#!»: manda su código (ya se miró que nadie más lo reescriba); con argumentos libres,
        #               no se puede saber qué hace con ellos y cuenta como root
    if name in INTERPRETERS:
        inline = bool(set(args) & {"-c", "-e", "-E", "--eval", "-r", "--command"}) or (
            name in ("awk", "gawk", "mawk", "nawk") and bool(args))
        script = None if inline else next((a for a in args if not a.startswith("-")), None)
        if script is not None and not re.fullmatch(r"[\w./+@-]+", script):
            script = None   # no es una ruta: código fijado en la regla («{print}», «print(1)»)
        if free or "-m" in args or (script and (not script.startswith("/") or _others_can_write(script))):
            return True   # un intérprete libre es una shell; un módulo o un script que elige (o reescribe) la cuenta
        if inline or script:
            return False   # código o script de root fijados en la regla: lo que diga ese código
    if setenv and caps & {"env", "pager", "editor"}:
        return True   # PAGER, EDITOR, LESSOPEN… los pone quien ejecuta
    secure_pager = "pagersecure" in caps and (execcaps.systemd_version() or 0) >= 247 and not setenv \
        and not (env_keep & PAGER_ENV)
    if free:
        if noexec:
            return bool(caps & {"write", "editor", "load"}) or name in INTERPRETERS
        # ronda 2 (N5): el paginador seguro de systemd tampoco escapa con argumentos libres (journalctl)
        return bool(caps & ({"exec", "load", "write", "interactive", "editor"} | (set() if secure_pager else {"pager"})))
    # argumentos fijos: solo lo que escapa sin elegirlos
    if "editor" in caps and "pager" not in caps:
        return True   # `:w /etc/sudoers.d/x` no ejecuta nada: tampoco NOEXEC lo frena
    if noexec:
        return False
    if "interactive" in caps:
        return True
    if name in ("apt", "apt-get", "aptitude", "dpkg") and set(args) & _DPKG_PROMPT_VERBS \
            and not any(("confdef" in a or "confold" in a or "confnew" in a) for a in args):
        return True   # ronda 3: la pregunta de dpkg por un conffile ofrece «Z: start a shell» (como root)
    if "cwd" in caps and not set(args) & _CWD_FIXED:
        return True   # make, git, npm…: lo que hacen lo dice un fichero del directorio actual, que elige quien ejecuta
    if "pager" in caps:
        if set(args) & _NO_PAGER:
            return False
        if name in VERB_PAGERS:   # ronda 2 (N5): apt-get pagina solo en changelog
            return _verb(args) in VERB_PAGERS[name]
        secure = secure_pager
        if secure:
            return False   # systemd ≥ 247 bajo sudo abre less con LESSSECURE=1: sin escape (revisión L4, M4)
        if "pagersecure" in caps:   # una herramienta de systemd: solo en los verbos que paginan
            return _verb(args) in SYSTEMD_PAGING_VERBS
        return True
    return False


def _root_command(cmd: str, noexec: bool = False, setenv: bool = False) -> bool:
    return grant_is_root(cmd, noexec=noexec, setenv=setenv)


def _doas_rules(paths=None) -> list[tuple[str, str, bool]]:
    """(«permit»|«deny», identidad «cuenta» o «:grupo», ¿equivale a root?) de doas.conf, en orden: en doas manda la
    ÚLTIMA regla que casa."""
    out: list[tuple[str, str, bool]] = []
    for p in DOAS_CONF if paths is None else paths:
        try:
            with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = textlines(f.read(65536))
        except OSError:
            continue
        for line in lines:
            words = line.split("#", 1)[0].split()
            if not words or words[0] not in ("permit", "deny"):
                continue
            i, setvars = 1, set()
            while i < len(words) and words[i] in ("nopass", "nolog", "persist", "keepenv", "setenv"):
                if words[i] == "setenv":   # revisión L4 (M5): lo que doas deja pasar o pone
                    j = i + 1
                    while j < len(words) and words[j] != "}":
                        if words[j] != "{":
                            setvars.add(words[j].lstrip("-").split("=", 1)[0])
                        j += 1
                    i = j
                i += 1
            if i >= len(words):
                continue
            opts = set(words[1:i])
            ident, rest = words[i], words[i + 1:]
            target = rest[rest.index("as") + 1] if "as" in rest and rest.index("as") + 1 < len(rest) else "root"
            cmd = " ".join(rest[rest.index("cmd") + 1:]) if "cmd" in rest else "ALL"
            if "args" in cmd.split():   # L4-5: «args» fija los argumentos (sin nada detrás: ninguno), no los quita
                prog, _sep, fixed = cmd.partition(" args")
                cmd = f"{prog} {fixed.strip() or chr(34) * 2}"
            out.append((words[0], ident, target == "root" and grant_is_root(
                cmd, setenv="keepenv" in opts or bool(setvars & PAGER_ENV),
                env_keep=frozenset(setvars) | (frozenset({"*"}) if "keepenv" in opts else frozenset()))))
    return out


def _by_doas(name: str, groups: set[str] | None) -> bool | None:
    """Lo que dice doas de la cuenta: la última regla que la nombra (a ella o a uno de sus grupos) manda; True solo si
    es un permit que equivale a root."""
    verdict = None
    for action, ident, root in _doas_rules():
        if ident == name or (ident.startswith(":") and groups is not None and ident[1:] in groups):
            verdict = action == "permit" and root
    return verdict


_apart = threading.local()


def let_others_run() -> None:
    """Las preguntas de este hilo a NSS dejan correr a los demás mientras espera (os.getgrouplist no: con un directorio que
    tarda, se paraba el proceso entero)."""
    _apart.v = True


def _grouplist(name: str, gid: int) -> list[int]:
    """getgrouplist(3) por ctypes, que suelta el intérprete durante la llamada."""
    import ctypes
    call = ctypes.CDLL(None, use_errno=True).getgrouplist
    size = 64
    while size <= 1 << 16:
        buf, n = (ctypes.c_uint32 * size)(), ctypes.c_int(size)
        if call(os.fsencode(name), ctypes.c_uint32(gid), buf, ctypes.byref(n)) >= 0:
            return list(buf[:n.value])
        size = max(size * 2, n.value)
    raise OSError(0, "too many groups")


def _groups_of(name: str, gid: int) -> set[int] | None:
    try:
        return set(_grouplist(name, gid) if getattr(_apart, "v", False) else os.getgrouplist(name, gid))
    except (OSError, KeyError, AttributeError):
        return None


def _group_names(name: str, gid: int | None) -> set[str] | None:
    groups = _groups_of(name, gid) if gid is not None else None
    if groups is None:
        return None
    import grp
    names = set()
    for g in groups:
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            continue
    return names


def admin_gids() -> set[int]:
    """Los gid de los grupos que administran (sudo, wheel, admin, el de pam_wheel), según NSS."""
    return {g for g in (_gid(n) for n in (*ADMIN_GROUPS, *pam_wheel_groups())) if g is not None}


def _by_groups(name: str, gid: int | None) -> bool | None:
    """Sus grupos (sudo, wheel, admin, el de pam_wheel). None si no se pueden saber."""
    groups = _groups_of(name, gid) if gid is not None else None
    if groups is None:
        return None
    return bool(groups & admin_gids())


_SUDO_TAGS = re.compile(r"^(NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT|NOINTERCEPT|CWD|CHROOT"
                        r"|ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS|TIMEOUT|NOTBEFORE|NOTAFTER)(?:=\S*)?:\s*")


def _split_cmds(text: str) -> list[str]:
    """Los comandos de una lista de sudoers separados por comas sin escapar (`\\,` es parte del argumento)."""
    out, cur, esc = [], [], False
    for ch in text:
        if esc:
            cur += ["\\", ch]
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ",":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _sudo_defaults(output: str) -> tuple[bool, bool, dict, frozenset]:
    """(noexec global, entorno controlable global, {comando: (noexec, entorno)}, variables de env_keep) de lo que
    `sudo -l` cuenta de los Defaults: `noexec`, `!env_reset` o `setenv`, `env_keep`/`env_keep+=` (revisión L4, M5) y
    los `Defaults!<comando> …` por comando."""
    noexec = env = False
    per: dict = {}
    keep: set[str] = set()
    head = output.split("may run the following commands", 1)[0]
    for line in textlines(head):
        line = line.strip()
        for m in re.finditer(r"env_keep\s*\+?=\s*(\"[^\"]*\"|[^,]+)", line):
            keep |= set(m.group(1).strip('"').split())
        if line.startswith("Defaults!"):
            cmd, _sp, opts = line[len("Defaults!"):].partition(" ")
            words = {w.strip() for w in opts.split(",")}
            per[cmd.strip()] = ("noexec" in words, "!env_reset" in words or "setenv" in words)
            continue
        words = {w.strip() for w in line.split(",")}
        noexec = noexec or "noexec" in words
        env = env or "!env_reset" in words or "setenv" in words
    return noexec, env, per, frozenset(keep)


def sudo_root_grants(output: str) -> list[dict]:
    """Lo que `sudo -l` concede que equivale a root (`grant_is_root`), cada uno con «nopasswd» (la etiqueta NOPASSWD que
    lleva). Las etiquetas (NOEXEC, SETENV, NOPASSWD) pasan a los comandos que siguen en la misma lista hasta que otra
    las cambia, como en sudoers. `(ALL, !root)` no es root."""
    body = output.split("may run the following commands", 1)[-1] if "may run the following" in output else ""
    g_noexec, g_env, per, keep = _sudo_defaults(output)
    out: list[dict] = []
    for line in textlines(body)[1:]:
        m = re.match(r"\s*\(([^)]*)\)\s*(.*)$", line)
        if not m:
            continue
        runas = m.group(1).split(":")[0].replace(" ", "").split(",")
        if not ({"ALL", "root"} & set(runas)) or "!root" in runas or "!#0" in runas:
            continue
        noexec, setenv, nopasswd = g_noexec, g_env, False
        for raw in _split_cmds(m.group(2)):
            c = raw.strip()
            while True:
                t = _SUDO_TAGS.match(c)
                if not t:
                    break
                if t.group(2) == "EXEC":
                    noexec = bool(t.group(1))
                elif t.group(2) == "SETENV":
                    setenv = not t.group(1)
                elif t.group(2) == "PASSWD":
                    nopasswd = bool(t.group(1))
                c = c[t.end():]
            if not c or c.startswith("!"):
                continue
            prog = _words(c)[0] if _words(c) else ""
            p_noexec, p_env = per.get(prog, (False, False))
            if grant_is_root(c, noexec=noexec or p_noexec, setenv=(setenv or p_env or prog == "ALL"), env_keep=keep):
                out.append({"cmd": c, "nopasswd": nopasswd})
    return out


def sudo_default_flags(output: str) -> set[str]:
    """Las opciones de los Defaults que `sudo -l` dice que se le aplican (las globales y las de esa cuenta, en «Matching
    Defaults entries»), con su «!»: {"rootpw", "!authenticate", "requiretty", …}."""
    head = output.split("may run the following commands", 1)[0]
    flags: set[str] = set()
    for line in textlines(head):
        line = line.strip()
        if not line or line.endswith(":") or line.startswith("Defaults!"):
            continue
        for w in line.split(","):
            w = w.strip()
            if w and "=" not in w:
                flags.add(w)
    return flags


def _sudo_root(output: str) -> bool:
    """¿Le concede `sudo -l` algo equivalente a root (`grant_is_root`)?"""
    return bool(sudo_root_grants(output))


def _by_sudo(name: str) -> bool | None:
    """`sudo -n -l -U`: True si le concede algo equivalente a root (S-N6), False si no, None si no se pudo preguntar."""
    if not runcmd.tool("sudo"):   # el sudo del sistema (SYSTEM_PATH), nunca uno que el PATH del proceso ponga delante
        return False
    try:   # por su ruta y con el entorno mínimo (PATH fijo, LC_ALL=C): runcmd.run
        r = runcmd.run(["sudo", "-n", "-l", "-U", name], capture_output=True, text=True, timeout=SUDO_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout or ""
    if "may run the following" in out:
        return _sudo_root(out)
    if r.returncode == 0 or "not allowed to run sudo" in out + (r.stderr or ""):
        return False
    return None


_NOT_USERS = re.compile(r"^(?:Defaults|Cmnd_Alias|Cmd_Alias|Host_Alias|Runas_Alias)\b|^[@#]include(?:dir)?\s")


def _sudo_files() -> list[str]:
    """Todos los ficheros de reglas de sudo, con lo que incluyen."""
    files = list(SUDOERS)
    for d in SUDOERS_D:
        files += sorted(glob.glob(os.path.join(d, "*")))
    return [f for f in (*files, *_includes(files)) if not os.path.isdir(f)]


def _sudo_elsewhere() -> bool:
    """¿Las reglas están en otro sitio: el fichero de sudo-rs o de un sudo compilado aquí, o lo que diga sudo.conf (otro
    fichero, u otro programa que decide)?"""
    if any(os.path.lexists(p) for p in SUDOERS_OTHER):
        return True
    try:
        with open(SUDO_CONF, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = [ln.split() for ln in textlines(f.read(1 << 20))]
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return any(w[0] == "Plugin" and (len(w) != 3 or os.path.basename(w[2]) != "sudoers.so") for w in lines if w)


def _names_it(item: str, name: str, uid: int, gids: set[int], groups: set[str]) -> bool:
    """¿Puede ser esa cuenta un elemento de una lista de usuarios de sudoers? Lo que no se sabe leer, sí."""
    item = item.lstrip("!").lower()          # sudo no distingue mayúsculas en cuentas ni grupos (case_insensitive_user)
    if '"' in item or "\\" in item:
        return True
    if item.startswith("%#"):
        return not item[2:].isdigit() or int(item[2:]) in gids
    if item.startswith("%"):
        return item[1:2] in ("", ":") or item[1:] in {g.lower() for g in groups}
    if item.startswith("#"):
        return not item[1:].isdigit() or int(item[1:]) == uid
    return item in ("", "all", name.lower()) or item.startswith("+") or not _NAME_RE.match(item)


def sudo_may_name(name: str, uid: int, gids: set[int], groups: set[str]) -> bool:
    """¿Podría alguna regla de sudo ser de esta cuenta? Solo dice que no cuando ninguna línea de ningún fichero la nombra, ni
    a ella, ni a su número, ni a un grupo suyo, ni a todos. Un alias de usuarios cuenta como si lo usara una regla. Con
    reglas que pueden venir de un directorio, o que no se pueden leer, sí."""
    if network_sources() or _sudo_elsewhere():
        return True
    for path in _sudo_files():
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read((1 << 20) + 1)
        except FileNotFoundError:
            continue
        except OSError:
            return True
        if len(text) > 1 << 20:
            return True
        for line in textlines(text.replace("\\\n", " ")):
            line = line.strip()
            if not line or _NOT_USERS.match(line) or re.match(r"#(?!\d)", line):
                continue
            if line.startswith("User_Alias"):
                lists = [part.partition("=")[2] for part in line[len("User_Alias"):].split(":")]
                if "%:" in line:
                    return True
            else:
                lists = [re.sub(r"\s*,\s*", ",", re.sub(r"!\s+", "!", line)).split(None, 1)[0]]
            if any(_names_it(i.strip(), name, uid, gids, groups) for users in lists for i in users.split(",")):
                return True
    return False


def _decide(name: str, uid: int | None, use_sudo: bool = True) -> bool | None:
    import pwd
    gid = None
    try:
        p = pwd.getpwnam(name)
        uid = p.pw_uid if uid is None else uid
        gid = p.pw_gid
    except KeyError:
        if uid is None:
            return None   # una cuenta que NSS no conoce (sin red de directorio): no se sabe
    if uid == 0:
        return True
    groups = _by_groups(name, gid)
    if groups:
        return True
    names = _group_names(name, gid)
    if _by_doas(name, names):
        return True   # doas: su ÚLTIMA regla que la nombra es un permit que equivale a root (un deny después, no)
    if use_sudo:
        sudo = _by_sudo(name)
    else:
        sudo = None if names is None or sudo_may_name(name, uid, _groups_of(name, gid) or set(), names) else False
    if sudo:
        return True
    if groups is None or sudo is None:
        return None
    return False


def account_is_admin(name: str, uid: int | None = None, *, block: bool = True, sig: tuple | None = None,
                     use_sudo: bool = True) -> bool | None:
    """¿Administra esta cuenta? True/False si se sabe; None si no se puede decidir (desconocida, sin red de
    directorio, un error). Con `block=False` (la ruta caliente) nunca espera a `sudo`: contesta lo guardado y, si no
    hay nada, lo pregunta en segundo plano y devuelve None mientras tanto. Con `use_sudo=False`, sin `sudo -l` (ver el
    módulo): nunca lanza un proceso."""
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return None
    if uid == 0:
        return True
    # `sig`: la firma ya calculada por quien pregunta por muchas cuentas seguidas (verificación O-N6: un bastión con
    # cientos de sesiones hacía cientos de veces los stat de sudoers.d en cada decisión)
    sig, now = (signature() if sig is None else sig), time.monotonic()
    with _lock:
        hit = _cache.get(name)
        if hit and hit[0] == sig and 0 <= now - hit[1] < hit[3]:
            return hit[2]
    if not block:
        _ask_later(name, uid, sig, use_sudo)
        return None
    _doubt.v = False
    value = _decide(name, uid) if use_sudo else _decide(name, uid, use_sudo=False)
    if _doubt.v:
        # revisión L4 ronda 2 (N4): el trabajador no contestó a tiempo para algo de esta cuenta. No poder mirar no es
        # una concesión dudosa: se mantiene lo que se sabía (o «no administra») y se vuelve a mirar pronto
        with _lock:
            hit = _cache.get(name)
            prev = hit[2] if hit and hit[0] == sig else None
            value = prev if prev is not None else (bool(value) and value)
            _cache[name] = (sig, time.monotonic(), value, DOUBT_RETRY_S)
        return value
    ttl = ADMIN_TTL_S if network_sources() else ADMIN_LOCAL_TTL_S   # todo local: la firma, y una hora de respaldo
    with _lock:
        if value is not None:
            _cache[name] = (sig, time.monotonic(), value, ttl)
            while len(_cache) > 4096:
                _cache.pop(next(iter(_cache)))
    return value


def _ask_later(name: str, uid: int | None, sig: tuple, use_sudo: bool = True) -> None:
    with _lock:
        if name in _pending:
            return
        _pending.add(name)

    def run() -> None:
        try:
            account_is_admin(name, uid, block=True, use_sudo=use_sudo)
        finally:
            with _lock:
                _pending.discard(name)

    threading.Thread(target=run, name="arx-admins", daemon=True).start()


NO_LOGIN_SHELLS = frozenset({"nologin", "false", "sync", "halt", "shutdown", ""})


class Census(set):
    """Las cuentas que administran; en `unsure`, las que no se pudo saber ahora (sudo sin contestar): ni dentro ni
    fuera, y nadie las guarda como sabidas."""
    unsure: frozenset = frozenset()


def admin_names() -> set[str]:
    """Las cuentas LOCALES que administran (las que enumera passwd): uid 0, y las que pueden entrar al sistema (con
    shell de entrada) y `account_is_admin` dice que sí. Para «la última cuenta de administración» y lo que necesita una
    lista; la decisión de una sesión concreta va por `account_is_admin`. Una cuenta sin shell de entrada (nobody, o
    una de servicio con uid ≥ 1000) no abre sesión para administrar: no se le pregunta a sudo por ella."""
    import pwd
    out, unsure = Census(), set()
    for p in pwd.getpwall():
        if p.pw_uid == 0:
            out.add(p.pw_name)
            continue
        if os.path.basename(p.pw_shell or "") in NO_LOGIN_SHELLS:
            continue
        said = account_is_admin(p.pw_name, p.pw_uid)
        if said:
            out.add(p.pw_name)
        elif said is None:
            unsure.add(p.pw_name)
    out.unsure = frozenset(unsure)
    return out
