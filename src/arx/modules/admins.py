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

El resultado se guarda por cuenta mientras no cambien sudoers, sudoers.d, doas.conf, group, passwd ni pam.d/su
(y ADMIN_TTL_S como mucho). Sin dependencias de response ni de guard.

API: `account_is_admin(name, uid=None) -> True | False | None` (None: no se puede decidir), `admin_names()` (las
cuentas locales que administran) e `invalidate()`.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import stat
import subprocess
import threading
import time

ADMIN_GROUPS = ("sudo", "wheel", "admin")
PAM_SU = ("/etc/pam.d/su", "/etc/pam.d/su-l")
DOAS_CONF = ("/etc/doas.conf", "/usr/local/etc/doas.conf")
SUDOERS = ("/etc/sudoers",)
SUDOERS_D = ("/etc/sudoers.d",)
WATCHED = ("/etc/group", "/etc/passwd")
ADMIN_TTL_S = 600.0
SUDO_TIMEOUT_S = 5
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?$")
_lock = threading.Lock()
_cache: dict[str, tuple] = {}            # cuenta → (firma, monotonic, resultado)
_pending: set[str] = set()               # cuentas que se están preguntando en segundo plano


def _stat_sig(path: str):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def signature() -> tuple:
    """La firma de todo lo que decide quién administra: si cambia, nada de lo guardado vale."""
    paths = [*SUDOERS, *PAM_SU, *DOAS_CONF, *WATCHED]
    for d in SUDOERS_D:
        paths.append(d)
        paths += sorted(glob.glob(os.path.join(d, "*")))[:256]
    return tuple((p, _stat_sig(p)) for p in paths)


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
            with open(p, encoding="utf-8", errors="replace") as f:
                lines = f.read(65536).splitlines()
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

# ── ¿equivale a root? (0.1.2 · límites, L4-5) ────────────────────────────────
# Antes solo contaban ALL y una shell: quien administraba con `sudo vim`, `sudo less` o `sudo find` (un escape a shell
# de GTFOBins) no contaba como operador, y su sesión no protegía su IP. Pero esas concesiones SON root. Ahora se decide
# por lo que la concesión permite de verdad, con la lista de GTFOBins empaquetada (`gtfobins_data`, sin red) y las
# reglas de sudoers(5) para los argumentos y las etiquetas:
#   · sin argumentos en la regla (o con comodines, que casan con cualquier cosa, espacios incluidos), cualquier programa
#     con una vía a root en el contexto sudo de GTFOBins;
#   · con los argumentos fijados (o `""`, ninguno), solo lo que escapa sin elegir argumentos: un editor o un paginador
#     (el escape se teclea dentro: `:!sh`, `!sh`), un cliente con «!orden» en su modo interactivo, una herramienta de
#     systemd con paginador en un verbo que pagina (`systemctl status`, `journalctl`), o una que lee su configuración
#     del directorio actual (git, make, npm, cargo: sudo conserva el directorio de la cuenta);
#   · NOEXEC (en Linux, un filtro seccomp: sudoers(5)) cierra lo que necesita ejecutar otro programa, también heredar un
#     paginador; lo que escribe ficheros por sí mismo (un editor, tee, dd, un intérprete) sigue siendo root;
#   · SETENV o `!env_reset`: las vías por variables de entorno (LESSOPEN, PAGER, EDITOR…) también valen con argumentos fijos;
#   · un programa o un script que la propia cuenta puede reescribir (fuera de root, o en un directorio escribible) es
#     root se llame como se llame.
# Dirección de los errores: lo dudoso (expresiones regulares en los argumentos, un directorio entero) cuenta como root,
# porque es lo que de verdad podría ser; un comando acotado y conocido (reiniciar un servicio) no.
EDITORS = frozenset({"vi", "vim", "view", "vimdiff", "rvim", "rview", "nvim", "ex", "ed", "red", "nano", "rnano",
                     "pico", "emacs", "joe", "jed", "mg", "vipw", "vigr", "visudo"})
PAGERS = frozenset({"less", "more", "pg", "most", "zless", "zmore", "man", "batcat"})
CLIENTS = frozenset({"ftp", "sftp", "ncftp", "psftp", "smbclient", "telnet", "mail", "mailx", "mysql", "mariadb", "psql",
                     "sqlite3", "gdb", "iftop", "ncdu", "ranger", "debugfs", "tdbtool", "ginsh", "tasksh", "bconsole",
                     "hping3", "scanmem", "jjs", "jshell", "ghci", "irb", "pry", "ispell", "crontab", "zathura"})
# con estas opciones el programa no entra en su modo interactivo (o no abre el paginador)
NONINTERACTIVE = {
    "mysql": {"-e", "--execute"}, "mariadb": {"-e", "--execute"},
    "psql": {"-c", "--command", "-f", "--file", "-l", "--list"}, "smbclient": {"-c", "--command", "-L", "--list"},
    "sftp": {"-b"}, "gdb": {"-batch", "--batch"}, "visudo": {"-c", "--check"},
    "man": {"-w", "--where", "--path", "-k", "--apropos", "-f", "--whatis"}, "batcat": {"--paging=never", "-P"},
}
INTERACTIVE_ONLY_WITH = {"crontab": {"-e"}, "batcat": {"--paging=always"}}
# systemd y compañía: paginan (less, y desde less `!sh`) salvo con --no-pager; solo en los verbos que muestran listas
PAGING_VERBS = {
    "systemctl": {"", "status", "show", "cat", "help", "list-units", "list-unit-files", "list-sockets", "list-timers",
                  "list-jobs", "list-dependencies", "list-machines", "list-automounts", "list-paths",
                  "show-environment", "edit"},
    "loginctl": {"", "user-status", "session-status", "seat-status", "list-sessions", "list-users", "list-seats",
                 "show-session", "show-user", "show-seat"},
    "timedatectl": {"list-timezones"}, "localectl": {"list-locales", "list-keymaps", "list-x11-keymap-models",
                                                     "list-x11-keymap-layouts"},
    "journalctl": None, "busctl": None, "systemd-resolve": None, "resolvectl": None, "coredumpctl": None,
    "dpkg": {"-l", "--list"}, "apt": {"changelog"}, "apt-get": {"changelog"}, "aptitude": {"changelog"},
    "dmesg": {"-H", "--human"},
}
_NO_PAGER = {"--no-pager", "-P", "--nopager", "-f", "--follow"}
# leen su configuración (o sus ganchos) del directorio actual, que en sudo sigue siendo el de la cuenta; salvo que la
# regla fije uno absoluto con estas opciones
CWD_TOOLS = {"git": None, "make": {"-C", "--directory", "-f", "--file", "--makefile"},
             "gmake": {"-C", "--directory", "-f", "--file", "--makefile"}, "npm": {"--prefix", "-C"},
             "npx": {"--prefix"}, "yarn": {"--cwd"}, "pnpm": {"-C", "--dir"}, "cargo": {"--manifest-path"},
             "composer": {"-d", "--working-dir"}, "rake": {"-f", "--rakefile"}, "bundle": None, "bundler": None,
             "vagrant": None, "poetry": {"-C", "--directory"}, "tox": {"-c"}}
INTERPRETERS = frozenset({"python", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "tclsh", "wish", "Rscript",
                          "julia", "pwsh", "deno", "bun", "guile", "clisp", "gawk", "awk", "mawk", "nawk", "expect"})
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
    """El nombre con el que GTFOBins conoce al programa: python3.11 → python, vim.basic → vim, perl5.36 → perl."""
    base = os.path.basename(path)
    from arx.modules import gtfobins_data as g
    known = g.SUDO_ROOT | SHELLS | EDITORS | PAGERS | CLIENTS | INTERPRETERS | set(PAGING_VERBS) | set(CWD_TOOLS)
    for cand in (base, base.split(".")[0], re.sub(r"[0-9.]+$", "", base), re.sub(r"[0-9.]+$", "", base.split(".")[0])):
        if cand in known:
            return cand
    return base


def _others_can_write(path: str) -> bool:
    """¿Puede reescribir este fichero (o el directorio que lo contiene) alguien que no es root? Entonces la concesión es
    de lo que esa persona quiera poner ahí. Uno servido por el FUSE de un usuario, también (y sin preguntarle: L4-7)."""
    from arx.modules import fusefence
    if fusefence.risky(path) is not None:
        return True
    for p in (path, os.path.dirname(path) or "/"):
        try:
            st = os.stat(p)
        except OSError:
            return False   # no existe (o no se ve): no hay nada que reescribir
        if st.st_uid != 0 or (st.st_mode & 0o022 and not (p != path and st.st_mode & stat.S_ISVTX)):
            return True
    return False


def _verb(args: list[str]) -> str:
    return next((a for a in args if not a.startswith("-")), "")


def grant_is_root(cmd: str, *, noexec: bool = False, setenv: bool = False) -> bool:
    """¿La concesión `cmd` (ruta y argumentos, como en sudoers o en `sudo -l`) equivale a root? Ver arriba."""
    words = _words(cmd.strip())
    if not words:
        return False
    first, args = words[0], words[1:]
    if first == "ALL":
        return True
    if first.endswith("/"):   # un directorio entero: cualquier programa de dentro
        try:
            return any(_program_name(n) in SHELLS or _program_name(n) in _gtfo_root() for n in os.listdir(first))
        except OSError:
            return True
    name = _program_name(first)
    if name in SHELLS:
        return True
    if first.startswith("/") and _others_can_write(first):
        return True
    free = not args or any(_WILDCARD.search(a) for a in args) or any(a.startswith("^") and a.endswith("$")
                                                                     for a in args)
    if args == ['""']:
        args, free = [], False
    if name in INTERPRETERS or name == "python":
        script = next((a for a in args if not a.startswith("-")), None)
        if "-m" in args or (script and (not script.startswith("/") or _others_can_write(script))):
            return True   # un módulo o un script que elige (o reescribe) la cuenta
    from arx.modules import gtfobins_data as g
    if free:
        if noexec:
            return name in g.SUDO_NOEXEC or name in EDITORS or name in INTERPRETERS
        return name in g.SUDO_ROOT or name in EDITORS
    # argumentos fijos
    if name in EDITORS:
        return not (set(args) & NONINTERACTIVE.get(name, set()))   # escribir otro fichero no necesita exec: NOEXEC no lo frena
    if setenv and name in g.SUDO_ENV and not noexec:
        return True
    if noexec:
        return False   # paginadores, clientes y herederos necesitan ejecutar otro programa
    if name in PAGERS or name in CLIENTS:
        need = INTERACTIVE_ONLY_WITH.get(name)
        if need is not None and not (set(args) & need):
            return False
        return not (set(args) & NONINTERACTIVE.get(name, set()))
    if name in PAGING_VERBS:
        verbs = PAGING_VERBS[name]
        if set(args) & _NO_PAGER and not (name == "systemctl" and _verb(args) == "edit"):
            return False
        if verbs is None:
            return True
        return _verb(args) in verbs or bool(set(args) & verbs)
    if name in CWD_TOOLS:
        pins = CWD_TOOLS[name]
        if pins is None:
            return True
        pinned = any(a in pins and i + 1 < len(args) and args[i + 1].startswith("/") for i, a in enumerate(args)) or \
            any(a.split("=", 1)[0] in pins and a.partition("=")[2].startswith("/") for a in args)
        return not pinned
    return False


def _gtfo_root() -> frozenset:
    from arx.modules import gtfobins_data as g
    return g.SUDO_ROOT


def _root_command(cmd: str, noexec: bool = False, setenv: bool = False) -> bool:
    return grant_is_root(cmd, noexec=noexec, setenv=setenv)


def _doas_rules(paths=None) -> list[tuple[str, str, bool]]:
    """(«permit»|«deny», identidad «cuenta» o «:grupo», ¿equivale a root?) de doas.conf, en orden: en doas manda la
    ÚLTIMA regla que casa."""
    out: list[tuple[str, str, bool]] = []
    for p in DOAS_CONF if paths is None else paths:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                lines = f.read(65536).splitlines()
        except OSError:
            continue
        for line in lines:
            words = line.split("#", 1)[0].split()
            if not words or words[0] not in ("permit", "deny"):
                continue
            i = 1
            while i < len(words) and words[i] in ("nopass", "nolog", "persist", "keepenv"):
                i += 1
            if i < len(words) and words[i] == "setenv":
                while i < len(words) and words[i] != "}":
                    i += 1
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
            out.append((words[0], ident, target == "root" and grant_is_root(cmd, setenv="keepenv" in opts)))
    return out


def _by_doas(name: str, groups: set[str] | None) -> bool | None:
    """Lo que dice doas de la cuenta: la última regla que la nombra (a ella o a uno de sus grupos) manda; True solo si
    es un permit que equivale a root."""
    verdict = None
    for action, ident, root in _doas_rules():
        if ident == name or (ident.startswith(":") and groups is not None and ident[1:] in groups):
            verdict = action == "permit" and root
    return verdict


def _groups_of(name: str, gid: int) -> set[int] | None:
    try:
        return set(os.getgrouplist(name, gid))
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


def _by_groups(name: str, gid: int | None) -> bool | None:
    """Sus grupos (sudo, wheel, admin, el de pam_wheel). None si no se pueden saber."""
    groups = _groups_of(name, gid) if gid is not None else None
    if groups is None:
        return None
    wanted = {g for g in (_gid(n) for n in (*ADMIN_GROUPS, *pam_wheel_groups())) if g is not None}
    return bool(groups & wanted)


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


def _sudo_defaults(output: str) -> tuple[bool, bool, dict]:
    """(noexec global, entorno controlable global, {comando: (noexec, entorno)}) de lo que `sudo -l` cuenta de los
    Defaults: `noexec`, `!env_reset` o `setenv`, y los `Defaults!<comando> …` por comando."""
    noexec = env = False
    per: dict = {}
    head = output.split("may run the following commands", 1)[0]
    for line in head.splitlines():
        line = line.strip()
        if line.startswith("Defaults!"):
            cmd, _sp, opts = line[len("Defaults!"):].partition(" ")
            words = {w.strip() for w in opts.split(",")}
            per[cmd.strip()] = ("noexec" in words, "!env_reset" in words or "setenv" in words)
            continue
        words = {w.strip() for w in line.split(",")}
        noexec = noexec or "noexec" in words
        env = env or "!env_reset" in words or "setenv" in words
    return noexec, env, per


def _sudo_root(output: str) -> bool:
    """¿Le concede `sudo -l` algo equivalente a root (L4-5: `grant_is_root`)? Las etiquetas (NOEXEC, SETENV) pasan a los
    comandos que siguen en la misma lista hasta que otra las cambia, como en sudoers."""
    body = output.split("may run the following commands", 1)[-1] if "may run the following" in output else ""
    g_noexec, g_env, per = _sudo_defaults(output)
    for line in body.splitlines()[1:]:
        m = re.match(r"\s*\(([^)]*)\)\s*(.*)$", line)
        if not m:
            continue
        runas = m.group(1).split(":")[0].replace(" ", "").split(",")
        if not ({"ALL", "root"} & set(runas)):
            continue
        noexec, setenv = g_noexec, g_env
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
                c = c[t.end():]
            if not c or c.startswith("!"):
                continue
            prog = _words(c)[0] if _words(c) else ""
            p_noexec, p_env = per.get(prog, (False, False))
            if grant_is_root(c, noexec=noexec or p_noexec, setenv=(setenv or p_env or prog == "ALL")):
                return True
    return False


def _by_sudo(name: str) -> bool | None:
    """`sudo -n -l -U`: True si le concede algo equivalente a root (S-N6), False si no, None si no se pudo preguntar."""
    if not shutil.which("sudo"):
        return False
    try:
        r = subprocess.run(["sudo", "-n", "-l", "-U", name], capture_output=True, text=True, timeout=SUDO_TIMEOUT_S,
                           env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout or ""
    if "may run the following" in out:
        return _sudo_root(out)
    if r.returncode == 0 or "not allowed to run sudo" in out + (r.stderr or ""):
        return False
    return None


def _decide(name: str, uid: int | None) -> bool | None:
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
    if _by_doas(name, _group_names(name, gid)):
        return True   # doas: su ÚLTIMA regla que la nombra es un permit que equivale a root (un deny después, no)
    sudo = _by_sudo(name)
    if sudo:
        return True
    if groups is None or sudo is None:
        return None
    return False


def account_is_admin(name: str, uid: int | None = None, *, block: bool = True, sig: tuple | None = None) -> bool | None:
    """¿Administra esta cuenta? True/False si se sabe; None si no se puede decidir (desconocida, sin red de
    directorio, un error). Con `block=False` (la ruta caliente) nunca espera a `sudo`: contesta lo guardado y, si no
    hay nada, lo pregunta en segundo plano y devuelve None mientras tanto."""
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return None
    if uid == 0:
        return True
    # `sig`: la firma ya calculada por quien pregunta por muchas cuentas seguidas (verificación O-N6: un bastión con
    # cientos de sesiones hacía cientos de veces los stat de sudoers.d en cada decisión)
    sig, now = (signature() if sig is None else sig), time.monotonic()
    with _lock:
        hit = _cache.get(name)
        if hit and hit[0] == sig and 0 <= now - hit[1] < ADMIN_TTL_S:
            return hit[2]
    if not block:
        _ask_later(name, uid, sig)
        return None
    value = _decide(name, uid)
    with _lock:
        if value is not None:
            _cache[name] = (sig, time.monotonic(), value)
            while len(_cache) > 4096:
                _cache.pop(next(iter(_cache)))
    return value


def _ask_later(name: str, uid: int | None, sig: tuple) -> None:
    with _lock:
        if name in _pending:
            return
        _pending.add(name)

    def run() -> None:
        try:
            account_is_admin(name, uid, block=True)
        finally:
            with _lock:
                _pending.discard(name)

    threading.Thread(target=run, name="arx-admins", daemon=True).start()


def admin_names() -> set[str]:
    """Las cuentas LOCALES que administran (las que enumera passwd): uid 0, y las que pueden entrar al sistema (con
    shell de entrada) o tienen uid ≥ 1000 y `account_is_admin` dice que sí. Para «la última cuenta de
    administración» y lo que necesita una lista; la decisión de una sesión concreta va por `account_is_admin`."""
    import pwd
    out = set()
    for p in pwd.getpwall():
        if p.pw_uid == 0:
            out.add(p.pw_name)
            continue
        shell = os.path.basename(p.pw_shell or "")
        if p.pw_uid < 1000 and shell in ("nologin", "false", "sync", "halt", "shutdown", ""):
            continue
        if account_is_admin(p.pw_name, p.pw_uid):
            out.add(p.pw_name)
    return out
