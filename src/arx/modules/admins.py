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

`use_sudo=False` (revisión 0.1.2, gatefix: lo usa arx-gate) se queda en 1-3, sin lanzar ningún proceso: lo que solo
sabría `sudo -l` queda en None. El gate no puede preguntar a sudo: para leer sudoers (0440), sudo pasa a la cuenta 1
con setresuid(-1, 1, -1) (PERM_SUDOERS), y la unidad del gate no tiene CAP_SETUID en su CapabilityBoundingSet (medido
en Debian 13: «PERM_SUDOERS: setresuid(-1, 1, -1): Operation not permitted» y «unable to open /etc/sudoers: Operation
not permitted»; con CAP_SETUID funciona; NoNewPrivileges no influye siendo root). Dársela sería aflojar el gate, y el
gate no debe lanzar procesos: esa parte se la calcula el guardián y se la pasa por su socket (kguard.Accounts.tell).

API: `account_is_admin(name, uid=None) -> True | False | None` (None: no se puede decidir), `admin_names()` (las
cuentas locales que administran) e `invalidate()`.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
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


def _root_command(cmd: str) -> bool:
    cmd = cmd.strip()
    if not cmd:
        return False
    first = cmd.split()[0]
    return first == "ALL" or os.path.basename(first) in SHELLS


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
            ident, rest = words[i], words[i + 1:]
            target = rest[rest.index("as") + 1] if "as" in rest and rest.index("as") + 1 < len(rest) else "root"
            cmd = " ".join(rest[rest.index("cmd") + 1:]) if "cmd" in rest else "ALL"
            if "args" in cmd.split():
                cmd = cmd.split(" args")[0]
            out.append((words[0], ident, target == "root" and _root_command(cmd)))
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


def _sudo_root(output: str) -> bool:
    """¿Le concede `sudo -l` algo equivalente a root? Una entrada «(ALL…|root) [ETIQUETAS:] ALL» o una shell."""
    body = output.split("may run the following commands", 1)[-1] if "may run the following" in output else ""
    for line in body.splitlines()[1:]:
        m = re.match(r"\s*\(([^)]*)\)\s*(.*)$", line)
        if not m:
            continue
        runas = m.group(1).split(":")[0].replace(" ", "").split(",")
        if not ({"ALL", "root"} & set(runas)):
            continue
        cmds = re.sub(r"\b(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT|NOINTERCEPT):\s*",
                      "", m.group(2))
        if any(_root_command(c.lstrip("!").strip()) for c in cmds.split(",") if not c.strip().startswith("!")):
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
    if _by_doas(name, _group_names(name, gid)):
        return True   # doas: su ÚLTIMA regla que la nombra es un permit que equivale a root (un deny después, no)
    sudo = _by_sudo(name) if use_sudo else None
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
        if hit and hit[0] == sig and 0 <= now - hit[1] < ADMIN_TTL_S:
            return hit[2]
    if not block:
        _ask_later(name, uid, sig, use_sudo)
        return None
    value = _decide(name, uid) if use_sudo else _decide(name, uid, use_sudo=False)
    with _lock:
        if value is not None:
            _cache[name] = (sig, time.monotonic(), value)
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
