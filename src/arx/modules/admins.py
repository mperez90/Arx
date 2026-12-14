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


def _doas_rules(paths=None) -> list[str]:
    """Las identidades a las que doas.conf permite algo como root: «cuenta» o «:grupo»."""
    out: list[str] = []
    for p in DOAS_CONF if paths is None else paths:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                lines = f.read(65536).splitlines()
        except OSError:
            continue
        for line in lines:
            words = line.split("#", 1)[0].split()
            if not words or words[0] != "permit":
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
            ident = words[i]
            rest = words[i + 1:]
            if "as" in rest and rest[rest.index("as") + 1:rest.index("as") + 2] not in (["root"], []):
                continue   # como otra cuenta que no es root: no administra
            out.append(ident)
    return out


def _groups_of(name: str, gid: int) -> set[int] | None:
    try:
        return set(os.getgrouplist(name, gid))
    except (OSError, KeyError, AttributeError):
        return None


def _by_groups(name: str, gid: int | None) -> bool | None:
    """Sus grupos (sudo, wheel, admin, el de pam_wheel) y doas.conf. None si no se pueden saber sus grupos (y doas no
    la nombra)."""
    groups = _groups_of(name, gid) if gid is not None else None
    if groups is None:
        return True if name in _doas_rules() else None
    wanted = {g for g in (_gid(n) for n in (*ADMIN_GROUPS, *pam_wheel_groups())) if g is not None}
    if groups & wanted:
        return True
    names = set()
    import grp
    for g in groups:
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            continue
    return any(ident == name or (ident.startswith(":") and ident[1:] in names) for ident in _doas_rules())


def _by_sudo(name: str) -> bool | None:
    """`sudo -n -l -U`: True si le concede algo, False si no, None si no se pudo preguntar."""
    if not shutil.which("sudo"):
        return False
    try:
        r = subprocess.run(["sudo", "-n", "-l", "-U", name], capture_output=True, text=True, timeout=SUDO_TIMEOUT_S,
                           env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if "may run the following" in (r.stdout or ""):
        return True
    if r.returncode == 0 or "not allowed to run sudo" in (r.stdout or "") + (r.stderr or ""):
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
    sudo = _by_sudo(name)
    if sudo:
        return True
    if groups is None or sudo is None:
        return None
    return False


def account_is_admin(name: str, uid: int | None = None, *, block: bool = True) -> bool | None:
    """¿Administra esta cuenta? True/False si se sabe; None si no se puede decidir (desconocida, sin red de
    directorio, un error). Con `block=False` (la ruta caliente) nunca espera a `sudo`: contesta lo guardado y, si no
    hay nada, lo pregunta en segundo plano y devuelve None mientras tanto."""
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return None
    if uid == 0:
        return True
    sig, now = signature(), time.monotonic()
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
