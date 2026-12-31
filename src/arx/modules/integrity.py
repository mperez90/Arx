"""Integridad de la configuración crítica, fichero a fichero (B77) y con conocimiento de las piezas de Arx (B73).

Antes: un hash por grupo de ficheros. Un `sources.list` vacío nuevo cambiaba «apt_sources» igual que un
repositorio sin firma, y la alerta no decía qué fichero, qué cambió ni cómo. Ahora cada fichero tiene su
estado (contenido, significado según `cfgsem`, permisos, dueño, destino si es un enlace) y se compara por
separado: la alerta dice qué fichero, qué significa el cambio y trae el diff contra la copia buena.

Lo que escribe el propio Arx (sus unidades de systemd y sus drop-ins) está en un manifiesto con su contenido
esperado: si coincide, no es un hallazgo; si no coincide, alguien ha tocado a Arx.

Todo lo que se lee lo controla un atacante: sin seguir enlaces al leer, sin bloquearse en un FIFO, con
límite de tamaño y de número de ficheros.
"""
from __future__ import annotations

import difflib
import glob
import hashlib
import os
import re
import stat
import subprocess
import time
import zlib

from arx import config, fsname, memo, redact, runcmd, stateseal
from arx.i18n import tr
from arx.modules import cfgsem
from arx.modules import statsig
from arx.textio import textlines

MAX_FILES_PER_GROUP = 2_000
MAX_HASH = 64 << 20   # se hashea entero hasta aquí: añadir detrás del primer MB no puede pasar inadvertido
FULL_RECHECK_S = 3600  # aunque nada parezca cambiar, todo se relee y se rehashea al menos una vez por hora
MAX_DIFF_LINES = 40
OWN_MANIFEST = "own-artifacts.json"

_SYSTEMD_DIRS = ("/etc/systemd/system", "/usr/local/lib/systemd/system")
_UNIT_EXT = (".service", ".timer", ".socket", ".path", ".mount", ".automount", ".target")


_GENERATOR_DIRS = ("/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators")
# Listar todo esto (cuatro mil listados de directorio por barrido: ~3,7 ms) solo hace falta si algún directorio cambió: una
# unidad, un drop-in o un enlace nuevos cambian el inodo, el mtime y el ctime de su directorio (el ctime no se puede devolver
# con `touch -r`). La firma son esos directorios; además se rehace cada SYSTEMD_LIST_TTL_S (B78-b, P5a).
SYSTEMD_LIST_TTL_S = 300
_systemd_cache: dict = {}


def _dirs_signature(dirs) -> tuple:
    out = []
    for d in dirs:
        try:
            out.append((d, statsig.sig(os.stat(d))))  # lo recién cambiado no acierta: se vuelve a listar
        except OSError:
            out.append((d, None))
    return tuple(out)


# 0.1.3: what a pattern matches is listed again only when a directory it goes through changed. A name that comes, goes or
# is renamed changes the ctime of its directory, and nobody can set a ctime; a directory that changed less than 2 s ago is
# always listed (statsig), one on a mount whose server is a process too, and every pattern again within GLOB_AGAIN_S.
GLOB_AGAIN_S = 300
GLOBS_MAX = 4096
_globs: dict = {}


def _dir_sig(path: str):
    try:
        return statsig.sig(os.stat(path))
    except OSError:
        return None


def _walked(pattern: str) -> list | None:
    """[(directory, its signature)] of every directory whose names decide what `pattern` matches, signed before anything
    is listed. None: one of them is on a mount that is not to be believed."""
    from arx.modules import fusefence
    out: dict = {}
    parts = pattern.strip("/").split("/")
    cur, wild = ["/"], False
    for part in parts:
        if glob.has_magic(part) or wild:
            for d in cur:
                if d not in out:
                    out[d] = _dir_sig(d)
        if glob.has_magic(part):
            wild = True
            cur = [p for d in cur for p in glob.glob(os.path.join(glob.escape(d), part))]
        else:
            cur = [os.path.join(d, part) for d in cur]
    foreign = fusefence.devs()
    if any(isinstance(sig, tuple) and sig[0] in foreign for sig in out.values()):
        return None
    return list(out.items())


def _glob(pattern: str) -> list[str]:
    """`glob.glob(pattern)`, of an absolute pattern, listed again only when something it depends on changed."""
    hit, now, how = _globs.get(pattern), time.monotonic(), glob.glob
    if hit and hit[0] is how and 0 <= now - hit[1] < hit[2] and all(_dir_sig(d) == sig for d, sig in hit[3]):
        return list(hit[4])
    if not pattern.startswith("/"):
        return how(pattern)
    walked = _walked(pattern)
    got = how(pattern)
    if len(_globs) >= GLOBS_MAX:
        _globs.clear()
    if walked is None:
        _globs.pop(pattern, None)
        return got
    _globs[pattern] = (how, now, GLOB_AGAIN_S * (0.5 + zlib.crc32(os.fsencode(pattern)) % 32 / 64), walked, tuple(got))
    return got


def _systemd_paths() -> list[str]:
    top = (*_SYSTEMD_DIRS, *_GENERATOR_DIRS)
    hit, now = _systemd_cache.get("v"), time.monotonic()
    if hit and hit["top"] == top and 0 <= now - hit["at"] < SYSTEMD_LIST_TTL_S and _dirs_signature(hit["dirs"]) == hit["sig"]:
        return list(hit["paths"])
    out, subdirs = [], []
    for d in _SYSTEMD_DIRS:
        for ext in _UNIT_EXT:
            out += glob.glob(f"{d}/*{ext}")
        out += glob.glob(f"{d}/*.d/*.conf")           # drop-ins: persistencia clásica (ExecStartPre=…)
        out += glob.glob(f"{d}/*.wants/*") + glob.glob(f"{d}/*.requires/*")  # enlaces que habilitan
        subdirs += glob.glob(f"{d}/*.d") + glob.glob(f"{d}/*.wants") + glob.glob(f"{d}/*.requires")
    for d in _GENERATOR_DIRS:
        out += glob.glob(f"{d}/*")
    dirs = [*top, *sorted(subdirs)]
    _systemd_cache["v"] = {"top": top, "at": now, "dirs": dirs, "sig": _dirs_signature(dirs), "paths": list(out)}
    return out


# W0 (0.1.0): persistencias que no pasaban por ningún grupo. Cada lugar nuevo va en un grupo NUEVO (no se amplía uno
# existente): al actualizar, solo los ficheros de un grupo nuevo se adoptan en silencio con un aviso único; un fichero
# añadido a un grupo ya sellado saldría como «nuevo» (falso positivo en cada servidor que se actualice).
GROUPS_0_1_0 = ("systemd_user", "motd", "pam", "pam_modules", "udev", "kmod_conf", "at_jobs", "anacron",
                "sshd_config", "nss", "initramfs", "user_shell_init", "hosts",
                # W9: RHEL, Fedora, Amazon Linux (en Debian, grupos vacíos)
                "rpm_repos", "rpm_keys", "dnf_conf", "dnf_plugins", "cron_spool", "rc_local_rhel", "shell_init_rhel",
                # W12: reglas, configuración y plugins de auditd
                "audit_conf")
# 0.1.2 · cobertura-red (revisión 0.1.2, 06-H9): persistencias que ningún grupo veía. Como en 0.1.0, cada lugar va en
# un grupo NUEVO: lo que ya hubiera al actualizar se adopta una vez y se dice (no sale como «nuevo»).
GROUPS_0_1_2 = ("sshrc", "python_startup", "logrotate", "net_hooks", "pam_env", "polkit", "boot", "boot_menu", "fstab",
                "gitconfig", "net_ifupdown", "sysctl_conf",
                # las unidades de systemd que no están en /etc ni son de ningún paquete (_unit_file_paths)
                "unit_files")
# 0.1.3: los módulos de PAM que se compilan aquí, fuera de las carpetas de los paquetes (_pam_modules_local)
GROUPS_0_1_3 = ("pam_modules_local",)
PAM_MODULES = ("pam_modules", *GROUPS_0_1_3)
# Donde lo que instaló un paquete, tal cual y dentro de su transacción, se adopta sin autoría de auditd. Los complementos de
# dnf (los trae dnf-plugins-core, o el propio .rpm de Arx) y los módulos de PAM solo así; lo que no se pueda decir de ellos
# conserva su gravedad. En los demás grupos decide la autoría de auditd, y el contenido solo cuando auditd no apuntó a nadie.
BY_CONTENT = (*GROUPS_0_1_2, "dnf_plugins", *PAM_MODULES)
GROUP_NAMES = ("authorized_keys_root", "authorized_keys_users", "sudoers", "sudoers_d", "passwd", "ld_preload",
               "cron", "systemd", "apt_sources", "apt_conf", "apt_keys", "rc_local", "shell_init", "ld_conf", "ssh_ca",
               *GROUPS_0_1_0, *GROUPS_0_1_2, *GROUPS_0_1_3)
# Grupos que se vigilan desde después de la primera base por fichero (0.0.9rc3): una base de entonces no guarda
# `meta.integrity_groups` y no los conocía. Sus ficheros no son «nuevos» al actualizar: ya estaban (piloto A).
ADDED_AFTER_PER_FILE = frozenset({"rc_local", "shell_init", "ld_conf", "ssh_ca", *GROUPS_0_1_0, *GROUPS_0_1_2,
                                  *GROUPS_0_1_3})


def known_groups(meta: dict) -> set[str]:
    """Los grupos que vigilaba Arx cuando se selló (o se adoptó por última vez) la base."""
    recorded = meta.get("integrity_groups")
    if isinstance(recorded, list):
        return set(recorded)
    return set(GROUP_NAMES) - ADDED_AFTER_PER_FILE


# ── ssh_ca: las CA de certificados de usuario que sshd acepta (M4) ───────────
# `TrustedUserCAKeys` (un fichero de claves públicas de CA) y `AuthorizedPrincipalsFile` (qué nombres puede llevar un
# certificado para entrar como una cuenta) deciden quién entra con un certificado: se vigilan como `authorized_keys`.
# Qué ficheros son lo dice `sshd -T` (lo que sshd entiende de verdad, con sus Include); como lanzarlo cada barrido
# costaría, la respuesta se guarda mientras no cambie ningún fichero de la configuración.
SSHD_DIR = "/etc/ssh"
SSHD_CONFIG = "/etc/ssh/sshd_config"
_ssh_ca_cache: list = [None]  # [(generación, ajustes)]
_DIRECTIVE = re.compile(r"^\s*([A-Za-z]+)\s*(?:=\s*|\s+)(.*?)\s*$")


def clear_ssh_ca_cache() -> None:
    _ssh_ca_cache[0] = None


_SYSTEMD_USER_DIRS = ("/etc/systemd/user", "/usr/local/lib/systemd/user")
_PAM_MODULE_GLOBS = ("/lib/*/security/*.so", "/usr/lib/*/security/*.so", "/lib64/security/*.so",
                     "/usr/lib64/security/*.so", "/lib/security/*.so", "/usr/lib/security/*.so")
_USER_SHELL_FILES = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile",
                     # medido con Atomic Red Team: ~/.shrc (sh/dash con ENV), ksh, csh/tcsh
                     ".shrc", ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".login")


def _systemd_user_paths() -> list[str]:
    """Unidades de usuario: las de todo el sistema (/etc/systemd/user) y las de cada cuenta (~/.config/systemd/user).
    Una unidad de usuario con `loginctl enable-linger` corre sin que nadie inicie sesión: persistencia sin root."""
    dirs = [*_SYSTEMD_USER_DIRS, *(f"{h}/.config/systemd/user" for _u, h in _account_homes())]
    out = []
    for d in dirs:
        for ext in _UNIT_EXT:
            out += _glob(f"{d}/*{ext}")
        # revisión de la pista (TOCTOU/kernel, 4): `glob` recorría un `x.wants` que es un enlace del usuario (a /proc,
        # a /etc): sus «unidades» eran /proc/sysrq-trigger o /etc/shadow. Un .wants/.d que es un enlace no se recorre
        for sub in _glob(f"{d}/*.d") + _glob(f"{d}/*.wants"):
            if os.path.islink(sub):
                out.append(sub)   # el enlace en sí se vigila (su destino cambia = la persistencia cambia)
                continue
            out += _glob(f"{sub}/*.conf") if sub.endswith(".d") else _glob(f"{sub}/*")
    return out


def _pam_modules() -> list[str]:
    """Módulos PAM (.so): uno sustituido o añadido es la puerta trasera clásica que acepta cualquier contraseña. Con
    /usr fusionado, /lib es un enlace a /usr/lib: se cuenta cada fichero una vez."""
    seen, out = set(), []
    for pattern in _PAM_MODULE_GLOBS:
        for p in _glob(pattern):
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                out.append(real)
    return out


_PAM_LOCAL_GLOBS = ("/usr/local/lib/security/*.so", "/usr/local/lib64/security/*.so", "/usr/local/lib/*/security/*.so")
_PAM_STACKS = ("/etc/pam.d", "/usr/lib/pam.d", "/etc/pam.conf")
_PAM_NAMED = re.compile(r"(?<![^\s=\]])/[^\s\]#]+\.so(?=\s|$)")
_pam_named_cache = memo.Memo(ttl=3600.0, retry=1.0, retry_max=30.0, size=4)   # firma de los ficheros → rutas


def _pam_named() -> list[str]:
    """Las rutas absolutas de módulos que nombra la configuración de PAM. Se vuelve a leer si cambia algún fichero."""
    files = [p for d in _PAM_STACKS[:2] for p in _glob(f"{d}/*")] + [_PAM_STACKS[2]]

    def read():
        out, whole = set(), True
        for p in files:
            _meta, data = _read_safely(os.path.realpath(p))   # en la familia RHEL, system-auth es un enlace
            whole = whole and (data is not None or not os.path.isfile(p))
            for line in (data or b"").decode("utf-8", errors="replace").replace("\\\n", " ").split("\n"):
                out.update(_PAM_NAMED.findall(line.partition("#")[0]))
        return sorted(out) if whole else memo.Partial(sorted(out))   # con uno sin leer, se repite enseguida
    return _pam_named_cache.get(_dirs_signature(files), read, [])


def _pam_modules_local(known=()) -> list[str]:
    """Los módulos de PAM que no están en las carpetas de los paquetes: los de /usr/local y los que la configuración
    nombra con su ruta."""
    known = set(known or _pam_modules())
    found = [*(p for g in _PAM_LOCAL_GLOBS for p in _glob(g)), *_pam_named()]
    return sorted({r for p in found if (r := os.path.realpath(p)) not in known and os.path.exists(r)})


def _account_homes() -> list[tuple[str, str]]:
    return [("root", "/root"), *((os.path.basename(h), h) for h in sorted(_glob("/home/*")))]


def _sshd_T() -> str | None:
    """La configuración efectiva de sshd según `sshd -T`, o None si aquí no se puede pedir (no hay sshd, no es root,
    falta /run/sshd con la activación por socket…)."""
    exe = runcmd.tool("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    if not exe:
        return None
    try:
        r = runcmd.run([exe, "-T"], capture_output=True, text=True, errors="replace", timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 and r.stdout.strip() else None


def _directives(path: str, depth: int = 0, seen: set | None = None):
    """(palabra en minúscula, valor) de un fichero de configuración de sshd, con sus `Include` en su sitio. Avisa del
    primer `Match` (`("match", …)`): lo que sigue es condicional y quien lea ajustes globales debe pararse ahí."""
    seen = set() if seen is None else seen
    if path in seen or depth > 4 or len(seen) >= 64:
        return
    seen.add(path)
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except OSError:
        return
    for line in lines:
        m = _DIRECTIVE.match(line)
        if not m or line.lstrip().startswith("#"):
            continue
        kw, val = m.group(1).lower(), m.group(2).strip().strip('"')
        if kw == "include":
            for pat in val.split():
                pat = pat if os.path.isabs(pat) else os.path.join(SSHD_DIR, pat)
                for inc in sorted(_glob(pat)):
                    yield from _directives(inc, depth + 1, seen)
            continue
        yield kw, val


def _sshd_conf_files() -> list[str]:
    seen: set = set()
    for _ in _directives(SSHD_CONFIG, 0, seen):
        pass  # recorre los Include: `seen` acaba con todos los ficheros leídos
    return sorted(seen | {SSHD_CONFIG})


def _generation() -> tuple:
    out = []
    for p in _sshd_conf_files():
        try:
            out.append((p, statsig.sig(os.lstat(p))))
        except OSError:
            out.append((p, None))
    return tuple(out)


def _ssh_ca_from_text(effective: str) -> dict:
    out: dict = {"trusted": [], "principals": []}
    for line in textlines(effective):
        kw, _, val = line.strip().partition(" ")
        val = val.strip()
        if not val or val.lower() == "none":
            continue
        if kw == "trustedusercakeys":
            out["trusted"].append(val)
        elif kw == "authorizedprincipalsfile":
            out["principals"].append(val)
    return out


def _ssh_ca_from_config() -> dict:
    out: dict = {"trusted": [], "principals": []}
    got: set = set()
    for kw, val in _directives(SSHD_CONFIG):
        if kw == "match":
            break
        key = {"trustedusercakeys": "trusted", "authorizedprincipalsfile": "principals"}.get(kw)
        if key and kw not in got:  # como en sshd, vale el primer valor
            got.add(kw)
            if val and val.lower() != "none":
                out[key].append(val)
    return out


def ssh_ca_settings() -> dict:
    """{"trusted": [ficheros de CA], "principals": [patrones de AuthorizedPrincipalsFile]}, con caché por generación
    de la configuración."""
    gen = _generation()
    hit = _ssh_ca_cache[0]
    if hit and hit[0] == gen:
        return hit[1]
    effective = _sshd_T()
    settings = _ssh_ca_from_text(effective) if effective is not None else _ssh_ca_from_config()
    settings["trusted"] = [p if os.path.isabs(p) else os.path.join(SSHD_DIR, p) for p in settings["trusted"]]
    _ssh_ca_cache[0] = (gen, settings)
    return settings


def _expand_principals(pattern: str, user: str, home: str) -> str | None:
    """Los tokens de sshd (`%h`, `%u`, `%U`, `%%`); una ruta relativa cuelga del directorio de la cuenta."""
    uid = ""
    if "%U" in pattern:
        import pwd
        try:
            uid = str(pwd.getpwnam(user).pw_uid)
        except KeyError:
            return None
    path = pattern.replace("%%", "\0").replace("%h", home).replace("%u", user).replace("%U", uid).replace("\0", "%")
    return path if os.path.isabs(path) else os.path.join(home, path)


def ssh_ca_files() -> list[str]:
    """Los ficheros que deciden quién entra con un certificado: el de las CA y los de principales de cada cuenta."""
    st = ssh_ca_settings()
    files = set(st["trusted"])
    for pattern in st["principals"]:
        for user, home in _account_homes():
            if (p := _expand_principals(pattern, user, home)):
                files.add(os.path.normpath(p))
    return sorted(files)


def groups() -> dict[str, list[str]]:
    """Grupo → rutas candidatas (existan o no). El grupo decide cómo se entiende el contenido."""
    home_keys = [f"{h}/.ssh/{n}" for h in _glob("/home/*") for n in ("authorized_keys", "authorized_keys2")]
    return {
        "authorized_keys_root": ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"],
        "authorized_keys_users": home_keys,
        "sudoers": ["/etc/sudoers"],
        "sudoers_d": _glob("/etc/sudoers.d/*"),
        "passwd": ["/etc/passwd"],
        "ld_preload": ["/etc/ld.so.preload"],
        "cron": ["/etc/crontab", *_glob("/etc/cron.d/*"), *_glob("/var/spool/cron/crontabs/*"),
                 *(p for d in ("hourly", "daily", "weekly", "monthly") for p in _glob(f"/etc/cron.{d}/*"))],
        "systemd": _systemd_paths(),
        "apt_sources": ["/etc/apt/sources.list", *_glob("/etc/apt/sources.list.d/*")],
        "apt_conf": ["/etc/apt/apt.conf", *_glob("/etc/apt/apt.conf.d/*")],
        "apt_keys": ["/etc/apt/trusted.gpg", *_glob("/etc/apt/trusted.gpg.d/*"), *_glob("/etc/apt/keyrings/*")],
        # persistencias clásicas que no pasan por systemd ni cron (HZ#M3-6: rc-local.service ejecuta /etc/rc.local)
        "rc_local": ["/etc/rc.local"],
        "shell_init": ["/etc/profile", *_glob("/etc/profile.d/*"), "/etc/bash.bashrc", "/etc/environment",
                       *(f"/root/{n}" for n in _USER_SHELL_FILES)],
        "ld_conf": ["/etc/ld.so.conf", *_glob("/etc/ld.so.conf.d/*")],
        # M4: las CA que sshd acepta para certificados de usuario y los principales que les permite
        "ssh_ca": ssh_ca_files(),
        # ── W0 (0.1.0) ──
        "systemd_user": _systemd_user_paths(),
        "motd": _glob("/etc/update-motd.d/*"),                    # corre como root en cada inicio de sesión
        "pam": ["/etc/pam.conf", *_glob("/etc/pam.d/*")],
        "pam_modules": (packaged := _pam_modules()),
        "pam_modules_local": _pam_modules_local(packaged),
        "udev": _glob("/etc/udev/rules.d/*"),                    # RUN+= corre una orden al aparecer un dispositivo
        "kmod_conf": ["/etc/modules", *_glob("/etc/modules-load.d/*"), *_glob("/etc/modprobe.d/*")],
        "at_jobs": [p for p in _glob("/var/spool/cron/atjobs/*") + _glob("/var/spool/at/*")
                    if not os.path.basename(p).startswith(".")],
        "anacron": ["/etc/anacrontab"],
        "sshd_config": ["/etc/ssh/sshd_config", *_glob("/etc/ssh/sshd_config.d/*")],
        "nss": ["/etc/nsswitch.conf"],
        "initramfs": ["/etc/initramfs-tools/modules", "/etc/dracut.conf", *_glob("/etc/initramfs-tools/hooks/*"),
                      *_glob("/etc/initramfs-tools/scripts/*/*"), *_glob("/etc/initramfs-tools/conf.d/*"),
                      *_glob("/etc/dracut.conf.d/*")],
        "user_shell_init": [f"{h}/{n}" for h in sorted(_glob("/home/*")) for n in _USER_SHELL_FILES],
        "hosts": ["/etc/hosts"],
        # ── W9 (0.1.0): RHEL, Fedora, Amazon Linux ──
        # la cadena de confianza de dnf, como sources.list
        "rpm_repos": [p for d in ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d",
                                  "/etc/dnf/repos.override.d", "/usr/share/dnf5/repos.override.d") for p in _glob(d + "/*.repo")],
        "rpm_keys": _glob("/etc/pki/rpm-gpg/*"),              # una llave nueva hace «firmado» lo que firme
        "dnf_conf": ["/etc/dnf/dnf.conf", "/etc/yum.conf"],
        # código de dnf: corre como root en cada dnf (las órdenes de actions.d de libdnf5, también)
        "dnf_plugins": [*_glob("/etc/dnf/plugins/*"), *_glob("/etc/dnf/libdnf5-plugins/*.conf"),
                        *_glob("/etc/dnf/libdnf5-plugins/actions.d/*"),
                        *_glob("/usr/lib/python3*/site-packages/dnf-plugins/*.py")],
        "cron_spool": [p for p in _glob("/var/spool/cron/*") if os.path.isfile(p)],   # crontabs de RHEL
        "rc_local_rhel": ["/etc/rc.d/rc.local"],
        "shell_init_rhel": ["/etc/bashrc", "/etc/csh.cshrc", "/etc/csh.login"],
        # W12: lo que decide qué ve auditd y qué corre con cada evento. Una regla `-a never` delante de las de Arx, un
        # `-e 0`, log_file a otra parte o un plugin activo (corre como root con cada evento) ciegan o persisten. No
        # /etc/audit/audit.rules: augenrules lo regenera desde rules.d en cada arranque de auditd. Las reglas que
        # escribe Arx (50-arx.rules) están en su registro de piezas propias.
        "audit_conf": ["/etc/audit/auditd.conf", *_glob("/etc/audit/rules.d/*"),
                       *_glob("/etc/audit/plugins.d/*"), "/etc/audisp/audispd.conf",
                       *_glob("/etc/audisp/plugins.d/*")],
        **_groups_0_1_2(),
    }


# ── 0.1.2 · cobertura-red (revisión 0.1.2, 06-H9) ────────────────────────────
# Las rutas de las cuentas se nombran a partir de su directorio (no con glob sobre /home/*/…): lo que se lee pasa por
# `_read_safely` (sin seguir el último enlace, sin bloquearse, acotado), como todo lo demás de este módulo.
_PY_SITE_GLOBS = ("/usr/lib/python3/dist-packages", "/usr/lib/python3*/site-packages", "/usr/lib/python3*/dist-packages",
                  "/usr/lib64/python3*/site-packages", "/usr/local/lib/python3*/dist-packages",
                  "/usr/local/lib/python3*/site-packages", "/usr/local/lib64/python3*/site-packages")


def _py_site_dirs() -> list[str]:
    out = []
    for pattern in _PY_SITE_GLOBS:
        out += [d for d in sorted(_glob(pattern)) if os.path.isdir(d) and not os.path.islink(d)]
    return list(dict.fromkeys(out))


_NOLOGIN = ("nologin", "false", "sync", "shutdown", "halt", "true")
_NOT_HOMES = ("/", "/nonexistent", "/dev/null", "/var/empty", "/root", "/bin", "/sbin", "/usr/bin", "/usr/sbin")


PASSWD = "/etc/passwd"
_local_cache: dict = {"sig": None, "rows": []}


def local_accounts(path: str = PASSWD) -> list:
    """Las cuentas LOCALES de /etc/passwd, en caché mientras el fichero no cambie. Ronda 3 (O-N9): `getpwall()` en cada
    barrido es caro con SSSD en modo enumerate, y las cuentas de sistema que importan aquí son locales."""
    import pwd
    try:
        st = os.stat(path)
    except OSError:
        return []
    sig = statsig.settling(st)
    if _local_cache["sig"] == sig:
        return _local_cache["rows"]
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) >= 7 and p[2].isdigit():
                    rows.append(pwd.struct_passwd((p[0], "x", int(p[2]), int(p[3]) if p[3].isdigit() else 0,
                                                   p[4], p[5], p[6])))
    except OSError:
        return []
    _local_cache.update(sig=sig, rows=rows)
    return rows


def _service_homes() -> list[str]:
    """Revisión S12: las cuentas de sistema con una shell de verdad o un ~/.ssh (el git de Gitea en /var/lib/gitea,
    postgres): su ~/.ssh/rc, su .local de Python o su .gitconfig también corren solos. Fuera de /home y de /root."""
    out = []
    accounts = local_accounts()
    for p in accounts:
        h = os.path.normpath(p.pw_dir or "/")
        if h in _NOT_HOMES or h.startswith("/home/") or h.startswith(("/proc", "/sys", "/dev", "/run")):
            continue
        shell = os.path.basename(p.pw_shell or "")
        if (shell and shell not in _NOLOGIN) or os.path.isdir(f"{h}/.ssh"):
            if os.path.isdir(h) and not os.path.islink(h):
                out.append(h)
    return sorted(set(out))[:64]


_VENV_BASES = ("/opt", "/srv", "/usr/local")
_CONDA = ("miniconda3", "anaconda3", "miniforge3", "mambaforge", "conda")


_venv_cache: dict = {"key": None, "at": 0.0, "dirs": []}
VENV_EVERY_S = 600


def _venv_site_dirs(homes: list[str]) -> list[str]:
    """Revisión S12: los site-packages de los virtualenv y de conda (acotado): un .pth ahí corre con cada Python de esa
    aplicación. Ronda 3 (O-N5): en caché 10 min (recorrer dos niveles de cada casa en cada barrido costaba segundos
    en un hosting con miles de cuentas)."""
    key = tuple(homes)
    now = time.monotonic()
    if _venv_cache["key"] == key and now - _venv_cache["at"] < VENV_EVERY_S:
        return list(_venv_cache["dirs"])
    dirs = _venv_scan(homes)
    _venv_cache.update(key=key, at=now, dirs=dirs)
    return list(dirs)


def _venv_scan(homes: list[str]) -> list[str]:
    pats = []
    for b in (*_VENV_BASES, *homes):
        pats += [f"{b}/*/lib/python3*/site-packages", f"{b}/*/*/lib/python3*/site-packages",
                 f"{b}/.venv/lib/python3*/site-packages", f"{b}/venv/lib/python3*/site-packages"]
        pats += [f"{b}/{c}/lib/python3*/site-packages" for c in _CONDA]
        pats += [f"{b}/{c}/envs/*/lib/python3*/site-packages" for c in _CONDA]
    out: list[str] = []
    for pat in pats:
        out += glob.glob(pat)
        if len(out) >= 128:
            break
    return [d for d in dict.fromkeys(out) if os.path.isdir(d) and not os.path.islink(d)][:64]


def _git_includes(files: list[str]) -> list[str]:
    """Revisión S12: los ficheros que incluye una configuración de git (`[include] path`): se vigilan como ella."""
    out = []
    for f in files:
        _meta, data = _read_safely(f)
        if not data:
            continue
        parsed = cfgsem.gitconfig_lines(data.decode("utf-8", errors="replace"))
        home = os.path.dirname(f) if not f.endswith("/.config/git/config") else f[:-len("/.config/git/config")]
        for item in parsed.canon or ():
            if cfgsem._GIT_INCLUDE.match(item):
                p = item.split("=", 1)[1].strip().strip('"')
                p = (home + p[1:]) if p.startswith("~/") else p if p.startswith("/") else os.path.join(os.path.dirname(f), p)
                out.append(os.path.normpath(p))
    return list(dict.fromkeys(out))[:32]


def _groups_0_1_2() -> dict[str, list[str]]:
    from arx.modules import sysctls
    homes = [h for _u, h in _account_homes()]
    service = _service_homes()
    py = _py_site_dirs()
    user_py = [d for h in homes + service for d in _glob(f"{h}/.local/lib/python3*/site-packages")]
    user_py += [d for d in _venv_site_dirs(homes + service) if d not in py and d not in user_py]
    git = ["/etc/gitconfig", *(f"{h}/.gitconfig" for h in homes + service),
           *(f"{h}/.config/git/config" for h in homes + service)]
    homes = homes + service
    return {
        # sshd ejecuta /etc/ssh/sshrc (o ~/.ssh/rc) en cada inicio de sesión SSH, antes de la shell (T1546.004)
        "sshrc": ["/etc/ssh/sshrc", *(f"{h}/.ssh/rc" for h in homes)],
        # Python ejecuta las líneas «import» de cada .pth y sitecustomize/usercustomize en CADA arranque (T1546.018)
        "python_startup": [*(p for d in py + user_py for p in _glob(f"{d}/*.pth")),
                           *(f"{d}/{n}" for d in py + user_py for n in ("sitecustomize.py", "usercustomize.py")),
                           *_glob("/etc/python3*/sitecustomize.py")],
        # postrotate/prerotate corren como root cada día
        "logrotate": ["/etc/logrotate.conf", *_glob("/etc/logrotate.d/*")],
        # scripts que corren como root con cada evento de red: NetworkManager, dhclient, networkd-dispatcher, ifupdown
        "net_hooks": [*_glob("/etc/NetworkManager/dispatcher.d/*"), *_glob("/etc/NetworkManager/dispatcher.d/*/*"),
                      *_glob("/etc/dhcp/dhclient-enter-hooks.d/*"), *_glob("/etc/dhcp/dhclient-exit-hooks.d/*"),
                      *_glob("/etc/dhcp/dhclient.d/*"), "/etc/dhclient-enter-hooks", "/etc/dhclient-exit-hooks",
                      *_glob("/etc/networkd-dispatcher/*.d/*"),
                      *(p for d in ("if-up.d", "if-down.d", "if-pre-up.d", "if-post-down.d")
                        for p in _glob(f"/etc/network/{d}/*")),
                      # revisión S12: dhcpcd y ppp
                      "/etc/dhcpcd.enter-hook", "/etc/dhcpcd.exit-hook", "/etc/ppp/ip-up", "/etc/ppp/ip-down",
                      *(p for d in ("ip-up.d", "ip-down.d", "ipv6-up.d", "ipv6-down.d")
                        for p in _glob(f"/etc/ppp/{d}/*"))],
        # revisión S12: up/post-up… de ifupdown, en /etc/network/interfaces y sus interfaces.d
        "net_ifupdown": ["/etc/network/interfaces", *_glob("/etc/network/interfaces.d/*")],
        # variables de entorno de cada inicio de sesión (LD_PRELOAD en pam_env.conf es una puerta trasera)
        "pam_env": ["/etc/security/pam_env.conf", *(f"{h}/.pam_environment" for h in homes),
                    # revisión S12: el entorno de las unidades de usuario de systemd (environment.d)
                    *_glob("/etc/environment.d/*.conf"),
                    *(p for h in homes for p in _glob(f"{h}/.config/environment.d/*.conf"))],
        # una regla de polkit que devuelve YES da privilegios sin contraseña
        # /usr/share/polkit-1/rules.d es de los paquetes: lo ve verify-disk (revisión O5: `apt install fwupd` era crítico)
        "polkit": [*_glob("/etc/polkit-1/rules.d/*"),
                   *_glob("/etc/polkit-1/localauthority/*/*.pkla"),
                   *_glob("/var/lib/polkit-1/localauthority/*/*.pkla")],
        # el arranque: init=, apagar AppArmor/SELinux o la firma de módulos; y la línea con la que arrancó este kernel
        "boot": ["/etc/default/grub", *_glob("/etc/default/grub.d/*"), *_glob("/etc/grub.d/*"), "/proc/cmdline",
                 "/etc/kernel/cmdline"],   # revisión S12: la línea de los BLS (RHEL, Fedora, systemd-boot)
        # el menú que genera update-grub: solo cuenta una opción peligrosa (cambia con cada kernel). Revisión S12: las
        # entradas BLS (`grubby --args`) y grubenv (kernelopts en RHEL 8)
        "boot_menu": ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", *_glob("/boot/loader/entries/*.conf"),
                      "/boot/grub/grubenv", "/boot/grub2/grubenv", *_glob("/boot/efi/EFI/*/grubenv")],
        # los parámetros del núcleo en el próximo arranque: cuenta lo que deje más débil una clave que protege o que Arx necesita
        "sysctl_conf": [*(p for d in sysctls.CONF_DIRS if os.path.realpath(d) == d for p in _glob(f"{d}/*.conf")), sysctls.CONF_LAST],
        # montajes: quitar noexec/nosuid de /tmp, o tapar /proc/<pid> con un bind (T1564.013)
        "fstab": ["/etc/fstab"],
        # core.hooksPath o core.fsmonitor: código que corre en cada git de quien lo usa (root incluido)
        "gitconfig": [*git, *_git_includes(git)],
        "unit_files": _unit_file_paths(),
    }


# Las carpetas de unidades de los paquetes y las de los servicios portables; y lo que enlaza /etc/systemd/system desde fuera
UNIT_LIB_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system")
UNIT_ATTACHED_DIRS = ("/etc/systemd/system.attached", "/etc/systemd/system.control")
_unit_files_cache: dict = {}


def is_unit_file(path: str) -> bool:
    """¿Es una unidad (o un drop-in) en una de esas carpetas, o lo que enlaza /etc/systemd/system?"""
    d = os.path.dirname(path)
    d = os.path.dirname(d) if d.endswith(".d") and path.endswith(".conf") else d
    return path.endswith((*_UNIT_EXT, ".swap", ".conf")) and \
        (d in {os.path.realpath(x) for x in (*UNIT_LIB_DIRS, *UNIT_ATTACHED_DIRS)} or path in _linked_units())


def _linked_units() -> set[str]:
    """Lo que enlaza /etc/systemd/system y no está en ninguna carpeta de unidades (`systemctl link`)."""
    inside = tuple(os.path.realpath(d) + "/" for d in (*_SYSTEMD_DIRS, *UNIT_LIB_DIRS, *UNIT_ATTACHED_DIRS))
    out = set()
    for p in _systemd_paths():
        if os.path.islink(p):
            real = os.path.realpath(p)
            if real.endswith((*_UNIT_EXT, ".swap", ".conf")) and not real.startswith(inside):
                out.add(real)
    return out


def _unit_file_paths() -> list[str]:
    """Las unidades y los drop-ins de esas carpetas que no son de ningún paquete, y los de la base mientras sigan ahí
    (watch_units). Si el gestor de paquetes no contesta, lo de la última vez."""
    from arx.modules import pkgdb, provenance
    _systemd_paths()
    listed, gen = (_systemd_cache.get("v") or {}).get("at"), pkgdb.generation()
    hit = _unit_files_cache.get("v")
    if hit is None or gen is None or hit["of"] != (listed, gen) or _dirs_signature(hit["dirs"]) != hit["sig"]:
        tops = list(dict.fromkeys(os.path.realpath(d) for d in (*UNIT_LIB_DIRS, *UNIT_ATTACHED_DIRS)))
        subs = [d for top in tops for d in sorted(glob.glob(f"{top}/*.d"))]
        sig = _dirs_signature([*tops, *subs])
        there = [p for d in tops for ext in (*_UNIT_EXT, ".swap") for p in glob.glob(f"{d}/*{ext}")]
        there = [p for p in [*there, *(p for d in subs for p in glob.glob(f"{d}/*.conf")), *sorted(_linked_units())]
                 if os.path.isfile(p) and not os.path.islink(p)]
        try:
            owners = pkgdb.owners(there)
            hit = {"of": (listed, gen), "dirs": [*tops, *subs], "sig": sig, "paths": [p for p in there if owners.get(p) is None]}
            _unit_files_cache["v"] = hit
        except provenance.NoAnswer:
            pass
    return list(dict.fromkeys([*(hit["paths"] if hit else []),
                               *(p for p in _unit_files_cache.get("sealed", ()) if os.path.lexists(p))]))


def watch_units(sealed: dict[str, dict]) -> None:
    """Las de «unit_files» que hay en la base: se siguen mirando aunque un paquete se quede con ellas."""
    _unit_files_cache["sealed"] = tuple(p for p, s in sealed.items() if s.get("g") == "unit_files")


def _read_safely(path: str) -> tuple[dict | None, bytes | None]:
    """(metadatos, contenido) sin seguir enlaces ni bloquearse. (None, None) si no existe.

    El contenido devuelto es el primer MB (lo que se analiza); `meta` lleva el tamaño y el sha256 del fichero
    ENTERO (hasta MAX_HASH), para que lo añadido detrás también cambie la huella."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, None
    meta = {"mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
    if stat.S_ISLNK(st.st_mode):
        try:
            meta["link"] = os.readlink(path)
        except OSError:
            meta["link"] = "?"
        return meta, None
    if not stat.S_ISREG(st.st_mode):
        meta["special"] = stat.S_IFMT(st.st_mode)  # un FIFO o un dispositivo donde va configuración
        return meta, None
    from arx.modules import safepath
    if safepath.virtual_fs(st):
        # revisión de la pista (TOCTOU/kernel, 4): `~/.config/systemd/user/x.wants → /proc` hacía leer como root
        # /proc/sysrq-trigger (EIO: el barrido entero caía) o /proc/kmsg (se consume). Un fichero de /proc o /sys donde
        # va configuración no se abre: es «especial»
        meta["special"] = "virtual"
        return meta, None
    # Revisión 0.1.2, 03-H4: entre el lstat y el open, un directorio del camino (`~/.config/systemd/user/x.wants`) se
    # puede cambiar por un enlace a /dev, y el open de `…/x.wants/watchdog` abría el dispositivo del servidor (abrirlo
    # arma el watchdog). Se abre con O_PATH, se mira que sea un fichero regular y ESE inodo, y solo entonces se lee.
    got = safepath.open_regular(path, expect=(st.st_dev, st.st_ino), strict=False)
    if got is None:
        return meta, None
    with os.fdopen(got[0], "rb") as f:
        fst = os.fstat(f.fileno())
        if not stat.S_ISREG(fst.st_mode):
            return meta, None
        try:   # un error de lectura de UN fichero no deja sin integridad a todos los demás
            data = f.read(cfgsem.MAX_TEXT + 1)
            h, seen = hashlib.sha256(data), len(data)
            while seen < MAX_HASH and (chunk := f.read(min(1 << 20, MAX_HASH - seen))):
                h.update(chunk)
                seen += len(chunk)
        except OSError:
            meta["unreadable"] = True
            return meta, None
    meta["size"] = fst.st_size
    meta["full_sha"] = h.hexdigest()
    return meta, data


def state_from(path: str, group: str, data: bytes, meta: dict) -> dict:
    """Estado de unos bytes conocidos (la copia de la bóveda), con los metadatos que se le den."""
    if group == "apt_keys":
        parsed = cfgsem.analyze(group, data)
    else:
        parsed = cfgsem.analyze(group, data.decode("utf-8", errors="replace"), deb822=path.endswith(".sources"))
    out = {"g": group, **meta, "at": time.time(), "sha": hashlib.sha256(data).hexdigest(), "ok": parsed.ok,
           "canon": _jsonable(parsed.canon) if parsed.ok else None}
    if not parsed.ok:
        out["reason"] = parsed.reason
    return out


def state(path: str, group: str) -> dict | None:
    """Estado de un fichero vigilado, apto para JSON. None si no existe."""
    meta, data = _read_safely(path)
    if meta is None:
        return None
    out = {"g": group, **meta, "at": time.time()}
    if data is None:
        out["sha"] = None
        out["ok"] = "link" in meta  # un enlace se compara por su destino; lo especial no se entiende
        out["canon"] = None
        return out
    out["sha"] = out.pop("full_sha", None) or hashlib.sha256(data).hexdigest()
    if group == "apt_keys":
        parsed = cfgsem.analyze(group, data)
    else:
        text = data.decode("utf-8", errors="replace")
        parsed = cfgsem.analyze(group, text, deb822=path.endswith(".sources"))
    out["ok"] = parsed.ok
    out["canon"] = _jsonable(parsed.canon) if parsed.ok else None
    if not parsed.ok:
        out["reason"] = parsed.reason
    return out


def _jsonable(x):
    if isinstance(x, (tuple, list)):
        return [_jsonable(i) for i in x]
    return x


def _tupled(x):
    if isinstance(x, list):
        return tuple(_tupled(i) for i in x)
    return x


# Caché por fichero para el barrido de cada 30 s: releer, hashear y analizar ~100 ficheros cada vez costaba un 2-3 %
# de CPU en reposo. Un fichero se relee si cambia su lstat (con ctime, que un `touch -r` no puede devolver a su
# valor), si auditd vio una escritura que la caché no conocía, o si pasó FULL_RECHECK_S desde la última lectura.
# Lo de auditd se compara por la IDENTIDAD del último evento (serie, arranque, pid, ejecutable), no por su fecha: con
# el reloj retrocedido una escritura nueva lleva una fecha vieja (HZ#8 de Q) y un filtro por fecha la dejaría fuera.
_cache: dict[str, tuple[tuple, dict, float, str | None]] = {}


def _last_writer(writers, path: str) -> str | None:
    if not writers:
        return None
    evs = writers(path, None)
    if not evs:
        return None
    last = evs[-1]
    return repr(tuple(last.get(k) for k in ("boot", "serial", "at", "pid", "exe")))


def _stat_key(path: str) -> tuple | None:
    try:
        st = os.lstat(path)
    except (OSError, ValueError):     # ValueError: un NUL en la ruta
        return None
    return (statsig.sig(st), st.st_mode, st.st_uid, st.st_gid)


def clear_cache() -> None:
    _cache.clear()
    _systemd_cache.clear()
    _globs.clear()
    _unit_files_cache.clear()


def cached_state(path: str, group: str, writers=None, now: float | None = None, key: tuple | None = None) -> dict | None:
    """Como `state`, pero sin releer lo que no cambió. `writers(path, since)` invalida si auditd vio una escritura.
    `key`: su `_stat_key` de ahora mismo, si quien llama ya la tiene."""
    now = time.monotonic() if now is None else now
    key = _stat_key(path) if key is None else key
    if key is None:
        _cache.pop(path, None)
        return None
    hit = _cache.get(path)
    last = _last_writer(writers, path)
    if hit and hit[0] == key and hit[1].get("g") == group and now - hit[2] < FULL_RECHECK_S \
            and (hit[3] if len(hit) > 3 else None) == last:
        return hit[1]
    s = state(path, group)
    if s is not None:
        _cache[path] = (key, s, now, last)
    else:
        _cache.pop(path, None)
    return s


def snapshot(cached: bool = False, writers=None) -> tuple[dict[str, dict], list[str]]:
    """({ruta: estado}, grupos que superaron el límite de ficheros). `cached` para el barrido periódico; al sellar o
    aceptar se lee todo de nuevo."""
    out, overflow = {}, []
    for group, paths in groups().items():
        keys = {p: k for p in paths if (k := _stat_key(p)) is not None}
        existing = sorted(keys)
        if len(existing) > MAX_FILES_PER_GROUP:
            overflow.append(group)
            existing = existing[:MAX_FILES_PER_GROUP]
        for p in existing:
            s = cached_state(p, group, writers, key=keys[p]) if cached else state(p, group)
            if s is not None:
                out[p] = s
    if cached:
        for p in [p for p in _cache if p not in out]:
            _cache.pop(p, None)  # lo que ya no se vigila no ocupa memoria
        prev = _last_snap[1]
        if prev is not None and len(prev) == len(out) and all(prev.get(p) is s for p, s in out.items()):
            out = prev      # 0.1.3: nothing changed: the same dictionary, so who compares it knows by looking at which one
        _last_snap[:] = [time.monotonic(), out]
    return out, overflow


_last_snap: list = [None, None]


def last_snapshot(max_age_s: float) -> dict | None:
    """0.1.3 (F2): the cached snapshot of this sweep, if it is at most `max_age_s` old (the action log reads the same
    view instead of statting every file again)."""
    at, snap = _last_snap
    if at is None or time.monotonic() - at > max_age_s:
        return None
    return snap


# ── M4: qué claves SSH autoriza lo sellado ───────────────────────────────────
_SSH_KEY_FILES = ("authorized_keys", "authorized_keys2")


def _ssh_entries(s: dict | None) -> set[tuple[str, bool]]:
    """{(huella, ¿es una CA?)} del estado de un `authorized_keys`; vacío si no se entendió o ya no es un fichero."""
    if not (s and s.get("ok") and isinstance(s.get("canon"), (list, tuple))):
        return set()
    return {(str(e[2]), "cert-authority" in cfgsem.key_options(str(e[3])))
            for e in s["canon"] if len(e) >= 4 and e[0] == "key"}


def ssh_identities(user: str, sealed: dict[str, dict]) -> tuple[set[str], set[str]]:
    """(huellas de clave, huellas de CA) que el `authorized_keys`/`authorized_keys2` SELLADO de `user` autoriza y que
    el fichero de ahora sigue autorizando. Una clave añadida después del sellado no es conocida (la integridad ya
    avisó de ella); una retirada tampoco: si aun así entra, no vino por este fichero. Sin fichero sellado, o si lo de
    ahora no se puede leer como fichero, no se conoce ninguna: nunca se rebaja sin prueba."""
    import pwd

    from arx.modules import remote

    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        return set(), set()
    keys, cas = set(), set()
    ca_files = [(p, s) for p, s in sealed.items() if s.get("g") == "ssh_ca"]
    if ca_files:  # M4: las CA de `TrustedUserCAKeys`, selladas, que sshd sigue usando y que siguen ahí
        trusted = {os.path.normpath(p) for p in ssh_ca_settings()["trusted"]}
        for path, s in ca_files:
            if os.path.normpath(path) in trusted:
                cas |= {fp for fp, _ in _ssh_entries(s) & _ssh_entries(state(path, "ssh_ca"))}
    for name in _SSH_KEY_FILES:
        path = os.path.join(home, ".ssh", name)
        if path == remote.AUTH_KEYS:   # lo escribe Arx: sus llaves son las de los equipos dados de alta
            keys |= set(remote.vouched_keys())
            continue
        s = sealed.get(path)
        if not s or s.get("g") not in ("authorized_keys_root", "authorized_keys_users"):
            continue
        for fp, is_ca in _ssh_entries(s) & _ssh_entries(state(path, s["g"])):
            (cas if is_ca else keys).add(fp)
    return keys, cas


# ── piezas propias de Arx (B73) ──────────────────────────────────────────────
def _own_path():
    return config.state_dir() / OWN_MANIFEST


def own_artifacts() -> dict[str, str]:
    """{ruta: sha256 esperado} de lo que Arx escribió en el sistema."""
    data = config.read_json(_own_path(), {})
    return {p: h for p, h in data.items() if isinstance(p, str) and isinstance(h, str)}


# Los complementos de dnf que trae el .rpm de Arx: la pregunta a Arx antes de instalar un paquete suyo (packaging/dnf-arx.py
# y, para dnf5, lo que escribe packaging/dnf5-actions, con y sin `raise_error`). El sha256 de cada fichero, entero.
DNF_FILES = {"arx.py": ("ee1ddbe148ae4f3bfca4e077b923c23c01d256ab240f9ff507b3834a4d3d0a8e",),
             "arx.actions": ("920f3306a1d53afb49589e5e250d5ff8f380946a76178e0a623099df0f39c752",
                             "a49694ad0ff8b0d69c1c5d65157238aadd1d40716ad578dda43a2b23ef0f1ef1")}


def package_files(now: dict[str, dict]) -> dict[str, str]:
    """De lo que hay ahora, los complementos de dnf de esta versión de Arx, por su contenido: {ruta: sha256}. Uno con ese
    nombre y otro contenido, o que pueda escribir alguien más que root, no es de Arx y se juzga como cualquiera."""
    return {p: st["sha"] for p, st in now.items()
            if st.get("g") == "dnf_plugins" and st.get("sha") in DNF_FILES.get(os.path.basename(p), ())
            and "link" not in st and "special" not in st
            and st.get("uid") == 0 and not int(st.get("mode") or 0) & 0o022}


def register_own(path: str, content: str | bytes) -> None:
    raw = content.encode() if isinstance(content, str) else content
    data = own_artifacts()
    data[path] = hashlib.sha256(raw).hexdigest()
    config.write_json(_own_path(), data)
    stateseal.now()       # el fichero va detrás: un corte entre los dos no lo deja sin anotar


def place_own(path: str, text: str, mode: int = 0o644, owner: tuple[int, int] | None = None) -> None:
    """Pone en el sistema un fichero de Arx, entero (`safepath.put`), y anota antes su huella: el aviso inmediato ya lo ve como de
    Arx. Si no se pudo, lanza, y el que había sigue en su sitio con la suya."""
    from arx.modules import safepath
    before = own_artifacts().get(path)
    try:
        register_own(path, text)
        safepath.put(path, text, mode, owner)
    except OSError:
        try:
            with open(path, "rb") as f:
                now = f.read(len(text.encode()) + 1)
        except OSError:
            now = None
        if now != text.encode():
            data = own_artifacts()
            data.pop(path, None)
            try:
                config.write_json(_own_path(), {**data, path: before} if before else data)
            except OSError as e:
                config.say_unwritten(_own_path(), e)
        raise


def forget_own(path: str) -> None:
    data = own_artifacts()
    if data.pop(path, None) is not None:
        config.write_json(_own_path(), data)
        stateseal.now()


def retire_own(path: str) -> None:
    """Arx va a quitar una pieza suya: fuera de la base y de las propias ANTES de borrarla. Si no, cuando el barrido
    ya la había adoptado, su desaparición se avisa (lab C2: deshacer el endurecimiento de nginx daba «systemd unit
    removed»); y si siguiera entre las propias, sería «an Arx file was altered or removed» (crítico)."""
    from arx import stateseal
    from arx.modules import baseline
    try:
        if not stateseal.leaving():
            baseline.adopt_integrity_files({}, drop=(path,))
    except Exception:  # noqa: BLE001 - sin base sellada no hay nada que quitar
        pass
    forget_own(path)


# ── comparación ──────────────────────────────────────────────────────────────
def _parsed(s: dict | None) -> cfgsem.Parsed | None:
    if s is None:
        return None
    if s.get("ok") and s.get("canon") is not None:
        return cfgsem.Parsed(True, _tupled(s["canon"]))
    if s.get("ok"):
        return cfgsem.Parsed(True, ())
    return cfgsem.Parsed(False, None, s.get("reason", "unreadable"))


def _loosened(before: dict, after: dict) -> bool:
    """¿Ahora puede escribirlo alguien más, o cambió de dueño?"""
    if before.get("uid") != after.get("uid") or before.get("gid") != after.get("gid"):
        return True
    return bool((after.get("mode", 0) & 0o022) & ~(before.get("mode", 0) & 0o022))


def unified_diff(path: str, good: bytes | None, now: bytes | None) -> str:
    """Diff redactado y acotado entre la copia buena y lo que hay ahora (vacío si no se puede)."""
    if good is None and now is None:
        return ""
    a = textlines((good or b"").decode("utf-8", errors="replace"))
    b = textlines((now or b"").decode("utf-8", errors="replace"))
    lines = list(difflib.unified_diff(a, b, f"{path} (sellado)", f"{path} (ahora)", lineterm="", n=1))
    if len(lines) > MAX_DIFF_LINES:
        lines = lines[:MAX_DIFF_LINES] + [tr("… ({n} more lines)", n=len(lines) - MAX_DIFF_LINES)]
    return redact.scrub("\n".join(lines))


def existing() -> dict[str, list[str]]:
    """Grupo → ficheros regulares que existen (para la copia buena en la bóveda)."""
    out = {}
    for group, paths in groups().items():
        files = sorted({p for p in paths if os.path.isfile(p) and not os.path.islink(p)})[:MAX_FILES_PER_GROUP]
        if files:
            out[group] = files
    return out


DPKG = "/usr/bin/dpkg"


def _session(w: dict) -> str:
    auid, ses = str(w.get("auid", "")), str(w.get("ses", ""))
    if auid in ("", "?", "4294967295", "-1"):
        return ""
    return tr(", login uid {auid}, session {ses}", auid=auid, ses=ses)


def who(w: dict) -> str:
    """«por /usr/bin/sed (pid 123, uid 0, sesión 4)» a partir de un escritor visto por auditd o por authorwatch."""
    if w.get("exe", "?") == "?":
        if w.get("gone") and w.get("uid", "?") == "?":
            return tr("by a process that had already ended when Arx looked (pid {pid})", pid=w.get("pid", "?"))
        return tr("by a process whose program is not known (pid {pid}, uid {uid}{session})", pid=w.get("pid", "?"),
                  uid=w.get("uid", "?"), session=_session(w))
    if w.get("or_exe"):
        return tr("by {exe} (pid {pid}, uid {uid}{session}), or by {before}, which the same process ran until that moment",
                  exe=w["exe"], pid=w.get("pid", "?"), uid=w.get("uid", "?"), session=_session(w), before=w["or_exe"])
    if w.get("gone"):
        return tr("by {exe} (pid {pid}, uid {uid}{session}; it had already ended when Arx looked)", exe=w["exe"],
                  pid=w.get("pid", "?"), uid=w.get("uid", "?"), session=_session(w))
    return tr("by {exe} (pid {pid}, uid {uid}{session})", exe=w.get("exe", "?"), pid=w.get("pid", "?"),
              uid=w.get("uid", "?"), session=_session(w))


def pip_recorded(path: str, data: bytes | None = None) -> str | None:
    """Revisión O5: ¿un .pth o un sitecustomize que pip instaló tal cual? El RECORD de un *.dist-info del mismo
    site-packages lo lista con su sha256. «root» si ese directorio es de root y nadie más escribe en él (pip como root:
    se adopta), «user» si es de otra cuenta (un virtualenv: esa cuenta podría haber escrito también el RECORD: se dice,
    en bajo), None si no está o no coincide."""
    import base64
    d, name = os.path.split(path)
    try:
        st = os.stat(d)
    except OSError:
        return None
    if data is None:
        _meta, data = _read_safely(path)
        if data is None:
            return None
    digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
    for rec in sorted(glob.glob(f"{glob.escape(d)}/*.dist-info/RECORD"))[:2000]:
        _m, text = _read_safely(rec)
        for line in textlines((text or b"").decode("utf-8", "replace")):
            f = line.split(",")
            if len(f) >= 2 and f[0] == name:
                if f[1] != digest:
                    return None
                return "root" if st.st_uid == 0 and not st.st_mode & 0o022 else "user"
    return None


# las plantillas de .pth que escribe pip, con su forma (ronda 3): un .pth cualquiera con su línea en el RECORD no basta
_PIP_TEMPLATES = (
    (re.compile(r"^distutils-precedence\.pth$"),
     re.compile(rb"^import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) "
                rb"== '(?:local|stdlib)'; enabled and __import__\('_distutils_hack'\)\.add_shim\(\); ?\s*$")),
    (re.compile(r"^[\w.]+-nspkg\.pth$"),
     # la línea de setuptools para cada espacio de nombres, entera (nada pegado detrás)
     re.compile(rb"^(?:import sys, types, os;has_mfs = sys\.version_info > \(3, 5\);p = os\.path\.join\(sys\._getframe\(1\)"
                rb"\.f_locals\['sitedir'\], \*\('[\w.]+'(?:,\s*'[\w.]+')*,?\)\);importlib = has_mfs and __import__\('importlib\.util'\);"
                rb"has_mfs and __import__\('importlib\.machinery'\);m = has_mfs and sys\.modules\.setdefault\('[\w.]+', "
                rb"importlib\.util\.module_from_spec\(importlib\.machinery\.PathFinder\.find_spec\('[\w.]+', "
                rb"\[os\.path\.dirname\(p\)\]\)\)\);m = m or sys\.modules\.setdefault\('[\w.]+', types\.ModuleType\('[\w.]+'\)\);"
                rb"mp = \(m or \[\]\) and m\.__dict__\.setdefault\('__path__',\[\]\);\(p not in mp\) and mp\.append\(p\)"
                rb"(?:;m and setattr\(sys\.modules\['[\w.]+'\], '\w+', m\))?\n?)+$")),
    (re.compile(r"^__editable__\.[\w.+-]+\.pth$"),
     re.compile(rb"^(?:/[^\n;]*|import __editable___[\w]+_finder; __editable___[\w]+_finder\.install\(\))\s*$")),
)


def pip_template(path: str, data: bytes | None = None) -> bool:
    """¿Es una de las plantillas de .pth que escribe pip (setuptools, paquetes de espacio de nombres, instalaciones
    editables), por su nombre Y su contenido?"""
    name = os.path.basename(path)
    if data is None:
        _meta, data = _read_safely(path)
    for rx_name, rx_body in _PIP_TEMPLATES:
        if rx_name.match(name):
            return bool(data) and bool(rx_body.match(data.strip() + b"\n" if b"nspkg" in os.fsencode(name) else
                                                     data.strip()))
    return False


def drift(sealed: dict[str, dict], now: dict[str, dict], own: dict[str, str] | None = None,
          vault_read=None, skip=(), writers=None, package_wrote=None,
          package_enabled=None, package_content=None, expected=None,
          account_template=None, snap_wrote=None) -> tuple[list[dict], dict[str, dict | None]]:
    """(hallazgos, adopciones) del estado actual contra el sellado, fichero a fichero.

    `adopciones` son lo que se incorpora a la base sin alertar: piezas propias de Arx que coinciden con lo
    esperado, ficheros de un paquete que solo cambió el dpkg verificado (`package_wrote(path)` lo comprueba) y el
    enlace de habilitación que un paquete verificado creó para su propia unidad al instalarse
    (`package_enabled(path, meta)`).
    `vault_read(path) -> bytes|None` da la copia buena para el diff; `writers(path, since)` dice quién escribió
    el fichero según auditd, y eso viaja en la alerta.
    Revisión O5: en los grupos de BY_CONTENT (sin autoría de auditd en muchos hosts), `package_content(path)` dice si el
    contenido es el que registró el paquete (md5sums, conffiles, rpm -V) o pip (RECORD): True se adopta; «user» (el
    RECORD de un virtualenv de otra cuenta) se dice en bajo. No un complemento de dnf, que corre como root en cada dnf,
    ni un módulo de PAM: sin una transacción de su paquete conservan su gravedad. En los demás grupos se pregunta solo si
    auditd no apuntó quién lo escribió, y solo cuenta un True.
    Un módulo de PAM que se compiló aquí y que pam.d ya no nombra no se ha eliminado mientras siga en disco: se guarda
    lo sellado, y si se vuelve a nombrar se compara con ello.
    `expected(path, group, before, after, added, removed) -> bool` dice si el cambio es exactamente el que dejó una
    propuesta que aprobó el operador (decisión 0.1.2: `lockdown=integrity` en la línea de arranque, una sola vez); se
    adopta sin aviso.
    `account_template(path, meta) -> bool` dice si un fichero de inicio que no estaba es la copia que `useradd` hace de
    /etc/skel al crear una cuenta: se adopta (la cuenta nueva se dice por su lado).
    `snap_wrote(path, before, after) -> bool` dice si ese fichero o enlace es solo snapd poniendo, o quitando, una
    revisión de un snap de fiar: se adopta (None: ya no está, y así se queda)."""
    own = own or {}
    skip = set(skip)
    from arx.modules import custody
    findings, adopt = [], {}

    def by_snap(path, b, a) -> bool:
        try:
            if snap_wrote is None or not snap_wrote(path, b, a):
                return False
        except Exception:  # noqa: BLE001 - sin poder saberlo, se avisa como siempre
            return False
        adopt[path] = None if a is None else {**a, "by_package": True}
        return True
    for path in sorted(set(sealed) | set(now)):
        if path in skip:
            continue
        b, a = sealed.get(path), now.get(path)
        if b and a and all(b.get(k) == a.get(k) for k in ("sha", "link", "mode", "uid", "gid", "special", "size")):
            continue
        if a and custody.covers(path, real=True):     # en custodia nadie lo escribe ni Arx lo lee: la base sigue siendo la suya
            continue
        group = (a or b)["g"]
        if path in own:
            want = own[path]
            got = ("link:" + str(a.get("link"))) if a is not None and "link" in a else (a or {}).get("sha")
            if a is not None and got == want and not _loosened(b or a, a):
                adopt[path] = a
                continue
            findings.append(_finding("crit", group, path, a,
                                     tr("an Arx file was altered or removed: {path}", path=fsname.shown(path)),
                                     tr("someone changed Arx itself: it could be switched off or turned against you"),
                                     kind="self_tamper"))
            continue
        if b and a and _loosened(b, a):
            # HZ#6 de Q: con un cambio de contenido nulo (un comentario) esto quedaba en silencio
            findings.append(_finding("high", group, path, a,
                                     tr("permissions or owner of {path} changed (now {mode:o}, uid {uid})",
                                        path=fsname.shown(path), mode=a.get("mode", 0), uid=a.get("uid")),
                                     tr("someone else can now write a critical file"), tag="perm"))
        if b and a and b.get("sha") == a.get("sha") and b.get("link") == a.get("link"):
            continue
        if (a and "special" in a) or (b and "special" in b):
            findings.append(_finding("high", group, path, a, tr("{path} is no longer a regular file", path=fsname.shown(path)),
                                     tr("a FIFO or device where configuration should be can block or fool readers")))
            continue
        if (a and "link" in a) or (b and "link" in b):
            if a is not None and "link" in a and package_enabled is not None and package_enabled(path, a):
                adopt[path] = {**a, "by_package": True}  # `apt install` de un servicio: su enlace de habilitación
                continue
            if by_snap(path, b, a):
                continue
            if a is None:
                sev, msg = "low", tr("link removed: {path}", path=fsname.shown(path))
            else:
                sev = "high" if group in ("systemd", "unit_files") else "med"
                msg = tr("link {path} → {target}", path=fsname.shown(path), target=fsname.shown(a.get("link") or ""))
            findings.append(_finding(sev, group, path, a, msg, tr("a link here enables or redirects configuration")))
            continue
        if a is None and group in GROUPS_0_1_3 and os.path.lexists(path):
            continue
        change = cfgsem.classify(group, _parsed(b), _parsed(a))
        if change is None:
            if b and a and not b.get("ok") and not a.get("ok"):
                change = cfgsem.Change("high", tr("the file can no longer be understood ({why}): review it by hand",
                                                  why=a.get("reason", "?")))
            else:
                continue  # mismo significado: formato, comentarios, un fichero vacío
        if expected is not None and a is not None and change.added + change.removed:
            try:
                mine = bool(expected(path, group, b, a, change.added, change.removed))
            except Exception:  # noqa: BLE001 - sin poder saberlo, se avisa como siempre
                mine = False
            if mine:
                adopt[path] = {**a, "by_proposal": True}   # lo que aprobó el operador (arx proposals)
                continue
        if by_snap(path, b, a):
            continue
        ws = writers(path, (b or {}).get("at")) if writers else []
        if ws and package_wrote and a is not None and all(w.get("exe") == DPKG and w.get("via") != "fanotify" for w in ws) \
                and package_wrote(path):
            adopt[path] = {**a, "by_package": True}  # una actualización de paquete firmada y verificada
            continue
        pc = None
        if package_content is not None and a is not None and (group in BY_CONTENT or not ws):
            try:
                pc = package_content(path)
            except Exception:  # noqa: BLE001 - sin respuesta, no se adopta
                pc = None
            if pc is True:
                adopt[path] = {**a, "by_package": True}   # lo que instaló apt, dnf o pip, tal cual
                continue
            if group in ("dnf_plugins", *PAM_MODULES) or group not in BY_CONTENT:
                pc = None
        if b is None and a is not None and group == "user_shell_init" and account_template is not None:
            try:
                copied = bool(account_template(path, a))
            except Exception:  # noqa: BLE001 - sin poder saberlo, se avisa como siempre
                copied = False
            if copied:
                adopt[path] = {**a, "by_package": True}
                continue
        f = _finding("low" if pc == "user" else change.sev, group, path, a, f"{path}: {change.summary}",
                     tr("critical file altered → possible tampering or persistence") if pc != "user" else
                     tr("its content matches what its package or pip recorded, but it was not written inside a "
                        "package transaction (or it is not a file pip itself writes): whoever wrote it could have "
                        "changed the record too"))
        if ws:
            f["by"] = ws[-3:]
            f["detail"] += f" — {who(ws[-1])}"
        if vault_read is not None:
            try:
                good = vault_read(path)
                _meta, cur = _read_safely(path)
                diff = unified_diff(path, good, cur)
                if diff:
                    f["diff"] = diff
            except Exception:  # noqa: BLE001 - el diff es ayuda, nunca bloquea la alerta
                pass
        findings.append(f)
    return findings, adopt


def _finding(sev: str, group: str, path: str, now: dict | None, detail: str, why: str,
             kind: str = "integrity", tag: str = "") -> dict:
    tag = (tag + ":" if tag else "") + ((now or {}).get("sha") or (now or {}).get("link") or "gone")
    if tag.startswith("perm:"):
        tag += f":{(now or {}).get('mode')}:{(now or {}).get('uid')}:{(now or {}).get('gid')}"
    return {"sev": sev, "kind": kind, "detail": detail, "why": why,
            "fp_key": f"integrity|{path}|{tag}",
            "target": {"file": group, "path": path}, "set": "integrity", "item": path}


# ── migración desde la huella por grupo ──────────────────────────────────────
def legacy_groups() -> dict[str, list[str]]:
    """Los grupos tal como los sellaban las versiones anteriores (para migrar sin falsas alarmas)."""
    return {
        "authorized_keys_root": ["/root/.ssh/authorized_keys"],
        "sudoers": ["/etc/sudoers"],
        "passwd": ["/etc/passwd"],
        "ld_preload": ["/etc/ld.so.preload"],
        "authorized_keys_users": glob.glob("/home/*/.ssh/authorized_keys"),
        "sudoers_d": glob.glob("/etc/sudoers.d/*"),
        "cron": ["/etc/crontab", *glob.glob("/etc/cron.d/*"), *glob.glob("/var/spool/cron/crontabs/*")],
        "systemd_units": glob.glob("/etc/systemd/system/*.service") + glob.glob("/etc/systemd/system/*.timer"),
        "apt_sources": ["/etc/apt/sources.list", *glob.glob("/etc/apt/sources.list.d/*"),
                        *glob.glob("/etc/apt/apt.conf.d/*")],
        "apt_keys": ["/etc/apt/trusted.gpg", *glob.glob("/etc/apt/trusted.gpg.d/*"),
                     *glob.glob("/etc/apt/keyrings/*")],
    }


def risky_preexisting(paths: list[str], now: dict[str, dict], owner=None, own=()) -> list[str]:
    """De lo que se empieza a vigilar al migrar, lo que ejecuta órdenes o da confianza (crit/high si fuera
    nuevo) y no pertenece a ningún paquete ni a Arx: persistencia que pudo plantarse antes de que Arx mirara."""
    out, own = [], set(own)
    for p in paths:
        s = now.get(p)
        if not s or p in own:
            continue
        ch = cfgsem.classify(s["g"], None, _parsed(s)) if "link" not in s else cfgsem.Change("high", "link")
        if ch is None or ch.sev not in ("crit", "high"):
            continue
        try:
            pkg = owner(p) if owner else None
        except Exception:  # noqa: BLE001 - sin respuesta de dpkg, se nombra (más vale revisarlo)
            pkg = None
        if not pkg:
            out.append(p)
    return out


def migrate(sealed_groups: dict[str, str], now: dict[str, dict], legacy_now: dict[str, str],
            vault: dict[str, tuple[bytes, dict]] | None = None, legacy_hash=None) -> tuple[dict, list[str], list[str]]:
    """De la huella por grupo al estado por fichero.

    Un grupo cuya huella sigue igual que al sellar se adopta tal cual (fichero a fichero, en silencio). Uno que
    cambió conserva el aviso de grupo de siempre hasta que alguien lo acepte. Lo que antes no se vigilaba
    (drop-ins, `.wants`, `authorized_keys2`, `cron.daily`…) se adopta y se dice, para que se revise una vez.
    Devuelve (estado adoptado, grupos antiguos que cambiaron, rutas recién vigiladas)."""
    covered: dict[str, str] = {}
    for g, paths in legacy_groups().items():
        for p in paths:
            covered[p] = g
    adopted, changed_groups, newly, rebuilt_groups = {}, [], [], set()
    vault = vault or {}
    by_group: dict[str, dict[str, tuple[bytes, dict]]] = {}
    for p, (data, meta) in vault.items():
        g = covered.get(p)
        if g:
            by_group.setdefault(g, {})[p] = (data, meta)
    for g, h in sealed_groups.items():
        if g == "suid_set" or legacy_now.get(g) == h:
            continue
        copies = by_group.get(g, {})
        if legacy_hash and copies and legacy_hash(g, {p: d for p, (d, _m) in copies.items()}) == h:
            # la bóveda guarda exactamente lo sellado: se reconstruye fichero a fichero y se juzga por significado
            for p, (data, meta) in copies.items():
                cur = now.get(p) or {}
                if "link" in cur:
                    # las versiones anteriores leían a través del enlace: la copia es el contenido del destino.
                    # Si sigue siendo el mismo, el enlace es lo sellado (un alias como syslog.service).
                    if _read_target(p) == data:
                        adopted[p] = cur
                        continue
                full = {"mode": meta.get("mode", cur.get("mode")), "uid": cur.get("uid"), "gid": cur.get("gid")}
                adopted[p] = state_from(p, _new_group(p, now), data, full)
            rebuilt_groups.add(g)
            continue
        changed_groups.append(g)
    for path, s in now.items():
        old = covered.get(path)
        if old is None or old not in sealed_groups:
            adopted[path] = s  # nunca se vigiló (o la base no tenía ese grupo): se adopta y se dice
            newly.append(path)
        elif old in changed_groups or path in adopted:
            continue  # pendiente de aceptar, o ya reconstruido desde la bóveda
        elif old in rebuilt_groups:
            continue  # no estaba en lo sellado: es nuevo, lo juzga la comparación
        else:
            adopted[path] = s  # el grupo no cambió: lo de ahora es lo sellado
    return adopted, sorted(changed_groups), sorted(newly)


def _read_target(path: str) -> bytes | None:
    """Contenido al que apunta un enlace (como lo leían las versiones anteriores), sin bloquearse."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        return f.read(cfgsem.MAX_TEXT + 1)


def _new_group(path: str, now: dict[str, dict]) -> str:
    if path in now:
        return now[path]["g"]
    for g, paths in groups().items():
        if path in paths:
            return g
    return "apt_conf" if path.startswith("/etc/apt/apt.conf") else "systemd" if "/systemd/" in path else "apt_sources"
