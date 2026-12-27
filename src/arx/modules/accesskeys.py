"""Arx · accesskeys: ¿autoriza la configuración de sshd esa llave para esa cuenta? (0.1.3, libro de accesos, regla 1)

La respuesta sale de los mismos sitios que mira sshd: los `AuthorizedKeysFile` de la configuración efectiva (con sus
`Match`), el `AuthorizedKeysCommand` y las autoridades (`TrustedUserCAKeys` y las líneas `cert-authority`). Tres
salidas: la autoriza, no la autoriza, o no se puede saber y por qué. Con cualquier duda (un fichero que no se deja leer,
algo que cambió después del acceso, un criterio que aquí no se conoce) es la tercera: nunca se da por mala una llave
que no se pudo buscar en todos sus sitios.
"""
from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import shlex
import subprocess
import time
from collections import OrderedDict

from arx import runcmd
from arx.modules import statsig
from arx.textio import textlines

DEFAULT_FILES = ".ssh/authorized_keys .ssh/authorized_keys2"
MARGIN_S = 2.0               # lo escrito hasta este rato antes del acceso cuenta como cambiado
SWEEP_BUDGET_S = 3.0         # lo que un barrido espera, en total, a los programas a los que pregunta
SHORT_S = 0.5                # con menos que esto ya no se empieza otra pregunta
LATE_S = 45.0                # las llaves de una nube valen un minuto: después ya no se pregunta
KNOWN_MATCH = {"all", "user", "group", "address", "host", "final", "canonical"}
_USER = re.compile(r"^[A-Za-z0-9._@\\+-]{1,128}\$?$")
_TOKEN = re.compile(r"%(.)")
_FLAGS_WITH_VALUE = "CEbcfghkopu"
# %t, tal como lo da sshd: por el nombre que escribe en el registro (ECDSA no dice allí con qué curva)
KEY_TYPES = {"RSA": "ssh-rsa", "ED25519": "ssh-ed25519", "ED25519-SK": "sk-ssh-ed25519@openssh.com",
             "ECDSA-SK": "sk-ecdsa-sha2-nistp256@openssh.com"}
MOUNTINFO, FSTAB, PAM_DIR = "/proc/self/mountinfo", "/etc/fstab", "/etc/pam.d"
_HOME_AT_LOGIN = re.compile(r"^\s*[^#\s].*\bpam_(?:mount|fscrypt|zfs_key)\.so", re.M)

_conf: "OrderedDict[tuple, dict | None]" = OrderedDict()
_patterns: "OrderedDict[str, None]" = OrderedDict()       # los AuthorizedKeysFile que han estado en vigor
_sweep: dict = {"spent": 0.0, "keys": {}, "asked": {}, "mute": set()}
_mounted: dict = {"text": None, "seen": {}}               # {montaje: desde cuándo se le ve (segundos de arranque)}


class Late(Exception):
    """A este barrido no le queda tiempo para preguntarlo: se pregunta en el siguiente. args[0]: el motivo que se
    cuenta si nunca llega a saberse."""


def begin(now: float | None = None) -> None:
    """Al empezar un barrido: lo leído en el anterior se vuelve a leer, y se apunta qué hay montado en ese momento."""
    _sweep.update(spent=0.0, keys={}, asked={}, mute=set())
    if now is not None:
        _remember_mounts(now)


@contextlib.contextmanager
def asking(why: str):
    """Los segundos que se puede esperar a un programa: lo que queda del tiempo del barrido, que es uno para todos."""
    left = SWEEP_BUDGET_S - _sweep["spent"]
    if left < SHORT_S:
        raise Late(why)
    begun = time.monotonic()
    try:
        yield left
    except subprocess.TimeoutExpired:
        if left < SWEEP_BUDGET_S / 2:      # se le dio poco porque otros gastaron el resto: otra vez, con más
            raise Late(why) from None
        raise
    finally:
        _sweep["spent"] += time.monotonic() - begun


def reset() -> None:
    begin()
    _mounted.update(text=None, seen={})
    _conf.clear()
    _patterns.clear()


# --- las opciones con las que corre sshd ---

def options(title: str) -> tuple[tuple[str, ...], set[str]]:
    """De la línea de órdenes de un sshd que escucha (o del título que se pone): (las opciones que cambian su
    configuración, tal como se le pasan a `sshd -T`; las letras de todas las que lleva)."""
    text = title.partition("sshd: ")[2] or title
    text = re.split(r"\s\[listener\]", text)[0]
    try:
        argv = shlex.split(text)
    except ValueError:
        argv = text.split()
    keep, letters, i = [], set(), 1
    while i < len(argv):
        arg, i = argv[i], i + 1
        if not arg.startswith("-") or len(arg) < 2:
            continue
        for n, c in enumerate(arg[1:], 2):
            letters.add(c)
            if c not in _FLAGS_WITH_VALUE:
                continue
            value = arg[n:]
            if not value and i < len(argv):
                value, i = argv[i], i + 1
            if c in "fo" and value:
                keep += [f"-{c}", value]
            break
    return tuple(keep), letters


def _files(opts: tuple) -> tuple[list[tuple[str, str]], list[str]]:
    """(las directivas de la configuración, con sus Include; los ficheros de los que salen)."""
    from arx.modules import integrity
    path = opts[opts.index("-f") + 1] if "-f" in opts else integrity.SSHD_CONFIG
    seen: set = set()
    lines = list(integrity._directives(path, 0, seen))
    return lines, sorted(seen | {path})


def signature(opts: tuple = ()) -> tuple:
    out = []
    for p in _files(opts)[1]:
        try:
            out.append((p, statsig.sig(os.stat(p))))
        except OSError:
            out.append((p, "absent"))
    return tuple(out)


def conf_time(opts: tuple = ()) -> float:
    """La última vez que cambió la configuración (la fecha que pone el núcleo a sus ficheros)."""
    newest = 0.0
    for p in _files(opts)[1]:
        try:
            newest = max(newest, os.stat(p).st_ctime)
        except OSError:
            continue
    return newest


def criteria(opts: tuple = ()) -> set[str]:
    """Los criterios de sus `Match`. «?» si alguno no se entiende."""
    out: set = set()
    for kw, val in _files(opts)[0]:
        if kw != "match":
            continue
        words = [w for w in re.split(r"[\s=]+", val.lower()) if w]
        if words == ["all"]:
            out.add("all")
        elif len(words) % 2 or '"' in val:
            out.add("?")
        else:
            out |= set(words[::2])
    return out


def says(word: str, opts: tuple = ()) -> set[str]:
    """Todos los valores que la configuración da a una palabra, también dentro de un `Match`."""
    return {val.lower() for kw, val in _files(opts)[0] if kw == word}


def effective(opts: tuple = (), user: str | None = None, addr: str | None = None) -> dict | None:
    """{palabra: [valores]} de `sshd -T`, con esas opciones y para esa conexión. None si no contesta."""
    key = (signature(opts), opts, user, addr)
    settled = all(sig is not None for _p, sig in key[0])     # recién escrita: su firma aún no vale para una caché
    if settled and key in _conf:
        _conf.move_to_end(key)
        return _conf[key]
    if key in _sweep["mute"]:
        return None
    exe = runcmd.tool("sshd") or "/usr/sbin/sshd"
    argv = [exe, "-T", *opts]
    if user is not None:
        argv += ["-C", f"user={user},host={addr},addr={addr},laddr={addr},lport=22"]
    try:
        with asking("noconfig") as left:
            r = runcmd.run(argv, capture_output=True, text=True, errors="replace", timeout=left)
        text = r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        text = ""
    got: dict | None = {}
    for line in textlines(text or ""):
        kw, _, val = line.strip().partition(" ")
        if kw:
            got.setdefault(kw.lower(), []).append(val.strip())
    if not got:
        _sweep["mute"].add(key)
        return None                       # sin guardarlo: puede ser cosa de un momento (falta /run/sshd)
    if settled:
        _conf[key] = got
    while len(_conf) > 64:
        _conf.popitem(last=False)
    return got


def value(cfg: dict | None, word: str, default: str = "") -> str:
    return (cfg or {}).get(word, [default])[0]


# --- dónde está la llave ---

def _split(entries) -> tuple[set, set]:
    """(huellas de llaves, huellas de autoridades) de las entradas de un authorized_keys."""
    keys, cas = set(), set()
    for fp, opts in entries:
        (cas if "cert-authority" in opts else keys).add(fp)
    return keys, cas


def _in_text(text: str) -> tuple[set, set]:
    from arx.modules import cfgsem
    parsed = cfgsem.authorized_keys(text)
    return _split((e[2], cfgsem.key_options(str(e[3]))) for e in (parsed.canon or ()) if e[0] == "key")


def _of_account(acc: dict, pattern: str) -> tuple[set, set]:
    from arx.modules import users
    key = (acc["name"], pattern)
    if key not in _sweep["keys"]:
        files: list = []
        got = users.authorized_keys(acc, {"authorizedkeysfile": pattern}, files=files)
        _sweep["keys"][key] = (*_split((k["fingerprint"], k["options"]) for k in got),
                               {f["file"] for f in files if f["read"]})
    return _sweep["keys"][key][:2]


def _authorities(cfg: dict | None) -> tuple[set, str | None, bool]:
    """(huellas de las autoridades de TrustedUserCAKeys, el fichero donde están, si se dejó leer)."""
    from arx.modules import integrity
    path = value(cfg, "trustedusercakeys", "none")
    if path.lower() == "none":
        return set(), None, True
    path = path if os.path.isabs(path) else os.path.join(integrity.SSHD_DIR, path)
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            keys, cas = _in_text(f.read(4 << 20))
    except OSError:
        return set(), path, False
    return keys | cas, path, True


def _found(access: dict, keys: set, cas: set) -> bool:
    cert = access.get("cert")
    return access["fingerprint"] in keys or bool(cert and cert.get("ca_fingerprint") in cas)


def _wall(at: float, now: float) -> float:
    """La hora de pared de un momento dado en segundos de arranque."""
    return time.time() - (now - at)


def _text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read()
    except OSError:
        return ""


def _same_mount(m: dict) -> tuple:
    return tuple(m[k] for k in ("id", "parent", "dev", "root", "point", "fstype", "source"))


def _remember_mounts(now: float) -> None:
    """Desde cuándo se ve cada montaje. El núcleo reutiliza los números, pero lista lo nuevo al final: uno que ahora va
    detrás de otro que antes le seguía se ha vuelto a montar."""
    from arx import config
    text = _text(MOUNTINFO)
    if text == _mounted["text"]:
        return
    seen, place, last = _mounted["seen"], {m: n for n, m in enumerate(_mounted["seen"])}, -1
    fresh = {}
    for m in map(_same_mount, config.parse_mountinfo(text)):
        at = place.get(m, -1)
        fresh[m] = seen[m] if at > last else now
        last = max(last, at)
    _mounted.update(text=text, seen=fresh)


def _mounts() -> tuple[dict, set]:
    """({punto de montaje: (tipo, desde cuándo se ve ese mismo montaje)}, los puntos que hay en fstab)."""
    from arx import config
    now = {m["point"]: (m["fstype"], _mounted["seen"].get(_same_mount(m), math.inf))
           for m in config.parse_mountinfo(_text(MOUNTINFO))}
    rows = [ln.split() for ln in textlines(_text(FSTAB)) if not ln.lstrip().startswith("#")]
    return now, {config._unescape(r[1]) for r in rows if len(r) > 1}


def _home_comes_and_goes(home: str) -> bool:
    """¿Puede haber estado la carpeta personal, al entrar, distinta de como se ve ahora (se monta con la sesión)?"""
    if os.path.exists(os.path.join(home, ".ecryptfs")) or \
            os.path.exists(os.path.join(os.path.dirname(home), ".ecryptfs", os.path.basename(home))):
        return True
    try:
        names = os.listdir(PAM_DIR)
    except OSError:
        return False
    for name in names:
        try:
            with open(os.path.join(PAM_DIR, name), encoding="utf-8", errors="replace", newline="\n") as f:
                if _HOME_AT_LOGIN.search(f.read(1 << 20)):
                    return True
        except OSError:
            continue
    return False


def _moves(path: str, home: str, born: float | None) -> bool:
    """¿Está la llave en un sitio de la carpeta personal que se monta y se desmonta? Lo que está en fstab y ahora no se
    ve montado, lo que monta la propia sesión y, de lo que no está en fstab (ZFS, automontaje), lo que no se había visto
    ya montado cuando nació la conexión (`born`; None: no se sabe)."""
    home = home.rstrip("/")
    if not home or not path.startswith(home + "/"):
        return False
    now, listed = _mounts()
    for point in {*now, *listed}:
        if (point == home or point.startswith(home + "/")) and path.startswith(point.rstrip("/") + "/"):
            kind, seen = now.get(point, ("", math.inf))
            if not kind or kind == "ecryptfs" or kind.startswith("fuse") or \
                    point not in listed and (born is None or seen >= born):
                return True
    return _home_comes_and_goes(home)


def _doubt(acc: dict, patterns: list[str], since: float, born: float | None = None) -> str | None:
    """Por qué no basta con no haberla encontrado en esos ficheros: uno no se deja leer, o algo cambió después."""
    from arx.modules import users
    home = acc.get("home") or "/"
    for pattern in patterns:
        _of_account(acc, pattern)
        read = _sweep["keys"][(acc["name"], pattern)][2]
        for path in users.key_files(acc, {"authorizedkeysfile": pattern}):
            if users._fuse_risky(path):
                return "unreadable"
            if path.startswith(home.rstrip("/") + "/") and not os.path.isdir(home):
                return "nohome"
            if _moves(path, home, born):
                return "mounted"
            try:
                st = os.lstat(path)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ENOTDIR):
                    return "unreadable"
                up = os.path.dirname(path)
                while up not in ("", "/") and not os.path.isdir(up):
                    up = os.path.dirname(up)
                try:
                    if os.stat(up or "/").st_mtime >= since:
                        return "changed"
                except OSError:
                    return "unreadable"
                continue
            if path not in read:
                return "unreadable"
            if max(st.st_ctime, os.stat(path).st_ctime) >= since:
                return "changed"
    return None


# --- AuthorizedKeysCommand ---

def _command_argv(line: str, acc: dict, access: dict) -> list[str] | None:
    """La orden con sus sustituciones. None si pide algo que el registro del acceso no trae (la llave entera)."""
    try:
        argv = shlex.split(line)
    except ValueError:
        return None
    known = {"%": "%", "u": acc["name"], "h": acc["home"], "U": str(acc["uid"]), "f": access["fingerprint"],
             "t": KEY_TYPES.get(str(access.get("key_type") or "").upper())}
    if access.get("cert"):
        known["t"] = None
    if any(known.get(c) is None for word in argv for c in _TOKEN.findall(word)):
        return None
    if not argv or not os.path.isabs(argv[0]):
        return None
    if len(argv) == 1:
        argv.append("%u")
    return [_TOKEN.sub(lambda m: known[m.group(1)], word) for word in argv]


def _command(cfg: dict, acc: dict, access: dict, age: float) -> str | None:
    """None: la configuración no tiene ninguna. «ok», «no», «wait» (en el barrido siguiente) o por qué no se sabe."""
    from arx.modules import users
    line = value(cfg, "authorizedkeyscommand", "none")
    if not line or line.lower() == "none":
        return None
    who = value(cfg, "authorizedkeyscommanduser", "none")
    runner = next((a for a in users.read_passwd() if a["name"] == who), None)
    argv = _command_argv(line, acc, access)
    if runner is None or argv is None or runcmd.chain_writers(argv[0]):
        return "command"
    if age > LATE_S:
        return "late"
    asked = tuple(argv)
    if asked not in _sweep["asked"]:
        try:
            with asking("command") as left:
                r = runcmd.run(argv, timeout=left, capture_output=True, text=True, errors="replace", cwd="/",
                               executable=argv[0], user=runner["uid"], group=runner["gid"], extra_groups=[],
                               stdin=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": runner["home"], "USER": who,
                                    "LOGNAME": who})
            text = r.stdout if r.returncode == 0 else ""
        except Late:
            return "wait"
        except (OSError, subprocess.SubprocessError):
            text = ""
        _sweep["asked"][asked] = _in_text(text or "")
    keys, cas = _sweep["asked"][asked]
    if _found(access, keys, cas):
        return "ok"
    return "no" if keys or cas else "command"


# --- el juicio ---

def quick(access: dict) -> bool:
    """¿Está ya en los ficheros de la configuración general? Es lo de casi todos los accesos, y no lanza nada."""
    from arx.modules import users
    acc = next((a for a in users.read_passwd() if a["name"] == access["user"]), None)
    if acc is None or not access.get("fingerprint"):
        return False
    cfg = effective()
    pattern = value(cfg, "authorizedkeysfile", DEFAULT_FILES)
    _patterns[pattern] = None
    while len(_patterns) > 8:
        _patterns.popitem(last=False)
    if access.get("cert") and _found(access, set(), _authorities(cfg)[0]):
        return True
    return any(_found(access, *_of_account(acc, p)) for p in dict.fromkeys([*_patterns, DEFAULT_FILES]))


def judge(access: dict, at: float, now: float, options_in_use: list[tuple], born: float | None = None) -> str:
    """«ok», «no», «wait», o por qué no se puede saber. `options_in_use`: las de cada sshd que pudo aceptarlo; `born`:
    cuándo nació la conexión, si se sabe."""
    from arx.modules import users
    if not str(access.get("fingerprint") or "").startswith("SHA256:"):
        return "nofp"
    if quick(access):
        return "ok"
    user, addr = access["user"], access["origin"]
    acc = next((a for a in users.read_passwd() if a["name"] == user), None)
    if acc is None:
        return "notlocal"
    if not _USER.match(user):
        return "match"
    since = _wall(at, now) - MARGIN_S
    doubt, wait = None, False
    for opts in options_in_use or [()]:
        cfg = effective(opts)
        if cfg is None:
            doubt = doubt or "noconfig"
            continue
        crit = criteria(opts)
        if crit:
            if crit - KNOWN_MATCH or ("host" in crit and value(cfg, "usedns", "no") == "yes"):
                doubt = doubt or "match"
            cfg = effective(opts, user, addr)
            if cfg is None:
                doubt = doubt or "noconfig"
                continue
        pattern = value(cfg, "authorizedkeysfile", DEFAULT_FILES)
        trusted, ca, readable = _authorities(cfg)
        if _found(access, set(), trusted) or _found(access, *_of_account(acc, pattern)):
            return "ok"
        said = _command(cfg, acc, access, now - at)
        if said == "ok":
            return "ok"
        wait = wait or said == "wait"
        if access.get("cert") and not readable:
            doubt = doubt or "unreadable"
        if said not in (None, "no", "wait"):
            doubt = doubt or said
        doubt = doubt or _doubt(acc, [pattern], since, born)
        if conf_time(opts) >= since:
            doubt = doubt or "changed"
        if access.get("cert") and ca:
            try:
                if os.stat(ca).st_ctime >= since:
                    doubt = doubt or "changed"
            except OSError:
                doubt = doubt or "unreadable"
    return "wait" if wait else doubt or "no"
