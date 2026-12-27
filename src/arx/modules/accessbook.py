"""Arx · accessbook: el libro de accesos por SSH (0.1.3, B50). Cada acceso, visto desde tres sitios que no dependen unos
de otros:

  · keys: la llave con la que sshd dice que entró alguien está en lo que su configuración autoriza (accesskeys).
  · core: cada sesión que el núcleo vio nacer dentro de sshd tiene su «Accepted …» en el registro.
  · crypt: una contraseña local que sshd dio por buena dio, dentro de libcrypt, el resultado de /etc/shadow (cryptprobe:
    el núcleo solo entrega un resumen con clave de lo que devolvió crypt(); ni la contraseña ni su hash salen de ahí).

Solo hay hallazgo cuando dos fuentes que funcionan se contradicen. Si una falta, va con retraso, cambió después del
acceso o Arx acababa de arrancar, no hay hallazgo: se cuenta, con su motivo, en el estado. En reposo no hace nada; todo
va en segundos de arranque (CLOCK_BOOTTIME), que ningún cambio de hora mueve.

Quien lee el conector del núcleo y quien lee el registro solo dejan lo suyo en un buzón (`_inbox`) y siguen: el barrido,
que puede esperar a journalctl, no los para nunca.
"""
from __future__ import annotations

import contextlib
import functools
import json
import math
import os
import re
import secrets
import select
import socket
import stat
import struct
import subprocess
import threading
import time
from collections import OrderedDict, deque

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import accesskeys, cryptprobe, vitals
from arx.textio import textlines

STATE = "access-book.json"
CN_IDX_PROC = 1
EV_FORK, EV_UID, EV_SID, EV_EXIT = 0x1, 0x4, 0x80, 0x80000000
NO_SESSION = 4294967295
WAIT_S = 5.0               # lo que se le da al registro para contar un acceso
MARK_S = 120.0             # y a la línea de prueba para aparecer en él
SESSION_WAIT_S = 600.0     # una conexión sin autenticar no dura más
CRYPT_BEFORE_S, CRYPT_AFTER_S = 125.0, 2.0      # antes: solo si no se sabe cuándo nació la conexión
KEEP_S = 1800.0
JOURNAL_REST_S = 30.0      # tras no contestar a tiempo, lo que se deja en paz a journalctl
ACCESS_MAX, CONN_MAX, WEAK_MAX, SEEN_MAX = 2048, 1024, 1024, 4096
QUERY_PIDS = 40
TAIL = 4 << 20
TAIL_BEFORE = 256 << 10
CLK = os.sysconf("SC_CLK_TCK")
IDENT = "arx-access"
SUPPRESSED = "a596d6fe7bfa4994828e72309e95d61e"      # sd-messages(3): journald tiró líneas de un servicio
JOURNAL_START = "f77379a8490b408bbe5f6940505a777b"
UNITS = ("ssh.service", "sshd.service")
AFTER_AUTH = re.compile(r"pam_unix\(sshd:session\): session opened|Starting session: |User child is on pid ")
_FILE_LINE = re.compile(r"\bsshd(?:-session|-auth)?\[(\d+)\]: (.*)$")

WHY = {
    "before": lambda: tr("from before Arx was watching"),
    "older": lambda: tr("the connection was already open when Arx started"),
    "other": lambda: tr("not a session of this server's sshd"),
    "unread": lambda: tr("the process was gone before it could be looked at"),
    "deaf": lambda: tr("the kernel's process notices are not arriving"),
    "clock": lambda: tr("the clock was changed at that moment"),
    "nofp": lambda: tr("the log does not carry the key's SHA256 fingerprint"),
    "notlocal": lambda: tr("the account is not one of this server's own"),
    "match": lambda: tr("the sshd configuration depends on something the log does not say"),
    "noconfig": lambda: tr("sshd did not answer with its configuration"),
    "unreadable": lambda: tr("a key file could not be read"),
    "nohome": lambda: tr("the home folder is not there"),
    "changed": lambda: tr("the files changed after the login"),
    "reload": lambda: tr("sshd may be running with an earlier configuration"),
    "command": lambda: tr("AuthorizedKeysCommand did not give an answer to compare"),
    "late": lambda: tr("it was seen too late to ask"),
    "unverified": lambda: tr("the log it comes from can be written by other programs"),
    "quiet": lambda: tr("sshd's logging is reduced or goes somewhere else"),
    "nolog": lambda: tr("the system log was not answering"),
    "limited": lambda: tr("the system log was dropping lines, or close to it"),
    "rotated": lambda: tr("the system log no longer keeps that moment"),
    "noprobe": lambda: tr("the password library was not being watched at that moment"),
    "external": lambda: tr("another module of PAM can accept that login"),
    "pam": lambda: tr("the PAM configuration of sshd could not be understood"),
    "unborn": lambda: tr("the start of that connection was not seen"),
    "form": lambda: tr("the stored password is of a kind the library does not check"),
    "mounted": lambda: tr("the home folder is mounted when its account enters"),
    "error": lambda: tr("it could not be checked"),
    "busy": lambda: tr("too many at once"),
}
RULES = ("keys", "core", "crypt")

INBOX_MAX = 8192
KIN_STEPS = 2              # el de la conexión → el de la cuenta → lo que esa cuenta ejecuta

_lock = threading.Lock()                    # un barrido a la vez
_inbox: deque = deque(maxlen=INBOX_MAX)     # lo que dejan los lectores: (qué, …)
_seen: OrderedDict = OrderedDict()          # sesiones del núcleo ya miradas (solo el lector del conector)
_sshd_user: dict = {"at": None, "uid": None}
# de quién desciende cada proceso de sshd, según nace: pid → (el de su conexión, el nacimiento de este en tics, quién
# escucha, a cuántos pasos). Una sesión puede acabar antes de que se llegue a mirar su /proc; así no deja de verse
_kin: OrderedDict = OrderedDict()
_kin_st: dict = {"ears": frozenset(), "heard": False}
_births: OrderedDict = OrderedDict()        # pid de una conexión → cuándo nació; aquí sigue después de acabar


def _fresh() -> dict:
    return {"born": None, "weak": OrderedDict(), "conns": OrderedDict(), "pending": deque(),
            "crypt": deque(), "recent": deque(maxlen=ACCESS_MAX), "dedup": OrderedDict(), "mark": None, "lost": 0,
            "probe_at": None, "probe": False, "saved": None, "lost_seen": None, "lost_at": None,
            "ears": None, "served": {}, "owners": {}, "asked": None, "rest": 0.0,
            "counts": {r: {"ok": 0, "bad": 0, "skipped": {}} for r in RULES}}


_st = _fresh()


def reset() -> None:
    with _lock:
        _st.clear()
        _st.update(_fresh())
        _inbox.clear()
        _seen.clear()
        _sshd_user.update(at=None, uid=None)
        _kin.clear()
        _births.clear()
        _kin_st.update(ears=frozenset(), heard=False)
    accesskeys.reset()


def _start() -> float:
    if _st["born"] is None:
        _st["born"] = cryptprobe.boot_s()
    return _st["born"]


def _count(rule: str, what: str) -> None:
    c = _st["counts"][rule]
    if what in ("ok", "bad"):
        c[what] += 1
    else:
        c["skipped"][what] = c["skipped"].get(what, 0) + 1


def _attempt(at: float, now: float, judge, *args) -> tuple[str | None, dict | None]:
    """(el veredicto, su hallazgo) de un acceso o de una conexión. (None, None): no se pudo saber esta vez, por falta
    de tiempo o por un error, y se vuelve a mirar en el barrido siguiente. Lo que le pase a uno no toca a los demás."""
    try:
        return judge(*args)
    except accesskeys.Late as late:
        why = str(late.args[0])
    except Exception as _err:  # noqa: BLE001 - se cuenta con su motivo si no llega a saberse
        vitals.swallowed(f"accessbook.{judge.__name__}", _err)
        why = "error"
    return (None, None) if now - at < MARK_S else (why, None)


def _safely(step, *args):
    try:
        return step(*args)
    except Exception as _err:  # noqa: BLE001 - un paso que falla no para a los demás
        vitals.swallowed(f"accessbook.{step.__name__}", _err)
        return None


def _put(where: OrderedDict, key, value, limit: int) -> bool:
    """False si hubo que tirar el más antiguo."""
    where[key] = value
    if len(where) <= limit:
        return True
    where.popitem(last=False)
    return False


# --- lo que dice sshd ---

def note_access(access: dict | None, source: str, pid: int | None = None, mono: float | None = None,
                wall: float | None = None, earlier: bool = False) -> None:
    """Un «Accepted …». `source`: «journal» (lo escribió el sshd de root), «audit» o «file» (lo puede escribir otro)."""
    if not access:
        return
    boot, clock = cryptprobe.boot_s(), time.time()
    if mono is not None:
        at = mono + boot - time.monotonic()
    else:
        at = wall - (clock - boot) if wall is not None else boot
    # la hora de pared menos la de arranque cuando se escribió: si luego es otra, alguien movió el reloj
    offset = wall - at if wall is not None and mono is not None else clock - boot
    _start()
    _drop("access", {**access, "source": source, "pid": pid, "at": at, "offset": offset, "mono": mono,
                     "earlier": earlier, "born": _birth(pid, at)})


def _birth(pid: int | None, at: float) -> float | None:
    """Cuándo nació la conexión que escribió esa línea (segundos de arranque), si aún se sabe."""
    if not pid:
        return None
    st = _stat(pid)
    seen = [st[2] / CLK] if st and st[0].startswith("sshd") else []
    if pid in _births:
        seen.append(_births[pid])
    return next((b for b in seen if b <= at + 1), None)       # +1: si es posterior, ya es otro con ese número


def _drop(what: str, *args) -> None:
    if len(_inbox) >= INBOX_MAX:
        _st["lost"] += 1
    _inbox.append((what, *args))


def _take_access(a: dict, now: float) -> None:
    key = (a["pid"], a["user"], a["origin"], a.get("port"), a["method"], a["mono"])
    last = _st["dedup"].get(key)
    if last is not None and (a["mono"] is not None or now - last < KEEP_S / 6):
        return
    _put(_st["dedup"], key, now, ACCESS_MAX)
    if not a["earlier"]:
        _st["recent"].append(a)
    rule = "keys" if a["method"] == "publickey" else \
        "crypt" if a["method"] == "password" or a["method"].startswith("keyboard-interactive") else None
    if rule is None:
        return
    if a["earlier"] or a["at"] < _start():
        return _count(rule, "before")
    queue = _st["pending" if rule == "keys" else "crypt"]
    queue.append(a)
    if len(queue) > ACCESS_MAX:
        queue.popleft()
        _count(rule, "busy")


def _take(now: float) -> None:
    """Lo que hay en el buzón, a su sitio."""
    for _ in range(len(_inbox)):
        _safely(_take_one, now, *_inbox.popleft())


def _take_one(now: float, what: str, *args) -> None:
    if what == "access":
        _take_access(args[0], now)
    elif what == "session":
        _session_born(*args)
    elif what == "weak":
        if not _put(_st["weak"], *args, WEAK_MAX):
            _count("core", "busy")
    else:
        _count("core", what)


# --- lo que ve el núcleo ---

def _read(path: str, limit: int = 65536) -> str:
    with open(path, "rb") as f:
        return f.read(limit).decode("utf-8", "replace")


def _stat(pid: int) -> tuple[str, int, int] | None:
    """(nombre, padre, nacimiento en tics). None si ya no está."""
    try:
        text = _read(f"/proc/{pid}/stat")
        rest = text[text.rindex(")") + 2:].split()
        return text[text.index("(") + 1:text.rindex(")")], int(rest[1]), int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _session(pid: int) -> int | None:
    try:
        n = int(_read(f"/proc/{pid}/sessionid").strip())
    except (OSError, ValueError):
        return None
    return None if n in (NO_SESSION, 0) else n


def _uid(pid: int) -> int | None:
    m = None
    try:
        m = re.search(r"^Uid:\s+(\d+)", _read(f"/proc/{pid}/status"), re.M)
    except OSError:
        pass
    return int(m.group(1)) if m else None


def _title(pid: int) -> str:
    try:
        return _read(f"/proc/{pid}/cmdline").replace("\0", " ").strip()
    except OSError:
        return ""


def _is_sshd(pid: int) -> bool:
    from arx.modules import sensors
    try:
        return os.readlink(f"/proc/{pid}/exe") in sensors.sshd_exes()
    except OSError:
        return False


def _apart(pid: int) -> bool:
    """¿Es de un contenedor, o de otra lista de procesos?"""
    from arx.modules import coreguard
    try:
        return os.readlink(f"/proc/{pid}/ns/pid") != os.readlink("/proc/1/ns/pid") or coreguard.box_of(pid) is not None
    except OSError:
        return False


def _is_listener(title: str) -> bool:
    if "[listener]" in title:
        return True
    argv = title.split()
    return bool(argv) and not re.match(r"sshd(-session|-auth)?: ", title) and not {"-i", "-R"} & set(argv[1:]) and \
        os.path.basename(argv[0]) == "sshd"


def _privsep_uid() -> int | None:
    """La cuenta con la que sshd atiende a quien aún no ha entrado."""
    from arx.modules import users
    now = time.monotonic()
    if _sshd_user["at"] is None or now - _sshd_user["at"] > 60:
        _sshd_user.update(at=now, uid=next((a["uid"] for a in users.read_passwd() if a["name"] == "sshd"), None))
    return _sshd_user["uid"]


def _connection(pid: int) -> dict | str:
    """La conexión de sshd a la que pertenece un proceso, o por qué no es de ninguna («other», «unread»)."""
    cur, own, listener = pid, [], None
    for _ in range(12):
        st = _stat(cur)
        if st is None:
            return "unread" if not own else _built(own, None)
        if _is_sshd(cur):
            title = _title(cur)
            if _is_listener(title):
                listener = (cur, title)
                break
            own.append((cur, st[2]))
        elif own:
            break
        if st[1] <= 1:
            break
        cur = st[1]
    return _built(own, listener) if own else "other"


def _built(own: list, listener) -> dict | str:
    top, ticks = own[-1]
    if _uid(top) != 0 or _apart(top):
        return "other"                # el sshd de una cuenta, o el de un contenedor: escriben en su propio registro
    return _conn(top, ticks, {p for p, _t in own}, listener)


def _conn(top: int, ticks: int, pids: set, listener, sure: bool = True) -> dict:
    """`sure`: si es seguro que alguien entró por ella; si no, puede ser una orden que sshd lanza antes de eso."""
    opts, letters = accesskeys.options(listener[1]) if listener else ((), set())
    return {"pid": top, "ticks": ticks, "start": ticks / CLK, "pids": pids, "opts": opts, "letters": letters,
            "listener": listener[0] if listener else None, "files": _log_sizes(), "sure": sure}


def _session_born(pid: int, uid: int, at: float, conn: dict) -> None:
    """Una sesión autenticada de esa conexión: a cuadrar con lo que dijo sshd."""
    key = (conn["pid"], conn["ticks"])
    have = _st["conns"].get(key)
    if have is not None:
        have["pids"] |= conn["pids"]
        have["uid"] = have["uid"] or uid
        have["sure"] = have["sure"] or conn["sure"]
        return
    conn.update(uid=uid, at=at, done=False)
    if conn["start"] < _start():
        conn["done"] = True
        _count("core", "older")
    if not _put(_st["conns"], key, conn, CONN_MAX):
        _count("core", "busy")


def _look(pid: int, uid: int | None, at: float) -> None:
    st = _stat(pid)
    ses = _session(pid) if st else None
    if ses is not None and ses not in _seen:
        conn = _connection(pid)
        if conn == "unread" or conn == "other" and pid in _kin:   # acababa mientras se miraba: ya es de init
            return _look_gone(pid, uid, at)
        _put(_seen, ses, None, SEEN_MAX)
        if isinstance(conn, str):
            return None               # cron, systemd, una consola, un gestor gráfico: no son de sshd
        if conn["listener"] is None or _session(conn["listener"]) != ses:
            if conn["listener"] is not None:
                _kin_st["ears"] |= {conn["listener"]}
            return _drop("session", pid, _uid(pid) or uid or 0, at, conn)
    if st is None or ses is None and _stat(pid) is None:
        return _look_gone(pid, uid, at)
    if st[0].startswith("sshd") and (uid is None or uid != _privsep_uid()):
        _drop("weak", (pid, st[2]), {"uid": uid, "at": at})
    return None


def _look_gone(pid: int, uid: int | None, at: float) -> None:
    """Un proceso que ya acabó: si venía de una conexión de sshd, se mira el de la conexión, que vive más."""
    top, ticks, ear, _steps = _kin.get(pid) or (None, 0, None, 0)
    if top is None or top == pid or uid is not None and uid == _privsep_uid():
        return
    st = _stat(top)
    if st is not None and st[2] == ticks:
        ses = _session(top)
        if ses is None or ses in _seen or ses == _session(ear):
            return                    # aún no ha entrado nadie, o ya se miró
        _put(_seen, ses, None, SEEN_MAX)
        sure = True
    elif uid is None:
        return
    else:
        sure = False
    _drop("session", pid, uid or 0, at, _conn(top, ticks, {top, pid}, (ear, _title(ear)), sure))


def _relate(data: bytes, body: int, what: int) -> None:
    """Un nacimiento o un final: se apuntan solo los que vienen de quien escucha en sshd."""
    if what == EV_EXIT:
        pid, tgid = struct.unpack_from("=II", data, body + 36)
        if pid == tgid and tgid in _kin:
            del _kin[tgid]
        return
    parent, child, tgid = struct.unpack_from("=III", data, body + 40)
    if child != tgid:
        return                        # un hilo
    known = _kin.get(parent)
    if known is not None and known[3] < KIN_STEPS:
        _put(_kin, tgid, (*known[:3], known[3] + 1), SEEN_MAX)
        _births.pop(tgid, None)
    elif parent in _kin_st["ears"]:
        st, when = _stat(tgid), struct.unpack_from("=Q", data, body + 28)[0]
        born = st[2] / CLK if st else (when / 1e9 or time.monotonic()) + cryptprobe.boot_s() - time.monotonic()
        _put(_kin, tgid, (tgid, st[2] if st else int(born * CLK), parent, 0), SEEN_MAX)
        _births.pop(tgid, None)
        _put(_births, tgid, born, SEEN_MAX)
    elif tgid in _kin:
        del _kin[tgid]


def feed(data: bytes) -> None:
    """Un datagrama del conector de procesos. Nunca lanza."""
    try:
        if len(data) < 68:
            return
        _kin_st["heard"] = True
        if (struct.unpack_from("=I", data, 0)[0] + 3) & ~3 >= len(data):      # uno solo, lo normal
            what = struct.unpack_from("=I", data, 36)[0]
            if what in (EV_FORK, EV_EXIT):
                return _relate(data, 16, what)
            if what not in (EV_UID, EV_SID):
                return
        off = 0
        while off + 16 <= len(data):
            length = struct.unpack_from("=I", data, off)[0]
            if length < 16 or off + length > len(data):
                return
            body, base = data[off + 16:off + length], off + 16
            off += (length + 3) & ~3
            if len(body) < 44 or struct.unpack_from("=I", body, 0)[0] != CN_IDX_PROC:
                continue
            what = struct.unpack_from("=I", body, 20)[0]
            uid = None
            if what in (EV_FORK, EV_EXIT) and len(body) >= 52:
                _relate(data, base, what)
                continue
            if what == EV_UID and len(body) >= 52:
                ruid, euid = struct.unpack_from("=II", body, 44)
                if ruid == 0 or ruid != euid:
                    continue
                uid = ruid
            elif what != EV_SID:
                continue
            _start()
            _look(struct.unpack_from("=I", body, 40)[0], uid, cryptprobe.boot_s())
    except Exception as _err:  # noqa: BLE001 - el lector del conector sigue con el aviso siguiente
        vitals.swallowed("accessbook.feed", _err)


def lost() -> None:
    """El conector perdió avisos: pudo nacer una sesión sin verse."""
    _st["lost"] += 1


def _settle(now: float) -> None:
    """Los procesos de sshd que aún no tenían sesión: ¿la tienen ya?"""
    for key, w in list(_st["weak"].items()):
        if now - w["at"] >= WAIT_S and not _safely(_still_weak, key, w, now):
            del _st["weak"][key]


def _still_weak(key: tuple, w: dict, now: float) -> bool:
    pid, ticks = key
    st = _stat(pid)
    if st is None or st[2] != ticks or not _is_sshd(pid) or now - w["at"] > SESSION_WAIT_S:
        return False
    conn = _connection(pid)
    if isinstance(conn, str):
        return False
    ses = _session(pid)
    ours = ses is not None and (conn["listener"] is None or _session(conn["listener"]) != ses)
    if not (ours or w["uid"] is not None or re.match(r"sshd(-session)?: \S+@\S*$", _title(pid))):
        return True
    _session_born(pid, w["uid"] if w["uid"] is not None else _uid(pid) or 0, w["at"], conn)
    return False


# --- el registro del sistema ---

def _log_sizes() -> dict:
    from arx.modules import sensors
    out = {}
    for path in sensors.AUTH_LOGS:
        try:
            st = os.stat(path)
            out[path] = (st.st_ino, st.st_size)
        except OSError:
            continue
    return out


def _write_mark(token: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | getattr(socket, "SOCK_CLOEXEC", 0)) as s:
            s.settimeout(1.0)
            s.connect("/dev/log")
            s.send(b"<86>%s[%d]: checking that logins are being recorded %s" %
                   (IDENT.encode(), os.getpid(), token.encode()))
        return True
    except OSError:
        return False


@contextlib.contextmanager
def _journal_time():
    """Los segundos que se puede esperar a journalctl en este barrido. Si no contesta, se le deja en paz un rato."""
    if time.monotonic() < _st["rest"]:
        raise accesskeys.Late("nolog")
    with accesskeys.asking("nolog") as left:
        try:
            yield left
        except subprocess.TimeoutExpired:
            if left >= accesskeys.SWEEP_BUDGET_S / 2:
                _st["rest"] = time.monotonic() + JOURNAL_REST_S
            raise accesskeys.Late("nolog") from None


def _journal(argv: list[str]) -> list[dict] | None:
    try:
        with _journal_time() as left:
            r = runcmd.run(["journalctl", "-q", "--no-pager", "-o", "json", "-b", *argv], capture_output=True,
                           text=True, errors="replace", timeout=left)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 and not r.stdout:
        return None
    out = []
    for line in textlines(r.stdout):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def _mono(e: dict) -> float:
    try:
        return int(e["__MONOTONIC_TIMESTAMP"]) / 1e6
    except (KeyError, TypeError, ValueError):
        return 0.0


def _oldest() -> float | None:
    """El momento (monotónico) de lo más antiguo que conserva el journal de este arranque."""
    argv = ["journalctl", "-q", "--no-pager", "-o", "json", "-b", "--system"]
    with _journal_time() as left:
        end = time.monotonic() + left
        try:
            exe, env = runcmd.prepare(argv)
            p = subprocess.Popen(argv, executable=exe, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL)
        except OSError:
            return None
        try:
            ready, text = select.poll(), b""
            ready.register(p.stdout, select.POLLIN)
            while b"\n" not in text:
                if not ready.poll(max(0.0, end - time.monotonic()) * 1000):
                    raise subprocess.TimeoutExpired(argv, left)
                more = os.read(p.stdout.fileno(), 65536)
                if not more:
                    break
                text += more
            return _mono(json.loads(text.partition(b"\n")[0]))
        except (ValueError, OSError):
            return None
        finally:
            p.kill()
            p.stdout.close()
            p.wait()


def _span(text: str) -> float:
    units = {"us": 1e-6, "ms": 1e-3, "": 1, "s": 1, "sec": 1, "min": 60, "m": 60, "h": 3600}
    got = re.findall(r"(\d+)\s*([a-z]*)", text.lower())
    return sum(int(n) * units.get(u, 3600) for n, u in got)


def _systemctl(props: list[str], units: tuple, why: str) -> str:
    """Lo que dice systemd de esas unidades; vacío si aquí no contesta nadie."""
    argv = ["systemctl", "show", *(x for p in props for x in ("-p", p)), *units]
    try:
        with accesskeys.asking(why) as left:
            return runcmd.run(argv, capture_output=True, text=True, errors="replace", timeout=left).stdout.strip()
    except subprocess.TimeoutExpired:
        raise accesskeys.Late(why) from None
    except (OSError, subprocess.SubprocessError):
        return ""


def _limits() -> dict:
    """Cuántas líneas admite journald de sshd y en cuánto tiempo, y si su servicio recorta o desvía el registro."""
    burst, every, quiet = [10000], [30.0], False
    import glob
    for path in ["/etc/systemd/journald.conf", *sorted(p for d in ("/etc", "/run", "/usr/lib") for p in
                                                       glob.glob(f"{d}/systemd/journald.conf.d/*.conf"))]:
        try:
            text = _read(path)
        except OSError:
            continue
        burst += [int(n) for n in re.findall(r"^\s*RateLimitBurst\s*=\s*(\d+)", text, re.M)]
        every += [_span(v) for v in re.findall(r"^\s*RateLimitInterval(?:Sec)?\s*=\s*(\S.*)$", text, re.M)]
    shown = _systemctl(["LogRateLimitBurst", "LogRateLimitIntervalUSec", "LogLevelMax", "LogNamespace",
                        "LogFilterPatterns"], UNITS, "nolog")
    if not shown:
        raise accesskeys.Late("nolog")       # sin saber si su servicio recorta el registro no se juzga por él
    for line in textlines(shown):
        k, _, v = line.partition("=")
        v = v.strip()
        if k == "LogRateLimitBurst" and v.isdigit():
            burst.append(int(v))
        elif k == "LogRateLimitIntervalUSec" and v:
            every.append(_span(v))
        elif k == "LogLevelMax" and v.lstrip("-").isdigit():
            quiet = quiet or 0 <= int(v) < 6
        elif k in ("LogNamespace", "LogFilterPatterns") and v:
            quiet = True
    return {"burst": min([b for b in burst if b] or [10000]), "every": min(max(every), 3600.0), "quiet": quiet}


def _quiet(conn: dict, by_file: bool) -> str | None:
    """«quiet» si este sshd escribe menos de lo normal, o en otro sitio; «noconfig» si no se sabe."""
    if conn["letters"] & {"e", "E", "q"}:
        return "quiet"
    levels = accesskeys.says("loglevel", conn["opts"])
    cfg = accesskeys.effective(conn["opts"])
    levels.add(accesskeys.value(cfg, "loglevel", "info").lower())
    if levels & {"quiet", "fatal", "error"}:
        return "quiet"
    if cfg is None:
        return "noconfig"
    away = by_file and not accesskeys.value(cfg, "syslogfacility", "auth").lower().startswith("auth")
    return "quiet" if away else None


def _file_lines(conn: dict, token: str) -> tuple[bool, list[str]]:
    """(¿está la línea de prueba?, lo que escribieron los procesos de esa conexión) en auth.log o secure, desde poco
    antes de que naciera; si se rotó, también en el anterior."""
    from arx.modules import sensors
    marked, out = False, []
    for path in sensors.AUTH_LOGS:
        ino, size = conn["files"].get(path, (None, 0))
        for p in (path + ".1", path):
            try:
                with open(p, "rb") as f:
                    st = os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode) or p != path and st.st_ino != ino:
                        continue
                    begin = max(0, size - TAIL_BEFORE) if st.st_ino == ino else 0
                    f.seek(max(begin, st.st_size - TAIL))
                    text = f.read(TAIL).decode("utf-8", "replace")
            except OSError:
                continue
            marked = marked or token in text
            for line in textlines(text):
                m = _FILE_LINE.search(line)
                if m and int(m.group(1)) in conn["pids"]:
                    out.append(m.group(2))
    return marked, out


def _explained(conn: dict) -> bool:
    from arx.modules import users
    names = None
    for a in _st["recent"]:
        if a["at"] < conn["start"] - 1:
            continue
        if a["pid"] is not None:
            if a["pid"] in conn["pids"]:
                return True
            continue
        if names is None:
            names = {u["name"] for u in users.read_passwd() if u["uid"] == conn["uid"]}
        if a["user"] in names:
            return True
    return False


def _unseen(now: float) -> None:
    """Los accesos que contó el journal y de los que no se vio nacer ninguna sesión: también se cuentan."""
    for a in _st["recent"]:
        if a.get("paired") or a["pid"] is None or now - a["at"] < 2 * WAIT_S:
            continue
        a["paired"] = True
        if a["at"] >= _start() and not any(a["pid"] in c["pids"] for c in _st["conns"].values()):
            _count("core", "unread" if _kin_st["heard"] else "deaf")


def _judge_core(now: float):
    _safely(_unseen, now)
    waiting = []
    for key, conn in list(_st["conns"].items()):
        if conn["done"]:
            if now - conn["at"] > KEEP_S and _stat(key[0]) is None:
                del _st["conns"][key]
            continue
        if _safely(_explained, conn):
            conn["done"] = True
            _count("core", "ok")
        elif now - conn["at"] >= WAIT_S:
            waiting.append(conn)
    if not waiting:
        _st["mark"] = _st["asked"] = None
        return
    if _st["asked"] is not None:          # la tanda anterior, que se quedó a medias
        yield from _compare(_st["asked"], now)
        return
    mark = _st["mark"]
    if mark is None or any(c["at"] + WAIT_S > mark["at"] for c in waiting[:QUERY_PIDS]):
        if mark is None or now - mark["at"] >= WAIT_S:
            fresh = {"token": secrets.token_hex(8), "at": now, "ok": False}
            fresh["ok"] = _write_mark(fresh["token"])
            _st["mark"] = fresh
        if mark is None:
            return                        # el registro tiene hasta el barrido siguiente para contarla
    batch = [c for c in waiting if c["at"] + WAIT_S <= mark["at"]][:QUERY_PIDS]
    if batch:
        yield from _compare({"batch": batch, "mark": mark, "got": None, "limits": None, "old": None, "crowd": None},
                            now)


def _compare(asked: dict, now: float):
    """Con la línea de prueba ya escrita: lo que dice el registro de cada conexión sin acceso. Lo que se va sabiendo
    (`asked`) vale hasta acabar la tanda: con un registro lento, cada barrido avanza lo que le da tiempo."""
    from arx.modules import sensors
    token = asked["mark"]["token"]
    journald = sensors.journald()
    if journald and asked["got"] is None:
        argv = [f"_PID={p}" for c in asked["batch"] for p in sorted(c["pids"])]
        argv += ["+", f"SYSLOG_IDENTIFIER={IDENT}", "+", f"MESSAGE_ID={SUPPRESSED}", "+", f"MESSAGE_ID={JOURNAL_START}"]
        try:
            asked["got"] = _journal(argv)
        except accesskeys.Late:
            pass
        asked["shift"] = cryptprobe.boot_s() - time.monotonic()
    asked["mute"] = journald and asked["got"] is None
    asked["marked"] = any(token in str(e.get("MESSAGE")) for e in asked["got"] or ())
    left = False
    for conn in asked["batch"]:
        if conn["done"]:
            continue
        verdict, found = _attempt(conn["at"], now, _core_verdict, conn, asked, now)
        if verdict is None:
            left = True
            continue
        conn["done"] = True
        _count("core", verdict)
        if found:
            yield found
    _st["asked"] = asked if left and asked["marked"] else None


def _core_verdict(conn: dict, asked: dict, now: float) -> tuple[str | None, dict | None]:
    mark, got, by_journal = asked["mark"], asked["got"] or (), asked["marked"]
    since = conn["start"] - 1 - asked.get("shift", 0.0)
    pids = {str(p) for p in conn["pids"]}
    lines = [str(e.get("MESSAGE") or "") for e in got if str(e.get("_PID")) in pids and _mono(e) >= since and
             (str(e.get("_UID")) == "0" or not str(e.get("MESSAGE")).startswith("Acc"))]
    in_file, written = _file_lines(conn, mark["token"])
    if any(ln.startswith("Accepted ") for ln in (lines if by_journal else lines + written)):
        return "ok", None
    if not mark["ok"]:
        return "nolog", None
    if asked["mute"] or not (by_journal or in_file):
        raise accesskeys.Late("nolog")    # no contesta o va con retraso: en el barrido siguiente
    why = _quiet(conn, not by_journal)
    if why is None and not by_journal:
        why = None if any(AFTER_AUTH.search(ln) for ln in written) and _file_tells(conn) else "unverified"
    elif why is None:
        why = _log_gap(asked, since, lines)
    if why is None and not conn["sure"]:
        why = "unread"
    return (why, None) if why else ("bad", _unlogged(conn))


def _file_tells(conn: dict) -> bool:
    """¿Se ha leído en el fichero la entrada de otra conexión, con el sshd y la configuración de ahora? Lo que abre PAM
    y lo que acepta sshd pueden ir a ficheros distintos."""
    ears = _listeners()
    ears = [e for e in ears if e[0] == conn["listener"]] or ears
    changed = [accesskeys.conf_time(o) for o in {(), *(accesskeys.options(t)[0] for _p, _s, t in ears)}]
    changed += [_newest("/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/syslog-ng", "/etc/syslog-ng/conf.d")]
    since = max([max(changed) - (time.time() - cryptprobe.boot_s()), *(start for _p, start, _t in ears)])
    return any(a["source"] == "file" and a["at"] >= since for a in _st["recent"])


def _log_gap(asked: dict, since: float, lines: list[str]) -> str | None:
    """Por qué el journal pudo no tener el acceso aunque sshd lo escribiera; None si lo tendría."""
    limits = asked["limits"] = asked["limits"] or _limits()
    if limits["quiet"]:
        return "quiet"
    if {str(e.get("MESSAGE_ID")) for e in asked["got"] if _mono(e) >= since - limits["every"]} & \
            {SUPPRESSED, JOURNAL_START}:
        return "limited"
    if any(AFTER_AUTH.search(ln) for ln in lines):
        return None
    if asked["old"] is None:
        asked["old"] = (_oldest(),)
    old = asked["old"][0]
    if old is None or old > since:
        return "rotated"
    if asked["crowd"] is None:
        asked["crowd"] = (_crowded(limits),)
    crowd = asked["crowd"][0]
    return "limited" if crowd is not None and crowd >= since - limits["every"] else None


def _crowded(limits: dict) -> float | None:
    """Desde cuándo está sshd cerca del límite de líneas de journald (lo que tira lo dice tarde, o no lo dice).
    None: no lo está."""
    want = min(max(limits["burst"] // 2, 1), 5000)
    got = _journal([f"_SYSTEMD_UNIT={UNITS[0]}", f"_SYSTEMD_UNIT={UNITS[1]}", "--output-fields=_PID", "-n", str(want)])
    if got is None:
        return float("inf")
    return _mono(got[0]) if len(got) >= want else None


# --- las llaves ---

def _listeners() -> list[tuple[int, float, str]]:
    out = []
    for name in os.listdir("/proc") if os.path.isdir("/proc") else []:
        if name.isdigit():
            st = _stat(int(name))
            if st and st[0].startswith("sshd") and _is_sshd(int(name)) and _uid(int(name)) == 0 and \
                    not _apart(int(name)):
                title = _title(int(name))
                if _is_listener(title):
                    out.append((int(name), st[2] / CLK, title))
    return out


def _running_options(a: dict) -> tuple[list[tuple], str | None]:
    """(las opciones de cada sshd que pudo aceptarlo, por qué no basta con ellas)."""
    conn = next((c for c in _st["conns"].values() if a["pid"] in c["pids"]), None) if a["pid"] else None
    ears = _listeners()
    if conn and conn["listener"] is not None and any(p == conn["listener"] for p, _s, _t in ears):
        ears = [e for e in ears if e[0] == conn["listener"]]
    doubt, opts = None, []
    for pid, start, title in ears:
        o = accesskeys.options(title)[0]
        opts.append(o)
        changed = accesskeys.conf_time(o)
        if changed >= start + a["offset"] - accesskeys.MARGIN_S and not _reloaded(pid, changed - a["offset"]):
            doubt = "reload"
    if not ears or conn and conn["listener"] is None:        # systemd abre el puerto y lanza un sshd por conexión
        opts.append(())
        for path, word in (("/etc/default/ssh", "SSHD_OPTS"), ("/etc/sysconfig/sshd", "OPTIONS")):
            try:
                m = re.search(rf"^\s*{word}=(.+)$", _read(path), re.M)
            except OSError:
                continue
            if m and m.group(1).strip().strip("'\""):
                opts.append(accesskeys.options("sshd " + m.group(1).strip().strip("'\""))[0])
        if any(os.path.exists(f"/etc/systemd/system/{u}{end}") for u in ("ssh@.service", "sshd@.service")
               for end in ("", ".d")):
            doubt = "match"
    return list(dict.fromkeys(opts)), doubt


def _reloaded(pid: int, changed: float) -> bool:
    """¿Volvió a leer ese sshd su configuración después del último cambio? Lo dice al abrir otra vez sus puertos."""
    shift = cryptprobe.boot_s() - time.monotonic()
    got = _journal([f"_PID={pid}", "-n", "200"]) or []
    return any(str(e.get("MESSAGE") or "").startswith("Server listening on") and _mono(e) + shift >= changed
               for e in got)


def _judge_keys(now: float):
    again = []
    try:
        while _st["pending"]:
            a = _st["pending"].popleft()
            verdict, found = _attempt(a["at"], now, _key_verdict, a, now)
            if verdict is None:
                again.append(a)
                continue
            _count("keys", verdict)
            if found:
                yield found
    finally:
        _st["pending"].extend(again)


def _key_verdict(a: dict, now: float) -> tuple[str, dict | None]:
    if accesskeys.quick(a):
        return "ok", None
    if a["source"] != "journal":
        return "unverified", None
    opts, doubt = _running_options(a)
    verdict = accesskeys.judge(a, a["at"], now, opts, _began(a))
    if verdict == "wait":
        raise accesskeys.Late("late")
    if verdict != "no":
        return verdict, None
    doubt = "clock" if abs(time.time() - now - a["offset"]) > 1 else doubt
    return (doubt, None) if doubt else ("bad", _unknown_key(a))


# --- la biblioteca de contraseñas ---

LOCAL = {"succeed_if", "listfile", "access", "time", "localuser", "usertype", "wheel", "rhosts", "nologin", "env",
         "faildelay", "faillock", "tally2", "shells", "securetty", "group", "rootok", "keyinit", "selinux", "loginuid",
         "limits", "echo", "motd", "warn", "debug", "umask", "cap", "mount", "mail", "lastlog", "issue", "exec",
         "gnome_keyring", "kwallet5", "ecryptfs", "systemd", "abl", "geoip", "shield"}
# los que preguntan a un servicio de aquí: (sus procesos, sus unidades). Sin él no pueden dar a nadie por bueno
SERVED = {"sss": (("sssd", "sssd_pam", "sssd_be"), ("sssd.service", "sssd-pam.service", "sssd-pam.socket")),
          "winbind": (("winbindd",), ("winbind.service", "samba-ad-dc.service")),
          "systemd_home": (("systemd-homed",), ("systemd-homed.service",))}
# los que anotan en el registro cada contraseña que dan por buena: (lo que escriben, las opciones con las que se sabe que
# lo escriben). Con otra opción cualquiera no se cuenta con ello
TELLS = {"winbind": ("granted access", {"debug", "debug_state", "use_authtok", "try_authtok", "use_first_pass",
                                        "try_first_pass", "unknown_ok", "krb5_auth", "krb5_ccache_type", "cached_login",
                                        "require_membership_of", "require-membership-of", "mkhomedir",
                                        "warn_pwd_expire"}),
         "sss": ("authentication success", {"forward_pass", "use_first_pass", "use_authtok", "retry", "domains",
                                            "ignore_unknown_user", "ignore_authinfo_unavail", "allow_missing_name",
                                            "prompt_always", "try_cert_auth", "require_cert_auth"})}
WINBIND_CONF = "/etc/security/pam_winbind.conf"


def _serves(short: str) -> float:
    """Hasta cuándo pudo contestar el servicio de ese módulo (segundos de arranque): infinito si está en marcha o si no
    hay a quién preguntar, 0 si no lo ha estado desde el arranque. Una vez por barrido."""
    if short in _st["served"]:
        return _st["served"][short]
    names, units = SERVED[short]
    until = math.inf
    if not any((st := _stat(int(d))) and st[0] in names and (_uid(int(d)) or 0) < 1000 and not _apart(int(d))
               for d in (os.listdir("/proc") if os.path.isdir("/proc") else ()) if d.isdigit()):
        shift, last, blank = cryptprobe.boot_s() - time.monotonic(), [], False
        for block in _systemctl(["ActiveState", "InactiveEnterTimestampMonotonic"], units, "external").split("\n\n"):
            got = dict(ln.partition("=")[::2] for ln in block.split("\n"))
            left = got.get("InactiveEnterTimestampMonotonic", "")
            if got.get("ActiveState") in ("inactive", "failed") and left.isdigit():
                last.append(int(left) / 1e6 + shift if int(left) else 0.0)
                blank = blank or not int(left)
            else:
                last.append(math.inf)
        until = max(last)
        if blank and until < math.inf:
            until = max(until, _last_heard(units, shift))
    _st["served"][short] = until
    return until


def _last_heard(units: tuple, shift: float) -> float:
    """Lo último que anotó systemd de esas unidades en este arranque: al parar una que no está habilitada, systemd la
    descarga y olvida cuándo fue. 0 si no anotó nada, e infinito si no hay a quién preguntar."""
    try:
        got = _journal(["-n", "1", "_PID=1", *(f"UNIT={u}" for u in units)])
    except accesskeys.Late:
        raise accesskeys.Late("external") from None
    return math.inf if got is None else max((_mono(e) + shift if _mono(e) else math.inf for e in got), default=0.0)


def _module(env, name: str, since: float, args: tuple = (), said=None) -> tuple[str, str]:
    """(nombre corto, «unix», «permit», «deny», «local», «outside», «absent», «down»: su servicio no estaba en marcha
    desde `since`, o lo estaba y el módulo no anotó que diera a nadie por bueno, o «unknown»: ni lo puso un paquete ni
    estaba cuando se selló este servidor). `said(módulo)`: ¿lo anotó, o no se puede saber?"""
    base = os.path.basename(name)
    base = base[:-3] if base.endswith(".so") else base
    short = base[4:] if base.startswith("pam_") else base
    if short in ("unix", "unix2", "pwdb"):
        return short, "unix"
    if short in ("permit", "deny"):
        return short, short
    if not env.module_exists(name if name.endswith(".so") else name + ".so"):
        return short, "absent"
    if short in LOCAL:
        return short, "outside" if short == "exec" else "local"
    if short in SERVED and _serves(short) >= since and (said is None or not _tells(env, short, args) or said(short)):
        return short, "outside"
    if not _expected(env, name):
        return short, "unknown"
    return short, "down" if short in SERVED else "outside"


def _tells(env, short: str, args: tuple) -> bool:
    """¿Escribe ese módulo, con esas opciones, cada contraseña que da por buena?"""
    if short not in TELLS or {a.partition("=")[0] for a in args} - TELLS[short][1]:
        return False
    if short != "winbind":
        return True
    try:
        with open(env.path(WINBIND_CONF), encoding="utf-8", errors="replace", newline="\n") as f:
            return not re.search(r"^\s*silent\s*=(?!\s*[nNfF0])", f.read(1 << 20), re.M)
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _said(a: dict, since: float, short: str) -> bool:
    """¿Anotó ese módulo, mientras duró la conexión de `a`, que daba una contraseña por buena? También True si el
    journal no lo puede asegurar. Lo que se va sabiendo se guarda con el acceso, por si hay que seguir en otro barrido."""
    try:
        asked = a.setdefault("told", {"got": None, "limits": None, "old": None, "crowd": None})
        if asked["got"] is None:
            ends = [f"--since=@{since + a['offset'] - 1:.6f}", f"--until=@{a['at'] + a['offset'] + CRYPT_AFTER_S:.6f}"]
            asked["got"] = _journal([*ends, *(f"SYSLOG_IDENTIFIER={n}" for n in ("sshd", "sshd-session", "sshd-auth")),
                                     "+", f"_PID={a['pid']}", "+", f"MESSAGE_ID={SUPPRESSED}",
                                     "+", f"MESSAGE_ID={JOURNAL_START}"])
        if asked["got"] is None:
            return True
        lines = [(str(e.get("_PID")), str(e.get("MESSAGE") or "")) for e in asked["got"]]
        own = [text for pid, text in lines if pid == str(a["pid"])]
        if not any(text.startswith("Accepted ") for text in own) or \
                any(TELLS[short][0] in text and not _elsewhere(pid, a["pid"]) for pid, text in lines):
            return True
        return _log_gap(asked, since - 1 - (cryptprobe.boot_s() - time.monotonic()), own) is not None
    except accesskeys.Late:
        raise accesskeys.Late("external") from None


def _elsewhere(pid: str, top: int) -> bool:
    """¿Es seguro que ese proceso era de otra conexión, y no de la de `top`?"""
    n = int(pid) if pid.isdigit() else 0
    return n != top and (_kin[n][0] != top if n in _kin else n in _births)


def _expected(env, name: str) -> bool:
    """¿Cada copia de ese módulo es de un paquete, o la misma que había al sellar (o al aceptarla) este servidor?"""
    import glob
    base = os.path.basename(name if name.endswith(".so") else name + ".so")
    paths = [env.path(name)] if os.path.isabs(name) else \
        [p for pat in ("/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
                       "/lib/*/security", "/usr/lib/*/security") for p in glob.glob(env.path(f"{pat}/{base}"))]
    copies: dict[str, set] = {}
    for p in paths:
        copies.setdefault(os.path.realpath(p), set()).update((p, os.path.realpath(p)))
    return all(_of_a_package(names) or _sealed(real) for real, names in copies.items())


def _of_a_package(names: set) -> bool:
    """La lista de paquetes puede estar ocupada un buen rato: se pregunta aparte, y si la respuesta no llega en lo que
    le queda a este barrido, la recoge el siguiente."""
    key = frozenset(names)
    asked = _st["owners"].get(key)
    if asked is None:
        asked = _st["owners"][key] = {"done": threading.Event(), "got": None, "at": time.monotonic(), "read": False}
        threading.Thread(target=_ask_owner, args=(key, asked), name="arx-accessbook-owner", daemon=True).start()
    if not asked["done"].is_set():
        with accesskeys.asking("external") as left:
            if not asked["done"].wait(left):
                raise accesskeys.Late("external")
    asked["read"] = True
    if asked["got"] is None:
        raise accesskeys.Late("external")       # nadie contestó: se vuelve a preguntar
    return asked["got"]


def _ask_owner(names: frozenset, asked: dict) -> None:
    from arx.modules import provenance
    try:
        asked["got"] = not provenance.available() or any(provenance.package_of(p) for p in names)
    except provenance.NoAnswer:
        pass
    except Exception as _err:  # noqa: BLE001 - sin respuesta: quien la espera vuelve a preguntar
        vitals.swallowed("accessbook.owner", _err)
    finally:
        asked["done"].set()


def _forget_owners() -> None:
    """Un «sí» vale un rato; lo demás, para un solo barrido: un paquete a medio instalar aún no figura como dueño."""
    _st["owners"] = {k: a for k, a in _st["owners"].items() if not a["done"].is_set() or
                     time.monotonic() - a["at"] < MARK_S and (a["got"] or not a["read"])}


def _sealed(real: str) -> bool:
    from arx.modules import baseline, integrity
    was = ((baseline.load() or {}).get("integrity_files") or {}).get(real) or {}   # sin sellar aún: None
    now = integrity.cached_state(real, was["g"]) if was.get("sha") and was.get("g") else None
    return bool(now) and now.get("sha") == was["sha"]


def _ends(kind_of, stack: list, begin: tuple, strange: set) -> set:
    """Cómo puede acabar la pila si pam_unix NO dio por buena la contraseña: {(impresión, ¿la dio por buena otro?)}."""
    todo, seen, ends = [(0, *begin)], set(), set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        i, imp, by = state
        if i >= len(stack):
            ends.add((imp, by))
            continue
        if stack[i][0] == "sub":
            todo += [(i + 1, *e) for e in _ends(kind_of, stack[i][1], (imp, by), strange)]
            continue
        _mod, _silent, acts, name, args = stack[i]
        short, kind = kind_of(name, tuple(args))
        default = acts.get("default", "bad")
        good = {(acts.get("success", default), True)}
        bad = {(v, False) for k, v in acts.items() if k != "success"} | {(default, False)}
        if kind == "unknown":
            strange.add(short)
        refused = {(acts.get("auth_err", default), False)}
        steps = {"unix": refused, "deny": refused, "down": bad,
                 "permit": good, "absent": {("ignore" if _silent else acts.get("module_unknown", default), False)},
                 "unknown": {("ignore", False)}}.get(kind, good | bad)
        for act, passed in steps:
            jump = str(act).isdigit()
            # un módulo de aquí solo cuenta si cierra la pila o se salta a pam_unix; uno de fuera, siempre
            who = by or passed and (kind == "outside" or kind == "local" and (jump or act == "done"))
            if act == "die":
                ends.add(("bad", who))
            elif act == "done" and imp != "bad":
                ends.add(("ok", who))
            elif act in ("ok", "done"):
                todo.append((i + 1, imp or "ok", who))
            elif act == "bad":
                todo.append((i + 1, "bad", who))
            elif act == "reset":
                todo.append((i + 1, None, who))
            else:
                todo.append((i + 1 + (int(act) if jump else 0), imp, who))
    return ends


def _unix_in(stack: list) -> bool:
    return any(_unix_in(e[1]) if e[0] == "sub" else "pam_unix" in e[3] for e in stack)


def outside_authority(env=None, opts: tuple = (), since: float = math.inf, said=None) -> tuple[str | None, list[str]]:
    """(por qué un acceso cuya conexión nació en `since` puede no pasar por libcrypt, o None; los módulos que ni son de
    un paquete ni estaban al sellar). `said`: ver _module."""
    from arx.modules import doors
    env = env or doors.Env()
    cfg = accesskeys.effective(opts)
    if accesskeys.says("kerberosauthentication", opts) - {"no"} or \
            accesskeys.value(cfg, "kerberosauthentication", "no") != "no":
        return "external", []
    if cfg is None:
        return "noconfig", []
    if accesskeys.value(cfg, "usepam", "no") != "yes":
        return None, []
    stack = doors._stack(env, accesskeys.value(cfg, "pamservicename", "sshd"), "auth")
    if stack is None:
        return "pam", []
    strange: set = set()
    if ("ok", True) in _ends(functools.cache(lambda name, args: _module(env, name, since, args, said)), stack,
                             (None, False), strange):
        return "external", sorted(strange)
    return ("external" if not _unix_in(stack) and not strange else None), sorted(strange)


def _stored(user: str) -> str | None:
    from arx.modules import users
    lines = users._open_lines("/etc/shadow")
    if lines is None:
        return None
    found = None
    for line in lines:
        parts = str(line).split(":")
        if found is None and parts[0] == user and len(parts) > 1:
            found = parts[1]
    return found


def _judge_crypt(now: float):
    ready = [a for a in _st["crypt"] if now - a["at"] >= CRYPT_AFTER_S]
    if not ready:
        return
    got = _safely(cryptprobe.answers) if cryptprobe.active() else None
    _st["crypt"] = deque(a for a in _st["crypt"] if now - a["at"] < CRYPT_AFTER_S)
    again = []
    try:
        while ready:
            a = ready.pop(0)
            verdict, found = _attempt(a["at"], now, _password_verdict, a, got)
            if verdict is None:
                again.append(a)
                continue
            a.pop("told", None)
            _count("crypt", verdict)
            if found:
                yield found
    finally:
        _st["crypt"].extendleft(reversed(again + ready))


def _password_verdict(a: dict, got: list | None) -> tuple[str, dict | None]:
    verdict, strange = _crypt_verdict(a, got), []
    if verdict != "bad":
        return verdict, None
    options, doubt = _running_options(a)
    if doubt:
        return doubt, None
    for opts in options:
        why, names = outside_authority(opts=opts, since=_began(a), said=functools.partial(_said, a, _began(a)))
        if why:
            return why, None
        strange += [n for n in names if n not in strange]
    try:
        works = cryptprobe.self_test()
    except subprocess.TimeoutExpired:
        raise accesskeys.Late("noprobe") from None
    return ("bad", _unmatched(a, strange)) if works else ("noprobe", None)


def _began(a: dict) -> float | None:
    """Cuándo nació su conexión, si alguien lo vio."""
    if a["born"] is not None or not a["pid"]:
        return a["born"]
    return next((c["start"] for c in _st["conns"].values()
                 if a["pid"] in c["pids"] and c["start"] <= a["at"] + 1), None)


def _crypt_verdict(a: dict, got: list | None) -> str:
    """Se busca en todo lo que duró la conexión, no en un rato fijo: así se sabe si la sonda la vio entera."""
    field = _stored(a["user"])
    if field is None:
        return "notlocal"
    if field[:1] not in ("$", "!", "*") or field.startswith("$1$") or len(field) >= cryptprobe.TEXT_MAX:
        return "form"
    pids, since = {a["pid"]} if a["pid"] else None, _began(a)
    look = a["at"] - CRYPT_BEFORE_S if since is None else since
    if got is not None and cryptprobe.answered(field.encode(), pids, look, got, until=a["at"] + CRYPT_AFTER_S):
        return "ok"
    if a["source"] == "file":
        return "unverified"
    if since is None:
        return "unborn"
    if got is None or not cryptprobe.covered(since) or _st["lost_at"] is not None and _st["lost_at"] >= since:
        return "noprobe"
    try:
        changed = max(os.stat("/etc/shadow").st_ctime, _pam_time())
    except OSError:
        return "notlocal"
    if changed >= since + a["offset"] - accesskeys.MARGIN_S:
        return "changed"
    return "clock" if abs(time.time() - cryptprobe.boot_s() - a["offset"]) > 1 else "bad"


PAM_CONF = ("/etc/pam.d", "/usr/lib/pam.d", "/etc/pam.conf", WINBIND_CONF)


def _pam_time() -> float:
    """La última vez que cambió la configuración de PAM, que cada acceso lee de nuevo."""
    return _newest(*PAM_CONF)


def _newest(*paths: str) -> float:
    """El último cambio de esos ficheros y de esas carpetas con lo que tienen dentro."""
    newest = 0.0
    for path in paths:
        try:
            newest = max(newest, os.stat(path).st_ctime)
            inside = os.listdir(path) if os.path.isdir(path) else []
        except OSError:
            continue
        for name in inside:
            with contextlib.suppress(OSError):
                newest = max(newest, os.stat(os.path.join(path, name)).st_ctime)
    return newest


def _in_use(now: float) -> list[tuple]:
    """Las opciones de cada sshd en marcha. Se vuelven a mirar cada diez minutos, si uno acabó o si acepta otro."""
    ears = _st["ears"]
    if ears is not None:
        known = {p for p, _s, _t in ears[1]}
        births = {p: (_stat(p) or (0, 0, -1))[2] / CLK for p in known}
        if now - ears[0] >= 600 or any(births[p] != s for p, s, _t in ears[1]) or \
                any(c["listener"] not in known | {None} for c in _st["conns"].values()):
            ears = None
    if ears is None:
        ears = _st["ears"] = (now, _listeners())
        _kin_st["ears"] = frozenset(p for p, _s, _t in ears[1])
    return list(dict.fromkeys(accesskeys.options(t)[0] for _p, _s, t in ears[1])) or [()]


def _probe(now: float) -> None:
    """La sonda, solo mientras sshd acepte contraseñas."""
    if _st["probe_at"] is None or now - _st["probe_at"] >= 60:
        _st["probe_at"] = now
        _st["probe"] = any(_passwords(opts) for opts in _in_use(now))
    if _st["probe"]:
        with contextlib.suppress(accesskeys.Late):        # no le dio tiempo a probarse: en el barrido siguiente
            cryptprobe.ensure()
    else:
        cryptprobe.stop()


def _passwords(opts: tuple) -> bool:
    try:
        cfg = accesskeys.effective(opts)
    except accesskeys.Late:
        return True
    words = ("passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication")
    return cfg is None or any(accesskeys.value(cfg, w, "no") == "yes" or "yes" in accesskeys.says(w, opts)
                              for w in words)


# --- los hallazgos ---

def _name(uid: int) -> str:
    from arx.modules import users
    return next((a["name"] for a in _safely(users.read_passwd) or () if a["uid"] == uid), str(uid))


def _unknown_key(a: dict) -> dict:
    return {"sev": "crit", "kind": "access_key_unknown",
            "detail": tr("sshd let {user} in from {ip} with a key that nothing on this server authorizes ({fp})",
                         user=a["user"], ip=a["origin"], fp=a["fingerprint"]),
            "why": tr("the key is not in the account's key files, not in AuthorizedKeysCommand and not signed by a "
                      "trusted authority: sshd itself, or what it loads, may have been changed. Close that session, "
                      "check the sshd package (arx doctor, dpkg -V openssh-server or rpm -V openssh-server) and "
                      "reinstall it from the repository"),
            "target": {"user": a["user"], "ip": a["origin"], "pid": a["pid"]},
            "fp_key": f"access_key_unknown|{a['user']}|{a['fingerprint']}"}


def _unlogged(conn: dict) -> dict:
    user = _name(conn["uid"])
    return {"sev": "crit", "kind": "access_unlogged",
            "detail": tr("a session of {user} was opened inside sshd (process {pid}) and sshd did not record any login",
                         user=user, pid=conn["pid"]),
            "why": tr("the kernel saw the session start and the system log, which was working, has no accepted login for "
                      "it: sshd, or something loaded into it, may be letting someone in silently. Look at who is "
                      "connected (who, ss -tnp), close that session and check the sshd package"),
            "target": {"user": user, "pid": conn["pid"]},
            "fp_key": f"access_unlogged|{user}|{conn['pid']}|{conn['ticks']}"}


def _unmatched(a: dict, strange: list[str]) -> dict:
    detail = tr("sshd accepted a password for {user} from {ip} that does not correspond to the stored one",
                user=a["user"], ip=a["origin"])
    if strange:
        detail += " · " + tr("PAM modules that no package installed: {mods}", mods=", ".join(strange)[:200])
    return {"sev": "crit", "kind": "access_password_unmatched", "detail": detail,
            "why": tr("the password library never gave the result kept in /etc/shadow for that login, and nothing else in "
                      "PAM can accept it: a PAM module or sshd may have been changed to accept another password. "
                      "Close that session, check /etc/pam.d and the PAM modules against their packages, and change the "
                      "account's password afterwards"),
            "target": {"user": a["user"], "ip": a["origin"], "pid": a["pid"]},
            "fp_key": f"access_password_unmatched|{a['user']}|{a['origin']}"}


# --- el barrido y el estado ---

def sweep(now: float | None = None) -> list[dict]:
    """Nunca lanza, y espera a otros programas como mucho `accesskeys.SWEEP_BUDGET_S` en total."""
    from arx.modules import sensors
    if not sensors.sshd_exes():
        _safely(cryptprobe.stop)
        return []
    out: list = []
    with _lock:
        _start()
        now = cryptprobe.boot_s() if now is None else now
        accesskeys.begin(now)
        _st["served"] = {}
        _forget_owners()
        _safely(_probe, now)
        gone = _safely(cryptprobe.lost)
        if gone is None or gone != (_st["lost_seen"] or 0):
            _st["lost_at"] = now             # respuestas que no cupieron: de lo de antes no se saca nada
        _st["lost_seen"] = gone
        _safely(_take, now)
        for step in (_settle, _judge_core, _judge_keys, _judge_crypt):
            _safely(_gather, step, now, out)
        _safely(cryptprobe.sift)
        _safely(_save)
    return out


def _gather(step, now: float, out: list) -> None:
    """Los hallazgos de una regla, uno a uno: los que ya dio son de quien los pidió aunque ella falle después."""
    for found in step(now) or ():
        out.append(found)


def _save() -> None:
    now = {"rules": json.loads(json.dumps(_st["counts"])), "missed": _st["lost"], "passwords": _st["probe"]}
    if now != _st["saved"]:
        config.write_json(config.state_dir() / STATE, now, soft=True)
        _st["saved"] = now


def status() -> dict:
    return _table(config.read_json(config.state_dir() / STATE, {}))


def _table(x) -> dict:
    return x if isinstance(x, dict) else {}


def _number(x) -> int:
    return x if type(x) is int and x > 0 else 0


def lines(st: dict | None = None) -> list[str]:
    """Una línea por regla, para `arx status` y `arx doctor`. Vacía si aquí no se han mirado accesos."""
    st = status() if st is None else _table(st)
    rules = _table(st.get("rules"))
    if not rules:
        return []
    names = {"keys": tr("keys against what sshd authorizes"), "core": tr("sessions against the system log"),
             "crypt": tr("passwords against the password library")}
    out = []
    for rule in RULES:
        c = _table(rules.get(rule))
        if rule == "crypt" and not st.get("passwords"):
            out.append(tr("{what}: sshd does not accept passwords", what=names[rule]))
            continue
        text = tr("{what}: {ok} match, {bad} do not", what=names[rule], ok=_number(c.get("ok")), bad=_number(c.get("bad")))
        skipped = {k: n for k, v in _table(c.get("skipped")).items() if (n := _number(v))}
        if skipped:
            known = sorted(((n, k) for k, n in skipped.items() if k in WHY), key=lambda x: -x[0])[:3]
            n, why = sum(skipped.values()), "; ".join(f"{WHY[k]()} ({n})" for n, k in known)
            text += tr(", {n} not checked: {why}", n=n, why=why) if why else tr(", {n} not checked", n=n)
        if rule == "crypt" and not cryptprobe.status().get("active"):
            text += " · " + tr("not being watched now: {why}", why=cryptprobe.why_text())
        out.append(text)
    return out
