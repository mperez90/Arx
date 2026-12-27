"""0.1.3 (A19) · De dónde sale el disco que audita el testigo: una ruta que ya tiene, o una orden del anfitrión que la deja.

Leer un disco y correr esa orden piden permisos que el testigo no tiene (su servicio y su CLI sueltan los de root). Por eso la
orden, antes de soltarlos, deja un proceso aparte que solo sabe hacer esto: sacar la copia, leerla y deshacerla. No lee nada
del testigo; contesta por una tubería."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import signal
import socket
import stat
import time
from pathlib import Path

from arx import config
from arx.i18n import tr
from arx.modules import coldref
from arx.modules.coldaudit import AuditError
from arx.redact import printable

CONF = "witness_audit.json"             # de root: qué orden saca el disco de cada servidor y cada cuánto se audita
OPEN = "witness_audit_open.json"        # copias sacadas y aún sin deshacer
FETCH_S, UNDO_S, REBOOT_S = 6 * 3600, 1800, 600
BODY_MAX = 32 << 20


LIB_DIRS = ("lib", "lib64", "lib32", "lib/x86_64-linux-gnu", "lib/aarch64-linux-gnu", "lib/i386-linux-gnu")
LIBS_MAX = 200
PRELOAD_MAX = 4 << 20


# ── leer ─────────────────────────────────────────────────────────────────────
def look(path: str) -> dict:
    """El disco, leído en frío: `body` (la vista, lo que dice verify-disk y la fecha de la marca) y `tag`, su HMAC con el reto
    que el disco lleva en la marca. El reto no se escribe en la respuesta: solo quien leyó ese disco puede haberla hecho."""
    from arx.modules import verifydisk
    disk = verifydisk.Disk(path)
    try:
        view = coldref.collect(coldref.Cold(disk))
        try:
            raw = disk.read(coldref.MARK_PATH, 4096)
            mark = json.loads(raw) if raw else {}
        except (*coldref.DAMAGED, RecursionError):
            mark = {}
    finally:
        disk.close()                     # antes de volver a abrirlo: un XFS o btrfs montado no se monta otra vez
    rep = verifydisk.verify(path, None)
    now, loads = _contents(path, rep, view)
    rid = mark.get("id") if isinstance(mark, dict) and coldref._hex(mark.get("id"), 32) else ""
    body = json.dumps({"view": view, "rep": rep, "now": now, "loads": loads}, default=sorted)
    return {"body": body, "tag": _tag(rid, body)}


def _contents(path: str, rep: dict, view: dict) -> tuple[dict[str, list], dict[str, list] | None]:
    """[resumen, fecha, permisos, uid, gid] de cada fichero que se señala y no está ya resumido en la vista (de un enlace, el
    de aquello a lo que lleva): el mismo aviso con otro contenido es otro aviso. Y lo mismo de cada biblioteca de ld.so.preload, con [] si
    ahí no hay nada, o None si de alguna no se sabe."""
    from arx.modules import verifydisk
    from arx.modules.coldaudit import PRELOAD, found
    rows, files = found(rep), view["files"]
    left = [p for p in dict.fromkeys(r["path"] for r in rows) if not (files.get(p) or [None, None])[1] or files[p][0] == "l"]
    pre = any(r["path"] == PRELOAD for r in rows)
    if not left and not pre:
        return {}, None
    disk = verifydisk.Disk(path)
    try:
        src, until = coldref.Cold(disk), time.monotonic() + coldref.BIG_S
        now = {p: x for p in left if (x := _whole(src, disk, p, until))}
        raw = disk.read(PRELOAD, PRELOAD_MAX + 1) if pre else None
        libs = _libraries(raw) if raw and len(raw) <= PRELOAD_MAX else None
        loads = None if libs is None else {p: _whole(src, disk, p, until) for many in libs for p in many}
    finally:
        disk.close()
    known = loads and None not in loads.values() and all(any(loads[p] for p in many) for many in libs)
    return now, loads if known else None


OWN = ("ctime_ns", "mode", "uid", "gid")


def _whole(src, disk, path: str, until: float) -> list | None:
    """[resumen, fecha, permisos, uid, gid] de lo que se lee en esa ruta; [] si no hay nada, None si no se sabe."""
    v = coldref._View(src, None)
    try:
        v.one(path)
        if path in v.absent:
            return []
        if path not in v.files:
            return None
        st = src.stat(path) if v.files[path][0] == "f" else disk._resolve(path)
        if st and stat.S_ISREG(st["mode"]):
            sha = src.hash(path, st, until)
            return [sha, *(st[k] for k in OWN)] if sha else None
    except coldref.DAMAGED:
        pass
    return None


def _libraries(raw: bytes) -> list[list[str]] | None:
    """De cada nombre de ese ld.so.preload, los ficheros que puede ser. None si de alguno no se sabe."""
    out: list[list[str]] = []
    for name in raw.decode("utf-8", "surrogateescape").replace(":", " ").split():
        name = name.replace("${LIB}", "$LIB")
        many = [f"{top}/{d}/{name}" for top in ("", "/usr", "/usr/local") for d in LIB_DIRS] if "/" not in name else \
            [name.replace("$LIB", d) for d in LIB_DIRS] if "$LIB" in name else [name]
        if any("$" in p or not p.startswith("/") for p in many):
            return None
        out.append(many)
    return out if 0 < sum(map(len, out)) <= LIBS_MAX else None


def _tag(rid: str, body: str) -> str:
    return hmac.new(rid.encode("ascii"), body.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def opened(out, rid: str) -> dict:
    """{view, rep, mark} de lo que contestó `look`, aquí o en otro servidor. Lo que no tiene su forma: AuditError."""
    try:
        body, got = out["body"], json.loads(out["body"])
        coldref._sane(got["view"])
        rep = got["rep"]
        for part, keys in ((rep, ("packages", "persistence", "boot", "unread")), (rep["packages"], ("changed",)),
                           (rep["persistence"], ("preload", "modules", "suid", "pam")), (rep["boot"], ("changed", "unread"))):
            if not all(k in part for k in keys):
                raise ValueError("report")
        now, loads = (x if isinstance(x, dict) else {} for x in (got.get("now"), got.get("loads")))
        marked = hmac.compare_digest(str(out["tag"]).encode("utf-8", "replace"), _tag(rid, body).encode())
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        raise AuditError(tr("the reading of the disk is not complete")) from None
    return {"view": got["view"], "rep": rep, "mark": {"id": rid} if marked else {},
            "now": {p: x for p, x in now.items() if _triple(x)},
            "loads": loads if loads and all(x == [] or _triple(x) for x in loads.values()) else None}


def _triple(x) -> bool:
    return isinstance(x, list) and len(x) == 1 + len(OWN) and isinstance(x[0], str) and all(map(coldref._int, x[1:]))


# ── los orígenes ─────────────────────────────────────────────────────────────
class Disk:
    """Una ruta: imagen, dispositivo o volumen. `apart`: ¿es una copia de un momento, o el disco que se está usando?"""
    apart = False

    def __init__(self, path: str):
        self.path = path

    def take(self) -> None:
        if not self.path.startswith("/") or not os.path.exists(self.path):
            raise AuditError(tr("{p} is not there (a full path is needed)", p=printable(self.path)[:200]))

    def look(self) -> dict:
        from arx.modules import ext4raw
        try:
            return look(self.path)
        except (ext4raw.NotExt4, *coldref.DAMAGED) as e:
            raise AuditError(tr("cannot read {p}: {e}", p=printable(self.path)[:200], e=printable(str(e))[:300])) from None

    def done(self, _verdict: str) -> str:
        return ""


class Fetch(Disk):
    """La orden del anfitrión que saca una copia (un snapshot de LVM, ZFS, Proxmox…) y deja su ruta en la última línea de su
    salida. La que la deshace recibe esa ruta como último argumento."""
    apart = True

    def __init__(self, aid: str, host: str, order: str, undo: str | None):
        super().__init__("")
        self.aid, self.host, self.order, self.undo = aid, host, order, undo
        self._lock = None

    def take(self) -> None:
        self._lock = _mine(self.aid)
        self._lock.__enter__()          # hasta deshacerla: así se sabe cuál dejó una auditoría cortada
        if bad := undo(self.aid):
            raise AuditError(bad)
        note(self.aid, {"undo": self.undo, "path": "", "host": self.host, "cut": True})
        try:
            out = order(self.order, self.host, FETCH_S)
        except AuditError as e:
            if not getattr(e, "began", False):
                note(self.aid, None)    # no llegó a empezar: no hay copia que buscar
            raise                       # si empezó, puede que sí la hiciera: `done` lo dice
        self.path = out.strip().rpartition("\n")[2].strip()
        note(self.aid, {"undo": self.undo, "path": self.path, "host": self.host, "cut": not self.path})
        super().take()

    def done(self, _verdict: str) -> str:
        if not self._lock:
            return ""
        try:
            return undo(self.aid)
        finally:
            self._lock.__exit__(None, None, None)
            self._lock = None


def _mine(aid: str):
    return config.locked(f"witness-audit-{aid[:32]}", timeout=0.2)


def collect() -> list[tuple[str, str]]:
    """Las copias que dejó una auditoría cortada, deshechas: [(servidor, lo que no se pudo)]."""
    out = []
    for aid in sorted(_conf(OPEN)):
        try:
            with _mine(aid):
                out.append((aid, undo(aid)))
        except config.LockTimeout:
            continue
    return out


def order(text: str, host: str, limit: float, *more: str) -> str:
    """Una orden del dueño, sin shell: su salida, o AuditError con lo que dijo."""
    import subprocess
    from arx import runcmd
    try:
        r = runcmd.run([*shlex.split(text), *more], capture_output=True, text=True, errors="replace", timeout=limit,
                       stdin=subprocess.DEVNULL, env={**runcmd.system_env(), "ARX_AUDIT_SERVER": host})
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        err = AuditError(tr("the order {o} could not run: {e}", o=printable(text)[:120], e=printable(str(e))[:200]))
        err.began = isinstance(e, subprocess.SubprocessError)      # venció su plazo: lo que hiciera, hecho está
        raise err from None
    if r.returncode:
        err = AuditError(tr("the order {o} failed ({n}): {e}", o=printable(text)[:120], n=r.returncode,
                            e=printable((r.stderr or r.stdout or "").strip()[-200:])))
        err.began = True
        raise err
    return r.stdout


def _conf(name: str) -> dict:
    d = config.read_json(config.config_dir() / name, {})
    return d if isinstance(d, dict) else {}


def note(aid: str, row: dict | None) -> None:
    with config.locked("witness-audit", timeout=20):
        rows = _conf(OPEN)
        rows.pop(aid, None)
        if row:
            rows[aid] = row
        config.write_json(config.config_dir() / OPEN, rows)


def undo(aid: str) -> str:
    """Deshace la copia que quedara de ese servidor. Devuelve lo que no se pudo, o vacío."""
    row = _conf(OPEN).get(aid)
    if not row:
        return ""
    if not row.get("path"):
        note(aid, None)
        return tr("the order that makes the copy was cut or failed before it said where it is: look whether one is left") \
            if row.get("cut") else ""
    if row.get("undo"):
        try:
            order(row["undo"], str(row.get("host") or ""), UNDO_S, row["path"])
        except AuditError as e:
            return tr("the copy {p} is still there: {e}", p=printable(row["path"])[:200], e=str(e))
    note(aid, None)
    return ""


def settings(aid: str) -> dict:
    d = _conf(CONF).get(aid)
    return d if isinstance(d, dict) else {}


def servers() -> list[str]:
    return sorted(_conf(CONF))


def configure(aid: str, **new) -> dict:
    """Guarda lo que venga (None lo quita). Sin nada, se olvida ese servidor."""
    with config.locked("witness-audit", timeout=20):
        rows = _conf(CONF)
        row = {k: v for k, v in {**(rows.get(aid) or {}), **new}.items() if v not in (None, "", False)}
        rows.pop(aid, None)
        if row:
            rows[aid] = row
        config.write_json(config.config_dir() / CONF, rows)
    return row


# ── el proceso que conserva los permisos ─────────────────────────────────────
class Helper:
    """El origen `src`, en un proceso que se queda con los permisos de ahora. Si quien lo creó se va, deshace y termina."""

    def __init__(self, src: Disk):
        self.apart = src.apart
        here, there = socket.socketpair()
        self.pid = os.fork()
        if self.pid == 0:
            here.close()
            code = 1
            try:
                signal.signal(signal.SIGINT, signal.SIG_IGN)     # un Ctrl+C es para quien pregunta: aquí se deshace
                signal.signal(signal.SIGHUP, signal.SIG_IGN)
                _attend(src, there)
                code = 0
            finally:
                os._exit(code)
        there.close()
        self.io = here.makefile("rw", encoding="ascii", newline="\n")
        here.close()

    def ask(self, op: str, arg: str = ""):
        try:
            self.io.write(json.dumps([op, arg]) + "\n")
            self.io.flush()
            line = self.io.readline(BODY_MAX * 2)
        except (OSError, ValueError):
            line = ""
        if not line.endswith("\n"):
            raise AuditError(tr("the reading of the disk is not complete"))
        good, out = json.loads(line)
        if not good:
            raise AuditError(str(out))
        return out

    def take(self) -> None:
        self.ask("take")

    def look(self) -> dict:
        return self.ask("look")

    def done(self, verdict: str) -> str:
        return self.ask("done", verdict)

    def order(self, text: str) -> None:
        self.ask("order", text)

    def close(self) -> None:
        try:
            self.io.close()
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass


def _attend(src: Disk, sock: socket.socket) -> None:
    io, open_ = sock.makefile("rw", encoding="ascii", newline="\n"), False
    while line := io.readline(65536):
        op, arg = json.loads(line)
        try:
            if op == "take":
                open_ = True
                out = src.take()
            elif op == "look":
                out = src.look()
            elif op == "order":
                out = order(arg, "", REBOOT_S) and None
            else:
                open_, out = False, src.done(arg)
            answer = [True, out]
        except Exception as e:  # noqa: BLE001 - se cuenta a quien preguntó, que es quien lo dice
            answer = [False, printable(str(e) or type(e).__name__)[:600]]
        try:
            io.write(json.dumps(answer) + "\n")
            io.flush()
        except (OSError, ValueError):
            break
    if open_:
        src.done("failed")


def program() -> bytes:
    """Este Arx, en un solo fichero para python3: el que se instaló, o hecho ahora con sus módulos."""
    import io
    import zipfile
    import arx
    here = Path(os.path.dirname(os.path.abspath(arx.__file__)))
    if here.parent.is_file():
        return here.parent.read_bytes()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(here.rglob("*")):
            rel = p.relative_to(here.parent).as_posix()
            if p.is_file() and "__pycache__" not in rel:
                z.write(p, rel)
        z.writestr("__main__.py", "import arx.launch\narx.launch.entry()\n")
    return out.getvalue()
