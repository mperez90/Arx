"""Arx · collect — data gathered here and then sent out (0.1.3)

Taking the data of a server has three steps, and each of them is ordinary work by itself: reading many files, putting them
in one (an archive, a dump of a database) and sending it. A backup does the three every night. What is not ordinary is the
three in a row, by the same actor, towards a place that actor does not use.

Where each step is seen, always from a notification that already arrives:

  · reading: the bait files of `ransomcanary` are spread over the data folders. Whoever opens the baits of three folders, or one
    and tens of megabytes, is going through the data (`ransomware` hands over each opening);
  · packing: the command line of the archivers, the dump tools and the copy tools, at exec: what they take, where they leave
    it; and any file closed after writing that starts like an archive or a dump, whatever program made it;
  · sending: the bytes per actor and destination that `volume` reads from the kernel each minute, without the acknowledgements
    of a download.

An actor is an account together with its cgroup (its session, its unit, its container): with `sudo` or from another terminal of
the same login it is still the same one. A program that names the file it sends also ties itself to it.

What is said. Reading or packing alone is a note, once per actor and tool, and it is learned. Followed within half an hour by a
transfer of a comparable size to a destination that is not the actor's: high when the data was other people's (of another
account, of a service, a database) and was packed; medium when only two of the steps were seen, or it was the account's own
folder: in its session, or in its home when it is a service that serves nobody (a CI runner, a crontab). A destination is the actor's when it was learned while Arx was learning, when a person accepted it, or when that actor
has been talking to it for a week.
"""
from __future__ import annotations

import ipaddress
import os
import re
import threading
import time

from arx.i18n import tr
from arx.redact import printable
from arx.modules.procnames import RPM_FRONTENDS

SET = "data_gathering"
PROC = "/proc"
NEAR_S = 1800                 # la salida que sigue a la recogida
KEEP_S = 24 * 3600            # un archivo que sigue ahí se puede mandar más tarde: hasta aquí se le sigue
KNOWN_S = 7 * 86400           # un destino con el que ese actor habla desde hace tanto es suyo
READ_DIRS = 3
READ_BYTES = 64 << 20
PACK_MIN = 1 << 20            # un archivo más pequeño, por su cabecera sola, no se apunta
SEND_MIN = 1 << 20            # lo que ha de salir cuando no se sabe cuánto se empaquetó
READ_SEND_MIN = 16 << 20      # y cuando solo se vio leer
ACK_BYTES = 100               # por paquete: lo que ocupa contestar a una descarga
PILES_MAX, READS_MAX, SENT_MAX, SRC_MAX = 128, 512, 256, 32

_PACKERS = {"tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zr", "7zz", "rar", "cpio", "pax", "mksquashfs"}
_SQUEEZERS = {"gzip": ".gz", "pigz": ".gz", "bzip2": ".bz2", "pbzip2": ".bz2", "lbzip2": ".bz2", "xz": ".xz", "pixz": ".xz",
              "zstd": ".zst", "lz4": ".lz4", "lzma": ".lzma", "gpg": ".gpg", "gpg2": ".gpg", "openssl": "", "age": ""}
_DUMPERS = {"pg_dump", "pg_dumpall", "pg_basebackup", "mysqldump", "mariadb-dump", "mysqlpump", "mydumper", "mongodump", "mongoexport",
            "redis-cli", "sqlite3", "psql", "mysql", "mariadb", "mariabackup", "xtrabackup"}
_COPIERS = {"rsync", "scp", "rclone", "restic", "borg", "duplicity", "kopia", "lftp", "sftp", "aws", "gsutil", "gcloud", "s3cmd", "mc",
            "azcopy", "bacula-fd", "bareos-fd", "veeamagent", "urbackupclientb"}
_SENDERS = _COPIERS | {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "openssl", "ftp", "tftp", "cat", "dd", "python3", "perl", "php"}
_NAMES = _PACKERS | set(_SQUEEZERS) | _DUMPERS | _COPIERS
_WITH_VALUE = {
    "zip": {"-x", "-i", "-P", "-b", "-t", "-tt", "-n", "-s"},
    "gzip": {"-S", "--suffix"}, "zstd": {"-o", "-D", "-T", "-M"}, "xz": {"-T", "-S", "-M"}, "pigz": {"-p", "-b", "-S"},
    "gpg": {"-o", "--output", "-r", "--recipient", "-u", "--passphrase", "--passphrase-file", "--cipher-algo", "--batch-size", "--homedir"},
    "rsync": {"-e", "--rsh", "--exclude", "--include", "--exclude-from", "--files-from", "-f", "--filter", "--log-file", "--bwlimit", "-T"},
    "scp": {"-i", "-P", "-o", "-F", "-c", "-l", "-J", "-S"}, "rclone": {"--config", "--transfers", "--exclude", "--include", "--log-file", "--bwlimit"},
    "restic": {"-r", "--repo", "-p", "--password-file", "--exclude", "--exclude-file", "--tag", "--host", "-o"},
    "borg": {"-C", "--compression", "--exclude", "-e", "--exclude-from", "--rsh", "--remote-path"},
}
_TAR_VALUE = set("fCTXIbgHKLNV")
_OUT_OPTIONS = ("-f", "--file", "-r", "--result-file", "--archive", "-o", "--out", "--output", "-D", "--pgdata", "--outputdir", "--rdb",
                "--target-dir")
_HEADS = ((0, b"\x1f\x8b"), (0, b"PK\x03\x04"), (0, b"7z\xbc\xaf\x27\x1c"), (0, b"\xfd7zXZ\x00"), (0, b"\x28\xb5\x2f\xfd"), (0, b"BZh"),
          (0, b"Rar!"), (0, b"\x04\x22\x4d\x18"), (0, b"070701"), (0, b"hsqs"), (257, b"ustar"))
_DUMP_HEADS = ((0, b"PGDMP"), (0, b"-- MySQL dump"), (0, b"-- MariaDB dump"), (0, b"/*M!999999"), (0, b"\x6d\xe2\x99\x81"),
               (0, b"--\n-- PostgreSQL database"))
# lo que por dentro es un zip y no un archivo de copias
_DOCUMENTS = frozenset((".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".war", ".ear", ".apk", ".aar", ".whl", ".epub", ".svgz", ".deb",
                        ".rpm", ".ko", ".egg", ".xpi", ".nupkg", ".vsix"))
_DB_PLACES = ("/var/lib/mysql", "/var/lib/mariadb", "/var/lib/postgresql", "/var/lib/pgsql", "/var/lib/mongodb", "/var/lib/mongo",
              "/var/lib/redis", "/var/lib/docker/volumes", "/var/lib/containers", "/var/lib/ldap", "/var/lib/samba")
_OTHER_PLACES = ("/etc", "/root", "/home", "/srv", "/var/www", "/var/mail", "/var/spool", "/var/backups", "/var/vmail")
TEMP = ("/tmp", "/var/tmp", "/dev/shm", "/run/user")
_USER_SLICE = re.compile(r"/user-(\d+)\.slice(?:/|$)")

_lock = threading.RLock()
_piles: list[dict] = []
_reads: dict[int, dict] = {}
_last: dict[str, dict] = {}
_serving: dict[str, tuple[float, bool]] = {}   # servicio → (cuándo se miró, si escucha)
SERVES_S = 60.0
_places: dict = {"at": -1e18, "roots": ()}


def reset() -> None:
    with _lock:
        _piles.clear()
        _reads.clear()
        _last.clear()
        _serving.clear()
        _places.update(at=-1e18, roots=())


# ── /proc ────────────────────────────────────────────────────────────────────
def _read(pid: int, what: str, limit: int = 65536) -> bytes:
    try:
        with open(f"{PROC}/{pid}/{what}", "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def _argv(pid: int) -> list[str]:
    raw = _read(pid, "cmdline").rstrip(b"\0")
    return [os.fsdecode(a) for a in raw.split(b"\0")] if raw else []


def _link(pid: int, what: str) -> str:
    try:
        return os.readlink(f"{PROC}/{pid}/{what}").removesuffix(" (deleted)")
    except OSError:
        return ""


def _start(pid: int) -> int | None:
    try:
        return int(_read(pid, "stat", 4096).rsplit(b")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def _rchar(pid: int) -> int:
    for ln in _read(pid, "io", 1024).split(b"\n"):
        if ln.startswith(b"rchar:"):
            return int(ln.split()[1])
    return 0


def _cgroup(pid: int) -> tuple[str, int | None]:
    """(su ruta, el id del cgroup de nivel 2 en el que está: con el que cuenta el kernel)."""
    path = next((os.fsdecode(ln[3:]) for ln in _read(pid, "cgroup", 8192).split(b"\n") if ln.startswith(b"0::")), "")
    top = "/".join(path.split("/")[:3])
    from arx.modules import selfprotect
    try:   # desde la copia del árbol
        return path, selfprotect._cg_stat(selfprotect.CGROUP_ROOT + top).st_ino if top.strip("/") else None
    except OSError:
        return path, None


def _actor(pid: int) -> dict | None:
    """Quién es, tal como lo cuenta el kernel. None si es de Arx o ya no está."""
    from arx.modules import egress
    try:
        uid = os.stat(f"{PROC}/{pid}").st_uid
    except OSError:
        return None
    path, cg = _cgroup(pid)
    if pid == os.getpid() or egress.own(path):
        return None
    try:
        login = int(_read(pid, "loginuid", 32))
    except ValueError:
        login = 0xFFFFFFFF
    return {"pid": pid, "start": _start(pid), "uid": uid, "login": None if login == 0xFFFFFFFF else login, "path": path, "cg": cg,
            "exe": _link(pid, "exe")}


# ── de quién son los datos ───────────────────────────────────────────────────
def _under(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip("/") + "/")


def _data_places() -> tuple[str, ...]:
    now = time.monotonic()
    if now - _places["at"] > 600:
        from arx.modules import ransomware
        try:
            roots = tuple(ransomware.data_roots())
        except Exception:  # noqa: BLE001 - sin configuración que leer quedan los sitios de siempre
            roots = ()
        _places.update(at=now, roots=tuple(dict.fromkeys((*roots, *_DB_PLACES, *_OTHER_PLACES))))
    return _places["roots"]


def _home(uid: int) -> str | None:
    """La carpeta personal de esa cuenta, si es una de verdad: la de /var/www o la de una base de datos son de lo que se sirve."""
    import pwd
    try:
        home = os.path.realpath(pwd.getpwuid(uid).pw_dir)
    except (KeyError, OSError):
        return None
    return home if os.path.dirname(home) == os.path.realpath("/home") else None


def _serves(who: dict) -> bool:
    """¿Escucha algún proceso de ese servicio (por la red o por un socket con nombre)? Entonces trabaja para otros, y lo que haya en
    su carpeta también es de ellos. Sin poder saberlo, sí."""
    from arx.modules import ctrescape, recon, selfprotect, sensors
    parts = who["path"].strip("/").split("/")
    n = next((i for i, x in enumerate(parts) if x.endswith((".service", ".scope"))), len(parts) - 1)
    unit, now = "/" + "/".join(parts[:n + 1]), time.monotonic()
    had = _serving.get(unit)
    if had and now - had[0] < SERVES_S:
        return had[1]
    text, there = "", False
    try:
        for p in {unit, who["path"].rstrip("/")}:
            try:
                text += selfprotect._cg_text(selfprotect.CGROUP_ROOT + p + "/cgroup.procs", 1 << 16)
                there = True
            except FileNotFoundError:   # terminó esa parte; la otra puede seguir atendiendo
                continue
        held = set().union(*((recon._socket_inodes(int(pid)) or set()) for pid in set(text.split())))
        # sin ninguna de las dos ya terminó (una tarea de un temporizador): nadie escucha
        answer = there and (not text.strip() or bool(held & sensors._listen_inodes()) or any(
            str(i) in held for i, name in ctrescape._unix_listening().items() if not os.path.basename(name).startswith("dotnet-diagnostic-")))
    except Exception:  # noqa: BLE001 - sin saberlo, como si sirviera a otros
        answer = True
    if len(_serving) >= 64:
        _serving.clear()
    _serving[unit] = (now, answer)
    return answer


def whose(path: str, who: dict) -> str | None:
    """«other»: datos ajenos a quien los toca; «own»: los suyos, en su sesión o en la carpeta personal de un servicio que no sirve a
    nadie; None: no es un sitio de datos."""
    path = os.path.normpath(path)
    if any(_under(path, t) for t in TEMP) or not any(_under(path, p) or _under(p, path) for p in _data_places()):
        return None
    try:
        owner = os.stat(path).st_uid
    except OSError:
        return "other"
    if _USER_SLICE.search(who["path"] + "/"):   # un servicio no tiene carpeta propia: lo que sirve es de quien lo puso ahí
        if owner and owner in (who["uid"], who["login"]):
            return "own"
        if owner == 0 and who["uid"] == 0 and _under(path, "/root"):
            return "own"
    elif owner and owner == who["uid"] and (home := _home(owner)) and _under(os.path.realpath(path), home) and not _serves(who):
        return "own"
    return "other"


# ── lo que dice la línea de órdenes ──────────────────────────────────────────
def _plain(args: list[str], valued: set[str]) -> list[str]:
    """Los argumentos que no son opciones ni sus valores."""
    out, skip, ended = [], False, False
    for a in args:
        if skip:
            skip = False
        elif ended or not a.startswith("-") or a == "-":
            out.append(a)
        elif a == "--":
            ended = True
        elif a in valued:
            skip = True
    return out


def _tar(args: list[str], cwd: str) -> tuple[str, list[str]] | None:
    makes, out, src, here, i = False, "-", [], cwd, 0
    first = args[0] if args else ""
    queue: list[str] = []
    if first and not first.startswith("-"):          # la forma antigua: tar czf salida lo-que-sea
        makes = first[0] in "cruA" or "c" in first
        queue = [c for c in first if c in _TAR_VALUE]
        i = 1
    while i < len(args):
        a, i = args[i], i + 1
        if queue:
            opt, value = queue.pop(0), a
        elif a.startswith("--"):
            name, eq, value = a.partition("=")
            makes = makes or name in ("--create", "--append", "--update")
            opt = {"--file": "f", "--directory": "C", "--files-from": "T", "--exclude": "X", "--exclude-from": "X"}.get(name, "")
            if opt and not eq:
                value, i = (args[i] if i < len(args) else ""), i + 1
        elif a.startswith("-") and len(a) > 1:
            opt = value = ""
            for n, c in enumerate(a[1:], 2):
                makes = makes or c in "cru"
                if c in _TAR_VALUE:
                    opt, value = c, a[n:]
                    if not value:
                        value, i = (args[i] if i < len(args) else ""), i + 1
                    break
        else:
            src.append(os.path.join(here, a))
            continue
        if opt == "f":
            out = value
        elif opt == "C":
            here = os.path.join(here, value)
        elif opt == "T":
            src.append(here)
    return (out, src or [here]) if makes else None


def understand(name: str, argv: list[str], cwd: str) -> tuple[str, str, list[str]] | None:
    """(clase, dónde lo deja, de dónde lo toma) de una orden que junta datos; «-» es su salida estándar, «» que no deja un
    fichero. None si no junta nada."""
    args, valued = argv[1:], _WITH_VALUE.get(name, set())
    at = lambda p: os.path.join(cwd, p)  # noqa: E731
    if name in ("tar", "gtar", "bsdtar"):
        got = _tar(args, cwd)
        return ("pack", got[0] if got[0] == "-" else at(got[0]), got[1]) if got else None
    if name in ("cpio", "pax"):
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        return ("pack", "-", [cwd]) if (name == "cpio" and "o" in flags) or "--create" in args or (name == "pax" and "w" in flags) else None
    if name in ("zip", "mksquashfs") or name.startswith("7z") or name == "rar":
        plain = _plain(args, valued)
        if name.startswith("7z") or name == "rar":
            if not plain or plain[0] not in ("a", "u", "m"):
                return None
            plain = plain[1:]
        if name == "mksquashfs":
            return ("pack", at(plain[1]), [at(plain[0])]) if len(plain) > 1 else None
        if not plain:
            return None
        ext = {"zip": ".zip", "rar": ".rar"}.get(name, ".7z")
        out = plain[0] if plain[0] == "-" or os.path.splitext(plain[0])[1] else plain[0] + ext
        return "pack", out if out == "-" else at(out), [at(p) for p in plain[1:]] or [cwd]
    if name in _SQUEEZERS:
        short = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if name == "openssl":
            if not args or args[0] not in ("enc", "smime", "cms") and not args[0].startswith(("aes", "des", "chacha")) or "-d" in args:
                return None
            names = {o: args[i + 1] for i, o in enumerate(args[:-1]) if o in ("-in", "-out")}
            return "pack", at(names["-out"]) if "-out" in names else "-", [at(names["-in"])] if "-in" in names else []
        if any(a in ("--decompress", "--uncompress", "--list", "--test", "--decrypt", "--verify", "--version", "--help") for a in args) or (
                "d" in short and name not in ("gpg", "gpg2")) or "l" in short and name in ("gzip", "xz"):
            return None
        if name.startswith("gpg") and not ({"--symmetric", "--encrypt"} & set(args) or re.search(r"[ce]", short)):
            return None
        plain = [p for p in _plain(args, valued) if p != "-"]
        said = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-o", "--output")), None)
        if said:
            return "pack", at(said) if said != "-" else "-", [at(p) for p in plain]
        if not plain or "c" in short and not name.startswith("gpg") or "--stdout" in args:
            return "pack", "-", [at(p) for p in plain]
        return "pack", at(plain[0]) + _SQUEEZERS[name], [at(p) for p in plain]
    if name in _DUMPERS:
        text = " ".join(args)
        if {"--version", "-V", "--help", "-?", "--schema-only", "-s", "--no-data"} & set(args) and name not in ("psql", "mysql", "mariadb"):
            return None
        if name == "sqlite3":
            m = re.search(r"\.(?:dump|backup|save|clone)\b\s*(?:main\s+)?['\"]?([^\s'\"]*)", text)
            if not m:
                return None
            base = next(iter(_plain(args, {"-cmd", "-separator", "-init"})), "")
            return "dump", at(m.group(1)) if m.group(1).startswith((".", "/")) else "-", [at(base)] if base else []
        if name == "redis-cli" and "--rdb" not in args:
            return None
        if name in ("psql", "mysql", "mariadb"):
            m = re.search(r"(?is)(?:\bcopy\b.+?\bto\s+(?:'([^']+)'|stdout|program)|\binto\s+(?:out|dump)file\s+'([^']+)')", text)
            return ("dump", next((g for g in m.groups() if g), "-"), []) if m else None
        for i, a in enumerate(args):
            opt, eq, value = a.partition("=")
            if opt in _OUT_OPTIONS and not (name.startswith(("mysql", "mariadb-dump")) and opt in ("-f", "-o", "--file")):
                value = value if eq else (args[i + 1] if i + 1 < len(args) and not args[i + 1].startswith("-") else "")
                return "dump", at(value) if value and value != "-" else "-", []
            if name.startswith("pg_dump") and re.match(r"-f.", a):
                return "dump", at(a[2:]), []
        return "dump", "" if name in ("mongodump", "mydumper", "mariabackup", "xtrabackup") else "-", []
    if name in _COPIERS:
        plain = _plain(args, valued)
        local = [at(p) for p in plain if ":" not in p.split("/")[0]]
        if name in ("rsync", "scp") and ("--server" in args or plain and ":" not in plain[-1].split("/")[0]):
            return None                    # trae, o copia dentro del servidor: lo que lea lo dicen los cebos
        return ("read", "", [p for p in local if os.path.lexists(p)]) if local else None
    return None


# ── los avisos ───────────────────────────────────────────────────────────────
def _live(p: dict, now: float) -> bool:
    return now - p["end"] < (KEEP_S if p["out"] and p["data"] == "other" else NEAR_S)


def _add(kind: str, who: dict, tool: str, data: str | None, src, out: str, now: float, size: int = 0) -> dict:
    p = {"kind": kind, "at": now, "end": now, "who": who, "tool": tool, "data": data, "src": list(src)[:SRC_MAX], "out": out, "size": size,
         "links": set(), "sent": {}, "noted": False}
    with _lock:
        _piles[:] = [x for x in _piles if _live(x, now)]
        if len(_piles) >= PILES_MAX:       # sale antes lo que no se sabe que sean datos de otros, y lo que nada mandó
            _piles.remove(min(_piles, key=lambda x: (x["data"] == "other", bool(x["sent"]), x["end"])))
        _piles.append(p)
    return p


def observe_exec(pid: int, comm: str | None = None, now: float | None = None) -> None:
    """Del lector de netlink, en cada exec. Sin una herramienta que junte o mande datos, un diccionario."""
    comm = _read(pid, "comm", 64).decode("utf-8", "surrogateescape").rstrip("\n") if comm is None else comm
    sends = comm in _SENDERS and bool(_piles)
    if comm not in _NAMES and not sends:
        return
    now = time.time() if now is None else now
    argv = _argv(pid)
    if not argv:
        return
    if sends:
        _names_it(pid, argv, now)
    got = understand(comm, argv, _link(pid, "cwd") or "/") if comm in _NAMES else None
    if got is None or (who := _actor(pid)) is None:
        return
    kind, out, src = got
    if out == "-":
        to = _link(pid, "fd/1")
        if to == "/dev/null" or to.startswith(("/dev/pts/", "/dev/tty")):
            return
        out = to if to.startswith("/") and not to.startswith("/dev/") else ""
    looked = {whose(s, who) for s in src}
    data = "other" if kind == "dump" or "other" in looked else "own" if "own" in looked else None
    if data is None and (kind == "read" or src):
        return                         # ni datos ni nada que no se sepa: un paquete de código, un registro que se rota
    _add(kind, who, comm, data, src, out, now)


def _names_it(pid: int, argv: list[str], now: float) -> None:
    """El que manda dice qué fichero: queda ligado a él, sea de la cuenta que sea."""
    line = "\0".join(argv[1:])
    with _lock:
        hit = [p for p in _piles if p["out"] and _live(p, now) and os.path.basename(p["out"]) in line]
    if not hit:
        return
    try:
        uid = os.stat(f"{PROC}/{pid}").st_uid
    except OSError:
        return
    path, cg = _cgroup(pid)
    base = _link(pid, "cwd")
    words = {os.path.normpath(os.path.join(base, w)) for a in argv[1:] for w in (a, a.lstrip("@"), a.rpartition("=")[2].lstrip("@"))}
    with _lock:
        for p in hit:
            if p["out"] in words:
                p["links"].add((uid, cg))
                p["end"] = max(p["end"], now)
                p["named"] = True


def baited(pid: int, path: str, now: float | None = None) -> None:
    """Abrió un cebo de una carpeta de datos (`ransomware`)."""
    now = time.time() if now is None else now
    d = os.path.dirname(path)
    with _lock:
        rec = _reads.get(pid)
        if rec is None or now - rec["last"] > NEAR_S or (rec["who"] and rec["who"]["start"] != _start(pid)):
            if len(_reads) >= READS_MAX:
                _reads.pop(min(_reads, key=lambda k: _reads[k]["last"]))
            rec = _reads[pid] = {"at": now, "last": now, "dirs": {}, "who": _actor(pid), "pile": None,
                                 "tool": os.path.basename(_link(pid, "exe")) or "?"}
        rec["last"] = now
        if rec["who"] is None or d in rec["dirs"] or len(rec["dirs"]) >= 64:
            if rec["pile"]:
                rec["pile"]["end"] = now
            return
        rec["dirs"][d] = whose(d, rec["who"])
        _weigh(pid, rec, now)


def _weigh(pid: int, rec: dict, now: float) -> None:
    """¿Lo que ha leído ese proceso es ya recorrer los datos?"""
    if not (len(rec["dirs"]) >= READ_DIRS or (_start(pid) == rec["who"]["start"] and _rchar(pid) >= READ_BYTES)):
        return
    data = "other" if "other" in rec["dirs"].values() else "own" if "own" in rec["dirs"].values() else None
    p = rec["pile"] or next((x for x in _piles if x["who"]["pid"] == pid and x["who"]["start"] == rec["who"]["start"]), None)
    if p is None:
        if data is None:
            return
        p = _add("read", rec["who"], rec["tool"], data, (), "", rec["at"])
    p["end"] = max(p["end"], now)
    p["src"] = list(dict.fromkeys([*p["src"], *rec["dirs"]]))[:SRC_MAX]
    if data == "other":
        p["data"] = "other"
    rec["pile"] = p


def looks_packed(head: bytes) -> str | None:
    """«pack» o «dump» si lo que hay al principio es un archivo o el volcado de una base."""
    if any(head[o:o + len(s)] == s for o, s in _DUMP_HEADS):
        return "dump"
    return "pack" if any(head[o:o + len(s)] == s for o, s in _HEADS) else None


def wrote(fd: int, pid: int, path: str, now: float | None = None) -> None:
    """Un fichero que se cerró después de escribirlo (`ransomware`, con su descriptor): si es un archivo o un volcado, se apunta."""
    st = os.fstat(fd)
    if st.st_size < PACK_MIN or pid == os.getpid():
        return
    now = time.time() if now is None else now
    with _lock:
        mine = next((p for p in _piles if p["out"] == path), None)
        if mine:
            mine.update(size=max(mine["size"], st.st_size), end=max(mine["end"], now))
            return
    kind = looks_packed(os.pread(fd, 512, 0))
    if kind is None or os.path.splitext(path)[1].lower() in _DOCUMENTS or (who := _actor(pid)) is None:
        return
    tool = os.path.basename(who["exe"]) or "?"
    with _lock:      # el que ya se sabe qué juntaba y no se sabía dónde lo dejaba
        for p in _piles:
            if p["who"]["pid"] == pid and p["who"]["start"] == who["start"] and p["kind"] != "read" and not p["out"]:
                p.update(out=path, size=st.st_size, end=now)
                return
    if tool in ("apt", "apt-get", "dpkg", *RPM_FRONTENDS, "rpm", "dockerd", "containerd", "curl", "wget", "git", "logrotate"):
        return                         # lo descargan o lo hacen de lo suyo
    _add(kind, who, tool, "other" if kind == "dump" else None, (), path, now, st.st_size)


def wants_temp(now: float | None = None) -> bool:
    """¿Hace falta ver lo que se escribe en los temporales? Solo mientras alguien ha estado recorriendo datos de otros."""
    now = time.time() if now is None else now
    return any(p["kind"] == "read" and p["data"] == "other" and now - p["end"] < NEAR_S for p in _piles)


# ── lo que sale ──────────────────────────────────────────────────────────────
def _linked(p: dict, uid, cg) -> bool:
    who = p["who"]
    if isinstance(uid, str):              # un contenedor o un túnel: por su nombre
        return uid == p.get("name")
    if (uid, cg) in p["links"]:
        return True
    if cg is not None and who["cg"] is not None and cg == who["cg"]:
        return True
    return uid == who["uid"] and (uid != 0 or cg is None)


def counted(what: str, rows, now: float | None = None) -> None:
    """Lo que cuenta el kernel ahora: [((cuenta, cgroup, destino), bytes, paquetes)]. Suma lo que creció a lo que juntó ese actor,
    sin lo que ocupa contestar a una descarga."""
    now = time.time() if now is None else now
    with _lock:
        before = _last.get(what)
        here = _last[what] = {k: (b, n) for k, b, n in rows if k is not None}
        piles = [p for p in _piles if _live(p, now)] if before is not None else ()
        if what == "box" and piles:
            from arx.modules import netcover
            for p in piles:
                _principal(p, netcover.image_of)
        for k, (b, n) in here.items() if piles else ():
            b0, n0 = before.get(k, (0, 0))
            more = b - b0 - ACK_BYTES * (n - n0) if b >= b0 and n >= n0 else b - ACK_BYTES * n
            if more <= 0:
                continue
            for p in piles:
                if _linked(p, k[0], k[1]) and (k in p["sent"] or len(p["sent"]) < SENT_MAX):
                    p["sent"][k] = p["sent"].get(k, 0) + more
                    if now - p["end"] < NEAR_S:
                        p.setdefault("near", {})[k] = p.get("near", {}).get(k, 0) + more


# ── el juicio ────────────────────────────────────────────────────────────────
def _refresh(now: float) -> None:
    """Lo que sigue corriendo sigue juntando, y lo que ocupa lo que dejó."""
    with _lock:
        for pid, rec in list(_reads.items()):
            if now - rec["last"] > NEAR_S:
                _reads.pop(pid)
            elif rec["who"] is not None and rec["pile"] is None:
                _weigh(pid, rec, now)
        piles = list(_piles)
    for p in piles:
        if p["kind"] != "read" and p["who"]["start"] is not None and _start(p["who"]["pid"]) == p["who"]["start"]:
            p["end"] = now
        if p["out"]:
            try:
                st = os.stat(p["out"], follow_symlinks=False)
                if st.st_mtime >= p["at"] - 60:
                    p["size"] = max(p["size"], st.st_size)
            except OSError:
                pass


def _principal(p: dict, image_of) -> None:
    if "name" in p:
        return
    from arx.modules import beacon
    who = p["who"]
    p["name"], p["label"], p["user"] = beacon.principal(("out", who["uid"], 0), lambda _cg: who["path"], image_of)


def _person(p: dict) -> str | None:
    """La cuenta con la que se entró, si es de una persona: la que se puede contener."""
    import pwd
    uid = p["who"]["login"] or p["who"]["uid"]
    try:
        return pwd.getpwuid(uid).pw_name if uid >= 1000 and uid != 65534 else None
    except KeyError:
        return None


def _dest(ip: str) -> str:
    from arx.modules import beacon
    return beacon._dest_name(ip)


def _is_its(name: str, ip: str, names: set, at: float, known: set, volumes: set) -> bool:
    """¿Es un destino de ese actor (quien juntó, o la cuenta suya que manda)?"""
    from arx.modules import egressbook
    if any(f"dest|{w}|{name}" in known for w in names) or any(str(v).startswith(f"{w}|{name}|") for v in volumes for w in names):
        return True
    old = at - KNOWN_S
    with egressbook._lock:
        for w in names:
            first = (egressbook.part("days").get(f"{w}|{name}") or {}).get("first")
            if isinstance(first, (int, float)) and first <= old:
                return True
        return any(v.get("who") in names and v["first"] <= old and k.rsplit("|", 2)[1] in (name, ip)
                   for k, v in egressbook.part("uses").items())


def _is_public(ip: str) -> bool:
    try:
        return not (a := ipaddress.ip_address(ip.split("%")[0])).is_loopback and not a.is_link_local
    except ValueError:
        return False


def _went(p: dict, known: set, volumes: set, field: str) -> dict[str, tuple[int, str]]:
    """{destino que no es suyo: (bytes, una dirección)} de lo que mandó ese actor después."""
    from arx.modules import beacon, egress, netcover
    names: dict = {}
    out: dict[str, tuple[int, str]] = {}
    for (uid, cg, ip), n in dict(p.get(field) or {}).items():
        if not _is_public(ip) or (cg is not None and egress.own(netcover.cgroup_path(cg))):
            continue
        if (uid, cg) not in names:
            names[uid, cg] = {p["name"], uid if isinstance(uid, str) else
                              beacon.principal(("out", uid, cg), netcover.cgroup_path, netcover.image_of)[0]}
        name = _dest(ip)
        if not _is_its(name, ip, names[uid, cg], p["at"], known, volumes):
            had = out.get(name, (0, ip))
            out[name] = (had[0] + n, had[1])
    return out


def _related(a: dict, b: dict) -> bool:
    return (a["who"]["cg"] is not None and a["who"]["cg"] == b["who"]["cg"]) or (a["who"]["uid"] == b["who"]["uid"] != 0)


def grade(p: dict, piles: list[dict], known: set, volumes: set) -> tuple[str, dict, bool] | None:
    """(gravedad, a dónde fue, hubo empaquetado) de lo que juntó y mandó, o None."""
    read = next((r for r in piles if r is not p and r["kind"] == "read" and r["data"] == "other" and _related(r, p)
                 and -NEAR_S < p["at"] - r["at"] < NEAR_S + max(0, r["end"] - r["at"])), None)
    data = "other" if read else p["data"]
    packed = p["kind"] != "read"
    need = (max(p["size"] // 2, 1) if p["size"] >= PACK_MIN or (p["size"] and p.get("named")) else SEND_MIN) if packed else READ_SEND_MIN
    near = _went(p, known, volumes, "near")
    total = sum(n for n, _ip in near.values())
    if total >= need:
        if data is None:                  # un archivo sin saber de qué: solo si es eso mismo lo que salió
            return ("low", near, True) if p["size"] and p["size"] * 0.8 <= total <= p["size"] * 1.5 else None
        if not packed:
            return ("med", near, False) if data == "other" else None
        return "high" if data == "other" else "med", near, True
    if packed and data == "other" and p["size"]:
        late = _went(p, known, volumes, "sent")
        total = sum(n for n, _ip in late.values())
        if total >= need and (p.get("named") or total <= p["size"] * 1.5):
            return "high" if p.get("named") else "med", late, True
    return None


def _starting(base: dict, now: float) -> bool:
    """¿Empezó Arx a apuntar a dónde manda cada uno con el equipo ya sellado, y hace menos de una semana? (una actualización) Lo que
    ya se hacía aquí no está apuntado todavía."""
    from arx.modules import baseline, egressbook
    fresh = egressbook.settling("collect", now)     # se pregunta siempre: la semana cuenta desde el primer barrido
    sealed = baseline._parse((base.get("meta") or {}).get("sealed_at"))
    return fresh and sealed is not None and egressbook.began("collect", now) > sealed.timestamp()


def _first_week(p: dict, sev: str) -> str:
    """La gravedad mientras no se sabe lo que era de siempre: una tarea que no atiende a nadie baja y se dice una vez; una sesión, una
    orden suelta de systemd-run y un servicio que escucha, igual que siempre."""
    who = p["who"]
    if _USER_SLICE.search(who["path"] + "/") or "/run-" in who["path"] or _serves(who):
        return sev
    return "med" if sev == "high" and any(_under(p["out"], t) for t in TEMP) else "low"


def _show(text: str, limit: int = 160) -> str:
    text = printable(str(text))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _size(n: int) -> str:
    return f"{n / (1 << 30):.1f} GB" if n >= 1 << 30 else f"{max(n / (1 << 20), 0.1):.1f} MB"


def _what(p: dict) -> str:
    some = ", ".join(_show(s) for s in p["src"][:3]) + ("…" if len(p["src"]) > 3 else "")
    if p["kind"] == "dump":
        text = tr("dumped a database with {tool}", tool=_show(p["tool"], 40))
    elif p["kind"] == "pack":
        text = tr("packed {what} with {tool}", what=some, tool=_show(p["tool"], 40)) if some else tr(
            "created an archive with {tool}", tool=_show(p["tool"], 40))
    else:
        text = tr("read data files in many folders with {tool} ({what})", tool=_show(p["tool"], 40), what=some)
    if p["out"]:
        text += tr(" into {file}", file=_show(p["out"])) + (f" ({_size(p['size'])})" if p["size"] else "")
    return text


def _finding(p: dict, sev: str, where: dict, packed: bool, early: bool = False) -> dict:
    who = p["who"]
    places = sorted(where, key=lambda d: -where[d][0])
    item = " + ".join(f"dest|{p['name']}|{d}" for d in places[:4])
    said = ", ".join(f"{_show(d, 80)} ({_size(where[d][0])})" for d in places[:4])
    return {"sev": sev, "kind": "data_out", "set": SET, "item": item,
            "detail": tr("{who} {did}, and then sent {size} to a destination it does not use: {dest}", who=p["label"], did=_what(p),
                         size=_size(sum(n for n, _ip in where.values())), dest=said),
            "why": (tr("gathering the data, packing it and sending it to a new place is how the data of a server is taken; the first run of "
                      "a new backup or a move to another server looks the same") if packed else
            tr("going through the data and then sending a lot to a new place can be a copy of it leaving; the first run of a new backup "
               "looks the same")) + (tr("; Arx has been noting where this server sends data for less than a week, so a job that was already here "
                                        "is said once: if it is one of yours, there is nothing to do") if early else ""),
            "target": {"principal": p["name"], "label": p["label"], "uid": who["uid"], "pid": who["pid"], "exe": who["exe"],
                       **({"user": user} if (user := _person(p)) else {}), "destination": places[0], "ip": where[places[0]][1],
                       "bytes": sum(n for n, _ip in where.values()), "tool": p["tool"], **({"path": p["out"]} if p["out"] else {})},
            "fp_key": f"data_out|{sev}|{item}"}


def sweep(base: dict, sets: dict, now: float | None = None) -> list[dict]:
    from arx.modules import baseline, netcover, volume
    now = time.time() if now is None else now
    stored = sets.get(SET)
    if stored is None:
        baseline.adopt_items(SET, [])
    starting = _starting(base, now)
    if not _piles and not _reads:
        return []
    _refresh(now)
    known, volumes = set(stored or ()), set(sets.get(volume.SET_KEY) or ())
    learning = not (base.get("meta") or {}).get("sealed")
    with _lock:
        _piles[:] = [p for p in _piles if _live(p, now)]
        piles = [{**p, "sent": dict(p["sent"]), "near": dict(p.get("near") or {}), "orig": p} for p in _piles]
    out, learn, told = [], set(), set()
    for p in piles:
        _principal(p, netcover.image_of)
        p["orig"].update({k: p[k] for k in ("name", "label", "user")})
    if learning:
        for p in piles:
            learn.add(f"job|{p['name']}|{p['tool']}")
            learn |= {f"dest|{p['name']}|{d}" for d in _went(p, known, volumes, "sent")}
        if learn - known:
            baseline.update_items(SET, add=sorted(learn - known), remove=[])
        return []
    graded = [(p, g) for p in piles if (g := grade(p, piles, known, volumes))]
    early = {id(p): g[0] for p, g in graded if starting}
    if starting:
        graded = [(p, (_first_week(p, sev), *rest)) for p, (sev, *rest) in graded]
    for p, (sev, where, packed) in sorted(graded, key=lambda x: ("high", "med", "low").index(x[1][0])):
        fresh = {d: v for d, v in where.items() if (p["name"], d) not in told and not (
            sev != "high" and f"seen|{p['name']}|{d}" in known)}
        told |= {(p["name"], d) for d in where}
        if fresh:
            out.append(_finding(p, sev, fresh, packed, early=early.get(id(p), sev) != sev))
            if sev != "high":      # dicho una vez: la misma copia, mañana, ya no; un alto no lo calla esto
                learn |= {f"seen|{p['name']}|{d}" for d in fresh}
    for p in piles:
        job = f"job|{p['name']}|{p['tool']}"
        if p["noted"] or p["data"] != "other" or job in known or job in learn:
            continue
        p["orig"]["noted"] = True
        learn.add(job)
        out.append({"sev": "info", "kind": "data_gathered", "set": SET, "item": job,
                    "detail": tr("{who} {did}", who=p["label"], did=_what(p)),
                    "why": tr("a backup and an export do this; it is said once for each account and tool, and what matters is where it goes "
                              "next"),
                    "target": {"principal": p["name"], "uid": p["who"]["uid"], "pid": p["who"]["pid"], "exe": p["who"]["exe"],
                               "tool": p["tool"]},
                    "fp_key": f"data_gathered|{job}"})
    if learn - known:
        baseline.update_items(SET, add=sorted(learn - known), remove=[])
    return out


def status() -> dict:
    with _lock:
        return {"piles": len(_piles), "readers": len(_reads), "temp": wants_temp()}


def busy() -> bool:
    return bool(_piles)
