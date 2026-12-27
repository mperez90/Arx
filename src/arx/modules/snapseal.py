"""De quién es un snap: lo dicen las aserciones que firma la tienda, y Arx las comprueba por su cuenta.

Un snap es un fichero, /var/lib/snapd/snaps/X_N.snap, que se monta en /snap/X/N y se ve por un disco loop. Lo que se
ejecuta de él se conoce si:
  · la suma y el tamaño del fichero son los de una snap-revision firmada, su revisión es N y la snap-declaration de ese
    snap, también firmada, dice que se llama X;
  · las dos las firma una clave de Canonical que firma a su vez la raíz, que está aquí;
  · nadie ha escrito en el fichero desde que Arx lo apuntó, y el loop que lo enseña se hizo después y no ha servido otra
    cosa entre medias.
Su unidad se conoce si no dice más que «ejecuta este servicio de este snap», como las que genera snapd.

La firma dice quién publicó el snap, no quién es. Si es Canonical, o la tienda ha verificado su cuenta, vale. Si no, se acepta
una vez ese editor para ese snap (`Seller.item`, en `unit_images` de la línea base) y valen sus revisiones.

Lo que no llega a eso (un snap instalado de un fichero suelto, una carpeta con «snap try», un núcleo que no numera sus
discos) sigue como cualquier otro programa: se acepta a mano.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import functools
import glob
import hashlib
import os
import re
import stat
import struct
import threading
import time
from collections import namedtuple

from arx import openpgp

SNAPS = "/var/lib/snapd/snaps"
ASSERTIONS = "/var/lib/snapd/assertions/asserts-v0"      # la misma carpeta en todas las distribuciones
SITES = ("/snap", "/var/lib/snapd/snap")
SYS = "/sys"
STORE, SERIES = "canonical", "16"
ASSERTION_MAX = 1 << 20
SLICE_S, CHUNK = 0.5, 1 << 20       # lo que se suma de un tirón
SINCE_S = 20.0                      # y al empezar, para saber si lo que llegó entonces es de la tienda
LOOP_MAJOR, LOOP_GET_STATUS64 = 7, 0x4C05
MARK = b"\0" * 16                   # en `progs`: ya se empezó en este arranque, y hasta dónde se había mirado
SCANS = 4

# La clave raíz de las aserciones de Canonical: la misma que lleva snapd dentro (asserts/sysdb/trusted.go)
ROOT_ID = "-CvQKAwRQ5h3Ffn10FILJoEZUXOv6km9FwA80-Rcj-f-6jadQ89VRswHNiEB9Lxk"
ROOT_KEY = (
    "AcbDTQRWhcGAASAA4Zdo3CVpKmTecjd3VDBiFbZTKKhcG0UV3FXxyGIe2UsdnJIks4NkVYO+qYk0zW26Svpa5OIOJGO2NcgN9bpCYWZOufO1xT"
    "mC7jW/fEtqJpX8Kcq20+X5AarqJ5RBVnGLrlz+ZT99aHdRZ4YQ2XUZvhbelzWTdK5+2eMSXNrFjO6WwGh9NRekE/NIBNwvULAtJ5nv1KwZaSpZ"
    "+klJrstUEHPhs+NGGm1Aru01FFl3cWUm5Ao8i9y+pFcPoaRatgtpYU8mg9gP594lvyJqjFofXvHPwztmySqfFVAp4gLLfLvRxbXkOfPUz8guid"
    "qvg6r4DUD+kCBjKYoT44PjK6l51MzEL2IEy6jdnFTgjHbaYML8/5NpuPu8XiSjCpOTeNR+XKzXC2tHRU7j09Xd44vKRhPk0Hc4XsPNBWqfrcbd"
    "WmwsFhjfxFDJajOqhzWVoiRc5opB5socbRjLf+gYtncxe99oC2FDA2FcftlFoyztho0bAzeFer1IHJIMYWxKMESjvJUEpnMMKpIMYY0QfWEo5h"
    "XR0TaT+NxW2Z9Jqclgyw13y5iY72ZparHS66J+C7dxCEOswlw1ypNic6MM/OzpafIQ10yAT3HeRCJQQOOSSTaold+WpWsQweYCywPcu9S+wCo6"
    "CrPzJCCIxOAnXjLYv2ykTJjepNJ2+GZ1WH2UeJdJ5sR8fpxxRupqHuEKNRZ+2CqLmFC5kHNszoGolLEvGcK4BJciO4KihnKtxrdXdUJIOPBLkt"
    "A8XiiHSOmLzs2CFjcvlDuPSpe64HIL5yCxO1/GRux4A1Kht1+DqTrL7DjyIW+vIProA1PQwkcAJyScNRxT4bPpUj8geAXWd3n212W+7QVHuQEF"
    "ezvXC5GbMyR+Xj47FOFcFcSZID1hTZEuuMD+AxaBHQKwPfBx1arVKE1OhkuKHeSFtZRP8K8l3qj5W0sIxxIW19W8aziu8ZeDMT+nIEJrJvhxzG"
    "EdxwCrp3k2/93oDV7g+nb1ZGfIhtmcrKziijghzPLaYaiM9LggqwTARelk3xSzd8+uk3LPXuVlfP8/xHApss6sCE3xk4+F3OGbL7HbGuCnoulf"
    "795XKLRTy+xU/78piOMNJJQu+G0lMZIO3cZrP6ioMYDa+jDZw4V4fBRWce/FA3Ot1eIDxCq5v+vfKw+HfUlWcjm6VUQIFZYbK+Lzj6mpXn81Bu"
    "gG3d+M0WNFObXIrUbhnKcYkus3TSJ9M1oMEIMp0WfFGAVTd61u36fdi2e+/xbLN0kbYcFRZwd9CmtEeDZ0eYx/pvKKaNz/DfUr0piVCRwxuxQ0"
    "kVppklHPO4sOTFZUId8KLHg28LbszvupSsHP/nHlW8l5/VK64+KxRV2XofsUnwARAQAB"
)

_FILE = re.compile(r"(([a-z0-9-]+)(?:_[a-z0-9]{1,10})?)_([1-9][0-9]*)\.snap")
_HEADER = re.compile(r"([a-z0-9](?:-?[a-z0-9])*):(?: (.*))?")
_DATE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)")


# ── las aserciones ────────────────────────────────────────────────────────────────────────────────────────────────────
def _parts(raw: bytes) -> tuple[dict[str, str], bytes, bytes, bytes]:
    """(cabeceras, cuerpo, lo firmado, la firma). Una cabecera repetida o una línea que no se entiende: ValueError."""
    signed, cut, sign = raw.rstrip(b"\n").rpartition(b"\n\n")
    if not cut:
        raise ValueError("no signature")
    head, _cut, body = signed.partition(b"\n\n")
    out: dict[str, str] = {}
    for line in head.decode("utf-8").split("\n"):
        if line.startswith("  ") and out:              # lo de dentro de una lista o de un mapa: no se usa
            continue
        m = _HEADER.fullmatch(line)
        if not m or m.group(1) in out:
            raise ValueError("bad header")
        out[m.group(1)] = m.group(2) or ""
    if int(out.get("body-length") or 0) != len(body):
        raise ValueError("bad body length")
    return out, body, signed, sign


def _packet(text: bytes, tag: int) -> tuple[bytes, bytes]:
    """(el paquete OpenPGP, lo que lleva dentro) de una clave o de una firma: base64 de un byte de versión y el paquete."""
    raw = base64.b64decode(b"".join(text.split(b"\n")), validate=True)
    got = list(openpgp.packets(raw[1:]))
    if raw[:1] != b"\x01" or len(got) != 1 or got[0][0] != tag:
        raise ValueError("not one packet")
    return raw, got[0][1]


def _key_id(raw: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha3_384(raw).digest()).decode().rstrip("=")


def _when(text: str) -> datetime.datetime:
    m = _DATE.fullmatch(text)
    if not m:
        raise ValueError("bad date")
    return datetime.datetime.fromisoformat(m.group(1) + m.group(2).replace("Z", "+00:00"))


def _signed_by(key: openpgp.PubKey, signed: bytes, sign: bytes) -> None:
    got = openpgp.parse_signature(_packet(sign, 2)[1])
    if got.version != 4 or got.type != 0 or got.hash != "sha512" or got.algo not in (1, 3):
        raise ValueError("unexpected signature")
    if not openpgp._check_math(got, key, signed):
        raise ValueError("bad signature")


@functools.lru_cache(maxsize=1)
def _root() -> openpgp.PubKey:
    raw, body = _packet(ROOT_KEY.encode(), 6)
    if _key_id(raw) != ROOT_ID:
        raise ValueError("the root key is not the pinned one")
    return openpgp._pubkey(body)


Key = namedtuple("Key", "pub since until")


@functools.lru_cache(maxsize=32)
def _key(raw: bytes, ident: str) -> Key:
    """La clave de Canonical con ese identificador, firmada por la raíz."""
    head, body, signed, sign = _parts(raw)
    packet, inner = _packet(body, 6)
    if head["type"] != "account-key" or (head["authority-id"], head["account-id"]) != (STORE, STORE) or \
            "constraints" in head or not ident == head["public-key-sha3-384"] == _key_id(packet) or \
            head["sign-key-sha3-384"] != ROOT_ID:
        raise ValueError("not a store key")
    _signed_by(_root(), signed, sign)
    return Key(openpgp._pubkey(inner), _when(head["since"]), _when(head["until"]) if head.get("until") else None)


def _read(path: str) -> bytes:
    from arx.modules import fusefence
    fd = fusefence.safe_open(path)
    if fd is None:
        raise FileNotFoundError(path)
    with open(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a file")
        raw = f.read(ASSERTION_MAX + 1)
    if len(raw) > ASSERTION_MAX:
        raise ValueError("too long")
    return raw


@functools.lru_cache(maxsize=256)
def _verified(raw: bytes, ident: str, signer: bytes) -> dict[str, str]:
    (head, _body, signed, sign), key = _parts(raw), _key(signer, ident)
    at = _when(head["timestamp"])
    if head["authority-id"] != STORE or at < key.since or key.until is not None and at >= key.until:
        raise ValueError("not signed by the store then")
    _signed_by(key.pub, signed, sign)
    return head


def assertion(path: str, kind: str) -> dict[str, str] | None:
    """Las cabeceras de la aserción que hay en ese fichero, si es de ese tipo y la firma Canonical. None: no."""
    try:
        raw = _read(path)
        head = _parts(raw)[0]
        ident = head["sign-key-sha3-384"]
        if head["type"] != kind or not re.fullmatch(r"[A-Za-z0-9_-]{64}", ident):
            return None
        return _verified(raw, ident, _read(f"{ASSERTIONS}/account-key/{ident}/active"))
    except (OSError, ValueError, KeyError, IndexError, binascii.Error, struct.error):
        return None


def _latest(folder: str, kind: str, **want: str) -> dict[str, str]:
    """La más reciente de las aserciones firmadas de esa carpeta que dicen `want`. {}: no hay ninguna."""
    got = [a for p in glob.glob(f"{ASSERTIONS}/{kind}/{folder}/active*")
           if (a := assertion(p, kind)) and all(a.get(k.replace("_", "-")) == v for k, v in want.items())]
    return max(got, key=lambda a: int(a["revision"]) if a.get("revision", "").isdecimal() else 0, default={})


class Seller(namedtuple("Seller", "name snap_id publisher user sure")):
    """De quién es un snap: cómo se llama, su identificador y el de su editor, la cuenta del editor, y si es de Canonical o la
    tienda la ha verificado."""
    __slots__ = ()

    @property
    def item(self) -> str:
        """Lo que se acepta: ese editor para ese snap."""
        return f"snap:{self.snap_id} {self.publisher}"

    def known(self, images: dict | None) -> bool:
        return self.sure or self.publisher in ((images or {}).get(f"snap:{self.snap_id}") or ())


def _seller(snap_id: str) -> Seller | None:
    """Quién publica ese snap, según su declaración firmada más reciente. snapd guarda la cuenta de cada editor, menos la de
    Canonical, que lleva dentro: sin ella, o si no dice «verified», no está verificado."""
    if not re.fullmatch(r"[A-Za-z0-9]{32}", snap_id):
        return None
    a = _latest(f"{SERIES}/{snap_id}", "snap-declaration", series=SERIES, snap_id=snap_id)
    name, who = a.get("snap-name"), a.get("publisher-id", "")
    if not name or not re.fullmatch(r"[A-Za-z0-9]{32}|[-a-z0-9]{2,28}", who):
        return None
    if who == STORE:
        return Seller(name, snap_id, who, who, True)
    b = _latest(who, "account", account_id=who)
    user = b.get("username", "")
    return Seller(name, snap_id, who, user if re.fullmatch(r"[a-z0-9][-a-z0-9]{0,63}", user) else who, b.get("validation") == "verified")


def _revision(digest: str) -> tuple[Seller, int, int] | None:
    a = assertion(f"{ASSERTIONS}/snap-revision/{digest}/active", "snap-revision")
    try:
        if not a or a["snap-sha3-384"] != digest or a.get("provenance", "global-upload") != "global-upload":
            return None
        who = _seller(a["snap-id"])
        return (who, int(a["snap-revision"]), int(a["snap-size"])) if who else None
    except (KeyError, ValueError):
        return None


def revision(digest: str) -> tuple[str, int, int] | None:
    """(cómo se llama, qué revisión es, cuánto ocupa) el snap con esa suma, según lo que firma la tienda."""
    got = _revision(digest)
    return got and (got[0].name, *got[1:])


_INDEX: list[tuple] = []                     # [(la carpeta como estaba, lo que salió)]


def _index(sig: tuple) -> dict[int, list[str]]:
    """{número de revisión: sumas que dicen tenerlo}. Solo para saber cuáles mirar: lo que vale es revision()."""
    if (kept := _INDEX[:1]) and kept[0][0] == sig:
        return kept[0][1]
    out: dict[int, list[str]] = {}
    whole = True
    for path in glob.glob(f"{ASSERTIONS}/snap-revision/*"):
        try:
            head = _parts(_read(f"{path}/active"))[0]
            out.setdefault(int(head["snap-revision"]), []).append(os.path.basename(path))
        except OSError:                               # snapd hace la carpeta y luego el fichero: la carpeta de fuera ya no cambia
            whole = False
        except (ValueError, KeyError):
            continue
    _INDEX[:] = [(sig, out)] if whole else []
    return out


def published(name: str, rev: int, size: int | None) -> Seller | None:
    """Quién publicó en la tienda esa revisión de ese snap, con ese tamaño (None: el que sea). Si pueden ser dos, no se sabe."""
    try:
        st = os.stat(f"{ASSERTIONS}/snap-revision")
    except OSError:
        return None
    all_ = [got for d in _index((st.st_ino, st.st_mtime_ns, st.st_nlink)).get(rev, ()) if (got := _revision(d))]
    who = {one for one, n, big in all_ if (one.name, n) == (name, rev) and size in (None, big)}
    return who.pop() if len(who) == 1 else None


def folder(path: str) -> str:
    """La carpeta donde está montado el snap de ese fichero, con el nombre que tiene su unidad .mount. Si no es de ninguno, vacío."""
    site = next((s for s in SITES if path.startswith(s + "/")), None)
    snap, rev = (path[len(site) + 1:].split("/") + [""])[:2] if site else ("", "")
    return os.path.realpath(f"{site}/{snap}/{rev}") if _FILE.fullmatch(f"{snap}_{rev}.snap") else ""


def seller(path: str) -> Seller | None:
    """Quién publicó el snap de ese fichero: uno de su carpeta de /snap, o el de una unidad suya."""
    if m := UNIT.fullmatch(path):
        snap = m.group(1) + (m.group(2) or "")
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read(ASSERTION_MAX)
        except OSError:
            return None
        got = re.search(rf"^WorkingDirectory=/var/snap/{re.escape(snap)}/([1-9][0-9]*)$", text, re.M)
        rev = got and got.group(1)
    else:
        site = next((s for s in SITES if path.startswith(s + "/")), None)
        snap, rev = (path[len(site) + 1:].split("/") + [""])[:2] if site else ("", "")
    m = _FILE.fullmatch(f"{snap}_{rev}.snap")
    if not m:
        return None
    try:
        size = os.stat(f"{SNAPS}/{snap}_{rev}.snap").st_size
    except OSError:
        size = None
    return published(m.group(2), int(m.group(3)), size)


# ── su unidad ─────────────────────────────────────────────────────────────────────────────────────────────────────────
UNIT = re.compile(r"/etc/systemd/system/snap\.([a-z0-9-]+)(_[a-z0-9]{1,10})?\.([A-Za-z0-9-]+)(?:\.([A-Za-z0-9-]+))?\.(service|socket)")
_RUN = {"ExecStart": "", "ExecStop": "stop", "ExecReload": "reload", "ExecStopPost": "post-stop"}
_FIXED = {("Service", "EnvironmentFile"): r"-/etc/environment", ("Service", "RemainAfterExit"): r"yes|no|true|false",
          ("Service", "Type"): r"simple|exec|forking|oneshot|notify|notify-reload|dbus|idle", ("Service", "BusName"): r"[\w.-]+",
          ("Service", "Slice"): r"snap\.[\w.\\-]+\.slice", ("Service", "Delegate"): r"yes|no|true|false",
          ("Socket", "SocketMode"): r"[0-7]{3,4}", ("Socket", "FileDescriptorName"): r"[\w.-]+"}


def unit(path: str, text: str) -> Seller | bool:
    """Si esa unidad no dice más que «ejecuta este servicio de este snap» y es una revisión firmada, de quién. False: no."""
    from arx.modules import unitcheck
    m = UNIT.fullmatch(path)
    if not m or os.path.realpath(path) != path:
        return False
    name, instance, app, sock, kind = m.groups()
    snap, run, rev = name + (instance or ""), "", None
    if bool(sock) != (kind == "socket"):
        return False
    named = f"{re.escape(snap)}\\.{re.escape(app)}" + (f"|{re.escape(snap)}" if app == name else "")
    seen = set()
    for section, key, value in unitcheck.directives(text):
        if not unitcheck.decides_code(section, key, value):
            continue
        fits = False
        if section == "Service" and key in _RUN and key not in seen:
            run = f"--command={_RUN[key]} " if _RUN[key] else ""
            fits = re.fullmatch(f"/usr/bin/snap run {run}(?:{named})", value) is not None
        elif (section, key) == ("Service", "WorkingDirectory") and rev is None:
            got = re.fullmatch(rf"/var/snap/{re.escape(snap)}/([1-9][0-9]*)", value)
            rev, fits = got and int(got.group(1)), got is not None
        elif (section, key) == ("Socket", "Service"):
            fits = value == f"snap.{snap}.{app}.service"
        elif section == "Socket" and key.startswith("Listen"):
            fits = key in ("ListenStream", "ListenDatagram", "ListenSequentialPacket")
        elif want := _FIXED.get((section, key)):
            fits = re.fullmatch(want, value) is not None
        if not fits:
            return False
        seen.add(key)
    if kind == "socket":                    # lo que arranca es su servicio, que se mira aparte
        return "Service" in seen
    if rev is None or "ExecStart" not in seen:
        return False
    try:
        size = os.stat(f"{SNAPS}/{snap}_{rev}.snap").st_size
    except OSError:
        return False
    return published(name, rev, size) or False


# ── lo que se ejecuta de él ───────────────────────────────────────────────────────────────────────────────────────────
class Loop:
    """Un disco loop con un fichero detrás. `ino`: el de su carpeta de sysfs, que se hace otra vez cada vez que se le pone un
    fichero; `seq`: su número de disco. `before` y `since` (ns, monotónico): aún no estaba, y ya estaba."""
    __slots__ = ("ino", "seq", "path", "minor", "clean", "before", "since", "ver")

    def __init__(self, ino: int, seq: int, path: str, minor: int, before: int, since: int):
        self.ino, self.seq, self.path, self.minor = ino, seq, path, minor
        self.clean, self.before, self.since, self.ver = False, before, since, 0


Held = namedtuple("Held", "key ver flags")            # un .snap apuntado en `progs`


class Snaps:
    """Los .snap apuntados y los loops que los enseñan. Lo usan los dos hilos del gate, uno cada vez."""

    def __init__(self, homes):
        self.homes = homes
        self.lock = threading.RLock()
        self.held: dict[str, Held] = {}               # ruta del .snap → cómo está apuntado
        self.loops: dict[str, Loop] = {}
        self.there: set[str] = set()                  # los discos que había
        self.top = self.at = 0                        # el número de disco más alto, y cuándo se miró
        self.sums: dict[tuple, list] = {}             # (clave, versión) → [suma a medias, por dónde va, suma]
        self.proved: dict[bytes, str] = {}            # los comprobados, hasta que se marque a quien usa lo que se escribió
        self.began = False

    # ── los discos ──
    @staticmethod
    def _disk(name: str) -> tuple[int | None, int]:
        """(la carpeta de su fichero, o None; su número). Con un núcleo que no los numera, OSError."""
        with open(f"{SYS}/block/{name}/diskseq", encoding="ascii", newline="\n") as f:
            seq = int(f.read())
        try:
            return os.stat(f"{SYS}/block/{name}/loop").st_ino, seq
        except FileNotFoundError:
            return None, seq

    def _scan(self) -> dict[str, tuple[int | None, int]] | None:
        """Todos los discos en un mismo instante: dos lecturas iguales seguidas. None: no paran quietos."""
        last = None
        for _ in range(SCANS):
            now = {}
            try:
                names = os.listdir(f"{SYS}/block")
            except OSError:
                return None
            for name in names:
                try:
                    now[name] = self._disk(name)
                except (OSError, ValueError):
                    continue
            if now == last:
                return now
            last = now
        return None

    @staticmethod
    def _attr(name: str, what: str) -> str:
        with open(f"{SYS}/block/{name}/{what}", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return f.read().removesuffix("\n")

    def _look(self) -> None:
        """Qué loops hay. Uno nuevo vale si se ha visto todo lo que les ha pasado a los discos desde la última vez."""
        at = time.monotonic_ns()
        now = self._scan()
        if now is None:
            return
        done = time.monotonic_ns()
        top = max([self.top, *(seq for _ino, seq in now.values())])
        unseen = top - self.top - len({seq for _ino, seq in now.values() if seq > self.top})
        # lo que se sabe que pasó sin verse: un disco nuevo estrena número antes de tener fichero, y soltar el anterior gasta otro
        if self.there:
            unseen -= sum(ino is not None and (name not in self.there or name in self.loops and self.loops[name].ino != ino)
                          for name, (ino, _seq) in now.items())
        kept = {}
        for name, (ino, seq) in now.items():
            if ino is None:
                continue
            old = self.loops.get(name)
            if old is not None and old.ino == ino:
                old.clean = old.clean and old.seq == seq
                kept[name] = old
                continue
            try:
                path, minor = self._attr(name, "loop/backing_file"), int(self._attr(name, "dev").partition(":")[2])
            except (OSError, ValueError):
                continue
            kept[name] = one = Loop(ino, seq, path, minor, self.at, done)
            held = self.held.get(path)
            if held is not None and unseen <= 0 and held.ver <= self.at and self._still(held):
                one.clean, one.ver = True, held.ver
                self.homes.hold(held.key, held.ver, held.flags, path, seq)
        self.loops, self.there = kept, set(now)
        if (top, at) != (self.top, self.at):
            self.top, self.at = top, at
            self._save()

    def _save(self) -> None:
        from arx.modules import unitchain
        last = max([0, *(x.ino for x in self.loops.values())])
        self.homes.hold(MARK, self.at, unitchain.P_SEAL, str(last), self.top, new=True)

    def _still(self, held: Held) -> bool:
        have = self.homes.prog(held.key)
        return have is not None and have[1] == held.ver

    @staticmethod
    def _same(path: str, held: Held) -> bool:
        """¿Sigue siendo el mismo fichero? (snapd pone otro con el mismo nombre al reinstalar una revisión)."""
        try:
            return os.lstat(path).st_ino == struct.unpack_from("<Q", held.key)[0]
        except OSError:
            return False

    # ── los ficheros ──
    def _hold(self) -> bool:
        """Apunta los .snap que falten: desde ahí el núcleo dice si alguien los abre para escribir. ¿Alguno nuevo?"""
        from arx.modules import bpflsm, fusefence, unitchain, unitprogs
        try:
            here = {f"{SNAPS}/{n}" for n in os.listdir(SNAPS) if _FILE.fullmatch(n)}
        except OSError:
            here = set()
        for path in [p for p, h in self.held.items() if p not in here or not self._still(h) or not self._same(p, h)]:
            self._drop(self.held.pop(path))
        new = False
        for path in sorted(here - self.held.keys()):
            fd = fusefence.safe_open(path)
            if fd is None:
                continue
            try:
                st = os.fstat(fd)
                gen = bpflsm.file_generation_or_none(fd)
                if not stat.S_ISREG(st.st_mode) or gen is None:
                    continue
                held = Held(bpflsm.file_key(bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino, gen), time.monotonic_ns(),
                            unitchain.P_SEAL)
                self.homes.hold(held.key, held.ver, held.flags, path, 0, new=True)
                if unitprogs._written(fd):            # alguien lo tenía ya abierto
                    self.homes.distrust(held.key)
                    continue
                self.held[path], new = held, True
            finally:
                os.close(fd)
        return new

    def _drop(self, held: Held) -> None:
        self.sums.pop((held.key, held.ver), None)
        if self._still(held):
            self.homes.distrust(held.key)

    def _begin(self) -> None:
        """Lo que dejó el gate anterior. Si no hubo otro en este arranque, vale lo que ya estaba montado."""
        from arx.modules import unitchain
        have, mark, seqs = self.homes.progs(), None, {}
        for key, raw in have.items():
            flags, _ns, seq, ver = struct.unpack_from("<IIQQ", raw)
            path = os.fsdecode(raw[unitchain.P_NAME:].split(b"\0", 1)[0])
            if key == MARK:
                mark = (int(path or 0), seq, ver)
            elif flags & unitchain.P_SEAL:
                self.held[path] = Held(key, ver, flags)
                if flags & unitchain.P_OK:
                    self.proved[key] = path
                seqs[seq] = path
        if mark is None:
            self._hold()
            self._look()
            if not self.at:
                return
            for one in self.loops.values():
                if (held := self.held.get(one.path)) is not None:
                    one.clean, one.ver, one.before, one.since = True, held.ver, 0, 0
                    self.homes.hold(held.key, held.ver, held.flags, one.path, one.seq)
        else:
            last, self.top, self.at = mark
            self._look()
            if self.at == mark[2]:
                return
            for one in self.loops.values():
                if seqs.get(one.seq) == one.path and self._still(self.held[one.path]):
                    one.clean, one.ver, one.before, one.since = True, self.held[one.path].ver, 0, 0
                elif one.ino <= last:                 # ya estaba, con otra cosa
                    one.clean = False
        self.began = True

    def observe(self) -> None:
        """Lo que ha cambiado: al cambiar los montajes, al llegar un .snap y cada minuto (también sin snapd: puede instalarse
        luego, y hay que saber qué discos había antes)."""
        with self.lock:
            if not getattr(self.homes, "chain", False):
                return
            if not self.began:
                self._begin()
            if not self.began:
                return
            self._look()
            if self._hold():                          # un loop hecho desde aquí es posterior a lo apuntado
                self._look()

    # ── un programa ──
    def program(self, fd: int, real: str, at: int, pid: int | None) -> str | bool | None:
        """Lo que hay abierto en `fd`, que se ejecutó en el instante `at`: su ruta en /snap si es de un snap firmado. None: aún no se
        sabe. False: no lo es."""
        st = os.fstat(fd)
        if os.major(st.st_dev) != LOOP_MAJOR or not getattr(self.homes, "chain", False):
            return False
        with self.lock:
            try:
                name = os.path.basename(os.readlink(f"{SYS}/dev/block/{LOOP_MAJOR}:{os.minor(st.st_dev)}"))
                if not re.fullmatch(r"loop[0-9]+", name):
                    return False
                now = self._disk(name)
                one = self.loops.get(name)
                if one is None or (one.ino, one.seq) != now or one.clean and self.held.get(one.path) is None:
                    self.observe()
                    one = self.loops.get(name)
                if one is None or one.clean and (one.ino, one.seq) != now:       # está cambiando
                    return None
                held = self.held.get(one.path) if one is not None else None
                if held is None or not one.clean or one.ver != held.ver or not self._still(held) or \
                        self._attr(name, "loop/backing_file") != one.path or not self._backs(name, st.st_dev, held):
                    return False
                snap, _name, rev = _FILE.fullmatch(os.path.basename(one.path)).groups()
                site = self._site(fd, st, real, snap, rev, pid)
                if site is None or not self._after(one, st, at, snap, rev, pid):
                    return False
                if (ok := self._sealed(one, held)) is not True:
                    return ok
                return site if self._disk(name) == (one.ino, one.seq) else None
            except (OSError, ValueError):
                return False

    @staticmethod
    def _behind(name: str, dev: int) -> tuple[int, int] | None:
        """(dispositivo, inodo) del fichero que lee ese loop, según el propio loop."""
        import fcntl
        disk = os.open(f"/dev/{name}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            if os.fstat(disk).st_rdev != dev:
                return None
            return struct.unpack_from("<QQ", fcntl.ioctl(disk, LOOP_GET_STATUS64, bytes(232)))
        finally:
            os.close(disk)

    def _backs(self, name: str, dev: int, held: Held) -> bool:
        """¿Es ese .snap, entero y de solo lectura, lo que hay detrás del loop?"""
        from arx.modules import bpflsm, fusefence
        if self._attr(name, "ro") != "1" or self._attr(name, "loop/offset") != "0" or self._attr(name, "loop/sizelimit") != "0":
            return False
        back = self._behind(name, dev)
        fd = fusefence.safe_open(self.loops[name].path)
        if fd is None:
            return False
        try:
            st = os.fstat(fd)
            return back == (st.st_dev, st.st_ino) and \
                held.key == bpflsm.file_key(bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino, bpflsm.file_generation_or_none(fd) or 0)
        finally:
            os.close(fd)

    @staticmethod
    def _site(fd: int, st, real: str, snap: str, rev: str, pid: int | None) -> str | None:
        """Dónde está ese fichero en /snap. Un snap ve su base en la raíz y puede ver otro snap dentro de su carpeta."""
        from arx.modules import fusefence
        for base in (f"{d}/{snap}/{rev}" for d in SITES):
            try:
                if not os.path.ismount(base) or os.stat(base).st_dev != st.st_dev:
                    continue
            except OSError:
                continue
            names = [real] if real.startswith(base + "/") else [base + real]
            m = fusefence.mount_of_fd(fd, pid)
            if m and (real + "/").startswith(m["point"].rstrip("/") + "/"):
                names.append(os.path.normpath(base + m["root"].rstrip("/") + real[len(m["point"].rstrip("/")):]))
            for one in names:
                try:
                    got = os.lstat(one)
                except OSError:
                    continue
                if (got.st_dev, got.st_ino) == (st.st_dev, st.st_ino) and os.path.realpath(one) == one:
                    return one
        return None

    @staticmethod
    def _after(one: Loop, st, at: int, snap: str, rev: str, pid: int | None) -> bool:
        """¿Se ejecutó cuando ese loop ya estaba? Quien sigue ejecutando algo de él no lo ha dejado soltar."""
        from arx import sdbus
        from arx.modules import fusefence
        if at + 1000 >= one.since:
            return True
        if at < one.before:
            return False
        if pid:
            try:
                got = fusefence.proc_stat(f"/proc/{pid}/exe")
                if (got.st_dev, got.st_ino) == (st.st_dev, st.st_ino):
                    return True
            except OSError:
                pass
        for base in SITES:
            unit = "-".join((*base[1:].split("/"), snap.replace("-", "\\x2d"), rev)) + ".mount"
            when = (sdbus.show(unit, ("ActiveEnterTimestampMonotonic",)) or {}).get("ActiveEnterTimestampMonotonic")
            if str(when or 0).isdecimal() and 0 < int(when or 0) * 1000 <= at:
                return True
        return False

    def _sealed(self, one: Loop, held: Held) -> bool | None:
        """¿Son su suma, su nombre, su revisión y su tamaño los que firma la tienda? La suma, a trozos y una vez."""
        from arx.modules import fusefence, unitchain
        if held.flags & unitchain.P_OK:
            return True
        fd = fusefence.safe_open(one.path)
        if fd is None:
            return False
        try:
            got = self.sums.setdefault((held.key, held.ver), [hashlib.sha3_384(), 0, None])
            end = time.monotonic() + SLICE_S
            while got[2] is None:
                if chunk := os.pread(fd, CHUNK, got[1]):
                    got[0].update(chunk)
                    got[1] += len(chunk)
                    if time.monotonic() >= end:
                        return None
                else:
                    got[2] = base64.urlsafe_b64encode(got[0].digest()).decode().rstrip("=")
        finally:
            os.close(fd)
        _snap, name, rev = _FILE.fullmatch(os.path.basename(one.path)).groups()
        if revision(got[2]) != (name, int(rev), got[1]):
            return False
        sure = held._replace(flags=unitchain.P_SEAL | unitchain.P_OK | unitchain.P_ARGS)
        if not self.homes.hold(sure.key, sure.ver, sure.flags, one.path, one.seq):
            return False                              # se escribió en él mientras tanto
        self.held[one.path], self.proved[sure.key] = sure, one.path
        self.sums.pop((held.key, held.ver), None)
        return True

    def mounted(self, minor: int) -> str:
        """La carpeta de /snap de la revisión firmada que enseñaba ese loop, según el nombre del fichero que se le puso. Solo para
        decirlo: que siga siendo eso lo dice program()."""
        name = os.path.basename(os.path.realpath(f"{SYS}/dev/block/{LOOP_MAJOR}:{minor}"))
        back = self._attr(name, "loop/backing_file").removesuffix(" (deleted)")
        m = _FILE.fullmatch(os.path.basename(back)) if os.path.dirname(back) == SNAPS else None
        return f"{SITES[0]}/{m.group(1)}/{m.group(3)}" if m and published(m.group(2), int(m.group(3)), None) else ""

    def places(self, minor: int, path: str) -> list[str]:
        """Dónde puede estar en /snap lo que se usó con ese nombre y es de ese disco: el nombre es el de dentro del snap."""
        with self.lock:
            one = next((x for x in self.loops.values() if x.minor == minor), None)
            m = one and _FILE.fullmatch(os.path.basename(one.path))
        return [f"{d}/{m.group(1)}/{m.group(3)}{path}" for d in SITES] if m and path.startswith("/") else []

    # ── a quién le toca lo que se escribe ──
    def disks(self, key: bytes) -> list[int]:
        """Los discos que enseñan ese .snap, si se comprobó. El que se montó con otro fichero puesto después en su sitio, no."""
        with self.lock:
            path = self.proved.get(key)
            now = self.held.get(path) if path else None
            other = now is not None and now.key != key and self._still(now)
            return [x.minor for x in self.loops.values() if x.path == path and not (other and x.clean and x.ver == now.ver)] \
                if path else []

    def fallen(self) -> set[bytes]:
        """Los comprobados que el núcleo ya no tiene por buenos."""
        from arx.modules import unitchain
        with self.lock:
            return {k for k in self.proved if not (self.homes.prog(k) or (0, 0))[0] & unitchain.P_OK}

    def forget(self, key: bytes) -> None:
        with self.lock:
            self.proved.pop(key, None)

    def _good(self, one: Loop, end: float) -> bool:
        """¿Enseña ese disco, desde que se montó, un .snap de los que firma la tienda? Lo que no se sepa a tiempo, no."""
        from arx.modules import unitchain
        held = self.held.get(one.path)
        if held is not None and held.flags & unitchain.P_OK and self._still(held):
            return True
        if held is None or not one.clean or one.ver != held.ver or not self._still(held):
            return False
        while (ok := self._sealed(one, held)) is None and time.monotonic() < end:
            pass
        return ok is True and self._still(held)

    def since(self, when: int) -> list[int]:
        """Los discos de los .snap que cambiaron después de esa hora (ns) y no siguen comprobados. El que llegó entonces y aún no se
        había sumado se suma aquí."""
        out = []
        with self.lock:
            end = time.monotonic() + SINCE_S
            for one in self.loops.values():
                if one.path.startswith(SNAPS + "/"):
                    try:
                        if os.stat(one.path).st_ctime_ns > when and not self._good(one, end):
                            out.append(one.minor)
                    except OSError:                   # ya no está: puede haber cambiado
                        out.append(one.minor)
        return out
