"""Arx · rpmdb: lo que sabe la base de rpm, leído directamente (W9, 0.1.0)

En EL9/EL10, Fedora y Amazon Linux 2023 la base de rpm es un SQLite (`rpmdb.sqlite`): una tabla `Packages` con la
cabecera de cada paquete instalado y tablas índice (`Basenames`, `Name`…). Leerla con `sqlite3` (stdlib) en solo
lectura es más rápido y más robusto que lanzar `rpm` por cada pregunta: ni un proceso por consulta, ni un scope de
systemd, y SQLite en modo WAL nunca bloquea a rpm mientras escribe.

La cabecera de un paquete (formato de rpm, big-endian): número de entradas, tamaño de los datos, las entradas
(etiqueta, tipo, desplazamiento, cuenta) y el bloque de datos. De ahí salen el nombre y la versión, los ficheros
(BASENAMES + DIRNAMES + DIRINDEXES), su modo, tamaño, banderas (%config, %ghost) y digest (con su algoritmo), los
scriptlets y la firma de la cabecera (de la que sale el id de la llave con que firmó el distribuidor).

Sin `rpmdb.sqlite` (EL8: Berkeley DB; SUSE: ndb) no se adivina nada: quien pregunta recibe None y usa el binario
`rpm`. Un error de lectura no se convierte nunca en «sin paquetes»: sube como `NoAnswer`.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import sqlite3
import stat
import struct
import threading
from collections import OrderedDict
from typing import NamedTuple

from arx.modules import statsig

DB_DIRS = ("/var/lib/rpm", "/usr/lib/sysimage/rpm")
DB_NAME = "rpmdb.sqlite"

# etiquetas de la cabecera (rpmtag.h)
TAG = {"NAME": 1000, "VERSION": 1001, "RELEASE": 1002, "EPOCH": 1003, "INSTALLTIME": 1008, "ARCH": 1022,
       "PREIN": 1023, "POSTIN": 1024, "PREUN": 1025, "POSTUN": 1026, "FILESIZES": 1028, "FILEMODES": 1030,
       "FILEDIGESTS": 1035, "FILELINKTOS": 1036, "FILEFLAGS": 1037, "SOURCERPM": 1044, "PREINPROG": 1085,
       "POSTINPROG": 1086, "PREUNPROG": 1087, "POSTUNPROG": 1088, "DIRINDEXES": 1116, "BASENAMES": 1117,
       "DIRNAMES": 1118, "FILEDIGESTALGO": 5011, "RSAHEADER": 268, "DSAHEADER": 267, "SHA256HEADER": 273,
       "OPENPGP": 278,
       "PRETRANS": 1151, "POSTTRANS": 1152, "VENDOR": 1011, "PACKAGER": 1015, "FILESTATES": 1029,
       "FILEVERIFYFLAGS": 1045, "LONGFILESIZES": 5008, "PROVIDENAME": 1047, "PROVIDEVERSION": 1113}
# FILEVERIFYFLAGS (rpmvf.h): lo que `rpm -V` comprueba de cada fichero; `%verify(not md5 size mtime)` los quita
VERIFY_DIGEST, VERIFY_SIZE, VERIFY_LINKTO = 1 << 0, 1 << 1, 1 << 2
# lo que rpm ejecuta de un paquete instalado (rpmtag.h): los guiones de instalar, quitar y transacción, el de comprobar,
# sus intérpretes y opciones, y los disparadores (por paquete, por fichero y por transacción) con sus condiciones
SCRIPT_TAGS = frozenset((
    1023, 1024, 1025, 1026, 1079, 1085, 1086, 1087, 1088, 1091,          # PREIN…POSTUN, VERIFYSCRIPT y sus *PROG
    1065, 1066, 1067, 1068, 1069, 1092,                                  # TRIGGERSCRIPTS, NAME, VERSION, FLAGS, INDEX, PROG
    1151, 1152, 1153, 1154,                                              # PRETRANS, POSTTRANS y sus *PROG
    5103, 5104, 5105, 5106, 5107, 5108,                                  # PREUNTRANS, POSTUNTRANS, *PROG y *FLAGS
    5020, 5021, 5022, 5023, 5024, 5025, 5026, 5027,                      # *FLAGS de cada guion, TRIGGERSCRIPTFLAGS
    *range(5066, 5090)))                                                 # FILETRIGGER* y TRANSFILETRIGGER*
NULL, CHAR, INT8, INT16, INT32, INT64, STRING, BIN, STRING_ARRAY, I18NSTRING = range(10)
FILE_CONFIG, FILE_DOC, FILE_GHOST = 1, 2, 64
DIGEST_ALGOS = {1: "md5", 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}
HEADER_MAX = 64 * 1024 * 1024
HEADER_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
CACHE_MAX = 4096


class NoAnswer(Exception):
    """La base existe pero no se pudo leer: nunca se toma por «ningún paquete»."""


class HeaderError(ValueError):
    pass


class FileEntry(NamedTuple):
    path: str
    mode: int
    size: int
    flags: int
    digest: str
    link: str
    state: int = 0     # FILESTATES: 0 normal, 1 sustituido, 2 no instalado (--nodocs, otro idioma), 3 compartido, 4 color
    vflags: int = -1   # FILEVERIFYFLAGS; -1: todo (el valor por defecto de rpm)


# ── la cabecera ──────────────────────────────────────────────────────────────
class Header:
    """Una cabecera de rpm, leída bajo demanda (solo las etiquetas que se piden)."""

    __slots__ = ("_blob", "_index", "_data")

    def __init__(self, blob: bytes):
        if len(blob) > HEADER_MAX:
            raise HeaderError("header too large")
        if blob[:3] == b"\x8e\xad\xe8":  # con su cabecera de 8 bytes (fichero .rpm), no como en la base
            blob = blob[8:]
        if len(blob) < 8:
            raise HeaderError("short header")
        il, dl = struct.unpack_from(">ii", blob, 0)
        if il < 0 or dl < 0 or il > 65536 or 8 + il * 16 + dl > len(blob):
            raise HeaderError("bad header sizes")
        self._blob = blob
        self._data = 8 + il * 16
        self._index = {}
        for i in range(il):
            tag, typ, off, count = struct.unpack_from(">iiii", blob, 8 + i * 16)
            if 0 <= off <= dl and count >= 0:
                self._index.setdefault(tag, (typ, off, count))

    def _raw(self, tag: int):
        hit = self._index.get(tag)
        if hit is None:
            return None
        typ, off, count = hit
        base = self._data + off
        end = len(self._blob)
        if typ in (STRING, I18NSTRING, STRING_ARRAY):
            n = 1 if typ == STRING else count
            out, pos = [], base
            for _ in range(n):
                nul = self._blob.find(b"\0", pos, end)
                if nul < 0:
                    raise HeaderError("unterminated string")
                out.append(self._blob[pos:nul].decode("utf-8", "surrogateescape"))
                pos = nul + 1
            return out[0] if typ == STRING else (out[0] if typ == I18NSTRING and out else out)
        size = {CHAR: 1, INT8: 1, INT16: 2, INT32: 4, INT64: 8}.get(typ)
        if size:
            if base + size * count > end:
                raise HeaderError("integer array out of bounds")
            fmt = {1: "B", 2: "H", 4: "I", 8: "Q"}[size]
            return list(struct.unpack_from(f">{count}{fmt}", self._blob, base))
        if typ == BIN:
            if base + count > end:
                raise HeaderError("binary out of bounds")
            return self._blob[base:base + count]
        return None

    def str(self, name: str) -> str | None:
        v = self._raw(TAG[name])
        if isinstance(v, list):
            return v[0] if v else None
        return v if isinstance(v, str) else None

    def int(self, name: str) -> int | None:
        v = self._raw(TAG[name])
        return v[0] if isinstance(v, list) and v and isinstance(v[0], int) else None

    def ints(self, name: str) -> list[int]:
        v = self._raw(TAG[name])
        return v if isinstance(v, list) and all(isinstance(x, int) for x in v) else []

    def strs(self, name: str) -> list[str]:
        v = self._raw(TAG[name])
        if isinstance(v, str):
            return [v]
        return v if isinstance(v, list) and all(isinstance(x, str) for x in v) else []

    def bin(self, name: str) -> bytes | None:
        v = self._raw(TAG[name])
        return v if isinstance(v, (bytes, bytearray)) else None

    # lo que importa a Arx
    @property
    def name(self) -> str:
        return self.str("NAME") or ""

    def evr(self) -> str:
        epoch = self.int("EPOCH")
        return (f"{epoch}:" if epoch else "") + f"{self.str('VERSION') or ''}-{self.str('RELEASE') or ''}"

    def files(self) -> list[FileEntry]:
        names, dirs, idx = self.strs("BASENAMES"), self.strs("DIRNAMES"), self.ints("DIRINDEXES")
        if not names:
            return []
        n = len(names)
        modes = self.ints("FILEMODES") or [0] * n
        sizes = self.ints("FILESIZES") or self.ints("LONGFILESIZES") or [0] * n  # ≥ 4 GiB: solo LONGFILESIZES
        flags = self.ints("FILEFLAGS") or [0] * n
        digests = self.strs("FILEDIGESTS") or [""] * n
        links = self.strs("FILELINKTOS") or [""] * n
        states = self.ints("FILESTATES") or [0] * n
        vflags = self.ints("FILEVERIFYFLAGS") or [-1] * n
        if not (len(idx) == len(modes) == len(sizes) == len(flags) == len(digests) == len(links) == n):
            raise HeaderError("file arrays of different lengths")
        if len(states) != n:
            states = [0] * n
        if len(vflags) != n:
            vflags = [-1] * n
        out = []
        for i in range(n):
            if not 0 <= idx[i] < len(dirs):
                raise HeaderError("dir index out of range")
            out.append(FileEntry(dirs[idx[i]] + names[i], modes[i], sizes[i], flags[i], digests[i], links[i],
                                 states[i], vflags[i]))
        return out

    def digest_algo(self) -> str:
        return DIGEST_ALGOS.get(self.int("FILEDIGESTALGO") or 1, "md5")

    def header_signatures(self) -> list[bytes]:
        """Las firmas de la cabecera (paquetes OpenPGP en binario). Revisión de L3 (punto 7 b): rpm 6 lleva varias en
        RPMTAG_OPENPGP (278, un array de cadenas en base64; v4 o v6 de la RFC 9580) y, si está, las de siempre
        (RSAHEADER, DSAHEADER) son copias de compatibilidad."""
        out = []
        for s in self.strs("OPENPGP"):
            s = s.strip()
            try:
                if s.startswith("-----"):
                    from arx import openpgp
                    out.append(openpgp.dearmor(s, "SIGNATURE"))
                else:
                    out.append(base64.b64decode(s, validate=True))
            except (ValueError, TypeError):
                continue
        if out:
            return out[:16]
        return [bytes(b) for b in (self.bin("RSAHEADER"), self.bin("DSAHEADER")) if b]

    def signer(self) -> str | None:
        """El id de la llave (16 hex) que firmó la cabecera, o None si no está firmada."""
        from arx import openpgp
        for sig in self.header_signatures():
            try:
                for t, body in openpgp.packets(sig):
                    if t == 2:
                        ps = openpgp.parse_signature(body)
                        if ps.issuer_id:
                            return ps.issuer_id.lower()
            except openpgp.Error:
                kid = pgp_issuer(sig)
                if kid:
                    return kid
        return None

    def signed_region(self) -> bytes | None:
        """Los bytes que firma la distribución (0.1.2 · lim-confianza, L3-1): la región inmutable de la cabecera tal
        como la reconstruye rpm (lib/package.c, updateHdrDigests): la marca de cabecera, (ril, rdl) y las ril
        entradas y rdl bytes de datos de la región (etiqueta 63; su remolque, con desplazamiento negativo, dice su
        tamaño). La base de rpm conserva la región intacta para poder volver a comprobar la firma (hregions); lo que
        rpm añade al instalar (INSTALLTIME, FILESTATES…) va fuera. None si no hay región o no cuadra."""
        blob = self._blob
        il, dl = struct.unpack_from(">ii", blob, 0)
        if il < 1:
            return None
        tag, typ, off, count = struct.unpack_from(">iiii", blob, 8)
        if tag != 63 or typ != BIN or count != 16 or off < 0 or off + 16 > dl:
            return None
        ttag, ttyp, toff, tcount = struct.unpack_from(">iiii", blob, self._data + off)
        if ttag != 63 or ttyp != BIN or tcount != 16 or toff >= 0 or (-toff) % 16:
            return None
        ril, rdl = -toff // 16, off + 16
        if not 1 <= ril <= il:
            return None
        return HEADER_MAGIC + struct.pack(">ii", ril, rdl) + blob[8:8 + ril * 16] + blob[self._data:self._data + rdl]

    def scripts_digest(self) -> tuple[str, bool]:
        """(resumen de todo lo que rpm ejecuta de esta cabecera, ¿hay alguna de esas etiquetas fuera de la parte
        firmada?). Se cuentan todas las entradas del índice, también las repetidas: rpm y Arx no tienen por qué quedarse
        con la misma."""
        import hashlib
        blob = self._blob
        il, dl = struct.unpack_from(">ii", blob, 0)
        region = self.signed_region()
        ril = struct.unpack_from(">i", region, 8)[0] if region else 0
        h, outside, rows = hashlib.sha256(), False, []
        for i in range(il):
            tag, typ, off, count = struct.unpack_from(">iiii", blob, 8 + i * 16)
            if tag in SCRIPT_TAGS:
                rows.append((tag, typ, off, count))
                outside = outside or (region is not None and i >= ril)
        for tag, typ, off, count in sorted(rows):
            h.update(struct.pack(">iii", tag, typ, count))
            h.update(self._bytes(typ, off, count))
        return h.hexdigest()[:24], outside

    def _bytes(self, typ: int, off: int, count: int) -> bytes:
        """Los bytes de una entrada, tal como están en la cabecera."""
        base, end = self._data + off, len(self._blob)
        if off < 0 or count < 0 or base > end:
            raise HeaderError("entry out of bounds")
        if typ in (STRING, I18NSTRING, STRING_ARRAY):
            pos = base
            for _ in range(1 if typ == STRING else count):
                nul = self._blob.find(b"\0", pos, end)
                if nul < 0:
                    raise HeaderError("unterminated string")
                pos = nul + 1
            return self._blob[base:pos]
        size = {CHAR: 1, INT8: 1, INT16: 2, INT32: 4, INT64: 8, BIN: 1}.get(typ, 0) * count
        if base + size > end:
            raise HeaderError("entry out of bounds")
        return self._blob[base:base + size]

    def scripts(self) -> dict[str, str]:
        out = {}
        for phase in ("PRETRANS", "PREIN", "POSTIN", "PREUN", "POSTUN", "POSTTRANS"):
            text = self.str(phase)
            if text:
                out[phase.lower()] = text
        return out


# ── la firma (OpenPGP) ───────────────────────────────────────────────────────
def pgp_issuer(sig: bytes) -> str | None:
    """El emisor de una firma OpenPGP (v3 o v4): su id de llave en hex, o None. Solo se lee; verificar la firma es
    cosa de rpm al instalar (lo que se comprueba aquí es QUIÉN firmó lo que quedó instalado)."""
    try:
        tag_byte = sig[0]
        if not tag_byte & 0x80:
            return None
        if tag_byte & 0x40:  # formato nuevo
            l0 = sig[1]
            if l0 < 192:
                body, start = l0, 2
            elif l0 < 224:
                body, start = ((l0 - 192) << 8) + sig[2] + 192, 3
            else:
                body, start = struct.unpack_from(">I", sig, 2)[0], 6
        else:
            ltype = tag_byte & 3
            hdr = {0: 1, 1: 2, 2: 4}.get(ltype)
            if hdr is None:
                return None
            body = int.from_bytes(sig[1:1 + hdr], "big")
            start = 1 + hdr
        p = sig[start:start + body]
        version = p[0]
        if version == 3:
            return p[7:15].hex()
        if version in (4, 5, 6):
            pos = 4
            for _area in range(2):  # subpaquetes con hash y sin hash
                n = struct.unpack_from(">H", p, pos)[0]
                pos += 2
                end = pos + n
                while pos < end:
                    l0 = p[pos]
                    if l0 < 192:
                        sl, pos = l0, pos + 1
                    elif l0 < 255:
                        sl, pos = ((l0 - 192) << 8) + p[pos + 1] + 192, pos + 2
                    else:
                        sl, pos = struct.unpack_from(">I", p, pos + 1)[0], pos + 5
                    st = p[pos] & 0x7F
                    data = p[pos + 1:pos + sl]
                    if st == 16 and len(data) == 8:          # issuer key id
                        return data.hex()
                    if st == 33 and len(data) >= 21:         # issuer fingerprint (v4: 20 bytes)
                        return data[-8:].hex()
                    pos += sl
                pos = end
        return None
    except (IndexError, struct.error):
        return None


# ── la base ──────────────────────────────────────────────────────────────────
def db_path() -> str | None:
    for d in DB_DIRS:
        p = os.path.join(d, DB_NAME)
        if os.path.isfile(p):
            return os.path.realpath(p)
    return None


def generation(path: str | None = None) -> str | None:
    """Identidad de la base: la del fichero y la de su diario WAL (rpm escribe primero en el WAL), por inodo, tamaño y
    mtime. Sin ctime, a diferencia de statsig: la base es de root (quien puede devolver su mtime puede rehacerla), y su
    ctime lo mueve cualquiera que la abra: sqlite le hace un fchown al WAL al abrirla como root, así que con ctime la
    generación cambiaba en cada lectura y ninguna caché acertaba (Rocky 9: 134 systemctl por minuto). La regla «racy»
    sigue, sobre el mtime: lo recién escrito no da generación."""
    path = path or db_path()
    if not path:
        return None
    parts = []
    limit = statsig._clock() - statsig.RACY_NS
    for p in (path, path + "-wal"):
        try:
            st = os.stat(p)
        except FileNotFoundError:
            parts.append("-")
            continue
        except OSError:
            return None
        if st.st_mtime_ns >= limit:  # rpm acaba de escribir: hasta que se asiente no hay generación (nada se guarda)
            return None
        parts.append(f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}")
    return "|".join(parts)


def _connect(path: str) -> sqlite3.Connection:
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5, check_same_thread=False)
        con.execute("PRAGMA query_only = ON")
        return con
    except sqlite3.Error as e:
        raise NoAnswer(f"rpmdb: {e}") from e


class Db:
    """Una lectura de la base, con caché de cabeceras por generación."""

    def __init__(self, path: str | None = None):
        self.path = path or db_path()
        self._lock = threading.Lock()
        self._gen = None
        self._headers: OrderedDict = OrderedDict()   # hnum → Header
        self._by_name: dict[str, list[int]] | None = None
        self._con: sqlite3.Connection | None = None

    def _fresh(self) -> None:
        gen = generation(self.path)
        if gen != self._gen or gen is None:
            self._gen = gen
            self._headers.clear()
            self._by_name = None
            self._close()

    def _close(self) -> None:
        if self._con is not None:
            try:
                self._con.close()
            except sqlite3.Error:
                pass
            self._con = None

    def _header(self, con: sqlite3.Connection, hnum: int) -> Header | None:
        h = self._headers.get(hnum)
        if h is not None:
            self._headers.move_to_end(hnum)
            return h
        row = con.execute("SELECT blob FROM Packages WHERE hnum = ?", (hnum,)).fetchone()
        if not row:
            return None
        h = Header(bytes(row[0]))
        self._headers[hnum] = h
        while len(self._headers) > CACHE_MAX:
            self._headers.popitem(last=False)
        return h

    def _query(self, fn):
        if not self.path:
            raise NoAnswer("rpmdb: no database")
        with self._lock:
            self._fresh()
            # una conexión de lectura mientras la base no cambie (abrirla en cada consulta es un fchown del WAL y un
            # mapeo nuevo); se cierra al cambiar de generación o ante cualquier error
            if self._con is None:
                self._con = _connect(self.path)
            try:
                return fn(self._con)
            except sqlite3.Error as e:
                self._close()
                raise NoAnswer(f"rpmdb: {e}") from e
            except HeaderError as e:
                raise NoAnswer(f"rpmdb header: {e}") from e

    def packages(self) -> list[tuple[str, str, str, str]]:
        """(nombre, arquitectura, epoch:versión-release, srpm) de todo lo instalado."""
        def run(con):
            out = []
            for hnum, in con.execute("SELECT hnum FROM Packages"):
                h = self._header(con, hnum)
                if h is None or not h.name or h.name == "gpg-pubkey":
                    continue
                out.append((h.name, h.str("ARCH") or "noarch", h.evr(), h.str("SOURCERPM") or ""))
            return out
        return self._query(run)

    def owners(self, paths: list[str]) -> dict[str, str | None]:
        """{ruta: paquete} por el índice de nombres de fichero (`Basenames`): sin recorrer todos los paquetes."""
        def run(con):
            out: dict[str, str | None] = {}
            for path in paths:
                base = os.path.basename(path)
                found = None
                for hnum, _idx in con.execute("SELECT hnum, idx FROM Basenames WHERE key = ?", (base,)):
                    h = self._header(con, hnum)
                    if h is None:
                        continue
                    if any(f.path == path for f in h.files() if os.path.basename(f.path) == base):
                        found = h.name
                        break
                out[path] = found
            return out
        return self._query(run)

    def headers_listing(self, path: str, limit: int = 16) -> list[Header]:
        """Las cabeceras de los paquetes instalados que listan esa ruta (por `Basenames`)."""
        def run(con):
            out, base = [], os.path.basename(path)
            for hnum, _idx in con.execute("SELECT hnum, idx FROM Basenames WHERE key = ?", (base,)).fetchall():
                h = self._header(con, hnum)
                if h is not None and any(f.path == path for f in h.files() if os.path.basename(f.path) == base):
                    out.append(h)
                    if len(out) >= limit:
                        break
            return out
        return self._query(run) or []

    def header_of(self, name: str) -> Header | None:
        found = self.headers_of(name, limit=1)
        return found[0] if found else None

    def provided_version(self, capability: str) -> str | None:
        """La versión con que un paquete instalado provee `capability` (`system-release(releasever)` → «9»)."""
        def run(con):
            try:
                rows = con.execute("SELECT hnum, idx FROM Providename WHERE key = ?", (capability,)).fetchall()
            except sqlite3.Error:
                return None
            for hnum, i in rows:
                h = self._header(con, hnum)
                if h is None:
                    continue
                vers = h.strs("PROVIDEVERSION")
                if 0 <= i < len(vers) and vers[i]:
                    return vers[i]
            return None
        return self._query(run)

    def headers_of(self, name: str, limit: int = 8) -> list[Header]:
        """Las cabeceras instaladas con ese nombre: más de una con multilib (x86_64 e i686) o un kernel por versión."""
        def run(con):
            out = []
            for (hnum,) in con.execute("SELECT hnum FROM Name WHERE key = ?", (name,)).fetchall():
                h = self._header(con, hnum)
                if h is not None:
                    out.append(h)
                    if len(out) >= limit:
                        break
            return out
        return self._query(run) or []


_db: list = [None]


def db() -> Db | None:
    """La base de este host (una por proceso), o None si no hay rpmdb.sqlite."""
    path = db_path()
    if not path:
        return None
    if _db[0] is None or _db[0].path != path:
        _db[0] = Db(path)
    return _db[0]


# ── un fichero .rpm: su cabecera principal (la que firma el distribuidor) ─────
def rpm_file_header(path, max_bytes: int = HEADER_MAX) -> Header:
    """La cabecera principal de un .rpm (su ruta, o ya abierto)."""
    return rpm_file_headers(path, max_bytes)[1]


def rpm_file_headers(path, max_bytes: int = HEADER_MAX) -> tuple[Header, Header]:
    """(la cabecera de firma, la principal) de un .rpm: tras la «lead» (96 bytes) va la cabecera de firma, rellenada a 8 bytes, y
    luego la principal. Con sus digests se compara lo instalado sin fiarse de la base local."""
    with (open(path, "rb") if isinstance(path, (str, os.PathLike)) else contextlib.nullcontext(path)) as f:
        lead = f.read(96)
        if len(lead) != 96 or lead[:4] != b"\xed\xab\xee\xdb":
            raise HeaderError("not an rpm file")
        sig = f.read(16)
        if sig[:3] != b"\x8e\xad\xe8":
            raise HeaderError("bad signature header")
        il, dl = struct.unpack(">ii", sig[8:16])
        size = il * 16 + dl
        if size < 0 or size > max_bytes:
            raise HeaderError("bad signature header size")
        signs = Header(sig[8:16] + f.read(size))
        f.seek(-(16 + size) % 8, os.SEEK_CUR)
        head = f.read(16)
        if head[:3] != b"\x8e\xad\xe8":
            raise HeaderError("bad main header")
        il, dl = struct.unpack(">ii", head[8:16])
        size = il * 16 + dl
        if size < 0 or size > max_bytes:
            raise HeaderError("bad main header size")
        body = f.read(size)
        if len(body) != size:
            raise HeaderError("short main header")
    return signs, Header(head[8:16] + body)


# ── verificar ficheros contra la cabecera (lo que hace `rpm -V`, en proceso) ─
def _digest(path: str, algo: str) -> str | None:
    try:
        h = hashlib.new(algo)
    except ValueError:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def verify(h: Header, root: str = "", alt=None) -> tuple[list[str], list[str]]:
    """(cambiados, que faltan) de un paquete, como `rpm -V` pero en proceso. No cuentan %config (los cambia su
    dueño), %ghost (los crea el programa), directorios ni dispositivos; un enlace se compara por su destino; lo que el
    paquete marca `%verify(not md5 size)` (ficheros que se rehacen al usarse) no se compara. Lo que no se puede leer o
    resumir (un algoritmo que el sistema no da, como md5 en FIPS) no se puede probar: no cuenta como cambiado.

    Revisión A3: FILESTATES va FUERA de la región firmada (lo escribe root). Solo excusa que un fichero FALTE (no
    instalado: --nodocs, netshared); uno que está se compara siempre, y si difiere solo vale si otra cabecera FIRMADA que
    lista la misma ruta (`alt(ruta)`: multilib, un fichero sustituido por otro paquete) describe lo que hay."""
    algo = h.digest_algo()
    changed, missing = [], []

    def excused(f, p) -> bool:
        if f.state == 0 or alt is None:
            return False
        try:
            others = alt(f.path) or []
        except Exception:  # noqa: BLE001 - sin respuesta, no se excusa nada
            return False
        for o in others:
            if o is h:
                continue
            try:
                oalgo = o.digest_algo()
                for g in o.files():
                    if g.path != f.path or g.state != 0:
                        continue
                    if stat.S_ISLNK(g.mode):
                        if os.readlink(p) == g.link:
                            return True
                    elif g.digest and _digest(p, oalgo) == g.digest:
                        return True
            except (HeaderError, OSError):
                continue
        return False

    for f in h.files():
        if f.flags & (FILE_CONFIG | FILE_GHOST):
            continue   # %config y %ghost son de su dueño
        p = root + f.path
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            if f.state == 0:
                missing.append(f.path)
            continue    # lo no instalado (--nodocs, netshared) o sustituido puede faltar
        except OSError:
            continue
        if stat.S_ISLNK(f.mode):
            if not f.vflags & VERIFY_LINKTO:
                continue
            try:
                if os.readlink(p) != f.link and not excused(f, p):
                    changed.append(f.path)
            except OSError:
                changed.append(f.path)
            continue
        if not stat.S_ISREG(f.mode) or not f.digest:
            continue
        if not stat.S_ISREG(st.st_mode):
            if not excused(f, p):
                changed.append(f.path)
            continue
        if f.vflags & VERIFY_SIZE and st.st_size != f.size:
            if not excused(f, p):
                changed.append(f.path)
            continue
        if f.vflags & VERIFY_DIGEST:
            got = _digest(p, algo)
            if got is not None and got != f.digest and not excused(f, p):
                changed.append(f.path)
    return changed, missing


def header_listing(headers: list[Header], path: str) -> Header | None:
    """De las versiones instaladas de un paquete (dos kernels, x86_64 e i686), la que lista esa ruta."""
    for h in headers:
        try:
            if any(f.path == path for f in h.files()):
                return h
        except HeaderError:
            continue
    return None
