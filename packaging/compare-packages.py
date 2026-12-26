#!/usr/bin/env python3
"""¿Los dos constructores hicieron lo mismo? (0.1.3, A44). Compara arx.pyz, arx_all.deb y arx.noarch.rpm de dos
directorios y, si alguno difiere, dice qué fichero de dentro y en qué (contenido, modo, fecha, dueño), qué guion de
instalación o qué dato de la cabecera. Solo biblioteca estándar: lee los tres formatos sin las herramientas que los
hicieron.

    python3 packaging/compare-packages.py FIRST_DIR SECOND_DIR      0: iguales; 1: algo difiere; 2: falta o no se lee

arx.pyz y el .deb tienen que ser idénticos byte a byte. En el .rpm, rpmbuild escribe su propia versión en la cabecera y
no deja cambiarla: con dos versiones de rpm el fichero no puede ser idéntico. Ahí se exige que lo sea todo lo demás:
el contenido empaquetado byte a byte, cada fichero, cada guion, cada dependencia y cada dato; que lo que cambia sea de
BUILDER_TAGS y con la forma de siempre; y que los resúmenes que el paquete lleva de sí mismo cuadren. También el inicio
del fichero (de él solo puede cambiar el número de arquitectura de la máquina que construye, que rpm no usa al instalar)
y la cabecera de firma (resúmenes y tamaño, comprobados contra el paquete; el hueco reservado, a cero; lo demás, igual).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import re
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

FILES = ("arx.pyz", "arx_all.deb", "arx.noarch.rpm")

# Los datos de la cabecera de un .rpm que nombran a la herramienta que lo hizo, no a lo que instala, con la forma que
# tienen que tener. Nada más puede diferir.
BUILDER_TAGS = {1064: r"\d+(\.\d+){1,3}"}

TAGS = {63: "HEADERIMMUTABLE", 100: "HEADERI18NTABLE", 1000: "NAME", 1001: "VERSION", 1002: "RELEASE", 1004: "SUMMARY",
        1005: "DESCRIPTION", 1006: "BUILDTIME", 1007: "BUILDHOST", 1009: "SIZE", 1010: "DISTRIBUTION", 1011: "VENDOR",
        1014: "LICENSE", 1015: "PACKAGER", 1016: "GROUP", 1020: "URL", 1021: "OS", 1022: "ARCH", 1023: "PREIN",
        1024: "POSTIN", 1025: "PREUN", 1026: "POSTUN", 1028: "FILESIZES", 1030: "FILEMODES", 1033: "FILERDEVS",
        1034: "FILEMTIMES", 1035: "FILEDIGESTS", 1036: "FILELINKTOS", 1037: "FILEFLAGS", 1039: "FILEUSERNAME",
        1040: "FILEGROUPNAME", 1044: "SOURCERPM", 1045: "FILEVERIFYFLAGS", 1047: "PROVIDENAME", 1048: "REQUIREFLAGS",
        1049: "REQUIRENAME", 1050: "REQUIREVERSION", 1064: "RPMVERSION", 1065: "TRIGGERSCRIPTS", 1085: "PREINPROG",
        1086: "POSTINPROG", 1087: "PREUNPROG", 1088: "POSTUNPROG", 1094: "COOKIE", 1095: "FILEDEVICES",
        1096: "FILEINODES", 1097: "FILELANGS", 1112: "PROVIDEFLAGS", 1113: "PROVIDEVERSION", 1116: "DIRINDEXES",
        1117: "BASENAMES", 1118: "DIRNAMES", 1122: "OPTFLAGS", 1124: "PAYLOADFORMAT", 1125: "PAYLOADCOMPRESSOR",
        1126: "PAYLOADFLAGS", 1132: "PLATFORM", 1140: "FILECOLORS", 1141: "FILECLASS", 1142: "CLASSDICT",
        1143: "FILEDEPENDSX", 1144: "FILEDEPENDSN", 1145: "DEPENDSDICT", 1151: "PRETRANS", 1152: "POSTTRANS",
        5011: "FILEDIGESTALGO", 5046: "RECOMMENDNAME", 5047: "RECOMMENDVERSION", 5048: "RECOMMENDFLAGS",
        5062: "ENCODING", 5092: "PAYLOADDIGEST", 5093: "PAYLOADDIGESTALGO", 5097: "PAYLOADDIGESTALT"}
SIG_SHA1, SIG_SHA256, SIG_MD5, SIG_SIZE, SIG_RESERVED = 269, 273, 1004, 1000, 1008
REGIONS = (62, 63)      # punteros a la propia cabecera: cambian con su tamaño, no dicen nada más
LEAD, LEAD_ARCH = 96, slice(8, 10)


class Unreadable(ValueError):
    """El fichero no tiene la forma de su formato."""


def _short(v: object) -> str:
    s = repr(v)
    return s if len(s) <= 120 else s[:117] + "..."


def _text(a: bytes, b: bytes) -> str:
    """Dónde empieza a diferir un contenido: la línea si los dos son texto, el byte si no."""
    try:
        la, lb = a.decode().split("\n"), b.decode().split("\n")
    except UnicodeDecodeError:
        n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        return f"content ({len(a)} and {len(b)} bytes, from byte {n})"
    n = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y), min(len(la), len(lb)))
    return f"content (from line {n + 1}: {_short(''.join(la[n:n + 1]))} / {_short(''.join(lb[n:n + 1]))})"


def _members(a: dict, b: dict, where: str) -> list[str]:
    """Lo que difiere entre dos listas {nombre: (contenido, {dato: valor})}, fichero a fichero, y su orden."""
    out = [f"{where}{n}: only in the {'first' if n in a else 'second'}" for n in sorted(a.keys() ^ b.keys())]
    for n in sorted(a.keys() & b.keys()):
        (ca, ma), (cb, mb) = a[n], b[n]
        if ca != cb:
            out.append(f"{where}{n}: {_text(ca, cb)}")
        out += [f"{where}{n}: {k} {_short(ma.get(k))} / {_short(mb.get(k))}" for k in ma if ma.get(k) != mb.get(k)]
    if not out and list(a) != list(b):
        out.append(f"{where}same files in another order")
    return out


def _once(out: dict, name: str, value: tuple) -> None:
    """Dos entradas con el mismo nombre se tapan una a otra al comparar: el paquete no se da por leído."""
    if name in out:
        raise Unreadable(f"two entries named {name!r}")
    out[name] = value


def zip_members(raw: bytes) -> dict:
    out: dict = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for i in z.infolist():
            _once(out, i.filename, (z.read(i), {
                "date": i.date_time, "mode": oct(i.external_attr >> 16), "compression": i.compress_type,
                "compressed size": i.compress_size, "extra": i.extra, "comment": i.comment}))
    return out


def tar_members(raw: bytes) -> dict:
    out: dict = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        for m in t:
            f = t.extractfile(m) if m.isreg() else None
            _once(out, m.name, (f.read() if f else b"", {
                "type": m.type, "mode": oct(m.mode), "date": m.mtime, "owner": (m.uid, m.gid, m.uname, m.gname),
                "link": m.linkname}))
    return out


def ar_members(raw: bytes) -> dict:
    if raw[:8] != b"!<arch>\n":
        raise Unreadable("not an ar archive")
    out: dict = {}
    pos = 8
    while pos < len(raw):
        h = raw[pos:pos + 60]
        if len(h) != 60 or h[58:] != b"`\n":
            raise Unreadable("damaged ar archive")
        size = int(h[48:58])
        _once(out, h[:16].decode().strip().rstrip("/"), (raw[pos + 60:pos + 60 + size], {
            "date": h[16:28].decode().strip(), "owner": h[28:40].decode().split(), "mode": h[40:48].decode().strip()}))
        pos += 60 + size + (size & 1)
    return out


def compare_pyz(a: bytes, b: bytes) -> list[str]:
    return _members(zip_members(a), zip_members(b), "")


def compare_deb(a: bytes, b: bytes) -> list[str]:
    ma, mb = ar_members(a), ar_members(b)
    out = []
    for n in ma.keys() & mb.keys():
        (ca, da), (cb, db) = ma[n], mb[n]
        if ca != cb and ".tar" in n:
            inner = _members(tar_members(ca), tar_members(cb), "" if n.startswith("data") else "control: ")
            out += inner or [f"{n}: same files, another compression ({len(ca)} and {len(cb)} bytes)"]
            ma[n], mb[n] = (b"", da), (b"", db)
    return sorted(out) + _members(ma, mb, "container: ")


def _header(raw: bytes, pos: int) -> tuple[dict[int, object], int]:
    """({etiqueta: valor}, dónde acaba) de una cabecera de rpm."""
    if raw[pos:pos + 4] != b"\x8e\xad\xe8\x01":
        raise Unreadable("not an rpm header")
    n, size = struct.unpack(">II", raw[pos + 8:pos + 16])
    base = pos + 16 + 16 * n
    store = raw[base:base + size]
    if len(store) != size:
        raise Unreadable("damaged rpm header")
    out: dict[int, object] = {}
    for i in range(n):
        tag, typ, off, count = struct.unpack(">IIiI", raw[pos + 16 + 16 * i:pos + 32 + 16 * i])
        if tag in out:
            raise Unreadable(f"two rpm header entries with tag {tag}")
        if typ in (6, 8, 9):
            vals = []
            for _ in range(count):
                end = store.index(b"\0", off)
                vals.append(store[off:end].decode("utf-8", "surrogateescape"))
                off = end + 1
            out[tag] = vals[0] if typ == 6 else vals
        elif typ in (2, 3, 4, 5):
            fmt = {2: "B", 3: "H", 4: "I", 5: "Q"}[typ]
            out[tag] = list(struct.unpack_from(f">{count}{fmt}", store, off))
        else:
            out[tag] = store[off:off + count]
    return out, base + size


def read_rpm(raw: bytes) -> tuple[dict[int, object], bytes, list[str], dict[int, object]]:
    """(cabecera, contenido comprimido, lo que no cuadra dentro del propio paquete, lo que la cabecera de firma dice y no
    se puede comprobar con el propio paquete)."""
    if raw[:4] != b"\xed\xab\xee\xdb":
        raise Unreadable("not an rpm package")
    sig, end = _header(raw, LEAD)
    start = (end + 7) & ~7
    head, body = _header(raw, start)
    payload = raw[body:]
    wrong = []
    for tag, got in ((SIG_SHA1, hashlib.sha1(raw[start:body], usedforsecurity=False).hexdigest()),
                     (SIG_SHA256, hashlib.sha256(raw[start:body]).hexdigest()),
                     (SIG_MD5, hashlib.md5(raw[start:], usedforsecurity=False).digest())):
        if tag in sig and sig[tag] != got:
            wrong.append(f"signature header: digest {tag} is not the one of the package")
    if SIG_SHA256 not in sig:
        wrong.append("signature header: no SHA-256 of the header")
    if head.get(5092) != [hashlib.sha256(payload).hexdigest()]:
        wrong.append("PAYLOADDIGEST is not the one of the payload")
    if SIG_SIZE in sig and sig[SIG_SIZE] != [len(raw) - start]:
        wrong.append("signature header: the size is not the one of the package")
    reserved = sig.get(SIG_RESERVED, b"")
    if not isinstance(reserved, bytes) or any(reserved):
        wrong.append("signature header: the reserved space is not empty")
    if any(raw[end:start]):
        wrong.append("signature header: something between it and the package header")
    checked = (SIG_SHA1, SIG_SHA256, SIG_MD5, SIG_SIZE, SIG_RESERVED, *REGIONS)
    return head, payload, wrong, {t: v for t, v in sig.items() if t not in checked}


def _unpack(payload: bytes) -> bytes:
    if payload[:2] == b"\x1f\x8b":
        return gzip.decompress(payload)
    if payload[:6] == b"\xfd7zXZ\0":
        return lzma.decompress(payload)
    raise Unreadable("unknown payload compression")


def cpio_members(raw: bytes) -> dict:
    out: dict = {}
    pos = 0
    while True:
        h = raw[pos:pos + 110]
        if len(h) != 110 or h[:6] not in (b"070701", b"070702"):
            raise Unreadable("damaged cpio payload")
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        name = raw[pos + 110:pos + 110 + f[11] - 1].decode()
        data = (pos + 110 + f[11] + 3) & ~3
        if name == "TRAILER!!!":
            return out
        _once(out, name, (raw[data:data + f[6]], {"mode": oct(f[1]), "owner": (f[2], f[3]), "links": f[4],
                                                  "date": f[5], "inode": f[0]}))
        pos = (data + f[6] + 3) & ~3


def _tag_diffs(a: dict[int, object], b: dict[int, object], names: dict[int, str]) -> dict[int, list[str]]:
    paths = []
    if all(isinstance(a.get(t), list) and a.get(t) == b.get(t) for t in (1116, 1117, 1118)):
        paths = [a[1118][d] + n for d, n in zip(a[1116], a[1117])]        # type: ignore[index]
    out: dict[int, list[str]] = {}
    for t in sorted(a.keys() | b.keys()):
        va, vb = a.get(t), b.get(t)
        name = names.get(t, f"tag {t}")
        if va == vb:
            continue
        if isinstance(va, list) and isinstance(vb, list) and len(va) == len(vb):
            out[t] = [f"{paths[i] if len(va) == len(paths) else f'entry {i}'}: {name} {_short(x)} / {_short(y)}"
                      for i, (x, y) in enumerate(zip(va, vb)) if x != y]
        elif isinstance(va, str) and isinstance(vb, str) and ("\n" in va or "\n" in vb):
            out[t] = [f"{name}: {_text(va.encode('utf-8', 'surrogateescape'), vb.encode('utf-8', 'surrogateescape'))}"]
        else:
            out[t] = [f"{name}: {_short(va)} / {_short(vb)}"]
    return out


def compare_rpm(a: bytes, b: bytes) -> tuple[list[str], list[str]]:
    """(lo que difiere, lo que solo nombra a la herramienta)."""
    (ha, pa, wa, sa), (hb, pb, wb, sb) = read_rpm(a), read_rpm(b)
    out = [f"first: {w}" for w in wa] + [f"second: {w}" for w in wb]
    out += [f"signature header: {line}" for lines in _tag_diffs(sa, sb, {}).values() for line in lines]
    la, lb = bytearray(a[:LEAD]), bytearray(b[:LEAD])
    archs = la[LEAD_ARCH], lb[LEAD_ARCH]
    la[LEAD_ARCH] = lb[LEAD_ARCH] = b"\0\0"
    if la != lb:
        out.append(f"lead: {_text(bytes(la), bytes(lb))}")
    if pa != pb:
        out += _members(cpio_members(_unpack(pa)), cpio_members(_unpack(pb)), "") or \
            [f"payload: same files, another compression ({len(pa)} and {len(pb)} bytes)"]
    builder = [] if archs[0] == archs[1] else \
        ["lead: architecture number of the building machine {} / {}".format(*(int.from_bytes(x, "big") for x in archs))]
    for t, lines in _tag_diffs({k: v for k, v in ha.items() if k not in REGIONS},
                               {k: v for k, v in hb.items() if k not in REGIONS}, TAGS).items():
        shape = BUILDER_TAGS.get(t)
        fits = shape and all(isinstance(h.get(t), str) and re.fullmatch(shape, h[t]) for h in (ha, hb))   # type: ignore[arg-type]
        (builder if fits else out).extend(lines)
    return out, builder


def compare(name: str, a: bytes, b: bytes) -> tuple[list[str], list[str]]:
    if a == b:
        return [], []
    notes: list[str] = []
    if name.endswith(".rpm"):
        diffs, notes = compare_rpm(a, b)
        if diffs or notes:
            return diffs, notes
    else:
        diffs = compare_deb(a, b) if name.endswith(".deb") else compare_pyz(a, b)
    return diffs or ["same contents, but the files are not identical (container)"], []


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: compare-packages.py FIRST_DIR SECOND_DIR", file=sys.stderr)
        return 2
    rc = 0
    for name in FILES:
        try:
            a, b = ((Path(d) / name).read_bytes() for d in argv)
            diffs, notes = compare(name, a, b)
        except (OSError, ValueError, IndexError, EOFError, struct.error, zipfile.BadZipFile, tarfile.TarError,
                lzma.LZMAError) as e:
            print(f"✗ {name}: cannot be compared: {e}")
            rc = 2
            continue
        sa, sb = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
        if diffs:
            print(f"✗ {name} differs: first {sa}, second {sb}")
            print("\n".join(f"    {d}" for d in diffs[:60]))
            if len(diffs) > 60:
                print(f"    … and {len(diffs) - 60} more")
            rc = max(rc, 1)
        elif notes:
            print(f"✓ {name}: same files, scripts and metadata; only the name of the build tool changes "
                  f"(first {sa}, second {sb})")
            print("\n".join(f"    {n}" for n in notes))
        else:
            print(f"✓ {name} identical ({sa})")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
