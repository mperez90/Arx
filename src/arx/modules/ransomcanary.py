"""Arx · ransomcanary — cebos que el ransomware encuentra primero (rc8, punto 3 de Mauricio).

En cada directorio de datos con ficheros, un documento verosímil (docx, xlsx o pdf válidos, de decenas de KB), oculto
(empieza por «.»: no se ve en `ls` ni en Samba con `hide dot files`) y con un nombre elegido para que ext4 lo devuelva
el PRIMERO del directorio (ext4hash: el orden de readdir es el del hash del nombre). En otros sistemas de ficheros (XFS,
btrfs) el orden es otro: el cebo también va primero por orden alfabético, para quien ordena antes de cifrar.

Quien abre un cebo lo decide `arx-gate` (un grupo fanotify de permiso, aparte del guardián): con intención de escribir
(lo lee de /proc/<pid>/syscall mientras el proceso espera en openat) se deniega y se para antes de tocar un byte; solo
para leer (un grep, una copia de seguridad, un cliente de Samba) se permite y ese proceso queda señalado: su primer
fichero destruido o cifrado basta para congelarlo (ransomware.bait).

Los cebos son de Arx: se registran (dispositivo, inodo, huella), nunca se aprenden ni se avisan como ficheros nuevos, y
`arx service uninstall` (o `arx canaries baits remove`) los quita todos.
"""
from __future__ import annotations

import contextlib
import errno
import functools
import hashlib
import io
import os
import random
import re
import stat
import time
import zipfile

from arx import config, stateseal
from arx.modules import safepath, sameinode

MAX_DIRS = 500             # directorios con cebo, como mucho (los que más ficheros tienen primero; ~20 MB)
MAX_DEPTH = 6
MIN_FILES = 3              # un directorio con menos ficheros no merece un cebo
WALK_MAX = 50_000          # entradas recorridas como mucho por pasada
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "lost+found", ".cache", ".snapshots", ".Trash-0"}
WORDS = ("Presupuesto", "Facturas", "Nominas", "Contratos", "Clientes", "Balance", "Inventario", "Proyectos",
         "Accounts", "Invoices", "Payroll", "Budget", "Customers", "Contracts")
EXTS = (".xlsx", ".docx", ".pdf")


PLACE_SHARE = 0.15        # de un núcleo, como mucho, para el hilo que coloca los cebos
PLACE_REST_MAX_S = 2.0    # y ningún descanso más largo: colocarlos no se eterniza en una máquina lenta
PASS_WAIT_S = 600.0       # lo que se espera a que acabe la pasada en marcha
TAKEN_WAIT_S = 60.0       # y el guardián, a que entre en vigor la configuración que acaba de guardar la CLI
BAIT_MODE = 0o644   # solo su dueño puede abrirlo para escribir (y root): lo que cifra sus ficheros

def _path():
    return config.state_dir() / "ransom-canaries.json"


def load() -> list[dict]:
    data = config.read_json(_path(), [])
    return [c for c in data if isinstance(c, dict) and c.get("path")] if isinstance(data, list) else []


def _save(items: list[dict]) -> None:
    config.write_json(_path(), items)


def settings(cfg: dict | None = None) -> dict:
    cfg = config.load_config() if cfg is None else cfg
    r = (cfg or {}).get("ransomware") if isinstance((cfg or {}).get("ransomware"), dict) else {}
    return {"enabled": r.get("canaries", True) is not False, "max_dirs": int(r.get("canary_max_dirs") or MAX_DIRS)}


# ── contenido verosímil ──────────────────────────────────────────────────────
def _filler(rng: random.Random, n: int) -> str:
    words = ("total", "cliente", "importe", "fecha", "pagado", "pendiente", "proveedor", "concepto", "iva", "neto",
             "invoice", "amount", "due", "paid", "supplier", "item", "quantity", "price", "tax", "net")
    return " ".join(rng.choice(words) for _ in range(n))


def content(ext: str, seed: int) -> bytes:
    """Un documento válido de su formato (lo que un ransomware cifra, lo que un humano abriría), 20-60 KB."""
    rng = random.Random(seed)
    if ext == ".pdf":
        text = _filler(rng, 6000)
        stream = "BT /F1 10 Tf 40 800 Td (" + text.replace("(", "").replace(")", "") + ") Tj ET"
        objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
                "/Resources << /Font << /F1 5 0 R >> >> >>",
                f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
        out, offs = io.BytesIO(), []
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        for i, o in enumerate(objs, 1):
            offs.append(out.tell())
            out.write(f"{i} 0 obj\n{o}\nendobj\n".encode("latin-1"))
        xref = out.tell()
        out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
        for off in offs:
            out.write(f"{off:010d} 00000 n \n".encode())
        out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
        return out.getvalue()
    buf = io.BytesIO()
    # la fecha de cada entrada, de la semilla (un día laborable de 2024-2026): el mismo cebo es el mismo fichero byte a
    # byte, y no lleva la hora exacta en que Arx lo creó
    stamp = (2024 + rng.randint(0, 2), rng.randint(1, 12), rng.randint(1, 28), rng.randint(8, 18), rng.randint(0, 59),
             2 * rng.randint(0, 29))

    class _Zip(zipfile.ZipFile):
        def writestr(self, name, data, *a, **k):   # noqa: D401 - la misma API, con la fecha fija
            return super().writestr(zipfile.ZipInfo(name, date_time=stamp), data, compress_type=zipfile.ZIP_DEFLATED)

    with _Zip(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/'
                   '2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>')
        if ext == ".xlsx":
            rows = "".join(f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>{_filler(rng, 4)}</t></is></c>'
                           f'<c r="B{i}"><v>{rng.randint(100, 99999)}</v></c></row>' for i in range(1, 900))
            z.writestr("xl/worksheets/sheet1.xml",
                       '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/'
                       f'spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>')
        else:
            paras = "".join(f"<w:p><w:r><w:t>{_filler(rng, 40)}</w:t></w:r></w:p>" for _ in range(700))
            z.writestr("word/document.xml",
                       '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
                       f'wordprocessingml/2006/main"><w:body>{paras}</w:body></w:document>')
    return buf.getvalue()


# ── dónde y con qué nombre ───────────────────────────────────────────────────
# Sistemas de ficheros locales: los datos de un servidor suelen estar en un disco aparte montado bajo /srv o /home
# (XFS en RHEL, ext4, btrfs). Ahí también van cebos. Nunca en red (nfs, cifs: el que cifra está en otra máquina), FUSE, overlay de contenedores ni pseudo-sistemas.
LOCAL_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs", "bcachefs", "nilfs2",
                      "tmpfs"})
SUBVOL_FS = frozenset({"btrfs", "zfs", "bcachefs"})   # subvolúmenes: otro st_dev sin ser un punto de montaje
REMOTE_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "afs", "davfs", "sshfs",
                       "lustre", "gpfs", "beegfs", "ncpfs"})
# sin permisos ni números de inodo que duren: un cebo ahí cambiaría en cada montaje
PLAIN_FS = frozenset({"vfat", "msdos", "exfat", "ntfs", "ntfs3", "hfs", "hfsplus", "iso9660", "udf"})


def _remote(kind: str | None) -> bool:
    """En red o FUSE: lo que se escribe ahí lo escribe otra máquina (o un proceso de usuario)."""
    return bool(kind) and (kind in REMOTE_FS or kind.startswith("fuse"))


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def mount_types(path: str = "/proc/self/mounts") -> dict[str, str]:
    """{punto de montaje: tipo}. El último montaje sobre un mismo punto es el que se ve."""
    out: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3:
                    out[os.path.normpath(_unescape(parts[1]))] = parts[2]
    except OSError:
        pass
    return out


def fs_of(path: str, mounts: dict[str, str]) -> str | None:
    """El tipo del sistema de ficheros que contiene `path` (el montaje más largo que lo contiene)."""
    p = os.path.normpath(path)
    while True:
        if p in mounts:
            return mounts[p]
        if p in ("/", ""):
            return None
        p = os.path.dirname(p)


def candidate_dirs(roots: list[str], limit: int = MAX_DIRS, skip: list[str] | None = None,
                   mounts: dict[str, str] | None = None) -> list[tuple[str, int]]:
    """(directorio, ficheros) de las raíces de datos, sin seguir enlaces, sin directorios ocultos ni lo de `skip` (las
    raíces web); los que más ficheros tienen primero. Entra en otros sistemas de ficheros montados debajo solo si son
    locales (LOCAL_FS): un disco de datos en /srv/datos sí, un NFS en /mnt/copias no."""
    skip = list(skip or [])
    mounts = mount_types() if mounts is None else mounts
    out: list[tuple[str, int]] = []
    seen = 0
    for root in roots:
        try:
            dev = os.lstat(root).st_dev
        except OSError:
            continue
        kind = fs_of(root, mounts)
        # la raíz misma: cualquiera local (también overlay, un sistema entero sobre overlay) que guarde los permisos del
        # cebo y el número de su inodo
        if _remote(kind) or kind in PLAIN_FS:
            continue
        stack = [(root, 0, dev, kind)]
        while stack and seen < WALK_MAX:
            d, depth, ddev, dkind = stack.pop()
            files = 0
            try:
                with os.scandir(d) as it:
                    for e in it:
                        seen += 1
                        if e.name.startswith("."):
                            continue
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            if st.st_dev == ddev:
                                files += 1
                        elif stat.S_ISDIR(st.st_mode) and depth < MAX_DEPTH and e.name not in SKIP_DIRS \
                                and not _under(e.path, skip):
                            nxt = _crossing(e.path, st.st_dev, ddev, dkind, mounts)
                            if nxt is not False:
                                stack.append((e.path, depth + 1, st.st_dev, nxt))
            except OSError:
                continue
            if files >= MIN_FILES:
                out.append((d, files))
    out.sort(key=lambda x: -x[1])
    return out[:limit]


def _crossing(path: str, dev: int, parent_dev: int, parent_kind: str | None, mounts: dict[str, str]):
    """El tipo del sistema de ficheros de `path` si se puede bajar a él; False si no."""
    if dev == parent_dev:
        return parent_kind
    kind = mounts.get(os.path.normpath(path))
    if kind is None:   # otro dispositivo sin punto de montaje: un subvolumen del mismo btrfs/zfs
        return parent_kind if parent_kind in SUBVOL_FS else False
    return kind if kind in LOCAL_FS else False


def _name_maker(seed: int):
    rng = random.Random(seed)
    word, ext = rng.choice(WORDS), rng.choice(EXTS)

    def make(i: int) -> str:
        # «!» va antes que las letras y los números: también el primero para quien ordena por nombre
        return f".!{word}_{2026 - (i % 3)}-{i:05d}{ext}"
    return make


def choose_name(directory: str, existing: list[str], sb: dict | None, seed: int, rest=None) -> tuple[str, bool]:
    """(nombre, ¿primero por hash?) para el cebo de ese directorio."""
    from arx.modules import ext4hash
    make = _name_maker(seed)
    if sb and sb.get("dir_index") and sb.get("version") != ext4hash.DX_HASH_SIPHASH:
        name = ext4hash.first_name([n for n in existing if n not in (".", "..")], sb, make, rest=rest)
        if name:
            return name, True
    return make(0), False


def _first_in_listing(directory, name: str) -> bool:
    """¿Sale `name` el primero al listar `directory` (una ruta o el descriptor del directorio)?"""
    try:
        names = [n for n in os.listdir(directory) if n not in (".", "..")]
    except OSError:
        return False
    return bool(names) and names[0] == name


# ── colocar y retirar ────────────────────────────────────────────────────────
def web_roots() -> list[str]:
    """Lo que sirve un servidor web: ahí nunca va un cebo (se lo serviría a quien lo pida)."""
    web: list[str] = ["/var/www"]
    try:
        from arx.modules import webroots
        web += webroots.roots()
    except Exception:  # noqa: BLE001
        pass
    return sorted({os.path.normpath(w) for w in web})


def _under(path: str, tops: list[str]) -> bool:
    return any(path == t or path.startswith(t + "/") for t in tops)


def roots(cfg: dict | None = None) -> list[str]:
    """Las raíces de datos donde van cebos: las del vigía de ransomware, sin las raíces web."""
    from arx.modules import ransomware
    web = web_roots()
    return [r for r in ransomware.data_roots(cfg) if not _under(r, web)]


def sparing(share: float = PLACE_SHARE):
    """Un descanso para el hilo que coloca los cebos: duerme lo justo para no pasar de `share` de un núcleo."""
    last = [time.thread_time()]

    def rest():
        spent = time.thread_time() - last[0]
        if spent >= 0.005 and not _asked[0]:   # con alguien esperando a esta pasada, sin descansos
            # menos no merece una llamada a dormir: se junta con lo siguiente
            time.sleep(min(spent * (1 / share - 1), PLACE_REST_MAX_S))
            last[0] = time.thread_time()
    return rest


_asked = [0]   # quien espera a que acabe la pasada en marcha


def _one_pass(fn):
    """Una pasada cada vez, también entre procesos: cada una lee la lista al empezar y la guarda al acabar."""
    @functools.wraps(fn)
    def run(*a, **k):
        with config.locked("ransom-baits", timeout=PASS_WAIT_S, soft=True):
            return fn(*a, **k)
    return run


@_one_pass
def place(roots: list[str], cfg: dict | None = None, now: float | None = None, rest=None) -> dict:
    """Pone los cebos que falten (y repone los que alguien tocó o borró). Devuelve el recuento. `rest` (sparing) se
    llama tras cada directorio y durante la búsqueda del nombre."""
    from arx.modules import ext4hash, response
    s = settings(cfg)
    if not s["enabled"]:
        return {"placed": 0, "kept": 0, "first": 0}
    stateseal.ensure("ransom-canaries.json")   # sin poder apuntarlos, no se pone ninguno
    now = time.time() if now is None else now
    items = load()
    by_dir: dict[str, list[dict]] = {}
    away: dict[str, list[dict]] = {}   # nombre → los que no están en su ruta: su carpeta puede aparecer en otra
    for c in items:
        by_dir.setdefault(os.path.dirname(c["path"]), []).append(c)
        if _off(c):
            away.setdefault(os.path.basename(c["path"]), []).append(c)
    sbs: dict[int, dict | None] = {}
    placed = kept = first = again = 0
    wanted: list[dict] = []
    for d, _n in candidate_dirs(roots, s["max_dirs"], skip=web_roots()):
        if rest is not None:
            rest()
        mine, adopted = [c for c in by_dir.get(d) or () if os.path.dirname(c["path"]) == d], False   # ninguno ya movido
        have = next((c for c in mine if _intact(c)), None)
        if have is None:
            have = next((c for c in mine if _adopt(c)), None)
            adopted = have is not None
        if have is not None:
            wanted.append(have)
            again += adopted or _renumber(have)
            kept += 1
            first += bool(have.get("first"))
            continue
        # C1: el directorio, abierto sin seguir enlaces por el camino (safepath, como canaries); lo que se mira, se
        # crea y se le da dueño es ESE directorio, por su descriptor
        dfd = safepath.open_dir(d)
        if dfd is None:
            continue
        try:
            dst = os.fstat(dfd)
            existing = os.listdir(dfd)
            back = next((c for n in existing if n in away for c in away[n] if _same_bait(c, dfd, n)), None)
            if back is not None:   # su carpeta, con otro nombre o montada en otro sitio
                name = os.path.basename(back["path"])
                away[name] = [c for c in away[name] if c is not back]
                back.update({"path": os.path.join(d, name), "dev": dst.st_dev, "dir": dst.st_ino, **_disk(d)})
                wanted.append(back)
                again += 1
                kept += 1
                first += bool(back.get("first"))
                continue
            if dst.st_dev not in sbs:
                sbs[dst.st_dev] = ext4hash.superblock(d)
            seed = int(hashlib.sha256(os.fsencode(f"{d}|{now}")).hexdigest()[:8], 16)
            # los apuntados en esta ruta que ahora no se ven (otro disco montado encima) conservan su nombre
            taken = [os.path.basename(c["path"]) for c in mine if _off(c)]
            for seed in range(seed, seed + 32):
                name, by_hash = choose_name(d, existing + taken, sbs[dst.st_dev], seed, rest)
                if name not in existing and name not in taken:
                    break
            path = os.path.join(d, name)
            data = content(os.path.splitext(name)[1], seed)
            response.note_own_write("ransomcanary", self_write=True)
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | safepath.NOFOLLOW, BAIT_MODE, dir_fd=dfd)
            with safepath.or_gone(dfd, name), os.fdopen(fd, "wb") as f:
                # del dueño del directorio (quien cifra sus ficheros lo abre), por el DESCRIPTOR: por la ruta, el dueño
                # de la carpeta podría cambiar el cebo por un enlace a /etc/shadow entre crearlo y el chown
                os.fchown(f.fileno(), dst.st_uid, dst.st_gid)
                os.fchmod(f.fileno(), BAIT_MODE)   # sin depender de la umask del guardián
                f.write(data)
                f.flush()
                st = os.fstat(f.fileno())
                fh = sameinode.handle(f.fileno())
            top = _first_in_listing(dfd, name)
        except OSError:
            continue
        finally:
            os.close(dfd)
        wanted.append({"path": path, "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "dir": dst.st_ino,
                       "sha256": hashlib.sha256(data).hexdigest(), "at": now, "first": top,
                       "by_hash": by_hash, **({"handle": fh} if fh else {}), **_disk(d)})
        placed += 1
        first += top
    still = {id(c) for c in wanted}
    # un directorio que ya no lo merece: el cebo se va. Si su disco no está montado, o su carpeta tiene otro nombre,
    # sigue siendo de Arx y apuntado
    gone = [c for c in items if id(c) not in still and _retire(c) is None]
    _save([*wanted, *_newest(gone, s["max_dirs"])])
    if placed or again:
        stateseal.now()
    return {"placed": placed, "kept": kept, "first": first, "total": len(wanted)}


def _newest(items: list[dict], limit: int) -> list[dict]:
    """Los que se siguen apuntando: antes los de un disco conocido, que se sabrá si vuelven; después, los últimos."""
    return sorted(items, key=lambda c: (not c.get("fs"), -float(c.get("at") or 0)))[:limit]


# ── en qué disco está cada uno ───────────────────────────────────────────────
_ids: dict = {"table": None, "of": {}}


def _fs_id(m: dict | None) -> str:
    """El nombre del sistema de ficheros de ese montaje, que no cambia al desmontarlo ni al arrancar: su UUID, o en zfs el de
    su conjunto. "": no se sabe."""
    if not m:
        return ""
    table = config.mount_table()
    if _ids["table"] is not table:
        _ids.update(table=table, of={})
    known = _ids["of"]
    if m["dev"] not in known:
        try:
            from arx.modules import custodybook
            got = f"zfs:{m['source']}" if m["fstype"] == "zfs" else custodybook._disk_id(m["dev"])
        except (OSError, ValueError):
            got = ""
        if not got:
            return ""        # udev may not have looked at it yet: asked again next time
        known[m["dev"]] = got
    return known[m["dev"]]


def _disk(folder: str) -> dict:
    """Lo que se apunta del disco de esa carpeta: {} si no se sabe cuál es."""
    fs = _fs_id(config.mount_at(folder)[0])
    return {"fs": fs} if fs else {}


def _find(c: dict) -> str | None:
    """Dónde está ahora ese cebo, preguntado a su sistema de ficheros por el identificador que le dio: su ruta, "" si ya no
    existe, o None si su disco no está montado o no se puede saber."""
    if not c.get("handle"):
        return None
    if not c.get("fs"):          # de un disco sin nombre solo se sabe que es el de la carpeta que queda por encima, si lo es
        m = _above(c)
        return _ask(c, m) if m else None
    for m in sorted(config.mount_table() or (), key=lambda m: len(m["root"])):
        if m["fstype"] not in LOCAL_FS or m["fstype"] == "tmpfs" or _fs_id(m) != c["fs"]:
            continue
        got = _ask(c, m)
        if got is not None:
            return got
    return None


def _above(c: dict) -> dict | None:
    """El montaje de la carpeta más cercana que existe por encima del cebo, si es el disco en el que se puso."""
    path = os.path.dirname(c["path"])
    while path != os.path.dirname(path):
        path = os.path.dirname(path)
        try:
            return config.mount_at(path)[0] if os.stat(path).st_dev == c.get("dev") else None
        except OSError:
            continue
    return None


def _ask(c: dict, m: dict) -> str | None:
    if (config.mount_at(m["point"])[0] or {}).get("id") != m["id"]:      # covered by another mount
        return None
    with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
        at = os.open(m["point"], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            fd = sameinode.open_handle(at, c["handle"])
        except OSError as e:
            return "" if e.errno == errno.ESTALE else None
        finally:
            os.close(at)
        try:
            st = os.fstat(fd)
            if not st.st_nlink:
                return ""
            path = os.readlink(f"/proc/self/fd/{fd}")
            seen = os.lstat(path)        # through this mount it may not be reachable, and then that path is not its own
            return path if (seen.st_dev, seen.st_ino) == (st.st_dev, st.st_ino) else None
        finally:
            os.close(fd)
    return None


def _retire(c: dict) -> bool | None:
    """Quita ese cebo, también si su carpeta tiene otro nombre o su disco está montado en otro sitio. True: quitado; False:
    ya no existe o no es él; None: no está a mano, y sigue apuntado."""
    if _remove_one(c):
        return True
    at = _find(c) if _off(c) else c["path"]
    if not at:
        return None if at is None else False
    there = {**c, "path": at}
    if at != c["path"] and _remove_one(there):
        return True
    return None if _intact(there) else False      # still his and it could not be removed: written down for the next time


def _away(c: dict) -> bool:
    """¿Está en un disco o una carpeta que no está a mano? Lo borrado, o lo que solo ha cambiado de sitio, no."""
    return _off(c) and _find(c) is None


def _off(c: dict) -> bool:
    """¿Lo que hay en su ruta no es su carpeta (otro disco o ninguno, otro nombre)? Con la carpeta ahí y sin el fichero,
    alguien lo borró: eso es False."""
    if c.get("fs") and _disk(os.path.dirname(c["path"])).get("fs", c["fs"]) != c["fs"]:
        return True
    try:
        if os.lstat(c["path"]).st_ino == c.get("ino"):
            return False
    except OSError:
        pass
    try:
        st = os.stat(os.path.dirname(c["path"]))
    except OSError:
        return True
    return st.st_ino != c["dir"] if c.get("dir") is not None else st.st_dev != c.get("dev")


def _same_bait(c: dict, dfd: int, name: str) -> bool:
    """¿Es el fichero `name` del directorio abierto `dfd` el cebo `c`? Por su inodo, su identificador y su contenido."""
    try:
        if not _as_left(c, os.stat(name, dir_fd=dfd, follow_symlinks=False)):
            return False
        fd = os.open(name, os.O_RDONLY | safepath.NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return False
    try:
        return _as_left(c, os.fstat(fd)) and (not c.get("handle") or sameinode.handle(fd) == c["handle"]) \
            and hashlib.sha256(os.read(fd, 1 << 21)).hexdigest() == c.get("sha256")
    except OSError:
        return False
    finally:
        os.close(fd)


def _is_disk(m: dict) -> bool:
    return m.get("fstype") in LOCAL_FS and m["fstype"] != "tmpfs"


# ── los discos que van y vienen ──────────────────────────────────────────────
mounts_seen = [0]   # sube cuando cambia lo montado en las carpetas de datos: el vigía vuelve a marcar los cebos


class Mounts:
    """Si cambió lo montado en las carpetas de datos o encima de ellas, también cuando un disco ocupa el sitio de otro con
    su mismo número y nombre. Sin montajes nuevos en la máquina cuesta una pregunta al núcleo; con ellos, mirar la tabla."""

    def __init__(self):
        self._table = self._sig = None
        self._again = False   # udev puede no haber escrito aún qué disco es el nuevo: se mira otra vez

    def changed(self, tops: list[str]) -> bool:
        table = config.mount_table()
        if table is None or (table is self._table and not self._again):
            return False
        self._again = table is not self._table
        _ids["table"] = None      # lo que se supiera de cada número puede ser del disco anterior
        sig = {(m["point"], m["dev"], m["source"], m["root"]): _fs_id(m) if _is_disk(m) else "" for m in table
               if any(_under(m["point"], [t]) or _under(t, [m["point"]]) for t in tops)}
        old, self._table = self._sig, table
        self._sig = {k: name or (old or {}).get(k, "") for k, name in sig.items()}
        if old is None or (sig.keys() == old.keys() and not any(old[k] and name and old[k] != name for k, name in sig.items())):
            return False
        mounts_seen[0] += 1
        return True


def _as_left(c: dict, st: os.stat_result) -> bool:
    # también sus permisos (0644) y un solo nombre: un cebo con más permisos o enlazado en otro sitio por su dueño sería
    # una trampa para otro usuario (revisión de seguridad de rc8): se repone
    return stat.S_ISREG(st.st_mode) and st.st_ino == c.get("ino") and st.st_size == c.get("size") \
        and stat.S_IMODE(st.st_mode) == BAIT_MODE and st.st_nlink == 1


def identity(c: dict) -> tuple[int, int] | None:
    """(dispositivo, inodo) que tiene AHORA el cebo apuntado, o None si en su ruta ya no está él. Sin abrirlo: lo preguntan
    el gate y el vigía, que oyen las aperturas."""
    try:
        st = os.lstat(c["path"])
    except OSError:
        return None
    known = sameinode.same(st, c.get("dev"), c.get("ino"), c.get("handle"), lambda: sameinode.handle(c["path"]),
                           lambda: not c.get("handle") and _as_left(c, st))   # en otro subvolumen de btrfs: `_adopt`
    return (st.st_dev, st.st_ino) if known else None


def _intact(c: dict) -> bool:
    try:
        st = os.lstat(c["path"])
    except OSError:
        return False
    return _as_left(c, st) and identity(c) == (st.st_dev, st.st_ino)


def _renumber(c: dict) -> bool:
    """El número y el nombre del disco de un cebo que sigue puesto, y su identificador si no se apuntó: los de ahora. True si cambió."""
    now, fh, folder = identity(c), c.get("handle") or sameinode.handle(c["path"]), os.path.dirname(c["path"])
    try:
        top = os.stat(folder).st_ino
    except OSError:
        return False
    fs = _disk(folder).get("fs", c.get("fs"))
    if now is None or (now[0] == c.get("dev") and fh == c.get("handle") and top == c.get("dir") and fs == c.get("fs")):
        return False
    c.update({"dev": now[0], "dir": top, **({"handle": fh} if fh else {}), **({"fs": fs} if fs else {})})
    return True


def _adopt(c: dict) -> bool:
    """El cebo apuntado, en otro subvolumen de btrfs (se volvió a una instantánea): si tiene su contenido, es suyo y se
    apuntan sus números de ahora. Se lee aquí, y no en `identity`: aún no lo oye nadie."""
    try:
        st = os.lstat(c["path"])
        if not _as_left(c, st) or not sameinode.other_subvolume(c.get("handle"), sameinode.handle(c["path"])):
            return False
        fd = os.open(c["path"], os.O_RDONLY | safepath.NOFOLLOW | os.O_NONBLOCK)
        try:
            now, fh = os.fstat(fd), sameinode.handle(fd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) or \
                    hashlib.sha256(os.read(fd, 1 << 21)).hexdigest() != c.get("sha256"):
                return False
        finally:
            os.close(fd)
    except OSError:
        return False
    c.update(dev=now.st_dev, handle=fh, **_disk(os.path.dirname(c["path"])))
    return True


def _remove_one(c: dict) -> bool:
    """Solo si sigue siendo el cebo que puso Arx (mismo inodo y contenido): nunca un fichero de otro. C1: se comprueba y
    se borra en su directorio abierto sin seguir enlaces por el camino (safepath), y solo si ese nombre sigue siendo el
    inodo comprobado."""
    path = str(c.get("path") or "")
    dfd = safepath.open_dir(os.path.dirname(path)) if path else None
    if dfd is None:
        return False
    try:
        name = os.path.basename(path)
        try:
            fd = os.open(name, os.O_RDONLY | safepath.NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:
            return False
        try:
            st = os.fstat(fd)
            if st.st_ino != c.get("ino") or not stat.S_ISREG(st.st_mode):
                return False
            data = os.read(fd, 1 << 21)
        finally:
            os.close(fd)
        if hashlib.sha256(data).hexdigest() != c.get("sha256"):
            return False
        try:
            now_st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (now_st.st_dev, now_st.st_ino) != (st.st_dev, st.st_ino):
                return False
            os.unlink(name, dir_fd=dfd)
            return True
        except OSError:
            return False
    finally:
        os.close(dfd)


@_one_pass
def remove_all() -> int:
    """Retira los que están. Los de un disco que no está montado siguen apuntados: se retiran cuando vuelva."""
    n, left = 0, []
    for c in load():
        done = _retire(c)
        n += done is True
        if done is None:
            left.append(c)
    # lo que su disco no ha dicho dónde está se busca por su nombre en las carpetas de datos
    if left:
        gone = _sweep(left)
        n += len(gone)
        left = [c for c in left if id(c) not in gone]
    _save(left)
    return n


def _sweep(items: list[dict]) -> set[int]:
    by_name: dict[str, list[dict]] = {}
    for c in items:
        by_name.setdefault(os.path.basename(c["path"]), []).append(c)
    gone: set[int] = set()
    for d, _n in candidate_dirs(roots(), WALK_MAX, skip=web_roots()):
        dfd = safepath.open_dir(d)
        if dfd is None:
            continue
        try:
            found = [(c, n) for n in os.listdir(dfd) for c in by_name.get(n, ()) if _same_bait(c, dfd, n)]
        except OSError:
            continue
        finally:
            os.close(dfd)
        gone.update(id(c) for c, n in found if _remove_one({**c, "path": os.path.join(d, n)}))
    return gone


def is_canary(path: str) -> bool:
    return any(c["path"] == path for c in load())


# ── terminal ─────────────────────────────────────────────────────────────────
def summary() -> dict:
    every = load()
    items = [c for c in every if not _away(c)]
    return {"enabled": settings()["enabled"], "baits": len(items), "first": sum(bool(c.get("first")) for c in items),
            "intact": sum(_intact(c) for c in items), "away": len(every) - len(items)}


def set_enabled(on: bool) -> None:
    cfg = config.load_config_disk() or {}
    r = cfg.get("ransomware") if isinstance(cfg.get("ransomware"), dict) else {}
    cfg["ransomware"] = {**r, "canaries": bool(on)}
    config.save_config(cfg)


def run_op(on: bool) -> tuple[int, list[str]]:
    """Ponerlos o quitarlos ahora: (código, líneas para quien lo pidió)."""
    from arx.i18n import tr
    if on:
        done = place(roots())
        return 0, [tr("✓ Ransomware baits: {total} in your data folders ({placed} new), {first} first in their folder.",
                      total=done.get("total", 0), placed=done["placed"], first=done["first"])]
    lines = [tr("✓ {n} ransomware bait file(s) removed from your data folders.", n=remove_all())]
    if left := len(load()):
        lines.append(tr("  {n} more in a disk or folder that is not here now: Arx removes them when it comes back.",
                        n=left))
    return 0, [*lines, tr("  They will not be planted again until:  arx canaries baits place")]


def serve_op(on: bool) -> tuple[int, list[str]]:
    """El guardián, por la CLI: la pasada que pide la configuración en vigor. La petición no decide nada: si la
    configuración dice otra cosa, no se hace."""
    from arx.i18n import tr
    end = time.monotonic() + TAKEN_WAIT_S
    while settings()["enabled"] != on:
        if time.monotonic() > end:
            return 1, [tr("arx: the guard has not taken the new configuration yet; it puts the baits right at its next "
                          "pass")]
        time.sleep(0.2)
    _asked[0] += 1
    try:
        return run_op(on)
    finally:
        _asked[0] -= 1


def run_cli(action: str | None) -> int:
    """list (por defecto) · place: ponerlos ya (y que sigan) · remove: quitarlos y no volver a ponerlos (la palabra la
    pide quien llama)."""
    from arx.i18n import tr
    from arx.redact import printable
    if action in ("place", "remove"):
        from arx.modules import canaryops
        on = action == "place"
        set_enabled(on)
        rc, lines = canaryops.run("baits", {"on": on}, lambda: run_op(on))
        for line in lines:
            print(line)
        return rc
    items = load()
    s = summary()
    if not items:
        print(tr("No ransomware baits.") + ("" if s["enabled"] else "  " + tr("(turned off:  arx canaries baits place)")))
        return 0
    print(tr("Ransomware baits: {n} · first in their folder: {first} · intact: {intact}",
             n=s["baits"], first=s["first"], intact=s["intact"]))
    for c in sorted(items, key=lambda c: c["path"]):
        marks = ("1º " if c.get("first") else "   ") + (
            "" if _intact(c) else tr("(its disk or folder is not here now)") if _away(c)
            else tr("(touched or moved: put right at the next pass)"))
        print(f"  {marks} {printable(c['path'])}")
    return 0

