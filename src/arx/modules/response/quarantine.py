"""Arx · response · quarantine: la cuarentena: apartar, tapar, devolver y olvidar lo apartado (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import secrets
import stat
import subprocess
import sys
import time

from arx import config, i18n, runcmd
from arx.i18n import tr
from arx.modules import procsig
from arx.redact import printable
from arx.modules.response import _base, actuators, confinement, ending, policy, vault
from arx.statelock import serialized
from arx.modules import sameinode, treeops


_ZEROS = bytes(1 << 20)


class _TooBig(Exception):
    """Lo copiado ya pasa del tope por fichero (un sistema de ficheros sin SEEK_DATA que devuelve los huecos como
    datos, o un fichero que crece mientras se copia)."""


HASH_CPU_S = 5.0   # tercera ronda (O-N8): lo más que se gasta en el sha256 entero de UN fichero (CPU)


class _Hashes:
    """El sha256 del contenido entero (huecos incluidos, como ceros) mientras quepa en su presupuesto de CPU, y el de
    los tramos con datos y su posición, siempre (por si el entero no llega). `full` es None si se pasó del tope."""

    def __init__(self, budget: float | None = HASH_CPU_S):
        self.full, self.sparse = hashlib.sha256(), hashlib.sha256()
        self.deadline = None if budget is None else time.process_time() + budget

    def _check(self):
        if self.full is not None and self.deadline is not None and time.process_time() > self.deadline:
            self.full = None

    def zeros(self, n: int) -> None:
        if self.full is not None:
            while n > 0 and self.full is not None:
                k = min(len(_ZEROS), n)
                self.full.update(memoryview(_ZEROS)[:k])
                n -= k
                self._check()

    def data(self, off: int, chunk: bytes) -> None:
        if self.full is not None:
            self.full.update(chunk)
            self._check()
        if chunk.count(0) != len(chunk):
            self.sparse.update(off.to_bytes(8, "little") + chunk)

    def result(self) -> dict:
        return {"sha256": self.full.hexdigest() if self.full is not None else None,
                "sparse_sha256": self.sparse.hexdigest()}


def _copy_sparse(src: int, dst: int, size: int, digest, full_hash: bool = True, limit: int | None = None) -> int:
    """Copia `size` bytes de `src` a `dst` sin escribir los huecos (SEEK_DATA/SEEK_HOLE, y un trozo que es todo ceros
    tampoco se escribe: 03-H11, un fichero disperso de 256 MiB con 4 KiB de datos ocupa 4 KiB en el vault). `digest`:
    un hashlib (el contenido entero, huecos como ceros) o un `_Hashes` (el entero con tope de CPU, y el de los datos).
    Lee por pread. `limit`: lo escrito no pasa de ahí (`_TooBig`). Devuelve los bytes copiados (si el fichero menguó
    mientras, menos)."""
    hashes = digest if isinstance(digest, _Hashes) else None
    seek_data, seek_hole = getattr(os, "SEEK_DATA", None), getattr(os, "SEEK_HOLE", None)
    off, written = 0, 0
    while off < size:
        data_at = off
        if seek_data is not None:
            try:
                data_at = min(os.lseek(src, off, seek_data), size)
            except OSError as e:
                data_at = size if e.errno == errno.ENXIO else off   # ENXIO: de aquí al final, hueco
        if data_at > off:   # el hueco: ceros en el hash, nada en el disco
            if hashes is not None:
                hashes.zeros(data_at - off)
            elif full_hash:
                n = data_at - off
                while n > 0:
                    k = min(len(_ZEROS), n)
                    digest.update(memoryview(_ZEROS)[:k])
                    n -= k
            off = data_at
        if off >= size:
            break
        hole_at = size
        if seek_hole is not None:
            try:
                hole_at = min(max(os.lseek(src, off, seek_hole), off + 1), size)
            except OSError:
                hole_at = size
        while off < hole_at:
            chunk = os.pread(src, min(1 << 20, hole_at - off), off)
            if not chunk:
                os.ftruncate(dst, off)
                return off
            if hashes is not None:
                hashes.data(off, chunk)
            elif full_hash:
                digest.update(chunk)
            if chunk.count(0) != len(chunk):   # lo que es todo ceros se queda en hueco también en la copia
                written += len(chunk)
                if limit is not None and written > limit:
                    raise _TooBig()
                view = memoryview(chunk)
                pos = off
                while view:
                    n = os.pwrite(dst, view, pos)
                    view, pos = view[n:], pos + n
            off += len(chunk)
    os.ftruncate(dst, size)   # el tamaño lógico (y el hueco del final, si lo hay)
    return size


def _sha_fd(fd: int, size: int) -> tuple[str, bool]:
    """(sha256 del contenido entero, False) leído por bloques: lo que se compara con el respaldo."""
    h = hashlib.sha256()
    off = 0
    while off < size:
        chunk = os.pread(fd, min(1 << 20, size - off), off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    return h.hexdigest(), False


def _hash_only(fd: int, size: int, budget: float | None = HASH_CPU_S) -> dict:
    """El hash de lo que no se copia, en streaming y saltando los huecos (tercera ronda, O-N8): el sha256 entero si cabe
    en su presupuesto de CPU (un fichero lógicamente enorme y disperso no puede tener a Arx hasheando ceros una hora);
    el de los tramos con datos, siempre; y el del primer MiB."""
    hashes = _Hashes(budget)
    seek_data, seek_hole = getattr(os, "SEEK_DATA", None), getattr(os, "SEEK_HOLE", None)
    off = 0
    while off < size:
        data_at = off
        if seek_data is not None:
            try:
                data_at = min(os.lseek(fd, off, seek_data), size)
            except OSError as e:
                data_at = size if e.errno == errno.ENXIO else off
        if data_at > off:
            hashes.zeros(data_at - off)
            off = data_at
        if off >= size:
            break
        hole_at = size
        if seek_hole is not None:
            try:
                hole_at = min(max(os.lseek(fd, off, seek_hole), off + 1), size)
            except OSError:
                hole_at = size
        while off < hole_at:
            chunk = os.pread(fd, min(1 << 20, hole_at - off), off)
            if not chunk:
                break
            hashes.data(off, chunk)
            off += len(chunk)
        else:
            continue
        break
    return {**hashes.result(), "head_sha256": hashlib.sha256(os.pread(fd, 1 << 20, 0)).hexdigest()}


def _same_blob(manifest: dict, digest: str, size: int, exclude: str) -> str | None:
    """Una copia que ya está en el vault con ese mismo contenido (para enlazarla en vez de copiarla otra vez)."""
    for q, m in manifest.items():
        if q == exclude or not isinstance(m, dict) or m.get("sha256") != digest or m.get("hash_only") \
                or m.get("link") is not None or not m.get("quarantined_from"):
            continue
        try:
            st = os.stat(q, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size == size and os.path.dirname(q) == str(vault._vault_dir()):
            return q
    return None


_MAGIC_SOURCE = re.compile(r"/proc/\d+/exe|/proc/self/fd/\d+|/dev/fd/\d+")


def _open_evidence(path: str, source: str | None) -> tuple[int, os.stat_result] | None:
    """El descriptor de lo que se va a guardar (03-H4): nunca un `open()` crudo de una ruta que pueda tocar otro.
    `/proc/<pid>/exe` o `/proc/self/fd/N`: el inodo exacto, por su enlace mágico; cualquier otra ruta, por
    `safepath.open_regular` (sin enlaces de usuario, sin abrir lo que no sea un fichero regular)."""
    from arx.modules import safepath
    where = source or path
    if isinstance(where, str) and _MAGIC_SOURCE.fullmatch(where):
        return safepath.open_source(where)
    return safepath.open_regular(where)


class Kept(str):
    """La entrada del vault (su ruta) y cómo quedó lo que había en su sitio (`how`):
      · "moved": salió a la cuarentena (`arx restore` lo devuelve);
      · "copy": solo se copió, nada salió de su sitio (lo que corre desde memoria; o no se pudo quitar);
      · "link": era un enlace y salió él mismo (su destino ni se abrió);
      · "neutralized": no cabía en el vault y había que retirarlo: se quedó en su sitio sin permisos y de root
        (`arx restore` le devuelve su modo y su dueño). Nunca queda vivo y ejecutable. Con `unlinked`, el inodo tenía
        otros nombres (enlaces duros) y ESE nombre se quitó;
      · "renamed": además se apartó en su sitio a un nombre que su lector ignora."""

    how = "moved"
    unlinked = False

    def __new__(cls, value: str, how: str = "moved", unlinked: bool = False):
        obj = str.__new__(cls, value)
        obj.how = how
        obj.unlinked = unlinked
        return obj


def kept_text(q, path: str) -> str:
    """Lo que se dice de una entrada según cómo quedó (`Kept.how`)."""
    how = getattr(q, "how", "moved")
    name = os.path.basename(str(q))
    if how == "neutralized" and getattr(q, "unlinked", False):   # verificación final (N4): ese nombre ya no está
        return tr("{path} could not be kept in the vault: that name was removed, and the file (it has other names) was "
                  "left with no permissions and owned by root (arx restore {q} puts it back)", path=printable(path),
                  q=name)
    if how == "neutralized":
        return tr("{path} could not be kept in the vault: left where it is with no permissions and owned by root, so "
                  "its account can neither run nor read it (arx restore {q} gives them back)", path=printable(path),
                  q=name)
    if how == "renamed":
        return tr("{path} could not be kept in the vault: renamed in place to a name its reader ignores, with no "
                  "permissions and owned by root (arx restore {q} puts it back)", path=printable(path), q=name)
    if how == "copy":
        return tr("copy kept in quarantine: {q}; the file could not be removed from {path}", q=name,
                  path=printable(path))
    return tr("{path} moved to quarantine (arx restore {q} puts it back)", path=printable(path), q=name)


def quarantine_file(path: str, source: str | None = None, remove: bool = True,
                    restorable: bool | None = None, bfp: str | None = None,
                    fd: int | None = None, no_copy: bool = False, persistence: bool = False,
                    hash_budget: float | None = HASH_CPU_S, kind: str | None = None) -> Kept | None:
    """Mueve un fichero al vault en cuarentena (evidencia preservada). Devuelve su entrada (`Kept`).

    `source` es de dónde leerlo si ya no está en `path`: un dropper que se borró a sí mismo solo
    sigue en /proc/<pid>/exe. `fd`, un descriptor ya validado por quien llama (lo cierra él). Lo que
    controla el atacante no debe colgar a Arx: un FIFO en la ruta bloquearía `open()` para siempre, un
    enlace a un dispositivo lo abriría (03-H4), y un fichero enorme llenaría el disco de evidencia (03-H11).

    Un ENLACE en `path` (una unidad habilitada como persistencia: `*.wants/x.service → …`) se pone en cuarentena él
    mismo: su destino se anota y nunca se abre (revisión de la pista: 0.1.2 lo rechazaba y la persistencia se quedaba).
    Lo que no cabe en el vault (tope por fichero contado en bloques de verdad, o la cuota aun liberando copias de solo
    evidencia) deja su hash; si había que retirarlo, se neutraliza en su sitio (`Kept.how`); si no, None.
    `no_copy`: el barrido de una intrusión ya copió su cupo. `persistence`: lo plantado en un sitio que lee root (cron,
    systemd, sudoers.d, profile.d): si es pequeño se copia siempre; si no cabe, se aparta con un nombre que su lector
    ignora (tercera ronda, O-N1). `kind`: el tipo de hallazgo por el que sale de su sitio, para contarlo si lo devuelves."""
    try:   # 0.1.3 (F2): the account action log says Arx did this, not the account whose file it was
        from arx.modules import actionlog
        if remove:   # what Arx leaves: no file there (a copy only changes nothing of it)
            actionlog.note_arx(path, sha=None)
    except Exception as _err:  # noqa: BLE001 - the quarantine goes on; the log then guesses who did it
        from arx.modules import vitals
        vitals.swallowed("response.quarantine_file", _err)
    if fd is None and source is None:
        from arx.modules import safepath
        link = safepath.read_link(path)
        if link is not None:
            return _keep_link(path, link[0], link[1], remove, restorable, bfp, kind)
    own = None
    if fd is None:
        got = _open_evidence(path, source)
        if got is None:
            return None
        own, st = got
        fd = own
    else:
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
    try:
        return _keep(fd, st, path, remove, restorable, bfp, no_copy, persistence, hash_budget, kind)
    except OSError:
        return None
    finally:
        if own is not None:
            os.close(own)


def _stamp(path: str) -> str:
    return f"{_base._now().strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2)}-{os.path.basename(path)[:100]}"


@serialized("state")
def _manifest_put(q, entry: dict) -> None:
    manifest = config.read_json(vault._vault_manifest_path(), {})
    manifest[str(q)] = entry
    config.write_json(vault._vault_manifest_path(), manifest)


def _keep_link(path: str, target: str, lst: os.stat_result, remove: bool, restorable: bool | None,
               bfp: str | None, kind: str | None = None) -> Kept:
    from arx.modules import safepath
    q = vault._vault_dir() / f"q-{_stamp(path)}"
    entry = {"quarantined_from": path, "link": target, "uid": lst.st_uid, "gid": lst.st_gid, "sha256": None,
             "at": _base._iso(_base._now()), **({"bfp": bfp} if bfp else {}), **({"kind": kind} if kind else {})}
    how = "copy"
    if remove and safepath.unlink(path, expect=(lst.st_dev, lst.st_ino)):
        how = "link"
    elif not (remove if restorable is None else restorable):
        entry["copy"] = True
    if remove and how == "copy":
        entry["copy"] = True
    _manifest_put(q, entry)
    return Kept(str(q), how)


ROTATE_KEEP_PER_INCIDENT = 2   # las copias más recientes de cada incidente nunca se rotan


@serialized("state")
def _make_room(need: int, quota: int, bfp: str | None = None) -> int:
    """Para retirar algo que no cabe: las copias de SOLO evidencia más antiguas (lo que corría desde memoria, un minero
    copiado sin quitar nada) se quedan en su hash y salen del vault, hasta que quepa. Nunca un respaldo de lo vigilado
    ni lo que `arx restore` tiene que devolver. Devuelve cuántas se rotaron.

    Tercera ronda (S-D): la cuenta podía provocarlo a demanda para borrar las pruebas de otros incidentes. Ahora nunca
    se rotan las del incidente en curso (`bfp`), cada incidente conserva sus ROTATE_KEEP_PER_INCIDENT copias más
    recientes, y lo rotado se avisa (alto) con qué era."""
    manifest = config.read_json(vault._vault_manifest_path(), {})
    groups: dict[str, list[tuple[str, int, str]]] = {}
    for i, (q, m) in enumerate(manifest.items()):   # el orden del manifiesto desempata (la hora va por segundos)
        if isinstance(m, dict) and m.get("quarantined_from") and m.get("copy") and not m.get("hash_only") \
                and m.get("link") is None and not m.get("neutralized"):
            groups.setdefault(str(m.get("bfp") or m.get("quarantined_from")), []).append((str(m.get("at") or ""), i, q))
    olds = []
    for key, items in groups.items():
        if bfp and key == bfp:
            continue   # las pruebas del incidente que se está conteniendo, nunca
        items.sort()
        olds += items[:-ROTATE_KEEP_PER_INCIDENT] if len(items) > ROTATE_KEEP_PER_INCIDENT else []
    olds.sort()
    rotated = []
    for _at, _i, q in olds:
        if vault.vault_usage(fresh=True) + need <= quota:
            break
        try:
            treeops.remove(q, missing_ok=False)
        except OSError:
            continue
        manifest[q] = {**manifest[q], "hash_only": True, "rotated": _base._iso(_base._now()),
                       "why": tr("rotated out of the vault to make room for something that had to be removed")}
        rotated.append(str(manifest[q].get("quarantined_from")))
    if rotated:
        config.write_json(vault._vault_manifest_path(), manifest)
        _base.record({"kind": "vault_rotated", "sev": "high",
                "detail": tr("{n} evidence-only copies rotated out of the vault", n=len(rotated)),
                "result": rotated[:20]})
    return len(rotated)


@serialized("state")
def _keep(fd: int, st: os.stat_result, path: str, remove: bool, restorable: bool | None,
          bfp: str | None, no_copy: bool = False, persistence: bool = False,
          hash_budget: float | None = HASH_CPU_S, kind: str | None = None) -> Kept | None:
    from arx.modules import safepath, selinux
    quota, cap = vault._vault_limits()
    stamp = _stamp(path)
    meta = {"quarantined_from": path, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
            "size": st.st_size, "at": _base._iso(_base._now()), **({"bfp": bfp} if bfp else {}),
            **({"kind": kind} if kind else {})}
    label = selinux.label_of(fd)  # la del fichero que se leyó, para devolverlo como era
    if label:
        meta["selinux"] = label
    caps = _file_caps(fd)   # tercera ronda (O-N6): sus capacidades vuelven con él (un chown las borra)
    if caps:
        meta["caps"] = caps
    # Revisión de la pista: el tope era por tamaño lógico y `truncate -s 65M` (4 KiB de verdad) dejaba en su sitio una
    # webshell o un dropper. Ahora cuenta lo que ocupa (bloques); el hash, aparte y acotado.
    alloc = st.st_blocks * 512
    # lo pequeño de persistencia se copia siempre; lo demás deja libre la reserva (O-N1)
    small = persistence and alloc <= _base.PERSIST_SMALL and st.st_size <= _base.PERSIST_SMALL
    limit = quota if small else quota - quota // _base.VAULT_RESERVE_FRACTION
    why = None
    if no_copy and not small:
        why = tr("the copy limit of this containment was reached")
    elif alloc > cap:
        why = tr("larger than the per-file limit of the vault ({n} MiB)", n=cap >> 20)
    elif not small and vault.vault_usage() + alloc > limit:
        if remove:
            _make_room(alloc, limit, bfp)
        if vault.vault_usage(fresh=True) + alloc > limit:
            why = tr("the vault is at its quota ({n} MiB)", n=quota >> 20)
    if why is None:
        q = vault._vault_dir() / f"q-{stamp}"
        digest = _Hashes(hash_budget)   # el sha256 entero en streaming, con tope de CPU (tercera ronda, O-N8)
        out = os.open(q, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            size = _copy_sparse(fd, out, st.st_size, digest, limit=cap)
            os.fsync(out)          # la copia, en el disco antes de quitar el original
            config._fsync_dir(q.parent)
        except _TooBig:
            os.close(out)
            treeops.remove(q, missing_ok=False)
            why = tr("larger than the per-file limit of the vault ({n} MiB)", n=cap >> 20)
        except OSError:
            os.close(out)
            treeops.remove(q, missing_ok=False)
            raise
    if why is not None:
        if remove:   # 0.1.2 · límites (L4-6): lo que no cabe se MUEVE sin copiar (mismo montaje), antes que dejarlo
            moved = _move_without_copy(fd, st, path, meta, why, stamp, hash_budget)
            if moved is not None:
                return moved
        return _keep_without_copy(fd, st, path, meta, remove, cap, why, stamp, persistence, hash_budget)
    meta.update(**digest.result(), size=size)
    manifest = config.read_json(vault._vault_manifest_path(), {})
    same = _same_blob(manifest, meta["sha256"], size, str(q)) if meta["sha256"] else None
    if same:   # el mismo contenido ya está: un enlace duro en vez de otra copia (cada entrada sigue con su id)
        os.close(out)
        try:
            treeops.remove(q, missing_ok=False)
            os.link(same, q)
            meta["dedup"] = os.path.basename(same)
        except OSError:
            if not os.path.exists(q):
                return None
    else:
        try:
            vault._usage["n"] += os.fstat(out).st_blocks * 512
        finally:
            os.close(out)
    how = "moved" if remove else "copy"
    # solo una copia (memfd, contenedor, minero): nada salió de su sitio y nada vuelve a él. La ruta puede ser la de
    # dentro de un contenedor: «restaurarla» crearía el binario en el host
    if not (remove if restorable is None else restorable):
        meta["copy"] = True
    # sin seguir enlaces por el camino, y solo si ese nombre sigue siendo lo que se copió (03-H4); si no se pudo, no
    # se dice «en cuarentena»: queda como copia y se avisa
    if remove and not safepath.unlink(path, expect=(st.st_dev, st.st_ino)):
        meta["copy"], how = True, "copy"
        _base.record({"kind": "quarantine_not_removed", "sev": "high", "detail": path,
                "result": tr("a copy was kept, but the file could not be removed from its place (it changed, or the "
                             "path is not safe)")})
    manifest[str(q)] = meta
    config.write_json(vault._vault_manifest_path(), manifest)
    return Kept(str(q), how)


# ── mover sin copiar lo que no cabe en el vault (0.1.2 · límites, L4-6) ─────────────────────────────────────────────
# Lo que pasaba de 64 MiB reales (o no cabía en la cuota) se neutralizaba en su sitio: sin permisos y de root, pero ahí.
# Copiarlo cuesta lo que ocupa y la cuota existe para que la evidencia no llene el disco; pero MOVERLO dentro del mismo
# sistema de ficheros no cuesta nada: un `rename` cambia un nombre de sitio y los bloques son los mismos (ni un byte más
# de disco, ni lectura, ni tiempo). Por orden:
#   1. `rename` al vault, si está en el mismo montaje (un servidor de una sola partición: lo normal);
#   2. FICLONE (reflink) al vault y quitar el nombre: mismo sistema de ficheros por otro montaje (un bind mount, un
#      subvolumen), en Btrfs, XFS con reflink, bcachefs u OCFS2; los bloques se comparten (copy-on-write) y, al quitar
#      el original, son solo de la copia: tampoco ocupa más (ioctl_ficlone(2); entre montajes del mismo superbloque desde
#      Linux 5.18);
#   3. `rename` a una carpeta de cuarentena de root (0700) en la raíz de SU montaje (`<montaje>/.arx-quarantine`), si
#      esa raíz es de root y nadie más puede escribirla (o tiene el bit pegajoso, como /tmp): mismo montaje, sin copiar.
# Además el inodo queda de root y sin permisos (sus otros nombres, si los tiene, ya no sirven). Lo movido no cuenta en
# la cuota (ocupa lo que ya ocupaba) ni se rota nunca. `arx restore` lo devuelve con su dueño y su modo.
# Lo único que no se puede mover sin copiar es lo que vive en un sistema de ficheros de solo lectura, en un fichero
# montado por bind, o bajo una raíz de montaje que escribe otro: ahí sigue la neutralización en su sitio (copiarlo
# exigiría tanto sitio libre como ocupa, que es justo lo que no hay).
FICLONE = 0x40049409
QUARANTINE_DIR = ".arx-quarantine"


def _mount_point_of(fd: int) -> str | None:
    """El punto de montaje del montaje de `fd` (por su mnt_id en fdinfo: sin tocar el sistema de ficheros)."""
    from arx.modules import fusefence
    m = fusefence.mount_of_fd(fd)
    return m["point"] if m and not m.get("foreign_ns") else None


def _mount_quarantine_dir(point: str) -> int | None:
    """La carpeta de cuarentena de root (0700) en la raíz del montaje `point`, abierta; None si esa raíz no es de fiar
    (no es de root, o la puede escribir otro sin bit pegajoso) o la carpeta no es la de Arx, o si cae en un directorio
    de Arx con el disco en reposo."""
    from arx.modules import safepath
    try:
        config.rest_check(os.path.join(point, QUARANTINE_DIR))
    except OSError:
        return None
    rfd = safepath.open_dir(point) if point != "/" else os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    if rfd is None:
        return None
    try:
        config.write_check(os.path.join(point, QUARANTINE_DIR), rfd)
        rst = os.fstat(rfd)
        if rst.st_uid != 0 or (rst.st_mode & 0o022 and not rst.st_mode & stat.S_ISVTX):
            return None
        try:
            os.mkdir(QUARANTINE_DIR, 0o700, dir_fd=rfd)
        except FileExistsError:
            pass
        qfd = os.open(QUARANTINE_DIR, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=rfd)
        qst = os.fstat(qfd)
        if qst.st_uid != 0 or stat.S_IMODE(qst.st_mode) != 0o700 or qst.st_dev != rst.st_dev:
            os.close(qfd)
            return None
        return qfd
    except OSError:
        return None
    finally:
        os.close(rfd)


MOVED_MAX = 512   # revisión L4 (B2): lo apartado sin copiar, como mucho (después, neutralizado en su sitio)
VOLATILE_FS = ("tmpfs", "ramfs", "devtmpfs")


def _copy_xattrs(src_fd: int, dst_fd: int) -> int:
    """Revisión L4 (B2): FICLONE copia los datos, no los atributos: ACL (system.posix_acl_*), capacidades
    (security.capability), etiquetas y user.*. Se copian todos los que se puedan leer. Devuelve cuántos."""
    if not hasattr(os, "listxattr"):
        return 0
    n = 0
    try:
        names = os.listxattr(src_fd)
    except OSError:
        return 0
    for name in names:
        try:
            os.setxattr(dst_fd, name, os.getxattr(src_fd, name))
            n += 1
        except OSError:
            continue
    return n


def _ficlone_into(src_fd: int, vdir: int, name: str) -> tuple[int, int] | None:
    """La copia por reflink en `vdir/name`, con sus atributos: su (dev, ino), o None si no se pudo."""
    import fcntl
    try:
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=vdir)
    except OSError:
        return None
    try:
        fcntl.ioctl(out, FICLONE, src_fd)
        _copy_xattrs(src_fd, out)
        os.fsync(out)
        st = os.fstat(out)
        return (st.st_dev, st.st_ino)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=vdir)
        return None
    finally:
        os.close(out)


def _arx_only(dirfd: int, st: os.stat_result) -> bool:
    """¿Es `st` algo que Arx dejó en esa carpeta suya? Del mismo disco que ella, y en ella no escribe nadie más."""
    top = os.fstat(dirfd)
    return top.st_dev == st.st_dev and top.st_uid in _own_uids() and not top.st_mode & 0o022


def _own_uids() -> tuple[int, ...]:
    return (0, os.geteuid()) if hasattr(os, "geteuid") else (0,)


def _is_shut(st: os.stat_result, meta: dict) -> bool:
    """Como lo dejó Arx al apartarlo: un fichero suyo, sin permisos y del tamaño anotado."""
    return stat.S_ISREG(st.st_mode) and st.st_uid in _own_uids() and stat.S_IMODE(st.st_mode) == 0 \
        and st.st_size == meta.get("size")


@contextlib.contextmanager
def _pinned(path: str):
    """(directorio, nombre, stat, descriptor o None) de lo que hay en `path`, sin seguir enlaces, o None. Mientras dura, su
    inodo no puede pasar a otro fichero (el descriptor, O_PATH, no lo abre)."""
    from arx.modules import safepath
    hit = safepath.open_parent(path)
    if hit is None:
        yield None
        return
    dfd, name = hit
    fd = None
    try:
        try:
            if safepath.O_PATH:
                fd = os.open(name, safepath.O_PATH | safepath.NOFOLLOW | safepath.CLOEXEC, dir_fd=dfd)
            st = os.fstat(fd) if fd is not None else os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            st = None
        yield (dfd, name, st, fd) if st is not None else None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dfd)


def _handle_of(held) -> dict | None:
    dfd, name, _st, fd = held
    return sameinode.handle(fd) if fd is not None else sameinode.handle(dfd, name)


def _content_is(dfd: int, name: str, st: os.stat_result, digest, most: int | None = None) -> bool:
    """¿Tiene ESE fichero (o sus primeros `most` octetos) el sha256 anotado? Sin uno anotado, no se sabe: no."""
    if not digest:
        return False
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    except OSError:
        return False
    try:
        now = os.fstat(fd)
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            return False
        h, left = hashlib.sha256(), most
        while left != 0 and (chunk := os.read(fd, 1 << 20 if left is None else min(left, 1 << 20))):
            h.update(chunk)
            left = None if left is None else left - len(chunk)
        return h.hexdigest() == digest
    except OSError:
        return False
    finally:
        os.close(fd)


def _as_noted(dfd: int, name: str, st: os.stat_result, meta: dict) -> bool:
    """¿Tiene lo que Arx apartó el contenido anotado entonces? El entero; si no cupo en su presupuesto, el primer MiB. De
    uno sin ninguno, basta lo demás que se comprueba."""
    if meta.get("sha256"):
        return _content_is(dfd, name, st, meta["sha256"])
    return not meta.get("head_sha256") or _content_is(dfd, name, st, meta["head_sha256"], 1 << 20)


def _hashed(meta: dict) -> bool:
    return bool(meta.get("sha256") or meta.get("head_sha256"))


def _not_sure(path: str, dest: str, meta: dict) -> str:
    return tr("Arx cannot be sure that {path} is still the file it set aside: it was left as it is. If it is, put it back by "
              "hand: {dest}, mode {mode}, owner {uid}:{gid}", path=printable(path), dest=printable(dest),
              mode=f"{int(meta.get('mode', 0o600)):04o}", uid=int(meta.get("uid", 0)), gid=int(meta.get("gid", 0)))


def _neutralized_here(held, meta: dict) -> tuple[int, int] | None:
    """(dev, ino) de ahora si lo que hay en `held` es lo que Arx neutralizó; si no, None."""
    if held is None:
        return None
    dfd, name, st, _fd = held
    known = sameinode.same(st, meta.get("dev"), meta.get("ino"), meta.get("handle"),
                           lambda: _handle_of(held),
                           lambda: _is_shut(st, meta) and _content_is(dfd, name, st, meta.get("sha256")))
    return (st.st_dev, st.st_ino) if known else None


def _open_by_handle(mount_fd: int, handle: dict) -> int | None:
    """El inodo de un file handle (open_by_handle_at, O_PATH), o None."""
    if not (sys.platform.startswith("linux") and isinstance(handle, dict)):
        return None
    import ctypes
    try:
        raw = bytes.fromhex(str(handle.get("bytes")))
        buf = ctypes.create_string_buffer(len(raw).to_bytes(4, sys.byteorder)
                                          + int(handle.get("type")).to_bytes(4, sys.byteorder, signed=True) + raw)
        fd = ctypes.CDLL(None, use_errno=True).open_by_handle_at(mount_fd, buf, getattr(os, "O_PATH", 0))
        return fd if fd >= 0 else None
    except (OSError, AttributeError, ValueError, TypeError):
        return None


def _relink_by_handle(dirfd: int, name: str, handle: dict, ino: int) -> tuple[int, int] | None:
    """Le vuelve a dar `name` (en `dirfd`) al fichero de ese handle, si es el inodo `ino` (linkat con AT_EMPTY_PATH): su
    (dev, ino) de ahora, o None. El disco lo pone el directorio y la generación va en el handle."""
    fd = _open_by_handle(dirfd, handle)
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if st.st_ino != ino:
            return None
        import ctypes
        at_empty_path = 0x1000
        done = ctypes.CDLL(None, use_errno=True).linkat(fd, b"", dirfd, os.fsencode(name), at_empty_path) == 0
        return (st.st_dev, st.st_ino) if done else None
    except OSError:
        return None
    finally:
        os.close(fd)


_EMPTY = "vault-empty"


_HOST_NS = r"""
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
op, src, target, other = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
dev, ino = int(sys.argv[5]), int(sys.argv[6])
if other:   # el espacio de montajes de PID 1: lo que se monta ahí lo ve todo el sistema (y llega al del servicio)
    fd = os.open("/proc/1/ns/mnt", os.O_RDONLY)
    if libc.setns(fd, 0x20000) != 0:
        sys.exit(3)
    os.chdir("/")
t = os.fsencode(target)
if op == "mount":
    # por el inodo, no por el texto: O_PATH sin seguir enlaces, se comprueba que es ESE fichero y se monta encima de
    # su descriptor (/proc/self/fd/N); un enlace o un cambio de nombre en medio no lleva el tapado a otro sitio
    fd = os.open(target, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != (dev, ino):
        sys.exit(7)
    if libc.mount(os.fsencode(src), os.fsencode(f"/proc/self/fd/{fd}"), None, 4096, None) != 0:
        sys.exit(4)
    if libc.mount(None, t, None, 4096 | 32 | 1, None) != 0:
        libc.umount2(t, 2 | 8)
        sys.exit(5)
elif libc.umount2(t, 8) != 0:   # UMOUNT_NOFOLLOW
    sys.exit(6)
"""


def _host_mount(op: str, target: str, src: str = "", expect: tuple[int, int] = (0, 0)) -> bool:
    """Revisión L4 ronda 2 (N3): montar (o desmontar) en el espacio de montajes de PID 1, no en el del servicio. Con
    ReadOnlyPaths=, systemd da al servicio su propio espacio en propagación «slave»: lo montado ahí no lo veía nadie
    más, y fuera el fichero seguía ejecutándose. Un proceso auxiliar de un solo hilo entra (setns) y lo hace; lo que se
    monta en el de PID 1 llega también al del servicio."""
    try:
        other = os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
    except OSError:
        other = False
    try:
        r = runcmd.run([sys.executable, "-I", "-S", "-c", _HOST_NS, op, src, target, "1" if other else "0",
                            str(int(expect[0])), str(int(expect[1]))],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _is_dir_safe(path: str) -> bool:
    """¿Es un directorio? Por el trabajador con plazo (la raíz de otro proceso puede estar en su FUSE: ronda 2, N8)."""
    from arx.modules import fsworker
    st = fsworker.stat(path)
    return bool(st) and stat.S_ISDIR(st["mode"])


def _overmount(path: str, st: os.stat_result) -> bool:
    """Revisión L4 (punto 9 de L4-6): lo que no se puede mover ni cambiar (un sistema de ficheros de solo lectura) se
    tapa sin copiar: se monta encima, en solo lectura, un fichero vacío de root sin permisos. Quien abra esa ruta ve
    eso; el original sigue intacto debajo (evidencia) y `arx restore` lo destapa (umount). Solo root y en Linux; en el
    espacio de montajes de todo el sistema (ronda 2, N3)."""
    if not (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    run = config.run_dir()
    if run is None:
        return False
    try:
        os.makedirs(run, mode=0o700, exist_ok=True)
        empty = os.path.join(run, _EMPTY)
        fd = os.open(empty, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0)
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0)
        os.close(fd)
    except OSError:
        return False
    return _host_mount("mount", path, empty, (st.st_dev, st.st_ino))


def _covered_is(dest: str, st: os.stat_result, meta: dict) -> bool:
    """¿Es `st` (en `dest`) lo que Arx tapó? Su disco es de solo lectura: con otro número de disco, además del inodo tienen
    que seguir igual su modo, dueño, tamaño y principio. Todo por el trabajador con plazo."""
    from arx.modules import fsworker

    def as_it_was() -> bool:
        if (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_size) != tuple(
                meta.get(k) for k in ("mode", "uid", "gid", "size")) or not meta.get("head_sha256"):
            return False
        got = fsworker.read(dest, 1 << 20, follow=False)
        return got is not None and (got[0].get("st") or {}).get("ino") == st.st_ino \
            and hashlib.sha256(got[1]).hexdigest() == meta["head_sha256"]
    return sameinode.same(st, meta.get("dev"), meta.get("ino"), meta.get("handle"), lambda: fsworker.handle(dest),
                          as_it_was)


def _by_network(path: str) -> bool:
    """¿Pasa la ruta por un sistema de ficheros de red, o por uno que se monta al tocarlo? Por su texto, sin tocar nada."""
    from arx.modules import fusefence
    norm = os.path.normpath(path)
    over = [m for m in fusefence.mounts() if fusefence.under(norm, m["point"])]
    top = max(reversed(over), key=lambda m: len(m["point"]), default={})      # en un mismo punto, el último es el de encima
    return top.get("fstype") == "autofs" or any(str(m.get("fstype") or "").startswith(fusefence.NETWORK_FS) for m in over)


def _seen_as_left(meta: dict) -> tuple[str, dict] | None:
    """(clave, identificador) de lo que movió o cerró una entrada que no lo lleva, si su disco y su inodo son los anotados y
    está como lo dejó Arx. Antes de abrir nada lo mira el trabajador con plazo. Lo de la red no se toca: su servidor puede no
    contestar."""
    from arx.modules import fsworker
    dest = str(meta.get("quarantined_from") or "")
    if meta.get("overmounted"):   # lo apunta `reapply_overmounts`, con lo de debajo a la vista
        return None
    copy = "copy_" if meta.get("move") == "reflink" else ""
    if meta.get(copy + "handle") or not (meta.get("moved") or meta.get("neutralized")):
        return None
    if meta.get("moved"):
        names = [meta.get("moved_to")]
    else:
        names = [meta.get("renamed_to"), dest, *(meta.get("other_names") or ())]
    for name in names:
        if not isinstance(name, str) or not name.startswith("/") or _by_network(name):
            continue
        was = fsworker.stat(name, follow=False)   # None también si su montaje no es de fiar o no contesta
        if was is None or (was["dev"], was["ino"]) != (meta.get(copy + "dev"), meta.get(copy + "ino")):
            continue
        with _pinned(name) as held:
            if held is None:
                continue
            dfd, _base_name, st, _fd = held
            if (st.st_dev, st.st_ino) != (meta.get(copy + "dev"), meta.get(copy + "ino")) or \
                    not (_arx_only(dfd, st) if copy else _is_shut(st, meta)):
                continue
            fh = _handle_of(held)
            return (copy + "handle", fh) if fh else None
    return None


def note_vault_handles() -> int:
    """Al arrancar el servicio, en su hilo: a lo que apartó una versión anterior se le apunta el identificador que le da su
    sistema de ficheros, mientras su disco siga con el número anotado (después ya no se sabría si es él). Lo tapado, en
    `reapply_overmounts`. Devuelve cuántas."""
    found = {}
    for q, meta in (config.read_json(vault._vault_manifest_path(), {}) or {}).items():
        if isinstance(meta, dict) and (got := _seen_as_left(meta)):
            found[q] = (meta, *got)
    return _note_handles(found)


def _note_handles(found: dict[str, tuple[dict, str, dict]]) -> int:
    """Apunta en el manifiesto {copia: (entrada que se miró, clave, identificador)}. Se mira sin el cerrojo: la entrada que
    alguien haya devuelto o cambiado mientras tanto se deja."""
    if not found:
        return 0
    n = 0
    with config.locked():
        manifest = config.read_json(vault._vault_manifest_path(), {}) or {}
        for q, (meta, key, fh) in found.items():
            if manifest.get(q) == meta:
                manifest[q] = {**meta, key: fh}
                n += 1
        if n:
            config.write_json(vault._vault_manifest_path(), manifest)
    return n


def reapply_overmounts() -> int:
    """Al arrancar el servicio (revisión L4 ronda 3): lo que el vault dice «tapado» y ya no lo está (un reinicio del
    equipo deshace los montajes) se vuelve a tapar si sigue siendo ESE fichero; si no, se avisa. A lo que tapó una versión
    anterior se le apunta de paso su identificador: una vez tapado ya no se ve."""
    from arx.modules import fsworker, fusefence
    n = 0
    found = {}
    fusefence.invalidate()
    for q, meta in (config.read_json(vault._vault_manifest_path(), {}) or {}).items():
        if not (isinstance(meta, dict) and meta.get("overmounted") and meta.get("quarantined_from")):
            continue
        dest = str(meta["quarantined_from"])
        m = fusefence.mount_for(dest)
        if m and m.get("point") == os.path.normpath(dest) and str(m.get("root", "")).endswith(_EMPTY):
            continue
        st = fsworker.stat(dest, follow=False)
        now = os.stat_result((st["mode"], st["ino"], st["dev"], st["nlink"], st["uid"], st["gid"], st["size"], 0, 0,
                              0)) if st is not None else None
        same = now is not None and _covered_is(dest, now, meta)
        doubt = now is not None and not same and not meta.get("head_sha256") and sameinode.unsure(
            now, meta.get("ino"), meta.get("handle"), lambda: fsworker.handle(dest))
        fh = fsworker.handle(dest) if same and not meta.get("handle") and not _by_network(dest) else None
        if same and _overmount(dest, now):
            n += 1
            if fh:
                found[q] = (meta, "handle", fh)
            continue
        _base.record({"kind": "evidence_overmount_lost", "sev": "high", "detail": dest,
                "result": tr("what Arx had covered on a read-only filesystem is no longer covered and could not be "
                             "covered again ({why}): review it", why=tr("the mount failed") if same
                             else tr("Arx cannot be sure it is the same file") if doubt
                             else tr("it is no longer the same file"))})
    _note_handles(found)
    return n


def _unovermount(path: str) -> bool:
    """Quita lo que `_overmount` puso encima de `path` (solo si lo que hay montado ahí es el fichero vacío de Arx)."""
    from arx.modules import fusefence
    fusefence.invalidate()
    m = fusefence.mount_for(path)
    if not m or m.get("point") != os.path.normpath(path) or not str(m.get("root", "")).endswith(_EMPTY):
        return False
    return _host_mount("umount", path)


def _move_without_copy(fd: int, st: os.stat_result, path: str, meta: dict, why: str, stamp: str,
                       hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    """Lo que no cabe en el vault, fuera de su sitio sin copiar (ver arriba). None si no se pudo (el que llama lo
    neutraliza en su sitio)."""
    from arx.modules import fusefence, safepath
    if not isinstance(path, str) or not path.startswith("/") or _MAGIC_SOURCE.fullmatch(path) \
            or fusefence.risky(path) is not None:
        return None
    if st.st_nlink > 1 and st.st_uid == 0:
        return None   # de root con otros nombres: puede ser de otro (la regla de `_keep_without_copy`)
    if sum(1 for e in (config.read_json(vault._vault_manifest_path(), {}) or {}).values()
           if isinstance(e, dict) and e.get("moved")) >= MOVED_MAX:
        return None   # revisión L4 (B2): con tope; lo que pase, neutralizado en su sitio
    expect = (st.st_dev, st.st_ino)
    entry = {**meta, **_hash_only(fd, st.st_size, hash_budget), "moved": True, "why": why, "dev": st.st_dev,
             "ino": st.st_ino}
    if st.st_nlink > 1:
        entry["other_names"] = _other_names(path, st)
    name = f"m-{stamp}"
    try:
        config.rest_check(vault._vault_dir())   # se escribe por descriptor: la barrera del reposo, aquí
    except OSError:
        return None
    vdir = os.open(vault._vault_dir(), os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            config.write_check(str(vault._vault_dir() / name), vdir)   # el directorio abierto, el de ahora
        except OSError:
            return None
        how = safepath.move_out(path, expect, vdir, name)
        where = str(vault._vault_dir() / name)
        clone = _ficlone_into(fd, vdir, name) if how == "xdev" else None
        if how == "ok":
            entry["move"] = "rename"
            entry["handle"] = sameinode.handle(vdir, name)
        elif clone:
            entry["move"] = "reflink"
            entry["copy_dev"], entry["copy_ino"] = clone
            entry["copy_handle"] = sameinode.handle(vdir, name)
            if not safepath.unlink(path, expect=expect):
                entry["copy"] = True   # la copia (sin coste) queda; el original no se pudo quitar
        elif how == "xdev":
            from arx.modules import fusefence
            m = fusefence.mount_of_fd(fd)
            if m is None or m.get("fstype") in VOLATILE_FS:
                return None   # revisión L4 (B2): en un tmpfs se perdería con el arranque (y ocupa memoria)
            point = _mount_point_of(fd)
            qfd = _mount_quarantine_dir(point) if point else None
            if qfd is None:
                return None
            try:
                if safepath.move_out(path, expect, qfd, name) != "ok":
                    return None
                entry["handle"] = sameinode.handle(qfd, name)
            finally:
                os.close(qfd)
            entry["move"] = "mount"
            where = os.path.join(point, QUARANTINE_DIR, name)
        else:
            return None
    finally:
        os.close(vdir)
    entry["moved_to"] = where
    try:   # el inodo, de root y sin permisos (también para sus otros nombres); su modo y dueño quedan anotados
        try:
            os.fchown(fd, 0, 0)
        except PermissionError:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                raise
        os.fchmod(fd, 0)
    except OSError:
        pass
    q = vault._vault_dir() / name
    _manifest_put(q, entry)
    _base.record({"kind": "evidence_moved", "sev": "med", "detail": path,
            "result": tr("it did not fit in the vault ({why}): moved without copying to {where} (same filesystem, no "
                         "extra disk), with no permissions and owned by root; arx restore {q} puts it back", why=why,
                         where=printable(where), q=os.path.basename(str(q)))})
    return Kept(str(q), "copy" if entry.get("copy") else "moved")


def _keep_without_copy(fd: int, st: os.stat_result, path: str, meta: dict, remove: bool, cap: int, why: str,
                       stamp: str, persistence: bool = False, hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    """Lo que no cabe: su hash (acotado) y sus metadatos. Si había que retirarlo, se neutraliza por su descriptor:
    sin permisos y de root (su modo y dueño quedan anotados: `arx restore` se los devuelve). Nunca queda en su sitio
    vivo y ejecutable para su cuenta.

    Revisión de la pista (S-B): con un `ln` la cuenta subía nlink a 2 y ya nada se neutralizaba. Un inodo de la cuenta
    (no de root) con otros nombres se neutraliza igual (el modo es del inodo: vale para todos sus nombres) y además se
    quita ESTE nombre (unlink del mismo inodo); los otros nombres del mismo directorio quedan anotados para que
    `arx restore` lo devuelva. Uno de root con otros nombres no se toca (puede ser de otro): se avisa."""
    from arx.modules import safepath
    known = sameinode.handle(fd) if remove else None
    entry = {**meta, **_hash_only(fd, st.st_size, hash_budget), "hash_only": True, "why": why,
             "dev": st.st_dev, "ino": st.st_ino, **({"handle": known} if known else {})}
    neutralized = False
    if remove and (st.st_nlink == 1 or st.st_uid != 0):
        if st.st_nlink > 1:
            entry["other_names"] = _other_names(path, st)
        try:
            try:
                os.fchown(fd, 0, 0)
            except PermissionError:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    raise
            os.fchmod(fd, 0)
            neutralized = True
        except OSError as e:
            neutralized = False
            # revisión L4 (punto 9 de L4-6): en un sistema de ficheros de solo lectura ni se mueve ni se cambia: se
            # tapa montando encima un fichero vacío de root, en solo lectura; el original queda intacto debajo
            if e.errno == errno.EROFS and _overmount(path, st):
                neutralized = True
                entry["overmounted"] = True
        if neutralized and not entry.get("overmounted") and st.st_nlink > 1 \
                and safepath.unlink(path, expect=(st.st_dev, st.st_ino)):
            entry["unlinked"] = True
        elif neutralized and not entry.get("overmounted") and (persistence or st.st_uid == 0):
            # Tercera ronda (O-N1): el modo 0 no detiene a root, y root es quien lee cron, systemd, sudoers.d o
            # profile.d. Se aparta en su mismo directorio a un nombre que esos lectores ignoran (empieza por «.»,
            # lleva «.» y acaba en «~»: cron, sudo, *.sh y los sufijos de systemd lo descartan) y se comprueba
            hidden = safepath.hide_in_place(path, (st.st_dev, st.st_ino))
            if hidden:
                entry["renamed_to"] = hidden
                entry["effect"] = _check_removed(path)
    elif remove:
        _base.record({"kind": "evidence_not_neutralized", "sev": "high", "detail": path,
                "result": tr("it did not fit in the vault ({why}) and it is owned by root with other names (hard "
                             "links): not touched, review it", why=why)})
    if neutralized:
        q = vault._vault_dir() / f"n-{stamp}"
        entry["neutralized"] = True
    else:
        q = vault._vault_dir() / f"h-{stamp}"
        entry["copy"] = True
    _manifest_put(q, entry)
    if neutralized and entry.get("renamed_to"):
        ok = entry.get("effect") in (None, "gone", "not-found")
        _base.record({"kind": "evidence_neutralized", "sev": "high" if ok else "crit", "detail": path,
                "result": tr("it did not fit in the vault ({why}): renamed in place to {name}, a name its reader "
                             "ignores, with no permissions and owned by root; arx restore {q} puts it back",
                             why=why, name=os.path.basename(entry["renamed_to"]), q=os.path.basename(str(q)))
                + ("" if ok else tr(" · CHECK IT: its reader still has it loaded ({effect})",
                                    effect=str(entry.get("effect"))))})
        return Kept(str(q), "renamed")
    if neutralized:
        _base.record({"kind": "evidence_neutralized", "sev": "high", "detail": path,
                "result": tr("it did not fit in the vault ({why}): that name was removed, and the file (it has other "
                             "names) was left with no permissions and owned by root; arx restore {q} puts it back",
                             why=why, q=os.path.basename(str(q))) if entry.get("unlinked") else
                tr("it did not fit in the vault ({why}): left where it is with no permissions and owned by "
                   "root, so its account can neither run nor read it; arx restore {q} gives them back",
                   why=why, q=os.path.basename(str(q)))})
        return Kept(str(q), "neutralized", unlinked=bool(entry.get("unlinked")))
    _base.record({"kind": "evidence_hash_only", "sev": "high" if remove else "med", "detail": path,
            "result": tr("only its hash and metadata were kept ({why}); the file was not moved", why=why)})
    return None


_SYSTEMD_UNIT_DIRS = ("/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/",
                      "/lib/systemd/system/", "/usr/local/lib/systemd/system/", "/etc/systemd/user/")


def _check_removed(path: str) -> str:
    """Después de apartar algo: ¿su lector lo ha dejado? Una unidad de systemd: se recarga y su LoadState tiene que ser
    «not-found» (si sigue «loaded», se dice). Lo demás: que el nombre ya no exista."""
    if os.path.lexists(path):
        return "still-there"
    if os.path.dirname(path) + "/" in _SYSTEMD_UNIT_DIRS and runcmd.tool("systemctl"):   # una unidad, no un drop-in
        unit = os.path.basename(path)
        if not re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|timer|socket|path|mount|automount|target|"
                            r"slice|scope|swap|device)", unit):
            return "gone"
        try:
            runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60)
            r = runcmd.run(["systemctl", "show", "-p", "LoadState", "--value", unit], capture_output=True,
                               text=True, timeout=15)
            return (r.stdout or "").strip() or "?"
        except (OSError, subprocess.TimeoutExpired):
            return "?"
    return "gone"


def _file_caps(fd: int) -> str | None:
    """Las capacidades de fichero (security.capability) en base64, o None. El fchown que neutraliza las borra."""
    if not hasattr(os, "getxattr"):
        return None
    try:
        import base64
        return base64.b64encode(os.getxattr(fd, "security.capability")).decode("ascii")
    except OSError:
        return None


def _caps_bytes(meta: dict) -> bytes | None:
    try:
        import base64
        return base64.b64decode(meta["caps"]) if meta.get("caps") else None
    except (ValueError, TypeError):
        return None


def _other_names(path: str, st: os.stat_result, limit: int = 4096) -> list[str]:
    """Los otros nombres de ese mismo inodo en su directorio (lo habitual de un `ln` del atacante), para devolverlo."""
    d, base = os.path.dirname(path), os.path.basename(path)
    out = []
    try:
        with os.scandir(d) as it:
            for n, e in enumerate(it):
                if n >= limit or len(out) >= 16:
                    break
                try:
                    est = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if e.name != base and (est.st_dev, est.st_ino) == (st.st_dev, st.st_ino):
                    out.append(os.path.join(d, e.name))
    except OSError:
        pass
    return out


def list_quarantine() -> list[dict]:
    manifest = config.read_json(vault._vault_manifest_path(), {})
    out = []
    for q, m in manifest.items():
        if not (isinstance(m, dict) and m.get("quarantined_from")):
            continue
        item = {"id": os.path.basename(q), "origin": m.get("quarantined_from"), "sha256": m.get("sha256"),
                "at": m.get("at"), "copy": bool(m.get("copy")), "bfp": m.get("bfp")}
        if m.get("link") is not None:
            item["link"] = m["link"]
        if m.get("neutralized"):
            item["neutralized"] = True
            if m.get("renamed_to"):
                item["renamed_to"] = m["renamed_to"]
            if m.get("unlinked"):
                item["unlinked"] = True
        elif m.get("hash_only"):
            item.update(hash_only=True, size=m.get("size"))
        if m.get("moved"):   # L4-6: movido sin copiar
            item.update(moved_to=m.get("moved_to"), size=m.get("size"))
        out.append(item)
    return out


def forget_quarantined(qid: str) -> str | None:
    """`arx restore --forget <id>` (la palabra la verifica el llamador): la entrada sale del vault y su copia se borra
    (libera sitio). Lo puesto en cuarentena ya no se podrá devolver; lo neutralizado se queda como está."""
    with config.locked():
        manifest = config.read_json(vault._vault_manifest_path(), {})
        q = next((k for k, m in manifest.items()
                  if os.path.basename(k) == qid and isinstance(m, dict) and m.get("quarantined_from")), None)
        if q is None:
            return None
        meta = manifest.pop(q)
        try:
            treeops.remove(str(meta.get('moved_to') or q) if meta.get('moved') else q, missing_ok=False)   # L4-6: donde se movió
        except OSError:
            pass
        config.write_json(vault._vault_manifest_path(), manifest)
    vault._usage["t"] = None
    _base.record({"kind": "quarantine_forgotten", "sev": "med", "detail": meta.get("quarantined_from"), "result": qid})
    return tr("{q} forgotten: it is no longer in the vault", q=qid)


def restore_done(done) -> bool:
    """¿Volvió a su sitio? Todo mensaje de una restauración hecha empieza por «restored» (en los dos idiomas)."""
    return i18n.starts(done, "restored")


def _not_restored(dest: str, e: OSError) -> str:
    from arx.modules import safepath
    return tr("could not restore {dest} ({strerror})", dest=printable(dest), strerror=tr(
        "the path goes through a link someone else controls") if isinstance(e, safepath.UnsafePath) else e.strerror)


def _named(e: dict, qid: str) -> bool:
    """¿Dice esa línea del registro que lo hecho dejó esta entrada en la cuarentena? Por lo que Arx contó que hizo; no por
    `detail`, que puede llevar el nombre de un fichero ajeno."""
    return any(qid in str(e.get(k) or "") for k in ("status", "result"))


def _kind_on_record(qid: str, meta: dict) -> str | None:
    """El tipo de hallazgo por el que Arx apartó un fichero cuya entrada no lo lleva (las anteriores a que se guardara),
    según las líneas selladas del registro: el incidente o la acción que nombra la entrada; si no, el incidente de su
    misma huella; si no, los de esa misma ruta de antes de apartarlo, si todos son de un tipo. None si no consta."""
    from arx import kinds
    from arx.modules import logchain
    log, acted = _base._incidents_path(), ("tier2_executed", "ai_action")
    path, bfp, at = meta.get("quarantined_from"), meta.get("bfp"), str(meta.get("at") or "")

    def same_path(e: dict) -> bool:
        target = e.get("target")
        return bool(path) and isinstance(target, dict) and target.get("path") == path and str(e.get("at") or "") <= at

    def same_mark(e: dict) -> bool:
        return bool(bfp) and bfp in (e.get("fp"), e.get("bfp"))

    def only(found: list[dict]) -> str | None:
        of = {e.get("finding_kind") for e in found}
        kind = of.pop() if len(of) == 1 else None
        return kind if isinstance(kind, str) and kind in kinds.FINDING_KINDS else None

    found = logchain.records(log, ("incident", *acted), pick=lambda e: _named(e, qid) or (
        e.get("kind") == "incident" and (same_mark(e) or same_path(e))))
    incidents = [e for e in found if e.get("kind") == "incident"]
    if kind := only([e for e in incidents if _named(e, qid)]):
        return kind
    did = next((e for e in found if e.get("kind") in acted), None)
    if did is not None:   # la acción que autorizó una persona, o la de la IA: el tipo lo dice su incidente
        key = "fp" if did.get("fp") else "detail"
        if did.get(key) and (kind := only(logchain.records(log, ("incident",), pick=lambda e: e.get(key) == did[key]))):
            return kind
    return only([e for e in incidents if same_mark(e)]) or only([e for e in incidents if same_path(e)])


def restore_quarantined(qid: str, by_hand: bool = False) -> str | None:
    """Devuelve un fichero de la cuarentena a su sitio (la palabra la verifica el llamador).

    Nunca pisa lo que haya ahora en esa ruta. None si no hay nada con ese id. `by_hand`: lo pide una persona, por su id:
    cuenta como deshecho en las métricas, por su tipo o, si no consta en ninguna parte, aparte (metrics.compute). Lo que
    devuelve una orden de Arx que se deshace a sí misma no.
    """
    from arx.modules import safepath
    with config.locked():
        manifest = config.read_json(vault._vault_manifest_path(), {})
        q = next((k for k, m in manifest.items()
                  if os.path.basename(k) == qid and m.get("quarantined_from")), None)
        if q is None:
            return None
        meta = manifest[q]
        dest = meta["quarantined_from"]
        if meta.get("overmounted"):   # tapado con un montaje encima (solo lectura): se destapa
            if not _unovermount(dest):
                return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
        elif meta.get("neutralized"):   # se quedó en su sitio sin permisos: se le devuelven su modo y su dueño
            done = _unneutralize(dest, meta)
            if done is not None:
                return done
        elif meta.get("moved") and not meta.get("copy"):   # L4-6: se movió sin copiar: vuelve con un rename
            done = _move_back(dest, meta)
            if done is not None:
                return done
        elif meta.get("hash_only"):   # 03-H11: no cupo; nada se movió y no hay copia que devolver
            return tr("{dest}: only its hash was kept ({why}); the file was never moved, so nothing goes back",
                      dest=printable(dest), why=str(meta.get("why") or "?"))
        elif meta.get("copy"):
            return tr("{dest}: this is only an evidence copy; nothing was removed, so nothing goes back",
                      dest=printable(dest))
        elif os.path.lexists(dest):
            return tr("{dest} already exists: not overwritten. Move it first if you want this one "
                      "back", dest=printable(dest))
        elif meta.get("link") is not None:   # un enlace en cuarentena vuelve como enlace, con su dueño
            if not safepath.make_link(dest, str(meta["link"]), owner=vault._restore_owner(dest, meta)):
                return tr("could not restore {dest} ({strerror})", dest=printable(dest),
                          strerror=tr("the path goes through a link someone else controls"))
        else:
            mode = int(meta.get("mode", 0o600))
            try:
                with open(q, "rb") as src:
                    # sin seguir enlaces y con el modo sobre el propio descriptor: el directorio puede ser de
                    # www-data. Vuelve con su dueño y su etiqueta de entonces (W9)
                    safepath.create(dest, src, mode, owner=vault._restore_owner(dest, meta),
                                    label=vault._restore_label(dest, meta, mode), caps=_caps_bytes(meta))
                treeops.remove(q, missing_ok=False)   # solo cuando lo devuelto ya está entero en el disco
            except OSError as e:
                return _not_restored(dest, e)
        del manifest[q]
        config.write_json(vault._vault_manifest_path(), manifest)
    done = tr("restored to {dest}", dest=printable(dest))
    kind = meta.get("kind")
    if not kind and by_hand:
        try:
            kind = _kind_on_record(qid, meta)
        except Exception as _err:  # noqa: BLE001 - ya está devuelto: sin tipo, se cuenta aparte
            from arx.modules import vitals
            vitals.swallowed("response._kind_on_record", _err)
    if meta.get("bfp"):  # E5: lo devolviste tú; si el mismo fichero vuelve a aparecer, se avisa sin moverlo
        from arx.ai import decisions
        decisions.record_reverted(meta["bfp"], "restore", detail=dest, kind=kind)
    _base.record({"kind": "quarantine_restored", "detail": dest, "result": done,
                  **({"finding_kinds": [kind] if kind else []} if kind or by_hand else {})})
    return done


def _move_back(dest: str, meta: dict) -> str | None:
    """Devuelve a su sitio lo que `_move_without_copy` apartó (un rename si es del mismo montaje; si no, lo que hay en el
    vault se escribe en su sitio, con sus atributos, y se quita). None si se hizo; si no, el porqué.

    Revisión L4 (B1): lo apartado se comprueba ANTES de moverlo contra lo anotado al apartarlo (`sameinode`: su handle o,
    si no consta, lo que Arx dejó en su carpeta), por descriptores y sin pisar nunca el destino; si su nombre en la
    carpeta de root ya no está, se le vuelve a dar por su file handle. Al vaciarse, la carpeta de cuarentena de su montaje
    se quita."""
    from arx.modules import safepath
    src = str(meta.get("moved_to") or "")
    gone = tr("{dest}: what Arx moved is no longer there: nothing to give back", dest=printable(dest))
    try:
        dev, ino = int(meta["dev"]), int(meta["ino"])
        owner, mode = (int(meta.get("uid", 0)), int(meta.get("gid", 0))), int(meta.get("mode", 0o600))
    except (KeyError, TypeError, ValueError):
        return gone
    if os.path.lexists(dest):
        return tr("{dest} already exists: not overwritten. Move it first if you want this one back",
                  dest=printable(dest))
    sdir = safepath.open_dir(os.path.dirname(src)) if src.startswith("/") else None
    if sdir is None:
        return gone
    sname = os.path.basename(src)
    try:
        if meta.get("move") == "reflink":   # la copia es otro inodo: se escribe en su sitio (con sus atributos)
            try:
                cfd = os.open(sname, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=sdir)
            except OSError:
                return gone
            try:
                cst = os.fstat(cfd)
                if meta.get("copy_ino") is not None and not sameinode.same(
                        cst, meta.get("copy_dev"), meta["copy_ino"], meta.get("copy_handle"),
                        lambda: sameinode.handle(cfd),
                        lambda: _arx_only(sdir, cst) and cst.st_size == meta.get("size")
                        and _as_noted(sdir, sname, cst, meta)):
                    sure = _arx_only(sdir, cst) and cst.st_size == meta.get("size") and _hashed(meta)
                    return gone if sure or not sameinode.unsure(cst, meta["copy_ino"], meta.get("copy_handle"),
                                                                lambda: sameinode.handle(cfd)) \
                        else _not_sure(src, dest, meta)
                with os.fdopen(os.dup(cfd), "rb") as fh:
                    safepath.create(dest, fh, mode, owner=vault._restore_owner(dest, meta),
                                    label=vault._restore_label(dest, meta, mode), caps=_caps_bytes(meta))
                hit = safepath.open_parent(dest)
                if hit is not None:
                    dfd, dname = hit
                    try:
                        out = os.open(dname, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dfd)
                        try:
                            _copy_xattrs(cfd, out)   # ACL, etiquetas, user.* (las capacidades, también)
                        finally:
                            os.close(out)
                    except OSError:
                        pass
                    finally:
                        os.close(dfd)
            finally:
                os.close(cfd)
            os.unlink(sname, dir_fd=sdir)
            _drop_empty_quarantine(src)
            return None
        try:
            cur = os.stat(sname, dir_fd=sdir, follow_symlinks=False)
            expect = (cur.st_dev, cur.st_ino) if sameinode.same(
                cur, dev, ino, meta.get("handle"), lambda: sameinode.handle(sdir, sname),
                lambda: _arx_only(sdir, cur) and _is_shut(cur, meta) and _as_noted(sdir, sname, cur, meta)) else None
            if expect is None and not (_arx_only(sdir, cur) and _is_shut(cur, meta) and _hashed(meta)) and \
                    sameinode.unsure(cur, ino, meta.get("handle"), lambda: sameinode.handle(sdir, sname)):
                return _not_sure(src, dest, meta)
        except FileNotFoundError:
            expect = None
        if expect is None and meta.get("handle"):
            expect = _relink_by_handle(sdir, sname, meta["handle"], ino)
        if expect is None or not safepath.move_back(sdir, sname, dest, expect):
            return gone
    except OSError as e:
        return _not_restored(dest, e)
    finally:
        os.close(sdir)
    _drop_empty_quarantine(src)
    if not safepath.chmod_inode(dest, expect, mode, owner=owner, caps=_caps_bytes(meta)):
        return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    return None


def _drop_empty_quarantine(src: str) -> None:
    """Revisión L4 (B2): la carpeta de cuarentena de un montaje, cuando ya no guarda nada, no se queda huérfana."""
    d = os.path.dirname(src)
    if os.path.basename(d) == QUARANTINE_DIR:
        with contextlib.suppress(OSError):
            treeops.rmdir(d)


def _unneutralize(dest: str, meta: dict) -> str | None:
    """Devuelve su modo y su dueño a lo neutralizado, si sigue siendo ESE fichero (`_neutralized_here`). None si se hizo (el
    llamador borra la entrada y lo dice); si no, el porqué."""
    from arx.modules import safepath
    lost = tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    try:
        int(meta["dev"]), int(meta["ino"])
        owner, mode = (int(meta.get("uid", 0)), int(meta.get("gid", 0))), int(meta.get("mode", 0o600))
    except (KeyError, TypeError, ValueError):
        return lost
    names, put = [dest], None
    if meta.get("renamed_to") and not os.path.lexists(dest):
        # apartado con un nombre que su lector ignora: vuelve a su nombre (si nadie lo ha ocupado y sigue siendo él)
        names, put = [str(meta["renamed_to"])], safepath.rename_back
    elif meta.get("unlinked") and not os.path.lexists(dest):
        # se quitó ese nombre (tenía otros enlaces duros): vuelve a tenerlo, desde uno de sus otros nombres
        names, put = [str(o) for o in meta.get("other_names") or []], safepath.link_existing
        lost = tr("{dest}: its other names are gone, so it cannot be given back", dest=printable(dest))
    for name in names:
        with _pinned(name) as held:   # sujeto hasta el final: lo comprobado es lo que se toca
            now = _neutralized_here(held, meta)
            if now is None and held is not None and not (meta.get("sha256") and _is_shut(held[2], meta)) and \
                    sameinode.unsure(held[2], meta["ino"], meta.get("handle"), lambda: _handle_of(held)):
                lost = _not_sure(name, dest, meta)
            if now is None or (put is not None and not put(name, dest, now)):
                continue
            if safepath.chmod_inode(dest, now, mode, owner=owner, caps=_caps_bytes(meta)):
                return None
            return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    return lost


def _kill_and_quarantine(finding: dict) -> str:
    """Termina un proceso, con lo que haya lanzado, y guarda su binario como evidencia. Lo autoriza un humano: es lo que
    queda cuando suspenderlo no bastó (reapareció). El fichero se recupera con `arx restore`.

    Revisión 0.1.2: si el hallazgo trae sus procesos (lo retenido los trae, con su nacimiento), se terminan ESOS y
    ninguno más (03-H12: «terminar lo retenido» de una reverse shell en /usr/bin/bash terminaba todas las bash del
    servidor); «todos los de ese programa» solo para uno que no es compartido ni del sistema. La evidencia es el
    programa que corre (/proc/<pid>/exe) y de su sitio solo sale si sigue siendo ESE inodo (03-H4: entre el readlink y
    el open, la ruta se podía cambiar por un FIFO, un enlace a un dispositivo o a /etc/shadow)."""
    from arx.modules import baseline, safepath  # perezoso: baseline importa response (gancho de sellado)

    target = finding.get("target") or {}
    exe = str(target.get("exe") or target.get("process") or "")
    if not exe.startswith("/"):
        return tr("no resolved executable path: nothing is killed by name")
    births: dict = {}
    given = actuators._given_pids(target, exe, births)
    base = policy.protected_target(exe, given)
    if base:
        return tr("critical process ({base}): never killed", base=base)
    base = exe.rsplit("/", 1)[-1]
    system = exe.startswith(baseline._SYSTEM_DIRS)
    if given is None and (confinement.shared_exe(exe) or system):
        return tr("{base} is a shared or system program: nothing is ended by its name, only the concrete processes "
                  "Arx held", base=base)
    pids = [p for p in (given if given is not None else actuators._pids_for_exe(exe, births))
            if p > 1 and p != os.getpid() and not actuators._spared(p)]
    parts = []
    if system:
        parts.append(tr("lives in a system directory: the file is not touched"))
    else:
        # primero la evidencia: si se borró a sí mismo, al morir se pierde con él
        running = next(((p, st) for p in pids if (st := _running_exe(p, births.get(p))) is not None), None)
        q = None
        boxed = running is None and (finding.get("container") or target.get("container"))
        if boxed:
            pass   # la ruta es la de dentro del contenedor: en el host, ese nombre es de otro fichero (o de ninguno)
        elif running is None:
            q = quarantine_file(exe, kind=finding.get("kind"))   # nada corre ya: la ruta, sin enlaces ni nada que no sea un fichero
        else:
            pid, st = running
            got = safepath.open_regular(exe, expect=(st.st_dev, st.st_ino))
            if got is not None:   # la ruta sigue siendo el programa que corre: a la cuarentena
                try:
                    q = quarantine_file(exe, fd=got[0], remove=True, kind=finding.get("kind"))
                finally:
                    os.close(got[0])
            else:   # ya no está, o es otra cosa: la copia es la del proceso y la ruta no se toca
                q = quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False, restorable=False)
        if boxed:
            parts.append(tr("the process had already ended: its file is inside the container and was not touched"))
        elif q is None:
            parts.append(tr("the file could not be quarantined"))
        elif getattr(q, "how", "moved") in ("moved", "link"):
            parts.append(tr("file quarantined (recover it with: arx restore {q})", q=os.path.basename(q)))
        elif getattr(q, "how", "moved") in ("neutralized", "renamed"):
            parts.append(kept_text(q, exe))
        else:
            parts.append(tr("copy kept in quarantine: {q}", q=os.path.basename(q)))
    killed = len(ending.end({pid: actuators._identity_of(exe, births, pid) for pid in pids}))
    parts.insert(0, tr("{killed} process(es) terminated", killed=killed) if pids else tr("no process left alive"))
    return " · ".join(parts)


def _running_exe(pid: int, birth: int | None) -> os.stat_result | None:
    """El inodo que ejecuta ESE proceso (stat de /proc/<pid>/exe), leído entre dos lecturas de su nacimiento: si el
    número cambió de dueño entre medias, nada."""
    from arx.modules import fusefence
    b0 = procsig.birth_of(pid)
    if b0 is None or (birth is not None and b0 != birth):
        return None
    st = fusefence.stat_proc_exe(pid)   # L4-7: sin preguntar a un FUSE de usuario (ni quedarse esperándolo)
    if st is None:
        return None
    return st if procsig.birth_of(pid) == b0 and stat.S_ISREG(st.st_mode) else None


def _open_privileged_file(path: str) -> tuple[int | None, str | None]:
    """(fd, error) de un fichero al que se le va a quitar un privilegio, abierto SIN seguir enlaces de usuario en
    ningún tramo de la ruta (safepath.open_parent; O_NOFOLLOW solo protegía el último): `~/d/sudo` con `~/d` cambiado
    por un enlace a /usr/bin quitaba el SUID a sudo (revisión de seguridad de P0). Y nunca uno con varios enlaces
    duros: el mismo inodo con otro nombre puede ser un binario del sistema."""
    from arx.modules import safepath
    opened = safepath.open_parent(path)
    if opened is None:
        return None, tr("{path} passes through a link that is not trusted, or is gone: not touched",
                        path=printable(path))
    pfd, name = opened
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pfd)
    except OSError as e:
        return None, tr("could not open {path} ({strerror})", path=printable(path), strerror=e.strerror)
    finally:
        os.close(pfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, tr("{path} is no longer a regular file: not touched", path=printable(path))
    if st.st_nlink > 1:
        os.close(fd)
        return None, tr("{path} has other hard links (the same file under another name): not touched",
                        path=printable(path))
    return fd, None


def _drop_suid(path: str) -> str:
    """Quita el bit SUID sin borrar nada: deja de dar root y sigue ahí como evidencia."""
    fd, err = _open_privileged_file(path)
    if fd is None:
        return err or ""
    try:
        st = os.fstat(fd)
        os.fchmod(fd, stat.S_IMODE(st.st_mode) & ~0o6000)
    except OSError as e:
        return tr("could not change {path} ({strerror})", path=printable(path), strerror=e.strerror)
    finally:
        os.close(fd)
    return tr("SUID bit removed from {path}: it no longer gives privileges. If it was legitimate: "
              "chmod u+s", path=printable(path))


def _drop_caps(path: str) -> str:
    """W6: quita las capacidades de un fichero sin borrarlo (sigue ahí como evidencia)."""
    fd, err = _open_privileged_file(path)
    if fd is None:
        return err or ""
    try:
        os.removexattr(fd, "security.capability")
    except (OSError, AttributeError) as e:
        return tr("could not change {path} ({strerror})", path=printable(path),
                  strerror=getattr(e, "strerror", None) or type(e).__name__)
    finally:
        os.close(fd)
    return tr("capabilities removed from {path}: it no longer gives privileges. If they were legitimate, put them "
              "back with setcap", path=printable(path))
