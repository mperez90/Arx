"""Arx · verifydisk: `arx verify-disk`, el disco de un servidor comprobado desde fuera de él (rc10, plan 4b)

Un kernel que miente no se comprueba desde dentro. Desde un sistema de rescate (el modo rescate de Hetzner, un live
USB) o desde otra máquina con la imagen del disco, el sistema de ficheros del servidor se lee en frío, sin montarlo
(ext4raw), y se mira:

  · los ficheros de cada paquete contra su base (dpkg: md5sums; rpm: los digests de rpmdb.sqlite), sin contar los de
    configuración, que cambia su dueño;
  · la persistencia: /etc/ld.so.preload, cron de sistema y de cada cuenta, unidades de systemd, authorized_keys,
    rc.local, perfiles, reglas de udev, módulos del kernel, módulos PAM y ficheros SUID/SGID que no son de ningún
    paquete;
  · si se le da, el manifiesto que hizo el propio servidor sano (`arx verify-disk --make-manifest`), guardado fuera:
    la base de paquetes la puede reescribir quien fue root; el manifiesto que tienes tú, no.

Solo lectura siempre. Discos con GPT o MBR, una partición suelta o una imagen. LVM: actívalo en el rescate
(`vgchange -ay`) y pásale /dev/mapper/…
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import stat
import struct
import tempfile
import time

from arx import config, fswalk
from arx.i18n import tr
from arx.modules import ext4raw
from arx.redact import printable
from arx.textio import textlines

SECTOR = 512
MAX_LINKS = 40
PERSIST_GLOBS = ("/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
                 "/etc/cron.monthly/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
                 "/etc/systemd/system/*.socket", "/etc/systemd/system/*.path", "/usr/lib/systemd/system/*.service",
                 "/usr/lib/systemd/system/*.timer", "/etc/profile.d/*", "/etc/udev/rules.d/*",
                 "/usr/lib/udev/rules.d/*", "/etc/modules-load.d/*", "/etc/modprobe.d/*", "/etc/sudoers.d/*",
                 "/etc/ld.so.conf.d/*", "/etc/update-motd.d/*", "/etc/init.d/*",
                 # 0.1.2 · cobertura-red (revisión 0.1.2, 06-H9): lo que corre solo y ningún paquete trajo
                 "/etc/logrotate.d/*", "/etc/NetworkManager/dispatcher.d/*", "/etc/dhcp/dhclient-enter-hooks.d/*",
                 "/etc/dhcp/dhclient-exit-hooks.d/*", "/etc/dhcp/dhclient.d/*", "/etc/network/if-up.d/*",
                 "/etc/network/if-pre-up.d/*", "/etc/polkit-1/rules.d/*", "/etc/grub.d/*", "/etc/default/grub.d/*",
                 # revisión O5 y S12: las reglas de polkit de los paquetes (solo aquí), ppp, interfaces.d, environment.d
                 "/usr/share/polkit-1/rules.d/*", "/etc/ppp/ip-up.d/*", "/etc/ppp/ip-down.d/*",
                 "/etc/network/interfaces.d/*", "/etc/environment.d/*")
ALWAYS = ("/etc/ld.so.preload", "/etc/rc.local", "/etc/crontab", "/etc/environment", "/etc/ssh/sshrc",
          "/etc/security/pam_env.conf", "/etc/gitconfig")
# 0.1.2 · cobertura-red (06-H9): ficheros de cada cuenta que ejecutan algo solos, y los de arranque de Python
HOME_PERSIST = (".ssh/rc", ".pam_environment", ".gitconfig", ".config/git/config")
PY_SITE_PARENTS = ("/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64")
_GIT_HOOKS = (b"hookspath", b"fsmonitor", b"sshcommand")
SUID_ROOTS = ("/usr", "/opt", "/home", "/tmp", "/var/tmp", "/root", "/srv", "/etc")
MANIFEST_DIRS = ("/usr/bin", "/usr/sbin", "/usr/lib/systemd/systemd", "/etc/ld.so.preload", "/etc/pam.d",
                 "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/group",
                 "/etc/systemd/system", "/etc/cron.d", "/etc/crontab")
MAX_MANIFEST = 20000
MAX_HASH = 8 << 30


# ── el disco: particiones ─────────────────────────────────────────────────────
def partitions(fd: int) -> list[int]:
    """Desplazamientos (bytes) donde puede haber un sistema de ficheros: el propio inicio, y cada partición de una
    tabla GPT o MBR."""
    out = [0]
    head = os.pread(fd, SECTOR * 2, 0)
    if len(head) >= SECTOR * 2 and head[SECTOR:SECTOR + 8] == b"EFI PART":
        entries_lba, count, size = struct.unpack_from("<QII", head, SECTOR + 72)
        if 0 < count <= 256 and 128 <= size <= 1024:
            table = os.pread(fd, count * size, entries_lba * SECTOR)
            for i in range(count):
                e = table[i * size:(i + 1) * size]
                if len(e) < 48 or e[:16] == b"\0" * 16:
                    continue
                first, = struct.unpack_from("<Q", e, 32)
                out.append(first * SECTOR)
    elif len(head) >= SECTOR and head[510:512] == b"\x55\xaa":
        for i in range(4):
            ptype = head[446 + i * 16 + 4]
            start, = struct.unpack_from("<I", head, 446 + i * 16 + 8)
            if ptype and ptype != 0xEE and start:
                out.append(start * SECTOR)
    return out


class Disk:
    """El sistema de ficheros raíz de una imagen o dispositivo, por rutas (con los enlaces resueltos dentro de él)."""

    def __init__(self, path: str):
        self.fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        ext4raw.fresh(self.fd)   # en un rescate no hace falta; con el disco montado (o el disco entero) sí
        self.fs: ext4raw.Ext4 | None = None
        self.offset = None
        self.others: list[int] = []
        found = []
        for off in partitions(self.fd):
            try:
                fs = ext4raw.Ext4(self.fd, off)
            except (ext4raw.NotExt4, OSError, struct.error, ValueError):
                continue
            found.append((off, fs))
        for off, fs in found:
            try:
                if fs.lookup(["etc"]) is not None and fs.lookup(["usr"]) is not None and self.fs is None:
                    self.fs, self.offset = fs, off
                    continue
            except (OSError, struct.error, ValueError):
                pass
            self.others.append(off)
        if self.fs is None:
            os.close(self.fd)
            raise ext4raw.NotExt4(tr("no ext2/3/4 file system with /etc and /usr on {p}", p=path))
        self._top_links()

    def _top_links(self) -> None:
        """Los enlaces de la raíz a carpetas (/bin → /usr/bin con usrmerge): una ruta se compara por su forma canónica,
        la que registra el gestor de paquetes."""
        self.top: dict[str, str] = {}
        try:
            root = self.fs.listdir(self.fs.inode(ext4raw.ROOT_INO))
        except (OSError, struct.error, ValueError):
            return
        for name, (num, ftype) in root.items():
            if ftype != "link":
                continue
            try:
                target = self.readlink_ino(self.fs.inode(num))
            except (OSError, struct.error, ValueError):
                continue
            dest = "/" + target.strip("/") if not target.startswith("/") else target.rstrip("/")
            st = self.stat(dest, follow=True)
            if st is not None and stat.S_ISDIR(st["mode"]) and dest.count("/") >= 1 and dest != f"/{name}":
                self.top[f"/{name}"] = dest

    def canon(self, path: str) -> str:
        for k, v in getattr(self, "top", {}).items():
            if path == k or path.startswith(k + "/"):
                return v + path[len(k):]
        return path

    def close(self) -> None:
        os.close(self.fd)

    # rutas
    def _resolve(self, path: str, follow_last: bool = True) -> dict | None:
        parts = [p for p in path.split("/") if p and p != "."]
        ino = self.fs.inode(ext4raw.ROOT_INO)
        stack: list[dict] = []
        hops = 0
        i = 0
        while i < len(parts):
            part = parts[i]
            if part == "..":
                ino = stack.pop() if stack else self.fs.inode(ext4raw.ROOT_INO)
                i += 1
                continue
            hit = self.fs.listdir(ino, cache=True).get(part)
            if hit is None:
                return None
            nxt = self.fs.inode(hit[0])
            last = i == len(parts) - 1
            if stat.S_ISLNK(nxt["mode"]) and (follow_last or not last):
                hops += 1
                if hops > MAX_LINKS:
                    return None
                target = self.readlink_ino(nxt)
                rest = parts[i + 1:]
                if target.startswith("/"):
                    ino, stack = self.fs.inode(ext4raw.ROOT_INO), []
                parts = [p for p in target.split("/") if p and p != "."] + rest
                i = 0
                continue
            stack.append(ino)
            ino = nxt
            i += 1
        return ino

    def readlink_ino(self, ino: dict) -> str:
        if ino["size"] < 60 and not ino["flags"] & ext4raw.EXTENTS_FL and not ino["flags"] & ext4raw.INLINE_DATA_FL:
            raw = ino["block"][:ino["size"]]      # enlace rápido: el destino va en el propio inodo
        else:
            raw = self.fs.read(ino, 4096)
        return raw.decode("utf-8", "surrogateescape")

    def stat(self, path: str, follow: bool = False) -> dict | None:
        try:
            return self._resolve(path, follow_last=follow)
        except (OSError, struct.error, ValueError):
            return None

    def read(self, path: str, limit: int | None = None) -> bytes | None:
        ino = self.stat(path, follow=True)
        if ino is None or not stat.S_ISREG(ino["mode"]):
            return None
        try:
            return self.fs.read(ino, limit)
        except (OSError, struct.error, ValueError):
            return None

    def listdir(self, path: str) -> dict[str, tuple[int, str]]:
        ino = self.stat(path, follow=True)
        if ino is None:
            return {}
        try:
            return {n: v for n, v in self.fs.listdir(ino).items() if n not in (".", "..")}
        except (OSError, struct.error, ValueError):
            return {}

    def glob(self, pattern: str) -> list[str]:
        d, _, pat = pattern.rpartition("/")
        return sorted(f"{d}/{n}" for n in self.listdir(d or "/") if fnmatch.fnmatch(n, pat))

    def hash(self, path: str, algo: str = "sha256") -> str | None:
        """El resumen de un fichero leído a trozos: un inodo que dice medir un terabyte no llena la memoria."""
        ino = self.stat(path, follow=True)
        if ino is None or not stat.S_ISREG(ino["mode"]) or ino["size"] > MAX_HASH:
            return None            # ningún fichero de paquete mide eso: un inodo preparado no tiene a Arx horas resumiendo
        try:
            h = hashlib.new(algo)
            for part in self.fs.chunks(ino):
                h.update(part)
            return h.hexdigest()
        except (ValueError, OSError, struct.error):
            return None

    def walk(self, root: str, limit: int = 500_000):
        """(ruta, inodo) de todo lo que cuelga de `root`, sin seguir enlaces."""
        start = self.stat(root, follow=True)
        if start is None:
            return
        todo, n = [(root.rstrip("/") or "/", start)], 0
        while todo:
            path, ino = todo.pop()
            try:
                entries = self.fs.listdir(ino)
            except (OSError, struct.error, ValueError):
                continue
            for name, (num, ftype) in entries.items():
                if name in (".", ".."):
                    continue
                n += 1
                if n > limit:
                    return
                child = f"{path.rstrip('/')}/{name}"
                try:
                    cino = self.fs.inode(num)
                except (OSError, struct.error, ValueError):
                    continue
                yield child, cino
                if stat.S_ISDIR(cino["mode"]):
                    todo.append((child, cino))


# ── paquetes ───────────────────────────────────────────────────────────────────
def _dpkg_conffiles(disk: Disk) -> set[str]:
    out = set()
    for line in textlines((disk.read("/var/lib/dpkg/status") or b"").decode("utf-8", "replace")):
        s = line.strip()
        if s.startswith("/") and line.startswith(" "):
            out.add(s.split()[0])
    return out


def _diversions(disk: Disk) -> dict[str, tuple[str, str]]:
    """dpkg-divert: ruta original → (adonde va, paquete que la desvió; ":" = a mano)."""
    from arx.modules import pkgdb
    return pkgdb.parse_diversions((disk.read("/var/lib/dpkg/diversions") or b"").decode("utf-8", "surrogateescape"))


def dpkg_check(disk: Disk) -> dict | None:
    """Los ficheros de paquete cambiados, según los md5sums de la propia base. None si no es dpkg."""
    info = disk.listdir("/var/lib/dpkg/info")
    if not info:
        return None
    from arx.modules import pkgdb
    conf = _dpkg_conffiles(disk)
    div = _diversions(disk)
    owned: set[str] = {disk.canon(to) for to, _by in div.values()}

    def lists(by: str, name: str) -> bool:
        return any(name in textlines((disk.read(f"/var/lib/dpkg/info/{n}") or b"").decode("utf-8", "surrogateescape"))
                   for n in info if n.endswith(".list") and n[:-5].partition(":")[0] == by.partition(":")[0])
    changed, checked = [], 0
    for name in sorted(info):
        if name.endswith(".list"):
            for line in textlines((disk.read(f"/var/lib/dpkg/info/{name}") or b"").decode("utf-8", "surrogateescape")):
                if line.startswith("/"):
                    owned.add(disk.canon(line))
        if not name.endswith(".md5sums"):
            continue
        pkg = name[:-8]
        for line in textlines((disk.read(f"/var/lib/dpkg/info/{name}") or b"").decode("utf-8", "surrogateescape")):
            want, _, rel = line.partition("  ")
            if len(want) != 32 or not rel:
                continue
            path = "/" + rel
            if path in conf:
                continue
            path = pkgdb.placed(path, pkg, div, lambda p: disk.stat(p) is not None, lists)
            got = disk.hash(path, "md5")
            if got is None:
                continue          # ausente: los docs y las traducciones se excluyen en muchas imágenes
            checked += 1
            if got != want:
                changed.append({"path": path, "package": pkg})
    return {"manager": "dpkg", "checked": checked, "changed": changed, "owned": owned}


def rpm_check(disk: Disk) -> dict | None:
    from arx.modules import rpmdb
    src = next((d for d in rpmdb.DB_DIRS if disk.stat(f"{d}/{rpmdb.DB_NAME}", follow=True)), None)
    if src is None:
        return None
    tmp = tempfile.mkdtemp(prefix="arx-verify-")
    try:
        for suffix in ("", "-wal", "-shm"):
            data = disk.read(f"{src}/{rpmdb.DB_NAME}{suffix}")
            if data is not None:
                with open(os.path.join(tmp, rpmdb.DB_NAME + suffix), "wb") as f:
                    f.write(data)
        import sqlite3
        con = sqlite3.connect(os.path.join(tmp, rpmdb.DB_NAME))
        try:
            rows = con.execute("SELECT blob FROM Packages").fetchall()
        finally:
            con.close()
    except Exception:  # noqa: BLE001 — una base que no se puede leer se dice, no se adivina
        return {"manager": "rpm", "checked": 0, "changed": [], "owned": set(), "error": "rpmdb unreadable"}
    finally:
        shutil.rmtree(tmp, True)
    owned: set[str] = set()
    changed, checked = [], 0
    for (blob,) in rows:
        try:
            h = rpmdb.Header(blob)
            files, algo, name = h.files(), h.digest_algo(), h.name
        except (rpmdb.HeaderError, ValueError, struct.error):
            continue
        for f in files:
            owned.add(disk.canon(f.path))
            if f.flags & (rpmdb.FILE_CONFIG | rpmdb.FILE_GHOST) or f.state != 0 or not f.digest:
                continue
            if not stat.S_ISREG(f.mode) or not f.vflags & rpmdb.VERIFY_DIGEST:
                continue
            got = disk.hash(f.path, algo)
            if got is None:
                continue
            checked += 1
            if got != f.digest:
                changed.append({"path": f.path, "package": name})
    return {"manager": "rpm", "checked": checked, "changed": changed, "owned": owned}


# ── persistencia ───────────────────────────────────────────────────────────────
def _homes(disk: Disk) -> list[str]:
    return ["/root"] + [f"/home/{n}" for n, (_i, t) in sorted(disk.listdir("/home").items()) if t == "dir"]


def persistence(disk: Disk, owned: set[str]) -> dict:
    out: dict = {"preload": None, "unowned": [], "keys": [], "crontabs": [], "modules": [], "suid": [], "pam": []}

    def mine(p: str) -> bool:
        return disk.canon(p) in owned

    def roots(paths) -> list[str]:
        seen, res = set(), []
        for r in paths:
            c = disk.canon(r)
            if c not in seen:
                seen.add(c)
                res.append(c)
        return res

    pre = disk.read("/etc/ld.so.preload")
    if pre is not None:
        out["preload"] = printable(pre.decode("utf-8", "replace").strip())[:400]
    for p in ALWAYS[1:]:
        if disk.stat(p) is not None and not mine(p):
            out["unowned"].append(p)
    for g in PERSIST_GLOBS:
        for p in disk.glob(g):
            st = disk.stat(p)
            if st is None or stat.S_ISDIR(st["mode"]) or mine(p):
                continue
            if stat.S_ISLNK(st["mode"]) and p.startswith("/etc/systemd/system/"):
                continue          # un enlace de systemctl enable (el destino se mira por su sitio)
            out["unowned"].append(p)
    for d in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        for n, (_i, t) in sorted(disk.listdir(d).items()):
            if t == "file":
                out["crontabs"].append(f"{d}/{n}")
    for h in _homes(disk):
        for kf in (f"{h}/.ssh/authorized_keys", f"{h}/.ssh/authorized_keys2"):
            data = disk.read(kf)
            if data is None:
                continue
            keys = [ln.split()[-1][:60] if len(ln.split()) >= 3 else "" for ln in
                    textlines(data.decode("utf-8", "replace")) if ln.strip() and not ln.startswith("#")]
            out["keys"].append({"file": kf, "count": len(keys), "comments": [printable(k) for k in keys][:10]})
        for ud in (f"{h}/.config/systemd/user",):
            for p in disk.glob(f"{ud}/*.service") + disk.glob(f"{ud}/*.timer"):
                out["unowned"].append(p)
        for rel in HOME_PERSIST:   # 0.1.2 · cobertura-red (06-H9)
            path = f"{h}/{rel}"
            if disk.stat(path) is None:
                continue
            if rel.endswith(("gitconfig", "git/config")):
                data = (disk.read(path, 65536) or b"").lower()
                if not any(k in data for k in _GIT_HOOKS):
                    continue   # un .gitconfig sin hooks ni fsmonitor no ejecuta nada
            out["unowned"].append(path)
        for d in disk.glob(f"{h}/.local/lib/python3*"):
            out["unowned"] += [p for p in disk.glob(f"{d}/site-packages/*.pth")]
    for parent in PY_SITE_PARENTS:   # 0.1.2 · cobertura-red (06-H9): .pth y sitecustomize que no son de un paquete
        for d in disk.glob(f"{parent}/python3*"):
            for sub in ("site-packages", "dist-packages"):
                for p in disk.glob(f"{d}/{sub}/*.pth") + disk.glob(f"{d}/{sub}/sitecustomize.py") + \
                        disk.glob(f"{d}/{sub}/usercustomize.py"):
                    if not mine(p):
                        out["unowned"].append(p)
    for mroot in roots(("/usr/lib/modules", "/lib/modules")):
        for path, ino in disk.walk(mroot):
            if stat.S_ISREG(ino["mode"]) and path.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")) and not mine(path):
                out["modules"].append(path)
    for proot in roots(("/usr/lib/x86_64-linux-gnu/security", "/usr/lib64/security", "/lib/x86_64-linux-gnu/security",
                        "/lib64/security", "/usr/lib/aarch64-linux-gnu/security", "/usr/lib/security")):
        for n in disk.listdir(proot):
            p = f"{proot}/{n}"
            if n.endswith(".so") and not mine(p):
                out["pam"].append(p)
    for r in roots(SUID_ROOTS):
        for path, ino in disk.walk(r):
            if stat.S_ISREG(ino["mode"]) and ino["mode"] & (stat.S_ISUID | stat.S_ISGID) and not mine(path):
                out["suid"].append(path)
    for k in ("unowned", "crontabs", "modules", "suid", "pam"):
        out[k] = sorted(set(out[k]))[:500]
    return out


# ── manifiesto: lo que el servidor sano dice de sí mismo ──────────────────────
def make_manifest(read_fn=None, list_fn=None) -> dict:
    """sha256 de lo que un rootkit suele tocar, del sistema en marcha. Por defecto leído del disco por debajo del
    sistema de ficheros (ext4raw) cuando la raíz es ext4: un fichero escondido o falseado por el kernel sale igual."""
    files: dict[str, str] = {}
    raw = None
    if read_fn is None:
        try:
            raw = _LiveRaw()
        except (ext4raw.NotExt4, OSError):
            raw = None
    read_fn = read_fn or (raw.read if raw else _read_live)
    list_fn = list_fn or (raw.list if raw else _list_live)
    try:
        for top in MANIFEST_DIRS:
            for path in list_fn(top):
                if len(files) >= MAX_MANIFEST:
                    break
                data = read_fn(path)
                if data is not None:
                    files[path] = hashlib.sha256(data).hexdigest()
    finally:
        if raw:
            raw.close()
    import socket
    from arx import __version__
    return {"v": 1, "host": socket.gethostname()[:128], "at": int(time.time()), "arx": __version__,
            "raw": raw is not None, "files": files}


def _read_live(path: str) -> bytes | None:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 256 << 20:
            return None
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _list_live(top: str) -> list[str]:
    if os.path.isfile(top) and not os.path.islink(top):
        return [top]
    out = []
    for dirpath, dirs, names in fswalk.tree(top):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(dirpath, d))]
        out += [os.path.join(dirpath, n) for n in names]
        if len(out) > MAX_MANIFEST:
            break
    return sorted(out)


class _LiveRaw:
    """La raíz del sistema en marcha leída del dispositivo (si es ext4)."""

    def __init__(self):
        got = ext4raw.open_for("/", data=True)
        if got is None:
            raise ext4raw.NotExt4("root is not a local ext4")
        fs, _parts, self.fd = got
        self.disk = Disk.__new__(Disk)
        self.disk.fd, self.disk.fs, self.disk.offset, self.disk.others = self.fd, fs, 0, []

    def close(self):
        os.close(self.fd)

    def read(self, path: str) -> bytes | None:
        ino = self.disk.stat(path)
        if ino is None or not stat.S_ISREG(ino["mode"]) or ino["size"] > 256 << 20:
            return None
        return self.disk.read(path)

    def list(self, top: str) -> list[str]:
        st = self.disk.stat(top, follow=True)
        if st is None:
            return []
        if stat.S_ISREG(st["mode"]):
            return [top]
        return sorted(p for p, ino in self.disk.walk(top, MAX_MANIFEST) if stat.S_ISREG(ino["mode"]))


def compare_manifest(disk: Disk, manifest: dict) -> dict:
    changed, missing = [], []
    for path, want in sorted((manifest.get("files") or {}).items()):
        got = disk.hash(path)
        if got is None:
            missing.append(path)
        elif got != want:
            changed.append(path)
    tops = {p for p in MANIFEST_DIRS}
    new = []
    for top in tops:
        st = disk.stat(top, follow=True)
        if st is None or not stat.S_ISDIR(st["mode"]):
            continue
        for path, ino in disk.walk(top, MAX_MANIFEST):
            if stat.S_ISREG(ino["mode"]) and path not in (manifest.get("files") or {}):
                new.append(path)
    return {"changed": changed, "missing": missing, "new": sorted(new)[:500],
            "made": manifest.get("at"), "host": manifest.get("host")}


# ── todo junto ─────────────────────────────────────────────────────────────────
def verify(path: str, manifest: dict | None = None) -> dict:
    disk = Disk(path)
    try:
        pk = dpkg_check(disk) or rpm_check(disk) or {"manager": None, "checked": 0, "changed": [], "owned": set()}
        osr = (disk.read("/etc/os-release", 4096) or b"").decode("utf-8", "replace")
        name = next((ln.split("=", 1)[1].strip('"') for ln in textlines(osr) if ln.startswith("PRETTY_NAME=")), "?")
        rep = {"device": path, "offset": disk.offset, "os": printable(name)[:80], "packages":
               {k: v for k, v in pk.items() if k != "owned"}, "persistence": persistence(disk, pk["owned"]),
               "other_filesystems": disk.others}
        if manifest:
            rep["manifest"] = compare_manifest(disk, manifest)
        return rep
    finally:
        disk.close()


def findings_count(rep: dict) -> int:
    p = rep["persistence"]
    m = rep.get("manifest") or {}
    return (len(rep["packages"]["changed"]) + bool(p["preload"]) + len(p["modules"]) + len(p["suid"]) + len(p["pam"])
            + len(m.get("changed", [])) + len(m.get("missing", [])))


def print_report(rep: dict) -> None:
    pk, p = rep["packages"], rep["persistence"]
    print(tr("▸ Arx · disk {d}  ({os}, file system at byte {o})", d=rep["device"], os=rep["os"], o=rep["offset"]))
    if pk["manager"]:
        print(tr("  packages ({m})   {n} files checked against their database · {c} changed", m=pk["manager"],
                 n=pk["checked"], c=len(pk["changed"])))
        for c in pk["changed"][:40]:
            print(f"    ✗ {printable(c['path'])}  ({printable(c['package'])})")
    else:
        print(tr("  packages         no dpkg or rpm database found"))
    if p["preload"]:
        print(tr("  ✗ /etc/ld.so.preload loads: {v}", v=p["preload"]))
    for title, key in ((tr("kernel modules no package installed"), "modules"),
                       (tr("SUID/SGID files no package installed"), "suid"),
                       (tr("PAM modules no package installed"), "pam")):
        if p[key]:
            print(f"  ✗ {title}:")
            for x in p[key][:30]:
                print(f"      {printable(x)}")
    if p["unowned"]:
        print(tr("  persistence no package installed (check each one is yours):"))
        for x in p["unowned"][:60]:
            print(f"      {printable(x)}")
    if p["crontabs"]:
        print(tr("  crontabs of accounts: {v}", v=", ".join(printable(x) for x in p["crontabs"])))
    for k in p["keys"]:
        print(tr("  {f}: {n} key(s) {c}", f=printable(k["file"]), n=k["count"], c=" · ".join(k["comments"])))
    if (m := rep.get("manifest")):
        print(tr("  manifest of {h} ({t}): {c} changed, {x} missing, {n} new", h=printable(m.get("host")),
                 t=time.strftime("%Y-%m-%d %H:%M", time.gmtime(m["made"])) if m.get("made") else "?",
                 c=len(m["changed"]), x=len(m["missing"]), n=len(m["new"])))
        for x in (m["changed"] + m["missing"])[:40]:
            print(f"      ✗ {printable(x)}")
        for x in m["new"][:20]:
            print(f"      + {printable(x)}")
    if rep["other_filesystems"]:
        print(tr("  other ext file systems on this disk (not checked): at bytes {v}",
                 v=", ".join(str(o) for o in rep["other_filesystems"])))
    n = findings_count(rep)
    print(tr("\n  {n} thing(s) to look at.", n=n) if n else tr("\n  Nothing out of place."))


def run(device: str | None, manifest_path: str | None = None, make: str | None = None, as_json: bool = False) -> int:
    if make:
        man = make_manifest()
        config.write_file(make, json.dumps(man))
        print(tr("✓ manifest with {n} files written to {p} ({how}). Keep it off this server: on your computer or "
                 "the witness. Check later from a rescue system: arx verify-disk /dev/sdX --manifest {p}",
                 n=len(man["files"]), p=make, how=tr("read from the disk below the file system") if man["raw"]
                 else tr("read through the file system")))
        return 0
    if not device:
        print(tr("Use: arx verify-disk <disk|partition|image> [--manifest FILE]  ·  arx verify-disk --make-manifest FILE"))
        return 2
    man = None
    if manifest_path:
        try:
            with open(manifest_path, encoding="utf-8", newline="\n") as f:
                man = json.load(f)
        except (OSError, ValueError) as e:
            print(tr("Cannot read the manifest: {e}", e=printable(e)))
            return 2
    try:
        rep = verify(device, man)
    except (ext4raw.NotExt4, OSError) as e:
        print(tr("Cannot read {d}: {e}", d=device, e=printable(e)))
        return 2
    if as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=1, default=sorted))
    else:
        print_report(rep)
    return 1 if findings_count(rep) else 0
