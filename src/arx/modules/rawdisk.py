"""Arx · rawdisk: leer un disco en crudo, por su dispositivo y no por sus ficheros.

Quien abre así el disco donde está el estado de Arx lee y cambia lo que guarda, aunque no pueda abrir sus ficheros; y el de un
fichero o una partición de swap da la memoria que se escribió en él. Con la autoprotección puesta, abrir esos dispositivos pide
una ventana (coreguard, código DISK). Aquí está de qué dispositivos se trata y quién los lee en este servidor:

  · el del sistema de ficheros del estado, la configuración y el programa de Arx; el de cada fichero de swap; el disco de cada partición de swap, y el de la imagen de la hibernación;
  · lo que hay debajo (el disco entero de una partición, los de un RAID, un LVM o un btrfs, el de un cifrado ya abierto) y lo que
    da lo mismo por otro nombre: una instantánea, un loop, el SCSI o el NVMe genérico de ese disco.

Lo de debajo de un cifrado no: ahí solo está cifrado. Las herramientas de discos del sistema (TOOLS) pasan. Durante la
primera semana de funcionamiento Arx apunta qué servicios y qué contenedores los leen aquí, y los guarda en su base sellada. Un
programa que enseña cualquier cosa del disco a quien lo llama (GENERIC, un intérprete) no se apunta: lo acepta una cuenta.
"""
from __future__ import annotations

import os
import re

from arx import textio
from arx.modules import kguard, kshield

WEEK_S = 7 * 86400
CHAR = 1 << 31                  # en la clave de un nodo de caracteres (de bloques y de caracteres se numeran aparte)
MAX_NODES = 256
BTRFS_MAGIC, ZFS_MAGIC = 0x9123683E, 0x2FC12FC1
UDEV_DIRS = ("/usr/lib/udev", "/lib/udev")
INO_BITS = 31                   # los que caben del número de inodo de quien lo abre en lo que apunta el programa
_NVME = re.compile(r"nvme(\d+)n(\d+)\Z")

# De kshield.SWAP_TOOLS, los que también sacan el contenido del disco
SHOW = ("hdparm", "btrfs", "bcachefs")
# Los demás de SWAP_TOOLS y estos leen la tabla de particiones, la cabecera de un volumen o los metadatos de un sistema de
# ficheros, y no enseñan lo demás
TOOLS = (
    "sgdisk", "gdisk", "cgdisk", "cfdisk", "tune2fs", "dumpe2fs", "resize2fs", "xfs_repair", "fsck.fat", "fatlabel",
    "grub-install", "grub2-install", "grub-bios-setup", "grub2-bios-setup", "efibootmgr", "bootctl", "mount", "findfs", "lshw",
    "hwinfo", "drbdadm", "drbdsetup", "drbdmeta", "dmeventd", "lvmpolld", "pdata_tools", "thin_check", "cache_check",
    "systemd-gpt-auto-generator", "systemd-growfs", "systemd-repart", "systemd-makefs", "systemd-cryptsetup",
    "systemd-shutdown")
GENERIC = frozenset({
    "dd", "dcfldd", "dc3dd", "ddrescue", "dd_rescue", "cat", "tac", "cp", "mv", "install", "head", "tail", "tee", "split", "cut",
    "od", "xxd", "hexdump", "hd", "hexedit", "strings", "grep", "egrep", "fgrep", "sort", "wc", "less", "more", "vim", "vi",
    "nano", "ed", "sed", "tar", "cpio", "pax", "gzip", "zstd", "xz", "bzip2", "pigz", "lz4", "openssl", "gpg", "base64", "base32",
    "md5sum", "sha1sum", "sha256sum", "sha512sum", "b2sum", "cksum", "cmp", "diff", "rsync", "scp", "sftp", "ssh", "curl", "wget",
    "nc", "ncat", "netcat", "socat", "pv", "mbuffer", "buffer", "busybox", "toybox", "coreutils", "debugfs", "debugfs.ocfs2",
    "e2image", "e2undo", "xfs_db", "xfs_io", "xfs_copy", "xfs_metadump", "dump", "restore", "ntfsclone", "ntfscat", "zdb",
    "partclone", "partimage", "fsarchiver", "clonezilla", "testdisk", "photorec", "foremost", "scalpel", "extundelete",
    "ext4magic", "fls", "icat", "blkcat", "blkls", "mmls", "img_cat", "ewfacquire", "guymager", "grub-mount", "grub2-mount",
    "losetup", "qemu-img", "qemu-nbd", "nbd-server", "guestfish", "guestmount", "sg_dd", "sgp_dd", "sgm_dd", "sg_raw", "sg_read",
    "systemd-dissect", "gdb", "strace", "fio", "badblocks"})
_LOADER = re.compile(r"ld(?:-linux|-musl|64|-\d|\.so)")            # el cargador dinámico: corre el programa que se le diga


# ── de qué dispositivos se trata ─────────────────────────────────────────────
def _pair(text: str) -> tuple[int, int] | None:
    major, _, minor = text.strip().partition(":")
    return (int(major), int(minor)) if major.isdigit() and minor.isdigit() else None


class Disks:
    """Lo que dice /sys de los discos de este servidor."""

    def __init__(self, sys_root: str = "/sys", dev_root: str = ""):
        self.sys, self.dev = sys_root, dev_root

    def base(self, dev: tuple[int, int]) -> str:
        return f"{self.sys}/dev/block/{dev[0]}:{dev[1]}"

    def uuid(self, dev: tuple[int, int]) -> str:
        """El de device-mapper, que dice de qué clase es (LVM-…, CRYPT-…, mpath-…); "" si no es suyo."""
        return kguard._read(f"{self.base(dev)}/dm/uuid").strip()

    def beside(self, dev: tuple[int, int], rel: str) -> list[tuple[int, int]]:
        """Los de su directorio `slaves` o `holders`."""
        d = f"{self.base(dev)}/{rel}"
        try:
            found = [_pair(kguard._read(f"{d}/{n}/dev")) for n in sorted(os.listdir(d))]
        except OSError:
            return []
        return [x for x in found if x is not None]

    def whole(self, dev: tuple[int, int]) -> tuple[int, int] | None:
        """El disco entero de una partición; None si no lo es."""
        base = self.base(dev)
        return _pair(kguard._read(f"{base}/../dev")) if os.path.exists(f"{base}/partition") else None

    def below(self, seeds) -> dict[tuple[int, int], str]:
        """{dispositivo: su uuid} de esos y de lo que hay debajo, hasta el disco o hasta donde ya está cifrado."""
        out: dict[tuple[int, int], str] = {}
        todo = list(seeds)
        while todo and len(out) < MAX_NODES:
            dev = todo.pop()
            if dev in out:
                continue
            out[dev] = self.uuid(dev)
            whole = self.whole(dev)
            todo += [whole] if whole is not None else [] if out[dev].startswith("CRYPT-") else self.beside(dev, "slaves")
        return out

    def same(self, below: dict[tuple[int, int], str]) -> set[tuple[int, int]]:
        """Esos y los que dan lo mismo por otro nombre. Los demás volúmenes de un LVM y las demás particiones de un disco, no."""
        out, todo = set(below), list(below)
        while todo and len(out) < MAX_NODES:
            dev = todo.pop()
            uuid = self.uuid(dev)
            if uuid.endswith("-tpool"):
                continue                        # los volúmenes de un pool fino: cada uno es otro
            for up in self.beside(dev, "holders"):
                kind = self.uuid(up)
                if up not in out and not kind.startswith(("CRYPT-", "part")) and \
                        (not kind.startswith("LVM-") or uuid.startswith("LVM-")):
                    out.add(up)
                    todo.append(up)
        return out | self.loops(out)

    def loops(self, of: set[tuple[int, int]]) -> set[tuple[int, int]]:
        """Los loop (y sus particiones) que enseñan uno de esos dispositivos."""
        out = set()
        for name in self.names():
            behind = kguard._read(f"{self.sys}/block/{name}/loop/backing_file").strip()
            if not behind.startswith("/dev/") or kguard._rdev(self.dev + behind) not in of:
                continue
            for d in (name, *(f"{name}/{p}" for p in sorted(os.listdir(f"{self.sys}/block/{name}")) if p.startswith(name))):
                if (dev := _pair(kguard._read(f"{self.sys}/block/{d}/dev"))) is not None:
                    out.add(dev)
        return out

    def held(self, seeds) -> str:
        """The image file or the network disk that one of those devices is made of, looking through every layer. "": they
        are disks all the way down."""
        seen, todo = set(), list(seeds)
        while todo and len(seen) < MAX_NODES:
            dev = todo.pop()
            if dev in seen:
                continue
            seen.add(dev)
            whole = self.whole(dev)
            if whole is not None:
                todo.append(whole)
                continue
            name = os.path.basename(os.path.realpath(self.base(dev)))
            behind = kguard._read(f"{self.base(dev)}/loop/backing_file").rstrip("\n")
            if behind:
                if (under := kguard._rdev(self.dev + behind)) is None or not behind.startswith("/dev/"):
                    return behind
                todo.append(under)
            elif name.startswith("nbd"):
                return f"/dev/{name}"
            todo += self.beside(dev, "slaves")
        return ""

    def under(self, path: str) -> list[tuple[int, int]]:
        """The devices of the file system that file or folder is on, and of no other."""
        from arx import cgroupfs
        from arx.modules import fusefence
        try:
            fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError:
            return []
        try:
            st, kind = os.fstat(fd), cgroupfs.fstype(fd)
            source = str((fusefence.mount_of_fd(fd) or {}).get("source") or "") if kind == BTRFS_MAGIC else ""
        finally:
            os.close(fd)
        if os.major(st.st_dev):
            return [(os.major(st.st_dev), os.minor(st.st_dev))]
        first = kguard._rdev(self.dev + source) if source.startswith("/") else None
        if first is None:
            return []
        for group in kguard._btrfs_groups(self.sys):
            found = [rd for p in group if (rd := kguard._rdev(self.dev + p)) is not None]
            if first in found:
                return found
        return [first]

    def names(self) -> list[str]:
        try:
            return sorted(os.listdir(f"{self.sys}/block"))
        except OSError:
            return []

    def direct(self, dev: tuple[int, int]) -> set[tuple[int, int]]:
        """Los de caracteres por los que se habla con ese disco: el SCSI genérico, el NVMe genérico y su controlador."""
        name = os.path.basename(os.path.realpath(self.base(dev)))
        found = []
        for rel in ("scsi_generic", "generic", "bsg"):
            d = f"{self.sys}/block/{name}/device/{rel}"
            try:
                found += [f"{d}/{n}/dev" for n in os.listdir(d)]
            except OSError:
                continue
        if (m := _NVME.match(name)) is not None:
            found += [f"{self.sys}/class/nvme-generic/ng{m[1]}n{m[2]}/dev", f"{self.sys}/class/nvme/nvme{m[1]}/dev"]
        return {x for f in found if (x := _pair(kguard._read(f))) is not None}

    def of_dir(self, path: str, zfs=()) -> list[tuple[int, int]]:
        """Los del sistema de ficheros de ese directorio. `zfs`: los discos de los pools, que dice el guardián."""
        from arx import cgroupfs
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY)
        except OSError:
            return []
        try:
            st, kind = os.fstat(fd), cgroupfs.fstype(fd)
        finally:
            os.close(fd)
        if os.major(st.st_dev):
            return [(os.major(st.st_dev), os.minor(st.st_dev))]
        paths = kguard._btrfs_devices(self.sys) if kind == BTRFS_MAGIC else list(zfs) if kind == ZFS_MAGIC else []
        return [rd for p in paths if (rd := kguard._rdev(self.dev + p)) is not None]


def swaps(path: str = "/proc/swaps") -> list[tuple[str, str]]:
    """[(fichero o dispositivo, de qué clase)] de lo que hay en uso como swap."""
    from arx.modules import fusefence
    rows = [line.split() for line in textio.textlines(kguard._read(path))[1:]]
    return [(fusefence._unescape(r[0]), r[1]) for r in rows if len(r) >= 2]


def nodes(places, swap: set[int], resume: tuple[int, int] | None = None, zfs=(), files=None,
          disks: Disks | None = None) -> dict[int, int]:
    """{clave del dispositivo: su código (SWAP o DISK)}. `places`: los directorios de Arx cuyo disco cuenta; `swap`: los que son
    swap (coreguard.swap_ids); `resume`: aquel en el que está el fichero de la imagen de la hibernación; `files`: swaps()."""
    from arx.modules import coreguard as cg
    disks = disks or Disks()
    in_use = {os.path.dirname(name) for name, kind in (swaps() if files is None else files) if kind == "file"}
    seeds = {dev for p in {*map(str, places), *in_use} for dev in disks.of_dir(p, zfs)}
    seeds |= {(d >> 20, d & 0xFFFFF) for d in swap} | ({resume} if resume else set())
    seen = disks.same(disks.below(seeds))
    out = {kguard.kernel_dev(*dev): cg.DISK for dev in seen}
    for dev in seen:
        if disks.whole(dev) is None:
            out |= {kguard.kernel_dev(*c) | CHAR: cg.DISK for c in disks.direct(dev)}
    all_of = {**dict.fromkeys(sorted(swap), cg.SWAP), **{k: v for k, v in sorted(out.items()) if k not in swap}}
    return dict(list(all_of.items())[:cg.MAX_SWAPS])


# ── quién los lee ────────────────────────────────────────────────────────────
def generic(path: str) -> bool:
    """¿Enseña ese programa cualquier cosa del disco a quien lo llama, o hace lo que diga un guion?"""
    from arx.modules import admins
    base, name = os.path.basename(path), admins._program_name(path)      # vim.basic → vim, python3.13 → python
    return bool({base, base.split(".")[0]} & GENERIC) or name in admins.INTERPRETERS or name in admins.SHELLS or \
        _LOADER.match(base) is not None


def usual(path: str) -> bool:
    """¿Se puede apuntar como uno de los que leen los discos de este servidor? De su paquete, sin tocar y firmado."""
    from arx.modules import tpmusers
    return not generic(path) and tpmusers.verdict(path) is True


def path_of(ino: int, comm: str | None) -> str | None:
    """El programa del sistema con ese número de inodo (sus INO_BITS de abajo), para uno que ya acabó. None si no se sabe cuál."""
    found = {}
    for d in (*kshield.TOOL_DIRS, *UDEV_DIRS):
        try:
            with os.scandir(d) as it:
                found |= {os.path.realpath(e.path): e.name for e in it
                          if e.inode() & (1 << INO_BITS) - 1 == ino and not e.is_symlink()}
        except OSError:
            continue
    named = {p: n for p, n in found.items() if n[:15] == comm}
    if comm and not named:
        from arx.modules import snapwrote
        if got := snapwrote.find(ino, comm):       # el de un servicio de snap: su inodo es el de su propia imagen
            return got
    if len(found) > 1:
        found = named
    return next(iter(found)) if len(found) == 1 else None
