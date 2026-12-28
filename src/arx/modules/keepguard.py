"""Arx · keepguard: las versiones de recuperación, guardadas por el conjunto fijado del gate.

Las copias de recuperación viven en el directorio de estado y las instantáneas de btrfs en `.arx-snapshots`, dentro del
subvolumen que guardan. Los programas de los árboles cuidan de que no se quiten ni se muevan los ficheros de Arx; estos cuidan del
contenido de las versiones: escribir, vaciar, cambiar atributos, crear nombres nuevos, montar encima, y los ioctl de btrfs que
quitan un subvolumen o lo abren para escribir.

Pasan los mismos que en los árboles (bpflsm._tree_rule): el gate, el guardián y el relevo registrados, la ventana de una
cuenta y la transacción comprobada del paquete; sin gate, lo que diga _tree_gate_down. Una versión suelta la quita quien
administra con `arx recover --drop`: lo autoriza su segundo factor y lo hace el guardián.

El mapa `keep` lleva las raíces por su inodo, su dispositivo y, en btrfs, su subvolumen; y una entrada con el inodo 0 por cada
sistema de ficheros que tenga alguna, para que en los demás no se mire nada más. Desde cada fichero se sube por sus
directorios hasta una raíz. Las instantáneas de LVM fino van por su dispositivo y por su uuid, con el número de
/dev/mapper/control en el sitio del disco: abiertas por Arx (snapkeep.Held) no se pueden quitar, y aquí se cuida de que tampoco se les
cambie la tabla ni el nombre. Un fichero abierto por su descriptor (open_by_handle_at) puede no tener directorio por el que
subir: los de las copias llevan el bit de MARK_MODE, que en un fichero normal no significa nada."""
from __future__ import annotations

import errno
import fcntl
import os
import struct

from arx import config
from arx.modules import bpflsm
from arx.modules.bpflsm import (HELPER_MAP_LOOKUP, HELPER_PID_TGID, HELPER_PROBE_READ_KERNEL, _sec_tail, _tree_rule, add_imm,
                                and_imm, call, insn, ld_map_fd, ldx_dw, ldx_w, mov_imm, mov_reg,
                                rsh_imm, st_dw, st_w, stx_dw, stx_w)

KEEP_COPIES, KEEP_BTRFS, KEEP_DM = 1, 2, 4     # el valor de una entrada: qué hay debajo
LEVELS = 256                       # cuántos directorios se suben; más hondo, vale MARK_MODE
MARK_MODE = 0o1000                 # el modo de los ficheros de las copias (el original está en el índice)
MAY_WRITE = 2
_AT = -56                          # la clave: inodo u64, dispositivo u32, subvolumen u32

HELPER_PROBE_READ_USER, HELPER_PROBE_READ_USER_STR = 112, 114
DM_DEV = 10 << 20 | 236            # /dev/mapper/control, como lo escribe el núcleo
DM_TYPE, DM_RENAME, DM_LOAD = 0xFD, 5, 9
DM_AT_START, DM_AT_DEV, DM_AT_NAME, DM_AT_UUID = 16, 40, 48, 176      # struct dm_ioctl
DM_LV = DM_AT_UUID + 4 + 32        # tras «LVM-» y el uuid del grupo, el del volumen
_TEXT = -232                       # un nombre de device-mapper (128)
_TAIL = b"-arx--00000000T000000"   # cómo acaba el de una versión: el 0, una cifra

NAME_HOOKS = ("keep_unlink", "keep_rmdir", "keep_create", "keep_mkdir", "keep_mknod", "keep_symln")
# Se llama por cada directorio de cada ruta que se abre: solo se pone con una raíz de btrfs
LAZY = "keep_perm"

# Los ioctl que cambian algo aunque el fichero esté abierto solo para leer
IOCTLS = (0x40086602, 0x40046602,        # FS_IOC_SETFLAGS (y la de 32 bits)
          0x401C5820,                    # FS_IOC_FSSETXATTR
          0x5000940F, 0x5000943F,        # BTRFS_IOC_SNAP_DESTROY y _V2
          0x50009401, 0x50009417,        # BTRFS_IOC_SNAP_CREATE y _V2
          0x5000940E, 0x50009418,        # BTRFS_IOC_SUBVOL_CREATE y _V2
          0x4008941A,                    # BTRFS_IOC_SUBVOL_SETFLAGS
          0xC0C89425, 0xC0C09425)        # BTRFS_IOC_SET_RECEIVED_SUBVOL (y la de 32 bits)


def needs(btf) -> dict:
    """{gancho: lo que necesita de la forma de los datos del núcleo}, y lo común en `keep`."""
    return {"d_sb": btf.member("dentry", "d_sb"), "s_root": btf.member("super_block", "s_root"),
            "i_mode": btf.member("inode", "i_mode"), "i_rdev": btf.member("inode", "i_rdev")}


def ready(hook: str, fds: dict) -> bool:
    """¿Se carga ese programa en un conjunto con estos mapas? El de LAZY, solo con una raíz de btrfs."""
    if not hook.startswith("keep_"):
        return True
    if "keep" not in fds or not bpflsm.tree_ready(fds):
        return False
    return hook != LAZY or KEEP_BTRFS in entries(fds["keep"]).values()


def entries(fd: int) -> dict:
    """{(inodo, dispositivo, subvolumen): valor} de lo que hay en el mapa."""
    ks, vs, n, _name = bpflsm.SEC_MAP_SPECS["keep"]
    try:
        got = bpflsm.map_items(fd, ks, vs, n)
    except OSError:
        return {}
    return {struct.unpack("<QII", k): struct.unpack("<I", v)[0] for k, v in got.items()}


def wanted(roots) -> dict:
    """Lo que va en el mapa para esas raíces [(inodo, dispositivo, subvolumen o 0)] y para las de LVM (dm_keys)."""
    out: dict[bytes, bytes] = {}
    disks: dict[int, int] = {}
    for ino, dev, subvol in roots:
        kind = KEEP_DM if dev == DM_DEV else KEEP_BTRFS if subvol else KEEP_COPIES
        out[struct.pack("<QII", int(ino), int(dev) & 0xFFFFFFFF, int(subvol) & 0xFFFFFFFF)] = struct.pack("<I", kind)
        disks[dev] = max(kind, disks.get(dev, 0))
    if len(out) + len(disks) > bpflsm.SEC_MAP_SPECS["keep"][2]:
        raise OSError(errno.ENOSPC, "keep")
    out.update({struct.pack("<QII", 0, int(d) & 0xFFFFFFFF, 0): struct.pack("<I", k) for d, k in disks.items()})
    return out


def dm_keys(roots, devices) -> list[tuple]:
    """Las entradas de las instantáneas de LVM: el principio del uuid de cada volumen y los dispositivos que tiene abiertos Arx."""
    out = [(int(dev) & 0xFFFFFFFF, DM_DEV, 0) for dev in devices]
    for r in roots.values() if isinstance(roots, dict) else ():
        for v in (r.get("versions") if isinstance(r, dict) else None) or ():
            uuid = v["dm"].get("uuid") if isinstance(v, dict) and isinstance(v.get("dm"), dict) else None
            raw = uuid[36:48].encode() if isinstance(uuid, str) else b""
            if len(raw) == 12:
                out.append((*struct.unpack("<Q", raw[:8]), DM_DEV, *struct.unpack("<I", raw[8:])))
    return out


# ── los programas ────────────────────────────────────────────────────────────
def _find(m: dict) -> list:
    return [ld_map_fd(1, m["keep"]), mov_reg(2, 10), add_imm(2, _AT), call(HELPER_MAP_LOOKUP)]


def _subvol(off: dict) -> list:
    """r1 = un inode de btrfs: el dispositivo de su subvolumen, en la clave."""
    b = off["btrfs"]
    return [mov_reg(3, 1), add_imm(3, b["btrfs_root"] - b["btrfs_vfs_inode"]), st_dw(10, -88, 0),
            mov_reg(1, 10), add_imm(1, -88), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
            ldx_dw(3, 10, -88), add_imm(3, b["btrfs_anon_dev"]), st_dw(10, -88, 0),
            mov_reg(1, 10), add_imm(1, -88), mov_imm(2, 4), call(HELPER_PROBE_READ_KERNEL),
            ldx_w(1, 10, -88), stx_w(10, 1, _AT + 12)]


def _climb(off: dict, m: dict, tag: str, end: str, yes: str, btrfs: bool) -> list:
    """Sube desde r7: a `yes` en una raíz, a `end` arriba del todo o al cabo de LEVELS."""
    return [mov_imm(9, 0),
            tag + "loop",
            ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, tag + "up"),
            ldx_dw(2, 1, off["i_ino"]), stx_dw(10, 2, _AT),
            *(_subvol(off) if btrfs else []),
            *_find(m), ("jne_imm", 0, 0, yes),
            tag + "up",
            ldx_dw(2, 7, off["d_parent"]), ("jeq_reg", 2, 7, end), ("jeq_imm", 2, 0, end), mov_reg(7, 2),
            add_imm(9, 1), ("jgt_imm", 9, LEVELS - 1, end), ("ja", tag + "loop")]


def _inside(off: dict, m: dict, tag: str, yes: str) -> list:
    """¿Está el dentry de r7 en una raíz de `keep`, o es una? A `yes` con él en r8; si no, sigue abajo.
    Usa r0-r5, r7-r9 y [r10-88, r10-40)."""
    out, end = tag + "out", tag + "end"
    return [("jeq_imm", 7, 0, out), mov_reg(8, 7),
            ldx_dw(1, 7, off["d_sb"]), ("jeq_imm", 1, 0, out),
            ldx_w(2, 1, off["s_dev"]), stx_w(10, 2, _AT + 8), st_w(10, _AT + 12, 0), st_dw(10, _AT, 0),
            *_find(m), ("jeq_imm", 0, 0, out),                    # en este sistema de ficheros no hay ninguna
            *([ldx_w(1, 0, 0), ("jeq_imm", 1, KEEP_BTRFS, tag + "b")] if off.get("btrfs") else []),
            *_climb(off, m, tag + "p", end, yes, False),
            *([tag + "b", *_climb(off, m, tag + "s", end, yes, True)] if off.get("btrfs") else []),
            end,
            # arriba del todo está la raíz de su sistema de ficheros; si no, no tenía por dónde subir
            ldx_dw(1, 7, off["d_sb"]), ("jeq_imm", 1, 0, out), ldx_dw(1, 1, off["s_root"]), ("jeq_reg", 1, 7, out),
            ldx_dw(1, 8, off["d_inode"]), ("jeq_imm", 1, 0, out),
            insn(0x69, 1, 1, off["i_mode"]), and_imm(1, 0o170000 | MARK_MODE), ("jeq_imm", 1, 0o100000 | MARK_MODE, yes),
            out]


def _verdict(off: dict, m: dict, inode_reg: bool = False) -> list:
    """`prot`: r8 es de una versión. Pasa quien pasa en los árboles; a los demás, se les niega y se apunta."""
    return [("ja", "allow"),
            "prot",
            *_tree_rule(off, m, "keep_deny", "allow"),
            "keep_deny",
            call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),
            mov_reg(1, 8), *([] if inode_reg else [mov_imm(8, 0), ldx_dw(1, 1, off["d_inode"]), ("jeq_imm", 1, 0, "to")]),
            ldx_dw(8, 1, off["i_ino"]),
            "to",
            mov_imm(7, bpflsm.KEEP_MARK),
            *_sec_tail(m["tries"])]


def name_program(off: dict, m: dict) -> bytes:
    """(dir, dentry): quitar o crear un nombre."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(7, 6, 8), *_inside(off, m, "a", "prot"), *_verdict(off, m)])


def rename_program(off: dict, m: dict) -> bytes:
    """(old_dir, old_dentry, new_dir, new_dentry): lo que se mueve y donde cae."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(7, 6, 8), *_inside(off, m, "a", "prot"),
                     ldx_dw(7, 6, 24), *_inside(off, m, "b", "prot"), *_verdict(off, m)])


def link_program(off: dict, m: dict) -> bytes:
    """(old_dentry, dir, new_dentry): un nombre más para un fichero de una versión, o uno nuevo dentro."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(7, 6, 0), *_inside(off, m, "a", "prot"),
                     ldx_dw(7, 6, 16), *_inside(off, m, "b", "prot"), *_verdict(off, m)])


def open_program(off: dict, m: dict) -> bytes:
    """file_open para escribir."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(1, 6, 0), ldx_w(2, 1, off["f_mode"]), and_imm(2, bpflsm.FMODE_WRITE_BIT),
                     ("jeq_imm", 2, 0, "allow"), ldx_dw(7, 1, off["f_path"] + off["p_dentry"]),
                     *_inside(off, m, "a", "prot"), *_verdict(off, m)])


def attr_program(off: dict, m: dict) -> bytes:
    """inode_setattr: vaciar (también O_TRUNC sin escribir), y modo, dueño y fechas."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(7, 6, 8 * off["setattr_dentry"]), *_inside(off, m, "a", "prot"),
                     *_verdict(off, m)])


def _user(at: int, size: int, where: int, helper: int = HELPER_PROBE_READ_USER) -> list:
    """`size` bytes de la orden (r7) desde `where`, en la pila."""
    return [mov_reg(1, 10), add_imm(1, at), mov_imm(2, size), mov_reg(3, 7), add_imm(3, where), call(helper)]


def _named(where: int, tag: str, yes: str, no: str) -> list:
    """¿Acaba como el de una versión el nombre que hay en r7+`where`? No se puede leer: es que sí, a `prot`."""
    return [*_user(_TEXT, 128, where, HELPER_PROBE_READ_USER_STR), ("jgt_imm", 0, 128, "prot"),
            ("jgt_imm", 0, len(_TAIL), tag + "long"), ("ja", no),
            tag + "long",
            mov_reg(3, 7), add_imm(3, where - len(_TAIL) - 1), bpflsm.add_reg(3, 0),
            mov_reg(1, 10), add_imm(1, _TEXT), mov_imm(2, len(_TAIL)), call(HELPER_PROBE_READ_USER), ("jne_imm", 0, 0, "prot"),
            *[x for i, c in enumerate(_TAIL) for x in (
                insn(0x71, 1, 10, _TEXT + i),
                *([add_imm(1, -48), ("jgt_imm", 1, 9, no)] if c == 0x30 else [("jne_imm", 1, c, no)]))],
            ("ja", yes)]


def _tables(off: dict, m: dict) -> list:
    """Una orden a device-mapper (r1 = cmd): cargar una tabla en una instantánea de Arx, dicha por su dispositivo, por su uuid
    o por su nombre, o ponerle un nombre que no sea de versión. vgrename le deja uno que sí lo es. Lo demás sigue en `files`."""
    return [mov_reg(2, 1), and_imm(2, 0xFF00), ("jne_imm", 2, DM_TYPE << 8, "files"),
            mov_reg(9, 1), and_imm(9, 0xFF), ("jeq_imm", 9, DM_LOAD, "dm"), ("jne_imm", 9, DM_RENAME, "files"),
            "dm",
            ldx_dw(2, 6, 0), ldx_dw(8, 2, off["f_path"] + off["p_dentry"]),
            ldx_dw(2, 2, off["f_inode"]), ("jeq_imm", 2, 0, "allow"), ldx_w(2, 2, off["i_rdev"]), ("jne_imm", 2, DM_DEV, "files"),
            st_dw(10, _AT, 0), st_w(10, _AT + 8, DM_DEV), st_w(10, _AT + 12, 0),
            *_find(m), ("jeq_imm", 0, 0, "allow"),                 # no hay ninguna de LVM
            ldx_dw(7, 6, 16), ("jeq_imm", 9, DM_RENAME, "name"),
            *_user(_AT, 4, DM_AT_DEV), ("jne_imm", 0, 0, "prot"),
            ldx_dw(1, 10, _AT), ("jeq_imm", 1, 0, "uuid"), *_find(m), ("jne_imm", 0, 0, "prot"),
            "uuid",
            *_user(_AT, 8, DM_LV), ("jne_imm", 0, 0, "prot"), *_user(_AT + 12, 4, DM_LV + 8), ("jne_imm", 0, 0, "prot"),
            ldx_dw(1, 10, _AT), ("jeq_imm", 1, 0, "name"), *_find(m), ("jne_imm", 0, 0, "prot"),
            "name",
            *_named(DM_AT_NAME, "n", "ours", "allow"),
            "ours",
            ("jne_imm", 9, DM_RENAME, "prot"),
            *_user(_TEXT, 4, DM_AT_START), ("jne_imm", 0, 0, "prot"), ldx_w(1, 10, _TEXT), bpflsm.add_reg(7, 1),
            *_named(0, "w", "allow", "prot"),
            "files"]


def ioctl_program(off: dict, m: dict, tables: bool = True) -> bytes:
    """(file, cmd, arg): los de IOCTLS, sobre un fichero o un directorio de una versión, y las órdenes de device-mapper."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(1, 6, 8), bpflsm.lsh_imm(1, 32), rsh_imm(1, 32),
                     *(_tables(off, m) if tables else []),
                     *[x for i, cmd in enumerate(IOCTLS)
                       for x in (insn(0xB4, 2, 0, 0, cmd - (1 << 32) if cmd >> 31 else cmd), ("jeq_reg", 1, 2, "mine"))],
                     ("ja", "allow"),
                     "mine",
                     ldx_dw(1, 6, 0), ldx_dw(7, 1, off["f_path"] + off["p_dentry"]),
                     *_inside(off, m, "a", "prot"), *_verdict(off, m)])


def mount_program(off: dict, m: dict) -> bytes:
    """sb_mount y move_mount (…, struct path *): montar sobre una versión."""
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(2, 6, 8), ("jeq_imm", 2, 0, "allow"), ldx_dw(7, 2, off["p_dentry"]),
                     *_inside(off, m, "a", "prot"), *_verdict(off, m)])


def perm_program(off: dict, m: dict) -> bytes:
    """inode_permission(inode, mask): escribir en el propio directorio de las instantáneas. Btrfs quita un subvolumen por su
    número sin dar el nombre a nadie más, y antes pregunta por el directorio en el que está."""
    if not off.get("btrfs"):
        raise bpflsm.BpfError(errno.ENOENT, "btrfs")
    return bpflsm.assemble([mov_reg(6, 1), ldx_dw(1, 6, 8), and_imm(1, MAY_WRITE), ("jeq_imm", 1, 0, "allow"),
                     ldx_dw(8, 6, 0), ("jeq_imm", 8, 0, "allow"), ldx_dw(1, 8, off["i_sb"]), ("jeq_imm", 1, 0, "allow"),
                     ldx_w(2, 1, off["s_dev"]), stx_w(10, 2, _AT + 8), st_w(10, _AT + 12, 0), st_dw(10, _AT, 0),
                     *_find(m), ("jeq_imm", 0, 0, "allow"), ldx_w(1, 0, 0), ("jne_imm", 1, KEEP_BTRFS, "allow"),
                     ldx_dw(2, 8, off["i_ino"]), stx_dw(10, 2, _AT), mov_reg(1, 8), *_subvol(off),
                     *_find(m), ("jne_imm", 0, 0, "prot"),
                     *_verdict(off, m, inode_reg=True)])


PROGRAMS = ({h: "name_program" for h in NAME_HOOKS}
            | {"keep_rename": "rename_program", "keep_link": "link_program", "keep_open": "open_program",
               "keep_attr": "attr_program", "keep_ioctl": "ioctl_program", "keep_ioctl32": "ioctl_program",
               "keep_mount": "mount_program", "keep_mvmnt": "mount_program", "keep_perm": "perm_program"})


# ── qué raíces hay (en el gate) ──────────────────────────────────────────────
SNAP_DIR = ".arx-snapshots"        # recovery.SNAP_DIR (este módulo lo carga el gate, sin aquel)
COPIES_DIR = "recovery"            # en el directorio de estado
STATE = "recovery.json"
FS_INFO = 0x8400941F               # BTRFS_IOC_FS_INFO: 1024 bytes, el fsid en 16-32
SYS_BTRFS = "/sys/fs/btrfs"        # una carpeta por cada sistema btrfs montado, en cualquier espacio de montajes


def _btrfs_id(fd: int) -> str | None:
    buf = bytearray(1024)
    try:
        fcntl.ioctl(fd, FS_INFO, buf)
    except OSError:
        return None
    h = bytes(buf[16:32]).hex()
    return "-".join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))


class Roots:
    """Las raíces de las versiones de recuperación, para SecretGuard.set_keep: la carpeta de las copias y cada
    `.arx-snapshots` de un btrfs montado (en la raíz de un montaje, donde dice recovery.json o, si ese sistema se monta en otro
    sitio, donde estaba dentro de él). Una de btrfs se queda mientras su sistema siga montado en algún sitio, aunque algo la
    tape o su montaje de aquí ya no esté; después sale: el núcleo da sus números a otro."""

    def __init__(self):
        self.have: dict[tuple, dict] = {}     # (ino, dev, subvol) → {path, fsid}
        self.inner: dict[str, set] = {}       # fsid → dónde está dentro del sistema de ficheros
        self.sign = None                      # con qué se miró la última vez

    def look(self, inherited=(), devices=()) -> list[dict]:
        """Al día. Devuelve las que dejan de estar (su sistema de ficheros se desmontó del todo). `inherited`: las del conjunto
        que se adoptó, que cuentan como de aquí. `devices`: los de las instantáneas de LVM que tiene abiertas el gate."""
        from arx.modules import fusefence
        state = str(config.standing_state_dir())
        table = fusefence.mounts()
        sign = (self._stat(os.path.join(state, STATE)), self._stat(os.path.join(state, COPIES_DIR), True), id(table),
                tuple(devices))
        if sign == self.sign and self._table is table:
            return []
        found = {}
        copies = self._key(os.path.join(state, COPIES_DIR), None)
        if copies:
            found[copies[0]] = {"path": os.path.join(state, COPIES_DIR), "fsid": None}
        btrfs = [m for m in table if m["fstype"] == "btrfs"]
        if btrfs or self.have:
            found.update(self._btrfs(btrfs, state, inherited))
        if devices or os.path.isdir("/sys/module/dm_thin_pool"):
            said = config.read_json(os.path.join(state, STATE), {}) or {}
            roots = said.get("roots") if isinstance(said, dict) else None
            found.update({k: {"path": None, "fsid": None} for k in dm_keys(roots, devices)})
        gone = []
        for key, at in self.have.items():
            if key in found or at["fsid"] is None:
                continue
            if os.path.isdir(os.path.join(SYS_BTRFS, at["fsid"])):
                found.setdefault(key, at)
            else:
                gone.append(at)
        self.have = self._fit(found)
        self.sign, self._table = sign, table
        return gone

    _table = None

    def _fit(self, found: dict[tuple, dict]) -> dict[tuple, dict]:
        """Las que caben en el mapa del núcleo, donde cada raíz ocupa una entrada y cada disco otra: las copias, las de LVM, las que
        ya se guardaban y las nuevas, en ese orden."""
        out, devs, most = {}, set(), bpflsm.SEC_MAP_SPECS["keep"][2]
        for key in sorted(found, key=lambda k: (found[k]["fsid"] is not None, k[1] == DM_DEV, k not in self.have)):
            if len(out) + len(devs) + 1 + (key[1] not in devs) <= most:
                out[key] = found[key]
                devs.add(key[1])
        return out

    @staticmethod
    def _stat(path: str, whole: bool = False):
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            return None
        return (st.st_dev, st.st_ino) if whole else (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)

    @staticmethod
    def _key(path: str, fsid) -> tuple | None:
        """((inodo, dispositivo, subvolumen), fsid) de una carpeta de root, sin seguir un enlace; None si no lo es."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return None
        try:
            if os.fstat(fd).st_uid != 0:
                return None
            key = bpflsm.root_key(fd)
            return None if key[2] is None else (key, _btrfs_id(fd) if key[2] and fsid is None else fsid)
        except OSError:
            return None
        finally:
            os.close(fd)

    def _btrfs(self, table: list, state: str, inherited) -> dict:
        found: dict[tuple, dict] = {}
        said = config.read_json(os.path.join(state, STATE), {}) or {}
        roots = said.get("roots") if isinstance(said, dict) else None
        subvols = [r["back"].get("subvol") for r in (roots.values() if isinstance(roots, dict) else ())
                   if isinstance(r, dict) and isinstance(r.get("back"), dict)]
        points: dict[str, dict] = {}
        for m in table:                       # el último montaje de un punto es el que se ve
            points[m["point"]] = m
        by_dev: dict[int, str] = {}
        look = [os.path.join(s, SNAP_DIR) for s in subvols if isinstance(s, str) and s.startswith("/")]
        look += [os.path.join(p, SNAP_DIR) for p in points]
        for p, m in points.items():
            fsid = self._fsid(p)
            if fsid:
                by_dev[bpflsm.kernel_dev(m["dev"])] = fsid
                top = m["root"].rstrip("/") + "/"
                look += [os.path.join(p, i[len(top):]) for i in self.inner.get(fsid, ()) if i.startswith(top)]
        for path in dict.fromkeys(look):
            got = self._key(path, None)
            if not got or not got[0][2] or not got[1]:
                continue
            found[got[0]] = {"path": path, "fsid": got[1]}
            at = max((p for p in points if path.startswith(p.rstrip("/") + "/")), key=len, default=None)
            if at is not None:
                self.inner.setdefault(got[1], set()).add(
                    os.path.join(points[at]["root"], os.path.relpath(path, at)))
        for key in inherited:                 # sin ruta: las que ya guardaba el conjunto y no se ven desde aquí
            if key[2] and key not in found and key[1] in by_dev:
                found[key] = {"path": None, "fsid": by_dev[key[1]]}
        return found

    @staticmethod
    def _fsid(point: str) -> str | None:
        try:
            fd = os.open(point, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return None
        try:
            return _btrfs_id(fd)
        finally:
            os.close(fd)

    def keys(self) -> list[tuple]:
        return sorted(self.have)
