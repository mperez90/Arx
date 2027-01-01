"""0.1.2 · árboles valiosos (kernel.valuable): lo que cuenta para el presupuesto y lo que no, con los programas
ensamblados de kshield ejecutados en un intérprete de eBPF (memoria por bytes y mapas en esa memoria).

  · vt_open (file_open) apunta en vcreated, con la hora, el fichero que un open crea dentro de un árbol; fuera no.
  · Borrar, truncar o renombrar encima no cuenta si el fichero afectado (en un renombre encima, el del destino) se creó
    hace menos de VT_RECENT_S; cuenta si es de antes, si no está apuntado o si su número de inodo es de otro fichero
    (otra generación). Volver a abrirlo sin crearlo no lo hace nuevo.
  · Escribir (vt_perm, file_permission con MAY_WRITE) o proyectar compartido con escritura (vt_mmap) un fichero de antes
    cuenta una vez por fichero y ventana; truncar lo ya contado no cuenta otra vez; lo visto fuera de todo árbol va a
    otro mapa. Un fichero de un árbol no se enlaza fuera (vt_link), como las carpetas.
  · Cada cuenta apunta como recién creados como mucho VT_CREATE_QUOTA por árbol en VT_RECENT_S.
  · Un directorio de dentro de un árbol que sale de él se niega (y se apunta para el aviso); dentro del árbol cuenta
    uno. Uno creado hace poco (vt_mkdir, fexit de vfs_mkdir) sale sin contar, salvo que se le haya metido algo de antes.
    Desde la sesión que abrió una ventana de Arx con su cuenta, sale, cuenta uno y se apunta.
  · Pasado el presupuesto, se niega.
  · kbrake: el filtro de rename, con los modos de los dos lados.
En un núcleo de verdad: el lab de la VM.
Corre con:  python -m unittest discover -s tests
"""
import errno
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, kshield  # noqa: E402

OFF = {"d_inode": 48, "d_parent": 24, "i_ino": 64, "i_sb": 40, "s_dev": 16, "i_size": 80, "i_generation": 88,
       "i_mode": 0, "f_mode": 20, "f_path": 16, "path_dentry": 8, "loginuid": 200, "task_sessionid": 204,
       "mkdir_dentry": 2, "mkdir_nargs": 4, "mkdir_ret_ptr": False, "vma_flags": 32, "vma_file": 136, "vmf_vma": 0,
       "d_flags": 4, "dcache_disconnected": 0x20, "f_inode": 40, "task_cred": 208, "cred_fsuid": 20,
       "f_flags": 48, "bf_user_path": 72, "backing_file_tid": 4040, "kf_rdonly_cast": 5050,
       "path_mnt": 0, "vfs_sb": 8, "d_sb": 56, "task_flags": 216, "tgid": 220, "group_leader": 224,
       "start_boottime": 232, "thread_pid": 240, "task_ptrace": 248, "pid_level": 4, "pid_numbers": 8, "upid_nr": 0,
       "s_magic": 24, "i_mapping": 56, "f_mapping": 200, "mapping_host": 0, "mmap_writable": 16,
       "cred_user_ns": 40, "ns_parent": 0, "ns_level": 8, "ns_owner": 12}
FDS = {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "vcreated": 9, "vwritten": 10, "vdir": 11,
       "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18,
       "vabudget": 19, "vtotal": 20, "vwinused": 21, "vstopped": 22, "vcgc": 24, "vself": 25, "vcgdeep": 26,
       "vtsub": 27, "vansub": 28, "vlive": 30, "vlivecnt": 31, "vtlcap": 32,
       "vhostuid": 33, "vctr": 34, "vliveflag": 35, "vlbudget": 36, "vllearn": 37, "vlscan": 38}
KEY = {3: 16, 4: 4, 5: 8, 6: 8, 7: 16, 9: 16, 10: 16, 11: 16, 12: 8, 13: 24, 14: 8, 15: 4, 16: 16, 17: 8, 18: 4, 19: 8,
       20: 4, 21: 16, 22: 4, 24: 16, 25: 4, 26: 8, 27: 16, 28: 16, 30: 24, 31: 8, 32: 4, 33: 4, 34: 8,
       35: 8, 36: 8, 37: 4, 38: 8}
VALUE = {3: 8, 4: 8, 5: 32, 6: 8, 7: 4, 9: 8, 10: 8, 11: 16, 12: 8, 13: 8, 14: 16, 15: 4, 16: 8, 17: 56, 18: 8, 19: 8,
         20: 32, 21: 8, 22: 16, 24: 16, 25: 16, 26: 4, 27: 8, 28: 8, 30: 16, 31: 8, 32: 8, 33: 4,
         34: 4, 35: 8, 36: 8, 37: 8, 38: 8}
BIRTH = 777 * 10_000_000                                     # el nacimiento del proceso que escribe (ns)
TASK, LOGINUID, SES = 0x50000, 1000, 4242
S_IFREG, S_IFDIR, S_IFLNK, S_IFBLK = 0o100000, 0o040000, 0o120000, 0o060000
M64 = (1 << 64) - 1
SEC = 1_000_000_000
UID, DEV = 1000, 9


class VM:
    """El subconjunto de eBPF que usan estos programas. Los valores de los mapas viven en la memoria: lo que el programa
    cambia en ellos (atomic_add) queda en el mapa."""

    def __init__(self):
        self.mem: dict[int, int] = {}
        self.maps: dict[int, dict[bytes, int]] = {fd: {} for fd in KEY}
        self.heap = 0x100000
        self.now = 1000 * SEC
        self.uid = UID
        self.tgid, self.comm, self.signals = 4321, b"kworker-ish", []
        self.cg, self.signal_rc = 77, 0
        for i in range(4):                                   # vstate es un array: sus 4 entradas existen
            self.maps[4][struct.pack("<I", i)] = self.alloc(8)
        for i in range(kshield.VT_TREES_MAX + 1):            # vtotal, también
            self.maps[20][struct.pack("<I", i)] = self.alloc(32)

    def alloc(self, n):
        a, self.heap = self.heap, self.heap + max(64, n)
        return a

    def put(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def get(self, addr, size):
        return sum(self.mem.get(addr + i, 0) << (8 * i) for i in range(size))

    def read(self, addr, n):
        return bytes(self.mem.get(addr + i, 0) for i in range(n))

    def write(self, addr, data):
        for i, byte in enumerate(data):
            self.mem[addr + i] = byte

    def update(self, fd, key, value):
        a = self.maps[fd].get(key)
        if a is None:
            a = self.maps[fd][key] = self.alloc(VALUE[fd])
        self.write(a, value[:VALUE[fd]].ljust(VALUE[fd], b"\0"))

    def value(self, fd, key):
        a = self.maps[fd].get(key)
        return None if a is None else self.read(a, VALUE[fd])

    def run(self, code: bytes, ctx: int, pc: int = 0, regs: list | None = None, stack: int = 0x7FFF0000) -> int:
        """Desde `pc` (un subprograma: el de bpf_for_each_map_elem), con sus registros y su pila."""
        r = regs or [0] * 11
        if regs is None:
            r[1] = ctx
        r[10] = stack
        self.code_now = code
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        for _ in range(200000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            simm = imm & M64
            if op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = simm
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif op == 0x0F:
                r[dst] = (r[dst] + r[src]) & M64
            elif op == 0x1F:
                r[dst] = (r[dst] - r[src]) & M64
            elif op == 0x37:
                r[dst] = r[dst] // imm
            elif op == 0x27:
                r[dst] = (r[dst] * imm) & M64
            elif op == 0x4F:
                r[dst] = r[dst] | r[src]
            elif op == 0x44:                                  # or de 32 bits: lo de arriba, a cero
                r[dst] = (r[dst] | (imm & 0xFFFFFFFF)) & 0xFFFFFFFF
            elif op == 0x54:                                  # and de 32 bits
                r[dst] = (r[dst] & (imm & 0xFFFFFFFF)) & 0xFFFFFFFF
            elif op in (0x16, 0x56):                          # jeq32 / jne32 con inmediato
                if ((r[dst] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)) == (op == 0x16):
                    pc += off
            elif op == 0x5E:                                  # jne32 entre registros
                if (r[dst] & 0xFFFFFFFF) != (r[src] & 0xFFFFFFFF):
                    pc += off
            elif op == 0xD6:                                  # jsle32 con inmediato (con signo)
                a = r[dst] & 0xFFFFFFFF
                if (a - (1 << 32) if a >= 1 << 31 else a) <= imm:
                    pc += off
            elif op == 0x57:
                r[dst] = r[dst] & simm
            elif op == 0x67:
                r[dst] = (r[dst] << imm) & M64
            elif op == 0x77:
                r[dst] = r[dst] >> imm
            elif op in (0x79, 0x61, 0x69, 0x71):
                r[dst] = self.get(r[src] + off, {0x79: 8, 0x61: 4, 0x69: 2, 0x71: 1}[op])
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, simm)
            elif op == 0xDB:
                self.put(r[dst] + off, 8, (self.get(r[dst] + off, 8) + r[src]) & M64)
            elif op == 0x5F:
                r[dst] = r[dst] & r[src]
            elif op == 0x18 and src == 0:                     # un número de 64 bits
                r[dst] = (imm & 0xFFFFFFFF) | (insns[pc][3] & 0xFFFFFFFF) << 32
                pc += 1
            elif op == 0x18 and src == bpflsm.BPF_PSEUDO_FUNC:
                r[dst] = ("func", pc + imm)
                pc += 1
            elif op == 0x18:
                assert src == bpflsm.BPF_PSEUDO_MAP_FD
                r[dst] = ("map", imm)
                pc += 1
            elif op & 0x07 == 0x05 and op not in (0x85, 0x95):
                kind, other = op & 0xF0, (r[src] if op & 0x08 else simm)
                taken = {0x00: True, 0x10: r[dst] == other, 0x50: r[dst] != other, 0x20: r[dst] > other,
                         0x30: r[dst] >= other, 0x40: bool(r[dst] & other)}[kind]
                if taken:
                    pc += off
            elif op == 0x85 and src == 2:                     # kfunc: bpf_rdonly_cast(obj, tipo) = obj
                assert (imm, r[2]) == (OFF["kf_rdonly_cast"], OFF["backing_file_tid"]), (imm, r[2])
                r[0] = r[1]
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return r[0] - (1 << 64) if r[0] >= 1 << 63 else r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")

    def helper(self, n, r):
        if n == bpflsm.HELPER_KTIME:
            return self.now
        if n == bpflsm.HELPER_UID_GID:
            return (self.uid << 32) | self.uid
        if n == kshield.HELPER_CURRENT_CGROUP:
            return 77
        if n in (kshield.HELPER_CURRENT_TASK, bpflsm.HELPER_CURRENT_TASK_BTF):
            return TASK
        if n == kshield.HELPER_PID_TGID:
            return (self.tgid << 32) | (self.tgid + 1)
        if n == kshield.HELPER_COMM:
            self.write(r[1], (self.comm + b"\0" * 16)[:r[2]])
            return 0
        if n == kshield.HELPER_SEND_SIGNAL:
            if self.signal_rc == 0:
                self.signals.append((self.tgid, r[1]))       # a quien llama, y a nadie más
            return self.signal_rc & M64
        if n == kshield.HELPER_ANCESTOR_CGROUP:   # (self.cgs: {nivel: id}; sin él, self.cg)
            return getattr(self, "cgs", {}).get(r[1], self.cg)
        if n == kshield.HELPER_PROBE_READ_USER:
            self.write(r[1], self.read(r[3], r[2]))
            return 0
        if n == kshield.HELPER_PROBE_READ_KERNEL:
            self.write(r[1], self.read(r[3], r[2]))
            return 0
        if n == bpflsm.HELPER_FOR_EACH_MAP_ELEM:           # cb(mapa, clave, valor, ctx) por cada entrada
            fd, start, ctx, code = r[1][1], r[2][1], r[3], self.code_now
            self.scans = getattr(self, "scans", 0) + 1
            self.now += getattr(self, "walk_ns", 0)
            n_done = 0
            for key in list(self.maps[fd]):
                if key not in self.maps[fd]:
                    continue
                kaddr = self.alloc(len(key))
                self.write(kaddr, key)
                regs = [0] * 11
                regs[1], regs[2], regs[3], regs[4] = ("map", fd), kaddr, self.maps[fd][key], ctx
                n_done += 1
                if self.run(code, 0, start, regs, stack=0x6FFF0000) == 1:
                    break
            self.code_now = code
            return n_done
        fd = r[1][1]
        key = self.read(r[2], KEY[fd])
        if n == bpflsm.HELPER_MAP_DELETE:
            return 0 if self.maps[fd].pop(key, None) is not None else -2
        if n == bpflsm.HELPER_MAP_LOOKUP:
            return self.maps[fd].get(key, 0)
        if n == bpflsm.HELPER_MAP_UPDATE:
            if r[4] == 1 and key in self.maps[fd]:            # BPF_NOEXIST
                return (-17) & M64
            if key not in self.maps[fd] and len(self.maps[fd]) >= getattr(self, "cap", {}).get(fd, 1 << 30):
                return (-7) & M64                             # E2BIG: lleno
            self.update(fd, key, self.read(r[3], VALUE[fd]))
            return 0
        raise AssertionError(n)


class Fs:
    """Directorios, ficheros y los programas: lo justo para llamar a cada gancho como lo haría el núcleo."""

    def __init__(self, budget=100):
        self.vm = VM()
        self.sb = self.vm.alloc(64)
        self.vm.put(self.sb + OFF["s_dev"], 4, DEV)
        self.next_ino = 100
        self.root = self.dir(None)
        self.tree = self.dir(self.root)
        self.outside = self.dir(self.root)
        ino = self.vm.get(self.vm.get(self.tree + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        self.vm.update(3, struct.pack("<QQ", ino, DEV), struct.pack("<I", 1))      # el árbol 1
        self.vm.update(15, struct.pack("<I", DEV), struct.pack("<I", 1))          # su sistema de ficheros
        for i, v in ((0, 1), (1, budget), (2, 60 * SEC)):
            self.vm.update(4, struct.pack("<I", i), struct.pack("<Q", v))
        self.code = {name: kshield.valuable_program(OFF, FDS, kind, arg)
                     for name, (_f, kind, arg) in kshield.VALUABLE_HOOKS.items()}
        self.code["vt_mkdir"] = kshield.valuable_program(OFF, FDS, "mkdir", 0)
        self.code["vt_mkwrite"] = kshield.valuable_program(OFF, FDS, "mkwrite", 0)
        self.vm.put(TASK + OFF["loginuid"], 4, LOGINUID)
        self.vm.put(TASK + OFF["task_sessionid"], 4, SES)
        self.cred = self.vm.alloc(64)
        self.vm.put(TASK + OFF["task_cred"], 8, self.cred)
        self.vm.put(TASK + OFF["tgid"], 4, 4321)
        self.vm.put(TASK + OFF["group_leader"], 8, TASK)
        self.vm.put(TASK + OFF["start_boottime"], 8, BIRTH)
        self.pid = self.vm.alloc(64)                          # struct pid: nivel 0, el del sistema
        self.vm.put(TASK + OFF["thread_pid"], 8, self.pid)
        self.as_user(UID)

    def in_container(self, nr=1):
        """Quien escribe, en un espacio de pids de nivel 1, con ese número dentro."""
        self.vm.put(self.pid + OFF["pid_level"], 4, 1)
        self.vm.put(self.pid + OFF["pid_numbers"] + 16 + OFF["upid_nr"], 4, nr)

    def as_user(self, uid, fsuid=None, kthread=False):
        self.vm.uid = uid
        self.vm.put(self.cred + OFF["cred_fsuid"], 4, uid if fsuid is None else fsuid)
        self.vm.put(TASK + OFF["task_flags"], 4, kshield.PF_KTHREAD if kthread else 0)

    def dir(self, parent):
        return self.dentry(parent, size=4096, mode=S_IFDIR | 0o755)

    def mkdir(self, parent, rc=0):
        """vfs_mkdir(idmap, dir, dentry, mode) que vuelve con `rc` (el fexit ve los argumentos y el retorno)."""
        d = self.dir(parent)
        self.assertzero(self.call("vt_mkdir", 0, 0, d, 0o755, rc & ((1 << 64) - 1)))
        return d

    def window(self, until_s):
        self.vm.update(12, struct.pack("<II", LOGINUID, SES), struct.pack("<Q", self.vm.now + int(until_s * SEC)))

    def dir_notes(self, lu=LOGINUID):
        v = self.vm.value(11, struct.pack("<QII", (UID << 32) | 1, lu, 0))
        return (0, 0) if v is None else struct.unpack("<QQ", v)

    def free(self, parent):
        d = self.dentry(parent)
        self.vm.put(d + OFF["d_inode"], 8, 0)
        return d

    def dentry(self, parent, size=6, ino=None, gen=1, mode=S_IFREG | 0o644):
        vm = self.vm
        d, inode = vm.alloc(128), vm.alloc(128)
        if ino is None:
            ino, self.next_ino = self.next_ino, self.next_ino + 1
        vm.put(d + OFF["d_inode"], 8, inode)
        vm.put(d + OFF["d_parent"], 8, parent if parent is not None else d)
        vm.put(inode + OFF["i_ino"], 8, ino)
        vm.put(inode + OFF["i_sb"], 8, self.sb)
        vm.put(inode + OFF["i_size"], 8, size)
        vm.put(inode + OFF["i_generation"], 4, gen)
        vm.put(inode + OFF["i_mode"], 2, mode)
        return d

    def call(self, hook, *args):
        ctx = self.vm.alloc(64)
        for i, a in enumerate(args):
            self.vm.put(ctx + 8 * i, 8, a)
        return self.vm.run(self.code[hook], ctx)

    def file(self, d, mode):
        f = self.vm.alloc(256)
        self.vm.put(f + OFF["f_mode"], 4, mode)
        self.vm.put(f + OFF["f_path"] + OFF["path_dentry"], 8, d)
        inode = self.vm.get(d + OFF["d_inode"], 8)
        self.vm.put(f + OFF["f_inode"], 8, inode)
        self.vm.put(f + OFF["f_mapping"], 8, self.mapping(inode))
        return f

    def mapping(self, inode):
        """El address_space del inodo (host = el inodo; i_mmap_writable, las proyecciones con escritura vivas)."""
        maps = self.__dict__.setdefault("mappings", {})
        if inode not in maps:
            m = maps[inode] = self.vm.alloc(64)
            self.vm.put(m + OFF["mapping_host"], 8, inode)
            self.vm.put(m + OFF["mmap_writable"], 4, 1)
        return maps[inode]

    def tmpfile(self, parent):
        """open(O_TMPFILE) en `parent`: un fichero nuevo sin nombre (sin FMODE_CREATED)."""
        d = self.dentry(parent)
        f = self.file(d, 0x2)
        self.vm.put(f + OFF["f_flags"], 4, kshield.O_TMPFILE_BIT | 0o200000 | 0o2)   # O_TMPFILE | O_RDWR
        self.assertzero(self.call("vt_open", f))
        return d

    def ioctl(self, d, cmd):
        return self.call("vt_ioctl", self.file(d, 0x3), cmd, 0)

    def open(self, d, write=True):
        """open() de un fichero que ya estaba (para escribir, o solo para leer)."""
        return self.call("vt_open", self.file(d, 0x3 if write else 0x1))

    def write(self, d, mask=0x2):
        """file_permission(file, mask): un write, un pwrite, io_uring, splice, copy_file_range, fallocate (MAY_WRITE)
        o un read (MAY_READ)."""
        return self.call("vt_perm", self.file(d, 0x3), mask)

    def vma(self, d, shared=True):
        v = self.vm.alloc(256)
        self.vm.put(v + OFF["vma_flags"], 8, kshield.VM_SHARED if shared else 0)
        self.vm.put(v + OFF["vma_file"], 8, self.file(d, 0x3))
        return v

    def backing(self, real, user, bit=1 << 25, mnt_sb=None, d_sb=None):
        """El fichero de respaldo que overlayfs pone en la proyección: f_path, el de su capa (`real`); user_path, el
        que se abrió (`user`), con su montaje. `bit`: el de FMODE_BACKING en ese núcleo (0: no lo es)."""
        sb = self.vm.get(self.vm.get(user + OFF["d_inode"], 8) + OFF["i_sb"], 8)
        self.vm.put(user + OFF["d_sb"], 8, sb if d_sb is None else d_sb)
        mnt = self.vm.alloc(64)
        self.vm.put(mnt + OFF["vfs_sb"], 8, sb if mnt_sb is None else mnt_sb)
        f = self.vm.alloc(128)
        self.vm.put(f + OFF["f_mode"], 4, 0x3 | bit)
        self.vm.put(f + OFF["f_path"] + OFF["path_dentry"], 8, real)
        self.vm.put(f + OFF["bf_user_path"] + OFF["path_mnt"], 8, mnt)
        self.vm.put(f + OFF["bf_user_path"] + OFF["path_dentry"], 8, user)
        v = self.vm.alloc(256)
        self.vm.put(v + OFF["vma_flags"], 8, kshield.VM_SHARED)
        self.vm.put(v + OFF["vma_file"], 8, f)
        return v

    def layer(self):
        """Un directorio de la capa de arriba: otro sistema de ficheros, sin árbol."""
        sb = self.vm.alloc(64)
        self.vm.put(sb + OFF["s_dev"], 4, DEV + 1)
        d = self.dir(None)
        self.vm.put(self.vm.get(d + OFF["d_inode"], 8) + OFF["i_sb"], 8, sb)
        f = self.dentry(d)
        self.vm.put(self.vm.get(f + OFF["d_inode"], 8) + OFF["i_sb"], 8, sb)
        return f

    def mprotect(self, d, prot, shared=True):
        return self.call("vt_mprotect", self.vma(d, shared), 0, prot)

    def mkwrite(self, d, shared=True):
        vmf = self.vm.alloc(64)
        self.vm.put(vmf + OFF["vmf_vma"], 8, self.vma(d, shared))
        return self.call("vt_mkwrite", vmf, 0)

    def truncate(self, d):
        return self.call("vt_ftruncate", self.file(d, 0x3))

    def link(self, src, dst):
        return self.call("vt_link", src, 0, dst)

    def mmap(self, d, prot, flags):
        return self.call("vt_mmap", self.file(d, 0x3), 0, prot, flags)

    def create(self, parent, created=True, **kw):
        """open(O_CREAT) de un fichero nuevo en `parent` (con `created` False: un open de uno que ya estaba)."""
        d = self.dentry(parent, **kw)
        self.assertzero(self.call("vt_open", self.file(d, (kshield.FMODE_CREATED if created else 0) | 0x2)))
        return d

    def assertzero(self, rc):
        assert rc == 0, rc

    def unlink(self, d):
        return self.call("vt_unlink", 0, d)

    def rename(self, src, dst):
        """dst: el dentry del destino (con su fichero si había uno, sin él si no)."""
        return self.call("vt_rename", 0, src, 0, dst)

    def spent(self):
        v = self.vm.value(5, struct.pack("<Q", (UID << 32) | 1))
        return 0 if v is None else struct.unpack_from("<QQ", v)[1]


class WhatCounts(unittest.TestCase):
    def test_a_file_created_in_the_window_and_removed_does_not_count(self):
        fs = Fs()
        tmp = fs.create(fs.tree)
        fs.vm.now += 30 * SEC
        self.assertEqual(fs.unlink(tmp), 0)
        self.assertEqual(fs.spent(), 0)

    def test_arx_does_not_count_by_its_identity(self):
        key = struct.pack("<QQ", 4321, 777)                   # su tgid y su comienzo, en ticks (BIRTH)
        for known, start, spent in ((key, BIRTH, 0), (key, BIRTH + 10 ** 7, 3), (b"", BIRTH, 3)):
            fs = Fs(budget=2)
            fs.vm.put(TASK + OFF["start_boottime"], 8, start)
            if known:
                fs.vm.update(7, known, struct.pack("<I", 1))
            got = [fs.unlink(fs.dentry(fs.tree)) for _ in range(3)]
            self.assertEqual((got[2], fs.spent()), (-bpflsm.EPERM if spent else 0, spent), (known, start))

    def test_a_file_from_before_counts(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        self.assertEqual(fs.unlink(old), 0)
        self.assertEqual(fs.spent(), 1)

    def test_opening_an_existing_file_does_not_make_it_new(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        self.assertEqual(fs.open(old, write=False), 0)
        self.assertEqual(fs.unlink(old), 0)
        self.assertEqual(fs.spent(), 1)
        self.assertEqual(fs.vm.maps[9], {})

    def test_after_the_window_a_created_file_counts(self):
        fs = Fs()
        f = fs.create(fs.tree)
        fs.vm.now += (kshield.VT_RECENT_S + 1) * SEC
        fs.unlink(f)
        self.assertEqual(fs.spent(), 1)

    def test_creation_is_recorded_only_inside_a_tree(self):
        fs = Fs()
        fs.create(fs.outside)
        self.assertEqual(fs.vm.maps[9], {})
        fs.create(fs.dir(fs.dir(fs.tree)))                    # dos niveles por debajo, sí
        self.assertEqual(len(fs.vm.maps[9]), 1)

    def test_an_inode_number_of_another_generation_is_not_new(self):
        fs = Fs()
        fs.create(fs.tree, ino=500, gen=1)
        other = fs.dentry(fs.tree, ino=500, gen=2)
        fs.unlink(other)
        self.assertEqual(fs.spent(), 1)

    def test_an_empty_file_does_not_count(self):
        fs = Fs()
        fs.unlink(fs.dentry(fs.tree, size=0))
        self.assertEqual(fs.spent(), 0)

    def test_a_rename_over_counts_the_file_it_replaces_unless_it_is_new(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        fs.rename(fs.create(fs.tree), old)                    # un temporal nuevo encima de uno de antes
        self.assertEqual(fs.spent(), 1)
        newer = fs.create(fs.tree)
        fs.rename(fs.create(fs.tree), newer)                  # encima de uno nuevo: no
        self.assertEqual(fs.spent(), 1)
        fs.rename(fs.create(fs.outside), fs.dentry(fs.tree))  # desde fuera del árbol, igual
        self.assertEqual(fs.spent(), 2)

    def test_a_rename_to_a_free_name_counts_only_the_file_that_moves(self):
        fs = Fs()
        free = fs.dentry(fs.tree)
        fs.vm.put(free + OFF["d_inode"], 8, 0)                # el nombre de destino, sin fichero
        fs.rename(fs.create(fs.tree), free)
        self.assertEqual(fs.spent(), 0)
        free2 = fs.dentry(fs.tree)
        fs.vm.put(free2 + OFF["d_inode"], 8, 0)
        fs.rename(fs.dentry(fs.tree), free2)                  # uno de antes que se mueve
        self.assertEqual(fs.spent(), 1)

    def test_past_the_budget_it_is_refused(self):
        fs = Fs(budget=3)
        got = [fs.unlink(fs.dentry(fs.tree)) for _ in range(5)]
        self.assertEqual(got, [0, 0, 0, -bpflsm.EPERM, -bpflsm.EPERM])
        tmp = [fs.unlink(fs.create(fs.tree)) for _ in range(5)]   # lo recién creado sigue sin contar
        self.assertEqual(tmp, [0] * 5)


class Directories(unittest.TestCase):
    def test_a_directory_that_leaves_its_tree_is_refused(self):
        fs = Fs()
        sub = fs.dir(fs.tree)
        fs.dentry(sub)
        dst = fs.dentry(fs.outside)
        fs.vm.put(dst + OFF["d_inode"], 8, 0)                 # el nombre nuevo, fuera del árbol
        self.assertEqual(fs.rename(sub, dst), -bpflsm.EPERM)
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.dir_notes(), (1, 0))              # apuntado para el aviso
        self.assertEqual(fs.vm.maps[6], {})                   # no es el freno del presupuesto

    def test_a_directory_that_moves_inside_its_tree_counts_one(self):
        fs = Fs()
        sub, other = fs.dir(fs.tree), fs.dir(fs.tree)
        dst = fs.dentry(other)
        fs.vm.put(dst + OFF["d_inode"], 8, 0)
        self.assertEqual(fs.rename(sub, dst), 0)
        self.assertEqual(fs.spent(), 1)

    def test_a_directory_to_another_tree_is_refused(self):
        fs = Fs()
        second = fs.dir(fs.root)
        ino = fs.vm.get(fs.vm.get(second + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        fs.vm.update(3, struct.pack("<QQ", ino, DEV), struct.pack("<I", 2))       # el árbol 2
        dst = fs.dentry(second)
        fs.vm.put(dst + OFF["d_inode"], 8, 0)
        self.assertEqual(fs.rename(fs.dir(fs.tree), dst), -bpflsm.EPERM)

    def test_the_tree_root_does_not_move_and_directories_outside_go(self):
        fs = Fs()
        dst = fs.dentry(fs.outside)
        fs.vm.put(dst + OFF["d_inode"], 8, 0)
        self.assertEqual(fs.rename(fs.tree, dst), -bpflsm.EPERM)   # la raíz, sin ventana: no
        self.assertEqual(fs.rename(fs.dir(fs.outside), dst), 0)
        self.assertEqual(fs.spent(), 0)


    def test_a_directory_created_in_the_window_moves_out_freely(self):
        fs = Fs()
        new = fs.mkdir(fs.tree)
        fs.dentry(new)
        self.assertEqual(fs.rename(new, fs.free(fs.outside)), 0)
        self.assertEqual((fs.spent(), fs.dir_notes()), (0, (0, 0)))
        fs.vm.now += (kshield.VT_RECENT_S + 1) * SEC
        self.assertEqual(fs.rename(new, fs.free(fs.outside)), -bpflsm.EPERM)   # pasado el plazo, ya no es nueva

    def test_only_a_successful_mkdir_inside_a_tree_is_recorded(self):
        fs = Fs()
        fs.mkdir(fs.outside)
        fs.mkdir(fs.tree, rc=-17)                             # EEXIST
        self.assertEqual(fs.vm.maps[9], {})
        fs.mkdir(fs.tree)
        self.assertEqual(len(fs.vm.maps[9]), 1)

    def test_a_mkdir_that_returns_the_new_dentry_is_recorded_from_it(self):
        fs = Fs()
        fs.code["vt_mkdir"] = kshield.valuable_program({**OFF, "mkdir_ret_ptr": True}, FDS, "mkdir", 0)
        passed, made = fs.free(fs.tree), fs.dir(fs.tree)      # 6.15+: puede devolver otro dentry
        fs.call("vt_mkdir", 0, 0, passed, 0o755, made)
        made_ino = fs.vm.get(fs.vm.get(made + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        self.assertEqual([struct.unpack("<QII", k)[0] for k in fs.vm.maps[9]], [made_ino])
        fs.call("vt_mkdir", 0, 0, fs.dir(fs.tree), 0o755, (-17) & ((1 << 64) - 1))   # ERR_PTR
        self.assertEqual(len(fs.vm.maps[9]), 1)

    def test_an_older_directory_moved_into_a_new_one_makes_it_not_new(self):
        fs = Fs()
        new = fs.mkdir(fs.tree)
        inner = fs.mkdir(new)
        old = fs.dir(fs.tree)
        self.assertEqual(fs.rename(old, fs.free(inner)), 0)  # dentro del árbol: cuenta uno
        self.assertEqual(fs.spent(), 1)
        self.assertEqual(fs.rename(new, fs.free(fs.outside)), -bpflsm.EPERM)
        self.assertEqual(fs.rename(inner, fs.free(fs.outside)), -bpflsm.EPERM)

    def test_with_an_account_window_of_its_session_a_directory_leaves_and_is_reported(self):
        fs = Fs()
        fs.window(300)
        self.assertEqual(fs.rename(fs.dir(fs.tree), fs.free(fs.outside)), 0)
        self.assertEqual((fs.spent(), fs.dir_notes()), (1, (0, 1)))
        fs.vm.now += 301 * SEC                                # la ventana se cerró
        self.assertEqual(fs.rename(fs.dir(fs.tree), fs.free(fs.outside)), -bpflsm.EPERM)
        self.assertEqual(fs.dir_notes(), (1, 1))
        fs.vm.update(12, struct.pack("<II", LOGINUID, SES + 1), struct.pack("<Q", fs.vm.now + 300 * SEC))
        self.assertEqual(fs.rename(fs.dir(fs.tree), fs.free(fs.outside)), -bpflsm.EPERM)   # otra sesión: no

    def test_the_refusal_is_noted_with_who_logged_in(self):
        fs = Fs()
        fs.rename(fs.dir(fs.tree), fs.free(fs.outside))
        self.assertEqual(fs.dir_notes(LOGINUID), (1, 0))
        fs2 = Fs()
        fs2.code["vt_rename"] = kshield.valuable_program({k: v for k, v in OFF.items() if k != "loginuid"}, FDS,
                                                         "rename", 1)
        fs2.rename(fs2.dir(fs2.tree), fs2.free(fs2.outside))
        self.assertEqual(fs2.dir_notes(0xFFFFFFFF), (1, 0))   # sin loginuid

    def test_without_the_session_fields_there_is_no_window(self):
        fs = Fs()
        off = {k: v for k, v in OFF.items() if k != "task_sessionid"}
        fs.code["vt_rename"] = kshield.valuable_program(off, FDS, "rename", 1)
        fs.window(300)
        self.assertEqual(fs.rename(fs.dir(fs.tree), fs.free(fs.outside)), -bpflsm.EPERM)


class Writing(unittest.TestCase):
    def test_writing_an_older_file_counts_once_per_window(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        self.assertEqual([fs.write(old) for _ in range(3)], [0, 0, 0])
        self.assertEqual(fs.spent(), 1)
        fs.vm.now += 61 * SEC                                 # otra ventana
        fs.write(old)
        self.assertEqual(fs.spent(), 1)                       # la cuenta de la ventana nueva empieza en 1
        self.assertEqual(len(fs.vm.maps[10]), 1)

    def test_opening_does_not_count_writing_does_also_in_another_window(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        fs.open(old)
        self.assertEqual(fs.spent(), 0)
        fs.vm.now += 61 * SEC                                 # el descriptor sigue abierto en la ventana siguiente
        fs.write(old)
        self.assertEqual(fs.spent(), 1)

    def test_reads_new_files_empty_ones_and_files_outside_do_not_count(self):
        fs = Fs()
        fs.write(fs.dentry(fs.tree), mask=0x4)                # MAY_READ
        fs.write(fs.create(fs.tree))
        fs.write(fs.dentry(fs.tree, size=0))
        out = fs.dentry(fs.outside)
        fs.write(out)
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.vm.maps[10], {})                  # vwritten: solo lo contado
        self.assertEqual(len(fs.vm.maps[13]), 1)              # lo de fuera, en su mapa

    def test_what_was_seen_outside_does_not_hide_the_same_file_inside(self):
        fs = Fs()
        inside = fs.dentry(fs.tree)
        outside = fs.dentry(fs.outside)                       # otro nombre (un enlace de antes) del mismo inodo
        fs.vm.put(outside + OFF["d_inode"], 8, fs.vm.get(inside + OFF["d_inode"], 8))
        fs.write(outside)
        self.assertEqual(fs.spent(), 0)
        fs.write(inside)
        self.assertEqual(fs.spent(), 1)

    def test_files_seen_outside_are_looked_at_again_in_the_next_window(self):
        fs = Fs()
        out = fs.dentry(fs.outside)
        fs.write(out)
        (key,) = fs.vm.maps[13]
        fs.vm.now += 61 * SEC
        fs.write(out)
        self.assertEqual(struct.unpack("<Q", fs.vm.value(13, key))[0], fs.vm.now)

    def test_writes_outside_do_not_push_out_what_was_counted(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        fs.write(old)
        for _ in range(200):
            fs.write(fs.dentry(fs.outside))
        self.assertEqual(len(fs.vm.maps[10]), 1)
        fs.write(old)
        self.assertEqual(fs.spent(), 1)

    def test_truncating_what_was_already_written_does_not_count_again(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        fs.write(old)
        fs.truncate(old)
        self.assertEqual(fs.spent(), 1)
        other = fs.dentry(fs.tree)
        fs.truncate(other)                                    # O_TRUNC y después escribir: uno
        fs.write(other)
        self.assertEqual(fs.spent(), 2)

    def test_a_shared_writable_mapping_counts_and_others_do_not(self):
        fs = Fs()
        fs.mmap(fs.dentry(fs.tree), prot=0x1, flags=0x1)      # solo lectura
        fs.mmap(fs.dentry(fs.tree), prot=0x3, flags=0x2)      # privada
        self.assertEqual(fs.spent(), 0)
        fs.mmap(fs.dentry(fs.tree), prot=0x3, flags=0x1)
        self.assertEqual(fs.spent(), 1)

    def test_past_the_budget_writing_is_refused_every_time(self):
        fs = Fs(budget=2)
        files = [fs.dentry(fs.tree) for _ in range(3)]
        self.assertEqual([fs.write(f) for f in files], [0, 0, -bpflsm.EPERM])
        self.assertEqual(fs.write(files[2]), -bpflsm.EPERM)   # lo negado no queda como contado


class Mappings(unittest.TestCase):
    def test_mprotect_to_write_a_shared_mapping_counts_once(self):
        fs = Fs()
        old = fs.dentry(fs.tree)
        self.assertEqual(fs.mprotect(old, prot=0x1), 0)       # a lectura: no
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.mprotect(old, prot=0x3), 0)
        self.assertEqual(fs.mprotect(old, prot=0x3), 0)
        self.assertEqual(fs.spent(), 1)
        fs.mprotect(fs.dentry(fs.tree), prot=0x3, shared=False)    # privada
        fs.mprotect(fs.create(fs.tree), prot=0x3)                  # nuevo
        fs.mprotect(fs.dentry(fs.outside), prot=0x3)               # de fuera
        self.assertEqual(fs.spent(), 1)

    def test_the_first_write_to_a_clean_page_counts_once_per_window(self):
        fs = Fs(budget=2)
        files = [fs.dentry(fs.tree) for _ in range(2)]
        self.assertEqual([fs.mkwrite(f) for f in files], [0, 0])
        self.assertEqual(fs.spent(), 2)
        fs.mkwrite(files[0])
        self.assertEqual(fs.spent(), 2)                               # una vez por ventana
        fs.mkwrite(fs.dentry(fs.tree), shared=False)
        fs.mkwrite(fs.create(fs.tree))
        self.assertEqual(fs.spent(), 2)
        self.assertEqual(fs.vm.signals, [])

    def test_past_the_budget_the_writer_is_stopped_and_not_reported_as_refused(self):
        fs = Fs(budget=2)
        files = [fs.dentry(fs.tree) for _ in range(3)]
        self.assertEqual([fs.mkwrite(f) for f in files], [0, 0, 0])
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])
        self.assertEqual(fs.vm.maps[6], {})                           # nada «negado»: se escribió
        (k, v), = [(k, fs.vm.value(17, k)) for k in fs.vm.maps[17]]
        self.assertEqual(struct.unpack("<II", k), (4321, 1))
        who, n = struct.unpack_from("<QQ", v)
        birth, until, sig = struct.unpack_from("<QQQ", v, 32)
        self.assertEqual((who, n, v[16:27], birth, sig), ((UID << 32) | 1, 1, b"kworker-ish", BIRTH, kshield.SIGSTOP))
        self.assertEqual(until, fs.vm.now + 60 * SEC)
        held = struct.unpack("<QQ", fs.vm.value(22, struct.pack("<I", 4321)))
        self.assertEqual(held, (BIRTH, until))                        # para que nadie lo reanude antes

    def test_if_it_keeps_writing_once_stopped_it_is_killed(self):
        fs = Fs(budget=2)
        files = [fs.dentry(fs.tree) for _ in range(4)]
        [fs.mkwrite(f) for f in files]                                # (la misma llamada, o un depurador)
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP), (4321, kshield.SIGKILL)])
        fs.vm.now += 61 * SEC                                         # otra ventana: lo de antes ya acabó
        fs.vm.signals.clear()
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(3)]
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])

    def test_a_traced_writer_is_killed(self):
        fs = Fs(budget=1)
        fs.vm.put(TASK + OFF["task_ptrace"], 4, 1)
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGKILL)])

    def test_nothing_is_noted_if_the_signal_did_not_go(self):
        fs = Fs(budget=1)
        fs.vm.signal_rc = -1                                          # (un hilo del núcleo)
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        self.assertEqual((fs.vm.maps[17], fs.vm.maps[22]), ({}, {}))

    def test_a_reused_pid_is_another_process(self):
        fs = Fs(budget=1)
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        fs.vm.put(TASK + OFF["start_boottime"], 8, BIRTH + 1)
        fs.vm.signals.clear()
        fs.mkwrite(fs.dentry(fs.tree))
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])     # otro: se detiene, no se mata
        v = fs.vm.value(17, struct.pack("<II", 4321, 1))
        self.assertEqual(struct.unpack_from("<QQ", v)[1], 1)

    def test_with_a_window_the_writer_is_not_stopped(self):
        fs = Fs(budget=1)
        fs.window(300)
        self.assertEqual([fs.mkwrite(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, 0])
        self.assertEqual(fs.vm.signals, [])
        self.assertEqual(fs.vm.maps[17], {})

    def test_only_the_writer_is_stopped_on_its_own_account(self):
        fs = Fs(budget=1)
        fs.as_user(1001)
        fs.mkwrite(fs.dentry(fs.tree))
        fs.mkwrite(fs.dentry(fs.tree))                                # el de 1001 se pasa
        fs.as_user(1002)
        fs.vm.tgid = 999
        fs.mkwrite(fs.dentry(fs.tree))                                # otro: su presupuesto, sin parar a nadie
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])
        self.assertEqual({struct.unpack_from("<Q", fs.vm.value(17, k))[0] >> 32 for k in fs.vm.maps[17]}, {1001})

    def test_a_service_that_spent_little_of_its_accounts_budget_is_not_stopped(self):
        fs = Fs(budget=100)
        fs.vm.cg = 500                                                # otro servicio de la misma cuenta lo gasta
        [fs.unlink(fs.dentry(fs.tree)) for _ in range(100)]
        fs.vm.cg = 600
        fs.vm.tgid = 31
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(9)]           # sus páginas: menos de un décimo (10)
        self.assertEqual(fs.vm.signals, [])
        fs.mkwrite(fs.dentry(fs.tree))                                # la décima, ya sí: lo suyo cuenta
        self.assertEqual(fs.vm.signals, [(31, kshield.SIGSTOP)])
        fs.vm.cg = 500
        fs.vm.tgid = 32
        fs.mkwrite(fs.dentry(fs.tree))                                # el que gastó, a la primera
        self.assertEqual(fs.vm.signals[-1], (32, kshield.SIGSTOP))

    def test_refused_attempts_of_another_cgroup_do_not_dilute_it(self):
        fs = Fs(budget=100)
        fs.vm.cg = 500
        [fs.unlink(fs.dentry(fs.tree)) for _ in range(100)]
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(2000)].count(-bpflsm.EPERM), 2000)
        fs.vm.cg = 600
        fs.vm.tgid = 31
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(10)]           # lo negado no le cuenta a nadie
        self.assertEqual(fs.vm.signals, [(31, kshield.SIGSTOP)])
        self.assertEqual(struct.unpack("<QQ", fs.vm.value(24, struct.pack("<QQ", 500, (UID << 32) | 1)))[1], 100)

    def test_many_small_cgroups_together_get_no_more_than_a_tenth(self):
        fs = Fs(budget=100)
        fs.vm.cg = 500
        [fs.unlink(fs.dentry(fs.tree)) for _ in range(100)]
        for i in range(12):                                           # 12 cgroups de 1 página cada uno
            fs.vm.cg, fs.vm.tgid = 1000 + i, 40 + i
            fs.mkwrite(fs.dentry(fs.tree))
        self.assertEqual(fs.vm.signals, [(50, kshield.SIGSTOP), (51, kshield.SIGSTOP)])   # pasan 10, no más

    def test_under_kubernetes_the_pod_counts_not_the_qos_class(self):
        fs = Fs(budget=100)
        fs.vm.cgs = {kshield.VT_CG_LEVEL: 300, 3: 700}                # kubepods-burstable.slice / el pod
        fs.vm.update(26, struct.pack("<Q", 300), struct.pack("<I", 3))
        fs.unlink(fs.dentry(fs.tree))
        self.assertIsNotNone(fs.vm.value(24, struct.pack("<QQ", 700, (UID << 32) | 1)))
        self.assertIsNone(fs.vm.value(24, struct.pack("<QQ", 300, (UID << 32) | 1)))
        fs.vm.cgs = {kshield.VT_CG_LEVEL: 301, 3: 701}                # fuera de los pods: su nivel 2
        fs.unlink(fs.dentry(fs.tree))
        self.assertIsNotNone(fs.vm.value(24, struct.pack("<QQ", 301, (UID << 32) | 1)))

    def test_the_first_process_of_a_pid_namespace_is_stopped_like_any_other(self):
        fs = Fs(budget=1)
        fs.in_container(nr=1)
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])
        fs.mkwrite(fs.dentry(fs.tree))                                # y si sigue, SIGKILL
        self.assertEqual(fs.vm.signals[-1], (4321, kshield.SIGKILL))


class StopGuard(unittest.TestCase):
    """Lo detenido no lo reanuda nadie antes de tiempo (SIGCONT, un depurador), salvo el gate o la sesión con ventana."""

    def stopped(self):
        fs = Fs(budget=1)
        fs.code["vt_kill"] = kshield.valuable_guard_program(OFF, FDS, "kill")
        fs.code["vt_ptrace"] = kshield.valuable_guard_program(OFF, FDS, "ptrace")
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        self.assertEqual(fs.vm.signals, [(4321, kshield.SIGSTOP)])
        return fs

    def kill(self, fs, sig=kshield.SIGCONT):
        return fs.call("vt_kill", TASK, 0, sig, 0)

    def test_sigcont_is_refused_until_the_window_ends(self):
        fs = self.stopped()
        self.assertEqual(self.kill(fs), -bpflsm.EPERM)
        self.assertEqual(self.kill(fs, 15), 0)                        # otras señales, sí (SIGTERM, SIGKILL)
        self.assertEqual(fs.call("vt_ptrace", TASK, 0x02), -bpflsm.EPERM)
        self.assertEqual(fs.call("vt_ptrace", TASK, 0x01), 0)         # leer, sí
        fs.vm.now += 61 * SEC
        self.assertEqual(self.kill(fs), 0)

    def test_the_gate_and_a_window_session_may(self):
        fs = self.stopped()
        fs.vm.update(25, struct.pack("<I", 0), struct.pack("<QQ", 4321, 1))
        self.assertEqual(self.kill(fs), -bpflsm.EPERM)                # otro con su pid
        fs.vm.update(25, struct.pack("<I", 0), struct.pack("<QQ", 4321, BIRTH // kshield.NSEC_PER_TICK))
        self.assertEqual(self.kill(fs), 0)                            # el gate (su tgid y su nacimiento)
        fs = self.stopped()
        fs.window(300)
        self.assertEqual(self.kill(fs), 0)                            # una sesión con ventana

    def test_resumed_by_who_may_it_is_no_longer_held(self):
        fs = self.stopped()
        fs.window(300)
        self.assertEqual(self.kill(fs), 0)
        self.assertEqual(struct.unpack("<QQ", fs.vm.value(22, struct.pack("<I", 4321))), (BIRTH, 0))
        self.assertEqual(struct.unpack_from("<Q", fs.vm.value(17, struct.pack("<II", 4321, 1)), 40)[0], 0)
        fs.vm.maps[12].clear()                                        # sin ventana: otro SIGCONT, ya nada que negar
        self.assertEqual(self.kill(fs), 0)
        fs.mkwrite(fs.dentry(fs.tree))                                # su página siguiente: detenido, no terminado
        self.assertEqual(fs.vm.signals[-1], (4321, kshield.SIGSTOP))

    def test_resumed_by_the_gate_it_is_no_longer_held_either(self):
        fs = self.stopped()
        fs.vm.update(25, struct.pack("<I", 0), struct.pack("<QQ", 4321, BIRTH // kshield.NSEC_PER_TICK))
        self.assertEqual(self.kill(fs), 0)
        self.assertEqual(struct.unpack("<QQ", fs.vm.value(22, struct.pack("<I", 4321))), (BIRTH, 0))

    def test_a_refused_sigcont_releases_nothing(self):
        fs = self.stopped()
        self.assertEqual(self.kill(fs), -bpflsm.EPERM)
        self.assertNotEqual(struct.unpack("<QQ", fs.vm.value(22, struct.pack("<I", 4321)))[1], 0)
        fs.mkwrite(fs.dentry(fs.tree))
        self.assertEqual(fs.vm.signals[-1], (4321, kshield.SIGKILL))

    def test_another_process_with_that_pid_is_not_held(self):
        fs = self.stopped()
        fs.vm.put(TASK + OFF["start_boottime"], 8, BIRTH + 5)
        self.assertEqual(self.kill(fs), 0)


class KernelConnection(unittest.TestCase):
    """Lo que une estos programas al núcleo: los campos y funciones que se buscan en su BTF, y con qué se carga cada
    programa (función, tipo y enganche). Un nombre mal puesto aquí no lo vería ninguna otra prueba."""

    FUNCS = ("do_page_mkwrite", "vfs_mkdir", "bpf_lsm_file_mprotect", "bpf_lsm_file_ioctl", "bpf_lsm_mmap_file",
             "bpf_lsm_file_open", "bpf_lsm_file_permission", "bpf_lsm_inode_unlink", "bpf_lsm_inode_rename",
             "bpf_lsm_inode_link", "bpf_lsm_path_truncate", "bpf_lsm_file_truncate", "bpf_rdonly_cast",
             "bpf_lsm_file_ioctl_compat", "bpf_lsm_task_kill", "bpf_lsm_ptrace_access_check")

    def btf(self, flags_enum=None):
        import struct as st
        sys.path.insert(0, os.path.dirname(__file__))
        from test_060_bpflsm import BTFBuilder
        bb = BTFBuilder()
        u64 = bb.add("unsigned long", 1, 0, 8, st.pack("<I", 64))
        ptr = bb.add("", 2, 0, u64)
        bb.struct_("vm_area_struct", 200, [("vm_start", u64, 0), ("vm_flags", u64, 32 * 8), ("vm_file", ptr, 136 * 8)])
        bb.struct_("vm_fault", 64, [("vma", ptr, 0)])
        bb.struct_("dentry", 200, [("d_flags", u64, 4 * 8), ("d_parent", ptr, 24 * 8), ("d_inode", ptr, 48 * 8),
                                   ("d_sb", ptr, 64 * 8)])
        bb.struct_("file", 256, [("f_mode", u64, 20 * 8), ("f_flags", u64, 56 * 8), ("f_inode", ptr, 40 * 8)])
        bb.struct_("task_struct", 4096, [("cred", ptr, 1800 * 8)])
        bb.struct_("cred", 200, [("uid", u64, 4 * 8), ("fsuid", u64, 20 * 8)])
        bb.struct_("path", 16, [("mnt", ptr, 0), ("dentry", ptr, 8 * 8)])
        self.bf_tid = bb.struct_("backing_file", 272, [("user_path", ptr, 256 * 8)])
        bb.struct_("vfsmount", 64, [("mnt_root", ptr, 0), ("mnt_sb", ptr, 16 * 8)])
        if flags_enum is not None:
            bb.add("dentry_flags", 6, 1, 4, st.pack("<Ii", bb.s("DCACHE_DISCONNECTED"), flags_enum))
        proto = bb.add("", 13, 0, 0)
        for f in self.FUNCS:
            bb.add(f, 12, 0, proto)
        return bpflsm.BTF(bb.blob())

    def test_the_fields_and_functions_are_found_by_their_kernel_names(self):
        from arx.modules import kguard
        off = kguard.offsets(self.btf())
        self.assertEqual((off["vma_flags"], off["vma_file"], off["vmf_vma"], off["d_flags"]), (32, 136, 0, 4))
        self.assertEqual(off["dcache_disconnected"], 0x20)    # sin el enum (hasta 6.12): el valor del núcleo
        self.assertEqual(kshield.FMODE_BACKING_ANY, (1 << 25) | (1 << 24))   # fs.h: hasta 6.11 y desde 6.12
        self.assertEqual((off["d_sb"], off["path_mnt"], off["vfs_sb"]), (64, 0, 16))
        self.assertEqual((off["f_flags"], off["task_cred"], off["cred_fsuid"]), (56, 1800, 20))
        self.assertEqual((off["bf_user_path"], off["backing_file_tid"]), (256, self.bf_tid))
        self.assertIsNotNone(off["kf_rdonly_cast"])
        need = {f for f, _k, _a in kshield.VALUABLE_HOOKS.values()} | {"do_page_mkwrite", "vfs_mkdir"}
        self.assertEqual({f for f in need if off["func_ids"].get(f) is None}, set())
        self.assertEqual(kguard.offsets(self.btf(flags_enum=0x4000))["dcache_disconnected"], 0x4000)

    def test_each_program_loads_on_its_function_with_its_type(self):
        import itertools
        from unittest import mock
        ids = {f: 500 + i for i, f in enumerate(self.FUNCS)}
        loads, fds = [], itertools.count(100)
        with mock.patch.object(bpflsm, "map_create", side_effect=lambda *a, **k: next(fds)), \
                mock.patch.object(bpflsm, "prog_load",
                                  side_effect=lambda code, tid, name, *rest: loads.append((name, tid, rest))
                                  or (next(fds), "")), \
                mock.patch.object(bpflsm, "attach", side_effect=lambda fd: next(fds)), \
                mock.patch("os.close"):
            vb = kshield.ValuableBrake({**OFF, "func_ids": ids}, 7)
        got = {name.decode(): (tid, rest) for name, tid, rest in loads}
        lsm = {f"arx_{n}"[:15]: (ids[f], ()) for n, (f, _k, _a) in kshield.VALUABLE_HOOKS.items()}
        self.assertEqual({k: got.get(k) for k in lsm}, lsm)
        self.assertEqual(got["arx_vt_mkwrite"],
                         (ids["do_page_mkwrite"], (0, bpflsm.BPF_PROG_TYPE_TRACING, bpflsm.BPF_TRACE_FENTRY)))
        self.assertEqual(got["arx_vt_mkdir"],
                         (ids["vfs_mkdir"], (0, bpflsm.BPF_PROG_TYPE_TRACING, bpflsm.BPF_TRACE_FEXIT)))
        self.assertEqual((got["arx_vt_kill"], got["arx_vt_ptrace"]),
                         ((ids["bpf_lsm_task_kill"], ()), (ids["bpf_lsm_ptrace_access_check"], ())))
        self.assertEqual(set(vb.loaded), set(kshield.VALUABLE_HOOKS) | {"vt_mkwrite", "vt_mkdir", "vt_kill",
                                                                        "vt_ptrace"})
        self.assertEqual(vb.why, {})

    def test_without_the_kfunc_the_mapping_programs_load_without_it(self):
        import itertools
        from unittest import mock
        ids = {f: 500 + i for i, f in enumerate(self.FUNCS)}
        fds, loads = itertools.count(100), []

        def load(code, tid, name, *rest, **_kw):
            kfunc = any(code[i] == 0x85 and code[i + 1] >> 4 == 2 for i in range(0, len(code), 8))
            loads.append((name, kfunc))
            if kfunc:
                raise bpflsm.BpfError(22, "kernel function calls are not supported")
            return next(fds), ""
        off = {**OFF, "func_ids": ids}
        with mock.patch.object(bpflsm, "map_create", side_effect=lambda *a, **k: next(fds)), \
                mock.patch.object(bpflsm, "prog_load", side_effect=load), \
                mock.patch.object(bpflsm, "attach", side_effect=lambda fd: next(fds)), mock.patch("os.close"):
            vb = kshield.ValuableBrake(off, 7)
        self.assertEqual(set(vb.loaded), set(kshield.VALUABLE_HOOKS) | {"vt_mkwrite", "vt_mkdir", "vt_kill",
                                                                        "vt_ptrace"})
        self.assertEqual(sorted(vb.plain), ["vt_mkwrite", "vt_mprotect"])
        self.assertEqual(sorted(n.decode() for n, k in loads if k), ["arx_vt_mkwrite", "arx_vt_mprotect"])

    def test_a_program_that_does_not_load_is_named_in_why(self):
        import itertools
        from unittest import mock
        ids = {f: 500 + i for i, f in enumerate(self.FUNCS)}
        fds = itertools.count(100)

        def load(code, tid, name, *rest, **_kw):
            if name in (b"arx_vt_mkwrite", b"arx_vt_mkdir"):
                raise bpflsm.BpfError(22, "Invalid argument")
            return next(fds), ""
        with mock.patch.object(bpflsm, "map_create", side_effect=lambda *a, **k: next(fds)), \
                mock.patch.object(bpflsm, "prog_load", side_effect=load), \
                mock.patch.object(bpflsm, "attach", side_effect=lambda fd: next(fds)), mock.patch("os.close"):
            vb = kshield.ValuableBrake({**OFF, "func_ids": ids}, 7)
        self.assertIn("do_page_mkwrite", vb.why["vt_mkwrite"])
        self.assertIn("vfs_mkdir", vb.why["vt_mkdir"])


class Counters(unittest.TestCase):
    """Lo leído de los mapas: un contador que baja (salió del LRU y volvió) es nuevo; lo que ya no está se olvida."""

    def maps(self, vb, fd, items):
        orig = bpflsm.map_items
        bpflsm.map_items = lambda f, ks, vs, limit=0: dict(items) if f == fd else {}
        self.addCleanup(setattr, bpflsm, "map_items", orig)

    def test_refused_writes(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vbraked, vb.trees, vb.seen = 6, {"/srv/d": 1}, {}
        k, items = struct.pack("<Q", (1000 << 32) | 1), {}
        self.maps(vb, 6, items)
        items[k] = struct.pack("<Q", 5)
        self.assertEqual([a["n"] for a in vb.attempts()], [5])
        items[k] = struct.pack("<Q", 2)
        self.assertEqual([a["n"] for a in vb.attempts()], [2])
        items.clear()
        self.assertEqual((vb.attempts(), vb.seen), ([], {}))

    def test_folders(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vdir, vb.trees, vb.dir_seen = 11, {"/srv/d": 1}, {}
        k, items = struct.pack("<QII", (0 << 32) | 1, 1000, 0), {}
        self.maps(vb, 11, items)
        items[k] = struct.pack("<QQ", 4, 1)
        got = vb.dir_attempts()
        self.assertEqual([(a["refused"], a["moved"], a["loginuid"]) for a in got], [(4, 1, 1000)])
        items[k] = struct.pack("<QQ", 1, 0)
        self.assertEqual([(a["refused"], a["moved"]) for a in vb.dir_attempts()], [(1, 0)])
        items.clear()
        self.assertEqual((vb.dir_attempts(), vb.dir_seen), ([], {}))


class StoppedReport(unittest.TestCase):
    """Lo detenido llega como aviso alto propio: quién, cómo reanudarlo, y que lo escrito está escrito."""

    def test_stops_are_reported_once_each_with_the_process(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vstop, vb.trees, vb.budget, vb.window_s = 17, {"/srv/d": 1}, 200, 60
        val = lambda n: struct.pack("<QQ", (1001 << 32) | 1, n) + b"pg\0".ljust(16, b"\0") + \
            struct.pack("<QQQ", BIRTH, 99, kshield.SIGSTOP)   # noqa: E731
        k = struct.pack("<II", 4321, 1)
        items = {k: val(1)}
        orig = bpflsm.map_items
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(items) if fd == 17 else {}
        self.addCleanup(setattr, bpflsm, "map_items", orig)
        self.assertEqual(vb.stops(), [{"uid": 1001, "tree": "/srv/d", "pid": 4321, "comm": "pg", "n": 1,
                                       "budget": 200, "window_s": 60, "birth": BIRTH, "until": 99,
                                       "sig": kshield.SIGSTOP}])
        self.assertEqual(vb.stops(), [])
        items[k] = val(3)
        self.assertEqual([a["n"] for a in vb.stops()], [2])
        items[k] = val(1)                                     # salió del LRU y volvió: de nuevo
        self.assertEqual([a["n"] for a in vb.stops()], [1])
        items.clear()
        self.assertEqual((vb.stops(), vb.stop_seen), ([], {}))

    def test_the_alert_is_high_says_how_to_resume_and_never_refused(self):
        e = {"uid": 1001, "user": "ana", "tree": "/srv/d", "pid": 4321, "comm": "pg", "n": 2, "budget": 200,
             "window_s": 60, "sig": kshield.SIGSTOP, "birth": BIRTH, "started": 1.7e9}
        f = kshield.valuable_stopped_finding(e)
        self.assertEqual((f["sev"], f["kind"]), ("high", "valuable_stopped"))
        self.assertIn("kill -CONT 4321", f["why"])
        self.assertIn("sudo arx protect unlock", f["why"])
        self.assertIn("pg", f["detail"])
        self.assertIn("detuvo", f["detail"])
        self.assertIn("lo reanuda", f["detail"])                  # Arx, al acabar la ventana
        self.assertNotIn("negad", f["detail"] + f["why"])
        self.assertIn(f"4321|{BIRTH}", f["fp_key"])               # un pid reutilizado es otro aviso
        k = kshield.valuable_stopped_finding({**e, "sig": kshield.SIGKILL})
        self.assertIn("terminó", k["detail"])
        self.assertNotIn("detuvo", k["detail"])
        for x in (f, k):                                          # lo primero: cómo subir el presupuesto
            self.assertIn("sudo arx config tree-budget /srv/d 400", x["why"])
            self.assertLess(x["why"].index("tree-budget"), x["why"].index("sudo arx protect unlock"))
        self.assertLess(f["why"].index("tree-budget"), f["why"].index("kill -CONT"))

    def test_the_keeper_and_the_gate_carry_it(self):
        import threading
        import types

        from arx.modules import gate, selfprotect
        kc = types.SimpleNamespace(set_valuable_windows=lambda w: None, valuable_attempts=lambda: [],
                                   valuable_dir_attempts=lambda: [],
                                   valuable_stops=lambda: [{"uid": 0, "tree": "/srv/d", "pid": 7, "comm": "x",
                                                            "n": 1, "budget": 200, "window_s": 60}])
        k = types.SimpleNamespace(kc=kc, lock=threading.Lock(), events=[], windows=[])
        k._valuable_windows = types.MethodType(selfprotect.Keeper._valuable_windows, k)
        for name in ("_sessions_over", "_removal_keeps"):
            setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
        k._valuable_dir_event = types.MethodType(selfprotect.Keeper._valuable_dir_event, k)
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual([(e["action"], e["pid"], e["user"]) for e in k.events], [("valuable_stopped", 7, "root")])
        f = gate.findings([dict(k.events[0], at=1.0)])
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("valuable_stopped", "high")])


class Loose(unittest.TestCase):
    def test_a_disconnected_dentry_on_a_tree_filesystem_counts_as_inside(self):
        fs = Fs()
        loose = fs.dentry(None)                               # d_parent a sí mismo
        fs.vm.put(loose + OFF["d_flags"], 4, 0x20)
        fs.write(loose)
        self.assertEqual(fs.spent(), 1)

    def test_a_root_that_is_not_disconnected_is_outside(self):
        fs = Fs()
        fs.write(fs.dentry(None))
        self.assertEqual(fs.spent(), 0)


class Links(unittest.TestCase):
    def test_a_file_is_not_linked_out_of_its_tree(self):
        fs = Fs()
        self.assertEqual(fs.link(fs.dentry(fs.tree), fs.free(fs.outside)), -bpflsm.EPERM)
        self.assertEqual((fs.spent(), fs.dir_notes()), (0, (1, 0)))

    def test_inside_its_tree_a_link_counts_one_and_a_new_file_none(self):
        fs = Fs()
        sub = fs.dir(fs.tree)
        self.assertEqual(fs.link(fs.dentry(fs.tree), fs.free(sub)), 0)
        self.assertEqual(fs.spent(), 1)
        self.assertEqual(fs.link(fs.create(fs.tree), fs.free(fs.outside)), 0)   # recién creado
        self.assertEqual(fs.spent(), 1)

    def test_files_outside_link_anywhere(self):
        fs = Fs()
        self.assertEqual(fs.link(fs.dentry(fs.outside), fs.free(fs.outside)), 0)
        self.assertEqual(fs.link(fs.dentry(fs.outside), fs.free(fs.tree)), 0)
        self.assertEqual(fs.spent(), 0)

    def test_with_an_account_window_the_session_links_out(self):
        fs = Fs()
        fs.window(300)
        self.assertEqual(fs.link(fs.dentry(fs.tree), fs.free(fs.outside)), 0)
        self.assertEqual((fs.spent(), fs.dir_notes()), (1, (0, 1)))

    def test_a_link_put_in_a_new_folder_makes_it_not_new(self):
        fs = Fs()
        new = fs.mkdir(fs.tree)
        fs.link(fs.dentry(fs.tree), fs.free(new))
        self.assertEqual(fs.rename(new, fs.free(fs.outside)), -bpflsm.EPERM)


class TheTreeRootAndDepth(unittest.TestCase):
    def reparent(self, fs, d, parent):
        """Lo que haría el núcleo tras un renombre: el dentry de `d` cuelga ahora de `parent`."""
        fs.vm.put(d + OFF["d_parent"], 8, parent)

    def test_a_new_folder_above_the_tree_root_does_not_make_its_content_new(self):
        fs = Fs()
        files = [fs.dentry(fs.dir(fs.tree)) for _ in range(3)]
        above = fs.mkdir(fs.tree)                             # una carpeta nueva del propio árbol…
        self.reparent(fs, above, fs.root)                     # …que salió (gratis)…
        self.reparent(fs, fs.tree, above)                     # …y el árbol dentro de ella
        for f in files:
            fs.unlink(f)
        self.assertEqual(fs.spent(), 3)

    def test_below_the_deepest_level_a_tree_filesystem_still_counts(self):
        fs = Fs()
        d = fs.tree
        for _ in range(kshield.VT_DEPTH + 2):
            d = fs.dir(d)
        fs.unlink(fs.dentry(d))
        fs.write(fs.dentry(d))
        self.assertEqual(fs.spent(), 2)

    def test_what_was_marked_older_before_being_recorded_stays_older(self):
        for boot in (1000, 100):                              # también en los primeros minutos tras arrancar
            self.marked_older(boot)

    def marked_older(self, boot):
        fs = Fs()
        fs.vm.now = boot * SEC
        new = fs.dir(fs.tree)                                 # mkdir hecho, su fexit aún no ha corrido…
        old = fs.dir(fs.tree)
        dst = fs.free(new)
        fs.rename(old, dst)                                   # …y dentro, algo de antes (lo marca como de antes)
        fs.call("vt_mkdir", 0, 0, new, 0o755, 0)              # el fexit llega tarde: no lo vuelve nuevo
        self.reparent(fs, old, new)
        fs.vm.put(dst + OFF["d_inode"], 8, fs.vm.get(old + OFF["d_inode"], 8))
        self.assertEqual(fs.rename(new, fs.free(fs.outside)), -bpflsm.EPERM)


class Overlay(unittest.TestCase):
    """overlayfs (desde 6.6, y EL9) pone en la proyección el fichero de su capa: cuenta por la ruta que se abrió."""

    def test_writing_a_mapping_of_a_tree_on_overlayfs_counts(self):
        fs = Fs()
        v = fs.backing(fs.layer(), fs.dentry(fs.tree))
        self.assertEqual(fs.call("vt_mprotect", v, 0, 0x3), 0)
        self.assertEqual(fs.spent(), 1)
        vmf = fs.vm.alloc(64)
        fs.vm.put(vmf + OFF["vmf_vma"], 8, fs.backing(fs.layer(), fs.dentry(fs.tree), bit=1 << 24))   # desde 6.12
        fs.call("vt_mkwrite", vmf, 0)
        self.assertEqual(fs.spent(), 2)

    def test_without_fmode_backing_the_layer_is_what_counts(self):
        fs = Fs()
        fs.call("vt_mprotect", fs.backing(fs.layer(), fs.dentry(fs.tree), bit=1 << 23), 0, 0x3)
        self.assertEqual(fs.spent(), 0)

    def test_what_is_read_past_the_file_must_hang_together(self):
        fs = Fs()
        other = fs.vm.alloc(64)
        # si lo leído no es coherente, vale el propio fichero (aquí, uno del árbol), no lo leído (uno de fuera)
        for kw in ({"mnt_sb": other}, {"d_sb": other}, {"mnt_sb": other, "d_sb": other}):   # de otro superbloque
            fs.call("vt_mprotect", fs.backing(fs.dentry(fs.tree), fs.dentry(fs.outside), **kw), 0, 0x3)
        fs.call("vt_mprotect", fs.backing(fs.dentry(fs.tree), fs.dir(fs.outside)), 0, 0x3)   # un directorio
        self.assertEqual(fs.spent(), 4)

    def test_a_backing_file_opened_outside_any_tree_filesystem_keeps_its_own_path(self):
        fs = Fs()
        fs.call("vt_mprotect", fs.backing(fs.dentry(fs.tree), fs.layer()), 0, 0x3)   # p. ej. FUSE sin árbol
        self.assertEqual(fs.spent(), 1)


class TmpFiles(unittest.TestCase):
    def test_a_file_made_with_o_tmpfile_is_new(self):
        fs = Fs()
        d = fs.tmpfile(fs.tree)
        self.assertEqual(fs.write(d), 0)
        self.assertEqual(fs.link(d, fs.free(fs.tree)), 0)    # linkat: le da nombre
        self.assertEqual(fs.unlink(d), 0)
        self.assertEqual(fs.spent(), 0)
        fs.write(fs.dentry(fs.tree))                          # uno de antes, sí
        self.assertEqual(fs.spent(), 1)

    def test_other_open_flags_are_not_new(self):
        fs = Fs()
        d = fs.dentry(fs.tree)
        f = fs.file(d, 0x2)
        fs.vm.put(f + OFF["f_flags"], 4, 0o200000 | 0o1000 | 0o2)   # O_DIRECTORY | O_TRUNC | O_RDWR
        fs.call("vt_open", f)
        fs.write(d)
        self.assertEqual(fs.spent(), 1)


class Ioctls(unittest.TestCase):
    SWAP_BOOT, SEC_TRIM, MOVE_EXT, SWAPEXT, SNAP_DESTROY = 0x6611, 0x4018F514, 0xC028660F, 0xC0C0586D, 0x5000940F
    SNAP_DESTROY_V2, ALLOCSP = 0x5000943F, 0x4030580A

    def test_an_ioctl_that_replaces_a_files_content_counts_as_writing_it(self):
        fs = Fs()
        self.assertEqual(fs.ioctl(fs.dentry(fs.tree), self.SWAP_BOOT), 0)
        self.assertEqual(fs.ioctl(fs.dentry(fs.tree), self.SEC_TRIM), 0)
        self.assertEqual(fs.spent(), 2)
        fs.ioctl(fs.dentry(fs.outside), self.SEC_TRIM)
        fs.ioctl(fs.dentry(fs.tree), 0x5401)                  # TCGETS: nada
        fs.ioctl(fs.dentry(fs.tree), 0x40049409)              # FICLONE: pasa por file_permission
        self.assertEqual(fs.spent(), 2)

    def test_an_ioctl_with_the_other_file_in_its_arguments_counts_on_a_tree_filesystem(self):
        fs = Fs(budget=2)
        got = [fs.ioctl(fs.dentry(fs.outside), c) for c in (self.SWAPEXT, self.MOVE_EXT, self.SWAPEXT)]
        self.assertEqual(got, [0, 0, -bpflsm.EPERM])          # cualquier fichero de ese disco
        other = Fs()
        other.vm.maps[15].clear()                             # un disco sin árbol
        self.assertEqual(other.ioctl(other.dentry(other.outside), self.MOVE_EXT), 0)
        self.assertEqual(other.spent(), 0)

    def test_destroying_a_subvolume_inside_a_tree_goes_only_with_a_window(self):
        fs = Fs()
        self.assertEqual(fs.ioctl(fs.dir(fs.tree), self.SNAP_DESTROY), -bpflsm.EPERM)
        self.assertEqual(fs.dir_notes(), (1, 0))
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.ioctl(fs.dir(fs.outside), self.SNAP_DESTROY), 0)   # ajeno al árbol, por su nombre: sí
        fs.window(300)
        self.assertEqual(fs.ioctl(fs.dir(fs.tree), self.SNAP_DESTROY), 0)
        self.assertEqual(fs.dir_notes(), (1, 1))

    def test_by_id_or_from_above_the_tree_needs_a_window(self):
        fs = Fs()
        args = fs.vm.alloc(64)
        fs.vm.put(args + 16, 8, kshield.BTRFS_SUBVOL_SPEC_BY_ID)
        self.assertEqual(fs.call("vt_ioctl", fs.file(fs.dir(fs.outside), 3), self.SNAP_DESTROY_V2, args),
                         -bpflsm.EPERM)                                     # por su id: puede ser cualquiera
        fs.vm.put(args + 16, 8, 0)
        self.assertEqual(fs.call("vt_ioctl", fs.file(fs.dir(fs.outside), 3), self.SNAP_DESTROY_V2, args), 0)
        root = fs.dentry(None, size=4096, mode=0o040755)               # la carpeta de encima del árbol (vanc)
        ino = fs.vm.get(fs.vm.get(root + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        fs.vm.update(16, struct.pack("<QQ", ino, DEV), struct.pack("<I", 1))
        self.assertEqual(fs.ioctl(root, self.SNAP_DESTROY), -bpflsm.EPERM)
        other = Fs()
        other.vm.maps[15].clear()
        self.assertEqual(other.call("vt_ioctl", other.file(other.dir(other.outside), 3), self.SNAP_DESTROY_V2, args),
                         0)

    def test_a_subvolume_root_on_a_tree_disk_needs_a_window(self):
        fs = Fs()
        d = fs.dir(fs.outside)
        inode = fs.vm.get(d + OFF["d_inode"], 8)
        fs.vm.put(inode + OFF["i_ino"], 8, kshield.BTRFS_FIRST_FREE_OBJECTID)
        fs.vm.put(fs.sb + OFF["s_magic"], 8, kshield.BTRFS_SUPER_MAGIC)
        self.assertEqual(fs.ioctl(d, self.SNAP_DESTROY), -bpflsm.EPERM)

    def test_block_swaps_count_in_their_own_account(self):
        fs = Fs(budget=2)
        for _ in range(3):
            fs.ioctl(fs.dentry(fs.outside), self.MOVE_EXT)
        self.assertEqual(fs.spent(), 0)                                    # no gasta lo de quien lo pide
        v = fs.vm.value(5, struct.pack("<Q", (kshield.WHO_SWAP << 32) | 1))
        self.assertEqual(struct.unpack_from("<QQ", v)[1], 3)


class TheTreeStays(unittest.TestCase):
    def test_moving_the_tree_root_or_a_folder_above_leaves_only_with_a_window(self):
        fs = Fs()
        top = fs.dir(None)
        mid = fs.dir(top)
        tree2 = fs.dir(mid)
        for d in (mid,):
            ino = fs.vm.get(fs.vm.get(d + OFF["d_inode"], 8) + OFF["i_ino"], 8)
            fs.vm.update(16, struct.pack("<QQ", ino, DEV), struct.pack("<I", 1))   # una carpeta de encima (vanc)
        self.assertEqual(fs.rename(fs.tree, fs.free(fs.outside)), -bpflsm.EPERM)   # la raíz del árbol
        self.assertEqual(fs.rename(mid, fs.free(fs.outside)), -bpflsm.EPERM)      # una carpeta de encima
        self.assertEqual(fs.dir_notes(), (2, 0))
        fs.window(300)
        self.assertEqual(fs.rename(fs.tree, fs.free(fs.outside)), 0)
        self.assertEqual((fs.spent(), fs.dir_notes()), (1, (2, 1)))
        self.assertEqual(fs.rename(tree2, fs.free(fs.outside)), 0)               # una carpeta cualquiera: no
        self.assertEqual(fs.spent(), 1)

    def brake(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
        vb._sb_dev = lambda path: 9
        maps = {3: {}, 4: {}, 15: {}, 16: {}}
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: maps[fd].__setitem__(k, v)
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        self.addCleanup(lambda: setattr(bpflsm, "map_update", orig[0]) or setattr(bpflsm, "map_delete", orig[1])
                        or setattr(bpflsm, "map_items", orig[2]))
        return vb, maps

    def test_a_tree_whose_path_leads_elsewhere_keeps_its_folder_and_says_so(self):
        import os
        import tempfile
        vb, maps = self.brake()
        mount = "1 0 0:9 / / rw - ext4 /dev/x rw\n"
        with tempfile.TemporaryDirectory() as d:
            tree = os.path.join(d, "datos")
            os.mkdir(tree)
            vb.set([tree], 10, 60, mountinfo=mount)
            first = set(maps[3])
            self.assertTrue(maps[16])                         # sus carpetas de encima
            os.rename(tree, tree + ".viejo")
            os.mkdir(tree)                                    # otra carpeta con el nombre de antes
            vb.set([tree], 10, 60, mountinfo=mount)
            self.assertEqual(len(maps[3]), 2)                 # las dos
            self.assertTrue(first <= set(maps[3]))
            self.assertEqual(list(vb.lost), [tree])
            vb.set([tree], 10, 60, accept={"/otro"}, mountinfo=mount)   # aceptar otro árbol no suelta este
            self.assertEqual(len(maps[3]), 2)
            vb.set([tree], 10, 60, accept={tree}, mountinfo=mount)      # su orden: toma solo la nueva y lo dice
            self.assertEqual(len(maps[3]), 1)
            self.assertFalse(first & set(maps[3]))
            self.assertEqual([t for t, _k in vb.released], [tree])
            os.rename(tree, tree + ".otro")
            os.mkdir(tree)
            vb.set([tree], 10, 60, mountinfo=mount)
            self.assertEqual(len(maps[3]), 2)
            vb.set([tree], 10, 60, mountinfo="1 0 0:7 / / rw - ext4 /dev/y rw\n")   # un disco que no se ve montado
            self.assertEqual(len(maps[3]), 2)                 # se sigue protegiendo (y se avisa)

    def test_a_tree_is_remembered_by_the_name_it_was_given_and_across_gates(self):
        import os
        import tempfile
        vb, maps = self.brake()
        with tempfile.TemporaryDirectory() as d:
            a, b_ = os.path.join(d, "a"), os.path.join(d, "b")
            os.mkdir(a)
            os.mkdir(b_)
            link = os.path.join(d, "datos")
            os.symlink(a, link)
            vb.set([a], 10, 60, names={a: link})
            first = set(maps[3])
            os.unlink(link)
            os.symlink(b_, link)                              # el enlace, a otra carpeta
            vb.set([b_], 10, 60, names={b_: link})
            self.assertTrue(first <= set(maps[3]))            # la de antes sigue
            self.assertEqual(list(vb.lost), [b_])
            roots = {n: sorted(k.hex() for k in ks) for n, ks in vb.roots.items()}
            vb2, maps2 = self.brake()                         # un gate nuevo, con lo del estado sellado
            vb2.set([b_], 10, 60, names={b_: link}, roots=roots)
            self.assertTrue(first <= set(maps2[3]))
            self.assertEqual(list(vb2.lost), [b_])

    def test_the_gate_says_the_path_moved_once(self):
        import threading
        import types

        from arx import config
        from arx.modules import selfprotect
        vb = types.SimpleNamespace(lost={"/srv/datos": b"\x01" * 16})
        calls = []
        kc = types.SimpleNamespace(valuable=vb, set_valuable=lambda *a, **k: calls.append(k))
        from arx.modules import vbudget
        k = types.SimpleNamespace(windows=[], lock=threading.Lock(), events=[],
                                  _vlearn=vbudget.Learner({"started": True}))
        for name in ("_vlearner", "_vlearn_seal", "_event", "_vt_resume_load"):
            setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
        k._vt_resume = {}
        orig = config.load_config, vbudget.save
        config.load_config = lambda: {"kernel": {"valuable": {"trees": ["/srv/datos"]}}}
        vbudget.save = lambda lr: {"state": {}, "root": "r"}
        try:
            selfprotect.Keeper._valuable_sync(k, kc)
            selfprotect.Keeper._valuable_sync(k, kc)
        finally:
            config.load_config, vbudget.save = orig
        self.assertEqual([e["action"] for e in k.events if e["action"] != "valuable_budget_sealed"],
                         ["valuable_tree_moved"])
        self.assertEqual((calls[0]["accept"], calls[0]["budgets"], calls[0]["names"]),
                         (set(), {"/srv/datos": vbudget.CEILING}, {"/srv/datos": "/srv/datos"}))
        import time
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 1, "since": time.time(), "until": time.time() + 60}]
        config.load_config = lambda: {"kernel": {"valuable": {"trees": ["/srv/datos"]}}}
        vbudget.save = lambda lr: {"state": {}, "root": "r"}     # (nada al estado de verdad)
        try:
            selfprotect.Keeper._valuable_sync(k, kc)
            self.assertEqual(calls[-1]["accept"], set())          # una ventana abierta no acepta nada
            k._vt_accept = {"/srv/datos"}                         # la orden de una cuenta (tree-accept)
            selfprotect.Keeper._valuable_sync(k, kc)
        finally:
            config.load_config, vbudget.save = orig
        self.assertEqual(calls[-1]["accept"], {"/srv/datos"})
        self.assertEqual(k._vt_accept, set())                     # una vez
        f = kshield.valuable_tree_moved_finding(next(e for e in k.events if e["action"] == "valuable_tree_moved"))
        self.assertEqual((f["sev"], f["kind"]), ("med", "valuable_tree_moved"))
        self.assertIn("sudo arx protect tree-accept /srv/datos", f["why"])


class Survivors(unittest.TestCase):
    """Lo que ninguna otra prueba miraba: números del núcleo, cada orden de ioctl, lo de encima del árbol, el tope de un
    presupuesto propio y lo que pasa por KernelCover."""

    def test_kernel_numbers(self):
        self.assertEqual((kshield.SIGSTOP, kshield.SIGKILL, kshield.SIGCONT), (19, 9, 18))
        self.assertEqual(kshield.PF_KTHREAD, 0x00200000)
        self.assertEqual((kshield.BTRFS_SUPER_MAGIC, kshield.BTRFS_FIRST_FREE_OBJECTID), (0x9123683E, 256))
        self.assertEqual(kshield.BTRFS_SUBVOL_SPEC_BY_ID, 16)

    def test_mprotect_past_the_budget_is_refused(self):
        fs = Fs(budget=1)
        self.assertEqual([fs.mprotect(fs.dentry(fs.tree), prot=0x3) for _ in range(2)], [0, -bpflsm.EPERM])

    def test_each_block_swap_counts(self):
        for cmd in (0xC028660F, 0xC0C0586D, 0x40205881, 0x40305883, 0xC020F509):   # MOVE_EXT … F2FS MOVE_RANGE
            fs = Fs(budget=100)
            fs.ioctl(fs.dentry(fs.outside), cmd)
            v = fs.vm.value(5, struct.pack("<Q", (kshield.WHO_SWAP << 32) | 1))
            self.assertIsNotNone(v, hex(cmd))

    def test_each_content_ioctl_counts_on_the_file(self):
        for cmd in (0x6611, 0x4018F514, 0x4030580A, 0x4030580B, 0x40305824, 0x40305825):
            fs = Fs(budget=100)
            fs.ioctl(fs.dentry(fs.tree), cmd)
            self.assertEqual(fs.spent(), 1, hex(cmd))

    def test_bcachefs_subvolume_destroy_on_a_tree_disk_needs_a_window(self):
        fs = Fs()
        self.assertEqual(fs.ioctl(fs.dir(fs.outside), 0x4010BC11), -bpflsm.EPERM)

    def test_every_folder_above_a_tree_up_to_the_root_is_kept_and_cleaned(self):
        import tempfile
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
        vb._sb_dev = lambda path: 9
        maps = {3: {}, 4: {}, 15: {}, 16: {}}
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: maps[fd].__setitem__(k, v)
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        self.addCleanup(lambda: setattr(bpflsm, "map_update", orig[0]) or setattr(bpflsm, "map_delete", orig[1])
                        or setattr(bpflsm, "map_items", orig[2]))
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "a", "b", "datos")
            os.makedirs(t)
            vb.set([t], 10, 60)
            want = set()
            up = os.path.dirname(t)
            while True:
                want.add(struct.pack("<QQ", os.stat(up).st_ino, 9))
                if up == "/":
                    break
                up = os.path.dirname(up)
            self.assertEqual(set(maps[16]), want)                       # todas, hasta /
            vb.set([], 10, 60)
            self.assertEqual(maps[16], {})

    def test_an_own_budget_has_a_cap(self):
        v = kshield.valuable_settings({"kernel": {"valuable": {"trees": [{"path": "/srv/x", "budget": 10 ** 12}]}}})
        self.assertEqual(v["budgets"], {os.path.realpath("/srv/x"): kshield.VT_BUDGET_MAX})

    def test_the_gate_turns_a_moved_tree_into_its_alert(self):
        from arx.modules import gate
        f = gate.findings([{"at": 1.0, "action": "valuable_tree_moved", "tree": "/srv/d", "key": "ab"}])
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("valuable_tree_moved", "med")])
        f = gate.findings([{"at": 1.0, "action": "valuable_tree_released", "tree": "/srv/d", "key": "ab",
                            "account": "ana"}])
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("valuable_tree_released", "med")])

    def test_kernel_cover_passes_everything_to_the_brake(self):
        from arx.modules import kguard
        got = {}
        vb = types.SimpleNamespace(set=lambda *a, **kw: got.update(kw) or {}, stops=lambda: ["s"], why={},
                                   attempts=lambda: ["a"], windows_done=lambda: {"actor": ["w"]},
                                   window_used=lambda lu, ses: {"t": (lu, ses)}, set_self=lambda t, s: got.update(
                                       self_=(t, s)), released=[("/t", b"\x01")], roots={"/t": {b"\x02"}})
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.valuable = vb
        kc.set_valuable(["/t"], 200, 60, accept={"/t"}, budgets={"/t": 9}, actor_budgets={("/t", 1): 7},
                        names={"/t": "/l"}, roots={"/l": ["00"]})
        self.assertEqual({k: got[k] for k in ("accept", "budgets", "actor_budgets", "names", "roots")},
                         {"accept": {"/t"}, "budgets": {"/t": 9}, "actor_budgets": {("/t", 1): 7}, "names": {"/t": "/l"},
                          "roots": {"/l": ["00"]}})
        self.assertEqual((kc.valuable_stops(), kc.valuable_attempts(), kc.valuable_windows_done()),
                         (["s"], ["a"], {"actor": ["w"]}))
        self.assertEqual(kc.valuable_window_used(1, 2), {"t": (1, 2)})
        kc.valuable_set_self(5, 6)
        self.assertEqual(got["self_"], (5, 6))
        self.assertEqual(kc.valuable_released(), [("/t", "01")])
        self.assertEqual(kc.valuable_tree_keys(), {"/t": ["02"]})


class Resume(unittest.TestCase):
    """El gate reanuda lo detenido al acabar su ventana: por pidfd y solo si es el mismo proceso (su nacimiento)."""

    def test_resume_checks_the_birth(self):
        import signal
        from unittest import mock
        sent = []
        with mock.patch.object(os, "pidfd_open", create=True, return_value=99), \
                mock.patch.object(os, "close"), \
                mock.patch.object(signal, "pidfd_send_signal", create=True, side_effect=lambda fd, sig: sent.append(sig)), \
                mock.patch.object(kshield, "start_ticks", return_value=777):
            self.assertTrue(kshield.resume_stopped(10, 777 * kshield.NSEC_PER_TICK))
            self.assertFalse(kshield.resume_stopped(10, 778 * kshield.NSEC_PER_TICK))   # otro con ese pid
        self.assertEqual(sent, [signal.SIGCONT])

    def test_the_keeper_resumes_when_due_and_keeps_it_across_gates(self):
        import tempfile
        import threading
        from unittest import mock

        from arx import config
        from arx.modules import selfprotect
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "state_dir",
                                                                   return_value=__import__("pathlib").Path(d)):
            k = types.SimpleNamespace(lock=threading.Lock(), events=[])
            for name in ("_vt_resume_load", "_vt_resume_add", "_vt_resume_save", "_vt_resume_due", "_event", "_put_state"):
                setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
            k._vt_resume = None
            k._vt_resume_add(10, 5, 1000)
            done = []
            with mock.patch.object(kshield, "resume_stopped", side_effect=lambda p, b: done.append((p, b)) or True):
                k._vt_resume_due(now_ns=999)
                self.assertEqual(done, [])
                k2 = types.SimpleNamespace(lock=threading.Lock(), events=[])      # un gate nuevo
                for name in ("_vt_resume_load", "_vt_resume_save", "_vt_resume_due", "_event", "_put_state"):
                    setattr(k2, name, types.MethodType(getattr(selfprotect.Keeper, name), k2))
                k2._vt_resume = None
                k2._vt_resume_due(now_ns=1000)
            self.assertEqual(done, [(10, 5)])
            self.assertEqual([e["action"] for e in k2.events], ["valuable_resumed"])
            self.assertEqual(k2._vt_resume, {})

    def test_hooks_for_32_bit_ioctls(self):
        from arx.modules import bpflsm as bl
        self.assertEqual(kshield.VALUABLE_HOOKS["vt_ioctl32"], ("bpf_lsm_file_ioctl_compat", "ioctl", 0))
        self.assertIn(("ioctl32", "l_ioctl32", bl.sec_open_program, b"arx_sec_ioctl32"), bl.SEC_PROGRAMS)
        self.assertEqual(bl.SEC_HOOKS["ioctl32"], "bpf_lsm_file_ioctl_compat")


class BtrfsSubvolumes(unittest.TestCase):
    """En btrfs la raíz de todo subvolumen es el inodo 256 y el superbloque es uno: la raíz de un árbol vale solo en su
    subvolumen (btrfs_inode.root->anon_dev)."""
    BOFF = {**OFF, "btrfs_vfs_inode": 64, "btrfs_root": 8, "btrfs_anon_dev": 16}

    def fs(self):
        fs = Fs()
        fs.code = {name: kshield.valuable_program(self.BOFF, FDS, kind, arg)
                   for name, (_f, kind, arg) in kshield.VALUABLE_HOOKS.items()}
        return fs

    def subvol(self, fs, d, anon):
        """El dentry `d` es de un subvolumen con ese anon_dev: su inodo, dentro de un btrfs_inode."""
        inode = fs.vm.get(d + OFF["d_inode"], 8)
        root = fs.vm.alloc(64)
        fs.vm.put(root + self.BOFF["btrfs_anon_dev"], 4, anon)
        fs.vm.put(inode - self.BOFF["btrfs_vfs_inode"] + self.BOFF["btrfs_root"], 8, root)

    def test_the_tree_root_counts_only_in_its_subvolume(self):
        fs = self.fs()
        tino = fs.vm.get(fs.vm.get(fs.tree + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        fs.vm.update(3, struct.pack("<QQ", tino, DEV), struct.pack("<II", 1, 41))     # el árbol, del subvolumen 41
        self.subvol(fs, fs.tree, 41)
        fs.unlink(fs.dentry(fs.tree))
        self.assertEqual(fs.spent(), 1)
        other = fs.dir(fs.root)                                       # otra raíz con el mismo inodo, otro subvolumen
        fs.vm.put(fs.vm.get(other + OFF["d_inode"], 8) + OFF["i_ino"], 8, tino)
        self.subvol(fs, other, 42)
        fs.unlink(fs.dentry(other))
        self.assertEqual(fs.spent(), 1)

    def test_one_key_in_several_subvolumes_counts_each_in_its_tree(self):
        fs = self.fs()
        root = kshield.BTRFS_FIRST_FREE_OBJECTID
        dirs = {41: fs.tree, 42: fs.dir(fs.root), 43: fs.dir(fs.root)}    # tres raíces de subvolumen: el inodo 256
        for sv, d in dirs.items():
            fs.vm.put(fs.vm.get(d + OFF["d_inode"], 8) + OFF["i_ino"], 8, root)
            self.subvol(fs, d, sv)
        fs.vm.maps[3].clear()
        fs.vm.update(3, struct.pack("<QQ", root, DEV), struct.pack("<II", 1, kshield.VT_SUB_MANY))
        for sv, tree in ((41, 1), (42, 2)):
            fs.vm.update(27, struct.pack("<QQ", root, DEV | sv << 32), struct.pack("<II", tree, sv))
        for d in dirs.values():
            fs.unlink(fs.dentry(d))
        per_tree = {t: struct.unpack_from("<QQ", fs.vm.value(5, struct.pack("<Q", (UID << 32) | t)) or bytes(16))[1]
                    for t in (1, 2)}
        self.assertEqual(per_tree, {1: 1, 2: 1})                        # el de 43, en ninguno
        self.assertEqual(fs.vm.value(3, struct.pack("<QQ", root, DEV))[4:], struct.pack("<I", kshield.VT_SUB_MANY))
        d = fs.dir(dirs[42])                                             # (la clave vuelve intacta tras buscar)
        fs.unlink(fs.dentry(d))
        self.assertEqual(struct.unpack_from("<QQ", fs.vm.value(5, struct.pack("<Q", (UID << 32) | 2)))[1], 2)

    def test_a_tree_root_shared_by_subvolumes_moves_only_with_a_window(self):
        fs = self.fs()
        root = kshield.BTRFS_FIRST_FREE_OBJECTID
        mine, other = fs.dir(fs.root), fs.dir(fs.root)
        for d, sv in ((mine, 42), (other, 43)):
            fs.vm.put(fs.vm.get(d + OFF["d_inode"], 8) + OFF["i_ino"], 8, root)
            self.subvol(fs, d, sv)
        fs.vm.update(3, struct.pack("<QQ", root, DEV), struct.pack("<II", 1, kshield.VT_SUB_MANY))
        for sv in (41, 42):
            fs.vm.update(27, struct.pack("<QQ", root, DEV | sv << 32), struct.pack("<II", 1, sv))
        self.assertEqual(fs.rename(mine, fs.free(fs.outside)), -bpflsm.EPERM)   # la raíz del árbol en 42
        self.assertEqual(fs.rename(other, fs.free(fs.outside)), 0)              # la de 43, no es del árbol

    def test_after_looking_in_vtsub_the_key_for_vanc_is_intact(self):
        fs = self.fs()
        x = fs.dir(fs.root)
        ino = fs.vm.get(fs.vm.get(x + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        self.subvol(fs, x, 43)
        fs.vm.update(3, struct.pack("<QQ", ino, DEV), struct.pack("<II", 2, kshield.VT_SUB_MANY))   # raíz en 41 y 42
        for sv in (41, 42):
            fs.vm.update(27, struct.pack("<QQ", ino, DEV | sv << 32), struct.pack("<II", 2, sv))
        fs.vm.update(16, struct.pack("<QQ", ino, DEV), struct.pack("<II", 1, 43))   # y encima de un árbol en 43
        self.assertEqual(fs.rename(x, fs.free(fs.outside)), -bpflsm.EPERM)

    def test_a_folder_above_in_several_subvolumes_too(self):
        fs = self.fs()
        up = fs.dir(fs.root)
        ino = fs.vm.get(fs.vm.get(up + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        twin = fs.dir(fs.root)
        fs.vm.put(fs.vm.get(twin + OFF["d_inode"], 8) + OFF["i_ino"], 8, ino)
        self.subvol(fs, up, 41)
        self.subvol(fs, twin, 42)
        other = fs.dir(fs.root)
        fs.vm.put(fs.vm.get(other + OFF["d_inode"], 8) + OFF["i_ino"], 8, ino)
        self.subvol(fs, other, 43)
        fs.vm.update(16, struct.pack("<QQ", ino, DEV), struct.pack("<II", 1, kshield.VT_SUB_MANY))
        for sv in (41, 42):
            fs.vm.update(28, struct.pack("<QQ", ino, DEV | sv << 32), struct.pack("<II", 1, sv))
        self.assertEqual(fs.rename(up, fs.free(fs.outside)), -bpflsm.EPERM)
        self.assertEqual(fs.rename(twin, fs.free(fs.outside)), -bpflsm.EPERM)
        self.assertEqual(fs.rename(other, fs.free(fs.outside)), 0)


class SetEdges(unittest.TestCase):
    def test_vsb_takes_the_tree_with_the_least_budget_of_each_disk(self):
        import tempfile
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
        vb._sb_dev = lambda path: 9
        maps = {3: {}, 4: {}, 15: {}, 16: {}}
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: maps[fd].__setitem__(k, v)
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        self.addCleanup(lambda: setattr(bpflsm, "map_update", orig[0]) or setattr(bpflsm, "map_delete", orig[1])
                        or setattr(bpflsm, "map_items", orig[2]))
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as c:
            vb.set([a, c], 200, 60, budgets={a: 5000})
        self.assertEqual(maps[15], {struct.pack("<I", 9): struct.pack("<I", 2)})   # el de 200, no el de 5000

    def test_with_two_mounts_on_one_point_the_one_on_top_counts(self):
        from arx.modules import kguard
        mi = "1 0 8:1 / /srv rw - ext4 /dev/a rw\n2 1 0:55 / /srv rw - tmpfs t rw\n"
        self.assertEqual(kguard.sb_dev("/srv/datos", mi), kguard.kernel_dev(0, 55))


class TreeBudgets(unittest.TestCase):
    """Un árbol puede llevar su propio presupuesto (un servicio con muchos ficheros); los demás, el general."""

    def test_a_tree_with_its_own_budget_uses_it(self):
        fs = Fs(budget=100)
        fs.vm.update(18, struct.pack("<I", 1), struct.pack("<Q", 2))
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, -bpflsm.EPERM])

    def test_zero_means_the_general_one(self):
        fs = Fs(budget=2)
        fs.vm.update(18, struct.pack("<I", 1), struct.pack("<Q", 0))
        fs.vm.update(18, struct.pack("<I", 2), struct.pack("<Q", 1000))   # el de otro árbol no cuenta aquí
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, -bpflsm.EPERM])

    def test_the_settings_take_a_budget_per_tree(self):
        v = kshield.valuable_settings({"kernel": {"valuable": {"budget": 200, "trees": [
            "/srv/share", {"path": "/srv/pg", "budget": 5000}, {"path": "/srv/q", "budget": 1}, {"path": "rel"},
            {"path": "/srv/x", "budget": "no"}, {"budget": 9}, {"path": "/etc", "budget": 9999}]}}})
        real = os.path.realpath
        self.assertEqual(v["trees"], [real("/srv/share"), real("/srv/pg"), real("/srv/q"), real("/srv/x")])
        self.assertEqual(v["budgets"], {real("/srv/pg"): 5000, real("/srv/q"): 10})
        self.assertEqual(kshield.valuable_settings({"kernel": {"valuable": {"budget": 10 ** 9}}})["budget"],
                         kshield.VT_BUDGET_MAX)

    def test_set_fills_each_trees_budget_and_alerts_say_it(self):
        import tempfile
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc, vb.vtbudget, vb.vbraked, vb.seen = 3, 4, 15, 16, 18, 6, {}
        vb._sb_dev = lambda path: 9
        maps = {3: {}, 4: {}, 15: {}, 16: {}, 18: {}, 6: {}}
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: maps[fd].__setitem__(k, v)
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        self.addCleanup(lambda: setattr(bpflsm, "map_update", orig[0]) or setattr(bpflsm, "map_delete", orig[1])
                        or setattr(bpflsm, "map_items", orig[2]))
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as c:
            vb.set([a, c], 200, 60, budgets={c: 5000})
            self.assertEqual({struct.unpack("<I", k)[0]: struct.unpack("<Q", v)[0] for k, v in maps[18].items()
                              if struct.unpack("<Q", v)[0]}, {2: 5000})
            self.assertEqual(len(maps[18]), kshield.VT_TREES_MAX)
            maps[6][struct.pack("<Q", (1000 << 32) | 2)] = struct.pack("<Q", 3)
            self.assertEqual([x["budget"] for x in vb.attempts()], [5000])
            vb.set([a], 200, 60)
            self.assertEqual({v for v in maps[18].values()}, {struct.pack("<Q", 0)})


class FileServers(unittest.TestCase):
    def test_a_kernel_file_server_counts_each_client_apart_from_the_local_account(self):
        fs = Fs(budget=2)
        fs.as_user(0, 1001, kthread=True)                     # nfsd: un hilo del núcleo con el fsuid del cliente
        got = [fs.unlink(fs.dentry(fs.tree)) for _ in range(3)]
        fs.as_user(0, 1002, kthread=True)                     # otro cliente: su propio presupuesto
        got += [fs.unlink(fs.dentry(fs.tree))]
        fs.as_user(1001)                                      # la cuenta local con ese número, aparte
        got += [fs.unlink(fs.dentry(fs.tree))]
        self.assertEqual(got, [0, 0, -bpflsm.EPERM, 0, 0])
        mark = kshield.WHO_KTHREAD
        self.assertEqual({struct.unpack("<Q", k)[0] >> 32 for k in fs.vm.maps[5]}, {1001 | mark, 1002 | mark, 1001})

    def test_root_changing_its_fsuid_still_counts_as_root(self):
        fs = Fs(budget=2)
        got = []
        for i in range(6):
            fs.as_user(0, 2000 + i)                           # setfsuid en un proceso: no es un hilo del núcleo
            got.append(fs.unlink(fs.dentry(fs.tree)))
        self.assertEqual(got, [0, 0] + [-bpflsm.EPERM] * 4)
        self.assertEqual({struct.unpack("<Q", k)[0] >> 32 for k in fs.vm.maps[5]}, {0})

    def test_an_account_that_is_not_root_counts_by_its_uid(self):
        fs = Fs()
        fs.as_user(1000, 0)
        fs.unlink(fs.dentry(fs.tree))
        fs.as_user(0, 0)
        fs.unlink(fs.dentry(fs.tree))
        self.assertEqual({struct.unpack("<Q", k)[0] >> 32 for k in fs.vm.maps[5]}, {1000, 0})

    def test_each_client_has_its_own_quota_of_new_files(self):
        quota = kshield.VT_CREATE_QUOTA
        kshield.VT_CREATE_QUOTA = 1
        try:
            fs = Fs()
        finally:
            kshield.VT_CREATE_QUOTA = quota
        fs.as_user(0, 1001, kthread=True)
        fs.create(fs.tree)
        fs.as_user(0, 1002, kthread=True)
        fs.create(fs.tree)
        self.assertEqual(len(fs.vm.maps[9]), 2)
        mark = kshield.WHO_KTHREAD
        self.assertEqual({struct.unpack("<Q", k)[0] >> 32 for k in fs.vm.maps[14]}, {1001 | mark, 1002 | mark})


class Creating(unittest.TestCase):
    def test_past_the_quota_what_is_inside_a_new_folder_does_not_count(self):
        quota = kshield.VT_CREATE_QUOTA
        kshield.VT_CREATE_QUOTA = 3
        try:
            fs = Fs()
        finally:
            kshield.VT_CREATE_QUOTA = quota
        new = fs.mkdir(fs.tree)                               # el desempaquetado crea su directorio…
        made = [fs.create(new) for _ in range(6)]             # …y más ficheros que el cupo
        self.assertEqual(len(fs.vm.maps[9]), 1 + 3)           # el directorio (su cupo) y 3 ficheros
        self.assertEqual([fs.unlink(f) for f in made], [0] * 6)
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.rename(made[0], fs.free(fs.outside)), 0)
        self.assertEqual(fs.spent(), 0)

    def test_past_the_quota_folders_below_a_new_one_are_new_too(self):
        quota = kshield.VT_CREATE_QUOTA
        kshield.VT_CREATE_QUOTA = 2
        try:
            fs = Fs()
        finally:
            kshield.VT_CREATE_QUOTA = quota
        top = fs.mkdir(fs.tree)
        deep = fs.mkdir(fs.mkdir(fs.mkdir(top)))              # lo de debajo ya no cabe en el cupo
        made = [fs.create(deep) for _ in range(3)]
        self.assertEqual(len(fs.vm.maps[9]), 2 + 2)           # 2 de los 4 directorios y 2 de los 3 ficheros
        self.assertEqual([fs.unlink(f) for f in made] + [fs.write(fs.create(deep))], [0] * 4)
        self.assertEqual(fs.spent(), 0)
        self.assertEqual(fs.rename(deep, fs.free(fs.outside)), 0)
        old = fs.dentry(fs.dir(fs.tree))                      # lo de antes, en un directorio de antes: cuenta
        fs.unlink(old)
        self.assertEqual(fs.spent(), 1)

    def test_folders_have_their_own_quota(self):
        quota = kshield.VT_CREATE_QUOTA
        kshield.VT_CREATE_QUOTA = 2
        try:
            fs = Fs()
        finally:
            kshield.VT_CREATE_QUOTA = quota
        for _ in range(3):
            fs.create(fs.tree)                                # el cupo de ficheros, gastado
        second = fs.mkdir(fs.tree)                            # otro desempaquetado: su directorio se apunta igual
        made = fs.create(second)
        self.assertEqual(fs.unlink(made), 0)
        self.assertEqual(fs.spent(), 0)
        keys = {struct.unpack("<Q", k)[0] & 0xFFFFFFFF for k in fs.vm.maps[14]}
        self.assertEqual(keys, {1, 0x80000001})

    def test_each_account_records_at_most_its_quota_per_tree(self):
        quota = kshield.VT_CREATE_QUOTA
        kshield.VT_CREATE_QUOTA = 3
        try:
            fs = Fs()
        finally:
            kshield.VT_CREATE_QUOTA = quota
        made = [fs.create(fs.tree) for _ in range(5)]
        self.assertEqual(len(fs.vm.maps[9]), 3)
        fs.unlink(made[4])                                    # lo de más no queda exento: cuenta
        self.assertEqual(fs.spent(), 1)
        fs.vm.now += (kshield.VT_RECENT_S + 1) * SEC          # pasado el plazo, otro cupo
        fs.create(fs.tree)
        self.assertEqual(len(fs.vm.maps[9]), 4)


class TheGateAndItsWindows(unittest.TestCase):
    """Las ventanas abiertas con una cuenta llegan al freno con su sesión; lo apuntado en vdir llega como aviso."""

    def test_open_windows_reach_the_brake_with_their_session(self):
        import threading
        import time
        import types

        from arx.modules import selfprotect
        got = []
        kc = types.SimpleNamespace(set_valuable_windows=got.append, valuable_attempts=lambda: [],
                                   valuable_dir_attempts=lambda: [{"uid": 0, "tree": "/srv/d", "refused": 2,
                                                                   "moved": 1}])
        now = time.time()
        k = types.SimpleNamespace(kc=kc, lock=threading.Lock(), events=[],
                                  windows=[{"account": "ana", "loginuid": 1000, "ses": 7, "until": now + 300},
                                           {"account": "ana", "loginuid": 1000, "ses": 6, "until": now - 1},
                                           {"account": "bob", "loginuid": None, "ses": None, "until": now + 300}])
        k._valuable_windows = types.MethodType(selfprotect.Keeper._valuable_windows, k)
        for name in ("_sessions_over", "_removal_keeps"):
            setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
        k._valuable_dir_event = types.MethodType(selfprotect.Keeper._valuable_dir_event, k)
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual(got, [[(1000, 7, now + 300)]])
        self.assertEqual([(e["action"], e["refused"], e["moved"]) for e in k.events], [("valuable_dir", 2, 1)])

    def keeper(self, windows):
        import threading
        import types

        from arx.modules import selfprotect
        k = types.SimpleNamespace(windows=windows, lock=threading.Lock(), events=[])
        k.event = types.MethodType(selfprotect.Keeper._valuable_dir_event, k)
        return k

    def test_the_refusal_says_who_and_which_window(self):
        now = 10_000.0
        k = self.keeper([{"account": "ana", "loginuid": 1000, "ses": 7, "since": now - 60, "until": now + 300},
                         {"account": "bob", "loginuid": 1001, "ses": 3, "since": now - 900, "until": now - 600}])
        a = {"uid": 0, "tree": "/srv/d", "refused": 1, "moved": 0}
        e = k.event({**a, "loginuid": 1000}, now)
        self.assertEqual((e["person"], e["window"], e["window_since"]), ("ana", "elsewhere", int(now - 60)))
        e = k.event({**a, "loginuid": 1001}, now)
        self.assertEqual((e["person"], e["window"]), ("bob", "closed"))
        e = k.event({**a, "loginuid": 0}, now)
        self.assertNotIn("window", e)
        self.assertEqual(e["person"], "root")
        e = k.event({**a, "loginuid": None}, now)
        self.assertNotIn("person", e)

    def test_past_the_cap_distinct_refusals_of_a_person_are_grouped(self):
        k, now, evs = self.keeper([]), 7200.0, []
        for i in range(kshield.VT_DIR_ALERTS_MAX + 2):        # una ventana cerrada distinta cada vez: avisos distintos
            k.windows = [{"account": "ana", "loginuid": 1000, "ses": i, "since": now - 100 - i, "until": now - 50}]
            evs.append(k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "moved": 0, "loginuid": 1000}, now))
        self.assertEqual([bool(e.get("capped")) for e in evs], [False] * kshield.VT_DIR_ALERTS_MAX + [True, True])
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 0, "since": now - 100, "until": now - 50}]
        self.assertFalse(k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "loginuid": 1000}, now).get("capped"))
        k.windows = []
        self.assertFalse(k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "loginuid": 1001}, now).get("capped"))
        e = k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "moved": 0, "loginuid": 1000}, now + 3600)
        self.assertFalse(e.get("capped"))                     # otra hora
        self.assertEqual({x[3] for x in k._vdir_told}, {2, 3})
        k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "loginuid": 1000}, now + 3 * 3600)
        self.assertEqual({x[3] for x in k._vdir_told}, {5})   # lo de horas pasadas se va

    def test_one_person_insisting_is_one_alert_and_does_not_spend_the_cap(self):
        k = self.keeper([])
        evs = [k.event({"uid": 0, "tree": "/srv/d", "refused": 1, "loginuid": 1000}, 7200.0) for _ in range(20)]
        self.assertFalse(any(e.get("capped") for e in evs))

    def test_the_alert_key_changes_with_the_window_and_the_hour(self):
        base = {"uid": 0, "user": "root", "tree": "/srv/d", "refused": 1, "loginuid": 1000, "person": "ana",
                "at": 7200.0}
        keys = {kshield.valuable_dir_findings({**base, **extra})[0]["fp_key"]
                for extra in ({}, {"window": "elsewhere", "window_since": 1}, {"window": "closed", "window_since": 1},
                              {"at": 7200.0 + 3600})}
        self.assertEqual(len(keys), 4)
        two = {kshield.valuable_dir_findings({**base, **extra})[0]["fp_key"]
               for extra in ({}, {"loginuid": 1001, "person": "bob"})}
        self.assertEqual(len(two), 2)                         # cada persona, su aviso
        capped = [kshield.valuable_dir_findings({**base, "capped": True, **extra})[0]["fp_key"]
                  for extra in ({}, {"window": "closed", "window_since": 1})]
        self.assertEqual(len(set(capped)), 1)
        other = kshield.valuable_dir_findings({**base, "capped": True, "loginuid": 1001, "person": "bob"})[0]
        self.assertNotIn(other["fp_key"], capped)             # el agrupado, de cada persona
        moved = {kshield.valuable_dir_findings({**base, "refused": 0, "moved": 1, **extra})[0]["fp_key"]
                 for extra in ({}, {"loginuid": 1001, "person": "bob"})}
        self.assertEqual(len(moved), 2)
        f = kshield.valuable_dir_findings({**base, "window": "elsewhere", "window_since": 1})[0]
        self.assertIn("ana", f["detail"])
        self.assertIn("otra sesión de ana", f["why"])
        self.assertIn("cerrada", kshield.valuable_dir_findings({**base, "window": "closed"})[0]["why"])

    def test_the_gate_says_what_happened_and_how_to_do_it(self):
        from arx.modules import gate
        f = gate.findings([{"at": 1.0, "action": "valuable_dir", "uid": 1000, "user": "ana", "tree": "/srv/d",
                            "refused": 2, "moved": 1}])
        got = {x["kind"]: x for x in f}
        self.assertEqual(got["valuable_dir_refused"]["sev"], "med")
        self.assertIn("sudo arx protect unlock", got["valuable_dir_refused"]["why"])
        self.assertEqual(got["valuable_dir_moved"]["sev"], "low")

    def test_the_brake_keeps_only_open_windows(self):
        import time
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vwin, vb.windows, calls = 12, {}, []
        orig = (bpflsm.map_update, bpflsm.map_delete)
        bpflsm.map_update = lambda fd, k, v: calls.append(("set", struct.unpack("<II", k)))
        bpflsm.map_delete = lambda fd, k: calls.append(("del", struct.unpack("<II", k)))
        try:
            now = time.time()
            vb.set_windows([(1000, 7, now + 60), (1000, 8, now - 1)])
            vb.set_windows([])
        finally:
            bpflsm.map_update, bpflsm.map_delete = orig
        self.assertEqual(calls, [("set", (1000, 7)), ("del", (1000, 7))])


class WhatDidNotLoad(unittest.TestCase):
    def test_a_mapping_program_without_the_live_count_is_told_as_a_lesser_variant(self):
        from unittest import mock

        from arx.modules import kcover, selfprotect
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        said = []

        def load(prog, tid, label, *how, variant=b""):
            said.append(variant)
            if not variant:
                raise bpflsm.BpfError(7, "too many jumps")
            return 9, ""
        with mock.patch.object(bpflsm, "prog_load", load):
            self.assertEqual(vb._prog_load("vt_mmap", "mmap", 1, {**OFF, "kf_rdonly_cast": None}, FDS, 1), 9)
        self.assertEqual(said, [b"", b"nolive"])
        vb.loaded = {"vt_mmap": True}
        kc = types.SimpleNamespace(loaded={}, retried={}, valuable=vb)
        with mock.patch.object(kshield, "live_supported", return_value=False):   # el núcleo no lo tiene: arx doctor
            self.assertEqual(selfprotect.kguard_degraded(kc), {})
        with mock.patch.object(kshield, "live_supported", return_value=True):
            got = selfprotect.kguard_degraded(kc)
        self.assertEqual(list(got), ["vt_mmap"])
        self.assertIn("too many jumps", got["vt_mmap"])
        rep = kcover.shield_report({"kcover": ["x"], "kcover_degraded": got})      # lo que leen arx doctor y su aviso
        self.assertTrue(any("vt_mmap" in p and "too many jumps" in p for p in kcover.shield_parts(rep)))

    def test_a_missing_tracing_program_says_what_it_leaves(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.fds, vb.loaded, vb.why = [], {}, {}
        vb._load_mkdir({"func_ids": {}}, FDS)
        vb._load_mkwrite({"func_ids": {}}, FDS)
        self.assertIn("vfs_mkdir", vb.why["vt_mkdir"])
        self.assertIn("do_page_mkwrite", vb.why["vt_mkwrite"])
        self.assertEqual(vb.loaded, {})


class TheTreesFilesystems(unittest.TestCase):
    def test_each_tree_filesystem_goes_to_vsb(self):
        import tempfile
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
        vb._sb_dev = lambda path: 9
        calls = []
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: calls.append((fd, k, v))
        bpflsm.map_delete = lambda fd, k: calls.append(("del", fd, k))
        bpflsm.map_items = lambda fd, ks, vs, limit=0: {}
        try:
            with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as c:
                vb.set([a, c], 10, 60)
        finally:
            bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items = orig
        self.assertEqual([(k, v) for fd, k, v in calls if fd == 15],
                         [(struct.pack("<I", 9), struct.pack("<I", 1))])     # el primero de ese sistema de ficheros

    def test_a_filesystem_without_trees_leaves_vsb(self):
        import tempfile
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
        vb._sb_dev = lambda path: 9
        maps = {3: {}, 4: {}, 15: {struct.pack("<I", 7): struct.pack("<I", 2)}, 16: {}}
        orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)
        bpflsm.map_update = lambda fd, k, v: maps[fd].__setitem__(k, v)
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        try:
            with tempfile.TemporaryDirectory() as a:
                vb.set([a], 10, 60)
        finally:
            bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items = orig
        self.assertEqual(maps[15], {struct.pack("<I", 9): struct.pack("<I", 1)})   # el disco 7 ya no tiene árbol


class BrakeRenameFilter(unittest.TestCase):
    """kbrake: el filtro de rename deja actuar al freno si el origen o lo que había en el destino es un fichero
    regular o un disco."""
    KOFF = {"arg": {"rename": 1}, "rename_new": 3, "d_inode": 48, "i_mode": 0}

    def regular(self, src_mode, dst_mode, new_index=3):
        from arx.modules import kbrake
        vm = VM()
        code = bpflsm.assemble(kbrake._filter("rename", {**self.KOFF, "rename_new": new_index})
                               + [bpflsm.mov_imm(0, 1), bpflsm.exit_(), "allow", bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        ctx = vm.alloc(64)
        for i, mode in ((1, src_mode), (3, dst_mode)):
            d = vm.alloc(64)
            vm.put(ctx + 8 * i, 8, d)
            if mode is not None:
                inode = vm.alloc(64)
                vm.put(d + 48, 8, inode)
                vm.put(inode, 2, mode)
        return vm.run(code, ctx) == 1

    def test_the_modes_of_both_sides(self):
        self.assertTrue(self.regular(S_IFREG, None))
        self.assertTrue(self.regular(S_IFBLK, None))
        self.assertTrue(self.regular(S_IFLNK, S_IFREG))
        self.assertTrue(self.regular(S_IFLNK, S_IFBLK))
        self.assertFalse(self.regular(S_IFLNK, None))
        self.assertFalse(self.regular(S_IFLNK, S_IFLNK))
        self.assertFalse(self.regular(S_IFDIR, S_IFDIR))



def _brake_maps(case, fds=(3, 4, 15, 16)):
    """Un freno sin núcleo: sus mapas, en diccionarios."""
    vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
    vb.vtrees, vb.vstate, vb.vsb, vb.vanc = 3, 4, 15, 16
    vb._sb_dev = lambda path: 9
    maps = {fd: {} for fd in fds}
    orig = (bpflsm.map_update, bpflsm.map_delete, bpflsm.map_items)

    def update(fd, k, v, flags=0):   # 1, BPF_NOEXIST; 2, BPF_EXIST
        if (flags == 1 and k in maps[fd]) or (flags == 2 and k not in maps[fd]):
            raise OSError(errno.EEXIST if flags == 1 else errno.ENOENT, "map")
        maps[fd][k] = v
    bpflsm.map_update = update
    bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
    bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
    case.addCleanup(lambda: setattr(bpflsm, "map_update", orig[0]) or setattr(bpflsm, "map_delete", orig[1])
                    or setattr(bpflsm, "map_items", orig[2]))
    return vb, maps


class BtrfsAcrossGates(unittest.TestCase):
    """La carpeta de antes de un árbol se recuerda con su subvolumen de btrfs: un gate nuevo no la carga sin él."""
    BTRFS = "1 0 0:9 / / rw - btrfs /dev/x rw\n"
    EXT4 = "1 0 0:9 / / rw - ext4 /dev/x rw\n"

    def test_the_keys_carry_the_subvolume_and_a_new_gate_loads_it(self):
        import tempfile
        from unittest import mock

        from arx.modules import kguard
        vb, maps = _brake_maps(self)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "subvol_dev", return_value=41):
            vb.set([d], 10, 60, mountinfo=self.BTRFS)
            kc = kguard.KernelCover.__new__(kguard.KernelCover)
            kc.valuable = vb
            keys = kc.valuable_tree_keys()
            (h,), = keys.values()
            self.assertEqual((len(h), struct.unpack("<Q", bytes.fromhex(h)[16:])[0]), (48, 41))
            old = struct.pack("<QQ", 555, 9)                              # la de antes, en el subvolumen 42
            vb2, maps2 = _brake_maps(self)
            vb2.set([d], 10, 60, mountinfo=self.BTRFS, roots={d: [h, (old + struct.pack("<Q", 42)).hex()]})
        self.assertEqual(struct.unpack("<II", maps2[3][old]), (1, 42))
        self.assertEqual((vb2.unresolved, list(vb2.lost)), ([], [d]))

    def test_a_btrfs_key_without_its_subvolume_is_not_loaded_and_is_said(self):
        import tempfile
        from unittest import mock
        vb, maps = _brake_maps(self)
        old = struct.pack("<QQ", 555, 9)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "subvol_dev", return_value=41):
            vb.set([d], 10, 60, mountinfo=self.BTRFS, roots={d: [old.hex()]})
            self.assertNotIn(old, maps[3])                              # valdría en todo el disco
            self.assertEqual(vb.unresolved, [(d, old)])
            self.assertEqual(len(maps[3]), 1)                           # lo de la ruta, sí (con su subvolumen)
            self.assertEqual(struct.unpack("<II", next(iter(maps[3].values()))), (1, 41))
            vb2, maps2 = _brake_maps(self)
            vb2.set([d], 10, 60, mountinfo=self.EXT4, roots={d: [old.hex()]})   # fuera de btrfs, la de antes vale
        self.assertEqual(struct.unpack("<II", maps2[3][old]), (1, 0))
        self.assertEqual(vb2.unresolved, [])

    def test_a_snapshot_mounted_over_the_path_keeps_both_subvolumes(self):
        import tempfile
        from unittest import mock
        vb, maps = _brake_maps(self, fds=(3, 4, 15, 16, 27, 28))
        vb.vtsub, vb.vansub = 27, 28
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(kshield, "subvol_dev", return_value=41):
                vb.set([d], 10, 60, mountinfo=self.BTRFS)
            with mock.patch.object(kshield, "subvol_dev", return_value=42):   # el mismo inodo, otro subvolumen
                vb.set([d], 10, 60, mountinfo=self.BTRFS)
            self.assertEqual(list(vb.lost), [d])                           # se dice
            (k,) = maps[3]
            self.assertEqual(struct.unpack("<II", maps[3][k])[1], kshield.VT_SUB_MANY)
            self.assertEqual({struct.unpack("<QQ", x)[1] >> 32 for x in maps[27]}, {41, 42})
            self.assertEqual({struct.unpack("<II", v) for v in maps[27].values()}, {(1, 41), (1, 42)})
            with mock.patch.object(kshield, "subvol_dev", return_value=42):
                vb.set([d], 10, 60, mountinfo=self.BTRFS, accept=True)    # aceptado: solo el de ahora
            self.assertEqual((struct.unpack("<II", maps[3][k]), maps[27]), ((1, 42), {}))
            self.assertEqual(len(vb.released), 1)

    def test_what_the_live_brake_knows_rules_over_the_sealed_state(self):
        import tempfile
        vb, maps = _brake_maps(self)
        with tempfile.TemporaryDirectory() as d:
            vb.set([d], 10, 60, mountinfo=self.EXT4)
            stale = struct.pack("<QQQ", 777, 9, 0)
            vb.set([d], 10, 60, mountinfo=self.EXT4, roots={d: [stale.hex()]})   # (lo sellado va por detrás)
        self.assertNotIn(stale[:16], maps[3])
        self.assertEqual(vb.lost, {})

    def test_put_keyed_without_the_second_map_takes_one(self):
        vb, maps = _brake_maps(self)
        k = struct.pack("<QQ", 256, 9)
        vb._put_keyed(3, None, {k + struct.pack("<Q", 41): 1, k + struct.pack("<Q", 42): 2}, 32, 32)
        self.assertEqual(struct.unpack("<II", maps[3][k]), (1, 41))

    def test_a_key_from_before_that_is_the_folder_at_the_path_is_taken_with_its_subvolume(self):
        import tempfile
        from unittest import mock
        vb, maps = _brake_maps(self)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "subvol_dev", return_value=41):
            cur = struct.pack("<QQ", os.stat(d).st_ino, 9)
            vb.set([d], 10, 60, mountinfo=self.BTRFS, roots={d: [cur.hex()]})
        self.assertEqual((vb.unresolved, vb.lost), ([], {}))
        self.assertEqual(struct.unpack("<II", maps[3][cur]), (1, 41))

    def test_btrfs_devices_from_mountinfo(self):
        mi = ("1 0 0:31 / / rw - btrfs /dev/a rw\n2 1 8:2 / /boot rw - ext4 /dev/b rw\n"
              "3 1 0:45 /@home /home rw - btrfs /dev/a rw\nbad line\n")
        self.assertEqual(kshield._btrfs_devs(mi), {31, 45})

    def test_the_gate_says_it_once(self):
        kc = types.SimpleNamespace(set_valuable=lambda *a, **kw: {}, valuable=None,
                                   valuable_unresolved=lambda: [("/srv/d", "ab" * 16)],
                                   valuable_btrfs_blind=lambda: ["/srv/d"])
        k = _keeper(kc)
        for _ in range(2):
            _sync(k, kc)
        acts = [e["action"] for e in k.events if e["action"] != "valuable_budget_sealed"]
        self.assertEqual(acts, ["valuable_tree_unresolved", "valuable_btrfs_blind"])
        f = kshield.valuable_unresolved_finding(k.events[0])
        self.assertEqual((f["sev"], f["kind"]), ("med", "valuable_tree_unresolved"))
        self.assertIn("sudo arx protect tree-accept /srv/d", f["why"])
        g = kshield.valuable_btrfs_blind_finding(next(e for e in k.events if e["action"] == "valuable_btrfs_blind"))
        self.assertEqual((g["sev"], g["kind"]), ("med", "valuable_btrfs_blind"))
        self.assertIn("/srv/d", g["detail"])
        from arx.modules import gate
        self.assertEqual({x["kind"] for x in gate.findings(k.events)} >= {"valuable_tree_unresolved",
                                                                           "valuable_btrfs_blind"}, True)


class BtrfsDescribed(unittest.TestCase):
    """Sin el BTF de btrfs el freno no distingue subvolúmenes: se dice. Y de dónde salen sus desplazamientos."""

    def test_without_btrfs_btf_trees_on_btrfs_are_named(self):
        import tempfile
        from unittest import mock
        vb, maps = _brake_maps(self)
        vb.subvol_ready = False
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as c:
            with mock.patch.object(kshield, "subvol_dev", side_effect=lambda p, st=None: 41 if p == a else 0):
                vb.set([a, c], 10, 60)
            self.assertEqual(vb.btrfs_blind, [a])
            vb.subvol_ready = True
            with mock.patch.object(kshield, "subvol_dev", side_effect=lambda p, st=None: 41 if p == a else 0):
                vb.set([a, c], 10, 60)
        self.assertEqual(vb.btrfs_blind, [])

    def test_subvol_dev_is_only_for_btrfs(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            st = os.stat(d)
            with mock.patch.object(kshield, "_mount_of", return_value=("/", "ext4", "/dev/x")):
                self.assertEqual(kshield.subvol_dev(d), 0)
            with mock.patch.object(kshield, "_mount_of", return_value=("/", "btrfs", "/dev/x")):
                self.assertEqual(kshield.subvol_dev(d), (os.major(st.st_dev) << 20) | os.minor(st.st_dev))
            with mock.patch.object(kshield, "_mount_of", return_value=None):
                self.assertEqual(kshield.subvol_dev(d), 0)

    def btf(self, builtin: bool):
        sys.path.insert(0, os.path.dirname(__file__))
        from test_060_bpflsm import BTFBuilder
        base = BTFBuilder()
        u64 = base.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        inode = base.struct_("inode", 600, [("i_ino", u64, 64 * 8)])
        if builtin:
            root = base.struct_("btrfs_root", 512, [("anon_dev", u64, 300 * 8)])
            base.struct_("btrfs_inode", 1024, [("root", root, 8 * 8), ("vfs_inode", inode, 200 * 8)])
            return base.blob(), None
        base.struct_("ext4_inode_info", 900, [("root", u64, 0), ("vfs_inode", inode, 64 * 8)])   # nombres de vmlinux
        mod = BTFBuilder()                                     # dividido: sus nombres y tipos siguen a los del núcleo
        sb = len(base.strs)
        mod.strs = b""

        def s(name):
            if not name:
                return 0
            at = base.strs.find(b"\0" + name.encode() + b"\0")
            if at >= 0:
                return at + 1                                  # el que ya tenía el núcleo: se reutiliza
            off = sb + len(mod.strs)
            mod.strs += name.encode() + b"\0"
            return off
        mod.s = s
        mod.struct_("btrfs_root", 512, [("anon_dev", u64, 304 * 8)])
        mod.struct_("btrfs_inode", 1024, [("root", base.n + 1, 16 * 8), ("vfs_inode", inode, 208 * 8)])
        return base.blob(), mod.blob()

    def test_btrfs_offsets_from_the_kernel_or_from_its_module(self):
        import tempfile
        vml, _ = self.btf(True)
        self.assertEqual(kshield.btrfs_offsets(vml, module_path="/nonexistent"),
                         {"btrfs_vfs_inode": 200, "btrfs_root": 8, "btrfs_anon_dev": 300})
        vml, mod = self.btf(False)
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(mod)
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(kshield.btrfs_offsets(vml, module_path=f.name),
                         {"btrfs_vfs_inode": 208, "btrfs_root": 16, "btrfs_anon_dev": 304})
        base = bpflsm.BTF(vml)
        blind = bpflsm.BTF(mod, str_base=len(base.strs), type_base=len(base.types))   # sin los nombres del núcleo
        self.assertIsNone(blind.member("btrfs_inode", "vfs_inode"))
        self.assertEqual(kshield.btrfs_offsets(vml, module_path="/nonexistent"),
                         {"btrfs_vfs_inode": None, "btrfs_root": None, "btrfs_anon_dev": None})
        self.assertFalse(kshield._vt_subvol_ready(kshield.btrfs_offsets(vml, module_path="/nonexistent")))

    def test_set_takes_the_subvolume_of_the_tree_and_of_what_is_above(self):
        import tempfile
        from unittest import mock
        vb, maps = _brake_maps(self)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "subvol_dev", return_value=41):
            vb.set([os.path.join(d)], 10, 60)
        self.assertEqual({struct.unpack("<II", v)[1] for v in maps[3].values()}, {41})
        self.assertTrue(maps[16])
        self.assertEqual({struct.unpack("<II", v)[1] for v in maps[16].values()}, {41})

    def test_a_folder_above_counts_only_in_its_subvolume(self):
        boff = BtrfsSubvolumes.BOFF
        fs = Fs()
        fs.code = {name: kshield.valuable_program(boff, FDS, kind, arg)
                   for name, (_f, kind, arg) in kshield.VALUABLE_HOOKS.items()}
        def sub(_self, fs_, d, anon):
            BtrfsSubvolumes.subvol(BtrfsSubvolumes, fs_, d, anon)
        up = fs.dir(fs.root)
        ino = fs.vm.get(fs.vm.get(up + OFF["d_inode"], 8) + OFF["i_ino"], 8)
        fs.vm.update(16, struct.pack("<QQ", ino, DEV), struct.pack("<II", 1, 41))   # encima del árbol, subvolumen 41
        sub(None, fs, up, 41)
        self.assertEqual(fs.rename(up, fs.free(fs.outside)), -bpflsm.EPERM)
        other = fs.dir(fs.root)                                         # el mismo inodo en el subvolumen 42
        fs.vm.put(fs.vm.get(other + OFF["d_inode"], 8) + OFF["i_ino"], 8, ino)
        sub(None, fs, other, 42)
        self.assertEqual(fs.rename(other, fs.free(fs.outside)), 0)

    def test_doctor_says_it(self):
        from unittest import mock

        from arx.modules import doctor, vbudget
        rows = [{"tree": "/srv/d", "mode": "new"}]
        with mock.patch.object(vbudget, "status_from_disk", return_value=rows), \
                mock.patch.object(vbudget, "btrfs_blind", return_value=["/srv/d"]):
            r = doctor.check_valuable({"cfg": {}})
        self.assertEqual(r["status"], doctor.WARN)
        self.assertIn("btrfs", r["detail"])
        with mock.patch.object(vbudget, "status_from_disk", return_value=rows), \
                mock.patch.object(vbudget, "btrfs_blind", return_value=[]):
            self.assertEqual(doctor.check_valuable({"cfg": {}})["status"], doctor.OK)
        with mock.patch.object(kshield, "subvol_dev", side_effect=lambda p, st=None: 41 if p == "/a" else 0), \
                mock.patch.object(kshield, "btrfs_offsets", return_value={"btrfs_vfs_inode": None}):
            self.assertEqual(vbudget.btrfs_blind(["/a", "/b"]), ["/a"])
        with mock.patch.object(kshield, "subvol_dev", return_value=41), \
                mock.patch.object(kshield, "btrfs_offsets", return_value={"btrfs_vfs_inode": 1, "btrfs_root": 2,
                                                                          "btrfs_anon_dev": 3}):
            self.assertEqual(vbudget.btrfs_blind(["/a"]), [])


def _keeper(kc, grant=None):
    import threading

    from arx.modules import selfprotect, vbudget
    k = types.SimpleNamespace(lock=threading.Lock(), events=[], windows=[], kc=kc,
                              _vlearn=vbudget.Learner({"started": True}), _vt_resume={}, _vlearn_sealed=0.0)
    for name in ("_vlearner", "_vlearn_seal", "_event", "_vt_resume_load", "_valuable_sync", "_tree_accept"):
        setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
    k._grant = lambda g, pid, use=None: grant if use == "tree_accept" else None
    return k


def _sync(k, kc, cfg=None):
    from unittest import mock

    from arx import config
    from arx.modules import vbudget
    with mock.patch.object(config, "load_config", return_value=cfg or {"kernel": {"valuable": {"trees": ["/srv/d"]}}}), \
            mock.patch.object(vbudget, "save", return_value={"state": {}, "root": "r"}):
        k._valuable_sync(kc)


class TreeAcceptAtTheGate(unittest.TestCase):
    """`arx protect tree-accept`: solo con un pase «configure» de esa orden y ese árbol; la ruta como se escriba; y un
    error si no es un árbol o no había nada que soltar."""
    T = "/srv/datos"

    def kc(self, releases=True):
        state = {"accept": set()}
        kc = types.SimpleNamespace(valuable=None,
                                   set_valuable=lambda *a, **kw: state.update(accept=set(kw.get("accept") or ())) or {},
                                   valuable_released=lambda: [(self.T, "aa" * 16)]
                                   if releases and self.T in state["accept"] else [])
        return kc

    def ask(self, tree, grant, releases=True, cfg=None):
        from unittest import mock

        from arx import config
        from arx.modules import vbudget
        kc = self.kc(releases)
        k = _keeper(kc, grant)
        with mock.patch.object(config, "load_config", return_value=cfg or {"kernel": {"valuable": {"trees": [self.T]}}}), \
                mock.patch.object(vbudget, "save", return_value={"state": {}, "root": "r"}):
            r = k._tree_accept({"tree": tree, "grant": "g"}, None)
        return r, k

    def grant(self, tree, perm="configure", full=True):
        from arx import accounts
        return {"full": full, "perm": perm, "op": accounts._slug(f"protect tree-accept {tree}"), "account": "ana"}

    def test_the_right_pass_releases_and_says_who(self):
        r, k = self.ask(self.T + "/", self.grant(self.T + "/"))       # otra grafía de la misma ruta
        self.assertEqual(r, {"ok": True, "tree": self.T})
        (e,) = [e for e in k.events if e["action"] == "valuable_tree_released"]
        self.assertEqual((e["tree"], e["account"]), (self.T, "ana"))

    def test_a_pass_for_another_tree_or_order_is_refused(self):
        r, k = self.ask(self.T, self.grant("/srv/otro"))
        self.assertEqual(r, {"ok": False, "why": "grant"})
        self.assertEqual([e["action"] for e in k.events], ["self_auth_refused"])
        from arx import accounts
        r, _k = self.ask(self.T, {**self.grant(self.T), "op": accounts._slug(f"protect unlock {self.T}")})
        self.assertEqual(r["why"], "grant")

    def test_a_maintain_pass_or_half_a_pass_is_refused(self):
        self.assertEqual(self.ask(self.T, self.grant(self.T, perm="maintain"))[0]["why"], "grant")
        self.assertEqual(self.ask(self.T, self.grant(self.T, full=False))[0]["why"], "grant")
        self.assertEqual(self.ask(self.T, None)[0]["why"], "grant")

    def test_not_a_tree_or_nothing_to_release(self):
        self.assertEqual(self.ask("/srv/otro", self.grant("/srv/otro"))[0], {"ok": False, "why": "not_tree"})
        self.assertEqual(self.ask("datos", self.grant("datos"))[0]["why"], "not_tree")
        self.assertEqual(self.ask(self.T, self.grant(self.T), releases=False)[0],
                         {"ok": False, "why": "nothing", "tree": self.T})

    def test_the_command_says_each_answer(self):
        from unittest import mock

        from arx import accounts
        from arx.modules import selfprotect
        creds = types.SimpleNamespace(gate={"grant": "g"})
        for why, words in (("not_tree", "kernel.valuable"), ("nothing", "nada que aceptar"), ("grant", "no lo tomó")):
            out = []
            with mock.patch.object(accounts, "authorize_creds", return_value=creds), \
                    mock.patch.object(selfprotect, "ask_gate", return_value={"ok": False, "why": why}), \
                    mock.patch("builtins.print", side_effect=lambda *a, **k: out.append(" ".join(map(str, a)))):
                self.assertEqual(selfprotect.tree_accept_cmd(self.T), 1)
            self.assertIn(words, out[-1])

    def test_releasing_with_the_path_gone_releases_nothing(self):
        import tempfile
        vb, maps = _brake_maps(self)
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "datos")
            os.mkdir(t)
            vb.set([t], 10, 60)
            first = set(maps[3])
            os.rmdir(t)
            vb.set([t], 10, 60, accept=True)                            # sin carpeta en la ruta: nada que soltar
        self.assertEqual((vb.released, set(maps[3])), ([], first))


class Round6Survivors(unittest.TestCase):
    """Lo que las mutaciones de la revisión dejaban vivo."""

    def test_unreadable_v2_arguments_count_as_by_id(self):
        fs = Fs()
        args = fs.vm.alloc(64)
        orig = fs.vm.helper

        def helper(n, r):
            return (-14) & M64 if n == kshield.HELPER_PROBE_READ_USER else orig(n, r)
        fs.vm.helper = helper
        self.assertEqual(fs.call("vt_ioctl", fs.file(fs.dir(fs.outside), 3), Ioctls.SNAP_DESTROY_V2, args),
                         -bpflsm.EPERM)

    def test_inode_256_on_a_disk_that_is_not_btrfs_is_no_subvolume(self):
        fs = Fs()
        d = fs.dir(fs.outside)
        fs.vm.put(fs.vm.get(d + OFF["d_inode"], 8) + OFF["i_ino"], 8, kshield.BTRFS_FIRST_FREE_OBJECTID)
        fs.vm.put(fs.sb + OFF["s_magic"], 8, 0xEF53)                    # ext4
        self.assertEqual(fs.ioctl(d, Ioctls.SNAP_DESTROY), 0)

    def test_a_reused_pid_is_reported_again(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.trees, vb.vstop, vb.budget, vb.window_s = {"/srv/d": 1}, 17, 200, 60
        k = struct.pack("<II", 4321, 1)

        def val(birth):
            return struct.pack("<QQ", (UID << 32) | 1, 1) + b"pg".ljust(16, b"\0") + struct.pack("<QQQ", birth, 9, 19)
        items = {k: val(5)}
        orig = bpflsm.map_items
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(items)
        self.addCleanup(setattr, bpflsm, "map_items", orig)
        self.assertEqual([a["birth"] for a in vb.stops()], [5])
        items[k] = val(6)                                               # otro proceso con ese pid, su primera vez
        self.assertEqual([a["birth"] for a in vb.stops()], [6])

    def test_a_stopped_list_from_another_boot_is_ignored(self):
        import tempfile
        import threading
        from unittest import mock

        from arx import config
        from arx.modules import selfprotect, vbudget
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "state_dir",
                                                                   return_value=__import__("pathlib").Path(d)):
            config.write_json(config.state_dir() / selfprotect.STOPPED_STATE, {"boot": "otro", "items": [[1, 2, 3]]})
            k = types.SimpleNamespace(lock=threading.Lock(), events=[], _vt_resume=None)
            selfprotect.Keeper._vt_resume_load(k)
            self.assertEqual(k._vt_resume, {})
            config.write_json(config.state_dir() / selfprotect.STOPPED_STATE,
                              {"boot": vbudget._now_boot(), "items": [[1, 2, 3]]})
            k._vt_resume = None
            selfprotect.Keeper._vt_resume_load(k)
            self.assertEqual(k._vt_resume, {(1, 2): 3})

    def test_the_gate_passes_its_birth(self):
        from unittest import mock
        got = []
        kc = types.SimpleNamespace(set_valuable=lambda *a, **kw: {}, valuable=None,
                                   valuable_set_self=lambda t, s: got.append((t, s)))
        k = _keeper(kc)
        with mock.patch.object(kshield, "start_ticks", side_effect=lambda pid: 4242 if pid == os.getpid() else None):
            _sync(k, kc)
        self.assertEqual(got, [(os.getpid(), 4242)])

    def test_the_gate_gives_the_pod_levels(self):
        from unittest import mock
        got = []
        kc = types.SimpleNamespace(set_valuable=lambda *a, **kw: {}, valuable=None,
                                   valuable_set_cgdeep=lambda lv: got.append(lv))
        k = _keeper(kc)
        with mock.patch.object(kshield, "deep_levels", return_value={300: 3}):
            _sync(k, kc)
        self.assertEqual(got, [{300: 3}])

    def test_a_service_inside_a_slice_counts_on_its_own(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for rel in ("system.slice/system-postgresql.slice/postgresql@16-main.service",
                        "system.slice/ssh.service", "web.slice/app.service",
                        "user.slice/user-1000.slice/user@1000.service",
                        "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice"):
                os.makedirs(os.path.join(d, rel))
            got = kshield.deep_levels(d)
            ino = lambda rel: os.stat(os.path.join(d, rel)).st_ino   # noqa: E731
            self.assertEqual(got, {ino("system.slice/system-postgresql.slice"): 3,
                                   ino("kubepods.slice/kubepods-burstable.slice"): 3})

    def test_pod_levels_and_the_map(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kubepods.slice", "kubepods-burstable.slice"))
            os.makedirs(os.path.join(d, "kubepods", "besteffort"))
            got = kshield.pod_levels(d)
            self.assertEqual(sorted(got.values()), [3, 3])
            self.assertIn(os.stat(os.path.join(d, "kubepods", "besteffort")).st_ino, got)
        vb, maps = _brake_maps(self, fds=(26,))
        vb.vcgdeep = 26
        maps[26][struct.pack("<Q", 1)] = struct.pack("<I", 3)
        vb.set_cgdeep({300: 3})
        self.assertEqual(maps[26], {struct.pack("<Q", 300): struct.pack("<I", 3)})



class LiveMappings(unittest.TestCase):
    """ktrees-map: lo que una llamada en curso puede escribir es lo que ya está proyectado, así que las proyecciones
    compartidas con escritura vivas de una cuenta en un árbol no pasan de su presupuesto, ventana tras ventana; las de
    las cuentas sin presupuesto aprendido, juntas, de vtlcap. Vivas: lo dice el núcleo (i_mmap_writable)."""
    PROT, SHARED = 0x3, 0x1

    def mm(self, fs, d):
        return fs.mmap(d, self.PROT, self.SHARED)

    def live(self, fs):
        return {struct.unpack_from("<QQ", k)[0] >> 32 for k in fs.vm.maps[30]}, len(fs.vm.maps[30])

    def test_one_live_entry_per_file(self):
        fs = Fs(budget=100)
        f = fs.dentry(fs.tree)
        self.assertEqual((self.mm(fs, f), self.mm(fs, f)), (0, 0))
        self.assertEqual(self.live(fs), ({UID}, 1))
        self.assertEqual(struct.unpack("<Q", fs.vm.value(31, struct.pack("<Q", (UID << 32) | 1)))[0], 1)

    def test_live_mappings_of_an_account_stop_at_its_budget_across_windows(self):
        fs = Fs(budget=3)
        files = [fs.dentry(fs.tree) for _ in range(7)]
        self.assertEqual([self.mm(fs, f) for f in files[:3]], [0, 0, 0])
        fs.vm.now += 61 * SEC                                         # otra ventana: el presupuesto, de nuevo
        self.assertEqual(self.mm(fs, files[3]), -bpflsm.EPERM)        # pero las 3 siguen vivas: no cabe otra
        self.assertGreaterEqual(fs.vm.scans, 1)
        self.assertEqual(self.live(fs)[1], 3)

    def test_the_counters_of_the_walk_start_at_a_zero_that_only_the_helper_wrote(self):
        """El recorrido suma en la pila de quien lo llama. Un 0 escrito por el programa, el verificador lo sigue vuelta a
        vuelta: no termina (desde 6.7), o cree que hubo una sola (antes) y quita la rama del tope."""
        walk = kshield._vt_live_scan({"vlive": 30}, 1, "x")
        ctx = range(kshield.VT_LCTX + 16, kshield.VT_LCTX + 40)
        raw = [i for i in walk if isinstance(i, bytes)]
        self.assertEqual([i for i in raw if i[0] & 7 == 2 and struct.unpack_from("<h", i, 2)[0] in ctx], [])  # BPF_ST
        zero = bpflsm.call(kshield.HELPER_PROBE_READ_KERNEL)
        self.assertIn(zero, raw)
        self.assertEqual(raw[:raw.index(zero)], [bpflsm.mov_reg(1, 10), bpflsm.add_imm(1, ctx[0]),
                                                 bpflsm.mov_imm(2, len(ctx)), bpflsm.mov_imm(3, 0)])
        writes = [struct.unpack_from("<h", i, 2)[0] for i in raw if i[0] & 7 == 3]
        self.assertEqual([w for w in writes if w in ctx], [kshield.VT_LCTX + 32])   # si se echa una: sumado a ese cero

    def test_what_is_no_longer_mapped_frees_its_place(self):
        fs = Fs(budget=3)
        files = [fs.dentry(fs.tree) for _ in range(5)]
        [self.mm(fs, f) for f in files[:3]]
        fs.vm.now += 61 * SEC
        inode = fs.vm.get(files[0] + OFF["d_inode"], 8)
        fs.vm.put(fs.mapping(inode) + OFF["mmap_writable"], 4, 0)    # munmap: ninguna con escritura
        self.assertEqual(self.mm(fs, files[3]), 0)
        self.assertEqual(self.live(fs)[1], 3)
        other = fs.vm.get(files[1] + OFF["d_inode"], 8)                # su inodo se liberó y es otro
        fs.vm.put(fs.mapping(other) + OFF["mapping_host"], 8, fs.vm.alloc(256))
        self.assertEqual(self.mm(fs, files[4]), 0)
        fs.vm.put(fs.vm.get(files[2] + OFF["d_inode"], 8) + OFF["i_generation"], 4, 99)   # otra generación
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)

    def test_an_address_space_of_another_inode_with_the_same_generation_is_dead(self):
        fs = Fs(budget=2)
        a, b_, c = (fs.dentry(fs.tree) for _ in range(3))
        [self.mm(fs, f) for f in (a, b_)]
        fs.vm.now += 61 * SEC
        stranger = fs.vm.alloc(256)                                    # otro inodo, la misma generación (1)
        fs.vm.put(stranger + OFF["i_ino"], 8, 4242)
        fs.vm.put(stranger + OFF["i_generation"], 4, 1)
        fs.vm.put(fs.mapping(fs.vm.get(a + OFF["d_inode"], 8)) + OFF["mapping_host"], 8, stranger)
        self.assertEqual(self.mm(fs, c), 0)

    def test_the_reserve_counts_only_accounts_without_a_learned_budget(self):
        fs = Fs(budget=10)
        fs.vm.update(32, struct.pack("<I", 1), struct.pack("<Q", 4))
        fs.as_user(1003)
        fs.vm.update(19, struct.pack("<Q", (1003 << 32) | 1), struct.pack("<Q", 6))
        [self.mm(fs, fs.dentry(fs.tree)) for _ in range(5)]                # aprendida: fuera de la reserva
        fs.as_user(1001)
        mine = [fs.dentry(fs.tree) for _ in range(5)]
        self.assertEqual([self.mm(fs, f) for f in mine[:4]], [0] * 4)
        inode = fs.vm.get(mine[0] + OFF["d_inode"], 8)
        fs.vm.put(fs.mapping(inode) + OFF["mmap_writable"], 4, 0)          # una de la reserva se deshizo
        self.assertEqual(self.mm(fs, mine[4]), 0)                          # 3 vivas en la reserva: cabe

    def test_what_an_account_unmapped_gives_it_back_its_minimum(self):
        """Contadas de verdad, sus vivas vuelven a caber en lo suyo: la reserva llena no le toca."""
        fs = Fs(budget=2 * kshield.VT_LIVE_G)
        fs.vm.update(32, struct.pack("<I", 1), struct.pack("<Q", 1))
        fs.vm.update(33, struct.pack("<I", UID), struct.pack("<I", 1))       # del host
        files = [fs.dentry(fs.tree) for _ in range(kshield.VT_LIVE_G)]
        self.assertEqual({self.mm(fs, f) for f in files}, {0})
        fs.as_user(1002)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)                 # la reserva, llena
        for f in files[:-1]:
            fs.vm.put(fs.mapping(fs.vm.get(f + OFF["d_inode"], 8)) + OFF["mmap_writable"], 4, 0)
        fs.as_user(UID)
        fs.vm.now += 61 * SEC
        self.assertEqual({self.mm(fs, fs.dentry(fs.tree)) for _ in range(kshield.VT_LIVE_G - 1)}, {0})
        pool = struct.pack("<Q", (kshield.VT_POOL << 32) | 1)
        self.assertEqual(struct.unpack("<Q", fs.vm.value(31, pool))[0], 1)

    def test_a_tree_that_learns_its_live_mappings_notes_them_and_refuses_none(self):
        fs = Fs(budget=2)
        fs.vm.update(37, struct.pack("<I", 1), struct.pack("<Q", 1))
        self.flag(fs, UID, kshield.VT_LF_OVER)
        for _ in range(5):
            fs.vm.now += 61 * SEC                                            # (el freno por ventana, aparte)
            self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)
        self.assertEqual(self.live(fs), ({UID}, 5))
        self.assertEqual(struct.unpack("<Q", fs.vm.value(31, struct.pack("<Q", (UID << 32) | 1)))[0], 5)
        fs.vm.cap = {30: 5}                                                  # el mapa lleno: tampoco
        fs.vm.now += 61 * SEC
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)

    def test_what_was_learned_of_the_live_ones_adds_to_the_budget_by_window(self):
        for by_window, live, fits in ((0, 4, 4), (3, 5, 5), (5, 3, 5)):
            fs = Fs(budget=2)
            fs.vm.update(32, struct.pack("<I", 1), struct.pack("<Q", 1))     # (fuera de la reserva)
            k = struct.pack("<Q", (UID << 32) | 1)
            if by_window:
                fs.vm.update(19, k, struct.pack("<Q", by_window))
            fs.vm.update(36, k, struct.pack("<Q", live))
            got = []
            for _ in range(fits + 1):
                fs.vm.now += 61 * SEC
                got.append(self.mm(fs, fs.dentry(fs.tree)))
            self.assertEqual(got, [0] * fits + [-bpflsm.EPERM])

    def test_after_many_refusals_the_walk_waits_in_proportion_to_what_it_took(self):
        fs = Fs(budget=2)
        files = [fs.dentry(fs.tree) for _ in range(2)]
        [self.mm(fs, f) for f in files]
        fs.vm.walk_ns, one_more = SEC // 20, fs.dentry(fs.tree)
        fs.vm.now += 61 * SEC
        self.assertEqual({self.mm(fs, one_more) for _ in range(20)}, {-bpflsm.EPERM})
        walked = fs.vm.scans
        self.assertLessEqual(walked, 4)
        start = fs.vm.now                                              # insistir sin parar: una parte fija del tiempo
        for _ in range(1000):
            fs.vm.now += SEC // 100
            self.assertEqual(self.mm(fs, one_more), -bpflsm.EPERM)
        self.assertLessEqual((fs.vm.scans - walked) * fs.vm.walk_ns, (fs.vm.now - start) / kshield.LIVE_AGAIN_X + SEC / 10)
        walked = fs.vm.scans
        fs.vm.put(fs.mapping(fs.vm.get(files[0] + OFF["d_inode"], 8)) + OFF["mmap_writable"], 4, 0)
        fs.vm.now += 61 * SEC
        self.assertEqual(self.mm(fs, one_more), 0)
        self.assertEqual(fs.vm.scans, walked + 1)

    def test_trying_the_same_file_again_counts_it_once_per_window(self):
        fs = Fs(budget=20)
        [self.mm(fs, fs.dentry(fs.tree)) for _ in range(20)]
        fs.vm.now += 61 * SEC
        again, other = fs.dentry(fs.tree), fs.dentry(fs.tree)
        for _ in range(30):
            fs.vm.now += SEC // 10
            self.assertEqual(self.mm(fs, again), -bpflsm.EPERM)
        self.assertEqual(fs.spent(), 1)
        self.assertEqual(fs.write(other), 0)                          # lo demás de la cuenta sigue
        fs.vm.now += 61 * SEC                                         # y en la ventana siguiente cuenta de nuevo
        self.assertEqual((self.mm(fs, again), fs.spent()), (-bpflsm.EPERM, 1))

    def test_who_releases_one_right_after_a_refusal_has_room(self):
        fs = Fs(budget=6)
        files = [fs.dentry(fs.tree) for _ in range(6)]
        [self.mm(fs, f) for f in files]
        fs.vm.walk_ns, one_more = SEC // 200, fs.dentry(fs.tree)
        fs.vm.now += 61 * SEC
        self.assertEqual([self.mm(fs, one_more) for _ in range(3)], [-bpflsm.EPERM] * 3)
        fs.vm.put(fs.mapping(fs.vm.get(files[0] + OFF["d_inode"], 8)) + OFF["mmap_writable"], 4, 0)
        self.assertEqual(self.mm(fs, one_more), 0)

    def test_a_file_counted_in_this_window_is_still_a_live_mapping(self):
        fs = Fs(budget=3)
        f = fs.dentry(fs.tree)
        fs.write(f)                                                    # contado al escribirlo
        self.assertEqual(self.mm(fs, f), 0)
        self.assertEqual(fs.spent(), 1)                                # no otra vez
        self.assertEqual(self.live(fs)[1], 1)                          # pero viva

    def flag(self, fs, uid, bits):
        fs.vm.update(35, struct.pack("<Q", (uid << 32) | 1), struct.pack("<Q", bits))

    def test_a_full_reserve_is_a_ceiling_for_every_account(self):
        """Revisión de ab40f6a (1): llena, lo que saldría de la reserva se niega a todas, marcadas o no (si no, quien
        reparte entre cuentas suma cuentas × presupuesto); lo que se deshace deja sitio."""
        fs = Fs(budget=10)
        fs.vm.update(32, struct.pack("<I", 1), struct.pack("<Q", 4))  # la reserva del árbol: 4
        first = None
        for uid, n in ((1001, 3), (1002, 1)):
            fs.as_user(uid)
            files = [fs.dentry(fs.tree) for _ in range(n)]
            first = first or files[0]
            self.assertEqual([self.mm(fs, f) for f in files], [0] * n)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)   # 1002, sin marca: tampoco
        self.flag(fs, 1002, 0)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)
        for uid in range(2001, 2006):                                  # otras cinco cuentas: ninguna
            fs.as_user(uid)
            self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)
        self.assertEqual(len(fs.vm.maps[30]), 4)
        self.flag(fs, 1001, kshield.VT_LF_TOP)
        fs.as_user(1001)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)
        fs.vm.put(fs.mapping(fs.vm.get(first + OFF["d_inode"], 8)) + OFF["mmap_writable"], 4, 0)   # una, deshecha
        fs.as_user(2003)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)
        fs.as_user(1003)
        fs.vm.update(19, struct.pack("<Q", (1003 << 32) | 1), struct.pack("<Q", 5))   # aprendida: lo suyo aparte
        self.assertEqual([self.mm(fs, fs.dentry(fs.tree)) for _ in range(5)], [0] * 5)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)   # su presupuesto

    def test_an_account_within_its_minimum_is_never_refused_for_the_reserve(self):
        fs = Fs(budget=300)
        fs.vm.update(32, struct.pack("<I", 1), struct.pack("<Q", 1))
        fs.as_user(1002)                                               # no es del host: de la reserva
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)
        self.flag(fs, 1002, kshield.VT_LF_TOP)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)
        fs.as_user(1001)
        fs.vm.update(33, struct.pack("<I", 1001), struct.pack("<I", 1))   # del host: VT_LIVE_G suyas
        self.flag(fs, 1001, kshield.VT_LF_TOP)                         # aunque estuviera marcada
        got = [self.mm(fs, fs.dentry(fs.tree)) for _ in range(kshield.VT_LIVE_G)]
        self.assertEqual(got, [0] * kshield.VT_LIVE_G)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)   # pasado su mínimo, la reserva (llena)

    def test_the_uids_of_a_known_container_are_one_account(self):
        fs = Fs(budget=300)
        fs.vm.update(34, struct.pack("<Q", fs.vm.cg), struct.pack("<I", 5))   # el contenedor, su hueco 5
        for uid in (999, 100999, 70000):                               # no existen en el host
            fs.as_user(uid)
            self.mm(fs, fs.dentry(fs.tree))
        ctr = ((kshield.VT_WHO_CTR | 5) << 32) | 1
        self.assertEqual(struct.unpack("<Q", fs.vm.value(31, struct.pack("<Q", ctr)))[0], 3)
        self.assertEqual({struct.unpack_from("<Q", k)[0] for k in fs.vm.maps[30]}, {ctr})

    def test_marked_over_its_budget_its_next_new_mapping_is_refused(self):
        fs = Fs(budget=10)
        f = fs.dentry(fs.tree)
        self.assertEqual(self.mm(fs, f), 0)
        self.flag(fs, UID, kshield.VT_LF_OVER)
        self.assertEqual(self.mm(fs, f), 0)                            # la que ya tenía, sí
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)

    def test_a_full_map_is_paid_by_the_one_marked_as_holding_most(self):
        fs = Fs(budget=10)
        fs.vm.cap = {30: 3}
        fs.as_user(1001)
        [self.mm(fs, fs.dentry(fs.tree)) for _ in range(2)]
        self.flag(fs, 1001, kshield.VT_LF_TOP)
        fs.as_user(1002)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), 0)           # lleno: sale una de 1001
        self.assertEqual(sorted(struct.unpack_from("<Q", k)[0] >> 32 for k in fs.vm.maps[30]), [1001, 1002, 1002])

    def test_a_user_namespace_counts_as_its_owner(self):
        fs = Fs(budget=100)

        def userns(level, owner, parent=0):
            ns = fs.vm.alloc(64)
            fs.vm.put(ns + OFF["ns_level"], 4, level)
            fs.vm.put(ns + OFF["ns_owner"], 4, owner)
            fs.vm.put(ns + OFF["ns_parent"], 8, parent)
            return ns
        top = userns(1, 1000)
        fs.vm.put(fs.cred + OFF["cred_user_ns"], 8, userns(2, 101000, top))   # un contenedor dentro de otro
        fs.as_user(165536)
        f = fs.dentry(fs.tree)
        self.assertEqual(self.mm(fs, f), 0)
        self.assertEqual(self.live(fs), ({1000}, 1))                   # lo vivo, a la cuenta de su dueño
        fs.unlink(fs.dentry(fs.tree))
        self.assertEqual(fs.spent(), 0)                                # lo contado por ventana, al uid de siempre
        self.assertEqual(struct.unpack_from("<QQ", fs.vm.value(5, struct.pack("<Q", (165536 << 32) | 1)))[1], 2)
        fs2 = Fs(budget=100)
        root_owned = fs2.vm.alloc(64)
        fs2.vm.put(root_owned + OFF["ns_level"], 4, 1)                 # userns-remap: el dueño es root
        fs2.vm.put(fs2.cred + OFF["cred_user_ns"], 8, root_owned)
        fs2.as_user(165536)
        self.mm(fs2, fs2.dentry(fs2.tree))
        self.assertEqual(self.live(fs2), ({165536}, 1))

    def test_what_was_learned_of_the_owner_is_what_its_namespaces_have(self):
        fs = Fs(budget=1)
        ns = fs.vm.alloc(64)
        fs.vm.put(ns + OFF["ns_level"], 4, 1)
        fs.vm.put(ns + OFF["ns_owner"], 4, 1000)
        fs.vm.put(fs.cred + OFF["cred_user_ns"], 8, ns)
        fs.vm.update(19, struct.pack("<Q", (1000 << 32) | 1), struct.pack("<Q", 3))
        fs.vm.update(19, struct.pack("<Q", (165536 << 32) | 1), struct.pack("<Q", 9))   # (el freno por ventana, aparte)
        fs.as_user(165536)
        self.assertEqual([self.mm(fs, fs.dentry(fs.tree)) for _ in range(4)], [0, 0, 0, -bpflsm.EPERM])

    def test_a_full_map_refuses_the_new_one(self):
        fs = Fs(budget=10)
        fs.vm.cap = {30: 2}
        self.assertEqual([self.mm(fs, fs.dentry(fs.tree)) for _ in range(3)], [0, 0, -bpflsm.EPERM])
        fs2 = Fs(budget=10)
        fs2.vm.cap = {31: 0}                                           # sin sitio para su cuenta: tampoco
        self.assertEqual(self.mm(fs2, fs2.dentry(fs2.tree)), -bpflsm.EPERM)

    def test_with_an_account_window_nothing_is_kept(self):
        fs = Fs(budget=1)
        fs.window(300)
        self.assertEqual([self.mm(fs, fs.dentry(fs.tree)) for _ in range(3)], [0, 0, 0])
        self.assertEqual(fs.vm.maps[30], {})

    def test_mprotect_to_write_is_a_live_mapping_too(self):
        fs = Fs(budget=2)
        fs.vm.now += 0
        a, b_, c = (fs.dentry(fs.tree) for _ in range(3))
        self.assertEqual((fs.mprotect(a, self.PROT), fs.mprotect(b_, self.PROT)), (0, 0))
        fs.vm.now += 61 * SEC
        self.assertEqual(fs.mprotect(c, self.PROT), -bpflsm.EPERM)

    def test_what_was_mapped_before_counts_until_the_gate_sees_it_gone(self):
        fs = Fs(budget=2)
        for ino in (900, 901):                                         # sembradas desde /proc (sin address_space)
            fs.vm.update(30, struct.pack("<QQII", (UID << 32) | 1, ino, 0, 0), struct.pack("<QQ", 0, 1))
        fs.vm.update(31, struct.pack("<Q", (UID << 32) | 1), struct.pack("<Q", 2))
        self.assertEqual(self.mm(fs, fs.dentry(fs.tree)), -bpflsm.EPERM)
        self.assertEqual(self.live(fs)[1], 2)

    def test_the_programs_carry_the_walk_only_where_it_goes(self):
        code = kshield.valuable_program(OFF, FDS, "mmap", 0)
        ld_funcs = [i for i in range(0, len(code), 8) if code[i] == 0x18 and code[i + 1] >> 4 == bpflsm.BPF_PSEUDO_FUNC]
        self.assertEqual(len(ld_funcs), 3)                             # al tope, con la reserva llena, con el mapa lleno
        for kind in ("mkwrite", "perm"):
            c = kshield.valuable_program(OFF, FDS, kind, 0)
            self.assertFalse([i for i in range(0, len(c), 8) if c[i] == 0x18 and c[i + 1] >> 4 == 4])
        plain = kshield.valuable_program({**OFF, "mmap_writable": None}, FDS, "mmap", 0)
        self.assertLess(len(plain), len(code))


class WhatMovesIntoATree(unittest.TestCase):
    """Un renombre que mete en un árbol algo que puede tener proyecciones vivas lo apunta en vstate[VT_MOVED]."""

    def moved(self, fs):
        return struct.unpack("<Q", fs.vm.value(4, struct.pack("<I", kshield.VT_MOVED)))[0]

    def name(self, fs, parent):
        d = fs.dentry(parent)
        fs.vm.put(d + OFF["d_inode"], 8, 0)
        return d

    def file(self, fs, parent, writable):
        d = fs.dentry(parent)
        inode = fs.vm.get(d + OFF["d_inode"], 8)
        fs.vm.put(fs.mapping(inode) + OFF["mmap_writable"], 4, writable & 0xFFFFFFFF)
        fs.vm.put(inode + OFF["i_mapping"], 8, fs.mapping(inode))
        return d

    def test_a_mapped_file_and_a_folder_from_outside_are_noted(self):
        fs = Fs()
        out = fs.dir(None)
        self.assertEqual(fs.rename(self.file(fs, out, 1), self.name(fs, fs.tree)), 0)
        self.assertEqual(self.moved(fs), 1)
        self.assertEqual(fs.rename(fs.dir(out), self.name(fs, fs.tree)), 0)
        self.assertEqual(self.moved(fs), 2)

    def test_what_nobody_maps_for_writing_is_not_noted(self):
        fs = Fs()
        out = fs.dir(None)
        for writable in (0, -1):                              # ninguna, o con mapping_deny_writable
            self.assertEqual(fs.rename(self.file(fs, out, writable), self.name(fs, fs.tree)), 0)
        self.assertEqual(self.moved(fs), 0)

    def test_a_layered_file_is_noted_whatever_its_own_count_says(self):
        fs = Fs()
        out = fs.dir(None)
        f = self.file(fs, out, 0)
        fs.vm.put(fs.sb + OFF["s_magic"], 8, kshield.OVERLAYFS_SUPER_MAGIC)
        self.assertEqual(fs.rename(f, self.name(fs, fs.tree)), 0)
        self.assertEqual(self.moved(fs), 1)

    def test_outside_a_tree_and_within_one_nothing_is_noted(self):
        fs = Fs()
        out, inner = fs.dir(None), fs.dir(fs.tree)
        fs.rename(self.file(fs, out, 1), self.name(fs, fs.dir(None)))
        fs.rename(self.file(fs, fs.tree, 1), self.name(fs, inner))
        fs.rename(fs.dir(fs.tree), self.name(fs, inner))
        fs.rename(self.file(fs, inner, 1), self.name(fs, out))
        self.assertEqual(self.moved(fs), 0)

    def test_without_the_offsets_the_program_is_the_one_of_always(self):
        for missing in ("i_mapping", "mmap_writable", "s_magic"):
            self.assertEqual(kshield._vt_moved_in({**OFF, missing: None}, FDS, 1, 3), [])


class LiveSeeding(unittest.TestCase):
    """Lo proyectado antes de que el freno lo viera: de /proc/*/maps, vivo hasta que deja de verse."""

    def brake(self):
        vb, maps = _brake_maps(self, fds=(3, 4, 15, 16, 30, 31, 32))
        vb.vlive, vb.vlivecnt, vb.vtlcap = 30, 31, 32
        return vb, maps

    def proc(self, d, entries):
        for pid, uid, lines in entries:
            os.makedirs(os.path.join(d, str(pid)), exist_ok=True)
            with open(os.path.join(d, str(pid), "status"), "w") as f:
                f.write(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            with open(os.path.join(d, str(pid), "maps"), "w") as f:
                f.write("\n".join(lines) + "\n")

    def brake2(self):
        vb, maps = _brake_maps(self, fds=(3, 4, 15, 16, *range(30, 38)))
        vb.vlive, vb.vlivecnt, vb.vtlcap, vb.vhostuid, vb.vctr, vb.vliveflag = 30, 31, 32, 33, 34, 35
        vb.vlbudget, vb.vllearn = 36, 37
        vb.trees, vb.actor_budgets, vb.budget, vb.budgets = {"/srv/d": 1, "/srv/d2": 2}, {("/srv/d", 0): 900}, 200, {}
        return vb, maps

    def seed(self, vb, d, hosts=(0, 1000), ctr=None, resolves=(), generation=lambda p, ino=None: 7, **kw):
        from unittest import mock
        with mock.patch.object(kshield, "_generation", side_effect=generation) as self.gen, \
                mock.patch.object(kshield, "_host_uids", return_value=set(hosts)), \
                mock.patch.object(kshield, "_uid_resolves", side_effect=lambda u: u in resolves) as self.nss, \
                mock.patch.object(kshield, "_container_cgroup", side_effect=self.box(ctr or {})):
            return vb.seed_live(proc=d, **{"full": True, **kw})

    @staticmethod
    def box(ctr):
        """El cgroup y la identidad estable del contenedor de cada pid: de un número, los dos."""
        def of(proc, pid):
            got = ctr.get(int(pid))
            return (got, kshield.VT_ID_CTR | got) if isinstance(got, int) else got
        return of

    def lines(self, n, first=700, name="f"):
        return [f"7f{i}-7f{i}f rw-s 00000000 fd:01 {first + i} /srv/d/{name}{i}" for i in range(n)]

    def tick(self, vb, d, **kw):
        """Una vuelta de arx-vlive: ¿pidió algo la pasada entera?"""
        return "idle" not in self.seed(vb, d, full=False, **kw)

    def quiet(self, d, entries, **kw):
        """Un freno con su primera pasada hecha y nada pendiente."""
        vb, maps = self.brake2()
        self.proc(d, entries)
        self.assertTrue(self.tick(vb, d, **kw))
        self.assertFalse(self.tick(vb, d, **kw))
        return vb, maps

    def inodes(self, maps):
        return sorted(struct.unpack("<QQII", k)[1] for k in maps[30])

    def test_a_file_is_one_whether_or_not_its_generation_is_known(self):
        """En tmpfs la pasada no sabe la generación; el núcleo, sí: la misma cuenta y el mismo fichero son una entrada."""
        import tempfile
        vb, maps = self.brake2()
        none = {"generation": lambda p, ino=None: None}
        native = struct.pack("<QQII", (1000 << 32) | 1, 700, 99, 0)
        ck = struct.pack("<Q", (1000 << 32) | 1)
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(3))])
            maps[30][native] = struct.pack("<QQ", 0xABC, 0)                    # ya la había apuntado el núcleo
            self.seed(vb, d, **none)
            self.assertEqual(self.inodes(maps), [700, 701, 702])
            self.assertIn(native, maps[30])
            self.assertEqual(struct.unpack("<Q", maps[31][ck])[0], 3)
            maps[30][struct.pack("<QQII", (1000 << 32) | 1, 701, 98, 0)] = struct.pack("<QQ", 0xABD, 0)   # otra vez, después
            maps[31][ck] = struct.pack("<Q", 4)
            vb._live_twins(vb._live_last)
        self.assertEqual(self.inodes(maps), [700, 701, 702])
        self.assertEqual({struct.unpack("<QQII", k)[2] for k in maps[30]}, {99, 98, 0})
        self.assertEqual(struct.unpack("<Q", maps[31][ck])[0], 3)

    def mounts(self, d, pid, ns, text, root="/"):
        """El espacio de montajes de un proceso de `d`: su identidad, su raíz y su mountinfo."""
        os.makedirs(os.path.join(d, str(pid), "ns"), exist_ok=True)
        os.makedirs(os.path.join(d, "namespaces"), exist_ok=True)
        with open(os.path.join(d, "namespaces", ns), "a"):
            pass
        os.link(os.path.join(d, "namespaces", ns), os.path.join(d, str(pid), "ns", "mnt"))
        with open(os.path.join(d, str(pid), "mountinfo"), "w") as f:
            f.write(text)
        os.symlink(root, os.path.join(d, str(pid), "root"))

    def test_a_file_belongs_to_a_tree_by_its_place_in_its_file_system(self):
        """El mismo nombre en otro sistema de ficheros no es del árbol; el árbol montado con otro nombre, sí."""
        import tempfile
        host = "1 0 253:1 / / rw - ext4 /dev/a rw\n"
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, ["7f00-7f10 rw-s 00000000 00:32 900 /srv/d/x",
                                      "7f10-7f20 rw-s 00000000 fd:01 901 /mnt/sub/y",
                                      "7f20-7f30 rw-s 00000000 fd:01 902 /other/z"]),
                          (11, 1000, ["7f00-7f10 rw-s 00000000 fd:01 903 /srv/d/w"]),
                          (12, 1000, ["7f00-7f10 rw-s 00000000 fd:01 904 /jail/v"])])   # maps, desde la raíz del espacio
            self.mounts(d, "self", "host", host)
            self.mounts(d, 10, "box", "9 0 0:50 / / rw - tmpfs t rw\n"
                                      "10 9 253:1 /srv/d /mnt rw - ext4 /dev/a rw\n"
                                      "11 9 253:1 /home /other rw - ext4 /dev/a rw\n")
            self.mounts(d, 11, "host", host)
            self.mounts(d, 12, "jail", "10 9 253:1 /srv/d2 / rw - ext4 /dev/a rw\n", root="/jail")   # y esto, desde la suya
            opened = []
            self.seed(vb, d, generation=lambda p, ino=None: opened.append((p, ino)) or 7)
        self.assertEqual(self.inodes(maps), [901, 903, 904])
        self.assertIn(("/srv/d/sub/y", 901), opened)                           # se abre por su sitio en el host
        self.assertEqual({struct.unpack("<QQII", k)[1]: struct.unpack("<QQII", k)[0] & 0xFFFFFFFF for k in maps[30]},
                         {901: 1, 903: 1, 904: 2})

    def test_a_pass_stops_when_the_brake_closes(self):
        """close() mientras la pasada trabaja: después no se toca ningún mapa (sus números ya pueden ser de otro)."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        vb.fds = []
        real = kshield._MapsReader.read

        def closing(self_, path, pid, limit):
            vb.close()
            return real(self_, path, pid, limit)
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(3)), (11, 0, self.lines(2, 900))])
            never = mock.Mock(side_effect=AssertionError("a map of a closed brake"))
            with mock.patch.object(kshield._MapsReader, "read", closing), mock.patch.object(bpflsm, "map_update", never), \
                    mock.patch.object(bpflsm, "map_delete", never), mock.patch.object(bpflsm, "map_items", never):
                vb.vstate = 4
                with mock.patch.object(vb, "_live_mark", return_value=0):
                    self.assertEqual(self.seed(vb, d), {"done": True, "seeded": 0, "over": [], "full": [], "strangers": []})
                    self.assertTrue(self.seed(vb, d)["done"])                  # y la siguiente tampoco
        self.assertEqual((maps[30], maps[31]), ({}, {}))
        never.assert_not_called()

    def test_what_a_container_learned_follows_the_container(self):
        """Lo aprendido va con la identidad del contenedor: con el hueco que tenga, y nunca a otro que lo reciba después.
        Llega al núcleo antes que su hueco."""
        import shutil
        import tempfile
        vb, maps = self.brake2()
        a, z = kshield.VT_ID_CTR | 5, kshield.VT_ID_CTR | 6
        vb.live_budgets = {("/srv/d", a): 300}
        order, put = [], bpflsm.map_update
        bpflsm.map_update = lambda fd, *r, **k: order.append(fd) or put(fd, *r, **k)
        slot = lambda n: struct.pack("<Q", ((kshield.VT_WHO_CTR | n) << 32) | 1)   # noqa: E731
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 70000, self.lines(2))])
            self.seed(vb, d, hosts=(0,), ctr={10: (111, a)})
            self.assertEqual(maps[36], {slot(1): struct.pack("<Q", 300)})
            self.assertLess(order.index(36), order.index(34))
            self.assertEqual(vb.live_sample()[1], {("/srv/d", a): 2})          # se aprende con la misma
            shutil.rmtree(os.path.join(d, "10"))
            self.proc(d, [(20, 70000, self.lines(2, 800, "g"))])               # otro: sus uid y su hueco, los mismos
            self.seed(vb, d, hosts=(0,), ctr={20: (222, z)})
            self.seed(vb, d, hosts=(0,), ctr={20: (222, z)})
            self.assertEqual(vb.live_sample()[1], {("/srv/d", z): 2})
            shutil.rmtree(os.path.join(d, "20"))
            self.seed(vb, d, hosts=(0,))
            self.assertEqual((maps[34], maps[36]), ({}, {}))
            self.proc(d, [(30, 70000, [])])
            self.seed(vb, d, hosts=(0,), ctr={30: (333, z)})
            self.assertEqual((maps[34], maps[36]), ({struct.pack("<Q", 333): struct.pack("<I", 1)}, {}))
            self.proc(d, [(40, 70000, [])])                                    # el de antes, con otro cgroup
            self.seed(vb, d, hosts=(0,), ctr={30: (333, z), 40: (444, a)})
        self.assertEqual(maps[36], {slot(2): struct.pack("<Q", 300)})
        box = {"runtime": "docker", "id": "ab" * 32, "cgroup": "/system.slice/docker-ab.scope"}
        self.assertEqual(kshield._container_identity(box), kshield._container_identity(dict(box)))
        self.assertNotEqual(kshield._container_identity(box), kshield._container_identity({**box, "id": "cd" * 32}))
        self.assertGreaterEqual(kshield._container_identity(box), kshield.VT_ID_CTR)

    def test_while_a_tree_learns_what_stays_mapped_it_is_told_and_not_refused(self):
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        vb.budgets, vb.live_learning = {"/srv/d": 2}, {"/srv/d"}
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield.time, "time", lambda: clock[0]):
            self.proc(d, [(10, 1000, self.lines(5))])
            first = self.seed(vb, d)["over"][0]
            self.assertEqual((first["n"], first["learning"], first["since"]), (5, True, 1000))
            self.assertEqual(maps[35], {})                                     # sin marca: nada se niega
            clock[0] = 90000.0
            again = self.seed(vb, d)["over"][0]
            key = lambda e: kshield.valuable_live_over_finding(e)["fp_key"]    # noqa: E731
            self.assertEqual(key(again), key(first))                           # mientras dure, un solo aviso
            self.assertEqual(kshield.valuable_live_over_finding(first)["sev"], "med")
            self.proc(d, [(10, 1000, self.lines(1))])
            self.assertEqual(self.seed(vb, d)["over"], [])
            self.proc(d, [(10, 1000, self.lines(5))])
            other = self.seed(vb, d)["over"][0]
            self.assertNotEqual(key(other), key(first))                        # otra vez: otro aviso
            vb.live_learning = set()                                           # ya aprendido: se niega y se dice
            fixed = self.seed(vb, d)["over"][0]
            self.assertNotEqual(key(fixed), key(other))
            self.assertEqual(kshield.valuable_live_over_finding(fixed)["sev"], "high")
            self.assertEqual(struct.unpack("<Q", maps[35][struct.pack("<Q", (1000 << 32) | 1)])[0], kshield.VT_LF_OVER)
            vb.live_budgets = {("/srv/d", 1000): 6}                            # con lo aprendido, cabe
            self.assertEqual(self.seed(vb, d)["over"], [])

    def test_the_trees_that_learn_what_stays_mapped_are_written_for_the_kernel(self):
        vb, maps = self.brake2()
        trees = dict(vb.trees)
        for learning, want in ((["/srv/d2", "/srv/other"], {2}), (["/srv/d", "/srv/d2"], {1, 2}), ([], set())):
            vb._set_budgets(trees, 200, 60, None, None, None, learning, False)
            self.assertEqual({struct.unpack("<I", k)[0] for k, v in maps[37].items() if struct.unpack("<Q", v)[0]}, want)
            self.assertEqual(vb.live_learning, {t for t, i in trees.items() if i in want})

    def test_the_pass_counts_as_the_loaded_programs_do(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(kshield, "_userns_owner", return_value=1000):
            for by_owner, who in ((True, 1000), (False, 100005)):
                vb, maps = self.brake2()
                vb.live_owner = by_owner
                self.proc(d, [(10, 100005, self.lines(1))])
                self.seed(vb, d, hosts=(0, 1000, 100005))
                self.assertEqual({struct.unpack_from("<Q", k)[0] >> 32 for k in maps[30]}, {who})

    def test_a_maps_cut_short_counts_as_not_answered(self):
        import tempfile
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(6))])
            self.seed(vb, d)
            self.assertEqual(len(maps[30]), 6)
            rep = self.seed(vb, d, limit=130)
            self.assertEqual(rep["unanswered"]["pids"], [10])
            self.assertEqual(len(maps[30]), 6)                                 # lo que no se leyó no se da por suelto
            self.proc(d, [(10, 1000, self.lines(2))])
            self.assertNotIn("unanswered", self.seed(vb, d, limit=130))
        self.assertEqual(len(maps[30]), 2)

    def test_an_entry_goes_when_its_account_no_longer_has_the_file(self):
        """Dos cuentas con el mismo fichero: la que lo suelta deja de contarlo, aunque la otra siga con él."""
        import tempfile
        vb, maps = self.brake2()
        keys = [struct.pack("<QQII", (uid << 32) | 1, 700, 7, 0) for uid in (0, 1000)]
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(1)), (11, 0, self.lines(1))])
            for k in keys:
                maps[30][k] = struct.pack("<QQ", 0xABC, 0)
            self.seed(vb, d)
            self.proc(d, [(10, 1000, [])])
            self.seed(vb, d)
            self.assertEqual(set(maps[30]), set(keys))
            self.seed(vb, d)
            self.assertEqual(set(maps[30]), {keys[0]})

    def test_with_nothing_new_the_maps_of_the_processes_are_not_read(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10 + i, 1000, []) for i in range(20)])
            with mock.patch.object(kshield._MapsReader, "read", side_effect=AssertionError):
                self.assertFalse(self.tick(vb, d))
                self.proc(d, [(90, 1000, self.lines(1))])            # uno nuevo: lo que proyecte lo cuenta el núcleo
                self.assertFalse(self.tick(vb, d))

    def test_what_asks_for_a_whole_pass(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, [])])
            maps[4][struct.pack("<I", kshield.VT_MOVED)] = struct.pack("<Q", 1)      # algo entró en un árbol
            self.assertEqual([self.tick(vb, d) for _ in range(3)], [True, True, False])   # y otra: ya acabó de moverse
            vb.budgets = {"/srv/d": 7}                                               # otro presupuesto
            self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            with mock.patch.object(kshield, "_mtime_ns", return_value=5):            # otro passwd
                self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            self.assertTrue(self.tick(vb, d))
            later = time.monotonic() + kshield.LIVE_FULL_S + 1
            with mock.patch.object(kshield.time, "monotonic", return_value=later):   # y cada LIVE_FULL_S
                self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])

    def test_a_seeded_mapping_that_goes_away_asks_for_a_pass(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, self.lines(2)), (11, 1000, self.lines(1, 800, "g"))])
            self.assertEqual(len(maps[30]), 3)
            self.proc(d, [(10, 1000, self.lines(1))])                                # soltó uno
            self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            self.assertEqual(len(maps[30]), 2)
            shutil.rmtree(os.path.join(d, "11"))                                     # terminó
            self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            self.assertEqual(len(maps[30]), 1)

    def test_a_marked_account_is_freed_when_it_lets_go(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.brake2()
            vb.budgets = {"/srv/d": 2}
            self.proc(d, [(10, 1000, self.lines(5))])
            self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            self.assertEqual(len(maps[35]), 1)
            self.proc(d, [(10, 1000, self.lines(1))])
            self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False])
            self.assertEqual(maps[35], {})

    def test_a_reserve_that_fills_and_an_unknown_account_ask_for_a_pass_once(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, [])])
            vb.pool_caps = {"/srv/d": 40}
            pool, stranger = (struct.pack("<Q", (w << 32) | 1) for w in (kshield.VT_POOL, 2001))
            for key, n in ((pool, 40), (stranger, kshield.VT_LIVE_G + 1)):
                maps[31][key] = struct.pack("<Q", n)
                self.assertEqual([self.tick(vb, d) for _ in range(2)], [True, False], n)
                self.assertEqual(struct.unpack("<Q", maps[31][key])[0], 0)           # la pasada, la cuenta exacta
                maps[31][key] = struct.pack("<Q", n)                                 # y otra vez
                self.assertTrue(self.tick(vb, d))

    def test_new_processes_bring_their_container_and_their_account_without_a_pass(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, [])])
            self.proc(d, [(20, 2001, []), (21, 3001, [])])
            self.assertFalse(self.tick(vb, d))                                       # recién creado: aún sin su cgroup
            self.assertFalse(self.tick(vb, d, ctr={20: 555}, resolves=(3001,)))
            self.assertIn(struct.pack("<Q", 555), maps[34])
            self.proc(d, [(22, 3002, [])])
            self.assertFalse(self.tick(vb, d, ctr={20: 555}, resolves=(3002,)))
            self.assertIn(struct.pack("<I", 3002), maps[33])

    def test_an_account_that_nss_gives_later_becomes_of_the_host(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, [])])
            maps[31][struct.pack("<Q", (3001 << 32) | 1)] = struct.pack("<Q", 3)
            self.assertFalse(self.tick(vb, d, resolves=(3001,)))
            self.assertIn(struct.pack("<I", 3001), maps[33])

    def test_without_the_programs_the_pass_goes_by_the_clock(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            vb, maps = self.quiet(d, [(10, 1000, [])])
            vb.live_moves = False                       # el renombre no avisa: cada LIVE_SEED_S
            self.assertTrue(self.tick(vb, d))
            vb.live_kernel = False                      # y sin lo vivo en el núcleo la pasada solo sirve para el aviso
            self.assertFalse(self.tick(vb, d))

    def test_past_its_budget_a_file_is_counted_without_opening_it(self):
        """Revisión de ab40f6a (3): lo que pasa del presupuesto de una cuenta se cuenta sin abrir el fichero (sin
        FS_IOC_GETVERSION) ni guardar su clave; el aviso dice cuántos de verdad."""
        import tempfile
        vb, maps = self.brake2()
        vb.budgets = {"/srv/d": 2}
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(500)), (11, 1000, self.lines(500))])   # dos procesos, los mismos
            rep = self.seed(vb, d)
        self.assertEqual(self.gen.call_count, 2)
        self.assertEqual(len(maps[30]), 2)
        self.assertEqual([(o["n"], o["budget"]) for o in rep["over"]], [(500, 2)])

    def test_what_is_remembered_of_a_pass_has_a_ceiling(self):
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        vb.budgets = {"/srv/d": 2}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "VT_LIVE_MAX", 10):
            self.proc(d, [(10, 1000, self.lines(500)), (11, 2000, self.lines(2, 5000, "g"))])
            rep = self.seed(vb, d, hosts=(0, 1000, 2000))
        self.assertEqual({o["uid"]: o["n"] for o in rep["over"]}, {1000: 10})  # pasado el techo, ya no se recuerda
        self.assertEqual(len(maps[30]), 4)                                     # lo de su presupuesto, de todas, sí

    def test_the_pass_goes_by_rounds_and_goes_on_where_it_stopped(self):
        """Revisión de ab40f6a (3): por vueltas con su tope (procesos o tiempo), cada una donde quedó la anterior; los
        mapas, solo al acabar la pasada."""
        import tempfile
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10 + i, 1000, self.lines(1, 900 + i, f"r{i}")) for i in range(5)])
            reps = [self.seed(vb, d, max_pids=2) for _ in range(2)]
            self.assertEqual(maps[30], {})
            reps.append(self.seed(vb, d, max_pids=2))
            self.assertEqual([r["done"] for r in reps], [False, False, True])
            self.assertEqual((reps[-1]["seeded"], len(maps[30])), (5, 5))
            self.assertEqual(struct.unpack("<Q", maps[31][struct.pack("<Q", (1000 << 32) | 1)])[0], 5)   # contadas
            vb2, maps2 = self.brake2()
            reps = [self.seed(vb2, d, budget_s=0) for _ in range(5)]          # sin tiempo: uno por vuelta
        self.assertEqual([r["done"] for r in reps], [False] * 4 + [True])
        self.assertEqual(len(maps2[30]), 5)

    def test_a_change_of_trees_or_budgets_midway_starts_the_pass_again(self):
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(2, 900, "a")), (11, 1000, self.lines(2, 950, "b"))])
            self.assertFalse(self.seed(vb, d, max_pids=1)["done"])
            vb.budgets = {"/srv/d": 3}
            self.assertFalse(self.seed(vb, d, max_pids=1)["done"])            # otra vez desde el primero
            rep = self.seed(vb, d, max_pids=1)
            self.assertEqual((rep["done"], rep["over"][0]["n"]), (True, 4))
            real = kshield.ValuableBrake._live_pid

            def changes(self_, *a):                                           # cambia mientras mira el último
                real(self_, *a)
                self_.budgets = {"/srv/d": 9}
            maps[30].clear()
            with mock.patch.object(kshield.ValuableBrake, "_live_pid", changes):
                self.assertFalse(self.seed(vb, d)["done"])
        self.assertEqual(maps[30], {})                                         # lo de esa pasada no se escribe

    def test_container_slots_stay_while_something_of_theirs_lives(self):
        """Revisión de ab40f6a (2): el hueco de un contenedor no depende del orden de /proc; se suelta cuando ni él ni
        nada vivo suyo quedan, y entonces sus vivas no las hereda otro."""
        import shutil
        import tempfile
        q = struct.Struct("<Q").pack
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(20, 70000, self.lines(1, 1, "a"))])
            self.seed(vb, d, hosts=(0,), ctr={20: 222})
            self.assertEqual(maps[34], {q(222): struct.pack("<I", 1)})
            self.proc(d, [(10, 80000, self.lines(1, 2, "b"))])                 # otro, con un pid más bajo
            self.seed(vb, d, hosts=(0,), ctr={20: 222, 10: 111})
            self.assertEqual(maps[34], {q(222): struct.pack("<I", 1), q(111): struct.pack("<I", 2)})
            shutil.rmtree(os.path.join(d, "20"))                               # el 222 se va...
            kept = struct.pack("<QQII", ((kshield.VT_WHO_CTR | 1) << 32) | 1, 50, 7, 0)
            maps[30][kept] = struct.pack("<QQ", 0xABC, 1)                      # ...pero queda viva una suya
            self.proc(d, [(30, 90000, self.lines(1, 3, "c"))])
            self.seed(vb, d, hosts=(0,), ctr={10: 111, 30: 333})
            self.assertEqual(maps[34][q(333)], struct.pack("<I", 3))           # el 1 sigue siendo suyo
            self.assertIn(q(222), maps[34])
            del maps[30][kept]                                                 # ya no queda nada suyo
            self.seed(vb, d, hosts=(0,), ctr={10: 111, 30: 333})
        self.assertNotIn(q(222), maps[34])
        self.assertEqual(maps[31].get(struct.pack("<Q", ((kshield.VT_WHO_CTR | 1) << 32) | 1), bytes(8)), bytes(8))
        self.assertEqual(vb._live_slot(444), 1)                                # y su hueco, libre

    def test_a_container_that_maps_nothing_yet_has_its_slot(self):
        import tempfile
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 70000, [])])
            self.seed(vb, d, hosts=(0,), ctr={10: 555})
        self.assertEqual(maps[34], {struct.pack("<Q", 555): struct.pack("<I", 1)})

    def test_an_account_nss_resolves_is_of_the_host(self):
        """Revisión de ab40f6a (4): con sssd o LDAP sin enumerar, getpwall no da las cuentas del dominio; getpwuid sí, y
        cuentan como del host (su mínimo, sin aviso de extraño). Lo que dice NSS se recuerda LIVE_PW_TTL_S."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 5000, self.lines(kshield.VT_LIVE_G + 1, 3000, "s")),
                          (11, 5000, self.lines(1, 9000, "t")), (12, 6000, self.lines(1, 9100, "u"))])
            rep = self.seed(vb, d, hosts=(0,), resolves=(5000,))
            self.assertIn(struct.pack("<I", 5000), maps[33])
            self.assertNotIn(struct.pack("<I", 6000), maps[33])
            self.assertEqual(rep["strangers"], [])
            self.assertEqual(sorted(c.args[0] for c in self.nss.call_args_list), [5000, 6000])   # una vez por uid
            self.seed(vb, d, hosts=(0,), resolves=(5000,))
            self.assertEqual(self.nss.call_count, 0)                           # recordado
            later = time.monotonic() + kshield.LIVE_PW_TTL_S + 1
            with mock.patch.object(kshield.time, "monotonic", return_value=later):
                self.seed(vb, d, hosts=(0,), resolves=())
            self.assertEqual(self.nss.call_count, 2)
        self.assertNotIn(struct.pack("<I", 5000), maps[33])

    def test_the_uids_of_a_known_container_that_nss_resolves_are_still_one_account(self):
        """Revisión de ab40f6a (137225e2, 1): nss-mymachines (nspawn con machined) da nombre a cada uid de un contenedor
        y getpwuid los resuelve. Un contenedor conocido sigue siendo UNA cuenta (un solo mínimo) y sus uid no van a
        vhostuid; fuera de un contenedor, getpwuid sí cuenta."""
        import tempfile
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10 + i, 100000 + i, self.lines(1, 50 + i, f"u{i}")) for i in range(5)]
                      + [(20, 5000, self.lines(1, 90, "v"))])
            self.seed(vb, d, hosts=(0,), ctr={10 + i: 7777 for i in range(5)},
                      resolves={100000 + i for i in range(5)} | {5000})
        accounts = {struct.unpack_from("<Q", k)[0] >> 32 for k in maps[30]}
        self.assertEqual(accounts, {kshield.VT_WHO_CTR | 1, 5000})
        self.assertEqual(sorted(c.args[0] for c in self.nss.call_args_list), [5000])   # a los del contenedor, no
        self.assertFalse({struct.pack("<I", 100000 + i) for i in range(5)} & set(maps[33]))

    def test_a_process_that_does_not_let_its_maps_be_read_is_skipped_and_said(self):
        """Revisión de ab40f6a (137225e2, 2): leer /proc/PID/maps toma el mmap_lock del proceso, y su dueño puede
        retenerlo (un FUSE que no contesta). La pasada no espera más de LIVE_READ_S: lo salta, lo cuenta y sigue; hasta
        que el lector vuelva, ese proceso se salta sin esperar; con LIVE_READERS_STUCK atrapados, lo demás también."""
        import builtins
        import tempfile
        import threading
        from unittest import mock
        vb, maps = self.brake2()
        hold = threading.Event()
        self.addCleanup(hold.set)
        real = builtins.open

        def slow(path, *a, **kw):
            if str(path).endswith(("/11/maps", "/12/maps")):
                hold.wait(10)
            return real(path, *a, **kw)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "LIVE_READ_S", 0.05), \
                mock.patch.object(kshield, "LIVE_READERS_STUCK", 3), mock.patch.object(builtins, "open", slow):
            self.proc(d, [(10, 1000, self.lines(1, 1, "a")), (11, 1000, self.lines(1, 2, "b")),
                          (12, 1000, self.lines(1, 3, "c")), (13, 1000, self.lines(1, 4, "d"))])
            rep = self.seed(vb, d)
            self.assertEqual((rep["unanswered"]["n"], rep["unanswered"]["pids"]), (2, [11, 12]))
            since = rep["unanswered"]["since"]
            self.assertEqual({struct.unpack("<QQII", k)[1] for k in maps[30]}, {1, 4})
            started = threading.active_count()
            rep = self.seed(vb, d)
            self.assertEqual(rep["unanswered"], {"n": 2, "pids": [11, 12], "since": since})   # se saltan sin esperar
            self.assertLessEqual(threading.active_count(), started)            # sin hilos nuevos atrapados
            with mock.patch.object(kshield, "LIVE_READERS_STUCK", 2):
                self.assertEqual(self.seed(vb, d)["unanswered"]["pids"], [10, 11, 12, 13])   # en el tope: todo
            hold.set()
            for _ in range(100):
                if not any(t.is_alive() for t in vb._maps_reader.stuck.values()):
                    break
                time.sleep(0.02)
            rep = self.seed(vb, d)
        self.assertNotIn("unanswered", rep)
        self.assertEqual({struct.unpack("<QQII", k)[1] for k in maps[30]}, {1, 2, 3, 4})
        f = kshield.valuable_live_unanswered_finding({"n": 2, "pids": [11, 12]})
        self.assertEqual((f["sev"], f["kind"]), ("med", "valuable_live_unanswered"))
        self.assertIn("11, 12", f["detail"])

    def test_what_could_not_be_read_this_pass_keeps_what_was_counted(self):
        """Revisión de ab40f6a (ee12f9ba, 1): un proceso que no deja leer su maps no se puede dar por desaparecido. Con
        procesos sin leer, la pasada solo añade: lo sembrado se queda, las marcas se juntan con las de antes y ningún
        hueco de contenedor ni uid del host se suelta. Con todo leído otra vez, sí."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        vb.budgets = {"/srv/d": 2}
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(5)), (11, 70000, self.lines(1, 60, "c")),
                          (12, 2000, self.lines(1, 61, "h"))])
            self.seed(vb, d, hosts=(0, 1000, 2000), ctr={11: 555})
            seeded = {k for k, v in maps[30].items() if struct.unpack_from("<Q", v)[0] == 0}
            flag = struct.pack("<Q", (1000 << 32) | 1)
            self.assertEqual(struct.unpack("<Q", maps[35][flag])[0], kshield.VT_LF_OVER)
            real = kshield._MapsReader.read
            vb.__dict__.pop("_pw_all", None)                            # (y 2000 ya no sale en getpwall)
            with mock.patch.object(kshield._MapsReader, "read", lambda self_, path, pid, limit: False if pid in (
                    "10", "11", "12") else real(self_, path, pid, limit)):
                rep = self.seed(vb, d, hosts=(0,), ctr={})
            self.assertEqual(rep["unanswered"]["n"], 3)
            self.assertTrue(seeded and seeded <= set(maps[30]))
            self.assertIn(flag, maps[35])
            self.assertEqual(maps[34], {struct.pack("<Q", 555): struct.pack("<I", 1)})
            self.assertIn(struct.pack("<I", 2000), maps[33])
            import shutil
            for pid in ("10", "11", "12"):
                shutil.rmtree(os.path.join(d, pid))
            vb.__dict__.pop("_pw_all", None)
            self.seed(vb, d, hosts=(0,), ctr={})                       # todo leído: lo que ya no está, fuera
        self.assertFalse(seeded & set(maps[30]))
        self.assertNotIn(flag, maps[35])
        self.assertEqual(maps[34], {})
        self.assertNotIn(struct.pack("<I", 2000), maps[33])

    def test_the_container_of_a_process_that_does_not_answer_keeps_its_slot(self):
        """Su cgroup se lee antes que su maps (y no toma el mmap_lock): aunque no deje leer lo que proyecta, su contenedor
        se ve, y su hueco no se suelta ni pasa a otro."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(11, 70000, [])])
            self.seed(vb, d, hosts=(0,), ctr={11: 555})
            with mock.patch.object(kshield._MapsReader, "read", lambda self_, path, pid, limit: False):
                rep = self.seed(vb, d, hosts=(0,), ctr={11: 555})
        self.assertEqual(rep["unanswered"]["pids"], [11])
        self.assertEqual(maps[34], {struct.pack("<Q", 555): struct.pack("<I", 1)})

    def test_who_does_not_answer_counts_by_what_it_was_last_seen_with(self):
        """El coordinador, sobre la revisión de ab40f6a (ee12f9ba, 1): quien no contesta no sale gratis. Su proceso
        cuenta por lo que se le vio la última vez (el mismo: su arranque, campo 22 de stat); otro proceso con su pid, no.
        Lo de los procesos que ya no están se olvida."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        vb.budgets = {"/srv/d": 2}

        def stat(d, pid, start):
            with open(os.path.join(d, str(pid), "stat"), "w") as f:
                f.write(f"{pid} (py thon) S " + " ".join(["0"] * 18) + f" {start} 0 0\n")
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, self.lines(5))])
            stat(d, 10, 777)
            self.assertEqual(kshield._started(d, 10), 777)
            self.assertIsNone(kshield._started(d, 99))
            self.assertEqual(self.seed(vb, d)["over"][0]["n"], 5)
            with mock.patch.object(kshield._MapsReader, "read", lambda self_, path, pid, limit: False):
                rep = self.seed(vb, d)
                self.assertEqual((rep["over"][0]["n"], rep["unanswered"]["pids"]), (5, [10]))   # lo de la última vez
                stat(d, 10, 778)                                                 # otro proceso con el mismo pid
                rep = self.seed(vb, d)
                self.assertEqual(rep["over"], [])
            self.assertIn(struct.pack("<Q", (1000 << 32) | 1), maps[35])         # (su OVER, de antes, se queda)
            import shutil
            shutil.rmtree(os.path.join(d, "10"))
            self.seed(vb, d)
        self.assertEqual(vb._live_seen, {})

    def test_a_reader_that_is_left_ends_when_the_kernel_lets_it(self):
        import queue
        import threading
        q = queue.SimpleQueue()
        box = {"done": threading.Event()}
        q.put(("/nonexistent/maps", 10, box))
        q.put(None)
        t = threading.Thread(target=kshield._MapsReader._serve, args=(q,))
        t.start()
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertIsNone(box["text"])
        from unittest import mock
        from arx.modules import vitals
        q2, box2 = queue.SimpleQueue(), {"done": threading.Event()}
        q2.put(("/x/maps", 10, box2))
        q2.put(None)
        with mock.patch("builtins.open", side_effect=ValueError("x")), mock.patch.object(vitals, "swallowed") as sw:
            kshield._MapsReader._serve(q2)                                     # lo que no es OSError: no se cae
        self.assertIsNone(box2["text"])
        self.assertEqual(sw.call_args[0][0], "kshield._MapsReader._serve")

    def test_a_new_account_is_not_a_stranger_for_long(self):
        """Revisión de ab40f6a (137225e2, 3): que un uid no es de nadie se recuerda LIVE_PW_NEG_TTL_S (no 10 min), y
        si /etc/passwd cambia, lo de NSS se olvida."""
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d, tempfile.NamedTemporaryFile() as pw, \
                mock.patch.object(kshield, "PASSWD", pw.name):
            self.proc(d, [(10, 5000, self.lines(1))])
            self.seed(vb, d, hosts=(0,))
            self.assertNotIn(struct.pack("<I", 5000), maps[33])
            self.seed(vb, d, hosts=(0,), resolves=(5000,))
            self.assertEqual(self.nss.call_count, 0)                               # aún recordado
            with mock.patch.object(kshield.time, "monotonic",
                                   return_value=time.monotonic() + kshield.LIVE_PW_NEG_TTL_S + 1):
                self.seed(vb, d, hosts=(0,), resolves=(5000,))
            self.assertIn(struct.pack("<I", 5000), maps[33])                       # a los 60 s, no a los 10 min
            self.proc(d, [(11, 6000, self.lines(1, 800, "w"))])
            self.seed(vb, d, hosts=(0,))                                           # 6000 aún no existe
            os.utime(pw.name, ns=(1, 1))                                           # useradd
            self.seed(vb, d, hosts=(0,), resolves=(5000, 6000))
        self.assertIn(struct.pack("<I", 6000), maps[33])

    def test_what_nss_said_is_remembered_within_a_ceiling(self):
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d, mock.patch.object(kshield, "VT_HOSTUID_MAX", 3):
            self.proc(d, [(10 + i, 5000 + i, self.lines(1, 100 + i, f"n{i}")) for i in range(7)])
            self.seed(vb, d, hosts=(0,))
        self.assertLessEqual(len(vb._pw_uid), 3)

    def test_the_accounts_of_getpwall_are_remembered_too(self):
        import tempfile
        from unittest import mock
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(kshield, "_host_uids", return_value={0, 1000}) as pwall:
            self.proc(d, [(10, 1000, self.lines(1))])
            for _ in range(3):
                vb.seed_live(proc=d, full=True)
            self.assertEqual(pwall.call_count, 1)
            with mock.patch.object(kshield.time, "monotonic", return_value=time.monotonic() + kshield.LIVE_PW_TTL_S + 1):
                vb.seed_live(proc=d, full=True)
            self.assertEqual(pwall.call_count, 2)

    def test_shared_writable_maps_of_tree_files_are_seeded_and_dropped_when_gone(self):
        import shutil
        import tempfile
        vb, maps = self.brake2()
        gone = {"generation": lambda p, ino=None: False if p.endswith(" (deleted)") else 7}   # (borrado: no se abre)
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, ["7f00-7f10 rw-s 00000000 fd:01 555 /srv/d/a/idx",
                                      "7f10-7f20 r--s 00000000 fd:01 556 /srv/d/a/ro",        # sin escritura
                                      "7f20-7f30 rw-p 00000000 fd:01 557 /srv/d/a/priv",      # privada
                                      "7f30-7f40 rw-s 00000000 fd:01 558 /srv/other/x",       # fuera
                                      "7f40-7f50 rw-s 00000000 fd:01 559 /srv/d2/y (deleted)"]),
                          (11, 0, ["7f00-7f10 rw-s 00000000 fd:01 600 /srv/d2/z",
                                   "7f00-7f10 rw-s 00000000 fd:01 601 /srv/d/learned"])])
            maps[30][struct.pack("<QQII", (5 << 32) | 1, 999, 3, 0)] = struct.pack("<QQ", 0xABC, 1)   # del núcleo
            self.assertEqual(self.seed(vb, d, **gone)["seeded"], 3)
            keys = {struct.unpack("<QQII", k)[:3]: struct.unpack("<QQ", v) for k, v in maps[30].items()}
            self.assertEqual(keys[((1000 << 32) | 1, 555, 7)], (0, 0))             # sembrada, dentro de su mínimo
            self.assertEqual(keys[((0 << 32) | 1, 601, 7)], (0, 0))                # aprendida: aparte
            self.assertIn(((0 << 32) | 2, 600, 7), keys)
            self.assertEqual(struct.unpack("<I", maps[33][struct.pack("<I", 1000)])[0], 1)   # del host
            self.assertEqual(vb.live_sample()[1], {("/srv/d", 1000): 1, ("/srv/d", 0): 1, ("/srv/d2", 0): 1})
            self.assertIn(999, {struct.unpack("<QQII", k)[1] for k in maps[30]})   # aún: puede ser de ahora mismo
            shutil.rmtree(os.path.join(d, "10"))                               # el proceso acabó
            self.seed(vb, d, **gone)
            self.assertEqual({struct.unpack("<QQII", k)[1] for k in maps[30]}, {600, 601})   # 999: dos pasadas sin él
            self.assertEqual(struct.unpack("<Q", maps[31][struct.pack("<Q", (1000 << 32) | 1)])[0], 0)
            self.seed(vb, d, **gone)
        self.assertNotIn(struct.pack("<Q", (1000 << 32) | 1), maps[31])        # una cuenta sin nada no ocupa sitio

    def test_what_was_mapped_past_the_budget_does_not_go_in_and_marks_it(self):
        import tempfile
        vb, maps = self.brake2()
        vb.budgets = {"/srv/d": 2}
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 1000, [f"7f{i}-7f{i}f rw-s 00000000 fd:01 {700 + i} /srv/d/f{i}" for i in range(5)])])
            rep = self.seed(vb, d)
        self.assertEqual(len(maps[30]), 2)                                     # hasta su presupuesto
        since = rep["over"][0].pop("since")
        self.assertEqual(rep["over"], [{"tree": "/srv/d", "account": 1000, "who": 1000, "uid": 1000, "n": 5, "budget": 2,
                                        "learning": False}])
        self.assertAlmostEqual(since, time.time(), delta=60)
        self.assertEqual(struct.unpack("<Q", maps[35][struct.pack("<Q", (1000 << 32) | 1)])[0], kshield.VT_LF_OVER)
        f = kshield.valuable_live_over_finding({**rep["over"][0], "user": "ana"})
        self.assertEqual((f["sev"], f["kind"]), ("high", "valuable_live_over"))
        self.assertIn("sudo arx config tree-budget /srv/d", f["why"])

    def test_a_full_reserve_marks_the_one_holding_most_and_lists_them(self):
        import tempfile
        vb, maps = self.brake2()
        vb.pool_caps = {"/srv/d": 4}
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 2001, [f"7f{i}-7f{i}f rw-s 00000000 fd:01 {800 + i} /srv/d/a{i}" for i in range(3)]),
                          (11, 2002, [f"7f{i}-7f{i}f rw-s 00000000 fd:01 {900 + i} /srv/d/b{i}" for i in range(2)])])
            rep = self.seed(vb, d, hosts=(0,))                                 # 2001 y 2002 no son del host
        (full,) = rep["full"]
        self.assertEqual([a["uid"] for a in full["accounts"]], [2001, 2002])   # ordenadas por lo que llevan
        self.assertEqual(struct.unpack("<Q", maps[35][struct.pack("<Q", (2001 << 32) | 1)])[0], kshield.VT_LF_TOP)
        self.assertNotIn(struct.pack("<Q", (2002 << 32) | 1), maps[35])
        f = kshield.valuable_reserve_full_finding(full)
        self.assertEqual(f["sev"], "high")
        self.assertIn("2001", f["detail"])

    def test_a_container_is_one_account_and_a_stranger_is_said(self):
        import tempfile
        vb, maps = self.brake2()
        with tempfile.TemporaryDirectory() as d:
            self.proc(d, [(10, 999, ["7f0-7f1 rw-s 00000000 fd:01 1 /srv/d/p"]),
                          (11, 70000, ["7f0-7f1 rw-s 00000000 fd:01 2 /srv/d/q"]),
                          (12, 4242, [f"7f{i}-7f{i}f rw-s 00000000 fd:01 {3000 + i} /srv/d/s{i}"
                                      for i in range(kshield.VT_LIVE_G + 1)])])
            rep = self.seed(vb, d, hosts=(0,), ctr={10: 7777, 11: 7777})
        ctr = (kshield.VT_WHO_CTR | 1) << 32 | 1
        self.assertEqual(sum(1 for k in maps[30] if struct.unpack_from("<Q", k)[0] == ctr), 2)
        self.assertEqual(maps[34], {struct.pack("<Q", 7777): struct.pack("<I", 1)})
        self.assertEqual([x["uid"] for x in rep["strangers"]], [4242])
        f = kshield.valuable_live_stranger_finding({**rep["strangers"][0]})
        self.assertEqual(f["sev"], "med")

    def test_a_user_namespace_is_counted_as_its_owner_from_proc(self):
        from unittest import mock
        import fcntl
        with mock.patch.object(kshield, "_ns_ino", side_effect=lambda proc, pid: 1 if pid == 1 else 2), \
                mock.patch.object(os, "open", return_value=99), mock.patch.object(os, "close"), \
                mock.patch.object(os, "fstat", return_value=os.stat_result((0, 1, 0, 0, 0, 0, 0, 0, 0, 0))), \
                mock.patch.object(fcntl, "ioctl", side_effect=lambda fd, req, *a: 98 if req == kshield.NS_GET_PARENT
                                  else struct.pack("<I", 1000)):
            self.assertEqual(kshield._userns_owner("/proc", 10, 101000, 1), 1000)
        with mock.patch.object(kshield, "_ns_ino", return_value=1):
            self.assertEqual(kshield._userns_owner("/proc", 10, 1000, 1), 1000)     # el inicial: el suyo

    def test_the_reserve_of_each_tree_goes_to_the_kernel(self):
        import tempfile
        vb, maps = self.brake()
        with tempfile.TemporaryDirectory() as a:
            vb.set([a], 10, 60, pool_caps={a: 40})
        self.assertEqual(struct.unpack("<Q", maps[32][struct.pack("<I", 1)])[0], 40)
        self.assertEqual(struct.unpack("<Q", maps[32][struct.pack("<I", 2)])[0], 0)

    def test_the_generation_of_a_file(self):
        import tempfile
        from unittest import mock
        with tempfile.NamedTemporaryFile() as f:
            with mock.patch("fcntl.ioctl", return_value=struct.pack("<q", 0x1_0000_0042)):
                self.assertEqual(kshield._generation(f.name), 0x42)
            with mock.patch("fcntl.ioctl", side_effect=OSError(25, "no")):
                self.assertIsNone(kshield._generation(f.name))
                self.assertIsNone(kshield._generation(f.name, os.stat(f.name).st_ino))
                self.assertIs(kshield._generation(f.name, os.stat(f.name).st_ino + 1), False)   # ya es otro
        self.assertIs(kshield._generation("/nonexistent/x"), False)

    def test_the_walk_and_who_calls_it_fit_in_one_stack(self):
        """El verificador admite 512 bytes entre quien llama y su función (cada marco, en múltiplos de 32)."""
        def depth(code, lo, hi):
            """Lo más hondo que usa ese tramo de su pila: accesos directos y lo que se le da a los ayudantes."""
            low, reg = 0, {}
            for i in range(lo, hi):
                op, regs, off, imm = struct.unpack("<BBhi", code[8 * i:8 * i + 8])
                dst, src = regs & 15, regs >> 4
                if (op & 7) in (2, 3) and dst == 10 or (op & 7) == 1 and src == 10:
                    low = min(low, off)
                if op == 0xBF:
                    reg[dst] = 0 if src == 10 else None
                elif op == 0x07 and reg.get(dst) is not None:
                    reg[dst] += imm
                    low = min(low, reg[dst])
            return -low
        for kind in ("mmap", "mprotect"):
            code = kshield.valuable_program(OFF, FDS, kind, 0)
            n = len(code) // 8
            at = [i + 1 + struct.unpack("<i", code[8 * i + 4:8 * i + 8])[0] for i in range(n)
                  if code[8 * i] == 0x18 and code[8 * i + 1] >> 4 == 4]
            self.assertTrue(at, kind)
            frames = depth(code, 0, min(at)), depth(code, min(at), n)
            self.assertLessEqual(sum(-(-f // 32) * 32 for f in frames), 512, (kind, frames))

    def test_without_for_each_the_mapping_counts_as_today_and_it_is_said(self):
        import tempfile
        from unittest import mock
        from test_060_bpflsm import BTFBuilder
        bb = BTFBuilder()
        bb.add("bpf_func_id", 6, 1, 4, struct.pack("<Ii", bb.s("BPF_FUNC_for_each_map_elem"), 164))
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(bb.blob())
        self.addCleanup(os.unlink, f.name)
        self.assertTrue(kshield.live_supported(f.name))
        self.assertFalse(kshield.live_supported("/nonexistent"))
        old = BTFBuilder()
        old.add("bpf_func_id", 6, 1, 4, struct.pack("<Ii", old.s("BPF_FUNC_loop"), 181))
        with tempfile.NamedTemporaryFile(delete=False) as g:
            g.write(old.blob())
        self.addCleanup(os.unlink, g.name)
        self.assertFalse(kshield.live_supported(g.name))                     # un núcleo sin él
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        loads = []

        def prog_load(code, tid, label, *extra, variant=b""):
            has = any(code[i] == 0x18 and code[i + 1] >> 4 == 4 for i in range(0, len(code), 8))
            loads.append(has)
            if has:
                raise bpflsm.BpfError(22, "unknown func bpf_for_each_map_elem#164")
            return 77, ""
        with mock.patch.object(bpflsm, "prog_load", side_effect=prog_load):
            self.assertEqual(vb._prog_load("vt_mmap", "mmap", 0, OFF, FDS, 5), 77)
        self.assertEqual(loads, [True, False])
        self.assertIn("for_each", vb.live_why["vt_mmap"])
        from arx.modules import doctor, vbudget
        with mock.patch.object(vbudget, "status_from_disk", return_value=[{"tree": "/d", "mode": "new"}]), \
                mock.patch.object(kshield, "live_supported", return_value=False):
            self.assertIn("una vez por fichero y ventana", doctor.check_valuable({"cfg": {}})["detail"])

    def loads(self, refuse, supported=True):
        """Lo que carga _load_live y vt_rename si el núcleo rechaza los programas que `refuse(código, variante)` dice."""
        from unittest import mock
        vb, tried, dropped = kshield.ValuableBrake.__new__(kshield.ValuableBrake), [], []

        def prog_load(code, tid, label, *extra, variant=b""):
            tried.append((label.decode(), variant.decode()))
            if refuse(code, label.decode(), variant.decode()):
                raise bpflsm.BpfError(22, "too many instructions")
            return 1000 + len(tried), ""
        off = {**OFF, "func_ids": {kshield.VALUABLE_HOOKS[n][0]: 7 for n in ("vt_mmap", "vt_mprotect")}}
        with mock.patch.object(bpflsm, "prog_load", side_effect=prog_load), \
                mock.patch.object(kshield, "live_supported", return_value=supported), \
                mock.patch.object(kshield.ValuableBrake, "_drop_fd", staticmethod(dropped.append)):
            ready = vb._load_live(off, FDS)
            rename = vb._prog_load("vt_rename", "rename", 1, OFF, FDS, 5)
        return vb, ready, rename, dropped, tried

    def test_a_kernel_that_refuses_a_part_keeps_the_rest_of_the_program(self):
        vb, ready, _r, dropped, _t = self.loads(lambda *_a: False)
        self.assertEqual((vb.live_owner, vb.live_less, dropped, set(ready)), (True, {}, [], {"vt_mmap", "vt_mprotect"}))
        # sin el dueño del espacio de usuarios: los dos programas dicen la misma cuenta
        owned = kshield.valuable_program({**OFF, "cred_user_ns": None}, FDS, "mprotect", 0)
        vb, ready, _r, dropped, _t = self.loads(lambda c, n, v: n == "arx_vt_mprotect" and v != "nolive" and c != owned)
        self.assertFalse(vb.live_owner)
        self.assertEqual((set(vb.live_less), vb.__dict__.get("live_why")), ({"owner"}, {}))
        self.assertEqual(len(dropped), 2)
        self.assertTrue(all(isinstance(fd, int) for fd in ready.values()))
        # ni así: cuenta por ventana, y lo dice
        vb, ready, _r, _d, _t = self.loads(lambda _c, n, v: n != "arx_vt_rename" and v != "nolive")
        self.assertEqual(set(vb.live_why), {"vt_mmap", "vt_mprotect"})
        self.assertTrue(all(isinstance(fd, int) for fd in ready.values()))
        # un cambio de nombre sin mirar lo proyectado
        vb, _ready, rename, _d, tried = self.loads(lambda _c, n, v: n == "arx_vt_rename" and v == "")
        self.assertIsInstance(rename, int)
        self.assertEqual((set(vb.live_less), tried[-1][1]), ({"moves"}, "nomoved"))

if __name__ == "__main__":
    unittest.main()
