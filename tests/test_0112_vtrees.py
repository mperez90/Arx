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
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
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
       "s_magic": 24}
FDS = {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxcg": 7, "vcreated": 9, "vwritten": 10, "vdir": 11,
       "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18,
       "vabudget": 19, "vtotal": 20, "vwinused": 21, "vstopped": 22, "vdenyw": 23, "vcgc": 24, "vself": 25}
KEY = {3: 16, 4: 4, 5: 8, 6: 8, 7: 8, 9: 16, 10: 16, 11: 16, 12: 8, 13: 24, 14: 8, 15: 4, 16: 16, 17: 8, 18: 4, 19: 8,
       20: 4, 21: 16, 22: 4, 23: 4, 24: 16, 25: 4}
VALUE = {3: 8, 4: 8, 5: 32, 6: 8, 7: 8, 9: 8, 10: 8, 11: 16, 12: 8, 13: 8, 14: 16, 15: 4, 16: 8, 17: 56, 18: 8, 19: 8,
         20: 32, 21: 8, 22: 16, 23: 16, 24: 16, 25: 16}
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

    def run(self, code: bytes, ctx: int) -> int:
        r = [0] * 11
        r[1], r[10] = ctx, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(20000):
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
            elif op == 0x18:
                assert src == bpflsm.BPF_PSEUDO_MAP_FD
                r[dst] = ("map", imm)
                pc += 1
            elif op & 0x07 == 0x05 and op not in (0x85, 0x95):
                kind, other = op & 0xF0, (r[src] if op & 0x08 else simm)
                taken = {0x00: True, 0x10: r[dst] == other, 0x50: r[dst] != other, 0x20: r[dst] > other,
                         0x40: bool(r[dst] & other)}[kind]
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
        if n == kshield.HELPER_CURRENT_TASK:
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
        if n == kshield.HELPER_ANCESTOR_CGROUP:
            return self.cg
        if n == kshield.HELPER_PROBE_READ_USER:
            self.write(r[1], self.read(r[3], r[2]))
            return 0
        if n == kshield.HELPER_PROBE_READ_KERNEL:
            self.write(r[1], self.read(r[3], r[2]))
            return 0
        fd = r[1][1]
        key = self.read(r[2], KEY[fd])
        if n == bpflsm.HELPER_MAP_DELETE:
            return 0 if self.maps[fd].pop(key, None) is not None else -2
        if n == bpflsm.HELPER_MAP_LOOKUP:
            return self.maps[fd].get(key, 0)
        if n == bpflsm.HELPER_MAP_UPDATE:
            if r[4] == 1 and key in self.maps[fd]:            # BPF_NOEXIST
                return (-17) & M64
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
        f = self.vm.alloc(64)
        self.vm.put(f + OFF["f_mode"], 4, mode)
        self.vm.put(f + OFF["f_path"] + OFF["path_dentry"], 8, d)
        self.vm.put(f + OFF["f_inode"], 8, self.vm.get(d + OFF["d_inode"], 8))
        return f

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
        fs = Fs(budget=10)
        fs.vm.cg = 500                                                # otro servicio de la misma cuenta lo gasta
        [fs.unlink(fs.dentry(fs.tree)) for _ in range(10)]
        fs.vm.cg = 600
        fs.vm.tgid = 31
        fs.mkwrite(fs.dentry(fs.tree))                                # su primera página: 1 de 11, menos del 10 %
        self.assertEqual(fs.vm.signals, [])
        fs.vm.cg = 500
        fs.vm.tgid = 32
        fs.mkwrite(fs.dentry(fs.tree))                                # el que gastó, sí
        self.assertEqual(fs.vm.signals, [(32, kshield.SIGSTOP)])

    def test_the_first_process_of_a_container_is_not_stopped_its_next_write_is_refused(self):
        fs = Fs(budget=1)
        fs.in_container(nr=1)
        [fs.mkwrite(fs.dentry(fs.tree)) for _ in range(2)]
        self.assertEqual(fs.vm.signals, [])
        self.assertEqual(struct.unpack_from("<QQQ", fs.vm.value(17, struct.pack("<II", 4321, 1)), 32)[2], 0)
        self.assertEqual(fs.write(fs.dentry(fs.outside)), 0)          # fuera de todo árbol, nada
        self.assertEqual(fs.write(fs.dentry(fs.tree)), -bpflsm.EPERM)  # su siguiente en un árbol
        self.assertEqual(fs.vm.maps[23], {})
        fs2 = Fs(budget=1)
        fs2.in_container(nr=7)                                        # otro proceso del contenedor, sí
        [fs2.mkwrite(fs2.dentry(fs2.tree)) for _ in range(2)]
        self.assertEqual(fs2.vm.signals, [(4321, kshield.SIGSTOP)])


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
        fs.vm.update(25, struct.pack("<I", 0), struct.pack("<QQ", 4321, BIRTH // kshield.NSEC_PER_TICK))
        self.assertEqual(self.kill(fs), 0)                            # el gate (su tgid y su nacimiento)
        fs.vm.update(25, struct.pack("<I", 0), struct.pack("<QQ", 4321, 1))
        self.assertEqual(self.kill(fs), -bpflsm.EPERM)                # otro con su pid
        fs.window(300)
        self.assertEqual(self.kill(fs), 0)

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

        def load(code, tid, name, *rest):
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

        def load(code, tid, name, *rest):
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
        c = kshield.valuable_stopped_finding({**e, "sig": 0})
        self.assertIn("primer proceso de un contenedor", c["detail"])
        self.assertNotIn("detuvo", c["detail"])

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
        k = types.SimpleNamespace(windows=[], lock=threading.Lock(), events=[], _vlearn=vbudget.Learner())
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
        try:
            selfprotect.Keeper._valuable_sync(k, kc)
            self.assertEqual(calls[-1]["accept"], set())          # una ventana abierta no acepta nada
            k._vt_accept = {"/srv/datos"}                         # la orden de una cuenta (tree-accept)
            selfprotect.Keeper._valuable_sync(k, kc)
        finally:
            config.load_config = orig[0]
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
            for name in ("_vt_resume_load", "_vt_resume_add", "_vt_resume_save", "_vt_resume_due", "_event"):
                setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
            k._vt_resume = None
            k._vt_resume_add(10, 5, 1000)
            done = []
            with mock.patch.object(kshield, "resume_stopped", side_effect=lambda p, b: done.append((p, b)) or True):
                k._vt_resume_due(now_ns=999)
                self.assertEqual(done, [])
                k2 = types.SimpleNamespace(lock=threading.Lock(), events=[])      # un gate nuevo
                for name in ("_vt_resume_load", "_vt_resume_save", "_vt_resume_due", "_event"):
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


if __name__ == "__main__":
    unittest.main()
