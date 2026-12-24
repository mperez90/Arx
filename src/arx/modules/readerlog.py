"""Arx · readerlog: quién abre lo que solo lee el gate, apuntado por el núcleo en ese instante (0.1.2).

Quien niega la apertura son los programas de bpflsm (el conjunto fijado de los secretos y el de tpm-auth.key), y ahí no
cambia nada. Este programa va delante de ellos en el mismo gancho (file_open): no decide, apunta quién fue antes de que el
otro niegue. Con lo que se ve después en /proc no basta: el proceso puede haber terminado, o ser ya otro programa.

Lo que se apunta de cada apertura de un fichero guardado, hecha por quien no es Arx:
  · la clave de su ejecutable (inodo, dispositivo y ctime: kshield.exe_key), su comm y su cuenta;
  · dónde empiezan sus argumentos (mm->arg_start). Cada exec tiene los suyos en otro sitio, al azar: si /proc/<pid>/stat
    dice el mismo, lo que se lee ahora de ese proceso es lo que corría cuando lo intentó;
  · los cuatro procesos de encima, cada uno con su arg_start: el guion que lanzó esa orden, aunque la orden ya terminara;
  · el guion que corre cada uno de los cinco, atestiguado en su exec (execscript).
Un anillo (ringbuf) despierta al gate al momento, para mirar los argumentos y el entorno mientras siguen ahí.

Un programa enganchado después corre antes (el trampolín los pone delante y para en el primero que niega): ReaderLog se
vuelve a enganchar cada vez que cambian los que niegan (Keeper._sync_readers).
"""
from __future__ import annotations

import ctypes
import mmap
import os
import select
import struct

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import execscript

HELPER_RINGBUF_OUTPUT = 130
RINGBUF = 27                      # BPF_MAP_TYPE_RINGBUF
LRU_HASH = 9
WAKE_ALWAYS = 2                   # BPF_RB_FORCE_WAKEUP
NOEXIST = 1
ABOVE = 4                         # los procesos de encima que se apuntan
KEEP = 1024
CODES, OWN_KEY = 1, 2             # la clase del fichero: los códigos de las cuentas, o una llave propia de Arx
# la clave: ejecutable (24), tgid, clase, arg_start e inodo del fichero; el valor: veces, ktime de la primera, nacimiento
# del líder, uid/gid, comm (16), los de encima (tgid y arg_start de cada uno) y el guion de cada uno (el primero, el suyo)
TOLD = 48 + 16 * ABOVE
KEY, VALUE = 48, TOLD + execscript.TOLD * (ABOVE + 1)
K, F, V = -48, -64, -64 - VALUE    # en la pila: la clave, la del fichero y el valor
TMP = V - 16


def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kshield
    m = btf.member
    out = {"open": btf.find(btf.KIND_FUNC, "bpf_lsm_file_open"), "f_inode": m("file", "f_inode"),
           "i_ino": m("inode", "i_ino"), "i_sb": m("inode", "i_sb"), "s_dev": m("super_block", "s_dev"),
           "mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"), "arg_start": m("mm_struct", "arg_start"),
           "group_leader": m("task_struct", "group_leader"),
           "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
           "real_parent": m("task_struct", "real_parent"), "tgid": m("task_struct", "tgid"), **kshield._ctime(btf)}
    return None if any(v is None for v in out.values()) else out


def program(off: dict, files_fd: int, protect_fd: int, log_fd: int, ring_fd: int | None = None,
            scripts_fd: int | None = None) -> bytes:
    """file_open. r6 = ctx, y después la tarea de encima que toca; r7 = clase, r8 = inodo, r9 = la tarea. Siempre devuelve
    0: aquí no se niega nada."""
    from arx.modules import kshield
    who = [b.st_dw(10, i, 0) for i in range(V, F, 8)] + [b.st_dw(10, i, 0) for i in range(K, K + 24, 8)] + [
        b.st_dw(10, K + 32, 0),
        b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
        *kshield.exe_key(off, K, "noexe", task_reg=9),
        "noexe",
        b.ldx_dw(1, 9, off["mm"]), ("jeq_imm", 1, 0, "nomm"), b.ldx_dw(2, 1, off["arg_start"]), b.stx_dw(10, 2, K + 32),
        "nomm",
        b.ldx_dw(1, 9, off["group_leader"]), ("jeq_imm", 1, 0, "nolead"), b.ldx_dw(2, 1, off["start"]),
        b.stx_dw(10, 2, V + 16),
        "nolead", *([] if scripts_fd is None else execscript.copy_told(off, scripts_fd, 9, V + TOLD, TMP, "s")),
        b.ldx_dw(6, 9, off["real_parent"])]
    for i in range(ABOVE):
        who += [("jeq_imm", 6, 0, "top"), b.ldx_w(2, 6, off["tgid"]), b.stx_dw(10, 2, V + 48 + 16 * i),
                b.ldx_dw(2, 6, off["mm"]), ("jeq_imm", 2, 0, f"nomm{i}"), b.ldx_dw(3, 2, off["arg_start"]),
                b.stx_dw(10, 3, V + 56 + 16 * i), f"nomm{i}",
                *([] if scripts_fd is None else execscript.copy_told(
                    off, scripts_fd, 6, V + TOLD + execscript.TOLD * (i + 1), TMP, f"s{i}")),
                b.ldx_dw(6, 6, off["real_parent"])]
    look = [b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, K), b.call(b.HELPER_MAP_LOOKUP)]
    wake = [] if ring_fd is None else [
        b.ld_map_fd(1, ring_fd), b.mov_reg(2, 10), b.add_imm(2, K + 24), b.mov_imm(3, 8), b.mov_imm(4, WAKE_ALWAYS),
        b.call(HELPER_RINGBUF_OUTPUT)]
    return b.assemble([
        b.mov_reg(6, 1), b.ldx_dw(1, 6, 0), b.ldx_dw(2, 1, off["f_inode"]), ("jeq_imm", 2, 0, "out"),
        b.ldx_dw(8, 2, off["i_ino"]),
        b.stx_dw(10, 8, F), b.ldx_dw(3, 2, off["i_sb"]), b.ldx_w(3, 3, off["s_dev"]), b.stx_dw(10, 3, F + 8),
        b.ld_map_fd(1, files_fd), b.mov_reg(2, 10), b.add_imm(2, F), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"), b.ldx_w(7, 0, 0),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, K + 24),
        b.ld_map_fd(1, protect_fd), b.mov_reg(2, 10), b.add_imm(2, K + 24), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "who"), b.ldx_w(5, 0, 0),
        ("jeq_imm", 5, b.ROLE_WATCH, "who"), ("jne_imm", 5, b.ROLE_CHILD, "out"),   # el gate o el guardián
        "who", b.stx_w(10, 7, K + 28), b.stx_dw(10, 8, K + 40), *who,
        "top", b.st_dw(10, V, 1),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, V + 8), b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, V + 24),
        b.mov_reg(1, 10), b.add_imm(1, V + 32), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        *look, ("jne_imm", 0, 0, "again"),
        b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, K), b.mov_reg(3, 10), b.add_imm(3, V),
        b.mov_imm(4, NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "wake"),
        *look, ("jeq_imm", 0, 0, "out"),                 # otro hilo lo apuntó a la vez: se suma a lo suyo
        "again", b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "out"),
        "wake", *wake,
        "out", b.mov_imm(0, 0), b.exit_()])


def record(k: bytes, v: bytes) -> dict:
    """Lo apuntado de una apertura: {pid, exe, class, args, ino, n, ktime, birth, uid, comm, script, above: [(pid, args,
    script)…]}; `script`, el que el núcleo atestiguó en su exec (execscript.told), o None."""
    pid, cls, args, ino = struct.unpack_from("<IIQQ", k, 24)
    n, kt, birth, ug = struct.unpack_from("<QQQQ", v)
    said = [execscript.told(v[at:at + execscript.TOLD]) for at in range(TOLD, VALUE, execscript.TOLD)]
    above = [(*struct.unpack_from("<QQ", v, 48 + 16 * i), said[i + 1]) for i in range(ABOVE)]
    return {"pid": pid, "exe": k[:24], "class": cls, "args": args, "ino": ino, "n": n, "ktime": kt, "birth": birth,
            "uid": ug & 0xFFFFFFFF, "comm": v[32:48].split(b"\0", 1)[0].decode("utf-8", "replace"),
            "script": said[0], "above": [a for a in above if a[0]]}


def number(fd: int | None) -> int | None:
    """El número que el núcleo da a ese programa, mapa o enlace; None si no hay, o no lo dice."""
    if fd is None:
        return None
    try:
        return struct.unpack_from("<I", b.obj_info(fd), 4)[0]
    except OSError:
        return None


class ReaderLog:
    """En arx-gate: el programa, sus mapas y su enlace. Construirlo puede lanzar BpfError (este núcleo no lo acepta)."""

    def __init__(self, protect_fd: int, btf_path: str = b.BTF_PATH, scripts=None):
        with open(btf_path, "rb") as f:
            off = offsets(b.BTF(f.read()))
        if off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks what telling who opens a file needs"))
        self.fds: list[int] = []
        self.prog: int | None = None
        self.link: int | None = None
        self.on: object = None            # con qué programas que niegan se enganchó (attach)
        self.scripts = scripts            # execscript.Scripts, si este núcleo lo acepta
        self.files: dict[tuple[int, int], int] = {}
        self.ring_fd: int | None = None
        self._ring: tuple | None = None
        try:
            self.files_fd = self._keep(b.map_create(16, 4, 32, b"arx_who_files", flags=b.BPF_F_RDONLY_PROG))
            self.log_fd = self._keep(b.map_create(KEY, VALUE, KEEP, b"arx_who_log", LRU_HASH))
            self._open_ring()
            self.code = program(off, self.files_fd, protect_fd, self.log_fd, self.ring_fd,
                                scripts.map_fds["scripts"] if scripts is not None else None)
            self.hook = off["open"]
            self.prog = self._load()
        except BaseException:
            self.close()
            raise

    def _keep(self, fd: int) -> int:
        self.fds.append(fd)
        return fd

    def _load(self) -> int:
        return b.prog_load(self.code, self.hook, b"arx_who_open")[0]

    def _open_ring(self) -> None:
        """El anillo que despierta al gate. Sin él (o sin poder leer su posición), lo apuntado se mira cada 200 ms."""
        page = mmap.PAGESIZE
        fd = None
        try:
            fd = b.map_create(0, 0, page, b"arx_who_ring", RINGBUF)
            self._ring = (mmap.mmap(fd, page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE),
                          mmap.mmap(fd, page, mmap.MAP_SHARED, mmap.PROT_READ, offset=page))
            self.ring_fd = self._keep(fd)
        except (OSError, ValueError):
            self._ring = None
            if fd is not None:
                os.close(fd)

    def attach(self, on) -> bool:
        """Se engancha delante de los programas que niegan (`on` dice cuáles son: si cambian, otra vez). El nuevo entra
        antes de soltar el viejo, y con otro programa igual: el núcleo no engancha dos veces el mismo. ¿Se enganchó
        ahora?"""
        if self.link is not None and self.on == on:
            return False
        prog = self.prog if self.link is None and self.prog is not None else self._load()
        try:
            link = b.attach(prog)
        except BaseException:
            if prog != self.prog:
                os.close(prog)
            raise
        old = [fd for fd in (self.link, self.prog) if fd is not None and fd != prog]
        self.prog, self.link, self.on = prog, link, on
        for fd in old:
            os.close(fd)
        return True

    def watch(self, files: dict) -> None:
        """Exactamente esos ficheros: {(dispositivo del núcleo, inodo): clase}."""
        for (dev, ino), cls in files.items():
            if self.files.get((dev, ino)) != cls:
                b.map_update(self.files_fd, struct.pack("<QQ", ino, dev), struct.pack("<I", cls))
        for dev, ino in set(self.files) - set(files):
            b.map_delete(self.files_fd, struct.pack("<QQ", ino, dev))
        self.files = dict(files)

    def wait(self, timeout: float) -> bool:
        """Espera a que el núcleo apunte algo; ¿apuntó algo? Lo del anillo solo avisa: se da por leído."""
        if self._ring is None or self.ring_fd is None:
            return False
        ready, _, _ = select.select([self.ring_fd], [], [], timeout)
        if ready:
            mine, theirs = self._ring
            pos = ctypes.c_uint64.from_buffer(mine)
            pos.value = struct.unpack_from("<Q", theirs, 0)[0]
            del pos                       # sin esto, el mapa de memoria no se podría cerrar
        return bool(ready)

    def peek(self) -> dict[bytes, dict]:
        """Lo apuntado, sin sacarlo: {clave: record}."""
        return {k: record(k, v) for k, v in b.map_items(self.log_fd, KEY, VALUE, limit=KEEP).items()}

    def take(self) -> dict[bytes, dict]:
        """Lo apuntado, y fuera del mapa (cada entrada, leída y borrada de una vez)."""
        out = {}
        for k in b.map_items(self.log_fd, KEY, VALUE, limit=KEEP):
            try:
                out[k] = record(k, b.map_take(self.log_fd, k, VALUE))
            except OSError:
                continue                  # la desalojó otra
        return out

    def own_fds(self) -> list[int]:
        return list(self.fds) + [fd for fd in (self.prog, self.link) if fd is not None]

    def close(self) -> None:
        for m in self._ring or ():
            try:
                m.close()
            except (OSError, ValueError, BufferError):
                pass
        self._ring, self.ring_fd = None, None
        fds, self.fds, self.prog, self.link = self.own_fds(), [], None, None
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass
