"""Un anillo de io_uring con sus llamadas a pelo: lo justo para pedirle al núcleo abrir, borrar y renombrar."""
import ctypes
import errno
import mmap
import os
import struct

SETUP, ENTER = 425, 426
OPENAT, RENAMEAT, UNLINKAT = 18, 35, 36
SQPOLL = 2                # con un hilo del núcleo que recoge lo que se pide
LINK = 4                  # en la petición: la siguiente espera a esta
CWD = -100
_libc = ctypes.CDLL(None, use_errno=True)


class Ring:
    def __init__(self, entries: int = 8, flags: int = 0):
        params = ctypes.create_string_buffer(120)
        struct.pack_into("<I4xI", params, 8, flags, 50)
        self.fd = _libc.syscall(SETUP, entries, params)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "io_uring_setup")
        v = struct.unpack("<30I", params.raw)
        self.flags, self.n, self.s, self.c = flags, v[0], v[10:20], v[20:30]
        self.sq = mmap.mmap(self.fd, self.s[6] + 4 * v[0], offset=0)
        self.cq = mmap.mmap(self.fd, self.c[5] + 16 * v[1], offset=0x8000000)
        self.sqes = mmap.mmap(self.fd, 64 * v[0], offset=0x10000000)
        self.keep: list = []

    def push(self, op, fd, addr, off=0, ln=0, fl=0, data=0, sqe=0) -> None:
        tail, = struct.unpack_from("<I", self.sq, self.s[1])
        i = tail & self.n - 1
        at = []
        for x in (addr, off):
            if isinstance(x, (str, bytes)):
                self.keep.append(ctypes.create_string_buffer(os.fsencode(x)))
                x = ctypes.addressof(self.keep[-1])
            at.append(x)
        self.sqes[64 * i:64 * i + 64] = struct.pack("<BBHiQQIIQ", op, sqe, 0, fd, at[1], at[0], ln & 0xFFFFFFFF, fl,
                                                    data).ljust(64, b"\0")
        struct.pack_into("<I", self.sq, self.s[6] + 4 * i, i)
        struct.pack_into("<I", self.sq, self.s[1], tail + 1)

    def go(self, n: int = 1) -> dict:
        """Lo pide y espera a `n` resultados. → {data: resultado}."""
        poll = self.flags & SQPOLL
        while _libc.syscall(ENTER, self.fd, 0 if poll else n, n, 3 if poll else 1, None, 0) < 0:
            if ctypes.get_errno() != errno.EINTR:
                raise OSError(ctypes.get_errno(), "io_uring_enter")
        out: dict = {}
        while len(out) < n:
            head, tail = (struct.unpack_from("<I", self.cq, self.c[k])[0] for k in (0, 1))
            for h in range(head, tail):
                data, res = struct.unpack_from("<Qi", self.cq, self.c[5] + 16 * (h & struct.unpack_from("<I", self.cq, self.c[2])[0]))
                out[data] = res
            struct.pack_into("<I", self.cq, self.c[0], tail)
        self.keep.clear()
        return out

    def unlink(self, path) -> int:
        self.push(UNLINKAT, CWD, path)
        return self.go()[0]

    def rename(self, old, new, flags=0) -> int:
        self.push(RENAMEAT, CWD, old, new, CWD, flags)
        return self.go()[0]

    def open(self, path, flags) -> int:
        self.push(OPENAT, CWD, path, 0, 0o600, flags)
        return self.go()[0]

    def open_after(self, path, flags) -> int:
        """Lo mismo, enlazado a otra petición: se hace cuando esa acaba."""
        self.push(OPENAT, CWD, "/etc/passwd", data=1, sqe=LINK)
        self.push(OPENAT, CWD, path, 0, 0o600, flags, data=2)
        return self.go(2)[2]
