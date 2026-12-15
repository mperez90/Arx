#!/usr/bin/env python3
"""Lab: otro producto con un grupo de permiso de fanotify (como fapolicyd o un antivirus en acceso) que contesta tarde.
Marca un fichero y contesta «permitir» a cada apertura a los DELAY segundos. Quien lo abre espera, y mientras espera
fija también las marcas de los demás grupos (la del gate viejo): el auxiliar de la actualización no debe matarlo.
  other-product.py FICHERO [DELAY]"""
import ctypes
import os
import struct
import sys
import time

path, delay = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
lc = ctypes.CDLL(None, use_errno=True)
lc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
lc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
g = lc.fanotify_init(0x4 | 0x1, os.O_RDONLY)                      # FAN_CLASS_CONTENT | FAN_CLOEXEC
if g < 0 or lc.fanotify_mark(g, 0x1, 0x00010000, -100, path.encode()) != 0:   # FAN_MARK_ADD, FAN_OPEN_PERM
    sys.exit("other-product: fanotify %d" % ctypes.get_errno())
ev, resp = struct.Struct("=IBBHQii"), struct.Struct("=iI")
print("other-product: listo", flush=True)
while True:
    data = os.read(g, 4096)
    time.sleep(delay)
    off = 0
    while off + ev.size <= len(data):
        length, _v, _r, _m, _mask, efd, _pid = ev.unpack_from(data, off)
        off += length
        if efd >= 0:
            os.write(g, resp.pack(efd, 1))
            os.close(efd)
