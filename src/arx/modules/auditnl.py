"""Arx · auditnl — la auditoría del núcleo por netlink, sin auditd (0.1.2 · lim-red, L2-4).

El arranque de prueba de Landlock (landlock.trial_and_heal) necesita lo que el núcleo registra de cada llamada negada.
Eso lo genera el propio núcleo; auditd solo es un lector más. Aquí, con la biblioteca estándar y como root:
  · AUDIT_GET / AUDIT_SET: si la auditoría está apagada (Debian y Ubuntu sin auditd), se enciende solo durante la
    prueba y se deja como estaba;
  · AUDIT_ADD_RULE / AUDIT_DEL_RULE: la regla temporal (salida de llamadas, EACCES, una cuenta, una clave), como
    `auditctl -a always,exit -S all -F exit=-EACCES -F uid=N -k clave`, sin auditctl;
  · el grupo multicast AUDIT_NLGRP_READLOG (el que lee journald): cada registro tal cual lo emite el núcleo, también
    con auditd en marcha. Los registros de Landlock (1423/1424, ABI 7+) llegan por el mismo camino.
"""
from __future__ import annotations

import os
import platform
import socket
import struct
import threading
import time

NETLINK_AUDIT = 9
AUDIT_GET, AUDIT_SET, AUDIT_ADD_RULE, AUDIT_DEL_RULE = 1000, 1001, 1011, 1012
AUDIT_NLGRP_READLOG = 1
AUDIT_STATUS_ENABLED = 0x1
AUDIT_FILTER_EXIT, AUDIT_ALWAYS = 0x04, 2
AUDIT_UID, AUDIT_ARCH, AUDIT_EXIT, AUDIT_FILTERKEY = 1, 11, 103, 210   # linux/audit.h (0 es AUDIT_PID)
AUDIT_EQUAL = 0x40000000
AUDIT_BITMASK_SIZE, AUDIT_MAX_FIELDS = 64, 64
NLM_F_REQUEST, NLM_F_ACK = 0x1, 0x4
NLMSG_ERROR = 2
ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7, "arm64": 0xC00000B7}
_STATUS = struct.Struct("=IIIIIIII")   # mask, enabled, failure, pid, rate_limit, backlog_limit, lost, backlog


def _msg(typ: int, payload: bytes, seq: int = 1, flags: int = NLM_F_REQUEST | NLM_F_ACK) -> bytes:
    return struct.pack("=IHHII", 16 + len(payload), typ, flags, seq, 0) + payload


def rule_data(uid: int, key: str, errno_exit: int = -13, machine: str | None = None) -> bytes:
    """struct audit_rule_data de «-a always,exit -F arch=<esta> -S all -F exit=<errno> -F uid=<uid> -k <clave>»."""
    arch = ARCH.get(machine or platform.machine())
    fields = [(AUDIT_EXIT, errno_exit & 0xFFFFFFFF), (AUDIT_UID, uid & 0xFFFFFFFF)]
    if arch:
        fields.insert(0, (AUDIT_ARCH, arch))
    kb = key.encode()
    fields.append((AUDIT_FILTERKEY, len(kb)))
    f = [x[0] for x in fields] + [0] * (AUDIT_MAX_FIELDS - len(fields))
    v = [x[1] for x in fields] + [0] * (AUDIT_MAX_FIELDS - len(fields))
    ff = [AUDIT_EQUAL] * len(fields) + [0] * (AUDIT_MAX_FIELDS - len(fields))
    return struct.pack("=III", AUDIT_FILTER_EXIT, AUDIT_ALWAYS, len(fields)) + \
        struct.pack(f"={AUDIT_BITMASK_SIZE}I", *([0xFFFFFFFF] * AUDIT_BITMASK_SIZE)) + \
        struct.pack(f"={AUDIT_MAX_FIELDS}I", *f) + struct.pack(f"={AUDIT_MAX_FIELDS}I", *v) + \
        struct.pack(f"={AUDIT_MAX_FIELDS}I", *ff) + struct.pack("=I", len(kb)) + kb


def parse_record(typ: int, payload: bytes) -> tuple[str, str, str] | None:
    """(tipo, serie, cuerpo) de un registro multicast: «audit(1797310531.793:2028): arch=… key=…»."""
    text = payload.split(b"\0", 1)[0].decode("utf-8", "replace")
    if not text.startswith("audit("):
        return None
    head, _, body = text.partition("): ")
    try:
        _ts, serial = head[len("audit("):].split(":", 1)
    except ValueError:
        return None
    return str(typ), serial, body


def parse_stream(data: bytes) -> list[tuple[str, str, str]]:
    out, off = [], 0
    while off + 16 <= len(data):
        ln, typ = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            break
        rec = parse_record(typ, data[off + 16:off + ln])
        if rec:
            out.append(rec)
        off += (ln + 3) & ~3
    return out


def _open() -> socket.socket:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
    s.settimeout(3.0)
    s.bind((0, 0))
    return s


def _ack(s: socket.socket) -> int:
    """El errno del ACK (0 si fue bien)."""
    while True:
        data = s.recv(1 << 16)
        off = 0
        while off + 16 <= len(data):
            ln, typ = struct.unpack_from("=IH", data, off)
            if typ == NLMSG_ERROR and ln >= 20:
                return -struct.unpack_from("=i", data, off + 16)[0]
            off += (ln + 3) & ~3


def status() -> dict | None:
    try:
        s = _open()
    except OSError:
        return None
    try:
        s.send(_msg(AUDIT_GET, b"", flags=NLM_F_REQUEST))
        for _ in range(4):
            data = s.recv(1 << 16)
            ln, typ = struct.unpack_from("=IH", data, 0)
            if typ == AUDIT_GET and len(data) >= 16 + _STATUS.size:
                mask, enabled, failure, pid, *_rest = _STATUS.unpack_from(data, 16)
                return {"enabled": enabled, "pid": pid, "failure": failure}
            if typ == NLMSG_ERROR:
                return None
    except OSError:
        return None
    finally:
        s.close()
    return None


def set_enabled(on: int) -> bool:
    try:
        s = _open()
    except OSError:
        return False
    try:
        st = _STATUS.pack(AUDIT_STATUS_ENABLED, int(on), 0, 0, 0, 0, 0, 0) + b"\0" * 12
        s.send(_msg(AUDIT_SET, st))
        return _ack(s) == 0
    except OSError:
        return False
    finally:
        s.close()


def rule(add: bool, data: bytes) -> bool:
    try:
        s = _open()
    except OSError:
        return False
    try:
        s.send(_msg(AUDIT_ADD_RULE if add else AUDIT_DEL_RULE, data))
        return _ack(s) == 0
    except OSError:
        return False
    finally:
        s.close()


class Reader:
    """Lee el multicast de la auditoría en un hilo mientras dura `with`: los registros de esa ventana."""

    def __init__(self, key: str | None = None):
        self.key, self.records, self._stop = key, [], threading.Event()
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
        self.sock.settimeout(0.3)
        self.sock.bind((0, 1 << (AUDIT_NLGRP_READLOG - 1)))   # puerto: lo asigna el núcleo; grupo: máscara
        self._t = threading.Thread(target=self._run, name="arx-auditnl", daemon=True)

    def _run(self):
        while not self._stop.is_set():
            try:
                data = self.sock.recv(1 << 17)
            except OSError:
                continue
            for rec in parse_stream(data):
                if len(self.records) < 20000:
                    self.records.append(rec)

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *a):
        time.sleep(0.3)   # lo último que el núcleo aún tenía en cola
        self._stop.set()
        self._t.join(2)
        self.sock.close()
        return False


def available() -> bool:
    """¿Se puede hablar con la auditoría del núcleo (root, núcleo con audit)?"""
    return hasattr(os, "geteuid") and os.geteuid() == 0 and status() is not None
