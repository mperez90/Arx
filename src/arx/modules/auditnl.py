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
from arx.modules import treeops

from arx.modules import vitals

NETLINK_AUDIT = 9
AUDIT_GET, AUDIT_SET, AUDIT_ADD_RULE, AUDIT_DEL_RULE = 1000, 1001, 1011, 1012
AUDIT_NLGRP_READLOG = 1
AUDIT_STATUS_ENABLED = 0x1
AUDIT_FILTER_EXIT, AUDIT_ALWAYS = 0x04, 2
AUDIT_UID, AUDIT_ARCH, AUDIT_EXIT, AUDIT_FILTERKEY = 1, 11, 103, 210   # linux/audit.h (0 es AUDIT_PID)
AUDIT_PPID = 18
AUDIT_EQUAL = 0x40000000
AUDIT_BITMASK_SIZE, AUDIT_MAX_FIELDS = 64, 64
NLM_F_REQUEST, NLM_F_ACK = 0x1, 0x4
NLMSG_ERROR = 2
ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7, "arm64": 0xC00000B7}
_STATUS = struct.Struct("=IIIIIIII")   # mask, enabled, failure, pid, rate_limit, backlog_limit, lost, backlog


def _msg(typ: int, payload: bytes, seq: int = 1, flags: int = NLM_F_REQUEST | NLM_F_ACK) -> bytes:
    return struct.pack("=IHHII", 16 + len(payload), typ, flags, seq, 0) + payload


AUDIT_FILTER_TASK, AUDIT_FILTER_PREPEND, AUDIT_NEVER = 0x01, 0x10, 0
AUDIT_LIST_RULES = 1013
NLMSG_DONE = 3


def _pack(flags: int, action: int, fields: list, buf: bytes = b"", mask_all: bool = True) -> bytes:
    f = [x[0] for x in fields] + [0] * (AUDIT_MAX_FIELDS - len(fields))
    v = [x[1] for x in fields] + [0] * (AUDIT_MAX_FIELDS - len(fields))
    ff = [AUDIT_EQUAL] * len(fields) + [0] * (AUDIT_MAX_FIELDS - len(fields))
    return struct.pack("=III", flags, action, len(fields)) + \
        struct.pack(f"={AUDIT_BITMASK_SIZE}I", *([0xFFFFFFFF if mask_all else 0] * AUDIT_BITMASK_SIZE)) + \
        struct.pack(f"={AUDIT_MAX_FIELDS}I", *f) + struct.pack(f"={AUDIT_MAX_FIELDS}I", *v) + \
        struct.pack(f"={AUDIT_MAX_FIELDS}I", *ff) + struct.pack("=I", len(buf)) + buf


def rule_data(uid: int, key: str, errno_exit: int = -13, machine: str | None = None, ppid: int | None = 1) -> bytes:
    """struct audit_rule_data de «-a always,exit -F arch=<esta> -S all -F exit=<errno> -F uid=<uid> -F ppid=1 -k
    <clave>». Revisión (ronda 2): solo el proceso principal del servicio (hijo de systemd); los workers, un webshell o
    cualquier otro proceso de esa cuenta no llenan la auditoría mientras dura la prueba."""
    arch = ARCH.get(machine or platform.machine())
    fields = [(AUDIT_EXIT, errno_exit & 0xFFFFFFFF), (AUDIT_UID, uid & 0xFFFFFFFF)]
    if ppid is not None:
        fields.append((AUDIT_PPID, int(ppid)))
    if arch:
        fields.insert(0, (AUDIT_ARCH, arch))
    kb = key.encode()
    fields.append((AUDIT_FILTERKEY, len(kb)))
    return _pack(AUDIT_FILTER_EXIT, AUDIT_ALWAYS, fields, kb)


# los campos que llevan su valor como texto en buf (kernel/auditfilter.c, audit_data_to_entry): etiquetas de seguridad
# del sujeto y del objeto, watch, dir, exe y la clave. Los demás (loginuid, pers, ppid, perm…) son números
_TEXT_FIELDS = frozenset({13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 105, 107, 112, AUDIT_FILTERKEY})


def parse_rules(data: bytes) -> list[dict]:
    """Las reglas de un volcado AUDIT_LIST_RULES: {flags, action, mask, fields, values, ops, texts, key, raw}. `mask`, las llamadas
    como un número (el bit n, la llamada n); `texts`, el texto de cada campo que lo lleva, o None."""
    out, off = [], 0
    head = 12 + 4 * AUDIT_BITMASK_SIZE + 3 * 4 * AUDIT_MAX_FIELDS + 4
    while off + 16 <= len(data):
        ln, typ = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            break
        body = data[off + 16:off + ln]
        off += (ln + 3) & ~3
        if typ != AUDIT_LIST_RULES or len(body) < head:
            continue
        flags, action, count = struct.unpack_from("=III", body, 0)
        fields = struct.unpack_from(f"={AUDIT_MAX_FIELDS}I", body, 12 + 4 * AUDIT_BITMASK_SIZE)
        values = struct.unpack_from(f"={AUDIT_MAX_FIELDS}I", body, 12 + 4 * AUDIT_BITMASK_SIZE + 4 * AUDIT_MAX_FIELDS)
        ops = struct.unpack_from(f"={AUDIT_MAX_FIELDS}I", body, 12 + 4 * AUDIT_BITMASK_SIZE + 8 * AUDIT_MAX_FIELDS)
        words = struct.unpack_from(f"={AUDIT_BITMASK_SIZE}I", body, 12)
        buflen = struct.unpack_from("=I", body, head - 4)[0]
        buf = body[head:head + buflen]
        key, pos, texts = None, 0, []
        for i in range(min(count, AUDIT_MAX_FIELDS)):
            texts.append(None)
            if fields[i] in _TEXT_FIELDS:   # con texto en buf
                txt = buf[pos:pos + values[i]]
                pos += values[i]
                texts[-1] = txt.decode("utf-8", "replace")
                if fields[i] == AUDIT_FILTERKEY:
                    key = texts[-1]
        out.append({"flags": flags, "action": action, "fields": list(fields[:count]), "key": key,
                    "mask": sum(w << 32 * i for i, w in enumerate(words)), "values": list(values[:count]), "ops": list(ops[:count]),
                    "texts": texts, "raw": bytes(body[:head + buflen])})
    return out


def list_rules() -> list[dict] | None:
    try:
        s = _open()
    except OSError:
        return None
    out: list[dict] = []
    try:
        s.send(_msg(AUDIT_LIST_RULES, b"", flags=NLM_F_REQUEST))
        while True:
            data = s.recv(1 << 17)
            out += parse_rules(data)
            if not data or any(struct.unpack_from("=IH", data, o)[1] in (NLMSG_DONE, NLMSG_ERROR)
                               for o in _offsets(data)):
                break
    except OSError:
        return out or None
    finally:
        s.close()
    return out


def _offsets(data: bytes):
    off = 0
    while off + 16 <= len(data):
        ln = struct.unpack_from("=I", data, off)[0]
        if ln < 16:
            return
        yield off
        off += (ln + 3) & ~3


def has_task_never(rules=None) -> bool:
    rules = list_rules() if rules is None else rules
    return any((r["flags"] & 0x0F) == AUDIT_FILTER_TASK and r["action"] == AUDIT_NEVER for r in rules or [])


# Revisión #7: con «-a task,never» (Fedora, Amazon Linux 2023) ninguna tarea nueva tiene contexto de auditoría y la
# prueba no ve ni una llamada. Anteponer «-a task,always» NO sirve: deja cada llamada de cada tarea nueva en un registro
# (una avalancha que llena la cola y frena el sistema entero; visto en el lab). Lo que sirve: quitar el «never» mientras
# dura la prueba y reponerlo después, tal cual (con lo listado: el mismo sitio si estaba antepuesto). Antes de quitarlo
# se apunta en disco: si Arx cae a mitad, lo repone al arrancar (y al desinstalarse).
def task_never_rules(rules=None) -> list[bytes]:
    rules = list_rules() if rules is None else rules
    return [r["raw"] for r in rules or [] if (r["flags"] & 0x0F) == AUDIT_FILTER_TASK and r["action"] == AUDIT_NEVER]


def _held_path():
    from arx import config
    return config.state_dir() / "audit-held.json"


def hold(enable: bool, rules=None) -> dict | None:
    """Para la prueba: quita los «-a task,never» y, con `enable`, enciende la auditoría si estaba apagada. Lo apunta en
    disco ANTES (revisión, ronda 2: también el encendido): si Arx cae, el arranque, la parada (ExecStopPost) o la
    desinstalación lo dejan como estaba. None si no se pudo apuntar (entonces no se toca nada)."""
    import base64

    from arx import config
    raws = task_never_rules(rules)
    was = (status() or {}).get("enabled")
    turn_on = bool(enable) and not was
    try:
        config.write_json(_held_path(), {"v": 2, "rules": [base64.b64encode(r).decode() for r in raws],
                                         "turned_on": turn_on})
    except Exception:  # noqa: BLE001 - sin apunte no se toca nada: si Arx cayera, no sabría reponerlo
        return None
    held = {"rules": [r for r in raws if rule(False, r)], "turned_on": False}
    if turn_on:
        held["turned_on"] = set_enabled(1)
    return held


def release(held: dict | None) -> int:
    """Lo deja como estaba (las reglas, en su sitio; la auditoría, apagada si la encendió la prueba) y borra el apunte.
    Devuelve cuántas reglas repuso."""
    held = held or {}
    n = sum(1 for r in held.get("rules") or () if rule(True, r))
    if held.get("turned_on"):
        set_enabled(0)
    try:
        treeops.remove(_held_path(), missing_ok=False)
    except OSError:
        pass
    return n


def held_rules() -> list[dict]:
    """Las que una prueba en marcha tiene quitadas y va a reponer."""
    return parse_rules(b"".join(_msg(AUDIT_LIST_RULES, raw) + b"\0" * (-len(raw) % 4) for raw in _held_raws(_held_data())))


def hold_task_never(rules=None) -> list[bytes]:
    """Solo el «never» (sin encender nada). Devuelve las reglas quitadas."""
    return (hold(False, rules) or {}).get("rules") or []


def release_task_never(raws) -> int:
    return release({"rules": list(raws or ())})


def _held_data() -> dict:
    from arx import config
    data = config.read_json(_held_path(), {}) or {}
    return data if isinstance(data, dict) else {}


def _held_raws(data: dict) -> list[bytes]:
    import base64
    saved = []
    for x in (data.get("rules") or [])[:16]:
        try:
            saved.append(base64.b64decode(str(x), validate=True))
        except ValueError:
            continue
    return saved


def restore_held() -> int:
    """Al arrancar, al parar o al desinstalar: lo que una prueba cortada dejó cambiado vuelve a como estaba."""
    data = _held_data()
    if not data:
        return 0
    saved = _held_raws(data)
    now = set(task_never_rules() or []) if saved else set()
    return release({"rules": [r for r in saved if r not in now], "turned_on": bool(data.get("turned_on"))})


def remove_key(key: str, rules=None) -> int:
    """Quita las reglas con esa clave (lo que quedara de una prueba interrumpida). Devuelve cuántas."""
    rules = list_rules() if rules is None else rules
    n = 0
    for r in rules or []:
        if r.get("key") == key and rule(False, r["raw"]):
            n += 1
    return n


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
    if not hasattr(socket, "AF_NETLINK"):
        raise OSError("no netlink here")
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
                mask, enabled, failure, pid, _rate, backlog_limit, lost, backlog = _STATUS.unpack_from(data, 16)
                # 0.1.3 (F2): what the kernel could not deliver (lost) and its queue, for the action log's gaps
                return {"enabled": enabled, "pid": pid, "failure": failure, "lost": lost, "backlog": backlog,
                        "backlog_limit": backlog_limit}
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
        self._t = threading.Thread(target=vitals.keep, args=(self._run,), name="arx-auditnl", daemon=True)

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
