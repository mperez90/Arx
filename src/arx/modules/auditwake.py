"""Arx · auditwake: lo urgente que auditd escribe adelanta el barrido (W12, 0.1.0).

Los eventos de auditd con clave de Arx (un SUID o SGID que se acaba de poner, un ptrace, una lectura de secretos que
el núcleo negó) se leían en el barrido siguiente: hasta 30 s. Medido con Atomic Red Team (T1548.001): 16-20 s desde el
`chmod u+s` de un servicio hasta el incidente, porque `chmod` es un programa de paquete y su exec no despierta a nadie.

Aquí, inotify sobre el DIRECTORIO del registro de auditd (sobrevive a la rotación: el fichero nuevo nace en él). Cuando
auditd escribe, se leen solo los bytes nuevos (agrupados cada COALESCE_S) y se busca una clave urgente; si está, se
despierta al guardián con «audit», un barrido ligero (los sensores van en él). No se interpreta nada aquí: el barrido
lee y juzga los eventos con su propio cursor, como siempre. Si este vigía falla o no arranca, el barrido sigue
leyéndolos cada 30 s: degradar es volver al sondeo.

Coste: una lectura de lo que auditd añadió, como mucho cada COALESCE_S, y como mucho READ_MAX por vez. Si auditd
escribe más que eso en ese tiempo (un host con reglas propias muy ruidosas), se mira solo lo último: el despertar es un
adelanto, la lectura completa la hace el barrido.
"""
from __future__ import annotations

import os
import re
import select
import struct
import threading
import time
from typing import Callable

from arx.modules import setid, vitals

URGENT = (b'key="arx_privbit"', b'key="arx_ptrace"', b'key="arx_denied"')
# borrar una regla de auditoría deja «type=CONFIG_CHANGE … op=remove_rule key="arx_…"»: la comprobación de las reglas de
# Arx se adelanta (si no, esperaría al sondeo de 5 min; antes era un `auditctl -l` cada minuto)
_RULE_GONE = re.compile(rb'type=CONFIG_CHANGE[^\n]*op="?remove_rule"?[^\n]*key="arx_')
# Si lo borrado es la carpeta vigilada, su regla la quita el núcleo, y lo anota sin decir de quién (sin auid=): un paquete
# que se desinstala, una cuenta que se borra. Quien usa auditctl sale siempre con su auid.
_FOLDER_GONE = re.compile(rb'^type=CONFIG_CHANGE msg=audit\([\d.:]+\): op="?remove_rule"? dir=("[^"\n]*"|[0-9A-F]+) '
                          rb'key="arx_[^\n]*$', re.M)
FOLDERS_MAX = 256
# 0.1.2: y poner una que no es de Arx, por si calla algo (auditmute); como mucho cada RULE_NEW_S, quien las ponga en bucle no
# hace releerlas todas cada vez
_RULE_NEW = re.compile(rb'type=CONFIG_CHANGE[^\n]*op="?add_rule"?(?![^\n]*key="arx[_-])')
RULE_NEW_S = 10.0
# `auditctl -e 0` apaga la auditoría en el núcleo sin parar auditd ni borrar reglas: el núcleo aún lo anota (lo hace antes
# de apagarse), «op=set audit_enabled=0 old=1». A4 (ATT&CK T1562.012): no se veía.
_AUDIT_OFF = re.compile(rb'type=CONFIG_CHANGE[^\n]*op="?set"? audit_enabled=0\b')
COALESCE_S = 0.5
READ_MAX = 1 << 20
IN_MODIFY, IN_CREATE, IN_MOVED_TO = 0x2, 0x100, 0x80
IN_Q_OVERFLOW = 0x4000
IN_ONLYDIR, IN_DONT_FOLLOW = 0x01000000, 0x02000000
IN_NONBLOCK, IN_CLOEXEC = 0o4000, 0o2000000
_EVENT = struct.Struct("iIII")

_state: dict = {"mode": "off", "error": None, "wakes": 0, "path": None, "rules_removed": False, "audit_off": False, "new_at": None,
                "folders_gone": set()}


def take_folders_gone() -> set:
    """Las carpetas borradas desde la última vez cuya regla de Arx quitó el propio núcleo con ellas."""
    out, _state["folders_gone"] = _state.get("folders_gone") or set(), set()
    return out


def _folders_gone(data: bytes) -> set:
    out = set()
    for m in _FOLDER_GONE.finditer(data):
        raw = m.group(1)
        if b" auid=" in m.group(0):
            continue
        try:
            out.add(os.fsdecode(raw[1:-1] if raw[:1] == b'"' else bytes.fromhex(raw.decode())))
        except ValueError:
            continue
    return out


def take_rules_removed() -> bool:
    """¿Se vieron reglas de Arx borradas, o puestas por otro, desde la última vez? (y lo olvida)"""
    hit, _state["rules_removed"] = bool(_state.get("rules_removed")), False
    return hit


def take_audit_off() -> bool:
    """¿Se vio apagar la auditoría del núcleo desde la última vez? (y lo olvida)"""
    hit, _state["audit_off"] = bool(_state.get("audit_off")), False
    return hit
_handle: list = [None]


class _Watcher:
    def __init__(self, on_event: Callable[[str], None], path: str):
        self.on_event, self.path = on_event, path
        self.name = os.fsencode(os.path.basename(path))
        self.fd = -1
        self.stop_ev = threading.Event()
        self.bell = (-1, -1)   # una tubería: stop() despierta con ella a quien espera un aviso sin plazo
        self.ident: tuple[int, int] | None = None
        self.off = 0
        self.thread: threading.Thread | None = None

    def arm(self) -> bool:
        from arx.modules import events   # el mismo inotify por ctypes que la vigilancia de configuración
        libc = events._libc()
        directory = os.path.dirname(self.path)
        if libc is None or not os.path.isdir(directory):
            return False
        fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            return False
        if libc.inotify_add_watch(fd, os.fsencode(directory), IN_MODIFY | IN_CREATE | IN_MOVED_TO | IN_ONLYDIR
                                  | IN_DONT_FOLLOW) < 0:
            os.close(fd)
            return False
        try:
            self.bell = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError:
            os.close(fd)
            raise
        self.fd = fd
        self._sync(to_end=True)   # lo que ya estaba escrito no es nuevo
        return True

    def _sync(self, to_end: bool = False) -> None:
        try:
            st = os.stat(self.path)
        except OSError:
            self.ident, self.off = None, 0
            return
        ident = (st.st_dev, st.st_ino)
        if ident != self.ident:   # fichero nuevo (rotado): se lee desde el principio, salvo al arrancar
            self.ident, self.off = ident, st.st_size if to_end else 0
        elif st.st_size < self.off:   # truncado
            self.off = 0

    def _relevant(self) -> tuple[bool, bool]:
        """(¿algo del registro?, ¿desbordó la cola?) de lo que trae inotify ahora."""
        hit = overflow = False
        while True:
            try:
                data = os.read(self.fd, 64 * 1024)
            except BlockingIOError:
                return hit, overflow
            except OSError:
                return hit, overflow
            if not data:
                return hit, overflow
            off = 0
            while off + _EVENT.size <= len(data):
                _wd, mask, _cookie, ln = _EVENT.unpack_from(data, off)
                name = data[off + _EVENT.size:off + _EVENT.size + ln].split(b"\0", 1)[0]
                off += _EVENT.size + ln
                if mask & IN_Q_OVERFLOW:
                    overflow = True
                elif name == self.name:
                    hit = True

    def check(self) -> bool:
        """Lee lo nuevo y dice si trae una clave urgente (y despierta al guardián si es así)."""
        self._sync()
        if self.ident is None:
            return False
        try:
            with open(self.path, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                start = max(self.off, size - READ_MAX)
                f.seek(start)
                data = f.read(min(READ_MAX, size - start))
        except OSError:
            return False
        end = data.rfind(b"\n") + 1   # la línea a medias espera a la próxima vez
        self.off = start + end
        off = bool(end and _AUDIT_OFF.search(data[:end]))
        gone = bool(end and _RULE_GONE.search(data[:end]))
        mono = time.monotonic()
        if end and not gone and (_state["new_at"] is None or mono - _state["new_at"] >= RULE_NEW_S) and _RULE_NEW.search(data[:end]):
            gone, _state["new_at"] = True, mono
        if off:
            _state["audit_off"] = True
        if gone:
            _state["rules_removed"] = True
            _state["folders_gone"] = set(sorted((_state.get("folders_gone") or set()) | _folders_gone(data[:end]))[:FOLDERS_MAX])
        if off or gone:
            _state["wakes"] += 1
            self.on_event("audit")
            return True
        if end and (any(k in data[:end] for k in URGENT) or setid.MAY_BE_RAW.search(data[:end])):
            _state["wakes"] += 1
            self.on_event("audit")
            return True
        return False

    def loop(self) -> None:
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        if self.bell[0] >= 0:
            poller.register(self.bell[0], select.POLLIN)
        dirty_since = None
        while not self.stop_ev.is_set():
            # sin nada pendiente, hasta el próximo aviso: del registro (inotify) o de stop()
            wait_ms = (None if self.bell[0] >= 0 else 1000) if dirty_since is None else max(10, int((COALESCE_S - (time.monotonic() - dirty_since))
                                                                    * 1000))
            try:
                ready = poller.poll(wait_ms)
            except InterruptedError:
                continue
            if ready:
                hit, overflow = self._relevant()
                if (hit or overflow) and dirty_since is None:
                    dirty_since = time.monotonic()
            if dirty_since is not None and time.monotonic() - dirty_since >= COALESCE_S:
                dirty_since = None
                try:
                    self.check()
                except Exception as e:  # noqa: BLE001 - un fallo aquí no puede tumbar al guardián
                    _state["error"] = f"{type(e).__name__}: {e}"[:200]

    def start(self) -> None:
        self.thread = threading.Thread(target=vitals.keep, args=(self.loop,), name="arx-auditwake", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        if self.bell[1] >= 0:
            os.write(self.bell[1], b"x")
        if self.thread:
            self.thread.join(timeout=3)
        for fd in (self.fd, *self.bell):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.fd, self.bell = -1, (-1, -1)


def start(on_event: Callable[[str], None], path: str | None = None) -> bool:
    """Arranca el vigía (una vez). False si aquí no hay registro de auditd o inotify."""
    if _handle[0] is not None:
        return _state["mode"] == "on"
    if path is None:
        from arx.modules import sensors
        path = sensors._audit_log_path()
    w = _Watcher(on_event, path)
    try:
        armed = w.arm()
    except OSError as e:
        _state.update(mode="off", error=str(e)[:200])
        return False
    if not armed:
        _state.update(mode="off", path=path)
        return False
    _handle[0] = w
    _state.update(mode="on", path=path, error=None)
    w.start()
    return True


def stop() -> None:
    w, _handle[0] = _handle[0], None
    if w is not None:
        w.stop()
    _state["mode"] = "off"


def status() -> dict:
    return {k: v for k, v in _state.items() if k != "folders_gone"}      # lo que sensors aún no recogió, solo de aquí
