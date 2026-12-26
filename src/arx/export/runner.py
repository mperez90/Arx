"""Arx · export.runner — un hilo por destino que lee el registro de incidentes por cursor y entrega.

  · El registro es la cola: lo que no se entregó sigue en `incidents.jsonl` y sale cuando el destino vuelve, también
    tras un reinicio de Arx. Nada se queda en memoria esperando.
  · Cada destino lleva su cursor (logcursor); uno lento o caído no retrasa a los demás ni a la defensa.
  · Un destino nuevo empieza por el final: no recibe el historial (salvo que se pida con `backfill`).
  · Fallo transitorio: espera creciente (2 s … 5 min, o lo que diga Retry-After). Fallo permanente de un evento: se
    cuenta como descartado y se sigue; de toda la tanda (un chat o el correo), lo mismo con la tanda.
  · Nada de esto lanza hacia el guardián.
"""
from __future__ import annotations

import os
import threading
import time

from arx import redact
from arx import config
from arx.export import schema, sinks
from arx.export.transports import Permanent, Transient
from arx.i18n import tr
from arx.modules import logchain, logcursor, vitals

POLL_S = 2.0                  # sin aviso de este proceso (arx-gate escribe desde otro), se mira el tamaño cada 2 s
BACKOFF = (2, 5, 15, 30, 60, 120, 300)
MAX_LINES = 200
STOP_JOIN_S = 3.0

_lock = threading.Lock()


def _state_path():
    return config.state_dir() / "export.json"


def load_state() -> dict:
    st = config.read_json(_state_path(), {})
    return st if isinstance(st, dict) else {}


def sink_state(name: str) -> dict:
    return dict(load_state().get(name) or {})


def update_state(name: str, **values) -> dict:
    with _lock, config.locked("export"):
        st = load_state()
        cur = dict(st.get(name) or {})
        cur.update(values)
        st[name] = cur
        config.write_json(_state_path(), st, soft=True)
    return cur


def forget(name: str) -> None:
    with _lock, config.locked("export"):
        st = load_state()
        if st.pop(name, None) is not None:
            config.write_json(_state_path(), st)


def init_cursor(name: str, backfill: bool = False) -> None:
    """El cursor de un destino nuevo, fijado AL AÑADIRLO (arx export add): lo que pase hasta que el guardián lo recoja
    (hasta un minuto) también sale. Con `backfill`, desde el principio."""
    from arx.modules import response
    start = {"offset": 0, "seq": None, "id": None, "ino": None, "tail": None} if backfill \
        else logcursor.end_position(response._incidents_path())
    update_state(name, **start, since=time.time())


def _log_path():
    from arx.modules import response
    return response._incidents_path()


def _events_of(lines: list[str], spec: dict, chain_id: str | None = None) -> tuple[list[dict], int]:
    """Los eventos que este destino quiere de unas líneas, y cuántas líneas no eran JSON (se cuentan, no se envían).
    `chain_id`: la cadena en la que está el cursor; una línea que empieza cadena nueva trae la suya."""
    out, bad = [], 0
    with_evidence = bool(spec.get("evidence"))
    for line in lines:
        obj = logchain.parse(line.encode("utf-8", "surrogateescape"))
        c = (obj or {}).get(logchain.FIELD)
        if isinstance(c, dict) and c.get("id"):
            chain_id = c["id"]
        ev = schema.event_of(obj, evidence=with_evidence, chain_id=chain_id) if obj is not None else None
        if ev is None:
            bad += 1
            continue
        if sinks.wants(spec, ev):
            out.append(ev)
    return out, bad


class Worker(threading.Thread):
    def __init__(self, spec: dict, dirs: tuple[str, str]):
        super().__init__(name=f"arx-export-{spec['name']}", daemon=True)
        self.spec = spec
        self.name_ = spec["name"]
        self.dirs = dirs
        self.stop = threading.Event()
        self.sink: sinks.Sink | None = None
        self.failures = 0
        self.next_try = 0.0
        self.last_send = float("-inf")    # nunca enviado (el reloj monótono empieza en el arranque)

    # ── cursor ──
    def _cursor(self) -> dict:
        saved = sink_state(self.name_)
        path = _log_path()
        if "offset" not in saved:
            start = {"offset": 0, "seq": None, "id": None, "ino": None, "tail": None} if self.spec.get("backfill") \
                else logcursor.end_position(path)
            update_state(self.name_, **start, since=time.time())
            saved = start
        cur = logcursor.revalidate(saved, path)
        if cur.get("gap"):
            # R9 (0.1.2): lo que tocaba enviar ya no está (la retención borró ese fichero antes de que saliera): se
            # sigue por lo siguiente que queda y se dice cuántas líneas faltan, nunca en silencio
            update_state(self.name_, gap_lines=int(sink_state(self.name_).get("gap_lines") or 0) + int(cur["gap"]),
                         last_gap=time.time())
            try:
                from arx.modules import response
                response.record({"kind": "export_gap", "sev": "med", "destination": self.name_, "lines": cur["gap"],
                                 "detail": tr("export {name}: {n} incident line(s) were removed by the log retention "
                                              "before they could be sent", name=self.name_, n=cur["gap"])})
            except Exception:  # noqa: BLE001 - avisar no puede parar la exportación
                pass
        return cur

    def _advance(self, cur: dict, new_off: int, last_seq, lines: list[str], **counts) -> None:
        values = {"offset": new_off, "ino": cur.get("ino")}
        if lines:
            values["tail"] = logcursor.tail_hash(lines[-1].encode("utf-8", "surrogateescape"))
        if last_seq is not None:
            values.update(seq=last_seq, id=logchain.head().get("id") or cur.get("id"))
        st = sink_state(self.name_)
        for k, v in counts.items():
            values[k] = int(st.get(k) or 0) + v
        update_state(self.name_, **values)

    # ── una vuelta ──
    def step(self, now: float | None = None) -> bool:
        """Lee y entrega lo pendiente. True si quedó algo por leer (otra vuelta ya)."""
        now = time.monotonic() if now is None else now
        if now < self.next_try:
            return False
        if self.sink is None:
            try:
                self.sink = sinks.build(self.spec)
            except Permanent as e:
                update_state(self.name_, last_error=redact.cut(e, 200), last_try=time.time(), broken=True)
                self.next_try = now + BACKOFF[-1]
                return False
            except Transient as e:     # un secreto que aún no avaló una cuenta (sinks.secret): nada avanza
                update_state(self.name_, last_error=redact.cut(e, 200), last_try=time.time())
                self.next_try = now + (e.retry_after or BACKOFF[-1])
                return False
        try:
            self.sink.tick(now)
        except (Transient, Permanent) as e:
            update_state(self.name_, last_error=redact.cut(e, 200), last_try=time.time())
        path = _log_path()
        with config.locked("logchain"):
            cur = self._cursor()
            # 04-M9: lo pendiente puede estar aún en el fichero apartado por la rotación
            lines, new_off, last_seq, _waiting = logcursor.read_batch(cur.get("path") or path, cur["offset"],
                                                                      MAX_LINES)
        if not lines:
            return False
        events, bad = _events_of(lines, self.spec, cur.get("id"))
        if not events:
            self._advance(cur, new_off, last_seq, lines, skipped=len(lines) - bad, unreadable=bad)
            return new_off > cur["offset"] and len(lines) >= MAX_LINES
        if self.sink.hold(events, now):
            return False
        gap = sinks.min_interval(self.spec) - (now - self.last_send)
        if gap > 0:
            self.next_try = now + gap
            return False
        sent, dropped, err = self._deliver(events)
        if err is not None and isinstance(err, Transient):
            self.failures += 1
            wait = err.retry_after if err.retry_after is not None else BACKOFF[min(self.failures, len(BACKOFF)) - 1]
            self.next_try = now + wait
            update_state(self.name_, last_error=redact.cut(err, 200), last_try=time.time(), failures=self.failures)
            return False
        self.failures = 0
        self.last_send = now
        values = {"last_try": time.time(), "failures": 0, "broken": False}
        if sent:
            values["last_ok"] = time.time()
            values["last_error"] = None
        if err is not None:
            values["last_error"] = redact.cut(err, 200)
        update_state(self.name_, **values)
        self._advance(cur, new_off, last_seq, lines, sent=sent, dropped=dropped,
                      skipped=len(lines) - bad - len(events), unreadable=bad)
        return len(lines) >= MAX_LINES

    def _deliver(self, events: list[dict]) -> tuple[int, int, Exception | None]:
        """(entregados, descartados, último error). Un Transient se devuelve al instante: nada avanza."""
        try:
            self.sink.deliver(events)
            return len(events), 0, None
        except Transient as e:
            return 0, 0, e
        except Permanent as e:
            if self.sink.batch_whole or len(events) == 1:
                return 0, len(events), e
        # evento a evento: el que no se puede entregar nunca no atasca a los demás. Si a medias llega un corte, la
        # tanda entera se repite: entrega «al menos una vez»; el receptor deduplica por `id` (X-Arx-Event).
        sent = dropped = 0
        last: Exception | None = None
        for ev in events:
            try:
                self.sink.deliver([ev])
                sent += 1
            except Transient as e:
                return 0, 0, e
            except Permanent as e:
                dropped += 1
                last = e
        return sent, dropped, last

    def run(self) -> None:
        gen = logchain.appended.gen
        while not self.stop.is_set():
            if (str(config.config_dir()), str(config.state_dir())) != self.dirs:
                break   # el estado cambió de sitio (pruebas): este hilo ya no es de nadie
            try:
                more = self.step()
            except Exception as e:   # el destino se queda, el guardián sigue
                more = False
                try:
                    update_state(self.name_, last_error=redact.cut(f"{type(e).__name__}: {e}", 200), last_try=time.time())
                except Exception:
                    pass
                self.next_try = time.monotonic() + BACKOFF[-1]
            if more:
                continue
            wait = POLL_S
            if self.next_try:
                wait = min(POLL_S, max(0.05, self.next_try - time.monotonic())) if self.next_try > time.monotonic() \
                    else POLL_S
            gen = logchain.appended.wait(gen, wait)
        if self.sink is not None:
            self.sink.close()


class Manager:
    """Los hilos de todos los destinos; se ajusta si cambia la configuración (cada minuto o con `reload`)."""

    def __init__(self):
        self.workers: dict[str, Worker] = {}
        self.dirs = (str(config.config_dir()), str(config.state_dir()))
        self.signature: dict[str, str] = {}

    def sync(self, cfg: dict | None = None) -> None:
        import json
        wanted = {s["name"]: s for s in sinks.specs(cfg)}
        for name, w in list(self.workers.items()):
            sig = json.dumps(wanted.get(name), sort_keys=True)
            if name not in wanted or sig != self.signature.get(name) or not w.is_alive():
                w.stop.set()
                logchain.appended.notify()
                w.join(STOP_JOIN_S)
                del self.workers[name]
        for name, spec in wanted.items():
            if name not in self.workers:
                w = Worker(spec, self.dirs)
                self.workers[name] = w
                self.signature[name] = json.dumps(spec, sort_keys=True)
                w.start()

    def stop_all(self) -> None:
        for w in self.workers.values():
            w.stop.set()
        logchain.appended.notify()
        for w in self.workers.values():
            w.join(STOP_JOIN_S)
        self.workers.clear()


_manager: list[Manager | None] = [None]
_watch: list[threading.Thread | None] = [None]
_watch_stop = threading.Event()
RELOAD_S = 60.0


def start(cfg: dict | None = None) -> Manager:
    """Desde el guardián, una vez. Sin destinos no arranca ningún hilo de envío (solo el que vigila la config)."""
    if _manager[0] is None:
        _manager[0] = Manager()
    m = _manager[0]
    m.sync(cfg)
    if _watch[0] is None or not _watch[0].is_alive():
        def watch():
            while not _watch_stop.wait(RELOAD_S):
                if (str(config.config_dir()), str(config.state_dir())) != m.dirs:
                    break
                try:
                    m.sync()
                except Exception:
                    pass
        _watch[0] = threading.Thread(target=vitals.keep, args=(watch,), name="arx-export-config", daemon=True)
        _watch[0].start()
    return m


def running() -> dict[str, bool]:
    m = _manager[0]
    return {n: w.is_alive() for n, w in (m.workers.items() if m else [])}


def lag(name: str) -> int | None:
    """Bytes del registro que este destino aún no ha leído (0: al día)."""
    st = sink_state(name)
    if "offset" not in st:
        return None
    try:
        size = os.stat(_log_path()).st_size
    except FileNotFoundError:
        return 0
    return max(0, size - int(st.get("offset") or 0))
