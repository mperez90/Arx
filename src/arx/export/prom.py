"""Arx · export.prom — métricas para Prometheus por el «textfile collector» de node_exporter. Ningún puerto escucha.

El fichero se reescribe de golpe (temporal + rename, sin seguir enlaces) solo si cambió y como mucho cada
`interval_s`. Los contadores (`_total`) salen de los eventos del registro y se guardan en el estado: no vuelven a
cero con un reinicio (Prometheus lo llevaría bien, pero `increase()` sobre un reinicio con pérdida no).

Etiquetas acotadas: `sev` (5 valores), `kind` (los tipos de Arx, como mucho MAX_KINDS; el resto, «other») y `tier`.
"""
from __future__ import annotations

import os
import time

from arx import __version__, config
from arx.export.sinks import Sink
from arx.export.transports import Permanent, Transient
from arx.modules import safepath

DEFAULT_DIRS = ("/var/lib/prometheus/node-exporter",          # Debian/Ubuntu (prometheus-node-exporter)
                "/var/lib/node_exporter/textfile_collector",   # RHEL/EPEL y la documentación de node_exporter
                "/var/lib/node_exporter")
MAX_KINDS = 150
INTERVAL_S = 15.0


def default_path() -> str | None:
    for d in DEFAULT_DIRS:
        if os.path.isdir(d):
            return os.path.join(d, "arx.prom")
    return None


def _label(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _state_path():
    return config.state_dir() / "export_prom.json"


class PromSink(Sink):
    batch_whole = False

    def __init__(self, spec):
        super().__init__(spec)
        self.path = spec.get("path") or default_path()
        if not self.path:
            raise Permanent("no node_exporter textfile directory found: give one with --path")
        self.interval = float(spec.get("interval_s") or INTERVAL_S)
        st = config.read_json(_state_path(), {}) or {}
        self.counters = st.get(self.name) if isinstance(st.get(self.name), dict) else {}
        self.counters.setdefault("events", {})
        self.counters.setdefault("actions", {})
        self.counters.setdefault("last_event", None)
        self.written: str | None = None
        self.last_write = float("-inf")   # nunca escrito (el reloj monótono empieza en el arranque)
        self.dirty = True

    # ── contadores ──
    def deliver(self, events):
        """Se cuenta sobre una copia y solo se guarda si el fichero se escribió: un reintento (el destino falló) no
        cuenta dos veces lo mismo."""
        import copy
        before = self.counters
        self.counters = copy.deepcopy(before)
        ev_c, act_c = self.counters["events"], self.counters["actions"]
        for e in events:
            kind = e.get("kind") or "other"
            key = f"{e.get('sev')}|{kind}"
            if key not in ev_c and len(ev_c) >= MAX_KINDS * 5:
                key = f"{e.get('sev')}|other"
            ev_c[key] = int(ev_c.get(key, 0)) + 1
            tier = (e.get("action") or {}).get("tier")
            if e.get("event") == "incident" and isinstance(tier, int):
                act_c[str(tier)] = int(act_c.get(str(tier), 0)) + 1
            self.counters["last_event"] = e.get("at") or self.counters["last_event"]
        try:
            self._write(time.monotonic(), force=True)
        except Exception:
            self.counters = before    # nada contado: el reintento cuenta una sola vez
            raise
        with config.locked("export_prom"):
            st = config.read_json(_state_path(), {}) or {}
            st[self.name] = self.counters
            config.write_json(_state_path(), st, soft=True)
        self.dirty = True

    def tick(self, now):
        if now - self.last_write >= self.interval:
            self._write(now)

    # ── el fichero ──
    def close(self) -> None:
        """Al parar (o quitar el destino): arx_up 0. node_exporter sigue sirviendo el último fichero; sin esto diría
        que Arx sigue en marcha."""
        try:
            self._write(time.monotonic(), force=True, up=0)
        except Exception:  # noqa: BLE001
            pass

    def render(self, up: int = 1) -> str:
        out: list[str] = []

        def metric(name, typ, help_, samples):
            out.append(f"# HELP {name} {help_}")
            out.append(f"# TYPE {name} {typ}")
            for labels, value in samples:
                lab = ",".join(f'{k}="{_label(v)}"' for k, v in labels.items())
                out.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

        metric("arx_up", "gauge", "1 while the Arx guard is running (0 once it stops; alert also on "
                                  "node_textfile_mtime_seconds getting old).", [({}, up)])
        metric("arx_build_info", "gauge", "Arx version.", [({"version": __version__}, 1)])
        ev = sorted(self.counters["events"].items())
        metric("arx_events_total", "counter", "Events written to the incident log, by severity and kind.",
               [({"sev": k.split("|", 1)[0], "kind": k.split("|", 1)[1]}, v) for k, v in ev])
        metric("arx_incident_actions_total", "counter", "Incidents by response tier (0 log, 1 contain, 2 ask).",
               [({"tier": t}, v) for t, v in sorted(self.counters["actions"].items())])
        last = self.counters.get("last_event")
        if last:
            try:
                from datetime import datetime
                metric("arx_last_event_timestamp_seconds", "gauge", "When the last event was written.",
                       [({}, int(datetime.fromisoformat(last).timestamp()))])
            except ValueError:
                pass
        for name, help_, fn in (
                ("arx_pending_authorizations", "Tier 2 actions waiting for your word.", _pending),
                ("arx_active_blocks", "Containments and blocks in force.", _blocks),
                ("arx_last_sweep_timestamp_seconds", "When the guard finished its last sweep.", _last_sweep),
                ("arx_witness_last_ok_timestamp_seconds", "Last beat a witness acknowledged.", _witness_ok)):
            v = _safe(fn)
            if v is not None:
                metric(name, "gauge", help_, [({}, v)])
        usage = _safe(_ai_today)
        if usage:
            metric("arx_ai_tokens_today", "gauge", "Model tokens used today (UTC).",
                   [({"direction": "in"}, usage["in"]), ({"direction": "out"}, usage["out"])])
            metric("arx_ai_calls_today", "gauge", "Model calls today (UTC).", [({}, usage["calls"])])
        cpu = _safe(_cpu)
        if cpu is not None:
            metric("arx_process_cpu_seconds_total", "counter", "CPU time of the Arx guard process.", [({}, cpu)])
        rss = _safe(_rss)
        if rss is not None:
            metric("arx_process_resident_memory_bytes", "gauge", "Resident memory of the Arx guard.", [({}, rss)])
        return "\n".join(out) + "\n"

    def _write(self, now: float, force: bool = False, up: int = 1) -> None:
        text = self.render(up)
        self.last_write = now
        if text == self.written and not force:
            return
        uid = os.geteuid() if hasattr(os, "geteuid") else None
        res = safepath.replace_file(self.path, text.encode(), 0o644, owner=(0, 0) if uid == 0 else None)
        if res == "unsafe":
            raise Permanent(f"unsafe path (goes through a link someone else controls): {self.path}")
        if res == "error":
            raise Transient(f"could not write {self.path}")
        self.written = text


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None


def _pending():
    from arx.modules import response
    return len(response._load_pending())


def _blocks():
    from arx.modules import response
    return len(response.blocks_in_force())


def _last_sweep():
    from arx.modules import witness
    t = witness._guard.get("last_sweep")
    return int(t) if t else None


def _witness_ok():
    from arx.modules import witness
    oks = [t.get("last_ok") for t in (witness._load().get("targets") or {}).values()
           if isinstance(t, dict) and t.get("last_ok")]
    return int(max(oks)) if oks else None


def _ai_today():
    from arx.ai import usage
    d = usage.day()
    return {"in": int(d.get("in", 0)), "out": int(d.get("out", 0)), "calls": int(d.get("calls", 0))} if d else None


def _cpu():
    import resource
    r = resource.getrusage(resource.RUSAGE_SELF)
    return round(r.ru_utime + r.ru_stime, 3)


def _rss():
    with open("/proc/self/statm", newline="\n") as f:
        pages = int(f.read().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE")


def mark_down(cfg: dict | None = None) -> None:
    """Desde la parada del servicio (ExecStopPost, otro proceso): arx_up 0 en cada fichero de Prometheus."""
    from arx.export import sinks
    for spec in sinks.specs(cfg):
        if spec.get("type") == "prometheus":
            try:
                PromSink(spec).close()
            except Exception:  # noqa: BLE001 - parar nunca falla por esto
                pass
