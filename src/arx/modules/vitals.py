"""Arx · vitals: lo que dice que el guardián sigue viendo (revisión 0.1.2: 04-A1, A2, A3 y M8).

El latido decía «el guardián barrió» aunque media vigilancia estuviera ciega: un detector roto fallaba en cada barrido
con una línea en el journal y nada más; un hilo de sensor muerto (el vigía de puertos tras un ENOBUFS, el seguidor del
journal) no lo relanzaba nadie; con el disco lleno el servicio moría y rearrancaba en bucle sin un aviso. Aquí se lleva
la cuenta y se dice, una vez por episodio:

  · detectores (A3): cada parte del guardián que corre envuelta (`guard._quietly`) cuenta sus fallos seguidos; al
    tercero, `detector_failed` (alto); al volver, `detector_recovered` en el registro. Un fallo por falta de sitio en el
    disco no cuenta aquí: eso es `disk_full`.
  · el barrido entero (A3): fallos seguidos; al tercero, aviso directo por los canales y al registro (sin pasar por el
    barrido, que es lo que falla).
  · hilos de sensores (A2): una tabla nombre → (sano, última actividad, cómo relanzarlo) que el guardián revisa en cada
    barrido. Un hilo muerto o sin actividad se relanza; al segundo fallo en una hora, `sensor_down` (alto). Los
    relanzados siguen con espera creciente (no en bucle) mientras fallen.
  · disco (A1): `statvfs` del directorio de estado en cada barrido: `disk_low` (medio) antes de llegar a cero; cuando
    una escritura no cupo, `disk_full` (alto). Al volver el sitio, lo que esperaba en memoria se escribe.
  · estado corrupto (M8): lo que `config.read_json` apartó, como `state_corrupt` (alto).
  · errores apartados (05-B R7): lo que un `except Exception` del guardián o del gate aparta sin decir nada pasa por
    `swallowed()`, que cuenta por sitio los que no son del sistema (OSError: un proceso o un fichero que ya no está es
    lo normal); `arx status` y `arx doctor` dicen cuántos y dónde.
  · memoria propia: el guardián lee su cgroup (memoria anónima frente a memory.high/max, memory.events y la presión
    de memoria). Cerca del tope, `own_memory`; en el tope o ahogándose, se reinicia él mismo de forma ordenada (lo
    que guarda al parar, guardado; aviso a los canales) antes de que el núcleo lo frene. Un tope rebajado fuera de
    systemd es un aviso crítico y se repone el de la unidad.
  · el asignador de glibc: con una arena por hilo, la memoria ya liberada se queda repartida entre arenas y en el
    montón tras los picos de lectura. `tune_malloc` deja dos arenas y un umbral fijo para mmap (lo grande vuelve al
    sistema al liberarlo); `trim_malloc` devuelve cada 5 min las páginas libres (malloc_trim).

Todo vive en memoria (con el disco lleno también funciona) y sale a `watch.json` para `arx doctor` y `arx status`. Un
episodio lleva su fecha en la huella: el siguiente vuelve a avisar, el mismo no se repite aunque `findings.json` no se
pueda escribir.
"""
from __future__ import annotations

import ctypes
import errno
import gc
import itertools
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config
from arx.textio import kernel_set, textlines
from arx.i18n import tr

DETECTOR_FAIL_AFTER = 3          # fallos de un detector en la ventana hasta avisar (G-N3: no solo seguidos)
DETECTOR_WINDOW = 6              # las últimas vueltas que cuentan
SWEEP_FAIL_AFTER = 3             # barridos fallidos seguidos hasta el aviso directo
SENSOR_FAILS_WINDOW_S = 3600     # el segundo fallo de un sensor dentro de esto es `sensor_down`
SENSOR_HEALTHY_S = 3600          # sano tanto tiempo seguido: el episodio se cierra
RESTART_BACKOFF_S = (0, 60, 300, 900)   # espera antes de cada relanzado de un mismo sensor (0: el primero, ya)
DISK_LOW_BYTES = 256 << 20       # por debajo, aviso: aún cabe todo, pero no por mucho
DISK_LOW_INODES = 2000
DETECTORS_MAX = 512              # etiquetas distintas que se recuerdan (acotado)
SILENCED_MAX = 256               # sitios distintos con errores apartados que se recuerdan (acotado)
KEEP_WAITS_S = (0.5, 5.0, 30.0, 60.0)   # lo que se espera antes de volver a empezar un hilo que falló, según insista
KEEP_HEALTHY_S = 600.0           # tanto tiempo sin fallar: lo siguiente es el primer fallo otra vez

_lock = threading.Lock()
_detectors: dict[str, dict] = {}
_sweep = {"consecutive": 0, "total": 0, "since": None, "error": None, "alerted": False}
_sensors: dict[str, dict] = {}
_disk: dict = {"low": False, "full_since": None, "alerted_full": None, "free": None, "size": None,
               "inodes_free": None, "checked": None}
_pending: list[dict] = []        # hallazgos de un solo uso para el barrido siguiente
_records: list[dict] = []        # lo que va al registro (lo escribe el guardián desde su hilo)
_silenced: dict[str, list] = {}  # sitio → [veces, último error, cuándo]


def _iso(t: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).isoformat(timespec="seconds")


_episodes = itertools.count(1)


def _episode(t: float) -> str:
    """El comienzo de un episodio en la huella, con un número de este proceso: dos episodios nunca la comparten."""
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y%m%dT%H%M%S") + f"#{next(_episodes)}"


def _here() -> str:
    """Lo pendiente es del directorio de estado donde se vio (en el servicio no cambia nunca; en las pruebas, sí)."""
    try:
        return str(config.state_dir())
    except (OSError, SystemExit):
        return ""


def _queue(finding: dict) -> None:
    with _lock:
        if len(_pending) < 64:
            _pending.append((_here(), finding))


def report(finding: dict) -> None:
    """Un hallazgo de la salud del guardián que sale en el barrido siguiente (lo usa el arranque)."""
    _queue(finding)


def _note(entry: dict) -> None:
    with _lock:
        if len(_records) < 128:
            _records.append((_here(), {"at": _iso(), **entry}))


def take_findings() -> list[dict]:
    """Los hallazgos de salud pendientes (cada uno sale una vez)."""
    here = _here()
    with _lock:
        out, _pending[:] = [f for d, f in _pending if d == here], []
    return out


def take_records() -> list[dict]:
    here = _here()
    with _lock:
        out, _records[:] = [r for d, r in _records if d == here], []
    return out


# ── detectores (A3) ──────────────────────────────────────────────────────────
def _disk_error(e: BaseException | None) -> bool:
    return isinstance(e, OSError) and getattr(e, "errno", None) in config.UNWRITABLE_ERRNOS


# Revisión de la pista (G4, G8):
#   · se cuenta por detector y por VUELTA del guardián, no por llamada: un envoltorio por elemento (`_prepare` de cada
#     hallazgo, `response.record` de cada registro) mezclaba éxitos y fallos de un mismo barrido. En una vuelta, un
#     detector «falló» si alguna de sus llamadas falló. Lo que corre en otros hilos sigue contando por llamada;
#   · el episodio se cierra solo tras DETECTOR_OK_AFTER vueltas buenas seguidas que además duren DETECTOR_OK_S: uno que
#     falla 3 de cada 4 barridos daba 10 avisos altos en 20 minutos; ahora, uno.
DETECTOR_OK_AFTER = 3
DETECTOR_OK_S = 600.0
_cycle: dict = {"thread": None, "seen": {}}


def cycle_begin() -> None:
    """El guardián empieza una vuelta (en su hilo)."""
    _cycle["thread"] = threading.get_ident()
    _cycle["seen"] = {}


def cycle_end() -> None:
    """Acaba la vuelta: cada detector que corrió cuenta una vez, como fallo si alguna de sus llamadas falló."""
    seen, _cycle["seen"], _cycle["thread"] = _cycle["seen"], {}, None
    for label, r in seen.items():
        _apply(label, r["name"], r["error"])


def detector_result(label: str, name: str, error: BaseException | None) -> None:
    """Lo llama `guard._quietly` tras cada llamada: `error` None si fue bien."""
    if _cycle["thread"] == threading.get_ident():
        rec = _cycle["seen"].get(label)
        if rec is None:
            if error is None and label not in _detectors:
                return   # lo de siempre: nada que anotar
            rec = _cycle["seen"][label] = {"name": name, "error": None}
        if error is not None:
            rec["name"], rec["error"] = name, error
        return
    if error is None and label not in _detectors:
        return
    _apply(label, name, error)


def _apply(label: str, name: str, error: BaseException | None) -> None:
    """G-N3 (0.1.2): se cuenta en una ventana (DETECTOR_FAIL_AFTER fallos de las últimas DETECTOR_WINDOW vueltas), no
    solo seguidos: uno que falla una vuelta sí y otra no daba 0 avisos en 40 vueltas y doctor nunca marcaba ✗."""
    now = time.time()
    with _lock:
        d = _detectors.get(label)
        if error is None:
            if d is None:
                return
            win = d["window"] = (d.get("window") or [])[-(DETECTOR_WINDOW - 1):] + [False]
            d["n"] = 0
            if not d["alerted"]:
                if not any(win):
                    d.update(since=None, error=None, ok=0, ok_since=None, fails_episode=0)
                return
            d["ok"] = int(d.get("ok") or 0) + 1
            d["ok_since"] = d.get("ok_since") or now
            if d["ok"] < DETECTOR_OK_AFTER or now - d["ok_since"] < DETECTOR_OK_S:   # con la pared atrás: aún sin probar
                return
            n, since = d["fails_episode"], d["since"]
            d.update(alerted=False, since=None, error=None, ok=0, ok_since=None, fails_episode=0, window=[])
            closing = True
        else:
            closing = False
            if d is None:
                if len(_detectors) >= DETECTORS_MAX:
                    _detectors.pop(next(iter(_detectors)))
                d = _detectors[label] = {"name": name, "n": 0, "since": None, "error": None, "alerted": False,
                                         "total": 0, "ok": 0, "ok_since": None, "fails_episode": 0, "window": []}
            d["window"] = (d.get("window") or [])[-(DETECTOR_WINDOW - 1):] + [True]
            d["n"] += 1
            d["total"] += 1
            d["fails_episode"] = int(d.get("fails_episode") or 0) + 1
            d["ok"], d["ok_since"] = 0, None
            d["error"] = f"{type(error).__name__}: {error}"[:200]
            if d["since"] is None:
                d["since"] = now
            fails = sum(d["window"])
            if fails < DETECTOR_FAIL_AFTER or d["alerted"] or _disk_error(error):
                return
            d["alerted"] = True
            since, n, err, runs = d["since"], fails, d["error"], len(d["window"])
    if closing:
        _note({"kind": "detector_recovered", "sev": "info", "detector": name, "failures": n,
               "fp_key": f"detector_recovered|{name}",
               "detail": tr("{name} works again after failing {n} time(s)", name=name, n=n)})
        return
    _queue({"sev": "high", "kind": "detector_failed", "item": name,
            "detail": tr("{name} failed {n} of its last {m} runs ({error}): Arx keeps retrying it, and what it watches "
                         "is back in view as soon as it works again", name=name, n=n, m=runs, error=err),
            "why": tr("a detector that keeps failing is reported, never left silent"),
            "target": {"detector": name, "error": err},
            "fp_key": f"detector_failed|{name}|{_episode(since)}"})


def detectors_status() -> dict:
    """`failing`: fallos en la ventana; `alerted`: el episodio sigue abierto (doctor marca ✗ hasta que se cierre)."""
    with _lock:
        return {d["name"]: {"failing": sum(d.get("window") or []), "in_a_row": d["n"],
                            "alerted": bool(d["alerted"]), "since": _iso(d["since"]) if d["since"] else None,
                            "error": d["error"], "total": d["total"]}
                for d in _detectors.values() if d["n"] or d["total"]}


# ── errores apartados (05-B R7) ──────────────────────────────────────────────
def swallowed(where: str, error: BaseException) -> None:
    """Un `except Exception` que sigue sin decir nada lo anota aquí. Solo cuenta lo que no es del sistema: un OSError
    (un proceso que terminó, un fichero que se movió) es lo esperable al leer /proc o el disco; un TypeError, un
    KeyError o un AttributeError es un error del código que, apartado, no se veía. Sin cerrojo: se llama también desde
    manejadores de señal y en el camino de cada evento del gate."""
    if isinstance(error, OSError) or getattr(type(error), "expected", False) is True:
        return             # lo del sistema, o una situación conocida que quien la tiene ya reintenta y dice (SealUnavailable)
    _count_silenced(where, error)


def counted(where: str, error: BaseException) -> None:
    """0.1.2 (gatesign): como swallowed, también con un error del sistema que no debe pasar en silencio aunque se siga
    (el conjunto fijado sin sitio, ENOSPC; poner a ceros una llave sustituida que falló)."""
    _count_silenced(where, error)


# The folder of the package, as the compiled code names it (also inside the .pyz): a checkout under a folder with the
# same name does not count.
_ARX_CODE = os.path.dirname(os.path.dirname(counted.__code__.co_filename)) + os.sep


def _place(error: BaseException) -> str:
    """« (kshield:6445 < kguard:1971)»: dónde saltó, en el código de Arx, y quién lo llamó. Sin eso, el error de un hilo
    con cien pasos no dice cuál era."""
    at, tb = [], error.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        if code.co_filename.startswith(_ARX_CODE):
            at.append(f"{os.path.basename(code.co_filename).removesuffix('.py')}:{tb.tb_lineno}")
        tb = tb.tb_next
    return f" ({' < '.join(at[:-4:-1])})" if at else ""


def _count_silenced(where: str, error: BaseException) -> None:
    try:
        rec = _silenced.get(where)
        if rec is None:
            if len(_silenced) >= SILENCED_MAX:
                return
            rec = _silenced[where] = [0, "", 0.0]
        rec[0] += 1
        rec[1] = f"{type(error).__name__}: {error}"[:160] + _place(error)
        rec[2] = time.time()
    except Exception:  # noqa: BLE001 - contar nunca puede ser lo que falle
        pass


def keep(fn, *args, **kw) -> None:
    """El cuerpo de un hilo que no tiene quien lo relance: si falla, se cuenta (también un error del sistema: lo que era un
    vigía ya no lo es) y vuelve a empezar, más despacio si insiste. Acaba cuando `fn` acaba bien."""
    tries = 0
    while True:
        began = time.monotonic()
        try:
            fn(*args, **kw)
            return
        except Exception as err:  # noqa: BLE001 - se cuenta con el nombre del hilo
            counted(f"thread:{threading.current_thread().name}", err)
        tries = 1 if time.monotonic() - began >= KEEP_HEALTHY_S else tries + 1
        time.sleep(KEEP_WAITS_S[min(tries, len(KEEP_WAITS_S)) - 1])


def thread_died(died) -> None:
    """`threading.excepthook`: un hilo terminó por un error que nadie cogió. Se cuenta con su nombre, además de la traza que ya
    salía en el diario."""
    if died.exc_type is not SystemExit:
        counted(f"thread:{died.thread.name if died.thread else '?'}", died.exc_value or died.exc_type())
    threading.__excepthook__(died)


def silenced_status(limit: int = 10) -> dict:
    """{"total": veces, "where": {sitio: {"n", "error", "at"}}} con los `limit` sitios de más veces."""
    items = sorted(((k, list(v)) for k, v in list(_silenced.items())), key=lambda kv: (-kv[1][0], kv[0]))
    return {"total": sum(v[0] for _k, v in items),
            "where": {k: {"n": v[0], "error": v[1], "at": _iso(v[2]) if v[2] else None} for k, v in items[:limit]}}


def silenced_note(v: dict | None, gate: dict | None = None, dns: dict | None = None) -> str | None:
    """Una línea para `arx status` y `arx doctor`, o None si no hubo ninguno: lo del guardián (`v`, sus vitals) y, si se
    dan, lo que publican el gate y el vigía del DNS en su estado."""
    parts = []
    for who, st in ((None, (v or {}).get("silenced") if isinstance(v, dict) else None), ("gate", gate),
                    ("dns", dns)):
        if not isinstance(st, dict) or not int(st.get("total") or 0):
            continue
        where = st.get("where") or {}
        top = max(where.items(), key=lambda kv: int((kv[1] or {}).get("n") or 0))[0] if where else "?"
        n = int(st["total"])
        parts.append(tr("{n} unexpected error(s) set aside since start, most in {where}", n=n, where=top)
                     if who is None else
                     tr("the gate: {n} unexpected error(s) set aside, most in {where}", n=n, where=top)
                     if who == "gate" else
                     tr("the DNS watch: {n} unexpected error(s) set aside, most in {where}", n=n, where=top))
    return " · ".join(parts) or None


# ── el barrido entero (A3) ───────────────────────────────────────────────────
def sweep_failed(error: BaseException) -> str | None:
    """Un barrido falló. Devuelve el texto del aviso directo cuando toca (el tercero seguido), si no None."""
    with _lock:
        s = _sweep
        s["consecutive"] += 1
        s["total"] += 1
        s["error"] = f"{type(error).__name__}: {error}"[:200]
        if s["since"] is None:
            s["since"] = time.time()
        if s["consecutive"] < SWEEP_FAIL_AFTER or s["alerted"]:
            return None
        s["alerted"] = True
        n, err = s["consecutive"], s["error"]
    _note({"kind": "sweep_failed", "sev": "high", "failures": n, "error": err, "fp_key": "sweep_failed",
           "detail": tr("the guard's sweep failed {n} times in a row ({error}): Arx is not seeing this server",
                        n=n, error=err)})
    return tr("⚠ Arx: the sweep failed {n} times in a row ({error}). Arx is still running but is not seeing this "
              "server; see  journalctl -u arx -n 50  and  arx doctor", n=n, error=err)


def sweep_ok() -> str | None:
    """Un barrido terminó. Si venía de fallar, lo anota; devuelve el aviso de vuelta si hubo aviso de caída."""
    with _lock:
        s = _sweep
        if not s["consecutive"]:
            return None
        n, alerted = s["consecutive"], s["alerted"]
        s.update(consecutive=0, since=None, error=None, alerted=False)
    _note({"kind": "sweep_recovered", "sev": "info", "failures": n, "fp_key": "sweep_recovered",
           "detail": tr("the guard's sweep works again after {n} failed sweep(s)", n=n)})
    return tr("Arx: the sweep works again after {n} failed sweep(s).", n=n) if alerted else None


def sweep_status() -> dict:
    with _lock:
        s = dict(_sweep)
    return {"failing": s["consecutive"], "failures_total": s["total"], "error": s["error"],
            "since": _iso(s["since"]) if s["since"] else None}


# ── hilos de sensores (A2) ───────────────────────────────────────────────────
def register_sensor(name: str, health, restart, label: str | None = None) -> None:
    """`health()` → {"alive": bool, "idle_s": segundos sin actividad o None, "stale_s": desde cuánto es atasco o None,
    "error": texto o None}; `restart()` → True si volvió a arrancar. Lo registra el guardián al arrancar cada sensor."""
    with _lock:
        prev = _sensors.get(name) or {}
        _sensors[name] = {"health": health, "restart": restart, "label": label or name,
                          "fails": list(prev.get("fails") or []), "restarts": int(prev.get("restarts") or 0),
                          "down": bool(prev.get("down")), "next_try": 0.0, "healthy_since": time.monotonic(),
                          "state": "ok", "error": None, "idle_s": None, "down_since": prev.get("down_since")}


def check_sensors(now: float | None = None) -> None:
    """Cada barrido: lo muerto o atascado se relanza; lo que falla dos veces en una hora es `sensor_down`."""
    now = time.monotonic() if now is None else now
    with _lock:
        items = list(_sensors.items())
    for name, s in items:
        try:
            h = s["health"]() or {}
        except Exception as e:  # noqa: BLE001 - preguntar por la salud nunca tumba al guardián
            h = {"alive": False, "error": f"{type(e).__name__}: {e}"}
        idle, stale = h.get("idle_s"), h.get("stale_s")
        if h.get("deaf"):   # G1: hilo vivo pero sin suscripción (el kernel la negó): también es un fallo
            h = {**h, "alive": False, "error": h.get("error") or tr("its subscription was refused")}
        stuck = h.get("alive") and idle is not None and stale is not None and idle > stale
        s["idle_s"] = idle
        if h.get("alive") and not stuck:
            s["state"] = "down" if s["down"] else "ok"
            if s["down"] and now - s["healthy_since"] >= SENSOR_HEALTHY_S:
                s["down"] = False
                s["state"] = "ok"
                s["fails"].clear()
                _note({"kind": "sensor_recovered", "sev": "info", "sensor": name, "fp_key": f"sensor_recovered|{name}",
                       "detail": tr("the {name} sensor has been working for an hour again", name=s["label"])})
            continue
        s["healthy_since"] = now
        s["error"] = h.get("error") or (tr("stuck: no activity for {s} s", s=int(idle)) if stuck else
                                        tr("its thread stopped"))
        if now < s["next_try"]:
            s["state"] = "down" if s["down"] else "restarting"
            continue
        s["fails"] = [t for t in s["fails"] if now - t < SENSOR_FAILS_WINDOW_S] + [now]   # la pared atrás no borra fallos
        s["restarts"] += 1
        try:
            ok = bool(s["restart"]())
        except Exception as e:  # noqa: BLE001
            ok = False
            s["error"] = f"{s['error']}; {type(e).__name__}: {e}"[:200]
        wait = RESTART_BACKOFF_S[min(len(s["fails"]), len(RESTART_BACKOFF_S) - 1)]
        s["next_try"] = now + wait
        s["state"] = "restarted" if ok else "down"
        _note({"kind": "sensor_restarted" if ok else "sensor_restart_failed", "sev": "low" if ok else "med",
               "sensor": name, "error": s["error"], "fp_key": f"sensor_restarted|{name}",
               "detail": tr("the {name} sensor stopped ({error}) and was restarted", name=s["label"],
                            error=s["error"]) if ok else
               tr("the {name} sensor stopped ({error}) and could not be restarted", name=s["label"],
                  error=s["error"])})
        if len(s["fails"]) >= 2 and not s["down"]:
            s["down"] = True
            s["down_since"] = time.time()
            _queue({"sev": "high", "kind": "sensor_down", "item": name,
                    "detail": tr("the {name} sensor failed twice within an hour ({error}): until it holds, what it "
                                 "sees live is only seen at each sweep, or not at all", name=s["label"],
                                 error=s["error"]),
                    "why": tr("a sensor that dies or hangs is reported, never left silent"),
                    "target": {"sensor": name, "error": s["error"]},
                    "fp_key": f"sensor_down|{name}|{_episode(s['down_since'])}"})


def sensors_status() -> dict:
    with _lock:
        return {n: {"state": s["state"], "restarts": s["restarts"], "error": s["error"] if s["state"] != "ok" else None,
                    "idle_s": None if s["idle_s"] is None else int(s["idle_s"])}
                for n, s in _sensors.items()}


# ── disco (A1) ───────────────────────────────────────────────────────────────
# Revisión de la pista (R11, G4): «disco lleno» era un indicador único que cualquier escritura que salía bien borraba;
# con el disco casi lleno (caben las pequeñas, no la línea base) daba un `disk_full` alto cada dos barridos, o ninguno.
# Ahora va por ruta (config lleva qué rutas no se pudieron escribir y las quita cuando se vuelven a escribir). Desde la
# verificación (G-N4) el episodio acaba cuando no queda ninguna ruta pendiente durante DISK_CLOSE_S (no hace falta que
# sobre sitio: eso lo dice disk_low), y uno nuevo tras un «recuperado» avisa otra vez.
DISK_CLOSE_S = 300.0          # G-N4: «disco lleno» se cierra tras este tiempo sin nada pendiente de escribir
DISK_STALE_PATH_S = 600.0     # una ruta que no ha vuelto a fallar en este tiempo se olvida


def check_disk(path=None, now: float | None = None) -> None:
    """Cada barrido: sitio libre en el directorio de estado y si alguna escritura no cupo."""
    now = time.time() if now is None else now
    path = path or config.state_dir()
    try:
        v = os.statvfs(path)
        free, size = v.f_bavail * v.f_frsize, v.f_blocks * v.f_frsize
        ifree = v.f_favail if v.f_files else None
    except (OSError, AttributeError):
        free = size = ifree = None
    low_now = free is not None and (free < DISK_LOW_BYTES or (ifree is not None and ifree < DISK_LOW_INODES))
    back = free is not None and free >= 2 * DISK_LOW_BYTES and (ifree is None or ifree >= 2 * DISK_LOW_INODES)
    # G-N4 (0.1.2): una ruta que lleva DISK_STALE_PATH_S sin volver a fallar se olvida aunque quede poco sitio (lo que
    # espera en memoria se reintenta en cada vuelta y, si sigue sin caber, vuelve a fallar): con 400 MB libres y todo
    # escribiéndose bien, «disco lleno» no se cerraba nunca y doctor daba ✗ para siempre
    config.forget_unwritable(DISK_STALE_PATH_S, now)
    u = config.unwritable()
    pending = bool(u.get("paths"))
    with _lock:
        _disk.update(free=free, size=size, inodes_free=ifree, checked=now)
        was_low = _disk["low"]
        if low_now and not was_low:
            _disk["low"] = True
        elif was_low and back:
            _disk["low"] = False
        episode = _disk.get("episode")
        new_full = recovered = False
        if pending:
            _disk["clear_since"] = None
            if episode is None:
                # G-N4: cada episodio tras un «recuperado» avisa otra vez (antes, uno a menos de una hora se agrupaba
                # con el anterior en silencio aunque el registro ya hubiera dicho «recuperado»). Un disco que oscila
                # no avisa diez veces: el episodio solo se cierra tras DISK_CLOSE_S seguidos sin nada pendiente
                episode = _disk["episode"] = now
                new_full = True
        elif episode is not None:
            clear = _disk.get("clear_since")
            if clear is None:
                clear = _disk["clear_since"] = now
            if now - clear >= DISK_CLOSE_S:   # nada pendiente durante unos minutos: el poco sitio ya lo dice disk_low
                _disk["episode"], _disk["episode_last"], _disk["episode_end"] = None, episode, now
                _disk["clear_since"] = None
                recovered = True
        _disk["full_since"] = _disk.get("episode")
    if low_now and not was_low:
        _queue({"sev": "med", "kind": "disk_low", "item": str(path),
                "detail": tr("little room left where Arx keeps its state ({path}): {free} MB free", path=path,
                             free=int((free or 0) >> 20)),
                "why": tr("with the disk full Arx can no longer note what it does or sees: free space there"),
                "target": {"path": str(path), "free": free, "inodes_free": ifree},
                "fp_key": f"disk_low|{path}|{_episode(now)}"})
    if new_full:
        code = errno.errorcode.get(u.get("errno") or 0, "?")
        _queue({"sev": "high", "kind": "disk_full", "item": str(path),
                "detail": tr("Arx could not write its state ({code} on {file}): it keeps watching and acting, keeps "
                             "the newest incidents in memory and writes them when there is room again",
                             code=code, file=u.get("path")),
                "why": tr("with the disk full Arx can no longer note what it does or sees: free space there"),
                "target": {"path": str(path), "file": u.get("path"), "errno": code, "free": free,
                           "files": sorted(u.get("paths") or {})[:20]},
                "fp_key": f"disk_full|{path}|{_episode(episode)}"})
    if recovered:
        _note({"kind": "disk_recovered", "sev": "info", "fails": u.get("fails"), "fp_key": "disk_recovered",
               "detail": tr("Arx can write its state again")})


def disk_status() -> dict:
    with _lock:
        d = dict(_disk)
    u = config.unwritable()
    ep = d.get("episode")
    other = config.write_failures()
    return {"free": d["free"], "size": d["size"], "inodes_free": d["inodes_free"], "low": d["low"],
            "full": ep is not None or bool(u.get("paths")), "full_since": _iso(ep) if ep else None,
            "write_failures": u.get("fails") or 0, "files_pending": len(u.get("paths") or {}),
            "write_failed": {os.path.basename(k): errno.errorcode.get(v.get("errno") or 0, "?")
                             for k, v in sorted(other.items())[:10]},
            "write_failed_since": _iso(min(float(v["since"]) for v in other.values())) if other else None}


WRITE_FAIL_TELL_S = 3600
WRITE_FAIL_ALERT_S = 300   # N5: lo que sigue fallando 5 min…
WRITE_FAIL_ALERT_N = 3     # …y al menos 3 veces seguidas


def check_writes(now: float | None = None) -> None:
    """M5 (revisión): lo que Arx no pudo escribir por algo que no es el disco lleno (un disco que da EIO, un fichero
    con chattr +i). N5: un fallo suelto (el gate que se reinicia mientras el guardián escribe) solo queda en las
    constantes vitales; el aviso alto, si sigue fallando WRITE_FAIL_ALERT_S y al menos WRITE_FAIL_ALERT_N veces seguidas
    (un acierto lo borra), y otra vez cada hora mientras siga."""
    now = time.time() if now is None else now
    for path, e in sorted(config.write_failures().items()):
        if now - float(e.get("since") or now) < WRITE_FAIL_ALERT_S or int(e.get("fails") or 0) < WRITE_FAIL_ALERT_N:
            continue
        code = errno.errorcode.get(e.get("errno") or 0, "?")
        _queue({"sev": "high", "kind": "state_write_failed", "item": path,
                "detail": (tr("Arx could not write {file} ({code}) since {at}: it keeps it in memory and tries again on "
                              "every turn", file=path, code=code, at=_iso(e.get("since"))) if e.get("waits", True) else
                           tr("Arx could not write {file} ({code}) since {at}: it tries again each time it has to write it",
                              file=path, code=code, at=_iso(e.get("since")))),
                "why": tr("a failing disk or a file someone made immutable stops Arx from keeping what it sees"),
                "target": {"file": path, "errno": code, "fails": e.get("fails")},
                "fp_key": f"state_write_failed|{path}|{code}|{int(now // WRITE_FAIL_TELL_S)}"})


# ── estado corrupto (M8) ─────────────────────────────────────────────────────
def check_log_retention() -> None:
    """R4: la retención del registro borró un apartado de menos de 30 días: alguien puede estar llenándolo para empujar
    fuera las pruebas. Aviso medio (lo sellado ya lo dice en `log_rotated`)."""
    from arx.modules import logchain
    for ev in logchain.take_early_removals():
        files = ", ".join(ev.get("files") or [])
        _queue({"sev": "med", "kind": "log_flooded", "item": files,
                "detail": tr("the incident log retention had to remove {files} although it was less than {d} days "
                             "old: something is filling the log fast", files=files, d=logchain.RETENTION_EARLY_DAYS),
                "why": tr("what already reached the witness or an export is kept outside this server"),
                "target": {"files": ev.get("files")}, "fp_key": f"log_flooded|{files}"})
    _check_foreign_logs()


_foreign_reported: set[str] = set()
FOREIGN_CHECK_S = 600.0   # leer la primera línea de cada apartado cada barrido no hace falta: cada 10 min
_foreign_at: dict = {}


def _check_foreign_logs() -> None:
    """R-N5: un fichero con el patrón de los apartados del registro que no es de Arx (una copia del administrador, algo
    dejado ahí): ni se verifica como parte del registro ni lo borra la retención. Se dice una vez, por si no es de
    nadie que conozcas."""
    from arx.modules import logchain, response
    here, mono = _here(), time.monotonic()
    if here in _foreign_at and mono - _foreign_at[here] < FOREIGN_CHECK_S:
        return
    _foreign_at[here] = mono
    try:
        log = response._incidents_path()
        names = logchain.foreign_files(log)
    except (OSError, SystemExit):
        return
    for n in names:
        key = f"{log.parent}/{n}"
        if key in _foreign_reported:
            continue
        _foreign_reported.add(key)
        _queue({"sev": "low", "kind": "log_foreign_file", "item": n,
                "detail": tr("{name} in {dir} looks like a set-aside incident log but Arx did not write it: it is not "
                             "verified as part of the log and the retention never removes it", name=n, dir=log.parent),
                "why": tr("if you copied it there, move it elsewhere; if you did not, look at who did"),
                "target": {"file": str(log.parent / n)}, "fp_key": f"log_foreign_file|{n}"})


_corrupt_reported: set[str] = set()   # copias `*.corrupt-*` ya avisadas en este proceso (y su huella, en findings)


def check_state() -> None:
    """Lo que se encontró dañado: lo de este proceso, lo que dejó la CLI (R6: si la primera en leerlo era la CLI, el
    aviso se perdía) y cualquier copia `*.corrupt-*` nueva en los directorios de Arx."""
    check_log_retention()
    dirs = {}
    for kind in (config.state_dir, config.config_dir):
        try:
            d = kind().resolve()
            dirs[str(d)] = d
        except (OSError, SystemExit):
            continue
    for ev in config.take_run_rejected():   # N2: una copia en /run/arx/overlay que Arx no dejó
        _queue({"sev": "high", "kind": "run_overlay_refused", "item": ev.get("path"),
                "detail": tr("a copy of {path} in /run/arx/overlay was not left there by Arx (only its memory-only "
                             "state files go there): discarded without reading it", path=ev.get("path")),
                "why": tr("only root can write there: someone with root tried to slip a file past Arx"),
                "target": {"path": ev.get("path")}, "fp_key": f"run_overlay_refused|{ev.get('path')}|{ev.get('at')}"})
    events = config.take_corrupt_events() + config.take_corrupt_markers()
    for d in dirs.values():   # lo que nadie avisó (un proceso que murió antes, un marcador que no se pudo escribir)
        try:
            names = [n for n in os.listdir(d) if ".corrupt-" in n and not n.startswith(".")]
        except OSError:
            continue
        for n in names:
            if n not in _corrupt_reported:
                base = n.split(".corrupt-", 1)[0]
                events.append({"path": str(d / base), "aside": str(d / n), "restored": None,
                               "fail_closed": base in config.NO_AUTO_RESTORE})
    for ev in events:
        try:
            if str(os.path.realpath(os.path.dirname(str(ev.get("path"))))) not in dirs:
                continue   # de otro directorio de estado (solo pasa en las pruebas)
        except (OSError, TypeError):
            continue
        name = os.path.basename(str(ev.get("path")))
        aside = os.path.basename(str(ev.get("aside")))
        if aside in _corrupt_reported:
            continue
        _corrupt_reported.add(aside)
        closed = bool(ev.get("fail_closed"))
        if ev.get("kept"):
            path, bak = str(ev.get("path")), str(ev.get("path")) + ".bak"
            detail = tr("{name} is damaged or not written the way Arx reads it: Arx left it where it is and authorizes "
                        "nothing with it until it is right. To rebuild it from what self-protection holds:  sudo arx "
                        "protect revert  ·  or, if the copy is right:  sudo cp {bak} {path}", name=name, bak=bak,
                        path=path)
            if name == "accounts.json":
                detail += " " + _bak_diff_text(ev.get("bak_diff") or config.accounts_bak_diff(Path(path)))
        elif closed:
            path, bak = str(ev.get("path")), str(ev.get("path")) + ".bak"
            detail = tr("{name} was damaged: Arx did NOT go back to its previous copy on its own (it could bring back "
                        "a removed account or a revoked key) and authorizes nothing until it is fixed. If the copy is "
                        "right:  sudo cp {bak} {path}  ·  if not:  sudo arx account init <name>  ·  the damaged file "
                        "is kept as {aside}", name=name, bak=bak, path=path, aside=aside)
            if name == "accounts.json":
                detail += " " + _bak_diff_text(ev.get("bak_diff") or config.accounts_bak_diff(Path(path)))
        elif ev.get("restored"):
            detail = tr("{name} was damaged (a power cut or a full disk?): Arx went back to its previous copy; the "
                        "damaged file is kept as {aside}", name=name, aside=aside)
        elif ev.get("restored") is None:
            detail = tr("{name} was found damaged and set aside as {aside}", name=name, aside=aside)
        else:
            detail = tr("{name} was damaged and there was no copy to go back to: Arx starts that part empty; the "
                        "damaged file is kept as {aside}", name=name, aside=aside)
        _queue({"sev": "crit" if closed else "high", "kind": "state_corrupt", "item": name, "detail": detail,
                "why": tr("a state file Arx relies on was not what Arx wrote"),
                "target": {"path": ev.get("path"), "aside": ev.get("aside"), "restored": bool(ev.get("restored"))},
                "fp_key": f"state_corrupt|{aside}"})


def _bak_diff_text(diff: dict) -> str:
    """Verificación 0.1.2 (accounts.json): qué traería la copia, para decidir con datos si se restaura."""
    if not diff.get("bak"):
        return tr("There is no copy to go back to.")
    if not diff.get("known"):
        return tr("The copy is from {date}; Arx has no record of the accounts to compare it with: check it before "
                  "restoring it.", date=diff["bak"])
    parts = []
    if diff.get("revived"):
        parts.append(tr("it brings back accounts removed after it: {names}", names=", ".join(diff["revived"])))
    if diff.get("key"):
        parts.append(tr("it has an older key for: {names} (changed or revoked after the copy)",
                        names=", ".join(diff["key"])))
    if diff.get("role"):
        parts.append(tr("other role, status or permissions for: {names}", names=", ".join(diff["role"])))
    if diff.get("missing"):
        parts.append(tr("it lacks accounts created after it: {names}", names=", ".join(diff["missing"])))
    if not parts:
        return tr("The copy is from {date} and matches the accounts as Arx last wrote them ({known}).",
                  date=diff["bak"], known=diff["known"])
    return tr("The copy is from {date}; compared with the accounts as Arx last wrote them ({known}): {diff}.",
              date=diff["bak"], known=diff["known"], diff="; ".join(parts))


# ── la memoria del propio proceso ───────────────────────
CGROUP_ROOT = "/sys/fs/cgroup"
ARX_SLICE = "arx.slice"          # S1: las unidades de Arx, en su propio slice de primer nivel
LEGACY_SLICE = "system.slice"    # donde corre una unidad de Arx instalada antes, hasta que vuelve a arrancar
# los topes del cgroup que se comparan con los de la unidad (revisión A3, R4) y su propiedad en systemd
_CAP_FILES = {"high": "memory.high", "max": "memory.max", "swap_max": "memory.swap.max", "pids_max": "pids.max"}
_CAP_PROPS = {"high": "MemoryHigh", "max": "MemoryMax", "swap_max": "MemorySwapMax", "pids_max": "TasksMax"}
_PAGE_CAPS = ("high", "max", "swap_max")   # el núcleo los guarda en páginas (redondeados hacia abajo)


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return f.read(65536)
    except OSError:
        return None


def _cg_read(path: str) -> str | None:
    """Un fichero del árbol de cgroups, desde su copia (selfprotect._cg_text): un montaje encima no cambia lo que dice."""
    from arx.modules import selfprotect
    try:
        return selfprotect._cg_text(path, 65536)
    except OSError:
        return None


def own_cgroup(proc: str = "/proc/self/cgroup", root: str | None = None) -> str | None:
    """El directorio del cgroup v2 de este proceso (`0::/system.slice/arx.service`), o None (v1, fuera de Linux)."""
    text = _read(proc)
    for line in textlines(text or ""):
        if line.startswith("0::"):
            rel = line[3:].strip()
            if rel and "\n" not in rel and ".." not in rel.split("/"):
                return (root or CGROUP_ROOT) + rel
    return None


def _kv(text: str | None) -> dict[str, str]:
    out = {}
    for line in textlines(text or ""):
        parts = line.split()
        if len(parts) >= 2:
            out[parts[0]] = parts[1]
    return out


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _pressure(text: str | None) -> dict:
    """memory.pressure: {"some": {"avg10": .., "avg60": .., "total": µs}, "full": {...}}."""
    out: dict = {}
    for line in textlines(text or ""):
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        vals = {}
        for p in parts[1:]:
            k, _sep, v = p.partition("=")
            try:
                vals[k] = float(v) if k != "total" else int(v)
            except ValueError:
                continue
        out[parts[0]] = vals
    return out


def own_memory(cg: str | None = None) -> dict:
    """La memoria de este proceso según su cgroup: actual, anónima y de ficheros, los topes (memory.high y memory.max;
    None = sin tope), los eventos de tope alcanzado y la presión (PSI). Lo que no se pueda leer queda en None."""
    cg = cg or own_cgroup()
    out: dict = {"cgroup": cg, "current": None, "anon": None, "file": None, "high": None, "max": None,
                 "swap_max": None, "pids_max": None,
                 "events_high": None, "events_max": None, "oom_kill": None, "pressure": {}}
    if not cg:
        return out
    out["current"] = _int((_cg_read(f"{cg}/memory.current") or "").strip())
    stat = _kv(_cg_read(f"{cg}/memory.stat"))
    out["anon"], out["file"] = _int(stat.get("anon")), _int(stat.get("file"))
    for key, name in _CAP_FILES.items():
        raw = (_cg_read(f"{cg}/{name}") or "").strip()
        out[key] = None if raw in ("", "max") else _int(raw)
    ev = _kv(_cg_read(f"{cg}/memory.events"))
    out["events_high"], out["events_max"], out["oom_kill"] = (_int(ev.get("high")), _int(ev.get("max")),
                                                               _int(ev.get("oom_kill")))
    out["pressure"] = _pressure(_cg_read(f"{cg}/memory.pressure"))
    out["above"] = _caps_above(cg)
    return out


def _caps_above(cg: str) -> dict:
    """Revisión R6c: los topes de los cgroups de encima (system.slice…), que también limitan al guardián: {directorio:
    {clave: valor}}, del más cercano al de más arriba; solo los que tienen alguno (None = sin tope, no se guarda)."""
    out: dict = {}
    root = CGROUP_ROOT.rstrip("/")
    d = os.path.dirname(cg.rstrip("/"))
    while d.startswith(root + "/"):
        caps = {}
        for key, name in _CAP_FILES.items():
            raw = (_cg_read(f"{d}/{name}") or "").strip()
            if raw not in ("", "max") and _int(raw) is not None:
                caps[key] = _int(raw)
        if caps:
            out[d] = caps
        d = os.path.dirname(d)
    return out


def effective_caps(m: dict | None) -> dict:
    """El tope que de verdad tiene el guardián, por clave: el menor de su cgroup y de los de encima (None = sin tope)."""
    m = m or {}
    out = {}
    for key in _CAP_FILES:
        vals = [v for v in [m.get(key)] + [c.get(key) for c in (m.get("above") or {}).values()] if isinstance(v, int)]
        out[key] = min(vals) if vals else None
    return out


# ── glibc: arenas, umbral de mmap y malloc_trim ──────────────────────────────
M_TRIM_THRESHOLD, M_MMAP_THRESHOLD, M_ARENA_MAX = -1, -3, -8   # malloc.h de glibc
MALLOC_ARENAS = 2                # el principal y uno para los hilos (con el GIL apenas compiten por él)
MALLOC_MMAP_BYTES = 128 * 1024   # fijo: desactiva el umbral dinámico, que dejaba los búferes grandes en el montón
MALLOC_TRIM_S = 300.0
MALLOC_SETTLING_S = 180.0        # recién arrancado aún carga módulos (los que se importan al usarse): se recorta más
MALLOC_SETTLING_TRIM_S = 30.0    # a menudo, para que lo que deja compilarlos no se quede hasta el recorte siguiente
_malloc: dict = {"libc": None, "tuned": None, "at": None, "trims": 0, "released": 0, "last_released": 0}


def _glibc():
    """La libc del proceso si es glibc (mallopt, malloc_trim); None en otra (musl) o fuera de Linux."""
    if _malloc["libc"] is None:
        lib = False
        if sys.platform.startswith("linux"):
            try:
                h = ctypes.CDLL(None, use_errno=True)
                h.gnu_get_libc_version.restype = ctypes.c_char_p
                h.gnu_get_libc_version()
                h.mallopt.argtypes, h.mallopt.restype = [ctypes.c_int, ctypes.c_int], ctypes.c_int
                h.malloc_trim.argtypes, h.malloc_trim.restype = [ctypes.c_size_t], ctypes.c_int
                lib = h
            except (OSError, AttributeError):
                lib = False
        _malloc["libc"] = lib
    return _malloc["libc"] or None


def tune_malloc(arenas: int = MALLOC_ARENAS) -> bool:
    """Al arrancar, antes de los hilos: las arenas y umbrales fijos de mmap y de recorte. El guardián, con dos; el gate
    y su relevo, con una: su memoria está bloqueada (mlockall) y lo que cada arena retiene libre sigue contando."""
    lib = _glibc()
    if lib is None:
        _malloc["tuned"] = False
        return False
    ok = True
    for opt, val in ((M_ARENA_MAX, arenas), (M_MMAP_THRESHOLD, MALLOC_MMAP_BYTES),
                     (M_TRIM_THRESHOLD, MALLOC_MMAP_BYTES)):
        try:
            ok = lib.mallopt(opt, val) == 1 and ok
        except (OSError, ctypes.ArgumentError):
            ok = False
    _malloc["tuned"] = ok
    return ok


def _rss_anon() -> int | None:
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("RssAnon:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def trim_malloc(now: float | None = None, force: bool = False, up: float | None = None) -> int | None:
    """malloc_trim(0) cada MALLOC_TRIM_S (cada MALLOC_SETTLING_TRIM_S si el proceso lleva `up` segundos y aún se está
    asentando; o ya, con `force`): las páginas libres de todas las arenas vuelven al sistema. Devuelve los bytes de
    memoria anónima que bajó (None si no tocaba o no hay glibc)."""
    lib = _glibc()
    now = time.monotonic() if now is None else now
    every = MALLOC_SETTLING_TRIM_S if up is not None and up < MALLOC_SETTLING_S else MALLOC_TRIM_S
    if lib is None or (not force and _malloc["at"] is not None and now - _malloc["at"] < every):
        return None
    _malloc["at"] = now
    before = _rss_anon()
    try:
        lib.malloc_trim(0)
    except (OSError, ctypes.ArgumentError):
        return None
    after = _rss_anon()
    released = max(0, before - after) if before is not None and after is not None else 0
    with _lock:
        _malloc["trims"] += 1
        _malloc["released"] += released
        _malloc["last_released"] = released
    return released


def release_loading() -> int | None:
    """Al acabar de cargar los módulos: compilarlos (el paquete no lleva .pyc) deja libres decenas de MB que glibc
    retiene. Lo que quede en ciclos se recoge y las páginas libres vuelven al sistema; en el gate, antes de bloquear su
    memoria: después ya no se pueden devolver."""
    gc.collect()
    return trim_malloc(force=True)


def malloc_status() -> dict:
    with _lock:
        return {k: _malloc[k] for k in ("tuned", "trims", "released", "last_released")}


# La memoria propia, frente a su tope efectivo (el menor de memory.high y memory.max) y a la presión «full» (todas las
# tareas del cgroup esperando memoria).
MEM_WARN_RATIO = 0.70            # memoria anónima / tope: aviso
MEM_RESTART_RATIO = 0.85         # y reinicio ordenado
MEM_PRESSURE_WARN = 10.0         # % del último minuto con todo el cgroup esperando memoria: aviso
MEM_PRESSURE_RESTART = 30.0      # con la anónima ya por encima del aviso: reinicio (se está ahogando)
MEM_MIN_UPTIME_S = 600.0         # un proceso recién arrancado que ya está ahí: reiniciar no lo arregla (solo avisa)
MEM_RESTART_GAP_S = 900.0        # entre dos reinicios por memoria, como poco
MEM_RESTARTS_WINDOW_S = 6 * 3600.0
MEM_CLEAR_S = 1800.0             # sin problema tanto tiempo seguido: el episodio de aviso se cierra
MEM_CHECK_S = 10.0               # cada cuánto mira el hilo de la memoria (no depende del barrido: el ahogo lo frena)
MEM_HISTORY = "memory-restarts.json"
UINT64_MAX = (1 << 64) - 1
_started = time.monotonic()
_mem: dict = {"reading": None, "level": "ok", "reason": None, "episode": None, "clear_since": None, "pending": None,
              "held": None, "episode_sev": None}
_caps: dict = {"unit": None, "first": None, "told": set(), "asked": None, "above": {}}
UNIT_CAPS_RETRY_S = 300.0        # sin respuesta de systemd (un contenedor sin él), no se le vuelve a preguntar antes


def clock() -> float:
    """El reloj de las ventanas de reinicio: el del arranque del sistema (cuenta la suspensión y no salta con la hora de
    pared). Fuera de Linux, el monotónico."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


def boot_id() -> str:
    return (_read("/proc/sys/kernel/random/boot_id") or "").strip()


def memory_limit(m: dict | None) -> int | None:
    """El tope efectivo: el menor de memory.high y memory.max, de su cgroup y de los de encima (None = sin tope)."""
    eff = effective_caps(m)
    caps = [v for v in (eff.get("high"), eff.get("max")) if isinstance(v, int) and v > 0]
    return min(caps) if caps else None


def _full60(m: dict | None) -> float:
    try:
        return float((((m or {}).get("pressure") or {}).get("full") or {}).get("avg60") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def memory_level(m: dict | None) -> tuple[str, str | None]:
    """("ok" | "warn" | "restart", por qué: "anon" | "pressure" | None) de una lectura de `own_memory`."""
    m = m or {}
    limit, anon, full = memory_limit(m), m.get("anon"), _full60(m)
    ratio = anon / limit if isinstance(anon, int) and limit else None
    if ratio is not None and ratio >= MEM_RESTART_RATIO:
        return "restart", "anon"
    if ratio is not None and ratio >= MEM_WARN_RATIO and full >= MEM_PRESSURE_RESTART:
        return "restart", "pressure"
    if ratio is not None and ratio >= MEM_WARN_RATIO:
        return "warn", "anon"
    if full >= MEM_PRESSURE_WARN:
        return "warn", "pressure"
    return "ok", None


def _mb(v) -> int:
    return int((v or 0) / 1_000_000)


def memory_text(m: dict | None) -> str:
    """«la memoria del guardián: 300 MB de su tope de 402 MB · espera a la memoria el 40 % del tiempo»."""
    m = m or {}
    parts = [tr("the guard's memory: {used} MB of its {cap} MB cap", used=_mb(m.get("anon")),
                cap=_mb(memory_limit(m)))] if memory_limit(m) and m.get("anon") is not None else \
        [tr("the guard's memory: {used} MB", used=_mb(m.get("anon")))]
    full = _full60(m)
    if full >= 1.0:
        parts.append(tr("it waits for memory {p} % of the time", p=round(full)))
    note = _lowered_note(m)
    if note:
        parts.append(note)
    return " · ".join(parts)


# ── el tope, el de la unidad (revisión A3) ──────────────────────────────────
# Root puede escribir memory.high o memory.max del cgroup sin pasar por systemd (sin drop-in que vigilar). Un tope más
# bajo que el de la unidad no es la memoria del guardián: es un aviso crítico, y se repone el de la unidad.
def _unit_caps(unit: str = "arx.service") -> dict | None:
    """Los topes que systemd tiene para la unidad (MemoryHigh, MemoryMax, MemorySwapMax, TasksMax; None = sin tope),
    por su socket privado de D-Bus (sin procesos). None si no contesta."""
    try:
        from arx import sdbus
        got = sdbus.show_many((unit,), tuple(_CAP_PROPS.values()))
    except Exception:  # noqa: BLE001
        return None
    props = (got or {}).get(unit)
    if not isinstance(props, dict):
        return None
    out = {}
    for key, prop in _CAP_PROPS.items():
        try:
            n = int(props.get(prop))
        except (TypeError, ValueError):
            continue
        out[key] = None if n >= UINT64_MAX else n
    return out if "high" in out and "max" in out else None


def _page() -> int:
    try:
        return int(os.sysconf("SC_PAGESIZE")) or 4096
    except (ValueError, OSError, AttributeError):
        return 4096


def _norm(key: str, v):
    """Como lo guarda el núcleo: los topes de memoria, en páginas enteras (revisión R3)."""
    if isinstance(v, int) and key in _PAGE_CAPS:
        return v - v % _page()
    return v


def _lower(cur, want, key: str = "high") -> bool:
    """¿El tope de ahora (`cur`; None = sin tope) es más bajo que el que debe ser (`want`)?"""
    return isinstance(cur, int) and (want is None or cur < _norm(key, want))


def _cap_text(key: str, v) -> str:
    if v is None:
        return "∞"
    return f"{_mb(v)} MB" if key in _PAGE_CAPS else str(v)


def check_caps(m: dict, unit_caps=None, slice_caps=None) -> dict:
    """Los topes de ahora frente a los de la unidad (o, sin respuesta de systemd, los primeros que vio este proceso), los
    de los cgroups de encima frente a los de su unidad (R6c) y el efectivo frente al que instala Arx (R6a). Devuelve la
    lectura con lo repuesto."""
    m = _check_own_caps(m, unit_caps)
    m = _check_caps_above(m, slice_caps)
    _check_factory_caps(m)
    # lo que escribe kubelet es de system.slice: solo cuenta mientras el guardián aún corre ahí
    legacy = LEGACY_SLICE in str(m.get("cgroup") or "").split("/")
    who = effective_slice_writer() if m.get("above") is not None and legacy else None
    if not who:
        _slice_writer["told"] = None   # se fue: si vuelve a aparecer, se vuelve a decir
    elif _slice_writer["told"] != who:   # aparece un escritor que exime topes de los slices: alto, y por qué
        _slice_writer["told"] = who
        _queue({"sev": "high", "kind": "self_tamper", "item": "system.slice",
                "detail": tr("{who} writes memory.max and pids.max of system.slice outside systemd: Arx warns about them "
                             "but neither puts them back nor protects them in the kernel; the rest, and the guard's own "
                             "limits, as always", who=who),
                "why": tr("a cgroup above the guard limits it too; with kubelet's systemd cgroup driver Arx would "
                          "compare, put back and protect it"),
                "fp_key": f"self_tamper|slicewriter|{who}"})
    return m


def _size(text: str):
    """«384M», «256», «infinity» (como los escribe systemd en una unidad) → bytes o número; None sin tope."""
    text = (text or "").strip()
    if text in ("", "infinity"):
        return None
    mult = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}.get(text[-1:].upper())
    try:
        return int(float(text[:-1]) * mult) if mult else int(text)
    except ValueError:
        return None


_factory: list = [None]


def factory_caps() -> dict:
    """Los topes que instala Arx en arx.service (los de service.unit_text): {clave: valor}; los que no pone, None."""
    if _factory[0] is None:
        out: dict = {k: None for k in _CAP_FILES}
        try:
            from arx.modules import service
            text = service.unit_text("/usr/bin/arx")
        except Exception as _err:  # noqa: BLE001
            swallowed("vitals.factory_caps", _err)
            return dict(out)
        props = {prop: key for key, prop in _CAP_PROPS.items()}
        for line in textlines(text):
            k, _, v = line.partition("=")
            if k.strip() in props:
                out[props[k.strip()]] = _size(v)
        _factory[0] = out
    return dict(_factory[0])


def cap_lowered(m: dict | None) -> bool:
    """¿El tope efectivo de memoria del guardián está por debajo del que instala Arx?"""
    return _lowered_note(m) is not None


def _lowered_note(m: dict | None) -> str | None:
    """«su tope está por debajo de los 402 MB que pone Arx: lo bajaron», si el tope efectivo de memoria es más bajo que
    el que instala Arx (revisión R6a: un reinicio por memoria con el tope bajado no es que Arx crezca)."""
    fac = factory_caps()
    want = [v for v in (fac.get("high"), fac.get("max")) if isinstance(v, int)]
    lim = memory_limit(m)
    if not want or lim is None or lim >= _norm("high", min(want)):
        return None
    return tr("its cap is below the {cap} MB Arx installs: it was lowered", cap=_mb(min(want)))


SLICE_WRITER_S = 60.0
_slice_writer: dict = {"at": float("-inf"), "who": None, "told": None}


SLICE_WRITER_KEYS = ("max", "pids_max")   # lo que kubelet escribe en system.slice (system-reserved): memory.max y pids.max


def _root_only(path: str) -> bool:
    """¿El fichero y cada directorio por encima son de root y nadie más puede escribirlos? (un /tmp/kubelet, no)"""
    try:
        p = os.path.realpath(path)
        while True:
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
            up = os.path.dirname(p)
            if up == p:
                return True
            p = up
    except OSError:
        return False


def _kubelet_driver(pid: str, proc: str) -> str | None:
    """El driver de cgroups de un kubelet, dicho por él: --cgroup-driver, o cgroupDriver en su --config (un fichero
    solo de root). None si no lo dice: no se supone (revisión N1)."""
    raw = _read(f"{proc}/{pid}/cmdline") or ""
    args = [a for a in raw.split("\0") if a]
    conf = None
    for i, a in enumerate(args):
        for flag in ("--cgroup-driver", "--config"):
            if a == flag and i + 1 < len(args):
                val = args[i + 1]
            elif a.startswith(flag + "="):
                val = a.split("=", 1)[1]
            else:
                continue
            if flag == "--cgroup-driver":
                return val.strip() or None
            conf = val
    if not conf or not _root_only(conf):
        return None
    for line in textlines(_read(conf) or ""):
        k, _, v = line.strip().partition(":")
        if k.strip() == "cgroupDriver":
            return v.strip().strip("\"'") or None
    return None


DPKG_STATUS = "/var/lib/dpkg/status"
DPKG_INFO = "/var/lib/dpkg/info"
_kubelet_pkg: dict = {"sig": None, "ok": False}
_kubelet_here: dict = {"sig": None, "ok": False}


def kubelet_installed(status_path: str | None = None) -> bool:
    """¿Hay un paquete kubelet instalado? De la base de paquetes (el estado de dpkg, o rpmdb.sqlite), sin procesos
    (vale en el gate) y no por que exista un fichero llamado kubelet (revisión R1 de rendimiento3). Se lee otra vez solo
    si la base cambió: el gate lo pregunta en cada repaso."""
    from arx.modules import pkgseal, rpmdb, statsig
    path = status_path or DPKG_STATUS
    dpkg = statsig.settling_at(path)
    try:
        sig = (path, dpkg) if dpkg else rpmdb.generation()    # None: rpm acaba de escribir, y no se guarda nada
        if sig and _kubelet_here["sig"] == sig:
            return _kubelet_here["ok"]
        if dpkg:
            ok = any(rec.get("name") == "kubelet" for rec in pkgseal.read_status(path).values())
        else:
            d = rpmdb.db()
            ok = d is not None and d.header_of("kubelet") is not None
    except Exception:  # noqa: BLE001 - sin base que leer, no hay paquete que lo diga
        return False
    _kubelet_here.update(sig=sig, ok=ok)
    return ok


def seal_stamp() -> int | None:
    """La hora del sello de pkgseal (lo que cambia cuando verifica una versión nueva), o None."""
    from arx.modules import pkgseal
    try:
        return os.stat(pkgseal._path()).st_mtime_ns
    except OSError:
        return None


def kubelet_package_file(exe: str, status_path: str | None = None, info_dir: str | None = None) -> bool:
    """¿`exe` es el fichero del paquete kubelet, tal como lo instaló, y ese paquete lo verificó pkgseal contra el índice
    firmado? (revisión R1b: la base de dpkg o rpm la puede editar root; lo que vale es el sello). dpkg: el paquete
    «signed» en el sello, su kubelet.md5sums el sellado y el md5 de `exe` el de esa lista; rpm: `rpmtrust.intact`, la
    cabecera instalada verificada con las llaves fijadas (la que dnf importó de pkgs.k8s.io, cuando alguien con cuenta
    la acepta) y el resumen de `exe` el de esa cabecera. Sin procesos. En caché mientras no cambien el fichero ni el
    sello."""
    from arx.modules import pkgseal, statsig
    try:
        st = os.stat(exe)
    except OSError:
        return False
    sig = (exe, statsig.settling(st), seal_stamp())
    if _kubelet_pkg["sig"] == sig:
        return _kubelet_pkg["ok"]
    ok = False
    status_path = status_path or DPKG_STATUS
    if os.path.exists(status_path):
        # dpkg: el paquete «signed» en el sello (verificado contra un índice firmado por una llave fijada; la de
        # pkgs.k8s.io, cuando alguien con cuenta la acepta), su .md5sums el sellado y el md5 de `exe` el de esa lista
        info = info_dir or DPKG_INFO
        names = [n for n in (os.listdir(info) if os.path.isdir(info) else [])
                 if n.split(":", 1)[0].removesuffix(".md5sums") == "kubelet" and n.endswith(".md5sums")]
        rel = exe.lstrip("/")
        for n in names if pkgseal.origin("kubelet") == "signed" else []:
            if pkgseal.manifest_ok("kubelet", os.path.join(info, n)) is not True:
                continue   # la lista no es la que selló pkgseal
            for line in textlines(_read(os.path.join(info, n)) or ""):
                digest, _, path = line.partition("  ")
                if path.strip() == rel:
                    ok = _file_digest(exe, "md5") == digest.strip()
                    break
    else:
        # rpm (revisión H6 de pkgtofu): pkgseal no guarda registros de paquetes aquí; lo que vale es la cabecera
        # instalada, verificada con las llaves fijadas, y el resumen de `exe` en ella (rpmtrust.intact hace las dos)
        try:
            from arx.modules import rpmtrust
            ok = rpmtrust.intact(exe, "kubelet") is True
        except Exception:  # noqa: BLE001
            ok = False
    _kubelet_pkg.update(sig=sig, ok=ok)
    return ok


def _file_digest(path: str, algo: str) -> str | None:
    import hashlib

    from arx.modules import fusefence
    try:
        h = hashlib.new(algo)
        with fusefence.proc_open(path) as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, ValueError):
        return None


def _real_kubelet(pid: str, proc: str) -> bool:
    """Un kubelet de verdad, no un proceso con ese nombre (revisiones N1 y R1): de root, su ejecutable el del paquete
    kubelet tal como lo instaló (de la base de paquetes) y solo de root, y en el cgroup de kubelet.service. Un proceso
    renombrado (prctl) o una unidad hecha a mano con otro programa no pasan."""
    status = _kv((_read(f"{proc}/{pid}/status") or "").replace(":\t", " ").replace(":", " "))
    if status.get("Uid") != "0":
        return False
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return False
    cg = next((ln[3:].strip() for ln in textlines(_read(f"{proc}/{pid}/cgroup") or "") if ln.startswith("0::")),
              None)
    if cg != "/system.slice/kubelet.service":
        return False
    if exe.endswith(" (deleted)"):
        # rev-firmas (H3): sigue en marcha con el binario de antes de una actualización: cuenta si es el que se verificó
        # de la versión anterior (su md5, del registro sellado), y se dice que hay que reiniciarlo
        return _stale_kubelet(pid, proc, exe[:-len(" (deleted)")]) is not None
    from arx.modules import exeid
    return _root_only(exe) and kubelet_package_file(exe) and not exeid.another(int(pid), exe, proc)


_kubelet_stale: dict = {}   # pid → (versión anterior, ruta): un kubelet que corre con su binario ya sustituido


def _kubelet_ident(pid: str, proc: str) -> tuple:
    """(pid, comienzo, inodo del ejecutable): el mismo proceso con el mismo binario (un pid reutilizado es otro)."""
    from arx.modules import fusefence
    stat_line = _read(f"{proc}/{pid}/stat") or ""
    fields = stat_line.rpartition(")")[2].split()
    start = fields[19] if len(fields) > 19 else None
    try:
        ino = fusefence.proc_stat(f"{proc}/{pid}/exe").st_ino
    except OSError:
        ino = None
    return str(pid), start, ino


def _stale_kubelet(pid: str, proc: str, path: str) -> str | None:
    """La versión anterior de kubelet si `pid` corre el binario de esa versión (verificada contra la firma) que ya se
    sustituyó; None si no lo es o no se puede saber. rev-firmas2: el md5 del binario (decenas de MB), una vez por
    proceso, binario y md5 sellado de la versión anterior; no en cada vuelta."""
    from arx.modules import pkgseal
    try:
        prev = pkgseal.previous_file("kubelet", path)
    except Exception:  # noqa: BLE001
        prev = None
    if prev is None or not _root_only(os.path.dirname(path) or "/"):
        return None
    key = ("seen", _kubelet_ident(pid, proc), prev[0])
    if key not in _kubelet_stale:   # /proc/<pid>/exe abre el fichero que ya no está
        got = _file_digest(f"{proc}/{pid}/exe", "md5")
        if got is None:
            return None             # no se pudo leer: se vuelve a mirar la próxima vez
        _kubelet_stale[key] = got == prev[0]
    if not _kubelet_stale[key]:
        return None
    _kubelet_stale[str(pid)] = (prev[1], path)
    return prev[1]


KUBELET_PROCS = "system.slice/kubelet.service/cgroup.procs"


def _kubelet_pids(proc: str) -> list[str]:
    """Los procesos entre los que buscar al kubelet: los de su cgroup, si se puede leer el árbol v2 del sistema; si no,
    todos."""
    if proc == "/proc":
        from arx import cgroupfs
        try:
            tree = cgroupfs.Root()
        except OSError:
            tree = None
        if tree is not None:
            try:
                return tree.read(KUBELET_PROCS).decode("ascii").split()
            except FileNotFoundError:
                return []        # el árbol se ve y el servicio no está en marcha
            except (OSError, ValueError):
                pass
            finally:
                tree.close()
    return [p for p in os.listdir(proc) if p.isdigit()] if os.path.isdir(proc) else []


def check_kubelet(proc: str = "/proc") -> None:
    """En el guardián: un kubelet que sigue en marcha con el binario de su versión anterior (ya sustituido por una
    actualización) se dice una vez, para que se reinicie (rev-firmas H3)."""
    for pid in _kubelet_pids(proc):
        if (_read(f"{proc}/{pid}/comm") or "").strip() != "kubelet":
            continue
        try:
            exe = os.readlink(f"{proc}/{pid}/exe")
        except OSError:
            continue
        if not exe.endswith(" (deleted)"):
            continue
        status = _kv((_read(f"{proc}/{pid}/status") or "").replace(":\t", " ").replace(":", " "))
        cg = next((ln[3:].strip() for ln in textlines(_read(f"{proc}/{pid}/cgroup") or "") if ln.startswith("0::")),
                  None)
        if status.get("Uid") != "0" or cg != "/system.slice/kubelet.service":
            continue
        path = exe[:-len(" (deleted)")]
        ident = _kubelet_ident(pid, proc)
        if _kubelet_stale.get(("told", ident)):
            continue   # ya dicho: ni se vuelve a mirar
        prev = _stale_kubelet(pid, proc, path) or "?"
        key = f"kubelet_stale|{pid}|{ident[1] or 0}"
        _kubelet_stale[("told", ident)] = True
        _queue({"sev": "med", "kind": "kubelet_stale", "item": key,
                "detail": tr("kubelet (pid {pid}) still runs the program of its previous version ({prev}), replaced "
                             "by the update: restart it so it runs the installed one", pid=pid, prev=prev),
                "why": tr("until it restarts, the kubelet that runs is not the one installed:  systemctl restart "
                          "kubelet"),
                "target": {"pid": int(pid), "file": path}, "fp_key": key})


def slice_mode(cfg: dict | None = None) -> str:
    """`protect.slice_writer`: «auto» (un kubelet de verdad con el driver cgroupfs), «kubelet» (lo dice quien tiene
    cuenta) o «none» (nunca). Aflojarlo pide cuenta; el gate lo lee de la configuración que tiene por buena."""
    if cfg is None:
        try:
            cfg = config.load_config()
        except (OSError, SystemExit, ValueError):
            cfg = {}
    mode = ((cfg or {}).get("protect") or {}).get("slice_writer")
    if mode in ("auto", "kubelet", "none"):
        return mode
    return "auto" if kubelet_installed() else "none"   # por omisión: sin paquete kubelet, nadie


def slice_writer(proc: str = "/proc", now: float | None = None, mode: str | None = None) -> str | None:
    """Quien escribe de forma legítima y estable los topes de system.slice sin pasar por systemd: kubelet con el driver
    cgroupfs (su reserva para el sistema, system-reserved, sobre /system.slice). Con él, memory.max y pids.max de los
    slices de encima se avisan pero no se reponen ni se guardan en el núcleo (pelearían con kubelet cada 10 s);
    memory.high y memory.swap.max, como siempre, y los topes del propio guardián también. Con el driver systemd,
    kubelet pasa por pid 1 y no hace falta. None si nadie. Lo automático se mira como mucho cada SLICE_WRITER_S, y otra
    vez en cuanto cambia el sello de pkgseal (un kubelet recién actualizado cuenta en cuanto se verifica su versión)."""
    mode = slice_mode() if mode is None else mode
    if mode == "none":
        return None
    if mode == "kubelet":
        return "kubelet (protect.slice_writer)"
    now = time.monotonic() if now is None else now
    seal = seal_stamp()
    if 0 <= now - _slice_writer["at"] < SLICE_WRITER_S and _slice_writer.get("seal") == seal:
        return _slice_writer["who"]
    who = None
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        if (_read(f"{proc}/{pid}/comm") or "").strip() != "kubelet":
            continue
        if _real_kubelet(pid, proc) and _kubelet_driver(pid, proc) == "cgroupfs":
            who = "kubelet (cgroupfs)"
            break
    _slice_writer.update(at=now, who=who, seal=seal)
    return who


SLICE_GATE_S = 60.0
_slice_gate: dict = {"at": float("-inf"), "who": None}


def effective_slice_writer(now: float | None = None) -> str | None:
    """En el guardián (revisión R2 de rendimiento3): lo que dice el gate, de su configuración buena y su detección (la
    misma que decide el núcleo), no el config.json del disco. Con un gate que manda y no contesta, nadie (se repone
    como siempre). Sin gate, lo de aquí. Se pregunta como mucho cada SLICE_GATE_S, salvo si lo que dijo el gate era de
    otro sello de pkgseal que el de ahora (`slice_seal`): entonces otra vez, hasta que el gate lo diga con este."""
    now = time.monotonic() if now is None else now
    if 0 <= now - _slice_gate["at"] < SLICE_GATE_S and _slice_gate.get("seal") in (None, seal_stamp()):
        return _slice_gate["who"]
    who, said = None, None
    try:
        from arx import accounts
        from arx.modules import selfprotect
        st = selfprotect.gate_status()
        if isinstance(st, dict) and "slice_writer" in st:
            who, said = st.get("slice_writer") or None, st.get("slice_seal")
        elif st is None and (accounts.gate_was_ruling() or accounts.governed()):   # R2b: con cuentas, nunca el disco
            who = None
        else:
            who = slice_writer()
    except Exception as _err:  # noqa: BLE001
        swallowed("vitals.effective_slice_writer", _err)
    _slice_gate.update(at=now, who=who, seal=said)
    return who


def _check_caps_above(m: dict, slice_caps=None) -> dict:
    """R6c: los topes de los cgroups de encima (system.slice…) frente a los de su unidad, por sdbus. Uno más bajo que el
    de su unidad: crítico (una vez por valor) y se repone. Solo se pregunta a systemd por los que tienen algún tope."""
    above = m.get("above") or {}
    if not above:
        return m
    slice_caps = _unit_caps if slice_caps is None else slice_caps
    m = dict(m)
    m["above"] = {d: dict(c) for d, c in above.items()}
    for d, caps in m["above"].items():
        unit = os.path.basename(d)
        st = _caps["above"].setdefault(unit, {"caps": None, "asked": None})
        known = st["caps"]
        stale = known is None or any(caps.get(k) != _norm(k, known.get(k)) for k in caps)
        if stale and (known is not None or st["asked"] is None
                      or not 0 <= time.monotonic() - st["asked"] < UNIT_CAPS_RETRY_S):
            st["asked"] = time.monotonic()
            fresh = slice_caps(unit)
            if fresh is not None:
                known = st["caps"] = fresh
        if known is None:
            continue    # sin systemd no se sabe qué debería tener: nada con qué comparar
        for key, cur in list(caps.items()):
            if not _lower(cur, known.get(key), key):
                continue
            name = f"{unit}/{_CAP_FILES[key]}"
            writer = effective_slice_writer() if key in SLICE_WRITER_KEYS and unit == LEGACY_SLICE else None
            if writer:   # lo escribe kubelet (cgroupfs) fuera de systemd: se dice, sin
                # reponer ni pelear con él; memory.high y memory.swap.max no los escribe: esos, como siempre
                tag = ("writer", name, cur)
                if tag not in _caps["told"]:
                    _caps["told"].add(tag)
                    _queue({"sev": "med", "kind": "self_tamper", "item": name,
                            "detail": tr("the limit {file} above the guard is lower than its unit ({cur} instead of "
                                         "{want}); {who} writes it outside systemd, so Arx does not put it back",
                                         file=name, cur=_cap_text(key, cur), want=_cap_text(key, known.get(key)),
                                         who=writer),
                            "why": tr("a cgroup above the guard limits it too; with kubelet's systemd cgroup driver Arx "
                                      "would compare, put back and protect it"),
                            "target": {"file": os.path.join(d, _CAP_FILES[key]), "found": cur, "unit": known.get(key)},
                            "fp_key": f"self_tamper|memcap-writer|{name}|{cur}"})
                continue
            tag = (name, cur)
            if tag not in _caps["told"]:
                _caps["told"].add(tag)
                _queue({"sev": "crit", "kind": "self_tamper", "item": name,
                        "detail": tr("the guard's limit {file} was lowered outside systemd: {cur} instead of {want}; "
                                     "Arx puts the unit's value back", file=name, cur=_cap_text(key, cur),
                                     want=_cap_text(key, known.get(key))),
                        "why": tr("a cgroup above the guard limits it too: a lower limit there slows it down, makes it "
                                  "restart or leaves it without threads; nothing of Arx writes it: look at who did"),
                        "target": {"file": os.path.join(d, _CAP_FILES[key]), "found": cur, "unit": known.get(key)},
                        "fp_key": f"self_tamper|memcap|{name}|{cur}"})
            try:
                kernel_set(os.path.join(d, _CAP_FILES[key]), "max" if known.get(key) is None else known[key])
                if known.get(key) is None:
                    caps.pop(key, None)
                else:
                    caps[key] = _norm(key, known[key])
            except OSError:
                pass
    return m


def _check_factory_caps(m: dict) -> None:
    """R6a: el tope que systemd da al guardián (el de su unidad y los de las de encima) frente al que instala Arx. Más
    bajo: aviso medio, una vez por valor, con o sin autoprotección. No se repone: es de systemd, y quien lo bajó a
    propósito lo ve dicho."""
    unit = _caps["unit"]
    if unit is None:
        return    # sin systemd no hay unidad que comparar
    fac = factory_caps()
    for key, name in _CAP_FILES.items():
        cur, where = unit.get(key), "arx.service"
        for u, st in _caps["above"].items():
            v = (st.get("caps") or {}).get(key)
            if isinstance(v, int) and (cur is None or v < cur):
                cur, where = v, u
        if not _lower(cur, fac.get(key), key):
            continue
        tag = ("factory", key, cur, where)
        if tag in _caps["told"]:
            continue
        _caps["told"].add(tag)
        _queue({"sev": "med", "kind": "self_tamper", "item": f"{where}/{name}",
                "detail": tr("the guard's limit {file} is lower than the one Arx installs: {cur} instead of {want} "
                             "({where}, in systemd); Arx leaves it as it is", file=name, cur=_cap_text(key, cur),
                             want=_cap_text(key, fac.get(key)), where=where),
                "why": tr("with a lower limit the guard can restart over and over because of its memory, or run out "
                          "of threads; if nobody lowered it on purpose: systemctl show {where}", where=where),
                "target": {"file": name, "unit": where, "found": cur, "arx": fac.get(key)},
                "fp_key": f"self_tamper|factorycap|{where}|{name}|{cur}"})


def _check_own_caps(m: dict, unit_caps=None) -> dict:
    """Los topes del cgroup del guardián frente a los de su unidad (o, sin respuesta de systemd, los primeros que vio
    este proceso). Uno más bajo: aviso crítico (una vez por valor) y se repone el de la unidad."""
    unit_caps = _unit_caps if unit_caps is None else unit_caps
    if _caps["first"] is None and (m.get("high") is not None or m.get("max") is not None):
        _caps["first"] = {k: m.get(k) for k in _CAP_FILES}
    known = _caps["unit"]
    asked = _caps.get("asked")
    if (known is None or any(k in known and m.get(k) != _norm(k, known.get(k)) for k in _CAP_FILES)) and \
            (known is not None or asked is None or not 0 <= time.monotonic() - asked < UNIT_CAPS_RETRY_S):
        _caps["asked"] = time.monotonic()
        fresh = unit_caps()
        if fresh is not None:
            known = _caps["unit"] = fresh
    want = known or _caps["first"] or {}
    if not any(k in want and _lower(m.get(k), want.get(k), k) for k in _CAP_FILES):
        return m
    m = dict(m)
    for key, name in _CAP_FILES.items():
        cur = m.get(key)
        if key not in want or not _lower(cur, want.get(key), key):
            continue
        tag = (key, cur)
        if tag not in _caps["told"]:
            _caps["told"].add(tag)
            _queue({"sev": "crit", "kind": "self_tamper", "item": name,
                    "detail": tr("the guard's limit {file} was lowered outside systemd: {cur} instead of {want}; Arx "
                                 "puts the unit's value back", file=name, cur=_cap_text(key, cur),
                                 want=_cap_text(key, want.get(key))),
                    "why": tr("a lower limit than the unit's slows the guard down, makes it restart or leaves it "
                              "without threads; nothing of Arx writes it: look at who did"),
                    "target": {"file": name, "found": cur, "unit": want.get(key)},
                    "fp_key": f"self_tamper|memcap|{name}|{cur}"})
        if m.get("cgroup"):
            try:
                kernel_set(os.path.join(m["cgroup"], name), "max" if want.get(key) is None else want[key])
                m[key] = _norm(key, want.get(key))
            except OSError:
                pass
    return m


def _history(now: float | None = None) -> list[dict]:
    """Los reinicios por memoria de la ventana: del mismo arranque del sistema y con su reloj (revisión B3: con la hora
    de pared, un salto del reloj vaciaba la ventana y anulaba el hueco)."""
    now = clock() if now is None else now
    try:
        raw = config.read_json(config.state_dir() / MEM_HISTORY, {})
    except (OSError, SystemExit):
        return []
    bid = boot_id()
    out = []
    for e in (raw.get("restarts") if isinstance(raw, dict) else None) or []:
        if not isinstance(e, dict) or e.get("boot") != bid or not isinstance(e.get("t"), (int, float)):
            continue
        if 0 <= now - float(e["t"]) < MEM_RESTARTS_WINDOW_S:
            out.append(e)
    return out


def memory_restart_done(now: float | None = None) -> int:
    """El guardián va a reiniciarse por memoria: se apunta (sobrevive al reinicio). Devuelve cuántos van en la
    ventana, este incluido."""
    now = clock() if now is None else now
    hist = _history(now) + [{"boot": boot_id(), "t": now, "wall": time.time()}]
    try:
        config.write_json(config.state_dir() / MEM_HISTORY, {"restarts": hist[-32:]}, soft=True)
    except (OSError, SystemExit):
        pass
    return len(hist)


def check_memory(m: dict | None = None, now: float | None = None, uptime: float | None = None,
                 unit_caps=None, slice_caps=None) -> dict | None:
    """Cada MEM_CHECK_S, desde el hilo de la memoria. Anota la lectura (para watch.json), avisa una vez por episodio
    cuando se acerca al tope (y otra vez, alto, si el episodio llega al nivel de reinicio) y devuelve {"reason",
    "reading", "count"} cuando toca reiniciar de forma ordenada (quien llama lo hace); None si no. `now`: el reloj de
    `clock()`."""
    now = clock() if now is None else now
    m = own_memory() if m is None else m
    m = check_caps(m, unit_caps, slice_caps)   # un tope rebajado por otro no es la memoria del guardián
    uptime = time.monotonic() - _started if uptime is None else uptime
    level, reason = memory_level(m)
    sev = "high" if level == "restart" else "med"
    with _lock:
        _mem.update(reading=m, level=level, reason=reason, checked=now)
        tell = False
        if level == "ok":
            if _mem["episode"] is not None:
                clear = _mem["clear_since"] = _mem["clear_since"] or now
                if now - clear >= MEM_CLEAR_S:
                    _mem.update(episode=None, clear_since=None, episode_sev=None)
        else:
            _mem["clear_since"] = None
            if _mem["episode"] is None:
                _mem["episode"], _mem["episode_sev"], tell = now, sev, True
            elif sev == "high" and _mem.get("episode_sev") != "high":
                _mem["episode_sev"], tell = sev, True   # B2: empezó en aviso y llega al reinicio
    if tell:
        _queue({"sev": sev, "kind": "own_memory", "item": "arx.service",
                "detail": memory_text(m),
                "why": tr("near its cap the kernel slows the guard down and its alerts arrive late; at the cap Arx "
                          "restarts itself in an orderly way (what it keeps when stopping is saved)"),
                "target": {"anon": m.get("anon"), "cap": memory_limit(m), "pressure_full_avg60": _full60(m),
                           "events_high": m.get("events_high")},
                "fp_key": f"own_memory|{sev}|{_episode(time.time())}"})
    if level != "restart":
        return None
    if trim_malloc(force=True):   # lo que glibc retenía, devuelto: si con eso basta, no hace falta reiniciar
        m = own_memory(m.get("cgroup")) if m.get("cgroup") else m
        level, reason = memory_level(m)
        with _lock:
            _mem.update(reading=m, level=level, reason=reason)
        if level != "restart":
            return None
    hist = _history(now)
    if uptime < MEM_MIN_UPTIME_S:
        with _lock:
            _mem["held"] = "young"   # recién arrancado y ya en el tope: reiniciar no lo arregla
        return None
    if hist and now - max(float(e["t"]) for e in hist) < MEM_RESTART_GAP_S:
        with _lock:
            _mem["held"] = "gap"
        return None
    with _lock:
        _mem["held"] = None
    return {"reason": reason, "reading": m, "count": len(hist) + 1}


def memory_status() -> dict:
    """Para watch.json: la última lectura de la memoria propia y su nivel."""
    with _lock:
        m = dict(_mem.get("reading") or {})
        level, reason, held = _mem["level"], _mem["reason"], _mem.get("held")
    # lo que kubelet escribe es de system.slice: solo le llega al guardián que aún corre ahí (instalado antes de su
    # slice propio y sin volver a arrancar)
    legacy = LEGACY_SLICE in str(m.pop("cgroup", None) or "").split("/")
    hist = _history()
    last = max((float(e.get("wall") or 0) for e in hist), default=0.0)
    return {**m, "cap": memory_limit(m), "level": level, "reason": reason, "held": held,
            "restarts_recent": len(hist), "last_restart": _iso(last) if last else None, "malloc": malloc_status(),
            "slice_writer": effective_slice_writer() if legacy else None}


def memory_problems(m: dict | None) -> tuple[list[str], list[str]]:
    """(graves, avisos) de una lectura de memoria (la de watch.json o una en vivo del cgroup de arx.service)."""
    if not isinstance(m, dict):
        return [], []
    bad, warn = _memory_problems(m)
    if m.get("slice_writer"):   # revisión de R6c: por qué los topes de system.slice no se reponen ni se protegen
        warn = warn + [tr("memory.max and pids.max of system.slice are written by {who} outside systemd: Arx warns "
                          "about them but neither puts them back nor protects them in the kernel (with kubelet's "
                          "systemd cgroup driver it would; protect.slice_writer none turns it off); the rest, and the "
                          "guard's own limits, as always", who=m["slice_writer"])]
    return bad, warn


def _memory_problems(m: dict) -> tuple[list[str], list[str]]:
    level = memory_level(m)[0] if m.get("anon") is not None or m.get("pressure") else "ok"
    if level == "restart":
        return [memory_text(m)], []
    if level == "warn":
        return [], [memory_text(m)]
    n = int(m.get("restarts_recent") or 0)
    if n:
        return [], [tr("recent restarts of the guard because of its memory: {n} (last: {at})", n=n,
                       at=m.get("last_restart") or "?")]
    return [], []


def with_live_memory(v: dict | None, unit: str = "arx.service") -> dict:
    """watch.json["vitals"] con la memoria leída ahora del cgroup del guardián (si se puede): lo de los reinicios, de
    watch.json; la lectura, la de ahora."""
    v = dict(v) if isinstance(v, dict) else {}
    live = unit_memory(unit)
    if live and (live.get("anon") is not None or live.get("pressure")):
        live.pop("cgroup", None)
        v["memory"] = {**(v.get("memory") or {}), **live, "cap": memory_limit(live)}
    return v


def unit_memory(unit: str = "arx.service") -> dict | None:
    """La memoria de una unidad de Arx leída en vivo de su cgroup (para `arx status` y `arx doctor`: no depende de que
    el guardián, quizá ahogado, haya podido escribir watch.json)."""
    from arx.modules import selfprotect
    for cg in (f"{CGROUP_ROOT}/{ARX_SLICE}/{unit}", f"{CGROUP_ROOT}/{LEGACY_SLICE}/{unit}"):
        if selfprotect._cg_isdir(cg):
            return own_memory(cg)
    return None


# ── todo junto ───────────────────────────────────────────────────────────────
def status() -> dict:
    """Para watch.json: lo que lee `arx doctor` y `arx status`."""
    from arx.modules import logchain
    return {"sensors": sensors_status(), "detectors": detectors_status(), "sweep": sweep_status(),
            "disk": disk_status(), "log_queue": logchain.queued(), "silenced": silenced_status(),
            "memory": memory_status()}


def reset() -> None:
    """Para las pruebas."""
    config.forget_failures()
    with _lock:
        _detectors.clear()
        _silenced.clear()
        _sensors.clear()
        _pending.clear()
        _records.clear()
        _sweep.update(consecutive=0, total=0, since=None, error=None, alerted=False)
        _disk.update(low=False, full_since=None, alerted_full=None, free=None, size=None, inodes_free=None,
                     checked=None, episode=None, episode_end=None, episode_last=None, clear_since=None)
        _cycle.update(thread=None, seen={})
        _corrupt_reported.clear()
        _foreign_reported.clear()
        _foreign_at.clear()
        _mem.update(reading=None, level="ok", reason=None, episode=None, clear_since=None, pending=None, held=None,
                    episode_sev=None)
        _caps.update(unit=None, first=None, told=set(), asked=None, above={})
        _slice_writer.update(at=float("-inf"), who=None, told=None, seal=None)
        _slice_gate.update(at=float("-inf"), who=None, seal=None)
        _kubelet_pkg.update(sig=None, ok=False)
        _kubelet_here.update(sig=None, ok=False)
        _kubelet_stale.clear()


# ── para `arx status` y `arx doctor` ─────────────────────────────────────────
def problems(v: dict | None) -> tuple[list[str], list[str]]:
    """(graves, avisos) en texto, de lo que el guardián dejó en watch.json["vitals"]."""
    v = v if isinstance(v, dict) else {}
    bad: list[str] = []
    warn: list[str] = []
    sw = v.get("sweep") or {}
    if int(sw.get("failing") or 0) >= SWEEP_FAIL_AFTER:
        bad.append(tr("the sweep failed {n} times in a row ({error})", n=sw.get("failing"), error=sw.get("error")))
    elif int(sw.get("failing") or 0):
        warn.append(tr("the last sweep failed ({error})", error=sw.get("error")))
    for name, st in sorted((v.get("sensors") or {}).items()):
        if st.get("state") == "down":
            bad.append(tr("sensor {name} down ({error})", name=name, error=st.get("error") or "?"))
        elif st.get("state") in ("restarted", "restarting"):
            warn.append(tr("sensor {name} restarted {n} time(s)", name=name, n=st.get("restarts") or 0))
    for name, d in sorted((v.get("detectors") or {}).items()):
        if d.get("alerted") or int(d.get("failing") or 0) >= DETECTOR_FAIL_AFTER:   # G-N3: ✗ mientras siga el episodio
            bad.append(tr("{name} failing ({error})", name=name, error=d.get("error") or "?"))
        elif int(d.get("in_a_row", d.get("failing")) or 0):
            warn.append(tr("{name} failed last time ({error})", name=name, error=d.get("error")))
    disk = v.get("disk") or {}
    if disk.get("write_failed"):
        bad.append(tr("Arx could not write {files} since {at}", files=", ".join(
            f"{k} ({c})" for k, c in sorted(disk["write_failed"].items())), at=disk.get("write_failed_since")))
    if disk.get("full"):
        bad.append(tr("Arx could not write its state since {at}", at=disk.get("full_since")))
    elif disk.get("low"):
        warn.append(tr("little disk space left for Arx's state ({free} MB)", free=int((disk.get("free") or 0) >> 20)))
    q = v.get("log_queue") or {}
    if int(q.get("waiting") or 0) or int(q.get("dropped") or 0):
        warn.append(tr("{n} incident(s) waiting in memory to be written", n=int(q.get("waiting") or 0)))
    mbad, mwarn = memory_problems(v.get("memory"))   # ya no dice «bien» ahogándose
    return bad + mbad, warn + mwarn


def summary(v: dict | None, gate: dict | None = None) -> str:
    """Una línea para `arx status` (`gate`: lo apartado que el gate publica en su estado)."""
    v = v if isinstance(v, dict) else {}
    bad, warn = problems(v)
    note = silenced_note(v, gate)
    if bad or warn:
        return ("⚠ " if bad else "") + " · ".join(bad + warn + ([note] if note else []))
    n = len(v.get("sensors") or {})
    disk = v.get("disk") or {}
    free = disk.get("free")
    parts = [tr("ok"), tr("{n} live sensor(s) watched", n=n)]
    if isinstance(free, int):
        parts.append(tr("{gb} GB free for its state", gb=round(free / (1 << 30), 1)))
    if note:
        parts.append(note)
    return " · ".join(parts)
