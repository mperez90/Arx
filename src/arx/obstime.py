"""Arx · tiempo observado: los plazos de seguridad, medidos con el tiempo que Arx ha visto pasar (revisión 0.1.2,
pista estado: 04-M7 y la revisión independiente B, A, R y el punto 7c).

El reloj de pared lo mueve cualquiera: NTP que lo corrige de golpe (también la PRIMERA sincronización tras arrancar sin
RTC, con el reloj meses atrás o con un RTC en hora local), una VM restaurada de una instantánea, `date -s`. Y un plazo
de seguridad que se cumple antes de tiempo afloja la defensa: un bloqueo que vence, una sucesión de emergencia que pasa
sin veto, una excepción aprendida que dura de más.

El TIEMPO OBSERVADO es un reloj propio de Arx que solo avanza mientras la máquina está encendida: CLOCK_BOOTTIME (el
monotónico del kernel que cuenta también la suspensión) más lo acumulado en arranques anteriores, guardado en el
estado cada PERSIST_EVERY_S. Tras un reinicio continúa desde lo guardado (el tiempo apagado no cuenta: un plazo «de 72 h
vistas» no pasa por estar apagada la máquina tres días, y un bloqueo dura lo que se decidió de tiempo encendido). No
depende de la pared, así que ningún salto la mueve, ni troceado (20 pasos de 250 s), ni a la vez en dos procesos.

Uso:
  m = obstime.mark()                       # ahora (None si no se sabe: sin estado escribible)
  obstime.elapsed(m)                       # segundos observados desde m (None si m es de otra época)
  obstime.deadline(3600)                   # dentro de una hora observada
  obstime.wall_of(m)                       # la hora de pared que corresponde hoy a esa marca (para reanclar)
  obstime.elapsed_for(m, wall_s, ends_loosening=...)   # lo que cuenta para decidir, con las dos medidas
  obstime.observe()                        # en cada vuelta del guardián: guarda, y dice cuánto se ha ido la pared
  obstime.reading()                        # (época, segundos), siempre: para lo que no puede quedarse sin reloj
  obstime.Own(kept)                        # lo mismo para quien guarda su propia base (el gate, la consola)

Lo que se reancla con esto (los campos de pared se reescriben desde su marca en cada vuelta, idempotente): los
vencimientos de los bloqueos y su plazo largo en el kernel, el freno, la reincidencia y lo visto de cada hallazgo (la
poda). Lo que decide con `elapsed_for`: la sucesión de emergencia (cuentas) y las excepciones aprendidas.

Una marca de antes de este mecanismo (sin «o») se ancla solo con el reloj sincronizado (adjtimex: no TIME_ERROR) y por
encima del suelo (la última pared guardada, y trusttime.mark() si existe): con el reloj sin sincronizar, la pared de
ahora no vale para medir nada.
"""
from __future__ import annotations

import ctypes
import math
import os
import secrets
import threading
import time

from arx import config, runcmd

STATE = "obstime.json"
PERSIST_EVERY_S = 300.0      # lo que se puede perder de tiempo observado si se va la luz (va a favor: plazos más largos)
JUMP_REPORT_S = 300.0        # cuánto tiene que irse la pared (acumulado en el arranque) para decirlo
_lock = threading.Lock()
_cache: dict = {}            # {"boot", "base", "epoch", "saved_at"} de este proceso


def _readings() -> tuple[float, float, str]:
    """(pared, CLOCK_BOOTTIME o el monotónico, identificador del arranque)."""
    clk = getattr(time, "CLOCK_BOOTTIME", None)
    try:
        boot = time.clock_gettime(clk) if clk is not None else time.monotonic()
    except OSError:
        boot = time.monotonic()
    wall = time.time()
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
            boot_id = f.read().strip()
    except OSError:
        boot_id = ""
    if not boot_id:   # sin /proc (otro sistema): el instante del arranque, que cambia con cada uno
        boot_id = "t%d" % round((wall - boot) / 60)
    return wall, boot, boot_id


def boot_now() -> float:
    """CLOCK_BOOTTIME en segundos (el monotónico donde no lo hay): no lo mueve ningún cambio de la pared y cuenta
    también lo que la máquina pasa suspendida (una VM parada gasta su plazo). Para los plazos de dentro de un arranque."""
    return _readings()[1]


_steady_off: dict = {}


def steady() -> float:
    """C2-4: una hora con la forma de la de pared que solo avanza con el tiempo observado: para las ventanas de recuento
    (los fallos de los últimos N minutos), que así no se parten ni se vacían adelantando o atrasando la pared. Su
    desfase se fija la primera vez en este proceso y en esta época."""
    ep, o = reading()
    off = _steady_off.get(ep)
    if off is None:
        off = _steady_off[ep] = _readings()[0] - o
    return o + off


def stamp(seconds: float, persist: bool = True) -> dict:
    """C2: un plazo de `seconds` con los relojes que no mueve la pared: CLOCK_BOOTTIME de este arranque («b», con su
    identificador «bid») y, con `persist` (lo que se guarda en disco), el tiempo observado («o», para después de un
    reinicio). Va en el dict del plazo («plazo»). Lo que vive solo en la memoria de un proceso no necesita «o»."""
    bid = _readings()[2]
    return {"b": round(boot_now() + float(seconds), 3), "bid": bid, **({"o": mark(seconds)} if persist else {})}


def left(st) -> float | None:
    """Los segundos que le quedan a un plazo de stamp(): del mismo arranque, por CLOCK_BOOTTIME; de otro, por el tiempo
    observado; None si no se sabe (y entonces no se da por vivo)."""
    if not isinstance(st, dict):
        return None
    if st.get("bid") == _readings()[2] and isinstance(st.get("b"), (int, float)):
        return float(st["b"]) - boot_now()
    return remaining(st.get("o"))


ROUNDED = 0.001   # los plazos se guardan al milisegundo: recién puesto, uno redondeado hacia arriba también vale


def alive(d, key: str = "until", ttl_max: float | None = None, now: float | None = None,
          need_mark: bool = False) -> bool:
    """¿Sigue el plazo de ese dict? Con su marca («plazo»), solo lo que dicen los relojes que no mueve la pared. Sin ella
    (escrito antes de esto), con la pared, pero nunca antes de que empezara («at») ni más de `ttl_max` por delante; con
    `need_mark`, sin ella no sigue (lo que abre algo: un permiso, un pase)."""
    if not isinstance(d, dict):
        return False
    if isinstance(d.get("plazo"), dict):
        x = left(d["plazo"])
        return x is not None and x > 0 and (ttl_max is None or x <= ttl_max + ROUNDED)
    if need_mark:
        return False
    now = time.time() if now is None else now
    try:
        until = float(d.get(key) or 0.0)
        at = float(d["at"]) if d.get("at") is not None else None
    except (TypeError, ValueError):
        return False
    if until <= now or (at is not None and now < at):
        return False
    return ttl_max is None or until - now <= ttl_max + ROUNDED


def alive_marked(d, key: str = "until", ttl_max: float | None = None, now: float | None = None) -> bool:
    """alive() de lo que solo vale con su marca: sin «plazo» (de otra versión, o sin él), no sigue."""
    return alive(d, key, ttl_max, now, need_mark=True)


def trusted_floor() -> float:
    """La hora por debajo de la cual seguro que no estamos, solo de lo autenticado (trusttime). La última pared
    sincronizada no vale aquí: NTP sin autenticar puede llevarla a cualquier año y ahí se quedaría."""
    try:
        from arx.modules import trusttime   # noqa: PLC0415
        t = trusttime.mark()
    except Exception:  # noqa: BLE001
        return 0.0
    return float(t) if isinstance(t, (int, float)) and not isinstance(t, bool) else 0.0


def _path():
    return config.state_dir() / STATE


def _load() -> dict:
    d = config.read_json(_path(), {}) or {}
    return d if isinstance(d, dict) else {}


O_MAX = 1e11       # más de tres mil años: un número así en el fichero no es un tiempo observado


def _seconds(x) -> float | None:
    """Los segundos que dice un estado guardado, o None si no son unos segundos (texto, infinito, negativo)."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return None
    return float(x) if math.isfinite(x) and 0 <= x <= O_MAX else None


def _state(boot: float, boot_id: str) -> dict:
    """La base de este arranque (observado = base + BOOTTIME). La fija el primero que mira tras arrancar."""
    c = _cache
    if c.get("boot") == boot_id and c.get("dir") == str(config.state_dir()):
        return c
    with _lock:
        try:
            with config.locked("obstime"):
                d = _load()
                if d.get("boot") != boot_id or _seconds(d.get("base")) is None or not d.get("epoch"):
                    last = (_seconds(d.get("last_o")) or 0.0) if d.get("epoch") else 0.0
                    # revisión N11: desde el arranque del kernel la máquina ya estaba encendida (CLOCK_BOOTTIME empieza
                    # en 0 al arrancar): lo observado sigue desde lo guardado MÁS ese rato, no desde que mira Arx
                    d = {"epoch": d.get("epoch") or secrets.token_hex(6), "boot": boot_id, "base": last,
                         "last_o": last, "last_wall": float(d.get("last_wall") or 0.0), "ref": None}
                    config.write_json(_path(), d, soft=True)
        except OSError:
            return {}
        c.clear()
        c.update(boot=boot_id, base=float(d["base"]), epoch=str(d["epoch"]), dir=str(config.state_dir()),
                 saved_at=None)
    return c


def now(boot: float | None = None, boot_id: str | None = None) -> tuple[str, float] | None:
    """(época, segundos observados ahora), o None si no se puede saber."""
    if boot is None or boot_id is None:
        _w, b, bid = _readings()
        boot = b if boot is None else boot
        boot_id = bid if boot_id is None else boot_id
    st = _state(boot, boot_id)
    if not st:
        return None
    return st["epoch"], st["base"] + boot


def reading() -> tuple[str, float]:
    """(época, segundos observados), siempre: como `now()` y, si el estado no se deja escribir, lo que se pueda leer de él;
    sin nada guardado, el reloj de este arranque con una época que solo es suya (lo de otra época no se da por
    cumplido)."""
    _w, boot, boot_id = _readings()
    n = now(boot, boot_id)
    if n is not None:
        return n
    d = _load()
    base = _seconds(d.get("base" if d.get("boot") == boot_id else "last_o"))
    if d.get("epoch") and base is not None:
        return str(d["epoch"]), base + boot
    return "b" + boot_id, boot


class Own:
    """El tiempo observado de quien guarda su propia base: el gate, en su estado sellado, y la consola, en su fichero. Ni lee
    ni escribe obstime.json, que es del guardián. `kept`: lo que guardó la vez anterior, {"e", "o", "b"} (la época, los segundos observados y el
    CLOCK_BOOTTIME de ese momento). Sin él, o si no es suyo, una época nueva.

    Si el reloj de arranque va por delante del guardado se cuenta la diferencia; si va por detrás, la máquina se reinició
    y se cuenta lo que lleva encendida. Un arranque largo tras otro corto cuenta de menos, nunca de más."""

    def __init__(self, kept=None):
        boot = _readings()[1]
        k = kept if isinstance(kept, dict) else {}
        o, b = _seconds(k.get("o")), _seconds(k.get("b"))
        if not isinstance(k.get("e"), str) or not k["e"] or o is None or b is None:
            self.epoch, self.base = secrets.token_hex(6), 0.0
        else:
            self.epoch, self.base = k["e"][:32], o - b if boot >= b - ROUNDED else o

    def now(self) -> tuple[str, float]:
        return self.epoch, self.base + _readings()[1]

    def kept(self) -> dict:
        boot = _readings()[1]
        return {"e": self.epoch, "o": round(self.base + boot, 3), "b": round(boot, 3)}


def mark(offset: float = 0.0) -> dict | None:
    """Una marca de ahora (`offset` segundos observados más tarde: un plazo)."""
    n = now()
    return None if n is None else {"e": n[0], "o": round(n[1] + float(offset), 3)}


def deadline(seconds: float) -> dict | None:
    return mark(seconds)


def mark_at(wall_ts: float) -> dict | None:
    """La marca de la hora de pared `wall_ts` (respecto a la pared de ahora: lo que falta o lo que pasó)."""
    w, b, bid = _readings()
    n = now(b, bid)
    return None if n is None else {"e": n[0], "o": round(n[1] + (float(wall_ts) - w), 3)}


def wall_now() -> float:
    return _readings()[0]


def elapsed(m) -> float | None:
    """Segundos observados desde la marca (negativo si es un plazo por venir); None si no es de esta época."""
    if not isinstance(m, dict) or not isinstance(m.get("o"), (int, float)):
        return None
    n = now()
    if n is None or m.get("e") != n[0]:
        return None
    return n[1] - float(m["o"])


def remaining(m) -> float | None:
    e = elapsed(m)
    return None if e is None else -e


def wall_of(m, wall: float | None = None) -> float | None:
    """La hora de pared que corresponde AHORA a esa marca (pared de ahora menos lo observado desde ella)."""
    e = elapsed(m)
    if e is None:
        return None
    return (time.time() if wall is None else wall) - e


def elapsed_for(m, wall_elapsed: float, ends_loosening: bool = False) -> float:
    """Lo que cuenta para decidir con las dos medidas. Un plazo que AFLOJA al cumplirse (una sucesión de emergencia, un
    bloqueo que vence) se cumple cuando las dos lo dicen (el mínimo: un salto de la pared no lo adelanta). Un plazo que
    TERMINA un aflojamiento (una excepción aprendida que caduca) se cumple cuando cualquiera lo dice (el máximo: un
    salto hacia atrás no la alarga). Sin marca de esta época, la pared."""
    e = elapsed(m)
    if e is None:
        return float(wall_elapsed)
    return max(e, float(wall_elapsed)) if ends_loosening else min(e, float(wall_elapsed))


# ── el reloj del sistema: ¿sincronizado? ¿por encima de lo ya visto? ─────────────────────────────────────────────
TIME_ERROR = 5


TIMESYNC_FLAG = "/run/systemd/timesync/synchronized"
SYNCED_CACHE_S = 60.0
# «sincronizado» cambia muy de tarde en tarde. Con el sandbox negando adjtimex, cada minuto era un
# `ldconfig -p` (find_library) y, con chrony, un `timedatectl show` que además despierta a systemd-timedated por D-Bus.
# Ahora la biblioteca se abre una vez, un adjtimex negado (EPERM: ProtectClock) no se vuelve a intentar en este proceso,
# y la respuesta de timedated vale SYNCED_YES_S mientras diga «sí» y el reloj no dé un salto (la diferencia entre la
# pared y el monotónico se mueve más de STEP_S): un paso del reloj vuelve a preguntar en la vuelta siguiente.
SYNCED_YES_S = 3600.0
STEP_S = 1.0
_synced_cache: dict = {}
_libc: dict = {"h": None, "denied": False}


def _libc_handle():
    """libc, una vez por proceso y sin lanzar nada: los símbolos del propio intérprete (dlopen(NULL)) o libc.so.6."""
    if _libc["h"] is None:
        for name in (None, "libc.so.6"):
            try:
                h = ctypes.CDLL(name, use_errno=True)
                h.adjtimex   # noqa: B018 - que exista
            except (OSError, AttributeError):
                continue
            _libc["h"] = h
            break
    return _libc["h"]


def _adjtimex() -> bool | None:
    """adjtimex(2) con modes=0 solo lee: TIME_ERROR (5) = sin sincronizar (STA_UNSYNC). None si no se puede preguntar:
    fuera de Linux, o dentro del servicio de Arx, donde ProtectClock=yes (y el seccomp de @clock) lo niegan con EPERM
    (revisión N4: synced() quedaba siempre en False en producción). Negado una vez, negado para todo el proceso."""
    if _libc["denied"]:
        return None
    libc = _libc_handle()
    if libc is None:
        _libc["denied"] = True
        return None
    buf = ctypes.create_string_buffer(512)   # struct timex (208 bytes en 64 bits) con modes = 0
    try:
        rc = libc.adjtimex(buf)
    except OSError:
        return None
    if rc < 0:
        if ctypes.get_errno() in (1, 38):    # EPERM (el sandbox), ENOSYS: no cambia en la vida del proceso
            _libc["denied"] = True
        return None
    return rc != TIME_ERROR


def _timedatectl() -> bool | None:
    """NTPSynchronized de timedated. Solo con sysinit.target en marcha (o sin poder saberlo, fuera de root): si
    timedated no está en marcha, timedatectl lo arranca por D-Bus, y tras un apagado cancelado tarde eso volvería a
    arrancar sysinit.target y local-fs.target."""
    import subprocess
    from arx import sdbus
    if sdbus.sysinit_active() is False:
        return None
    try:
        r = runcmd.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True,
                           text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    v = (r.stdout or "").strip().lower()
    return True if v == "yes" else False if v == "no" else None


def _offset() -> float:
    return time.time() - time.monotonic()


def synced() -> bool:
    """¿Está sincronizado el reloj del sistema? adjtimex primero; si lo niega el sandbox, la marca de
    systemd-timesyncd y, si no, timedated (NTPSynchronized, que lee adjtimex fuera del sandbox y vale también con
    chrony). Sin forma de saberlo, se da por bueno (lo que importa ya va por tiempo observado). Un minuto de caché; lo
    que dijo timedated, una hora mientras diga «sí» y el reloj no salte."""
    now, off = time.monotonic(), _offset()
    hit = _synced_cache.get("v")
    if hit is not None:
        ttl = SYNCED_YES_S if hit[2] == "timedated" and hit[1] else SYNCED_CACHE_S
        if now - hit[0] < ttl and abs(off - hit[3]) < STEP_S:
            return hit[1]
    got, src = _adjtimex(), "adjtimex"
    if got is None and os.path.exists(TIMESYNC_FLAG):
        got, src = True, "timesyncd"
    if got is None:
        got, src = _timedatectl(), "timedated"
    v = True if got is None else got
    _synced_cache["v"] = (now, v, src if got is not None else None, off)
    return v


def floor() -> float:
    """La pared por debajo de la cual el reloj está mal seguro: la última guardada y, si existe, la del tiempo de
    confianza (trusttime, pista L3)."""
    f = float(_load().get("last_wall") or 0.0)
    try:
        from arx.modules import trusttime   # noqa: PLC0415 - llega con la pista L3; sin ella, el gancho no hace nada
        t = trusttime.mark()
        if isinstance(t, (int, float)):
            f = max(f, float(t))
    except Exception:  # noqa: BLE001
        pass
    return f


def trustworthy_wall(wall: float | None = None) -> bool:
    """¿Vale la pared de ahora para anclar algo que no tenía marca? Sincronizada y por encima del suelo."""
    w = time.time() if wall is None else wall
    return synced() and w >= floor() - 1.0


def observe(wall: float | None = None, boot: float | None = None, boot_id: str | None = None) -> dict:
    """En cada vuelta del guardián. Guarda lo observado (cada PERSIST_EVERY_S) y la última pared buena; devuelve
    {"o", "drift"}: `drift` (segundos) cuando la pared se ha ido más de JUMP_REPORT_S de lo observado, acumulado desde
    la última vez que se dijo en este arranque (pasos pequeños seguidos también suman)."""
    w, b, bid = _readings()
    wall, boot, boot_id = (w if wall is None else wall), (b if boot is None else boot), (bid if boot_id is None
                                                                                      else boot_id)
    st = _state(boot, boot_id)
    if not st:
        return {"o": None, "drift": None}
    o = st["base"] + boot
    out = {"o": o, "drift": None}
    with _lock:
        try:
            with config.locked("obstime"):
                d = _load()
                if d.get("boot") != boot_id or d.get("epoch") != st["epoch"]:
                    return out
                ref = d.get("ref") if isinstance(d.get("ref"), dict) else None
                off = wall - o
                if ref is None or ref.get("boot") != boot_id:
                    d["ref"] = {"boot": boot_id, "off": off}
                elif abs(off - float(ref.get("off") or 0.0)) >= JUMP_REPORT_S:
                    out["drift"] = off - float(ref["off"])
                    d["ref"] = {"boot": boot_id, "off": off}
                due = st.get("saved_at") is None or boot - float(st["saved_at"]) >= PERSIST_EVERY_S or out["drift"]
                if due or d.get("ref") != ref:
                    d["last_o"] = max(float(d.get("last_o") or 0.0), o)
                    if trustworthy_wall_against(wall, d):
                        d["last_wall"] = max(float(d.get("last_wall") or 0.0), wall)
                    config.write_json(_path(), d, soft=True)
                    st["saved_at"] = boot
        except OSError:
            pass
    return out


def save_now() -> None:
    """Guarda ya lo observado (al parar el servicio: revisión N11, que no se pierdan hasta PERSIST_EVERY_S)."""
    w, b, bid = _readings()
    st = _state(b, bid)
    if not st:
        return
    o = st["base"] + b
    with _lock:
        try:
            with config.locked("obstime", timeout=5):
                d = _load()
                if d.get("boot") == bid and d.get("epoch") == st["epoch"]:
                    d["last_o"] = max(float(d.get("last_o") or 0.0), o)
                    if trustworthy_wall_against(w, d):
                        d["last_wall"] = max(float(d.get("last_wall") or 0.0), w)
                    config.write_json(_path(), d, soft=True)
        except OSError:
            pass


def trustworthy_wall_against(wall: float, d: dict) -> bool:
    return synced() and wall >= float(d.get("last_wall") or 0.0) - 1.0


def reset_cache() -> None:
    """Para las pruebas (otro directorio de estado, otro «arranque»)."""
    _cache.clear()
    _synced_cache.clear()
