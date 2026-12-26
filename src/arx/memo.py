"""Arx · memo: recordar lo que se supo, nunca lo que no se pudo saber.

Una caché hecha a mano guardaba también el fallo: un gestor de paquetes que no contestó quedaba como «ningún fichero
verificado» hasta el cambio de paquetes siguiente, un sudo que no contestó como «no administra» diez minutos. Aquí lo
que se calcula vale `ttl` segundos solo si se supo; lo que no se supo (la función lanza o devuelve UNKNOWN) no se
guarda como respuesta: quien pregunta recibe `unknown` (lo que su llamada trata como «no se sabe»), y se vuelve a
intentar tras una espera corta que crece con cada fallo seguido (retry, ×2, hasta retry_max), para no insistir en
bucle contra algo que no contesta. La clave lleva lo que identifica lo calculado (para un fichero, su identidad en
disco, no solo la ruta). Relojes: el monotónico (un cambio de hora no alarga ni acorta nada).
"""
from __future__ import annotations

import threading
import time

UNKNOWN = object()   # lo que devuelve la función cuando no pudo saberlo


class Partial:
    """Lo que la función supo a medias: se da ahora (y mientras se espera para reintentar), nunca como lo sabido."""

    def __init__(self, value):
        self.value = value


class Memo:
    def __init__(self, ttl: float, retry: float = 1.0, retry_max: float = 60.0, size: int = 4096,
                 clock=time.monotonic, stale: bool = False):
        """`stale`: si al renovarlo no se puede saber, sigue valiendo lo último que se supo (lo de antes es mejor que
        nada: las raíces web), mientras se reintenta."""
        self.ttl, self.retry, self.retry_max, self.size, self.clock = float(ttl), float(retry), float(retry_max), \
            int(size), clock
        self.stale = stale
        self._known: dict = {}      # clave → (valor, hasta)
        self._failing: dict = {}    # clave → (siguiente intento, espera)
        self._lock = threading.Lock()

    def get(self, key, compute, unknown=None):
        """El valor sabido de `key`, calculado con `compute()` si no lo hay o caducó. Si no se puede saber, `unknown`."""
        now = self.clock()
        with self._lock:
            hit = self._known.get(key)
            if hit is not None and now < hit[1]:
                return hit[0]
            fail = self._failing.get(key)
            if fail is not None and now < fail[0]:
                if fail[2] is not UNKNOWN:
                    return fail[2]
                return hit[0] if (self.stale and hit is not None) else unknown
        try:
            value = compute()
        except Exception:  # noqa: BLE001 - lo que no se pudo saber no se guarda como respuesta
            value = UNKNOWN
        with self._lock:
            if value is UNKNOWN or isinstance(value, Partial):
                part = value.value if isinstance(value, Partial) else UNKNOWN
                wait = min(self.retry_max, (fail[1] * 2) if fail is not None else self.retry)
                self._failing[key] = (now + wait, wait, part)
                kept = self._known.get(key) if self.stale else None
                if kept is None:
                    self._known.pop(key, None)
                self._trim(self._failing)
                if part is not UNKNOWN:
                    return part
                return kept[0] if kept is not None else unknown
            self._failing.pop(key, None)
            self._known[key] = (value, now + self.ttl)
            self._trim(self._known)
            return value

    def put(self, key, value) -> None:
        """Lo sabido por otra vía (una prueba, o quien acaba de calcularlo)."""
        with self._lock:
            self._failing.pop(key, None)
            self._known[key] = (value, self.clock() + self.ttl)

    def forget(self, key=None) -> None:
        with self._lock:
            if key is None:
                self._known.clear()
                self._failing.clear()
            else:
                self._known.pop(key, None)
                self._failing.pop(key, None)

    clear = forget

    def expire(self) -> None:
        """Lo sabido se vuelve a calcular en la próxima pregunta; si entonces no se puede, con `stale` sigue valiendo."""
        with self._lock:
            self._known = type(self._known)((k, (v, float("-inf"))) for k, (v, _until) in self._known.items())
            self._failing.clear()

    def _trim(self, d: dict) -> None:
        while len(d) > self.size:
            d.pop(next(iter(d)))
