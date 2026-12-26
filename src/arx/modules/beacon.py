"""Arx · beacon — latidos de un C2: conexiones que se repiten con un periodo (0.1.2, revisión 0.1.2, 06-H4 e idea C).

Un C2 se reconoce por su latido: conexiones cada N segundos, con un poco de azar (jitter) y un tamaño parecido. Hasta 0.1.1
`netnew` solo veía la PRIMERA conexión de cada cuenta a cada destino cada 10 min; un cron que llama a su C2 cada 30 min
(el bot del señuelo, 9-dic) no dejaba más rastro que ese. Aquí se mira la serie entera, al estilo del marco de
beaconing de Elastic (cubos de 1 min en 6 h; pruebas de regularidad de cuentas, periodicidad y tamaño; mínimo de
repeticiones) y de RITA (dispersión de los intervalos, prevalencia entre máquinas):

  · el kernel cuenta: un set dinámico de nftables con contador por (uid · cgroup del socket · destino · puerto) se
    actualiza con cada conexión TCP nueva de salida (y por (origen · destino · puerto) en FORWARD, para contenedores con
    su red). Sin coste en reposo: es la misma regla de conexión nueva, un contador por elemento.
  · cada minuto, el hilo de la cobertura de red lee el set por netlink (nftnl, sin lanzar `nft`) y apunta en qué
    minuto hubo conexiones de cada clave (memoria acotada: CLAVES_MAX claves, BEATS_MAX latidos cada una, 24 h).
  · pruebas (Elastic: `max_beaconing_count_rv`, `min_beaconing_count_autocovariance`, `max_jitter`,
    `min_number_periods`; los umbrales del anexo 06):
      1. alta frecuencia (casi cada minuto): varianza relativa de las cuentas por minuto < 0,3 sobre el tramo activo,
         con al menos la mitad de los minutos ocupados y 12 minutos de tramo;
      2. periodo de 2 min o más: al menos 12 latidos y el 90 % de los intervalos a ±20 % del periodo (o de 2-3 veces
         el periodo: un latido perdido no rompe la serie) — una autocorrelación con tolerancia de jitter, en O(n);
      3. tamaño: la clave que pasa una de las dos se vigila de cerca (otro set con contador de bytes solo para ella) y
         el coeficiente de variación de bytes por conexión < 0,5 con al menos 6 muestras.
    Dos de tres → `beacon` (medio). Alto si el destino es una IP que nadie resolvió por DNS en 24 h, o con mala
    reputación conocida.
  · nunca contiene solo: es una señal de mando y control (TA0011) en la historia de esa cuenta (intrusion.py). Con un
    acceso desconocido, un ejecutable soltado o un webshell en la misma historia, la intrusión se confirma y sus
    destinos se cortan.

Falsos positivos, por construcción: un servicio cuya salida ya compara el kernel con su perfil de red (profile.guard_view)
no se mira aquí; uno que aún se observa, que vale por puertos o que solo se observa, sí, con sus propias reglas (sus
destinos con nombre se aprenden en su primera semana, y lo que se avisa va en un aviso por servicio); fuera quedan DNS,
NTP y DNS sobre TLS, las redes privadas, los destinos del propio Arx y los que comparten tres o más cuentas (infraestructura común, la «prevalencia» de RITA). Lo que latió mientras la base aprendía es lo normal
(conjunto `beacons`, por quién y puerto) y lo demás se acepta con `arx accept`.

Idea C (jurado de latidos): un latido con dos pruebas o más y destino sin DNS se puede llevar a la red de Arx como
informe `beacon` (jury.py). La autoridad solo abre el caso cuando BEACON_MIN_REPORTERS hosts de redes, países y
proveedores distintos informan del mismo IP:puerto con un periodo compatible; cada jurado verifica esas firmas y mira
su propio host (¿lo ve también? ¿es un destino legítimo de un servicio suyo?). Lo débil en un host se vuelve fuerte
cuando lo ven varios que no se conocen.
"""
from __future__ import annotations

import collections
import ipaddress
import math
import os
import re
import socket
import struct
import threading
import time
from array import array

from arx import runcmd
from arx.modules import nftnl, vitals
from arx.textio import textlines
from arx.statelock import serialized

SETS_OUT = ("beacon4", "beacon6")
SETS_FWD = ("beaconf4", "beaconf6")
SETS_WATCH = ("beaconw4", "beaconw6")
SETS_BYTES = ("beaconb4", "beaconb6")
SETS_KUBE = ("beaconk4", "beaconk6")   # ronda 3 (O13): los pods con hostNetwork, con el nivel 3 del cgroup (su pod)
NESTED = "nested2"   # los slices de nivel 2 con los servicios un nivel más abajo (`cgnames.nests`)
RULES_TAG = "arx-beacon-4"     # las reglas de ahora se reconocen por su comentario; las de antes se cambian
SET_TIMEOUT = "20m"
SET_SIZE = 16384
SKIP_PORTS = frozenset({53, 67, 68, 123, 137, 138, 853, 1900, 5353, 5355})
KEYS_MAX = 1024
EVICT_BATCH = 128             # revisión O10: se desaloja por tandas (no una clave por cada nueva) y primero lo suelto
NG_SETS = ("beacon_ng4", "beacon_ng6")   # lo que no es Internet: ni se cuenta en el núcleo (revisión O10)
NONGLOBAL4 = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
              "224.0.0.0/3")
NONGLOBAL6 = ("::/127", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10",
              "ff00::/8")
MADM_MAX = 0.3                # dispersión de los intervalos (MAD / mediana): un latido con jitter del 50 % da 0,25
SKEW_MAX = 0.3                # asimetría de Bowley de los intervalos (RITA)
BEATS_MAX = 400               # latidos (minutos con conexiones) por clave; 24 h a lo sumo
BYTES_MAX = 64
WATCH_MAX = 32                # claves vigiladas de cerca (tamaño por conexión)
WINDOW_MIN = 360              # 6 h en cubos de 1 min (Elastic)
KEEP_MIN = 24 * 60
HOURS_KEEP = 25               # horas de actividad por clave, para la persistencia sin ritmo (lasting)
MIN_BEATS = 12                # repeticiones mínimas (anexo 06; Elastic: 2 × min_number_periods)
RV_MAX = 0.3
COHERENCE_MIN = 0.9
JITTER = 0.2
SINGLE_MIN = 0.6              # de los intervalos coherentes, los de un periodo exacto (no perdidos)
BYTES_CV_MAX = 0.5
BYTES_MIN = 6
SHARED_PRINCIPALS = 3         # tantos «quién» distintos al mismo destino: infraestructura común
ANALYZE_EVERY_S = 600
TELL_EVERY_S = 24 * 3600
SET_KEY = "beacons"
ANY = "any"                   # «este servicio habla con muchos por ese puerto» (un proxy, un monitor)
MANY_KNOWN = 8                # y con tantos ya aprendidos o aceptados en ese puerto, lo es

_lock = threading.Lock()
_series: dict[tuple, dict] = {}      # clave → {"m": array('I'), "c": array('H'), "b": array('f')}
_watched: dict[tuple, float] = {}    # claves vigiladas de cerca → desde cuándo
_bytes_last: dict[tuple, int] = {}
_packets: dict[tuple, int] = {}      # lo que contaba el kernel de cada clave en la lectura anterior, se siga o no su serie
_state = {"reads": 0, "mode": "off", "cgroup": False, "analyzed": 0.0, "told": {}, "errors": 0}


# ── las claves del kernel ────────────────────────────────────────────────────
def _addr(raw: bytes) -> str:
    return str(ipaddress.IPv6Address(raw) if len(raw) == 16 else ipaddress.IPv4Address(raw))


_decoded: dict = {}


def decode(set_name: str, key: bytes) -> tuple | None:
    """Con caché (revisión O10: decodificar con ipaddress cada clave en cada lectura era lo caro de `ingest`)."""
    hit = _decoded.get((set_name, key))
    if hit is None and (set_name, key) not in _decoded:
        if len(_decoded) >= 4 * SET_SIZE:
            _decoded.clear()
        hit = _decoded[(set_name, key)] = _decode(set_name, key)
    return hit


def _decode(set_name: str, key: bytes) -> tuple | None:
    """La clave de un elemento como («out», uid, cgroup|None, destino, puerto) o («fwd», origen, destino, puerto)."""
    v6 = set_name.endswith("6")
    a = 16 if v6 else 4
    if set_name in SETS_KUBE:
        f = nftnl._fields(key, (4, 8, a, 2))
        return ("out", struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0], _addr(f[2]),
                struct.unpack("!H", f[3])[0]) if f else None
    if set_name in SETS_FWD:
        f = nftnl._fields(key, (a, a, 2))
        return ("fwd", _addr(f[0]), _addr(f[1]), struct.unpack("!H", f[2])[0]) if f else None
    f = nftnl._fields(key, (4, 8, a, 2)) or nftnl._fields(key, (4, a, 2))
    if not f:
        return None
    uid = struct.unpack("=I", f[0])[0]
    if len(f) == 4:
        return "out", uid, struct.unpack("=Q", f[1])[0], _addr(f[2]), struct.unpack("!H", f[3])[0]
    return "out", uid, None, _addr(f[1]), struct.unpack("!H", f[2])[0]


_skipped: dict = {}


# Revisión de lim-red (ronda 2): direcciones de la plataforma que contesta el propio nodo anfitrión, no Internet: la IP
# virtual de Azure (168.63.129.16: DHCP, DNS, salud y el agente waagent de toda VM). Nadie de fuera la contesta.
PLATFORM_ADDRS = frozenset({"168.63.129.16"})


def _skip(dst: str, port: int) -> bool:
    if port in SKIP_PORTS or dst in PLATFORM_ADDRS:
        return True
    hit = _skipped.get(dst)
    if hit is None:
        try:
            a = ipaddress.ip_address(dst)
            hit = not a.is_global or a.is_multicast
        except ValueError:
            hit = True
        if len(_skipped) >= 4 * SET_SIZE:
            _skipped.clear()
        _skipped[dst] = hit
    return hit


# ── lo que se lee cada minuto ────────────────────────────────────────────────
def ingest(elements: list[tuple[tuple, int]], now: float | None = None) -> int:
    """Suma a cada serie lo que cuenta el kernel desde la lectura anterior. `elements`: [(clave decodificada,
    paquetes)]. Devuelve cuántas claves tuvieron conexiones en este minuto."""
    now = time.time() if now is None else now
    minute = int(now // 60)
    from arx.modules import cgnames
    present, hits = {}, 0
    fresh: list = []
    with _lock:
        for raw, packets in elements:
            if raw is None or _skip(raw[-2], raw[-1]):
                continue
            present[raw] = packets
            # la serie es del servicio, no de cada uno de sus cgroups: un trabajo de temporizador estrena uno por vuelta
            key = raw if raw[0] != "out" or raw[2] is None else (raw[0], raw[1], cgnames.same(raw[2]), *raw[3:])
            s = _series.get(key)
            # un elemento nace con su primera conexión: nuevo, todo lo contado es de ahora; uno que caducó y volvió a nacer,
            # también. Lo contado se recuerda aparte de la serie: una que se dejó de seguir por falta de sitio no late
            # sola al volver a entrar
            prev = _packets.get(raw, 0)
            delta = packets - prev if packets >= prev else packets
            if s is None:
                if delta <= 0:
                    continue
                if len(_series) >= KEYS_MAX:
                    _evict(minute)
                s = _series[key] = {"m": array("I"), "c": array("H"), "b": array("f")}
                fresh.append(key[-2])
            if delta <= 0:
                continue
            hits += 1
            if s["m"] and s["m"][-1] == minute:
                s["c"][-1] = min(65535, s["c"][-1] + delta)
            else:
                by_hour = s.setdefault("h", {})   # minutos con conexiones de cada hora: el día entero, aunque sean miles
                by_hour[minute // 60] = by_hour.get(minute // 60, 0) + 1
                for h in [h for h in by_hour if minute // 60 - h > HOURS_KEEP]:
                    del by_hour[h]
                s["m"].append(minute)
                s["c"].append(min(65535, delta))
            _trim(s, minute)
        # lo que el kernel ya no tiene (caducó tras SET_TIMEOUT sin conexiones) no está: su cuenta vuelve a empezar de cero
        _packets.clear()
        _packets.update(present)
    _state["reads"] += 1
    _keep_names({k[-2] for k in present}, fresh, now)
    return hits


def _keep_names(ips, fresh, now: float) -> None:
    """El nombre de lo que se sigue usando no caduca (dnstunnel.keep); el de lo nuevo se busca también en lo que vio el
    vigía del DNS desde el arranque."""
    try:
        from arx.modules import dnstunnel
        for ip in fresh:
            dnstunnel.adopt(ip, now)
        dnstunnel.keep(ips, now)
    except Exception as _err:  # noqa: BLE001 - sin nombres, la dirección
        vitals.swallowed("beacon._keep_names", _err)


def ingest_bytes(elements: list[tuple[tuple, int]]) -> None:
    """Bytes de salida de las claves vigiladas de cerca: por minuto, bytes / conexiones de ese minuto."""
    with _lock:
        for key, nbytes in elements:
            prev = _bytes_last.get(key)
            _bytes_last[key] = nbytes
            if prev is None or nbytes < prev:
                continue
            delta = nbytes - prev
            for skey, s in _series.items():
                if skey[0] == "out" and (skey[1], skey[3], skey[4]) == key and s["m"]:
                    conns = s["c"][-1]
                    if delta and conns:
                        s["b"].append(delta / conns)
                        if len(s["b"]) > BYTES_MAX:
                            del s["b"][0]
                    break


def _trim(s: dict, minute: int) -> None:
    while s["m"] and (minute - s["m"][0] > KEEP_MIN or len(s["m"]) > BEATS_MAX):
        del s["m"][0]
        del s["c"][0]


def _evict(minute: int) -> None:
    """Revisión O10: una tanda fuera, primero lo suelto (pocos latidos: una conexión de una vez) y lo más viejo; un latido
    lento (cada 30 min) tiene su último latido lejos pero muchos latidos: ya no lo desaloja la rotación de lo demás.
    0.1.2 · egreso: y sale de quien más series tiene (la cuenta, o el contenedor), no de las demás."""
    from arx.modules import egress

    def rank(k):
        m = _series[k]["m"]
        return (len(m) >= 3, m[-1] if m else -1)
    by: dict = {}
    for k in _series:
        by.setdefault((k[0], egress.owner_uid(k[1]) if k[0] == "out" else k[1]), []).append(k)
    left = EVICT_BATCH
    # lo que le queda a cada uno, si lo tiene: su parte de lo que habrá tras la tanda. Quien tiene menos no pierde nada; con
    # uno solo ocupándolo casi todo, todo sale de él; y con muchos a partes iguales, entre todos dan la tanda entera
    part = (KEYS_MAX - EVICT_BATCH) // max(2, len(by))
    for keys in sorted(by.values(), key=len, reverse=True):
        for k in sorted(keys, key=rank)[:max(0, min(left, len(keys) - part))]:
            _series.pop(k, None)
            left -= 1
        if left <= 0:
            break


# ── las pruebas ──────────────────────────────────────────────────────────────
def _pct(sorted_vals: list, q: float) -> float:
    if not sorted_vals:
        return 0.0
    i = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (i - lo)


def count_rv(minutes: list[int], counts: list[int], now_min: int) -> float | None:
    """Varianza relativa (varianza / media) de las conexiones por minuto en el tramo activo de las últimas 6 h, con los
    extremos recortados (percentiles 10-80, como Elastic). None si no aplica: tramo < 12 min o menos de la mitad de los
    minutos con conexiones (eso es un periodo largo: lo mide `periodicity`)."""
    pairs = [(m, c) for m, c in zip(minutes, counts) if now_min - m < WINDOW_MIN]
    if not pairs:
        return None
    first, last = pairs[0][0], pairs[-1][0]
    span = last - first + 1
    if span < MIN_BEATS or len(pairs) < span * 0.5:
        return None
    series = [0] * span
    for m, c in pairs:
        series[m - first] = c
    s = sorted(series)
    lo, hi = _pct(s, 0.1), _pct(s, 0.8)
    kept = [x for x in series if lo <= x <= hi] or series
    mean = sum(kept) / len(kept)
    if mean <= 0:
        return None
    var = sum((x - mean) ** 2 for x in kept) / len(kept)
    return var / mean


def periodicity(minutes: list[int]) -> tuple[float, int] | None:
    """(coherencia, periodo en minutos) de los latidos: la parte de los intervalos que caen a ±JITTER de 1, 2 o 3
    periodos (y al menos SINGLE_MIN de ellos en uno exacto). Es la autocorrelación con tolerancia de jitter en el
    retardo del periodo, sin recorrer todos los retardos. None si hay menos de MIN_BEATS latidos o el periodo es de
    1 min (eso lo mide `count_rv`). 0.1.2 · lim-confianza (L3-3): la definición vive en arx.beaconstats, la misma con la
    que la autoridad y cada receptor recalculan la evidencia de un jurado."""
    from arx import beaconstats
    return beaconstats.periodicity(minutes, MIN_BEATS, JITTER, SINGLE_MIN)


def dispersion(minutes: list[int]) -> tuple[float, float, int] | None:
    """Revisión S11: (MAD/mediana, asimetría de Bowley, mediana en minutos) de los intervalos, como RITA. Un latido con
    un jitter del 50 % (intervalos repartidos entre 0,5 y 1,5 periodos) da 0,25 y casi 0; lo humano o lo aleatorio
    (intervalos exponenciales) da ~0,7. None con menos de MIN_BEATS latidos o una mediana de menos de 2 min.
    0.1.2 · lim-confianza (L3-3): en arx.beaconstats."""
    from arx import beaconstats
    return beaconstats.dispersion(minutes, MIN_BEATS)


# 0.1.2 · lim-red (L2-1): el jitter alto. Con intervalos uniformes en [P(1−j), P(1+j)], el pico del periodograma en 1/P
# vale |sinc(2πj)| (j = 0,9 → 0,10; j = 0,7 → 0,22): ni la FFT ni la autocorrelación ven el periodo, y MAD/mediana pasa
# de 0,3. Lo que NO se pierde con el jitter es que la dispersión está ACOTADA: el coeficiente de variación de una
# uniforme de semiancho jP es j/√3 (≤ 0,577 aunque j sea 1), mientras que llegadas sin memoria (Poisson: lo aleatorio o
# lo humano) dan 1, y lo humano a ráfagas, más. Y sin cola: el p95 no pasa de 2,5 medianas (una uniforme hasta el
# 100 % da ≤ 1,9). Medido (2000 series por caso, en cubos de 1 min): con ≥ 40 intervalos y CV ≤ 0,6 se ven el 100 % de
# los latidos con jitter del 70 % y el 91-95 % con el 90 % (96-98 % con 60 intervalos); una exponencial pasa el 0,2 %.
BOUNDED_MIN = 40
BOUNDED_CV_MAX = 0.6
BOUNDED_TAIL_MAX = 2.5
# y la persistencia (la «duración» de RITA v5): late casi todas las horas durante 6 h o más, sin el ciclo de una persona
PERSIST_SPAN_H = 6
PERSIST_COVERAGE = 0.75


def bounded(minutes: list[int]) -> tuple[float, float, int] | None:
    """(CV, p95/mediana, intervalos) de los intervalos entre latidos, o None con menos de BOUNDED_MIN intervalos o una
    mediana de menos de 2 min (eso es alta frecuencia: `count_rv`)."""
    if len(minutes) < BOUNDED_MIN + 1:
        return None
    deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
    med = _pct(deltas, 0.5)
    if med < 2:
        return None
    mean = sum(deltas) / len(deltas)
    cv = math.sqrt(sum((d - mean) ** 2 for d in deltas) / len(deltas)) / mean if mean > 0 else 9.9
    return cv, _pct(deltas, 0.95) / med, len(deltas)


# 0.1.2 · egreso: con periodos de 2 a 4 minutos, la tolerancia de un cubo (±1 min) junta 1, 2 y 3 periodos y cualquier serie
# de intervalos cortos parece coherente: llegadas al azar cada 2 min de media (las llamadas de una web a su pasarela de pago)
# pasaban el 100 % de las veces. La dispersión sí las separa: medido con 200-300 series por caso, el azar da un CV ≥ 0,60 en
# 6 h, y un latido de 2 a 4 min, ≤ 0,59 aunque tenga un jitter del 50 % y pierda uno de cada diez.
SHORT_PERIOD_MIN = 4


# y con pocos latidos, la dispersión (MAD y asimetría) de llegadas al azar parece por suerte la de un latido: el 2,1 % de las
# series de 12, que miradas cada 10 minutos y por cada destino son avisos. Con 20 y el CV acotado, el 0,07 %.
DISPERSION_MIN_BEATS = 20


def variation(minutes: list[int]) -> float | None:
    """El coeficiente de variación de los intervalos."""
    deltas = [b - a for a, b in zip(minutes, minutes[1:])]
    if not deltas:
        return None
    mean = sum(deltas) / len(deltas)
    return math.sqrt(sum((d - mean) ** 2 for d in deltas) / len(deltas)) / mean if mean > 0 else None


def scattered(minutes: list[int]) -> bool:
    """¿Intervalos cortos sin un periodo de verdad? (su variación, por encima de la de un latido con jitter)"""
    deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
    return bool(deltas) and _pct(deltas, 0.5) <= SHORT_PERIOD_MIN and (variation(minutes) or 0.0) > BOUNDED_CV_MAX


def persistent(minutes: list[int], now_min: int) -> tuple[float, float] | None:
    """(parte de las horas con latido, horas de tramo) de las últimas 24 h; None con menos de PERSIST_SPAN_H horas."""
    recent = [m for m in minutes if now_min - m < KEEP_MIN]
    if len(recent) < 2 or (recent[-1] - recent[0]) < PERSIST_SPAN_H * 60:
        return None   # la duración de verdad, en minutos (no los cubos horarios que toca: 4,9 h tocan 6)
    buckets = recent[-1] // 60 - recent[0] // 60 + 1
    return len({m // 60 for m in recent}) / buckets, (recent[-1] - recent[0]) / 60


def bytes_cv(samples) -> float | None:
    vals = [float(x) for x in samples if x > 0]
    if len(vals) < BYTES_MIN:
        return None
    mean = sum(vals) / len(vals)
    if mean <= 0:
        return None
    return math.sqrt(sum((x - mean) ** 2 for x in vals) / len(vals)) / mean


def tests(s: dict, now_min: int) -> dict:
    """Las tres pruebas de una serie: {rv, coherence, period, cv, passed}."""
    minutes, counts = list(s["m"]), list(s["c"])
    rv = count_rv(minutes, counts, now_min)
    per = periodicity(minutes)
    disp = dispersion(minutes)
    bnd = bounded(minutes)
    pers = persistent(minutes, now_min)
    cv = bytes_cv(s.get("b") or ())
    rv_ok = rv is not None and rv < RV_MAX
    disp_ok = disp is not None and disp[0] <= MADM_MAX and abs(disp[1]) <= SKEW_MAX and \
        len(minutes) >= DISPERSION_MIN_BEATS and (variation(minutes) or 0.0) <= BOUNDED_CV_MAX   # S11: jitter del 50 %
    bnd_ok = bnd is not None and bnd[0] <= BOUNDED_CV_MAX and bnd[1] <= BOUNDED_TAIL_MAX   # L2-1: jitter del 90 %
    coherent = per is not None and per[0] >= COHERENCE_MIN and not scattered(minutes)
    per_ok = coherent or disp_ok or bnd_ok
    persist_ok = pers is not None and pers[0] >= PERSIST_COVERAGE
    timing = rv_ok or per_ok
    # L2-1: sin medida de tamaño (un latido que aún no se vigila de cerca, una conexión persistente sin bytes), la
    # persistencia ocupa su lugar en «dos de tres»
    third = (cv < BYTES_CV_MAX) if cv is not None else persist_ok
    passed = int(rv_ok) + int(per_ok) + int(third)
    if per and coherent:
        period = per[1]
    elif disp_ok and disp:
        period = disp[2]
    elif bnd_ok:
        deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
        period = int(round(_pct(deltas, 0.5)))
    else:
        period = per[1] if per else 1
    return {"rv": rv, "coherence": per[0] if per else None, "period": period * 60,
            "madm": None if disp is None else round(disp[0], 3),
            "bounded_cv": None if bnd is None else round(bnd[0], 3),
            "coverage": None if pers is None else round(pers[0], 3),
            "cv": cv, "timing": timing, "passed": passed, "beats": len(minutes)}


# ── quién ────────────────────────────────────────────────────────────────────
def principal(key: tuple, cgroup_path=None, image_of=None) -> tuple[str, str, str | None]:
    """(principal, descripción, cuenta) de una clave. Un servicio del sistema es «unit:…»; una unidad de usuario,
    «user-unit:<cuenta>/…»."""
    import pwd

    from arx.i18n import tr
    from arx.modules import imds
    if key[0] == "fwd":
        img = image_of(key[1]) if image_of else None
        return (f"image:{img}", tr("container image {name}", name=img), None) if img else \
            (f"container:{key[1]}", tr("container at {src}", src=key[1]), None)
    uid, cg = key[1], key[2]
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    path = cgroup_path(cg) if (cg is not None and cgroup_path) else None
    who, label = imds.principal({"uid": uid, "via": "host"}, path, image_of)
    return who, label, user


def _resolved(ip: str) -> bool | None:
    """¿Lo resolvió alguien por DNS en 24 h? None si no se sabe (sin la vigilancia de respuestas DNS)."""
    from arx.modules import dnstunnel
    return dnstunnel.resolved(ip)


def _bad_reputation(ip: str) -> bool:
    try:
        from arx.modules import intel
        rep = intel.cached(ip) or {}
        return int(rep.get("score") or rep.get("abuseConfidenceScore") or 0) >= intel.HIGH_SCORE
    except Exception:  # noqa: BLE001 - sin reputación, no pesa
        return False


def _own_destinations() -> set[str]:
    """Los destinos del propio Arx (testigos, relevo de la red): nunca son un latido sospechoso. La pista de
    contención-identidad crea `selfnet.py` con esta lista; mientras no esté, los testigos."""
    out: set[str] = set()
    try:
        from arx.modules import selfnet   # type: ignore[attr-defined]
        for name in ("destinations", "addresses", "own_destinations"):
            fn = getattr(selfnet, name, None)
            if callable(fn):
                out |= {str(x) for x in fn() or ()}
                break
    except Exception:  # noqa: BLE001 - sin el módulo, lo que se sabe aquí
        pass
    try:
        from arx.modules import sensors
        out |= set(sensors._witness_ips())
    except Exception:  # noqa: BLE001
        pass
    return out


class _Eyes:
    """Lo que hace falta para mirar los servicios que ningún perfil vigila ahora: quién los vigila (`guards`), su perfil, si
    aún aprenden y si se puede decir que nadie resolvió una dirección. Se rehace en cada pasada y lee el perfil y el kernel
    una vez, cuando hace falta. `since`: desde cuándo se miran (lo de antes ya lo hacían)."""

    def __init__(self, learning: bool, since: float | None, now: float, guards=None, subjects=None, start=None):
        self.learning, self.since, self.now = learning, since, now
        self._guards, self._subjects, self._start = guards, subjects, start
        self._starts: dict = {}

    @property
    def subjects(self) -> dict:
        if self._subjects is None:
            from arx.modules import profile
            self._subjects = {}
            try:
                self._subjects = (profile.load() or {}).get("subjects") or {}
            except Exception as _err:  # noqa: BLE001 - sin perfiles, se mira todo
                vitals.swallowed("beacon._Eyes.subjects", _err)
        return self._subjects

    @property
    def guards(self):
        if self._guards is None:
            from arx.modules import profile
            try:
                self._guards = profile.guard_view(self.subjects)
            except Exception as _err:  # noqa: BLE001 - sin saber quién vigila, se mira todo
                vitals.swallowed("beacon._Eyes.guards", _err)
                self._guards = _nobody
        return self._guards

    def skip(self, who: str, path: str | None, opened: float | None = None) -> bool:
        """¿Lo vigila ya su perfil (o es de Arx)?"""
        from arx.modules import egress
        if who.startswith("unit:"):
            return egress.own(path) or self.guards(path, opened)
        # con el nivel 2 del cgroup, de una instancia de plantilla solo se ve su slice (system-postgresql.slice)
        return str(path or "").endswith(".slice") and not str(path).startswith("user.slice") and self.guards(path, opened)

    def subject(self, path: str | None) -> dict | None:
        from arx.modules import egress
        s = self.subjects.get(egress.place(path).path)
        return s if isinstance(s, dict) else None

    def learns(self, path: str | None) -> bool:
        from arx.modules import egress
        return self.learning or egress.settling(self.subject(path), self.now)

    def knew(self, path: str | None, dst: str, port) -> bool:
        from arx.modules import egress
        return isinstance(port, int) and egress.used_before(self.subject(path), dst, port, self.since)

    def used(self, key: tuple, dst: str, port) -> bool:
        """¿Hablaba ya esa cuenta con ese destino antes de empezar a mirar? (la memoria de `netnew`)"""
        from arx.modules import egress, netnew
        if key[0] != "out" or not isinstance(port, int) or self.since is None:
            return False
        first = netnew.first_seen(egress.owner_uid(key[1]), dst, port, self.now)
        return first is not None and first < self.since

    def bare(self, path: str | None, dst: str, first: float, exe: str | None = None) -> bool:
        """¿Una dirección que nadie resolvió, dicho de un servicio?"""
        from arx.modules import egress

        def start(p, e):
            if (p, e) not in self._starts:
                self._starts[(p, e)] = (self._start or egress.oldest_start)(p, e)
            return self._starts[(p, e)]
        return egress.unresolved(dst, egress.place(path).path, first, self.now, exe, start)


def _nobody(_path, _opened=None) -> bool:
    return False


def _account(key: tuple, who: str, user: str | None) -> str:
    """La cuenta (o la imagen) detrás de una clave: lo que cuenta para «lo comparten varios» (revisión S11: los «quién»
    de una misma cuenta, sesión, cron y uid, los fabrica quien está en ella)."""
    if key[0] == "fwd" or who.startswith(("image:", "container:")):
        return who
    return f"uid:{key[1]}"


def _owner_cgroups(keys: list[tuple], owners=None, proc: str = "/proc") -> dict:
    """Revisión O10: sin `socket cgroupv2` (antes de 5.13, o cgroup v1) la clave solo lleva la cuenta: para las pocas
    que pasan la prueba de tiempo, el cgroup del proceso que tiene ahora una conexión a ese destino (de /proc)."""
    want = {(k[1], k[-2], k[-1]) for k in keys if k[0] == "out" and k[2] is None}
    if not want:
        return {}
    if owners is None:
        try:
            from arx.modules import recon
            owners = recon.connection_owners(all_netns=False)
        except Exception:  # noqa: BLE001
            return {}
    out = {}
    for c in owners:
        ip = str(c.get("remote_ip") or "").removeprefix("::ffff:")
        k = (c.get("uid"), ip, c.get("remote_port"))
        if k in want and k not in out and c.get("pid"):
            try:
                with open(f"{proc}/{int(c['pid'])}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
                    out[k] = textlines(f.read(4096))[-1].split("::", 1)[-1].strip("/")
            except (OSError, ValueError, IndexError):
                continue
    return out


def _dest_name(dst: str) -> str:
    """El destino que se aprende: su dominio si salió de una respuesta DNS (una API cuyas IP rotan es la misma), su IP si
    no (un C2 por IP)."""
    try:
        from arx.modules import dnstunnel
        return dnstunnel.domain_of(dst) or dst
    except Exception:  # noqa: BLE001
        return dst


def analyze(learning: bool, known=(), cgroup_path=None, image_of=None, now: float | None = None,
            force: bool = False, eyes: _Eyes | None = None) -> tuple[list[dict], list[str], list[tuple]]:
    """(hallazgos, lo que se aprende, claves a vigilar de cerca). Cada ANALYZE_EVERY_S (o `force`). `eyes`: cómo se miran
    los servicios."""
    now = time.time() if now is None else now
    if not force and now - _state["analyzed"] < ANALYZE_EVERY_S:
        return [], [], []
    _state["analyzed"] = now
    now_min = int(now // 60)
    known = Known(known or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    with _lock:
        # L2-1: también las claves con pocos latidos (≥ 3): sueltas no pasan, pero una que rota de puerto o de IP tiene
        # su latido repartido entre varias
        snapshot = {k: {"m": array("I", s["m"]), "c": array("H", s["c"]), "b": array("f", s["b"])}
                    for k, s in _series.items() if len(s["m"]) >= 3 or (len(s["m"]) and s["c"][-1] > 1)}
    results = {k: tests(s, now_min) for k, s in snapshot.items()}
    owners = _owner_cgroups([k for k, r in results.items() if r["timing"]])
    eyes = eyes or _Eyes(learning, None, now)
    by_dest: dict[tuple, set] = {}
    by_dest_units: dict[tuple, set] = {}
    names: dict[tuple, tuple] = {}
    paths: dict[tuple, str | None] = {}
    skipped: set = set()
    for key in snapshot:
        own_cg = owners.get((key[1], key[-2], key[-1])) if key[0] == "out" and key[2] is None else None
        if own_cg is not None:
            from arx.modules import imds
            p, label = imds.principal({"uid": key[1], "via": "host"}, own_cg, image_of)
            who = (p, label, principal(key, cgroup_path, image_of)[2])
        else:
            who = principal(key, cgroup_path, image_of)
        names[key] = who
        paths[key] = own_cg if own_cg is not None else \
            cgroup_path(key[2]) if key[0] == "out" and key[2] is not None and cgroup_path else None
        if eyes.skip(who[0], paths[key]):
            skipped.add(key)
            continue
        if who[0].startswith("pod:qos:") and _state.get("kube"):
            continue   # ronda 3 (O13): con el nivel 3, el pod; el nivel 2 de su clase sería un duplicado sin dueño
        if not who[0].startswith("unit:"):   # S11: una unidad no cuenta para «lo comparten varios» de una cuenta
            by_dest.setdefault((key[-2], key[-1]), set()).add(_account(key, who[0], who[2]))
        by_dest_units.setdefault((key[-2], key[-1]), set()).add(_account(key, who[0], who[2]))   # de un servicio, sí
    own = _own_destinations()

    def shared(key) -> bool:
        table = by_dest_units if names[key][0].startswith("unit:") else by_dest
        return len(table.get((key[-2], key[-1]), ())) >= SHARED_PRINCIPALS
    bares: dict = {}

    def bare(key) -> bool:
        """¿Nadie resolvió esa dirección? (de un servicio, solo si se puede afirmar)"""
        if not names[key][0].startswith("unit:"):
            return _resolved(key[-2]) is False and not _boxed(key, names[key][0])
        if key not in bares:
            bares[key] = eyes.bare(paths[key], key[-2], snapshot[key]["m"][0] * 60.0)
        return bares[key]
    out, learn, watch = [], [], []
    watch_units: list[tuple] = []
    for key, s in snapshot.items():
        who, label, user = names[key]
        dst, port = key[-2], key[-1]
        if key in skipped or dst in own or shared(key) or (who.startswith("pod:qos:") and _state.get("kube")):
            continue
        r = results[key]
        if not r["timing"]:
            continue
        if key[0] == "out" and r["cv"] is None and not known.has(who, user, dst, port):
            # pasó la prueba de tiempo: el tamaño se mide de cerca (lo de un servicio, sin quitarles el sitio a las cuentas)
            (watch_units if who.startswith("unit:") else watch).append((key[1], dst, port))
        if r["passed"] < 2:
            continue
        if who.startswith("unit:"):
            r = {**r, "literal": bare(key)}
        f = _finding(learning, known, told, now, key, who, label, user, dst, port, r, eyes, paths[key])
        if f == "learn":
            learn.append(_item(who, dst, port))
        elif f:
            out.append(f)
    from arx.modules import cdn
    # 0.1.2 · lim-red (L2-1): agrupar por DESTINO LÓGICO cuando ninguna clave suelta pasa y la unión sí: el latido que
    # rota de puerto en la misma IP, entre las IP de un mismo dominio (lo que contestó el DNS: una CDN incluida, porque
    # lo que se agrupa es el nombre) o entre las IP de una misma red. Una serie por separado no es regular; juntas, sí.
    consumed: set = set()
    for kind, gkeys in _logical_groups([k for k in snapshot if k not in skipped and k[-2] not in own and not shared(k)],
                                       names, cdn):
        if any(k in consumed or results[k]["passed"] >= 2 for k in gkeys):
            continue
        minutes = sorted({m for k in gkeys for m in snapshot[k]["m"]})
        r = tests({"m": array("I", minutes), "c": array("H", [1] * len(minutes)), "b": array("f")}, now_min)
        if not r["timing"]:
            continue
        key = gkeys[0]
        who, label, user = names[key]
        ips = sorted({k[-2] for k in gkeys})
        ports = sorted({k[-1] for k in gkeys})
        boxed = _boxed(key, who)
        if kind == "ports":    # rotar de puerto hacia la misma IP no lo hace un cliente legítimo: cuenta como prueba
            # revisión #13: salvo FTP (el pasivo abre un puerto de datos nuevo en cada transferencia) y lo que habla
            # con varios puertos A LA VEZ (un monitor que comprueba 22, 80 y 443 en cada vuelta): rotar es uno cada vez
            per_minute = collections.Counter(m for k in gkeys for m in snapshot[k]["m"])
            one_at_a_time = sum(1 for c in per_minute.values() if c == 1) >= ROTATE_SINGLE_SHARE * len(per_minute)
            dst, port, bonus = ips[0], "*", int(one_at_a_time and not set(ports) & FTP_PORTS)
            literal = bare(key) and not boxed
        elif kind == "domain":
            dst, port, bonus, literal = _dest_name(ips[0]), (ports[0] if len(ports) == 1 else "*"), 0, False
        else:                  # la misma red, sin CDN
            dst = _prefix(ips[0])
            port, bonus = (ports[0] if len(ports) == 1 else "*"), 0
            literal = not boxed and all(bare(k) for k in gkeys)
        r = {**r, "passed": r["passed"] + bonus, "group": kind, "literal": literal, "ip": ips[0],
             "shown": f"{dst} ({', '.join(ips[:4])}{'…' if len(ips) > 4 else ''}"
                      f"{'; ports ' + ', '.join(map(str, ports[:6])) if kind == 'ports' else ''})"}
        if r["passed"] < 2:
            continue
        f = _finding(learning, known, told, now, key, who, label, user, dst, port, r, eyes, paths[key])
        consumed.update(gkeys)
        if f == "learn":
            learn.append(_item(who, dst, port))
        elif f:
            out.append(f)
    # S11: el latido repartido entre varias IP sin DNS: por separado ninguna serie es regular; juntas, sí
    groups: dict[tuple, list] = {}
    for key in snapshot:
        if key in consumed:
            continue
        who = names[key][0]
        # ronda 3 (O8, S11): ni IP de CDN ni contenedores (su DNS sale por FORWARD: todo parecería «sin DNS»)
        if key in skipped or key[-2] in own or not bare(key) or cdn.is_cdn(key[-2]) or _boxed(key, who) or shared(key):
            continue
        groups.setdefault((who, key[-1]), []).append(key)
    for (who, port), keys in groups.items():
        if len(keys) < 2 or any(results[k]["passed"] >= 2 for k in keys):
            continue
        minutes = sorted({m for k in keys for m in snapshot[k]["m"]})
        r = tests({"m": array("I", minutes), "c": array("H", [1] * len(minutes)), "b": array("f")}, now_min)
        if not r["timing"]:
            continue
        r = {**r, "passed": r["passed"] + 1, "rotating": sorted({k[-2] for k in keys})[:8]}   # rotar entre IP sin DNS
        key = keys[0]
        f = _finding(learning, known, told, now, key, who, names[key][1], names[key][2], "*", port, r, eyes, paths[key])
        if f == "learn":
            learn.append(_item(who, "*", port))
        elif f:
            out.append(f)
    from arx.modules import egress, egressbook
    _offer_lasting(now, results, names, paths, skipped, own, shared, bare, eyes, cgroup_path, image_of)
    egressbook.say([f["item"] for f in out], now)
    return egress.grouped(_many(_once(out), egress)), sorted(set(learn)), (watch + watch_units[:WATCH_MAX // 2])[:WATCH_MAX]


def _offer_lasting(now, results, names, paths, skipped, own, shared, bare, eyes, cgroup_path, image_of) -> None:
    """A `lasting`, en qué horas habló cada quién con cada destino, de todas las series (también las de pocos latidos, que
    juntas pueden ser un destino que rota), sin lo que vigila un perfil ni lo propio de Arx."""
    from arx.modules import egress, egressbook, lasting
    with _lock:
        series = {k: dict(s.get("h") or {}) for k, s in _series.items()}
        minutes = {k: s["m"][:] for k, s in _series.items()}
    cands = []
    for key, by_hour in series.items():
        dst, port = key[-2], key[-1]
        if not by_hour or dst in own or key in skipped:
            continue
        if key not in names:   # con uno o dos latidos no entró en el análisis de ritmo
            names[key] = principal(key, cgroup_path, image_of)
            paths[key] = cgroup_path(key[2]) if key[0] == "out" and key[2] is not None and cgroup_path else None
            if eyes.skip(names[key][0], paths[key]):
                continue
        who, label, user = names[key]
        if who.startswith("pod:qos:"):
            continue
        rhythm = results.get(key) or {}
        unit = who.startswith("unit:")
        cands.append({
            "who": who, "label": label, "user": None if _boxed(key, who) else user, "uid": key[1] if key[0] == "out" else None,
            "dest": _dest_name(dst), "ip": dst, "port": port, "hours": by_hour, "open_h": 0.0,
            "slots": {m * 60 // egressbook.SLOT_S for m in minutes[key]},
            "beaconing": rhythm.get("passed", 0) >= 2, "shared": key in results and shared(key),
            "literal": bare(key) if unit and key in results else (_resolved(dst) is False and not _boxed(key, who) and not unit),
            "learns": eyes.learns(paths[key]) if unit else eyes.learning or (_boxed(key, who) and egress.young(who, now)),
            "knew": eyes.knew(paths[key], dst, port) if unit else eyes.used(key, dst, port)})
    lasting.offer(cands)


def _once(found: list[dict]) -> list[dict]:
    """De un servicio, un aviso por destino: las direcciones de un mismo nombre no son varios."""
    seen: set = set()
    return [f for f in found if not (str((f.get("target") or {}).get("principal") or "").startswith("unit:")
                                     and (f["item"] in seen or seen.add(f["item"])))]


def _many(found: list[dict], egress) -> list[dict]:
    """Un servicio con ritmo hacia MANY_DESTS destinos con nombre o más en el mismo puerto es un proxy, un monitor o un
    rastreador: un solo aviso, y lo que se acepta es «este servicio habla con muchos por ese puerto»."""
    by: dict[tuple, list] = {}
    for f in found:
        t = f.get("target") or {}
        if f.get("sev") == "med" and str(t.get("principal") or "").startswith("unit:") and not t.get("literal_ip"):
            by.setdefault((t["principal"], t.get("port")), []).append(f)
    for (who, port), fs in by.items():
        if len(fs) < egress.MANY_DESTS:
            continue
        found = [f for f in found if f not in fs]
        merged, = egress.grouped(fs)
        found.append({**merged, "item": f"{who}|{ANY}|{port}", "fp_key": f"beacon|{who}|{ANY}:{port}"})
    return found


def _prefix(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False))


ROTATE_SINGLE_SHARE = 0.8
FTP_PORTS = frozenset({20, 21, 989, 990})


def _logical_groups(keys: list, names: dict, cdn) -> list[tuple[str, list]]:
    """[(tipo, claves)] de los destinos lógicos con dos claves o más del mismo «quién»: misma IP y varios puertos,
    mismo dominio resuelto y varias IP, misma red (sin CDN) y varias IP. Quien llama quita antes lo que vigila un perfil,
    lo propio de Arx y lo que comparten varias cuentas."""
    by: dict[tuple, list] = {}
    for key in keys:
        who = names[key][0]
        dst = key[-2]
        by.setdefault(("ports", who, dst), []).append(key)
        dom = None
        try:
            from arx.modules import dnstunnel
            dom = dnstunnel.domain_of(dst)
        except Exception:  # noqa: BLE001
            pass
        if dom:
            by.setdefault(("domain", who, dom), []).append(key)
        if not cdn.is_cdn(dst):
            by.setdefault(("prefix", who, _prefix(dst)), []).append(key)
    out = []
    for (kind, _who, _what), keys in by.items():
        distinct = {k[-1] for k in keys} if kind == "ports" else {k[-2] for k in keys}
        if len(distinct) >= 2:
            out.append((kind, sorted(keys, key=lambda k: (k[-2], k[-1]))))
    order = {"ports": 0, "domain": 1, "prefix": 2}
    return sorted(out, key=lambda g: (order[g[0]], -len(g[1])))


def _boxed(key: tuple, who: str) -> bool:
    """¿Es de un contenedor? (FORWARD, o una imagen o un pod como principal)"""
    return key[0] == "fwd" or who.startswith(("image:", "container:", "pod:"))


def _item(who: str, dst: str, port: int) -> str:
    """Revisión O10: se aprende y se acepta por quién, destino y puerto (por quién y puerto, «cron:root|443» dejaba ciego
    a todo C2 de root por el 443)."""
    return f"{who}|{_dest_name(dst) if dst != '*' else '*'}|{port}"


_INSTANCE = re.compile(r"^(unit:[^|@]+@)[^|]+(\.service\|)")


class Known(frozenset):
    """Lo aprendido y lo aceptado. Lo de una instancia de una plantilla vale para las demás: es el mismo programa, y una nueva
    no es noticia por hacer lo que hacen todas."""

    def __new__(cls, items=()):
        got = super().__new__(cls, items)
        got.kin = {t for i in got if (t := _INSTANCE.sub(r"\1\2", str(i))) != i}
        return got

    def like(self, item: str) -> bool:
        return item in self or _INSTANCE.sub(r"\1\2", item) in self.kin

    def has(self, who: str, user: str | None, dst: str, port) -> bool:
        # antes las instancias se contaban juntas, a nombre de su cuenta: lo que se aprendió o aceptó así sigue valiendo
        return self.like(_item(who, dst, port)) or \
            bool(_INSTANCE.match(f"{who}|")) and _item(f"uid:{user}", dst, port) in self


def _finding(learning, known, told, now, key, who, label, user, dst, port, r, eyes: _Eyes | None = None,
             path: str | None = None):
    from arx.i18n import tr
    item = _item(who, dst, port)
    if known.has(who, user, dst, port):
        return None
    rotating = r.get("rotating")
    group = r.get("group")
    from arx.modules import egressbook
    unit = who.startswith("unit:")
    if who.startswith("user-unit:") and eyes is not None:   # se miran desde ahora: lo que tiene nombre, una semana aprendiendo
        learning = learning or eyes.learning
    if unit:
        # un servicio que nadie más vigila: habla con regularidad por diseño. Lo que tiene nombre, y lo que ya usaba antes
        # de que Arx empezara a mirarlo, se aprende mientras se aprende (la base, o los primeros días del servicio)
        ip = r.get("ip") or (rotating[0] if rotating else dst)
        named = not r.get("literal") and not rotating and not _bad_reputation(ip)
        if named and (known.like(f"{who}|{ANY}|{port}") or
                      sum(k.startswith(f"{who}|") and k.endswith(f"|{port}") for k in known) >= MANY_KNOWN):
            return None   # un proxy o un monitor (aceptado como tal, o por lo que se le aprendió): uno más no es noticia
        if egressbook.said(item, now):
            return None
        if (eyes.learns(path) if eyes else learning) and not _bad_reputation(ip) and \
                (named or (eyes is not None and eyes.knew(path, ip, port))):
            return "learn"
        learning = learning or bool(eyes and eyes.learning)
    # ronda 3 (S-N3): un latido a una IP que nadie resolvió por DNS (o que rota entre varias) no se aprende en silencio
    elif learning and not rotating and not r.get("literal") and \
            (group or _resolved(dst) is not False or _boxed(key, who)):
        return "learn"
    fp = f"beacon|{who}|{dst}:{port}"
    if fp in told:
        return None
    told[fp] = now
    ip = r.get("ip") or (rotating[0] if rotating else dst)
    # «nadie la resolvió» solo vale si el DNS de quien conecta se ve: el de un contenedor sale por FORWARD (O8)
    literal = r["literal"] if "literal" in r else \
        (True if rotating else (_resolved(ip) is False and not _boxed(key, who)))
    bad = _bad_reputation(ip)
    strong = bad or (literal and not (unit and learning))
    period = r["period"]
    shown = r.get("shown") or (", ".join(rotating) if rotating else dst)
    name = _dest_name(ip)
    if unit and name != ip and name not in shown:
        shown = f"{name} ({shown})"   # de un servicio, su nombre delante: es lo que se reconoce y lo que se acepta
    return {
        "sev": "high" if strong else "med", "kind": "beacon", "set": SET_KEY, "item": item,
        "detail": tr("{who} connects to {ip}:{port} every {p} s or so ({n} times, {t} of 3 tests)", who=label,
                     ip=shown, port=port, p=period, n=r["beats"], t=min(3, r["passed"])),
        "why": (tr("a call home with a fixed rhythm that rotates among several bare IPs nobody looked up by DNS: "
                   "what an implant with several redirectors does") if rotating else
                tr("a call home with a fixed rhythm that keeps changing its port on the same address: legitimate "
                   "clients keep theirs") if group == "ports" else
                tr("a call home with a fixed rhythm towards one logical destination (a domain or a network) whose "
                   "addresses rotate: each address alone looks irregular, together they beat") if group else
                tr("a call home with a fixed rhythm and size is what an implant does; this destination was never "
                   "looked up by DNS here (a bare IP)") if literal else
                tr("a call home with a fixed rhythm and size is what an implant does; this destination has a bad "
                   "reputation") if bad else
                tr("a call home with a fixed rhythm and size is what an implant does; legitimate agents do it too, "
                   "so it only counts in that account's story. If it is yours: arx accept")),
        "target": {"principal": who, **({"user": user} if not who.startswith(("image:", "container:")) else
                                        {"container": who}),
                   **({"uid": key[1]} if key[0] == "out" else {"src": key[1]}),
                   **({"label": label, "shown": f"{_dest_name(dst) if dst != '*' else shown}:{port}"} if unit else {}),
                   "ip": ip, "port": port, "period_s": period, "beats": r["beats"], "tests": min(3, r["passed"]),
                   "literal_ip": literal, **({"reputation": True} if bad else {}),
                   **({"rotating": rotating} if rotating else {}),
                   **({"group": group, "destination": dst} if group else {}),
                   **({"bounded_cv": r["bounded_cv"]} if r.get("bounded_cv") is not None else {}),
                   **({"coverage": r["coverage"]} if r.get("coverage") is not None else {}),
                   "rv": None if r["rv"] is None else round(r["rv"], 3),
                   "coherence": None if r["coherence"] is None else round(r["coherence"], 3),
                   "madm": r.get("madm"),
                   "bytes_cv": None if r["cv"] is None else round(r["cv"], 3)},
        "fp_key": fp}


def seen_here(ip: str, port: int, period: int, tolerance: float = 0.25, known=None, cgroup_path=None,
              image_of=None) -> tuple[str | None, dict | None]:
    """(«seen» | «accepted» | None, estadísticas) de lo que ve este host hacia ese IP:puerto con un periodo compatible
    (lo que aporta un jurado: idea C). Ronda 3 (S2): una serie de una unidad no cuenta (su perfil la mira), y una
    aprendida o aceptada aquí es un destino de este host: «accepted» (veto), nunca confirmación."""
    now_min = int(time.time() // 60)
    if known is None:
        try:
            from arx.modules import baseline
            known = set(((baseline.load() or {}).get("sets") or {}).get(SET_KEY) or ())
        except Exception:  # noqa: BLE001
            known = set()
    if cgroup_path is None:
        try:
            from arx.modules import netcover
            cgroup_path = netcover.cgroup_path
        except Exception:  # noqa: BLE001
            cgroup_path = None
    with _lock:
        series = [(k, s) for k, s in _series.items() if k[-2] == ip and k[-1] == port]
    found = None
    for key, s in series:
        r = tests(s, now_min)
        if not (r["timing"] and abs(r["period"] - period) <= tolerance * max(period, 60)):
            continue
        who = principal(key, cgroup_path, image_of)[0]
        if who.startswith("unit:"):
            continue   # un agente de serie hace lo mismo en muchos servidores: no confirma nada
        if _item(who, ip, port) in known:
            return "accepted", None
        if found is None:
            found = evidence_of(list(s["m"]))
    if found and found["beats"] >= MIN_BEATS:
        return "seen", found
    return None, None


# ── la evidencia de un jurado, comprobable (0.1.2 · lim-confianza, L3-3) ─────
OBS_KEEP = 6                 # compromisos guardados (uno por latido de red, cada 3 h: 18 h)
OBS_MAX_LEAVES = 128


def evidence_of(minutes_abs: list[int]) -> dict | None:
    """La evidencia de `beacon_here` de una serie: los últimos latidos como desplazamientos y lo que se calcula de ellos
    (beaconstats.recompute): la autoridad y cada receptor la recalculan, así que no se puede declarar otra cosa."""
    from arx import beaconstats
    m = [int(x) for x in minutes_abs[-beaconstats.MINUTES_MAX:]]
    if len(m) < MIN_BEATS:
        return None
    t0 = m[0]
    rel = [x - t0 for x in m]
    got = beaconstats.recompute(rel)
    if got is None:
        return None
    return {"period": got["period"], "beats": len(rel), "coherence": got["coherence"], "madm": got["madm"],
            "minutes": rel, "t0": t0}


def _obs_path():
    from arx import config
    return config.state_dir() / "beacon-obs.json"


def _salt(secret: bytes | None, at: int) -> str:
    """The salt of a commitment: from `secret`, or (None) from the node key, wherever it lives (consensus)."""
    from arx import beaconstats, consensus
    return beaconstats.obs_salt(secret, at) if secret else consensus.node_obs_salt(at)


@serialized("beacon")
def obs_commit(secret: bytes | None, at: int) -> str | None:
    """La raíz del compromiso de este latido de red: las series periódicas que ve el host ahora, cada una en una hoja
    con sal (beaconstats). Se guarda lo necesario para abrir una hoja después. None si no hay ninguna."""
    from arx import beaconstats, config
    with _lock:
        cand = [(k[-2], int(k[-1]), list(s["m"])) for k, s in _series.items()
                if len(s["m"]) >= MIN_BEATS and isinstance(k[-2], str)]
    cand.sort(key=lambda c: -len(c[2]))
    entries = []
    for ip, port, m in cand[:OBS_MAX_LEAVES]:
        m = m[-beaconstats.MINUTES_MAX:]
        entries.append([ip, port, m[0], [x - m[0] for x in m]])
    if not entries:
        return None
    entries.sort(key=lambda e: (e[0], e[1], e[2]))
    salt = _salt(secret, at)
    root = beaconstats.merkle_root([beaconstats.obs_leaf(salt, *e) for e in entries]).hex()
    keep = config.read_json(_obs_path(), {})
    commits = [c for c in (keep.get("commits") if isinstance(keep, dict) else None) or [] if isinstance(c, dict)]
    commits = (commits + [{"at": int(at), "root": root, "entries": entries}])[-OBS_KEEP:]
    config.write_json(_obs_path(), {"commits": commits})
    return root


def obs_opening(ip: str, port: int, before: int, secret: bytes | None) -> dict | None:
    """La apertura de la hoja de ese IP:puerto en el último compromiso hecho antes de `before` (el `at` del informe
    del caso): la serie que este host YA veía y comprometió entonces. None si no la hay."""
    from arx import beaconstats, config
    keep = config.read_json(_obs_path(), {})
    for c in reversed((keep.get("commits") if isinstance(keep, dict) else None) or []):
        if not isinstance(c, dict) or int(c.get("at") or 0) > int(before):
            continue
        entries = [e for e in c.get("entries") or [] if isinstance(e, list) and len(e) == 4]
        for i, e in enumerate(entries):
            if e[0] == ip and int(e[1]) == int(port) and len(e[3]) >= MIN_BEATS:
                salt = _salt(secret, int(c["at"]))
                leaves = [beaconstats.obs_leaf(salt, *x) for x in entries]
                if beaconstats.merkle_root(leaves).hex() != c.get("root"):
                    return None   # lo guardado no es lo comprometido: no se abre nada
                got = beaconstats.recompute(e[3])
                if got is None:
                    return None
                return {"period": got["period"], "beats": len(e[3]), "coherence": got["coherence"],
                        "madm": got["madm"], "minutes": list(e[3]), "t0": int(e[2]),
                        "obs": {"at": int(c["at"]), "salt": salt, "i": i, "n": len(entries),
                                "proof": beaconstats.merkle_proof(leaves, i)}}
    return None


# ── las reglas ───────────────────────────────────────────────────────────────
def kube_root(root: str = "/sys/fs/cgroup") -> str | None:
    """El cgroup de los pods de Kubernetes en este nodo (driver systemd o cgroupfs), o None. Desde la copia del árbol."""
    from arx.modules import selfprotect
    for name in ("kubepods.slice", "kubepods"):
        if selfprotect._cg_isdir(os.path.join(root, name)):
            return name
    return None


def rules_text(present: str, cgroup_key: bool = True, kube: str | None = None) -> str:
    """Los sets y reglas que faltan (idempotente; `present` con handles). `cgroup_key`: la clave lleva el cgroup del
    socket (Linux 5.13+). Revisión 0.1.2 (O10, S11): solo destinos de Internet (lo local, y en FORWARD el DNAT entrante a
    un contenedor publicado, llenaba el set y dejaba de verse la salida), y también UDP (QUIC) menos DNS, NTP y los
    descubrimientos de la red local. Las reglas de conteo de antes se quitan por su handle y se ponen enteras."""
    from arx.modules import sensorcap
    from arx.modules.netcover import rule_handles
    lines = []
    cg = " . socket cgroupv2 level 2" if cgroup_key else ""
    # (a quién toca cada regla, con qué cgroup lo cuenta): el nivel 2; y en los slices de las instancias, el 3
    ways = [(f"socket cgroupv2 level 2 != @{NESTED} ", cg), (f"socket cgroupv2 level 2 @{NESTED} ", " . socket cgroupv2 level 3")] \
        if cgroup_key else [("", "")]
    tag = f'comment "{RULES_TAG}{"c" if cgroup_key else "n"}"'
    counting = [(c, h, t) for c, h, t in rule_handles(present, lambda t: any(f"@{n} " in t for n in (*SETS_OUT, *SETS_FWD)))
                if c in ("output", "forward")]
    ok = sum(tag in t for _c, _h, t in counting) == len(counting) == 8 + 8 * len(ways) and \
        all(sensorcap.present(present, n) for n in ("beacon", "beaconf4", "beaconf6"))
    if not ok:
        lines += [f"delete rule inet arx {c} handle {h}" for c, h, _t in counting]
    count_out, count_fwd = [], {"4": [], "6": []}   # lo que anota cada cadena con límites, detrás de ellos
    if cgroup_key and f"set {NESTED} " not in present:
        lines.append(f"add set inet arx {NESTED} {{ typeof socket cgroupv2 level 2; }}")
    for fam, ng, nets in (("ip", NG_SETS[0], NONGLOBAL4), ("ip6", NG_SETS[1], NONGLOBAL6)):
        if f"set {ng} " not in present:
            lines.append(f"add set inet arx {ng} {{ type {'ipv4_addr' if fam == 'ip' else 'ipv6_addr'}; flags interval; "
                         f"elements = {{ {', '.join(nets)} }}; }}")
    for fam, out_set, fwd_set, w_set, b_set in (("ip", *[s[0] for s in (SETS_OUT, SETS_FWD, SETS_WATCH, SETS_BYTES)]),
                                                 ("ip6", *[s[1] for s in (SETS_OUT, SETS_FWD, SETS_WATCH, SETS_BYTES)])):
        ng = NG_SETS[fam == "ip6"]
        if f"set {out_set} " not in present:
            lines.append(f"add set inet arx {out_set} {{ typeof meta skuid{cg} . {fam} daddr . tcp dport; "
                         f"flags dynamic, timeout; timeout {SET_TIMEOUT}; size {SET_SIZE}; }}")
        if f"set {fwd_set} " not in present:
            lines.append(f"add set inet arx {fwd_set} {{ typeof {fam} saddr . {fam} daddr . tcp dport; "
                         f"flags dynamic, timeout; timeout {SET_TIMEOUT}; size {SET_SIZE}; }}")
        if not ok:
            # ronda 3 (O-N6): de UDP solo QUIC (443): TURN, WebRTC o BitTorrent llenaban el set con flujos nuevos
            # 0.1.2 · egreso: lo que ya está anotado se cuenta siempre; un destino nuevo pasa antes por los límites de su
            # cuenta (sensorcap), para que una sola no ocupe el set de todas
            v = "6" if fam == "ip6" else "4"
            nf = f"meta nfproto ipv{v} meta l4proto"
            for proto, extra in (("tcp", ""), ("udp", "udp dport 443 ")):
                head = f"ct state new meta l4proto {proto} {fam} daddr != @{ng} {extra}"
                fwd_key = f"{fam} saddr . {fam} daddr . {proto} dport"
                out_keys = [(whose, f"meta skuid{at} . {fam} daddr . {proto} dport") for whose, at in ways]
                for chain, whose, key, cset, cap in (*(("output", w, k, out_set, "cap_beacon") for w, k in out_keys),
                                                     ("forward", "", fwd_key, fwd_set, f"cap_beaconf{v}")):
                    lines.append(f"add rule inet arx {chain} {head}{whose}{key} @{cset} update @{cset} {{ {key} counter }} {tag}")
                    lines.append(f"add rule inet arx {chain} {head}{whose}{key} != @{cset} jump {cap} {tag}")
                count_out += [f"{nf} {proto} {whose}update @{out_set} {{ {key} counter }}" for whose, key in out_keys]
                count_fwd[v].append(f"{nf} {proto} update @{fwd_set} {{ {fwd_key} counter }}")
        k_set = SETS_KUBE[fam == "ip6"]
        if kube and cgroup_key and f"set {k_set} " not in present:
            lines.append(f"add set inet arx {k_set} {{ typeof meta skuid . socket cgroupv2 level 3 . {fam} daddr . "
                         f"tcp dport; flags dynamic, timeout; timeout {SET_TIMEOUT}; size {SET_SIZE}; }}")
        if kube and cgroup_key and f"@{k_set} " not in present:
            # el nivel 2 de un pod Burstable o BestEffort es su clase (todos iguales); el 3, el pod
            lines.append(f"add rule inet arx output ct state new meta l4proto tcp {fam} daddr != @{ng} "
                         f"socket cgroupv2 level 1 \"{kube}\" "
                         f"update @{k_set} {{ meta skuid . socket cgroupv2 level 3 . {fam} daddr . tcp dport counter }}")
        if f"set {w_set} " not in present:
            lines.append(f"add set inet arx {w_set} {{ typeof meta skuid . {fam} daddr . tcp dport; "
                         f"flags timeout; timeout 2h; size {WATCH_MAX * 4}; }}")
        if f"set {b_set} " not in present:
            lines.append(f"add set inet arx {b_set} {{ typeof meta skuid . {fam} daddr . tcp dport; "
                         f"flags dynamic, timeout; timeout 2h; size {WATCH_MAX * 4}; }}")
        if f"@{b_set} " not in present:
            # solo los paquetes de datos de lo vigilado de cerca: el resto de la salida no pasa de una consulta al set
            lines.append(f"add rule inet arx output meta l4proto tcp ct direction original "
                         f"meta skuid . {fam} daddr . tcp dport @{w_set} "
                         f"update @{b_set} {{ meta skuid . {fam} daddr . tcp dport counter }}")
    if not ok:   # las cadenas, delante de las reglas que saltan a ellas y detrás de los sets que usan
        at = next(i for i, ln in enumerate(lines) if " jump cap_" in ln)
        at = min([at] + [i for i, ln in enumerate(lines) if ln.startswith("add rule ")])
        sets = [ln for ln in lines[at:] if ln.startswith("add set ")]
        rest = [ln for ln in lines[at:] if not ln.startswith("add set ")]
        chains = sensorcap.chain("beacon", count_out, cgroup_key) + \
            sensorcap.chain("beaconf4", count_fwd["4"], cgroup_key, "ip saddr") + \
            sensorcap.chain("beaconf6", count_fwd["6"], cgroup_key, "ip6 saddr")
        lines = lines[:at] + sets + chains + rest
    return "\n".join(lines) + ("\n" if lines else "")


def read_kernel(now: float | None = None) -> bool:
    """Una lectura de los sets (por netlink). False si no se pudo."""
    from arx.modules import sensorcap, volume
    got_any, found, twice = False, [], volume.counts_twice()
    for name in (*SETS_OUT, *SETS_FWD, *SETS_KUBE):
        elems = nftnl.set_elements(name)
        if elems is None or elems is nftnl.ABSENT:
            continue
        got_any = True
        again = twice and name not in SETS_KUBE   # su regla no consulta el set antes de sumar
        keys = [(decode(name, e["key"]), volume._count(e, again)[1]) for e in elems if e.get("counter")]
        sensorcap.note_size("beacon", len(elems), SET_SIZE, lambda keys=keys: _heaviest(keys))
        found += keys
    if got_any:   # una sola vez con todo: lo que no está en NINGÚN set es lo que caducó
        ingest(found, now)
    for name in SETS_BYTES:
        elems = nftnl.set_elements(name)
        if not isinstance(elems, list):
            continue
        out = []
        for e in elems:
            k = nftnl._fields(e["key"], (4, 16 if name.endswith("6") else 4, 2))
            if k and e.get("counter"):
                out.append(((struct.unpack("=I", k[0])[0], _addr(k[1]), struct.unpack("!H", k[2])[0]),
                             e["counter"][0]))
        ingest_bytes(out)
    if not got_any:
        _state["errors"] += 1
    return got_any


def _heaviest(keys: list) -> str | None:
    """Quién tiene más elementos de un set (su cuenta, o la dirección de su contenedor)."""
    from arx.modules import egress
    n = collections.Counter((k[0], k[1]) for k, _p in keys if k)
    if not n:
        return None
    (way, who), _c = n.most_common(1)[0]
    return egress.account(who) if way == "out" else f"container:{who}"


def watch_keys(keys: list[tuple], run=None) -> int:
    """Pone en el set de vigilancia de cerca las claves (uid, destino, puerto) que pasaron una prueba de tiempo."""
    import subprocess
    new = []
    now = time.time()
    for k in keys:
        if k not in _watched and len(_watched) < WATCH_MAX:
            new.append(k)
    for k in [k for k, t in _watched.items() if now - t > 2 * 3600]:
        _watched.pop(k, None)
    if not new:
        return 0
    lines = []
    for uid, dst, port in new:
        fam = 6 if ":" in dst else 4
        try:
            socket.inet_pton(socket.AF_INET6 if fam == 6 else socket.AF_INET, dst)
        except OSError:
            continue
        lines.append(f"add element inet arx {SETS_WATCH[fam == 6]} {{ {int(uid)} . {dst} . {int(port)} }}")
    if not lines:
        return 0
    run = run or (lambda text: runcmd.run(["nft", "-f", "-"], input=text, capture_output=True, text=True,
                                              timeout=15))
    try:
        r = run("\n".join(lines) + "\n")
    except (OSError, subprocess.TimeoutExpired):
        return 0
    if getattr(r, "returncode", 1) == 0:
        for k in new:
            _watched[k] = now
        return len(new)
    return 0


def status() -> dict:
    with _lock:
        return {"mode": _state["mode"], "keys": len(_series), "watched": len(_watched), "reads": _state["reads"],
                "cgroup": _state["cgroup"]}


# ── idea C: el informe a la red y lo que mira un jurado ──────────────────────
def report_entry(finding: dict) -> dict | None:
    """La entrada de la bandeja de salida de la red para un latido que merece informe: dos pruebas o más y un destino
    que nadie resolvió por DNS (o con mala reputación). Nada del host: IP, puerto, periodo y cuentas."""
    t = finding.get("target") or {}
    if finding.get("kind") != "beacon" or int(t.get("tests") or 0) < 2:
        return None
    if not (t.get("literal_ip") or t.get("reputation")):
        return None
    # revisión 0.1.2 (O8): las DNS de un contenedor con su red salen por FORWARD, así que todo destino suyo
    # parecería «sin DNS»: tres hosts con la misma imagen popular llevarían a la red una IP legítima. No se informa.
    if t.get("container") or str(t.get("principal") or "").startswith(("image:", "container:", "unit:")) or t.get("src"):
        return None   # y lo de un servicio: el agente de un proveedor llama a la misma dirección en muchos servidores
    from arx import jury
    from arx.modules import cdn
    if cdn.is_cdn(str(t.get("ip") or "")):
        return None   # una IP de CDN la comparten miles de sitios: nunca se lleva a la red por un latido
    ip = jury.target_ip(t.get("ip"))
    port, period, beats = t.get("port"), t.get("period_s"), t.get("beats")
    if not ip or type(port) is not int or type(period) is not int or type(beats) is not int:
        return None
    return {"ip": ip, "port": port, "period": max(60, min(86400, period)), "beats": max(1, min(100000, beats)),
            "tests": max(2, min(3, int(t["tests"])))}


def consider(finding: dict) -> bool:
    """Apunta el informe en la bandeja de salida de la red (lo manda el hilo de la red, con la IA de este host)."""
    from arx import config
    from arx.modules import peers
    cfg = config.load_config() or {}
    if not peers.settings(cfg)["participate"]:
        return False
    b = report_entry(finding)
    if not b:
        return False
    key = f"beacon:{b['ip']}:{b['port']}"
    with peers._lock:
        st = peers._load()
        box = st.setdefault("outbox", {})
        cur = box.get(key)
        if cur and time.time() - float(cur.get("at") or 0) < 7 * 86400:
            return False
        box[key] = {"state": "candidate", "at": time.time(), "by": "beacon", "beacon": b}
        while len(box) > peers.MAX_OUTBOX:
            del box[min(box, key=lambda k: float(box[k].get("at") or 0))]
        peers._save(st)
    return True


def prepare_report(cfg, entry: dict, ident: dict, now: float, judge) -> tuple[dict | None, list, str]:
    """El informe firmable de un latido (peers.prepare lo llama para las entradas «beacon»)."""
    from arx import jury
    from arx.modules import peers
    s = peers.settings(cfg)
    b = entry.get("beacon") or {}
    ip = jury.target_ip(b.get("ip"))
    if not ip:
        return None, [], "not shareable"
    confidence = 80   # solo llega aquí lo que pasó dos pruebas o más y va a una IP sin DNS o con mala reputación
    res = judge({"target_kind": "beacon", "tactics": ["TA0011", "T1071"],
                 "beacon": {"period_s": b.get("period"), "beats": b.get("beats"), "tests": b.get("tests")},
                 "confirmed_by_rules": False, "samples": []}) or {}
    if res.get("verdict") != "confirm":
        return None, [], "the AI on this host held it back" if res.get("verdict") == "insufficient" \
            else "no AI answer"
    obj = {"ctx": "arx-report-v1", "net": s["net"], "node": ident["node"], "at": int(now),
           "target": {"type": "ip", "value": ip}, "kind": "beacon", "tactics": ["T1071", "TA0011"],
           "timeline": [{"code": "c2_contact", "n": int(b.get("beats") or 1), "dt": 0}], "samples": [],
           "ai": {"verdict": "confirm", "confidence": confidence},
           "beacon": {"port": int(b["port"]), "period": int(b["period"]), "beats": int(b["beats"]),
                      "tests": int(b["tests"])}}
    why = jury.report_problem(obj, s["net"])
    return (None, [], f"malformed: {why}") if why else (obj, [], "")


def juror_signals(body: dict, corroboration: list[dict], net: str, unseal, legit=None, out_stats=None) -> set[str]:
    """Las señales de este jurado en un caso «beacon»: `beacon_corroborated` si las firmas de los demás informes del
    panel cuadran (jury.beacon_quorum), `beacon_here` si este host late también a ese IP:puerto con un periodo
    compatible, y `legit_service_dest` (veto) si un servicio de este host tiene ese destino aprendido."""
    from arx import jury
    out: set[str] = set()
    out_stats = out_stats if out_stats is not None else []
    ev = body.get("beacon") or {}
    ip = body.get("target", {}).get("value")
    if jury.beacon_quorum(body, corroboration, net, unseal) >= jury.BEACON_MIN_REPORTERS:
        out.add("beacon_corroborated")
    from arx.modules import cdn
    if ip and cdn.is_cdn(ip):
        out.discard("beacon_corroborated")   # ronda 3 (S2): una IP de CDN la comparten miles de sitios
        return out
    here, stats = seen_here(ip, int(ev.get("port") or 0), int(ev.get("period") or 0)) if ip else (None, None)
    if here == "seen":
        out.add("beacon_here")
        out_stats[:] = [stats]
    if here == "accepted" or (ip and (legit or legit_destination)(ip, int(ev.get("port") or 0))):
        out.add("legit_service_dest")
        out.discard("beacon_here")
    return out


def legit_destination(ip: str, port: int) -> bool:
    """¿Es ese IP:puerto un destino que el perfil de salida de algún servicio de este host aprendió (en «fixed»: su red
    pequeña y su puerto)? Entonces, aquí, es infraestructura legítima: el jurado veta."""
    try:
        from arx.modules import profile
        subjects = (profile.load() or {}).get("subjects") or {}
    except Exception:  # noqa: BLE001
        return False
    for s in subjects.values():
        if not isinstance(s, dict) or not isinstance(s.get("dest"), dict) or s.get("mode") == "ports":
            continue   # un servicio «por puertos» (correo) habla con cualquiera: no dice nada de esta IP
        try:
            if profile._covered(s, "tcp", ip, int(port)):
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def review(s: dict, ident: dict, panel: dict, body: dict, post, now: float, judge) -> dict | None:
    """El voto de este host en un caso «beacon» (peers.review lo llama tras comprobar el informe principal): abre los
    informes que la autoridad dio como corroboración (por su case_id y su hash, firmados en el panel), mira este host y
    deja que su modelo frene. Nunca contacta la IP."""
    import base64
    import hashlib

    from arx import consensus, jury
    from arx.modules import peers
    sealed = []
    for c in panel.get("corroboration") if isinstance(panel.get("corroboration"), list) else []:
        cid, rh = (c.get("case_id"), c.get("report_hash")) if isinstance(c, dict) else (None, None)
        if not (isinstance(cid, str) and isinstance(rh, str)) or len(sealed) >= 16:
            continue
        status, case = peers._send(s, ident, "case", {"ctx": "arx-req-v1", "net": s["net"], "at": int(now),
                                                      "node": ident["node"], "path": "/network/v1/case",
                                                      "case_id": cid}, post)
        rep = case.get("report") if 200 <= status < 300 and isinstance(case.get("report"), dict) else None
        try:
            payload = base64.b64decode(str((rep or {}).get("payload")), validate=True)
        except ValueError:
            continue
        if jury.case_id(payload) != cid or hashlib.sha256(payload).hexdigest() != rh:
            continue   # el relevo no puede cambiar un informe: lo atan el case_id y el hash que firmó la autoridad
        sealed.append(rep)
    stats: list = []
    signals = juror_signals(body, sealed, s["net"], consensus.unseal, out_stats=stats)
    # lo que sabe ESTE host de esa IP, como en cualquier caso (S2): su propia evidencia, y el veto de quien entra de
    # verdad desde ahí hace tiempo
    ip = body["target"]["value"]
    know = peers.local_knowledge(ip, now)
    for sig in ("auth_attempts", "intrusion_actor", "blocked_here"):
        if know.get(sig):
            signals.add(sig)
    legit_login = bool(know.get("legit_since") and know["legit_since"] <= int(body["at"]) - peers.VETO_MIN_AGE_S
                       and not know.get("flagged"))
    llm = "none"
    if legit_login:
        verdict, signals = "veto", {"legit_established_login"}
    elif "legit_service_dest" in signals:
        verdict, signals = "veto", {"legit_service_dest"}
    elif signals & jury.BEACON_CONFIRMING:
        b = body.get("beacon") or {}
        res = judge({"target_kind": "beacon", "tactics": ["TA0011", "T1071"],
                     "beacon": {"period_s": b.get("period"), "beats": b.get("beats"), "tests": b.get("tests"),
                                "reporters": jury.beacon_quorum(body, sealed, s["net"], consensus.unseal)},
                     "this_server": {"beats_to_it_too": "beacon_here" in signals,
                                     "auth_attempts_30d": know.get("auth_attempts", 0),
                                     "blocked_here_30d": know.get("blocked_here", 0),
                                     "intrusion_from_it": bool(know.get("intrusion_actor"))}}) or {}
        llm = res.get("verdict") if res.get("verdict") in jury.LLM_VERDICTS else "none"
        verdict = "confirm" if llm == "confirm" else "insufficient"
    else:
        verdict = "insufficient"
    evidence = stats[0] if "beacon_here" in signals and stats else None
    if evidence is not None:
        # L3-3: la serie que este host ya había comprometido antes del informe, si la hay (la autoridad solo cuenta un
        # beacon_here cuya serie estaba comprometida antes de existir el caso)
        b = body.get("beacon") or {}
        opened = obs_opening(ip, int(b.get("port") or 0), int(body["at"]), ident.get("secret"))
        if opened and jury.beacon_evidence_ok(opened, int(b.get("period") or 0) or None):
            evidence = opened
    vote = jury.vote_body(s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                          ident["node"], verdict, sorted(signals), [], llm, int(now), evidence=evidence)
    if jury.vote_problem(vote, s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                         ident["node"], "beacon"):
        return None
    status, _ = peers._send(s, ident, "vote", vote, post)
    return vote if 200 <= status < 300 else None
