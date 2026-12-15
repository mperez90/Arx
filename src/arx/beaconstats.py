"""Arx · beaconstats: las estadísticas de un latido y su compromiso, en puro (0.1.2 · lim-confianza, L3-3).

Las usan igual el sensor de latidos de cada host (modules/beacon), cada jurado, la autoridad (tools/network) y cada Arx
que recibe el canal «red» (jury): una sola definición, para que nadie pueda «cuadrar» un número que otro calcula
distinto.

Límite que cierra: un jurado Sybil podía inventarse las estadísticas de su `beacon_here` (periodo, latidos, coherencia,
dispersión: cuatro números sin respaldo). Ahora:
  · el voto lleva la SERIE (los minutos de sus latidos, como desplazamientos) y las estadísticas se recalculan de ella:
    lo declarado tiene que salir de lo mostrado;
  · y la serie va comprometida DE ANTEMANO: cada latido de red (cada 3 h) lleva la raíz de un árbol de Merkle con las
    series periódicas que ve el host en ese momento (cada hoja con una sal secreta: la raíz no dice a qué IP late), y el
    relevo la guarda con SU hora de llegada. El voto abre su hoja con la prueba de inclusión; la autoridad solo cuenta un
    `beacon_here` cuya serie estaba comprometida antes de que existiera el caso. Inventarla después ya no vale.

Lo que NO puede probar nadie (demostrado en el documento de diseño, L3-3): que unas conexiones las hizo un malware y no
su propio operador a propósito. Contra un Sybil que prepara de antemano su tráfico real hacia la víctima, lo que manda
es el coste de identidad (antigüedad, sistemas autónomos distintos, nodo verificado), el sorteo de drand y los topes.
"""
from __future__ import annotations

import hashlib
import hmac
import math

MIN_BEATS = 12
JITTER = 0.2
SINGLE_MIN = 0.6
COHERENCE_MIN = 0.9
MADM_MAX = 0.3
SKEW_MAX = 0.3
MINUTES_MAX = 64            # los latidos (los más recientes) que viajan en un voto
OBS_CTX = b"arx-obs-v1"
STATS_TOL = 0.02            # lo declarado frente a lo recalculado (redondeo de 3 decimales)


def pct(sorted_vals: list, q: float) -> float:
    if not sorted_vals:
        return 0.0
    i = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (i - lo)


def periodicity(minutes: list[int], min_beats: int = MIN_BEATS, jitter: float = JITTER,
                single_min: float = SINGLE_MIN) -> tuple[float, int] | None:
    """(coherencia, periodo en minutos) de los latidos: la parte de los intervalos a ±jitter de 1, 2 o 3 periodos (y al
    menos `single_min` de ellos en uno exacto). None con menos de `min_beats` latidos o un periodo de 1 min."""
    if len(minutes) < min_beats:
        return None
    deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
    period = int(round(pct(deltas, 0.5)))
    if period < 2:
        return None
    coherent = single = 0
    for d in deltas:
        for k in (1, 2, 3):
            if abs(d - k * period) <= max(1.0, jitter * k * period):
                coherent += 1
                single += k == 1
                break
    if coherent == 0 or single / coherent < single_min:
        return 0.0, period
    return coherent / len(deltas), period


def dispersion(minutes: list[int], min_beats: int = MIN_BEATS) -> tuple[float, float, int] | None:
    """(MAD/mediana, asimetría de Bowley, mediana en minutos) de los intervalos, como RITA."""
    if len(minutes) < min_beats:
        return None
    deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
    med = pct(deltas, 0.5)
    if med < 2:
        return None
    mad = pct(sorted(abs(d - med) for d in deltas), 0.5)
    q1, q3 = pct(deltas, 0.25), pct(deltas, 0.75)
    skew = 0.0 if q3 == q1 else (q3 + q1 - 2 * med) / (q3 - q1)
    return mad / med, skew, int(round(med))


def valid_minutes(m) -> bool:
    """Desplazamientos en minutos desde el primer latido: enteros, el primero 0, estrictamente crecientes, acotados."""
    return (isinstance(m, list) and MIN_BEATS <= len(m) <= MINUTES_MAX and all(type(x) is int for x in m)
            and m[0] == 0 and all(b > a for a, b in zip(m, m[1:])) and m[-1] <= 366 * 24 * 60)


def recompute(minutes: list[int]) -> dict | None:
    """{period (s), coherence, madm} de una serie, como las calcula el sensor. None si no es una serie válida."""
    if not valid_minutes(minutes):
        return None
    per = periodicity(minutes)
    disp = dispersion(minutes)
    coh = None if per is None else round(per[0], 3)
    madm = None if disp is None else round(disp[0], 3)
    # el mismo periodo que da modules/beacon.tests (por coherencia; si no, por la mediana con dispersión baja)
    disp_ok = disp is not None and disp[0] <= MADM_MAX and abs(disp[1]) <= SKEW_MAX
    if per is not None and per[0] >= COHERENCE_MIN:
        period = per[1]
    elif disp_ok:
        period = disp[2]
    else:
        period = per[1] if per else 1
    return {"period": int(period) * 60, "coherence": coh, "madm": madm}


def stats_match(ev: dict) -> bool:
    """¿Las estadísticas declaradas en una evidencia salen de su serie? (periodo exacto; coherencia y dispersión con el
    redondeo de 3 decimales)."""
    got = recompute(ev.get("minutes"))
    if got is None:
        return False
    for k in ("coherence", "madm"):
        a, b = ev.get(k), got[k]
        if (a is None) != (b is None) or (a is not None and abs(float(a) - float(b)) > STATS_TOL):
            return False
    return int(ev.get("period") or 0) == got["period"]


# ── el compromiso (árbol de Merkle con sal) ──────────────────────────────────
def obs_salt(secret: bytes, at: int) -> str:
    """La sal de un compromiso: secreta del nodo hasta que abre una hoja (la raíz sola no dice a qué IP late)."""
    return hmac.new(secret, b"arx-obs-salt|" + str(int(at)).encode(), hashlib.sha256).hexdigest()


def obs_leaf(salt: str, ip: str, port: int, t0: int, minutes: list[int]) -> bytes:
    body = f"{salt}|{ip}|{int(port)}|{int(t0)}|{','.join(str(int(x)) for x in minutes)}".encode()
    return hashlib.sha256(b"\x00" + OBS_CTX + body).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Raíz de un árbol binario (RFC 6962: hojas con prefijo 0, nodos con 1, el último sube sin pareja)."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[str]:
    proof, level, i = [], list(leaves), index
    while len(level) > 1:
        sib = i ^ 1
        if sib < len(level):
            proof.append(level[sib].hex())
        nxt = [_node(level[j], level[j + 1]) for j in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level, i = nxt, i // 2
    return proof


def merkle_verify(leaf: bytes, index: int, n: int, proof: list, root_hex: str) -> bool:
    """¿Está `leaf` en la posición `index` de un árbol de `n` hojas con esa raíz?"""
    try:
        if not (0 <= index < n <= 4096) or not isinstance(proof, list) or len(proof) > 16:
            return False
        h, i, size, k = leaf, index, n, 0
        while size > 1:
            sib = i ^ 1
            if sib < size:
                if k >= len(proof):
                    return False
                other = bytes.fromhex(str(proof[k]))
                k += 1
                h = _node(h, other) if i % 2 == 0 else _node(other, h)
            i, size = i // 2, (size + 1) // 2
        return k == len(proof) and hmac.compare_digest(h.hex(), str(root_hex))
    except (ValueError, TypeError):
        return False
