"""Arx · beacon — latidos de un C2: conexiones que se repiten con un periodo (0.1.2, revisión 0.1.2, 06-H4 e idea C).

Un implante llama a casa cada N segundos, con un poco de azar (jitter) y siempre con un tamaño parecido. Hasta 0.1.1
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

Falsos positivos, por construcción: los servicios no se miran aquí (su salida la vigila su perfil de red, profile.py);
fuera quedan DNS, NTP y DNS sobre TLS, las redes privadas, los destinos del propio Arx y los que comparten tres o más
cuentas (infraestructura común, la «prevalencia» de RITA). Lo que latió mientras la base aprendía es lo normal
(conjunto `beacons`, por quién y puerto) y lo demás se acepta con `arx accept`.

Idea C (jurado de latidos): un latido con dos pruebas o más y destino sin DNS se puede llevar a la red de Arx como
informe `beacon` (jury.py). La autoridad solo abre el caso cuando BEACON_MIN_REPORTERS hosts de redes, países y
proveedores distintos informan del mismo IP:puerto con un periodo compatible; cada jurado verifica esas firmas y mira
su propio host (¿lo ve también? ¿es un destino legítimo de un servicio suyo?). Lo débil en un host se vuelve fuerte
cuando lo ven varios que no se conocen.
"""
from __future__ import annotations

import ipaddress
import math
import socket
import struct
import threading
import time
from array import array

from arx.modules import nftnl

SETS_OUT = ("beacon4", "beacon6")
SETS_FWD = ("beaconf4", "beaconf6")
SETS_WATCH = ("beaconw4", "beaconw6")
SETS_BYTES = ("beaconb4", "beaconb6")
SET_TIMEOUT = "20m"
SET_SIZE = 16384
SKIP_PORTS = frozenset({53, 123, 853, 5353})
KEYS_MAX = 1024
BEATS_MAX = 400               # latidos (minutos con conexiones) por clave; 24 h a lo sumo
BYTES_MAX = 64
WATCH_MAX = 32                # claves vigiladas de cerca (tamaño por conexión)
WINDOW_MIN = 360              # 6 h en cubos de 1 min (Elastic)
KEEP_MIN = 24 * 60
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

_lock = threading.Lock()
_series: dict[tuple, dict] = {}      # clave → {"m": array('I'), "c": array('H'), "last": paquetes, "b": array('f')}
_watched: dict[tuple, float] = {}    # claves vigiladas de cerca → desde cuándo
_bytes_last: dict[tuple, int] = {}
_state = {"reads": 0, "mode": "off", "cgroup": False, "analyzed": 0.0, "told": {}, "errors": 0}


# ── las claves del kernel ────────────────────────────────────────────────────
def _addr(raw: bytes) -> str:
    return str(ipaddress.IPv6Address(raw) if len(raw) == 16 else ipaddress.IPv4Address(raw))


def decode(set_name: str, key: bytes) -> tuple | None:
    """La clave de un elemento como («out», uid, cgroup|None, destino, puerto) o («fwd», origen, destino, puerto)."""
    v6 = set_name.endswith("6")
    a = 16 if v6 else 4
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


def _skip(dst: str, port: int) -> bool:
    if port in SKIP_PORTS:
        return True
    try:
        a = ipaddress.ip_address(dst)
    except ValueError:
        return True
    return not a.is_global or a.is_multicast


# ── lo que se lee cada minuto ────────────────────────────────────────────────
def ingest(elements: list[tuple[tuple, int]], now: float | None = None) -> int:
    """Suma a cada serie lo que cuenta el kernel desde la lectura anterior. `elements`: [(clave decodificada,
    paquetes)]. Devuelve cuántas claves tuvieron conexiones en este minuto."""
    now = time.time() if now is None else now
    minute = int(now // 60)
    present, hits = set(), 0
    with _lock:
        for key, packets in elements:
            if key is None or _skip(key[-2], key[-1]):
                continue
            present.add(key)
            s = _series.get(key)
            if s is None:
                if len(_series) >= KEYS_MAX:
                    _evict(minute)
                s = _series[key] = {"m": array("I"), "c": array("H"), "last": 0, "b": array("f")}
                delta = packets   # nuevo: todo lo contado es de ahora (un elemento nace con su primera conexión)
            else:
                delta = packets - s["last"] if packets >= s["last"] else packets   # caducó y volvió a nacer
            s["last"] = packets
            if delta <= 0:
                continue
            hits += 1
            if s["m"] and s["m"][-1] == minute:
                s["c"][-1] = min(65535, s["c"][-1] + delta)
            else:
                s["m"].append(minute)
                s["c"].append(min(65535, delta))
            _trim(s, minute)
        # lo que el kernel ya no tiene (caducó tras SET_TIMEOUT sin conexiones): su cuenta vuelve a empezar de cero
        for key in [k for k in _series if k not in present]:
            _series[key]["last"] = 0
    _state["reads"] += 1
    return hits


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
    """Fuera la clave más vieja (la de su último latido más antiguo)."""
    oldest = min(_series, key=lambda k: _series[k]["m"][-1] if _series[k]["m"] else -1)
    _series.pop(oldest, None)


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
    1 min (eso lo mide `count_rv`)."""
    if len(minutes) < MIN_BEATS:
        return None
    deltas = sorted(b - a for a, b in zip(minutes, minutes[1:]))
    period = int(round(_pct(deltas, 0.5)))
    if period < 2:
        return None
    coherent = single = 0
    for d in deltas:
        for k in (1, 2, 3):
            if abs(d - k * period) <= max(1.0, JITTER * k * period):
                coherent += 1
                single += k == 1
                break
    if coherent == 0 or single / coherent < SINGLE_MIN:
        return 0.0, period
    return coherent / len(deltas), period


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
    cv = bytes_cv(s.get("b") or ())
    timing = (rv is not None and rv < RV_MAX) or (per is not None and per[0] >= COHERENCE_MIN)
    passed = int(rv is not None and rv < RV_MAX) + int(per is not None and per[0] >= COHERENCE_MIN) \
        + int(cv is not None and cv < BYTES_CV_MAX)
    return {"rv": rv, "coherence": per[0] if per else None, "period": (per[1] if per else 1) * 60,
            "cv": cv, "timing": timing, "passed": passed, "beats": len(minutes)}


# ── quién ────────────────────────────────────────────────────────────────────
def principal(key: tuple, cgroup_path=None, image_of=None) -> tuple[str, str, str | None]:
    """(principal, descripción, cuenta) de una clave. Los servicios devuelven «unit:…» (los vigila su perfil)."""
    import pwd

    from arx.modules import imds
    if key[0] == "fwd":
        img = image_of(key[1]) if image_of else None
        return (f"image:{img}", f"container image {img}", None) if img else \
            (f"container:{key[1]}", f"container at {key[1]}", None)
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


def analyze(learning: bool, known=(), cgroup_path=None, image_of=None, now: float | None = None,
            force: bool = False) -> tuple[list[dict], list[str], list[tuple]]:
    """(hallazgos, lo que se aprende, claves a vigilar de cerca). Cada ANALYZE_EVERY_S (o `force`)."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    if not force and now - _state["analyzed"] < ANALYZE_EVERY_S:
        return [], [], []
    _state["analyzed"] = now
    now_min = int(now // 60)
    known = set(known or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    with _lock:
        snapshot = {k: {"m": array("I", s["m"]), "c": array("H", s["c"]), "b": array("f", s["b"])}
                    for k, s in _series.items() if len(s["m"]) >= MIN_BEATS or (len(s["m"]) and s["c"][-1] > 1)}
    by_dest: dict[tuple, set] = {}
    resolved_names: dict[tuple, tuple] = {}
    for key in snapshot:
        who = principal(key, cgroup_path, image_of)
        resolved_names[key] = who
        by_dest.setdefault((key[-2], key[-1]), set()).add(who[0])
    own = _own_destinations()
    out, learn, watch = [], [], []
    for key, s in snapshot.items():
        who, label, user = resolved_names[key]
        dst, port = key[-2], key[-1]
        if who.startswith("unit:") or dst in own or len(by_dest.get((dst, port), ())) >= SHARED_PRINCIPALS:
            continue
        r = tests(s, now_min)
        if not r["timing"]:
            continue
        item = f"{who}|{port}"
        if item in known:
            continue
        if key[0] == "out" and r["cv"] is None:
            watch.append((key[1], dst, port))   # pasó la prueba de tiempo: el tamaño se mide de cerca
        if r["passed"] < 2:
            continue
        if learning:
            learn.append(item)
            continue
        fp = f"beacon|{who}|{dst}:{port}"
        if fp in told:
            continue
        told[fp] = now
        literal = _resolved(dst) is False
        bad = _bad_reputation(dst)
        strong = literal or bad
        period = r["period"]
        out.append({
            "sev": "high" if strong else "med", "kind": "beacon", "set": SET_KEY, "item": item,
            "detail": tr("{who} connects to {ip}:{port} every {p} s or so ({n} times, {t} of 3 tests)", who=label,
                         ip=dst, port=port, p=period, n=r["beats"], t=r["passed"]),
            "why": (tr("a call home with a fixed rhythm and size is what an implant does; this destination was never "
                       "looked up by DNS here (a bare IP)") if literal else
                    tr("a call home with a fixed rhythm and size is what an implant does; this destination has a bad "
                       "reputation") if bad else
                    tr("a call home with a fixed rhythm and size is what an implant does; legitimate agents do it too, "
                       "so it only counts in that account's story. If it is yours: arx accept")),
            "target": {"principal": who, **({"user": user} if not who.startswith(("image:", "container:")) else
                                            {"container": who}),
                       **({"uid": key[1]} if key[0] == "out" else {"src": key[1]}),
                       "ip": dst, "port": port, "period_s": period, "beats": r["beats"], "tests": r["passed"],
                       "literal_ip": literal, **({"reputation": True} if bad else {}),
                       "rv": None if r["rv"] is None else round(r["rv"], 3),
                       "coherence": None if r["coherence"] is None else round(r["coherence"], 3),
                       "bytes_cv": None if r["cv"] is None else round(r["cv"], 3)},
            "fp_key": fp})
    return out, sorted(set(learn)), watch[:WATCH_MAX]


def seen_here(ip: str, port: int, period: int, tolerance: float = 0.25) -> bool:
    """¿Late este host al mismo IP:puerto con un periodo compatible? (lo que aporta un jurado: idea C)"""
    now_min = int(time.time() // 60)
    with _lock:
        series = [s for k, s in _series.items() if k[-2] == ip and k[-1] == port]
    for s in series:
        r = tests(s, now_min)
        if r["timing"] and abs(r["period"] - period) <= tolerance * max(period, 60):
            return True
    return False


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, cgroup_key: bool = True) -> str:
    """Los sets y reglas que faltan (idempotente). `cgroup_key`: la clave lleva el cgroup del socket (Linux 5.13+)."""
    lines = []
    cg = " . socket cgroupv2 level 2" if cgroup_key else ""
    for fam, out_set, fwd_set, w_set, b_set in (("ip", *[s[0] for s in (SETS_OUT, SETS_FWD, SETS_WATCH, SETS_BYTES)]),
                                                 ("ip6", *[s[1] for s in (SETS_OUT, SETS_FWD, SETS_WATCH, SETS_BYTES)])):
        if f"set {out_set} " not in present:
            lines.append(f"add set inet arx {out_set} {{ typeof meta skuid{cg} . {fam} daddr . tcp dport; "
                         f"flags dynamic, timeout; timeout {SET_TIMEOUT}; size {SET_SIZE}; }}")
        if f"@{out_set} " not in present:
            lines.append(f"add rule inet arx output ct state new meta l4proto tcp "
                         f"update @{out_set} {{ meta skuid{cg} . {fam} daddr . tcp dport counter }}")
        if f"set {fwd_set} " not in present:
            lines.append(f"add set inet arx {fwd_set} {{ typeof {fam} saddr . {fam} daddr . tcp dport; "
                         f"flags dynamic, timeout; timeout {SET_TIMEOUT}; size {SET_SIZE}; }}")
        if f"@{fwd_set} " not in present:
            lines.append(f"add rule inet arx forward ct state new meta l4proto tcp "
                         f"update @{fwd_set} {{ {fam} saddr . {fam} daddr . tcp dport counter }}")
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
    return "\n".join(lines) + ("\n" if lines else "")


def read_kernel(now: float | None = None) -> bool:
    """Una lectura de los sets (por netlink). False si no se pudo."""
    got_any, found = False, []
    for name in (*SETS_OUT, *SETS_FWD):
        elems = nftnl.set_elements(name)
        if elems is None or elems is nftnl.ABSENT:
            continue
        got_any = True
        found += [(decode(name, e["key"]), (e.get("counter") or (0, 0))[1]) for e in elems if e.get("counter")]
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
    run = run or (lambda text: subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True,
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
    # revisión 0.1.2 (O8): las DNS de un contenedor con su red no se ven (salen por FORWARD), así que todo destino suyo
    # parecería «sin DNS»: tres hosts con la misma imagen popular llevarían a la red una IP legítima. No se informa.
    if t.get("container") or str(t.get("principal") or "").startswith(("image:", "container:")) or t.get("src"):
        return None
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


def juror_signals(body: dict, corroboration: list[dict], net: str, unseal, legit=None) -> set[str]:
    """Las señales de este jurado en un caso «beacon»: `beacon_corroborated` si las firmas de los demás informes del
    panel cuadran (jury.beacon_quorum), `beacon_here` si este host late también a ese IP:puerto con un periodo
    compatible, y `legit_service_dest` (veto) si un servicio de este host tiene ese destino aprendido."""
    from arx import jury
    out: set[str] = set()
    ev = body.get("beacon") or {}
    ip = body.get("target", {}).get("value")
    if jury.beacon_quorum(body, corroboration, net, unseal) >= jury.BEACON_MIN_REPORTERS:
        out.add("beacon_corroborated")
    if ip and seen_here(ip, int(ev.get("port") or 0), int(ev.get("period") or 0)):
        out.add("beacon_here")
    if ip and (legit or legit_destination)(ip, int(ev.get("port") or 0)):
        out.add("legit_service_dest")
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
    signals = juror_signals(body, sealed, s["net"], consensus.unseal)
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
    vote = jury.vote_body(s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                          ident["node"], verdict, sorted(signals), [], llm, int(now))
    if jury.vote_problem(vote, s["net"], panel["case_id"], panel["round"], panel["pool_root"], panel["target"],
                         ident["node"], "beacon"):
        return None
    status, _ = peers._send(s, ident, "vote", vote, post)
    return vote if 200 <= status < 300 else None
