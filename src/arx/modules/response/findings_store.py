"""Arx · response · findings_store: la memoria de hallazgos: huellas, lotes, poda y lo que el barrido de estado ve (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import atexit
import contextlib
import os
import threading
import time
from datetime import datetime, timedelta, timezone

from arx import config, kinds, statefile
from arx.modules import vitals
from arx.modules.response import _base, blocking, tier2


# ── memoria de hallazgos (dedup + escalada) ──────────────────────────────────
FINDINGS_FILE = statefile.lookup("findings.json")   # 05-B R2b: por su entrada del registro


def _findings_path():
    return FINDINGS_FILE.path()


# Contar una vista más de un hallazgo que ya se conoce no cambia nada que alguien necesite al instante: el recuento y la hora se
# acumulan aquí y se vuelcan a disco cada SEEN_FLUSH_S, o en cuanto algo cambia de verdad (un hallazgo nuevo, un estado
# distinto, otro que guarda el estado), o al salir. Antes cada barrido reescribía el estado entero, con su fsync, por cada
# hallazgo persistente que nadie acepta (M5.4). Quien lee desde este proceso (`load_findings`) ve la cuenta exacta; otro
# proceso (la CLI) la ve con hasta SEEN_FLUSH_S de retraso. Si Arx muere de golpe se pierde, como mucho, ese rato de cuenta.
# Quien mira «visto hace poco» desde otro proceso (la IA: RECENT_S, BLIND_LIVE_S) lo hace con una hora de margen.
SEEN_FLUSH_S = 300.0
_pending_seen: dict[str, dict] = {}   # fp → {"n": vistas sin volcar, "last": la hora de la última, "o": y en tiempo observado}
_seen_flushed = [0.0]


def _mono() -> float:
    return time.monotonic()


def _merge_pending(st: dict) -> dict:
    """Lo pendiente sumado al estado que se acaba de leer; lo de hallazgos que ya no existen se descarta."""
    for fp, p in list(_pending_seen.items()):
        e = st.get(fp)
        if isinstance(e, dict):   # una copia: la entrada puede ser la de la caché de `_read_findings`
            # con su tiempo observado: con el de una vista anterior, el reanclaje devolvía `last_seen` a aquella
            st[fp] = {**e, "seen": int(e.get("seen", 0)) + p["n"], "last_seen": p["last"], **({"seen_o": p["o"]} if p.get("o") else {})}
    return st


def load_findings() -> dict:
    return _merge_pending(FINDINGS_FILE.read()) if _pending_seen else FINDINGS_FILE.read()


def acceptable_findings() -> dict:
    """Lo que `arx accept` puede ofrecer: lo que sigue abierto. Fuera queda lo que el barrido ya no ve (`gone_at`) y lo que
    la base ya tiene como normal (aceptado por otra vía): aceptarlo no cambiaría nada."""
    from arx.modules import baseline
    sets = (baseline.load() or {}).get("sets")
    sets = sets if isinstance(sets, dict) else {}

    def known(e: dict) -> bool:
        have = sets.get(e["set"])
        item = str(e.get("item") or "")
        return bool(have and item) and (item in have or all(x in have for x in item.split(" + ") if x))
    return {fp: e for fp, e in load_findings().items()
            if isinstance(e, dict) and isinstance(e.get("set"), str) and e["set"] and not e.get("gone_at") and not known(e)}


# rc12: findings.json se releía y analizaba entero por cada hallazgo de cada barrido (en el señuelo, 283 entradas y
# 111 KB tras 5 días, ~57 más al día). Lo leído se guarda con la firma del fichero (statsig, con ctime y la regla
# «racy»): mientras nadie lo cambie se devuelve una copia del diccionario de fuera; las entradas se comparten y quien
# cambia una la sustituye por una copia (`handle`, `_merge_pending`, `settle_state`): lo guardado no cambia nunca. Otro
# proceso que lo escriba (la CLI) cambia la firma y se vuelve a leer.
_findings_cache: dict = {"sig": None, "data": None}


def _read_findings() -> dict:
    from arx.modules import statsig
    path = _findings_path()
    try:
        sig = statsig.sig(os.stat(path))
    except OSError:
        sig = None
    c = _findings_cache
    # con el disco lleno (0.1.2, G2) lo nuevo está en la capa en memoria de config, no en el fichero: la firma no cambia
    if sig is not None and c.get("data") is not None and sig == c.get("sig") and not config.has_overlay(path):
        return dict(c["data"])
    data = FINDINGS_FILE.read(path=path)
    c["sig"], c["data"] = sig, data
    return dict(data)


# rc12: lo de una IP de internet (escaneos, fuerza bruta) dejaba una entrada para siempre: en un servidor expuesto,
# decenas al día, y el fichero entero se lee en cada barrido. Lo que lleva FINDINGS_KEEP_DAYS sin verse, sin bloqueo
# activo, sin decisión pendiente y sin que una persona lo revisara, se olvida (net_strikes guarda lo mismo: 30 días).
# Revisión 0.1.2, 04-M3: lo del host no tenía cota (integridad, ejecutables, accesos: ~57 al día en el señuelo, ~20.000
# al año, y el fichero entero se reescribe con cada hallazgo nuevo). Ahora se olvida también lo de estado que se fue
# (`gone_at`) hace más de FINDINGS_KEEP_DAYS (si vuelve, es nuevo otra vez: lo mismo que ya pasaba con `gone_at`), y
# un tope duro, FINDINGS_MAX: pasado, se olvida lo que lleva más tiempo sin verse. Nunca lo que tiene un bloqueo, una
# decisión pendiente, la revisión de una persona o espera a que acabe una transacción de paquetes. Lo de comportamiento
# del host que sigue sin irse (un ejecutable no aceptado) se queda mientras quepa: olvidarlo lo haría «nuevo» otra vez.
FINDINGS_KEEP_DAYS = 30
FINDINGS_MAX = 5000
PRUNE_EVERY_S = 3600.0
_pruned_at = [-PRUNE_EVERY_S]


def _when(s) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


def _protected_findings() -> tuple[set, set]:
    blocked = {b.get("fp") for b in blocking._load_blocks() if isinstance(b, dict)}
    pend = [p for p in tier2._load_pending() if isinstance(p, dict)]
    pending = {p.get("id") for p in pend} | {p.get("fp") for p in pend if p.get("fp")}
    return blocked, pending


def _kept_finding(fp: str, e: dict, blocked: set, pending: set) -> bool:
    """Lo que nunca se olvida: con bloqueo, pendiente, revisado por una persona, esperando una transacción o que volvió
    tras caducar su bloqueo (`blocked_before`: si vuelve, es reincidencia y decide una persona; revisión K)."""
    return bool(e.get("human_cleared") or e.get("recheck_tx") or e.get("blocked_before") or fp in blocked
                or fp in pending or fp[:6] in pending or fp in _pending_seen)


def _cap_findings(st: dict, protected: tuple[set, set] | None = None) -> int:
    """Revisión K: el tope duro en CADA escritura (antes solo en la poda horaria: un barrido con 6.000 escaneos de
    IPv6 distintas lo pasaba). Se olvida primero el ruido de internet (lo que lleva IP), lo más antiguo antes; después
    lo del host, lo más antiguo antes; nunca lo protegido. Devuelve cuántos se olvidaron."""
    over = len(st) - FINDINGS_MAX
    if over <= 0:
        return 0
    blocked, pending = protected if protected is not None else _protected_findings()
    cand = []
    for fp, e in st.items():
        if not isinstance(e, dict):
            cand.append((0, "", fp))
            continue
        if _kept_finding(fp, e, blocked, pending):
            continue
        cand.append((0 if e.get("ip") else 1, str(e.get("last_seen") or e.get("first_seen") or ""), fp))
    cand.sort()
    for _k, _t, fp in cand[:over]:
        st.pop(fp, None)
    return min(over, len(cand))


def _prune_findings(st: dict, now: datetime) -> bool:
    cutoff = now - timedelta(days=FINDINGS_KEEP_DAYS)
    blocked, pending = _protected_findings()
    drop = []
    for fp, e in st.items():
        if not isinstance(e, dict) or _kept_finding(fp, e, blocked, pending):
            continue
        last = _when(e.get("last_seen") or e.get("first_seen"))
        gone = _when(e.get("gone_at")) if e.get("gone_at") else None
        if (e.get("ip") and last is not None and last < cutoff) or (gone is not None and gone < cutoff):
            drop.append(fp)
    for fp in drop:
        st.pop(fp, None)
    return bool(drop) | bool(_cap_findings(st, (blocked, pending)))


def _save_findings(st: dict) -> None:
    """Quien guarda lo que cargó con `load_findings` ya lleva lo pendiente dentro: no se cuenta dos veces."""
    with config.locked():   # 03-H7
        _cap_findings(st)   # revisión K: el tope, en cada escritura
        FINDINGS_FILE.write(st, soft=True)
    _pending_seen.clear()
    _seen_flushed[0] = _mono()
    if tier2._unknown_pending["v"]:   # solo si se cargó alguno sin huella probada (sin candado de más en lo normal)
        try:
            tier2.link_unknown_pendings(st)   # revisión L4 (punto 9 de L4-4): al reaparecer el hallazgo, se enlaza
        except Exception as _err:  # noqa: BLE001 - enlazar nunca impide guardar
            vitals.swallowed("response._save_findings", _err)
            pass


# Revisión 0.1.2, 04-M3: cada hallazgo nuevo reescribía findings.json entero con fsync (con 10.000 entradas, 25 ms por
# escritura: 20 hallazgos en un barrido, ~1 s de CPU). Dentro de `findings_batch()` (el guardián lo pone alrededor de
# los hallazgos de un barrido) lo cambiado se guarda en memoria y se escribe UNA vez al cerrar, bajo el cerrojo y
# releyendo: lo que otro proceso borró mientras (arx accept, olvidar) no vuelve, y lo que marcó (levantado por una
# persona, `blocked_before`) se conserva. Si el servicio muere antes de cerrar el lote, lo de ese barrido se vuelve a
# ver como nuevo (un aviso repetido, nunca uno perdido).
_batch_tl = threading.local()


def _batch_state() -> dict:
    st = getattr(_batch_tl, "st", None)
    if st is None:
        st = _batch_tl.st = {"depth": 0, "entries": {}}
    return st


@contextlib.contextmanager
def findings_batch():
    st = _batch_state()
    st["depth"] += 1
    try:
        yield
    finally:
        st["depth"] -= 1
        if not st["depth"] and st["entries"]:
            entries, st["entries"] = st["entries"], {}
            try:
                _flush_batch(entries)
            except OSError:
                # el cerrojo ocupado demasiado tiempo (LockTimeout) o un fallo de escritura estricta: lo de este
                # barrido espera al siguiente lote en vez de tumbar el barrido (sus avisos ya salieron)
                for fp, v in entries.items():
                    st["entries"].setdefault(fp, v)


# 0.1.3: a sweep decides with what it read when it began, and a person may accept one of its findings before the sweep
# gets to it. Each finding accepted or forgotten takes the next number of a counter; the sweep notes the counter when it
# begins, and what took a higher number since then is already decided. A counter, and not the time: no clock takes part.
DECIDED_FILE = statefile.lookup("decided_marks.json")
DECIDED_MAX = 500
_since = threading.local()


def _read_decided() -> tuple[int, dict]:
    data = DECIDED_FILE.read({})
    data = data if isinstance(data, dict) else {}
    n, fps = data.get("n"), data.get("fps")
    fps = {k: v for k, v in fps.items() if type(v) is int} if isinstance(fps, dict) else {}
    return n if type(n) is int else 0, fps


def decided_mark() -> int:
    """The number of the last finding accepted or forgotten."""
    return _read_decided()[0]


def note_decided(fp: str) -> None:
    """This finding was just accepted or forgotten (with the state lock taken, before lifting what contained it)."""
    with config.locked():
        n, fps = _read_decided()
        fps.pop(fp, None)
        fps[fp] = n + 1
        DECIDED_FILE.write({"n": n + 1, "fps": dict(sorted(fps.items(), key=lambda kv: kv[1])[-DECIDED_MAX:])})


@contextlib.contextmanager
def seen_since(mark: int | None):
    """What this thread decides inside was looked at when the counter was at `mark`."""
    prev = getattr(_since, "mark", None)
    _since.mark = mark
    try:
        yield
    finally:
        _since.mark = prev


def decided_since(fp: str) -> bool:
    """Was this finding accepted or forgotten after this sweep looked? Outside a sweep, no."""
    mark = getattr(_since, "mark", None)
    return mark is not None and _read_decided()[1].get(fp, 0) > mark


_KEEP_FLAGS = ("blocked_before", "human_cleared", "incident")
_pending_marks: dict[str, str] = {}   # huella → marca de incidente que aún no está en disco (B2)
_marks_lock = threading.Lock()
MARKS_MAX = 4096


def mark_incident(fps, why: str) -> int:
    """H5 (campo de rc3): estos hallazgos quedan atados a un incidente (una intrusión contenida, una historia de ataque):
    nunca se proponen como «normales» por repetirse. La marca dura lo que dure la entrada (se conserva al reescribirla) y
    solo la quita aceptar u olvidar el hallazgo. Devuelve cuántas entradas se marcaron."""
    wanted = {str(fp) for fp in fps or () if fp}
    if not wanted:
        return 0
    with _marks_lock:   # B2: lo que está en el lote de OTRO hilo, cuando ese lote se vuelque
        for fp in wanted:
            _pending_marks.pop(fp, None)
            _pending_marks[fp] = why
        while len(_pending_marks) > MARKS_MAX:
            _pending_marks.pop(next(iter(_pending_marks)))
    batch = _batch_state()
    for fp in wanted & set(batch["entries"]):   # lo de este barrido que aún no está en disco
        e, existed = batch["entries"][fp]
        batch["entries"][fp] = ({**e, "incident": why}, existed)
    with config.locked():
        st = _read_findings()
        on_disk = [fp for fp in wanted if isinstance(st.get(fp), dict) and st[fp].get("incident") == why]
        hit = [fp for fp in wanted if isinstance(st.get(fp), dict) and st[fp].get("incident") != why]
        if not hit:
            with _marks_lock:
                for fp in on_disk:
                    _pending_marks.pop(fp, None)
            return 0
        st = dict(st)
        for fp in hit:
            st[fp] = {**st[fp], "incident": why}   # una copia: la entrada de la caché no se toca
        _merge_pending(st)
        _save_findings(st)
    with _marks_lock:   # lo que ya está en disco con su marca no espera a ningún lote
        for fp in hit:
            if _pending_marks.get(fp) == why:
                _pending_marks.pop(fp, None)
    return len(hit)


def _flush_batch(entries: dict) -> None:
    with config.locked():
        cur = _read_findings()
        for fp, (e, existed) in entries.items():
            now = cur.get(fp)
            if now is None and existed:
                continue   # otro proceso la quitó mientras (aceptada u olvidada): manda lo suyo
            e = dict(e)
            if isinstance(now, dict):
                for k in _KEEP_FLAGS:
                    if now.get(k) and not e.get(k):
                        e[k] = now[k]
            if _pending_marks:
                with _marks_lock:
                    if (mark := _pending_marks.pop(fp, None)) and not e.get("incident"):
                        e["incident"] = mark
            cur[fp] = e
        _merge_pending(cur)
        _save_findings(cur)


def drop_flag(fp: str, flag: str) -> None:
    """One of `_KEEP_FLAGS` off, on disk too: writing the entry without it would bring it back from there."""
    with config.locked():
        cur = _read_findings()
        if isinstance(cur.get(fp), dict) and cur[fp].get(flag):
            cur[fp] = {k: v for k, v in cur[fp].items() if k != flag}
            _save_findings(cur)


EXIT_LOCK_S = 3.0      # al salir, lo que se espera al cerrojo del estado (lo demás de la salida también tiene plazo)


def flush_seen(timeout: float | None = None) -> None:
    """Vuelca a disco las vistas que esperaban (no hace nada si no hay). Con `timeout`, si el cerrojo del estado no
    llega a tiempo, se quedan sin volcar (las vuelve a ver el barrido siguiente)."""
    if not _pending_seen:
        return
    try:
        with config.locked(timeout=timeout):
            st = FINDINGS_FILE.read()
            _merge_pending(st)
            FINDINGS_FILE.write(st, soft=True)
            _pending_seen.clear()
            _seen_flushed[0] = _mono()
    except config.LockTimeout:
        if timeout is None:
            raise


atexit.register(flush_seen, timeout=EXIT_LOCK_S)


# Un hallazgo de ESTADO (un fichero desviado, un SUID nuevo, una cuenta con uid 0) sale en cada barrido que lo mira
# mientras siga ahí. Cuando uno de esos barridos ya no lo ve, se anota que se fue (`gone_at`); si vuelve, es OTRA VEZ,
# aunque su huella ya se conociera. Piloto B, f5-lenta-2: la misma concesión de sudoers que se había limpiado 16 h antes
# volvió letra a letra con las mismas huellas (`integrity|ruta|sha`) y no dio ningún crit. Lo de comportamiento
# (puertos, procesos, ejecutables) va y viene por naturaleza: queda fuera, como antes.
def state_scope(f: dict) -> str | None:
    """Qué barrido ve este hallazgo de estado: "files" (integridad, en el completo), "suid" (cuando se miran los SUID),
    "uid0" (cuentas), "ports" (puertos en escucha), "sysctl", "mac" o "pkgs" (el sello de paquetes), en cada barrido; None
    si no es de estado. Vale para un hallazgo y para su entrada guardada (mismos kind e item)."""
    kind = f.get("kind")
    if kind == "integrity" and f.get("item") == "suid_set":
        return "suid"
    spec = kinds.FINDING_KINDS.get(kind) if isinstance(kind, str) else None   # el barrido de cada tipo: arx.kinds
    return spec.scope if spec else None


def settle_state(present: set, scopes: set, now=None) -> int:
    """Tras un barrido que miró `scopes`: lo de esos ámbitos que no salió en él (`present`, sus huellas) se anota como
    ido. Devuelve cuántos. Solo escribe si alguno cambia."""
    now = now or _base._now()
    with config.locked():
        st = _read_findings()
        if _pending_seen:
            _merge_pending(st)
        gone = [fp for fp, e in st.items() if isinstance(e, dict) and not e.get("gone_at") and fp not in present
                and state_scope(e) in scopes]
        for fp in gone:
            st[fp] = {**st[fp], "gone_at": _base._iso(now), **({"gone_o": m} if (m := blocking._obs_for(now)) else {})}
        pruned = False
        if _mono() - _pruned_at[0] >= PRUNE_EVERY_S:
            _pruned_at[0] = _mono()
            pruned = _prune_findings(st, now)
        if gone or pruned:
            _save_findings(st)
    return len(gone)
